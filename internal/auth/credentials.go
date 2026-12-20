package auth

import (
	"context"
	"fmt"
	"os"
	"strings"
)

func BuildRegistry(cfg *Config, env ConfigEnv) (*Registry, error) {
	if cfg == nil {
		return nil, fmt.Errorf("auth config is nil")
	}
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	sources, err := buildSources(cfg.Sources, env)
	if err != nil {
		return nil, err
	}
	providers := make(map[string]Provider, len(cfg.Credentials))
	order := make([]string, 0, len(cfg.Credentials))
	for _, cred := range cfg.Credentials {
		p, err := buildCredentialProvider(cred, sources, env)
		if err != nil {
			return nil, fmt.Errorf("credential %q: %w", cred.Name, err)
		}
		providers[cred.Name] = p
		order = append(order, cred.Name)
	}
	defaultChain := cfg.Default
	if defaultChain == nil {
		defaultChain = order
	}
	chainCopy := make([]string, len(defaultChain))
	copy(chainCopy, defaultChain)
	return &Registry{
		providers:    providers,
		order:        order,
		defaultChain: chainCopy,
	}, nil
}

type Registry struct {
	providers    map[string]Provider
	order        []string
	defaultChain []string
}

func NewEmptyRegistry() *Registry {
	return &Registry{providers: map[string]Provider{}}
}

func (r *Registry) CredentialNames() []string {
	if r == nil {
		return nil
	}
	out := make([]string, len(r.order))
	copy(out, r.order)
	return out
}

func (r *Registry) DefaultChain() []string {
	if r == nil {
		return nil
	}
	out := make([]string, len(r.defaultChain))
	copy(out, r.defaultChain)
	return out
}

type UnknownCredentialError struct {
	Alias string
	Names []string
}

func (e *UnknownCredentialError) Error() string {
	names := make([]string, len(e.Names))
	for i, name := range e.Names {
		names[i] = fmt.Sprintf("%q", name)
	}
	if e.Alias != "" {
		return fmt.Sprintf("target %q references unknown auth credential %s", e.Alias, strings.Join(names, ", "))
	}
	return fmt.Sprintf("unknown auth credential %s", strings.Join(names, ", "))
}

// Candidates resolves credentials for alias using the given ordered credential
// names, or the configured default chain when chain is empty.
func (r *Registry) Candidates(ctx context.Context, alias string, chain []string) ([]Credential, error) {
	if r == nil {
		if len(chain) == 0 {
			return nil, nil
		}
		names := append([]string(nil), chain...)
		return nil, &UnknownCredentialError{Alias: alias, Names: names}
	}
	names := chain
	if len(names) == 0 {
		names = r.defaultChain
	}
	if len(names) == 0 {
		return nil, nil
	}
	var unknown []string
	seenUnknown := map[string]struct{}{}
	for _, name := range names {
		if _, ok := r.providers[name]; ok {
			continue
		}
		if _, ok := seenUnknown[name]; !ok {
			seenUnknown[name] = struct{}{}
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		return nil, &UnknownCredentialError{Alias: alias, Names: unknown}
	}
	cache := newResolveCache()
	var out []Credential
	for _, name := range names {
		p := r.providers[name]
		if cp, ok := p.(cachedProvider); ok {
			out = append(out, cp.resolveCandidates(ctx, alias, cache)...)
			continue
		}
		out = append(out, p.Candidates(ctx, alias)...)
	}
	return out, nil
}

type sshConfigProvider struct {
	name string
}

func (p *sshConfigProvider) Name() string { return p.name }

func (p *sshConfigProvider) Candidates(ctx context.Context, alias string) []Credential {
	return p.resolveCandidates(ctx, alias, nil)
}

func (p *sshConfigProvider) resolveCandidates(context.Context, string, *resolveCache) []Credential {
	return []Credential{{
		Name:       p.name,
		Type:       CredentialTypeSSHConfig,
		AuthMethod: AuthMethodSSHConfig,
	}}
}

type selectCredentialProvider struct {
	name         string
	typ          string
	vault        *vaultSource
	pathTemplate string
	baseFile     *fileSource
	username     compiledSelector
	password     compiledSelector
	privateKey   compiledSelector
	sudoPassword compiledSelector
}

func (p *selectCredentialProvider) Name() string { return p.name }

func (p *selectCredentialProvider) Candidates(ctx context.Context, alias string) []Credential {
	return p.resolveCandidates(ctx, alias, newResolveCache())
}

func (p *selectCredentialProvider) resolveCandidates(ctx context.Context, alias string, cache *resolveCache) []Credential {
	if cache == nil {
		cache = newResolveCache()
	}
	payloadFor := func(sel compiledSelector) (any, bool) {
		if p.typ == CredentialTypeVault {
			path := p.pathTemplate
			if sel.path != "" {
				path = sel.path
			}
			path = renderAliasTemplate(path, alias)
			return cache.vaultPayload(ctx, p.vault, path)
		}
		src := p.baseFile
		if sel.source != "" {
			src = sel.file
		}
		if src == nil {
			return nil, false
		}
		doc, err := src.load()
		if err != nil {
			return nil, false
		}
		return doc, true
	}
	eval := func(sel compiledSelector) (string, bool) {
		if !sel.configured() {
			return "", false
		}
		payload, ok := payloadFor(sel)
		if !ok {
			return "", false
		}
		return sel.evalString(payload)
	}

	user, ok := eval(p.username)
	if !ok {
		return nil
	}
	sudo := ""
	if p.sudoPassword.configured() {
		if v, ok := eval(p.sudoPassword); ok {
			sudo = v
		}
	}
	var out []Credential
	if p.privateKey.configured() {
		if key, ok := eval(p.privateKey); ok {
			out = append(out, Credential{
				Name:         p.name,
				Type:         p.typ,
				User:         user,
				AuthMethod:   AuthMethodPublicKey,
				PrivateKey:   key,
				SudoPassword: sudo,
			})
		}
	}
	if p.password.configured() {
		if pw, ok := eval(p.password); ok {
			out = append(out, Credential{
				Name:         p.name,
				Type:         p.typ,
				User:         user,
				AuthMethod:   AuthMethodPassword,
				Password:     pw,
				SudoPassword: sudo,
			})
		}
	}
	return out
}

func renderAliasTemplate(template, alias string) string {
	return strings.ReplaceAll(template, "{alias}", alias)
}

type fileCredentialProvider struct {
	name     string
	username string
	path     string
	sudoPath string
}

func (p *fileCredentialProvider) Name() string { return p.name }

func (p *fileCredentialProvider) Candidates(ctx context.Context, alias string) []Credential {
	return p.resolveCandidates(ctx, alias, nil)
}

func (p *fileCredentialProvider) resolveCandidates(context.Context, string, *resolveCache) []Credential {
	password, ok := readTrimmedFile(p.path)
	if !ok || password == "" {
		return nil
	}
	sudo := ""
	if p.sudoPath != "" {
		if v, ok := readTrimmedFile(p.sudoPath); ok {
			sudo = v
		}
	}
	return []Credential{{
		Name:         p.name,
		Type:         CredentialTypeFile,
		User:         p.username,
		AuthMethod:   AuthMethodPassword,
		Password:     password,
		SudoPassword: sudo,
	}}
}

func readTrimmedFile(path string) (string, bool) {
	if path == "" {
		return "", false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimRight(string(data), "\r\n"), true
}

type plaintextCredentialProvider struct {
	name         string
	username     string
	password     string
	sudoPassword string
}

func (p *plaintextCredentialProvider) Name() string { return p.name }

func (p *plaintextCredentialProvider) Candidates(ctx context.Context, alias string) []Credential {
	return p.resolveCandidates(ctx, alias, nil)
}

func (p *plaintextCredentialProvider) resolveCandidates(context.Context, string, *resolveCache) []Credential {
	if p.username == "" || p.password == "" {
		return nil
	}
	return []Credential{{
		Name:         p.name,
		Type:         CredentialTypePlaintext,
		User:         p.username,
		AuthMethod:   AuthMethodPassword,
		Password:     p.password,
		SudoPassword: p.sudoPassword,
	}}
}

type privKeyCredentialProvider struct {
	name     string
	username string
	keyPath  string
	keyData  string
	sudo     string
}

func (p *privKeyCredentialProvider) Name() string { return p.name }

func (p *privKeyCredentialProvider) Candidates(ctx context.Context, alias string) []Credential {
	return p.resolveCandidates(ctx, alias, nil)
}

func (p *privKeyCredentialProvider) resolveCandidates(context.Context, string, *resolveCache) []Credential {
	if p.username == "" || (p.keyPath == "" && p.keyData == "") {
		return nil
	}
	return []Credential{{
		Name:           p.name,
		Type:           CredentialTypePrivKey,
		User:           p.username,
		AuthMethod:     AuthMethodPublicKey,
		PrivateKey:     p.keyData,
		PrivateKeyPath: p.keyPath,
		SudoPassword:   p.sudo,
	}}
}

func buildCredentialProvider(cred CredentialConfig, sources resolvedSources, env ConfigEnv) (Provider, error) {
	switch strings.TrimSpace(cred.Type) {
	case CredentialTypeSSHConfig:
		return &sshConfigProvider{name: cred.Name}, nil
	case CredentialTypeVault:
		src := sources.vault[cred.Source]
		if src == nil {
			return nil, fmt.Errorf("source %q is not available", cred.Source)
		}
		username, password, privateKey, sudo, err := compileCredentialSelectors(cred, sources, false)
		if err != nil {
			return nil, err
		}
		return &selectCredentialProvider{
			name:         cred.Name,
			typ:          CredentialTypeVault,
			vault:        src,
			pathTemplate: cred.Path,
			username:     username,
			password:     password,
			privateKey:   privateKey,
			sudoPassword: sudo,
		}, nil
	case CredentialTypeJSON, CredentialTypeYAML:
		base := sources.file[cred.Source]
		if base == nil {
			return nil, fmt.Errorf("source %q is not available", cred.Source)
		}
		username, password, privateKey, sudo, err := compileCredentialSelectors(cred, sources, true)
		if err != nil {
			return nil, err
		}
		return &selectCredentialProvider{
			name:         cred.Name,
			typ:          strings.TrimSpace(cred.Type),
			baseFile:     base,
			username:     username,
			password:     password,
			privateKey:   privateKey,
			sudoPassword: sudo,
		}, nil
	case CredentialTypeFile:
		return &fileCredentialProvider{
			name:     cred.Name,
			username: cred.Username.Expression,
			path:     expandHome(strings.TrimSpace(cred.Path), env.HomeDir),
			sudoPath: expandHome(strings.TrimSpace(cred.SudoPasswordPath), env.HomeDir),
		}, nil
	case CredentialTypePlaintext:
		return &plaintextCredentialProvider{
			name:         cred.Name,
			username:     cred.Username.Expression,
			password:     cred.Password.Expression,
			sudoPassword: cred.SudoPassword.Expression,
		}, nil
	case CredentialTypePrivKey:
		return &privKeyCredentialProvider{
			name:     cred.Name,
			username: cred.Username.Expression,
			keyPath:  expandHome(strings.TrimSpace(cred.PrivateKeyPath), env.HomeDir),
			keyData:  cred.PrivateKey.Expression,
			sudo:     cred.SudoPassword.Expression,
		}, nil
	default:
		return nil, fmt.Errorf("unknown credential type %q", cred.Type)
	}
}

func compileCredentialSelectors(cred CredentialConfig, sources resolvedSources, allowSource bool) (compiledSelector, compiledSelector, compiledSelector, compiledSelector, error) {
	compile := func(field string, f SelectorField) (compiledSelector, error) {
		if !f.isSet() {
			return compiledSelector{}, nil
		}
		cs, err := compileSelector(f.Expression)
		if err != nil {
			return compiledSelector{}, fmt.Errorf("%s: %w", field, err)
		}
		cs.path = f.Path
		cs.source = f.Source
		cs.isObject = f.isObject
		if allowSource && f.Source != "" {
			cs.file = sources.file[f.Source]
			if cs.file == nil {
				return compiledSelector{}, fmt.Errorf("%s: source %q is not available", field, f.Source)
			}
		}
		return cs, nil
	}
	username, err := compile("username", cred.Username)
	if err != nil {
		return compiledSelector{}, compiledSelector{}, compiledSelector{}, compiledSelector{}, err
	}
	password, err := compile("password", cred.Password)
	if err != nil {
		return compiledSelector{}, compiledSelector{}, compiledSelector{}, compiledSelector{}, err
	}
	privateKey, err := compile("private_key", cred.PrivateKey)
	if err != nil {
		return compiledSelector{}, compiledSelector{}, compiledSelector{}, compiledSelector{}, err
	}
	sudo, err := compile("sudo_password", cred.SudoPassword)
	if err != nil {
		return compiledSelector{}, compiledSelector{}, compiledSelector{}, compiledSelector{}, err
	}
	return username, password, privateKey, sudo, nil
}
