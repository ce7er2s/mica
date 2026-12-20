package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// DefaultRegistry builds the no-config fallback: faithful ssh_config, then the
// legacy Vault KV v2 lookup when VAULT_ADDR and a token are configured, then
// the legacy YAML map file from MICA_AUTH_FILE or ~/.remote_mcp/auth.yaml.
func DefaultRegistry(env ConfigEnv) (*Registry, error) {
	providers := map[string]Provider{}
	var order []string
	add := func(p Provider) {
		providers[p.Name()] = p
		order = append(order, p.Name())
	}

	add(&sshConfigProvider{name: "ssh_config"})
	if vaultEnvConfigured(env) {
		cfg, err := resolveEnvVault(env)
		if err != nil {
			return nil, err
		}
		add(&legacyVaultProvider{name: "vault", addr: cfg.addr, token: cfg.token, prefix: cfg.prefix, client: cfg.client})
	}
	if strings.TrimSpace(env.lookup("MICA_AUTH_FILE")) != "" || DefaultStaticPath(env.HomeDir) != "" {
		file := strings.TrimSpace(env.lookup("MICA_AUTH_FILE"))
		if file == "" {
			file = DefaultStaticPath(env.HomeDir)
		}
		if file != "" {
			add(&legacyStaticProvider{name: "static", path: expandHome(file, env.HomeDir)})
		}
	}
	return &Registry{
		providers:    providers,
		order:        order,
		defaultChain: append([]string(nil), order...),
	}, nil
}

func vaultEnvConfigured(env ConfigEnv) bool {
	if strings.TrimSpace(env.lookup("VAULT_ADDR")) == "" {
		return false
	}
	if strings.TrimSpace(env.lookup("VAULT_TOKEN")) != "" {
		return true
	}
	if path := env.homePath(".vault-token"); path != "" {
		if data, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(data)) != "" {
			return true
		}
	}
	return false
}

type envVaultConfig struct {
	addr   string
	token  string
	prefix string
	client *http.Client
}

func resolveEnvVault(env ConfigEnv) (envVaultConfig, error) {
	addr := strings.TrimSpace(env.lookup("VAULT_ADDR"))
	if addr == "" {
		return envVaultConfig{}, fmt.Errorf("vault: VAULT_ADDR is required")
	}
	addr = strings.TrimRight(addr, "/")
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return envVaultConfig{}, fmt.Errorf("vault: addr %q must be an http(s) URL", addr)
	}
	token := strings.TrimSpace(env.lookup("VAULT_TOKEN"))
	if token == "" {
		if path := env.homePath(".vault-token"); path != "" {
			if data, err := os.ReadFile(path); err == nil {
				token = strings.TrimSpace(string(data))
			}
		}
	}
	if token == "" {
		return envVaultConfig{}, fmt.Errorf("vault: token is required (set VAULT_TOKEN or ~/.vault-token)")
	}
	prefix := strings.TrimSpace(env.lookup("VAULT_SSH_PREFIX"))
	if prefix == "" {
		prefix = "secret/ssh"
	}
	if mount, _ := splitVaultPrefix(prefix); mount == "" {
		return envVaultConfig{}, fmt.Errorf("vault: prefix %q must include a mount", prefix)
	}
	timeout := defaultVaultTimeout
	client := &http.Client{Timeout: timeout}
	if env.HTTPClient != nil {
		copied := *env.HTTPClient
		copied.Timeout = timeout
		client = &copied
	}
	return envVaultConfig{addr: addr, token: token, prefix: prefix, client: client}, nil
}

type legacyVaultProvider struct {
	name   string
	addr   string
	token  string
	prefix string
	client *http.Client
}

func (p *legacyVaultProvider) Name() string { return p.name }

func (p *legacyVaultProvider) Candidates(ctx context.Context, alias string) []Credential {
	if p == nil || p.addr == "" || p.token == "" {
		return nil
	}
	mount, rest := splitVaultPrefix(p.prefix)
	if mount == "" {
		return nil
	}
	segs := []string{p.addr, "v1", url.PathEscape(mount), "data"}
	for _, part := range strings.Split(rest, "/") {
		if part != "" {
			segs = append(segs, url.PathEscape(part))
		}
	}
	segs = append(segs, url.PathEscape(alias))
	u := strings.Join(segs, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("X-Vault-Token", p.token)
	resp, err := p.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	var env struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return nil
	}
	return legacyCredentialsFromSecret(env.Data.Data, p.name, CredentialTypeVault)
}

type legacyStaticProvider struct {
	name string
	path string
}

func (p *legacyStaticProvider) Name() string { return p.name }

func (p *legacyStaticProvider) Candidates(_ context.Context, alias string) []Credential {
	if p == nil || p.path == "" {
		return nil
	}
	data, err := os.ReadFile(p.path)
	if err != nil {
		return nil
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil
	}
	entry, ok := doc[alias]
	if !ok {
		return nil
	}
	switch v := entry.(type) {
	case map[string]any:
		return legacyCredentialsFromSecret(v, p.name, CredentialTypeYAML)
	case []any:
		return legacyCredentialsFromSecret(map[string]any{"credentials": v}, p.name, CredentialTypeYAML)
	default:
		return nil
	}
}

func legacyCredentialsFromSecret(secret map[string]any, name, typ string) []Credential {
	if len(secret) == 0 {
		return nil
	}
	var rawEntries []map[string]any
	if raw, ok := secret["credentials"]; ok {
		switch list := raw.(type) {
		case []any:
			for _, item := range list {
				if m, ok := item.(map[string]any); ok {
					rawEntries = append(rawEntries, m)
				}
			}
		case map[string]any:
			rawEntries = append(rawEntries, list)
		case []map[string]any:
			rawEntries = append(rawEntries, list...)
		}
	}
	if rawEntries == nil {
		rawEntries = []map[string]any{secret}
	}
	var out []Credential
	for _, m := range rawEntries {
		user := firstLegacyString(m, "user", "login")
		if user == "" {
			continue
		}
		key := firstLegacyString(m, "private_key", "key")
		keyPath := firstLegacyString(m, "private_key_path", "key_path")
		password := firstLegacyString(m, "password")
		sudo := firstLegacyString(m, "sudo_password")
		cred := Credential{
			Name:         name,
			Type:         typ,
			User:         user,
			SudoPassword: sudo,
		}
		switch {
		case key != "":
			cred.AuthMethod = AuthMethodPublicKey
			cred.PrivateKey = key
		case keyPath != "":
			cred.AuthMethod = AuthMethodPublicKey
			cred.PrivateKeyPath = keyPath
		case password != "":
			cred.AuthMethod = AuthMethodPassword
			cred.Password = password
		default:
			continue
		}
		out = append(out, cred)
	}
	return out
}

func firstLegacyString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch s := v.(type) {
			case string:
				if s != "" {
					return s
				}
			default:
				val := fmt.Sprint(s)
				if val != "" {
					return val
				}
			}
		}
	}
	return ""
}

func splitVaultPrefix(prefix string) (mount, rest string) {
	p := strings.Trim(strings.TrimSpace(prefix), "/")
	if p == "" {
		return "", ""
	}
	mount, rest, ok := strings.Cut(p, "/")
	if !ok {
		return p, ""
	}
	return mount, rest
}
