package auth

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	configVersion       = 1
	defaultVaultMount   = "secret"
	defaultVaultVersion = "v2"
	defaultVaultTimeout = 5 * time.Second
	authConfigFileName  = "auth-config.yaml"
	staticAuthFileName  = "auth.yaml"
)

// Duration decodes a Go duration string such as "5s" from YAML or JSON.
type Duration struct {
	time.Duration
}

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("duration must be a scalar string like \"5s\"")
	}
	if node.Tag == "!!null" {
		d.Duration = 0
		return nil
	}
	var raw string
	if err := node.Decode(&raw); err != nil {
		return fmt.Errorf("duration must be a string like \"5s\"")
	}
	if raw == "" {
		d.Duration = 0
		return nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	d.Duration = parsed
	return nil
}

type SourceConfig struct {
	Type        string   `yaml:"type" json:"type"`
	Address     string   `yaml:"address,omitempty" json:"address,omitempty"`
	Token       string   `yaml:"token,omitempty" json:"token,omitempty"`
	TokenFile   string   `yaml:"token_file,omitempty" json:"token_file,omitempty"`
	Mount       string   `yaml:"mount,omitempty" json:"mount,omitempty"`
	Version     string   `yaml:"version,omitempty" json:"version,omitempty"`
	HTTPTimeout Duration `yaml:"http_timeout,omitempty" json:"http_timeout,omitempty"`
	Path        string   `yaml:"path,omitempty" json:"path,omitempty"`
}

type CredentialConfig struct {
	Name             string        `yaml:"name" json:"name"`
	Type             string        `yaml:"type" json:"type"`
	Source           string        `yaml:"source,omitempty" json:"source,omitempty"`
	Path             string        `yaml:"path,omitempty" json:"path,omitempty"`
	Username         SelectorField `yaml:"username,omitempty" json:"username,omitempty"`
	Password         SelectorField `yaml:"password,omitempty" json:"password,omitempty"`
	PrivateKey       SelectorField `yaml:"private_key,omitempty" json:"private_key,omitempty"`
	SudoPassword     SelectorField `yaml:"sudo_password,omitempty" json:"sudo_password,omitempty"`
	SudoPasswordPath string        `yaml:"sudo_password_path,omitempty" json:"sudo_password_path,omitempty"`
	PrivateKeyPath   string        `yaml:"private_key_path,omitempty" json:"private_key_path,omitempty"`
}

type Config struct {
	Version     int                     `yaml:"version" json:"version"`
	Sources     map[string]SourceConfig `yaml:"sources,omitempty" json:"sources,omitempty"`
	Credentials []CredentialConfig      `yaml:"credentials" json:"credentials"`
	Default     []string                `yaml:"default,omitempty" json:"default,omitempty"`
}

// ConfigEnv supplies home-directory expansion, HTTP client injection and the
// legacy environment fallbacks used only when no runtime config file exists.
type ConfigEnv struct {
	HomeDir    string
	Getenv     func(string) string
	HTTPClient *http.Client
}

func (e ConfigEnv) lookup(key string) string {
	if e.Getenv == nil {
		return ""
	}
	return e.Getenv(key)
}

func (e ConfigEnv) homePath(parts ...string) string {
	if e.HomeDir == "" {
		return ""
	}
	all := append([]string{e.HomeDir}, parts...)
	return filepath.Join(all...)
}

func DefaultConfigPath(home string) string {
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".remote_mcp", authConfigFileName)
}

func DefaultStaticPath(home string) string {
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".remote_mcp", staticAuthFileName)
}

func ParseConfig(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("auth config is empty")
		}
		return nil, fmt.Errorf("parse auth config: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, fmt.Errorf("auth config must contain a single document")
		}
		return nil, fmt.Errorf("parse auth config: %w", err)
	}
	if err := validateConfig(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func LoadConfigFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read auth config %q: %w", path, err)
	}
	cfg, err := ParseConfig(data)
	if err != nil {
		return nil, fmt.Errorf("auth config %q: %w", path, err)
	}
	return cfg, nil
}

func LoadRegistryFromFile(path string, env ConfigEnv) (*Registry, error) {
	cfg, err := LoadConfigFile(path)
	if err != nil {
		return nil, err
	}
	registry, err := BuildRegistry(cfg, env)
	if err != nil {
		return nil, fmt.Errorf("auth config %q: %w", path, err)
	}
	return registry, nil
}

func validateConfig(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("auth config is nil")
	}
	if cfg.Version != configVersion {
		return fmt.Errorf("version must be %d, got %d", configVersion, cfg.Version)
	}
	if len(cfg.Credentials) == 0 {
		return fmt.Errorf("credentials must not be empty")
	}
	sourceNames := make([]string, 0, len(cfg.Sources))
	for name := range cfg.Sources {
		sourceNames = append(sourceNames, name)
	}
	sort.Strings(sourceNames)
	for _, name := range sourceNames {
		if err := validateName("source", name); err != nil {
			return err
		}
		if err := validateSource(name, cfg.Sources[name]); err != nil {
			return err
		}
	}

	seen := make(map[string]struct{}, len(cfg.Credentials))
	for _, cred := range cfg.Credentials {
		if err := validateName("credential", cred.Name); err != nil {
			return err
		}
		if _, dup := seen[cred.Name]; dup {
			return fmt.Errorf("duplicate credential name %q", cred.Name)
		}
		seen[cred.Name] = struct{}{}
		if err := validateCredential(cred, cfg.Sources); err != nil {
			return err
		}
	}

	for _, name := range cfg.Default {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("default contains an empty credential name")
		}
		if _, ok := seen[name]; !ok {
			return fmt.Errorf("default references unknown credential %q", name)
		}
	}
	return nil
}

func validateName(kind, name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("%s name is required", kind)
	}
	if strings.ContainsAny(name, " \t\r\n,=") {
		return fmt.Errorf("%s name %q must not contain whitespace, commas or '='", kind, name)
	}
	return nil
}

func validateSource(name string, src SourceConfig) error {
	typ := strings.TrimSpace(src.Type)
	switch typ {
	case "":
		return fmt.Errorf("source %q: type is required (supported: vault, json, yaml)", name)
	case CredentialTypeVault:
		if src.Path != "" {
			return fmt.Errorf("source %q (vault): does not accept path", name)
		}
		addr := strings.TrimSpace(src.Address)
		if addr == "" {
			return fmt.Errorf("source %q (vault): address is required", name)
		}
		u, err := url.Parse(strings.TrimRight(addr, "/"))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("source %q (vault): address %q must be an http(s) URL", name, addr)
		}
		token := strings.TrimSpace(src.Token)
		tokenFile := strings.TrimSpace(src.TokenFile)
		if token != "" && tokenFile != "" {
			return fmt.Errorf("source %q (vault): token and token_file are mutually exclusive", name)
		}
		if token == "" && tokenFile == "" {
			return fmt.Errorf("source %q (vault): token or token_file is required", name)
		}
		mount := strings.Trim(strings.TrimSpace(src.Mount), "/")
		if strings.TrimSpace(src.Mount) != "" && mount == "" {
			return fmt.Errorf("source %q (vault): mount must not be empty", name)
		}
		if mount != "" && strings.Contains(mount, "/") {
			return fmt.Errorf("source %q (vault): mount %q must be a single path segment", name, src.Mount)
		}
		if src.Version != "" && src.Version != "v1" && src.Version != "v2" {
			return fmt.Errorf("source %q (vault): version must be v1 or v2, got %q", name, src.Version)
		}
		if src.HTTPTimeout.Duration < 0 {
			return fmt.Errorf("source %q (vault): http_timeout must be positive, got %s", name, src.HTTPTimeout.Duration)
		}
		return nil
	case CredentialTypeJSON, CredentialTypeYAML:
		bad := []string{}
		if src.Address != "" {
			bad = append(bad, "address")
		}
		if src.Token != "" {
			bad = append(bad, "token")
		}
		if src.TokenFile != "" {
			bad = append(bad, "token_file")
		}
		if src.Mount != "" {
			bad = append(bad, "mount")
		}
		if src.Version != "" {
			bad = append(bad, "version")
		}
		if src.HTTPTimeout.Duration != 0 {
			bad = append(bad, "http_timeout")
		}
		if len(bad) > 0 {
			return fmt.Errorf("source %q (%s): does not accept %s", name, typ, strings.Join(bad, ", "))
		}
		if strings.TrimSpace(src.Path) == "" {
			return fmt.Errorf("source %q (%s): path is required", name, typ)
		}
		return nil
	default:
		return fmt.Errorf("source %q: unknown source type %q (supported: vault, json, yaml)", name, src.Type)
	}
}

func validateCredential(cred CredentialConfig, sources map[string]SourceConfig) error {
	label := fmt.Sprintf("credential %q", cred.Name)
	typ := strings.TrimSpace(cred.Type)
	if typ == "" {
		return fmt.Errorf("%s: type is required (supported: ssh_config, vault, json, yaml, file, plaintext, privkey)", label)
	}
	allowed := credentialAllowedFields(typ)
	if allowed == nil {
		return fmt.Errorf("%s: unknown credential type %q (supported: ssh_config, vault, json, yaml, file, plaintext, privkey)", label, cred.Type)
	}
	setFields := credentialSetFields(cred)
	for _, field := range setFields {
		if _, ok := allowed[field]; !ok {
			return fmt.Errorf("%s (%s): does not accept %s", label, typ, field)
		}
	}

	switch typ {
	case CredentialTypeSSHConfig:
		return nil
	case CredentialTypeVault:
		src, err := requireSource(label, cred.Source, sources, CredentialTypeVault)
		if err != nil {
			return err
		}
		_ = src
		if strings.TrimSpace(cred.Path) == "" {
			return fmt.Errorf("%s (vault): path is required", label)
		}
		for _, field := range []struct {
			name string
			val  SelectorField
		}{
			{"username", cred.Username},
			{"password", cred.Password},
			{"private_key", cred.PrivateKey},
			{"sudo_password", cred.SudoPassword},
		} {
			if err := validateSelectorField(label, typ, field.name, field.val, true, false, false); err != nil {
				return err
			}
		}
		return validateRequiredSelectors(label, typ, cred)
	case CredentialTypeJSON, CredentialTypeYAML:
		if _, err := requireSource(label, cred.Source, sources, typ); err != nil {
			return err
		}
		for _, field := range []struct {
			name string
			val  SelectorField
		}{
			{"username", cred.Username},
			{"password", cred.Password},
			{"private_key", cred.PrivateKey},
			{"sudo_password", cred.SudoPassword},
		} {
			if err := validateSelectorField(label, typ, field.name, field.val, false, true, false); err != nil {
				return err
			}
			if field.val.Source != "" {
				if err := validateFileFieldSource(label, typ, field.name, field.val.Source, sources); err != nil {
					return err
				}
			}
		}
		return validateRequiredSelectors(label, typ, cred)
	case CredentialTypeFile:
		if err := validateLiteral(label, typ, "username", cred.Username, true); err != nil {
			return err
		}
		if strings.TrimSpace(cred.Path) == "" {
			return fmt.Errorf("%s (file): path is required", label)
		}
		if cred.SudoPassword.isSet() {
			if err := validateLiteral(label, typ, "sudo_password", cred.SudoPassword, false); err != nil {
				return err
			}
		}
		return nil
	case CredentialTypePlaintext:
		if err := validateLiteral(label, typ, "username", cred.Username, true); err != nil {
			return err
		}
		if err := validateLiteral(label, typ, "password", cred.Password, true); err != nil {
			return err
		}
		if cred.SudoPassword.isSet() {
			if err := validateLiteral(label, typ, "sudo_password", cred.SudoPassword, false); err != nil {
				return err
			}
		}
		return nil
	case CredentialTypePrivKey:
		if err := validateLiteral(label, typ, "username", cred.Username, true); err != nil {
			return err
		}
		keyPath := strings.TrimSpace(cred.PrivateKeyPath)
		if cred.PrivateKey.isSet() {
			if err := validateLiteral(label, typ, "private_key", cred.PrivateKey, false); err != nil {
				return err
			}
			if keyPath != "" {
				return fmt.Errorf("%s (privkey): private_key and private_key_path are mutually exclusive", label)
			}
			if cred.PrivateKey.Expression == "" {
				return fmt.Errorf("%s (privkey): private_key must not be empty", label)
			}
		} else if keyPath == "" {
			return fmt.Errorf("%s (privkey): private_key or private_key_path is required", label)
		}
		if cred.SudoPassword.isSet() {
			if err := validateLiteral(label, typ, "sudo_password", cred.SudoPassword, false); err != nil {
				return err
			}
		}
		return nil
	}
	return nil
}

func credentialAllowedFields(typ string) map[string]struct{} {
	var fields []string
	switch typ {
	case CredentialTypeSSHConfig:
		fields = nil
	case CredentialTypeVault:
		fields = []string{"source", "path", "username", "password", "private_key", "sudo_password"}
	case CredentialTypeJSON, CredentialTypeYAML:
		fields = []string{"source", "username", "password", "private_key", "sudo_password"}
	case CredentialTypeFile:
		fields = []string{"username", "path", "sudo_password_path"}
	case CredentialTypePlaintext:
		fields = []string{"username", "password", "sudo_password"}
	case CredentialTypePrivKey:
		fields = []string{"username", "private_key", "private_key_path", "sudo_password"}
	default:
		return nil
	}
	set := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		set[f] = struct{}{}
	}
	return set
}

func credentialSetFields(cred CredentialConfig) []string {
	var fields []string
	if cred.Source != "" {
		fields = append(fields, "source")
	}
	if cred.Path != "" {
		fields = append(fields, "path")
	}
	if cred.Username.isSet() {
		fields = append(fields, "username")
	}
	if cred.Password.isSet() {
		fields = append(fields, "password")
	}
	if cred.PrivateKey.isSet() {
		fields = append(fields, "private_key")
	}
	if cred.SudoPassword.isSet() {
		fields = append(fields, "sudo_password")
	}
	if cred.SudoPasswordPath != "" {
		fields = append(fields, "sudo_password_path")
	}
	if cred.PrivateKeyPath != "" {
		fields = append(fields, "private_key_path")
	}
	return fields
}

func requireSource(label, sourceName string, sources map[string]SourceConfig, wantType string) (SourceConfig, error) {
	name := strings.TrimSpace(sourceName)
	if name == "" {
		return SourceConfig{}, fmt.Errorf("%s: source is required", label)
	}
	src, ok := sources[name]
	if !ok {
		return SourceConfig{}, fmt.Errorf("%s: source %q is not defined", label, name)
	}
	got := strings.TrimSpace(src.Type)
	if got != wantType {
		return SourceConfig{}, fmt.Errorf("%s (%s): source %q has type %q, want %q", label, wantType, name, got, wantType)
	}
	return src, nil
}

func validateSelectorField(label, typ, field string, f SelectorField, allowPath, allowSource, literal bool) error {
	if !f.isSet() {
		return nil
	}
	if f.Path != "" && !allowPath {
		return fmt.Errorf("%s (%s): %s selector does not accept path", label, typ, field)
	}
	if f.Source != "" && !allowSource {
		return fmt.Errorf("%s (%s): %s selector does not accept source", label, typ, field)
	}
	if literal {
		if f.isObject || f.Path != "" || f.Source != "" {
			return fmt.Errorf("%s (%s): %s must be a literal string", label, typ, field)
		}
		return nil
	}
	if strings.TrimSpace(f.Expression) == "" {
		return fmt.Errorf("%s (%s): %s selector must not be empty", label, typ, field)
	}
	if _, err := compileSelector(f.Expression); err != nil {
		return fmt.Errorf("%s (%s): %s %w", label, typ, field, err)
	}
	return nil
}

func validateLiteral(label, typ, field string, f SelectorField, required bool) error {
	if !f.isSet() {
		if required {
			return fmt.Errorf("%s (%s): %s is required", label, typ, field)
		}
		return nil
	}
	if f.isObject || f.Path != "" || f.Source != "" {
		return fmt.Errorf("%s (%s): %s must be a literal string", label, typ, field)
	}
	if required && f.Expression == "" {
		return fmt.Errorf("%s (%s): %s is required", label, typ, field)
	}
	return nil
}

func validateRequiredSelectors(label, typ string, cred CredentialConfig) error {
	if !cred.Username.isSet() || strings.TrimSpace(cred.Username.Expression) == "" {
		return fmt.Errorf("%s (%s): username selector is required", label, typ)
	}
	if !cred.Password.isSet() && !cred.PrivateKey.isSet() {
		return fmt.Errorf("%s (%s): password or private_key selector is required", label, typ)
	}
	return nil
}

func validateFileFieldSource(label, typ, field, sourceName string, sources map[string]SourceConfig) error {
	src, ok := sources[sourceName]
	if !ok {
		return fmt.Errorf("%s (%s): %s selector references unknown source %q", label, typ, field, sourceName)
	}
	st := strings.TrimSpace(src.Type)
	if st != CredentialTypeJSON && st != CredentialTypeYAML {
		return fmt.Errorf("%s (%s): %s selector source %q has type %q, want json or yaml", label, typ, field, sourceName, st)
	}
	return nil
}

func expandHome(path, home string) string {
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") && home != "" {
		return filepath.Join(home, path[2:])
	}
	return path
}
