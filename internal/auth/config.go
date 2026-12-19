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
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	defaultVaultPrefix  = "secret/ssh"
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

// ProviderConfig is one entry in the ordered auth provider list.
type ProviderConfig struct {
	Type        string   `yaml:"type" json:"type"`
	Addr        string   `yaml:"addr,omitempty" json:"addr,omitempty"`
	Token       string   `yaml:"token,omitempty" json:"token,omitempty"`
	TokenFile   string   `yaml:"token_file,omitempty" json:"token_file,omitempty"`
	Prefix      string   `yaml:"prefix,omitempty" json:"prefix,omitempty"`
	HTTPTimeout Duration `yaml:"http_timeout,omitempty" json:"http_timeout,omitempty"`
	File        string   `yaml:"file,omitempty" json:"file,omitempty"`
}

type Config struct {
	Providers []ProviderConfig `yaml:"providers" json:"providers"`
}

// ConfigEnv supplies the environment and home-directory fallbacks used to
// resolve sparse provider settings. The composition root populates it; tests
// can pass fake values.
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
	if len(cfg.Providers) == 0 {
		return nil, fmt.Errorf("auth config: providers must not be empty")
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

func LoadChainFromFile(path string, env ConfigEnv) (*Chain, error) {
	cfg, err := LoadConfigFile(path)
	if err != nil {
		return nil, err
	}
	return BuildChain(cfg, env)
}

// DefaultConfig returns the no-config chain: faithful ssh_config, then Vault
// when VAULT_ADDR and a token are available, then the static file fallback.
func DefaultConfig(env ConfigEnv) *Config {
	providers := []ProviderConfig{{Type: SourceSSHConfig}}
	if vaultEnvConfigured(env) {
		providers = append(providers, ProviderConfig{Type: SourceVault})
	}
	if strings.TrimSpace(env.lookup("MICA_AUTH_FILE")) != "" || DefaultStaticPath(env.HomeDir) != "" {
		providers = append(providers, ProviderConfig{Type: SourceStatic})
	}
	return &Config{Providers: providers}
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

func BuildChain(cfg *Config, env ConfigEnv) (*Chain, error) {
	if cfg == nil {
		return nil, fmt.Errorf("auth config is nil")
	}
	if len(cfg.Providers) == 0 {
		return nil, fmt.Errorf("auth config: providers must not be empty")
	}
	providers := make([]Provider, 0, len(cfg.Providers))
	for i, pc := range cfg.Providers {
		p, err := buildProvider(pc, env)
		if err != nil {
			label := strings.TrimSpace(pc.Type)
			if label == "" {
				label = "<missing>"
			}
			return nil, fmt.Errorf("auth config: provider %d (%s): %w", i, label, err)
		}
		providers = append(providers, p)
	}
	return NewChain(providers...), nil
}

func buildProvider(pc ProviderConfig, env ConfigEnv) (Provider, error) {
	typ := strings.TrimSpace(pc.Type)
	switch typ {
	case "":
		return nil, fmt.Errorf("type is required (supported: %s, %s, %s)", SourceSSHConfig, SourceVault, SourceStatic)
	case SourceSSHConfig:
		var bad []string
		if pc.Addr != "" {
			bad = append(bad, "addr")
		}
		if pc.Token != "" {
			bad = append(bad, "token")
		}
		if pc.TokenFile != "" {
			bad = append(bad, "token_file")
		}
		if pc.Prefix != "" {
			bad = append(bad, "prefix")
		}
		if pc.HTTPTimeout.Duration != 0 {
			bad = append(bad, "http_timeout")
		}
		if pc.File != "" {
			bad = append(bad, "file")
		}
		if err := rejectFields(typ, bad); err != nil {
			return nil, err
		}
		return NewSSHConfigProvider(), nil
	case SourceVault:
		if pc.File != "" {
			return nil, rejectFields(typ, []string{"file"})
		}
		cfg, err := resolveVaultConfig(pc, env)
		if err != nil {
			return nil, err
		}
		return NewVaultProvider(cfg), nil
	case SourceStatic:
		var bad []string
		if pc.Addr != "" {
			bad = append(bad, "addr")
		}
		if pc.Token != "" {
			bad = append(bad, "token")
		}
		if pc.TokenFile != "" {
			bad = append(bad, "token_file")
		}
		if pc.Prefix != "" {
			bad = append(bad, "prefix")
		}
		if pc.HTTPTimeout.Duration != 0 {
			bad = append(bad, "http_timeout")
		}
		if err := rejectFields(typ, bad); err != nil {
			return nil, err
		}
		file := strings.TrimSpace(pc.File)
		if file == "" {
			file = strings.TrimSpace(env.lookup("MICA_AUTH_FILE"))
		}
		if file == "" {
			file = DefaultStaticPath(env.HomeDir)
		}
		if file == "" {
			return nil, fmt.Errorf("file is required (set file in config or MICA_AUTH_FILE)")
		}
		return NewStaticProvider(expandHome(file, env.HomeDir)), nil
	default:
		return nil, fmt.Errorf("unknown provider type %q (supported: %s, %s, %s)", pc.Type, SourceSSHConfig, SourceVault, SourceStatic)
	}
}

func rejectFields(typ string, fields []string) error {
	if len(fields) == 0 {
		return nil
	}
	return fmt.Errorf("%s provider does not accept %s", typ, strings.Join(fields, ", "))
}

func resolveVaultConfig(pc ProviderConfig, env ConfigEnv) (VaultConfig, error) {
	addr := strings.TrimSpace(pc.Addr)
	if addr == "" {
		addr = strings.TrimSpace(env.lookup("VAULT_ADDR"))
	}
	if addr == "" {
		return VaultConfig{}, fmt.Errorf("addr is required (set addr in config or VAULT_ADDR)")
	}
	addr = strings.TrimRight(addr, "/")
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return VaultConfig{}, fmt.Errorf("addr %q must be an http(s) URL", addr)
	}

	token := strings.TrimSpace(pc.Token)
	tokenFile := strings.TrimSpace(pc.TokenFile)
	if token != "" && tokenFile != "" {
		return VaultConfig{}, fmt.Errorf("token and token_file are mutually exclusive")
	}
	if token == "" && tokenFile != "" {
		path := expandHome(tokenFile, env.HomeDir)
		data, err := os.ReadFile(path)
		if err != nil {
			return VaultConfig{}, fmt.Errorf("read token_file %q: %w", tokenFile, err)
		}
		token = strings.TrimSpace(string(data))
		if token == "" {
			return VaultConfig{}, fmt.Errorf("token_file %q is empty", tokenFile)
		}
	}
	if token == "" {
		token = strings.TrimSpace(env.lookup("VAULT_TOKEN"))
	}
	if token == "" {
		if path := env.homePath(".vault-token"); path != "" {
			if data, err := os.ReadFile(path); err == nil {
				token = strings.TrimSpace(string(data))
			}
		}
	}
	if token == "" {
		return VaultConfig{}, fmt.Errorf("token is required (set token, token_file, VAULT_TOKEN, or ~/.vault-token)")
	}

	prefix := strings.TrimSpace(pc.Prefix)
	if prefix == "" {
		prefix = strings.TrimSpace(env.lookup("VAULT_SSH_PREFIX"))
	}
	if prefix == "" {
		prefix = defaultVaultPrefix
	}
	if mount, _ := splitVaultPrefix(prefix); mount == "" {
		return VaultConfig{}, fmt.Errorf("prefix %q must include a mount, e.g. %q", prefix, defaultVaultPrefix)
	}

	timeout := pc.HTTPTimeout.Duration
	if timeout < 0 {
		return VaultConfig{}, fmt.Errorf("http_timeout must be positive, got %s", timeout)
	}
	if timeout == 0 {
		timeout = defaultVaultTimeout
	}
	client := &http.Client{Timeout: timeout}
	if env.HTTPClient != nil {
		copied := *env.HTTPClient
		copied.Timeout = timeout
		client = &copied
	}
	return VaultConfig{
		Addr:       addr,
		Token:      token,
		Prefix:     prefix,
		HTTPClient: client,
	}, nil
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
