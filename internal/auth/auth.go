package auth

import (
	"context"
	"encoding/json"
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

type Credential struct {
	Source         string
	User           string
	AuthMethod     string
	PrivateKey     string
	PrivateKeyPath string
	Password       string
	SudoPassword   string
}

type Chain struct {
	StaticPath  string
	VaultAddr   string
	VaultToken  string
	VaultPrefix string
	HTTPClient  *http.Client
}

func NewChainFromEnv() *Chain {
	staticPath := os.Getenv("MICA_AUTH_FILE")
	if staticPath == "" {
		home, err := os.UserHomeDir()
		if err == nil && home != "" {
			staticPath = filepath.Join(home, ".remote_mcp", "auth.yaml")
		}
	}
	token := os.Getenv("VAULT_TOKEN")
	if token == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if data, err := os.ReadFile(filepath.Join(home, ".vault-token")); err == nil {
				token = strings.TrimSpace(string(data))
			}
		}
	}
	prefix := os.Getenv("VAULT_SSH_PREFIX")
	if prefix == "" {
		prefix = "secret/ssh"
	}
	return &Chain{
		StaticPath:  staticPath,
		VaultAddr:   strings.TrimRight(os.Getenv("VAULT_ADDR"), "/"),
		VaultToken:  token,
		VaultPrefix: prefix,
		HTTPClient:  &http.Client{Timeout: 5 * time.Second},
	}
}

// Candidates returns Vault candidates followed by static file candidates.
// The ssh_config candidate is handled by the session manager.
func (c *Chain) Candidates(ctx context.Context, alias string) []Credential {
	var out []Credential
	out = append(out, c.vaultCandidates(ctx, alias)...)
	out = append(out, c.staticCandidates(alias)...)
	return out
}

func (c *Chain) client() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 5 * time.Second}
}

func (c *Chain) vaultCandidates(ctx context.Context, alias string) []Credential {
	if c == nil || c.VaultAddr == "" || c.VaultToken == "" {
		return nil
	}
	mount, rest := splitVaultPrefix(c.VaultPrefix)
	if mount == "" {
		return nil
	}
	segs := []string{strings.TrimRight(c.VaultAddr, "/"), "v1", url.PathEscape(mount), "data"}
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
	req.Header.Set("X-Vault-Token", c.VaultToken)
	resp, err := c.client().Do(req)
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
	return credentialsFromSecret(env.Data.Data, "vault")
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

func (c *Chain) staticCandidates(alias string) []Credential {
	if c == nil || c.StaticPath == "" {
		return nil
	}
	data, err := os.ReadFile(c.StaticPath)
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
		return credentialsFromSecret(v, "static")
	case []any:
		return credentialsFromSecret(map[string]any{"credentials": v}, "static")
	default:
		return nil
	}
}

func credentialsFromSecret(secret map[string]any, source string) []Credential {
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
		user := firstString(m, "user", "login")
		if user == "" {
			continue
		}
		key := firstString(m, "private_key", "key")
		keyPath := firstString(m, "private_key_path", "key_path")
		password := firstString(m, "password")
		sudo := firstString(m, "sudo_password")
		cred := Credential{
			Source:       source,
			User:         user,
			SudoPassword: sudo,
		}
		switch {
		case key != "":
			cred.AuthMethod = "publickey"
			cred.PrivateKey = key
		case keyPath != "":
			cred.AuthMethod = "publickey"
			cred.PrivateKeyPath = keyPath
		case password != "":
			cred.AuthMethod = "password"
			cred.Password = password
		default:
			continue
		}
		out = append(out, cred)
	}
	return out
}

func firstString(m map[string]any, keys ...string) string {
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
