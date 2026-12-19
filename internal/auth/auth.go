package auth

import (
	"context"
	"fmt"
)

const (
	SourceSSHConfig = "ssh_config"
	SourceVault     = "vault"
	SourceStatic    = "static"
)

const (
	AuthMethodSSHConfig = "ssh_config"
	AuthMethodPublicKey = "publickey"
	AuthMethodPassword  = "password"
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

// Provider resolves authentication candidates for a target alias. Providers
// are composed in an explicitly injected order; they are not responsible for
// discovering configuration from the environment.
type Provider interface {
	Name() string
	Candidates(ctx context.Context, alias string) []Credential
}

type Chain struct {
	providers []Provider
}

func NewChain(providers ...Provider) *Chain {
	filtered := make([]Provider, 0, len(providers))
	for _, p := range providers {
		if p != nil {
			filtered = append(filtered, p)
		}
	}
	return &Chain{providers: filtered}
}

func (c *Chain) Providers() []Provider {
	if c == nil {
		return nil
	}
	out := make([]Provider, len(c.providers))
	copy(out, c.providers)
	return out
}

// Candidates returns all candidates from the injected providers in provider
// order. Missing credential sources are filled from the provider name.
func (c *Chain) Candidates(ctx context.Context, alias string) []Credential {
	if c == nil {
		return nil
	}
	var out []Credential
	for _, p := range c.providers {
		for _, candidate := range p.Candidates(ctx, alias) {
			if candidate.Source == "" {
				candidate.Source = p.Name()
			}
			out = append(out, candidate)
		}
	}
	return out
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
