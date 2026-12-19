package auth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type VaultConfig struct {
	Addr       string
	Token      string
	Prefix     string
	HTTPClient *http.Client
}

// VaultProvider resolves login/password candidates from Vault KV v2 at
// <Prefix>/<alias>. All connection settings are injected by the composition
// root rather than read from the environment here.
type VaultProvider struct {
	addr   string
	token  string
	prefix string
	client *http.Client
}

func NewVaultProvider(cfg VaultConfig) *VaultProvider {
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &VaultProvider{
		addr:   strings.TrimRight(cfg.Addr, "/"),
		token:  cfg.Token,
		prefix: cfg.Prefix,
		client: client,
	}
}

func (*VaultProvider) Name() string { return SourceVault }

func (p *VaultProvider) Candidates(ctx context.Context, alias string) []Credential {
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
	return credentialsFromSecret(env.Data.Data, SourceVault)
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
