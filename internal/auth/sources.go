package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type vaultSource struct {
	name    string
	addr    string
	token   string
	mount   string
	version string
	client  *http.Client
}

type fileSource struct {
	name string
	kind string
	path string
	once sync.Once
	data any
	err  error
}

type resolvedSources struct {
	vault map[string]*vaultSource
	file  map[string]*fileSource
}

func buildSources(cfg map[string]SourceConfig, env ConfigEnv) (resolvedSources, error) {
	out := resolvedSources{
		vault: make(map[string]*vaultSource),
		file:  make(map[string]*fileSource),
	}
	names := make([]string, 0, len(cfg))
	for name := range cfg {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		src := cfg[name]
		switch strings.TrimSpace(src.Type) {
		case CredentialTypeVault:
			addr := strings.TrimRight(strings.TrimSpace(src.Address), "/")
			token := strings.TrimSpace(src.Token)
			if token == "" && strings.TrimSpace(src.TokenFile) != "" {
				tokenFile := strings.TrimSpace(src.TokenFile)
				path := expandHome(tokenFile, env.HomeDir)
				data, err := os.ReadFile(path)
				if err != nil {
					return resolvedSources{}, fmt.Errorf("source %q (vault): read token_file %q: %w", name, tokenFile, err)
				}
				token = strings.TrimSpace(string(data))
				if token == "" {
					return resolvedSources{}, fmt.Errorf("source %q (vault): token_file %q is empty", name, tokenFile)
				}
			}
			mount := strings.Trim(strings.TrimSpace(src.Mount), "/")
			if mount == "" {
				mount = defaultVaultMount
			}
			version := strings.TrimSpace(src.Version)
			if version == "" {
				version = defaultVaultVersion
			}
			timeout := src.HTTPTimeout.Duration
			if timeout == 0 {
				timeout = defaultVaultTimeout
			}
			client := &http.Client{
				Timeout: timeout,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			if env.HTTPClient != nil {
				copied := *env.HTTPClient
				copied.Timeout = timeout
				copied.CheckRedirect = func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				}
				client = &copied
			}
			out.vault[name] = &vaultSource{
				name:    name,
				addr:    addr,
				token:   token,
				mount:   mount,
				version: version,
				client:  client,
			}
		case CredentialTypeJSON, CredentialTypeYAML:
			path := expandHome(strings.TrimSpace(src.Path), env.HomeDir)
			out.file[name] = &fileSource{
				name: name,
				kind: strings.TrimSpace(src.Type),
				path: path,
			}
		}
	}
	return out, nil
}

func (s *vaultSource) fetch(ctx context.Context, path string) (any, bool) {
	if s == nil || s.addr == "" || s.token == "" || s.mount == "" {
		return nil, false
	}
	segs := []string{s.addr, "v1", url.PathEscape(s.mount)}
	if s.version == "v2" {
		segs = append(segs, "data")
	}
	for _, part := range strings.Split(strings.Trim(path, "/"), "/") {
		if part != "" {
			segs = append(segs, url.PathEscape(part))
		}
	}
	u := strings.Join(segs, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("X-Vault-Token", s.token)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	body := io.LimitReader(resp.Body, 8<<20)
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, body)
		return nil, false
	}
	var payload any
	if s.version == "v1" {
		var env struct {
			Data any `json:"data"`
		}
		if err := json.NewDecoder(body).Decode(&env); err != nil {
			return nil, false
		}
		payload = env.Data
	} else {
		var env struct {
			Data struct {
				Data any `json:"data"`
			} `json:"data"`
		}
		if err := json.NewDecoder(body).Decode(&env); err != nil {
			return nil, false
		}
		payload = env.Data.Data
	}
	if payload == nil {
		return nil, false
	}
	return payload, true
}

func (s *fileSource) load() (any, error) {
	s.once.Do(func() {
		data, err := os.ReadFile(s.path)
		if err != nil {
			s.err = err
			return
		}
		switch s.kind {
		case CredentialTypeJSON:
			var doc any
			if err := json.Unmarshal(data, &doc); err != nil {
				s.err = err
				return
			}
			s.data = doc
		case CredentialTypeYAML:
			var doc any
			if err := yaml.Unmarshal(data, &doc); err != nil {
				s.err = err
				return
			}
			s.data = normalizeYAML(doc)
		default:
			s.err = fmt.Errorf("unsupported source type %q", s.kind)
		}
	})
	return s.data, s.err
}

func normalizeYAML(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeYAML(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[fmt.Sprint(k)] = normalizeYAML(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = normalizeYAML(val)
		}
		return out
	case time.Time:
		return x.Format(time.RFC3339)
	default:
		return v
	}
}

type vaultCacheKey struct {
	src  *vaultSource
	path string
}

type vaultCacheEntry struct {
	payload any
	ok      bool
}

type resolveCache struct {
	vault map[vaultCacheKey]vaultCacheEntry
}

func newResolveCache() *resolveCache {
	return &resolveCache{vault: make(map[vaultCacheKey]vaultCacheEntry)}
}

func (c *resolveCache) vaultPayload(ctx context.Context, src *vaultSource, path string) (any, bool) {
	key := vaultCacheKey{src: src, path: path}
	if entry, ok := c.vault[key]; ok {
		return entry.payload, entry.ok
	}
	payload, ok := src.fetch(ctx, path)
	c.vault[key] = vaultCacheEntry{payload: payload, ok: ok}
	return payload, ok
}
