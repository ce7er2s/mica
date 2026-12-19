package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTempFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadChainFromFileOrderAndSettings(t *testing.T) {
	var gotPath, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Vault-Token")
		if r.URL.Path != "/v1/custommount/data/team/lab-1" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"user":"vaultuser","password":"vp"}}}`)
	}))
	defer srv.Close()

	dir := t.TempDir()
	staticPath := writeTempFile(t, dir, "creds.yaml", "lab-1:\n  user: staticuser\n  password: sp\n")
	configPath := writeTempFile(t, dir, "auth-config.yaml", `providers:
  - type: static
    file: `+staticPath+`
  - type: vault
    addr: `+srv.URL+`
    token: tok
    prefix: custommount/team
    http_timeout: 2s
  - type: ssh_config
`)

	chain, err := LoadChainFromFile(configPath, ConfigEnv{HomeDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	providers := chain.Providers()
	wantNames := []string{SourceStatic, SourceVault, SourceSSHConfig}
	if len(providers) != len(wantNames) {
		t.Fatalf("expected %d providers, got %#v", len(wantNames), providers)
	}
	for i, name := range wantNames {
		if providers[i].Name() != name {
			t.Fatalf("provider %d = %q, want %q", i, providers[i].Name(), name)
		}
	}

	creds := chain.Candidates(context.Background(), "lab-1")
	if len(creds) != 3 {
		t.Fatalf("expected 3 candidates, got %#v", creds)
	}
	if creds[0].Source != SourceStatic || creds[0].User != "staticuser" {
		t.Fatalf("unexpected static candidate: %#v", creds[0])
	}
	if creds[1].Source != SourceVault || creds[1].User != "vaultuser" || creds[1].Password != "vp" {
		t.Fatalf("unexpected vault candidate: %#v", creds[1])
	}
	if creds[2].Source != SourceSSHConfig || creds[2].AuthMethod != AuthMethodSSHConfig {
		t.Fatalf("unexpected native candidate: %#v", creds[2])
	}
	if gotPath != "/v1/custommount/data/team/lab-1" || gotToken != "tok" {
		t.Fatalf("unexpected vault request path=%q token=%q", gotPath, gotToken)
	}
}

func TestBuildChainEnableDisableProviders(t *testing.T) {
	dir := t.TempDir()
	staticPath := writeTempFile(t, dir, "creds.yaml", "lab-1:\n  user: staticuser\n  password: sp\n")

	cases := []struct {
		name    string
		config  string
		want    []string
		sources []string
	}{
		{
			name:    "native only",
			config:  "providers:\n  - type: ssh_config\n",
			want:    []string{SourceSSHConfig},
			sources: []string{SourceSSHConfig},
		},
		{
			name:    "static only",
			config:  "providers:\n  - type: static\n    file: " + staticPath + "\n",
			want:    []string{SourceStatic},
			sources: []string{SourceStatic},
		},
		{
			name: "native then static",
			config: "providers:\n  - type: ssh_config\n  - type: static\n    file: " +
				staticPath + "\n",
			want:    []string{SourceSSHConfig, SourceStatic},
			sources: []string{SourceSSHConfig, SourceStatic},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTempFile(t, dir, strings.ReplaceAll(tc.name, " ", "-")+".yaml", tc.config)
			chain, err := LoadChainFromFile(path, ConfigEnv{HomeDir: dir})
			if err != nil {
				t.Fatal(err)
			}
			providers := chain.Providers()
			if len(providers) != len(tc.want) {
				t.Fatalf("providers = %#v, want %v", providers, tc.want)
			}
			for i, name := range tc.want {
				if providers[i].Name() != name {
					t.Fatalf("provider %d = %q, want %q", i, providers[i].Name(), name)
				}
			}
			creds := chain.Candidates(context.Background(), "lab-1")
			if len(creds) != len(tc.sources) {
				t.Fatalf("candidates = %#v, want sources %v", creds, tc.sources)
			}
			for i, src := range tc.sources {
				if creds[i].Source != src {
					t.Fatalf("candidate %d source = %q, want %q", i, creds[i].Source, src)
				}
			}
		})
	}
}

func TestBuildChainChangesProviderSettings(t *testing.T) {
	dir := t.TempDir()
	fileA := writeTempFile(t, dir, "a.yaml", "lab-1:\n  user: alice\n  password: a\n")
	fileB := writeTempFile(t, dir, "b.yaml", "lab-1:\n  user: bob\n  password: b\n")

	chainA, err := BuildChain(&Config{Providers: []ProviderConfig{{Type: SourceStatic, File: fileA}}}, ConfigEnv{HomeDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := BuildChain(&Config{Providers: []ProviderConfig{{Type: SourceStatic, File: fileB}}}, ConfigEnv{HomeDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if got := chainA.Candidates(context.Background(), "lab-1"); len(got) != 1 || got[0].User != "alice" {
		t.Fatalf("unexpected chainA creds: %#v", got)
	}
	if got := chainB.Candidates(context.Background(), "lab-1"); len(got) != 1 || got[0].User != "bob" {
		t.Fatalf("unexpected chainB creds: %#v", got)
	}

	var gotPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"user":"vaultuser","password":"vp"}}}`)
	}))
	defer srv.Close()

	vaultChain, err := BuildChain(&Config{Providers: []ProviderConfig{{
		Type: SourceVault, Addr: srv.URL, Token: "tok", Prefix: "secret/team-a",
	}}}, ConfigEnv{HomeDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	vaultChain.Candidates(context.Background(), "lab-1")
	vaultChain2, err := BuildChain(&Config{Providers: []ProviderConfig{{
		Type: SourceVault, Addr: srv.URL, Token: "tok", Prefix: "secret/team-b",
	}}}, ConfigEnv{HomeDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	vaultChain2.Candidates(context.Background(), "lab-1")
	wantPaths := []string{"/v1/secret/data/team-a/lab-1", "/v1/secret/data/team-b/lab-1"}
	if len(gotPaths) != 2 || gotPaths[0] != wantPaths[0] || gotPaths[1] != wantPaths[1] {
		t.Fatalf("vault paths = %#v, want %#v", gotPaths, wantPaths)
	}
}

func TestBuildChainEnvFallback(t *testing.T) {
	var gotPath, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Vault-Token")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"user":"vaultuser","password":"vp"}}}`)
	}))
	defer srv.Close()

	dir := t.TempDir()
	authFile := writeTempFile(t, dir, "auth.yaml", "lab-1:\n  user: staticuser\n  password: sp\n")
	cfg := &Config{Providers: []ProviderConfig{
		{Type: SourceVault, Prefix: "secret/team"},
		{Type: SourceStatic},
	}}
	envMap := map[string]string{
		"VAULT_ADDR":     srv.URL,
		"VAULT_TOKEN":    "envtok",
		"MICA_AUTH_FILE": authFile,
	}
	env := ConfigEnv{
		HomeDir: dir,
		Getenv:  func(key string) string { return envMap[key] },
	}
	chain, err := BuildChain(cfg, env)
	if err != nil {
		t.Fatal(err)
	}
	creds := chain.Candidates(context.Background(), "lab-1")
	if len(creds) != 2 {
		t.Fatalf("expected 2 candidates, got %#v", creds)
	}
	if creds[0].Source != SourceVault || creds[0].User != "vaultuser" {
		t.Fatalf("unexpected vault candidate: %#v", creds[0])
	}
	if creds[1].Source != SourceStatic || creds[1].User != "staticuser" {
		t.Fatalf("unexpected static candidate: %#v", creds[1])
	}
	if gotPath != "/v1/secret/data/team/lab-1" || gotToken != "envtok" {
		t.Fatalf("vault request path=%q token=%q", gotPath, gotToken)
	}
}

func TestBuildChainVaultTokenFile(t *testing.T) {
	var gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-Vault-Token")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"user":"vaultuser","password":"vp"}}}`)
	}))
	defer srv.Close()

	dir := t.TempDir()
	tokenFile := writeTempFile(t, dir, "token", "filetok\n")
	chain, err := BuildChain(&Config{Providers: []ProviderConfig{{
		Type: SourceVault, Addr: srv.URL, TokenFile: tokenFile, Prefix: "secret/ssh",
	}}}, ConfigEnv{HomeDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	creds := chain.Candidates(context.Background(), "lab-1")
	if len(creds) != 1 || creds[0].User != "vaultuser" {
		t.Fatalf("unexpected creds: %#v", creds)
	}
	if gotToken != "filetok" {
		t.Fatalf("token = %q, want filetok", gotToken)
	}
}

func TestBuildChainJSONConfig(t *testing.T) {
	dir := t.TempDir()
	staticPath := writeTempFile(t, dir, "creds.yaml", "lab-1:\n  user: staticuser\n  password: sp\n")
	configPath := writeTempFile(t, dir, "auth-config.json", `{
  "providers": [
    {"type": "static", "file": "`+staticPath+`"},
    {"type": "vault", "addr": "http://127.0.0.1:8200", "token": "tok", "prefix": "secret/ssh", "http_timeout": "2s"},
    {"type": "ssh_config"}
  ]
}`)
	chain, err := LoadChainFromFile(configPath, ConfigEnv{HomeDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	providers := chain.Providers()
	if len(providers) != 3 || providers[0].Name() != SourceStatic || providers[1].Name() != SourceVault || providers[2].Name() != SourceSSHConfig {
		t.Fatalf("unexpected providers: %#v", providers)
	}
	vault, ok := providers[1].(*VaultProvider)
	if !ok {
		t.Fatalf("expected vault provider, got %T", providers[1])
	}
	if vault.client.Timeout != 2*time.Second {
		t.Fatalf("vault timeout = %s, want 2s", vault.client.Timeout)
	}
}

func TestDefaultConfig(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"user":"vaultuser","password":"vp"}}}`)
	}))
	defer srv.Close()

	unconfigured := ConfigEnv{HomeDir: dir, Getenv: func(string) string { return "" }}
	chain, err := BuildChain(DefaultConfig(unconfigured), unconfigured)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range chain.Providers() {
		names = append(names, p.Name())
	}
	if strings.Join(names, ",") != "ssh_config,static" {
		t.Fatalf("unconfigured default providers = %v", names)
	}

	envMap := map[string]string{"VAULT_ADDR": srv.URL, "VAULT_TOKEN": "tok"}
	configured := ConfigEnv{HomeDir: dir, Getenv: func(key string) string { return envMap[key] }}
	chain, err = BuildChain(DefaultConfig(configured), configured)
	if err != nil {
		t.Fatal(err)
	}
	names = nil
	for _, p := range chain.Providers() {
		names = append(names, p.Name())
	}
	if strings.Join(names, ",") != "ssh_config,vault,static" {
		t.Fatalf("configured default providers = %v", names)
	}

	if err := os.WriteFile(filepath.Join(dir, ".vault-token"), []byte("filetok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envMap = map[string]string{"VAULT_ADDR": srv.URL}
	fileToken := ConfigEnv{HomeDir: dir, Getenv: func(key string) string { return envMap[key] }}
	chain, err = BuildChain(DefaultConfig(fileToken), fileToken)
	if err != nil {
		t.Fatal(err)
	}
	names = nil
	for _, p := range chain.Providers() {
		names = append(names, p.Name())
	}
	if strings.Join(names, ",") != "ssh_config,vault,static" {
		t.Fatalf("file-token default providers = %v", names)
	}
}

func TestBuildChainInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	emptyEnv := ConfigEnv{
		HomeDir: dir,
		Getenv:  func(string) string { return "" },
	}
	cases := []struct {
		name    string
		config  string
		wantErr string
	}{
		{
			name:    "unknown provider type",
			config:  "providers:\n  - type: bogus\n",
			wantErr: `unknown provider type "bogus"`,
		},
		{
			name:    "missing type",
			config:  "providers:\n  - addr: http://example.com\n",
			wantErr: "type is required",
		},
		{
			name:    "ssh_config rejects extra field",
			config:  "providers:\n  - type: ssh_config\n    addr: http://example.com\n",
			wantErr: "ssh_config provider does not accept addr",
		},
		{
			name:    "static rejects extra field",
			config:  "providers:\n  - type: static\n    file: /tmp/x\n    prefix: secret/ssh\n",
			wantErr: "static provider does not accept prefix",
		},
		{
			name:    "vault rejects file",
			config:  "providers:\n  - type: vault\n    file: /tmp/x\n",
			wantErr: "vault provider does not accept file",
		},
		{
			name:    "vault missing addr",
			config:  "providers:\n  - type: vault\n    token: tok\n",
			wantErr: "addr is required",
		},
		{
			name:    "vault missing token",
			config:  "providers:\n  - type: vault\n    addr: http://127.0.0.1:8200\n",
			wantErr: "token is required",
		},
		{
			name:    "vault token and token_file",
			config:  "providers:\n  - type: vault\n    addr: http://127.0.0.1:8200\n    token: tok\n    token_file: /tmp/t\n",
			wantErr: "token and token_file are mutually exclusive",
		},
		{
			name:    "vault invalid addr",
			config:  "providers:\n  - type: vault\n    addr: ftp://127.0.0.1:8200\n    token: tok\n",
			wantErr: "must be an http(s) URL",
		},
		{
			name:    "vault empty prefix mount",
			config:  "providers:\n  - type: vault\n    addr: http://127.0.0.1:8200\n    token: tok\n    prefix: ///\n",
			wantErr: "must include a mount",
		},
		{
			name:    "vault negative timeout",
			config:  "providers:\n  - type: vault\n    addr: http://127.0.0.1:8200\n    token: tok\n    http_timeout: -1s\n",
			wantErr: "http_timeout must be positive",
		},
		{
			name:    "invalid duration",
			config:  "providers:\n  - type: vault\n    addr: http://127.0.0.1:8200\n    token: tok\n    http_timeout: nope\n",
			wantErr: `invalid duration "nope"`,
		},
		{
			name:    "unknown field",
			config:  "providers:\n  - type: static\n    file: /tmp/x\n    port: 22\n",
			wantErr: "field port not found",
		},
		{
			name:    "empty providers",
			config:  "providers: []\n",
			wantErr: "providers must not be empty",
		},
		{
			name:    "malformed yaml",
			config:  "providers:\n  - type: [\n",
			wantErr: "parse auth config",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTempFile(t, dir, strings.ReplaceAll(tc.name, " ", "-")+".yaml", tc.config)
			_, err := LoadChainFromFile(path, emptyEnv)
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestLoadConfigFileMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")
	_, err := LoadConfigFile(path)
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist, got %v", err)
	}
}
