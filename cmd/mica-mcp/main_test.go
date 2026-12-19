package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ce7er2s/mica/internal/auth"
)

func TestBuildAuthChainFromEnv(t *testing.T) {
	var gotPath, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Vault-Token")
		if r.URL.Path != "/v1/secret/data/ssh/lab-1" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"user":"vaultuser","password":"vp"}}}`)
	}))
	defer srv.Close()

	home := t.TempDir()
	authFile := filepath.Join(home, "auth.yaml")
	if err := os.WriteFile(authFile, []byte("lab-1:\n  user: staticuser\n  password: sp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("VAULT_ADDR", srv.URL)
	t.Setenv("VAULT_TOKEN", "tok")
	t.Setenv("VAULT_SSH_PREFIX", "")
	t.Setenv("MICA_AUTH_FILE", authFile)
	t.Setenv("MICA_AUTH_CONFIG", "")

	chain, err := buildAuthChain("")
	if err != nil {
		t.Fatal(err)
	}
	providers := chain.Providers()
	if len(providers) != 3 {
		t.Fatalf("expected 3 providers, got %#v", providers)
	}
	wantNames := []string{auth.SourceSSHConfig, auth.SourceVault, auth.SourceStatic}
	for i, name := range wantNames {
		if providers[i].Name() != name {
			t.Fatalf("provider %d = %q, want %q", i, providers[i].Name(), name)
		}
	}

	creds := chain.Candidates(context.Background(), "lab-1")
	if len(creds) != 3 {
		t.Fatalf("expected 3 candidates, got %#v", creds)
	}
	if creds[0].Source != auth.SourceSSHConfig || creds[0].AuthMethod != auth.AuthMethodSSHConfig {
		t.Fatalf("unexpected native candidate: %#v", creds[0])
	}
	if creds[1].Source != auth.SourceVault || creds[1].User != "vaultuser" || creds[1].Password != "vp" {
		t.Fatalf("unexpected vault candidate: %#v", creds[1])
	}
	if creds[2].Source != auth.SourceStatic || creds[2].User != "staticuser" || creds[2].Password != "sp" {
		t.Fatalf("unexpected static candidate: %#v", creds[2])
	}
	if gotPath != "/v1/secret/data/ssh/lab-1" || gotToken != "tok" {
		t.Fatalf("unexpected vault request path=%q token=%q", gotPath, gotToken)
	}
}

func TestBuildAuthChainReadsVaultTokenFile(t *testing.T) {
	var gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-Vault-Token")
		if gotToken != "filetoken" {
			http.Error(w, "bad token", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"user":"vaultuser","password":"vp"}}}`)
	}))
	defer srv.Close()

	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".vault-token"), []byte("filetoken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("VAULT_ADDR", srv.URL)
	t.Setenv("VAULT_TOKEN", "")
	t.Setenv("VAULT_SSH_PREFIX", "secret/ssh")
	t.Setenv("MICA_AUTH_FILE", filepath.Join(home, "missing.yaml"))
	t.Setenv("MICA_AUTH_CONFIG", "")

	chain, err := buildAuthChain("")
	if err != nil {
		t.Fatal(err)
	}
	creds := chain.Candidates(context.Background(), "lab-1")
	if len(creds) != 2 {
		t.Fatalf("expected native and vault candidates, got %#v", creds)
	}
	if creds[1].Source != auth.SourceVault || creds[1].User != "vaultuser" {
		t.Fatalf("unexpected vault candidate: %#v", creds[1])
	}
	if gotToken != "filetoken" {
		t.Fatalf("unexpected vault token: %q", gotToken)
	}
}

func writeMainTestFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func providerNames(chain *auth.Chain) []string {
	var names []string
	for _, p := range chain.Providers() {
		names = append(names, p.Name())
	}
	return names
}

func TestBuildAuthChainRuntimeConfigSelection(t *testing.T) {
	home := t.TempDir()
	creds := writeMainTestFile(t, filepath.Join(home, "creds.yaml"), "lab-1:\n  user: staticuser\n  password: sp\n")
	writeMainTestFile(t, filepath.Join(home, ".remote_mcp", "auth-config.yaml"), `providers:
  - type: static
    file: `+creds+`
`)
	envConfig := writeMainTestFile(t, filepath.Join(home, "env-config.yaml"), `providers:
  - type: ssh_config
  - type: static
    file: `+creds+`
`)
	flagConfig := writeMainTestFile(t, filepath.Join(home, "flag-config.yaml"), `providers:
  - type: ssh_config
`)

	t.Setenv("HOME", home)
	t.Setenv("MICA_AUTH_CONFIG", "")
	t.Setenv("MICA_AUTH_FILE", "")
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("VAULT_TOKEN", "")

	chain, err := buildAuthChain("")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(providerNames(chain), ","); got != auth.SourceStatic {
		t.Fatalf("default path providers = %q", got)
	}

	t.Setenv("MICA_AUTH_CONFIG", envConfig)
	chain, err = buildAuthChain("")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(providerNames(chain), ","); got != auth.SourceSSHConfig+","+auth.SourceStatic {
		t.Fatalf("env path providers = %q", got)
	}

	chain, err = buildAuthChain(flagConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(providerNames(chain), ","); got != auth.SourceSSHConfig {
		t.Fatalf("flag path providers = %q", got)
	}
}

func TestBuildAuthChainRuntimeConfigChangesProviders(t *testing.T) {
	var gotPath, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Vault-Token")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"user":"vaultuser","password":"vp"}}}`)
	}))
	defer srv.Close()

	home := t.TempDir()
	creds := writeMainTestFile(t, filepath.Join(home, "creds.yaml"), "lab-1:\n  user: staticuser\n  password: sp\n")
	configPath := writeMainTestFile(t, filepath.Join(home, "custom.yaml"), `providers:
  - type: static
    file: `+creds+`
  - type: vault
    addr: `+srv.URL+`
    token: configtok
    prefix: custommount/team
    http_timeout: 3s
  - type: ssh_config
`)

	t.Setenv("HOME", home)
	t.Setenv("MICA_AUTH_CONFIG", "")
	t.Setenv("VAULT_ADDR", "http://127.0.0.1:1")
	t.Setenv("VAULT_TOKEN", "envtok")
	t.Setenv("VAULT_SSH_PREFIX", "secret/env")

	chain, err := buildAuthChain(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(providerNames(chain), ","); got != auth.SourceStatic+","+auth.SourceVault+","+auth.SourceSSHConfig {
		t.Fatalf("configured providers = %q", got)
	}
	credsOut := chain.Candidates(context.Background(), "lab-1")
	if len(credsOut) != 3 {
		t.Fatalf("expected 3 candidates, got %#v", credsOut)
	}
	if credsOut[0].Source != auth.SourceStatic || credsOut[0].User != "staticuser" {
		t.Fatalf("unexpected static candidate: %#v", credsOut[0])
	}
	if credsOut[1].Source != auth.SourceVault || credsOut[1].User != "vaultuser" {
		t.Fatalf("unexpected vault candidate: %#v", credsOut[1])
	}
	if credsOut[2].Source != auth.SourceSSHConfig {
		t.Fatalf("unexpected native candidate: %#v", credsOut[2])
	}
	if gotPath != "/v1/custommount/data/team/lab-1" || gotToken != "configtok" {
		t.Fatalf("unexpected vault request path=%q token=%q", gotPath, gotToken)
	}

	disabledConfig := writeMainTestFile(t, filepath.Join(home, "native-only.yaml"), `providers:
  - type: ssh_config
`)
	chain, err = buildAuthChain(disabledConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(providerNames(chain), ","); got != auth.SourceSSHConfig {
		t.Fatalf("disabled providers = %q", got)
	}
}

func TestBuildAuthChainInvalidRuntimeConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MICA_AUTH_CONFIG", "")
	t.Setenv("MICA_AUTH_FILE", "")
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("VAULT_TOKEN", "")

	badConfig := writeMainTestFile(t, filepath.Join(home, "bad.yaml"), `providers:
  - type: unknown_provider
`)
	if _, err := buildAuthChain(badConfig); err == nil || !strings.Contains(err.Error(), `unknown provider type "unknown_provider"`) {
		t.Fatalf("unexpected error: %v", err)
	}

	missing := filepath.Join(home, "missing.yaml")
	if _, err := buildAuthChain(missing); err == nil || !strings.Contains(err.Error(), "read auth config") {
		t.Fatalf("unexpected error for missing flag config: %v", err)
	}
	t.Setenv("MICA_AUTH_CONFIG", missing)
	if _, err := buildAuthChain(""); err == nil || !strings.Contains(err.Error(), "read auth config") {
		t.Fatalf("unexpected error for missing env config: %v", err)
	}
}

func TestBuildAuthChainDefaultsWithoutRuntimeConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MICA_AUTH_CONFIG", "")
	t.Setenv("MICA_AUTH_FILE", "")
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("VAULT_TOKEN", "")

	chain, err := buildAuthChain("")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(providerNames(chain), ","); got != auth.SourceSSHConfig+","+auth.SourceStatic {
		t.Fatalf("default providers without config = %q", got)
	}
}
