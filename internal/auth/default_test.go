package auth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultRegistryWithoutEnv(t *testing.T) {
	dir := t.TempDir()
	env := ConfigEnv{HomeDir: dir, Getenv: func(string) string { return "" }}
	registry, err := DefaultRegistry(env)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(registry.CredentialNames(), ","); got != "ssh_config,static" {
		t.Fatalf("default credential names = %q", got)
	}
	if got := strings.Join(registry.DefaultChain(), ","); got != "ssh_config,static" {
		t.Fatalf("default chain = %q", got)
	}
	creds, err := registry.Candidates(context.Background(), "lab-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].Name != "ssh_config" || creds[0].AuthMethod != AuthMethodSSHConfig {
		t.Fatalf("unexpected default candidates: %#v", creds)
	}
}

func TestDefaultRegistryVaultAndStaticEnvFallback(t *testing.T) {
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

	dir := t.TempDir()
	authFile := writeTempFile(t, dir, "auth.yaml", "lab-1:\n  user: staticuser\n  password: sp\n")
	envMap := map[string]string{
		"VAULT_ADDR":     srv.URL,
		"VAULT_TOKEN":    "envtok",
		"MICA_AUTH_FILE": authFile,
	}
	env := ConfigEnv{
		HomeDir:    dir,
		Getenv:     func(key string) string { return envMap[key] },
		HTTPClient: srv.Client(),
	}
	registry, err := DefaultRegistry(env)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(registry.CredentialNames(), ","); got != "ssh_config,vault,static" {
		t.Fatalf("default credential names = %q", got)
	}
	creds, err := registry.Candidates(context.Background(), "lab-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 3 {
		t.Fatalf("expected 3 candidates, got %#v", creds)
	}
	if creds[0].Name != "ssh_config" || creds[0].AuthMethod != AuthMethodSSHConfig {
		t.Fatalf("unexpected native candidate: %#v", creds[0])
	}
	if creds[1].Name != "vault" || creds[1].User != "vaultuser" || creds[1].Password != "vp" {
		t.Fatalf("unexpected vault candidate: %#v", creds[1])
	}
	if creds[2].Name != "static" || creds[2].User != "staticuser" || creds[2].Password != "sp" {
		t.Fatalf("unexpected static candidate: %#v", creds[2])
	}
	if gotPath != "/v1/secret/data/ssh/lab-1" || gotToken != "envtok" {
		t.Fatalf("vault request path=%q token=%q", gotPath, gotToken)
	}
}

func TestDefaultRegistryVaultTokenFile(t *testing.T) {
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

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".vault-token"), []byte("filetoken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envMap := map[string]string{"VAULT_ADDR": srv.URL}
	env := ConfigEnv{
		HomeDir:    dir,
		Getenv:     func(key string) string { return envMap[key] },
		HTTPClient: srv.Client(),
	}
	registry, err := DefaultRegistry(env)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(registry.CredentialNames(), ","); got != "ssh_config,vault,static" {
		t.Fatalf("default credential names = %q", got)
	}
	creds, err := registry.Candidates(context.Background(), "lab-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 2 || creds[1].Name != "vault" || creds[1].User != "vaultuser" {
		t.Fatalf("unexpected candidates: %#v", creds)
	}
	if gotToken != "filetoken" {
		t.Fatalf("token = %q, want filetoken", gotToken)
	}
}

func TestDefaultRegistryVaultRequiresToken(t *testing.T) {
	dir := t.TempDir()
	envMap := map[string]string{"VAULT_ADDR": "http://127.0.0.1:8200"}
	env := ConfigEnv{
		HomeDir: dir,
		Getenv:  func(key string) string { return envMap[key] },
	}
	registry, err := DefaultRegistry(env)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(registry.CredentialNames(), ","); got != "ssh_config,static" {
		t.Fatalf("vault without token should be skipped, got %q", got)
	}
}
