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

func TestBuildAuthRegistryFromEnv(t *testing.T) {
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

	registry, err := buildAuthRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	wantNames := []string{"ssh_config", "vault", "static"}
	if got := strings.Join(registry.CredentialNames(), ","); got != strings.Join(wantNames, ",") {
		t.Fatalf("credential names = %q, want %v", got, wantNames)
	}

	creds, err := registry.Candidates(context.Background(), "lab-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 3 {
		t.Fatalf("expected 3 candidates, got %#v", creds)
	}
	if creds[0].Name != "ssh_config" || creds[0].AuthMethod != auth.AuthMethodSSHConfig {
		t.Fatalf("unexpected native candidate: %#v", creds[0])
	}
	if creds[1].Name != "vault" || creds[1].User != "vaultuser" || creds[1].Password != "vp" {
		t.Fatalf("unexpected vault candidate: %#v", creds[1])
	}
	if creds[2].Name != "static" || creds[2].User != "staticuser" || creds[2].Password != "sp" {
		t.Fatalf("unexpected static candidate: %#v", creds[2])
	}
	if gotPath != "/v1/secret/data/ssh/lab-1" || gotToken != "tok" {
		t.Fatalf("unexpected vault request path=%q token=%q", gotPath, gotToken)
	}
}

func TestBuildAuthRegistryReadsVaultTokenFile(t *testing.T) {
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

	registry, err := buildAuthRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	creds, err := registry.Candidates(context.Background(), "lab-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 2 {
		t.Fatalf("expected native and vault candidates, got %#v", creds)
	}
	if creds[1].Name != "vault" || creds[1].User != "vaultuser" {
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

func TestBuildAuthRegistryRuntimeConfigSelection(t *testing.T) {
	home := t.TempDir()
	writeMainTestFile(t, filepath.Join(home, ".remote_mcp", "auth-config.yaml"), `version: 1
credentials:
  - name: default-cred
    type: plaintext
    username: defaultuser
    password: dp
default: [default-cred]
`)
	envConfig := writeMainTestFile(t, filepath.Join(home, "env-config.yaml"), `version: 1
credentials:
  - name: native
    type: ssh_config
  - name: env-cred
    type: plaintext
    username: envuser
    password: ep
default: [native, env-cred]
`)
	flagConfig := writeMainTestFile(t, filepath.Join(home, "flag-config.yaml"), `version: 1
credentials:
  - name: native
    type: ssh_config
default: [native]
`)

	t.Setenv("HOME", home)
	t.Setenv("MICA_AUTH_CONFIG", "")
	t.Setenv("MICA_AUTH_FILE", "")
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("VAULT_TOKEN", "")

	registry, err := buildAuthRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(registry.CredentialNames(), ","); got != "default-cred" {
		t.Fatalf("default path credentials = %q", got)
	}

	t.Setenv("MICA_AUTH_CONFIG", envConfig)
	registry, err = buildAuthRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(registry.CredentialNames(), ","); got != "native,env-cred" {
		t.Fatalf("env path credentials = %q", got)
	}

	registry, err = buildAuthRegistry(flagConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(registry.CredentialNames(), ","); got != "native" {
		t.Fatalf("flag path credentials = %q", got)
	}
}

func TestBuildAuthRegistryRuntimeConfigChangesCredentials(t *testing.T) {
	var gotPath, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Vault-Token")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"user":"vaultuser","password":"vp"}}}`)
	}))
	defer srv.Close()

	home := t.TempDir()
	configPath := writeMainTestFile(t, filepath.Join(home, "custom.yaml"), `version: 1
sources:
  vault-main:
    type: vault
    address: `+srv.URL+`
    token: configtok
    mount: custommount
    http_timeout: 3s
credentials:
  - name: static-cred
    type: plaintext
    username: staticuser
    password: sp
  - name: vault-cred
    type: vault
    source: vault-main
    path: team/{alias}
    username: .user
    password: .password
  - name: native
    type: ssh_config
default: [static-cred, vault-cred, native]
`)

	t.Setenv("HOME", home)
	t.Setenv("MICA_AUTH_CONFIG", "")
	t.Setenv("VAULT_ADDR", "http://127.0.0.1:1")
	t.Setenv("VAULT_TOKEN", "envtok")
	t.Setenv("VAULT_SSH_PREFIX", "secret/env")

	registry, err := buildAuthRegistry(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(registry.CredentialNames(), ","); got != "static-cred,vault-cred,native" {
		t.Fatalf("configured credentials = %q", got)
	}
	creds, err := registry.Candidates(context.Background(), "lab-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 3 {
		t.Fatalf("expected 3 candidates, got %#v", creds)
	}
	if creds[0].Name != "static-cred" || creds[0].User != "staticuser" {
		t.Fatalf("unexpected static candidate: %#v", creds[0])
	}
	if creds[1].Name != "vault-cred" || creds[1].User != "vaultuser" {
		t.Fatalf("unexpected vault candidate: %#v", creds[1])
	}
	if creds[2].Name != "native" {
		t.Fatalf("unexpected native candidate: %#v", creds[2])
	}
	if gotPath != "/v1/custommount/data/team/lab-1" || gotToken != "configtok" {
		t.Fatalf("unexpected vault request path=%q token=%q", gotPath, gotToken)
	}

	nativeOnly := writeMainTestFile(t, filepath.Join(home, "native-only.yaml"), `version: 1
credentials:
  - name: native
    type: ssh_config
default: [native]
`)
	registry, err = buildAuthRegistry(nativeOnly)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(registry.CredentialNames(), ","); got != "native" {
		t.Fatalf("native-only credentials = %q", got)
	}
}

func TestBuildAuthRegistryReloadsFromFile(t *testing.T) {
	home := t.TempDir()
	configPath := writeMainTestFile(t, filepath.Join(home, "reload.yaml"), `version: 1
credentials:
  - name: only
    type: plaintext
    username: alice
    password: a
default: [only]
`)
	t.Setenv("HOME", home)
	t.Setenv("MICA_AUTH_CONFIG", "")
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("VAULT_TOKEN", "")

	registry, err := buildAuthRegistry(configPath)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := registry.Candidates(context.Background(), "host", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].User != "alice" {
		t.Fatalf("unexpected initial candidates: %#v", creds)
	}

	writeMainTestFile(t, configPath, `version: 1
credentials:
  - name: only
    type: plaintext
    username: bob
    password: b
default: [only]
`)
	registry, err = buildAuthRegistry(configPath)
	if err != nil {
		t.Fatal(err)
	}
	creds, err = registry.Candidates(context.Background(), "host", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].User != "bob" {
		t.Fatalf("unexpected reloaded candidates: %#v", creds)
	}
}

func TestBuildAuthRegistryInvalidRuntimeConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MICA_AUTH_CONFIG", "")
	t.Setenv("MICA_AUTH_FILE", "")
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("VAULT_TOKEN", "")

	badConfig := writeMainTestFile(t, filepath.Join(home, "bad.yaml"), `version: 1
credentials:
  - name: c
    type: unknown_credential
`)
	if _, err := buildAuthRegistry(badConfig); err == nil || !strings.Contains(err.Error(), `unknown credential type "unknown_credential"`) {
		t.Fatalf("unexpected error: %v", err)
	}

	oldFormat := writeMainTestFile(t, filepath.Join(home, "old.yaml"), `providers:
  - type: ssh_config
`)
	if _, err := buildAuthRegistry(oldFormat); err == nil || !strings.Contains(err.Error(), "field providers not found") {
		t.Fatalf("unexpected old format error: %v", err)
	}

	missing := filepath.Join(home, "missing.yaml")
	if _, err := buildAuthRegistry(missing); err == nil || !strings.Contains(err.Error(), "read auth config") {
		t.Fatalf("unexpected error for missing flag config: %v", err)
	}
	t.Setenv("MICA_AUTH_CONFIG", missing)
	if _, err := buildAuthRegistry(""); err == nil || !strings.Contains(err.Error(), "read auth config") {
		t.Fatalf("unexpected error for missing env config: %v", err)
	}

	writeMainTestFile(t, filepath.Join(home, ".remote_mcp", "auth-config.yaml"), "version: 1\ncredentials: []\n")
	t.Setenv("MICA_AUTH_CONFIG", "")
	if _, err := buildAuthRegistry(""); err == nil || !strings.Contains(err.Error(), "credentials must not be empty") {
		t.Fatalf("unexpected error for invalid default config: %v", err)
	}
}

func TestBuildAuthRegistryDefaultsWithoutRuntimeConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MICA_AUTH_CONFIG", "")
	t.Setenv("MICA_AUTH_FILE", "")
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("VAULT_TOKEN", "")

	registry, err := buildAuthRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(registry.CredentialNames(), ","); got != "ssh_config,static" {
		t.Fatalf("default credentials without config = %q", got)
	}
}

func TestBuildAuthRegistryExistingDefaultConfigWithMissingTokenFileFails(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MICA_AUTH_CONFIG", "")
	t.Setenv("MICA_AUTH_FILE", "")
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("VAULT_TOKEN", "")

	writeMainTestFile(t, filepath.Join(home, ".remote_mcp", "auth-config.yaml"), `version: 1
sources:
  corp:
    type: vault
    address: http://127.0.0.1:8200
    token_file: `+filepath.Join(home, "missing-token")+`
credentials:
  - name: native
    type: ssh_config
default: [native]
`)
	if _, err := buildAuthRegistry(""); err == nil {
		t.Fatal("expected error for existing default config with missing token_file")
	} else if !strings.Contains(err.Error(), "read token_file") {
		t.Fatalf("unexpected error: %v", err)
	}
}
