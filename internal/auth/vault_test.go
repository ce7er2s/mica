package auth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVaultProviderCandidates(t *testing.T) {
	var gotPath, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Vault-Token")
		if r.URL.Path != "/v1/secret/data/ssh/lab-1" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"credentials":[{"user":"admin","password":"pw","sudo_password":"sp"}]}}}`)
	}))
	defer srv.Close()

	provider := NewVaultProvider(VaultConfig{
		Addr:       srv.URL,
		Token:      "tok",
		Prefix:     "secret/ssh",
		HTTPClient: srv.Client(),
	})
	if provider.Name() != SourceVault {
		t.Fatalf("unexpected provider name: %q", provider.Name())
	}
	creds := provider.Candidates(context.Background(), "lab-1")
	if len(creds) != 1 || creds[0].Source != SourceVault || creds[0].User != "admin" || creds[0].Password != "pw" || creds[0].SudoPassword != "sp" {
		t.Fatalf("unexpected creds: %#v", creds)
	}
	if gotPath != "/v1/secret/data/ssh/lab-1" || gotToken != "tok" {
		t.Fatalf("unexpected request path=%q token=%q", gotPath, gotToken)
	}
	if got := provider.Candidates(context.Background(), "missing"); len(got) != 0 {
		t.Fatalf("expected none for missing alias, got %#v", got)
	}
}

func TestVaultProviderUsesInjectedConfigNotEnv(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "injected-token" {
			http.Error(w, "bad token", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"user":"admin","password":"pw"}}}`)
	}))
	defer srv.Close()

	t.Setenv("VAULT_ADDR", "http://127.0.0.1:1")
	t.Setenv("VAULT_TOKEN", "env-token")
	t.Setenv("VAULT_SSH_PREFIX", "secret/other")

	provider := NewVaultProvider(VaultConfig{
		Addr:       srv.URL,
		Token:      "injected-token",
		Prefix:     "secret/ssh",
		HTTPClient: srv.Client(),
	})
	creds := provider.Candidates(context.Background(), "lab-1")
	if len(creds) != 1 || creds[0].User != "admin" || creds[0].Password != "pw" {
		t.Fatalf("unexpected creds: %#v", creds)
	}
}

func TestVaultProviderSkipsWithoutConfig(t *testing.T) {
	t.Setenv("VAULT_ADDR", "http://127.0.0.1:1")
	t.Setenv("VAULT_TOKEN", "env-token")
	t.Setenv("VAULT_SSH_PREFIX", "secret/ssh")

	if got := NewVaultProvider(VaultConfig{}).Candidates(context.Background(), "lab-1"); len(got) != 0 {
		t.Fatalf("expected no candidates without config, got %#v", got)
	}
	if got := NewVaultProvider(VaultConfig{Addr: "http://127.0.0.1:1", Token: "tok"}).Candidates(context.Background(), "lab-1"); len(got) != 0 {
		t.Fatalf("expected no candidates without prefix, got %#v", got)
	}
}
