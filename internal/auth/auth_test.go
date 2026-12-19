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

func TestCredentialsFromSecret(t *testing.T) {
	got := credentialsFromSecret(map[string]any{
		"credentials": []any{
			map[string]any{"user": "admin", "password": "pw", "sudo_password": "spw"},
			map[string]any{"login": "root", "private_key": "KEYDATA"},
			map[string]any{"user": "empty"},
		},
	}, "vault")
	if len(got) != 2 {
		t.Fatalf("expected 2 credentials, got %#v", got)
	}
	if got[0].User != "admin" || got[0].AuthMethod != "password" || got[0].Password != "pw" || got[0].SudoPassword != "spw" {
		t.Fatalf("unexpected first cred: %#v", got[0])
	}
	if got[1].User != "root" || got[1].AuthMethod != "publickey" || got[1].PrivateKey != "KEYDATA" {
		t.Fatalf("unexpected second cred: %#v", got[1])
	}

	single := credentialsFromSecret(map[string]any{"login": "solo", "password": "x"}, "static")
	if len(single) != 1 || single[0].User != "solo" || single[0].Source != "static" {
		t.Fatalf("unexpected single cred: %#v", single)
	}
}

func TestVaultCandidates(t *testing.T) {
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

	chain := &Chain{
		VaultAddr:   srv.URL,
		VaultToken:  "tok",
		VaultPrefix: "secret/ssh",
		HTTPClient:  srv.Client(),
	}
	creds := chain.Candidates(context.Background(), "lab-1")
	if len(creds) != 1 || creds[0].Source != "vault" || creds[0].User != "admin" || creds[0].Password != "pw" || creds[0].SudoPassword != "sp" {
		t.Fatalf("unexpected creds: %#v", creds)
	}
	if gotPath != "/v1/secret/data/ssh/lab-1" || gotToken != "tok" {
		t.Fatalf("unexpected request path=%q token=%q", gotPath, gotToken)
	}
	if got := chain.Candidates(context.Background(), "missing"); len(got) != 0 {
		t.Fatalf("expected none for missing alias, got %#v", got)
	}
}

func TestStaticCandidates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.yaml")
	content := `lab-1:
  credentials:
    - user: admin
      password: pw
      sudo_password: sp
    - login: root
      private_key: |
        KEY
lab-2:
  user: solo
  password: x
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	chain := &Chain{StaticPath: path}
	creds := chain.Candidates(context.Background(), "lab-1")
	if len(creds) != 2 || creds[0].User != "admin" || creds[0].SudoPassword != "sp" || creds[1].User != "root" || creds[1].PrivateKey != "KEY\n" {
		t.Fatalf("unexpected static creds: %#v", creds)
	}
	creds2 := chain.Candidates(context.Background(), "lab-2")
	if len(creds2) != 1 || creds2[0].User != "solo" || creds2[0].Password != "x" {
		t.Fatalf("unexpected single creds: %#v", creds2)
	}
}

func TestAskpassMain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pw")
	if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(AskpassFileEnv, path)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	code := AskpassMain([]string{"mica-mcp", "user@host's password:"})
	_ = w.Close()
	os.Stdout = old
	if code != 0 {
		t.Fatalf("askpass code = %d", code)
	}
	out, _ := io.ReadAll(r)
	_ = r.Close()
	if string(out) != "secret\n" {
		t.Fatalf("askpass output = %q", out)
	}

	if code := AskpassMain([]string{"mica-mcp", "Are you sure you want to continue connecting (yes/no)?"}); code == 0 {
		t.Fatal("askpass must reject host key prompt")
	}
	if code := AskpassMain([]string{"mica-mcp", "Passphrase for key:"}); code == 0 {
		t.Fatal("askpass must reject passphrase prompt")
	}
	_ = strings.TrimSpace
}
