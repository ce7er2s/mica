package auth

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestStaticProviderCandidates(t *testing.T) {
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
	provider := NewStaticProvider(path)
	if provider.Name() != SourceStatic {
		t.Fatalf("unexpected provider name: %q", provider.Name())
	}
	creds := provider.Candidates(context.Background(), "lab-1")
	if len(creds) != 2 || creds[0].Source != SourceStatic || creds[0].User != "admin" || creds[0].SudoPassword != "sp" || creds[1].User != "root" || creds[1].PrivateKey != "KEY\n" {
		t.Fatalf("unexpected static creds: %#v", creds)
	}
	creds2 := provider.Candidates(context.Background(), "lab-2")
	if len(creds2) != 1 || creds2[0].User != "solo" || creds2[0].Password != "x" {
		t.Fatalf("unexpected single creds: %#v", creds2)
	}
}

func TestStaticProviderMissingFile(t *testing.T) {
	provider := NewStaticProvider(filepath.Join(t.TempDir(), "missing.yaml"))
	if got := provider.Candidates(context.Background(), "lab-1"); len(got) != 0 {
		t.Fatalf("expected no candidates, got %#v", got)
	}
	if got := NewStaticProvider("").Candidates(context.Background(), "lab-1"); len(got) != 0 {
		t.Fatalf("expected no candidates for empty path, got %#v", got)
	}
}
