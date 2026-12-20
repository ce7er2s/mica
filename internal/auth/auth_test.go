package auth

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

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
}
