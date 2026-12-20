package session

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ce7er2s/mica/internal/toolerr"
)

func TestRemoteTildeExpansion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	home := t.TempDir()
	t.Setenv("HOME", home)
	s := fakeSSHSession(t, "stream")

	content := "tilde-content"
	res, err := s.Upload(ctx, UploadRequest{RemotePath: "~/tilde.txt", Content: &content, Transfer: strPtr("stream")})
	if err != nil {
		t.Fatal(err)
	}
	wantPath := filepath.Join(home, "tilde.txt")
	if res.RemotePath != wantPath {
		t.Fatalf("remote path = %q, want %q", res.RemotePath, wantPath)
	}
	got, err := os.ReadFile(wantPath)
	if err != nil || string(got) != content {
		t.Fatalf("unexpected uploaded tilde content: %q err=%v", got, err)
	}

	resD, err := s.Download(ctx, DownloadRequest{RemotePath: "~/tilde.txt", Transfer: strPtr("stream")})
	if err != nil {
		t.Fatal(err)
	}
	if resD.ContentBase64 == nil {
		t.Fatalf("expected inline content: %#v", resD)
	}
	decoded, _ := base64.StdEncoding.DecodeString(*resD.ContentBase64)
	if string(decoded) != content {
		t.Fatalf("downloaded tilde content = %q", decoded)
	}
}

func TestExecEnvSnapshotSurvivesPathChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	home := os.Getenv("HOME")
	s := fakeSSHSession(t, "stream")

	res, err := s.Exec(ctx, ExecRequest{Command: `export PATH=/custom/bin; cd /tmp; printf '%s\n' "$PATH"`})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode == nil || *res.ExitCode != 0 {
		t.Fatalf("unexpected exit: %#v", res)
	}
	if strings.Contains(res.Stderr, "env: not found") || strings.Contains(res.Stderr, "not found") {
		t.Fatalf("metadata capture broke after PATH change: stderr=%q", res.Stderr)
	}
	if !res.StatePersisted {
		t.Fatalf("state should be persisted after PATH change: %#v", res)
	}
	if strings.TrimSpace(res.Stdout) != "/custom/bin" {
		t.Fatalf("unexpected stdout: %q", res.Stdout)
	}

	res, err = s.Exec(ctx, ExecRequest{Command: `printf '%s|%s' "$PATH" "$HOME"`})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "/custom/bin|"+home {
		t.Fatalf("environment snapshot was not preserved: %q", res.Stdout)
	}
}

func TestUploadMultiWithDirectoryPrevalidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	base := t.TempDir()
	src := filepath.Join(base, "mix")
	if err := os.MkdirAll(filepath.Join(src, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "b.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	remoteDir := filepath.Join(base, "remote-mix")
	s := fakeSSHSession(t, "stream")
	_, err := s.Upload(ctx, UploadRequest{
		RemotePath: remoteDir,
		LocalPath:  strPtr(filepath.Join(src, "*")),
		Transfer:   strPtr("stream"),
	})
	if err == nil {
		t.Fatal("expected unsupported_argument_combination")
	}
	if te, ok := toolerr.As(err); !ok || te.Code != "unsupported_argument_combination" {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := os.Stat(remoteDir); !os.IsNotExist(err) {
		t.Fatalf("partial upload created remote destination: err=%v", err)
	}
}
