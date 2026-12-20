package session

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
