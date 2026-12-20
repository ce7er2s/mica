package session

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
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

func TestUploadDirectoryDoesNotFollowExistingSymlink(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	base := t.TempDir()
	escape := filepath.Join(base, "escape")
	if err := os.MkdirAll(escape, 0o755); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(base, "parent")
	if err := os.MkdirAll(filepath.Join(parent, "src", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(parent, "src", "sub")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(escape, filepath.Join(parent, "src", "sub")); err != nil {
		t.Fatal(err)
	}

	local := filepath.Join(base, "local", "src")
	if err := os.MkdirAll(filepath.Join(local, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "sub", "pwn.txt"), []byte("PWNED_REMOTE"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := fakeSSHSession(t, "stream")
	res, err := s.Upload(ctx, UploadRequest{
		RemotePath:  parent,
		LocalPath:   &local,
		Compression: strPtr("none"),
		Transfer:    strPtr("stream"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.RemotePath != filepath.Join(parent, "src") {
		t.Fatalf("unexpected target: %#v", res)
	}
	if _, err := os.Stat(filepath.Join(escape, "pwn.txt")); !os.IsNotExist(err) {
		t.Fatalf("archive extraction escaped through symlink: err=%v", err)
	}
	if data, err := os.ReadFile(filepath.Join(parent, "src", "sub", "pwn.txt")); err != nil || string(data) != "PWNED_REMOTE" {
		t.Fatalf("file not extracted into target: %q err=%v", data, err)
	}
	info, err := os.Lstat(filepath.Join(parent, "src", "sub"))
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("target sub entry should be a real directory: %v", info)
	}
}

func TestDownloadDirectoryDropsSetuidAndFlags(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar not installed")
	}
	script := archiveExtractLocalScript("/tmp/x", "none")
	if !strings.Contains(script, "--no-same-owner") || !strings.Contains(script, "--no-same-permissions") {
		t.Fatalf("local extraction script lacks harden flags: %s", script)
	}
	remoteScript := archiveExtractRemoteScript("/target", "/target.tmp", "none")
	if !strings.Contains(remoteScript, "rm -rf '/target'") || !strings.Contains(remoteScript, "/target.tmp") {
		t.Fatalf("remote extraction script does not replace target from temp: %s", remoteScript)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	base := t.TempDir()
	src := filepath.Join(base, "remote-dir")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(src, "suid.bin")
	if err := os.WriteFile(file, []byte("suid"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o4755); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode()&os.ModeSetuid == 0 {
		t.Skip("filesystem does not preserve setuid bit for test fixture")
	}
	target := filepath.Join(base, "downloaded")
	s := fakeSSHSession(t, "stream")
	res, err := s.Download(ctx, DownloadRequest{
		RemotePath:  src,
		LocalPath:   &target,
		Compression: strPtr("none"),
		Transfer:    strPtr("stream"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.LocalPath == nil || *res.LocalPath != target {
		t.Fatalf("unexpected download result: %#v", res)
	}
	info, err := os.Stat(filepath.Join(target, "suid.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSetuid != 0 {
		t.Fatalf("downloaded directory preserved setuid bit: %v", info.Mode())
	}
}
