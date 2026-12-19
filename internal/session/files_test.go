package session

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ce7er2s/mica/internal/targets"
	"github.com/ce7er2s/mica/internal/toolerr"
)

func fakeSSHSession(t *testing.T, transfer string) *Session {
	t.Helper()
	dir := t.TempDir()
	fake := filepath.Join(dir, "fake-ssh")
	script := "#!/bin/sh\nfor last do :; done\nexec sh -c \"$last\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &Session{
		id:             "sess",
		alias:          "fake",
		user:           "user",
		authSource:     "ssh_config",
		sshBinary:      fake,
		controlPath:    filepath.Join(dir, "control.sock"),
		env:            map[string]string{},
		maxOutputBytes: 1 << 20,
		shells:         map[string]*Shell{},
		profile:        targets.Profile{TransferMode: transfer},
	}
	s.lastActivity.Store(time.Now().UnixNano())
	return s
}

func strPtr(v string) *string { return &v }

func TestUploadDownloadInlineAndLocal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s := fakeSSHSession(t, "stream")
	base := t.TempDir()

	// Upload inline content with mode.
	remote := filepath.Join(base, "dir", "inline.txt")
	content := "hello inline"
	res, err := s.Upload(ctx, UploadRequest{
		RemotePath:  remote,
		Content:     &content,
		Mode:        strPtr("0600"),
		Transfer:    strPtr("stream"),
		Compression: strPtr("auto"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Transfer != "stream" || res.Bytes != uint64(len(content)) || res.MatchedCount != 1 || res.Archive != nil {
		t.Fatalf("unexpected upload result: %#v", res)
	}
	got, err := os.ReadFile(remote)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content {
		t.Fatalf("remote content = %q, want %q", got, content)
	}
	if info, err := os.Stat(remote); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("unexpected mode: %v %v", info.Mode().Perm(), err)
	}

	// Upload local file into an existing remote directory; cp-like basename.
	local := filepath.Join(base, "local-file.txt")
	if err := os.WriteFile(local, []byte("from local"), 0o644); err != nil {
		t.Fatal(err)
	}
	remoteDir := filepath.Join(base, "destdir")
	if err := os.MkdirAll(remoteDir, 0o755); err != nil {
		t.Fatal(err)
	}
	res, err = s.Upload(ctx, UploadRequest{
		RemotePath: remoteDir,
		LocalPath:  &local,
		Transfer:   strPtr("stream"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.RemotePath != filepath.Join(remoteDir, "local-file.txt") {
		t.Fatalf("unexpected dest: %#v", res)
	}
	got, err = os.ReadFile(res.RemotePath)
	if err != nil || string(got) != "from local" {
		t.Fatalf("unexpected content %q err=%v", got, err)
	}

	// Download to local path.
	download := filepath.Join(base, "downloads", "x.txt")
	resD, err := s.Download(ctx, DownloadRequest{
		RemotePath: remote,
		LocalPath:  &download,
		Transfer:   strPtr("stream"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resD.LocalPath == nil || *resD.LocalPath != download || resD.ContentBase64 != nil || resD.Archive != nil {
		t.Fatalf("unexpected download result: %#v", resD)
	}
	got, err = os.ReadFile(download)
	if err != nil || string(got) != content {
		t.Fatalf("downloaded content %q err=%v", got, err)
	}

	// Download inline.
	resD, err = s.Download(ctx, DownloadRequest{
		RemotePath: remote,
		Transfer:   strPtr("stream"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resD.LocalPath != nil || resD.ContentBase64 == nil {
		t.Fatalf("unexpected inline result: %#v", resD)
	}
	decoded, err := base64.StdEncoding.DecodeString(*resD.ContentBase64)
	if err != nil || string(decoded) != content {
		t.Fatalf("inline content %q err=%v", decoded, err)
	}
}

func TestDownloadInlineLimitAndErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s := fakeSSHSession(t, "stream")
	base := t.TempDir()

	big := filepath.Join(base, "big.bin")
	if err := os.WriteFile(big, []byte(strings.Repeat("a", defaultInlineLimit+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Download(ctx, DownloadRequest{RemotePath: big, Transfer: strPtr("stream")}); err == nil {
		t.Fatal("expected inline limit error")
	} else if te, ok := toolerr.As(err); !ok || te.Code != "inline_content_too_large" {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, err := s.Download(ctx, DownloadRequest{RemotePath: filepath.Join(base, "missing"), Transfer: strPtr("stream")}); err == nil {
		t.Fatal("expected missing remote path error")
	}
	if _, err := s.Upload(ctx, UploadRequest{RemotePath: filepath.Join(base, "x"), Content: strPtr("x"), Transfer: strPtr("bad")}); err == nil {
		t.Fatal("expected invalid transfer error")
	}
}

func TestUploadLocalGlobToRemoteDirectory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s := fakeSSHSession(t, "stream")
	base := t.TempDir()
	srcDir := filepath.Join(base, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.txt", "b.txt"} {
		if err := os.WriteFile(filepath.Join(srcDir, name), []byte("content-"+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	remoteDir := filepath.Join(base, "remote", "dest")
	res, err := s.Upload(ctx, UploadRequest{
		RemotePath: remoteDir,
		LocalPath:  strPtr(filepath.Join(srcDir, "*.txt")),
		Transfer:   strPtr("stream"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.MatchedCount != 2 || res.RemotePath != remoteDir || res.Transfer != "stream" {
		t.Fatalf("unexpected result: %#v", res)
	}
	for _, name := range []string{"a.txt", "b.txt"} {
		got, err := os.ReadFile(filepath.Join(remoteDir, name))
		if err != nil || string(got) != "content-"+name {
			t.Fatalf("unexpected %s: %q err=%v", name, got, err)
		}
	}

	// Multiple sources into an existing file must fail.
	existing := filepath.Join(base, "existing-file")
	if err := os.WriteFile(existing, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Upload(ctx, UploadRequest{
		RemotePath: existing,
		LocalPath:  strPtr(filepath.Join(srcDir, "*.txt")),
		Transfer:   strPtr("stream"),
	}); err == nil {
		t.Fatal("expected destination_not_directory")
	} else if te, ok := toolerr.As(err); !ok || te.Code != "destination_not_directory" {
		t.Fatalf("unexpected error: %v", err)
	}

	// No matches.
	if _, err := s.Upload(ctx, UploadRequest{
		RemotePath: remoteDir,
		LocalPath:  strPtr(filepath.Join(srcDir, "*.none")),
		Transfer:   strPtr("stream"),
	}); err == nil {
		t.Fatal("expected no_files_matched")
	} else if te, ok := toolerr.As(err); !ok || te.Code != "no_files_matched" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestDownloadRemoteGlob(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s := fakeSSHSession(t, "stream")
	base := t.TempDir()
	remoteDir := filepath.Join(base, "remote")
	if err := os.MkdirAll(remoteDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteDir, "one.log"), []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteDir, "two.log"), []byte("two"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteDir, "skip.txt"), []byte("skip"), 0o644); err != nil {
		t.Fatal(err)
	}
	localDir := filepath.Join(base, "local", "logs")
	res, err := s.Download(ctx, DownloadRequest{
		RemotePath: filepath.Join(remoteDir, "*.log"),
		LocalPath:  &localDir,
		Transfer:   strPtr("stream"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.MatchedCount != 2 || res.Bytes != 6 || res.LocalPath == nil || *res.LocalPath != localDir {
		t.Fatalf("unexpected result: %#v", res)
	}
	for name, want := range map[string]string{"one.log": "one", "two.log": "two"} {
		got, err := os.ReadFile(filepath.Join(localDir, name))
		if err != nil || string(got) != want {
			t.Fatalf("unexpected %s: %q err=%v", name, got, err)
		}
	}
	if _, err := os.Stat(filepath.Join(localDir, "skip.txt")); !os.IsNotExist(err) {
		t.Fatal("unexpected file from non-matching pattern")
	}

	// Single match copied into a local directory via trailing slash.
	localSingleDir := filepath.Join(base, "single")
	if err := os.MkdirAll(localSingleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	res, err = s.Download(ctx, DownloadRequest{
		RemotePath: filepath.Join(remoteDir, "one.log"),
		LocalPath:  strPtr(localSingleDir),
		Transfer:   strPtr("stream"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.LocalPath == nil || *res.LocalPath != filepath.Join(localSingleDir, "one.log") {
		t.Fatalf("unexpected single result: %#v", res)
	}

	// No match.
	if _, err := s.Download(ctx, DownloadRequest{
		RemotePath: filepath.Join(remoteDir, "*.none"),
		LocalPath:  &localDir,
		Transfer:   strPtr("stream"),
	}); err == nil {
		t.Fatal("expected no_files_matched")
	} else if te, ok := toolerr.As(err); !ok || te.Code != "no_files_matched" {
		t.Fatalf("unexpected error: %v", err)
	}

	// Multiple matches without local_path must fail with inline limit error.
	if _, err := s.Download(ctx, DownloadRequest{
		RemotePath: filepath.Join(remoteDir, "*.log"),
		Transfer:   strPtr("stream"),
	}); err == nil {
		t.Fatal("expected inline_content_too_large")
	} else if te, ok := toolerr.As(err); !ok || te.Code != "inline_content_too_large" {
		t.Fatalf("unexpected error: %v", err)
	}
}
