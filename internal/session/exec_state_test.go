package session

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ce7er2s/mica/internal/targets"
)

func TestExecPersistsCwdAndEnv(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s := fakeSSHSession(t, "stream")

	res, err := s.Exec(ctx, ExecRequest{Command: "cd /tmp && pwd"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.StatePersisted || res.Cwd == nil || *res.Cwd != "/tmp" || !strings.Contains(res.Stdout, "/tmp") {
		t.Fatalf("unexpected first exec: %#v", res)
	}

	res, err = s.Exec(ctx, ExecRequest{Command: "pwd"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Cwd == nil || *res.Cwd != "/tmp" || strings.TrimSpace(res.Stdout) != "/tmp" {
		t.Fatalf("cwd was not preserved: %#v", res)
	}

	if _, err := s.Exec(ctx, ExecRequest{Command: "export MICA_ENV_TEST=value"}); err != nil {
		t.Fatal(err)
	}
	res, err = s.Exec(ctx, ExecRequest{Command: `printf '%s' "$MICA_ENV_TEST"`})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "value" {
		t.Fatalf("env was not preserved: %#v", res)
	}

	res, err = s.Exec(ctx, ExecRequest{Command: `printf '%s' "$MICA_ARG_ENV"`, Env: map[string]string{"MICA_ARG_ENV": "arg"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "arg" {
		t.Fatalf("env arg not applied: %#v", res)
	}
	res, err = s.Exec(ctx, ExecRequest{Command: `printf '%s' "$MICA_ARG_ENV"`})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "arg" {
		t.Fatalf("env arg was not persisted: %#v", res)
	}
}

func TestExecTimeoutAndNoTrailer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s := fakeSSHSession(t, "stream")

	res, err := s.Exec(ctx, ExecRequest{Command: "sleep 2", Timeout: 150 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut || res.ExitCode != nil {
		t.Fatalf("expected timeout result: %#v", res)
	}
	if !s.Alive() {
		t.Fatal("session should stay alive after timeout")
	}

	res, err = s.Exec(ctx, ExecRequest{Command: "exit 7"})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode == nil || *res.ExitCode != 7 || res.StatePersisted {
		t.Fatalf("unexpected exit result: %#v", res)
	}
}

func TestExecTimeoutBoundedByWaitDelay(t *testing.T) {
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not installed")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "fake-ssh")
	script := "#!/bin/sh\nsetsid sh -c 'sleep 2' &\nsleep 10\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &Session{
		id:             "sess",
		alias:          "fake",
		user:           "user",
		sshBinary:      fake,
		controlPath:    filepath.Join(dir, "control.sock"),
		env:            map[string]string{},
		maxOutputBytes: 1 << 20,
		shells:         map[string]*Shell{},
		profile:        targets.Profile{TransferMode: "stream"},
	}
	s.lastActivity.Store(time.Now().UnixNano())
	start := time.Now()
	res, err := s.Exec(context.Background(), ExecRequest{Command: "ignored", Timeout: 100 * time.Millisecond})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut {
		t.Fatalf("expected timeout: %#v", res)
	}
	if elapsed > time.Second {
		t.Fatalf("timeout returned too late: %v", elapsed)
	}
}
