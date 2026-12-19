package session

import (
	"context"
	"strings"
	"testing"
	"time"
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
