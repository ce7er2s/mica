package session

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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

type execOutcome struct {
	res ExecResult
	err error
}

// startOrphanPipeFakeSSH builds a helper ssh binary that starts a detached
// process holding its stdout/stderr open until killed by test cleanup. The
// helper signals readiness only after the orphan has inherited the pipes.
func startOrphanPipeFakeSSH(t *testing.T, dir string) (fake, marker, pidfile string) {
	t.Helper()
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not installed")
	}
	orphan := filepath.Join(dir, "orphan.sh")
	pidfile = filepath.Join(dir, "orphan.pid")
	marker = filepath.Join(dir, "orphan.ready")
	fake = filepath.Join(dir, "fake-ssh")
	orphanScript := "#!/bin/sh\necho $$ > " + shellQuote(pidfile) + "\nexec sleep 60\n"
	if err := os.WriteFile(orphan, []byte(orphanScript), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeScript := "#!/bin/sh\nsetsid " + shellQuote(orphan) + " &\n" +
		"while [ ! -s " + shellQuote(pidfile) + " ]; do sleep 0.01; done\n" +
		"printf 'ready\\n' > " + shellQuote(marker) + "\n" +
		"exec sleep 60\n"
	if err := os.WriteFile(fake, []byte(fakeScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		data, err := os.ReadFile(pidfile)
		if err != nil {
			return
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil || pid <= 0 {
			return
		}
		_ = syscall.Kill(pid, syscall.SIGKILL)
	})
	return fake, marker, pidfile
}

func newOrphanPipeSession(fake, dir string) *Session {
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
	return s
}

func waitForOrphanReady(t *testing.T, marker string, returned <-chan struct{}) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			return
		}
		select {
		case <-returned:
			t.Fatal("operation returned before the orphan helper signaled readiness")
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("orphan helper did not signal readiness")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func requireProcessAlive(t *testing.T, pidfile string) {
	t.Helper()
	data, err := os.ReadFile(pidfile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid orphan pid %q", data)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("orphan pipe holder was not alive when the operation returned: %v", err)
	}
}

func awaitExecOutcome(t *testing.T, ch <-chan execOutcome) execOutcome {
	t.Helper()
	select {
	case out := <-ch:
		return out
	case <-time.After(5 * time.Second):
		t.Fatal("Exec blocked after local ssh termination while an orphan held stdout/stderr open")
		return execOutcome{}
	}
}

func TestExecTimeoutBoundedByLocalProcessExit(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		dir := t.TempDir()
		fake, marker, pidfile := startOrphanPipeFakeSSH(t, dir)
		s := newOrphanPipeSession(fake, dir)
		resultCh := make(chan execOutcome, 1)
		returned := make(chan struct{})
		go func() {
			res, err := s.Exec(context.Background(), ExecRequest{Command: "ignored", Timeout: 2 * time.Second})
			resultCh <- execOutcome{res: res, err: err}
			close(returned)
		}()
		waitForOrphanReady(t, marker, returned)
		out := awaitExecOutcome(t, resultCh)
		if out.err != nil {
			t.Fatal(out.err)
		}
		if !out.res.TimedOut || out.res.ExitCode != nil || out.res.StatePersisted {
			t.Fatalf("unexpected timeout result: %#v", out.res)
		}
		requireProcessAlive(t, pidfile)
		if !s.Alive() {
			t.Fatal("session should stay alive after timeout")
		}
	})

	t.Run("cancel", func(t *testing.T) {
		dir := t.TempDir()
		fake, marker, pidfile := startOrphanPipeFakeSSH(t, dir)
		s := newOrphanPipeSession(fake, dir)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		resultCh := make(chan execOutcome, 1)
		returned := make(chan struct{})
		go func() {
			res, err := s.Exec(ctx, ExecRequest{Command: "ignored", Timeout: 30 * time.Second})
			resultCh <- execOutcome{res: res, err: err}
			close(returned)
		}()
		waitForOrphanReady(t, marker, returned)
		cancel()
		out := awaitExecOutcome(t, resultCh)
		if !errors.Is(out.err, context.Canceled) {
			t.Fatalf("expected context canceled, got res=%#v err=%v", out.res, out.err)
		}
		requireProcessAlive(t, pidfile)
		if !s.Alive() {
			t.Fatal("session should stay alive after cancellation")
		}
	})
}

func TestRunRemoteCancelBoundedByLocalProcessExit(t *testing.T) {
	dir := t.TempDir()
	fake, marker, pidfile := startOrphanPipeFakeSSH(t, dir)
	s := newOrphanPipeSession(fake, dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	returned := make(chan struct{})
	go func() {
		_, _, err := s.runRemoteLocked(ctx, "ignored", nil, io.Discard, io.Discard, 30*time.Second)
		errCh <- err
		close(returned)
	}()
	waitForOrphanReady(t, marker, returned)
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context canceled, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runRemoteLocked blocked after local ssh termination while an orphan held stdout/stderr open")
	}
	requireProcessAlive(t, pidfile)
}

func TestRunSFTPCancelBoundedByLocalProcessExit(t *testing.T) {
	dir := t.TempDir()
	fake, marker, pidfile := startOrphanPipeFakeSSH(t, dir)
	sftp := filepath.Join(dir, "sftp")
	if err := os.Symlink(fake, sftp); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	s := newOrphanPipeSession(fake, dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	returned := make(chan struct{})
	go func() {
		errCh <- s.runSFTPLocked(ctx, "ls\n")
		close(returned)
	}()
	waitForOrphanReady(t, marker, returned)
	cancel()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected sftp error after cancellation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runSFTPLocked blocked after local sftp termination while an orphan held stdout/stderr open")
	}
	requireProcessAlive(t, pidfile)
}
