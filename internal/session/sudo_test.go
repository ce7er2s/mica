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
	"github.com/ce7er2s/mica/internal/toolerr"
)

func fakeSudoSession(t *testing.T) *Session {
	t.Helper()
	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	sudoScript := `#!/bin/sh
if [ "$1" = "-n" ]; then
  shift
  if [ "$1" = "true" ]; then
    [ "$FAKE_SUDO_CACHED" = "1" ] && exit 0
    exit 1
  fi
  [ "$1" = "--" ] && shift
  exec "$@"
fi
if [ "$1" = "-S" ]; then
  shift
  if [ "$1" = "-p" ]; then shift 2; fi
  [ "$1" = "--" ] && shift
  IFS= read -r pw
  if [ "$pw" != "pw" ]; then
    echo "Sorry, try again." >&2
    exit 1
  fi
  exec "$@"
fi
exec "$@"
`
	if err := os.WriteFile(filepath.Join(fakeBin, "sudo"), []byte(sudoScript), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeSSH := filepath.Join(dir, "fake-ssh")
	sshScript := `#!/bin/sh
for last do :; done
PATH=` + shellQuote(fakeBin) + `:"$PATH" exec sh -c "$last"
`
	if err := os.WriteFile(fakeSSH, []byte(sshScript), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &Session{
		id:             "sess",
		alias:          "fake",
		user:           "admin",
		authSource:     "static",
		sudoPassword:   []byte("pw"),
		sshBinary:      fakeSSH,
		controlPath:    filepath.Join(dir, "control.sock"),
		env:            map[string]string{},
		maxOutputBytes: 1 << 20,
		shells:         map[string]*Shell{},
		profile:        targets.Profile{TransferMode: "stream"},
	}
	s.lastActivity.Store(time.Now().UnixNano())
	return s
}

func TestExecSudoModes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	s := fakeSudoSession(t)
	res, err := s.Exec(ctx, ExecRequest{Command: "echo ok", HandleSudo: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.SudoMode != "password" || res.Stdout != "ok\n" || res.ExitCode == nil || *res.ExitCode != 0 {
		t.Fatalf("unexpected result: %#v", res)
	}

	t.Setenv("FAKE_SUDO_CACHED", "1")
	res, err = s.Exec(ctx, ExecRequest{Command: "echo cached", HandleSudo: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.SudoMode != "cached" || res.Stdout != "cached\n" {
		t.Fatalf("unexpected cached result: %#v", res)
	}
	t.Setenv("FAKE_SUDO_CACHED", "0")

	s.sudoPassword = []byte("wrong")
	if _, err := s.Exec(ctx, ExecRequest{Command: "echo bad", HandleSudo: true}); err == nil {
		t.Fatal("expected sudo_auth_failed")
	} else if te, ok := toolerr.As(err); !ok || te.Code != "sudo_auth_failed" {
		t.Fatalf("unexpected error: %v", err)
	}

	s.sudoPassword = nil
	if _, err := s.Exec(ctx, ExecRequest{Command: "echo nopw", HandleSudo: true}); err == nil {
		t.Fatal("expected sudo_credentials_unavailable")
	} else if te, ok := toolerr.As(err); !ok || te.Code != "sudo_credentials_unavailable" {
		t.Fatalf("unexpected error: %v", err)
	}

	s.user = "root"
	res, err = s.Exec(ctx, ExecRequest{Command: "echo root", HandleSudo: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.SudoMode != "none" || res.Stdout != "root\n" {
		t.Fatalf("unexpected root result: %#v", res)
	}
}

func TestShellSudoInjection(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not installed")
	}
	cmd := exec.Command("sh", "-c", `sleep 0.05; printf '[sudo] password for admin: '; IFS= read -r pw; if [ "$pw" = "pw" ]; then printf 'OK:%s\n' "$pw"; else printf 'FAIL\n'; fi`)
	sh, err := newShellWithSudo("shell-sudo", cmd, nil, 80, 24, 4096, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close(true)
	if _, armed, err := sh.Write("", true); err != nil || !armed {
		t.Fatalf("expected sudo armed: armed=%v err=%v", armed, err)
	}
	ctx := context.Background()
	var got strings.Builder
	var events []ShellEvent
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, closed, evs, _, err := sh.Read(ctx, 100*time.Millisecond, 4096)
		if err != nil {
			t.Fatal(err)
		}
		got.WriteString(data)
		events = append(events, evs...)
		if strings.Contains(got.String(), "OK:pw") || closed {
			break
		}
	}
	if !strings.Contains(got.String(), "OK:pw") {
		t.Fatalf("unexpected output: %q", got.String())
	}
	foundEvent := false
	for _, ev := range events {
		if ev.Type == "sudo_password_injected" {
			foundEvent = true
		}
	}
	if !foundEvent {
		t.Fatalf("missing sudo_password_injected event: %#v", events)
	}
}

func TestLooksLikeSudoPrompt(t *testing.T) {
	if !looksLikeSudoPrompt("[sudo] password for admin: ") {
		t.Fatal("expected default sudo prompt match")
	}
	if !looksLikeSudoPrompt("Password for user:") {
		t.Fatal("expected password-for prompt match")
	}
	if looksLikeSudoPrompt("user@host's password:") {
		t.Fatal("ssh password prompt must not match sudo prompt")
	}
}
