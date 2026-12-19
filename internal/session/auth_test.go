package session

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ce7er2s/mica/internal/auth"
	"github.com/ce7er2s/mica/internal/targets"
)

func TestReorderAttemptsAndSudoLookup(t *testing.T) {
	attempts := []authAttempt{{source: "ssh_config"}, {source: "vault"}, {source: "static"}}
	reordered := reorderAttempts(attempts, "static")
	if reordered[0].source != "static" || reordered[1].source != "ssh_config" || reordered[2].source != "vault" {
		t.Fatalf("unexpected order: %#v", reordered)
	}
	unchanged := reorderAttempts(attempts, "ssh_config")
	if unchanged[0].source != "ssh_config" {
		t.Fatalf("unexpected order for ssh_config: %#v", unchanged)
	}

	creds := []auth.Credential{
		{User: "admin", AuthMethod: "password", Password: "login", SudoPassword: "sudo"},
		{User: "deploy", AuthMethod: "password", Password: "same"},
	}
	if got := string(findSudoPassword(nil, creds, "admin")); got != "sudo" {
		t.Fatalf("unexpected sudo password: %q", got)
	}
	if got := string(findSudoPassword(nil, creds, "deploy")); got != "same" {
		t.Fatalf("unexpected fallback sudo password: %q", got)
	}
	if got := findSudoPassword(nil, creds, "unknown"); got != nil {
		t.Fatalf("expected nil, got %q", got)
	}
}

func TestConnectFallsBackToStaticPassword(t *testing.T) {
	dir := t.TempDir()
	fakeSSH := filepath.Join(dir, "fake-ssh")
	logPath := filepath.Join(dir, "ssh.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> ` + shellQuote(logPath) + `
sock=""
check=0
exitcheck=0
master=0
while [ $# -gt 0 ]; do
  case "$1" in
    -S) shift; sock="$1" ;;
    -O) shift; [ "$1" = "check" ] && check=1; [ "$1" = "exit" ] && exitcheck=1 ;;
    -M) master=1 ;;
  esac
  shift
done
[ "$exitcheck" = "1" ] && exit 0
if [ "$check" = "1" ]; then
  [ -f "$sock" ] && exit 0
  exit 1
fi
if [ "$master" = "1" ]; then
  if [ "${REMOTE_MCP_ASKPASS}" = "1" ]; then
    sleep 0.05
    printf 'askpass-pw=%s\n' "$(cat "$REMOTE_MCP_ASKPASS_FILE" 2>/dev/null)" >> ` + shellQuote(logPath) + `
    : > "$sock"
    sleep 30
    exit 0
  fi
  echo "Permission denied (publickey)." >&2
  exit 255
fi
exit 1
`
	if err := os.WriteFile(fakeSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	authFile := filepath.Join(dir, "auth.yaml")
	if err := os.WriteFile(authFile, []byte("fake:\n  credentials:\n    - user: admin\n      password: pw\n      sudo_password: sp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	chain := &auth.Chain{StaticPath: authFile}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	manager, err := NewManager(ctx, ManagerConfig{
		SSHBinary:      fakeSSH,
		RuntimeDir:     filepath.Join(dir, "run"),
		ConnectTimeout: 3 * time.Second,
		AuthChain:      chain,
		AskpassPath:    "/bin/true",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.CloseAll()

	profile := targets.Profile{Alias: "fake", User: "root"}
	s, err := manager.Connect(ctx, profile, ConnectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if s.User() != "admin" || s.AuthSource() != "static" {
		t.Fatalf("unexpected session: user=%q source=%q", s.User(), s.AuthSource())
	}
	if string(s.sudoPassword) != "sp" {
		t.Fatalf("unexpected sudo password: %q", s.sudoPassword)
	}
	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logData)
	if !strings.Contains(logText, "askpass-pw=pw") {
		t.Fatalf("askpass helper did not receive password:\n%s", logText)
	}
	if !strings.Contains(logText, "-l admin") || !strings.Contains(logText, "PubkeyAuthentication=no") {
		t.Fatalf("unexpected master args:\n%s", logText)
	}
	if strings.Contains(logText, "ControlPersist") {
		t.Fatalf("master args must not use ControlPersist with -N:\n%s", logText)
	}
	if _, err := manager.Disconnect(s.ID()); err != nil {
		t.Fatal(err)
	}
}
