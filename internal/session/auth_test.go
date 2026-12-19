package session

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ce7er2s/mica/internal/auth"
	"github.com/ce7er2s/mica/internal/targets"
	"github.com/ce7er2s/mica/internal/toolerr"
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
		{User: "admin", AuthMethod: auth.AuthMethodPassword, Password: "login", SudoPassword: "sudo"},
		{User: "deploy", AuthMethod: auth.AuthMethodPassword, Password: "same"},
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
	chain := auth.NewChain(
		auth.NewSSHConfigProvider(),
		auth.NewStaticProvider(authFile),
	)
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

type fakeSessionProvider struct {
	name  string
	creds []auth.Credential
}

func (p fakeSessionProvider) Name() string { return p.name }

func (p fakeSessionProvider) Candidates(context.Context, string) []auth.Credential {
	out := make([]auth.Credential, len(p.creds))
	copy(out, p.creds)
	return out
}

func fakeSSHScript(t *testing.T, successUser string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	fakeSSH := filepath.Join(dir, "fake-ssh")
	logPath := filepath.Join(dir, "ssh.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> ` + shellQuote(logPath) + `
sock=""
check=0
exitcheck=0
master=0
user=""
while [ $# -gt 0 ]; do
  case "$1" in
    -S) shift; sock="$1" ;;
    -O) shift; [ "$1" = "check" ] && check=1; [ "$1" = "exit" ] && exitcheck=1 ;;
    -M) master=1 ;;
    -l) shift; user="$1" ;;
  esac
  shift
done
[ "$exitcheck" = "1" ] && exit 0
if [ "$check" = "1" ]; then
  [ -f "$sock" ] && exit 0
  exit 1
fi
if [ "$master" = "1" ]; then
  if [ "$user" = ` + shellQuote(successUser) + ` ]; then
    sleep 0.05
    printf 'askpass-pw=%s\n' "$(cat "$REMOTE_MCP_ASKPASS_FILE" 2>/dev/null)" >> ` + shellQuote(logPath) + `
    : > "$sock"
    sleep 30
    exit 0
  fi
  echo "Permission denied (publickey,password)." >&2
  exit 255
fi
exit 1
`
	if err := os.WriteFile(fakeSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return fakeSSH, logPath
}

func TestConnectRetriesInjectedCandidatesInOrder(t *testing.T) {
	fakeSSH, logPath := fakeSSHScript(t, "good")
	dir := filepath.Dir(fakeSSH)
	chain := auth.NewChain(
		fakeSessionProvider{name: "first", creds: []auth.Credential{{
			User: "bad", AuthMethod: auth.AuthMethodPassword, Password: "badpw",
		}}},
		fakeSessionProvider{name: "second", creds: []auth.Credential{{
			User: "good", AuthMethod: auth.AuthMethodPassword, Password: "goodpw", SudoPassword: "goodsudo",
		}}},
	)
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

	s, err := manager.Connect(ctx, targets.Profile{Alias: "fake", User: "root"}, ConnectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if s.User() != "good" || s.AuthSource() != "second" {
		t.Fatalf("unexpected session: user=%q source=%q", s.User(), s.AuthSource())
	}
	if string(s.sudoPassword) != "goodsudo" {
		t.Fatalf("unexpected sudo password: %q", s.sudoPassword)
	}
	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logData)
	badIdx := strings.Index(logText, "-l bad")
	goodIdx := strings.Index(logText, "-l good")
	if badIdx < 0 || goodIdx < 0 || badIdx > goodIdx {
		t.Fatalf("expected attempts in injected order (bad then good):\n%s", logText)
	}
	if _, err := manager.Disconnect(s.ID()); err != nil {
		t.Fatal(err)
	}
}

func TestConnectPreferredAuthReordersInjectedCandidates(t *testing.T) {
	fakeSSH, logPath := fakeSSHScript(t, "good")
	dir := filepath.Dir(fakeSSH)
	chain := auth.NewChain(
		fakeSessionProvider{name: "first", creds: []auth.Credential{{
			User: "bad", AuthMethod: auth.AuthMethodPassword, Password: "badpw",
		}}},
		fakeSessionProvider{name: "second", creds: []auth.Credential{{
			User: "good", AuthMethod: auth.AuthMethodPassword, Password: "goodpw",
		}}},
	)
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

	s, err := manager.Connect(ctx, targets.Profile{Alias: "fake", User: "root"}, ConnectOptions{PreferredAuth: "second"})
	if err != nil {
		t.Fatal(err)
	}
	if s.User() != "good" || s.AuthSource() != "second" {
		t.Fatalf("unexpected session: user=%q source=%q", s.User(), s.AuthSource())
	}
	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logData)
	if strings.Contains(logText, "-l bad") {
		t.Fatalf("preferred_auth should skip earlier candidate:\n%s", logText)
	}
	if !strings.Contains(logText, "-l good") {
		t.Fatalf("expected preferred candidate attempt:\n%s", logText)
	}
	if _, err := manager.Disconnect(s.ID()); err != nil {
		t.Fatal(err)
	}
}

func TestManagerDoesNotReadAuthEnv(t *testing.T) {
	var vaultRequests atomic.Int32
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vaultRequests.Add(1)
		http.NotFound(w, r)
	}))
	defer vault.Close()

	fakeSSH, logPath := fakeSSHScript(t, "good")
	dir := filepath.Dir(fakeSSH)
	authFile := filepath.Join(dir, "auth.yaml")
	if err := os.WriteFile(authFile, []byte("fake:\n  user: good\n  password: goodpw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VAULT_ADDR", vault.URL)
	t.Setenv("VAULT_TOKEN", "tok")
	t.Setenv("VAULT_SSH_PREFIX", "secret/ssh")
	t.Setenv("MICA_AUTH_FILE", authFile)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	manager, err := NewManager(ctx, ManagerConfig{
		SSHBinary:      fakeSSH,
		RuntimeDir:     filepath.Join(dir, "run"),
		ConnectTimeout: 3 * time.Second,
		AuthChain:      auth.NewChain(auth.NewSSHConfigProvider()),
		AskpassPath:    "/bin/true",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.CloseAll()

	if _, err := manager.Connect(ctx, targets.Profile{Alias: "fake", User: "root"}, ConnectOptions{}); err == nil {
		t.Fatal("expected connect to fail with only the injected native provider")
	}
	if n := vaultRequests.Load(); n != 0 {
		t.Fatalf("manager unexpectedly queried Vault from env: %d requests", n)
	}
	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logData), "-l good") {
		t.Fatalf("manager unexpectedly used static auth file from env:\n%s", logData)
	}
}

func TestConnectReloadsAuthChainFromLoader(t *testing.T) {
	fakeSSH, _ := fakeSSHScript(t, "good")
	dir := filepath.Dir(fakeSSH)
	var calls int
	badChain := auth.NewChain(fakeSessionProvider{name: "bad", creds: []auth.Credential{{
		User: "bad", AuthMethod: auth.AuthMethodPassword, Password: "badpw",
	}}})
	goodChain := auth.NewChain(fakeSessionProvider{name: "good", creds: []auth.Credential{{
		User: "good", AuthMethod: auth.AuthMethodPassword, Password: "goodpw",
	}}})
	emptyChain := auth.NewChain()
	chains := []*auth.Chain{badChain, goodChain, emptyChain}
	loader := func(context.Context) (*auth.Chain, error) {
		c := chains[calls]
		calls++
		return c, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	manager, err := NewManager(ctx, ManagerConfig{
		SSHBinary:       fakeSSH,
		RuntimeDir:      filepath.Join(dir, "run"),
		ConnectTimeout:  3 * time.Second,
		AuthChainLoader: loader,
		AskpassPath:     "/bin/true",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.CloseAll()

	if _, err := manager.Connect(ctx, targets.Profile{Alias: "fake", User: "root"}, ConnectOptions{}); err == nil {
		t.Fatal("expected first connect to fail with bad chain")
	}
	s, err := manager.Connect(ctx, targets.Profile{Alias: "fake", User: "root"}, ConnectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if s.User() != "good" || s.AuthSource() != "good" {
		t.Fatalf("unexpected reloaded session: user=%q source=%q", s.User(), s.AuthSource())
	}
	if _, err := manager.Disconnect(s.ID()); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Connect(ctx, targets.Profile{Alias: "fake", User: "root"}, ConnectOptions{}); err == nil {
		t.Fatal("expected auth_no_candidates error for empty chain")
	} else if te, ok := toolerr.As(err); !ok || te.Code != "auth_no_candidates" {
		t.Fatalf("unexpected error: %v", err)
	}
}
