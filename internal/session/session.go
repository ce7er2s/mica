package session

import (
	"context"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ce7er2s/mica/internal/targets"
)

type Capabilities struct {
	SFTP bool `json:"sftp"`
	Tar  bool `json:"tar"`
	Gzip bool `json:"gzip"`
	Zstd bool `json:"zstd"`
}

type SessionSummary struct {
	SessionID      string    `json:"session_id"`
	Alias          string    `json:"alias"`
	User           string    `json:"user"`
	Cwd            *string   `json:"cwd"`
	CreatedAt      time.Time `json:"created_at"`
	LastActivityAt time.Time `json:"last_activity_at"`
	ShellCount     int       `json:"shell_count"`
}

type Session struct {
	id             string
	alias          string
	user           string
	authSource     string
	sudoPassword   []byte
	sshBinary      string
	sshConfigPath  string
	explicitConfig bool
	controlPath    string
	profile        targets.Profile

	masterCmd     *exec.Cmd
	masterDone    chan struct{}
	masterWaitErr error
	masterStderr  *safeBuffer
	exited        atomic.Bool

	controlPersistTTL time.Duration
	createdAt         time.Time
	lastActivity      atomic.Int64
	closed            atomic.Bool

	mu             sync.Mutex
	cwd            string
	remoteHome     string
	env            map[string]string
	isRoot         *bool
	capabilities   Capabilities
	sftpProbed     bool
	toolsProbed    bool
	maxOutputBytes int

	shellMu sync.Mutex
	shells  map[string]*Shell
}

func (s *Session) ID() string               { return s.id }
func (s *Session) Alias() string            { return s.alias }
func (s *Session) User() string             { return s.user }
func (s *Session) AuthSource() string       { return s.authSource }
func (s *Session) Profile() targets.Profile { return s.profile }
func (s *Session) CreatedAt() time.Time     { return s.createdAt }
func (s *Session) Alive() bool              { return !s.closed.Load() && !s.exited.Load() }

func (s *Session) LastActivityAt() time.Time {
	return time.Unix(0, s.lastActivity.Load())
}

func (s *Session) touch() {
	s.lastActivity.Store(time.Now().UnixNano())
}

func (s *Session) expired(ttl time.Duration) bool {
	if ttl <= 0 {
		return false
	}
	return time.Since(s.LastActivityAt()) > ttl
}

func (s *Session) Cwd() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cwd == "" {
		return nil
	}
	v := s.cwd
	return &v
}

func (s *Session) IsRoot() *bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isRoot == nil {
		return nil
	}
	v := *s.isRoot
	return &v
}

func (s *Session) Capabilities() Capabilities {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.capabilities
}

func (s *Session) Summary() SessionSummary {
	return SessionSummary{
		SessionID:      s.id,
		Alias:          s.alias,
		User:           s.user,
		Cwd:            s.Cwd(),
		CreatedAt:      s.createdAt,
		LastActivityAt: s.LastActivityAt(),
		ShellCount:     len(s.ShellInfos()),
	}
}

func (s *Session) sshArgs(args ...string) []string {
	out := []string{}
	if s.explicitConfig && s.sshConfigPath != "" {
		out = append(out, "-F", s.sshConfigPath)
	}
	out = append(out, args...)
	return out
}

func (s *Session) killMaster() {
	if s.masterCmd != nil && s.masterCmd.Process != nil {
		_ = syscall.Kill(-s.masterCmd.Process.Pid, syscall.SIGKILL)
		_ = s.masterCmd.Process.Kill()
	}
}

func (s *Session) Close() int {
	if !s.closed.CompareAndSwap(false, true) {
		return 0
	}
	closedShells := s.closeShells()
	if !s.exited.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		args := s.sshArgs("-S", s.controlPath, "-O", "exit", s.alias)
		_ = exec.CommandContext(ctx, s.sshBinary, args...).Run()
		cancel()
		if !s.exited.Load() {
			s.killMaster()
		}
		select {
		case <-s.masterDone:
		case <-time.After(2 * time.Second):
		}
	}
	_ = os.Remove(s.controlPath)
	return closedShells
}
