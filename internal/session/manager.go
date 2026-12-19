package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ce7er2s/mica/internal/targets"
	"github.com/ce7er2s/mica/internal/toolerr"
)

type ManagerConfig struct {
	SSHBinary      string
	SSHConfigPath  string
	ExplicitConfig bool
	RuntimeDir     string
	IdleTTL        time.Duration
	MaxOutputBytes int
	ConnectTimeout time.Duration
}

type Manager struct {
	cfg      ManagerConfig
	mu       sync.Mutex
	sessions map[string]*Session
}

func NewManager(ctx context.Context, cfg ManagerConfig) (*Manager, error) {
	if cfg.SSHBinary == "" {
		cfg.SSHBinary = "ssh"
	}
	if cfg.RuntimeDir == "" {
		cfg.RuntimeDir = defaultRuntimeDir()
	}
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = 600 * time.Second
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = 1 << 20
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 20 * time.Second
	}
	if err := os.MkdirAll(cfg.RuntimeDir, 0o700); err != nil {
		return nil, fmt.Errorf("create runtime dir: %w", err)
	}
	m := &Manager{
		cfg:      cfg,
		sessions: make(map[string]*Session),
	}
	go m.cleanupLoop(ctx)
	return m, nil
}

func defaultRuntimeDir() string {
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		return filepath.Join(xdg, "mica")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), "mica")
	}
	return filepath.Join(home, ".local", "run", "mica")
}

func (m *Manager) cleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.cleanupExpired()
		}
	}
}

func (m *Manager) cleanupExpired() {
	if m.cfg.IdleTTL <= 0 {
		return
	}
	m.mu.Lock()
	var expired []string
	for id, s := range m.sessions {
		if s.expired(m.cfg.IdleTTL) {
			expired = append(expired, id)
		}
	}
	m.mu.Unlock()
	for _, id := range expired {
		_, _ = m.Disconnect(id)
	}
}

func (m *Manager) Connect(ctx context.Context, profile targets.Profile) (*Session, error) {
	id, err := newID()
	if err != nil {
		return nil, toolerr.Newf("internal_error", "generate session id: %v", err)
	}
	sock := filepath.Join(m.cfg.RuntimeDir, id+".sock")

	args := []string{}
	if m.cfg.ExplicitConfig && m.cfg.SSHConfigPath != "" {
		args = append(args, "-F", m.cfg.SSHConfigPath)
	}
	args = append(args, "-M", "-S", sock, "-N", "-o", "BatchMode=yes", "-o", "ControlPersist=600", profile.Alias)

	cmd := exec.Command(m.cfg.SSHBinary, args...)
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	stderr := &safeBuffer{max: 64 * 1024}
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	s := &Session{
		id:                id,
		alias:             profile.Alias,
		user:              profile.User,
		authSource:        "ssh_config",
		sshBinary:         m.cfg.SSHBinary,
		sshConfigPath:     m.cfg.SSHConfigPath,
		explicitConfig:    m.cfg.ExplicitConfig,
		controlPath:       sock,
		profile:           profile,
		env:               map[string]string{},
		maxOutputBytes:    m.cfg.MaxOutputBytes,
		createdAt:         time.Now(),
		masterDone:        make(chan struct{}),
		masterStderr:      stderr,
		masterCmd:         cmd,
		controlPersistTTL: 600 * time.Second,
	}
	s.lastActivity.Store(time.Now().UnixNano())
	if profile.User == "root" {
		v := true
		s.isRoot = &v
	}

	if err := cmd.Start(); err != nil {
		return nil, toolerr.WithDetails("connection_failed", "failed to start ssh", map[string]any{"alias": profile.Alias, "error": err.Error()})
	}
	go func() {
		err := cmd.Wait()
		s.masterWaitErr = err
		s.exited.Store(true)
		close(s.masterDone)
	}()

	if err := m.waitReady(ctx, s); err != nil {
		_ = os.Remove(sock)
		s.killMaster()
		return nil, err
	}

	m.mu.Lock()
	m.sessions[id] = s
	m.mu.Unlock()
	return s, nil
}

func (m *Manager) waitReady(ctx context.Context, s *Session) error {
	deadline := time.NewTimer(m.cfg.ConnectTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-s.masterDone:
			msg := strings.TrimSpace(s.masterStderr.String())
			details := map[string]any{"alias": s.alias}
			if msg != "" {
				details["stderr"] = msg
			}
			if s.masterWaitErr != nil {
				details["error"] = s.masterWaitErr.Error()
			}
			return toolerr.WithDetails("connection_failed", "SSH connection failed", details)
		case <-ctx.Done():
			s.killMaster()
			return ctx.Err()
		case <-deadline.C:
			s.killMaster()
			return toolerr.WithDetails("connection_failed", "timed out waiting for SSH connection", map[string]any{"alias": s.alias, "stderr": strings.TrimSpace(s.masterStderr.String())})
		case <-ticker.C:
			if _, err := os.Stat(s.controlPath); err != nil {
				continue
			}
			if m.checkMaster(s) {
				return nil
			}
		}
	}
}

func (m *Manager) checkMaster(s *Session) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	args := []string{}
	if m.cfg.ExplicitConfig && m.cfg.SSHConfigPath != "" {
		args = append(args, "-F", m.cfg.SSHConfigPath)
	}
	args = append(args, "-S", s.controlPath, "-O", "check", s.alias)
	cmd := exec.CommandContext(ctx, m.cfg.SSHBinary, args...)
	if err := cmd.Run(); err != nil {
		return false
	}
	return true
}

func (m *Manager) Get(id string) (*Session, error) {
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	if s == nil {
		return nil, toolerr.New("session_not_found", "session not found")
	}
	if s.expired(m.cfg.IdleTTL) {
		_, _ = m.Disconnect(id)
		return nil, toolerr.New("session_expired", "session expired")
	}
	if !s.Alive() {
		return nil, toolerr.New("session_dead", "session transport is no longer alive")
	}
	s.touch()
	return s, nil
}

func (m *Manager) Disconnect(id string) (int, error) {
	m.mu.Lock()
	s := m.sessions[id]
	if s != nil {
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	if s == nil {
		return 0, toolerr.New("session_not_found", "session not found")
	}
	return s.Close(), nil
}

func (m *Manager) List() []SessionSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SessionSummary, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s.Summary())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (m *Manager) CloseAll() {
	m.mu.Lock()
	list := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, s)
	}
	m.sessions = make(map[string]*Session)
	m.mu.Unlock()
	for _, s := range list {
		_ = s.Close()
	}
}

func (m *Manager) IdleTTL() time.Duration { return m.cfg.IdleTTL }

type safeBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
	max int
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remaining := b.max - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
		}
		b.buf.Write(p)
	}
	return len(p), nil
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	hexStr := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", hexStr[0:8], hexStr[8:12], hexStr[12:16], hexStr[16:20], hexStr[20:32]), nil
}
