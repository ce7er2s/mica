package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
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

	"github.com/ce7er2s/mica/internal/auth"
	"github.com/ce7er2s/mica/internal/targets"
	"github.com/ce7er2s/mica/internal/toolerr"
)

type ManagerConfig struct {
	SSHBinary          string
	SSHConfigPath      string
	ExplicitConfig     bool
	RuntimeDir         string
	IdleTTL            time.Duration
	MaxOutputBytes     int
	ConnectTimeout     time.Duration
	AuthRegistry       *auth.Registry
	AuthRegistryLoader func(context.Context) (*auth.Registry, error)
	AskpassPath        string
}

type ConnectOptions struct {
	PreferredAuth string
}

type Manager struct {
	cfg                ManagerConfig
	mu                 sync.Mutex
	sessions           map[string]*Session
	authRegistry       *auth.Registry
	authRegistryLoader func(context.Context) (*auth.Registry, error)
	askpassPath        string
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
	registry := cfg.AuthRegistry
	if registry == nil {
		registry = auth.NewEmptyRegistry()
	}
	askpass := cfg.AskpassPath
	if askpass == "" {
		if exe, err := os.Executable(); err == nil {
			askpass = exe
		}
	}
	m := &Manager{
		cfg:                cfg,
		sessions:           make(map[string]*Session),
		authRegistry:       registry,
		authRegistryLoader: cfg.AuthRegistryLoader,
		askpassPath:        askpass,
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

type authAttempt struct {
	source string
	cred   *auth.Credential
}

func (m *Manager) Connect(ctx context.Context, profile targets.Profile, opts ConnectOptions) (*Session, error) {
	registry := m.authRegistry
	if m.authRegistryLoader != nil {
		loaded, err := m.authRegistryLoader(ctx)
		if err != nil {
			return nil, toolerr.WithDetails("internal_error", "failed to load auth configuration", map[string]any{"error": err.Error()})
		}
		registry = loaded
	}
	creds, err := registry.Candidates(ctx, profile.Alias, profile.AuthChain)
	if err != nil {
		var unknown *auth.UnknownCredentialError
		if errors.As(err, &unknown) {
			return nil, toolerr.WithDetails("invalid_argument", err.Error(), map[string]any{
				"alias":               profile.Alias,
				"unknown_credentials": unknown.Names,
			})
		}
		return nil, toolerr.WithDetails("internal_error", "failed to resolve auth credentials", map[string]any{"error": err.Error()})
	}
	if len(creds) == 0 {
		return nil, toolerr.New("auth_no_candidates", "no authentication candidates available")
	}
	attempts := make([]authAttempt, 0, len(creds))
	for i := range creds {
		c := creds[i]
		attempts = append(attempts, authAttempt{source: c.Name, cred: &c})
	}
	if opts.PreferredAuth != "" {
		matched := false
		for _, attempt := range attempts {
			if attemptMatchesPreferred(attempt, opts.PreferredAuth) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, toolerr.Newf("invalid_argument", "unknown preferred_auth %q", opts.PreferredAuth)
		}
	}
	attempts = reorderAttempts(attempts, opts.PreferredAuth)

	var (
		lastErr   error
		details   []map[string]any
		succeeded *Session
	)
	for _, attempt := range attempts {
		s, err := m.connectAttempt(ctx, profile, attempt, creds)
		if err == nil {
			succeeded = s
			break
		}
		lastErr = err
		entry := map[string]any{"source": attempt.source}
		if attempt.cred != nil && attempt.cred.User != "" {
			entry["user"] = attempt.cred.User
		}
		if te, ok := toolerr.As(err); ok {
			entry["code"] = te.Code
			entry["message"] = te.Message
		} else {
			entry["message"] = err.Error()
		}
		details = append(details, entry)
	}
	if succeeded == nil {
		if len(attempts) == 1 && lastErr != nil {
			return nil, lastErr
		}
		if lastErr == nil {
			lastErr = toolerr.New("auth_no_candidates", "no authentication candidates available")
		}
		return nil, toolerr.WithDetails("auth_failed", "all authentication attempts failed", map[string]any{"attempts": details, "last_error": lastErr.Error()})
	}
	m.mu.Lock()
	m.sessions[succeeded.id] = succeeded
	m.mu.Unlock()
	return succeeded, nil
}

func attemptMatchesPreferred(attempt authAttempt, preferred string) bool {
	if attempt.source == preferred {
		return true
	}
	if attempt.cred != nil && attempt.cred.Name == preferred {
		return true
	}
	if attempt.cred != nil && attempt.cred.Type == preferred {
		return true
	}
	return false
}

func reorderAttempts(attempts []authAttempt, preferred string) []authAttempt {
	if preferred == "" {
		return attempts
	}
	var first, rest []authAttempt
	for _, a := range attempts {
		if attemptMatchesPreferred(a, preferred) {
			first = append(first, a)
		} else {
			rest = append(rest, a)
		}
	}
	return append(first, rest...)
}

func findSudoPassword(cred *auth.Credential, candidates []auth.Credential, user string) []byte {
	if cred != nil {
		if cred.SudoPassword != "" {
			return []byte(cred.SudoPassword)
		}
		if cred.AuthMethod == auth.AuthMethodPassword && cred.Password != "" {
			return []byte(cred.Password)
		}
	}
	for _, c := range candidates {
		if c.User != user {
			continue
		}
		if c.SudoPassword != "" {
			return []byte(c.SudoPassword)
		}
		if c.AuthMethod == auth.AuthMethodPassword && c.Password != "" {
			return []byte(c.Password)
		}
	}
	return nil
}

func (m *Manager) connectAttempt(ctx context.Context, profile targets.Profile, attempt authAttempt, allCreds []auth.Credential) (*Session, error) {
	id, err := newID()
	if err != nil {
		return nil, toolerr.Newf("internal_error", "generate session id: %v", err)
	}
	sock := filepath.Join(m.cfg.RuntimeDir, id+".sock")

	var (
		cleanups []func()
		env      = append([]string(nil), os.Environ()...)
	)
	defer func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}()

	user := profile.User
	authSource := auth.CredentialTypeSSHConfig

	args := []string{}
	if m.cfg.ExplicitConfig && m.cfg.SSHConfigPath != "" {
		args = append(args, "-F", m.cfg.SSHConfigPath)
	}
	args = append(args, "-M", "-S", sock, "-N")

	cred := attempt.cred
	if cred != nil {
		if cred.Name != "" {
			authSource = cred.Name
		} else if cred.Type != "" {
			authSource = cred.Type
		}
		if cred.User != "" {
			user = cred.User
		}
	}
	sudoPassword := findSudoPassword(cred, allCreds, user)
	if cred == nil || cred.AuthMethod == auth.AuthMethodSSHConfig {
		args = append(args, "-o", "BatchMode=yes")
	} else {
		if cred.User != "" {
			args = append(args, "-l", cred.User)
		}
		switch cred.AuthMethod {
		case auth.AuthMethodPublicKey:
			keyPath := cred.PrivateKeyPath
			if cred.PrivateKey != "" {
				tmp, cleanup, err := writeTempSecret(m.cfg.RuntimeDir, "mica-key-*", []byte(cred.PrivateKey))
				if err != nil {
					return nil, toolerr.WithDetails("auth_failed", "failed to prepare private key", map[string]any{"error": err.Error()})
				}
				cleanups = append(cleanups, cleanup)
				keyPath = tmp
			}
			if keyPath == "" {
				return nil, toolerr.New("auth_failed", "publickey credential has no key data or key path")
			}
			args = append(args, "-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes")
		case auth.AuthMethodPassword:
			if cred.Password == "" {
				return nil, toolerr.New("auth_failed", "password credential is empty")
			}
			if m.askpassPath == "" {
				return nil, toolerr.New("auth_failed", "askpass helper path is not available")
			}
			tmp, cleanup, err := writeTempSecret(m.cfg.RuntimeDir, "mica-askpass-*", []byte(cred.Password))
			if err != nil {
				return nil, toolerr.WithDetails("auth_failed", "failed to prepare askpass secret", map[string]any{"error": err.Error()})
			}
			cleanups = append(cleanups, cleanup)
			env = append(env,
				auth.AskpassEnv+"=1",
				auth.AskpassFileEnv+"="+tmp,
				"SSH_ASKPASS="+m.askpassPath,
				"SSH_ASKPASS_REQUIRE=force",
			)
			args = append(args,
				"-o", "BatchMode=no",
				"-o", "PubkeyAuthentication=no",
				"-o", "PreferredAuthentications=password,keyboard-interactive",
				"-o", "NumberOfPasswordPrompts=1",
			)
		default:
			return nil, toolerr.Newf("auth_failed", "unsupported auth method %q", cred.AuthMethod)
		}
	}
	args = append(args, profile.Alias)

	cmd := exec.Command(m.cfg.SSHBinary, args...)
	cmd.Env = env
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	stderr := &safeBuffer{max: 64 * 1024}
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	s := &Session{
		id:                id,
		alias:             profile.Alias,
		user:              user,
		authSource:        authSource,
		sudoPassword:      sudoPassword,
		sshBinary:         m.cfg.SSHBinary,
		sshConfigPath:     m.cfg.SSHConfigPath,
		explicitConfig:    m.cfg.ExplicitConfig,
		controlPath:       sock,
		profile:           profile,
		env:               map[string]string{},
		shells:            make(map[string]*Shell),
		maxOutputBytes:    m.cfg.MaxOutputBytes,
		createdAt:         time.Now(),
		masterDone:        make(chan struct{}),
		masterStderr:      stderr,
		masterCmd:         cmd,
		controlPersistTTL: 600 * time.Second,
	}
	s.lastActivity.Store(time.Now().UnixNano())
	if user == "root" {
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
	return s, nil
}

func writeTempSecret(dir, pattern string, data []byte) (string, func(), error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", nil, err
	}
	path := f.Name()
	cleanup := func() { _ = os.Remove(path) }
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		cleanup()
		return "", nil, err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		cleanup()
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}

func (m *Manager) waitReady(ctx context.Context, s *Session) error {
	deadline := time.NewTimer(m.cfg.ConnectTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-s.masterDone:
			return classifySSHError(s.alias, strings.TrimSpace(s.masterStderr.String()), s.masterWaitErr)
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

func classifySSHError(alias, stderr string, err error) *toolerr.Error {
	details := map[string]any{"alias": alias}
	if stderr != "" {
		details["stderr"] = stderr
	}
	if err != nil {
		details["error"] = err.Error()
	}
	lower := strings.ToLower(stderr)
	switch {
	case strings.Contains(lower, "host key verification failed"),
		strings.Contains(lower, "remote host identification has changed"),
		strings.Contains(lower, "no matching host key type"):
		return toolerr.WithDetails("host_key_verification_failed", "SSH host key verification failed", details)
	case strings.Contains(lower, "permission denied"),
		strings.Contains(lower, "authentication failed"),
		strings.Contains(lower, "too many authentication failures"):
		return toolerr.WithDetails("auth_failed", "SSH authentication failed", details)
	default:
		return toolerr.WithDetails("connection_failed", "SSH connection failed", details)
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
