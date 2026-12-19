package session

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"

	"github.com/ce7er2s/mica/internal/toolerr"
)

type ShellInfo struct {
	ShellID string `json:"shell_id"`
	Cols    uint32 `json:"cols"`
	Rows    uint32 `json:"rows"`
	Closed  bool   `json:"closed"`
}

type ShellEvent struct {
	Type    string  `json:"type"`
	Message *string `json:"message,omitempty"`
}

type Shell struct {
	id      string
	session *Session

	writeMu sync.Mutex
	mu      sync.Mutex
	ptmx    *os.File
	cmd     *exec.Cmd
	cols    uint32
	rows    uint32
	closed  bool
	waitErr error
	status  *int32

	buf          []byte
	maxBuffer    int
	events       []ShellEvent
	sudoPassword []byte
	sudoArmed    bool
	sudoAwaiting bool
	scanBuf      []byte
	notify       chan struct{}
	done         chan struct{}
}

func (s *Session) OpenShell(ctx context.Context, cols, rows uint32) (*Shell, error) {
	if !s.Alive() {
		return nil, toolerr.New("session_dead", "session transport is no longer alive")
	}
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	id, err := newID()
	if err != nil {
		return nil, toolerr.Newf("internal_error", "generate shell id: %v", err)
	}
	args := s.sshArgs("-tt", "-S", s.controlPath, "-o", "BatchMode=yes", s.alias)
	cmd := exec.Command(s.sshBinary, args...)
	cmd.Env = withDefaultTerm(os.Environ())
	sh, err := newShellWithSudo(id, cmd, s, cols, rows, 1<<20, s.sudoPassword)
	if err != nil {
		return nil, toolerr.WithDetails("exec_failed", "failed to start shell", map[string]any{"error": err.Error()})
	}
	s.shellMu.Lock()
	if s.shells == nil {
		s.shells = make(map[string]*Shell)
	}
	s.shells[id] = sh
	s.shellMu.Unlock()
	s.touch()
	return sh, nil
}

func withDefaultTerm(env []string) []string {
	for _, kv := range env {
		if len(kv) >= 5 && kv[:5] == "TERM=" {
			return env
		}
	}
	return append(env, "TERM=xterm-256color")
}

func newShell(id string, cmd *exec.Cmd, sess *Session, cols, rows uint32, maxBuffer int) (*Shell, error) {
	return newShellWithSudo(id, cmd, sess, cols, rows, maxBuffer, nil)
}

func newShellWithSudo(id string, cmd *exec.Cmd, sess *Session, cols, rows uint32, maxBuffer int, sudoPassword []byte) (*Shell, error) {
	if maxBuffer <= 0 {
		maxBuffer = 1 << 20
	}
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		return nil, err
	}
	sh := &Shell{
		id:           id,
		session:      sess,
		ptmx:         ptmx,
		cmd:          cmd,
		cols:         cols,
		rows:         rows,
		maxBuffer:    maxBuffer,
		sudoPassword: append([]byte(nil), sudoPassword...),
		notify:       make(chan struct{}, 1),
		done:         make(chan struct{}),
	}
	go sh.readLoop()
	return sh, nil
}

func (s *Shell) ID() string { return s.id }

func (s *Shell) readLoop() {
	defer close(s.done)
	tmp := make([]byte, 4096)
	for {
		n, err := s.ptmx.Read(tmp)
		if n > 0 {
			s.appendOutput(tmp[:n])
		}
		if err != nil {
			break
		}
	}
	err := s.cmd.Wait()
	s.finish(err)
	_ = s.ptmx.Close()
}

func (s *Shell) appendOutput(p []byte) {
	inject := false
	s.mu.Lock()
	s.buf = append(s.buf, p...)
	if len(s.buf) > s.maxBuffer {
		drop := len(s.buf) - s.maxBuffer
		s.buf = append([]byte(nil), s.buf[drop:]...)
	}
	if len(s.sudoPassword) > 0 {
		if s.sudoArmed || s.sudoAwaiting {
			s.scanBuf = append(s.scanBuf, p...)
			if len(s.scanBuf) > 4096 {
				s.scanBuf = append([]byte(nil), s.scanBuf[len(s.scanBuf)-4096:]...)
			}
			if looksLikeSudoPrompt(string(s.scanBuf)) {
				if s.sudoArmed {
					s.sudoArmed = false
					s.sudoAwaiting = true
					s.scanBuf = nil
					inject = true
				} else if s.sudoAwaiting {
					s.sudoAwaiting = false
					s.scanBuf = nil
					msg := "sudo prompt repeated after password submission"
					s.events = append(s.events, ShellEvent{Type: "sudo_auth_failed", Message: &msg})
				}
			}
		}
	}
	s.mu.Unlock()
	if inject {
		s.writeMu.Lock()
		_, _ = s.ptmx.Write(append(append([]byte(nil), s.sudoPassword...), '\n'))
		s.writeMu.Unlock()
		s.pushEvent(ShellEvent{Type: "sudo_password_injected"})
	}
	s.signal()
}

func looksLikeSudoPrompt(s string) bool {
	lower := strings.ToLower(s)
	if strings.Contains(lower, "[sudo] password for") || strings.Contains(lower, "sudo password") {
		return true
	}
	for _, line := range strings.Split(lower, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "password for ") && strings.HasSuffix(t, ":") {
			return true
		}
	}
	return false
}

func (s *Shell) finish(err error) {
	s.mu.Lock()
	s.closed = true
	s.waitErr = err
	if err == nil {
		v := int32(0)
		s.status = &v
	} else {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			v := int32(ee.ExitCode())
			s.status = &v
		}
	}
	s.mu.Unlock()
	s.signal()
}

func (s *Shell) signal() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

func (s *Shell) Info() ShellInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ShellInfo{ShellID: s.id, Cols: s.cols, Rows: s.rows, Closed: s.closed}
}

func (s *Shell) Write(data string, handleSudo bool) (uint32, bool, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, false, toolerr.New("shell_closed", "shell channel is closed")
	}
	sudoArmed := false
	noCredentialsEvent := false
	if handleSudo {
		if len(s.sudoPassword) > 0 {
			s.sudoArmed = true
			s.sudoAwaiting = false
			s.scanBuf = nil
			sudoArmed = true
		} else {
			noCredentialsEvent = true
		}
	}
	s.mu.Unlock()

	s.writeMu.Lock()
	n, err := s.ptmx.Write([]byte(data))
	s.writeMu.Unlock()
	if err != nil {
		return 0, false, toolerr.WithDetails("exec_failed", "write to shell failed", map[string]any{"error": err.Error()})
	}
	s.touch()
	if noCredentialsEvent {
		msg := "sudo credentials are not configured for this shell"
		s.pushEvent(ShellEvent{Type: "sudo_credentials_unavailable", Message: &msg})
	}
	return uint32(n), sudoArmed, nil
}

func (s *Shell) Read(ctx context.Context, timeout time.Duration, maxBytes int) (string, bool, []ShellEvent, *int32, error) {
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		s.mu.Lock()
		if len(s.buf) > 0 {
			n := len(s.buf)
			if n > maxBytes {
				n = maxBytes
			}
			data := append([]byte(nil), s.buf[:n]...)
			s.buf = append([]byte(nil), s.buf[n:]...)
			closed := s.closed
			status := copyInt32Ptr(s.status)
			events := s.drainEventsLocked()
			s.mu.Unlock()
			s.touch()
			return string(data), closed, events, status, nil
		}
		if len(s.events) > 0 {
			events := s.drainEventsLocked()
			closed := s.closed
			status := copyInt32Ptr(s.status)
			s.mu.Unlock()
			s.touch()
			return "", closed, events, status, nil
		}
		if s.closed {
			status := copyInt32Ptr(s.status)
			s.mu.Unlock()
			s.touch()
			return "", true, nil, status, nil
		}
		s.mu.Unlock()

		select {
		case <-s.notify:
		case <-timer.C:
			return "", false, nil, nil, nil
		case <-ctx.Done():
			return "", false, nil, nil, ctx.Err()
		}
	}
}

func (s *Shell) pushEvent(ev ShellEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	s.signal()
}

func (s *Shell) drainEventsLocked() []ShellEvent {
	if len(s.events) == 0 {
		return nil
	}
	out := append([]ShellEvent(nil), s.events...)
	s.events = nil
	return out
}

func copyInt32Ptr(p *int32) *int32 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func (s *Shell) Resize(cols, rows uint32) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return toolerr.New("shell_closed", "shell channel is closed")
	}
	ptmx := s.ptmx
	s.mu.Unlock()
	if err := pty.Setsize(ptmx, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)}); err != nil {
		return toolerr.WithDetails("exec_failed", "resize shell failed", map[string]any{"error": err.Error()})
	}
	s.mu.Lock()
	s.cols = cols
	s.rows = rows
	s.mu.Unlock()
	s.touch()
	return nil
}

func (s *Shell) Close(force bool) error {
	s.mu.Lock()
	if s.closed && s.isDone() {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ptmx := s.ptmx
	cmd := s.cmd
	s.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		sig := syscall.SIGTERM
		if force {
			sig = syscall.SIGKILL
		}
		_ = syscall.Kill(-cmd.Process.Pid, sig)
		_ = cmd.Process.Signal(sig)
	}
	if ptmx != nil {
		_ = ptmx.Close()
	}
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
	}
	s.touch()
	return nil
}

func (s *Shell) isDone() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *Shell) touch() {
	if s.session != nil {
		s.session.touch()
	}
}

func (s *Session) getShell(id string) (*Shell, bool) {
	s.shellMu.Lock()
	defer s.shellMu.Unlock()
	sh, ok := s.shells[id]
	return sh, ok
}

func (s *Session) ShellInfos() []ShellInfo {
	s.shellMu.Lock()
	defer s.shellMu.Unlock()
	out := make([]ShellInfo, 0, len(s.shells))
	for _, sh := range s.shells {
		out = append(out, sh.Info())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ShellID < out[j].ShellID })
	return out
}

func (s *Session) closeShells() int {
	s.shellMu.Lock()
	list := make([]*Shell, 0, len(s.shells))
	for _, sh := range s.shells {
		list = append(list, sh)
	}
	s.shells = make(map[string]*Shell)
	s.shellMu.Unlock()
	for _, sh := range list {
		_ = sh.Close(true)
	}
	return len(list)
}

func (m *Manager) GetShell(id string) (*Session, *Shell, error) {
	m.mu.Lock()
	list := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, s)
	}
	m.mu.Unlock()
	for _, s := range list {
		if sh, ok := s.getShell(id); ok {
			if s.expired(m.cfg.IdleTTL) {
				_, _ = m.Disconnect(s.ID())
				return nil, nil, toolerr.New("session_expired", "session expired")
			}
			if !s.Alive() {
				return nil, nil, toolerr.New("session_dead", "session transport is no longer alive")
			}
			return s, sh, nil
		}
	}
	return nil, nil, toolerr.New("shell_not_found", "shell not found")
}
