package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ce7er2s/mica/internal/toolerr"
)

type ExecRequest struct {
	Command        string
	Cwd            *string
	Env            map[string]string
	Stdin          []byte
	Timeout        time.Duration
	HandleSudo     bool
	MaxOutputBytes int
}

type ExecResult struct {
	ExitCode        *int32  `json:"exit_code"`
	Stdout          string  `json:"stdout"`
	Stderr          string  `json:"stderr"`
	StdoutTruncated bool    `json:"stdout_truncated"`
	StderrTruncated bool    `json:"stderr_truncated"`
	Cwd             *string `json:"cwd"`
	StatePersisted  bool    `json:"state_persisted"`
	TimedOut        bool    `json:"timed_out"`
	DurationMS      int64   `json:"duration_ms"`
	SudoMode        string  `json:"sudo_mode"`
}

func (s *Session) Exec(ctx context.Context, req ExecRequest) (ExecResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.Alive() {
		return ExecResult{}, toolerr.New("session_dead", "session transport is no longer alive")
	}
	s.touch()

	sudoMode := "none"
	commandScript := req.Command
	var sudoStdin []byte
	if req.HandleSudo {
		if len(req.Stdin) > 0 {
			return ExecResult{}, toolerr.New("unsupported_argument_combination", "handle_sudo with non-empty stdin is not supported")
		}
		if !s.isRootSession() {
			if len(s.sudoPassword) == 0 {
				return ExecResult{}, toolerr.New("sudo_credentials_unavailable", "sudo password is not configured for this session")
			}
			cached, err := s.sudoCachedLocked(ctx)
			if err != nil {
				return ExecResult{}, err
			}
			if cached {
				sudoMode = "cached"
				commandScript = "sudo -n -- sh -c " + shellQuote(req.Command)
			} else {
				sudoMode = "password"
				commandScript = "sudo -S -p '' -- sh -c " + shellQuote(req.Command)
				sudoStdin = append(append([]byte(nil), s.sudoPassword...), '\n')
			}
		}
	}
	if req.Timeout <= 0 {
		req.Timeout = 30 * time.Second
	}
	maxOut := req.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = s.maxOutputBytes
	}
	if maxOut <= 0 {
		maxOut = 1 << 20
	}

	if req.Env != nil {
		for k := range req.Env {
			if !validEnvKey(k) {
				return ExecResult{}, toolerr.Newf("invalid_argument", "invalid environment variable name %q", k)
			}
		}
	}

	startCwd := s.cwd
	if req.Cwd != nil && *req.Cwd != "" {
		requested := *req.Cwd
		switch {
		case requested == "~" || strings.HasPrefix(requested, "~/"):
			resolved, err := s.resolveRemotePathLocked(ctx, requested)
			if err != nil {
				return ExecResult{}, err
			}
			startCwd = resolved
		case strings.HasPrefix(requested, "~"):
			return ExecResult{}, toolerr.Newf("invalid_argument", "cwd %q: ~user expansion is not supported", requested)
		case strings.HasPrefix(requested, "/"):
			startCwd = requested
		case startCwd != "":
			startCwd = path.Join(startCwd, requested)
		default:
			startCwd = requested
		}
	}
	mergedEnv := make(map[string]string, len(s.env)+len(req.Env))
	for k, v := range s.env {
		mergedEnv[k] = v
	}
	for k, v := range req.Env {
		mergedEnv[k] = v
	}
	if req.Env != nil {
		s.env = cloneEnv(mergedEnv)
	}

	token, err := randomToken()
	if err != nil {
		return ExecResult{}, toolerr.Newf("internal_error", "generate marker: %v", err)
	}
	script := buildExecScript(startCwd, mergedEnv, commandScript, token)
	remoteCmd := "sh -c " + shellQuote(script)
	args := s.sshArgs("-S", s.controlPath, "-o", "BatchMode=yes", s.alias, remoteCmd)

	cmd := exec.Command(s.sshBinary, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	var stdin io.Reader
	if sudoStdin != nil {
		stdin = bytes.NewReader(sudoStdin)
	} else if req.Stdin != nil {
		stdin = bytes.NewReader(req.Stdin)
	}

	headLimit := maxOut + (1 << 20)
	stdoutCol := newOutputCollector(headLimit, 1<<20)
	stderrCol := newOutputCollector(maxOut, 0)

	start := time.Now()
	pipes, err := startPipedCommand(cmd, stdin, stdoutCol, stderrCol)
	if err != nil {
		return ExecResult{}, toolerr.WithDetails("exec_failed", "failed to start ssh", map[string]any{"error": err.Error()})
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	timer := time.NewTimer(req.Timeout)
	defer timer.Stop()
	var waitErr error
	timedOut := false
	canceled := false

	select {
	case waitErr = <-waitCh:
	case <-timer.C:
		timedOut = true
		killProcessGroup(cmd)
		pipes.closeReaders()
		pipes.closeStdin()
		waitErr = <-waitCh
	case <-ctx.Done():
		canceled = true
		killProcessGroup(cmd)
		pipes.closeReaders()
		pipes.closeStdin()
		waitErr = <-waitCh
	}
	pipes.closeStdin()
	pipes.waitReaders()
	if err := pipes.writeError(); err != nil {
		return ExecResult{}, toolerr.WithDetails("exec_failed", "collect ssh output failed", map[string]any{"error": err.Error()})
	}

	res := ExecResult{
		StdoutTruncated: false,
		StderrTruncated: false,
		TimedOut:        timedOut,
		DurationMS:      time.Since(start).Milliseconds(),
		SudoMode:        sudoMode,
	}

	stdoutHead := stdoutCol.HeadBytes()
	stdoutTail := stdoutCol.TailBytes()
	outputFull, meta, hadTrailer := extractTrailer(stdoutHead, stdoutTail, req.Command, token)
	if len(outputFull) > maxOut {
		outputFull = outputFull[:maxOut]
		res.StdoutTruncated = true
	} else if !hadTrailer && stdoutCol.Total() > int64(maxOut) {
		res.StdoutTruncated = true
	}
	res.Stdout = string(outputFull)

	stderrHead := stderrCol.HeadBytes()
	if len(stderrHead) > maxOut {
		stderrHead = stderrHead[:maxOut]
		res.StderrTruncated = true
	} else if stderrCol.Total() > int64(maxOut) {
		res.StderrTruncated = true
	}
	res.Stderr = string(stderrHead)

	if hadTrailer {
		if meta.cwd != "" {
			s.cwd = meta.cwd
		}
		if meta.envOK {
			s.env = meta.env
			res.StatePersisted = meta.cwd != ""
		} else {
			res.StatePersisted = false
		}
	}

	if canceled {
		return ExecResult{}, ctx.Err()
	}
	if req.HandleSudo && !timedOut {
		lower := strings.ToLower(res.Stderr)
		if strings.Contains(lower, "sorry, try again") || strings.Contains(lower, "incorrect password") || strings.Contains(lower, "authentication failure") {
			return ExecResult{}, toolerr.WithDetails("sudo_auth_failed", "sudo password was rejected", map[string]any{"stderr": res.Stderr})
		}
		if strings.Contains(lower, "must have a tty") || strings.Contains(lower, "a terminal is required") || strings.Contains(lower, "no tty present") {
			return ExecResult{}, toolerr.WithDetails("sudo_requires_tty", "sudo requires a terminal", map[string]any{"stderr": res.Stderr})
		}
	}
	if timedOut {
		res.ExitCode = nil
	} else {
		code := int32(0)
		if waitErr != nil {
			var ee *exec.ExitError
			if errors.As(waitErr, &ee) {
				code = int32(ee.ExitCode())
			} else {
				return ExecResult{}, toolerr.WithDetails("exec_failed", "ssh command failed", map[string]any{"error": waitErr.Error()})
			}
		}
		res.ExitCode = &code
	}
	cwd := s.cwd
	if cwd != "" {
		v := cwd
		res.Cwd = &v
	}
	s.touch()
	return res, nil
}

func (s *Session) isRootSession() bool {
	return s.user == "root" || (s.isRoot != nil && *s.isRoot)
}

func (s *Session) sudoCachedLocked(ctx context.Context) (bool, error) {
	var errBuf bytes.Buffer
	code, timedOut, err := s.runRemoteLocked(ctx, "sudo -n true", nil, io.Discard, &errBuf, 10*time.Second)
	if err != nil {
		return false, err
	}
	if timedOut {
		return false, toolerr.New("exec_failed", "sudo cache probe timed out")
	}
	return code != nil && *code == 0, nil
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	_ = cmd.Process.Kill()
}

// pipedCommand owns the stdio pipes of a local subprocess explicitly so that
// cancellation is bounded by local process exit instead of waiting for remote
// pipe EOF (for example while a multiplexed ssh master still holds write ends).
type pipedCommand struct {
	stdinW    *os.File
	stdoutR   *os.File
	stderrR   *os.File
	readers   sync.WaitGroup
	stdoutErr error
	stderrErr error
}

func startPipedCommand(cmd *exec.Cmd, stdin io.Reader, stdout, stderr io.Writer) (*pipedCommand, error) {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	p := &pipedCommand{}

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	p.stdoutR = stdoutR
	cmd.Stdout = stdoutW

	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, err
	}
	p.stderrR = stderrR
	cmd.Stderr = stderrW

	var stdinParentR *os.File
	if stdin != nil {
		if f, ok := stdin.(*os.File); ok {
			cmd.Stdin = f
		} else {
			stdinR, stdinW, err := os.Pipe()
			if err != nil {
				_ = stdoutR.Close()
				_ = stdoutW.Close()
				_ = stderrR.Close()
				_ = stderrW.Close()
				return nil, err
			}
			p.stdinW = stdinW
			cmd.Stdin = stdinR
			stdinParentR = stdinR
		}
	}

	if err := cmd.Start(); err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		if p.stdinW != nil {
			_ = p.stdinW.Close()
		}
		if stdinParentR != nil {
			_ = stdinParentR.Close()
		}
		return nil, err
	}

	_ = stdoutW.Close()
	_ = stderrW.Close()
	if stdinParentR != nil {
		_ = stdinParentR.Close()
	}
	if p.stdinW != nil {
		go func() {
			_, _ = io.Copy(p.stdinW, stdin)
			_ = p.stdinW.Close()
		}()
	}

	p.readers.Add(2)
	go p.readPipe(stdoutR, stdout, &p.stdoutErr)
	go p.readPipe(stderrR, stderr, &p.stderrErr)
	return p, nil
}

func (p *pipedCommand) readPipe(r *os.File, w io.Writer, errp *error) {
	defer p.readers.Done()
	defer r.Close()
	buf := make([]byte, 32*1024)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				*errp = werr
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func (p *pipedCommand) closeReaders() {
	if p.stdoutR != nil {
		_ = p.stdoutR.Close()
	}
	if p.stderrR != nil {
		_ = p.stderrR.Close()
	}
}

func (p *pipedCommand) closeStdin() {
	if p.stdinW != nil {
		_ = p.stdinW.Close()
	}
}

func (p *pipedCommand) waitReaders() {
	p.readers.Wait()
}

func (p *pipedCommand) writeError() error {
	if p.stdoutErr != nil {
		return p.stdoutErr
	}
	return p.stderrErr
}

func cloneEnv(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func validEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if i == 0 {
			if !(c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
				return false
			}
			continue
		}
		if !(c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func randomToken() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func buildExecScript(cwd string, env map[string]string, command, token string) string {
	var b strings.Builder
	b.WriteString("__mcp_env_bin=$(command -v env 2>/dev/null || true)\n")
	if cwd != "" {
		fmt.Fprintf(&b, "cd -- %s || exit 99\n", shellQuote(cwd))
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := env[k]
		if strings.ContainsRune(v, '\x00') {
			continue
		}
		fmt.Fprintf(&b, "export %s=%s\n", k, shellQuote(v))
	}
	fmt.Fprintf(&b, "eval %s\n", shellQuote(command))
	b.WriteString("__mcp_rc=$?\n")
	fmt.Fprintf(&b, "printf '%%s\\n' %s\n", shellQuote("__MCP_BEGIN_"+token+"__"))
	b.WriteString("pwd\n")
	b.WriteString("if [ -n \"$__mcp_env_bin\" ]; then\n")
	b.WriteString("  if \"$__mcp_env_bin\" -0 >/dev/null 2>&1; then\n")
	b.WriteString("    printf 'ENV0\\n'\n")
	b.WriteString("    \"$__mcp_env_bin\" -0\n")
	b.WriteString("  else\n")
	b.WriteString("    printf 'ENV1\\n'\n")
	b.WriteString("    \"$__mcp_env_bin\"\n")
	b.WriteString("  fi\n")
	b.WriteString("else\n")
	b.WriteString("  printf 'ENVNONE\\n'\n")
	b.WriteString("fi\n")
	fmt.Fprintf(&b, "printf '\\n%%s\\n' %s\n", shellQuote("__MCP_END_"+token+"__"))
	b.WriteString("exit $__mcp_rc\n")
	return b.String()
}

type trailerMeta struct {
	cwd   string
	env   map[string]string
	envOK bool
}

func extractTrailer(head, tail []byte, _ string, token string) (out []byte, meta trailerMeta, ok bool) {
	beginLine := []byte("__MCP_BEGIN_" + token + "__\n")
	endMarker := []byte("__MCP_END_" + token + "__")

	parseFrom := func(data []byte, output []byte) ([]byte, trailerMeta, bool) {
		bi := bytes.Index(data, beginLine)
		if bi < 0 {
			return output, trailerMeta{}, false
		}
		rest := data[bi+len(beginLine):]
		ei := bytes.Index(rest, endMarker)
		if ei < 0 {
			return output, trailerMeta{}, false
		}
		trailer := rest[:ei]
		return output, parseMetaTrailer(trailer), true
	}

	if bi := bytes.Index(head, beginLine); bi >= 0 {
		if outFull, meta, found := parseFrom(head, head[:bi]); found {
			return append([]byte(nil), outFull...), meta, true
		}
	}
	if len(tail) > 0 {
		if _, meta, found := parseFrom(tail, head); found {
			return append([]byte(nil), head...), meta, true
		}
	}
	return append([]byte(nil), head...), trailerMeta{}, false
}

func parseMetaTrailer(trailer []byte) trailerMeta {
	var meta trailerMeta
	nl := bytes.IndexByte(trailer, '\n')
	if nl < 0 {
		return meta
	}
	meta.cwd = string(trailer[:nl])
	rest := trailer[nl+1:]
	if bytes.HasPrefix(rest, []byte("ENV0\n")) {
		rest = rest[len("ENV0\n"):]
		meta.envOK = true
		meta.env = map[string]string{}
		for _, rec := range bytes.Split(rest, []byte{0}) {
			if len(rec) == 0 {
				continue
			}
			k, v, ok := strings.Cut(string(rec), "=")
			if !ok || !validEnvKey(k) || skipEnvKey(k) {
				continue
			}
			if strings.ContainsRune(v, '\x00') {
				continue
			}
			meta.env[k] = v
		}
		return meta
	}
	if bytes.HasPrefix(rest, []byte("ENV1\n")) {
		rest = rest[len("ENV1\n"):]
		meta.envOK = true
		meta.env = map[string]string{}
		for _, line := range strings.Split(string(rest), "\n") {
			if line == "" {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok || !validEnvKey(k) || skipEnvKey(k) {
				continue
			}
			meta.env[k] = v
		}
	}
	return meta
}

func skipEnvKey(k string) bool {
	switch k {
	case "PWD", "OLDPWD", "SHLVL", "_":
		return true
	}
	return strings.HasPrefix(k, "SSH_")
}

type outputCollector struct {
	mu        sync.Mutex
	head      bytes.Buffer
	headLimit int
	tail      []byte
	tailLimit int
	total     int64
}

func newOutputCollector(headLimit, tailLimit int) *outputCollector {
	return &outputCollector{headLimit: headLimit, tailLimit: tailLimit}
}

func (c *outputCollector) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total += int64(len(p))
	if c.head.Len() < c.headLimit {
		need := c.headLimit - c.head.Len()
		if need > len(p) {
			need = len(p)
		}
		_, _ = c.head.Write(p[:need])
	}
	if c.tailLimit > 0 && len(p) > 0 {
		c.tail = append(c.tail, p...)
		if len(c.tail) > c.tailLimit {
			tail := make([]byte, c.tailLimit)
			copy(tail, c.tail[len(c.tail)-c.tailLimit:])
			c.tail = tail
		}
	}
	return len(p), nil
}

func (c *outputCollector) Total() int64 { return c.total }

func (c *outputCollector) HeadBytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.head.Bytes()...)
}

func (c *outputCollector) TailBytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.tail...)
}
