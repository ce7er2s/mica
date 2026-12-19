package session

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ce7er2s/mica/internal/toolerr"
)

const defaultInlineLimit = 1 << 20

var errInlineTooLarge = errors.New("inline content too large")

type ArchiveInfo struct {
	Format      string `json:"format"`
	Compression string `json:"compression"`
}

type UploadRequest struct {
	RemotePath    string
	LocalPath     *string
	Content       *string
	ContentBase64 *string
	Mode          *string
	Transfer      *string
	Compression   *string
}

type UploadResult struct {
	RemotePath   string       `json:"remote_path"`
	Bytes        uint64       `json:"bytes"`
	MatchedCount uint32       `json:"matched_count"`
	Transfer     string       `json:"transfer"`
	Archive      *ArchiveInfo `json:"archive"`
}

type DownloadRequest struct {
	RemotePath  string
	LocalPath   *string
	Transfer    *string
	Compression *string
}

type DownloadResult struct {
	RemotePath    string       `json:"remote_path"`
	Bytes         uint64       `json:"bytes"`
	MatchedCount  uint32       `json:"matched_count"`
	Transfer      string       `json:"transfer"`
	LocalPath     *string      `json:"local_path"`
	ContentBase64 *string      `json:"content_base64"`
	Archive       *ArchiveInfo `json:"archive"`
}

func (s *Session) Upload(ctx context.Context, req UploadRequest) (UploadResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Alive() {
		return UploadResult{}, toolerr.New("session_dead", "session transport is no longer alive")
	}
	s.touch()

	if err := validateTransfer(req.Transfer); err != nil {
		return UploadResult{}, err
	}
	if err := validateCompression(req.Compression); err != nil {
		return UploadResult{}, err
	}
	if strings.ContainsAny(req.RemotePath, "*?[") {
		return UploadResult{}, toolerr.New("unsupported_argument_combination", "wildcard remote destination is not supported")
	}
	if req.RemotePath == "" {
		return UploadResult{}, toolerr.New("path_invalid", "remote_path is required")
	}

	var localPath string
	var inlineData []byte
	var inline bool
	sources := 0
	if req.LocalPath != nil {
		sources++
	}
	if req.Content != nil {
		sources++
	}
	if req.ContentBase64 != nil {
		sources++
	}
	if sources != 1 {
		return UploadResult{}, toolerr.New("unsupported_argument_combination", "exactly one of local_path, content or content_base64 is required")
	}

	var sourceSize int64
	switch {
	case req.LocalPath != nil:
		localPath = *req.LocalPath
		if localPath == "" {
			return UploadResult{}, toolerr.New("path_invalid", "local_path is empty")
		}
		abs, err := filepath.Abs(localPath)
		if err != nil {
			return UploadResult{}, toolerr.WithDetails("local_io_error", "resolve local path failed", map[string]any{"error": err.Error()})
		}
		localPath = abs
		info, err := os.Stat(localPath)
		if err != nil {
			return UploadResult{}, toolerr.WithDetails("local_io_error", "stat local path failed", map[string]any{"error": err.Error()})
		}
		if info.IsDir() {
			return UploadResult{}, toolerr.New("unsupported_argument_combination", "directory upload is not implemented yet")
		}
		if !info.Mode().IsRegular() {
			return UploadResult{}, toolerr.New("path_invalid", "local_path must be a regular file")
		}
		sourceSize = info.Size()
	case req.Content != nil:
		inline = true
		inlineData = []byte(*req.Content)
		sourceSize = int64(len(inlineData))
	case req.ContentBase64 != nil:
		inline = true
		data, err := base64.StdEncoding.DecodeString(*req.ContentBase64)
		if err != nil {
			return UploadResult{}, toolerr.Newf("invalid_argument", "invalid content_base64: %v", err)
		}
		inlineData = data
		sourceSize = int64(len(inlineData))
	}

	mode := ""
	if req.Mode != nil && *req.Mode != "" {
		if _, err := strconv.ParseUint(*req.Mode, 8, 32); err != nil {
			return UploadResult{}, toolerr.Newf("path_invalid", "invalid mode %q", *req.Mode)
		}
		mode = *req.Mode
	}

	dest := s.resolveRemotePathLocked(req.RemotePath)
	kind, err := s.remoteStatLocked(ctx, dest)
	if err != nil {
		return UploadResult{}, err
	}
	if kind == 'd' || strings.HasSuffix(req.RemotePath, "/") {
		if inline || localPath == "" {
			return UploadResult{}, toolerr.New("path_invalid", "remote_path must be a file path for inline content")
		}
		dest = path.Join(dest, path.Base(filepath.ToSlash(localPath)))
	}

	transferMode := s.effectiveTransfer(req.Transfer)
	var used string
	switch transferMode {
	case "stream":
		if err := s.streamUploadLocked(ctx, localPath, inlineData, inline, dest, mode); err != nil {
			return UploadResult{}, err
		}
		used = "stream"
	case "sftp":
		if err := s.sftpUploadLocked(ctx, localPath, inlineData, inline, dest, mode); err != nil {
			return UploadResult{}, err
		}
		s.capabilities.SFTP = true
		used = "sftp"
	case "auto":
		err := s.sftpUploadLocked(ctx, localPath, inlineData, inline, dest, mode)
		if err == nil {
			s.capabilities.SFTP = true
			used = "sftp"
		} else {
			s.capabilities.SFTP = false
			if err := s.streamUploadLocked(ctx, localPath, inlineData, inline, dest, mode); err != nil {
				return UploadResult{}, err
			}
			used = "stream"
		}
	default:
		return UploadResult{}, toolerr.Newf("invalid_argument", "unknown transfer mode %q", transferMode)
	}

	s.touch()
	return UploadResult{
		RemotePath:   dest,
		Bytes:        uint64(sourceSize),
		MatchedCount: 1,
		Transfer:     used,
		Archive:      nil,
	}, nil
}

func (s *Session) Download(ctx context.Context, req DownloadRequest) (DownloadResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Alive() {
		return DownloadResult{}, toolerr.New("session_dead", "session transport is no longer alive")
	}
	s.touch()
	if err := validateTransfer(req.Transfer); err != nil {
		return DownloadResult{}, err
	}
	if err := validateCompression(req.Compression); err != nil {
		return DownloadResult{}, err
	}
	if req.RemotePath == "" {
		return DownloadResult{}, toolerr.New("path_invalid", "remote_path is required")
	}
	if strings.ContainsAny(req.RemotePath, "*?[") {
		return DownloadResult{}, toolerr.New("unsupported_argument_combination", "wildcard selection is not implemented yet")
	}
	src := s.resolveRemotePathLocked(req.RemotePath)
	kind, err := s.remoteStatLocked(ctx, src)
	if err != nil {
		return DownloadResult{}, err
	}
	if kind == 'd' {
		return DownloadResult{}, toolerr.New("unsupported_argument_combination", "directory download is not implemented yet")
	}
	if kind == 'n' {
		return DownloadResult{}, toolerr.Newf("transfer_failed", "remote path %q does not exist", src)
	}

	localDest := ""
	inline := req.LocalPath == nil
	if !inline {
		lp := *req.LocalPath
		if lp == "" {
			return DownloadResult{}, toolerr.New("path_invalid", "local_path is empty")
		}
		dest := lp
		if strings.HasSuffix(lp, string(os.PathSeparator)) || strings.HasSuffix(lp, "/") {
			dest = filepath.Join(lp, path.Base(src))
		} else if info, err := os.Stat(lp); err == nil && info.IsDir() {
			dest = filepath.Join(lp, path.Base(src))
		}
		localDest = dest
	}

	transferMode := s.effectiveTransfer(req.Transfer)
	var used string
	var data []byte
	var outLocal *string
	switch transferMode {
	case "stream":
		if inline {
			data, err = s.streamDownloadInlineLocked(ctx, src, defaultInlineLimit)
		} else {
			err = s.streamDownloadLocked(ctx, src, localDest)
			if err == nil {
				v := localDest
				outLocal = &v
			}
		}
		used = "stream"
	case "sftp":
		if inline {
			data, err = s.sftpDownloadInlineLocked(ctx, src, defaultInlineLimit)
		} else {
			err = s.sftpDownloadLocked(ctx, src, localDest)
			if err == nil {
				v := localDest
				outLocal = &v
			}
		}
		if err == nil {
			s.capabilities.SFTP = true
		}
		used = "sftp"
	case "auto":
		if inline {
			data, err = s.sftpDownloadInlineLocked(ctx, src, defaultInlineLimit)
		} else {
			err = s.sftpDownloadLocked(ctx, src, localDest)
		}
		if err == nil {
			s.capabilities.SFTP = true
			used = "sftp"
		} else {
			s.capabilities.SFTP = false
			if inline {
				data, err = s.streamDownloadInlineLocked(ctx, src, defaultInlineLimit)
			} else {
				err = s.streamDownloadLocked(ctx, src, localDest)
			}
			if err == nil && !inline {
				v := localDest
				outLocal = &v
			}
			used = "stream"
		}
	default:
		return DownloadResult{}, toolerr.Newf("invalid_argument", "unknown transfer mode %q", transferMode)
	}
	if err != nil {
		return DownloadResult{}, err
	}

	var contentB64 *string
	var size uint64
	if inline {
		if len(data) > defaultInlineLimit {
			return DownloadResult{}, toolerr.New("inline_content_too_large", "file exceeds inline download limit")
		}
		v := base64.StdEncoding.EncodeToString(data)
		contentB64 = &v
		size = uint64(len(data))
	} else if localDest != "" {
		if info, err := os.Stat(localDest); err == nil {
			size = uint64(info.Size())
		}
	}
	s.touch()
	return DownloadResult{
		RemotePath:    src,
		Bytes:         size,
		MatchedCount:  1,
		Transfer:      used,
		LocalPath:     outLocal,
		ContentBase64: contentB64,
		Archive:       nil,
	}, nil
}

func validateTransfer(v *string) error {
	if v == nil || *v == "" {
		return nil
	}
	switch *v {
	case "auto", "sftp", "stream":
		return nil
	}
	return toolerr.Newf("invalid_argument", "unknown transfer mode %q", *v)
}

func validateCompression(v *string) error {
	if v == nil || *v == "" {
		return nil
	}
	switch *v {
	case "auto", "none", "gzip", "zstd":
		return nil
	}
	return toolerr.Newf("invalid_argument", "unknown compression %q", *v)
}

func (s *Session) effectiveTransfer(override *string) string {
	if override != nil && *override != "" {
		return *override
	}
	if s.profile.TransferMode != "" {
		return s.profile.TransferMode
	}
	return "auto"
}

func (s *Session) resolveRemotePathLocked(p string) string {
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") {
		return p
	}
	if s.cwd != "" {
		return path.Join(s.cwd, p)
	}
	return p
}

func (s *Session) remoteStatLocked(ctx context.Context, p string) (byte, error) {
	script := "if [ -d " + shellQuote(p) + " ]; then printf d; elif [ -e " + shellQuote(p) + " ]; then printf f; else printf n; fi"
	var out, errBuf bytes.Buffer
	code, timedOut, err := s.runRemoteLocked(ctx, script, nil, &out, &errBuf, 30*time.Second)
	if err != nil {
		return 0, err
	}
	if timedOut {
		return 0, toolerr.New("transfer_failed", "remote stat timed out")
	}
	if code == nil || *code != 0 {
		return 0, toolerr.WithDetails("transfer_failed", "remote stat failed", map[string]any{"stderr": errBuf.String(), "exit_code": codeValue(code)})
	}
	kind := strings.TrimSpace(out.String())
	if kind == "" {
		return 'n', nil
	}
	return kind[0], nil
}

func codeValue(p *int32) any {
	if p == nil {
		return nil
	}
	return *p
}

func (s *Session) ensureRemoteDirLocked(ctx context.Context, dir string) error {
	if dir == "" || dir == "." || dir == "/" {
		return nil
	}
	script := "mkdir -p " + shellQuote(dir)
	var errBuf bytes.Buffer
	code, timedOut, err := s.runRemoteLocked(ctx, script, nil, io.Discard, &errBuf, 30*time.Second)
	if err != nil {
		return err
	}
	if timedOut {
		return toolerr.New("transfer_failed", "remote mkdir timed out")
	}
	if code == nil || *code != 0 {
		return toolerr.WithDetails("transfer_failed", "remote mkdir failed", map[string]any{"stderr": errBuf.String(), "exit_code": codeValue(code)})
	}
	return nil
}

func (s *Session) streamUploadLocked(ctx context.Context, localPath string, inlineData []byte, inline bool, dest, mode string) error {
	parent := path.Dir(dest)
	token, err := randomToken()
	if err != nil {
		return toolerr.Newf("internal_error", "generate temp name: %v", err)
	}
	tmp := dest + ".mica-tmp-" + token
	script := "mkdir -p " + shellQuote(parent) + " || exit 10\n"
	script += "cat > " + shellQuote(tmp) + " || { rm -f " + shellQuote(tmp) + "; exit 11; }\n"
	script += "mv -f " + shellQuote(tmp) + " " + shellQuote(dest) + " || { rm -f " + shellQuote(tmp) + "; exit 12; }\n"
	if mode != "" {
		script += "chmod " + mode + " " + shellQuote(dest) + " || exit 13\n"
	}

	var stdin io.Reader
	var f *os.File
	if inline {
		stdin = bytes.NewReader(inlineData)
	} else {
		var err error
		f, err = os.Open(localPath)
		if err != nil {
			return toolerr.WithDetails("local_io_error", "open local path failed", map[string]any{"error": err.Error()})
		}
		defer f.Close()
		stdin = f
	}
	var errBuf bytes.Buffer
	code, timedOut, err := s.runRemoteLocked(ctx, script, stdin, io.Discard, &errBuf, 10*time.Minute)
	if err != nil {
		return err
	}
	if timedOut {
		return toolerr.New("transfer_failed", "upload timed out")
	}
	if code == nil || *code != 0 {
		return toolerr.WithDetails("transfer_failed", "stream upload failed", map[string]any{"stderr": errBuf.String(), "exit_code": codeValue(code)})
	}
	return nil
}

func (s *Session) streamDownloadLocked(ctx context.Context, src, localDest string) error {
	if err := os.MkdirAll(filepath.Dir(localDest), 0o755); err != nil {
		return toolerr.WithDetails("local_io_error", "create local directory failed", map[string]any{"error": err.Error()})
	}
	token, err := randomToken()
	if err != nil {
		return toolerr.Newf("internal_error", "generate temp name: %v", err)
	}
	tmp := localDest + ".mica-tmp-" + token
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return toolerr.WithDetails("local_io_error", "create local temp file failed", map[string]any{"error": err.Error()})
	}
	script := "cat -- " + shellQuote(src)
	var errBuf bytes.Buffer
	code, timedOut, runErr := s.runRemoteLocked(ctx, script, nil, f, &errBuf, 10*time.Minute)
	closeErr := f.Close()
	if runErr != nil {
		_ = os.Remove(tmp)
		return runErr
	}
	if timedOut {
		_ = os.Remove(tmp)
		return toolerr.New("transfer_failed", "download timed out")
	}
	if code == nil || *code != 0 {
		_ = os.Remove(tmp)
		return toolerr.WithDetails("transfer_failed", "stream download failed", map[string]any{"stderr": errBuf.String(), "exit_code": codeValue(code)})
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return toolerr.WithDetails("local_io_error", "close local file failed", map[string]any{"error": closeErr.Error()})
	}
	if err := os.Rename(tmp, localDest); err != nil {
		_ = os.Remove(tmp)
		return toolerr.WithDetails("local_io_error", "rename local file failed", map[string]any{"error": err.Error()})
	}
	return nil
}

func (s *Session) streamDownloadInlineLocked(ctx context.Context, src string, limit int) ([]byte, error) {
	w := &limitBuffer{limit: limit}
	script := "cat -- " + shellQuote(src)
	var errBuf bytes.Buffer
	code, timedOut, err := s.runRemoteLocked(ctx, script, nil, w, &errBuf, 10*time.Minute)
	if err != nil {
		if errors.Is(err, errInlineTooLarge) {
			return nil, toolerr.New("inline_content_too_large", "file exceeds inline download limit")
		}
		return nil, err
	}
	if timedOut {
		return nil, toolerr.New("transfer_failed", "download timed out")
	}
	if code == nil || *code != 0 {
		return nil, toolerr.WithDetails("transfer_failed", "stream download failed", map[string]any{"stderr": errBuf.String(), "exit_code": codeValue(code)})
	}
	return w.buf.Bytes(), nil
}

func (s *Session) sftpUploadLocked(ctx context.Context, localPath string, inlineData []byte, inline bool, dest, mode string) error {
	if err := checkSFTPPath(dest); err != nil {
		return err
	}
	if err := s.ensureRemoteDirLocked(ctx, path.Dir(dest)); err != nil {
		return err
	}
	lp := localPath
	cleanup := func() {}
	if inline {
		f, err := os.CreateTemp("", "mica-upload-*")
		if err != nil {
			return toolerr.WithDetails("local_io_error", "create temp file failed", map[string]any{"error": err.Error()})
		}
		lp = f.Name()
		if _, err := f.Write(inlineData); err != nil {
			f.Close()
			_ = os.Remove(lp)
			return toolerr.WithDetails("local_io_error", "write temp file failed", map[string]any{"error": err.Error()})
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(lp)
			return toolerr.WithDetails("local_io_error", "close temp file failed", map[string]any{"error": err.Error()})
		}
		cleanup = func() { _ = os.Remove(lp) }
		defer cleanup()
	}
	if err := checkSFTPPath(lp); err != nil {
		return err
	}
	var batch strings.Builder
	batch.WriteString("put \"" + lp + "\" \"" + dest + "\"\n")
	if mode != "" {
		modeVal, _ := strconv.ParseUint(mode, 8, 32)
		batch.WriteString("chmod " + strconv.FormatUint(modeVal, 8) + " \"" + dest + "\"\n")
	}
	if err := s.runSFTPLocked(ctx, batch.String()); err != nil {
		return err
	}
	return nil
}

func (s *Session) sftpDownloadLocked(ctx context.Context, src, localDest string) error {
	if err := checkSFTPPath(src); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(localDest), 0o755); err != nil {
		return toolerr.WithDetails("local_io_error", "create local directory failed", map[string]any{"error": err.Error()})
	}
	token, err := randomToken()
	if err != nil {
		return toolerr.Newf("internal_error", "generate temp name: %v", err)
	}
	tmp := localDest + ".mica-tmp-" + token
	if err := checkSFTPPath(tmp); err != nil {
		return err
	}
	batch := "get \"" + src + "\" \"" + tmp + "\"\n"
	if err := s.runSFTPLocked(ctx, batch); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, localDest); err != nil {
		_ = os.Remove(tmp)
		return toolerr.WithDetails("local_io_error", "rename local file failed", map[string]any{"error": err.Error()})
	}
	return nil
}

func (s *Session) sftpDownloadInlineLocked(ctx context.Context, src string, limit int) ([]byte, error) {
	if err := checkSFTPPath(src); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp("", "mica-download-*")
	if err != nil {
		return nil, toolerr.WithDetails("local_io_error", "create temp file failed", map[string]any{"error": err.Error()})
	}
	tmp := f.Name()
	_ = f.Close()
	defer os.Remove(tmp)
	batch := "get \"" + src + "\" \"" + tmp + "\"\n"
	if err := s.runSFTPLocked(ctx, batch); err != nil {
		return nil, err
	}
	info, err := os.Stat(tmp)
	if err != nil {
		return nil, toolerr.WithDetails("local_io_error", "stat temp file failed", map[string]any{"error": err.Error()})
	}
	if info.Size() > int64(limit) {
		return nil, toolerr.New("inline_content_too_large", "file exceeds inline download limit")
	}
	data, err := os.ReadFile(tmp)
	if err != nil {
		return nil, toolerr.WithDetails("local_io_error", "read temp file failed", map[string]any{"error": err.Error()})
	}
	return data, nil
}

func (s *Session) runSFTPLocked(ctx context.Context, batch string) error {
	timeoutCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	args := []string{}
	if s.explicitConfig && s.sshConfigPath != "" {
		args = append(args, "-F", s.sshConfigPath)
	}
	args = append(args, "-b", "-", "-o", "BatchMode=yes", "-o", "ControlPath="+s.controlPath, s.alias)
	cmd := exec.CommandContext(timeoutCtx, "sftp", args...)
	cmd.Stdin = strings.NewReader(batch)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return toolerr.WithDetails("transfer_failed", "sftp failed", map[string]any{"error": err.Error(), "stderr": strings.TrimSpace(errBuf.String())})
	}
	return nil
}

func checkSFTPPath(p string) error {
	if strings.ContainsAny(p, "\"\n\r") {
		return toolerr.Newf("path_invalid", "path contains characters unsupported by sftp: %q", p)
	}
	return nil
}

func (s *Session) runRemoteLocked(ctx context.Context, script string, stdin io.Reader, stdout, stderr io.Writer, timeout time.Duration) (*int32, bool, error) {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	remoteCmd := "sh -c " + shellQuote(script)
	args := s.sshArgs("-S", s.controlPath, "-o", "BatchMode=yes", s.alias, remoteCmd)
	cmd := exec.Command(s.sshBinary, args...)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, false, toolerr.WithDetails("exec_failed", "failed to start ssh", map[string]any{"error": err.Error()})
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var waitErr error
	timedOut := false
	canceled := false
	select {
	case waitErr = <-waitCh:
	case <-timer.C:
		timedOut = true
		killProcessGroup(cmd)
		waitErr = <-waitCh
	case <-ctx.Done():
		canceled = true
		killProcessGroup(cmd)
		waitErr = <-waitCh
	}
	if errors.Is(waitErr, errInlineTooLarge) {
		return nil, timedOut, errInlineTooLarge
	}
	if canceled {
		return nil, false, ctx.Err()
	}
	if timedOut {
		return nil, true, nil
	}
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			code := int32(ee.ExitCode())
			return &code, false, nil
		}
		return nil, false, toolerr.WithDetails("transfer_failed", "remote command failed", map[string]any{"error": waitErr.Error()})
	}
	code := int32(0)
	return &code, false, nil
}

type limitBuffer struct {
	limit int
	buf   bytes.Buffer
}

func (w *limitBuffer) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		return 0, errInlineTooLarge
	}
	return w.buf.Write(p)
}
