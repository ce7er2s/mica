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
	"sort"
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

type remoteEntry struct {
	kind byte
	path string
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
	if req.RemotePath == "" {
		return UploadResult{}, toolerr.New("path_invalid", "remote_path is required")
	}
	if strings.ContainsAny(req.RemotePath, "*?[") {
		return UploadResult{}, toolerr.New("unsupported_argument_combination", "wildcard remote destination is not supported")
	}

	var (
		inline      bool
		inlineData  []byte
		localPaths  []string
		sourceCount int
	)
	if req.LocalPath != nil {
		sourceCount++
	}
	if req.Content != nil {
		sourceCount++
	}
	if req.ContentBase64 != nil {
		sourceCount++
	}
	if sourceCount != 1 {
		return UploadResult{}, toolerr.New("unsupported_argument_combination", "exactly one of local_path, content or content_base64 is required")
	}

	switch {
	case req.LocalPath != nil:
		expanded, err := expandLocalPaths(*req.LocalPath)
		if err != nil {
			return UploadResult{}, err
		}
		for _, lp := range expanded {
			info, err := os.Stat(lp)
			if err != nil {
				return UploadResult{}, toolerr.WithDetails("local_io_error", "stat local path failed", map[string]any{"error": err.Error()})
			}
			if info.IsDir() && len(expanded) > 1 {
				return UploadResult{}, toolerr.New("unsupported_argument_combination", "directory upload with multiple sources is not implemented yet")
			}
			if !info.IsDir() && !info.Mode().IsRegular() {
				return UploadResult{}, toolerr.New("path_invalid", "local_path must select regular files or directories")
			}
		}
		localPaths = expanded
	case req.Content != nil:
		inline = true
		inlineData = []byte(*req.Content)
	case req.ContentBase64 != nil:
		inline = true
		data, err := base64.StdEncoding.DecodeString(*req.ContentBase64)
		if err != nil {
			return UploadResult{}, toolerr.Newf("invalid_argument", "invalid content_base64: %v", err)
		}
		inlineData = data
	}

	mode := ""
	if req.Mode != nil && *req.Mode != "" {
		if _, err := strconv.ParseUint(*req.Mode, 8, 32); err != nil {
			return UploadResult{}, toolerr.Newf("path_invalid", "invalid mode %q", *req.Mode)
		}
		mode = *req.Mode
	}

	destBase, err := s.resolveRemotePathLocked(ctx, req.RemotePath)
	if err != nil {
		return UploadResult{}, err
	}
	kind, err := s.remoteStatLocked(ctx, destBase)
	if err != nil {
		return UploadResult{}, err
	}
	trailingSlash := strings.HasSuffix(req.RemotePath, "/")
	destIsDir := kind == 'd' || trailingSlash
	if trailingSlash && kind == 'f' {
		return UploadResult{}, toolerr.New("destination_not_directory", "remote_path is an existing non-directory")
	}

	if inline {
		if destIsDir {
			return UploadResult{}, toolerr.New("path_invalid", "remote_path must be a file path for inline content")
		}
		used, err := s.uploadOneLocked(ctx, "", inlineData, true, destBase, mode, req.Transfer)
		if err != nil {
			return UploadResult{}, err
		}
		s.touch()
		return UploadResult{
			RemotePath:   destBase,
			Bytes:        uint64(len(inlineData)),
			MatchedCount: 1,
			Transfer:     used,
			Archive:      nil,
		}, nil
	}

	if len(localPaths) == 1 {
		lp := localPaths[0]
		info, err := os.Stat(lp)
		if err != nil {
			return UploadResult{}, toolerr.WithDetails("local_io_error", "stat local path failed", map[string]any{"error": err.Error()})
		}
		if info.IsDir() {
			target := destBase
			switch {
			case destIsDir:
				if kind == 'n' {
					if err := s.ensureRemoteDirLocked(ctx, destBase); err != nil {
						return UploadResult{}, err
					}
				}
				target = path.Join(destBase, path.Base(filepath.ToSlash(lp)))
			case kind == 'f':
				return UploadResult{}, toolerr.New("destination_not_directory", "cannot overwrite remote file with a directory")
			}
			comp, err := s.uploadDirArchiveLocked(ctx, lp, target, req.Compression)
			if err != nil {
				return UploadResult{}, err
			}
			s.touch()
			return UploadResult{
				RemotePath:   target,
				Bytes:        dirSizeLocal(lp),
				MatchedCount: 1,
				Transfer:     "stream",
				Archive:      &ArchiveInfo{Format: "tar", Compression: comp},
			}, nil
		}
		dest := destBase
		if destIsDir {
			if kind == 'n' {
				if err := s.ensureRemoteDirLocked(ctx, destBase); err != nil {
					return UploadResult{}, err
				}
			}
			dest = path.Join(destBase, path.Base(filepath.ToSlash(lp)))
		}
		used, err := s.uploadOneLocked(ctx, lp, nil, false, dest, mode, req.Transfer)
		if err != nil {
			return UploadResult{}, err
		}
		s.touch()
		return UploadResult{
			RemotePath:   dest,
			Bytes:        uint64(info.Size()),
			MatchedCount: 1,
			Transfer:     used,
			Archive:      nil,
		}, nil
	}

	if kind == 'f' {
		return UploadResult{}, toolerr.New("destination_not_directory", "multiple sources require a remote destination directory")
	}
	if kind != 'd' {
		if err := s.ensureRemoteDirLocked(ctx, destBase); err != nil {
			return UploadResult{}, err
		}
	}
	destDir := destBase
	var (
		totalBytes uint64
		used       string
	)
	for _, lp := range localPaths {
		info, err := os.Stat(lp)
		if err != nil {
			return UploadResult{}, toolerr.WithDetails("local_io_error", "stat local path failed", map[string]any{"error": err.Error()})
		}
		if info.IsDir() {
			return UploadResult{}, toolerr.New("unsupported_argument_combination", "directory upload with multiple sources is not implemented yet")
		}
		dest := path.Join(destDir, path.Base(filepath.ToSlash(lp)))
		u, err := s.uploadOneLocked(ctx, lp, nil, false, dest, mode, req.Transfer)
		if err != nil {
			return UploadResult{}, err
		}
		if used == "" {
			used = u
		}
		totalBytes += uint64(info.Size())
	}
	s.touch()
	return UploadResult{
		RemotePath:   destDir,
		Bytes:        totalBytes,
		MatchedCount: uint32(len(localPaths)),
		Transfer:     used,
		Archive:      nil,
	}, nil
}

func expandLocalPaths(pattern string) ([]string, error) {
	if pattern == "" {
		return nil, toolerr.New("path_invalid", "local_path is empty")
	}
	if strings.ContainsAny(pattern, "*?[") {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return nil, toolerr.Newf("path_invalid", "invalid local glob %q: %v", pattern, err)
		}
		if len(matches) == 0 {
			return nil, toolerr.Newf("no_files_matched", "no local files matched %q", pattern)
		}
		out := make([]string, 0, len(matches))
		for _, m := range matches {
			abs, err := filepath.Abs(m)
			if err != nil {
				return nil, toolerr.WithDetails("local_io_error", "resolve local path failed", map[string]any{"error": err.Error()})
			}
			out = append(out, abs)
		}
		sort.Strings(out)
		return out, nil
	}
	abs, err := filepath.Abs(pattern)
	if err != nil {
		return nil, toolerr.WithDetails("local_io_error", "resolve local path failed", map[string]any{"error": err.Error()})
	}
	if _, err := os.Stat(abs); err != nil {
		return nil, toolerr.WithDetails("local_io_error", "stat local path failed", map[string]any{"error": err.Error()})
	}
	return []string{abs}, nil
}

func (s *Session) ensureSFTPProbedLocked(ctx context.Context) {
	if s.sftpProbed {
		return
	}
	err := s.runSFTPLocked(ctx, "pwd\n")
	s.sftpProbed = true
	s.capabilities.SFTP = err == nil
}

func isToolErrCode(err error, code string) bool {
	te, ok := toolerr.As(err)
	return ok && te.Code == code
}

func (s *Session) uploadOneLocked(ctx context.Context, localPath string, inlineData []byte, inline bool, dest, mode string, transferOverride *string) (string, error) {
	switch s.effectiveTransfer(transferOverride) {
	case "stream":
		if err := s.streamUploadLocked(ctx, localPath, inlineData, inline, dest, mode); err != nil {
			return "", err
		}
		return "stream", nil
	case "sftp":
		if err := s.sftpUploadLocked(ctx, localPath, inlineData, inline, dest, mode); err != nil {
			return "", err
		}
		s.sftpProbed = true
		s.capabilities.SFTP = true
		return "sftp", nil
	case "auto":
		s.ensureSFTPProbedLocked(ctx)
		if !s.capabilities.SFTP {
			if err := s.streamUploadLocked(ctx, localPath, inlineData, inline, dest, mode); err != nil {
				return "", err
			}
			return "stream", nil
		}
		if err := s.sftpUploadLocked(ctx, localPath, inlineData, inline, dest, mode); err == nil {
			return "sftp", nil
		}
		// A file-specific SFTP failure must not poison the session capability;
		// fall back to stream for this transfer and retry SFTP next time.
		if err := s.streamUploadLocked(ctx, localPath, inlineData, inline, dest, mode); err != nil {
			return "", err
		}
		return "stream", nil
	default:
		return "", toolerr.Newf("invalid_argument", "unknown transfer mode %q", s.effectiveTransfer(transferOverride))
	}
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

	var (
		entries       []remoteEntry
		resolvedInput string
	)
	if strings.ContainsAny(req.RemotePath, "*?[") {
		resolved, err := s.resolveRemotePathLocked(ctx, req.RemotePath)
		if err != nil {
			return DownloadResult{}, err
		}
		resolvedInput = resolved
		found, err := s.expandRemoteGlobLocked(ctx, resolvedInput)
		if err != nil {
			return DownloadResult{}, err
		}
		if len(found) == 0 {
			return DownloadResult{}, toolerr.Newf("no_files_matched", "no remote files matched %q", req.RemotePath)
		}
		entries = found
	} else {
		src, err := s.resolveRemotePathLocked(ctx, req.RemotePath)
		if err != nil {
			return DownloadResult{}, err
		}
		kind, err := s.remoteStatLocked(ctx, src)
		if err != nil {
			return DownloadResult{}, err
		}
		if kind == 'n' {
			return DownloadResult{}, toolerr.Newf("transfer_failed", "remote path %q does not exist", src)
		}
		resolvedInput = src
		entries = []remoteEntry{{kind: kind, path: src}}
	}
	if len(entries) == 1 && entries[0].kind == 'd' {
		return s.downloadDirectoryResultLocked(ctx, req, entries[0].path)
	}
	for _, e := range entries {
		if e.kind == 'd' {
			return DownloadResult{}, toolerr.New("unsupported_argument_combination", "directory download with multiple sources is not implemented yet")
		}
	}

	if req.LocalPath == nil {
		if len(entries) != 1 {
			return DownloadResult{}, toolerr.New("inline_content_too_large", "multiple files require local_path")
		}
		data, used, err := s.downloadInlineLocked(ctx, entries[0].path, defaultInlineLimit, req.Transfer)
		if err != nil {
			return DownloadResult{}, err
		}
		v := base64.StdEncoding.EncodeToString(data)
		s.touch()
		return DownloadResult{
			RemotePath:    entries[0].path,
			Bytes:         uint64(len(data)),
			MatchedCount:  1,
			Transfer:      used,
			LocalPath:     nil,
			ContentBase64: &v,
			Archive:       nil,
		}, nil
	}

	lp := *req.LocalPath
	if lp == "" {
		return DownloadResult{}, toolerr.New("path_invalid", "local_path is empty")
	}
	info, statErr := os.Stat(lp)
	existingDir := statErr == nil && info.IsDir()
	trailingSlash := strings.HasSuffix(lp, "/") || strings.HasSuffix(lp, string(os.PathSeparator))

	if len(entries) == 1 {
		src := entries[0].path
		dest := lp
		if existingDir || trailingSlash {
			if statErr == nil && !info.IsDir() {
				return DownloadResult{}, toolerr.New("destination_not_directory", "local_path is an existing non-directory")
			}
			if err := os.MkdirAll(lp, 0o755); err != nil {
				return DownloadResult{}, toolerr.WithDetails("local_io_error", "create local directory failed", map[string]any{"error": err.Error()})
			}
			dest = filepath.Join(lp, path.Base(src))
		} else if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return DownloadResult{}, toolerr.WithDetails("local_io_error", "create local directory failed", map[string]any{"error": err.Error()})
		}
		used, size, err := s.downloadOneLocked(ctx, src, dest, req.Transfer)
		if err != nil {
			return DownloadResult{}, err
		}
		v := dest
		s.touch()
		return DownloadResult{
			RemotePath:    src,
			Bytes:         size,
			MatchedCount:  1,
			Transfer:      used,
			LocalPath:     &v,
			ContentBase64: nil,
			Archive:       nil,
		}, nil
	}

	if statErr == nil && !existingDir {
		return DownloadResult{}, toolerr.New("destination_not_directory", "multiple sources require a local destination directory")
	}
	if err := os.MkdirAll(lp, 0o755); err != nil {
		return DownloadResult{}, toolerr.WithDetails("local_io_error", "create local directory failed", map[string]any{"error": err.Error()})
	}
	var (
		totalBytes uint64
		used       string
	)
	for _, e := range entries {
		dest := filepath.Join(lp, path.Base(e.path))
		u, size, err := s.downloadOneLocked(ctx, e.path, dest, req.Transfer)
		if err != nil {
			return DownloadResult{}, err
		}
		if used == "" {
			used = u
		}
		totalBytes += size
	}
	outLocal := lp
	s.touch()
	return DownloadResult{
		RemotePath:    resolvedInput,
		Bytes:         totalBytes,
		MatchedCount:  uint32(len(entries)),
		Transfer:      used,
		LocalPath:     &outLocal,
		ContentBase64: nil,
		Archive:       nil,
	}, nil
}

func (s *Session) downloadDirectoryResultLocked(ctx context.Context, req DownloadRequest, src string) (DownloadResult, error) {
	if req.LocalPath == nil || *req.LocalPath == "" {
		return DownloadResult{}, toolerr.New("inline_content_too_large", "directory download requires local_path")
	}
	lp := *req.LocalPath
	info, statErr := os.Stat(lp)
	existingDir := statErr == nil && info.IsDir()
	trailingSlash := strings.HasSuffix(lp, "/") || strings.HasSuffix(lp, string(os.PathSeparator))
	if statErr == nil && !existingDir {
		return DownloadResult{}, toolerr.New("destination_not_directory", "local_path is an existing non-directory")
	}
	target := lp
	if existingDir || trailingSlash {
		if err := os.MkdirAll(lp, 0o755); err != nil {
			return DownloadResult{}, toolerr.WithDetails("local_io_error", "create local directory failed", map[string]any{"error": err.Error()})
		}
		target = filepath.Join(lp, path.Base(src))
	} else if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return DownloadResult{}, toolerr.WithDetails("local_io_error", "create local directory failed", map[string]any{"error": err.Error()})
	}
	comp, err := s.downloadDirArchiveLocked(ctx, src, target, req.Compression)
	if err != nil {
		return DownloadResult{}, err
	}
	s.touch()
	v := target
	return DownloadResult{
		RemotePath:    src,
		Bytes:         dirSizeLocal(target),
		MatchedCount:  1,
		Transfer:      "stream",
		LocalPath:     &v,
		ContentBase64: nil,
		Archive:       &ArchiveInfo{Format: "tar", Compression: comp},
	}, nil
}

func (s *Session) downloadOneLocked(ctx context.Context, src, localDest string, transferOverride *string) (string, uint64, error) {
	runStream := func() error {
		if err := s.streamDownloadLocked(ctx, src, localDest); err != nil {
			return err
		}
		return nil
	}
	runSFTP := func() error {
		if err := s.sftpDownloadLocked(ctx, src, localDest); err != nil {
			return err
		}
		return nil
	}
	var used string
	switch s.effectiveTransfer(transferOverride) {
	case "stream":
		if err := runStream(); err != nil {
			return "", 0, err
		}
		used = "stream"
	case "sftp":
		if err := runSFTP(); err != nil {
			return "", 0, err
		}
		s.sftpProbed = true
		s.capabilities.SFTP = true
		used = "sftp"
	case "auto":
		s.ensureSFTPProbedLocked(ctx)
		if !s.capabilities.SFTP {
			if err := runStream(); err != nil {
				return "", 0, err
			}
			used = "stream"
		} else if err := runSFTP(); err == nil {
			used = "sftp"
		} else {
			if err := runStream(); err != nil {
				return "", 0, err
			}
			used = "stream"
		}
	default:
		return "", 0, toolerr.Newf("invalid_argument", "unknown transfer mode %q", s.effectiveTransfer(transferOverride))
	}
	var size uint64
	if info, err := os.Stat(localDest); err == nil {
		size = uint64(info.Size())
	}
	return used, size, nil
}

func (s *Session) downloadInlineLocked(ctx context.Context, src string, limit int, transferOverride *string) ([]byte, string, error) {
	switch s.effectiveTransfer(transferOverride) {
	case "stream":
		data, err := s.streamDownloadInlineLocked(ctx, src, limit)
		return data, "stream", err
	case "sftp":
		data, err := s.sftpDownloadInlineLocked(ctx, src, limit)
		if err != nil {
			return nil, "", err
		}
		s.sftpProbed = true
		s.capabilities.SFTP = true
		return data, "sftp", nil
	case "auto":
		s.ensureSFTPProbedLocked(ctx)
		if !s.capabilities.SFTP {
			data, err := s.streamDownloadInlineLocked(ctx, src, limit)
			return data, "stream", err
		}
		data, err := s.sftpDownloadInlineLocked(ctx, src, limit)
		if err == nil {
			return data, "sftp", nil
		}
		if isToolErrCode(err, "inline_content_too_large") {
			return nil, "", err
		}
		data, err = s.streamDownloadInlineLocked(ctx, src, limit)
		return data, "stream", err
	default:
		return nil, "", toolerr.Newf("invalid_argument", "unknown transfer mode %q", s.effectiveTransfer(transferOverride))
	}
}

func (s *Session) expandRemoteGlobLocked(ctx context.Context, pattern string) ([]remoteEntry, error) {
	if !validRemoteGlobPattern(pattern) {
		return nil, toolerr.Newf("path_invalid", "unsafe remote glob pattern %q", pattern)
	}
	script := "for __mcp_f in " + pattern + "; do if [ -e \"$__mcp_f\" ]; then if [ -d \"$__mcp_f\" ]; then printf 'd%s\\0' \"$__mcp_f\"; else printf 'f%s\\0' \"$__mcp_f\"; fi; fi; done"
	var out, errBuf bytes.Buffer
	code, timedOut, err := s.runRemoteLocked(ctx, script, nil, &out, &errBuf, 30*time.Second)
	if err != nil {
		return nil, err
	}
	if timedOut {
		return nil, toolerr.New("transfer_failed", "remote glob expansion timed out")
	}
	if code == nil || *code != 0 {
		return nil, toolerr.WithDetails("transfer_failed", "remote glob expansion failed", map[string]any{"stderr": errBuf.String(), "exit_code": codeValue(code)})
	}
	var entries []remoteEntry
	for _, rec := range bytes.Split(out.Bytes(), []byte{0}) {
		if len(rec) < 2 {
			continue
		}
		entries = append(entries, remoteEntry{kind: rec[0], path: string(rec[1:])})
	}
	return entries, nil
}

func validRemoteGlobPattern(p string) bool {
	if p == "" {
		return false
	}
	for _, r := range p {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case strings.ContainsRune("_-./*?[]~@+%:=,", r):
		default:
			return false
		}
	}
	return true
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

func (s *Session) remoteHomeLocked(ctx context.Context) (string, error) {
	if s.remoteHome != "" {
		return s.remoteHome, nil
	}
	var out, errBuf bytes.Buffer
	code, timedOut, err := s.runRemoteLocked(ctx, "cd ~ && pwd", nil, &out, &errBuf, 30*time.Second)
	if err != nil {
		return "", err
	}
	if timedOut {
		return "", toolerr.New("exec_failed", "resolve remote home timed out")
	}
	if code == nil || *code != 0 {
		return "", toolerr.WithDetails("exec_failed", "resolve remote home failed", map[string]any{"stderr": errBuf.String(), "exit_code": codeValue(code)})
	}
	home := strings.TrimSpace(out.String())
	if home == "" || !strings.HasPrefix(home, "/") {
		return "", toolerr.New("exec_failed", "remote home did not resolve to an absolute path")
	}
	s.remoteHome = home
	return home, nil
}

func (s *Session) resolveRemotePathLocked(ctx context.Context, p string) (string, error) {
	if p == "~" {
		return s.remoteHomeLocked(ctx)
	}
	if strings.HasPrefix(p, "~/") {
		home, err := s.remoteHomeLocked(ctx)
		if err != nil {
			return "", err
		}
		rest := strings.TrimPrefix(p, "~/")
		if rest == "" {
			return home, nil
		}
		return path.Join(home, rest), nil
	}
	if strings.HasPrefix(p, "~") {
		return "", toolerr.Newf("path_invalid", "remote path %q: ~user expansion is not supported", p)
	}
	if strings.HasPrefix(p, "/") {
		return p, nil
	}
	if s.cwd != "" {
		return path.Join(s.cwd, p), nil
	}
	return p, nil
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
	if inline {
		stdin = bytes.NewReader(inlineData)
	} else {
		f, err := os.Open(localPath)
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
		defer os.Remove(lp)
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
	return s.runSFTPLocked(ctx, batch.String())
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
	if err := ctx.Err(); err != nil {
		return toolerr.WithDetails("transfer_failed", "sftp failed", map[string]any{"error": err.Error(), "stderr": ""})
	}
	args := []string{}
	if s.explicitConfig && s.sshConfigPath != "" {
		args = append(args, "-F", s.sshConfigPath)
	}
	args = append(args, "-b", "-", "-o", "BatchMode=yes", "-o", "ControlPath="+s.controlPath, s.alias)
	cmd := exec.Command("sftp", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var out, errBuf bytes.Buffer
	pipes, err := startPipedCommand(cmd, strings.NewReader(batch), &out, &errBuf)
	if err != nil {
		return toolerr.WithDetails("transfer_failed", "sftp failed", map[string]any{"error": err.Error(), "stderr": ""})
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	timer := time.NewTimer(5 * time.Minute)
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
	if err := pipes.writeError(); err != nil && waitErr == nil {
		waitErr = err
	}
	if waitErr == nil && canceled {
		waitErr = ctx.Err()
	}
	if waitErr == nil && timedOut {
		waitErr = context.DeadlineExceeded
	}
	if waitErr != nil {
		return toolerr.WithDetails("transfer_failed", "sftp failed", map[string]any{"error": waitErr.Error(), "stderr": strings.TrimSpace(errBuf.String())})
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
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	pipes, err := startPipedCommand(cmd, stdin, stdout, stderr)
	if err != nil {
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
	if errors.Is(pipes.writeError(), errInlineTooLarge) {
		return nil, timedOut, errInlineTooLarge
	}
	if canceled {
		return nil, false, ctx.Err()
	}
	if timedOut {
		return nil, true, nil
	}
	if err := pipes.writeError(); err != nil {
		return nil, false, toolerr.WithDetails("transfer_failed", "remote command output write failed", map[string]any{"error": err.Error()})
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
