package session

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/ce7er2s/mica/internal/toolerr"
)

func (s *Session) ensureToolsProbedLocked(ctx context.Context) error {
	if s.toolsProbed {
		return nil
	}
	script := `for __t in tar gzip zstd; do
  if command -v "$__t" >/dev/null 2>&1; then printf '%s=1\n' "$__t"
  elif which "$__t" >/dev/null 2>&1; then printf '%s=1\n' "$__t"
  elif whereis "$__t" 2>/dev/null | grep -q '/'; then printf '%s=1\n' "$__t"
  else printf '%s=0\n' "$__t"; fi
done`
	var out, errBuf bytes.Buffer
	code, timedOut, err := s.runRemoteLocked(ctx, script, nil, &out, &errBuf, 30*time.Second)
	if err != nil {
		return err
	}
	if timedOut {
		return toolerr.New("transfer_failed", "capability probe timed out")
	}
	if code == nil || *code != 0 {
		return toolerr.WithDetails("transfer_failed", "capability probe failed", map[string]any{"stderr": errBuf.String(), "exit_code": codeValue(code)})
	}
	caps := Capabilities{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		name, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		on := val == "1"
		switch name {
		case "tar":
			caps.Tar = on
		case "gzip":
			caps.Gzip = on
		case "zstd":
			caps.Zstd = on
		}
	}
	s.capabilities.Tar = caps.Tar
	s.capabilities.Gzip = caps.Gzip
	s.capabilities.Zstd = caps.Zstd
	s.toolsProbed = true
	return nil
}

func (s *Session) chooseCompressionLocked(ctx context.Context, requested *string) (string, error) {
	if err := s.ensureToolsProbedLocked(ctx); err != nil {
		return "", err
	}
	req := "auto"
	if requested != nil && *requested != "" {
		req = *requested
	}
	localGzip := hasLocalTool("gzip")
	localZstd := hasLocalTool("zstd")
	remoteGzip := s.capabilities.Gzip
	remoteZstd := s.capabilities.Zstd

	missingCompression := func(name string, local, remote bool) error {
		missing := []string{}
		if !local {
			missing = append(missing, "local:"+name)
		}
		if !remote {
			missing = append(missing, "remote:"+name)
		}
		return toolerr.WithDetails("compression_unavailable", "requested compression is not available", map[string]any{"requested": name, "missing": missing})
	}

	switch req {
	case "gzip":
		if !localGzip || !remoteGzip {
			return "", missingCompression("gzip", localGzip, remoteGzip)
		}
	case "zstd":
		if !localZstd || !remoteZstd {
			return "", missingCompression("zstd", localZstd, remoteZstd)
		}
	case "auto", "none":
	default:
		return "", toolerr.Newf("invalid_argument", "unknown compression %q", req)
	}

	localTar := hasLocalTool("tar")
	remoteTar := s.capabilities.Tar
	if !localTar || !remoteTar {
		missing := []string{}
		if !localTar {
			missing = append(missing, "local:tar")
		}
		if !remoteTar {
			missing = append(missing, "remote:tar")
		}
		return "", toolerr.WithDetails("tar_unavailable", "tar is required for archive transfer", map[string]any{"missing": missing})
	}

	switch req {
	case "gzip", "zstd", "none":
		return req, nil
	default: // auto
		if localZstd && remoteZstd {
			return "zstd", nil
		}
		if localGzip && remoteGzip {
			return "gzip", nil
		}
		return "none", nil
	}
}

func hasLocalTool(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func dirSizeLocal(dir string) uint64 {
	var total uint64
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				total += uint64(info.Size())
			}
		}
		return nil
	})
	return total
}

func archiveCreateScript(localDir, compression string) string {
	base := "tar -cf - -C " + shellQuote(localDir) + " ."
	switch compression {
	case "zstd":
		return base + " | zstd -q -c -T0"
	case "gzip":
		return base + " | gzip -c"
	default:
		return base
	}
}

func archiveExtractRemoteScript(target, temp, compression string) string {
	parent := path.Dir(target)
	script := "mkdir -p " + shellQuote(parent) + " || exit 10\n"
	script += "rm -rf " + shellQuote(temp) + " && mkdir -p " + shellQuote(temp) + " || exit 11\n"
	switch compression {
	case "zstd":
		script += "zstd -d -q -c | tar -xf - -C " + shellQuote(temp) + " || { rm -rf " + shellQuote(temp) + "; exit 12; }\n"
	case "gzip":
		script += "gzip -dc | tar -xf - -C " + shellQuote(temp) + " || { rm -rf " + shellQuote(temp) + "; exit 12; }\n"
	default:
		script += "tar -xf - -C " + shellQuote(temp) + " || { rm -rf " + shellQuote(temp) + "; exit 12; }\n"
	}
	script += "rm -rf " + shellQuote(target) + " && mv " + shellQuote(temp) + " " + shellQuote(target) + " || { rm -rf " + shellQuote(temp) + "; exit 13; }\n"
	return script
}

func archiveRemoteCreateScript(src, compression string) string {
	base := "tar -cf - -C " + shellQuote(src) + " ."
	switch compression {
	case "zstd":
		return base + " | zstd -q -c -T0"
	case "gzip":
		return base + " | gzip -c"
	default:
		return base
	}
}

func archiveExtractLocalScript(target, compression string) string {
	base := "tar --no-same-owner --no-same-permissions -xf - -C " + shellQuote(target)
	switch compression {
	case "zstd":
		return "zstd -d -q -c | " + base
	case "gzip":
		return "gzip -dc | " + base
	default:
		return base
	}
}

func (s *Session) uploadDirArchiveLocked(ctx context.Context, localDir, remoteTarget string, compression *string) (string, error) {
	if remoteTarget == "" || remoteTarget == "/" || remoteTarget == "." {
		return "", toolerr.Newf("path_invalid", "unsafe remote directory target %q", remoteTarget)
	}
	comp, err := s.chooseCompressionLocked(ctx, compression)
	if err != nil {
		return "", err
	}
	token, err := randomToken()
	if err != nil {
		return "", toolerr.Newf("internal_error", "generate temp name: %v", err)
	}
	localScript := archiveCreateScript(localDir, comp)
	remoteScript := archiveExtractRemoteScript(remoteTarget, remoteTarget+".mica-tmp-"+token, comp)

	localCmd := exec.Command("sh", "-c", localScript)
	stdout, err := localCmd.StdoutPipe()
	if err != nil {
		return "", toolerr.WithDetails("local_io_error", "create local tar pipe failed", map[string]any{"error": err.Error()})
	}
	var localErr bytes.Buffer
	localCmd.Stderr = &localErr
	if err := localCmd.Start(); err != nil {
		return "", toolerr.WithDetails("local_io_error", "start local tar failed", map[string]any{"error": err.Error()})
	}
	var remoteErr bytes.Buffer
	code, timedOut, runErr := s.runRemoteLocked(ctx, remoteScript, stdout, io.Discard, &remoteErr, 10*time.Minute)
	waitErr := localCmd.Wait()
	if runErr != nil {
		return "", runErr
	}
	if timedOut {
		return "", toolerr.New("transfer_failed", "archive upload timed out")
	}
	if code == nil || *code != 0 {
		return "", toolerr.WithDetails("transfer_failed", "remote archive extraction failed", map[string]any{"stderr": remoteErr.String(), "exit_code": codeValue(code), "local_stderr": strings.TrimSpace(localErr.String())})
	}
	if waitErr != nil {
		return "", toolerr.WithDetails("transfer_failed", "local archive creation failed", map[string]any{"stderr": strings.TrimSpace(localErr.String()), "error": waitErr.Error()})
	}
	return comp, nil
}

func (s *Session) downloadDirArchiveLocked(ctx context.Context, remoteSrc, localTarget string, compression *string) (string, error) {
	cleanTarget := filepath.Clean(localTarget)
	if cleanTarget == "" || cleanTarget == "." || cleanTarget == string(filepath.Separator) {
		return "", toolerr.Newf("path_invalid", "unsafe local directory target %q", localTarget)
	}
	comp, err := s.chooseCompressionLocked(ctx, compression)
	if err != nil {
		return "", err
	}
	parent := filepath.Dir(localTarget)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", toolerr.WithDetails("local_io_error", "create local directory failed", map[string]any{"error": err.Error()})
	}
	tmpDir, err := os.MkdirTemp(parent, ".mica-tmp-*")
	if err != nil {
		return "", toolerr.WithDetails("local_io_error", "create local temp directory failed", map[string]any{"error": err.Error()})
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	remoteScript := archiveRemoteCreateScript(remoteSrc, comp)
	localScript := archiveExtractLocalScript(tmpDir, comp)

	localCmd := exec.Command("sh", "-c", localScript)
	stdin, err := localCmd.StdinPipe()
	if err != nil {
		return "", toolerr.WithDetails("local_io_error", "create local tar pipe failed", map[string]any{"error": err.Error()})
	}
	var localErr bytes.Buffer
	localCmd.Stderr = &localErr
	localCmd.Stdout = io.Discard
	if err := localCmd.Start(); err != nil {
		return "", toolerr.WithDetails("local_io_error", "start local extraction failed", map[string]any{"error": err.Error()})
	}
	var remoteErr bytes.Buffer
	code, timedOut, runErr := s.runRemoteLocked(ctx, remoteScript, nil, stdin, &remoteErr, 10*time.Minute)
	closeErr := stdin.Close()
	waitErr := localCmd.Wait()
	if runErr != nil {
		return "", runErr
	}
	if timedOut {
		return "", toolerr.New("transfer_failed", "archive download timed out")
	}
	if code == nil || *code != 0 {
		return "", toolerr.WithDetails("transfer_failed", "remote archive creation failed", map[string]any{"stderr": remoteErr.String(), "exit_code": codeValue(code), "local_stderr": strings.TrimSpace(localErr.String())})
	}
	if closeErr != nil {
		return "", toolerr.WithDetails("local_io_error", "close local extraction stdin failed", map[string]any{"error": closeErr.Error()})
	}
	if waitErr != nil {
		return "", toolerr.WithDetails("transfer_failed", "local archive extraction failed", map[string]any{"stderr": strings.TrimSpace(localErr.String()), "error": waitErr.Error()})
	}
	if err := os.RemoveAll(localTarget); err != nil {
		return "", toolerr.WithDetails("local_io_error", "replace local target failed", map[string]any{"error": err.Error()})
	}
	if err := os.Rename(tmpDir, localTarget); err != nil {
		return "", toolerr.WithDetails("local_io_error", "move extracted directory failed", map[string]any{"error": err.Error()})
	}
	cleanupTmp = false
	return comp, nil
}
