package auth

import (
	"fmt"
	"os"
	"strings"
)

const (
	AskpassEnv     = "REMOTE_MCP_ASKPASS"
	AskpassFileEnv = "REMOTE_MCP_ASKPASS_FILE"
)

// AskpassMain implements the SSH_ASKPASS helper. args[0] is the binary name and
// args[1] is the prompt supplied by OpenSSH. It answers only password prompts
// and rejects host-key or passphrase prompts.
func AskpassMain(args []string) int {
	prompt := ""
	if len(args) > 1 {
		prompt = args[1]
	}
	if !strings.Contains(strings.ToLower(prompt), "password") {
		return 1
	}
	path := os.Getenv(AskpassFileEnv)
	if path == "" {
		return 1
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 1
	}
	pw := strings.TrimRight(string(data), "\r\n")
	if pw == "" {
		return 1
	}
	_, _ = fmt.Fprintln(os.Stdout, pw)
	return 0
}
