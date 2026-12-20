package mcpapi

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ce7er2s/mica/internal/session"
	"github.com/ce7er2s/mica/internal/targets"
)

func TestServerListsTargetsOverMCP(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config")
	if err := os.WriteFile(configPath, []byte(`
Host lab-1
    # @mcp allow tags=lab desc="Lab one" auth=vault-cred,static-cred
    HostName 10.0.0.1
    User root
    Port 22
`), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	catalog := targets.NewCatalog(configPath, true)
	manager, err := session.NewManager(ctx, session.ManagerConfig{
		SSHConfigPath:  configPath,
		ExplicitConfig: true,
		RuntimeDir:     filepath.Join(dir, "run"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.CloseAll()

	s := New(catalog, manager)
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverSession, err := s.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSession.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.1.0"}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clientSession.Close()

	res, err := clientSession.CallTool(ctx, &mcp.CallToolParams{Name: "ssh_list_targets"})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %#v", res.Content)
	}
	var text string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text += tc.Text
		}
	}
	var out struct {
		Targets []struct {
			Alias     string   `json:"alias"`
			AuthChain []string `json:"auth_chain"`
		} `json:"targets"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("unmarshal result %q: %v", text, err)
	}
	if len(out.Targets) != 1 || out.Targets[0].Alias != "lab-1" {
		t.Fatalf("unexpected targets: %#v", out)
	}
	if len(out.Targets[0].AuthChain) != 2 || out.Targets[0].AuthChain[0] != "vault-cred" || out.Targets[0].AuthChain[1] != "static-cred" {
		t.Fatalf("unexpected auth chain: %#v", out.Targets[0].AuthChain)
	}

	errRes, err := clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "ssh_connect",
		Arguments: map[string]any{"alias": "hidden"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !errRes.IsError {
		t.Fatal("expected tool error for hidden target")
	}
	var errText string
	for _, c := range errRes.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			errText += tc.Text
		}
	}
	if !strings.Contains(errText, "target_not_found") {
		t.Fatalf("expected target_not_found, got %q", errText)
	}
}

func TestNonNilStringsPreservesEmptySlice(t *testing.T) {
	out := nonNilStrings([]string{})
	if out == nil || len(out) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", out)
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "[]" {
		t.Fatalf("expected [], got %s", b)
	}
}
