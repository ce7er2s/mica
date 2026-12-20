package targets

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ce7er2s/mica/internal/toolerr"
)

func TestCatalogListAndLookup(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	cfg := `
Host lab-1
    # @mcp allow tags=lab desc="Lab one" auth=vault-cred,static-cred
    HostName 10.0.0.1
    User root
    Port 2222
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null

Host hidden
    HostName 10.0.0.2
    User nobody
`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewCatalog(path, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	list, err := c.List(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Alias != "lab-1" {
		t.Fatalf("unexpected list: %#v", list)
	}
	p := list[0]
	if p.Hostname != "10.0.0.1" || p.User != "root" || p.Port != 2222 {
		t.Fatalf("unexpected profile: %#v", p)
	}
	if p.HostKeyVerification != "disabled" {
		t.Fatalf("expected disabled host key verification, got %q", p.HostKeyVerification)
	}
	if len(p.Warnings) == 0 || p.Warnings[0] != "host_key_verification_disabled" {
		t.Fatalf("expected warning, got %#v", p.Warnings)
	}
	if len(p.AuthChain) != 2 || p.AuthChain[0] != "vault-cred" || p.AuthChain[1] != "static-cred" {
		t.Fatalf("unexpected auth chain: %#v", p.AuthChain)
	}

	if _, err := c.Lookup(ctx, "hidden"); err == nil {
		t.Fatal("expected hidden target error")
	} else if te, ok := toolerr.As(err); !ok || te.Code != "target_not_allowed" {
		t.Fatalf("expected target_not_allowed, got %v", err)
	}
	if _, err := c.Lookup(ctx, "missing"); err == nil {
		t.Fatal("expected missing target error")
	} else if te, ok := toolerr.As(err); !ok || te.Code != "target_not_found" {
		t.Fatalf("expected target_not_found, got %v", err)
	}
	if _, err := c.Lookup(ctx, "lab-1"); err != nil {
		t.Fatal(err)
	}

	filtered, err := c.List(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 0 {
		t.Fatalf("expected empty tag list, got %#v", filtered)
	}
}

func TestCatalogStrictHostKeyVerification(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	kh := filepath.Join(dir, "known_hosts")
	cfg := `
Host strict-host
    # @mcp allow tags=strict
    HostName 10.0.0.9
    User root
    StrictHostKeyChecking yes
    UserKnownHostsFile ` + kh + `
`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewCatalog(path, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	list, err := c.List(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("unexpected list: %#v", list)
	}
	if list[0].HostKeyVerification != "enabled" {
		t.Fatalf("expected enabled host key verification, got %q", list[0].HostKeyVerification)
	}
	if list[0].Warnings == nil || len(list[0].Warnings) != 0 {
		t.Fatalf("expected non-nil empty warnings, got %#v", list[0].Warnings)
	}
}

func TestCatalogRejectsUnsafeAliases(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	cfg := `
Host safe-host
    # @mcp allow tags=lab
    HostName 10.0.0.1
    User root

Host bad/../host
    # @mcp allow tags=lab
    HostName 10.0.0.2
    User root
`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewCatalog(path, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	list, err := c.List(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.Alias == "bad/../host" {
			t.Fatalf("unsafe alias was listed: %#v", p)
		}
	}
	if _, err := c.Lookup(ctx, "bad/../host"); err == nil {
		t.Fatal("expected unsafe alias lookup to fail")
	} else if te, ok := toolerr.As(err); !ok || te.Code != "target_not_found" {
		t.Fatalf("unexpected error: %v", err)
	}
}
