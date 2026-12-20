package sshconfig

import (
	"os"
	"path/filepath"
	"testing"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestParseAllowlistAndVariables(t *testing.T) {
	path := writeConfig(t, `
Host lab-bmc-1
    # @mcp allow tags=lab,bmc desc="BMC for lab stand 1" transfer=stream
    HostName 10.0.0.51
    User root

Host git.company.internal
    HostName git.company.internal
    User git

Host *.lab.internal
    # @mcp allow tags=lab
    User deploy

Host lab-app-1 lab-app-2
    # @mcp allow tags=lab
    User deploy
`)

	res, err := ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := res.Allowed["lab-bmc-1"]; !ok {
		t.Fatalf("expected lab-bmc-1 allowed, got %#v", res.Allowed)
	}
	d := res.Allowed["lab-bmc-1"]
	if !d.Allow || d.Desc == nil || *d.Desc != "BMC for lab stand 1" {
		t.Fatalf("unexpected directive: %#v", d)
	}
	if len(d.Tags) != 2 || d.Tags[0] != "lab" || d.Tags[1] != "bmc" {
		t.Fatalf("unexpected tags: %#v", d.Tags)
	}
	if d.Transfer != "stream" {
		t.Fatalf("unexpected transfer: %q", d.Transfer)
	}
	if _, ok := res.Allowed["git.company.internal"]; ok {
		t.Fatal("git host should not be allowed")
	}
	if _, ok := res.Known["git.company.internal"]; !ok {
		t.Fatal("git host should be known")
	}
	if _, ok := res.Allowed["*.lab.internal"]; ok {
		t.Fatal("wildcard host should not be allowed")
	}
	if _, ok := res.Allowed["lab-app-1"]; !ok {
		t.Fatal("lab-app-1 should be allowed")
	}
	if _, ok := res.Allowed["lab-app-2"]; !ok {
		t.Fatal("lab-app-2 should be allowed")
	}
}

func TestParseIncludeAndDuplicate(t *testing.T) {
	dir := t.TempDir()
	extra := filepath.Join(dir, "extra.conf")
	if err := os.WriteFile(extra, []byte(`
Host included-box
    # @mcp allow tags=lab desc="included"
    HostName 10.0.0.60
    User root

Host dup-box
    # @mcp allow
    HostName 10.0.0.61
`), 0o600); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(dir, "config")
	if err := os.WriteFile(main, []byte(`
Include extra.conf

Host dup-box
    # @mcp allow
    HostName 10.0.0.62
`), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ParseFile(main)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := res.Allowed["included-box"]; !ok {
		t.Fatal("expected included-box allowed")
	}
	if _, ok := res.Allowed["dup-box"]; ok {
		t.Fatal("duplicate host must fail closed")
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected duplicate warning")
	}
}

func TestParseAuthDirective(t *testing.T) {
	path := writeConfig(t, `
Host lab-auth-1
    # @mcp allow tags=lab desc="Auth chain target" transfer=stream auth=vault-cred,static-cred
    HostName 10.0.0.70
    User deploy

Host lab-auth-2
    # @mcp allow tags=lab auth=first
    # @mcp allow auth=second,third
    HostName 10.0.0.71
    User deploy
`)
	res, err := ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	d, ok := res.Allowed["lab-auth-1"]
	if !ok {
		t.Fatal("expected lab-auth-1 allowed")
	}
	if len(d.Auth) != 2 || d.Auth[0] != "vault-cred" || d.Auth[1] != "static-cred" {
		t.Fatalf("unexpected auth chain: %#v", d.Auth)
	}
	if !d.Allow || d.Transfer != "stream" || len(d.Tags) != 1 || d.Tags[0] != "lab" {
		t.Fatalf("other directive fields must be preserved: %#v", d)
	}
	d2 := res.Allowed["lab-auth-2"]
	if len(d2.Auth) != 2 || d2.Auth[0] != "second" || d2.Auth[1] != "third" {
		t.Fatalf("last auth directive should win: %#v", d2.Auth)
	}
}
