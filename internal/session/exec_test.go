package session

import (
	"strings"
	"testing"
)

func TestShellQuote(t *testing.T) {
	if got := shellQuote("a'b c"); got != "'a'\\''b c'" {
		t.Fatalf("unexpected quote: %s", got)
	}
}

func TestBuildAndParseTrailer(t *testing.T) {
	token := "tok"
	script := buildExecScript("/tmp", map[string]string{"FOO": "bar"}, "echo hi", token)
	if !strings.Contains(script, "cd -- '/tmp'") || !strings.Contains(script, "export FOO='bar'") || !strings.Contains(script, "eval 'echo hi'") {
		t.Fatalf("unexpected script:\n%s", script)
	}

	head := []byte("hi\n__MCP_BEGIN_tok__\n/tmp\nENV0\nFOO=bar\x00PWD=/tmp\x00SSH_CLIENT=x\x00\n__MCP_END_tok__\n")
	out, meta, ok := extractTrailer(head, nil, "", token)
	if !ok {
		t.Fatal("expected trailer parsed")
	}
	if string(out) != "hi\n" {
		t.Fatalf("unexpected output: %q", out)
	}
	if meta.cwd != "/tmp" || meta.env["FOO"] != "bar" {
		t.Fatalf("unexpected meta: %#v", meta)
	}
	if _, exists := meta.env["PWD"]; exists {
		t.Fatal("volatile PWD should be filtered")
	}
	if _, exists := meta.env["SSH_CLIENT"]; exists {
		t.Fatal("SSH_* should be filtered")
	}
}

func TestParseENV1Fallback(t *testing.T) {
	trailer := []byte("/home/user\nENV1\nPATH=/bin\nFOO=a=b\n")
	meta := parseMetaTrailer(trailer)
	if meta.cwd != "/home/user" || meta.env["PATH"] != "/bin" || meta.env["FOO"] != "a=b" {
		t.Fatalf("unexpected meta: %#v", meta)
	}
}

func TestValidEnvKey(t *testing.T) {
	good := []string{"FOO", "_x", "A1"}
	bad := []string{"", "1A", "A-B", "A B"}
	for _, k := range good {
		if !validEnvKey(k) {
			t.Fatalf("%q should be valid", k)
		}
	}
	for _, k := range bad {
		if validEnvKey(k) {
			t.Fatalf("%q should be invalid", k)
		}
	}
}
