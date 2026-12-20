package version

import (
	"strings"
	"testing"
)

func TestFormatReturnsSingleLineVersion(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v0.1.0-3-gabc1234-dirty"
	out := Format()
	if strings.TrimSpace(out) != Version || strings.Count(out, "\n") != 1 {
		t.Fatalf("unexpected version output: %q", out)
	}
	if got := ResolvedVersion(); got != Version {
		t.Fatalf("ResolvedVersion = %q, want %q", got, Version)
	}
}
