package version

import (
	"strings"
	"testing"
)

func TestInfoAndFormatWithOverrides(t *testing.T) {
	oldVersion, oldCommit, oldDate := Version, Commit, Date
	defer func() {
		Version, Commit, Date = oldVersion, oldCommit, oldDate
	}()
	Version = "v0.1.0-3-gabc1234-dirty"
	Commit = "abc1234"
	Date = "2026-12-20T12:00:00Z"

	info := Info()
	if info.Version != Version || info.Commit != Commit || info.Date != Date {
		t.Fatalf("unexpected info: %#v", info)
	}
	out := Format()
	if !strings.Contains(out, "mica-mcp "+Version) {
		t.Fatalf("missing version in %q", out)
	}
	if !strings.Contains(out, "commit abc1234") || !strings.Contains(out, "built 2026-12-20T12:00:00Z") {
		t.Fatalf("missing build metadata in %q", out)
	}
	if got := ResolvedVersion(); got != Version {
		t.Fatalf("ResolvedVersion = %q, want %q", got, Version)
	}
}

func TestFormatOmitsUnknownMetadata(t *testing.T) {
	oldVersion, oldCommit, oldDate := Version, Commit, Date
	defer func() {
		Version, Commit, Date = oldVersion, oldCommit, oldDate
	}()
	Version = "dev"
	Commit = "unknown"
	Date = "unknown"
	out := Format()
	if strings.Contains(out, "commit") || strings.Contains(out, "built") {
		t.Fatalf("unexpected metadata in %q", out)
	}
	if !strings.HasPrefix(out, "mica-mcp ") {
		t.Fatalf("unexpected output %q", out)
	}
}
