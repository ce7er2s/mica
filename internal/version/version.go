package version

import (
	"fmt"
	"runtime/debug"
	"strings"
)

// These values are intended to be overridden at build time via -ldflags -X.
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// Info resolves build information from ldflags overrides, with a fallback to
// Go's embedded VCS build metadata for plain `go build` / `go run` runs.
func Info() BuildInfo {
	out := BuildInfo{Version: Version, Commit: Commit, Date: Date}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if out.Version == "" || out.Version == "dev" {
			if bi.Main.Version != "" && bi.Main.Version != "(devel)" {
				out.Version = bi.Main.Version
			}
		}
		var rev string
		var modified bool
		var vcsTime string
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				modified = s.Value == "true"
			case "vcs.time":
				vcsTime = s.Value
			}
		}
		if (out.Commit == "" || out.Commit == "unknown") && rev != "" {
			if len(rev) > 7 {
				rev = rev[:7]
			}
			if modified {
				rev += "-dirty"
			}
			out.Commit = rev
		}
		if (out.Date == "" || out.Date == "unknown") && vcsTime != "" {
			out.Date = vcsTime
		}
	}
	if out.Version == "" {
		out.Version = "dev"
	}
	if out.Commit == "" {
		out.Commit = "unknown"
	}
	if out.Date == "" {
		out.Date = "unknown"
	}
	return out
}

func ResolvedVersion() string {
	return Info().Version
}

// Format renders human-readable version information for --version.
func Format() string {
	info := Info()
	var b strings.Builder
	fmt.Fprintf(&b, "mica-mcp %s\n", info.Version)
	if info.Commit != "unknown" {
		fmt.Fprintf(&b, "commit %s\n", info.Commit)
	}
	if info.Date != "unknown" {
		fmt.Fprintf(&b, "built %s\n", info.Date)
	}
	return b.String()
}
