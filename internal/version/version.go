package version

import (
	"runtime/debug"
	"strings"
)

// Version is overridden at build time via -ldflags -X with git describe output.
var Version = "dev"

func ResolvedVersion() string {
	if Version != "" && Version != "dev" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			return bi.Main.Version
		}
		var rev string
		var modified bool
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				modified = s.Value == "true"
			}
		}
		if rev != "" {
			if len(rev) > 7 {
				rev = rev[:7]
			}
			if modified {
				rev += "-dirty"
			}
			return "dev-" + rev
		}
	}
	return "dev"
}

func Format() string {
	return strings.TrimSpace(ResolvedVersion()) + "\n"
}
