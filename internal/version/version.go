package version

import "fmt"

// Build metadata injected at compile time via -ldflags.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// String returns a human-readable version banner for CLI output.
func String() string {
	return fmt.Sprintf("simversed %s (commit=%s, built=%s)", Version, Commit, Date)
}
