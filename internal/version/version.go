package version

import (
	"fmt"
	"strings"
)

// Version, Commit, and BuildDate are overridden at build time via -ldflags -X.
var (
	Version   = "0.1.3"
	Commit    = "dev"
	BuildDate = "unknown"
)

// Info captures structured build version metadata for CLI and UI consumers.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
}

// Current returns the normalized build metadata struct.
func Current() Info {
	return Info{
		Version:   Canonical(),
		Commit:    normalizedOrDefault(Commit, "dev"),
		BuildDate: normalizedOrDefault(BuildDate, "unknown"),
	}
}

// Canonical returns the version string without any leading "v" prefix.
func Canonical() string {
	v := strings.TrimSpace(Version)
	v = strings.TrimPrefix(v, "v")
	if v == "" {
		return "0.0.0-dev"
	}
	return v
}

// Short returns the concise human-facing version string prefixed with "v" (e.g. "v0.2.0").
func Short() string {
	return "v" + Canonical()
}

// Full returns the detailed CLI version string including commit and build date.
func Full() string {
	info := Current()
	return fmt.Sprintf("v%s (commit %s, built %s)", info.Version, info.Commit, info.BuildDate)
}

func normalizedOrDefault(raw, fallback string) string {
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		return trimmed
	}
	return fallback
}
