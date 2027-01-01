package updater

import shared "github.com/taicaile/browserleash/internal/updater"

const (
	// DefaultEndpoint is the GitHub Releases API endpoint for BrowserLeash.
	DefaultEndpoint = shared.DefaultEndpoint

	// AllowedReleaseURLPrefix restricts release links strictly to this repository's releases.
	AllowedReleaseURLPrefix = shared.AllowedReleaseURLPrefix

	// UserAgent is the fixed, versionless User-Agent header sent on manual update checks.
	UserAgent = shared.UserAgent
)

// Status represents the outcome of a manual update check.
type Status = shared.Status

const (
	StatusUpToDate        = shared.StatusUpToDate
	StatusUpdateAvailable = shared.StatusUpdateAvailable
	StatusNoReleases      = shared.StatusNoReleases
	StatusError           = shared.StatusError
)

// Result is returned to the UI after an explicit user-triggered update check.
type Result = shared.Result

// Checker performs strictly manual, single-request release checks against GitHub Releases.
type Checker = shared.Checker

// SemVer represents a parsed Semantic Version 2.0.0 tag.
type SemVer = shared.SemVer

// NewChecker returns a Checker configured with safe defaults (5s timeout, zero redirects).
func NewChecker() *Checker {
	return shared.NewChecker()
}

// ValidateReleaseURL verifies that rawURL strictly points to the BrowserLeash GitHub Releases
// page over HTTPS without traversal or userinfo tricks.
func ValidateReleaseURL(rawURL string) (string, bool) {
	return shared.ValidateReleaseURL(rawURL)
}

// ParseSemVer parses a strict SemVer 2.0.0 string such as "0.2.0", "v0.3.1", or "v1.0.0-rc.1+build.4".
func ParseSemVer(raw string) (SemVer, error) {
	return shared.ParseSemVer(raw)
}

// CompareSemVer returns -1 if a < b, 0 if a == b, and +1 if a > b per SemVer 2.0.0.
func CompareSemVer(a, b SemVer) int {
	return shared.CompareSemVer(a, b)
}
