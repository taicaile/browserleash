package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/taicaile/browserleash/internal/version"
)

const (
	// DefaultEndpoint is the GitHub Releases API endpoint for BrowserLeash.
	DefaultEndpoint = "https://api.github.com/repos/taicaile/browserleash/releases/latest"

	// AllowedReleaseURLPrefix restricts release links strictly to this repository's releases.
	AllowedReleaseURLPrefix = "https://github.com/taicaile/browserleash/releases/"

	// UserAgent is a fixed, versionless User-Agent header that never leaks client version,
	// operating system, architecture, or machine identifiers.
	UserAgent = "BrowserLeash-Updater"

	defaultTimeout   = 5 * time.Second
	maxResponseBytes = 256 * 1024
)

// Status represents the outcome of a manual update check.
type Status string

const (
	StatusUpToDate        Status = "up_to_date"
	StatusUpdateAvailable Status = "update_available"
	StatusNoReleases      Status = "no_releases"
	StatusError           Status = "error"
)

// Result is returned after an explicit user-triggered update check.
type Result struct {
	Status         Status `json:"status"`
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version,omitempty"`
	ReleaseURL     string `json:"release_url,omitempty"`
	Message        string `json:"message"`
}

// Checker performs strictly manual, single-request release checks against GitHub Releases.
// It never runs on startup, never schedules timers, never sends telemetry or version headers,
// never follows redirects, enforces HTTPS, and never downloads or executes binaries.
type Checker struct {
	Endpoint       string
	CurrentVersion string
	HTTPClient     *http.Client
	Timeout        time.Duration

	// Unexported test-only toggle allowing HTTP loopback endpoints in unit tests.
	allowInsecureLoopback bool
}

// NewChecker returns a Checker configured with safe defaults (5s timeout, zero redirects).
func NewChecker() *Checker {
	return &Checker{
		Endpoint:       DefaultEndpoint,
		CurrentVersion: version.Canonical(),
		HTTPClient:     newNoRedirectClient(defaultTimeout),
	}
}

func newNoRedirectClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *Checker) validateEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("invalid update endpoint URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return nil
	}
	if scheme == "http" && c.allowInsecureLoopback {
		host := u.Hostname()
		if strings.EqualFold(host, "localhost") {
			return nil
		}
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
			return nil
		}
	}
	return errors.New("update endpoint must use HTTPS")
}

// Check executes a single HTTPS GET to check whether a newer stable release exists.
func (c *Checker) Check(ctx context.Context) Result {
	curVer := strings.TrimSpace(c.CurrentVersion)
	if curVer == "" {
		curVer = version.Canonical()
	}
	curSemver, err := ParseSemVer(curVer)
	if err != nil {
		return Result{
			Status:         StatusError,
			CurrentVersion: curVer,
			Message:        "Unable to read current application version.",
		}
	}

	endpoint := strings.TrimSpace(c.Endpoint)
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	if err := c.validateEndpoint(endpoint); err != nil {
		return Result{
			Status:         StatusError,
			CurrentVersion: curSemver.Canonical(),
			Message:        "Update check requires an HTTPS endpoint.",
		}
	}

	client := c.safeClient(ctx)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Result{
			Status:         StatusError,
			CurrentVersion: curSemver.Canonical(),
			Message:        "Unable to prepare update check request.",
		}
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		if isTimeoutError(err) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Result{
				Status:         StatusError,
				CurrentVersion: curSemver.Canonical(),
				Message:        "Update check timed out. Please try again.",
			}
		}
		return Result{
			Status:         StatusError,
			CurrentVersion: curSemver.Canonical(),
			Message:        "Could not reach GitHub Releases. Check your internet connection and try again.",
		}
	}
	defer resp.Body.Close()

	// Refuse all redirects (3xx responses returned because CheckRedirect returns ErrUseLastResponse).
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return Result{
			Status:         StatusError,
			CurrentVersion: curSemver.Canonical(),
			Message:        "Update check refused an unexpected redirect.",
		}
	}

	if resp.StatusCode == http.StatusNotFound {
		return Result{
			Status:         StatusNoReleases,
			CurrentVersion: curSemver.Canonical(),
			Message:        "No public releases yet",
		}
	}

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return Result{
			Status:         StatusError,
			CurrentVersion: curSemver.Canonical(),
			Message:        "GitHub rate limit reached. Please try again later.",
		}
	}

	if resp.StatusCode != http.StatusOK {
		return Result{
			Status:         StatusError,
			CurrentVersion: curSemver.Canonical(),
			Message:        fmt.Sprintf("Update check failed (HTTP %d).", resp.StatusCode),
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return Result{
			Status:         StatusError,
			CurrentVersion: curSemver.Canonical(),
			Message:        "Failed to read update response.",
		}
	}
	if len(body) > maxResponseBytes {
		return Result{
			Status:         StatusError,
			CurrentVersion: curSemver.Canonical(),
			Message:        "Update response was unexpectedly large.",
		}
	}

	var payload struct {
		TagName    string `json:"tag_name"`
		HTMLURL    string `json:"html_url"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return Result{
			Status:         StatusError,
			CurrentVersion: curSemver.Canonical(),
			Message:        "Received an unreadable response from GitHub Releases.",
		}
	}

	if payload.Draft {
		return Result{
			Status:         StatusNoReleases,
			CurrentVersion: curSemver.Canonical(),
			Message:        "No public releases yet",
		}
	}

	latestSemver, err := ParseSemVer(payload.TagName)
	if err != nil {
		return Result{
			Status:         StatusError,
			CurrentVersion: curSemver.Canonical(),
			Message:        "Latest release version could not be parsed.",
		}
	}

	// Never treat a GitHub prerelease as a stable update recommendation.
	if payload.Prerelease || len(latestSemver.Prerelease) > 0 {
		return Result{
			Status:         StatusUpToDate,
			CurrentVersion: curSemver.Canonical(),
			LatestVersion:  latestSemver.Canonical(),
			Message:        fmt.Sprintf("You're up to date (v%s)", curSemver.Canonical()),
		}
	}

	// Compare strictly using SemVer 2.0.0.
	if CompareSemVer(latestSemver, curSemver) <= 0 {
		return Result{
			Status:         StatusUpToDate,
			CurrentVersion: curSemver.Canonical(),
			LatestVersion:  latestSemver.Canonical(),
			Message:        fmt.Sprintf("You're up to date (v%s)", curSemver.Canonical()),
		}
	}

	releaseURL, ok := ValidateReleaseURL(payload.HTMLURL)
	if !ok {
		return Result{
			Status:         StatusError,
			CurrentVersion: curSemver.Canonical(),
			Message:        "Update check rejected an untrusted release link.",
		}
	}

	return Result{
		Status:         StatusUpdateAvailable,
		CurrentVersion: curSemver.Canonical(),
		LatestVersion:  latestSemver.Canonical(),
		ReleaseURL:     releaseURL,
		Message:        fmt.Sprintf("Update available: v%s", latestSemver.Canonical()),
	}
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (c *Checker) safeClient(ctx context.Context) *http.Client {
	var cloned http.Client
	if c.HTTPClient != nil {
		cloned = *c.HTTPClient
	}
	switch {
	case c.Timeout > 0:
		cloned.Timeout = c.Timeout
	case ctx != nil:
		if _, hasDeadline := ctx.Deadline(); hasDeadline {
			// Let the caller's context deadline control request duration (even when > defaultTimeout).
			cloned.Timeout = 0
		} else if cloned.Timeout <= 0 {
			cloned.Timeout = defaultTimeout
		}
	default:
		if cloned.Timeout <= 0 {
			cloned.Timeout = defaultTimeout
		}
	}
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cloned
}

// ValidateReleaseURL verifies that rawURL strictly points to the BrowserLeash GitHub Releases
// page over HTTPS without traversal or userinfo tricks.
func ValidateReleaseURL(rawURL string) (string, bool) {
	trimmed := strings.TrimSpace(rawURL)
	if !strings.HasPrefix(trimmed, AllowedReleaseURLPrefix) {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", false
	}
	if u.Scheme != "https" || !strings.EqualFold(u.Host, "github.com") || u.User != nil {
		return "", false
	}
	if !strings.HasPrefix(u.Path, "/taicaile/browserleash/releases/") {
		return "", false
	}
	if strings.Contains(u.Path, "..") || strings.Contains(trimmed, "\\") {
		return "", false
	}
	return trimmed, true
}

// SemVer represents a parsed Semantic Version 2.0.0 tag.
type SemVer struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease []string
}

// Canonical returns the normalized version string without a leading "v".
func (v SemVer) Canonical() string {
	base := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if len(v.Prerelease) > 0 {
		return base + "-" + strings.Join(v.Prerelease, ".")
	}
	return base
}

// ParseSemVer parses a strict SemVer 2.0.0 string such as "0.2.0", "v0.3.1", or "v1.0.0-rc.1+build.4".
func ParseSemVer(raw string) (SemVer, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return SemVer{}, errors.New("empty version")
	}

	// Validate and strip build metadata (+...) per SemVer 2.0.0 §10.
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		buildStr := s[plus+1:]
		if buildStr == "" {
			return SemVer{}, errors.New("empty build metadata")
		}
		for _, seg := range strings.Split(buildStr, ".") {
			if !isValidSemVerIdent(seg) {
				return SemVer{}, fmt.Errorf("invalid build metadata identifier %q", seg)
			}
		}
		s = s[:plus]
	}

	// Validate prerelease (-...) per SemVer 2.0.0 §9.
	var preParts []string
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		preStr := s[dash+1:]
		if preStr == "" {
			return SemVer{}, errors.New("empty prerelease identifier")
		}
		preParts = strings.Split(preStr, ".")
		for _, p := range preParts {
			if !isValidSemVerIdent(p) {
				return SemVer{}, fmt.Errorf("invalid prerelease identifier %q", p)
			}
			if isAllDigits(p) && len(p) > 1 && p[0] == '0' {
				return SemVer{}, fmt.Errorf("numeric prerelease identifier %q has leading zero", p)
			}
		}
		s = s[:dash]
	}

	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return SemVer{}, fmt.Errorf("invalid semver %q", raw)
	}
	major, err := parseStrictUint(parts[0])
	if err != nil {
		return SemVer{}, fmt.Errorf("invalid major version: %w", err)
	}
	minor, err := parseStrictUint(parts[1])
	if err != nil {
		return SemVer{}, fmt.Errorf("invalid minor version: %w", err)
	}
	patch, err := parseStrictUint(parts[2])
	if err != nil {
		return SemVer{}, fmt.Errorf("invalid patch version: %w", err)
	}

	return SemVer{
		Major:      major,
		Minor:      minor,
		Patch:      patch,
		Prerelease: preParts,
	}, nil
}

func isValidSemVerIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-') {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseStrictUint(s string) (int, error) {
	if !isAllDigits(s) {
		return 0, fmt.Errorf("non-digit in %q", s)
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("leading zero in %q", s)
	}
	return strconv.Atoi(s)
}

func compareNumericStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// CompareSemVer returns -1 if a < b, 0 if a == b, and +1 if a > b per SemVer 2.0.0.
func CompareSemVer(a, b SemVer) int {
	if a.Major != b.Major {
		if a.Major < b.Major {
			return -1
		}
		return 1
	}
	if a.Minor != b.Minor {
		if a.Minor < b.Minor {
			return -1
		}
		return 1
	}
	if a.Patch != b.Patch {
		if a.Patch < b.Patch {
			return -1
		}
		return 1
	}

	if len(a.Prerelease) == 0 && len(b.Prerelease) == 0 {
		return 0
	}
	if len(a.Prerelease) == 0 {
		return 1
	}
	if len(b.Prerelease) == 0 {
		return -1
	}

	n := len(a.Prerelease)
	if len(b.Prerelease) < n {
		n = len(b.Prerelease)
	}
	for i := 0; i < n; i++ {
		pa, pb := a.Prerelease[i], b.Prerelease[i]
		if pa == pb {
			continue
		}
		aNum := isAllDigits(pa)
		bNum := isAllDigits(pb)
		switch {
		case aNum && bNum:
			if cmp := compareNumericStrings(pa, pb); cmp != 0 {
				return cmp
			}
		case aNum && !bNum:
			return -1
		case !aNum && bNum:
			return 1
		default:
			if pa < pb {
				return -1
			}
			return 1
		}
	}
	if len(a.Prerelease) < len(b.Prerelease) {
		return -1
	}
	if len(a.Prerelease) > len(b.Prerelease) {
		return 1
	}
	return 0
}
