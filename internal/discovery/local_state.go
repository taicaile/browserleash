package discovery

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxLocalStateBytes strictly caps Chromium "Local State" reads at 4 MiB so oversized
// or hostile files can never cause unbounded memory allocation.
const maxLocalStateBytes = 4 * 1024 * 1024

// maxProfileDisplayRunes bounds the short profile display name shown in UI pills.
const maxProfileDisplayRunes = 32

// localStateDoc intentionally declares ONLY the local profile display label ("name")
// and active profile directory key. Privacy-sensitive fields such as user_name,
// gaia_name, gaia_given_name, and hosted_domain are NEVER declared or read.
type localStateDoc struct {
	Profile struct {
		LastUsed           string   `json:"last_used"`
		LastActiveProfiles []string `json:"last_active_profiles"`
		InfoCache          map[string]struct {
			Name string `json:"name"`
		} `json:"info_cache"`
	} `json:"profile"`
}

// ReadProfileDisplayName safely reads <userDataDir>/Local State using a bounded regular-file
// check (blocking FIFOs/devices/sockets and files > 4 MiB) under ctx, and returns the sanitized
// short local profile display name (e.g. "Taylor", "Work"). Returns "" on any error, missing file,
// generic placeholder ("Person 1", "Default"), or email-like value containing '@'.
func ReadProfileDisplayName(ctx context.Context, userDataDir string, readFn func(string) ([]byte, error)) string {
	dir := strings.TrimSpace(userDataDir)
	if dir == "" {
		return ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return ""
	}
	if readFn == nil {
		readFn = readBoundedLocalStateFile
	}
	data, err := readFileWithContext(ctx, readFn, filepath.Join(dir, "Local State"))
	if err != nil || len(data) == 0 || int64(len(data)) > maxLocalStateBytes {
		return ""
	}
	return ParseLocalStateProfileName(data)
}

// ParseLocalStateProfileName extracts and sanitizes the active profile's local display name
// from Chromium Local State JSON bytes without reading any account/email fields.
func ParseLocalStateProfileName(data []byte) string {
	if len(data) == 0 || int64(len(data)) > maxLocalStateBytes {
		return ""
	}
	var doc localStateDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return ""
	}
	if len(doc.Profile.InfoCache) == 0 {
		return ""
	}

	var keys []string
	if lu := strings.TrimSpace(doc.Profile.LastUsed); lu != "" {
		keys = append(keys, lu)
	}
	for _, k := range doc.Profile.LastActiveProfiles {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			keys = append(keys, trimmed)
		}
	}
	keys = append(keys, "Default")

	seen := make(map[string]bool, len(keys))
	for _, key := range keys {
		if seen[key] {
			continue
		}
		seen[key] = true
		entry, ok := doc.Profile.InfoCache[key]
		if !ok {
			continue
		}
		return SanitizeProfileDisplayName(entry.Name)
	}
	return ""
}

// HasDisallowedProfileRune reports whether raw contains any character that must never
// appear in a Chromium profile label (before trimming): ASCII or compatibility '@' forms,
// Unicode control chars (Cc, including C0/C1 such as U+009B), format/bidi chars (Cf,
// including RLO U+202E, isolates, ZWJ/ZWNJ), line/paragraph separators (Zl/Zp), or slashes.
func HasDisallowedProfileRune(raw string) bool {
	for _, r := range raw {
		switch r {
		case '@', '\uFF20', '\uFE6B', '/', '\\', '\uFF0F', '\uFF3C':
			return true
		}
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return true
		}
	}
	return false
}

// SanitizeProfileDisplayName filters a Chromium profile display label so emails ('@' and
// compatibility forms), Unicode control/bidi/separator characters, path separators, and
// generic placeholders ("Default", "Person 1") are never surfaced in UI or status JSON.
func SanitizeProfileDisplayName(raw string) string {
	// Reject disallowed runes BEFORE trimming so leading/trailing C0/C1 controls,
	// bidi format characters, or line/paragraph separators can never slip through.
	if HasDisallowedProfileRune(raw) {
		return ""
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	clean := strings.Map(func(r rune) rune {
		if r == '<' || r == '>' {
			return -1
		}
		return r
	}, trimmed)
	clean = strings.Join(strings.Fields(strings.TrimSpace(clean)), " ")
	if clean == "" {
		return ""
	}
	switch strings.ToLower(clean) {
	case "default", "person 1", "guest", "system profile", "your chrome":
		return ""
	}
	if utf8.RuneCountInString(clean) > maxProfileDisplayRunes {
		runes := []rune(clean)
		clean = strings.TrimSpace(string(runes[:maxProfileDisplayRunes]))
	}
	return clean
}
