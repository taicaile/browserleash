package proxy

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/taicaile/browserleash/internal/audit"
)

const (
	// MaxVisibleTabsSummary caps the number of visible tab summaries exposed in Status
	// so large browser sessions keep /control/status and UI snapshots bounded.
	MaxVisibleTabsSummary   = 50
	maxVisibleTabHostRunes  = 128
	maxVisibleTabTitleRunes = 120
	focusMaxAttempts        = 3
	focusMaxRescans         = 16
)

var (
	// ErrBrowserNotConnected is returned when FocusVisibleTab is called without an active upstream CDP connection.
	ErrBrowserNotConnected = errors.New("browser is not currently connected")
	// ErrNoVisibleTabs is returned when FocusVisibleTab finds no allowed visible page tabs to activate.
	ErrNoVisibleTabs = errors.New("no visible tabs are open in the connected browser")

	errFocusCandidateStale = errors.New("focus target is no longer visible or allowed")
	errFocusUpstreamGen    = errors.New("upstream browser reconnected before focus write")

	// Matches explicit URL schemes anywhere in a title regardless of preceding punctuation
	// (e.g. "Redirect:https://login.test/reset?ticket=SECRET", "view-source:https://...", "about:secret").
	urlSchemeTitleRe = regexp.MustCompile(`(?i)` +
		`(?:https?|wss?|file|ftp|chrome|chrome-extension|chrome-untrusted|edge|brave|arc|devtools)://` +
		`|(?:^|[^a-z0-9_-])(?:view-source|data|blob|javascript|filesystem|about):[^\s]`)

	// Matches relative URLs carrying query strings or fragments regardless of parameter name
	// (e.g. "/oauth/recover?ticket=RELATIVE_PRIVATE", "Redirect:/callback#secret").
	relativeURLWithQueryOrFragRe = regexp.MustCompile(`(?i)(?:^|[\s(\["',;:=])/[^\s?#]*[?#][^\s]+`)

	// Matches URL-style query key=value pairs anywhere in a title (including query-only
	// titles like "?ticket=QUERY_PRIVATE", "?filter[]=QUERY_PRIVATE", or "reset?ticket=SECRET").
	urlQueryKeyValRe = regexp.MustCompile(`(?i)\?[a-z0-9._\[\]-]+=[^\s&#]*`)

	// Matches fragment key=value or fragment-route titles (e.g. "#ticket=SECRET", "#/private/token").
	urlFragmentSecretRe = regexp.MustCompile(`(?i)(?:^|[\s(\["',;:=])#(?:[a-z0-9._-]+=[^\s&#]*|/[^\s]+)`)

	// Matches Authorization / Proxy-Authorization / Bearer / Basic / Cookie headers in titles.
	authCredentialTitleRe = regexp.MustCompile(`(?i)(?:^|[\s(\["',;:])(?:` +
		`(?:proxy-)?authorization\s*:\s*\S+` +
		`|bearer\s+\S+` +
		`|basic\s+[a-z0-9+/=_-]{8,}` +
		`|(?:set-)?cookie\s*:\s*[^;\s]+=[^;\s]+` +
		`)`)

	// Matches credential-bearing user:pass@host tokens.
	credentialTokenRe = regexp.MustCompile(`(?i)^[^\s/@:]+:[^\s/@]+@[^\s/]+`)

	// Matches sensitive query/fragment key=value patterns (token=, code=, api_key=, session=, etc.).
	sensitiveQueryParamRe = regexp.MustCompile(`(?i)(?:^|[?&;#/\s])(?:` +
		`access[_-]?token|id[_-]?token|refresh[_-]?token|auth[_-]?token|csrf[_-]?token|oauth[_-]?token|token|` +
		`code|api[_-]?key|secret|client[_-]?secret|private[_-]?key|key|` +
		`session(?:[_-]?id)?|sid|jwt|sig|signature|password|passwd|pwd|auth|bearer|credential` +
		`)=[^\s&#]*`)
)

// VisibleTabSummary is a strictly privacy-sanitized summary of a single non-blocked
// page tab currently visible to AI tools. Query strings, URL paths, fragments,
// credentials, and Unicode bidi/control characters are never included.
type VisibleTabSummary struct {
	Host  string `json:"host"`
	Title string `json:"title"`
}

// SanitizeVisibleTabText strips Unicode control characters (C0, DEL, C1), format/bidi
// characters (Cf including RLO/LRO/isolates/ZWJ/BOM), collapses whitespace and line/paragraph
// separators (Zl/Zp) to single ASCII spaces, and bounds the result to maxRunes.
func SanitizeVisibleTabText(raw string, maxRunes int) string {
	if raw == "" {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(raw))
	prevSpace := true
	for _, r := range raw {
		if r == unicode.ReplacementChar {
			continue
		}
		if unicode.Is(unicode.Cf, r) {
			continue
		}
		if unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || unicode.IsSpace(r) {
			if !prevSpace {
				sb.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		sb.WriteRune(r)
		prevSpace = false
	}
	cleaned := strings.TrimSpace(sb.String())
	if maxRunes <= 0 || cleaned == "" {
		return cleaned
	}
	runes := []rune(cleaned)
	if len(runes) <= maxRunes {
		return cleaned
	}
	if maxRunes >= 4 {
		return strings.TrimSpace(string(runes[:maxRunes-1])) + "…"
	}
	return string(runes[:maxRunes])
}

func splitHostAndOptionalPort(hostPort string) (host string, port string) {
	hp := strings.TrimSpace(hostPort)
	if hp == "" {
		return "", ""
	}
	if strings.HasPrefix(hp, "[") {
		if h, p, err := net.SplitHostPort(hp); err == nil {
			return h, p
		}
		return strings.TrimSuffix(strings.TrimPrefix(hp, "["), "]"), ""
	}
	if strings.Count(hp, ":") == 1 {
		if h, p, err := net.SplitHostPort(hp); err == nil {
			return h, p
		}
	}
	return hp, ""
}

// expandHostForms returns lowercase ASCII (Punycode) and Unicode IDNA variants
// (including optional www. and :port suffixes) for matching Chromium untitled fallback titles.
func expandHostForms(hostHint string) []string {
	h, port := splitHostAndOptionalPort(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostHint), ".")))
	if h == "" {
		return nil
	}
	seen := make(map[string]struct{}, 8)
	out := make([]string, 0, 8)
	add := func(base string) {
		base = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(base), "."))
		if base == "" {
			return
		}
		candidates := []string{base}
		if strings.Contains(base, ":") {
			// Preserve bracketed IPv6 literal form even when no port is present (e.g. "[::1]", "[2001:db8::1]").
			candidates = append(candidates, "["+base+"]")
		} else if !strings.HasPrefix(base, "www.") && net.ParseIP(base) == nil && base != "localhost" {
			candidates = append(candidates, "www."+base)
		}
		for _, c := range candidates {
			if _, ok := seen[c]; !ok {
				seen[c] = struct{}{}
				out = append(out, c)
			}
			if port != "" && !strings.HasPrefix(c, "[") {
				withPort := net.JoinHostPort(c, port)
				if _, ok := seen[withPort]; !ok {
					seen[withPort] = struct{}{}
					out = append(out, withPort)
				}
			}
		}
	}

	add(h)
	if ascii := idnaToASCII(h); ascii != "" {
		add(ascii)
	}
	if uni := idnaToUnicode(h); uni != "" {
		add(uni)
	}
	return out
}

const (
	punyBase        int32 = 36
	punyTMin        int32 = 1
	punyTMax        int32 = 26
	punySkew        int32 = 38
	punyDamp        int32 = 700
	punyInitialBias int32 = 72
	punyInitialN    int32 = 128
)

func punyAdapt(delta, numPoints int32, firstTime bool) int32 {
	if firstTime {
		delta /= punyDamp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := int32(0)
	for delta > ((punyBase-punyTMin)*punyTMax)/2 {
		delta /= punyBase - punyTMin
		k += punyBase
	}
	return k + (punyBase-punyTMin+1)*delta/(delta+punySkew)
}

func punyThreshold(k, bias int32) int32 {
	if k <= bias+punyTMin {
		return punyTMin
	}
	if k >= bias+punyTMax {
		return punyTMax
	}
	return k - bias
}

func punyDecodeDigit(c byte) (int32, bool) {
	switch {
	case c >= 'a' && c <= 'z':
		return int32(c - 'a'), true
	case c >= 'A' && c <= 'Z':
		return int32(c - 'A'), true
	case c >= '0' && c <= '9':
		return int32(c-'0') + 26, true
	default:
		return 0, false
	}
}

func punyEncodeDigit(d int32) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + (d - 26))
}

func punyDecodeLabel(encoded string) (string, bool) {
	n := punyInitialN
	i := int32(0)
	bias := punyInitialBias

	var output []rune
	pos := 0
	if delim := strings.LastIndexByte(encoded, '-'); delim >= 0 {
		for j := 0; j < delim; j++ {
			if encoded[j] >= 0x80 {
				return "", false
			}
			output = append(output, rune(encoded[j]))
		}
		pos = delim + 1
	}

	for pos < len(encoded) {
		oldI := i
		w := int32(1)
		for k := punyBase; ; k += punyBase {
			if pos >= len(encoded) {
				return "", false
			}
			d, ok := punyDecodeDigit(encoded[pos])
			pos++
			if !ok || d > (math.MaxInt32-i)/w {
				return "", false
			}
			i += d * w
			t := punyThreshold(k, bias)
			if d < t {
				break
			}
			if w > math.MaxInt32/(punyBase-t) {
				return "", false
			}
			w *= punyBase - t
		}
		outLen := int32(len(output) + 1)
		bias = punyAdapt(i-oldI, outLen, oldI == 0)
		if i/outLen > math.MaxInt32-n {
			return "", false
		}
		n += i / outLen
		i %= outLen
		if !utf8.ValidRune(rune(n)) {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return string(output), true
}

func punyEncodeLabel(label string) (string, bool) {
	runes := []rune(label)
	var sb strings.Builder
	basicCount := int32(0)
	for _, r := range runes {
		if r < 0x80 {
			sb.WriteByte(byte(r))
			basicCount++
		}
	}
	total := int32(len(runes))
	if basicCount == total {
		return label, true
	}
	if basicCount > 0 {
		sb.WriteByte('-')
	}

	n := punyInitialN
	delta := int32(0)
	bias := punyInitialBias
	h := basicCount

	for h < total {
		m := int32(math.MaxInt32)
		for _, r := range runes {
			if r >= n && r < m {
				m = r
			}
		}
		if m-n > (math.MaxInt32-delta)/(h+1) {
			return "", false
		}
		delta += (m - n) * (h + 1)
		n = m
		for _, r := range runes {
			if r < n {
				if delta == math.MaxInt32 {
					return "", false
				}
				delta++
			} else if r == n {
				q := delta
				for k := punyBase; ; k += punyBase {
					t := punyThreshold(k, bias)
					if q < t {
						break
					}
					sb.WriteByte(punyEncodeDigit(t + (q-t)%(punyBase-t)))
					q = (q - t) / (punyBase - t)
				}
				sb.WriteByte(punyEncodeDigit(q))
				bias = punyAdapt(delta, h+1, h == basicCount)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return "xn--" + sb.String(), true
}

func idnaToUnicode(host string) string {
	if host == "" || !strings.Contains(strings.ToLower(host), "xn--") {
		return host
	}
	labels := strings.Split(strings.ToLower(host), ".")
	changed := false
	for idx, lbl := range labels {
		if strings.HasPrefix(lbl, "xn--") && len(lbl) > 4 {
			if dec, ok := punyDecodeLabel(lbl[4:]); ok && dec != "" {
				labels[idx] = strings.ToLower(dec)
				changed = true
			}
		}
	}
	if !changed {
		return host
	}
	return strings.Join(labels, ".")
}

func idnaToASCII(host string) string {
	if host == "" {
		return ""
	}
	hasNonASCII := false
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return strings.ToLower(host)
	}
	labels := strings.Split(strings.ToLower(host), ".")
	for idx, lbl := range labels {
		if enc, ok := punyEncodeLabel(lbl); ok {
			labels[idx] = enc
		}
	}
	return strings.Join(labels, ".")
}

func isValidDomainLabel(label string) bool {
	if label == "" {
		return false
	}
	runes := []rune(label)
	if !unicode.IsLetter(runes[0]) && !unicode.IsDigit(runes[0]) {
		return false
	}
	last := runes[len(runes)-1]
	if !unicode.IsLetter(last) && !unicode.IsDigit(last) {
		return false
	}
	for _, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' {
			return false
		}
	}
	return true
}

func isHostLikeAuthority(authority string) bool {
	auth := strings.ToLower(strings.TrimSpace(authority))
	if auth == "" {
		return false
	}
	host := auth
	if strings.HasPrefix(auth, "[") {
		if end := strings.IndexByte(auth, ']'); end > 1 {
			host = auth[1:end]
			rest := auth[end+1:]
			if rest != "" {
				if !strings.HasPrefix(rest, ":") {
					return false
				}
				p, err := strconv.Atoi(rest[1:])
				if err != nil || p < 1 || p > 65535 {
					return false
				}
			}
			return net.ParseIP(host) != nil
		}
		return false
	}
	if idx := strings.LastIndexByte(auth, ':'); idx >= 0 {
		pStr := auth[idx+1:]
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
		host = auth[:idx]
	}
	if host == "localhost" || net.ParseIP(host) != nil {
		return true
	}
	if !strings.Contains(host, ".") {
		return false
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if !isValidDomainLabel(lbl) {
			return false
		}
	}
	tld := labels[len(labels)-1]
	if strings.HasPrefix(tld, "xn--") && len(tld) >= 6 {
		return true
	}
	tldRunes := []rune(tld)
	if len(tldRunes) < 2 {
		return false
	}
	for _, r := range tldRunes {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	return true
}

// startsWithBracketedIPv6 reports whether s begins with a real bracketed IPv6 authority
// literal (e.g. "[::1]/..." or "[2001:db8::1]:8080/..."), distinguishing it from ordinary
// surrounding punctuation brackets such as "[square.test/private]" or "[bücher.example/path]".
func startsWithBracketedIPv6(s string) bool {
	if !strings.HasPrefix(s, "[") {
		return false
	}
	closeIdx := strings.IndexByte(s, ']')
	if closeIdx <= 1 {
		return false
	}
	hostPart := s[1:closeIdx]
	if !strings.Contains(hostPart, ":") {
		return false
	}
	addr, err := netip.ParseAddr(hostPart)
	return err == nil && addr.Is6()
}

// trimURLTokenPunctuation trims surrounding quotes/parentheses/brackets without stripping
// the brackets of a real IPv6 authority literal such as "[::1]/private#secret".
func trimURLTokenPunctuation(tok string) string {
	s := strings.Trim(tok, "()<>\"',;")
	for s != "" {
		if strings.HasPrefix(s, "[") && !startsWithBracketedIPv6(s) {
			s = strings.TrimLeft(s[1:], "()<>\"',;")
			s = strings.TrimRight(s, "]()<>\"',;")
			continue
		}
		if strings.HasSuffix(s, "]") && !startsWithBracketedIPv6(s) {
			s = strings.TrimRight(s[:len(s)-1], "()<>\"',;")
			continue
		}
		break
	}
	return s
}

// looksLikeSchemelessURLToken detects scheme-less ASCII, IDN Unicode, or bracketed IPv6
// host/path/query/fragment URLs (e.g. "bücher.example/reset?ticket=IDN_PRIVATE#secret",
// "[::1]/private/INTERNAL_PATH#IP_SECRET", "127.0.0.1:8080/oauth", "Redirect:example.com/reset").
func looksLikeSchemelessURLToken(tok string) bool {
	s := trimURLTokenPunctuation(tok)
	if s == "" {
		return false
	}
	// Also inspect suffix after an embedded label prefix like "Redirect:host.example/path",
	// taking care not to split inside a bracketed IPv6 literal like "[::1]/path".
	candidates := []string{s}
	if !strings.HasPrefix(s, "[") {
		if colon := strings.IndexByte(s, ':'); colon > 0 && colon+1 < len(s) {
			after := s[colon+1:]
			// Only split as prefix label if what follows is NOT a port number (digits before /?#).
			sep := strings.IndexAny(after, "/?#")
			portPart := after
			if sep >= 0 {
				portPart = after[:sep]
			}
			if _, err := strconv.Atoi(portPart); err != nil {
				candidates = append(candidates, after)
			}
		}
	}
	for _, cand := range candidates {
		sep := strings.IndexAny(cand, "/?#")
		if sep <= 0 {
			continue
		}
		if isHostLikeAuthority(cand[:sep]) {
			return true
		}
	}
	return false
}

func isURLLikeOrSensitiveTitle(cleanedTitle, hostHint string) bool {
	if cleanedTitle == "" {
		return false
	}
	// Suppress whole query-only ("?QUERY_PRIVATE", "?filter[]=QUERY_PRIVATE") and
	// fragment-only ("#FRAGMENT_PRIVATE", "#auth/FRAGMENT_PRIVATE") titles unconditionally
	// before truncation while preserving benign titles with embedded '#' ("PR #26 · Code Review").
	if (cleanedTitle[0] == '?' || cleanedTitle[0] == '#') && len(cleanedTitle) > 1 {
		return true
	}
	if urlSchemeTitleRe.MatchString(cleanedTitle) {
		return true
	}
	if authCredentialTitleRe.MatchString(cleanedTitle) {
		return true
	}
	if sensitiveQueryParamRe.MatchString(cleanedTitle) {
		return true
	}
	if relativeURLWithQueryOrFragRe.MatchString(cleanedTitle) {
		return true
	}
	if urlQueryKeyValRe.MatchString(cleanedTitle) {
		return true
	}
	if urlFragmentSecretRe.MatchString(cleanedTitle) {
		return true
	}

	lowerTitle := strings.ToLower(cleanedTitle)
	for _, hostForm := range expandHostForms(hostHint) {
		if strings.HasPrefix(lowerTitle, hostForm) && len(lowerTitle) > len(hostForm) {
			next := lowerTitle[len(hostForm)]
			if next == '/' || next == '?' || next == '#' || next == ':' {
				return true
			}
		}
	}

	for _, tok := range strings.Fields(cleanedTitle) {
		trimmedTok := trimURLTokenPunctuation(tok)
		if trimmedTok == "" {
			continue
		}
		if looksLikeSchemelessURLToken(trimmedTok) {
			return true
		}
		if credentialTokenRe.MatchString(trimmedTok) {
			return true
		}
		// Reject tokens carrying '@' along with URL delimiters ('/' or '?' or '#').
		if strings.Contains(trimmedTok, "@") && strings.ContainsAny(trimmedTok, "/?#") {
			return true
		}
	}
	return false
}

// SanitizeVisibleTabTitle strips bidi/control characters, suppresses URL-like or
// token-bearing Chromium fallback titles BEFORE truncation, and bounds length for display.
func SanitizeVisibleTabTitle(rawTitle string) string {
	return SanitizeVisibleTabTitleForURL(rawTitle, "")
}

// SanitizeVisibleTabTitleForURL sanitizes a tab title using the tab's URL host (both
// IDNA ASCII/Punycode and Unicode forms) as an additional signal to suppress untitled
// Chromium host/path/query fallback titles BEFORE truncation.
func SanitizeVisibleTabTitleForURL(rawTitle, rawURL string) string {
	cleaned := SanitizeVisibleTabText(rawTitle, 0)
	if cleaned == "" {
		return ""
	}
	hostHint := ""
	if rawURL != "" {
		hostHint = SanitizeVisibleTabHost(rawURL)
		if hostHint == "" && !strings.Contains(rawURL, "://") {
			hostHint = SanitizeVisibleTabText(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawURL), ".")), maxVisibleTabHostRunes)
		}
	}
	if isURLLikeOrSensitiveTitle(cleaned, hostHint) {
		return ""
	}
	return SanitizeVisibleTabText(cleaned, maxVisibleTabTitleRunes)
}

// SanitizeVisibleTabHost extracts ONLY a safe host (for http/https) or minimal scheme label
// (for non-http URLs such as about:blank, about:srcdoc, about:newtab, about:page,
// chrome://newtab, file://, data:, blob:) without ever exposing query strings, auth tokens,
// userinfo, paths, opaque about: identifiers, or local filenames.
func SanitizeVisibleTabHost(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "about:blank"
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https":
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
		if host == "" {
			return ""
		}
		port := strings.TrimSpace(u.Port())
		formatted := host
		if port != "" && !((scheme == "http" && port == "80") || (scheme == "https" && port == "443")) {
			formatted = net.JoinHostPort(host, port)
		} else if strings.Contains(host, ":") {
			formatted = "[" + host + "]"
		}
		return SanitizeVisibleTabText(formatted, maxVisibleTabHostRunes)
	case "about":
		opaque := strings.ToLower(strings.TrimSpace(u.Opaque))
		if opaque == "" {
			opaque = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(u.Path), "/"))
		}
		if idx := strings.IndexAny(opaque, "?#/"); idx >= 0 {
			opaque = opaque[:idx]
		}
		switch opaque {
		case "", "blank":
			return "about:blank"
		case "srcdoc":
			return "about:srcdoc"
		case "newtab":
			return "about:newtab"
		default:
			return "about:page"
		}
	case "chrome", "edge", "brave", "arc", "chrome-untrusted", "devtools":
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
		if host == "" {
			return scheme + "://"
		}
		return SanitizeVisibleTabText(scheme+"://"+host, maxVisibleTabHostRunes)
	case "chrome-extension", "moz-extension", "safari-web-extension", "file":
		return scheme + "://"
	case "":
		return ""
	default:
		// Never leak data:, blob:, javascript:, view-source:, or custom-scheme payloads/paths/tokens.
		var sb strings.Builder
		for _, r := range scheme {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '-' || r == '.' {
				sb.WriteRune(r)
			}
		}
		if sb.Len() == 0 {
			return ""
		}
		return SanitizeVisibleTabText(sb.String()+":", maxVisibleTabHostRunes)
	}
}

type visiblePageCandidate struct {
	targetID string
	url      string
	host     string
	title    string
	isWeb    bool
}

func isWebSchemeURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	s := strings.ToLower(u.Scheme)
	return (s == "http" || s == "https") && strings.TrimSpace(u.Hostname()) != ""
}

// FocusVisibleTab sends an explicit, user-triggered CDP Target.activateTarget command
// for a single currently allowed, visible "page" tab so the connected browser window
// comes to the front. It is NEVER called automatically on connect or polling, never
// weakens no_focus for downstream AI clients, honors ctx cancellation while waiting
// for the upstream writer, atomically re-verifies upstream generation, target
// existence, and live policy AFTER acquiring the upstream write slot, and rescans
// eligible candidates without consuming activation retry budget on stale/skipped entries.
func (p *Proxy) FocusVisibleTab(ctx context.Context) (VisibleTabSummary, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	p.mu.RLock()
	if p.closed || !p.upstreamConnected || p.upstreamConn == nil {
		p.mu.RUnlock()
		return VisibleTabSummary{}, ErrBrowserNotConnected
	}
	expectedUpGen := p.upstreamGen
	p.mu.RUnlock()

	timeout := p.internalCallTimeout
	if timeout <= 0 || timeout > 3*time.Second {
		timeout = 3 * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	failedWriteIDs := make(map[string]struct{}, focusMaxAttempts)
	writeAttempts := 0
	var lastErr error

	for rescan := 0; rescan < focusMaxRescans && writeAttempts < focusMaxAttempts; rescan++ {
		if err := callCtx.Err(); err != nil {
			return VisibleTabSummary{}, err
		}

		p.mu.RLock()
		if p.closed || !p.upstreamConnected || p.upstreamConn == nil || p.upstreamGen != expectedUpGen {
			p.mu.RUnlock()
			return VisibleTabSummary{}, ErrBrowserNotConnected
		}
		polSnap := p.opts.Policy.URLSnapshot()
		fullAccess := p.isFullAccessActiveLocked()
		rawPages := make([]TargetInfo, 0, len(p.targets))
		for _, ti := range p.targets {
			if strings.EqualFold(strings.TrimSpace(ti.Type), "page") && strings.TrimSpace(ti.TargetID) != "" {
				if _, alreadyFailed := failedWriteIDs[ti.TargetID]; alreadyFailed {
					continue
				}
				rawPages = append(rawPages, ti)
			}
		}
		p.mu.RUnlock()

		candidates := make([]visiblePageCandidate, 0, len(rawPages))
		for _, ti := range rawPages {
			if !checkTargetAllowedWithSnapshot(polSnap, fullAccess, ti).Allowed {
				continue
			}
			candidates = append(candidates, visiblePageCandidate{
				targetID: ti.TargetID,
				url:      ti.URL,
				host:     SanitizeVisibleTabHost(ti.URL),
				title:    SanitizeVisibleTabTitleForURL(ti.Title, ti.URL),
				isWeb:    isWebSchemeURL(ti.URL),
			})
		}
		if len(candidates) == 0 {
			break
		}

		// Deterministic ordering: prefer real http(s) pages over about:blank/chrome:// pages.
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].isWeb != candidates[j].isWeb {
				return candidates[i].isWeb
			}
			hi, hj := strings.ToLower(candidates[i].host), strings.ToLower(candidates[j].host)
			if hi != hj {
				return hi < hj
			}
			ti, tj := strings.ToLower(candidates[i].title), strings.ToLower(candidates[j].title)
			if ti != tj {
				return ti < tj
			}
			return candidates[i].targetID < candidates[j].targetID
		})

		cand := candidates[0]
		var verifiedTarget TargetInfo
		passedPreCheck := false

		// Re-verify upstream generation, target metadata, and live policy AFTER acquiring
		// upstreamWriteMu (inside callInternalChecked under p.mu) so neither policy denial,
		// navigation to a protected site, nor upstream reconnect can race the write.
		preWriteCheck := func() error {
			if p.upstreamGen != expectedUpGen {
				return errFocusUpstreamGen
			}
			liveTarget, exists := p.targets[cand.targetID]
			if !exists || !strings.EqualFold(strings.TrimSpace(liveTarget.Type), "page") {
				return errFocusCandidateStale
			}
			if !checkTargetAllowedWithSnapshot(p.opts.Policy.URLSnapshot(), p.isFullAccessActiveLocked(), liveTarget).Allowed {
				return errFocusCandidateStale
			}
			verifiedTarget = liveTarget
			passedPreCheck = true
			return nil
		}

		resp, err := p.callInternalChecked(callCtx, "Target.activateTarget", map[string]any{
			"targetId": cand.targetID,
		}, "", preWriteCheck)
		if err != nil {
			if errors.Is(err, errFocusUpstreamGen) || errors.Is(err, ErrBrowserNotConnected) {
				return VisibleTabSummary{}, ErrBrowserNotConnected
			}
			if errors.Is(err, errFocusCandidateStale) {
				// Candidate became denied/navigated/closed before writing; do NOT consume
				// activation retry budget — immediately rescan fresh eligible candidates.
				continue
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return VisibleTabSummary{}, err
			}
			if passedPreCheck {
				writeAttempts++
				failedWriteIDs[cand.targetID] = struct{}{}
			}
			lastErr = err
			continue
		}

		writeAttempts++
		if resp.Error != nil {
			failedWriteIDs[cand.targetID] = struct{}{}
			msgLower := strings.ToLower(resp.Error.Message)
			if strings.Contains(msgLower, "no target") || strings.Contains(msgLower, "not found") {
				lastErr = fmt.Errorf("CDP Target.activateTarget: %s", resp.Error.Message)
				continue
			}
			return VisibleTabSummary{}, fmt.Errorf("browser could not focus tab: %s", SanitizeVisibleTabText(resp.Error.Message, 120))
		}

		summary := VisibleTabSummary{
			Host:  SanitizeVisibleTabHost(verifiedTarget.URL),
			Title: SanitizeVisibleTabTitleForURL(verifiedTarget.Title, verifiedTarget.URL),
		}
		p.opts.Audit.Record(audit.Entry{
			ClientID: "control",
			Method:   "control_focus_browser",
			TargetID: cand.targetID,
			Host:     summary.Host,
			Decision: audit.DecisionAllow,
			Reason:   "manual_user_focus",
		})
		return summary, nil
	}

	if lastErr != nil {
		return VisibleTabSummary{}, lastErr
	}
	return VisibleTabSummary{}, ErrNoVisibleTabs
}
