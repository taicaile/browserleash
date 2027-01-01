package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Browser identifies a supported Chromium-based browser selector.
type Browser string

const (
	BrowserAuto   Browser = "auto"
	BrowserChrome Browser = "chrome"
	BrowserBrave  Browser = "brave"
	BrowserEdge   Browser = "edge"
	BrowserArc    Browser = "arc"
)

// ParseBrowser validates and normalizes a browser selector string.
func ParseBrowser(raw string) (Browser, error) {
	b := Browser(strings.ToLower(strings.TrimSpace(raw)))
	if b == "" {
		return BrowserAuto, nil
	}
	switch b {
	case BrowserAuto, BrowserChrome, BrowserBrave, BrowserEdge, BrowserArc:
		return b, nil
	default:
		return "", fmt.Errorf("unsupported browser %q (expected auto|chrome|brave|edge|arc)", raw)
	}
}

// Discovery source identifiers attached to Endpoint.Source.
const (
	SourceExplicit                    = "explicit"
	SourceDevToolsActivePort          = "devtools-active-port"
	SourceExplicitDevToolsActivePort  = "explicit-devtools-active-port"
	SourceHTTPFallback                = "http-fallback"
	SourceHTTPFallbackDevToolsBrowser = "http-fallback-devtools-browser"
	SourceExplicitDevToolsBrowser     = "explicit-devtools-browser"
)

// Endpoint describes a discovered upstream browser debugging endpoint.
type Endpoint struct {
	WSURL            string `json:"ws_url"`
	HTTPBaseURL      string `json:"http_base_url"`
	Browser          string `json:"browser"`
	Source           string `json:"source"`
	UserDataDir      string `json:"user_data_dir,omitempty"`
	ProfileName      string `json:"profile_name,omitempty"`
	RequiresApproval bool   `json:"requires_approval,omitempty"`
}

// IsSyntheticDevToolsBrowserFallback reports whether this endpoint was synthesized
// from a loopback HTTP 404 /json/version probe without a readable DevToolsActivePort file.
func (e *Endpoint) IsSyntheticDevToolsBrowserFallback() bool {
	if e == nil {
		return false
	}
	return e.Source == SourceHTTPFallbackDevToolsBrowser || e.Source == SourceExplicitDevToolsBrowser
}

// Options configures browser debugging endpoint discovery.
type Options struct {
	Upstream      string
	ChromeWS      string
	ChromeURL     string
	Browser       Browser
	HTTPClient    *http.Client
	FallbackURL   string
	GOOS          string
	HomeDir       string
	LocalAppData  string
	XDGConfigHome string
	DialTimeout   time.Duration

	// readFile overrides DevToolsActivePort file reads in unit tests (e.g. deterministic EPERM/TCC simulation).
	readFile func(string) ([]byte, error)
	// readLocalState overrides Local State reads in unit tests.
	readLocalState func(string) ([]byte, error)
}

type candidateDir struct {
	browser Browser
	path    string
}

// DefaultFallbackURL is the conventional local CDP HTTP debugging address.
const DefaultFallbackURL = "http://127.0.0.1:9222"

// DefaultIPv6FallbackURL is the IPv6 loopback fallback probed when DefaultFallbackURL is unreachable.
const DefaultIPv6FallbackURL = "http://[::1]:9222"

func newDirectLoopbackHTTPClient(timeout time.Duration) (*http.Client, *http.Transport) {
	transport := &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			if req != nil && req.URL != nil && isLoopbackHost(req.URL.Hostname()) {
				return nil, nil
			}
			return http.ProxyFromEnvironment(req)
		},
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		DisableKeepAlives: true,
		MaxIdleConns:      2,
		IdleConnTimeout:   10 * time.Second,
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Local CDP HTTP endpoints never legitimately redirect; refusing redirects
			// guarantees a loopback probe cannot escape loopback.
			if len(via) > 0 && via[0].URL != nil && isLoopbackHost(via[0].URL.Hostname()) {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}
	return client, transport
}

func loopbackPinnedHTTPClient(base *http.Client) *http.Client {
	cp := *base
	prev := base.CheckRedirect
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 && via[0].URL != nil && isLoopbackHost(via[0].URL.Hostname()) {
			return http.ErrUseLastResponse
		}
		if prev != nil {
			return prev(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &cp
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func sanitizeURLForError(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "<redacted-url>"
	}
	if u.Opaque != "" {
		return u.Scheme + ":<redacted>"
	}
	u.User = nil
	if u.RawQuery != "" {
		u.RawQuery = "redacted"
	}
	u.Fragment = ""
	if strings.HasPrefix(u.Path, "/t/") {
		rest := strings.TrimPrefix(u.Path, "/t/")
		if slash := strings.IndexByte(rest, '/'); slash > 0 {
			u.Path = "/t/REDACTED" + rest[slash:]
		} else {
			u.Path = "/t/REDACTED"
		}
		u.RawPath = ""
	}
	return u.String()
}

func sameLoopbackHost(a, b string) bool {
	na := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(a, "["), "]")))
	nb := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(b, "["), "]")))
	if na == "" || nb == "" {
		return false
	}
	ipA := net.ParseIP(na)
	ipB := net.ParseIP(nb)
	if ipA != nil && ipB != nil {
		// Distinguish IPv4 (127.0.0.1) vs IPv6 (::1) and distinct loopback IPs strictly.
		if (ipA.To4() != nil) != (ipB.To4() != nil) {
			return false
		}
		return ipA.Equal(ipB)
	}
	return na == nb
}

func validateLoopbackWSURL(rawWS string, expectedHost string, expectedPort int) (string, bool) {
	trimmed := strings.TrimSpace(rawWS)
	if trimmed == "" {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return "", false
	}
	if u.Host == "" || u.User != nil || !isLoopbackHost(u.Hostname()) {
		return "", false
	}
	if expectedHost != "" && !sameLoopbackHost(u.Hostname(), expectedHost) {
		return "", false
	}
	if expectedPort > 0 && portFromURL(u) != expectedPort {
		return "", false
	}
	return trimmed, true
}

// Discover locates an active browser remote debugging endpoint.
func Discover(ctx context.Context, opts Options) (*Endpoint, error) {
	if opts.Browser == "" {
		opts.Browser = BrowserAuto
	}
	var ownedTransport *http.Transport
	if opts.HTTPClient == nil {
		opts.HTTPClient, ownedTransport = newDirectLoopbackHTTPClient(3 * time.Second)
		defer ownedTransport.CloseIdleConnections()
	}
	loopbackClient := loopbackPinnedHTTPClient(opts.HTTPClient)
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 1 * time.Second
	}
	fallbackExplicit := strings.TrimSpace(opts.FallbackURL) != ""
	if !fallbackExplicit {
		opts.FallbackURL = DefaultFallbackURL
	}
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	readFileFn := opts.readFile
	if readFileFn == nil {
		// Use the bounded regular-file reader so FIFOs/sockets/devices and >4KB files
		// in unrelated browser profiles can never hang or bloat discovery.
		readFileFn = readBoundedActivePortFile
	}

	// 1. Explicit overrides (--upstream / --chrome-ws / --chrome-url) take highest precedence.
	explicitRaw, err := resolveOverrideSelection(opts)
	if err != nil {
		return nil, err
	}
	if explicitRaw != "" {
		return resolveExplicitUpstream(ctx, explicitRaw, opts, loopbackClient, readFileFn)
	}

	// 2. Scan DevToolsActivePort files once across all browser families under ctx cancellation
	// and bounded regular-file checks, producing a single parsed snapshot used for both
	// cross-family port ownership disambiguation and candidate selection.
	parsedByPath, portOwners, err := scanActivePortSnapshot(ctx, opts, readFileFn)
	if err != nil {
		return nil, err
	}
	candidates := candidateDirs(opts)
	for _, c := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		parsed, ok := parsedByPath[c.path]
		if !ok {
			continue
		}
		port := parsed.port
		wsPath := parsed.wsPath
		httpBase := fmt.Sprintf("http://127.0.0.1:%d", port)
		wsURL := fmt.Sprintf("ws://127.0.0.1:%d%s", port, wsPath)
		ambiguousPort := len(portOwners[port]) > 1

		// Verify the browser is actually listening on this port so stale
		// DevToolsActivePort files from exited browsers are skipped.
		// In Chrome 136+ UI remote-debugging mode (chrome://inspect/#remote-debugging),
		// GET /json/version intentionally returns HTTP 404 while ws://127.0.0.1:<port><wsPath>
		// is live and triggers Chrome's native Allow prompt on WebSocket handshake.
		verWS, verBrowser, ok200, statusCode := probeHTTPVersionStatus(ctx, httpBase, loopbackClient)
		if ok200 {
			// Reject stale DevToolsActivePort entries whose port is now served by a different browser.
			if verBrowser != "" && !browserIdentityMatches(c.browser, verBrowser) {
				continue
			}
			if opts.Browser != BrowserAuto && verBrowser != "" && !browserIdentityMatches(opts.Browser, verBrowser) {
				continue
			}
			if safeWS, valid := validateLoopbackWSURL(verWS, "127.0.0.1", port); valid {
				wsURL = safeWS
			}
			epBrowser := inferCandidateBrowser(c)
			if verBrowser == "chromium" {
				epBrowser = "chromium"
			} else if epBrowser == "" && verBrowser != "" {
				epBrowser = verBrowser
			}
			return &Endpoint{
				WSURL:       wsURL,
				HTTPBaseURL: httpBase,
				Browser:     epBrowser,
				Source:      "devtools-active-port",
				UserDataDir: c.path,
				ProfileName: ReadProfileDisplayName(ctx, c.path, opts.readLocalState),
			}, nil
		}
		if statusCode != 0 {
			// Without HTTP 200 /json/version confirmation, reject ambiguous records where multiple
			// browser families claim the same port so a stale DevToolsActivePort cannot attach an
			// explicit named selector to another browser's shared listener.
			if ambiguousPort {
				if opts.Browser != BrowserAuto {
					continue
				}
				return &Endpoint{
					WSURL:            wsURL,
					HTTPBaseURL:      httpBase,
					Browser:          "",
					Source:           "devtools-active-port",
					RequiresApproval: true,
				}, nil
			}
			return &Endpoint{
				WSURL:            wsURL,
				HTTPBaseURL:      httpBase,
				Browser:          inferCandidateBrowser(c),
				Source:           "devtools-active-port",
				UserDataDir:      c.path,
				ProfileName:      ReadProfileDisplayName(ctx, c.path, opts.readLocalState),
				RequiresApproval: true,
			}, nil
		}
		if probeTCP(ctx, fmt.Sprintf("127.0.0.1:%d", port), opts.DialTimeout) {
			if ambiguousPort {
				if opts.Browser != BrowserAuto {
					continue
				}
				return &Endpoint{
					WSURL:            wsURL,
					HTTPBaseURL:      httpBase,
					Browser:          "",
					Source:           "devtools-active-port",
					RequiresApproval: true,
				}, nil
			}
			return &Endpoint{
				WSURL:            wsURL,
				HTTPBaseURL:      httpBase,
				Browser:          inferCandidateBrowser(c),
				Source:           "devtools-active-port",
				UserDataDir:      c.path,
				ProfileName:      ReadProfileDisplayName(ctx, c.path, opts.readLocalState),
				RequiresApproval: true,
			}, nil
		}
		if probeTCP(ctx, fmt.Sprintf("[::1]:%d", port), opts.DialTimeout) {
			if ambiguousPort {
				if opts.Browser != BrowserAuto {
					continue
				}
				return &Endpoint{
					WSURL:            fmt.Sprintf("ws://[::1]:%d%s", port, wsPath),
					HTTPBaseURL:      fmt.Sprintf("http://[::1]:%d", port),
					Browser:          "",
					Source:           "devtools-active-port",
					RequiresApproval: true,
				}, nil
			}
			return &Endpoint{
				WSURL:            fmt.Sprintf("ws://[::1]:%d%s", port, wsPath),
				HTTPBaseURL:      fmt.Sprintf("http://[::1]:%d", port),
				Browser:          inferCandidateBrowser(c),
				Source:           "devtools-active-port",
				UserDataDir:      c.path,
				ProfileName:      ReadProfileDisplayName(ctx, c.path, opts.readLocalState),
				RequiresApproval: true,
			}, nil
		}
	}

	// 3. Fallback to http://127.0.0.1:9222/json/version (and [::1]:9222 when default fallback is used).
	// When DevToolsActivePort is missing or TCC-blocked (e.g. macOS kTCCServiceSystemPolicyAppDataDetailed
	// returning EPERM for ~/Library/Application Support/Google/Chrome/DevToolsActivePort) and loopback
	// /json/version returns HTTP 404 (Chrome 136+/159 UI remote-debugging mode), fall back directly to
	// ws://<loopback-host>:<port>/devtools/browser with RequiresApproval=true.
	ep, statusCode, err := probeHTTPFallback(ctx, opts.FallbackURL, opts, fallbackExplicit, loopbackClient)
	if err != nil {
		return nil, err
	}
	if ep != nil {
		return ep, nil
	}
	if !fallbackExplicit && statusCode == 0 {
		ep6, _, err6 := probeHTTPFallback(ctx, DefaultIPv6FallbackURL, opts, false, loopbackClient)
		if err6 != nil {
			return nil, err6
		}
		if ep6 != nil {
			return ep6, nil
		}
	}

	return nil, errors.New("no active Chromium debugging endpoint found (enable chrome://inspect/#remote-debugging, start browser with --remote-debugging-port=9222, or pass --upstream / --chrome-ws / --chrome-url)")
}

func probeHTTPFallback(ctx context.Context, rawURL string, opts Options, fallbackExplicit bool, loopbackClient *http.Client) (*Endpoint, int, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return nil, 0, nil
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, 0, nil
	}
	base := fmt.Sprintf("%s://%s", scheme, u.Host)
	client := opts.HTTPClient
	isLoopback := isLoopbackHost(u.Hostname())
	host := u.Hostname()
	port := portFromURL(u)
	if isLoopback {
		client = loopbackClient
	}
	explicitNamedTarget := opts.Browser != "" && opts.Browser != BrowserAuto
	wsURL, verBrowser, ok200, statusCode := probeHTTPVersionStatus(ctx, base, client)
	if ok200 && wsURL != "" {
		if explicitNamedTarget {
			// Never attach an explicit named browser target (e.g. Brave, Edge, Arc, Chrome)
			// to a fallback listener whose reported browser identity conflicts or cannot confirm
			// the selected browser (unless caller explicitly forced FallbackURL with matching or empty identity).
			if verBrowser != "" && !browserIdentityMatches(opts.Browser, verBrowser) {
				return nil, statusCode, nil
			}
			if !fallbackExplicit && (verBrowser == "" || !browserIdentityMatches(opts.Browser, verBrowser)) {
				return nil, statusCode, nil
			}
		}
		if isLoopback {
			safeWS, valid := validateLoopbackWSURL(wsURL, host, port)
			if !valid {
				return nil, statusCode, errors.New("refusing mismatched or non-loopback webSocketDebuggerUrl returned by loopback fallback endpoint")
			}
			wsURL = safeWS
		}
		browserName := string(opts.Browser)
		if verBrowser != "" && (!explicitNamedTarget || verBrowser == "chromium") {
			browserName = verBrowser
		}
		return &Endpoint{
			WSURL:       wsURL,
			HTTPBaseURL: base,
			Browser:     browserName,
			Source:      "http-fallback",
		}, statusCode, nil
	}
	if isLoopback && port > 0 && statusCode == http.StatusNotFound {
		// An anonymous HTTP 404 on the shared default port cannot prove which browser owns it;
		// never attach an explicit named target (e.g. Brave or Arc) to an unverified shared listener.
		if explicitNamedTarget && !fallbackExplicit {
			return nil, statusCode, nil
		}
		wsScheme := "ws"
		if scheme == "https" {
			wsScheme = "wss"
		}
		browserName := string(opts.Browser)
		if opts.Browser == "" || opts.Browser == BrowserAuto {
			browserName = string(BrowserChrome)
		}
		return &Endpoint{
			WSURL:            fmt.Sprintf("%s://%s/devtools/browser", wsScheme, u.Host),
			HTTPBaseURL:      base,
			Browser:          browserName,
			Source:           SourceHTTPFallbackDevToolsBrowser,
			RequiresApproval: true,
		}, statusCode, nil
	}
	return nil, statusCode, nil
}

func resolveOverrideSelection(opts Options) (string, error) {
	upstream := strings.TrimSpace(opts.Upstream)
	chromeWS := strings.TrimSpace(opts.ChromeWS)
	chromeURL := strings.TrimSpace(opts.ChromeURL)

	count := 0
	if upstream != "" {
		count++
	}
	if chromeWS != "" {
		count++
	}
	if chromeURL != "" {
		count++
	}
	if count > 1 {
		return "", errors.New("specify at most one of --upstream, --chrome-ws, or --chrome-url")
	}
	if chromeWS != "" {
		u, err := url.Parse(chromeWS)
		if err != nil {
			return "", errors.New("invalid --chrome-ws URL: malformed URL syntax")
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "ws" && scheme != "wss" {
			return "", fmt.Errorf("--chrome-ws must use ws:// or wss:// scheme (got %q)", u.Scheme)
		}
		return chromeWS, nil
	}
	if chromeURL != "" {
		u, err := url.Parse(chromeURL)
		if err != nil {
			return "", errors.New("invalid --chrome-url URL: malformed URL syntax")
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", fmt.Errorf("--chrome-url must use http:// or https:// scheme (got %q)", u.Scheme)
		}
		return chromeURL, nil
	}
	return upstream, nil
}

// ParseDevToolsActivePort parses the two-line Chromium DevToolsActivePort file format:
// line 1: TCP port number
// line 2: WebSocket path (e.g. /devtools/browser/<uuid>)
func ParseDevToolsActivePort(content string) (int, string, error) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var nonEmpty []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			nonEmpty = append(nonEmpty, trimmed)
		}
	}
	if len(nonEmpty) < 2 {
		return 0, "", errors.New("DevToolsActivePort must contain port and websocket path")
	}
	port, err := strconv.Atoi(nonEmpty[0])
	if err != nil || port <= 0 || port > 65535 {
		return 0, "", fmt.Errorf("invalid port in DevToolsActivePort: %q", nonEmpty[0])
	}
	wsPath := nonEmpty[1]
	if !strings.HasPrefix(wsPath, "/") {
		wsPath = "/" + wsPath
	}
	return port, wsPath, nil
}

func resolveExplicitUpstream(ctx context.Context, raw string, opts Options, loopbackClient *http.Client, readFileFn func(string) ([]byte, error)) (*Endpoint, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("invalid upstream URL: malformed URL syntax")
	}
	switch strings.ToLower(u.Scheme) {
	case "ws", "wss":
		if u.Host == "" {
			return nil, errors.New("upstream WebSocket URL missing host")
		}
		httpScheme := "http"
		if strings.EqualFold(u.Scheme, "wss") {
			httpScheme = "https"
		}
		return &Endpoint{
			WSURL:       raw,
			HTTPBaseURL: fmt.Sprintf("%s://%s", httpScheme, u.Host),
			Browser:     "custom",
			Source:      "explicit",
		}, nil
	case "http", "https":
		if u.Host == "" {
			return nil, errors.New("upstream HTTP URL missing host")
		}
		scheme := strings.ToLower(u.Scheme)
		base := fmt.Sprintf("%s://%s", scheme, u.Host)
		isLoopback := isLoopbackHost(u.Hostname())
		client := opts.HTTPClient
		if isLoopback {
			client = loopbackClient
		}
		targetPort := portFromURL(u)
		wsURL, verBrowser, ok200, statusCode := probeHTTPVersionStatus(ctx, base, client)
		if ok200 && wsURL != "" {
			if isLoopback {
				safeWS, valid := validateLoopbackWSURL(wsURL, u.Hostname(), targetPort)
				if !valid {
					return nil, fmt.Errorf("refusing mismatched or non-loopback webSocketDebuggerUrl returned by %s/json/version", sanitizeURLForError(base))
				}
				wsURL = safeWS
			}
			browserName := "custom"
			if verBrowser != "" {
				browserName = verBrowser
			}
			return &Endpoint{
				WSURL:       wsURL,
				HTTPBaseURL: base,
				Browser:     browserName,
				Source:      "explicit",
			}, nil
		}
		// Chrome 136+ UI remote-debugging mode (chrome://inspect/#remote-debugging)
		// returns HTTP 404 on /json/version on loopback while DevToolsActivePort holds
		// the active /devtools/browser/<uuid> path (or /devtools/browser directly when
		// DevToolsActivePort is missing or TCC-blocked). Strictly loopback-only.
		if isLoopback && targetPort > 0 {
			if matched := findMatchingActivePort(ctx, opts, targetPort, u.Host, scheme, statusCode != 0, readFileFn); matched != nil {
				return matched, nil
			}
			if statusCode == http.StatusNotFound {
				wsScheme := "ws"
				if scheme == "https" {
					wsScheme = "wss"
				}
				return &Endpoint{
					WSURL:            fmt.Sprintf("%s://%s/devtools/browser", wsScheme, u.Host),
					HTTPBaseURL:      base,
					Browser:          "custom",
					Source:           SourceExplicitDevToolsBrowser,
					RequiresApproval: true,
				}, nil
			}
		}
		return nil, fmt.Errorf("failed to resolve webSocketDebuggerUrl from %s/json/version", sanitizeURLForError(base))
	default:
		return nil, fmt.Errorf("unsupported upstream scheme %q (expected http, https, ws, or wss)", u.Scheme)
	}
}

func portFromURL(u *url.URL) int {
	if p := strings.TrimSpace(u.Port()); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			return n
		}
		return 0
	}
	if strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "wss") {
		return 443
	}
	return 80
}

func findMatchingActivePort(ctx context.Context, opts Options, targetPort int, hostPort, httpScheme string, alreadyResponded bool, readFileFn func(string) ([]byte, error)) *Endpoint {
	wsScheme := "ws"
	if httpScheme == "https" {
		wsScheme = "wss"
	}
	for _, c := range candidateDirs(opts) {
		if ctx.Err() != nil {
			return nil
		}
		data, err := readFileWithContext(ctx, readFileFn, filepath.Join(c.path, "DevToolsActivePort"))
		if err != nil || len(data) > maxActivePortBytes {
			continue
		}
		port, wsPath, err := ParseDevToolsActivePort(string(data))
		if err != nil || port != targetPort {
			continue
		}
		if alreadyResponded || probeTCP(ctx, hostPort, opts.DialTimeout) {
			return &Endpoint{
				WSURL:            fmt.Sprintf("%s://%s%s", wsScheme, hostPort, wsPath),
				HTTPBaseURL:      fmt.Sprintf("%s://%s", httpScheme, hostPort),
				Browser:          inferCandidateBrowser(c),
				Source:           "explicit-devtools-active-port",
				UserDataDir:      c.path,
				ProfileName:      ReadProfileDisplayName(ctx, c.path, opts.readLocalState),
				RequiresApproval: true,
			}
		}
	}
	return nil
}

func inferCandidateBrowser(c candidateDir) string {
	base := strings.ToLower(strings.TrimSpace(filepath.Base(c.path)))
	if base == "chromium" {
		return "chromium"
	}
	return string(c.browser)
}

type parsedActivePort struct {
	port   int
	wsPath string
}

func scanActivePortSnapshot(ctx context.Context, opts Options, readFileFn func(string) ([]byte, error)) (map[string]parsedActivePort, map[int]map[Browser]bool, error) {
	allOpts := opts
	allOpts.Browser = BrowserAuto
	allCandidates := candidateDirs(allOpts)
	parsedByPath := make(map[string]parsedActivePort, len(allCandidates))
	owners := make(map[int]map[Browser]bool)
	for _, c := range allCandidates {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		data, err := readFileWithContext(ctx, readFileFn, filepath.Join(c.path, "DevToolsActivePort"))
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			continue
		}
		if len(data) > maxActivePortBytes {
			continue
		}
		port, wsPath, err := ParseDevToolsActivePort(string(data))
		if err != nil {
			continue
		}
		parsedByPath[c.path] = parsedActivePort{port: port, wsPath: wsPath}
		if owners[port] == nil {
			owners[port] = make(map[Browser]bool)
		}
		owners[port][c.browser] = true
	}
	return parsedByPath, owners, nil
}

func browserIdentityMatches(expected Browser, actual string) bool {
	if expected == "" || expected == BrowserAuto {
		return true
	}
	act := strings.ToLower(strings.TrimSpace(actual))
	if act == "" {
		return false
	}
	switch expected {
	case BrowserChrome:
		return act == "chrome" || act == "chromium"
	case BrowserBrave:
		return act == "brave"
	case BrowserEdge:
		return act == "edge"
	case BrowserArc:
		return act == "arc"
	default:
		return false
	}
}

func inferBrowserFromVersionProduct(product string) string {
	lower := strings.ToLower(strings.TrimSpace(product))
	if lower == "" {
		return ""
	}
	// Strip version suffix (e.g. "Edg/136.0.0.0", "Chrome/136.0.7103.92", "HeadlessChrome/136.0").
	if slash := strings.IndexByte(lower, '/'); slash > 0 {
		lower = lower[:slash]
	}
	switch {
	case strings.Contains(lower, "brave"):
		return string(BrowserBrave)
	case lower == "edg" || strings.Contains(lower, "edge"):
		return string(BrowserEdge)
	case lower == "arc" || strings.HasPrefix(lower, "arc "):
		return string(BrowserArc)
	case strings.Contains(lower, "chromium"):
		return "chromium"
	case strings.Contains(lower, "chrome"):
		return string(BrowserChrome)
	default:
		return ""
	}
}

func probeHTTPVersionStatus(ctx context.Context, baseURL string, client *http.Client) (wsURL string, browser string, ok200 bool, statusCode int) {
	endpoint := strings.TrimRight(baseURL, "/") + "/json/version"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", false, 0
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", false, 0
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return "", "", false, resp.StatusCode
	}
	var payload struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
		Browser              string `json:"Browser"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return "", "", false, resp.StatusCode
	}
	return strings.TrimSpace(payload.WebSocketDebuggerURL), inferBrowserFromVersionProduct(payload.Browser), true, resp.StatusCode
}

func probeTCP(ctx context.Context, addr string, timeout time.Duration) bool {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func candidateDirs(opts Options) []candidateDir {
	home := opts.HomeDir
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	localAppData := opts.LocalAppData
	if localAppData == "" {
		localAppData = os.Getenv("LOCALAPPDATA")
	}
	xdgConfig := opts.XDGConfigHome
	if xdgConfig == "" {
		xdgConfig = os.Getenv("XDG_CONFIG_HOME")
		if xdgConfig == "" && home != "" {
			xdgConfig = filepath.Join(home, ".config")
		}
	}

	var all []candidateDir
	switch opts.GOOS {
	case "darwin":
		if home == "" {
			return nil
		}
		base := filepath.Join(home, "Library", "Application Support")
		all = []candidateDir{
			{BrowserChrome, filepath.Join(base, "Google", "Chrome")},
			{BrowserChrome, filepath.Join(base, "Google", "Chrome Beta")},
			{BrowserChrome, filepath.Join(base, "Google", "Chrome Dev")},
			{BrowserChrome, filepath.Join(base, "Google", "Chrome Canary")},
			{BrowserChrome, filepath.Join(base, "Chromium")},
			{BrowserBrave, filepath.Join(base, "BraveSoftware", "Brave-Browser")},
			{BrowserBrave, filepath.Join(base, "BraveSoftware", "Brave-Browser-Beta")},
			{BrowserBrave, filepath.Join(base, "BraveSoftware", "Brave-Browser-Nightly")},
			{BrowserEdge, filepath.Join(base, "Microsoft Edge")},
			{BrowserEdge, filepath.Join(base, "Microsoft Edge Beta")},
			{BrowserEdge, filepath.Join(base, "Microsoft Edge Dev")},
			{BrowserEdge, filepath.Join(base, "Microsoft Edge Canary")},
			{BrowserArc, filepath.Join(base, "Arc", "User Data")},
		}
	case "windows":
		if localAppData == "" {
			return nil
		}
		all = []candidateDir{
			{BrowserChrome, filepath.Join(localAppData, "Google", "Chrome", "User Data")},
			{BrowserChrome, filepath.Join(localAppData, "Google", "Chrome Beta", "User Data")},
			{BrowserChrome, filepath.Join(localAppData, "Google", "Chrome Dev", "User Data")},
			{BrowserChrome, filepath.Join(localAppData, "Google", "Chrome SxS", "User Data")},
			{BrowserBrave, filepath.Join(localAppData, "BraveSoftware", "Brave-Browser", "User Data")},
			{BrowserBrave, filepath.Join(localAppData, "BraveSoftware", "Brave-Browser-Beta", "User Data")},
			{BrowserBrave, filepath.Join(localAppData, "BraveSoftware", "Brave-Browser-Nightly", "User Data")},
			{BrowserEdge, filepath.Join(localAppData, "Microsoft", "Edge", "User Data")},
			{BrowserEdge, filepath.Join(localAppData, "Microsoft", "Edge Beta", "User Data")},
			{BrowserEdge, filepath.Join(localAppData, "Microsoft", "Edge Dev", "User Data")},
			{BrowserEdge, filepath.Join(localAppData, "Microsoft", "Edge SxS", "User Data")},
			{BrowserArc, filepath.Join(localAppData, "Arc", "User Data")},
			{BrowserArc, filepath.Join(localAppData, "Packages", "TheBrowserCompany.Arc_ttt1ap7aakyb4", "LocalCache", "Local", "Arc", "User Data")},
		}
	default: // linux and other unix-like platforms
		if xdgConfig == "" {
			return nil
		}
		all = []candidateDir{
			{BrowserChrome, filepath.Join(xdgConfig, "google-chrome")},
			{BrowserChrome, filepath.Join(xdgConfig, "google-chrome-beta")},
			{BrowserChrome, filepath.Join(xdgConfig, "google-chrome-unstable")},
			{BrowserChrome, filepath.Join(xdgConfig, "chromium")},
			{BrowserBrave, filepath.Join(xdgConfig, "BraveSoftware", "Brave-Browser")},
			{BrowserBrave, filepath.Join(xdgConfig, "BraveSoftware", "Brave-Browser-Beta")},
			{BrowserBrave, filepath.Join(xdgConfig, "BraveSoftware", "Brave-Browser-Nightly")},
			{BrowserEdge, filepath.Join(xdgConfig, "microsoft-edge")},
			{BrowserEdge, filepath.Join(xdgConfig, "microsoft-edge-beta")},
			{BrowserEdge, filepath.Join(xdgConfig, "microsoft-edge-dev")},
		}
	}

	if opts.Browser == BrowserAuto {
		return all
	}
	filtered := make([]candidateDir, 0, len(all))
	for _, c := range all {
		if c.browser == opts.Browser {
			filtered = append(filtered, c)
		}
	}
	return filtered
}
