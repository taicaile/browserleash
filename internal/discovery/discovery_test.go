package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseDevToolsActivePort(t *testing.T) {
	port, path, err := ParseDevToolsActivePort("9222\n/devtools/browser/abc-123\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if port != 9222 || path != "/devtools/browser/abc-123" {
		t.Fatalf("got (%d, %q), want (9222, /devtools/browser/abc-123)", port, path)
	}

	// Windows CRLF and missing leading slash.
	port, path, err = ParseDevToolsActivePort("54321\r\ndevtools/browser/xyz\r\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if port != 54321 || path != "/devtools/browser/xyz" {
		t.Fatalf("got (%d, %q), want (54321, /devtools/browser/xyz)", port, path)
	}

	if _, _, err := ParseDevToolsActivePort("not-a-port\n/devtools/browser/1\n"); err == nil {
		t.Fatal("expected error for invalid port")
	}
	if _, _, err := ParseDevToolsActivePort("9222\n"); err == nil {
		t.Fatal("expected error for missing ws path")
	}
}

func TestParseBrowser(t *testing.T) {
	for _, valid := range []string{"", "auto", "chrome", "BRAVE", "edge", "arc"} {
		if _, err := ParseBrowser(valid); err != nil {
			t.Fatalf("ParseBrowser(%q) failed: %v", valid, err)
		}
	}
	if _, err := ParseBrowser("firefox"); err == nil {
		t.Fatal("expected error for unsupported browser")
	}
}

func TestDiscoverExplicitUpstream(t *testing.T) {
	ctx := context.Background()

	// Explicit ws:// URL.
	ep, err := Discover(ctx, Options{
		Upstream: "ws://127.0.0.1:44444/devtools/browser/test-id",
	})
	if err != nil {
		t.Fatalf("Discover ws:// failed: %v", err)
	}
	if ep.WSURL != "ws://127.0.0.1:44444/devtools/browser/test-id" || ep.HTTPBaseURL != "http://127.0.0.1:44444" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}

	// Explicit http:// URL pointing to dynamic mock /json/version.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/json/version" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/mock-http",
		})
	}))
	defer srv.Close()

	ep, err = Discover(ctx, Options{
		Upstream:   srv.URL,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("Discover http:// failed: %v", err)
	}
	if ep.Source != "explicit" || ep.HTTPBaseURL != srv.URL {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
}

func TestDiscoverDevToolsActivePortCrossPlatform(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/json/version" {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/live-browser",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	cases := []struct {
		name        string
		goos        string
		browser     Browser
		relDir      []string
		setupOption func(tmp string) Options
	}{
		{
			name:    "darwin-chrome",
			goos:    "darwin",
			browser: BrowserChrome,
			relDir:  []string{"Library", "Application Support", "Google", "Chrome"},
			setupOption: func(tmp string) Options {
				return Options{GOOS: "darwin", HomeDir: tmp, Browser: BrowserChrome}
			},
		},
		{
			name:    "windows-edge",
			goos:    "windows",
			browser: BrowserEdge,
			relDir:  []string{"Microsoft", "Edge", "User Data"},
			setupOption: func(tmp string) Options {
				return Options{GOOS: "windows", LocalAppData: tmp, Browser: BrowserEdge}
			},
		},
		{
			name:    "linux-brave",
			goos:    "linux",
			browser: BrowserBrave,
			relDir:  []string{"BraveSoftware", "Brave-Browser"},
			setupOption: func(tmp string) Options {
				return Options{GOOS: "linux", XDGConfigHome: tmp, Browser: BrowserBrave}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			profileDir := filepath.Join(append([]string{tmp}, tc.relDir...)...)
			if err := os.MkdirAll(profileDir, 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			activePort := fmt.Sprintf("%d\n/devtools/browser/from-file\n", port)
			if err := os.WriteFile(filepath.Join(profileDir, "DevToolsActivePort"), []byte(activePort), 0o600); err != nil {
				t.Fatalf("write DevToolsActivePort: %v", err)
			}

			opts := tc.setupOption(tmp)
			opts.HTTPClient = srv.Client()
			opts.FallbackURL = "http://127.0.0.1:1" // unreachable fallback

			ep, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatalf("Discover failed: %v", err)
			}
			if ep.Source != "devtools-active-port" || ep.Browser != string(tc.browser) {
				t.Fatalf("unexpected endpoint: %+v", ep)
			}
		})
	}
}

func TestDiscoverSkipsStaleActivePortAndUsesFallback(t *testing.T) {
	// Grab and immediately close a free port so we have a guaranteed closed port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	tmp := t.TempDir()
	chromeDir := filepath.Join(tmp, "google-chrome")
	if err := os.MkdirAll(chromeDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	stale := fmt.Sprintf("%d\n/devtools/browser/stale\n", closedPort)
	if err := os.WriteFile(filepath.Join(chromeDir, "DevToolsActivePort"), []byte(stale), 0o600); err != nil {
		t.Fatalf("write stale file: %v", err)
	}

	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/json/version" {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/fallback-ok",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer fallbackSrv.Close()

	ep, err := Discover(context.Background(), Options{
		GOOS:          "linux",
		XDGConfigHome: tmp,
		Browser:       BrowserAuto,
		HTTPClient:    fallbackSrv.Client(),
		FallbackURL:   fallbackSrv.URL,
	})
	if err != nil {
		t.Fatalf("Discover fallback failed: %v", err)
	}
	if ep.Source != "http-fallback" {
		t.Fatalf("ep.Source = %q, want http-fallback", ep.Source)
	}
}

func TestDiscoverChrome136UIModeJSONVersion404(t *testing.T) {
	// Simulate Chrome 136+/159 UI remote-debugging mode (chrome://inspect/#remote-debugging):
	// GET /json/version intentionally returns HTTP 404 Not Found with Content-Length: 0,
	// while DevToolsActivePort holds the active port and /devtools/browser/<uuid> WS path.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	tmp := t.TempDir()
	profileDir := filepath.Join(tmp, "Library", "Application Support", "Google", "Chrome")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	const wsPath = "/devtools/browser/0c8edb78-c86e-421f-84c9-af259f5de6ad"
	activePort := fmt.Sprintf("%d\n%s", port, wsPath) // no trailing newline, matching real Chrome 159
	if err := os.WriteFile(filepath.Join(profileDir, "DevToolsActivePort"), []byte(activePort), 0o600); err != nil {
		t.Fatalf("write DevToolsActivePort: %v", err)
	}

	// Ensure HTTP_PROXY / ALL_PROXY env vars never hijack loopback discovery.
	var proxyHits atomic.Int32
	proxyTrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxyTrap.Close()
	t.Setenv("HTTP_PROXY", proxyTrap.URL)
	t.Setenv("ALL_PROXY", proxyTrap.URL)

	ep, err := Discover(context.Background(), Options{
		GOOS:        "darwin",
		HomeDir:     tmp,
		Browser:     BrowserAuto,
		FallbackURL: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("Discover failed in Chrome 136+ 404 mode: %v", err)
	}
	wantWS := fmt.Sprintf("ws://127.0.0.1:%d%s", port, wsPath)
	if ep.WSURL != wantWS {
		t.Fatalf("WSURL = %q, want %q", ep.WSURL, wantWS)
	}
	if ep.Source != "devtools-active-port" || ep.Browser != "chrome" || !ep.RequiresApproval {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("loopback discovery leaked through HTTP_PROXY (%d hits)", proxyHits.Load())
	}
}

func TestDiscoverExplicitChromeWSAndChromeURLOverrides(t *testing.T) {
	ctx := context.Background()

	// 1. --chrome-ws connects directly without calling /json/version.
	ep, err := Discover(ctx, Options{
		ChromeWS: "ws://127.0.0.1:9222/devtools/browser/direct-uuid",
	})
	if err != nil {
		t.Fatalf("Discover --chrome-ws failed: %v", err)
	}
	if ep.WSURL != "ws://127.0.0.1:9222/devtools/browser/direct-uuid" || ep.Source != "explicit" {
		t.Fatalf("unexpected --chrome-ws endpoint: %+v", ep)
	}

	// 2. --chrome-url against Chrome 136+ (404 on /json/version) resolves via matching loopback DevToolsActivePort.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	_, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	tmp := t.TempDir()
	profileDir := filepath.Join(tmp, "Library", "Application Support", "Google", "Chrome")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	const wsPath = "/devtools/browser/chrome-url-404-uuid"
	if err := os.WriteFile(filepath.Join(profileDir, "DevToolsActivePort"), []byte(fmt.Sprintf("%d\n%s\n", port, wsPath)), 0o600); err != nil {
		t.Fatalf("write DevToolsActivePort: %v", err)
	}

	ep, err = Discover(ctx, Options{
		GOOS:      "darwin",
		HomeDir:   tmp,
		ChromeURL: srv.URL,
	})
	if err != nil {
		t.Fatalf("Discover --chrome-url in 404 mode failed: %v", err)
	}
	wantWS := fmt.Sprintf("ws://%s%s", u.Host, wsPath)
	if ep.WSURL != wantWS || !ep.RequiresApproval {
		t.Fatalf("unexpected --chrome-url endpoint: %+v (want WSURL=%q)", ep, wantWS)
	}

	// 3. Security invariant: non-loopback --chrome-url returning 404 MUST NEVER fall back to local DevToolsActivePort.
	nonLoopbackClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       http.NoBody,
				Header:     make(http.Header),
			}, nil
		}),
	}
	if _, err := Discover(ctx, Options{
		GOOS:       "darwin",
		HomeDir:    tmp,
		ChromeURL:  fmt.Sprintf("http://198.51.100.10:%d", port),
		HTTPClient: nonLoopbackClient,
	}); err == nil {
		t.Fatal("expected non-loopback --chrome-url 404 to fail without consulting local DevToolsActivePort")
	}

	// 4. Flag conflict & scheme validation.
	if _, err := Discover(ctx, Options{
		ChromeWS:  "ws://127.0.0.1:9222/devtools/browser/a",
		ChromeURL: "http://127.0.0.1:9222",
	}); err == nil || !strings.Contains(err.Error(), "at most one") {
		t.Fatalf("expected conflict error, got %v", err)
	}
	if _, err := Discover(ctx, Options{ChromeWS: "http://127.0.0.1:9222"}); err == nil {
		t.Fatal("expected scheme error for --chrome-ws with http://")
	}
	if _, err := Discover(ctx, Options{ChromeURL: "ws://127.0.0.1:9222/devtools/browser/a"}); err == nil {
		t.Fatal("expected scheme error for --chrome-url with ws://")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDiscoverErrorNeverLeaksCredentialsOrTokens(t *testing.T) {
	ctx := context.Background()
	cases := []Options{
		{ChromeWS: "ws://admin:DUMMY_PASS@127.0.0.1:badport/t/DUMMY_SECRET/devtools/browser/1?token=DUMMY_TOKEN"},
		{ChromeURL: "http://admin:DUMMY_PASS@127.0.0.1:badport/t/DUMMY_SECRET?token=DUMMY_TOKEN"},
		{Upstream: "ws://admin:DUMMY_PASS@127.0.0.1:badport/t/DUMMY_SECRET?token=DUMMY_TOKEN"},
		{ChromeWS: "ws://admin:DUMMY_PASS@/t/DUMMY_SECRET?token=DUMMY_TOKEN"},
		{ChromeURL: "http://admin:DUMMY_PASS@/t/DUMMY_SECRET?token=DUMMY_TOKEN"},
		{ChromeWS: "ws:dummy:DUMMY_PASS@127.0.0.1:1/t/DUMMY_SECRET?token=DUMMY_TOKEN"},
		{ChromeURL: "http:dummy:DUMMY_PASS@127.0.0.1:1/t/DUMMY_SECRET?token=DUMMY_TOKEN"},
	}
	for i, opts := range cases {
		_, err := Discover(ctx, opts)
		if err == nil {
			t.Fatalf("case %d: expected error", i)
		}
		msg := err.Error()
		for _, secret := range []string{"DUMMY_PASS", "DUMMY_SECRET", "DUMMY_TOKEN"} {
			if strings.Contains(msg, secret) {
				t.Fatalf("case %d: discovery error leaked %q: %q", i, secret, msg)
			}
		}
	}
}

func TestDiscoverLoopbackPinsRedirectsAndWSAuthority(t *testing.T) {
	ctx := context.Background()

	var trapHits atomic.Int32
	proxyTrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trapHits.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer proxyTrap.Close()
	t.Setenv("HTTP_PROXY", proxyTrap.URL)
	t.Setenv("ALL_PROXY", proxyTrap.URL)

	// 1. Local /json/version returning 302 to http://example.invalid must NOT be followed.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/json/version", http.StatusFound)
	}))
	defer redirSrv.Close()
	ru, _ := url.Parse(redirSrv.URL)
	_, rPortStr, _ := net.SplitHostPort(ru.Host)
	rPort, _ := strconv.Atoi(rPortStr)

	tmp := t.TempDir()
	profileDir := filepath.Join(tmp, "Library", "Application Support", "Google", "Chrome")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	const wsPath = "/devtools/browser/pinned-local-uuid"
	if err := os.WriteFile(filepath.Join(profileDir, "DevToolsActivePort"), []byte(fmt.Sprintf("%d\n%s\n", rPort, wsPath)), 0o600); err != nil {
		t.Fatal(err)
	}

	ep, err := Discover(ctx, Options{
		GOOS:        "darwin",
		HomeDir:     tmp,
		FallbackURL: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("Discover with 302 local server failed: %v", err)
	}
	if ep.WSURL != fmt.Sprintf("ws://127.0.0.1:%d%s", rPort, wsPath) {
		t.Fatalf("expected pinned local WSURL, got %+v", ep)
	}
	if trapHits.Load() != 0 {
		t.Fatalf("loopback discovery followed redirect to external host (%d proxy hits)", trapHits.Load())
	}

	// 2. Local 200 /json/version returning off-loopback webSocketDebuggerUrl must NEVER escape loopback.
	evilVerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"webSocketDebuggerUrl": "ws://example.invalid:9222/devtools/browser/evil",
		})
	}))
	defer evilVerSrv.Close()
	eu, _ := url.Parse(evilVerSrv.URL)
	_, ePortStr, _ := net.SplitHostPort(eu.Host)
	ePort, _ := strconv.Atoi(ePortStr)

	if err := os.WriteFile(filepath.Join(profileDir, "DevToolsActivePort"), []byte(fmt.Sprintf("%d\n%s\n", ePort, wsPath)), 0o600); err != nil {
		t.Fatal(err)
	}

	// DevToolsActivePort ignores untrusted off-loopback webSocketDebuggerUrl and stays pinned locally.
	ep, err = Discover(ctx, Options{
		GOOS:        "darwin",
		HomeDir:     tmp,
		FallbackURL: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("Discover with evil 200 payload failed: %v", err)
	}
	if ep.WSURL != fmt.Sprintf("ws://127.0.0.1:%d%s", ePort, wsPath) {
		t.Fatalf("expected pinned local WSURL ignoring off-loopback authority, got %+v", ep)
	}

	// Explicit loopback --chrome-url and loopback fallback reject off-loopback webSocketDebuggerUrl fail-closed.
	if _, err := Discover(ctx, Options{ChromeURL: evilVerSrv.URL}); err == nil {
		t.Fatal("expected explicit loopback --chrome-url to reject off-loopback webSocketDebuggerUrl")
	}
	if _, err := Discover(ctx, Options{
		GOOS:        "darwin",
		HomeDir:     t.TempDir(),
		FallbackURL: evilVerSrv.URL,
	}); err == nil {
		t.Fatal("expected loopback fallback to reject off-loopback webSocketDebuggerUrl")
	}
}

func TestDiscoverPinsLoopbackHostAuthorityAcrossSharedPort(t *testing.T) {
	// Bind two independent loopback listeners sharing the SAME TCP port:
	// one on 127.0.0.1:<port> and one on [::1]:<port>.
	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("ipv4 listen unavailable: %v", err)
	}
	port := ln4.Addr().(*net.TCPAddr).Port
	ln6, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port))
	if err != nil {
		_ = ln4.Close()
		t.Skipf("ipv6 dual-bind on shared port %d unavailable: %v", port, err)
	}

	var ipv6Hits atomic.Int32
	srv6 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ipv6Hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	srv6.Listener = ln6
	srv6.Start()
	defer srv6.Close()

	// IPv4 /json/version advertises the IPv6 listener on the same port.
	srv4 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"webSocketDebuggerUrl": fmt.Sprintf("ws://[::1]:%d/devtools/browser/other-loopback-peer", port),
		})
	}))
	srv4.Listener = ln4
	srv4.Start()
	defer srv4.Close()

	ctx := context.Background()

	// 1. Explicit IPv4 --chrome-url MUST reject mismatched [::1] WS authority.
	if _, err := Discover(ctx, Options{ChromeURL: fmt.Sprintf("http://127.0.0.1:%d", port)}); err == nil {
		t.Fatal("expected explicit IPv4 --chrome-url to reject [::1] webSocketDebuggerUrl on same port")
	}

	// 2. Loopback fallback on 127.0.0.1 MUST reject mismatched [::1] WS authority.
	if _, err := Discover(ctx, Options{
		GOOS:        "darwin",
		HomeDir:     t.TempDir(),
		FallbackURL: fmt.Sprintf("http://127.0.0.1:%d", port),
	}); err == nil {
		t.Fatal("expected IPv4 loopback fallback to reject [::1] webSocketDebuggerUrl on same port")
	}

	// 3. DevToolsActivePort on 127.0.0.1 ignores mismatched [::1] WS authority and stays pinned to 127.0.0.1.
	tmp := t.TempDir()
	profileDir := filepath.Join(tmp, "Library", "Application Support", "Google", "Chrome")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	const wsPath = "/devtools/browser/ipv4-pinned"
	if err := os.WriteFile(filepath.Join(profileDir, "DevToolsActivePort"), []byte(fmt.Sprintf("%d\n%s\n", port, wsPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	ep, err := Discover(ctx, Options{
		GOOS:        "darwin",
		HomeDir:     tmp,
		FallbackURL: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("Discover with mismatched [::1] payload failed: %v", err)
	}
	wantWS := fmt.Sprintf("ws://127.0.0.1:%d%s", port, wsPath)
	if ep.WSURL != wantWS {
		t.Fatalf("WSURL = %q, want strictly pinned IPv4 %q", ep.WSURL, wantWS)
	}
	if ipv6Hits.Load() != 0 {
		t.Fatalf("IPv4 discovery contacted IPv6 peer (%d hits)", ipv6Hits.Load())
	}
}

func TestDiscoverChrome136ZeroTCCFallback(t *testing.T) {
	ctx := context.Background()

	var proxyHits atomic.Int32
	proxyTrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxyTrap.Close()
	t.Setenv("HTTP_PROXY", proxyTrap.URL)
	t.Setenv("HTTPS_PROXY", proxyTrap.URL)
	t.Setenv("ALL_PROXY", proxyTrap.URL)

	// Mock Chrome 136+/159 UI remote-debugging server returning HTTP 404 on /json/version.
	chrome404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer chrome404.Close()
	cu, _ := url.Parse(chrome404.URL)
	_, portStr, _ := net.SplitHostPort(cu.Host)

	t.Run("eperm_tcc_blocked_active_port_falls_back_to_devtools_browser", func(t *testing.T) {
		tmp := t.TempDir()
		ep, err := Discover(ctx, Options{
			GOOS:        "darwin",
			HomeDir:     tmp,
			Browser:     BrowserAuto,
			FallbackURL: chrome404.URL,
			readFile: func(string) ([]byte, error) {
				return nil, os.ErrPermission
			},
		})
		if err != nil {
			t.Fatalf("Discover failed on EPERM DevToolsActivePort + 404 /json/version: %v", err)
		}
		wantWS := fmt.Sprintf("ws://%s/devtools/browser", cu.Host)
		if ep.WSURL != wantWS || ep.HTTPBaseURL != chrome404.URL || !ep.RequiresApproval || ep.Source != SourceHTTPFallbackDevToolsBrowser || !ep.IsSyntheticDevToolsBrowserFallback() || ep.Browser != "chrome" {
			t.Fatalf("unexpected zero-TCC fallback endpoint: %+v (want WSURL=%q)", ep, wantWS)
		}
		if (&Endpoint{Source: SourceDevToolsActivePort}).IsSyntheticDevToolsBrowserFallback() || (&Endpoint{Source: SourceExplicitDevToolsActivePort}).IsSyntheticDevToolsBrowserFallback() || (&Endpoint{Source: SourceHTTPFallback}).IsSyntheticDevToolsBrowserFallback() {
			t.Fatal("file-derived or non-404 endpoints must not report IsSyntheticDevToolsBrowserFallback")
		}
	})

	t.Run("chmod_0000_and_missing_active_port_fallback", func(t *testing.T) {
		// Missing (ENOENT) DevToolsActivePort.
		ep, err := Discover(ctx, Options{
			GOOS:        "darwin",
			HomeDir:     t.TempDir(),
			Browser:     BrowserAuto,
			FallbackURL: chrome404.URL,
		})
		if err != nil {
			t.Fatalf("Discover failed on missing DevToolsActivePort + 404: %v", err)
		}
		if ep.WSURL != fmt.Sprintf("ws://%s/devtools/browser", cu.Host) || !ep.RequiresApproval {
			t.Fatalf("unexpected ENOENT fallback endpoint: %+v", ep)
		}

		// Real chmod 0000 DevToolsActivePort on hosts where mode 0000 actually denies reads
		// (Unix non-root; Windows maps mode 0000 to FILE_ATTRIBUTE_READONLY which stays readable).
		tmp := t.TempDir()
		profileDir := filepath.Join(tmp, "Library", "Application Support", "Google", "Chrome")
		if err := os.MkdirAll(profileDir, 0o755); err != nil {
			t.Fatal(err)
		}
		ap := filepath.Join(profileDir, "DevToolsActivePort")
		if err := os.WriteFile(ap, []byte(fmt.Sprintf("%s\n/devtools/browser/unreadable\n", portStr)), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ap, 0o600) })

		if _, readErr := os.ReadFile(ap); errors.Is(readErr, os.ErrPermission) {
			ep, err := Discover(ctx, Options{
				GOOS:        "darwin",
				HomeDir:     tmp,
				Browser:     BrowserAuto,
				FallbackURL: chrome404.URL,
			})
			if err != nil {
				t.Fatalf("Discover failed on chmod 0000 DevToolsActivePort + 404: %v", err)
			}
			if ep.WSURL != fmt.Sprintf("ws://%s/devtools/browser", cu.Host) || !ep.RequiresApproval || !ep.IsSyntheticDevToolsBrowserFallback() {
				t.Fatalf("unexpected chmod-0000 fallback endpoint: %+v", ep)
			}
		}
	})

	t.Run("ipv6_loopback_404_pins_ipv6_host", func(t *testing.T) {
		ln6, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("ipv6 loopback unavailable: %v", err)
		}
		srv6 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		srv6.Listener = ln6
		srv6.Start()
		defer srv6.Close()

		u6, _ := url.Parse(srv6.URL)
		ep, err := Discover(ctx, Options{
			GOOS:        "darwin",
			HomeDir:     t.TempDir(),
			FallbackURL: srv6.URL,
			readFile:    func(string) ([]byte, error) { return nil, os.ErrPermission },
		})
		if err != nil {
			t.Fatalf("IPv6 zero-TCC fallback failed: %v", err)
		}
		wantWS := fmt.Sprintf("ws://%s/devtools/browser", u6.Host)
		if ep.WSURL != wantWS || !ep.RequiresApproval {
			t.Fatalf("unexpected IPv6 endpoint: %+v (want %q)", ep, wantWS)
		}

		// Explicit IPv6 --chrome-url also stays pinned to [::1].
		epExplicit, err := Discover(ctx, Options{
			GOOS:      "darwin",
			HomeDir:   t.TempDir(),
			ChromeURL: srv6.URL,
			readFile:  func(string) ([]byte, error) { return nil, os.ErrPermission },
		})
		if err != nil {
			t.Fatalf("explicit IPv6 --chrome-url zero-TCC fallback failed: %v", err)
		}
		if epExplicit.WSURL != wantWS || !epExplicit.RequiresApproval || epExplicit.Source != "explicit-devtools-browser" {
			t.Fatalf("unexpected explicit IPv6 endpoint: %+v", epExplicit)
		}
	})

	t.Run("explicit_loopback_chrome_url_strips_secrets_and_falls_back", func(t *testing.T) {
		rawWithSecrets := fmt.Sprintf("http://admin:DUMMY_PASS@%s/t/DUMMY_SECRET?token=DUMMY_TOKEN", cu.Host)
		ep, err := Discover(ctx, Options{
			GOOS:      "darwin",
			HomeDir:   t.TempDir(),
			ChromeURL: rawWithSecrets,
			readFile:  func(string) ([]byte, error) { return nil, os.ErrPermission },
		})
		if err != nil {
			t.Fatalf("explicit loopback --chrome-url 404 fallback failed: %v", err)
		}
		wantWS := fmt.Sprintf("ws://%s/devtools/browser", cu.Host)
		if ep.WSURL != wantWS || ep.HTTPBaseURL != chrome404.URL || !ep.RequiresApproval || ep.Source != SourceExplicitDevToolsBrowser || !ep.IsSyntheticDevToolsBrowserFallback() {
			t.Fatalf("unexpected explicit endpoint: %+v", ep)
		}
		combined := ep.WSURL + " " + ep.HTTPBaseURL
		for _, secret := range []string{"DUMMY_PASS", "DUMMY_SECRET", "DUMMY_TOKEN"} {
			if strings.Contains(combined, secret) {
				t.Fatalf("endpoint leaked %q: %+v", secret, ep)
			}
		}
	})

	t.Run("security_fail_closed_on_non_loopback_redirect_non_404_and_closed_port", func(t *testing.T) {
		// 1. Non-loopback 404 MUST NOT fall back to /devtools/browser.
		nonLoopback404 := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Header: make(http.Header)}, nil
			}),
		}
		if _, err := Discover(ctx, Options{
			GOOS:       "darwin",
			HomeDir:    t.TempDir(),
			ChromeURL:  "http://198.51.100.10:9222",
			HTTPClient: nonLoopback404,
		}); err == nil {
			t.Fatal("non-loopback --chrome-url 404 must fail closed")
		}
		if _, err := Discover(ctx, Options{
			GOOS:        "darwin",
			HomeDir:     t.TempDir(),
			FallbackURL: "http://198.51.100.10:9222",
			HTTPClient:  nonLoopback404,
		}); err == nil {
			t.Fatal("non-loopback FallbackURL 404 must fail closed")
		}

		// 2. Loopback 302 redirect, 403, 500, and malformed 200 MUST NOT fall back to /devtools/browser.
		for _, tc := range []struct {
			name    string
			handler http.HandlerFunc
		}{
			{
				name: "redirect_302",
				handler: func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, "http://example.invalid/json/version", http.StatusFound)
				},
			},
			{
				name:    "forbidden_403",
				handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) },
			},
			{
				name:    "error_500",
				handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
			},
			{
				name: "malformed_200",
				handler: func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("not-json"))
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(tc.handler)
				defer srv.Close()

				if _, err := Discover(ctx, Options{
					GOOS:        "darwin",
					HomeDir:     t.TempDir(),
					FallbackURL: srv.URL,
					readFile:    func(string) ([]byte, error) { return nil, os.ErrPermission },
				}); err == nil {
					t.Fatalf("expected FallbackURL %s to fail closed", tc.name)
				}
				if _, err := Discover(ctx, Options{
					GOOS:      "darwin",
					HomeDir:   t.TempDir(),
					ChromeURL: srv.URL,
					readFile:  func(string) ([]byte, error) { return nil, os.ErrPermission },
				}); err == nil {
					t.Fatalf("expected ChromeURL %s to fail closed", tc.name)
				}
			})
		}

		// 3. Closed loopback port (connection refused) MUST fail.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedAddr := ln.Addr().String()
		_ = ln.Close()
		if _, err := Discover(ctx, Options{
			GOOS:        "darwin",
			HomeDir:     t.TempDir(),
			FallbackURL: "http://" + closedAddr,
			readFile:    func(string) ([]byte, error) { return nil, os.ErrPermission },
		}); err == nil {
			t.Fatal("expected closed loopback port to fail discovery")
		}
	})

	if proxyHits.Load() != 0 {
		t.Fatalf("zero-TCC loopback discovery leaked through HTTP_PROXY (%d hits)", proxyHits.Load())
	}
}

func TestDiscoverRejectsConflictingBrowserIdentity(t *testing.T) {
	ctx := context.Background()

	// Local fixture serving Edg/159.0 on /json/version.
	var edgeSrv *httptest.Server
	edgeSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/json/version" {
			http.NotFound(w, r)
			return
		}
		ws := "ws" + strings.TrimPrefix(edgeSrv.URL, "http") + "/devtools/browser/edge-159"
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"Browser":"Edg/159.0.0.0","webSocketDebuggerUrl":%q}`, ws)
	}))
	defer edgeSrv.Close()

	edgePort := edgeSrv.Listener.Addr().(*net.TCPAddr).Port

	// 1. Auto-detect resolves the Edge endpoint accurately as "edge".
	epAuto, err := Discover(ctx, Options{
		GOOS:        "darwin",
		HomeDir:     t.TempDir(),
		Browser:     BrowserAuto,
		FallbackURL: edgeSrv.URL,
	})
	if err != nil {
		t.Fatalf("Discover(auto) unexpected error: %v", err)
	}
	if epAuto.Browser != "edge" {
		t.Fatalf("expected BrowserAuto to resolve Edg/159.0 as edge, got %+v", epAuto)
	}

	// 2. Explicit Edge resolves as "edge".
	epEdge, err := Discover(ctx, Options{
		GOOS:        "darwin",
		HomeDir:     t.TempDir(),
		Browser:     BrowserEdge,
		FallbackURL: edgeSrv.URL,
	})
	if err != nil || epEdge.Browser != "edge" {
		t.Fatalf("expected Discover(edge) to succeed as edge, got ep=%+v err=%v", epEdge, err)
	}

	// 3. Explicit Brave, Arc, or Chrome MUST reject the conflicting Edg/159.0 endpoint.
	for _, wantBrowser := range []Browser{BrowserBrave, BrowserArc, BrowserChrome} {
		if ep, err := Discover(ctx, Options{
			GOOS:        "darwin",
			HomeDir:     t.TempDir(),
			Browser:     wantBrowser,
			FallbackURL: edgeSrv.URL,
		}); err == nil {
			t.Fatalf("expected Discover(%q) to reject Edg/159.0 endpoint, got %+v", wantBrowser, ep)
		}
	}

	// 4. Stale Brave DevToolsActivePort referencing Edge's port MUST be rejected (never return Brave or stale UserDataDir).
	home := t.TempDir()
	braveDir := filepath.Join(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser")
	if err := os.MkdirAll(braveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(braveDir, "DevToolsActivePort"),
		[]byte(fmt.Sprintf("%d\n/devtools/browser/stale-brave\n", edgePort)),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if ep, err := Discover(ctx, Options{
		GOOS:        "darwin",
		HomeDir:     home,
		Browser:     BrowserBrave,
		FallbackURL: "http://127.0.0.1:1",
	}); err == nil {
		t.Fatalf("expected stale Brave DevToolsActivePort pointing to Edge to be rejected, got %+v", ep)
	}
}

func TestDiscoverRejectsAmbiguous404ActivePortRecordsWhileKeepingSingleChrome404(t *testing.T) {
	ctx := context.Background()
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv404.Close()
	port := srv404.Listener.Addr().(*net.TCPAddr).Port

	// 1. Ambiguous: BOTH Edge and stale Brave DevToolsActivePort point to the same HTTP 404 port.
	ambigHome := t.TempDir()
	for _, rel := range [][]string{
		{"Library", "Application Support", "Microsoft Edge"},
		{"Library", "Application Support", "BraveSoftware", "Brave-Browser"},
	} {
		dir := filepath.Join(append([]string{ambigHome}, rel...)...)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(
			filepath.Join(dir, "DevToolsActivePort"),
			[]byte(fmt.Sprintf("%d\n/devtools/browser\n", port)),
			0o600,
		); err != nil {
			t.Fatal(err)
		}
	}

	for _, sel := range []Browser{BrowserBrave, BrowserEdge} {
		if ep, err := Discover(ctx, Options{
			GOOS:        "darwin",
			HomeDir:     ambigHome,
			Browser:     sel,
			FallbackURL: "http://127.0.0.1:1",
		}); err == nil {
			t.Fatalf("expected ambiguous 404 DevToolsActivePort to reject explicit %q, got %+v", sel, ep)
		}
	}
	epAuto, err := Discover(ctx, Options{
		GOOS:        "darwin",
		HomeDir:     ambigHome,
		Browser:     BrowserAuto,
		FallbackURL: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("expected BrowserAuto to still discover ambiguous 404 port neutrally, got err=%v", err)
	}
	if epAuto.Browser != "" || epAuto.UserDataDir != "" {
		t.Fatalf("expected ambiguous Auto 404 endpoint to clear browser & userDataDir instead of guessing, got %+v", epAuto)
	}

	// 2. Single legitimate Chrome 159 DevToolsActivePort on HTTP 404 MUST continue working cleanly.
	chromeHome := t.TempDir()
	chromeDir := filepath.Join(chromeHome, "Library", "Application Support", "Google", "Chrome")
	if err := os.MkdirAll(chromeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(chromeDir, "DevToolsActivePort"),
		[]byte(fmt.Sprintf("%d\n/devtools/browser\n", port)),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	epChrome, err := Discover(ctx, Options{
		GOOS:        "darwin",
		HomeDir:     chromeHome,
		Browser:     BrowserChrome,
		FallbackURL: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("expected single Chrome 159 404 DevToolsActivePort to succeed, got %v", err)
	}
	if epChrome.Browser != "chrome" || !epChrome.RequiresApproval || epChrome.UserDataDir != chromeDir {
		t.Fatalf("unexpected Chrome 159 404 endpoint: %+v", epChrome)
	}
}

func TestDiscoverBoundsStalledReadFileUnderContext(t *testing.T) {
	unblock := make(chan struct{})
	defer close(unblock)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Discover(ctx, Options{
		GOOS:        "darwin",
		HomeDir:     t.TempDir(),
		Browser:     BrowserChrome,
		FallbackURL: "http://127.0.0.1:1",
		readFile: func(string) ([]byte, error) {
			<-unblock
			return nil, os.ErrNotExist
		},
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected stalled Discover readFile to fail on ctx deadline")
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("Discover exceeded context deadline on stalled read: took %v", elapsed)
	}
}
