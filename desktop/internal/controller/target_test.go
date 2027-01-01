package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/desktop/internal/platform"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/server"
)

func TestValidateBrowserTarget(t *testing.T) {
	validCases := []struct {
		browser string
		port    int
		want    BrowserTarget
	}{
		{"", 0, BrowserTarget{Browser: "auto", CustomPort: 0}},
		{"auto", 9222, BrowserTarget{Browser: "auto", CustomPort: 0}},
		{"Chrome", 9222, BrowserTarget{Browser: "chrome", CustomPort: 0}},
		{"BRAVE", 0, BrowserTarget{Browser: "brave", CustomPort: 0}},
		{"edge", 0, BrowserTarget{Browser: "edge", CustomPort: 0}},
		{"arc", 0, BrowserTarget{Browser: "arc", CustomPort: 0}},
		{"custom", 1, BrowserTarget{Browser: "custom", CustomPort: 1}},
		{"custom", 9223, BrowserTarget{Browser: "custom", CustomPort: 9223}},
		{"custom", 65535, BrowserTarget{Browser: "custom", CustomPort: 65535}},
	}
	for _, tc := range validCases {
		got, err := ValidateBrowserTarget(tc.browser, tc.port)
		if err != nil {
			t.Fatalf("ValidateBrowserTarget(%q, %d) unexpected error: %v", tc.browser, tc.port, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateBrowserTarget(%q, %d) = %+v, want %+v", tc.browser, tc.port, got, tc.want)
		}
	}

	invalidCases := []struct {
		browser string
		port    int
	}{
		{"firefox", 0},
		{"http://evil.example.com:9222", 0},
		{"127.0.0.1:9222", 0},
		{"custom", 0},
		{"custom", -1},
		{"custom", 65536},
		{"custom", 999999},
	}
	for _, tc := range invalidCases {
		if got, err := ValidateBrowserTarget(tc.browser, tc.port); err == nil {
			t.Fatalf("ValidateBrowserTarget(%q, %d) expected error, got %+v", tc.browser, tc.port, got)
		}
	}
}

func TestResolveConnectedBrowserNameAndExtractPort(t *testing.T) {
	cases := []struct {
		browser string
		dir     string
		want    string
	}{
		{"chrome", "/home/alice/Library/Application Support/Google/Chrome", "Chrome"},
		{"chrome", "/home/alice/Library/Application Support/Chromium", "Chromium"},
		{"chromium", "", "Chromium"},
		{"brave", "/home/alice/Library/Application Support/BraveSoftware/Brave-Browser", "Brave"},
		{"edge", "/home/alice/Library/Application Support/Microsoft Edge", "Edge"},
		{"Edg/136.0.0.0", "", "Edge"},
		{"arc", "/home/alice/Library/Application Support/Arc/User Data", "Arc"},
		{"custom", "/home/alice/Library/Application Support/BraveSoftware/Brave-Browser", "Brave"},
		{"evil<script>alert(1)</script>", "", "Browser"},
	}
	for _, tc := range cases {
		if got := ResolveConnectedBrowserName(tc.browser, tc.dir); got != tc.want {
			t.Fatalf("ResolveConnectedBrowserName(%q, %q) = %q, want %q", tc.browser, tc.dir, got, tc.want)
		}
	}

	if p := ExtractEndpointPort("http://127.0.0.1:9222", ""); p != 9222 {
		t.Fatalf("expected port 9222 from HTTPBaseURL, got %d", p)
	}
	if p := ExtractEndpointPort("", "ws://127.0.0.1:9223/devtools/browser/abc"); p != 9223 {
		t.Fatalf("expected port 9223 from WSURL, got %d", p)
	}
	if p := ExtractEndpointPort("http://[::1]:9333", ""); p != 9333 {
		t.Fatalf("expected port 9333 from IPv6 loopback URL, got %d", p)
	}
	if p := ExtractEndpointPort("not-a-url", ""); p != 0 {
		t.Fatalf("expected port 0 for invalid URL, got %d", p)
	}
}

func TestSanitizeProfileLabelNeverLeaksHomePaths(t *testing.T) {
	cases := []struct {
		dir  string
		want string
	}{
		{"", ""},
		{"/home/secretuser/Library/Application Support/Google/Chrome", "Default"},
		{"/home/secretuser/Library/Application Support/BraveSoftware/Brave-Browser", "Default"},
		{"/home/secretuser/Library/Application Support/Microsoft Edge", "Default"},
		{"/home/secretuser/Library/Application Support/Arc/User Data", "Default"},
		{"C:\\Users\\secretuser\\AppData\\Local\\Google\\Chrome\\User Data", "Default"},
		{"/home/secretuser/.config/google-chrome", "Default"},
		{"/home/secretuser/Library/Application Support/Google/Chrome Beta", "Beta"},
		{"/home/secretuser/Library/Application Support/Google/Chrome Canary", "Canary"},
		{"/home/secretuser/Library/Application Support/Google/Chrome/Profile 1", "Profile 1"},
		{"/home/secretuser/Library/Application Support/BraveSoftware/Work", "Work"},
		{"/tmp/chrome-staging", "chrome-staging"},
		// Bare home directories must return "" so OS usernames are never leaked.
		{"/HOME/secretuser", ""},
		{"/home/secretuser", ""},
		{"C:\\Users\\secretuser", ""},
		{"/", ""},
		{"C:\\", ""},
	}
	for _, tc := range cases {
		got := SanitizeProfileLabel(tc.dir)
		if got != tc.want {
			t.Fatalf("SanitizeProfileLabel(%q) = %q, want %q", tc.dir, got, tc.want)
		}
		if strings.Contains(got, "secretuser") || strings.Contains(got, "/") || strings.Contains(got, "\\") {
			t.Fatalf("SanitizeProfileLabel(%q) leaked path/username: %q", tc.dir, got)
		}
	}
}

func TestControllerTargetSelectionConnectAndProbe(t *testing.T) {
	mockHTTPURL, mockWSURL, cleanup := startFakeUpstreamCDP(t)
	defer cleanup()

	stateDir := t.TempDir()
	var gotDiscoverOpts discovery.Options
	var gotProbeOpts discovery.ProbeOptions
	probeCalls := 0
	discoverCalls := 0

	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(_ context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			discoverCalls++
			gotDiscoverOpts = opts
			return &discovery.Endpoint{
				WSURL:       mockWSURL,
				HTTPBaseURL: mockHTTPURL,
				Browser:     "brave",
				Source:      discovery.SourceDevToolsActivePort,
				UserDataDir: "/home/alice/Library/Application Support/BraveSoftware/Work",
			}, nil
		},
		ProbeChromeDebuggingFn: func(_ context.Context, opts discovery.ProbeOptions) discovery.ChromeDebuggingStatus {
			probeCalls++
			gotProbeOpts = opts
			if opts.CustomPort > 0 {
				return discovery.ChromeDebuggingStatus{
					State:   discovery.ChromeDebugReady,
					Port:    opts.CustomPort,
					Browser: "custom",
					Source:  "custom-port",
				}
			}
			return discovery.ChromeDebuggingStatus{
				State:   discovery.ChromeDebugReady,
				Port:    9223,
				Browser: string(opts.Browser),
				Source:  discovery.SourceDevToolsActivePort,
			}
		},
	})
	defer ctrl.Shutdown(context.Background())

	// 1. Probe with Brave target passes BrowserBrave.
	stBrave := ctrl.CheckChromeDebuggingStatusForTarget(context.Background(), "brave", 0)
	if gotProbeOpts.Browser != discovery.BrowserBrave || gotProbeOpts.CustomPort != 0 {
		t.Fatalf("expected brave probe options, got %+v", gotProbeOpts)
	}
	if stBrave.State != discovery.ChromeDebugReady || stBrave.Browser != "brave" {
		t.Fatalf("unexpected brave probe status: %+v", stBrave)
	}

	// 2. Probe with custom loopback port passes CustomPort strictly.
	stCustom := ctrl.CheckChromeDebuggingStatusForTarget(context.Background(), "custom", 9225)
	if gotProbeOpts.CustomPort != 9225 || stCustom.Port != 9225 || stCustom.Source != "custom-port" {
		t.Fatalf("unexpected custom port probe: opts=%+v status=%+v", gotProbeOpts, stCustom)
	}

	// 3. Invalid custom port does NOT invoke probe or discover!
	prevProbes := probeCalls
	stInvalid := ctrl.CheckChromeDebuggingStatusForTarget(context.Background(), "custom", 70000)
	if probeCalls != prevProbes || stInvalid.State != discovery.ChromeDebugOff {
		t.Fatalf("expected invalid custom port probe to short-circuit, calls=%d status=%+v", probeCalls-prevProbes, stInvalid)
	}
	if _, err := ctrl.StartProxyWithTarget(context.Background(), "custom", 0); err == nil {
		t.Fatal("expected StartProxyWithTarget(custom, 0) to reject invalid port")
	}
	if discoverCalls != 0 {
		t.Fatalf("expected invalid custom port not to invoke discovery, got %d calls", discoverCalls)
	}

	// 4. Connect with Brave target exposes exact sanitized ConnectedBrowser / ConnectedPort / ConnectedProfile.
	snap, err := ctrl.StartProxyWithTarget(context.Background(), "brave", 0)
	if err != nil {
		t.Fatalf("StartProxyWithTarget(brave, 0) failed: %v", err)
	}
	if gotDiscoverOpts.Browser != discovery.BrowserBrave || gotDiscoverOpts.Upstream != "" {
		t.Fatalf("expected discover with BrowserBrave and empty Upstream, got %+v", gotDiscoverOpts)
	}
	wantPort := ExtractEndpointPort(mockHTTPURL, mockWSURL)
	if snap.ConnectedBrowser != "Brave" || snap.Browser != "Brave" {
		t.Fatalf("expected ConnectedBrowser=Brave, got browser=%q connected=%q", snap.Browser, snap.ConnectedBrowser)
	}
	if snap.ConnectedPort != wantPort || wantPort == 0 {
		t.Fatalf("expected ConnectedPort=%d, got %d", wantPort, snap.ConnectedPort)
	}
	if snap.ConnectedProfile != "Work" || strings.Contains(snap.ConnectedProfile, "/") {
		t.Fatalf("expected sanitized ConnectedProfile=Work without home path, got %q", snap.ConnectedProfile)
	}

	// 5. Stopping clears connected metadata, then connecting with custom loopback port strictly pins 127.0.0.1:<port>.
	stopped := ctrl.StopProxy(context.Background())
	if stopped.ConnectedBrowser != "" || stopped.ConnectedPort != 0 || stopped.ConnectedProfile != "" {
		t.Fatalf("expected stopped snapshot to clear connected target metadata, got %+v", stopped)
	}
	if _, err := ctrl.StartProxyWithTarget(context.Background(), "custom", 9228); err != nil {
		t.Fatalf("StartProxyWithTarget(custom, 9228) failed: %v", err)
	}
	if gotDiscoverOpts.Upstream != "http://127.0.0.1:9228" {
		t.Fatalf("expected strictly 127.0.0.1 loopback upstream for custom port, got %q", gotDiscoverOpts.Upstream)
	}
}

func TestControllerRejectsConflictingBrowserClearsErrorsOnSwitchAndCapturesTargetAtomically(t *testing.T) {
	mockHTTPURL, mockWSURL, cleanup := startFakeUpstreamCDP(t)
	defer cleanup()

	// 1. Conflicting discovered browser (requested Brave, got Edge) is rejected with setup guidance,
	// and switching target via SetBrowserTarget clears the stale setup error immediately.
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(_ context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			if opts.Browser == discovery.BrowserBrave {
				return &discovery.Endpoint{
					WSURL:       mockWSURL,
					HTTPBaseURL: mockHTTPURL,
					Browser:     "edge",
					Source:      discovery.SourceHTTPFallback,
				}, nil
			}
			return &discovery.Endpoint{
				WSURL:       mockWSURL,
				HTTPBaseURL: mockHTTPURL,
				Browser:     "custom",
				Source:      discovery.SourceExplicit,
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	snapConflict, err := ctrl.StartProxyWithTarget(context.Background(), "brave", 0)
	if err != nil {
		t.Fatalf("unexpected hard error on conflicting browser: %v", err)
	}
	if snapConflict.Running || !snapConflict.NeedsBrowserSetup || !strings.Contains(snapConflict.UserMessage, "Brave") {
		t.Fatalf("expected conflicting Edge endpoint to abort Brave start with setup guidance, got %+v", snapConflict)
	}

	if _, err := ctrl.SetBrowserTarget("custom", 9555); err != nil {
		t.Fatalf("SetBrowserTarget(custom, 9555) failed: %v", err)
	}
	afterSwitch := ctrl.Status(context.Background())
	if afterSwitch.NeedsBrowserSetup || afterSwitch.UserMessage != "" {
		t.Fatalf("expected SetBrowserTarget to clear stale setup error, got %+v", afterSwitch)
	}

	// 2. Atomic target capture: StartProxyWithTarget passes validated target straight into start transition.
	gotBrowserCh := make(chan discovery.Browser, 1)
	ctrlAtomic := New(Options{
		StateDir:   t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(_ context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			gotBrowserCh <- opts.Browser
			return &discovery.Endpoint{
				WSURL:       mockWSURL,
				HTTPBaseURL: mockHTTPURL,
				Browser:     string(opts.Browser),
				Source:      discovery.SourceDevToolsActivePort,
			}, nil
		},
	})
	defer ctrlAtomic.Shutdown(context.Background())

	_, _ = ctrlAtomic.SetBrowserTarget("chrome", 0)
	snapBrave, err := ctrlAtomic.StartProxyWithTarget(context.Background(), "brave", 0)
	if err != nil {
		t.Fatalf("StartProxyWithTarget(brave, 0) failed: %v", err)
	}
	if got := <-gotBrowserCh; got != discovery.BrowserBrave {
		t.Fatalf("expected atomic StartProxyWithTarget to discover BrowserBrave, got %q", got)
	}
	if snapBrave.ConnectedBrowser != "Brave" {
		t.Fatalf("expected ConnectedBrowser=Brave, got %q", snapBrave.ConnectedBrowser)
	}
}

func TestControllerRejectsStale404ActivePortViaCDPBrowserGetVersion(t *testing.T) {
	// Exact R2 overlay fixture: loopback CDP server returning HTTP 404 on /json/version,
	// accepting /devtools/browser, and answering Browser.getVersion with Edg/159.0.0.0.
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	mux.HandleFunc("/devtools/browser", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		for {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			var msg struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if err := json.Unmarshal(data, &msg); err != nil || len(msg.ID) == 0 {
				continue
			}
			var result any = map[string]any{}
			switch msg.Method {
			case "Target.getTargets":
				result = map[string]any{"targetInfos": []map[string]any{}}
			case "Browser.getVersion":
				result = map[string]any{
					"protocolVersion": "1.3",
					"product":         "Edg/159.0.0.0",
				}
			}
			resp, _ := json.Marshal(map[string]any{"id": msg.ID, "result": result})
			if err := conn.Write(r.Context(), websocket.MessageText, resp); err != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	// Case A: Uncontested stale Brave DevToolsActivePort pointing at the Edge 404 server ->
	// Layer 2 CDP Browser.getVersion MUST detect Edg/159.0.0.0 and refuse to connect as Brave!
	staleOnlyHome := t.TempDir()
	braveDir := filepath.Join(staleOnlyHome, "Library", "Application Support", "BraveSoftware", "Brave-Browser")
	if err := os.MkdirAll(braveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(braveDir, "DevToolsActivePort"),
		[]byte(fmt.Sprintf("%d\n/devtools/browser\n", port)),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    staleOnlyHome,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			opts.GOOS = "darwin"
			opts.HomeDir = staleOnlyHome
			opts.FallbackURL = "http://127.0.0.1:1"
			return discovery.Discover(ctx, opts)
		},
	})
	defer ctrl.Shutdown(context.Background())

	snapBrave, err := ctrl.StartProxyWithTarget(context.Background(), "brave", 0)
	if err != nil {
		t.Fatalf("unexpected hard error: %v", err)
	}
	if snapBrave.Running || snapBrave.UpstreamConnected {
		t.Fatalf("expected stale Brave 404 record pointing to Edg/159.0 to be rejected, got %+v", snapBrave)
	}
	if !snapBrave.NeedsBrowserSetup || !strings.Contains(snapBrave.UserMessage, "Edge") || !strings.Contains(snapBrave.UserMessage, "Brave") {
		t.Fatalf("expected conflict setup message mentioning Edge and Brave, got %+v", snapBrave)
	}

	// Case B: Auto-detect connects cleanly and resolves true identity "Edge" from Browser.getVersion!
	snapAuto, err := ctrl.StartProxyWithTarget(context.Background(), "auto", 0)
	if err != nil {
		t.Fatalf("StartProxyWithTarget(auto, 0) failed: %v", err)
	}
	if !snapAuto.Running || !snapAuto.UpstreamConnected || snapAuto.ConnectedBrowser != "Edge" || snapAuto.ConnectedPort != port {
		t.Fatalf("expected Auto to connect and resolve Edge on port %d, got %+v", port, snapAuto)
	}
}

func TestControllerFailsClosedWhenBrowserGetVersionTimesOutOnUnverified404ExplicitTarget(t *testing.T) {
	// Exact R3 staleSlow repro: loopback Edge 404 fixture delays Browser.getVersion past
	// VersionProbeTimeout. Explicit Brave target MUST fail closed instead of connecting as Brave.
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	mux.HandleFunc("/devtools/browser", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		for {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			var msg struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if err := json.Unmarshal(data, &msg); err != nil || len(msg.ID) == 0 {
				continue
			}
			var result any = map[string]any{}
			switch msg.Method {
			case "Target.getTargets":
				result = map[string]any{"targetInfos": []map[string]any{}}
			case "Browser.getVersion":
				select {
				case <-time.After(400 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
				result = map[string]any{
					"protocolVersion": "1.3",
					"product":         "Edg/159.0.0.0",
				}
			}
			resp, _ := json.Marshal(map[string]any{"id": msg.ID, "result": result})
			if err := conn.Write(r.Context(), websocket.MessageText, resp); err != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	home := t.TempDir()
	braveDir := filepath.Join(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser")
	if err := os.MkdirAll(braveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(braveDir, "DevToolsActivePort"),
		[]byte(fmt.Sprintf("%d\n/devtools/browser\n", port)),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir:            t.TempDir(),
		HomeDir:             home,
		ListenAddr:          "127.0.0.1:0",
		VersionProbeTimeout: 120 * time.Millisecond,
		Platform:            &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			opts.GOOS = "darwin"
			opts.HomeDir = home
			opts.FallbackURL = "http://127.0.0.1:1"
			return discovery.Discover(ctx, opts)
		},
	})
	defer ctrl.Shutdown(context.Background())

	snap, err := ctrl.StartProxyWithTarget(context.Background(), "brave", 0)
	if err != nil {
		t.Fatalf("unexpected hard error: %v", err)
	}
	if snap.Running || snap.UpstreamConnected || snap.ConnectedBrowser != "" {
		t.Fatalf("expected timed-out Browser.getVersion on explicit Brave 404 target to fail closed, got %+v", snap)
	}
	if !snap.NeedsBrowserSetup || !strings.Contains(snap.UserMessage, "Brave") {
		t.Fatalf("expected retry setup message for Brave, got %+v", snap)
	}
}

func TestControllerProfileNameAndTabCountsInStatusSnapshot(t *testing.T) {
	// Fake upstream CDP serving 3 user pages (2 visible, 1 blocked bank) + non-page targets.
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"Browser":              "Chrome/136.0.0.0",
			"Protocol-Version":     "1.3",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/pr24",
		})
	})
	mux.HandleFunc("/devtools/browser/pr24", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		for {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			var msg struct {
				ID     int64  `json:"id"`
				Method string `json:"method"`
			}
			_ = json.Unmarshal(data, &msg)
			var result any = map[string]any{}
			switch msg.Method {
			case "Browser.getVersion":
				result = map[string]any{"protocolVersion": "1.3", "product": "Chrome/136.0.0.0"}
			case "Target.getTargets":
				result = map[string]any{
					"targetInfos": []map[string]any{
						{"targetId": "p1", "type": "page", "title": "Docs", "url": "https://example.com/a"},
						{"targetId": "p2", "type": "page", "title": "Blog", "url": "https://example.org/b"},
						{"targetId": "p3", "type": "page", "title": "Bank", "url": "https://secure.chase.com/home"},
						{"targetId": "sw1", "type": "service_worker", "title": "SW", "url": "https://example.com/sw.js"},
						{"targetId": "ui1", "type": "browser_ui", "title": "UI", "url": "chrome://settings"},
					},
				}
			}
			resp, _ := json.Marshal(map[string]any{"id": msg.ID, "result": result})
			if err := conn.Write(r.Context(), websocket.MessageText, resp); err != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	// 1. Clean Local State profile display name ("Taylor") + page-only tab counts (2 visible, 1 hidden).
	home := t.TempDir()
	chromeDir := filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
	if err := os.MkdirAll(chromeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(chromeDir, "DevToolsActivePort"),
		[]byte(fmt.Sprintf("%d\n/devtools/browser/pr24\n", port)),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(chromeDir, "Local State"),
		[]byte(`{"profile":{"last_used":"Default","info_cache":{"Default":{"name":"Taylor","user_name":"owner@example.invalid"}}}}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			opts.GOOS = "darwin"
			opts.HomeDir = home
			opts.FallbackURL = "http://127.0.0.1:1"
			return discovery.Discover(ctx, opts)
		},
	})
	defer ctrl.Shutdown(context.Background())

	snap, err := ctrl.StartProxyWithTarget(context.Background(), "chrome", 0)
	if err != nil {
		t.Fatalf("StartProxyWithTarget failed: %v", err)
	}
	if snap.ConnectedProfile != "Taylor" {
		t.Fatalf("expected ConnectedProfile=Taylor, got %q", snap.ConnectedProfile)
	}
	if snap.VisibleTabs == nil || snap.HiddenTabs == nil || *snap.VisibleTabs != 2 || *snap.HiddenTabs != 1 {
		t.Fatalf("expected page-only tab counts (visible=2, hidden=1), got (%v, %v)", snap.VisibleTabs, snap.HiddenTabs)
	}
	rawJSON, _ := json.Marshal(snap)
	if strings.Contains(string(rawJSON), "@") || strings.Contains(string(rawJSON), "owner@example.invalid") {
		t.Fatalf("StatusSnapshot JSON leaked email address: %s", string(rawJSON))
	}
	ctrl.StopProxy(context.Background())

	// 2. Email-shaped name in Local State must be omitted (falls back to Default / omitted, zero @ in JSON).
	if err := os.WriteFile(
		filepath.Join(chromeDir, "Local State"),
		[]byte(`{"profile":{"last_used":"Default","info_cache":{"Default":{"name":"hidden@example.invalid"}}}}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	snap2, err := ctrl.StartProxyWithTarget(context.Background(), "chrome", 0)
	if err != nil {
		t.Fatalf("second StartProxyWithTarget failed: %v", err)
	}
	if strings.Contains(snap2.ConnectedProfile, "@") {
		t.Fatalf("expected email to be rejected from ConnectedProfile, got %q", snap2.ConnectedProfile)
	}
	if snap2.ConnectedProfile != "Default" {
		t.Fatalf("expected fallback ConnectedProfile=Default when Local State name is email, got %q", snap2.ConnectedProfile)
	}
}

func TestControllerExternalCLIAbsentVsZeroTabCounts(t *testing.T) {
	const ctrlToken = "ext-ctrl-token-pr24"
	var includeZeroCounts bool

	const fakeExtPID = 999999
	extPID := os.Getpid() + 100000
	if extPID == os.Getpid() {
		extPID = fakeExtPID
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/control/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ctrlToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		payload := map[string]any{
			"version":            "0.1.9",
			"instance_id":        "ext-older-cli",
			"pid":                extPID,
			"listen_addr":        r.Host,
			"upstream_ws_url":    "ws://127.0.0.1:9222/devtools/browser/ext",
			"upstream_http_url":  "http://127.0.0.1:9222",
			"browser":            "Chrome",
			"upstream_connected": true,
			"locked":             false,
			"mode":               "look_only",
			"readonly":           true,
			"known_targets":      4,
			"blocked_domains":    []string{"mail.google.com"},
		}
		if includeZeroCounts {
			payload["visible_tabs"] = 0
			payload["hidden_tabs"] = 0
		}
		_ = json.NewEncoder(w).Encode(payload)
	})
	extSrv := httptest.NewServer(mux)
	defer extSrv.Close()

	stateDir := t.TempDir()
	extAddr := strings.TrimPrefix(extSrv.URL, "http://")
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          extPID,
		ListenAddr:   extAddr,
		ControlToken: ctrlToken,
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatalf("WriteState: %v", err)
	}

	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	defer ctrl.Shutdown(context.Background())

	// 1. Older external CLI omits visible_tabs/hidden_tabs -> pointers stay nil and JSON omits them.
	includeZeroCounts = false
	snapAbsent := ctrl.Status(context.Background())
	if snapAbsent.Mode != ModeExternalCLI || !snapAbsent.ManagedByCLI {
		t.Fatalf("expected external CLI mode, got %+v", snapAbsent)
	}
	if snapAbsent.VisibleTabs != nil || snapAbsent.HiddenTabs != nil {
		t.Fatalf("expected nil tab counts when older external CLI omits them, got visible=%v hidden=%v",
			snapAbsent.VisibleTabs, snapAbsent.HiddenTabs)
	}
	rawAbsent, err := json.Marshal(snapAbsent)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawAbsent), "visible_tabs") || strings.Contains(string(rawAbsent), "hidden_tabs") {
		t.Fatalf("expected absent tab counts to be omitted from JSON, got %s", string(rawAbsent))
	}

	// 2. External CLI explicitly reports 0/0 -> pointers are non-nil 0/0 and JSON includes them.
	includeZeroCounts = true
	snapZero := ctrl.Status(context.Background())
	if snapZero.VisibleTabs == nil || snapZero.HiddenTabs == nil || *snapZero.VisibleTabs != 0 || *snapZero.HiddenTabs != 0 {
		t.Fatalf("expected explicit 0/0 tab counts, got visible=%v hidden=%v",
			snapZero.VisibleTabs, snapZero.HiddenTabs)
	}
	rawZero, err := json.Marshal(snapZero)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawZero), `"visible_tabs":0`) || !strings.Contains(string(rawZero), `"hidden_tabs":0`) {
		t.Fatalf("expected explicit 0/0 tab counts in JSON, got %s", string(rawZero))
	}
}

func TestSetBrowserTargetCancelsInFlightStartAndClearsStaleState(t *testing.T) {
	discoverStarted := make(chan discovery.Browser, 1)
	discoverCanceled := make(chan struct{}, 1)

	ctrl := New(Options{
		StateDir:   t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			discoverStarted <- opts.Browser
			<-ctx.Done()
			discoverCanceled <- struct{}{}
			return nil, ctx.Err()
		},
	})
	defer ctrl.Shutdown(context.Background())

	doneCh := make(chan StatusSnapshot, 1)
	errCh := make(chan error, 1)
	go func() {
		snap, err := ctrl.StartProxyWithTarget(context.Background(), "edge", 0)
		doneCh <- snap
		errCh <- err
	}()

	select {
	case b := <-discoverStarted:
		if b != discovery.BrowserEdge {
			t.Fatalf("expected in-flight discover for edge, got %q", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for edge discovery to start")
	}

	// Switching browser target mid-connect cancels the in-flight Edge start cleanly.
	if target, err := ctrl.SetBrowserTarget("brave", 0); err != nil || target.Browser != "brave" {
		t.Fatalf("SetBrowserTarget(brave, 0) = (%+v, %v), want brave", target, err)
	}

	select {
	case <-discoverCanceled:
	case <-time.After(3 * time.Second):
		t.Fatal("expected SetBrowserTarget to cancel in-flight Edge discovery")
	}

	select {
	case snap := <-doneCh:
		if err := <-errCh; err != nil {
			t.Fatalf("canceled StartProxyWithTarget returned unexpected error: %v", err)
		}
		if snap.Running || snap.UserMessage != "" {
			t.Fatalf("expected canceled start to remain stopped with empty message, got %+v", snap)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for canceled StartProxyWithTarget to return")
	}

	if got := ctrl.BrowserTarget(); got.Browser != "brave" {
		t.Fatalf("expected active target to remain brave, got %+v", got)
	}
	if status := ctrl.Status(context.Background()); status.Running || status.Mode != ModeStopped || status.UserMessage != "" {
		t.Fatalf("expected clean stopped status after mid-connect target switch, got %+v", status)
	}
}

func TestCanceledStartNeverPublishesRunningFalseOverReplacementStart(t *testing.T) {
	// Mock loopback CDP server so the replacement Brave start succeeds end-to-end.
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		wsURL := "ws://" + r.Host + "/devtools/browser/brave-test"
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Browser":              "Brave/136.0.0.0",
			"webSocketDebuggerUrl": wsURL,
		})
	})
	mux.HandleFunc("/devtools/browser/brave-test", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		for {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			var msg struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if err := json.Unmarshal(data, &msg); err != nil || len(msg.ID) == 0 {
				continue
			}
			var result any = map[string]any{}
			switch msg.Method {
			case "Target.getTargets":
				result = map[string]any{"targetInfos": []map[string]any{}}
			case "Browser.getVersion":
				result = map[string]any{
					"protocolVersion": "1.3",
					"product":         "Brave/136.0.0.0",
				}
			}
			resp, _ := json.Marshal(map[string]any{"id": msg.ID, "result": result})
			if err := conn.Write(r.Context(), websocket.MessageText, resp); err != nil {
				return
			}
		}
	})
	cdpSrv := httptest.NewServer(mux)
	defer cdpSrv.Close()
	mockHTTPURL := cdpSrv.URL
	mockWSURL := "ws://" + strings.TrimPrefix(cdpSrv.URL, "http://") + "/devtools/browser/brave-test"

	edgeEntered := make(chan struct{}, 1)
	releaseCanceledEdge := make(chan struct{})

	var (
		eventsMu sync.Mutex
		events   []StatusSnapshot
	)

	ctrl := New(Options{
		StateDir:   t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		OnChange: func(snap StatusSnapshot) {
			eventsMu.Lock()
			events = append(events, snap)
			eventsMu.Unlock()
		},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			if opts.Browser == discovery.BrowserEdge {
				edgeEntered <- struct{}{}
				<-ctx.Done()
				// Hold the canceled Edge goroutine until AFTER the replacement Brave start succeeds.
				<-releaseCanceledEdge
				return nil, ctx.Err()
			}
			return &discovery.Endpoint{
				WSURL:       mockWSURL,
				HTTPBaseURL: mockHTTPURL,
				Browser:     string(discovery.BrowserBrave),
				Source:      discovery.SourceDevToolsActivePort,
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	// 1. Start Edge (blocks in DiscoverFn).
	edgeDone := make(chan StatusSnapshot, 1)
	go func() {
		snap, _ := ctrl.StartProxyWithTarget(context.Background(), "edge", 0)
		edgeDone <- snap
	}()
	select {
	case <-edgeEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Edge discovery")
	}

	// 2. Switch target to Brave (cancels Edge's startCtx) and immediately start Brave to Running=true.
	if _, err := ctrl.SetBrowserTarget("brave", 0); err != nil {
		t.Fatalf("SetBrowserTarget(brave, 0) failed: %v", err)
	}
	braveSnap, err := ctrl.StartProxyWithTarget(context.Background(), "brave", 0)
	if err != nil {
		t.Fatalf("replacement StartProxyWithTarget(brave, 0) failed: %v", err)
	}
	if !braveSnap.Running || braveSnap.ConnectedBrowser != "Brave" {
		t.Fatalf("expected replacement Brave start to be Running=true, got %+v", braveSnap)
	}

	// 3. Now release the superseded canceled Edge goroutine so its abortStart unwinds AFTER Brave succeeded.
	close(releaseCanceledEdge)
	select {
	case canceledReturnSnap := <-edgeDone:
		if !canceledReturnSnap.Running {
			t.Fatalf("expected superseded canceled start return snapshot to reflect live Running=true proxy, got %+v", canceledReturnSnap)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for canceled Edge goroutine to return")
	}

	// 4. Verify NO event with Running=false was published with SnapshotSeq >= braveSnap.SnapshotSeq.
	eventsMu.Lock()
	snapshotEvents := append([]StatusSnapshot(nil), events...)
	eventsMu.Unlock()
	for _, ev := range snapshotEvents {
		if ev.SnapshotSeq >= braveSnap.SnapshotSeq && !ev.Running {
			t.Fatalf("superseded canceled start published Running=false (seq=%d) at/after replacement Running=true (seq=%d): %+v",
				ev.SnapshotSeq, braveSnap.SnapshotSeq, ev)
		}
	}
	if cur := ctrl.Status(context.Background()); !cur.Running || cur.ConnectedBrowser != "Brave" {
		t.Fatalf("expected live controller status to remain Running=true Brave, got %+v", cur)
	}
}
