package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/desktop/internal/platform"
	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
)

type fakePlatform struct {
	mu      sync.Mutex
	cap     platform.Capability
	trusted bool
}

func (f *fakePlatform) Capability() platform.Capability {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cap
}

func (f *fakePlatform) IsAccessibilityTrusted() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.trusted
}

// startFakeUpstreamCDP starts a minimal in-process CDP WebSocket + HTTP server for tests.
func startFakeUpstreamCDP(t *testing.T) (httpURL, wsURL string, cleanup func()) {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server

	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		ws := "ws" + strings.TrimPrefix(srv.URL, "http") + "/devtools/browser/test"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Browser":              "Chrome/136.0.0.0",
			"Protocol-Version":     "1.3",
			"webSocketDebuggerUrl": ws,
		})
	})

	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"id":    "target-1",
				"type":  "page",
				"title": "Example",
				"url":   "https://example.com/",
			},
		})
	})

	mux.HandleFunc("/devtools/browser/test", func(w http.ResponseWriter, r *http.Request) {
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
				result = map[string]any{
					"targetInfos": []map[string]any{
						{
							"targetId": "target-1",
							"type":     "page",
							"title":    "Example",
							"url":      "https://example.com/",
							"attached": false,
						},
					},
				}
			case "Browser.getVersion":
				result = map[string]any{
					"protocolVersion": "1.3",
					"product":         "Chrome/136.0.0.0",
				}
			case "Target.setDiscoverTargets":
				result = map[string]any{}
			}
			resp, _ := json.Marshal(map[string]any{
				"id":     msg.ID,
				"result": result,
			})
			if err := conn.Write(r.Context(), websocket.MessageText, resp); err != nil {
				return
			}
		}
	})

	srv = httptest.NewServer(mux)
	ws := "ws" + strings.TrimPrefix(srv.URL, "http") + "/devtools/browser/test"
	return srv.URL, ws, srv.Close
}

func TestController_InProcessLifecycle_MultiClient_KillSwitch_ReadOnly_Stop(t *testing.T) {
	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	stateDir := t.TempDir()
	plat := &fakePlatform{
		cap: platform.Capability{OS: "darwin", AutoAllowSupported: false},
	}

	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   plat,
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
				Browser:     "chrome",
				Source:      "test",
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	// 1. Safe initial state: strictly stopped, never auto-starts.
	initial := ctrl.Status(context.Background())
	if initial.Mode != ModeStopped || initial.Running || initial.StatusLabel != "Ready to Start" {
		t.Fatalf("expected stopped initial state, got %+v", initial)
	}
	if initial.HasCustomPolicy {
		t.Fatal("expected HasCustomPolicy=false when no policy file configured")
	}

	// 2. Start in-process proxy.
	snap, err := ctrl.StartProxy(context.Background())
	if err != nil {
		t.Fatalf("StartProxy failed: %v", err)
	}
	if snap.Mode != ModeRunning || !snap.Running || snap.StatusLabel != "Connected" || snap.Browser != "Chrome" {
		t.Fatalf("unexpected running snapshot: %+v", snap)
	}
	boundAddr := snap.ListenAddr
	if boundAddr == "" || strings.HasSuffix(boundAddr, ":0") {
		t.Fatalf("expected dynamic bound address, got %q", boundAddr)
	}

	// Verify state.json exists in temp stateDir and audit.jsonl is created.
	if _, err := os.Stat(server.StateFilePath(stateDir)); err != nil {
		t.Fatalf("expected state.json in stateDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "audit.jsonl")); err != nil {
		t.Fatalf("expected audit.jsonl in stateDir: %v", err)
	}

	// Verify MCP config points to live dynamic port.
	mcp := ctrl.GetMCPConfig()
	if mcp.BrowserURL != "http://"+boundAddr || !strings.Contains(mcp.JSON, boundAddr) {
		t.Fatalf("unexpected MCP config: %+v", mcp)
	}

	// 3. Connect two concurrent CDP WebSocket clients.
	ctx := context.Background()
	dialClient := func() *websocket.Conn {
		conn, _, err := websocket.Dial(ctx, "ws://"+boundAddr+"/devtools/browser", nil)
		if err != nil {
			t.Fatalf("dial proxy ws: %v", err)
		}
		return conn
	}
	c1 := dialClient()
	defer c1.CloseNow()
	c2 := dialClient()
	defer c2.CloseNow()

	for i, c := range []*websocket.Conn{c1, c2} {
		req := `{"id":1,"method":"Browser.getVersion"}`
		if err := c.Write(ctx, websocket.MessageText, []byte(req)); err != nil {
			t.Fatalf("client %d write: %v", i, err)
		}
		readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, resp, err := c.Read(readCtx)
		cancel()
		if err != nil {
			t.Fatalf("client %d read: %v", i, err)
		}
		if !strings.Contains(string(resp), "Chrome/136.0.0.0") {
			t.Fatalf("client %d unexpected resp: %s", i, resp)
		}
	}

	live := ctrl.Status(ctx)
	if live.ActiveClients != 2 {
		t.Fatalf("expected 2 active clients, got %d", live.ActiveClients)
	}

	// 4. Engage Kill Switch -> must lock proxy and return 423 Locked.
	paused, err := ctrl.PauseAI(ctx)
	if err != nil {
		t.Fatalf("PauseAI failed: %v", err)
	}
	if !paused.Locked || paused.StatusLabel != "AI Access Paused" {
		t.Fatalf("expected paused state, got %+v", paused)
	}
	// Idempotent PauseAI must keep proxy locked (NEVER unlock).
	pausedAgain, err := ctrl.PauseAI(ctx)
	if err != nil || !pausedAgain.Locked {
		t.Fatalf("repeated PauseAI must remain locked, err=%v snap=%+v", err, pausedAgain)
	}

	resp, err := http.Get("http://" + boundAddr + "/json/version")
	if err != nil {
		t.Fatalf("GET /json/version: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusLocked {
		t.Fatalf("expected HTTP 423 Locked, got %d", resp.StatusCode)
	}

	// 5. Resume AI access and toggle Read-Only Mode live.
	resumed, err := ctrl.ResumeAI(ctx)
	if err != nil || resumed.Locked || resumed.StatusLabel != "Connected" {
		t.Fatalf("ResumeAI failed: err=%v snap=%+v", err, resumed)
	}

	roSnap, err := ctrl.SetReadOnly(ctx, true)
	if err != nil || !roSnap.ReadOnly {
		t.Fatalf("SetReadOnly(true) failed: err=%v snap=%+v", err, roSnap)
	}

	c3 := dialClient()
	defer c3.CloseNow()
	if err := c3.Write(ctx, websocket.MessageText, []byte(`{"id":2,"method":"Runtime.evaluate","params":{"expression":"1+1"}}`)); err != nil {
		t.Fatalf("write eval: %v", err)
	}
	readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, evalResp, err := c3.Read(readCtx)
	cancel()
	if err != nil {
		t.Fatalf("read eval resp: %v", err)
	}
	if !strings.Contains(string(evalResp), "-32003") {
		t.Fatalf("expected -32003 readonly error, got %s", evalResp)
	}

	items := ctrl.RecentActivity(ctx, 20)
	if len(items) == 0 {
		t.Fatal("expected non-empty recent activity")
	}
	foundBlocked := false
	foundProtected := false
	for _, it := range items {
		if it.Badge == "Blocked" {
			foundBlocked = true
		}
		if it.Badge == "Protected" {
			foundProtected = true
		}
	}
	if !foundBlocked || !foundProtected {
		t.Fatalf("expected both Blocked and Protected activity entries, got %+v", items)
	}

	// 6. Stop proxy and verify clean port release and state.json cleanup.
	stopped := ctrl.StopProxy(ctx)
	if stopped.Mode != ModeStopped || stopped.Running {
		t.Fatalf("expected stopped state, got %+v", stopped)
	}
	if _, err := os.Stat(server.StateFilePath(stateDir)); !os.IsNotExist(err) {
		t.Fatalf("expected state.json to be removed after stop, err=%v", err)
	}
	ln, err := net.Listen("tcp", boundAddr)
	if err != nil {
		t.Fatalf("expected port %s to be cleanly released after StopProxy: %v", boundAddr, err)
	}
	_ = ln.Close()
}

// Regression test for P1 #1: toggling Read-Only ON while StartProxy is awaiting discovery
// MUST be preserved and enforced once the proxy finishes starting.
func TestController_ReadOnlyToggledDuringDiscovery(t *testing.T) {
	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	inDiscovery := make(chan struct{})
	releaseDiscovery := make(chan struct{})

	ctrl := New(Options{
		StateDir:   t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			close(inDiscovery)
			<-releaseDiscovery
			return &discovery.Endpoint{
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
				Browser:     "chrome",
				Source:      "test",
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	var (
		startSnap StatusSnapshot
		startErr  error
		wg        sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		startSnap, startErr = ctrl.StartProxy(context.Background())
	}()

	// Wait until StartProxy is actively blocked inside discovery.
	<-inDiscovery

	// User toggles Read-Only ON mid-discovery.
	roMid, err := ctrl.SetReadOnly(context.Background(), true)
	if err != nil || !roMid.ReadOnly {
		t.Fatalf("mid-discovery SetReadOnly(true) failed: err=%v snap=%+v", err, roMid)
	}

	// Let discovery finish and wait for StartProxy to complete.
	close(releaseDiscovery)
	wg.Wait()

	if startErr != nil {
		t.Fatalf("StartProxy failed: %v", startErr)
	}
	if !startSnap.Running || !startSnap.ReadOnly {
		t.Fatalf("expected ReadOnly=true to be preserved after mid-discovery toggle, got %+v", startSnap)
	}

	// Prove the live running proxy ACTUALLY enforces Read-Only (-32003 on Runtime.evaluate).
	ctx := context.Background()
	conn, _, err := websocket.Dial(ctx, "ws://"+startSnap.ListenAddr+"/devtools/browser", nil)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.CloseNow()

	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"id":1,"method":"Runtime.evaluate","params":{"expression":"1+1"}}`)); err != nil {
		t.Fatalf("write eval: %v", err)
	}
	readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, resp, err := conn.Read(readCtx)
	cancel()
	if err != nil {
		t.Fatalf("read eval resp: %v", err)
	}
	if !strings.Contains(string(resp), "-32003") {
		t.Fatalf("expected proxy to enforce Read-Only (-32003) after mid-discovery toggle, got %s", resp)
	}
}

// Regression test for P1 #3: if a locked external CLI arrives and writes state.json while
// StartProxy is in discovery, GUI must NOT overwrite or delete its state.json and must
// seamlessly attach in Connected (External CLI) mode.
func TestController_ExternalCLIArrivesDuringDiscovery(t *testing.T) {
	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	stateDir := t.TempDir()
	inDiscovery := make(chan struct{})
	releaseDiscovery := make(chan struct{})

	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "linux"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			close(inDiscovery)
			<-releaseDiscovery
			return &discovery.Endpoint{
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
				Browser:     "chrome",
				Source:      "test",
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	var (
		startSnap StatusSnapshot
		startErr  error
		wg        sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		startSnap, startErr = ctrl.StartProxy(context.Background())
	}()

	<-inDiscovery

	// External CLI starts and locks itself while GUI is still in discovery.
	pol, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	logger, err := audit.NewLogger("", audit.DefaultRingCapacity)
	if err != nil {
		t.Fatal(err)
	}
	extPrx, err := proxy.New(proxy.Options{
		UpstreamWSURL:   wsURL,
		UpstreamHTTPURL: httpURL,
		BrowserName:     "chrome",
		Policy:          pol,
		Audit:           logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := extPrx.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer extPrx.Close()
	extPrx.Lock("cli_lock_before_gui")

	extSrv, err := server.New(server.Config{
		ListenAddr: "127.0.0.1:0",
		Proxy:      extPrx,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := extSrv.Listen(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = extSrv.Serve() }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = extSrv.Shutdown(shutCtx)
		cancel()
	}()

	extPID := os.Getpid() + 200000
	extState := server.RuntimeState{
		PID:          extPID,
		ListenAddr:   extSrv.Addr(),
		ControlToken: extSrv.ControlToken(),
		StartedAt:    time.Now().UTC(),
	}
	if err := server.WriteState(stateDir, extState); err != nil {
		t.Fatal(err)
	}

	// Resume discovery so StartProxy finishes its flow.
	close(releaseDiscovery)
	wg.Wait()

	if startErr != nil {
		t.Fatalf("StartProxy returned unexpected error: %v", startErr)
	}
	if startSnap.Mode != ModeExternalCLI || !startSnap.ManagedByCLI || !startSnap.Locked {
		t.Fatalf("expected GUI to attach to locked external CLI, got %+v", startSnap)
	}
	if startSnap.ListenAddr != extSrv.Addr() {
		t.Fatalf("expected pinned external listen addr %q, got %q", extSrv.Addr(), startSnap.ListenAddr)
	}

	// Verify state.json was NOT overwritten!
	diskState, err := server.ReadState(stateDir)
	if err != nil {
		t.Fatalf("ReadState failed: %v", err)
	}
	if diskState.PID != extPID || diskState.ControlToken != extState.ControlToken || diskState.ListenAddr != extSrv.Addr() {
		t.Fatalf("GUI overwrote external CLI state.json: got %+v want %+v", diskState, extState)
	}

	// StopProxy & Shutdown MUST NOT delete external CLI state.json or stop external CLI.
	_ = ctrl.StopProxy(context.Background())
	ctrl.Shutdown(context.Background())

	diskStateAfter, err := server.ReadState(stateDir)
	if err != nil || diskStateAfter.PID != extPID {
		t.Fatalf("external CLI state.json was damaged/deleted on Stop/Shutdown: err=%v st=%+v", err, diskStateAfter)
	}
	if _, err := NewControlClient(2*time.Second).FetchStatus(context.Background(), extState); err != nil {
		t.Fatalf("external CLI should still be alive after GUI Stop/Shutdown: %v", err)
	}
}

func TestController_ExternalCLICoexistence_NeverKillsExternalProcess(t *testing.T) {
	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	stateDir := t.TempDir()

	pol, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	logger, err := audit.NewLogger("", audit.DefaultRingCapacity)
	if err != nil {
		t.Fatal(err)
	}
	extPrx, err := proxy.New(proxy.Options{
		UpstreamWSURL:   wsURL,
		UpstreamHTTPURL: httpURL,
		BrowserName:     "brave",
		Policy:          pol,
		Audit:           logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := extPrx.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer extPrx.Close()

	extSrv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		RequireToken: true,
		ClientToken:  "super-secret-client-token-12345",
		Proxy:        extPrx,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := extSrv.Listen(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = extSrv.Serve() }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = extSrv.Shutdown(shutCtx)
		cancel()
	}()

	extState := server.RuntimeState{
		PID:          os.Getpid() + 100000,
		ListenAddr:   extSrv.Addr(),
		ControlToken: extSrv.ControlToken(),
		RequireToken: true,
		ClientToken:  extSrv.ClientToken(),
		StartedAt:    time.Now().UTC(),
	}
	if err := server.WriteState(stateDir, extState); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "linux", AutoAllowSupported: false}},
	})

	ctx := context.Background()
	snap := ctrl.Status(ctx)
	if snap.Mode != ModeExternalCLI || !snap.ManagedByCLI || snap.StatusLabel != "Connected (External CLI)" {
		t.Fatalf("expected Connected (External CLI), got %+v", snap)
	}
	if snap.Browser != "Brave" {
		t.Fatalf("expected Brave browser name, got %q", snap.Browser)
	}

	mcp := ctrl.GetMCPConfig()
	if strings.Contains(mcp.JSON, extState.ClientToken) || strings.Contains(mcp.JSON, extState.ControlToken) {
		t.Fatalf("MCP config leaked secret token: %s", mcp.JSON)
	}
	if !strings.Contains(mcp.BrowserURL, "/t/<YOUR_TOKEN>") {
		t.Fatalf("expected placeholder token path in BrowserURL, got %q", mcp.BrowserURL)
	}

	paused, err := ctrl.PauseAI(ctx)
	if err != nil || !paused.Locked {
		t.Fatalf("external PauseAI failed: err=%v snap=%+v", err, paused)
	}
	resumed, err := ctrl.ResumeAI(ctx)
	if err != nil || resumed.Locked {
		t.Fatalf("external ResumeAI failed: err=%v snap=%+v", err, resumed)
	}
	ro, err := ctrl.SetReadOnly(ctx, true)
	if err != nil || !ro.ReadOnly {
		t.Fatalf("external SetReadOnly failed: err=%v snap=%+v", err, ro)
	}

	_ = ctrl.StopProxy(ctx)
	ctrl.Shutdown(ctx)

	if _, err := os.Stat(server.StateFilePath(stateDir)); err != nil {
		t.Fatalf("external CLI state.json was unexpectedly removed: %v", err)
	}
	if _, err := NewControlClient(2*time.Second).FetchStatus(ctx, extState); err != nil {
		t.Fatalf("external CLI server should still be alive after desktop Stop/Shutdown: %v", err)
	}
}

// Regression test for P1 #5: untrusted listen_addr, browser string, or token-like strings
// returned in an external /control/status or /control/audit response MUST NEVER be reflected
// into UI/MCP URLs or leak secrets.
func TestController_ExternalCLIUntrustedStatusFieldsNotReflected(t *testing.T) {
	const (
		ctrlTok   = "ctrl-secret-token-xyz987"
		clientTok = "client-secret-token-abc123"
	)

	mockExt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ctrlTok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/control/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            "0.2.0",
				"pid":                os.Getpid() + 300000,
				"listen_addr":        "evil.example.com:8443/t/" + clientTok,
				"browser":            "Chrome Bearer " + ctrlTok,
				"upstream_connected": true,
				"require_token":      true,
				"policy_path":        "/tmp/custom-policy.yaml",
			})
		case "/control/audit":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total": 1,
				"entries": []audit.Entry{
					{
						TS:       time.Now().UTC(),
						Method:   "Custom.Method " + ctrlTok,
						Host:     "example.com",
						Decision: audit.DecisionDeny,
						Reason:   "Bearer " + clientTok + " rejected",
					},
				},
			})
		}
	}))
	defer mockExt.Close()

	pinnedAddr := strings.TrimPrefix(mockExt.URL, "http://")
	stateDir := t.TempDir()
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getpid() + 300000,
		ListenAddr:   pinnedAddr,
		ControlToken: ctrlTok,
		RequireToken: true,
		ClientToken:  clientTok,
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})

	snap := ctrl.Status(context.Background())
	if snap.Mode != ModeExternalCLI {
		t.Fatalf("expected external CLI mode, got %+v", snap)
	}
	if snap.ListenAddr != pinnedAddr {
		t.Fatalf("expected pinned state.json addr %q, got %q", pinnedAddr, snap.ListenAddr)
	}
	if snap.ProxyURL != "http://"+pinnedAddr+"/t/<YOUR_TOKEN>" {
		t.Fatalf("unexpected ProxyURL %q", snap.ProxyURL)
	}
	if snap.Browser != "Browser" {
		t.Fatalf("untrusted browser string should normalize to 'Browser', got %q", snap.Browser)
	}
	if !snap.HasCustomPolicy {
		t.Fatal("expected HasCustomPolicy=true when external status has policy_path")
	}

	mcp := ctrl.GetMCPConfig()
	for _, forbidden := range []string{"evil.example.com", ctrlTok, clientTok} {
		if strings.Contains(mcp.JSON, forbidden) || strings.Contains(mcp.BrowserURL, forbidden) {
			t.Fatalf("MCP config reflected untrusted/secret string %q: %+v", forbidden, mcp)
		}
	}

	items := ctrl.RecentActivity(context.Background(), 10)
	if len(items) != 1 {
		t.Fatalf("expected 1 activity item, got %d", len(items))
	}
	for _, forbidden := range []string{ctrlTok, clientTok} {
		if strings.Contains(items[0].Action, forbidden) || strings.Contains(items[0].Detail, forbidden) || strings.Contains(items[0].Domain, forbidden) {
			t.Fatalf("activity item leaked secret %q: %+v", forbidden, items[0])
		}
	}
}

func TestController_ChromeNotReadyFriendlySetupState(t *testing.T) {
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			return nil, errors.New("raw internal discovery failure: dial tcp 127.0.0.1:9222: connect: connection refused")
		},
	})

	snap, err := ctrl.StartProxy(context.Background())
	if err != nil {
		t.Fatalf("expected friendly state without raw error, got err=%v", err)
	}
	if !snap.NeedsBrowserSetup || snap.Running {
		t.Fatalf("expected NeedsBrowserSetup=true and Running=false, got %+v", snap)
	}
	if strings.Contains(snap.UserMessage, "dial tcp") || strings.Contains(snap.UserMessage, "connection refused") {
		t.Fatalf("user message leaked raw Go error: %q", snap.UserMessage)
	}
	if snap.UserMessage == "" {
		t.Fatal("expected plain-English UserMessage")
	}
}

func TestController_Chrome136UIModeAllowWaitSuccessDenialAndTimeout(t *testing.T) {
	const wsPath = "/devtools/browser/0c8edb78-c86e-421f-84c9-af259f5de6ad"

	t.Run("delayed_allow_emits_waiting_prompt_and_connects_on_404_json_version", func(t *testing.T) {
		chrome136 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == wsPath {
				select {
				case <-time.After(120 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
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
					if err := json.Unmarshal(data, &msg); err != nil {
						continue
					}
					switch msg.Method {
					case "Target.getTargets":
						reply, _ := json.Marshal(map[string]any{
							"id":     msg.ID,
							"result": map[string]any{"targetInfos": []any{}},
						})
						_ = conn.Write(r.Context(), websocket.MessageText, reply)
					default:
						reply, _ := json.Marshal(map[string]any{"id": msg.ID, "result": map[string]any{}})
						_ = conn.Write(r.Context(), websocket.MessageText, reply)
					}
				}
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer chrome136.Close()

		var (
			mu        sync.Mutex
			snapshots []StatusSnapshot
		)
		wsURL := "ws" + strings.TrimPrefix(chrome136.URL, "http") + wsPath
		ctrl := New(Options{
			StateDir:       t.TempDir(),
			ListenAddr:     "127.0.0.1:0",
			ConnectTimeout: 5 * time.Second,
			Platform:       &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
				return &discovery.Endpoint{
					WSURL:            wsURL,
					HTTPBaseURL:      chrome136.URL,
					Browser:          "chrome",
					Source:           "devtools-active-port",
					RequiresApproval: true,
				}, nil
			},
			OnChange: func(s StatusSnapshot) {
				mu.Lock()
				snapshots = append(snapshots, s)
				mu.Unlock()
			},
		})
		defer ctrl.Shutdown(context.Background())

		snap, err := ctrl.StartProxy(context.Background())
		if err != nil {
			t.Fatalf("StartProxy failed: %v", err)
		}
		if !snap.Running || !snap.UpstreamConnected || snap.NeedsBrowserSetup {
			t.Fatalf("expected running connected snapshot, got %+v", snap)
		}

		mu.Lock()
		sawAllowPrompt := false
		for _, s := range snapshots {
			if s.Mode == ModeStarting && strings.Contains(s.UserMessage, "Check Chrome and click Allow") {
				sawAllowPrompt = true
				break
			}
		}
		mu.Unlock()
		if !sawAllowPrompt {
			t.Fatalf("expected ModeStarting snapshot prompting user to Check Chrome and click Allow, got %+v", snapshots)
		}
	})

	t.Run("approval_denied_does_not_falsely_show_turn_on_remote_debugging", func(t *testing.T) {
		deniedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == wsPath {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer deniedSrv.Close()

		wsURL := "ws" + strings.TrimPrefix(deniedSrv.URL, "http") + wsPath
		ctrl := New(Options{
			StateDir:       t.TempDir(),
			ListenAddr:     "127.0.0.1:0",
			ConnectTimeout: 3 * time.Second,
			Platform:       &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
				return &discovery.Endpoint{
					WSURL:            wsURL,
					HTTPBaseURL:      deniedSrv.URL,
					Browser:          "chrome",
					Source:           "devtools-active-port",
					RequiresApproval: true,
				}, nil
			},
		})

		snap, err := ctrl.StartProxy(context.Background())
		if err != nil {
			t.Fatalf("expected friendly snapshot without raw error, got %v", err)
		}
		if snap.Running {
			t.Fatalf("expected Running=false after denial, got %+v", snap)
		}
		if snap.NeedsBrowserSetup {
			t.Fatalf("expected NeedsBrowserSetup=false when remote debugging is on and Chrome denied Allow, got %+v", snap)
		}
		if !strings.Contains(strings.ToLower(snap.UserMessage), "denied") || !strings.Contains(snap.UserMessage, "Allow") {
			t.Fatalf("expected accurate denial UserMessage, got %q", snap.UserMessage)
		}
	})

	t.Run("approval_timeout_reports_timeout_without_false_setup_card", func(t *testing.T) {
		slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
		}))
		defer slowSrv.Close()

		wsURL := "ws" + strings.TrimPrefix(slowSrv.URL, "http") + wsPath
		ctrl := New(Options{
			StateDir:       t.TempDir(),
			ListenAddr:     "127.0.0.1:0",
			ConnectTimeout: 120 * time.Millisecond,
			Platform:       &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
				return &discovery.Endpoint{
					WSURL:            wsURL,
					HTTPBaseURL:      slowSrv.URL,
					Browser:          "chrome",
					Source:           "devtools-active-port",
					RequiresApproval: true,
				}, nil
			},
		})

		snap, err := ctrl.StartProxy(context.Background())
		if err != nil {
			t.Fatalf("expected friendly snapshot without raw error, got %v", err)
		}
		if snap.Running || snap.NeedsBrowserSetup {
			t.Fatalf("expected Running=false and NeedsBrowserSetup=false on approval timeout, got %+v", snap)
		}
		if !strings.Contains(strings.ToLower(snap.UserMessage), "timed out") || !strings.Contains(snap.UserMessage, "Allow") {
			t.Fatalf("expected accurate timeout UserMessage, got %q", snap.UserMessage)
		}
	})

	t.Run("stale_404_ws_path_reports_expired_session_not_denial", func(t *testing.T) {
		staleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer staleSrv.Close()

		wsURL := "ws" + strings.TrimPrefix(staleSrv.URL, "http") + wsPath
		ctrl := New(Options{
			StateDir:       t.TempDir(),
			ListenAddr:     "127.0.0.1:0",
			ConnectTimeout: 3 * time.Second,
			Platform:       &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
				return &discovery.Endpoint{
					WSURL:            wsURL,
					HTTPBaseURL:      staleSrv.URL,
					Browser:          "chrome",
					Source:           "devtools-active-port",
					RequiresApproval: true,
				}, nil
			},
		})

		snap, err := ctrl.StartProxy(context.Background())
		if err != nil {
			t.Fatalf("expected friendly snapshot without raw error, got %v", err)
		}
		if snap.Running || snap.NeedsBrowserSetup {
			t.Fatalf("expected Running=false and NeedsBrowserSetup=false on stale 404 path, got %+v", snap)
		}
		lower := strings.ToLower(snap.UserMessage)
		if strings.Contains(lower, "denied") {
			t.Fatalf("stale 404 WS path must not falsely say Chrome denied connection: %q", snap.UserMessage)
		}
		if !strings.Contains(lower, "expired") && !strings.Contains(lower, "changed") {
			t.Fatalf("expected stale/expired session guidance, got %q", snap.UserMessage)
		}
	})

	t.Run("zero_tcc_fallback_allows_connect_and_handles_non_chrome_404_and_refused", func(t *testing.T) {
		// (a) Missing/TCC-blocked DevToolsActivePort + /json/version 404 -> connects via /devtools/browser.
		chrome404Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/json/version" {
				w.Header().Set("Content-Length", "0")
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.URL.Path == "/devtools/browser" {
				select {
				case <-time.After(80 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
				conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
				if err != nil {
					return
				}
				defer conn.CloseNow()
				for {
					_, data, err := conn.Read(r.Context())
					if err != nil {
						return
					}
					var req struct {
						ID     int64  `json:"id"`
						Method string `json:"method"`
					}
					if json.Unmarshal(data, &req) != nil {
						continue
					}
					var res any = map[string]any{}
					if req.Method == "Target.getTargets" {
						res = map[string]any{"targetInfos": []any{}}
					}
					respBytes, _ := json.Marshal(map[string]any{"id": req.ID, "result": res})
					if err := conn.Write(r.Context(), websocket.MessageText, respBytes); err != nil {
						return
					}
				}
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer chrome404Srv.Close()

		var sawWaitingAllow atomic.Bool
		ctrl := New(Options{
			StateDir:       t.TempDir(),
			ListenAddr:     "127.0.0.1:0",
			ConnectTimeout: 5 * time.Second,
			Platform:       &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
				opts.GOOS = "darwin"
				opts.HomeDir = t.TempDir()
				opts.FallbackURL = chrome404Srv.URL
				return discovery.Discover(ctx, opts)
			},
			OnChange: func(s StatusSnapshot) {
				if s.Mode == ModeStarting && strings.Contains(s.UserMessage, "Allow") {
					sawWaitingAllow.Store(true)
				}
			},
		})
		defer ctrl.Shutdown(context.Background())

		snap, err := ctrl.StartProxy(context.Background())
		if err != nil {
			t.Fatalf("StartProxy via zero-TCC fallback failed: %v", err)
		}
		if !snap.Running || !snap.UpstreamConnected || snap.NeedsBrowserSetup {
			t.Fatalf("expected connected running state, got %+v", snap)
		}
		if !sawWaitingAllow.Load() {
			t.Fatal("expected ModeStarting snapshot instructing user to click Allow in Chrome")
		}
		ctrl.StopProxy(context.Background())

		// (b) Non-Chrome 404 server fails consistently with NeedsBrowserSetup=true across BOTH
		// default fallback (http-fallback-devtools-browser) and explicit Options.Upstream (explicit-devtools-browser).
		nonChrome404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer nonChrome404.Close()

		for _, tc := range []struct {
			name     string
			upstream string
		}{
			{name: "fallback_404", upstream: ""},
			{name: "explicit_upstream_404", upstream: nonChrome404.URL},
		} {
			ctrlNonChrome := New(Options{
				StateDir:       t.TempDir(),
				ListenAddr:     "127.0.0.1:0",
				Upstream:       tc.upstream,
				ConnectTimeout: 3 * time.Second,
				Platform:       &fakePlatform{cap: platform.Capability{OS: "darwin"}},
				DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
					opts.GOOS = "darwin"
					opts.HomeDir = t.TempDir()
					if opts.Upstream == "" {
						opts.FallbackURL = nonChrome404.URL
					}
					return discovery.Discover(ctx, opts)
				},
			})
			snapNC, err := ctrlNonChrome.StartProxy(context.Background())
			if err != nil {
				t.Fatalf("%s: expected friendly snapshot on non-Chrome 404, got %v", tc.name, err)
			}
			if snapNC.Running || !snapNC.NeedsBrowserSetup {
				t.Fatalf("%s: expected Running=false and NeedsBrowserSetup=true on non-Chrome 404, got %+v", tc.name, snapNC)
			}
			if strings.Contains(strings.ToLower(snapNC.UserMessage), "denied") || strings.Contains(strings.ToLower(snapNC.UserMessage), "expired") {
				t.Fatalf("%s: non-Chrome 404 must not say denied or expired: %q", tc.name, snapNC.UserMessage)
			}
		}

		// (b2) Unrelated WS service returning empty result `{}` (missing targetInfos) on /devtools/browser
		// MUST NOT report UpstreamConnected=true and MUST return NeedsBrowserSetup=true on both fallback & explicit paths.
		unrelatedWS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/json/version" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.URL.Path == "/devtools/browser" {
				conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
				if err != nil {
					return
				}
				defer conn.CloseNow()
				for {
					_, data, err := conn.Read(r.Context())
					if err != nil {
						return
					}
					var req struct {
						ID int64 `json:"id"`
					}
					if json.Unmarshal(data, &req) != nil {
						continue
					}
					respBytes, _ := json.Marshal(map[string]any{"id": req.ID, "result": map[string]any{}})
					if err := conn.Write(r.Context(), websocket.MessageText, respBytes); err != nil {
						return
					}
				}
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer unrelatedWS.Close()

		for _, tc := range []struct {
			name     string
			upstream string
		}{
			{name: "fallback_unrelated_ws", upstream: ""},
			{name: "explicit_upstream_unrelated_ws", upstream: unrelatedWS.URL},
		} {
			ctrlUnrelated := New(Options{
				StateDir:       t.TempDir(),
				ListenAddr:     "127.0.0.1:0",
				Upstream:       tc.upstream,
				ConnectTimeout: 3 * time.Second,
				Platform:       &fakePlatform{cap: platform.Capability{OS: "darwin"}},
				DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
					opts.GOOS = "darwin"
					opts.HomeDir = t.TempDir()
					if opts.Upstream == "" {
						opts.FallbackURL = unrelatedWS.URL
					}
					return discovery.Discover(ctx, opts)
				},
			})
			snapU, err := ctrlUnrelated.StartProxy(context.Background())
			if err != nil {
				t.Fatalf("%s: expected friendly snapshot on unrelated WS service, got %v", tc.name, err)
			}
			if snapU.Running || snapU.UpstreamConnected || !snapU.NeedsBrowserSetup {
				t.Fatalf("%s: expected Running=false, UpstreamConnected=false, NeedsBrowserSetup=true, got %+v", tc.name, snapU)
			}
		}

		// (c) Connection refused still reports NeedsBrowserSetup=true.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedAddr := ln.Addr().String()
		_ = ln.Close()

		ctrlRefused := New(Options{
			StateDir:       t.TempDir(),
			ListenAddr:     "127.0.0.1:0",
			ConnectTimeout: 3 * time.Second,
			Platform:       &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
				opts.GOOS = "darwin"
				opts.HomeDir = t.TempDir()
				opts.FallbackURL = "http://" + closedAddr
				return discovery.Discover(ctx, opts)
			},
		})
		snapRefused, err := ctrlRefused.StartProxy(context.Background())
		if err != nil {
			t.Fatalf("expected friendly snapshot on connection refused, got %v", err)
		}
		if snapRefused.Running || !snapRefused.NeedsBrowserSetup {
			t.Fatalf("expected Running=false and NeedsBrowserSetup=true on connection refused, got %+v", snapRefused)
		}
	})
}

// Regression test for P1 #4: strict loopback validation + HTTP_PROXY bypass.
func TestControlClient_SecurityHardening(t *testing.T) {
	// 1. Non-loopback, trailing-dot, zone, and IPv4-mapped IPv6 refusal
	badAddrs := []string{
		"192.168.1.10:9333",
		"example.com:9333",
		"0.0.0.0:9333",
		"127.0.0.1@evil.com:9333",
		"127.0.0.1.:9333",
		"127.0.0.1.:1",
		"localhost.:9333",
		"127.evil.com:9333",
		"[::ffff:127.0.0.1]:9333",
		"[::1%lo0]:9333",
		"127.0.0.1:0",
		"127.0.0.1:09333",
		"127.0.0.1:99999",
		"",
	}
	for _, addr := range badAddrs {
		if _, err := ValidateLoopbackAddr(addr); err == nil {
			t.Fatalf("expected ValidateLoopbackAddr to reject %q", addr)
		}
	}
	for _, good := range []string{"127.0.0.1:9333", "localhost:9333", "LOCALHOST:9333", "[::1]:9333"} {
		if _, err := ValidateLoopbackAddr(good); err != nil {
			t.Fatalf("expected ValidateLoopbackAddr to accept %q: %v", good, err)
		}
	}

	// 2. HTTP_PROXY / ALL_PROXY MUST NEVER intercept loopback Bearer token calls.
	var proxyHits atomic.Int32
	proxyTrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer proxyTrap.Close()

	t.Setenv("HTTP_PROXY", proxyTrap.URL)
	t.Setenv("http_proxy", proxyTrap.URL)
	t.Setenv("ALL_PROXY", proxyTrap.URL)
	t.Setenv("all_proxy", proxyTrap.URL)

	realControl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"0.2.0","locked":false}`))
	}))
	defer realControl.Close()

	client := NewControlClient(2 * time.Second)
	st := server.RuntimeState{
		ListenAddr:   strings.TrimPrefix(realControl.URL, "http://"),
		ControlToken: "secret-control-token-proxy-test",
	}
	if _, err := client.FetchStatus(context.Background(), st); err != nil {
		t.Fatalf("expected direct loopback FetchStatus to succeed with HTTP_PROXY set: %v", err)
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("ControlClient leaked Bearer request through HTTP_PROXY (%d hits)", proxyHits.Load())
	}

	// 3. Redirect refusal
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer srv.Close()

	_, err := client.FetchStatus(context.Background(), server.RuntimeState{
		ListenAddr:   strings.TrimPrefix(srv.URL, "http://"),
		ControlToken: "secret-control-token-abc",
	})
	if err == nil {
		t.Fatal("expected error on redirect")
	}
	if redirected {
		t.Fatal("ControlClient followed HTTP redirect!")
	}

	// 4. Token redaction runs BEFORE truncation so no partial prefix leaks.
	tok := "abcdef1234567890secretvalue"
	msg := strings.Repeat("x", 190) + " Bearer " + tok + " tail"
	redacted := RedactAndTruncate(msg, tok, "", 200)
	if strings.Contains(redacted, "abcdef") || strings.Contains(redacted, tok) {
		t.Fatalf("token prefix leaked across truncation boundary: %q", redacted)
	}
}

// Regression test for Round 2 P1 #1: if a live external CLI owns state.json during discovery
// and its control endpoint hangs past the probe timeout, StartProxy MUST fail closed without
// overwriting state.json or starting a second proxy, and StopProxy/Shutdown MUST leave state.json intact.
func TestController_BusyLiveExternalCLIFailsClosedDuringDiscovery(t *testing.T) {
	liveForeignPID := os.Getppid()
	if liveForeignPID <= 0 || liveForeignPID == os.Getpid() || !server.IsProcessAlive(liveForeignPID) {
		t.Fatalf("expected live foreign parent PID, got ppid=%d self=%d", liveForeignPID, os.Getpid())
	}

	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	// Hanging mock control server simulating a suspended/busy external CLI.
	unblockHang := make(chan struct{})
	hangingCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-unblockHang:
		}
	}))
	defer func() {
		close(unblockHang)
		hangingCLI.Close()
	}()

	stateDir := t.TempDir()
	inDiscovery := make(chan struct{})
	releaseDiscovery := make(chan struct{})

	ctrl := New(Options{
		StateDir:     stateDir,
		ListenAddr:   "127.0.0.1:0",
		ProbeTimeout: 200 * time.Millisecond,
		Platform:     &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			close(inDiscovery)
			<-releaseDiscovery
			return &discovery.Endpoint{
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
				Browser:     "chrome",
				Source:      "test",
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	var (
		startSnap StatusSnapshot
		startErr  error
		wg        sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		startSnap, startErr = ctrl.StartProxy(context.Background())
	}()

	<-inDiscovery

	// External CLI starts (with a live PID) and writes state.json while GUI is in discovery,
	// then stalls past the probe timeout.
	extState := server.RuntimeState{
		PID:          liveForeignPID,
		InstanceID:   "busy-external-cli-instance",
		ListenAddr:   strings.TrimPrefix(hangingCLI.URL, "http://"),
		ControlToken: "busy-cli-control-token",
		RequireToken: true,
		ClientToken:  "busy-cli-client-token",
		StartedAt:    time.Now().UTC(),
	}
	if err := server.WriteState(stateDir, extState); err != nil {
		t.Fatalf("WriteState: %v", err)
	}

	close(releaseDiscovery)
	wg.Wait()

	if startErr == nil {
		t.Fatalf("expected StartProxy to fail closed when live external CLI hangs, got snap=%+v", startSnap)
	}
	if !strings.Contains(startErr.Error(), "already running") {
		t.Fatalf("expected friendly busy-proxy error, got %v", startErr)
	}
	if startSnap.Running || startSnap.Mode != ModeStopped {
		t.Fatalf("expected controller to remain stopped on fail-closed, got %+v", startSnap)
	}

	// Verify state.json was NOT overwritten by GUI.
	diskState, err := server.ReadState(stateDir)
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}
	if diskState.PID != extState.PID || diskState.InstanceID != extState.InstanceID || diskState.ControlToken != extState.ControlToken {
		t.Fatalf("GUI overwrote busy external CLI state.json: got %+v want %+v", diskState, extState)
	}

	// StopProxy & Shutdown MUST leave external CLI state.json completely untouched.
	_ = ctrl.StopProxy(context.Background())
	ctrl.Shutdown(context.Background())

	diskStateAfter, err := server.ReadState(stateDir)
	if err != nil || diskStateAfter.InstanceID != extState.InstanceID {
		t.Fatalf("StopProxy/Shutdown damaged busy external CLI state.json: err=%v st=%+v", err, diskStateAfter)
	}
}

// Regression test for Round 2 P1 #2: toggling SetReadOnly(true) mid-discovery while a writable
// external CLI arrives MUST enable Read-Only on that external CLI (blocking Runtime.evaluate -32003),
// and MUST fail closed if the external CLI rejects /control/readonly.
func TestController_MidDiscoveryReadOnlyAppliedToArrivingExternalCLI(t *testing.T) {
	t.Run("enables_readonly_and_blocks_eval", func(t *testing.T) {
		httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
		defer closeUp()

		stateDir := t.TempDir()
		inDiscovery := make(chan struct{})
		releaseDiscovery := make(chan struct{})

		ctrl := New(Options{
			StateDir:   stateDir,
			ListenAddr: "127.0.0.1:0",
			Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
				close(inDiscovery)
				<-releaseDiscovery
				return &discovery.Endpoint{
					WSURL:       wsURL,
					HTTPBaseURL: httpURL,
					Browser:     "chrome",
					Source:      "test",
				}, nil
			},
		})
		defer ctrl.Shutdown(context.Background())

		var (
			startSnap StatusSnapshot
			startErr  error
			wg        sync.WaitGroup
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			startSnap, startErr = ctrl.StartProxy(context.Background())
		}()

		<-inDiscovery

		// User explicitly toggles Read-Only ON while GUI is still in discovery.
		if _, err := ctrl.SetReadOnly(context.Background(), true); err != nil {
			t.Fatalf("mid-discovery SetReadOnly(true): %v", err)
		}

		// A writable (readonly=false) external CLI starts during discovery.
		pol, err := policy.NewEngine(policy.Config{}, false, "")
		if err != nil {
			t.Fatal(err)
		}
		logger, err := audit.NewLogger("", audit.DefaultRingCapacity)
		if err != nil {
			t.Fatal(err)
		}
		extPrx, err := proxy.New(proxy.Options{
			UpstreamWSURL:   wsURL,
			UpstreamHTTPURL: httpURL,
			BrowserName:     "chrome",
			Policy:          pol,
			Audit:           logger,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := extPrx.Connect(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer extPrx.Close()

		extSrv, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			Proxy:      extPrx,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := extSrv.Listen(); err != nil {
			t.Fatal(err)
		}
		go func() { _ = extSrv.Serve() }()
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = extSrv.Shutdown(shutCtx)
			cancel()
		}()

		extState := server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "writable-external-cli",
			ListenAddr:   extSrv.Addr(),
			ControlToken: extSrv.ControlToken(),
			StartedAt:    time.Now().UTC(),
		}
		if err := server.WriteState(stateDir, extState); err != nil {
			t.Fatal(err)
		}

		close(releaseDiscovery)
		wg.Wait()

		if startErr != nil {
			t.Fatalf("StartProxy failed: %v", startErr)
		}
		if startSnap.Mode != ModeExternalCLI || !startSnap.ManagedByCLI || !startSnap.ReadOnly {
			t.Fatalf("expected attached external CLI with ReadOnly=true, got %+v", startSnap)
		}
		if !pol.GlobalReadOnly() {
			t.Fatal("expected external CLI policy engine to be switched to GlobalReadOnly=true")
		}

		// Prove the external CLI now rejects Runtime.evaluate with -32003.
		ctx := context.Background()
		conn, _, err := websocket.Dial(ctx, "ws://"+extSrv.Addr()+"/devtools/browser", nil)
		if err != nil {
			t.Fatalf("dial external CLI proxy: %v", err)
		}
		defer conn.CloseNow()
		if err := conn.Write(ctx, websocket.MessageText, []byte(`{"id":1,"method":"Runtime.evaluate","params":{"expression":"1+1"}}`)); err != nil {
			t.Fatalf("write eval: %v", err)
		}
		readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, resp, err := conn.Read(readCtx)
		cancel()
		if err != nil {
			t.Fatalf("read eval resp: %v", err)
		}
		if !strings.Contains(string(resp), "-32003") {
			t.Fatalf("expected external CLI to block Runtime.evaluate with -32003, got %s", resp)
		}
	})

	t.Run("fails_closed_if_external_cli_rejects_readonly", func(t *testing.T) {
		httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
		defer closeUp()

		mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/control/status":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"version":            "0.2.0",
					"pid":                os.Getppid(),
					"listen_addr":        r.Host,
					"browser":            "chrome",
					"upstream_connected": true,
					"readonly":           false,
				})
			case "/control/readonly":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"readonly refused"}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer mockCLI.Close()

		stateDir := t.TempDir()
		inDiscovery := make(chan struct{})
		releaseDiscovery := make(chan struct{})

		ctrl := New(Options{
			StateDir:   stateDir,
			ListenAddr: "127.0.0.1:0",
			Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
				close(inDiscovery)
				<-releaseDiscovery
				return &discovery.Endpoint{
					WSURL:       wsURL,
					HTTPBaseURL: httpURL,
					Browser:     "chrome",
					Source:      "test",
				}, nil
			},
		})
		defer ctrl.Shutdown(context.Background())

		var (
			startSnap StatusSnapshot
			startErr  error
			wg        sync.WaitGroup
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			startSnap, startErr = ctrl.StartProxy(context.Background())
		}()

		<-inDiscovery
		if _, err := ctrl.SetReadOnly(context.Background(), true); err != nil {
			t.Fatalf("SetReadOnly(true): %v", err)
		}
		if err := server.WriteState(stateDir, server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "rejecting-external-cli",
			ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
			ControlToken: "reject-ctrl-token",
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		close(releaseDiscovery)
		wg.Wait()

		if startErr == nil {
			t.Fatalf("expected StartProxy to fail closed when external CLI rejects /control/readonly, got snap=%+v", startSnap)
		}
		if startSnap.Running || startSnap.ManagedByCLI || startSnap.Mode != ModeStopped {
			t.Fatalf("expected controller to abort attachment and stay stopped, got %+v", startSnap)
		}
	})
}

// Regression test for Round 2 P2 #3: when no explicit UI SetReadOnly override exists,
// StartProxy and ReloadPolicy MUST honor readonly: true from the configured policy YAML.
func TestController_HonorsPolicyYAMLReadOnlyWhenNoUIOverride(t *testing.T) {
	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	polPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(polPath, []byte("readonly: true\n"), 0o600); err != nil {
		t.Fatalf("write policy.yaml: %v", err)
	}

	ctrl := New(Options{
		StateDir:   t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		PolicyPath: polPath,
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
				Browser:     "chrome",
				Source:      "test",
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	// Start WITHOUT calling SetReadOnly — YAML readonly: true must be honored.
	snap, err := ctrl.StartProxy(context.Background())
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	if !snap.Running || !snap.ReadOnly || !snap.HasCustomPolicy {
		t.Fatalf("expected Running=true, ReadOnly=true, HasCustomPolicy=true from YAML, got %+v", snap)
	}

	// Verify live proxy blocks Runtime.evaluate with -32003.
	ctx := context.Background()
	conn, _, err := websocket.Dial(ctx, "ws://"+snap.ListenAddr+"/devtools/browser", nil)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.CloseNow()
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"id":1,"method":"Runtime.evaluate","params":{"expression":"1+1"}}`)); err != nil {
		t.Fatalf("write eval: %v", err)
	}
	readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, resp, err := conn.Read(readCtx)
	cancel()
	if err != nil {
		t.Fatalf("read eval resp: %v", err)
	}
	if !strings.Contains(string(resp), "-32003") {
		t.Fatalf("expected YAML readonly: true to block Runtime.evaluate (-32003), got %s", resp)
	}

	// ReloadPolicy while YAML still has readonly: true -> stays ReadOnly=true.
	reloaded, err := ctrl.ReloadPolicy(ctx)
	if err != nil || !reloaded.ReadOnly {
		t.Fatalf("expected ReloadPolicy to preserve YAML readonly: true, err=%v snap=%+v", err, reloaded)
	}

	// Update YAML to readonly: false and reload -> honored cleanly because no UI override was set.
	if err := os.WriteFile(polPath, []byte("readonly: false\n"), 0o600); err != nil {
		t.Fatalf("update policy.yaml: %v", err)
	}
	reloadedOff, err := ctrl.ReloadPolicy(ctx)
	if err != nil || reloadedOff.ReadOnly {
		t.Fatalf("expected ReloadPolicy to honor updated YAML readonly: false, err=%v snap=%+v", err, reloadedOff)
	}
}

// Regression test for Round 3 P1 #2: explicitReadOnly == true MUST be preserved across EVERY
// external CLI attachment path, including subsequent Status() polls after HTTP 403 rejection
// or after a suspended writable external CLI resumes.
func TestController_StatusPollPreservesExplicitReadOnlyAcrossExternalCLI(t *testing.T) {
	t.Run("rejecting_403_external_cli_never_attaches_writable_on_status_poll", func(t *testing.T) {
		var readonlyAttempts atomic.Int32
		mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/control/status":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"version":            "0.2.0",
					"pid":                os.Getppid(),
					"listen_addr":        r.Host,
					"browser":            "chrome",
					"upstream_connected": true,
					"readonly":           false,
				})
			case "/control/readonly":
				readonlyAttempts.Add(1)
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer mockCLI.Close()

		stateDir := t.TempDir()
		if err := server.WriteState(stateDir, server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "rejecting-403-cli",
			ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
			ControlToken: "ctrl-token-403",
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		ctrl := New(Options{
			StateDir: stateDir,
			Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		})
		defer ctrl.Shutdown(context.Background())

		ctx := context.Background()
		if _, err := ctrl.SetReadOnly(ctx, true); err != nil {
			t.Fatalf("SetReadOnly(true): %v", err)
		}

		// StartProxy must fail closed when external CLI rejects POST /control/readonly with 403.
		startSnap, startErr := ctrl.StartProxy(ctx)
		if startErr == nil {
			t.Fatalf("expected StartProxy to fail closed on 403 /control/readonly, got snap=%+v", startSnap)
		}
		if startSnap.Running || startSnap.ManagedByCLI || startSnap.Mode != ModeStopped || !startSnap.ReadOnly {
			t.Fatalf("expected unattached stopped state preserving ReadOnly=true, got %+v", startSnap)
		}

		// Subsequent Status() polls MUST NEVER silently attach in writable mode!
		for i := 0; i < 3; i++ {
			pollSnap := ctrl.Status(ctx)
			if pollSnap.Running || pollSnap.ManagedByCLI || pollSnap.Mode != ModeStopped {
				t.Fatalf("Status() poll %d silently attached writable external CLI: %+v", i, pollSnap)
			}
			if !pollSnap.ReadOnly {
				t.Fatalf("Status() poll %d dropped explicit ReadOnly=true: %+v", i, pollSnap)
			}
			if pollSnap.UserMessage == "" {
				t.Fatalf("Status() poll %d should surface clear readonly failure message", i)
			}
		}
		if readonlyAttempts.Load() < 4 {
			t.Fatalf("expected POST /control/readonly enforcement on StartProxy + each Status poll, got %d", readonlyAttempts.Load())
		}

		// Only after the user explicitly calls SetReadOnly(false) may Status() attach writable.
		if _, err := ctrl.SetReadOnly(ctx, false); err != nil {
			t.Fatalf("SetReadOnly(false): %v", err)
		}
		attached := ctrl.Status(ctx)
		if attached.Mode != ModeExternalCLI || !attached.ManagedByCLI || attached.ReadOnly {
			t.Fatalf("expected clean writable attach after explicit SetReadOnly(false), got %+v", attached)
		}
	})

	t.Run("suspended_then_resumed_writable_external_cli_enforces_readonly_on_status_poll", func(t *testing.T) {
		httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
		defer closeUp()

		pol, err := policy.NewEngine(policy.Config{}, false, "")
		if err != nil {
			t.Fatal(err)
		}
		logger, err := audit.NewLogger("", audit.DefaultRingCapacity)
		if err != nil {
			t.Fatal(err)
		}
		extPrx, err := proxy.New(proxy.Options{
			UpstreamWSURL:   wsURL,
			UpstreamHTTPURL: httpURL,
			BrowserName:     "chrome",
			Policy:          pol,
			Audit:           logger,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := extPrx.Connect(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer extPrx.Close()

		extSrv, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			Proxy:      extPrx,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := extSrv.Listen(); err != nil {
			t.Fatal(err)
		}
		go func() { _ = extSrv.Serve() }()
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = extSrv.Shutdown(shutCtx)
			cancel()
		}()

		// Put a controllable suspend/resume gate in front of the real external CLI control API.
		targetURL, err := url.Parse("http://" + extSrv.Addr())
		if err != nil {
			t.Fatal(err)
		}
		rp := httputil.NewSingleHostReverseProxy(targetURL)
		var suspended atomic.Bool
		suspended.Store(true)
		resumeCh := make(chan struct{})
		gatedExt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if suspended.Load() {
				select {
				case <-r.Context().Done():
					return
				case <-resumeCh:
				}
			}
			r.Host = extSrv.Addr()
			rp.ServeHTTP(w, r)
		}))
		defer func() {
			suspended.Store(false)
			select {
			case <-resumeCh:
			default:
				close(resumeCh)
			}
			gatedExt.Close()
		}()

		stateDir := t.TempDir()
		if err := server.WriteState(stateDir, server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "suspendable-writable-cli",
			ListenAddr:   strings.TrimPrefix(gatedExt.URL, "http://"),
			ControlToken: extSrv.ControlToken(),
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		ctrl := New(Options{
			StateDir:     stateDir,
			ListenAddr:   "127.0.0.1:0",
			ProbeTimeout: 150 * time.Millisecond,
			Platform:     &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		})
		defer ctrl.Shutdown(context.Background())

		ctx := context.Background()
		if _, err := ctrl.SetReadOnly(ctx, true); err != nil {
			t.Fatalf("SetReadOnly(true): %v", err)
		}

		// 1. While external CLI is suspended, StartProxy fails closed and preserves explicitReadOnly=true.
		snap1, err := ctrl.StartProxy(ctx)
		if err == nil || snap1.Running || !snap1.ReadOnly {
			t.Fatalf("expected fail-closed while CLI suspended, err=%v snap=%+v", err, snap1)
		}

		// 2. External CLI resumes while still writable (pol.GlobalReadOnly() == false).
		if pol.GlobalReadOnly() {
			t.Fatal("expected external CLI to still be writable before resume")
		}
		suspended.Store(false)
		close(resumeCh)

		// 3. Subsequent Status() poll MUST switch the resumed CLI to Read-Only BEFORE attaching!
		snap2 := ctrl.Status(ctx)
		if snap2.Mode != ModeExternalCLI || !snap2.ManagedByCLI || !snap2.ReadOnly {
			t.Fatalf("expected Status() poll to enforce ReadOnly=true on resumed external CLI, got %+v", snap2)
		}
		if !pol.GlobalReadOnly() {
			t.Fatal("expected real external CLI policy engine to now be in GlobalReadOnly=true")
		}

		// 4. Prove Runtime.evaluate is actually blocked (-32003) on the resumed external CLI.
		conn, _, err := websocket.Dial(ctx, "ws://"+extSrv.Addr()+"/devtools/browser", nil)
		if err != nil {
			t.Fatalf("dial resumed external CLI: %v", err)
		}
		defer conn.CloseNow()
		if err := conn.Write(ctx, websocket.MessageText, []byte(`{"id":1,"method":"Runtime.evaluate","params":{"expression":"1+1"}}`)); err != nil {
			t.Fatalf("write eval: %v", err)
		}
		readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, resp, err := conn.Read(readCtx)
		cancel()
		if err != nil {
			t.Fatalf("read eval resp: %v", err)
		}
		if !strings.Contains(string(resp), "-32003") {
			t.Fatalf("expected resumed external CLI to block Runtime.evaluate (-32003), got %s", resp)
		}
	})
}

func TestController_DefaultLookOnlyAndSafeAssistSwitch(t *testing.T) {
	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	ctrl := New(Options{
		StateDir:   t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
				Browser:     "chrome",
				Source:      "test",
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	ctx := context.Background()

	// Before start, fresh first-run default mode is Auto (safe) (safe_assist, ReadOnly=false)
	// and built-in blocked sites are exposed.
	before := ctrl.Status(ctx)
	if before.ProtectionMode != ProtectionModeSafeAssist || before.ReadOnly {
		t.Fatalf("expected fresh default Auto (safe) (ReadOnly=false) before start, got %+v", before)
	}
	if before.BlockedSitesCount == 0 || len(before.BlockedSites) != before.BlockedSitesCount {
		t.Fatalf("expected populated BlockedSites before start, got count=%d len=%d", before.BlockedSitesCount, len(before.BlockedSites))
	}

	// Start proxy with no custom policy -> defaults to Auto (safe) (allows Runtime.evaluate on example.com).
	snap, err := ctrl.StartProxy(ctx)
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	if snap.ProtectionMode != ProtectionModeSafeAssist || snap.ReadOnly {
		t.Fatalf("expected in-process proxy to default to Auto (safe) (ReadOnly=false), got %+v", snap)
	}

	conn, _, err := websocket.Dial(ctx, "ws://"+snap.ListenAddr+"/devtools/browser", nil)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.CloseNow()

	// Switch to Look Only -> blocks Runtime.evaluate with -32003.
	lookSnap, err := ctrl.SetProtectionMode(ctx, ProtectionModeLookOnly)
	if err != nil || !lookSnap.ReadOnly {
		t.Fatalf("SetProtectionMode(look_only) failed: err=%v snap=%+v", err, lookSnap)
	}
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"id":1,"method":"Runtime.evaluate","params":{"expression":"1+1"}}`)); err != nil {
		t.Fatalf("write eval: %v", err)
	}
	readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, resp1, err := conn.Read(readCtx)
	cancel()
	if err != nil {
		t.Fatalf("read eval resp1: %v", err)
	}
	if !strings.Contains(string(resp1), "-32003") {
		t.Fatalf("expected Look Only to block Runtime.evaluate (-32003), got %s", resp1)
	}

	afterBlock := ctrl.Status(ctx)
	if afterBlock.BlockedEventCount < 1 {
		t.Fatalf("expected BlockedEventCount >= 1 after blocked eval, got %d", afterBlock.BlockedEventCount)
	}

	// Switch back to Auto (safe) -> Runtime.evaluate is allowed on non-protected example.com.
	assistSnap, err := ctrl.SetProtectionMode(ctx, ProtectionModeSafeAssist)
	if err != nil || assistSnap.ReadOnly {
		t.Fatalf("SetProtectionMode(safe_assist) failed: err=%v snap=%+v", err, assistSnap)
	}
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"id":2,"method":"Runtime.evaluate","params":{"expression":"1+1"}}`)); err != nil {
		t.Fatalf("write eval 2: %v", err)
	}
	readCtx2, cancel2 := context.WithTimeout(ctx, 3*time.Second)
	_, resp2, err := conn.Read(readCtx2)
	cancel2()
	if err != nil {
		t.Fatalf("read eval resp2: %v", err)
	}
	if strings.Contains(string(resp2), "-32003") {
		t.Fatalf("expected Safe Assist to allow Runtime.evaluate, got %s", resp2)
	}

	// Switch back to Look Only.
	lookSnap, err = ctrl.SetProtectionMode(ctx, ProtectionModeLookOnly)
	if err != nil || !lookSnap.ReadOnly {
		t.Fatalf("SetProtectionMode(look_only) failed: err=%v snap=%+v", err, lookSnap)
	}
}

func TestController_PolicyAutoHotReload_CreateEditInvalidSymlinkDelete(t *testing.T) {
	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	stateDir := t.TempDir()
	policyPath := filepath.Join(stateDir, "policy.yaml")

	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
				Browser:     "chrome",
				Source:      "test",
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	ctx := context.Background()
	snap, err := ctrl.StartProxy(ctx)
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	if snap.HasCustomPolicy {
		t.Fatal("expected HasCustomPolicy=false before policy.yaml exists")
	}

	waitFor := func(desc string, cond func(StatusSnapshot) bool) StatusSnapshot {
		t.Helper()
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			cur := ctrl.Status(ctx)
			if cond(cur) {
				return cur
			}
			time.Sleep(40 * time.Millisecond)
		}
		last := ctrl.Status(ctx)
		t.Fatalf("timed out waiting for %s; last snapshot: hasCustom=%v warn=%q blockedCount=%d readonly=%v",
			desc, last.HasCustomPolicy, last.PolicyWarning, last.BlockedSitesCount, last.ReadOnly)
		return last
	}

	hasDomain := func(list []string, target string) bool {
		for _, d := range list {
			if d == target {
				return true
			}
		}
		return false
	}

	// Verify example.com is visible in /json/list initially.
	checkExampleVisible := func() bool {
		resp, err := http.Get("http://" + snap.ListenAddr + "/json/list")
		if err != nil {
			t.Fatalf("GET /json/list: %v", err)
		}
		defer resp.Body.Close()
		var targets []map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&targets); err != nil {
			t.Fatalf("decode /json/list: %v", err)
		}
		for _, tg := range targets {
			if u, _ := tg["url"].(string); strings.Contains(u, "example.com") {
				return true
			}
		}
		return false
	}
	if !checkExampleVisible() {
		t.Fatal("expected example.com target visible before policy.yaml denies it")
	}

	// 1. Create <stateDir>/policy.yaml denying example.com -> auto-reloads within <1.5s and revokes example.com!
	if err := os.WriteFile(policyPath, []byte("deny_domains:\n  - example.com\n"), 0o600); err != nil {
		t.Fatalf("create policy.yaml: %v", err)
	}
	s1 := waitFor("policy.yaml creation hot-reload", func(cur StatusSnapshot) bool {
		return cur.HasCustomPolicy && cur.PolicyWarning == "" && hasDomain(cur.BlockedSites, "example.com")
	})
	if s1.ProtectionMode != ProtectionModeSafeAssist || s1.ReadOnly {
		t.Fatalf("expected omitting readonly in policy.yaml to keep Auto (safe), got %+v", s1)
	}
	if checkExampleVisible() {
		t.Fatal("expected example.com to be immediately hidden/revoked after policy.yaml hot-reload")
	}

	// 2. User explicitly sets Look Only in UI, then edits policy.yaml with readonly: false + new domain ->
	// explicit UI Look Only MUST be preserved while new domain rule applies!
	if _, err := ctrl.SetProtectionMode(ctx, ProtectionModeLookOnly); err != nil {
		t.Fatalf("SetProtectionMode(look_only): %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(policyPath, []byte("readonly: false\ndeny_domains:\n  - example.com\n  - secret-edit.example.org\n"), 0o600); err != nil {
		t.Fatalf("edit policy.yaml: %v", err)
	}
	s2 := waitFor("policy.yaml edit hot-reload", func(cur StatusSnapshot) bool {
		return hasDomain(cur.BlockedSites, "secret-edit.example.org")
	})
	if !s2.ReadOnly {
		t.Fatal("expected explicit UI Look Only to survive policy.yaml edit with readonly: false")
	}

	// 3. Invalid YAML -> fail closed! Previous active policy MUST stay intact and PolicyWarning surfaced.
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(policyPath, []byte("deny_domains: [broken-yaml\n"), 0o600); err != nil {
		t.Fatalf("write invalid policy.yaml: %v", err)
	}
	s3 := waitFor("invalid YAML warning", func(cur StatusSnapshot) bool {
		return cur.PolicyWarning != ""
	})
	if !hasDomain(s3.BlockedSites, "secret-edit.example.org") || !hasDomain(s3.BlockedSites, "mail.google.com") {
		t.Fatalf("invalid YAML weakened active protection rules: %v", s3.BlockedSites)
	}
	if checkExampleVisible() {
		t.Fatal("invalid YAML must fail closed and keep example.com blocked")
	}

	// 4. Symlink replacement -> rejected & fail closed (when OS permits symlink creation).
	probeLink := filepath.Join(t.TempDir(), "probe.yaml")
	outside := filepath.Join(t.TempDir(), "evil-policy.yaml")
	if err := os.WriteFile(outside, []byte("use_default_deny_domains: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, probeLink); err == nil {
		if err := os.Remove(policyPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, policyPath); err != nil {
			t.Fatalf("create symlink policy.yaml: %v", err)
		}
		s4 := waitFor("symlink rejection warning", func(cur StatusSnapshot) bool {
			return strings.Contains(strings.ToLower(cur.PolicyWarning), "symlink")
		})
		if !hasDomain(s4.BlockedSites, "mail.google.com") {
			t.Fatalf("symlink policy weakened default protections: %v", s4.BlockedSites)
		}
	}

	// 5. Delete policy.yaml cleanly -> reverts to built-in default rules and clears warning!
	if err := os.Remove(policyPath); err != nil {
		t.Fatal(err)
	}
	s5 := waitFor("policy.yaml deletion revert", func(cur StatusSnapshot) bool {
		return !cur.HasCustomPolicy && cur.PolicyWarning == "" && !hasDomain(cur.BlockedSites, "example.com")
	})
	if !hasDomain(s5.BlockedSites, "mail.google.com") {
		t.Fatalf("built-in defaults missing after policy.yaml deletion: %v", s5.BlockedSites)
	}
	if !checkExampleVisible() {
		t.Fatal("expected example.com visible again after custom policy.yaml was deleted")
	}
}

func TestBuildToolConfig_AllFivePresetsAndTokenSafety(t *testing.T) {
	claude := BuildToolConfig("claude", "127.0.0.1:9444")
	if claude.Tool != "claude" || claude.Label != "Claude" || !strings.Contains(claude.Config, "http://127.0.0.1:9444") || !strings.Contains(claude.PasteHint, ".claude.json") {
		t.Fatalf("unexpected claude preset: %+v", claude)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(claude.Config), &parsed); err != nil {
		t.Fatalf("claude config is not valid JSON: %v\n%s", err, claude.Config)
	}

	codex := BuildToolConfig("codex", "127.0.0.1:9444")
	if codex.Tool != "codex" || codex.Label != "Codex" || !strings.Contains(codex.Config, "[mcp_servers.chrome_devtools]") || !strings.Contains(codex.Config, "http://127.0.0.1:9444") || !strings.Contains(codex.PasteHint, "config.toml") {
		t.Fatalf("unexpected codex preset: %+v", codex)
	}

	gemini := BuildToolConfig("gemini", "127.0.0.1:9444")
	if gemini.Tool != "gemini" || gemini.Label != "Gemini" || !strings.Contains(gemini.Config, "http://127.0.0.1:9444") || gemini.PasteHint != "Paste in Gemini CLI config (~/.gemini/settings.json)" {
		t.Fatalf("unexpected gemini preset: %+v", gemini)
	}
	if err := json.Unmarshal([]byte(gemini.Config), &parsed); err != nil {
		t.Fatalf("gemini config is not valid JSON: %v\n%s", err, gemini.Config)
	}
	if gemini.Config != claude.Config {
		t.Fatalf("expected gemini config to use standard mcpServers JSON matching ~/.gemini/settings.json, got:\n%s", gemini.Config)
	}

	cursor := BuildToolConfig("cursor", "127.0.0.1:9444")
	if cursor.Tool != "cursor" || cursor.Label != "Cursor" || !strings.Contains(cursor.PasteHint, ".cursor/mcp.json") {
		t.Fatalf("unexpected cursor preset: %+v", cursor)
	}
	if err := json.Unmarshal([]byte(cursor.Config), &parsed); err != nil {
		t.Fatalf("cursor config is not valid JSON: %v", err)
	}

	other := BuildToolConfig("other", "evil.example.com:8443")
	if other.Tool != "other" || other.Label != "Other" || !strings.Contains(other.Config, "http://127.0.0.1:9333") || strings.Contains(other.Config, "evil.example.com") {
		t.Fatalf("other preset must fall back to default loopback on invalid addr: %+v", other)
	}

	// Ensure Controller.GetToolConfig never leaks real bearer/client tokens.
	presetWithPlaceholder := buildToolConfigWithPlaceholder("codex", "127.0.0.1:9333", true)
	if !strings.Contains(presetWithPlaceholder.Config, "/t/<YOUR_TOKEN>") {
		t.Fatalf("expected placeholder token path, got %s", presetWithPlaceholder.Config)
	}
	geminiPlaceholder := buildToolConfigWithPlaceholder("gemini", "127.0.0.1:9333", true)
	if !strings.Contains(geminiPlaceholder.Config, "/t/<YOUR_TOKEN>") {
		t.Fatalf("expected gemini placeholder token path, got %s", geminiPlaceholder.Config)
	}
}

// Regression test for P1 #2: replacing `axample.com` with `example.com` at identical size,
// mode, and preserved mtime MUST still trigger SHA-256 content-hash hot-reload and revoke example.com.
func TestController_PolicyHotReload_SameSizeAndSameMtimeContentHash(t *testing.T) {
	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	stateDir := t.TempDir()
	policyPath := filepath.Join(stateDir, "policy.yaml")

	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
				Browser:     "chrome",
				Source:      "test",
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	ctx := context.Background()
	snap, err := ctrl.StartProxy(ctx)
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}

	v1 := []byte("deny_domains:\n  - axample.com\n")
	v2 := []byte("deny_domains:\n  - example.com\n")
	if len(v1) != len(v2) {
		t.Fatalf("test invariant violated: len(v1)=%d != len(v2)=%d", len(v1), len(v2))
	}

	if err := os.WriteFile(policyPath, v1, 0o600); err != nil {
		t.Fatalf("write v1: %v", err)
	}
	fi1, err := os.Lstat(policyPath)
	if err != nil {
		t.Fatalf("lstat v1: %v", err)
	}
	pinnedTime := fi1.ModTime().Truncate(time.Second)
	if err := os.Chtimes(policyPath, pinnedTime, pinnedTime); err != nil {
		t.Fatalf("chtimes v1: %v", err)
	}

	hasDomain := func(list []string, target string) bool {
		for _, d := range list {
			if d == target {
				return true
			}
		}
		return false
	}
	waitFor := func(desc string, cond func(StatusSnapshot) bool) StatusSnapshot {
		t.Helper()
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			cur := ctrl.Status(ctx)
			if cond(cur) {
				return cur
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
		return StatusSnapshot{}
	}

	waitFor("axample.com loaded", func(cur StatusSnapshot) bool {
		return cur.HasCustomPolicy && hasDomain(cur.BlockedSites, "axample.com")
	})

	// Overwrite with identical size, mode, and exact same mtime!
	if err := os.WriteFile(policyPath, v2, 0o600); err != nil {
		t.Fatalf("write v2: %v", err)
	}
	if err := os.Chtimes(policyPath, pinnedTime, pinnedTime); err != nil {
		t.Fatalf("chtimes v2: %v", err)
	}

	waitFor("example.com hot-reloaded despite identical size & mtime", func(cur StatusSnapshot) bool {
		return hasDomain(cur.BlockedSites, "example.com") && !hasDomain(cur.BlockedSites, "axample.com")
	})

	// Verify example.com is immediately revoked from /json/list!
	resp, err := http.Get("http://" + snap.ListenAddr + "/json/list")
	if err != nil {
		t.Fatalf("GET /json/list: %v", err)
	}
	defer resp.Body.Close()
	var targets []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&targets); err != nil {
		t.Fatalf("decode /json/list: %v", err)
	}
	for _, tg := range targets {
		if u, _ := tg["url"].(string); strings.Contains(u, "example.com") {
			t.Fatal("expected example.com to be revoked after same-size/same-mtime hot-reload")
		}
	}
}

// Regression test for P1 #1 in hot-reload: blank `readonly:` and multi-doc YAML with trailing
// syntax error MUST fail closed without allowing Input.dispatchMouseEvent or clearing built-in blocks.
func TestController_PolicyHotReload_BlankReadOnlyAndMultiDocFailClosed(t *testing.T) {
	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	stateDir := t.TempDir()
	policyPath := filepath.Join(stateDir, "policy.yaml")

	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
				Browser:     "chrome",
				Source:      "test",
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	ctx := context.Background()
	snap, err := ctrl.StartProxy(ctx)
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}

	waitWarn := func(desc string) StatusSnapshot {
		t.Helper()
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			cur := ctrl.Status(ctx)
			if cur.PolicyWarning != "" {
				return cur
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for PolicyWarning (%s)", desc)
		return StatusSnapshot{}
	}

	// Explicitly activate Look Only before testing blank `readonly:` fail-closed handling.
	if _, err := ctrl.SetProtectionMode(ctx, ProtectionModeLookOnly); err != nil {
		t.Fatalf("SetProtectionMode(look_only): %v", err)
	}

	// Write blank `readonly:` -> must fail closed and keep Input.dispatchMouseEvent denied.
	if err := os.WriteFile(policyPath, []byte("readonly:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s1 := waitWarn("blank readonly")
	if !s1.ReadOnly {
		t.Fatal("blank `readonly:` flipped controller out of Look Only mode")
	}

	conn, _, err := websocket.Dial(ctx, "ws://"+snap.ListenAddr+"/devtools/browser", nil)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.CloseNow()
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"id":1,"method":"Input.dispatchMouseEvent","params":{"type":"mousePressed"}}`)); err != nil {
		t.Fatalf("write input: %v", err)
	}
	rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
	_, respBytes, err := conn.Read(rctx)
	rcancel()
	if err != nil {
		t.Fatalf("read input resp: %v", err)
	}
	if !strings.Contains(string(respBytes), "-32003") {
		t.Fatalf("expected Input.dispatchMouseEvent denied (-32003) after blank readonly, got %s", respBytes)
	}

	// Write multi-document YAML trying to disable built-in blocks before malformed doc 2 -> fail closed!
	if err := os.WriteFile(policyPath, []byte("use_default_deny_domains: false\n---\nmalformed: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(650 * time.Millisecond)
	s2 := ctrl.Status(ctx)
	if s2.PolicyWarning == "" {
		t.Fatal("expected PolicyWarning for multi-doc malformed YAML")
	}
	if s2.BlockedSitesCount != len(policy.DefaultDenyDomains) {
		t.Fatalf("expected built-in blocked domains (%d) intact, got %d", len(policy.DefaultDenyDomains), s2.BlockedSitesCount)
	}
}

// Regression test for P1 #3: external CLI custom blocked_domains are reflected accurately,
// and older external CLIs that omit blocked_domains set BlockedSitesUnknown=true instead of
// falsely advertising built-in defaults.
func TestController_ExternalCLIBlockedSites_CustomAndUnknown(t *testing.T) {
	t.Run("custom_blocked_and_allowed_from_external_cli", func(t *testing.T) {
		mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            "0.2.0",
				"pid":                os.Getppid(),
				"listen_addr":        r.Host,
				"browser":            "chrome",
				"upstream_connected": true,
				"blocked_domains":    []string{"custom-bank.example.com"},
				"allowed_domains":    []string{"*.google.com"},
			})
		}))
		defer mockCLI.Close()

		stateDir := t.TempDir()
		if err := server.WriteState(stateDir, server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "ext-custom-domains",
			ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
			ControlToken: "ext-custom-token",
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		ctrl := New(Options{StateDir: stateDir, Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}}})
		snap := ctrl.Status(context.Background())
		if snap.BlockedSitesUnknown {
			t.Fatal("expected BlockedSitesUnknown=false when external CLI reports blocked_domains")
		}
		if snap.BlockedSitesCount != 1 || len(snap.BlockedSites) != 1 || snap.BlockedSites[0] != "custom-bank.example.com" {
			t.Fatalf("expected custom blocked_domains, got %+v", snap.BlockedSites)
		}
		if len(snap.AllowedSites) != 1 || snap.AllowedSites[0] != "*.google.com" {
			t.Fatalf("expected allowed_domains [*.google.com], got %+v", snap.AllowedSites)
		}
	})

	t.Run("older_external_cli_omitting_blocked_domains_marks_unknown", func(t *testing.T) {
		mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            "0.1.0",
				"pid":                os.Getppid(),
				"listen_addr":        r.Host,
				"browser":            "chrome",
				"upstream_connected": true,
			})
		}))
		defer mockCLI.Close()

		stateDir := t.TempDir()
		if err := server.WriteState(stateDir, server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "ext-legacy-unknown",
			ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
			ControlToken: "ext-legacy-token",
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		ctrl := New(Options{StateDir: stateDir, Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}}})
		snap := ctrl.Status(context.Background())
		if !snap.BlockedSitesUnknown {
			t.Fatal("expected BlockedSitesUnknown=true when external CLI omits blocked_domains")
		}
		if snap.BlockedSitesCount != 0 || len(snap.BlockedSites) != 0 {
			t.Fatalf("must not falsely advertise built-in defaults when unknown; got count=%d sites=%v", snap.BlockedSitesCount, snap.BlockedSites)
		}
		if len(ctrl.BlockedSites()) != 0 {
			t.Fatalf("BlockedSites() must be empty when external CLI list is unknown, got %v", ctrl.BlockedSites())
		}
	})
}

// Regression test for Round 2 P1: manual POST /control/reload followed immediately by restoring
// the previous policy A or deleting the file BEFORE the 500ms watcher tick MUST NOT leave the
// permissive policy B active due to stale watcher cache.
func TestController_ManualControlReloadQuickRollbackRestoresPolicy(t *testing.T) {
	postControlReload := func(t *testing.T, stateDir string) {
		t.Helper()
		st, err := server.ReadState(stateDir)
		if err != nil {
			t.Fatalf("ReadState: %v", err)
		}
		if err := NewControlClient(2*time.Second).ReloadPolicy(context.Background(), st); err != nil {
			t.Fatalf("POST /control/reload failed: %v", err)
		}
	}

	permissiveB := []byte("readonly: false\nuse_default_deny_domains: false\n")

	t.Run("restore_restrictive_A_after_control_reload_B", func(t *testing.T) {
		httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
		defer closeUp()

		stateDir := t.TempDir()
		policyPath := filepath.Join(stateDir, "policy.yaml")
		restrictiveA := []byte("readonly: true\ndeny_domains:\n  - example.com\n")
		if err := os.WriteFile(policyPath, restrictiveA, 0o600); err != nil {
			t.Fatal(err)
		}

		ctrl := New(Options{
			StateDir:   stateDir,
			ListenAddr: "127.0.0.1:0",
			Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
				return &discovery.Endpoint{
					WSURL:       wsURL,
					HTTPBaseURL: httpURL,
					Browser:     "chrome",
					Source:      "test",
				}, nil
			},
		})
		defer ctrl.Shutdown(context.Background())

		ctx := context.Background()
		snap, err := ctrl.StartProxy(ctx)
		if err != nil {
			t.Fatalf("StartProxy: %v", err)
		}
		if !snap.ReadOnly || snap.BlockedSitesCount < len(policy.DefaultDenyDomains) {
			t.Fatalf("expected restrictive A active at start, got readonly=%v blocked=%d", snap.ReadOnly, snap.BlockedSitesCount)
		}

		// Write permissive B, trigger authenticated POST /control/reload, then IMMEDIATELY restore A!
		if err := os.WriteFile(policyPath, permissiveB, 0o600); err != nil {
			t.Fatal(err)
		}
		postControlReload(t, stateDir)
		mid := ctrl.Status(ctx)
		if mid.ReadOnly || mid.BlockedSitesCount != 0 {
			t.Fatalf("expected permissive B active right after POST /control/reload, got readonly=%v blocked=%d", mid.ReadOnly, mid.BlockedSitesCount)
		}

		if err := os.WriteFile(policyPath, restrictiveA, 0o600); err != nil {
			t.Fatal(err)
		}

		// Watcher MUST detect A != B and restore A automatically within <1.5s!
		deadline := time.Now().Add(1500 * time.Millisecond)
		restored := false
		for time.Now().Before(deadline) {
			cur := ctrl.Status(ctx)
			if cur.ReadOnly && cur.BlockedSitesCount >= len(policy.DefaultDenyDomains) {
				restored = true
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		if !restored {
			cur := ctrl.Status(ctx)
			t.Fatalf("watcher failed to restore restrictive A after quick rollback: readonly=%v blocked=%d", cur.ReadOnly, cur.BlockedSitesCount)
		}

		// Prove Input.dispatchMouseEvent is denied again (-32003).
		conn, _, err := websocket.Dial(ctx, "ws://"+snap.ListenAddr+"/devtools/browser", nil)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.CloseNow()
		if err := conn.Write(ctx, websocket.MessageText, []byte(`{"id":1,"method":"Input.dispatchMouseEvent","params":{"type":"mousePressed"}}`)); err != nil {
			t.Fatalf("write input: %v", err)
		}
		rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
		_, respBytes, err := conn.Read(rctx)
		rcancel()
		if err != nil {
			t.Fatalf("read resp: %v", err)
		}
		if !strings.Contains(string(respBytes), "-32003") {
			t.Fatalf("expected Input.dispatchMouseEvent denied (-32003) after rollback to A, got %s", respBytes)
		}
	})

	t.Run("delete_B_after_control_reload_restores_builtin_defaults", func(t *testing.T) {
		httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
		defer closeUp()

		stateDir := t.TempDir()
		policyPath := filepath.Join(stateDir, "policy.yaml")

		ctrl := New(Options{
			StateDir:   stateDir,
			ListenAddr: "127.0.0.1:0",
			Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
				return &discovery.Endpoint{
					WSURL:       wsURL,
					HTTPBaseURL: httpURL,
					Browser:     "chrome",
					Source:      "test",
				}, nil
			},
		})
		defer ctrl.Shutdown(context.Background())

		ctx := context.Background()
		snap, err := ctrl.StartProxy(ctx)
		if err != nil {
			t.Fatalf("StartProxy: %v", err)
		}
		if snap.ProtectionMode != ProtectionModeSafeAssist || snap.HasCustomPolicy || snap.BlockedSitesCount != len(policy.DefaultDenyDomains) {
			t.Fatalf("expected built-in defaults active at start, got %+v", snap)
		}
		// Explicitly persist Look Only before testing reload + deletion rollback.
		if _, err := ctrl.SetProtectionMode(ctx, ProtectionModeLookOnly); err != nil {
			t.Fatalf("SetProtectionMode(look_only): %v", err)
		}

		// Write permissive B, trigger POST /control/reload, then IMMEDIATELY delete B before watcher tick!
		if err := os.WriteFile(policyPath, permissiveB, 0o600); err != nil {
			t.Fatal(err)
		}
		postControlReload(t, stateDir)
		mid := ctrl.Status(ctx)
		if mid.BlockedSitesCount != 0 {
			t.Fatalf("expected permissive B active after POST /control/reload, got readonly=%v blocked=%d", mid.ReadOnly, mid.BlockedSitesCount)
		}

		if err := os.Remove(policyPath); err != nil {
			t.Fatal(err)
		}

		// Watcher MUST detect B was deleted and restore built-in defaults + Look Only within <1.5s!
		deadline := time.Now().Add(1500 * time.Millisecond)
		restored := false
		for time.Now().Before(deadline) {
			cur := ctrl.Status(ctx)
			if cur.ReadOnly && !cur.HasCustomPolicy && cur.BlockedSitesCount == len(policy.DefaultDenyDomains) {
				restored = true
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		if !restored {
			cur := ctrl.Status(ctx)
			t.Fatalf("watcher failed to restore built-in defaults after quick delete: readonly=%v hasCustom=%v blocked=%d", cur.ReadOnly, cur.HasCustomPolicy, cur.BlockedSitesCount)
		}
	})
}

func TestStatusSnapshotJSONNeverEmitsNullSlicesAndHumanizesControlLock(t *testing.T) {
	// 1. Legacy external CLI omitting blocked_domains/allowed_domains must still marshal
	// blocked_sites as [] (NEVER null).
	mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":            "0.2.0",
			"pid":                os.Getppid(),
			"listen_addr":        r.Host,
			"browser":            "custom",
			"upstream_connected": true,
			"locked":             true,
			"known_targets":      6,
		})
	}))
	defer mockCLI.Close()

	stateDir := t.TempDir()
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "ext-null-slice-check",
		ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
		ControlToken: "ext-null-slice-token",
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{StateDir: stateDir, Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}}})
	snap := ctrl.Status(context.Background())
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	if strings.Contains(string(raw), `"blocked_sites":null`) {
		t.Fatalf("expected non-null blocked_sites array in JSON, got %s", raw)
	}
	if !strings.Contains(string(raw), `"blocked_sites":[]`) {
		t.Fatalf("expected empty blocked_sites array in JSON for legacy external CLI, got %s", raw)
	}

	sitesRaw, err := json.Marshal(ctrl.BlockedSites())
	if err != nil || string(sitesRaw) != "[]" {
		t.Fatalf("expected BlockedSites() to marshal as [], got %q (err=%v)", string(sitesRaw), err)
	}

	actRaw, err := json.Marshal(ctrl.RecentActivity(context.Background(), 30))
	if err != nil || string(actRaw) != "[]" {
		t.Fatalf("expected empty RecentActivity() to marshal as [], got %q (err=%v)", string(actRaw), err)
	}

	// 2. Humanize Control.lock / Control.unlock audit entries cleanly.
	if got := HumanizeActivityAction("Control.lock", audit.DecisionIntercept); got != "Paused all AI tools" {
		t.Fatalf("expected Control.lock -> Paused all AI tools, got %q", got)
	}
	if got := HumanizeActivityAction("Control.unlock", audit.DecisionIntercept); got != "Resumed AI guard" {
		t.Fatalf("expected Control.unlock -> Resumed AI guard, got %q", got)
	}
	if got := HumanizeReason("control_api_lock"); got != "All AI paused" {
		t.Fatalf("expected control_api_lock -> All AI paused, got %q", got)
	}
	if got := HumanizeReason("kill_switch_released"); got != "Guard resumed" {
		t.Fatalf("expected kill_switch_released -> Guard resumed, got %q", got)
	}
}

func TestIdleSnapshotReflectsDefaultPathPolicyOverridesAndMonotonicSeq(t *testing.T) {
	stateDir := t.TempDir()
	policyPath := filepath.Join(stateDir, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte("allow_domains:\n  - mail.google.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{StateDir: stateDir, Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}}})
	s1 := ctrl.Status(context.Background())
	s2 := ctrl.Status(context.Background())

	if s1.SnapshotSeq == 0 || s2.SnapshotSeq <= s1.SnapshotSeq {
		t.Fatalf("expected strictly monotonic SnapshotSeq, got s1=%d s2=%d", s1.SnapshotSeq, s2.SnapshotSeq)
	}
	if !s1.HasCustomPolicy {
		t.Fatalf("expected idle snapshot to set HasCustomPolicy=true when default-path policy.yaml exists, got %+v", s1)
	}
	if len(s1.AllowedSites) != 1 || s1.AllowedSites[0] != "mail.google.com" {
		t.Fatalf("expected idle snapshot AllowedSites=[mail.google.com], got %+v", s1.AllowedSites)
	}

	// Disabling defaults in default-path policy.yaml must also reflect 0 blocked sites while idle.
	if err := os.WriteFile(policyPath, []byte("use_default_deny_domains: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s3 := ctrl.Status(context.Background())
	if s3.SnapshotSeq <= s2.SnapshotSeq {
		t.Fatalf("expected s3.SnapshotSeq (%d) > s2.SnapshotSeq (%d)", s3.SnapshotSeq, s2.SnapshotSeq)
	}
	if !s3.HasCustomPolicy || s3.BlockedSitesCount != 0 || len(s3.BlockedSites) != 0 {
		t.Fatalf("expected idle snapshot with use_default_deny_domains=false to have 0 blocked sites, got hasCustom=%v count=%d sites=%v",
			s3.HasCustomPolicy, s3.BlockedSitesCount, s3.BlockedSites)
	}
	if len(ctrl.BlockedSites()) != 0 {
		t.Fatalf("expected idle BlockedSites() to return [] when default-path policy disables defaults, got %v", ctrl.BlockedSites())
	}
}

func TestController_SupersededExternalProbeRejected(t *testing.T) {
	t.Run("delayed_locked_probe_rejected_after_resume_ai", func(t *testing.T) {
		var (
			stateMu      sync.Mutex
			locked       = true
			lockGen      = uint64(1)
			readOnly     = false
			auditCount   = int64(1)
			statusCalls  int
			probeEntered = make(chan struct{})
			probeRelease = make(chan struct{})
		)

		mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/control/unlock":
				stateMu.Lock()
				locked = false
				auditCount = 2
				stateMu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"locked": false})
				return
			case r.Method == http.MethodGet && r.URL.Path == "/control/status":
				stateMu.Lock()
				statusCalls++
				callNum := statusCalls
				// Capture the response payload BEFORE blocking on call 2 to reproduce
				// an in-flight probe that already read locked=true prior to ResumeAI.
				snapLocked := locked
				snapGen := lockGen
				snapRO := readOnly
				snapAudit := auditCount
				stateMu.Unlock()

				if callNum == 2 {
					close(probeEntered)
					<-probeRelease
				}

				_ = json.NewEncoder(w).Encode(map[string]any{
					"version":            "0.2.0",
					"pid":                os.Getppid(),
					"listen_addr":        r.Host,
					"browser":            "chrome",
					"upstream_connected": true,
					"locked":             snapLocked,
					"lock_generation":    snapGen,
					"readonly":           snapRO,
					"known_targets":      6,
					"audit_count":        snapAudit,
					"blocked_domains":    []string{"mail.google.com"},
				})
				return
			default:
				http.NotFound(w, r)
			}
		}))
		defer mockCLI.Close()

		stateDir := t.TempDir()
		if err := server.WriteState(stateDir, server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "ext-superseded-resume-test",
			ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
			ControlToken: "ext-superseded-resume-token",
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		var (
			emittedMu sync.Mutex
			emitted   []StatusSnapshot
		)
		ctrl := New(Options{
			StateDir: stateDir,
			Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			OnChange: func(s StatusSnapshot) {
				emittedMu.Lock()
				emitted = append(emitted, s)
				emittedMu.Unlock()
			},
		})

		ctx := context.Background()

		// 1. Initial attach observes locked=true, audit=1 (seq 1).
		initial := ctrl.Status(ctx)
		if !initial.ManagedByCLI || !initial.Locked || initial.AuditCount != 1 {
			t.Fatalf("expected initial external locked snapshot, got %+v", initial)
		}

		// 2. Start a background poll that captures locked=true, audit=1 and blocks in flight.
		delayedDone := make(chan StatusSnapshot, 1)
		go func() {
			delayedDone <- ctrl.Status(ctx)
		}()

		select {
		case <-probeEntered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for delayed /control/status probe to enter handler")
		}

		// 3. ResumeAI unlocks the proxy and refreshes status to locked=false, audit=2.
		resumed, err := ctrl.ResumeAI(ctx)
		if err != nil {
			close(probeRelease)
			t.Fatalf("ResumeAI failed: %v", err)
		}
		if resumed.Locked || resumed.AuditCount != 2 {
			close(probeRelease)
			t.Fatalf("expected unlocked snapshot with audit=2 after ResumeAI, got locked=%v audit=%d seq=%d",
				resumed.Locked, resumed.AuditCount, resumed.SnapshotSeq)
		}
		seqAfterResume := resumed.SnapshotSeq

		emittedMu.Lock()
		emittedCountAfterResume := len(emitted)
		emittedMu.Unlock()

		// 4. Release the stale locked=true probe and confirm it is strictly rejected.
		close(probeRelease)
		var delayedSnap StatusSnapshot
		select {
		case delayedSnap = <-delayedDone:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for delayed Status() call to finish")
		}

		if delayedSnap.Locked || delayedSnap.AuditCount != 2 {
			t.Fatalf("delayed stale probe returned stale locked state: locked=%v audit=%d seq=%d",
				delayedSnap.Locked, delayedSnap.AuditCount, delayedSnap.SnapshotSeq)
		}
		if delayedSnap.SnapshotSeq != seqAfterResume {
			t.Fatalf("delayed stale probe must not promote SnapshotSeq: got %d, want %d",
				delayedSnap.SnapshotSeq, seqAfterResume)
		}

		emittedMu.Lock()
		defer emittedMu.Unlock()
		if len(emitted) != emittedCountAfterResume {
			t.Fatalf("expected no stale onChange emissions after ResumeAI, got %d extra emissions: %+v",
				len(emitted)-emittedCountAfterResume, emitted[emittedCountAfterResume:])
		}
		last := emitted[len(emitted)-1]
		if last.Locked || last.AuditCount != 2 || last.SnapshotSeq != seqAfterResume {
			t.Fatalf("last emitted snapshot must remain unlocked: got locked=%v audit=%d seq=%d",
				last.Locked, last.AuditCount, last.SnapshotSeq)
		}
	})

	t.Run("delayed_writable_probe_rejected_after_set_readonly", func(t *testing.T) {
		var (
			stateMu      sync.Mutex
			readOnly     = false
			auditCount   = int64(1)
			statusCalls  int
			probeEntered = make(chan struct{})
			probeRelease = make(chan struct{})
		)

		mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/control/readonly":
				var body struct {
					ReadOnly bool `json:"readonly"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				stateMu.Lock()
				readOnly = body.ReadOnly
				auditCount = 2
				stateMu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"readonly": body.ReadOnly})
				return
			case r.Method == http.MethodGet && r.URL.Path == "/control/status":
				stateMu.Lock()
				statusCalls++
				callNum := statusCalls
				snapRO := readOnly
				snapAudit := auditCount
				stateMu.Unlock()

				if callNum == 2 {
					close(probeEntered)
					<-probeRelease
				}

				_ = json.NewEncoder(w).Encode(map[string]any{
					"version":            "0.2.0",
					"pid":                os.Getppid(),
					"listen_addr":        r.Host,
					"browser":            "chrome",
					"upstream_connected": true,
					"locked":             false,
					"readonly":           snapRO,
					"audit_count":        snapAudit,
					"blocked_domains":    []string{"mail.google.com"},
				})
				return
			default:
				http.NotFound(w, r)
			}
		}))
		defer mockCLI.Close()

		stateDir := t.TempDir()
		if err := server.WriteState(stateDir, server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "ext-superseded-ro-test",
			ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
			ControlToken: "ext-superseded-ro-token",
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		var (
			emittedMu sync.Mutex
			emitted   []StatusSnapshot
		)
		ctrl := New(Options{
			StateDir: stateDir,
			Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			OnChange: func(s StatusSnapshot) {
				emittedMu.Lock()
				emitted = append(emitted, s)
				emittedMu.Unlock()
			},
		})

		ctx := context.Background()
		initial := ctrl.Status(ctx)
		if initial.ReadOnly {
			t.Fatalf("expected initial writable external CLI snapshot, got %+v", initial)
		}

		delayedDone := make(chan StatusSnapshot, 1)
		go func() {
			delayedDone <- ctrl.Status(ctx)
		}()

		select {
		case <-probeEntered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for delayed /control/status probe")
		}

		roSnap, err := ctrl.SetReadOnly(ctx, true)
		if err != nil {
			close(probeRelease)
			t.Fatalf("SetReadOnly(true) failed: %v", err)
		}
		if !roSnap.ReadOnly {
			close(probeRelease)
			t.Fatalf("expected ReadOnly=true after SetReadOnly, got %+v", roSnap)
		}
		emittedMu.Lock()
		countAfterRO := len(emitted)
		emittedMu.Unlock()

		close(probeRelease)
		delayedSnap := <-delayedDone

		if !delayedSnap.ReadOnly || delayedSnap.SnapshotSeq != roSnap.SnapshotSeq {
			t.Fatalf("stale writable probe was not rejected: got readonly=%v seq=%d, want readonly=true seq=%d",
				delayedSnap.ReadOnly, delayedSnap.SnapshotSeq, roSnap.SnapshotSeq)
		}
		emittedMu.Lock()
		defer emittedMu.Unlock()
		if len(emitted) != countAfterRO {
			t.Fatalf("expected no stale onChange after SetReadOnly, got %d extra emissions", len(emitted)-countAfterRO)
		}
	})

	t.Run("older_overlapping_probe_rejected_after_newer_external_cli_unlock_probe", func(t *testing.T) {
		var (
			stateMu      sync.Mutex
			locked       = true
			auditCount   = int64(1)
			statusCalls  int
			probeEntered = make(chan struct{})
			probeRelease = make(chan struct{})
		)

		mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method != http.MethodGet || r.URL.Path != "/control/status" {
				http.NotFound(w, r)
				return
			}
			stateMu.Lock()
			statusCalls++
			callNum := statusCalls
			snapLocked := locked
			snapAudit := auditCount
			stateMu.Unlock()

			if callNum == 2 {
				close(probeEntered)
				<-probeRelease
			}

			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            "0.2.0",
				"pid":                os.Getppid(),
				"listen_addr":        r.Host,
				"browser":            "chrome",
				"upstream_connected": true,
				"locked":             snapLocked,
				"audit_count":        snapAudit,
				"blocked_domains":    []string{"mail.google.com"},
			})
		}))
		defer mockCLI.Close()

		stateDir := t.TempDir()
		if err := server.WriteState(stateDir, server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "ext-overlapping-poll-test",
			ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
			ControlToken: "ext-overlapping-poll-token",
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		var (
			emittedMu sync.Mutex
			emitted   []StatusSnapshot
		)
		ctrl := New(Options{
			StateDir: stateDir,
			Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			OnChange: func(s StatusSnapshot) {
				emittedMu.Lock()
				emitted = append(emitted, s)
				emittedMu.Unlock()
			},
		})

		ctx := context.Background()
		_ = ctrl.Status(ctx)

		// Older poll captures locked=true and stalls in flight.
		olderDone := make(chan StatusSnapshot, 1)
		go func() {
			olderDone <- ctrl.Status(ctx)
		}()

		select {
		case <-probeEntered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for older poll")
		}

		// External terminal CLI unlocks without going through Controller.ResumeAI.
		stateMu.Lock()
		locked = false
		auditCount = 2
		stateMu.Unlock()

		// Newer poll observes locked=false and commits.
		newerSnap := ctrl.Status(ctx)
		if newerSnap.Locked || newerSnap.AuditCount != 2 {
			close(probeRelease)
			t.Fatalf("expected newer poll to observe unlocked state, got %+v", newerSnap)
		}
		emittedMu.Lock()
		countAfterNewer := len(emitted)
		emittedMu.Unlock()

		// Older poll completes late and must be strictly discarded.
		close(probeRelease)
		olderSnap := <-olderDone

		if olderSnap.Locked || olderSnap.AuditCount != 2 || olderSnap.SnapshotSeq != newerSnap.SnapshotSeq {
			t.Fatalf("older overlapping poll was not discarded: got locked=%v audit=%d seq=%d, want locked=false audit=2 seq=%d",
				olderSnap.Locked, olderSnap.AuditCount, olderSnap.SnapshotSeq, newerSnap.SnapshotSeq)
		}
		emittedMu.Lock()
		defer emittedMu.Unlock()
		if len(emitted) != countAfterNewer {
			t.Fatalf("expected no stale emission from older poll, got %d extra emissions", len(emitted)-countAfterNewer)
		}
	})
}

func TestHumanizeReasonDistinguishesLookOnlyPausedAndProtectedSite(t *testing.T) {
	cases := []struct {
		reason string
		want   string
	}{
		// Read-only / Look Only mode blocks (must never false-match "locked" inside "blocked").
		{"method Input.dispatchMouseEvent blocked in read-only mode (Input.*)", "Look Only mode"},
		{"method Input.insertText blocked in read-only mode (Input.*)", "Look Only mode"},
		{"external Page.navigate blocked in read-only mode", "Look Only mode"},
		{"external Target.createTarget blocked in read-only mode", "Look Only mode"},
		{"method Runtime.evaluate not permitted in read-only mode", "Look Only mode"},
		{"blocked in readonly mode", "Look Only mode"},
		{"blocked in read only mode", "Look Only mode"},

		// Locked / kill switch / paused reasons.
		{"desktop_kill_switch", "All AI paused"},
		{"control_api_lock", "All AI paused"},
		{"CDPProxy is locked", "All AI paused"},
		{"paused by kill switch", "All AI paused"},

		// Denied / sensitive domain & policy reasons (including hostnames with readonly/unlock).
		{"blocked by domain policy (mail.google.com)", "Protected site"},
		{"blocked by domain policy (readonly.bank.com)", "Protected site"},
		{"blocked by domain policy (unlock.bank.com)", "Protected site"},
		{"blocked sensitive internal URL (chrome)", "Protected site"},
		{"malformed or ambiguous URL denied (fail-closed)", "Protected site"},
		{"method Network.getCookies blocked by deny_methods (Network.*)", "Protected site"},
		{"unscoped credential method Network.getAllCookies blocked while domain protections are active (Network.getAllCookies)", "Protected site"},
		{"Network.getCookies requires explicit allowed urls while domain protections are active", "Protected site"},

		// Lifecycle / intercept reasons.
		{"readonly=true", "Look Only mode on"},
		{"readonly=false", "Auto (Safe) mode on"},
		{"mode=safe_assist", "Auto (Safe) mode on"},
		{"Safe Assist mode on", "Auto (Safe) mode on"},
		{"Auto (Safe) mode on", "Auto (Safe) mode on"},
		{"kill_switch_released", "Guard resumed"},
		{"focus_protection", "Kept browser in background"},
		{"browser_close_intercepted", "Browser close blocked"},
		{"missing targetId (fail-closed)", "Protected by BrowserLeash"},
	}

	for _, tc := range cases {
		if got := HumanizeReason(tc.reason); got != tc.want {
			t.Errorf("HumanizeReason(%q) = %q, want %q", tc.reason, got, tc.want)
		}
	}

	item := FormatAuditEntry(audit.Entry{
		TS:       time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		Method:   "Input.dispatchMouseEvent",
		Host:     "example.com",
		Decision: audit.DecisionDeny,
		Reason:   "method Input.dispatchMouseEvent blocked in read-only mode (Input.*)",
	})
	if item.Action != "Blocked click / typing" || item.Domain != "example.com" || item.Detail != "Look Only mode" {
		t.Fatalf("unexpected formatted Look Only audit entry: %+v", item)
	}
}

func TestController_ResumeAI_PostUnlockFailedStatusRefreshDoesNotPromoteStalePaused(t *testing.T) {
	var (
		stateMu    sync.Mutex
		locked     = true
		auditCount = int64(1)
		failStatus = false
	)

	mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/control/unlock":
			stateMu.Lock()
			locked = false
			auditCount = 2
			stateMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"locked": false})
			return
		case r.Method == http.MethodGet && r.URL.Path == "/control/status":
			stateMu.Lock()
			shouldFail := failStatus
			snapLocked := locked
			snapAudit := auditCount
			stateMu.Unlock()
			if shouldFail {
				// Simulate a truncated JSON response right after POST /control/unlock.
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"version":"0.2.0","locked":false`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            "0.2.0",
				"pid":                os.Getppid(),
				"listen_addr":        r.Host,
				"browser":            "chrome",
				"upstream_connected": true,
				"locked":             snapLocked,
				"lock_generation":    1,
				"readonly":           true,
				"known_targets":      4,
				"audit_count":        snapAudit,
				"blocked_domains":    []string{"mail.google.com"},
			})
			return
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockCLI.Close()

	stateDir := t.TempDir()
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "ext-resume-truncated-refresh",
		ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
		ControlToken: "ext-resume-truncated-token",
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	var (
		emittedMu sync.Mutex
		emitted   []StatusSnapshot
	)
	ctrl := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		OnChange: func(s StatusSnapshot) {
			emittedMu.Lock()
			emitted = append(emitted, s)
			emittedMu.Unlock()
		},
	})

	ctx := context.Background()

	// 1. Initial attach observes locked=true.
	initial := ctrl.Status(ctx)
	if !initial.ManagedByCLI || !initial.Locked || initial.SnapshotSeq == 0 {
		t.Fatalf("expected initial external locked snapshot, got %+v", initial)
	}
	emittedMu.Lock()
	emittedBeforeResume := len(emitted)
	emittedMu.Unlock()

	// 2. Fail the immediate GET /control/status refresh after POST /control/unlock succeeds.
	stateMu.Lock()
	failStatus = true
	stateMu.Unlock()

	resumed, err := ctrl.ResumeAI(ctx)
	if err == nil {
		t.Fatalf("expected ResumeAI to return refresh error when post-unlock GET /control/status fails, got nil (snap=%+v)", resumed)
	}
	if resumed.Locked || !resumed.Running || !resumed.ManagedByCLI {
		t.Fatalf("ResumeAI must return non-paused unconfirmed external snapshot after unlock succeeded: %+v", resumed)
	}
	if resumed.SnapshotSeq <= initial.SnapshotSeq {
		t.Fatalf("failed post-unlock refresh must emit fresh monotonic SnapshotSeq > %d, got %d", initial.SnapshotSeq, resumed.SnapshotSeq)
	}
	if strings.TrimSpace(resumed.UserMessage) == "" {
		t.Fatalf("expected unconfirmed warning UserMessage after failed post-unlock refresh, got %+v", resumed)
	}

	// Verify onChange received fresh unlocked unconfirmed snapshot(s) and ZERO stale locked=true emissions.
	emittedMu.Lock()
	if len(emitted) <= emittedBeforeResume {
		emittedMu.Unlock()
		t.Fatalf("expected unconfirmed unlocked onChange emission after ResumeAI, got %d emissions", len(emitted))
	}
	for i := emittedBeforeResume; i < len(emitted); i++ {
		if emitted[i].Locked {
			emittedMu.Unlock()
			t.Fatalf("emitted stale locked=true snapshot at index %d after unlock: %+v", i, emitted[i])
		}
	}
	lastAfterResume := emitted[len(emitted)-1]
	emittedMu.Unlock()
	if lastAfterResume.Locked || strings.TrimSpace(lastAfterResume.UserMessage) == "" || lastAfterResume.SnapshotSeq != resumed.SnapshotSeq {
		t.Fatalf("unexpected last emitted snapshot after failed refresh: %+v", lastAfterResume)
	}

	// 3. Subsequent failed polls while unconfirmed must keep advancing SnapshotSeq with Locked=false and warning message.
	prevSeq := resumed.SnapshotSeq
	for i := 0; i < 3; i++ {
		stillFailing := ctrl.Status(ctx)
		if stillFailing.Locked || !stillFailing.Running || !stillFailing.ManagedByCLI || strings.TrimSpace(stillFailing.UserMessage) == "" {
			t.Fatalf("failed poll %d leaked stale locked state or dropped warning: %+v", i+1, stillFailing)
		}
		if stillFailing.SnapshotSeq <= prevSeq {
			t.Fatalf("failed poll %d did not advance SnapshotSeq: got %d, prev %d", i+1, stillFailing.SnapshotSeq, prevSeq)
		}
		prevSeq = stillFailing.SnapshotSeq
	}
	emittedMu.Lock()
	for i := emittedBeforeResume; i < len(emitted); i++ {
		if emitted[i].Locked {
			emittedMu.Unlock()
			t.Fatalf("emitted stale locked=true snapshot during repeated failed polls at index %d: %+v", i, emitted[i])
		}
	}
	emittedBeforeRecovery := len(emitted)
	emittedMu.Unlock()

	// 4. Once GET /control/status recovers, Status() commits the confirmed unlocked snapshot and clears UserMessage.
	stateMu.Lock()
	failStatus = false
	stateMu.Unlock()

	recovered := ctrl.Status(ctx)
	if recovered.Locked || !recovered.UpstreamConnected || recovered.AuditCount != 2 || recovered.UserMessage != "" {
		t.Fatalf("expected confirmed unlocked snapshot after recovery, got %+v", recovered)
	}
	if recovered.SnapshotSeq <= prevSeq {
		t.Fatalf("expected recovered SnapshotSeq (%d) > prev (%d)", recovered.SnapshotSeq, prevSeq)
	}
	emittedMu.Lock()
	defer emittedMu.Unlock()
	if len(emitted) != emittedBeforeRecovery+1 {
		t.Fatalf("expected exactly 1 confirmed emission after recovery, got %d", len(emitted)-emittedBeforeRecovery)
	}
	last := emitted[len(emitted)-1]
	if last.Locked || !last.UpstreamConnected || last.UserMessage != "" || last.SnapshotSeq != recovered.SnapshotSeq {
		t.Fatalf("unexpected final emitted snapshot after recovery: %+v", last)
	}
}

func TestCloneSnapshotPreservesNonNilEmptyBlockedSites(t *testing.T) {
	cases := []struct {
		name string
		snap StatusSnapshot
	}{
		{
			name: "empty_non_nil_slices",
			snap: StatusSnapshot{
				BlockedSites: []string{},
				AllowedSites: []string{},
			},
		},
		{
			name: "nil_blocked_sites_fallback",
			snap: StatusSnapshot{
				BlockedSites: nil,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cloned := cloneSnapshot(tc.snap)
			if cloned.BlockedSites == nil {
				t.Fatalf("expected non-nil empty BlockedSites after cloneSnapshot, got nil")
			}
			raw, err := json.Marshal(cloned)
			if err != nil {
				t.Fatalf("marshal cloned snapshot: %v", err)
			}
			if strings.Contains(string(raw), `"blocked_sites":null`) {
				t.Fatalf("cloned snapshot marshaled blocked_sites as null: %s", raw)
			}
			if !strings.Contains(string(raw), `"blocked_sites":[]`) {
				t.Fatalf("expected cloned snapshot to marshal blocked_sites as [], got: %s", raw)
			}
		})
	}

	// Verify cachedSnapshot() also preserves [] rather than null for an idle 0-blocked-sites policy.
	stateDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stateDir, "policy.yaml"), []byte("use_default_deny_domains: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctrl := New(Options{StateDir: stateDir, Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}}})
	_ = ctrl.Status(context.Background())
	cached := ctrl.cachedSnapshot()
	raw, err := json.Marshal(cached)
	if err != nil {
		t.Fatalf("marshal cached snapshot: %v", err)
	}
	if strings.Contains(string(raw), `"blocked_sites":null`) || !strings.Contains(string(raw), `"blocked_sites":[]`) {
		t.Fatalf("expected cachedSnapshot() to marshal blocked_sites as [], got: %s", raw)
	}
	if !strings.Contains(string(raw), `"pending_approvals":[]`) || !strings.Contains(string(raw), `"site_grants":[]`) {
		t.Fatalf("expected cachedSnapshot() to marshal non-nil pending_approvals/site_grants arrays, got: %s", raw)
	}
}

func TestController_ThreeGuardModesApprovalsAndCloseAITabsExternalCLI(t *testing.T) {
	var (
		stateMu     sync.Mutex
		activeMode  = "ask_risky"
		aiTabsCount = 2
		pending     = []map[string]any{
			{
				"id":             "apr_1",
				"domain":         "example.com",
				"action_summary": "Run JavaScript on page",
				"method":         "Runtime.evaluate",
				"category":       "script",
				"created_at":     time.Now().UTC().Format(time.RFC3339),
				"expires_at":     time.Now().UTC().Add(50 * time.Second).Format(time.RFC3339),
				"can_grant_site": true,
			},
		}
		grants = []map[string]any{}
	)

	mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/control/status":
			stateMu.Lock()
			m := activeMode
			tabs := aiTabsCount
			p := append([]map[string]any(nil), pending...)
			g := append([]map[string]any(nil), grants...)
			stateMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":                   "0.2.0",
				"instance_id":               "ext-pr12-test",
				"decision_instance_binding": true,
				"pid":                       os.Getppid(),
				"listen_addr":               r.Host,
				"browser":                   "chrome",
				"upstream_connected":        true,
				"locked":                    false,
				"mode":                      m,
				"readonly":                  m == "look_only",
				"ai_tabs_count":             tabs,
				"pending_approvals":         p,
				"site_grants":               g,
				"blocked_domains":           []string{"mail.google.com"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/control/mode":
			var body struct {
				Mode string `json:"mode"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			stateMu.Lock()
			activeMode = body.Mode
			stateMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": body.Mode, "readonly": body.Mode == "look_only"})
		case r.Method == http.MethodPost && r.URL.Path == "/control/approvals/apr_1/decide":
			stateMu.Lock()
			pending = []map[string]any{}
			grants = []map[string]any{{
				"domain":     "example.com",
				"granted_at": time.Now().UTC().Format(time.RFC3339),
				"expires_at": time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339),
			}}
			stateMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "apr_1", "decision": "allow_site_15m"})
		case r.Method == http.MethodPost && r.URL.Path == "/control/approvals/grants/clear":
			stateMu.Lock()
			cleared := len(grants)
			grants = []map[string]any{}
			stateMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"cleared": cleared, "site_grants": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/control/ai-tabs/close":
			stateMu.Lock()
			closed := aiTabsCount
			aiTabsCount = 0
			stateMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"closed": closed, "remaining": 0})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockCLI.Close()

	stateDir := t.TempDir()
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "ext-pr12-test",
		ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
		ControlToken: "ext-pr12-token",
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	ctx := context.Background()

	snap := ctrl.Status(ctx)
	if snap.ProtectionMode != ProtectionModeAskRisky || len(snap.PendingApprovals) != 1 || snap.AITabsCount != 2 {
		t.Fatalf("unexpected initial PR #12 external snapshot: %+v", snap)
	}

	// Decide approval -> clears pending and adds 15m site grant.
	snap, err := ctrl.DecideApproval(ctx, "apr_1", "allow_site_15m")
	if err != nil {
		t.Fatalf("DecideApproval: %v", err)
	}
	if len(snap.PendingApprovals) != 0 || len(snap.SiteGrants) != 1 || snap.SiteGrants[0].Domain != "example.com" {
		t.Fatalf("unexpected snapshot after DecideApproval: %+v", snap)
	}

	// Clear site grants.
	snap, err = ctrl.ClearSiteGrants(ctx, "example.com")
	if err != nil {
		t.Fatalf("ClearSiteGrants: %v", err)
	}
	if len(snap.SiteGrants) != 0 {
		t.Fatalf("expected 0 site grants after ClearSiteGrants, got %+v", snap.SiteGrants)
	}

	// Close AI tabs.
	closeRes, err := ctrl.CloseAITabs(ctx)
	if err != nil {
		t.Fatalf("CloseAITabs: %v", err)
	}
	if closeRes.Closed != 2 || closeRes.Remaining != 0 || closeRes.Snapshot.AITabsCount != 0 {
		t.Fatalf("unexpected CloseAITabs result: %+v", closeRes)
	}

	// Switch protection mode to look_only and back to ask_risky.
	snap, err = ctrl.SetProtectionMode(ctx, ProtectionModeLookOnly)
	if err != nil || snap.ProtectionMode != ProtectionModeLookOnly || !snap.ReadOnly {
		t.Fatalf("SetProtectionMode(look_only) got snap=%+v err=%v", snap, err)
	}
	snap, err = ctrl.SetProtectionMode(ctx, ProtectionModeAskRisky)
	if err != nil || snap.ProtectionMode != ProtectionModeAskRisky || snap.ReadOnly {
		t.Fatalf("SetProtectionMode(ask_risky) got snap=%+v err=%v", snap, err)
	}

	// Verify approval & AI-tab HumanizeReason cases.
	for raw, want := range map[string]string{
		"approval_requested":  "Waiting for your approval",
		"approved_once":       "Approved once",
		"approved_site_ttl":   "Approved for 15 minutes",
		"timed_out":           "Timed out (blocked safely)",
		"denied_by_user":      "Denied by you",
		"mode=ask_risky":      "Ask on Risky mode on",
		"ai_tabs_closed=2":    "Closed AI-opened tabs",
		"site_grants_cleared": "15-minute access revoked",
	} {
		if got := HumanizeReason(raw); got != want {
			t.Errorf("HumanizeReason(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestController_PassivePollingNeverDowngradesExternalCLILookOnly(t *testing.T) {
	var (
		stateMu      sync.Mutex
		cliMode      = "look_only"
		setModeCalls []string
		setROCalls   []bool
	)

	mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/control/status":
			stateMu.Lock()
			m := cliMode
			stateMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            "0.2.0",
				"pid":                os.Getppid(),
				"listen_addr":        r.Host,
				"browser":            "chrome",
				"upstream_connected": true,
				"locked":             false,
				"mode":               m,
				"readonly":           m == "look_only",
				"blocked_domains":    []string{"mail.google.com"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/control/mode":
			var body struct {
				Mode string `json:"mode"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			stateMu.Lock()
			setModeCalls = append(setModeCalls, body.Mode)
			cliMode = body.Mode
			stateMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": body.Mode, "readonly": body.Mode == "look_only"})
		case r.Method == http.MethodPost && r.URL.Path == "/control/readonly":
			var body struct {
				ReadOnly bool `json:"readonly"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			stateMu.Lock()
			setROCalls = append(setROCalls, body.ReadOnly)
			if body.ReadOnly {
				cliMode = "look_only"
			} else {
				cliMode = "safe_assist"
			}
			stateMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"readonly": body.ReadOnly})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockCLI.Close()

	stateDir := t.TempDir()
	ctrl := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	ctx := context.Background()

	// 1. User selects ask_risky while stopped (before external CLI starts).
	if _, err := ctrl.SetProtectionMode(ctx, ProtectionModeAskRisky); err != nil {
		t.Fatalf("SetProtectionMode(ask_risky) while stopped: %v", err)
	}

	// 2. External CLI starts in strict look_only mode.
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "ext-no-downgrade-test",
		ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
		ControlToken: "ext-no-downgrade-token",
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Passive Status() polls MUST NOT downgrade external CLI from look_only to ask_risky!
	for i := 0; i < 3; i++ {
		snap := ctrl.Status(ctx)
		if snap.ProtectionMode != ProtectionModeLookOnly || !snap.ReadOnly {
			t.Fatalf("poll %d downgraded look_only external CLI: got mode=%q ro=%v", i+1, snap.ProtectionMode, snap.ReadOnly)
		}
	}

	// 4. Even after explicitly switching to ask_risky and then terminal switches external CLI back to look_only,
	// subsequent passive polls MUST respect look_only and never downgrade it back to ask_risky!
	if _, err := ctrl.SetProtectionMode(ctx, ProtectionModeAskRisky); err != nil {
		t.Fatalf("explicit SetProtectionMode(ask_risky): %v", err)
	}
	stateMu.Lock()
	cliMode = "look_only"
	callsBeforePolls := len(setModeCalls)
	stateMu.Unlock()

	for i := 0; i < 3; i++ {
		snap := ctrl.Status(ctx)
		if snap.ProtectionMode != ProtectionModeLookOnly || !snap.ReadOnly {
			t.Fatalf("post-terminal-lock poll %d downgraded external CLI: got mode=%q ro=%v", i+1, snap.ProtectionMode, snap.ReadOnly)
		}
	}

	stateMu.Lock()
	defer stateMu.Unlock()
	if len(setModeCalls) != callsBeforePolls || len(setROCalls) != 0 {
		t.Fatalf("passive polling mutated external CLI mode! setModeCalls=%v setROCalls=%v", setModeCalls, setROCalls)
	}
}

func TestController_ExternalCLIApprovalsPreserveOriginSchemeAndPort(t *testing.T) {
	now := time.Now().UTC()
	exp := now.Add(45 * time.Second)
	grantExp := now.Add(15 * time.Minute)

	// Direct sanitization contract checks for all origin variants (including collapsed domain fields
	// and domain-only legacy payloads) plus fail-closed malformed origins.
	sanitized := sanitizeExternalApprovals([]proxy.PendingApproval{
		{
			ID:            "apr_http_8080",
			Origin:        "http://example.test:8080",
			Domain:        "example.test", // even if raw domain was collapsed, canonical origin must win
			ActionSummary: "Run JavaScript on page",
			Method:        "Runtime.evaluate",
			Category:      "script",
			CreatedAt:     now,
			ExpiresAt:     exp,
			CanGrantSite:  true,
		},
		{
			ID:            "apr_http_80",
			Origin:        "http://example.test:80",
			Domain:        "http://example.test",
			ActionSummary: "Run JavaScript on page",
			Method:        "Runtime.evaluate",
			Category:      "script",
			CreatedAt:     now,
			ExpiresAt:     exp,
			CanGrantSite:  true,
		},
		{
			ID:            "apr_https_443",
			Origin:        "https://example.test:443",
			Domain:        "example.test",
			ActionSummary: "Run JavaScript on page",
			Method:        "Runtime.evaluate",
			Category:      "script",
			CreatedAt:     now,
			ExpiresAt:     exp,
			CanGrantSite:  true,
		},
		{
			ID:            "apr_https_8443",
			Origin:        "https://example.test:8443",
			Domain:        "example.test:8443",
			ActionSummary: "Run JavaScript on page",
			Method:        "Runtime.evaluate",
			Category:      "script",
			CreatedAt:     now,
			ExpiresAt:     exp,
			CanGrantSite:  true,
		},
		{
			ID:            "apr_domain_only_http_8080",
			Domain:        "http://example.test:8080",
			ActionSummary: "Run JavaScript on page",
			Method:        "Runtime.evaluate",
			Category:      "script",
			CreatedAt:     now,
			ExpiresAt:     exp,
			CanGrantSite:  true,
		},
		{
			ID:            "apr_bad_origin",
			Origin:        "javascript:alert(1)",
			Domain:        "example.test",
			ActionSummary: "Run JavaScript on page",
			Method:        "Runtime.evaluate",
			Category:      "script",
			CreatedAt:     now,
			ExpiresAt:     exp,
			CanGrantSite:  true,
		},
	}, "ctrl-secret", "client-secret")

	if len(sanitized) != 6 {
		t.Fatalf("expected 6 sanitized approvals, got %d (%+v)", len(sanitized), sanitized)
	}
	wantApprovals := []struct {
		id       string
		origin   string
		domain   string
		canGrant bool
	}{
		{"apr_http_8080", "http://example.test:8080", "http://example.test:8080", true},
		{"apr_http_80", "http://example.test:80", "http://example.test", true},
		{"apr_https_443", "https://example.test:443", "example.test", true},
		{"apr_https_8443", "https://example.test:8443", "example.test:8443", true},
		{"apr_domain_only_http_8080", "http://example.test:8080", "http://example.test:8080", true},
		{"apr_bad_origin", "", "", false},
	}
	for i, w := range wantApprovals {
		got := sanitized[i]
		if got.ID != w.id || got.Origin != w.origin || got.Domain != w.domain || got.CanGrantSite != w.canGrant {
			t.Errorf("sanitized[%d] = {ID:%q Origin:%q Domain:%q CanGrant:%v}, want {ID:%q Origin:%q Domain:%q CanGrant:%v}",
				i, got.ID, got.Origin, got.Domain, got.CanGrantSite, w.id, w.origin, w.domain, w.canGrant)
		}
	}

	// Verify end-to-end Controller.Status polling an external CLI keeps http://example.test:8080,
	// http://example.test, and https://example.test strictly distinct on both approvals and grants.
	mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/control/status" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            "0.2.0",
				"pid":                os.Getppid(),
				"listen_addr":        r.Host,
				"browser":            "chrome",
				"upstream_connected": true,
				"locked":             false,
				"mode":               "ask_risky",
				"readonly":           false,
				"blocked_domains":    []string{"mail.google.com"},
				"pending_approvals": []map[string]any{
					{
						"id":             "apr_1",
						"origin":         "http://example.test:8080",
						"domain":         "http://example.test:8080",
						"action_summary": "Run JavaScript on page",
						"method":         "Runtime.evaluate",
						"category":       "script",
						"created_at":     now.Format(time.RFC3339),
						"expires_at":     exp.Format(time.RFC3339),
						"can_grant_site": true,
					},
					{
						"id":             "apr_2",
						"origin":         "http://example.test:80",
						"domain":         "http://example.test",
						"action_summary": "Run JavaScript on page",
						"method":         "Runtime.evaluate",
						"category":       "script",
						"created_at":     now.Format(time.RFC3339),
						"expires_at":     exp.Format(time.RFC3339),
						"can_grant_site": true,
					},
					{
						"id":             "apr_3",
						"origin":         "https://example.test:443",
						"domain":         "example.test",
						"action_summary": "Run JavaScript on page",
						"method":         "Runtime.evaluate",
						"category":       "script",
						"created_at":     now.Format(time.RFC3339),
						"expires_at":     exp.Format(time.RFC3339),
						"can_grant_site": true,
					},
				},
				"site_grants": []map[string]any{
					{
						"origin":     "http://example.test:8080",
						"domain":     "example.test",
						"granted_at": now.Format(time.RFC3339),
						"expires_at": grantExp.Format(time.RFC3339),
					},
					{
						"origin":     "http://example.test:80",
						"domain":     "example.test",
						"granted_at": now.Format(time.RFC3339),
						"expires_at": grantExp.Format(time.RFC3339),
					},
					{
						"origin":     "https://example.test:443",
						"domain":     "example.test",
						"granted_at": now.Format(time.RFC3339),
						"expires_at": grantExp.Format(time.RFC3339),
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockCLI.Close()

	stateDir := t.TempDir()
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "ext-origin-labels-test",
		ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
		ControlToken: "ext-origin-labels-token",
		StartedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	snap := ctrl.Status(context.Background())
	if !snap.ManagedByCLI {
		t.Fatalf("expected ManagedByCLI=true, got %+v", snap)
	}
	if len(snap.PendingApprovals) != 3 {
		t.Fatalf("expected 3 pending approvals, got %+v", snap.PendingApprovals)
	}
	wantDomains := []string{"http://example.test:8080", "http://example.test", "example.test"}
	for i, want := range wantDomains {
		if snap.PendingApprovals[i].Domain != want {
			t.Errorf("PendingApprovals[%d].Domain = %q, want %q", i, snap.PendingApprovals[i].Domain, want)
		}
		if snap.SiteGrants[i].Domain != want {
			t.Errorf("SiteGrants[%d].Domain = %q, want %q", i, snap.SiteGrants[i].Domain, want)
		}
	}
}

func TestController_Long152ByteOriginNotTruncatedAndRevokesExactPortOnly(t *testing.T) {
	// Valid 152-byte RFC hostname: three 48-char labels + ".local" (48+1+48+1+48+6 = 152).
	longHost := strings.Repeat("a", 48) + "." + strings.Repeat("b", 48) + "." + strings.Repeat("c", 48) + ".local"
	if len(longHost) != 152 {
		t.Fatalf("expected 152-byte hostname, got %d", len(longHost))
	}
	orig443 := "https://" + longHost + ":443"
	orig8443 := "https://" + longHost + ":8443"
	now := time.Now().UTC()
	exp := now.Add(50 * time.Second)
	grantExp := now.Add(15 * time.Minute)

	// 1. Oversized (>512 bytes) or token-contaminated origins MUST fail closed (CanGrantSite=false)
	// rather than being truncated into a colliding origin.
	oversizedHost := strings.Repeat(strings.Repeat("z", 60)+".", 9) + "local"
	if len("https://"+oversizedHost+":8443") <= maxCanonicalOriginBytes {
		t.Fatalf("expected oversized origin > %d bytes", maxCanonicalOriginBytes)
	}
	sanitizedEdge := sanitizeExternalApprovals([]proxy.PendingApproval{
		{
			ID:            "apr_oversized",
			Origin:        "https://" + oversizedHost + ":8443",
			Domain:        oversizedHost + ":8443",
			ActionSummary: "Run JavaScript on page",
			Method:        "Runtime.evaluate",
			Category:      "script",
			CreatedAt:     now,
			ExpiresAt:     exp,
			CanGrantSite:  true,
		},
	}, "ctrl-secret", "client-secret")
	if len(sanitizedEdge) != 1 || sanitizedEdge[0].CanGrantSite || sanitizedEdge[0].Origin != "" || sanitizedEdge[0].Domain != "" {
		t.Fatalf("expected oversized origin to disable scoped action fail-closed, got %+v", sanitizedEdge)
	}

	// 2. Round-trip external CLI status -> ClearSiteGrants(:8443) MUST keep :443 intact!
	var (
		mu     sync.Mutex
		grants = map[string]proxy.SiteGrant{
			orig443: {
				Origin:    orig443,
				Domain:    longHost,
				GrantedAt: now,
				ExpiresAt: grantExp,
			},
			orig8443: {
				Origin:    orig8443,
				Domain:    longHost + ":8443",
				GrantedAt: now,
				ExpiresAt: grantExp,
			},
		}
	)

	mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/control/status":
			mu.Lock()
			grantList := make([]proxy.SiteGrant, 0, len(grants))
			if g, ok := grants[orig443]; ok {
				grantList = append(grantList, g)
			}
			if g, ok := grants[orig8443]; ok {
				grantList = append(grantList, g)
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            "0.2.0",
				"pid":                os.Getppid(),
				"listen_addr":        r.Host,
				"browser":            "chrome",
				"upstream_connected": true,
				"locked":             false,
				"mode":               "ask_risky",
				"readonly":           false,
				"blocked_domains":    []string{"mail.google.com"},
				"pending_approvals": []proxy.PendingApproval{
					{
						ID:            "apr_443",
						Origin:        orig443,
						Domain:        longHost,
						ActionSummary: "Run JavaScript on page",
						Method:        "Runtime.evaluate",
						Category:      "script",
						CreatedAt:     now,
						ExpiresAt:     exp,
						CanGrantSite:  true,
					},
					{
						ID:            "apr_8443",
						Origin:        orig8443,
						Domain:        longHost + ":8443",
						ActionSummary: "Run JavaScript on page",
						Method:        "Runtime.evaluate",
						Category:      "script",
						CreatedAt:     now,
						ExpiresAt:     exp,
						CanGrantSite:  true,
					},
				},
				"site_grants": grantList,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/control/approvals/grants/clear":
			var body struct {
				Domain string `json:"domain"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			cleared := 0
			mu.Lock()
			if orig, _, ok := proxy.FormatOriginLabel(body.Domain); ok {
				if _, exists := grants[orig]; exists {
					delete(grants, orig)
					cleared = 1
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"cleared": cleared})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockCLI.Close()

	stateDir := t.TempDir()
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "ext-long-origin-revoke-test",
		ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
		ControlToken: "ext-long-origin-token",
		StartedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	ctx := context.Background()

	snap := ctrl.Status(ctx)
	if len(snap.PendingApprovals) != 2 || len(snap.SiteGrants) != 2 {
		t.Fatalf("expected 2 approvals and 2 grants, got approvals=%d grants=%d", len(snap.PendingApprovals), len(snap.SiteGrants))
	}
	if snap.PendingApprovals[0].Origin != orig443 || snap.PendingApprovals[0].Domain != longHost || !snap.PendingApprovals[0].CanGrantSite {
		t.Fatalf("unexpected 443 approval: %+v", snap.PendingApprovals[0])
	}
	if snap.PendingApprovals[1].Origin != orig8443 || snap.PendingApprovals[1].Domain != longHost+":8443" || !snap.PendingApprovals[1].CanGrantSite {
		t.Fatalf("unexpected 8443 approval: %+v", snap.PendingApprovals[1])
	}
	if snap.SiteGrants[0].Origin != orig443 || snap.SiteGrants[1].Origin != orig8443 {
		t.Fatalf("site grant origins were truncated or altered: %+v", snap.SiteGrants)
	}
	if snap.SiteGrants[0].Domain == snap.SiteGrants[1].Domain || snap.SiteGrants[0].Origin == snap.SiteGrants[1].Origin {
		t.Fatalf("expected distinct display labels and origins for :443 vs :8443, got %+v", snap.SiteGrants)
	}

	// Revoke ONLY the :8443 grant using the sanitized grant's Origin key; :443 MUST remain active!
	afterRevoke, err := ctrl.ClearSiteGrants(ctx, snap.SiteGrants[1].Origin)
	if err != nil {
		t.Fatalf("ClearSiteGrants(:8443): %v", err)
	}
	if len(afterRevoke.SiteGrants) != 1 || afterRevoke.SiteGrants[0].Origin != orig443 || afterRevoke.SiteGrants[0].Domain != longHost {
		t.Fatalf("revoking :8443 must leave :443 intact, got %+v", afterRevoke.SiteGrants)
	}
}

func TestController_UnicodeAndExpandedIPv6RevokeExactOriginAndErrorOnZeroCleared(t *testing.T) {
	now := time.Now().UTC()
	grantExp := now.Add(15 * time.Minute)

	unicode8443 := "https://bücher.test:8443"
	unicode443 := "https://bücher.test:443"
	ipv6_8443 := "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:8443"
	ipv6_443 := "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:443"

	var (
		mu     sync.Mutex
		grants = map[string]proxy.SiteGrant{
			unicode8443: {Origin: unicode8443, Domain: "bücher.test:8443", GrantedAt: now, ExpiresAt: grantExp},
			unicode443:  {Origin: unicode443, Domain: "bücher.test", GrantedAt: now, ExpiresAt: grantExp},
			ipv6_8443:   {Origin: ipv6_8443, Domain: "[2001:0db8:0000:0000:0000:0000:0000:0001]:8443", GrantedAt: now, ExpiresAt: grantExp},
			ipv6_443:    {Origin: ipv6_443, Domain: "[2001:0db8:0000:0000:0000:0000:0000:0001]", GrantedAt: now, ExpiresAt: grantExp},
		}
		order = []string{unicode8443, unicode443, ipv6_8443, ipv6_443}
	)

	mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/control/status":
			mu.Lock()
			list := make([]proxy.SiteGrant, 0, len(grants))
			for _, k := range order {
				if g, ok := grants[k]; ok {
					list = append(list, g)
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            "0.2.0",
				"pid":                os.Getppid(),
				"listen_addr":        r.Host,
				"browser":            "chrome",
				"upstream_connected": true,
				"locked":             false,
				"mode":               "ask_risky",
				"readonly":           false,
				"blocked_domains":    []string{"mail.google.com"},
				"site_grants":        list,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/control/approvals/grants/clear":
			var body struct {
				Domain string `json:"domain"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			cleared := 0
			mu.Lock()
			if orig, _, ok := proxy.FormatOriginLabel(body.Domain); ok {
				if _, exists := grants[orig]; exists {
					delete(grants, orig)
					cleared = 1
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"cleared": cleared})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockCLI.Close()

	stateDir := t.TempDir()
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "ext-unicode-ipv6-revoke-test",
		ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
		ControlToken: "ext-unicode-ipv6-token",
		StartedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	ctx := context.Background()

	snap := ctrl.Status(ctx)
	if len(snap.SiteGrants) != 4 {
		t.Fatalf("expected 4 active grants, got %+v", snap.SiteGrants)
	}
	if snap.SiteGrants[0].Origin != unicode8443 || snap.SiteGrants[1].Origin != unicode443 ||
		snap.SiteGrants[2].Origin != ipv6_8443 || snap.SiteGrants[3].Origin != ipv6_443 {
		t.Fatalf("unexpected sanitized origins: %+v", snap.SiteGrants)
	}

	// Mismatched Punycode or compressed IPv6 key returns cleared=0 -> ClearSiteGrants MUST return an error!
	if afterBad, err := ctrl.ClearSiteGrants(ctx, "https://xn--bcher-kva.test:8443"); err == nil || len(afterBad.SiteGrants) != 4 {
		t.Fatalf("expected error and 4 grants still active on mismatched Punycode key, got err=%v grants=%d", err, len(afterBad.SiteGrants))
	}
	if afterBad, err := ctrl.ClearSiteGrants(ctx, "https://[2001:db8::1]:8443"); err == nil || len(afterBad.SiteGrants) != 4 {
		t.Fatalf("expected error and 4 grants still active on mismatched compressed IPv6 key, got err=%v grants=%d", err, len(afterBad.SiteGrants))
	}

	// Revoking exact Unicode :8443 succeeds (cleared=1) and leaves Unicode :443 intact.
	afterUnicode, err := ctrl.ClearSiteGrants(ctx, snap.SiteGrants[0].Origin)
	if err != nil {
		t.Fatalf("ClearSiteGrants(unicode :8443) failed: %v", err)
	}
	if len(afterUnicode.SiteGrants) != 3 || afterUnicode.SiteGrants[0].Origin != unicode443 {
		t.Fatalf("expected unicode :443 intact after revoking :8443, got %+v", afterUnicode.SiteGrants)
	}

	// Revoking exact expanded IPv6 :8443 succeeds (cleared=1) and leaves expanded IPv6 :443 intact.
	afterIPv6, err := ctrl.ClearSiteGrants(ctx, ipv6_8443)
	if err != nil {
		t.Fatalf("ClearSiteGrants(expanded ipv6 :8443) failed: %v", err)
	}
	if len(afterIPv6.SiteGrants) != 2 || afterIPv6.SiteGrants[0].Origin != unicode443 || afterIPv6.SiteGrants[1].Origin != ipv6_443 {
		t.Fatalf("expected unicode :443 and ipv6 :443 intact, got %+v", afterIPv6.SiteGrants)
	}

	// Revoking remaining two exact origins reaches 0 active grants cleanly.
	if _, err := ctrl.ClearSiteGrants(ctx, unicode443); err != nil {
		t.Fatalf("ClearSiteGrants(unicode :443): %v", err)
	}
	finalSnap, err := ctrl.ClearSiteGrants(ctx, ipv6_443)
	if err != nil {
		t.Fatalf("ClearSiteGrants(ipv6 :443): %v", err)
	}
	if len(finalSnap.SiteGrants) != 0 {
		t.Fatalf("expected 0 remaining grants, got %+v", finalSnap.SiteGrants)
	}
}

func TestController_RecentBlockedActivity_SurvivesAllowedFlood_InProcessAndExternal(t *testing.T) {
	t.Run("in_process", func(t *testing.T) {
		httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
		defer closeUp()

		stateDir := t.TempDir()
		ctrl := New(Options{
			StateDir:   stateDir,
			ListenAddr: "127.0.0.1:0",
			DiscoverFn: func(context.Context, discovery.Options) (*discovery.Endpoint, error) {
				return &discovery.Endpoint{
					Browser:     "chrome",
					HTTPBaseURL: httpURL,
					WSURL:       wsURL,
					Source:      "test",
				}, nil
			},
			Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		})
		ctx := context.Background()
		if _, err := ctrl.StartProxy(ctx); err != nil {
			t.Fatalf("StartProxy: %v", err)
		}
		defer ctrl.Shutdown(ctx)

		ctrl.mu.Lock()
		prx := ctrl.prx
		ctrl.mu.Unlock()
		if prx == nil {
			t.Fatal("expected live proxy")
		}

		prx.Audit().Record(audit.Entry{
			ClientID: "c-1",
			Method:   "Target.attachToTarget",
			Host:     "mail.google.com",
			Decision: audit.DecisionDeny,
			Reason:   "blocked by domain policy",
		})
		prx.Audit().Record(audit.Entry{
			ClientID: "c-1",
			Method:   "Runtime.evaluate",
			Host:     "docs.google.com",
			Decision: audit.DecisionDeny,
			Reason:   "session not owned by client",
		})
		for i := 0; i < 60; i++ {
			prx.Audit().Record(audit.Entry{
				ClientID: "c-1",
				Method:   "DOM.getDocument",
				Host:     "docs.google.com",
				Decision: audit.DecisionAllow,
			})
		}

		snap := ctrl.Status(ctx)
		if snap.BlockedEventCount != 2 {
			t.Fatalf("BlockedEventCount = %d, want 2", snap.BlockedEventCount)
		}

		recent := ctrl.RecentActivity(ctx, 30)
		for _, item := range recent {
			if item.BadgeKind == "blocked" {
				t.Fatalf("expected recent 30 items to be all allowed after flood, found %+v", item)
			}
		}

		blocked := ctrl.RecentBlockedActivity(ctx, 50)
		if len(blocked) != 2 {
			t.Fatalf("len(RecentBlockedActivity) = %d, want 2", len(blocked))
		}
		// Newest first.
		if blocked[0].BadgeKind != "blocked" || blocked[0].Domain != "docs.google.com" || blocked[0].Detail != "Tab session revoked" {
			t.Fatalf("unexpected newest blocked item: %+v", blocked[0])
		}
		if blocked[1].BadgeKind != "blocked" || blocked[1].Domain != "mail.google.com" || blocked[1].Detail != "Protected site" {
			t.Fatalf("unexpected older blocked item: %+v", blocked[1])
		}
	})

	t.Run("external_cli_with_denied_filter_and_legacy_fallback", func(t *testing.T) {
		for _, legacyMode := range []bool{false, true} {
			name := "modern"
			if legacyMode {
				name = "legacy_fallback"
			}
			t.Run(name, func(t *testing.T) {
				controlToken := "ext-ctrl-token-123"
				extSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("Authorization") != "Bearer "+controlToken {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					switch r.URL.Path {
					case "/control/status":
						payload := map[string]any{
							"version":            "0.1.3",
							"pid":                os.Getpid(),
							"listen_addr":        r.Host,
							"browser":            "Chrome",
							"upstream_connected": true,
							"mode":               "safe_assist",
							"blocked_domains":    []string{"mail.google.com"},
							"audit_count":        52,
						}
						if !legacyMode {
							payload["denied_count"] = 11
						}
						_ = json.NewEncoder(w).Encode(payload)
					case "/control/audit":
						if r.URL.Query().Get("decision") == "deny" {
							if legacyMode {
								w.WriteHeader(http.StatusBadRequest)
								_, _ = w.Write([]byte(`{"error":"unsupported"}`))
								return
							}
							_ = json.NewEncoder(w).Encode(map[string]any{
								"total":  52,
								"denied": 11,
								"entries": []audit.Entry{
									{
										TS:       time.Now().UTC().Add(-2 * time.Minute),
										Method:   "Target.attachToTarget",
										Host:     "mail.google.com",
										Decision: audit.DecisionDeny,
										Reason:   "blocked by domain policy",
									},
									{
										TS:       time.Now().UTC().Add(-1 * time.Minute),
										Method:   "Input.dispatchMouseEvent",
										Host:     "docs.google.com",
										Decision: audit.DecisionDeny,
										Reason:   "target_origin_changed",
									},
								},
							})
							return
						}
						_ = json.NewEncoder(w).Encode(map[string]any{
							"total": 52,
							"entries": []audit.Entry{
								{
									TS:       time.Now().UTC().Add(-30 * time.Second),
									Method:   "Page.navigate",
									Host:     "bank.example.com",
									Decision: audit.DecisionDeny,
									Reason:   "blocked by domain policy",
								},
								{
									TS:       time.Now().UTC(),
									Method:   "DOM.getDocument",
									Host:     "docs.google.com",
									Decision: audit.DecisionAllow,
								},
							},
						})
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				}))
				defer extSrv.Close()

				stateDir := t.TempDir()
				addr := strings.TrimPrefix(extSrv.URL, "http://")
				if err := server.WriteState(stateDir, server.RuntimeState{
					PID:          os.Getpid() + 300000,
					ListenAddr:   addr,
					ControlToken: controlToken,
					StartedAt:    time.Now().UTC(),
				}); err != nil {
					t.Fatalf("WriteState: %v", err)
				}

				ctrl := New(Options{
					StateDir: stateDir,
					Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
				})
				ctx := context.Background()
				snap := ctrl.Status(ctx)
				if !snap.ManagedByCLI {
					t.Fatalf("expected ManagedByCLI=true, got %+v", snap)
				}
				if !legacyMode && snap.BlockedEventCount != 11 {
					t.Fatalf("modern external CLI BlockedEventCount = %d, want 11", snap.BlockedEventCount)
				}

				blocked := ctrl.RecentBlockedActivity(ctx, 50)
				if legacyMode {
					if len(blocked) != 1 || blocked[0].Domain != "bank.example.com" {
						t.Fatalf("legacy fallback blocked = %+v, want 1 entry for bank.example.com", blocked)
					}
				} else {
					if len(blocked) != 2 || blocked[0].Detail != "Page navigated to a different site" || blocked[1].Domain != "mail.google.com" {
						t.Fatalf("modern external blocked = %+v", blocked)
					}
				}
			})
		}
	})
}

func TestHumanizeReason_ConcreteSessionAndPolicyReasons(t *testing.T) {
	cases := map[string]string{
		"session_revoked":                                    "Tab session revoked",
		"session not owned by client":                        "Tab session revoked",
		"cannot detach session not owned by client":          "Tab session revoked",
		"target_origin_changed":                              "Page navigated to a different site",
		"target_unavailable":                                 "Tab closed or hidden",
		"denied_after_state_change":                          "Guard state changed",
		"context_canceled":                                   "Request canceled",
		"cannot dispose browser context not created by client": "Protected browser workspace",
		"method Input.dispatchMouseEvent blocked in safe_assist mode (Input.*)": "Blocked in Auto (safe) mode",
	}
	for raw, want := range cases {
		if got := HumanizeReason(raw); got != want {
			t.Errorf("HumanizeReason(%q) = %q, want %q", raw, got, want)
		}
	}
}
