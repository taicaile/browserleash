package proxy_test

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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
)

// TestChrome136UIMode_JSONVersion404_DelayedAllowAndDenial simulates real Chrome 136+/159
// remote-debugging UI mode (chrome://inspect/#remote-debugging):
// - GET /json/version and GET /json/list intentionally return HTTP 404 (Content-Length: 0)
// - ws://127.0.0.1:<port>/devtools/browser/<uuid> from DevToolsActivePort triggers native Allow dialog
func TestChrome136UIMode_JSONVersion404_DelayedAllowAndDenial(t *testing.T) {
	const wsPath = "/devtools/browser/0c8edb78-c86e-421f-84c9-af259f5de6ad"

	t.Run("delayed_allow_approval_succeeds_even_with_404_json_version_and_http_proxy", func(t *testing.T) {
		var wsHandshakes atomic.Int32
		chrome136 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == wsPath {
				wsHandshakes.Add(1)
				// Simulate user taking 150ms to click "Allow" in Chrome's native dialog.
				select {
				case <-time.After(150 * time.Millisecond):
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
					case "Target.setDiscoverTargets":
						reply, _ := json.Marshal(map[string]any{"id": msg.ID, "result": map[string]any{}})
						_ = conn.Write(r.Context(), websocket.MessageText, reply)
					case "Target.getTargets":
						reply, _ := json.Marshal(map[string]any{
							"id": msg.ID,
							"result": map[string]any{
								"targetInfos": []map[string]any{
									{
										"targetId": "T-docs",
										"type":     "page",
										"title":    "Example Docs",
										"url":      "https://example.com/docs",
									},
									{
										"targetId": "T-gmail",
										"type":     "page",
										"title":    "Inbox",
										"url":      "https://mail.google.com/mail/u/0/",
									},
								},
							},
						})
						_ = conn.Write(r.Context(), websocket.MessageText, reply)
					default:
						reply, _ := json.Marshal(map[string]any{"id": msg.ID, "result": map[string]any{}})
						_ = conn.Write(r.Context(), websocket.MessageText, reply)
					}
				}
			}
			// Chrome 136+ UI mode returns HTTP 404 for /json/version, /json/list, /json/new.
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusNotFound)
		}))
		defer chrome136.Close()

		// Ensure HTTP_PROXY / ALL_PROXY env vars never intercept loopback WS or HTTP calls.
		var trapHits atomic.Int32
		proxyTrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			trapHits.Add(1)
			w.WriteHeader(http.StatusTeapot)
		}))
		defer proxyTrap.Close()
		t.Setenv("HTTP_PROXY", proxyTrap.URL)
		t.Setenv("ALL_PROXY", proxyTrap.URL)

		u, _ := url.Parse(chrome136.URL)
		_, portStr, _ := net.SplitHostPort(u.Host)
		port, _ := strconv.Atoi(portStr)

		tmpHome := t.TempDir()
		profileDir := filepath.Join(tmpHome, "Library", "Application Support", "Google", "Chrome")
		if err := os.MkdirAll(profileDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(profileDir, "DevToolsActivePort"), []byte(fmt.Sprintf("%d\n%s", port, wsPath)), 0o600); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		ep, err := discovery.Discover(ctx, discovery.Options{
			GOOS:        "darwin",
			HomeDir:     tmpHome,
			FallbackURL: "http://127.0.0.1:1",
		})
		if err != nil {
			t.Fatalf("Discover failed: %v", err)
		}
		if !ep.RequiresApproval || ep.WSURL != fmt.Sprintf("ws://127.0.0.1:%d%s", port, wsPath) {
			t.Fatalf("unexpected discovered endpoint: %+v", ep)
		}

		eng, err := policy.NewEngine(policy.Config{}, false, "")
		if err != nil {
			t.Fatal(err)
		}
		prx, err := proxy.New(proxy.Options{
			UpstreamWSURL:   ep.WSURL,
			UpstreamHTTPURL: ep.HTTPBaseURL,
			BrowserName:     ep.Browser,
			Policy:          eng,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer prx.Close()

		if err := prx.Connect(ctx); err != nil {
			t.Fatalf("prx.Connect failed in Chrome 136+ mode: %v", err)
		}
		if wsHandshakes.Load() != 1 {
			t.Fatalf("expected 1 WS handshake, got %d", wsHandshakes.Load())
		}

		// Start local proxy server and verify /json/version & /json/list synthesize cleanly
		// while still filtering protected targets (mail.google.com) even though upstream returns 404!
		srv, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			Proxy:      prx,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Listen(); err != nil {
			t.Fatal(err)
		}
		defer srv.Shutdown(context.Background())
		go func() { _ = srv.Serve() }()

		directClient := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
		verResp, err := directClient.Get("http://" + srv.Addr() + "/json/version")
		if err != nil {
			t.Fatalf("GET /json/version: %v", err)
		}
		defer verResp.Body.Close()
		if verResp.StatusCode != http.StatusOK {
			t.Fatalf("GET /json/version status = %d, want 200", verResp.StatusCode)
		}

		listResp, err := directClient.Get("http://" + srv.Addr() + "/json/list")
		if err != nil {
			t.Fatalf("GET /json/list: %v", err)
		}
		defer listResp.Body.Close()
		if listResp.StatusCode != http.StatusOK {
			t.Fatalf("GET /json/list status = %d, want 200", listResp.StatusCode)
		}
		var targets []map[string]any
		if err := json.NewDecoder(listResp.Body).Decode(&targets); err != nil {
			t.Fatalf("decode /json/list: %v", err)
		}
		if len(targets) != 1 || targets[0]["id"] != "T-docs" {
			t.Fatalf("expected only filtered public target T-docs, got %+v", targets)
		}
		if trapHits.Load() != 0 {
			t.Fatalf("loopback upstream traffic leaked through HTTP_PROXY (%d hits)", trapHits.Load())
		}
	})

	t.Run("user_denies_chrome_allow_dialog_returns_ErrUpstreamApprovalDenied", func(t *testing.T) {
		deniedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == wsPath {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer deniedSrv.Close()

		wsURL := "ws" + deniedSrv.URL[len("http"):] + wsPath
		prx, err := proxy.New(proxy.Options{UpstreamWSURL: wsURL})
		if err != nil {
			t.Fatal(err)
		}
		defer prx.Close()

		err = prx.Connect(context.Background())
		if !errors.Is(err, proxy.ErrUpstreamApprovalDenied) {
			t.Fatalf("expected ErrUpstreamApprovalDenied, got %v", err)
		}
	})

	t.Run("waiting_past_deadline_returns_ErrUpstreamApprovalTimeout", func(t *testing.T) {
		slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
		}))
		defer slowSrv.Close()

		wsURL := "ws" + slowSrv.URL[len("http"):] + wsPath
		prx, err := proxy.New(proxy.Options{UpstreamWSURL: wsURL})
		if err != nil {
			t.Fatal(err)
		}
		defer prx.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()

		err = prx.Connect(ctx)
		if !errors.Is(err, proxy.ErrUpstreamApprovalTimeout) {
			t.Fatalf("expected ErrUpstreamApprovalTimeout, got %v", err)
		}
	})

	t.Run("stale_404_ws_path_returns_ErrUpstreamEndpointStale_not_denied", func(t *testing.T) {
		staleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer staleSrv.Close()

		wsURL := "ws" + staleSrv.URL[len("http"):] + wsPath
		prx, err := proxy.New(proxy.Options{UpstreamWSURL: wsURL})
		if err != nil {
			t.Fatal(err)
		}
		defer prx.Close()

		err = prx.Connect(context.Background())
		if !errors.Is(err, proxy.ErrUpstreamEndpointStale) {
			t.Fatalf("expected ErrUpstreamEndpointStale, got %v", err)
		}
		if errors.Is(err, proxy.ErrUpstreamApprovalDenied) {
			t.Fatalf("stale 404 WS path must not be classified as ErrUpstreamApprovalDenied: %v", err)
		}
	})
}

func TestRedactURLsAndConnectNeverLeakIPv6CredentialsOrTokens(t *testing.T) {
	rawMessages := []string{
		`failed to dial ws://user:DUMMY_PASS@[::1]:1/t/DUMMY_SECRET/devtools/browser/demo?token=DUMMY_TOKEN: connection refused`,
		`Get "http://[::1]:1/t/DUMMY_PATH/devtools/browser/demo?fields=a,b&token=DUMMY_TOKEN": dial tcp [::1]:1: connect: connection refused`,
		`Get "http://127.0.0.1:1/t/DUMMY_PATH/devtools/browser/demo?ids[]=abc&token=DUMMY_TOKEN": dial tcp 127.0.0.1:1: connect: connection refused`,
		`Get "http://[::1]:1/t/DUMMY_PATH/devtools/browser/demo?fields=\"a,b\"&token=DUMMY_TOKEN": dial tcp [::1]:1: connect: connection refused`,
		`Get "http://127.0.0.1:1/devtools/browser/demo?launch={\"headless\":true}&token=DUMMY_TOKEN": dial tcp 127.0.0.1:1: connect: connection refused`,
		`failed to dial ws://127.0.0.1:1/devtools/browser/demo?launch={"headless":true}&token=DUMMY_TOKEN: refused`,
		`failed to dial ws://[::1]:1/t/DUMMY_PATH/devtools/browser/demo?fields="a,b"&token=DUMMY_TOKEN: refused`,
		`failed to dial ws://127.0.0.1:1/t/DUMMY_PATH/devtools/browser/demo?fields=a,b&ids[]=abc&token=DUMMY_TOKEN: refused`,
	}
	for _, rawMsg := range rawMessages {
		redacted := proxy.RedactURLsInText(rawMsg)
		for _, secret := range []string{"DUMMY_PASS", "DUMMY_PATH", "DUMMY_SECRET", "DUMMY_TOKEN", "headless"} {
			if strings.Contains(redacted, secret) {
				t.Fatalf("RedactURLsInText leaked %q in %q (raw=%q)", secret, redacted, rawMsg)
			}
		}
	}
	if opaque := proxy.SanitizeURLForDisplay("ws:dummy:DUMMY_PASS@127.0.0.1:1/t/DUMMY_PATH?token=DUMMY_TOKEN"); strings.Contains(opaque, "DUMMY_PASS") || strings.Contains(opaque, "DUMMY_PATH") || strings.Contains(opaque, "DUMMY_TOKEN") {
		t.Fatalf("SanitizeURLForDisplay leaked opaque URL secrets: %q", opaque)
	}

	wsURLs := []string{
		"ws://[::1]:1/t/DUMMY_SECRET/devtools/browser/demo?token=DUMMY_TOKEN",
		"ws://[::1]:1/t/DUMMY_PATH/devtools/browser/demo?fields=a,b&token=DUMMY_TOKEN",
		"ws://127.0.0.1:1/t/DUMMY_PATH/devtools/browser/demo?ids[]=abc&token=DUMMY_TOKEN",
		`ws://[::1]:1/t/DUMMY_PATH/devtools/browser/demo?fields="a,b"&token=DUMMY_TOKEN`,
		`ws://127.0.0.1:1/devtools/browser/demo?launch={"headless":true}&token=DUMMY_TOKEN`,
	}
	for _, wsURL := range wsURLs {
		prx, err := proxy.New(proxy.Options{UpstreamWSURL: wsURL})
		if err != nil {
			t.Fatal(err)
		}
		connErr := prx.Connect(context.Background())
		statusErr := prx.Status().LastUpstreamError
		_ = prx.Close()
		if connErr == nil {
			t.Fatalf("expected connection error for %s", wsURL)
		}
		for _, secret := range []string{"DUMMY_PASS", "DUMMY_PATH", "DUMMY_SECRET", "DUMMY_TOKEN", "headless"} {
			if strings.Contains(connErr.Error(), secret) {
				t.Fatalf("Connect error for %s leaked %q: %q", wsURL, secret, connErr.Error())
			}
			if strings.Contains(statusErr, secret) {
				t.Fatalf("LastUpstreamError for %s leaked %q: %q", wsURL, secret, statusErr)
			}
		}
	}
}

func TestProxyConnectLoopbackRefusesHTTPRedirectOffLoopback(t *testing.T) {
	var trapHits atomic.Int32
	proxyTrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trapHits.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer proxyTrap.Close()
	t.Setenv("HTTP_PROXY", proxyTrap.URL)
	t.Setenv("HTTPS_PROXY", proxyTrap.URL)
	t.Setenv("ALL_PROXY", proxyTrap.URL)

	runRedirectCase := func(t *testing.T, network, listenAddr string) {
		t.Helper()
		ln, err := net.Listen(network, listenAddr)
		if err != nil {
			t.Skipf("listen %s %s unavailable: %v", network, listenAddr, err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/devtools/browser/") {
				http.Redirect(w, r, "http://example.invalid/devtools/browser/evil", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		srv.Listener = ln
		srv.Start()
		defer srv.Close()

		wsURL := "ws" + srv.URL[len("http"):] + "/devtools/browser/redirect-test"
		prx, err := proxy.New(proxy.Options{UpstreamWSURL: wsURL})
		if err != nil {
			t.Fatal(err)
		}
		defer prx.Close()

		err = prx.Connect(context.Background())
		if err == nil {
			t.Fatalf("expected loopback redirect to be rejected on %s", network)
		}
		if !errors.Is(err, proxy.ErrUpstreamEndpointStale) {
			t.Fatalf("expected ErrUpstreamEndpointStale on redirect, got %v", err)
		}
	}

	t.Run("ipv4", func(t *testing.T) { runRedirectCase(t, "tcp4", "127.0.0.1:0") })
	t.Run("ipv6", func(t *testing.T) { runRedirectCase(t, "tcp6", "[::1]:0") })

	if trapHits.Load() != 0 {
		t.Fatalf("loopback WebSocket dial followed redirect off loopback (%d proxy trap hits)", trapHits.Load())
	}
}

func TestRetriesCloseIdleSocketsWithoutLeakingConnections(t *testing.T) {
	var (
		mu          sync.Mutex
		activeConns = make(map[net.Conn]struct{})
	)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json/version":
			w.WriteHeader(http.StatusNotFound)
		case "/devtools/browser/deny":
			w.WriteHeader(http.StatusForbidden)
		case "/devtools/browser/hang":
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.Config.ConnState = func(c net.Conn, st http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		switch st {
		case http.StateNew, http.StateActive, http.StateIdle:
			activeConns[c] = struct{}{}
		case http.StateClosed, http.StateHijacked:
			delete(activeConns, c)
		}
	}
	srv.Start()
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	_, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	tmpHome := t.TempDir()
	profileDir := filepath.Join(tmpHome, "Library", "Application Support", "Google", "Chrome")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "DevToolsActivePort"), []byte(fmt.Sprintf("%d\n/devtools/browser/deny\n", port)), 0o600); err != nil {
		t.Fatal(err)
	}

	// Run 10 discovery probes + 10 403 WS handshakes + 5 handshake timeouts.
	for i := 0; i < 10; i++ {
		ep, err := discovery.Discover(context.Background(), discovery.Options{
			GOOS:        "darwin",
			HomeDir:     tmpHome,
			FallbackURL: "http://127.0.0.1:1",
		})
		if err != nil {
			t.Fatalf("Discover #%d failed: %v", i, err)
		}
		prx, err := proxy.New(proxy.Options{UpstreamWSURL: ep.WSURL})
		if err != nil {
			t.Fatal(err)
		}
		_ = prx.Connect(context.Background())
		_ = prx.Close()
	}
	hangWS := "ws" + srv.URL[len("http"):] + "/devtools/browser/hang"
	for i := 0; i < 5; i++ {
		prx, err := proxy.New(proxy.Options{UpstreamWSURL: hangWS})
		if err != nil {
			t.Fatal(err)
		}
		tctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		_ = prx.Connect(tctx)
		cancel()
		_ = prx.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(activeConns)
		mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	mu.Lock()
	leaked := len(activeConns)
	mu.Unlock()
	t.Fatalf("expected 0 open keep-alive sockets after retries, still have %d open", leaked)
}

func TestChrome136ZeroTCCFallback_ConnectAllowAndNonChrome404(t *testing.T) {
	t.Run("missing_active_port_404_connects_directly_to_devtools_browser", func(t *testing.T) {
		var versionHits atomic.Int32
		var wsHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/json/version" {
				versionHits.Add(1)
				w.Header().Set("Content-Length", "0")
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.URL.Path == "/devtools/browser" {
				wsHits.Add(1)
				// Simulate user clicking Allow after a brief delay.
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
		defer srv.Close()

		ep, err := discovery.Discover(context.Background(), discovery.Options{
			GOOS:        "darwin",
			HomeDir:     t.TempDir(), // No DevToolsActivePort (mirrors TCC-blocked/missing profile)
			Browser:     discovery.BrowserAuto,
			FallbackURL: srv.URL,
		})
		if err != nil {
			t.Fatalf("Discover zero-TCC fallback failed: %v", err)
		}
		if ep.Source != "http-fallback-devtools-browser" || !ep.RequiresApproval || !strings.HasSuffix(ep.WSURL, "/devtools/browser") {
			t.Fatalf("unexpected endpoint: %+v", ep)
		}

		prx, err := proxy.New(proxy.Options{
			UpstreamWSURL:   ep.WSURL,
			UpstreamHTTPURL: ep.HTTPBaseURL,
			BrowserName:     ep.Browser,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer prx.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := prx.Connect(ctx); err != nil {
			t.Fatalf("Connect via /devtools/browser failed: %v", err)
		}
		if versionHits.Load() == 0 || wsHits.Load() == 0 {
			t.Fatalf("expected /json/version and /devtools/browser hits, got version=%d ws=%d", versionHits.Load(), wsHits.Load())
		}
		if !prx.Status().UpstreamConnected {
			t.Fatal("expected UpstreamConnected=true")
		}
	})

	t.Run("non_chrome_404_server_fails_immediately_with_ErrUpstreamEndpointStale", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		ep, err := discovery.Discover(context.Background(), discovery.Options{
			GOOS:        "darwin",
			HomeDir:     t.TempDir(),
			Browser:     discovery.BrowserAuto,
			FallbackURL: srv.URL,
		})
		if err != nil {
			t.Fatalf("Discover failed: %v", err)
		}
		prx, err := proxy.New(proxy.Options{UpstreamWSURL: ep.WSURL})
		if err != nil {
			t.Fatal(err)
		}
		defer prx.Close()

		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err = prx.Connect(ctx)
		if time.Since(start) > 2*time.Second {
			t.Fatalf("non-Chrome 404 server hung instead of failing immediately (%v)", time.Since(start))
		}
		if !errors.Is(err, proxy.ErrUpstreamEndpointStale) {
			t.Fatalf("expected ErrUpstreamEndpointStale on non-Chrome 404, got %v", err)
		}
		if errors.Is(err, proxy.ErrUpstreamApprovalDenied) {
			t.Fatalf("non-Chrome 404 must not be misclassified as ErrUpstreamApprovalDenied: %v", err)
		}
	})

	t.Run("unrelated_ws_returning_missing_or_null_targetInfos_rejected_with_ErrUpstreamInvalidProtocol", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			result any
		}{
			{name: "empty_object_missing_targetInfos", result: map[string]any{}},
			{name: "null_targetInfos", result: map[string]any{"targetInfos": nil}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
							respBytes, _ := json.Marshal(map[string]any{"id": req.ID, "result": tc.result})
							if err := conn.Write(r.Context(), websocket.MessageText, respBytes); err != nil {
								return
							}
						}
					}
					w.WriteHeader(http.StatusNotFound)
				}))
				defer srv.Close()

				ep, err := discovery.Discover(context.Background(), discovery.Options{
					GOOS:        "darwin",
					HomeDir:     t.TempDir(),
					Browser:     discovery.BrowserAuto,
					FallbackURL: srv.URL,
				})
				if err != nil {
					t.Fatalf("Discover failed: %v", err)
				}
				prx, err := proxy.New(proxy.Options{UpstreamWSURL: ep.WSURL})
				if err != nil {
					t.Fatal(err)
				}
				defer prx.Close()

				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				err = prx.Connect(ctx)
				if !errors.Is(err, proxy.ErrUpstreamInvalidProtocol) {
					t.Fatalf("expected ErrUpstreamInvalidProtocol for %s, got %v", tc.name, err)
				}
				if prx.Status().UpstreamConnected {
					t.Fatalf("expected UpstreamConnected=false after invalid %s response", tc.name)
				}
			})
		}
	})
}
