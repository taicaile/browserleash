package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/desktop/internal/platform"
	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/server"
)

func startFakeUpstreamWithCookieSpy(t *testing.T, storageCookiesCalled *atomic.Int32) (httpURL, wsURL string, cleanup func()) {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server

	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Browser":              "Chrome/136.0.0.0",
			"Protocol-Version":     "1.3",
			"webSocketDebuggerUrl": "ws" + strings.TrimPrefix(srv.URL, "http") + "/devtools/browser/spy",
		})
	})
	mux.HandleFunc("/devtools/browser/spy", func(w http.ResponseWriter, r *http.Request) {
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
			var req struct {
				ID     int64  `json:"id"`
				Method string `json:"method"`
			}
			if err := json.Unmarshal(data, &req); err != nil {
				continue
			}
			if strings.EqualFold(req.Method, "Storage.getCookies") {
				storageCookiesCalled.Add(1)
			}
			var res any
			switch req.Method {
			case "Browser.getVersion":
				res = map[string]any{"product": "Chrome/136.0.0.0", "protocolVersion": "1.3"}
			case "Target.setDiscoverTargets":
				res = map[string]any{}
			case "Target.getTargets":
				res = map[string]any{
					"targetInfos": []map[string]any{
						{"targetId": "t-safe", "type": "page", "title": "Example Docs", "url": "https://example.com/docs"},
						{"targetId": "t-private", "type": "page", "title": "Gmail Inbox", "url": "https://mail.google.com/mail/u/0/"},
					},
				}
			default:
				res = map[string]any{}
			}
			raw, _ := json.Marshal(map[string]any{"id": req.ID, "result": res})
			if err := conn.Write(r.Context(), websocket.MessageText, raw); err != nil {
				return
			}
		}
	})

	srv = httptest.NewServer(mux)
	return srv.URL, "ws" + strings.TrimPrefix(srv.URL, "http") + "/devtools/browser/spy", srv.Close
}

func TestController_RunShieldSelfTest_RealProxyAllowDenyAndHonestTraffic(t *testing.T) {
	var upstreamCookieCalls atomic.Int32
	httpURL, wsURL, closeUp := startFakeUpstreamWithCookieSpy(t, &upstreamCookieCalls)
	defer closeUp()

	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				Browser:     "chrome",
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	// 1. Disconnected must fail cleanly.
	if _, err := ctrl.RunShieldSelfTest(context.Background()); err == nil {
		t.Fatal("expected RunShieldSelfTest to fail when disconnected")
	}

	snap, err := ctrl.StartProxy(context.Background())
	if err != nil {
		t.Fatalf("StartProxy failed: %v", err)
	}
	if snap.ExternalAIRequests != 0 || snap.ActiveClients != 0 {
		t.Fatalf("expected 0 external AI requests and 0 active clients right after connect, got ext=%d clients=%d", snap.ExternalAIRequests, snap.ActiveClients)
	}

	// 2. Run live loopback shield self-test in default Auto (safe) mode.
	res, err := ctrl.RunShieldSelfTest(context.Background())
	if err != nil {
		t.Fatalf("RunShieldSelfTest failed: %v", err)
	}
	if !res.AllowedCheck || !res.BlockedCheck {
		t.Fatalf("expected both AllowedCheck and BlockedCheck true, got %+v", res)
	}
	if res.VisibleTargetCount != 1 {
		t.Fatalf("expected 1 visible target (mail.google.com filtered out), got %d", res.VisibleTargetCount)
	}
	if res.BlockedMethod != "Storage.getCookies" || res.DurationMS < 1 {
		t.Fatalf("unexpected self-test metadata: %+v", res)
	}
	if !strings.HasPrefix(res.Message, "Shield verified — safe reads allowed, credential theft blocked in ") {
		t.Fatalf("unexpected self-test message: %q", res.Message)
	}
	if upstreamCookieCalls.Load() != 0 {
		t.Fatalf("Storage.getCookies MUST NEVER reach upstream Chrome; got %d upstream calls", upstreamCookieCalls.Load())
	}

	// 3. Crucial honesty invariant: self-test MUST NOT increment external_ai_requests or active_clients.
	if res.Snapshot.ExternalAIRequests != 0 {
		t.Fatalf("self-test must NOT increment external_ai_requests, got %d", res.Snapshot.ExternalAIRequests)
	}
	if res.Snapshot.ActiveClients != 0 {
		t.Fatalf("self-test must NOT leave active_clients > 0, got %d", res.Snapshot.ActiveClients)
	}

	// 4. RecentActivity must contain BOTH real self-test entries tagged with source="self_test" and IsSelfTest=true.
	items := ctrl.RecentActivity(context.Background(), 20)
	var sawAllow, sawBlock bool
	for _, it := range items {
		if it.Action == "Checked open tabs" && it.BadgeKind == "allowed" && it.IsSelfTest && it.Source == audit.SourceSelfTest {
			sawAllow = true
		}
		if it.Action == "Blocked cookie read" && it.BadgeKind == "blocked" && it.IsSelfTest && it.Source == audit.SourceSelfTest {
			sawBlock = true
		}
	}
	if !sawAllow || !sawBlock {
		t.Fatalf("expected both self-test allow and block rows tagged IsSelfTest=true, got %+v", items)
	}

	// 5. Look Only and Ask First modes also pass without enqueuing a pending approval or touching external_ai_requests.
	for _, mode := range []string{ProtectionModeLookOnly, ProtectionModeAskRisky} {
		if _, err := ctrl.SetProtectionMode(context.Background(), mode); err != nil {
			t.Fatalf("SetProtectionMode(%s) failed: %v", mode, err)
		}
		mRes, err := ctrl.RunShieldSelfTest(context.Background())
		if err != nil {
			t.Fatalf("RunShieldSelfTest(%s) failed: %v", mode, err)
		}
		if !mRes.AllowedCheck || !mRes.BlockedCheck || len(mRes.Snapshot.PendingApprovals) != 0 {
			t.Fatalf("unexpected RunShieldSelfTest(%s) result: %+v", mode, mRes)
		}
		if mRes.Snapshot.ExternalAIRequests != 0 {
			t.Fatalf("self-test in %s must keep external_ai_requests=0, got %d", mode, mRes.Snapshot.ExternalAIRequests)
		}
	}

	// 6. Paused & Temporary Full Access must reject self-test cleanly without dialing upstream.
	if _, err := ctrl.PauseAI(context.Background()); err != nil {
		t.Fatalf("PauseAI failed: %v", err)
	}
	if _, err := ctrl.RunShieldSelfTest(context.Background()); err == nil {
		t.Fatal("expected RunShieldSelfTest to fail while paused")
	}
	if _, err := ctrl.ResumeAI(context.Background()); err != nil {
		t.Fatalf("ResumeAI failed: %v", err)
	}
	if _, err := ctrl.EnableTemporaryFullAccess(context.Background(), 5); err != nil {
		t.Fatalf("EnableTemporaryFullAccess failed: %v", err)
	}
	if _, err := ctrl.RunShieldSelfTest(context.Background()); err == nil {
		t.Fatal("expected RunShieldSelfTest to fail during Temporary Full Access")
	}
	if _, err := ctrl.DisableTemporaryFullAccess(context.Background()); err != nil {
		t.Fatalf("DisableTemporaryFullAccess failed: %v", err)
	}

	// 7. Spoofed X-BrowserLeash-Self-Test header from an untrusted external AI client MUST be treated
	// as real external traffic (increments external_ai_requests and logs IsSelfTest=false).
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, closeTr, err := dialLocalProxyWS(ctx, snap.ListenAddr, "", "spoofed-invalid-control-token")
	if err != nil {
		t.Fatalf("external WS dial failed: %v", err)
	}
	reply, err := sendCDPTestCall(ctx, conn, 42, "Target.getTargets", nil)
	_ = conn.Close(websocket.StatusNormalClosure, "done")
	closeTr()
	if err != nil || reply.Error != nil {
		t.Fatalf("external Target.getTargets failed: err=%v reply=%+v", err, reply)
	}

	afterExternal := ctrl.Status(context.Background())
	if afterExternal.ExternalAIRequests < 1 {
		t.Fatalf("expected external_ai_requests >= 1 after real external AI call, got %d", afterExternal.ExternalAIRequests)
	}
	latest := ctrl.RecentActivity(context.Background(), 5)
	if len(latest) == 0 || latest[0].Action != "Checked open tabs" || latest[0].IsSelfTest || latest[0].Source != "" {
		t.Fatalf("expected latest external Target.getTargets entry to have IsSelfTest=false & Source=\"\", got %+v", latest)
	}
}

func TestController_ExternalHTTPDiscoveryCountsAsLiveTraffic(t *testing.T) {
	var upstreamCookieCalls atomic.Int32
	httpURL, wsURL, closeUp := startFakeUpstreamWithCookieSpy(t, &upstreamCookieCalls)
	defer closeUp()

	notifiedExternal := make(chan StatusSnapshot, 4)
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				Browser:     "chrome",
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
			}, nil
		},
		OnChange: func(s StatusSnapshot) {
			if s.ExternalAIRequests > 0 {
				select {
				case notifiedExternal <- s:
				default:
				}
			}
		},
	})
	defer ctrl.Shutdown(context.Background())

	snap, err := ctrl.StartProxy(context.Background())
	if err != nil {
		t.Fatalf("StartProxy failed: %v", err)
	}
	if snap.ExternalAIRequests != 0 {
		t.Fatalf("expected 0 external requests initially, got %d", snap.ExternalAIRequests)
	}

	req, err := http.NewRequest(http.MethodGet, "http://"+snap.ListenAddr+"/json/version", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(server.SelfTestHeader, "wrong-token")
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET /json/version failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /json/version, got %d", resp.StatusCode)
	}

	select {
	case pushed := <-notifiedExternal:
		if pushed.ExternalAIRequests < 1 {
			t.Fatalf("expected pushed ExternalAIRequests >= 1, got %d", pushed.ExternalAIRequests)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected immediate OnChange notification on 0 -> 1 external AI traffic transition")
	}
}

func TestController_RunShieldSelfTest_RefusesWhenCustomPolicyDisablesDomainBlocking(t *testing.T) {
	var upstreamCookieCalls atomic.Int32
	httpURL, wsURL, closeUp := startFakeUpstreamWithCookieSpy(t, &upstreamCookieCalls)
	defer closeUp()

	stateDir := t.TempDir()
	policyPath := filepath.Join(stateDir, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte("use_default_deny_domains: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir:   stateDir,
		HomeDir:    t.TempDir(),
		PolicyPath: policyPath,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				Browser:     "chrome",
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	if _, err := ctrl.StartProxy(context.Background()); err != nil {
		t.Fatalf("StartProxy failed: %v", err)
	}
	if _, err := ctrl.RunShieldSelfTest(context.Background()); err == nil {
		t.Fatal("expected RunShieldSelfTest to fail safely when custom policy allows Storage.getCookies")
	}
	if upstreamCookieCalls.Load() != 0 {
		t.Fatalf("expected 0 upstream Storage.getCookies calls when custom policy disables blocking, got %d", upstreamCookieCalls.Load())
	}
}
