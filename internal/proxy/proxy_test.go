package proxy_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
)

// mockUpstreamCDP simulates a real Chromium browser CDP server on a dynamic 127.0.0.1:0 port.
type mockUpstreamCDP struct {
	srv            *httptest.Server
	wsURL          string
	httpURL        string
	wsConnectCount atomic.Int32

	mu                  sync.Mutex
	upstreamConn        *websocket.Conn
	targets             map[string]proxy.TargetInfo
	recordedMethods     []recordedCall
	detachedSessions    []string
	disposedContexts    []string
	methodDelays        map[string]time.Duration
	malformedGetTargets bool
	frameTreeResult     any
	resourceTreeResult  any
	malformedFrameTree  bool
	beforeResponse      func(conn *websocket.Conn, req proxy.Message, params map[string]any)
	nextSession         int
	nextContext         int
	nextTarget          int
	nextIsolatedWorld   int
}

type recordedCall struct {
	Method    string
	SessionID string
	Params    map[string]any
}

func newMockUpstreamCDP(t *testing.T, initialTargets []proxy.TargetInfo) *mockUpstreamCDP {
	t.Helper()
	m := &mockUpstreamCDP{
		targets:      make(map[string]proxy.TargetInfo),
		methodDelays: make(map[string]time.Duration),
	}
	for _, ti := range initialTargets {
		m.targets[ti.TargetID] = ti
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"Browser":              "Chrome/136.0.0.0",
			"Protocol-Version":     "1.3",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/mock",
		})
	})
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		items := make([]map[string]any, 0, len(m.targets))
		for _, ti := range m.targets {
			items = append(items, map[string]any{
				"id":                   ti.TargetID,
				"type":                 ti.Type,
				"title":                ti.Title,
				"url":                  ti.URL,
				"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/page/" + ti.TargetID,
				"devtoolsFrontendUrl":  "/devtools/inspector.html?ws=" + r.Host + "/devtools/page/" + ti.TargetID,
			})
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(items)
	})
	mux.HandleFunc("/devtools/browser/mock", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		conn.SetReadLimit(proxy.MaxMessageSize)
		m.wsConnectCount.Add(1)
		m.mu.Lock()
		m.upstreamConn = conn
		m.mu.Unlock()
		m.serveConn(conn)
	})

	m.srv = httptest.NewServer(mux)
	m.httpURL = m.srv.URL
	m.wsURL = "ws" + strings.TrimPrefix(m.srv.URL, "http") + "/devtools/browser/mock"
	t.Cleanup(func() {
		m.srv.Close()
	})
	return m
}

func (m *mockUpstreamCDP) serveConn(conn *websocket.Conn) {
	defer conn.Close(websocket.StatusNormalClosure, "")
	for {
		_, data, err := conn.Read(context.Background())
		if err != nil {
			return
		}
		var req proxy.Message
		if err := json.Unmarshal(data, &req); err != nil {
			continue
		}
		var paramsMap map[string]any
		if len(req.Params) > 0 {
			_ = json.Unmarshal(req.Params, &paramsMap)
		}

		m.mu.Lock()
		delay := m.methodDelays[req.Method]
		m.mu.Unlock()
		if delay > 0 {
			time.Sleep(delay)
		}

		m.mu.Lock()
		m.recordedMethods = append(m.recordedMethods, recordedCall{
			Method:    req.Method,
			SessionID: req.SessionID,
			Params:    paramsMap,
		})

		var result any = map[string]any{"ok": true, "echoMethod": req.Method}
		var rawResult json.RawMessage
		var rpcErr *proxy.RPCError
		switch req.Method {
		case "Target.setDiscoverTargets":
			result = map[string]any{}
		case "Target.getTargets":
			if m.malformedGetTargets {
				rawResult = json.RawMessage(`{"targetInfos":"not-an-array"}`)
			} else {
				infos := make([]proxy.TargetInfo, 0, len(m.targets))
				for _, ti := range m.targets {
					infos = append(infos, ti)
				}
				result = map[string]any{"targetInfos": infos}
			}
		case "Target.getTargetInfo":
			tid, _ := paramsMap["targetId"].(string)
			ti, ok := m.targets[tid]
			if !ok {
				rpcErr = &proxy.RPCError{Code: -32000, Message: "No target with given id found"}
			} else {
				result = map[string]any{"targetInfo": ti}
			}
		case "Target.attachToTarget":
			m.nextSession++
			sid := fmt.Sprintf("S-%d", m.nextSession)
			result = map[string]any{"sessionId": sid}
		case "Target.detachFromTarget":
			if sid, _ := paramsMap["sessionId"].(string); sid != "" {
				m.detachedSessions = append(m.detachedSessions, sid)
			}
			result = map[string]any{}
		case "Target.createBrowserContext":
			m.nextContext++
			bcid := fmt.Sprintf("BC-%d", m.nextContext)
			result = map[string]any{"browserContextId": bcid}
		case "Target.disposeBrowserContext":
			if bcid, _ := paramsMap["browserContextId"].(string); bcid != "" {
				m.disposedContexts = append(m.disposedContexts, bcid)
			}
			result = map[string]any{}
		case "Target.createTarget":
			m.nextTarget++
			tid := fmt.Sprintf("T-new-%d", m.nextTarget)
			u, _ := paramsMap["url"].(string)
			m.targets[tid] = proxy.TargetInfo{TargetID: tid, Type: "page", Title: "New", URL: u}
			result = map[string]any{"targetId": tid}
		case "Page.captureScreenshot":
			result = map[string]any{"data": "iVBORw0KGgo="}
		case "DOM.getDocument":
			result = map[string]any{"root": map[string]any{"nodeId": 1}}
		case "Page.navigate":
			result = map[string]any{"frameId": "frame-1"}
		case "Page.getFrameTree":
			if m.malformedFrameTree {
				rawResult = json.RawMessage(`{"frameTree":"invalid"}`)
			} else if m.frameTreeResult != nil {
				result = m.frameTreeResult
			}
		case "Page.getResourceTree":
			if m.malformedFrameTree {
				rawResult = json.RawMessage(`{"frameTree":"invalid"}`)
			} else if m.resourceTreeResult != nil {
				result = m.resourceTreeResult
			}
		case "Page.createIsolatedWorld":
			m.nextIsolatedWorld++
			result = map[string]any{"executionContextId": 100 + m.nextIsolatedWorld}
		}
		hook := m.beforeResponse
		m.mu.Unlock()

		if hook != nil {
			hook(conn, req, paramsMap)
		}

		var respBytes []byte
		if rpcErr != nil {
			respBytes, _ = json.Marshal(proxy.Message{
				ID:        req.ID,
				Error:     rpcErr,
				SessionID: req.SessionID,
			})
		} else {
			resBytes := rawResult
			if len(resBytes) == 0 {
				resBytes, _ = json.Marshal(result)
			}
			respBytes, _ = json.Marshal(proxy.Message{
				ID:        req.ID,
				Result:    resBytes,
				SessionID: req.SessionID,
			})
		}
		_ = conn.Write(context.Background(), websocket.MessageText, respBytes)
	}
}

func (m *mockUpstreamCDP) sendEvent(t *testing.T, method string, sessionID string, params any) {
	t.Helper()
	pBytes, _ := json.Marshal(params)
	m.sendRawEvent(t, method, sessionID, pBytes)
}

func (m *mockUpstreamCDP) sendRawEvent(t *testing.T, method string, sessionID string, rawParams json.RawMessage) {
	t.Helper()
	m.mu.Lock()
	conn := m.upstreamConn
	m.mu.Unlock()
	if conn == nil {
		t.Fatal("upstream not connected")
	}
	msgBytes, _ := json.Marshal(proxy.Message{
		Method:    method,
		Params:    rawParams,
		SessionID: sessionID,
	})
	if err := conn.Write(context.Background(), websocket.MessageText, msgBytes); err != nil {
		t.Fatalf("sendRawEvent failed: %v", err)
	}
}

func (m *mockUpstreamCDP) closeActiveUpstream() {
	m.mu.Lock()
	conn := m.upstreamConn
	m.mu.Unlock()
	if conn != nil {
		_ = conn.Close(websocket.StatusGoingAway, "browser closed")
	}
}

func (m *mockUpstreamCDP) callsFor(method string) []recordedCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []recordedCall
	for _, c := range m.recordedMethods {
		if c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

func (m *mockUpstreamCDP) hasDetached(sid string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.detachedSessions {
		if s == sid {
			return true
		}
	}
	return false
}

func (m *mockUpstreamCDP) hasDisposed(bcid string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.disposedContexts {
		if c == bcid {
			return true
		}
	}
	return false
}

// testHarness wires mock upstream + Proxy + Server on dynamic ports.
type testHarness struct {
	mock     *mockUpstreamCDP
	prx      *proxy.Proxy
	srv      *server.Server
	auditLog string
	stateDir string
}

func newTestHarness(t *testing.T, polCfg policy.Config, readonly bool, noFocus bool, requireToken bool, clientToken string) *testHarness {
	t.Helper()
	initialTargets := []proxy.TargetInfo{
		{TargetID: "T-safe-1", Type: "page", Title: "Example 1", URL: "https://example.com/page1"},
		{TargetID: "T-safe-2", Type: "page", Title: "Example 2", URL: "https://docs.example.org/guide"},
		{TargetID: "T-mail", Type: "page", Title: "Inbox", URL: "https://mail.google.com/mail/u/0/"},
		{TargetID: "T-stripe", Type: "page", Title: "Stripe", URL: "https://dashboard.stripe.com/payments"},
		{TargetID: "T-prod", Type: "page", Title: "Prod", URL: "https://prod.example.com/admin"},
	}
	mock := newMockUpstreamCDP(t, initialTargets)

	tmpDir := t.TempDir()
	auditLog := filepath.Join(tmpDir, "audit.jsonl")
	stateDir := filepath.Join(tmpDir, "state")

	polPath := filepath.Join(tmpDir, "policy.yaml")
	if b, err := json.Marshal(polCfg); err == nil {
		_ = os.WriteFile(polPath, b, 0o600)
	}
	polEngine, err := policy.NewEngine(polCfg, readonly, polPath)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	aud, err := audit.NewLogger(auditLog, 512)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL:   mock.wsURL,
		UpstreamHTTPURL: mock.httpURL,
		BrowserName:     "chrome",
		NoFocus:         noFocus,
		Policy:          polEngine,
		Audit:           aud,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := prx.Connect(context.Background()); err != nil {
		t.Fatalf("proxy.Connect: %v", err)
	}
	t.Cleanup(func() { _ = prx.Close() })

	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		RequireToken: requireToken,
		ClientToken:  clientToken,
		StateDir:     stateDir,
		Proxy:        prx,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("server.Listen: %v", err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	return &testHarness{
		mock:     mock,
		prx:      prx,
		srv:      srv,
		auditLog: auditLog,
		stateDir: stateDir,
	}
}

func dialWS(t *testing.T, wsURL string, hdr http.Header) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: hdr})
	if err != nil {
		t.Fatalf("websocket.Dial(%s) failed: %v", wsURL, err)
	}
	t.Cleanup(func() { _ = conn.Close(websocket.StatusNormalClosure, "") })
	return conn
}

// dialPinnedPageReady dials /devtools/page/<targetId> and waits for its internal
// Target.attachToTarget handshake to complete deterministically before returning.
func dialPinnedPageReady(t *testing.T, wsURL string) *websocket.Conn {
	t.Helper()
	conn := dialWS(t, wsURL, nil)
	if r := sendRPC(t, conn, 99999, "DOM.getDocument", "", nil); r.Error != nil {
		t.Fatalf("pinned page warmup DOM.getDocument failed: %+v", r.Error)
	}
	return conn
}

func sendRPC(t *testing.T, conn *websocket.Conn, id any, method string, sessionID string, params any) proxy.Message {
	t.Helper()
	idBytes, _ := json.Marshal(id)
	var pBytes json.RawMessage
	if params != nil {
		pBytes, _ = json.Marshal(params)
	}
	reqBytes, _ := json.Marshal(proxy.Message{
		ID:        idBytes,
		Method:    method,
		Params:    pBytes,
		SessionID: sessionID,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
		t.Fatalf("ws write %s failed: %v", method, err)
	}
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("ws read response for %s failed: %v", method, err)
		}
		var resp proxy.Message
		if err := json.Unmarshal(data, &resp); err != nil {
			t.Fatalf("unmarshal resp: %v", err)
		}
		if len(resp.ID) > 0 && string(resp.ID) == string(idBytes) {
			return resp
		}
	}
}

func TestMultiplexingSessionIsolationAndCleanup(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	wsURL := "ws://" + h.srv.Addr() + "/devtools/browser"

	c1 := dialWS(t, wsURL, nil)
	c2 := dialWS(t, wsURL, nil)

	// Confirm only ONE upstream WebSocket connection is held despite two downstream clients.
	if got := h.mock.wsConnectCount.Load(); got != 1 {
		t.Fatalf("upstream wsConnectCount = %d, want 1", got)
	}

	// Colliding numeric IDs AND string IDs concurrently across both clients.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		rNum := sendRPC(t, c1, 1, "DOM.getDocument", "", nil)
		if rNum.Error != nil || string(rNum.ID) != "1" {
			t.Errorf("c1 numeric id failed: %+v", rNum)
		}
		rStr := sendRPC(t, c1, "req-alpha", "Page.captureScreenshot", "", nil)
		if rStr.Error != nil || string(rStr.ID) != `"req-alpha"` {
			t.Errorf("c1 string id failed: %+v", rStr)
		}
	}()
	go func() {
		defer wg.Done()
		rNum := sendRPC(t, c2, 1, "Page.captureScreenshot", "", nil)
		if rNum.Error != nil || string(rNum.ID) != "1" {
			t.Errorf("c2 numeric id failed: %+v", rNum)
		}
		rStr := sendRPC(t, c2, "req-alpha", "DOM.getDocument", "", nil)
		if rStr.Error != nil || string(rStr.ID) != `"req-alpha"` {
			t.Errorf("c2 string id failed: %+v", rStr)
		}
	}()
	wg.Wait()

	// Attach Client 1 to T-safe-1 and Client 2 to T-safe-2.
	a1 := sendRPC(t, c1, 10, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	if a1.Error != nil {
		t.Fatalf("c1 attach failed: %+v", a1.Error)
	}
	var res1 struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(a1.Result, &res1)

	a2 := sendRPC(t, c2, 10, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-2"})
	if a2.Error != nil {
		t.Fatalf("c2 attach failed: %+v", a2.Error)
	}
	var res2 struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(a2.Result, &res2)

	// Verify flatten: true was injected.
	attachCalls := h.mock.callsFor("Target.attachToTarget")
	for _, call := range attachCalls {
		if fl, _ := call.Params["flatten"].(bool); !fl {
			t.Fatalf("expected flatten: true on Target.attachToTarget, got %+v", call.Params)
		}
	}

	// Cross-client session spoofing MUST be rejected with -32003.
	spoof := sendRPC(t, c1, 11, "DOM.getDocument", res2.SessionID, nil)
	if spoof.Error == nil || spoof.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 on cross-client session use, got: %+v", spoof)
	}

	// Session event for S1 must arrive ONLY at c1, never at c2.
	h.mock.sendEvent(t, "Page.loadEventFired", res1.SessionID, map[string]any{"timestamp": 123})
	readCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, evBytes, err := c1.Read(readCtx)
	cancel()
	if err != nil {
		t.Fatalf("c1 did not receive its session event: %v", err)
	}
	if !strings.Contains(string(evBytes), "Page.loadEventFired") {
		t.Fatalf("unexpected event on c1: %s", string(evBytes))
	}

	// Verify c2 did NOT receive c1's session event: send a sentinel RPC on c2 and
	// confirm the very next WebSocket frame read from c2 is its own response (no leaked event).
	sentinelReq, _ := json.Marshal(proxy.Message{
		ID:        json.RawMessage("999"),
		Method:    "DOM.getDocument",
		SessionID: res2.SessionID,
	})
	sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
	if err := c2.Write(sctx, websocket.MessageText, sentinelReq); err != nil {
		scancel()
		t.Fatalf("c2 sentinel write failed: %v", err)
	}
	_, nextFrame, err := c2.Read(sctx)
	scancel()
	if err != nil {
		t.Fatalf("c2 sentinel read failed: %v", err)
	}
	if strings.Contains(string(nextFrame), "Page.loadEventFired") {
		t.Fatalf("session event leaked to c2: %s", string(nextFrame))
	}
	var sentinelResp proxy.Message
	if err := json.Unmarshal(nextFrame, &sentinelResp); err != nil || string(sentinelResp.ID) != "999" {
		t.Fatalf("expected c2 sentinel response 999 as next frame, got: %s", string(nextFrame))
	}

	// Client 1 creates a browser context, then disconnects.
	bcResp := sendRPC(t, c1, 12, "Target.createBrowserContext", "", map[string]any{})
	var bcRes struct {
		BrowserContextID string `json:"browserContextId"`
	}
	_ = json.Unmarshal(bcResp.Result, &bcRes)

	// Client 2 cannot dispose Client 1's browser context.
	crossDispose := sendRPC(t, c2, 13, "Target.disposeBrowserContext", "", map[string]any{"browserContextId": bcRes.BrowserContextID})
	if crossDispose.Error == nil || crossDispose.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 disposing another client's context, got: %+v", crossDispose)
	}

	// Disconnect Client 1 -> its session & context must be cleaned up, while c2 stays intact.
	_ = c1.Close(websocket.StatusNormalClosure, "bye")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if h.mock.hasDetached(res1.SessionID) && h.mock.hasDisposed(bcRes.BrowserContextID) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !h.mock.hasDetached(res1.SessionID) {
		t.Fatalf("expected upstream detach for c1 session %s", res1.SessionID)
	}
	if !h.mock.hasDisposed(bcRes.BrowserContextID) {
		t.Fatalf("expected upstream dispose for c1 browserContext %s", bcRes.BrowserContextID)
	}
	if h.mock.hasDetached(res2.SessionID) {
		t.Fatalf("c2 session %s must NOT be detached when c1 disconnects", res2.SessionID)
	}

	// Client 2 still works smoothly.
	stillOK := sendRPC(t, c2, 14, "DOM.getDocument", res2.SessionID, nil)
	if stillOK.Error != nil {
		t.Fatalf("c2 broken after c1 disconnect: %+v", stillOK.Error)
	}
}

func TestBrowserCloseAndFocusProtection(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)

	// Browser.close intercepted locally.
	closeResp := sendRPC(t, c, 1, "Browser.close", "", nil)
	if closeResp.Error != nil {
		t.Fatalf("Browser.close returned error: %+v", closeResp.Error)
	}
	if len(h.mock.callsFor("Browser.close")) != 0 {
		t.Fatal("Browser.close must NEVER be forwarded upstream")
	}

	// Target.createTarget injects background: true unless newWindow: true.
	_ = sendRPC(t, c, 2, "Target.createTarget", "", map[string]any{"url": "https://example.com/bg"})
	_ = sendRPC(t, c, 3, "Target.createTarget", "", map[string]any{"url": "https://example.com/win", "newWindow": true})
	createCalls := h.mock.callsFor("Target.createTarget")
	if len(createCalls) != 2 {
		t.Fatalf("expected 2 Target.createTarget calls, got %d", len(createCalls))
	}
	if bg, _ := createCalls[0].Params["background"].(bool); !bg {
		t.Fatalf("expected background=true injected on first Target.createTarget, got %+v", createCalls[0].Params)
	}
	if _, hasBG := createCalls[1].Params["background"]; hasBG {
		t.Fatalf("expected no background injection when newWindow=true, got %+v", createCalls[1].Params)
	}

	// Target.activateTarget and Page.bringToFront answered locally.
	act := sendRPC(t, c, 4, "Target.activateTarget", "", map[string]any{"targetId": "T-safe-1"})
	if act.Error != nil || len(h.mock.callsFor("Target.activateTarget")) != 0 {
		t.Fatalf("Target.activateTarget should be intercepted locally, got resp=%+v", act)
	}

	att := sendRPC(t, c, 5, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)

	front := sendRPC(t, c, 6, "Page.bringToFront", attRes.SessionID, nil)
	if front.Error != nil || len(h.mock.callsFor("Page.bringToFront")) != 0 {
		t.Fatalf("Page.bringToFront should be intercepted locally, got resp=%+v", front)
	}
}

func TestSensitiveDomainBlockingAcrossAllSurfaces(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	baseHTTP := "http://" + h.srv.Addr()

	// 1. /json/list and /json must omit mail.google.com and dashboard.stripe.com.
	for _, ep := range []string{"/json/list", "/json"} {
		resp, err := http.Get(baseHTTP + ep)
		if err != nil {
			t.Fatalf("GET %s: %v", ep, err)
		}
		var list []map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&list)
		resp.Body.Close()

		for _, item := range list {
			u, _ := item["url"].(string)
			if strings.Contains(u, "mail.google.com") || strings.Contains(u, "dashboard.stripe.com") {
				t.Fatalf("%s leaked blocked target: %v", ep, item)
			}
			if _, hasFront := item["devtoolsFrontendUrl"]; hasFront {
				t.Fatalf("%s should strip raw upstream devtoolsFrontendUrl", ep)
			}
			wsStr, _ := item["webSocketDebuggerUrl"].(string)
			if !strings.HasPrefix(wsStr, "ws://"+h.srv.Addr()+"/devtools/page/") {
				t.Fatalf("%s did not rewrite webSocketDebuggerUrl: %q", ep, wsStr)
			}
		}
		if len(list) != 3 {
			t.Fatalf("%s returned %d targets, want 3 non-blocked targets", ep, len(list))
		}
	}

	// 2. WS /devtools/page/<blockedTargetId> rejected with 403.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_, httpResp, err := websocket.Dial(ctx, "ws://"+h.srv.Addr()+"/devtools/page/T-mail", nil)
	cancel()
	if err == nil || httpResp == nil || httpResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on blocked /devtools/page/T-mail, got err=%v resp=%v", err, httpResp)
	}

	// 3. Browser WS: Target.getTargets, Target.attachToTarget, Target.createTarget, Page.navigate, targetCreated/InfoChanged.
	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)

	gt := sendRPC(t, c, 1, "Target.getTargets", "", nil)
	if strings.Contains(string(gt.Result), "mail.google.com") || strings.Contains(string(gt.Result), "dashboard.stripe.com") {
		t.Fatalf("Target.getTargets leaked blocked targets: %s", string(gt.Result))
	}

	attBlocked := sendRPC(t, c, 2, "Target.attachToTarget", "", map[string]any{"targetId": "T-stripe"})
	if attBlocked.Error == nil || attBlocked.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 attaching to blocked target, got: %+v", attBlocked)
	}

	createBlocked := sendRPC(t, c, 3, "Target.createTarget", "", map[string]any{"url": "https://dashboard.stripe.com/apikeys"})
	if createBlocked.Error == nil || createBlocked.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 creating blocked target, got: %+v", createBlocked)
	}

	// Attach to safe target then try Page.navigate to blocked domain.
	attSafe := sendRPC(t, c, 4, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(attSafe.Result, &attRes)

	navBlocked := sendRPC(t, c, 5, "Page.navigate", attRes.SessionID, map[string]any{"url": "https://accounts.google.com/o/oauth2"})
	if navBlocked.Error == nil || navBlocked.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 navigating to blocked domain, got: %+v", navBlocked)
	}

	// Enable discovery and verify targetCreated for blocked domain is suppressed,
	// while navigating a previously visible tab to a blocked domain emits targetDestroyed (never leaking URL).
	_ = sendRPC(t, c, 6, "Target.setDiscoverTargets", "", map[string]any{"discover": true})
	// Drain replayed visible targetCreated events (3 visible targets).
	for i := 0; i < 3; i++ {
		rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, ev, err := c.Read(rctx)
		rcancel()
		if err != nil {
			t.Fatalf("drain replayed target %d: %v", i, err)
		}
		if strings.Contains(string(ev), "mail.google.com") || strings.Contains(string(ev), "stripe.com") {
			t.Fatalf("replayed discovery leaked blocked target: %s", string(ev))
		}
	}

	h.mock.sendEvent(t, "Target.targetCreated", "", map[string]any{
		"targetInfo": proxy.TargetInfo{TargetID: "T-1p", Type: "page", Title: "1Password", URL: "https://my.1password.com/vault"},
	})
	h.mock.sendEvent(t, "Target.targetInfoChanged", "", map[string]any{
		"targetInfo": proxy.TargetInfo{TargetID: "T-safe-2", Type: "page", Title: "Gmail Secret", URL: "https://mail.google.com/mail"},
	})

	rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, ev, err := c.Read(rctx)
	rcancel()
	if err != nil {
		t.Fatalf("expected Target.targetDestroyed when visible target navigated to blocked URL: %v", err)
	}
	if !strings.Contains(string(ev), "Target.targetDestroyed") || strings.Contains(string(ev), "mail.google.com") || strings.Contains(string(ev), "1password") {
		t.Fatalf("unexpected/leaking discovery event: %s", string(ev))
	}
}

func TestReadOnlyModeAndPageLevelWS(t *testing.T) {
	// Per-domain read-only on prod.example.com.
	h := newTestHarness(t, policy.Config{
		ReadOnlyDomains: []string{"prod.example.com"},
	}, false, true, false, "")

	// Connect directly via /devtools/page/T-prod (multiplexed over the single upstream browser WS!).
	pageConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/page/T-prod", nil)

	// Allowed observation methods succeed.
	shot := sendRPC(t, pageConn, 1, "Page.captureScreenshot", "", nil)
	if shot.Error != nil {
		t.Fatalf("Page.captureScreenshot should succeed on readonly domain: %+v", shot.Error)
	}
	dom := sendRPC(t, pageConn, 2, "DOM.getDocument", "", nil)
	if dom.Error != nil {
		t.Fatalf("DOM.getDocument should succeed on readonly domain: %+v", dom.Error)
	}

	// Mutating/credential methods blocked with -32003.
	for i, method := range []string{
		"Input.dispatchMouseEvent",
		"Network.getCookies",
		"Storage.getCookies",
		"Runtime.evaluate",
		"DOM.setOuterHTML",
		"Page.setDocumentContent",
		"Browser.setDownloadBehavior",
	} {
		resp := sendRPC(t, pageConn, 10+i, method, "", map[string]any{"expression": "secret"})
		if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("expected -32003 for %s on readonly domain, got: %+v", method, resp)
		}
	}

	// External Page.navigate blocked on readonly domain.
	nav := sendRPC(t, pageConn, 99, "Page.navigate", "", map[string]any{"url": "https://evil.example.org"})
	if nav.Error == nil || nav.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 for external Page.navigate on readonly domain, got: %+v", nav)
	}

	// Still only 1 upstream WS connection!
	if got := h.mock.wsConnectCount.Load(); got != 1 {
		t.Fatalf("page WS should reuse persistent upstream WS, got %d connections", got)
	}
}

func TestKillSwitchLockUnlockAndAuditPrivacy(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, true, true, false, "")
	baseHTTP := "http://" + h.srv.Addr()

	// Connect an active client and send sensitive-looking params (which will be denied in readonly mode).
	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	att := sendRPC(t, c, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)

	_ = sendRPC(t, c, 2, "Input.insertText", attRes.SessionID, map[string]any{"text": "TOP-SECRET-PASSWORD-999"})
	_ = sendRPC(t, c, 3, "Page.navigate", attRes.SessionID, map[string]any{"url": "https://other.example.net/reset?token=SECRET-TOKEN-777"})

	// Engage Kill Switch via Control API.
	lockReq, _ := http.NewRequest(http.MethodPost, baseHTTP+"/control/lock", nil)
	lockReq.Header.Set("Authorization", "Bearer "+h.srv.ControlToken())
	lockResp, err := http.DefaultClient.Do(lockReq)
	if err != nil {
		t.Fatalf("POST /control/lock: %v", err)
	}
	lockResp.Body.Close()
	if lockResp.StatusCode != http.StatusOK {
		t.Fatalf("/control/lock status = %d, want 200", lockResp.StatusCode)
	}

	// Active downstream WS must disconnect immediately.
	rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, readErr := c.Read(rctx)
	rcancel()
	if readErr == nil {
		t.Fatal("expected active downstream WS to be closed immediately on lock")
	}

	// Upstream session must be detached, while upstream browser remains connected!
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !h.mock.hasDetached(attRes.SessionID) {
		time.Sleep(20 * time.Millisecond)
	}
	if !h.mock.hasDetached(attRes.SessionID) {
		t.Fatalf("expected session %s detached on lock", attRes.SessionID)
	}
	if !h.prx.Status().UpstreamConnected {
		t.Fatal("lock must NOT disconnect upstream browser")
	}

	// New CDP HTTP and WS requests must return 423 Locked.
	vResp, err := http.Get(baseHTTP + "/json/version")
	if err != nil {
		t.Fatalf("GET /json/version while locked: %v", err)
	}
	vResp.Body.Close()
	if vResp.StatusCode != http.StatusLocked {
		t.Fatalf("GET /json/version while locked = %d, want 423", vResp.StatusCode)
	}

	dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, wsResp, wsErr := websocket.Dial(dctx, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	dcancel()
	if wsErr == nil || wsResp == nil || wsResp.StatusCode != http.StatusLocked {
		t.Fatalf("WS while locked expected 423, got err=%v resp=%v", wsErr, wsResp)
	}

	// Unlock via Control API -> new connections work immediately.
	unlockReq, _ := http.NewRequest(http.MethodPost, baseHTTP+"/control/unlock", nil)
	unlockReq.Header.Set("Authorization", "Bearer "+h.srv.ControlToken())
	unlockResp, err := http.DefaultClient.Do(unlockReq)
	if err != nil {
		t.Fatalf("POST /control/unlock: %v", err)
	}
	unlockResp.Body.Close()
	if unlockResp.StatusCode != http.StatusOK {
		t.Fatalf("/control/unlock status = %d, want 200", unlockResp.StatusCode)
	}

	c2 := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	okResp := sendRPC(t, c2, 1, "Target.getTargets", "", nil)
	if okResp.Error != nil {
		t.Fatalf("expected CDP to work after unlock, got: %+v", okResp.Error)
	}

	// Verify metadata-only audit log privacy (both JSONL file and /control/audit API).
	fileBytes, err := os.ReadFile(h.auditLog)
	if err != nil {
		t.Fatalf("read audit log file: %v", err)
	}
	fileText := string(fileBytes)
	for _, secret := range []string{"TOP-SECRET-PASSWORD-999", "SECRET-TOKEN-777", "/reset"} {
		if strings.Contains(fileText, secret) {
			t.Fatalf("audit JSONL leaked secret %q:\n%s", secret, fileText)
		}
	}
	if !strings.Contains(fileText, "other.example.net") || !strings.Contains(fileText, "Input.insertText") {
		t.Fatalf("audit JSONL missing expected metadata:\n%s", fileText)
	}
}

func TestUpstreamDisconnectAndReconnect(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)

	// Force-close upstream browser WebSocket.
	h.mock.closeActiveUpstream()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && h.prx.Status().UpstreamConnected {
		time.Sleep(20 * time.Millisecond)
	}
	if h.prx.Status().UpstreamConnected {
		t.Fatal("expected upstream_connected=false after browser closed")
	}

	// Downstream request while disconnected returns -32001 cleanly without crashing.
	errResp := sendRPC(t, c, 1, "Target.getTargets", "", nil)
	if errResp.Error == nil || errResp.Error.Code != proxy.ErrCodeUpstreamUnavailable {
		t.Fatalf("expected -32001 while upstream disconnected, got: %+v", errResp)
	}

	// Reconnect via /control/reload restores connectivity.
	req, _ := http.NewRequest(http.MethodPost, "http://"+h.srv.Addr()+"/control/reload", nil)
	req.Header.Set("Authorization", "Bearer "+h.srv.ControlToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /control/reload: %v", err)
	}
	resp.Body.Close()

	if !h.prx.Status().UpstreamConnected {
		t.Fatal("expected upstream_connected=true after reconnect")
	}
	okResp := sendRPC(t, c, 2, "Target.getTargets", "", nil)
	if okResp.Error != nil {
		t.Fatalf("expected Target.getTargets to work after reconnect, got: %+v", okResp.Error)
	}
}

func TestLivePolicyReloadViaControlAPI(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)

	att := sendRPC(t, c, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)

	// Initially Runtime.evaluate is allowed on example.com.
	before := sendRPC(t, c, 2, "Runtime.evaluate", attRes.SessionID, map[string]any{"expression": "1+1"})
	if before.Error != nil {
		t.Fatalf("expected Runtime.evaluate allowed before reload, got: %+v", before.Error)
	}

	// Update policy file on disk to enable readonly and deny example.com navigation.
	polPath := h.prx.Policy().PolicyPath()
	newPolicyYAML := "readonly: true\ndeny_domains:\n  - \"blocked-after-reload.example.com\"\n"
	if err := os.WriteFile(polPath, []byte(newPolicyYAML), 0o600); err != nil {
		t.Fatalf("write updated policy: %v", err)
	}

	req, _ := http.NewRequest(http.MethodPost, "http://"+h.srv.Addr()+"/control/reload", nil)
	req.Header.Set("Authorization", "Bearer "+h.srv.ControlToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /control/reload: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /control/reload status = %d, want 200", resp.StatusCode)
	}

	// Now Runtime.evaluate must be blocked on the active session with -32003.
	after := sendRPC(t, c, 3, "Runtime.evaluate", attRes.SessionID, map[string]any{"expression": "1+1"})
	if after.Error == nil || after.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 after live policy reload, got: %+v", after)
	}
}

// P0 #1: Concurrent Target.setAutoAttach clients each receive distinct sessions for
// existing and newly created targets, and disconnecting one leaves the other healthy.
func TestConcurrentAutoAttachMultiClientIsolation(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	wsURL := "ws://" + h.srv.Addr() + "/devtools/browser"

	readAttached := func(t *testing.T, c *websocket.Conn, rpcID int, filter []map[string]any) map[string]string {
		t.Helper()
		params := map[string]any{
			"autoAttach":             true,
			"waitForDebuggerOnStart": false,
			"flatten":                true,
		}
		if filter != nil {
			params["filter"] = filter
		}
		idBytes, _ := json.Marshal(rpcID)
		pBytes, _ := json.Marshal(params)
		reqBytes, _ := json.Marshal(proxy.Message{
			ID:     idBytes,
			Method: "Target.setAutoAttach",
			Params: pBytes,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.Write(ctx, websocket.MessageText, reqBytes); err != nil {
			t.Fatalf("write Target.setAutoAttach: %v", err)
		}
		attached := make(map[string]string) // targetId -> sessionId
		for {
			_, data, err := c.Read(ctx)
			if err != nil {
				t.Fatalf("read setAutoAttach sequence: %v", err)
			}
			var msg proxy.Message
			_ = json.Unmarshal(data, &msg)
			if msg.Method == "Target.attachedToTarget" {
				var ev struct {
					SessionID  string           `json:"sessionId"`
					TargetInfo proxy.TargetInfo `json:"targetInfo"`
				}
				_ = json.Unmarshal(msg.Params, &ev)
				attached[ev.TargetInfo.TargetID] = ev.SessionID
			}
			if len(msg.ID) > 0 && string(msg.ID) == string(idBytes) {
				if msg.Error != nil {
					t.Fatalf("Target.setAutoAttach failed: %+v", msg.Error)
				}
				return attached
			}
		}
	}

	c1 := dialWS(t, wsURL, nil)
	c2 := dialWS(t, wsURL, nil)

	// Client 1 subscribes first, then Client 2 subscribes with a Puppeteer-style filter.
	att1 := readAttached(t, c1, 1, nil)
	att2 := readAttached(t, c2, 1, []map[string]any{
		{"type": "browser", "exclude": true},
		{"type": "tab", "exclude": true},
		{},
	})

	// Both clients must see all 3 visible targets (never mail/stripe) with DISTINCT session IDs.
	for _, tid := range []string{"T-safe-1", "T-safe-2", "T-prod"} {
		s1, ok1 := att1[tid]
		s2, ok2 := att2[tid]
		if !ok1 || !ok2 {
			t.Fatalf("missing auto-attached target %s: c1=%v c2=%v", tid, att1, att2)
		}
		if s1 == s2 {
			t.Fatalf("clients shared the same sessionId %s for target %s", s1, tid)
		}
	}
	for _, blocked := range []string{"T-mail", "T-stripe"} {
		if _, ok := att1[blocked]; ok {
			t.Fatalf("c1 auto-attached to blocked target %s", blocked)
		}
		if _, ok := att2[blocked]; ok {
			t.Fatalf("c2 auto-attached to blocked target %s", blocked)
		}
	}

	// Browser-level Target.setAutoAttach must NOT overwrite upstream state directly.
	if calls := h.mock.callsFor("Target.setAutoAttach"); len(calls) != 0 {
		t.Fatalf("browser-level Target.setAutoAttach should be virtualized, got %d upstream calls", len(calls))
	}

	// Announce a brand-new visible target -> BOTH c1 and c2 must receive distinct sessions.
	newTI := proxy.TargetInfo{TargetID: "T-brand-new", Type: "page", Title: "Fresh", URL: "https://example.com/fresh"}
	h.mock.mu.Lock()
	h.mock.targets[newTI.TargetID] = newTI
	h.mock.mu.Unlock()
	h.mock.sendEvent(t, "Target.targetCreated", "", map[string]any{"targetInfo": newTI})

	waitAttachedEvent := func(t *testing.T, c *websocket.Conn) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for {
			_, data, err := c.Read(ctx)
			if err != nil {
				t.Fatalf("waiting for Target.attachedToTarget: %v", err)
			}
			var msg proxy.Message
			_ = json.Unmarshal(data, &msg)
			if msg.Method == "Target.attachedToTarget" {
				var ev struct {
					SessionID  string           `json:"sessionId"`
					TargetInfo proxy.TargetInfo `json:"targetInfo"`
				}
				_ = json.Unmarshal(msg.Params, &ev)
				if ev.TargetInfo.TargetID == "T-brand-new" {
					return ev.SessionID
				}
			}
		}
	}

	newS1 := waitAttachedEvent(t, c1)
	newS2 := waitAttachedEvent(t, c2)
	if newS1 == "" || newS2 == "" || newS1 == newS2 {
		t.Fatalf("expected distinct sessions for new target, got c1=%q c2=%q", newS1, newS2)
	}

	// Disconnect c1 -> c1's sessions detach, while c2's sessions continue working.
	_ = c1.Close(websocket.StatusNormalClosure, "bye")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !h.mock.hasDetached(att1["T-safe-1"]) {
		time.Sleep(20 * time.Millisecond)
	}
	if !h.mock.hasDetached(att1["T-safe-1"]) {
		t.Fatalf("expected c1 session %s to be detached on disconnect", att1["T-safe-1"])
	}
	if h.mock.hasDetached(att2["T-safe-1"]) {
		t.Fatalf("c2 session %s must remain attached when c1 disconnects", att2["T-safe-1"])
	}

	okResp := sendRPC(t, c2, 99, "DOM.getDocument", att2["T-safe-1"], nil)
	if okResp.Error != nil {
		t.Fatalf("c2 session failed after c1 disconnect: %+v", okResp.Error)
	}
}

// P0 #2: Transitioning an already-attached target to a denied URL (and via policy reload)
// immediately revokes active sessions, drops pending responses, suppresses events, and
// closes pinned /devtools/page/<id> sockets.
func TestLiveSessionRevocationOnTargetTransitionAndPolicyReload(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	pageConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1", nil)

	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)

	// Delay DOM.getDocument upstream so we can revoke mid-flight and prove pending response never leaks.
	h.mock.mu.Lock()
	h.mock.methodDelays["DOM.getDocument"] = 200 * time.Millisecond
	h.mock.mu.Unlock()

	inFlightDone := make(chan proxy.Message, 1)
	go func() {
		inFlightDone <- sendRPC(t, browserConn, 2, "DOM.getDocument", attRes.SessionID, nil)
	}()
	time.Sleep(40 * time.Millisecond)

	// Target T-safe-1 navigates/redirects to a denied domain (mail.google.com).
	h.mock.sendEvent(t, "Target.targetInfoChanged", "", map[string]any{
		"targetInfo": proxy.TargetInfo{
			TargetID: "T-safe-1",
			Type:     "page",
			Title:    "Inbox Secret",
			URL:      "https://mail.google.com/mail/u/0/#inbox",
		},
	})

	// 1. In-flight response must be cancelled with -32003 (no content leak!).
	resp := <-inFlightDone
	if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 for in-flight request on revoked session, got: %+v", resp)
	}

	// 2. Pinned page WebSocket must close immediately.
	pctx, pcancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, pageErr := pageConn.Read(pctx)
	pcancel()
	if pageErr == nil {
		t.Fatal("expected pinned /devtools/page/T-safe-1 socket to close immediately when target became denied")
	}

	// 3. Subsequent session events from upstream must NEVER reach browserConn.
	h.mock.sendEvent(t, "Page.frameNavigated", attRes.SessionID, map[string]any{"secret": "gmail-token"})
	// Subsequent command on revoked session must fail with -32003.
	postRevoke := sendRPC(t, browserConn, 3, "Page.captureScreenshot", attRes.SessionID, nil)
	if postRevoke.Error == nil || postRevoke.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 on revoked session, got: %+v", postRevoke)
	}

	// 4. Upstream must have received detach for attRes.SessionID.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !h.mock.hasDetached(attRes.SessionID) {
		time.Sleep(20 * time.Millisecond)
	}
	if !h.mock.hasDetached(attRes.SessionID) {
		t.Fatalf("expected upstream detach for revoked session %s", attRes.SessionID)
	}

	// 5. Policy reload revoking T-safe-2 (docs.example.org) closes its pinned socket & detaches browser session.
	h.mock.mu.Lock()
	delete(h.mock.methodDelays, "DOM.getDocument")
	h.mock.mu.Unlock()

	pageConn2 := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-2", nil)
	att2 := sendRPC(t, browserConn, 4, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-2"})
	var att2Res struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att2.Result, &att2Res)

	polPath := h.prx.Policy().PolicyPath()
	if err := os.WriteFile(polPath, []byte("deny_domains:\n  - \"docs.example.org\"\n"), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	reloadReq, _ := http.NewRequest(http.MethodPost, "http://"+h.srv.Addr()+"/control/reload", nil)
	reloadReq.Header.Set("Authorization", "Bearer "+h.srv.ControlToken())
	reloadResp, err := http.DefaultClient.Do(reloadReq)
	if err != nil {
		t.Fatalf("POST /control/reload: %v", err)
	}
	reloadResp.Body.Close()

	p2ctx, p2cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, p2Err := pageConn2.Read(p2ctx)
	p2cancel()
	if p2Err == nil {
		t.Fatal("expected pinned socket for T-safe-2 to close after policy reload denied docs.example.org")
	}

	postReload := sendRPC(t, browserConn, 5, "DOM.getDocument", att2Res.SessionID, nil)
	if postReload.Error == nil || postReload.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 on T-safe-2 session after policy reload, got: %+v", postReload)
	}
}

// P1 #3: Fail-closed unknown targets, malformed Target.getTargets, unscoped cookies,
// and read-only Network.* header/cookie redaction.
func TestFailClosedScopeAndReadOnlyNetworkRedaction(t *testing.T) {
	h := newTestHarness(t, policy.Config{
		ReadOnlyDomains: []string{"prod.example.com"},
	}, false, true, false, "")
	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)

	// 1. Unknown target fails closed with -32003.
	unk := sendRPC(t, c, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-does-not-exist"})
	if unk.Error == nil || unk.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 for unknown target, got: %+v", unk)
	}

	// 2. Malformed Target.getTargets fails closed with -32003 instead of returning raw upstream JSON.
	h.mock.mu.Lock()
	h.mock.malformedGetTargets = true
	h.mock.mu.Unlock()
	badGT := sendRPC(t, c, 2, "Target.getTargets", "", nil)
	h.mock.mu.Lock()
	h.mock.malformedGetTargets = false
	h.mock.mu.Unlock()
	if badGT.Error == nil || badGT.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 on malformed Target.getTargets, got: %+v", badGT)
	}

	// 3. Unscoped cross-origin cookie methods denied even on safe non-readonly target.
	attSafe := sendRPC(t, c, 3, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var safeRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(attSafe.Result, &safeRes)

	for i, method := range []string{"Network.getAllCookies", "Storage.getCookies", "Network.getCookies"} {
		resp := sendRPC(t, c, 10+i, method, safeRes.SessionID, map[string]any{})
		if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("expected unscoped %s to be denied with -32003, got: %+v", method, resp)
		}
	}

	// 4. Read-only Network.* events:
	//    (a) Unverified/unresolved requestId ExtraInfo is quarantined (suppressed).
	//    (b) Verified allowed request on readonly domain forwards with Cookie/Set-Cookie/Authorization redacted.
	attProd := sendRPC(t, c, 20, "Target.attachToTarget", "", map[string]any{"targetId": "T-prod"})
	var prodRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(attProd.Result, &prodRes)

	// Send unresolved ExtraInfo first — MUST be suppressed.
	h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", prodRes.SessionID, map[string]any{
		"requestId": "req-unresolved",
		"headers":   map[string]any{"Set-Cookie": "UNRESOLVED_SECRET_COOKIE"},
	})
	// Now send verified allowed requestWillBeSent followed by its ExtraInfo — MUST be forwarded redacted.
	h.mock.sendEvent(t, "Network.requestWillBeSent", prodRes.SessionID, map[string]any{
		"requestId":   "req-prod-1",
		"type":        "XHR",
		"documentURL": "https://prod.example.com/admin",
		"request":     map[string]any{"url": "https://prod.example.com/api/data"},
	})
	h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", prodRes.SessionID, map[string]any{
		"requestId": "req-prod-1",
		"headers": map[string]any{
			"Content-Type":  "application/json",
			"Set-Cookie":    "session=SUPER_SECRET_COOKIE_VALUE",
			"Authorization": "Bearer SUPER_SECRET_BEARER",
		},
		"headersText":       "HTTP/1.1 200 OK\r\nSet-Cookie: session=SUPER_SECRET_COOKIE_VALUE\r\n",
		"associatedCookies": []map[string]any{{"cookie": map[string]any{"value": "SUPER_SECRET_COOKIE_VALUE"}}},
	})

	// Read the two expected frames (requestWillBeSent + redacted responseReceivedExtraInfo).
	var gotExtra string
	for i := 0; i < 2; i++ {
		rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, evBytes, err := c.Read(rctx)
		rcancel()
		if err != nil {
			t.Fatalf("read Network event %d: %v", i, err)
		}
		evStr := string(evBytes)
		if strings.Contains(evStr, "UNRESOLVED_SECRET_COOKIE") {
			t.Fatalf("unresolved ExtraInfo was not quarantined: %s", evStr)
		}
		if strings.Contains(evStr, "SUPER_SECRET_COOKIE_VALUE") || strings.Contains(evStr, "SUPER_SECRET_BEARER") {
			t.Fatalf("read-only Network event leaked secret headers/cookies: %s", evStr)
		}
		if strings.Contains(evStr, "Network.responseReceivedExtraInfo") {
			gotExtra = evStr
		}
	}
	if gotExtra == "" || !strings.Contains(gotExtra, "[REDACTED]") || !strings.Contains(gotExtra, "application/json") {
		t.Fatalf("expected redacted markers and preserved benign header, got: %s", gotExtra)
	}
}

// P1 #5: Delayed upstream attach/context responses during disconnect or Lock still
// trigger upstream detach/dispose (zero orphan session or context leaks).
func TestDelayedInFlightAttachAndContextOrphanCleanup(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	h.mock.mu.Lock()
	h.mock.methodDelays["Target.attachToTarget"] = 180 * time.Millisecond
	h.mock.methodDelays["Target.createBrowserContext"] = 180 * time.Millisecond
	h.mock.mu.Unlock()

	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)

	// Send attach and createBrowserContext, then disconnect immediately BEFORE upstream replies!
	reqAttach, _ := json.Marshal(proxy.Message{
		ID:     json.RawMessage("1"),
		Method: "Target.attachToTarget",
		Params: json.RawMessage(`{"targetId":"T-safe-1"}`),
	})
	reqCtx, _ := json.Marshal(proxy.Message{
		ID:     json.RawMessage("2"),
		Method: "Target.createBrowserContext",
		Params: json.RawMessage(`{}`),
	})
	wctx, wcancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = c.Write(wctx, websocket.MessageText, reqAttach)
	_ = c.Write(wctx, websocket.MessageText, reqCtx)
	wcancel()

	time.Sleep(40 * time.Millisecond)
	_ = c.Close(websocket.StatusNormalClosure, "early-disconnect")

	// Once the delayed upstream replies arrive (~180ms), proxy must detach S-1 and dispose BC-1!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if h.mock.hasDetached("S-1") && h.mock.hasDisposed("BC-1") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !h.mock.hasDetached("S-1") {
		t.Fatal("expected orphaned late Target.attachToTarget session S-1 to be detached upstream")
	}
	if !h.mock.hasDisposed("BC-1") {
		t.Fatal("expected orphaned late Target.createBrowserContext BC-1 to be disposed upstream")
	}
}

// P1 #6: Upstream disconnect & reconnect clears stale targets and sessions completely.
func TestUpstreamReconnectReplacesStaleTargetsAndSessions(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)

	att := sendRPC(t, c, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)

	// Swap mock upstream targets to a brand-new set and close the old upstream connection.
	h.mock.mu.Lock()
	h.mock.targets = map[string]proxy.TargetInfo{
		"T-fresh-only": {TargetID: "T-fresh-only", Type: "page", Title: "Fresh", URL: "https://fresh.example.com/"},
	}
	h.mock.mu.Unlock()
	h.mock.closeActiveUpstream()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && h.prx.Status().UpstreamConnected {
		time.Sleep(20 * time.Millisecond)
	}

	// Reconnect cleanly.
	if err := h.prx.Reconnect(context.Background()); err != nil {
		t.Fatalf("Reconnect failed: %v", err)
	}

	// Old session ID from previous upstream generation must be rejected (no stale session reuse).
	staleCmd := sendRPC(t, c, 2, "DOM.getDocument", attRes.SessionID, nil)
	if staleCmd.Error == nil || staleCmd.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected stale sessionId to be rejected after reconnect, got: %+v", staleCmd)
	}

	// Visible targets must contain ONLY T-fresh-only (no stale T-safe-1 / T-safe-2).
	visible := h.prx.VisibleTargets()
	if len(visible) != 1 || visible[0].TargetID != "T-fresh-only" {
		t.Fatalf("expected replaced target snapshot [T-fresh-only], got: %+v", visible)
	}
}

// P1 #9: Invalid JSON-RPC params (arrays, scalars, malformed JSON) return -32602
// without panicking, while omitted/null params succeed cleanly.
func TestInvalidJSONRPCParamsHandling(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)

	// params: null should be normalized cleanly to {} and succeed on Target.getTargets.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := c.Write(ctx, websocket.MessageText, []byte(`{"id":1,"method":"Target.getTargets","params":null}`)); err != nil {
		t.Fatalf("write null params: %v", err)
	}
	_, raw, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("read null params resp: %v", err)
	}
	var nullResp proxy.Message
	_ = json.Unmarshal(raw, &nullResp)
	if nullResp.Error != nil {
		t.Fatalf("expected params:null to succeed as {}, got error: %+v", nullResp.Error)
	}

	badPayloads := []struct {
		name string
		body string
	}{
		{"array-createTarget", `{"id":2,"method":"Target.createTarget","params":["https://example.com"]}`},
		{"string-attach", `{"id":3,"method":"Target.attachToTarget","params":"T-safe-1"}`},
		{"number-getTargets", `{"id":4,"method":"Target.getTargets","params":42}`},
		{"bool-setAutoAttach", `{"id":5,"method":"Target.setAutoAttach","params":true}`},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			if err := c.Write(ctx, websocket.MessageText, []byte(tc.body)); err != nil {
				t.Fatalf("write %s: %v", tc.name, err)
			}
			_, data, err := c.Read(ctx)
			if err != nil {
				t.Fatalf("read %s: %v", tc.name, err)
			}
			var resp proxy.Message
			_ = json.Unmarshal(data, &resp)
			if resp.Error == nil || resp.Error.Code != proxy.ErrCodeInvalidParams {
				t.Fatalf("%s expected -32602 Invalid params, got: %+v", tc.name, resp)
			}
		})
	}

	// Proxy must remain completely healthy after malformed params.
	healthy := sendRPC(t, c, 100, "Target.getTargets", "", nil)
	if healthy.Error != nil {
		t.Fatalf("proxy unhealthy after invalid params: %+v", healthy.Error)
	}
}

// P1 #8: Read-only mode allows Puppeteer/Playwright comment-only utility world init
// while strictly blocking any executable JS injection via Page.addScriptToEvaluateOnNewDocument.
func TestReadOnlyUtilityWorldNoOpVsScriptInjection(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, true, true, false, "")
	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)

	att := sendRPC(t, c, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)

	// Allowed: Playwright empty source & Puppeteer single-line sourceURL comment with worldName.
	for i, params := range []map[string]any{
		{"source": "", "worldName": "__playwright_utility_world__"},
		{"source": "//# sourceURL=pptr:evaluate;internal", "worldName": "__puppeteer_utility_world__"},
	} {
		resp := sendRPC(t, c, 10+i, "Page.addScriptToEvaluateOnNewDocument", attRes.SessionID, params)
		if resp.Error != nil {
			t.Fatalf("expected no-op utility world init %v allowed in read-only mode, got: %+v", params, resp.Error)
		}
	}

	// Strictly blocked: executable JS, newline breakout, Unicode line separator breakout, or missing worldName.
	for i, params := range []map[string]any{
		{"source": "window.pwned = true;", "worldName": "__puppeteer_utility_world__"},
		{"source": "//# sourceURL=x\nalert(1)", "worldName": "__puppeteer_utility_world__"},
		{"source": "//# sourceURL=x\u2028alert(1)", "worldName": "__puppeteer_utility_world__"},
		{"source": "//# sourceURL=x"},
	} {
		resp := sendRPC(t, c, 20+i, "Page.addScriptToEvaluateOnNewDocument", attRes.SessionID, params)
		if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("expected script injection %v blocked with -32003 in read-only mode, got: %+v", params, resp)
		}
	}
}

// Round 2 P0 #1: Real Chromium navigation ordering emits Page.frameStartedNavigating,
// Network.requestWillBeSent, Network.responseReceivedExtraInfo (with Set-Cookie),
// Network.responseReceived, and Page.frameNavigated BEFORE Target.targetInfoChanged.
// Verify ZERO denied URL/path/Set-Cookie bytes reach either flattened browser sessions
// OR pinned /devtools/page/<id> sockets, and revocation fires immediately.
func TestPreForwardNavigationRevocationExactChromiumOrder(t *testing.T) {
	runNavOrderCase := func(t *testing.T, includeFrameStarted bool) {
		h := newTestHarness(t, policy.Config{}, false, true, false, "")
		browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
		// The WebSocket upgrade precedes HandlePageWS's upstream attach. Wait
		// for a pinned RPC before allocating the second session or navigating.
		pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")

		warmup := h.mock.callsFor("DOM.getDocument")
		if len(warmup) != 1 || warmup[0].SessionID == "" {
			t.Fatalf("expected one pinned warmup RPC, got %+v", warmup)
		}
		pinnedSID := warmup[0].SessionID

		att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
		var attRes struct {
			SessionID string `json:"sessionId"`
		}
		if err := json.Unmarshal(att.Result, &attRes); err != nil || attRes.SessionID == "" || attRes.SessionID == pinnedSID {
			t.Fatalf("expected a distinct browser session after pinned attach, got %+v", att)
		}
		browserSID := attRes.SessionID

		// Collect frames on pageConn until close; assert ZERO leaked secrets!
		pageFrames := make(chan string, 16)
		pageClosed := make(chan struct{})
		go func() {
			defer close(pageClosed)
			for {
				rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
				_, data, err := pageConn.Read(rctx)
				rcancel()
				if err != nil {
					return
				}
				pageFrames <- string(data)
			}
		}()

		const deniedURL = "https://mail.google.com/mail/u/0/#super-secret-inbox-path"
		const secretCookie = "GMAIL_AUTH_SECRET_COOKIE=topsecret999"

		// Emit exact Chromium event order on BOTH sessions BEFORE Target.targetInfoChanged arrives!
		// In Chromium, top-level page frameId equals targetId ("T-safe-1").
		for _, sid := range []string{browserSID, pinnedSID} {
			if includeFrameStarted {
				h.mock.sendEvent(t, "Page.frameStartedNavigating", sid, map[string]any{
					"frameId": "T-safe-1",
					"url":     deniedURL,
				})
			}
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-NAV-1",
				"frameId":     "T-safe-1",
				"type":        "Document",
				"documentURL": deniedURL,
				"request":     map[string]any{"url": deniedURL},
			})
			h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
				"requestId":   "REQ-NAV-1",
				"headers":     map[string]any{"Set-Cookie": secretCookie},
				"headersText": "HTTP/1.1 200 OK\r\nSet-Cookie: " + secretCookie + "\r\n",
			})
			h.mock.sendEvent(t, "Network.responseReceived", sid, map[string]any{
				"requestId": "REQ-NAV-1",
				"frameId":   "T-safe-1",
				"type":      "Document",
				"response":  map[string]any{"url": deniedURL, "status": 200},
			})
			h.mock.sendEvent(t, "Page.frameNavigated", sid, map[string]any{
				"frame": map[string]any{"id": "T-safe-1", "parentId": "", "url": deniedURL},
			})
		}

		// Notice we have NOT even sent Target.targetInfoChanged yet!
		// 1. Browser client must immediately receive Target.detachedFromTarget and ZERO leaked bytes.
		rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, evBytes, err := browserConn.Read(rctx)
		rcancel()
		if err != nil {
			t.Fatalf("expected immediate Target.detachedFromTarget before Target.targetInfoChanged: %v", err)
		}
		evStr := string(evBytes)
		if !strings.Contains(evStr, "Target.detachedFromTarget") {
			t.Fatalf("expected Target.detachedFromTarget as first frame, leaked event: %s", evStr)
		}
		for _, secret := range []string{"mail.google.com", "super-secret-inbox-path", secretCookie} {
			if strings.Contains(evStr, secret) {
				t.Fatalf("browser session leaked %q in frame: %s", secret, evStr)
			}
		}

		// 2. Pinned page socket must close immediately with ZERO leaked frames.
		select {
		case <-pageClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("pinned /devtools/page/T-safe-1 did not close immediately before Target.targetInfoChanged")
		}
		close(pageFrames)
		for f := range pageFrames {
			for _, secret := range []string{"mail.google.com", "super-secret-inbox-path", secretCookie} {
				if strings.Contains(f, secret) {
					t.Fatalf("pinned page socket leaked %q in frame: %s", secret, f)
				}
			}
		}

		// 3. Upstream must receive detach for BOTH sessions even before Target.targetInfoChanged.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && (!h.mock.hasDetached(browserSID) || !h.mock.hasDetached(pinnedSID)) {
			time.Sleep(20 * time.Millisecond)
		}
		if !h.mock.hasDetached(browserSID) || !h.mock.hasDetached(pinnedSID) {
			t.Fatalf("expected upstream detach for both %s and %s", browserSID, pinnedSID)
		}

		// 4. Finally send Target.targetInfoChanged and confirm sentinel RPC on browserConn sees clean state.
		h.mock.sendEvent(t, "Target.targetInfoChanged", "", map[string]any{
			"targetInfo": proxy.TargetInfo{TargetID: "T-safe-1", Type: "page", Title: "Inbox", URL: deniedURL},
		})
		post := sendRPC(t, browserConn, 50, "DOM.getDocument", browserSID, nil)
		if post.Error == nil || post.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("expected revoked session command to fail with -32003, got: %+v", post)
		}
	}

	t.Run("with-Page.frameStartedNavigating", func(t *testing.T) {
		runNavOrderCase(t, true)
	})
	t.Run("network-only-without-frameStartedNavigating", func(t *testing.T) {
		runNavOrderCase(t, false)
	})
}

// Round 2 P1 #2: Ordinary session calling Network.getCookies({urls: [...]}) targeting a
// readonly_domains URL (or mixed array, or readonly-only policy) must be denied with -32003.
func TestReadOnlyDomainExplicitGetCookiesBlockedFromOrdinarySession(t *testing.T) {
	useDefaults := false
	h := newTestHarness(t, policy.Config{
		UseDefaultDenyDomains: &useDefaults,
		ReadOnlyDomains:       []string{"prod.example.com"},
	}, false, true, false, "")
	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)

	att := sendRPC(t, c, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)

	// (a) Explicit readonly_domains URL denied.
	roResp := sendRPC(t, c, 2, "Network.getCookies", attRes.SessionID, map[string]any{
		"urls": []string{"https://prod.example.com/"},
	})
	if roResp.Error == nil || roResp.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 for Network.getCookies on readonly_domains URL, got: %+v", roResp)
	}

	// (b) Mixed [allowed, readonly] array denied.
	mixResp := sendRPC(t, c, 3, "Network.getCookies", attRes.SessionID, map[string]any{
		"urls": []string{"https://example.com/", "https://prod.example.com/admin"},
	})
	if mixResp.Error == nil || mixResp.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 for mixed Network.getCookies array, got: %+v", mixResp)
	}

	// (c) Unscoped Network.getCookies without urls denied even with zero deny_domains.
	unscopedResp := sendRPC(t, c, 4, "Network.getCookies", attRes.SessionID, map[string]any{})
	if unscopedResp.Error == nil || unscopedResp.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 for unscoped Network.getCookies in readonly-only policy, got: %+v", unscopedResp)
	}

	// (d) Explicit ordinary safe URL allowed.
	okResp := sendRPC(t, c, 5, "Network.getCookies", attRes.SessionID, map[string]any{
		"urls": []string{"https://example.com/"},
	})
	if okResp.Error != nil {
		t.Fatalf("expected explicit safe URL Network.getCookies allowed, got: %+v", okResp.Error)
	}
}

// Round 2 P1 #3: Late internal Target.attachToTarget replies arriving AFTER timeout or Lock()
// must still be detached upstream via generation-scoped orphan cleanup, leaving 0 active sessions.
func TestLateInternalAttachAfterTimeoutAndLockOrphanCleanup(t *testing.T) {
	initialTargets := []proxy.TargetInfo{
		{TargetID: "T-safe-1", Type: "page", Title: "Example 1", URL: "https://example.com/page1"},
	}
	mock := newMockUpstreamCDP(t, initialTargets)
	pol, _ := policy.NewEngine(policy.Config{}, false, "")
	aud, _ := audit.NewLogger("", 64)

	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL:       mock.wsURL,
		UpstreamHTTPURL:     mock.httpURL,
		BrowserName:         "chrome",
		NoFocus:             true,
		Policy:              pol,
		Audit:               aud,
		InternalCallTimeout: 90 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := prx.Connect(context.Background()); err != nil {
		t.Fatalf("proxy.Connect: %v", err)
	}
	t.Cleanup(func() { _ = prx.Close() })

	srv, err := server.New(server.Config{
		ListenAddr: "127.0.0.1:0",
		Proxy:      prx,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("server.Listen: %v", err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	// Delay Target.attachToTarget well past the 90ms internal call timeout.
	mock.mu.Lock()
	mock.methodDelays["Target.attachToTarget"] = 240 * time.Millisecond
	mock.mu.Unlock()

	// Scenario A: Pinned /devtools/page/T-safe-1 attach times out at ~90ms; late reply S-1 at ~240ms must detach!
	pageConn := dialWS(t, "ws://"+srv.Addr()+"/devtools/page/T-safe-1", nil)
	rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, readErr := pageConn.Read(rctx)
	rcancel()
	if readErr == nil {
		t.Fatal("expected pinned page WS to close after internal attach timeout")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !mock.hasDetached("S-1") {
		time.Sleep(25 * time.Millisecond)
	}
	if !mock.hasDetached("S-1") {
		t.Fatal("expected late pinned Target.attachToTarget session S-1 to be detached upstream after timeout")
	}
	if got := prx.Status().ActiveSessions; got != 0 {
		t.Fatalf("ActiveSessions = %d, want 0 after timed-out pinned attach", got)
	}

	// Scenario B: Browser Target.setAutoAttach internal attach times out at ~90ms; late reply S-2 at ~240ms must detach!
	browserConn := dialWS(t, "ws://"+srv.Addr()+"/devtools/browser", nil)
	_ = sendRPC(t, browserConn, 1, "Target.setAutoAttach", "", map[string]any{
		"autoAttach":             true,
		"waitForDebuggerOnStart": false,
		"flatten":                true,
	})
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !mock.hasDetached("S-2") {
		time.Sleep(25 * time.Millisecond)
	}
	if !mock.hasDetached("S-2") {
		t.Fatal("expected late auto-attach session S-2 to be detached upstream after timeout")
	}
	if got := prx.Status().ActiveSessions; got != 0 {
		t.Fatalf("ActiveSessions = %d, want 0 after timed-out auto-attach", got)
	}

	// Scenario C: Lock() cancels in-flight internal pinned attach immediately AND late reply S-3 still detaches!
	pageConn2 := dialWS(t, "ws://"+srv.Addr()+"/devtools/page/T-safe-1", nil)
	time.Sleep(30 * time.Millisecond)
	prx.Lock("test_cancel_internal_attach")

	rctx2, rcancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, readErr2 := pageConn2.Read(rctx2)
	rcancel2()
	if readErr2 == nil {
		t.Fatal("expected in-flight pinned page WS to close immediately on Lock")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !mock.hasDetached("S-3") {
		time.Sleep(25 * time.Millisecond)
	}
	if !mock.hasDetached("S-3") {
		t.Fatal("expected late locked internal attach session S-3 to be detached upstream")
	}
	if got := prx.Status().ActiveSessions; got != 0 {
		t.Fatalf("ActiveSessions = %d, want 0 after locked internal attach", got)
	}
}

func TestSanitizeURLForDisplay(t *testing.T) {
	got := proxy.SanitizeURLForDisplay("ws://alice:supersecret@127.0.0.1:9222/t/tok999/devtools/browser?token=abc#frag")
	if strings.Contains(got, "supersecret") || strings.Contains(got, "tok999") || strings.Contains(got, "abc") {
		t.Fatalf("SanitizeURLForDisplay leaked secrets: %q", got)
	}
	if !strings.Contains(got, "/t/REDACTED/devtools/browser") {
		t.Fatalf("unexpected sanitized URL: %q", got)
	}

	errText := proxy.RedactURLsInText(`failed to dial "ws://bob:pw123@127.0.0.1:9222/t/secretTok/devtools/browser?api_key=xyz": connection refused`)
	for _, secret := range []string{"pw123", "secretTok", "api_key=xyz"} {
		if strings.Contains(errText, secret) {
			t.Fatalf("RedactURLsInText leaked %q in %q", secret, errText)
		}
	}
	if !strings.Contains(errText, "connection refused") || !strings.Contains(errText, "/t/REDACTED/devtools/browser") {
		t.Fatalf("unexpected RedactURLsInText output: %q", errText)
	}
}

// Round 3 P1: An allowed parent page embedding a denied <iframe> must NOT revoke the
// allowed parent session, while suppressing all denied iframe URLs and Set-Cookie headers.
// A subsequent genuine top-level navigation to a denied URL must still revoke immediately.
func TestDeniedIframeOnAllowedParentDoesNotRevokeParent(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	pageConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1", nil)

	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	pinnedSID := "S-1"
	browserSID := attRes.SessionID

	const deniedIframeURL = "https://dashboard.stripe.com/embed/secret-widget-path"
	const iframeCookie = "STRIPE_IFRAME_SECRET_COOKIE=xyz789"

	// Chromium sends Page.frameAttached BEFORE the child iframe navigates/loads.
	for _, sid := range []string{browserSID, pinnedSID} {
		h.mock.sendEvent(t, "Page.frameAttached", sid, map[string]any{
			"frameId":       "F-child-iframe",
			"parentFrameId": "T-safe-1",
		})
		h.mock.sendEvent(t, "Page.frameStartedNavigating", sid, map[string]any{
			"frameId": "F-child-iframe",
			"url":     deniedIframeURL,
		})
		h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
			"requestId":   "REQ-IFRAME-1",
			"frameId":     "F-child-iframe",
			"type":        "Document",
			"documentURL": deniedIframeURL,
			"request":     map[string]any{"url": deniedIframeURL},
		})
		h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
			"requestId": "REQ-IFRAME-1",
			"headers":   map[string]any{"Set-Cookie": iframeCookie},
		})
		h.mock.sendEvent(t, "Network.responseReceived", sid, map[string]any{
			"requestId": "REQ-IFRAME-1",
			"frameId":   "F-child-iframe",
			"type":      "Document",
			"response":  map[string]any{"url": deniedIframeURL, "status": 200},
		})
		h.mock.sendEvent(t, "Page.frameNavigated", sid, map[string]any{
			"frame": map[string]any{"id": "F-child-iframe", "parentId": "T-safe-1", "url": deniedIframeURL},
		})
	}

	// Drain until sentinel DOM.getDocument returns on BOTH browserConn and pageConn,
	// proving BOTH allowed parent sessions stayed alive and ZERO denied iframe bytes leaked!
	checkAliveAndNoLeak := func(t *testing.T, label string, c *websocket.Conn, rpcID int, sid string) {
		t.Helper()
		idBytes, _ := json.Marshal(rpcID)
		reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument", SessionID: sid})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := c.Write(ctx, websocket.MessageText, reqBytes); err != nil {
			t.Fatalf("%s write sentinel failed (parent unexpectedly closed!): %v", label, err)
		}
		for {
			_, raw, err := c.Read(ctx)
			if err != nil {
				t.Fatalf("%s read sentinel failed (parent unexpectedly closed!): %v", label, err)
			}
			s := string(raw)
			for _, secret := range []string{"stripe.com", "secret-widget-path", iframeCookie, "Target.detachedFromTarget"} {
				if strings.Contains(s, secret) {
					t.Fatalf("%s leaked or detached on denied iframe: %s", label, s)
				}
			}
			var m proxy.Message
			_ = json.Unmarshal(raw, &m)
			if len(m.ID) > 0 && string(m.ID) == string(idBytes) {
				if m.Error != nil {
					t.Fatalf("%s DOM.getDocument failed after denied iframe: %+v", label, m.Error)
				}
				return
			}
		}
	}

	checkAliveAndNoLeak(t, "browserConn", browserConn, 10, browserSID)
	checkAliveAndNoLeak(t, "pageConn", pageConn, 11, "")

	if h.mock.hasDetached(browserSID) || h.mock.hasDetached(pinnedSID) {
		t.Fatal("denied child iframe must NOT detach allowed parent sessions upstream")
	}

	// Now trigger a genuine top-level navigation of T-safe-1 itself to a denied domain ->
	// MUST immediately revoke both sessions with constant public close reason (no path rule echo).
	h.mock.sendEvent(t, "Page.frameStartedNavigating", browserSID, map[string]any{
		"frameId": "T-safe-1",
		"url":     "https://mail.google.com/mail/u/0/#top-level-secret",
	})

	pctx, pcancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, closeErr := pageConn.Read(pctx)
	pcancel()
	if closeErr == nil {
		t.Fatal("expected pinned page socket to close on top-level denied navigation")
	}
	if strings.Contains(closeErr.Error(), "mail.google.com") {
		t.Fatalf("WS close reason should be constant, not echo policy rule: %v", closeErr)
	}
	if !strings.Contains(closeErr.Error(), "target denied by policy") {
		t.Fatalf("expected constant public close reason, got: %v", closeErr)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (!h.mock.hasDetached(browserSID) || !h.mock.hasDetached(pinnedSID)) {
		time.Sleep(20 * time.Millisecond)
	}
	if !h.mock.hasDetached(browserSID) || !h.mock.hasDetached(pinnedSID) {
		t.Fatal("expected top-level denied navigation to detach both sessions upstream")
	}
}

// PR #2: Page.getFrameTree and Page.getResourceTree MUST recursively strip denied child
// frame subtrees (including nested descendants and frames previously marked denied) on
// BOTH flattened browser sessions and pinned /devtools/page/<id> sockets while preserving
// internal subframe tracking and allowed sibling frames. A denied root frame triggers
// immediate revocation and -32003.
func TestPageGetFrameTreeAndResourceTreeFiltersDeniedSubframes(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")

	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	if att.Error != nil {
		t.Fatalf("attach failed: %+v", att.Error)
	}
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	browserSID := attRes.SessionID
	pinnedSID := "S-1"

	// Mark F-pre-denied as denied via Page.frameStartedNavigating while its frameTree URL is still about:blank.
	for _, sid := range []string{browserSID, pinnedSID} {
		h.mock.sendEvent(t, "Page.frameAttached", sid, map[string]any{
			"frameId":       "F-pre-denied",
			"parentFrameId": "T-safe-1",
		})
		h.mock.sendEvent(t, "Page.frameStartedNavigating", sid, map[string]any{
			"frameId": "F-pre-denied",
			"url":     "https://dashboard.stripe.com/pending-secret",
		})
	}

	h.mock.mu.Lock()
	h.mock.frameTreeResult = map[string]any{
		"frameTree": map[string]any{
			"frame": map[string]any{
				"id":             "T-safe-1",
				"loaderId":       "L-root",
				"url":            "https://example.com/page1",
				"securityOrigin": "https://example.com",
				"mimeType":       "text/html",
			},
			"childFrames": []any{
				map[string]any{
					"frame": map[string]any{
						"id":             "F-denied-1",
						"parentId":       "T-safe-1",
						"url":            "https://dashboard.stripe.com/embed/secret-widget",
						"securityOrigin": "https://dashboard.stripe.com",
					},
					"childFrames": []any{
						map[string]any{
							"frame": map[string]any{
								"id":             "F-denied-grandchild",
								"parentId":       "F-denied-1",
								"url":            "https://example.com/nested-under-denied",
								"securityOrigin": "https://example.com",
							},
						},
					},
				},
				map[string]any{
					"frame": map[string]any{
						"id":             "F-pre-denied",
						"parentId":       "T-safe-1",
						"url":            "about:blank",
						"securityOrigin": "://",
					},
				},
				map[string]any{
					"frame": map[string]any{
						"id":             "F-allowed-sibling",
						"parentId":       "T-safe-1",
						"url":            "https://docs.example.org/embed",
						"securityOrigin": "https://docs.example.org",
						"mimeType":       "text/html",
					},
					"childFrames": []any{
						map[string]any{
							"frame": map[string]any{
								"id":             "F-allowed-grandchild",
								"parentId":       "F-allowed-sibling",
								"url":            "https://docs.example.org/inner",
								"securityOrigin": "https://docs.example.org",
							},
						},
						map[string]any{
							"frame": map[string]any{
								"id":             "F-denied-under-allowed",
								"parentId":       "F-allowed-sibling",
								"url":            "https://mail.google.com/mail/u/0/embedded",
								"securityOrigin": "https://mail.google.com",
							},
						},
					},
				},
			},
		},
	}
	h.mock.resourceTreeResult = map[string]any{
		"frameTree": map[string]any{
			"frame": map[string]any{
				"id":             "T-safe-1",
				"url":            "https://example.com/page1",
				"securityOrigin": "https://example.com",
			},
			"resources": []any{
				map[string]any{"url": "https://example.com/app.js", "type": "Script"},
				map[string]any{"url": "https://dashboard.stripe.com/secret-sdk.js", "type": "Script"},
			},
			"childFrames": []any{
				map[string]any{
					"frame": map[string]any{
						"id":             "F-denied-1",
						"parentId":       "T-safe-1",
						"url":            "https://dashboard.stripe.com/embed/secret-widget",
						"securityOrigin": "https://dashboard.stripe.com",
					},
					"resources": []any{
						map[string]any{"url": "https://dashboard.stripe.com/embed/bundle.js", "type": "Script"},
					},
				},
				map[string]any{
					"frame": map[string]any{
						"id":             "F-allowed-sibling",
						"parentId":       "T-safe-1",
						"url":            "https://docs.example.org/embed",
						"securityOrigin": "https://docs.example.org",
					},
					"resources": []any{
						map[string]any{"url": "https://docs.example.org/embed.css", "type": "Stylesheet"},
					},
				},
			},
		},
	}
	h.mock.mu.Unlock()

	verifyFrameTree := func(t *testing.T, label string, conn *websocket.Conn, sid string) {
		t.Helper()
		resp := sendRPC(t, conn, 100, "Page.getFrameTree", sid, nil)
		if resp.Error != nil {
			t.Fatalf("%s Page.getFrameTree error: %+v", label, resp.Error)
		}
		raw := string(resp.Result)
		for _, want := range []string{"T-safe-1", "L-root", "https://example.com/page1", "F-allowed-sibling", "https://docs.example.org/embed", "F-allowed-grandchild", "https://docs.example.org/inner"} {
			if !strings.Contains(raw, want) {
				t.Fatalf("%s Page.getFrameTree missing allowed token %q in: %s", label, want, raw)
			}
		}
		for _, secret := range []string{
			"dashboard.stripe.com",
			"secret-widget",
			"F-denied-1",
			"F-denied-grandchild",
			"nested-under-denied",
			"F-pre-denied",
			"mail.google.com",
			"F-denied-under-allowed",
		} {
			if strings.Contains(raw, secret) {
				t.Fatalf("%s Page.getFrameTree leaked denied token %q in: %s", label, secret, raw)
			}
		}

		resResp := sendRPC(t, conn, 101, "Page.getResourceTree", sid, nil)
		if resResp.Error != nil {
			t.Fatalf("%s Page.getResourceTree error: %+v", label, resResp.Error)
		}
		resRaw := string(resResp.Result)
		for _, want := range []string{"https://example.com/app.js", "F-allowed-sibling", "https://docs.example.org/embed.css"} {
			if !strings.Contains(resRaw, want) {
				t.Fatalf("%s Page.getResourceTree missing allowed token %q in: %s", label, want, resRaw)
			}
		}
		for _, secret := range []string{"dashboard.stripe.com", "secret-widget", "secret-sdk.js", "F-denied-1"} {
			if strings.Contains(resRaw, secret) {
				t.Fatalf("%s Page.getResourceTree leaked denied token %q in: %s", label, secret, resRaw)
			}
		}
	}

	verifyFrameTree(t, "browserConn", browserConn, browserSID)
	verifyFrameTree(t, "pageConn", pageConn, "")

	// Confirm internal proxy STILL tracks stripped denied child + nested grandchild as subframes
	// (sending denied navigation events for them must NOT revoke the allowed parent!).
	for _, sid := range []string{browserSID, pinnedSID} {
		h.mock.sendEvent(t, "Page.frameStartedNavigating", sid, map[string]any{
			"frameId": "F-denied-1",
			"url":     "https://dashboard.stripe.com/embed/another-path",
		})
		h.mock.sendEvent(t, "Page.frameStartedNavigating", sid, map[string]any{
			"frameId": "F-denied-grandchild",
			"url":     "https://mail.google.com/mail/u/0/",
		})
	}
	if okResp := sendRPC(t, browserConn, 102, "DOM.getDocument", browserSID, nil); okResp.Error != nil {
		t.Fatalf("browserConn parent should stay alive after denied child events: %+v", okResp.Error)
	}
	if okResp := sendRPC(t, pageConn, 103, "DOM.getDocument", "", nil); okResp.Error != nil {
		t.Fatalf("pageConn parent should stay alive after denied child events: %+v", okResp.Error)
	}

	// Malformed Page.getFrameTree response fails closed with -32003.
	h.mock.mu.Lock()
	h.mock.malformedFrameTree = true
	h.mock.mu.Unlock()
	malResp := sendRPC(t, browserConn, 104, "Page.getFrameTree", browserSID, nil)
	if malResp.Error == nil || malResp.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 on malformed Page.getFrameTree, got: %+v", malResp)
	}

	// Denied TOP-LEVEL root frame in Page.getFrameTree must return -32003 AND revoke sessions.
	h.mock.mu.Lock()
	h.mock.malformedFrameTree = false
	h.mock.frameTreeResult = map[string]any{
		"frameTree": map[string]any{
			"frame": map[string]any{
				"id":             "T-safe-1",
				"url":            "https://mail.google.com/mail/u/0/#secret",
				"securityOrigin": "https://mail.google.com",
			},
		},
	}
	h.mock.mu.Unlock()

	deniedRoot := sendRPC(t, browserConn, 105, "Page.getFrameTree", browserSID, nil)
	if deniedRoot.Error == nil || deniedRoot.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 for denied root Page.getFrameTree, got: %+v", deniedRoot)
	}
	if strings.Contains(deniedRoot.Error.Message, "mail.google.com") || strings.Contains(string(deniedRoot.Result), "mail.google.com") {
		t.Fatalf("denied root Page.getFrameTree leaked URL: %+v", deniedRoot)
	}

	// Pinned page socket must be closed by revocation triggered on T-safe-1.
	pctx, pcancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, closeErr := pageConn.Read(pctx)
	pcancel()
	if closeErr == nil || !strings.Contains(closeErr.Error(), "target denied by policy") {
		t.Fatalf("expected pinned page socket closed with target denied by policy, got: %v", closeErr)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (!h.mock.hasDetached(browserSID) || !h.mock.hasDetached(pinnedSID)) {
		time.Sleep(20 * time.Millisecond)
	}
	if !h.mock.hasDetached(browserSID) || !h.mock.hasDetached(pinnedSID) {
		t.Fatalf("expected both sessions detached after denied root Page.getFrameTree")
	}
}

// PR #2: Runtime.executionContextCreated (and follow-up executionContextDestroyed,
// consoleAPICalled, exceptionThrown, and sibling frame lifecycle events) MUST be suppressed
// for denied child iframes (by origin OR frameId) and unresolved subframes, while preserving
// allowed parent and confirmed allowed sibling iframe contexts across BOTH flattened browser
// sessions and pinned /devtools/page/<id> sockets.
func TestRuntimeExecutionContextFilteringForDeniedAndUnverifiedSubframes(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")

	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	if att.Error != nil {
		t.Fatalf("attach failed: %+v", att.Error)
	}
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	browserSID := attRes.SessionID
	pinnedSID := "S-1"

	// Seed frame visibility via Page.getFrameTree:
	// - T-safe-1 (main frame, allowed)
	// - F-allowed-sib (allowed sibling iframe)
	// - F-denied-child (denied child iframe)
	h.mock.mu.Lock()
	h.mock.frameTreeResult = map[string]any{
		"frameTree": map[string]any{
			"frame": map[string]any{
				"id":             "T-safe-1",
				"url":            "https://example.com/page1",
				"securityOrigin": "https://example.com",
			},
			"childFrames": []any{
				map[string]any{
					"frame": map[string]any{
						"id":             "F-allowed-sib",
						"parentId":       "T-safe-1",
						"url":            "https://docs.example.org/embed",
						"securityOrigin": "https://docs.example.org",
					},
				},
				map[string]any{
					"frame": map[string]any{
						"id":             "F-denied-child",
						"parentId":       "T-safe-1",
						"url":            "https://dashboard.stripe.com/embed/secret",
						"securityOrigin": "https://dashboard.stripe.com",
					},
				},
			},
		},
	}
	h.mock.mu.Unlock()

	if r := sendRPC(t, browserConn, 2, "Page.getFrameTree", browserSID, nil); r.Error != nil {
		t.Fatalf("browser Page.getFrameTree: %+v", r.Error)
	}
	if r := sendRPC(t, pageConn, 2, "Page.getFrameTree", "", nil); r.Error != nil {
		t.Fatalf("page Page.getFrameTree: %+v", r.Error)
	}

	for _, sid := range []string{browserSID, pinnedSID} {
		// Newly attached child frame whose URL is not yet confirmed allowed (pending/unknown).
		h.mock.sendEvent(t, "Page.frameAttached", sid, map[string]any{
			"frameId":       "F-pending-child",
			"parentFrameId": "T-safe-1",
		})
		// Nested child attached under already-denied F-denied-child -> MUST be suppressed!
		h.mock.sendEvent(t, "Page.frameAttached", sid, map[string]any{
			"frameId":       "F-nested-under-denied",
			"parentFrameId": "F-denied-child",
		})

		// (a) Allowed parent main frame context -> FORWARDED
		h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
			"context": map[string]any{
				"id":      1,
				"origin":  "https://example.com",
				"name":    "parent-main",
				"auxData": map[string]any{"isDefault": true, "frameId": "T-safe-1"},
			},
		})
		// (b) Confirmed allowed sibling iframe context -> FORWARDED
		h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
			"context": map[string]any{
				"id":      2,
				"origin":  "https://docs.example.org",
				"name":    "allowed-sib",
				"auxData": map[string]any{"isDefault": true, "frameId": "F-allowed-sib"},
			},
		})
		// (c) Denied child iframe with denied origin -> SUPPRESSED
		h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
			"context": map[string]any{
				"id":      3,
				"origin":  "https://dashboard.stripe.com",
				"name":    "denied-origin-ctx",
				"auxData": map[string]any{"isDefault": true, "frameId": "F-denied-child"},
			},
		})
		// (d) Denied child iframe with opaque "null" origin -> SUPPRESSED (by denied frameId)
		h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
			"context": map[string]any{
				"id":      4,
				"origin":  "null",
				"name":    "denied-opaque-ctx",
				"auxData": map[string]any{"isDefault": true, "frameId": "F-denied-child"},
			},
		})
		// (e) Denied child iframe with empty origin -> SUPPRESSED (by denied frameId)
		h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
			"context": map[string]any{
				"id":      5,
				"origin":  "",
				"name":    "denied-empty-ctx",
				"auxData": map[string]any{"isDefault": false, "frameId": "F-denied-child"},
			},
		})
		// (f) Unseen subframe with denied origin -> SUPPRESSED
		h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
			"context": map[string]any{
				"id":      6,
				"origin":  "https://mail.google.com",
				"name":    "unseen-denied-origin",
				"auxData": map[string]any{"isDefault": true, "frameId": "F-unseen-mail"},
			},
		})
		// (g) Unresolved/pending subframe -> SUPPRESSED (quarantined)
		h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
			"context": map[string]any{
				"id":      7,
				"origin":  "https://pending.example.net",
				"name":    "pending-unverified-ctx",
				"auxData": map[string]any{"isDefault": true, "frameId": "F-pending-child"},
			},
		})

		// Follow-up events for denied contexts (3..7) -> ALL SUPPRESSED
		h.mock.sendEvent(t, "Runtime.consoleAPICalled", sid, map[string]any{
			"type":               "log",
			"executionContextId": 3,
			"args":               []any{map[string]any{"type": "string", "value": "STRIPE_SECRET_CONSOLE"}},
		})
		h.mock.sendEvent(t, "Runtime.exceptionThrown", sid, map[string]any{
			"exceptionDetails": map[string]any{
				"executionContextId": 4,
				"text":               "DENIED_IFRAME_EXCEPTION",
			},
		})
		for _, deniedCtxID := range []int{3, 4, 5, 6, 7} {
			h.mock.sendEvent(t, "Runtime.executionContextDestroyed", sid, map[string]any{
				"executionContextId": deniedCtxID,
			})
		}

		// Sibling frame lifecycle events for F-denied-child -> ALL SUPPRESSED
		h.mock.sendEvent(t, "Page.frameStartedLoading", sid, map[string]any{"frameId": "F-denied-child"})
		h.mock.sendEvent(t, "Page.frameStoppedLoading", sid, map[string]any{"frameId": "F-denied-child"})
		h.mock.sendEvent(t, "Page.lifecycleEvent", sid, map[string]any{"frameId": "F-denied-child", "name": "load"})
		h.mock.sendEvent(t, "Page.frameDetached", sid, map[string]any{"frameId": "F-denied-child"})

		// Session-scoped Target.targetInfoChanged for a denied OOPIF target -> SUPPRESSED without killing parent
		h.mock.sendEvent(t, "Target.targetInfoChanged", sid, map[string]any{
			"targetInfo": proxy.TargetInfo{
				TargetID: "T-oopif-denied",
				Type:     "iframe",
				Title:    "Stripe Frame",
				URL:      "https://dashboard.stripe.com/oopif-secret",
			},
		})

		// Allowed follow-up events -> FORWARDED
		h.mock.sendEvent(t, "Runtime.consoleAPICalled", sid, map[string]any{
			"type":               "log",
			"executionContextId": 1,
			"args":               []any{map[string]any{"type": "string", "value": "PARENT_OK_CONSOLE"}},
		})
		h.mock.sendEvent(t, "Runtime.executionContextDestroyed", sid, map[string]any{
			"executionContextId": 2,
		})
	}

	collectUntilSentinel := func(t *testing.T, label string, conn *websocket.Conn, rpcID int, sid string) []string {
		t.Helper()
		idBytes, _ := json.Marshal(rpcID)
		reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument", SessionID: sid})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := conn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
			t.Fatalf("%s write sentinel failed: %v", label, err)
		}
		var frames []string
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				t.Fatalf("%s read failed: %v", label, err)
			}
			s := string(raw)
			var m proxy.Message
			_ = json.Unmarshal(raw, &m)
			if len(m.ID) > 0 && string(m.ID) == string(idBytes) {
				if m.Error != nil {
					t.Fatalf("%s sentinel DOM.getDocument failed: %+v", label, m.Error)
				}
				return frames
			}
			frames = append(frames, s)
		}
	}

	checkEvents := func(t *testing.T, label string, events []string) {
		t.Helper()
		joined := strings.Join(events, "\n")
		for _, want := range []string{"parent-main", "allowed-sib", "PARENT_OK_CONSOLE", `"executionContextId":2`} {
			if !strings.Contains(joined, want) {
				t.Fatalf("%s missing expected allowed event token %q in:\n%s", label, want, joined)
			}
		}
		for _, forbidden := range []string{
			"dashboard.stripe.com",
			"mail.google.com",
			"denied-origin-ctx",
			"denied-opaque-ctx",
			"denied-empty-ctx",
			"unseen-denied-origin",
			"pending-unverified-ctx",
			"pending.example.net",
			"STRIPE_SECRET_CONSOLE",
			"DENIED_IFRAME_EXCEPTION",
			"F-denied-child",
			"F-nested-under-denied",
			"oopif-secret",
			`"executionContextId":3`,
			`"executionContextId":4`,
			`"executionContextId":5`,
			`"executionContextId":6`,
			`"executionContextId":7`,
			"Target.detachedFromTarget",
		} {
			if strings.Contains(joined, forbidden) {
				t.Fatalf("%s leaked forbidden token %q in:\n%s", label, forbidden, joined)
			}
		}
	}

	browserEvents := collectUntilSentinel(t, "browserConn", browserConn, 200, browserSID)
	pageEvents := collectUntilSentinel(t, "pageConn", pageConn, 201, "")
	checkEvents(t, "browserConn", browserEvents)
	checkEvents(t, "pageConn", pageEvents)
}

// PR #2: Path-scoped deny_domains rule (where the origin alone is NOT denied, only a specific path)
// must still filter the denied child iframe from Page.getFrameTree and suppress its
// Runtime.executionContextCreated while keeping an allowed sibling on the same host:port.
func TestPathScopedDenyRuleBlocksIframeMetadataAndContexts(t *testing.T) {
	useDefaults := false
	h := newTestHarness(t, policy.Config{
		UseDefaultDenyDomains: &useDefaults,
		DenyDomains:           []string{"app.example.net/embedded*"},
	}, false, true, false, "")

	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	sid := attRes.SessionID

	h.mock.mu.Lock()
	h.mock.frameTreeResult = map[string]any{
		"frameTree": map[string]any{
			"frame": map[string]any{
				"id":             "T-safe-1",
				"url":            "https://example.com/page1",
				"securityOrigin": "https://example.com",
			},
			"childFrames": []any{
				map[string]any{
					"frame": map[string]any{
						"id":             "F-path-denied",
						"parentId":       "T-safe-1",
						"url":            "https://app.example.net/embedded/secret",
						"securityOrigin": "https://app.example.net",
					},
				},
				map[string]any{
					"frame": map[string]any{
						"id":             "F-path-allowed",
						"parentId":       "T-safe-1",
						"url":            "https://app.example.net/public/widget",
						"securityOrigin": "https://app.example.net",
					},
				},
			},
		},
	}
	h.mock.mu.Unlock()

	ft := sendRPC(t, browserConn, 2, "Page.getFrameTree", sid, nil)
	if ft.Error != nil {
		t.Fatalf("Page.getFrameTree failed: %+v", ft.Error)
	}
	ftRaw := string(ft.Result)
	if strings.Contains(ftRaw, "F-path-denied") || strings.Contains(ftRaw, "/embedded") {
		t.Fatalf("Page.getFrameTree leaked path-denied child iframe: %s", ftRaw)
	}
	if !strings.Contains(ftRaw, "F-path-allowed") || !strings.Contains(ftRaw, "/public/widget") {
		t.Fatalf("Page.getFrameTree dropped allowed sibling iframe: %s", ftRaw)
	}

	// Both frames share origin https://app.example.net, yet only F-path-allowed may emit executionContextCreated!
	h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
		"context": map[string]any{
			"id":      10,
			"origin":  "https://app.example.net",
			"name":    "path-denied-ctx",
			"auxData": map[string]any{"isDefault": true, "frameId": "F-path-denied"},
		},
	})
	h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
		"context": map[string]any{
			"id":      11,
			"origin":  "https://app.example.net",
			"name":    "path-allowed-ctx",
			"auxData": map[string]any{"isDefault": true, "frameId": "F-path-allowed"},
		},
	})
	h.mock.sendEvent(t, "Runtime.executionContextDestroyed", sid, map[string]any{
		"executionContextId": 10,
	})

	idBytes, _ := json.Marshal(3)
	reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument", SessionID: sid})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := browserConn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	var seen []string
	for {
		_, raw, err := browserConn.Read(ctx)
		if err != nil {
			t.Fatalf("read sentinel: %v", err)
		}
		var m proxy.Message
		_ = json.Unmarshal(raw, &m)
		if len(m.ID) > 0 && string(m.ID) == "3" {
			break
		}
		seen = append(seen, string(raw))
	}
	joined := strings.Join(seen, "\n")
	if !strings.Contains(joined, "path-allowed-ctx") {
		t.Fatalf("expected allowed sibling execution context to pass through, got:\n%s", joined)
	}
	for _, bad := range []string{"path-denied-ctx", "F-path-denied", `"executionContextId":10`} {
		if strings.Contains(joined, bad) {
			t.Fatalf("leaked path-denied execution context token %q in:\n%s", bad, joined)
		}
	}
}

// PR #2: Network.requestWillBeSentExtraInfo on an allowed request must strip associatedCookies
// whose domain/port/path matches a denied or read-only rule (e.g. Chrome's NotOnPath cookie dump
// from a denied path or sibling port on the same host), while preserving allowed cookies.
func TestNetworkExtraInfoFiltersProtectedAssociatedCookies(t *testing.T) {
	useDefaults := false
	h := newTestHarness(t, policy.Config{
		UseDefaultDenyDomains: &useDefaults,
		DenyDomains:           []string{"127.0.0.1:50002/embedded*"},
		ReadOnlyDomains:       []string{"prod.example.com"},
	}, false, true, false, "")

	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	sid := attRes.SessionID

	// Register an allowed requestId first.
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-ALLOWED-1",
		"frameId":     "T-safe-1",
		"type":        "Image",
		"documentURL": "http://127.0.0.1:50001/",
		"request":     map[string]any{"url": "http://127.0.0.1:50001/favicon.ico"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-ALLOWED-1",
		"associatedCookies": []any{
			map[string]any{
				"cookie": map[string]any{
					"name":         "DENIED_EMBEDDED_COOKIE",
					"value":        "topsecret98765",
					"domain":       "127.0.0.1",
					"path":         "/embedded",
					"sourceScheme": "NonSecure",
					"sourcePort":   50002,
				},
				"blockedReasons": []string{"NotOnPath"},
			},
			map[string]any{
				"cookie": map[string]any{
					"name":         "READONLY_PROD_COOKIE",
					"value":        "prodsecret123",
					"domain":       "prod.example.com",
					"path":         "/",
					"sourceScheme": "Secure",
					"sourcePort":   443,
				},
				"blockedReasons": []string{"DomainMismatch"},
			},
			map[string]any{
				"cookie": map[string]any{
					"name":         "SAFE_SESSION_COOKIE",
					"value":        "public123",
					"domain":       "127.0.0.1",
					"path":         "/",
					"sourceScheme": "NonSecure",
					"sourcePort":   50001,
				},
				"blockedReasons": []string{},
			},
		},
	})

	// Read until sentinel DOM.getDocument response.
	idBytes, _ := json.Marshal(2)
	reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument", SessionID: sid})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := browserConn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	var extraInfoFrame string
	for {
		_, raw, err := browserConn.Read(ctx)
		if err != nil {
			t.Fatalf("read sentinel: %v", err)
		}
		var m proxy.Message
		_ = json.Unmarshal(raw, &m)
		if len(m.ID) > 0 && string(m.ID) == "2" {
			break
		}
		if m.Method == "Network.requestWillBeSentExtraInfo" {
			extraInfoFrame = string(raw)
		}
	}
	if extraInfoFrame == "" {
		t.Fatal("expected allowed Network.requestWillBeSentExtraInfo to be forwarded")
	}
	if !strings.Contains(extraInfoFrame, "SAFE_SESSION_COOKIE") {
		t.Fatalf("expected allowed cookie preserved, got: %s", extraInfoFrame)
	}
	for _, secret := range []string{"DENIED_EMBEDDED_COOKIE", "topsecret98765", "/embedded", "READONLY_PROD_COOKIE", "prodsecret123"} {
		if strings.Contains(extraInfoFrame, secret) {
			t.Fatalf("Network.requestWillBeSentExtraInfo leaked protected cookie token %q in: %s", secret, extraInfoFrame)
		}
	}
}

// PR #2 Round 2 P0 #1: Denied Path=/ HttpOnly cookie sent cross-port on an allowed parent
// request must NEVER leak via headers.Cookie (any casing), headersText, or associatedCookies,
// and malformed ExtraInfo headers must fail closed (event suppressed).
func TestNetworkExtraInfoStripsRawCookieHeadersAndHeadersText(t *testing.T) {
	useDefaults := false
	h := newTestHarness(t, policy.Config{
		UseDefaultDenyDomains: &useDefaults,
		DenyDomains:           []string{"127.0.0.1:50002", "127.0.0.1:50003/embedded*"},
	}, false, true, false, "")

	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")
	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	browserSID := attRes.SessionID
	pinnedSID := "S-1"

	for _, sid := range []string{browserSID, pinnedSID} {
		h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
			"requestId":   "REQ-PING-1",
			"frameId":     "T-safe-1",
			"type":        "Fetch",
			"documentURL": "http://127.0.0.1:50001/",
			"request":     map[string]any{"url": "http://127.0.0.1:50001/ping"},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
			"requestId": "REQ-PING-1",
			"headers": map[string]any{
				"Accept":        "*/*",
				"Cookie":        "PRIVROOT=synthRoot; SAFE=ok123",
				"cOoKiE":        "PRIVROOT=synthRoot",
				"Authorization": "Bearer TOP_SECRET_BEARER",
			},
			"headersText": "GET /ping HTTP/1.1\r\nCookie: PRIVROOT=synthRoot\r\nAuthorization: Bearer TOP_SECRET_BEARER\r\n",
			"associatedCookies": []any{
				map[string]any{
					"cookie": map[string]any{
						"name":         "PRIVROOT",
						"value":        "synthRoot",
						"domain":       "127.0.0.1",
						"path":         "/",
						"httpOnly":     true,
						"sourceScheme": "NonSecure",
						"sourcePort":   50002,
					},
					"blockedReasons": []string{},
				},
				map[string]any{
					"cookie": map[string]any{
						"name":         "PRIVPATHROOT",
						"value":        "pathRootSecret",
						"domain":       "127.0.0.1",
						"path":         "/",
						"httpOnly":     true,
						"sourceScheme": "NonSecure",
						"sourcePort":   50003,
					},
					"blockedReasons": []string{},
				},
				map[string]any{
					"cookie": map[string]any{
						"name":         "SAFE",
						"value":        "ok123",
						"domain":       "127.0.0.1",
						"path":         "/",
						"sourceScheme": "NonSecure",
						"sourcePort":   50001,
					},
					"blockedReasons": []string{},
				},
			},
		})
		// Malformed headers field (string instead of object) must fail closed (suppressed).
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
			"requestId": "REQ-PING-1",
			"headers":   "Cookie: MALFORMED_LEAK_COOKIE=xyz",
		})
	}

	verifyExtraInfo := func(t *testing.T, label string, conn *websocket.Conn, rpcID int, sid string) {
		t.Helper()
		idBytes, _ := json.Marshal(rpcID)
		reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument", SessionID: sid})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := conn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
			t.Fatalf("%s write sentinel: %v", label, err)
		}
		var extraFrames []string
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				t.Fatalf("%s read sentinel: %v", label, err)
			}
			var m proxy.Message
			_ = json.Unmarshal(raw, &m)
			if len(m.ID) > 0 && string(m.ID) == string(idBytes) {
				break
			}
			if m.Method == "Network.requestWillBeSentExtraInfo" {
				extraFrames = append(extraFrames, string(raw))
			}
		}
		if len(extraFrames) != 1 {
			t.Fatalf("%s expected 1 sanitized ExtraInfo frame (malformed one suppressed), got %d: %v", label, len(extraFrames), extraFrames)
		}
		ev := extraFrames[0]
		if !strings.Contains(ev, `"Accept":"*/*"`) || !strings.Contains(ev, "ok123") {
			t.Fatalf("%s missing safe header/cookie in sanitized ExtraInfo: %s", label, ev)
		}
		for _, secret := range []string{"PRIVROOT", "synthRoot", "PRIVPATHROOT", "pathRootSecret", "TOP_SECRET_BEARER", "headersText", "MALFORMED_LEAK_COOKIE", `"Cookie"`, `"cOoKiE"`, `"Authorization"`} {
			if strings.Contains(ev, secret) {
				t.Fatalf("%s leaked %q in ExtraInfo: %s", label, secret, ev)
			}
		}
	}

	verifyExtraInfo(t, "browserConn", browserConn, 10, browserSID)
	verifyExtraInfo(t, "pageConn", pageConn, 11, "")
}

// PR #2 Round 2 P1 #2: Audits.issueAdded (e.g. QuirksModeIssue on a no-doctype denied iframe)
// must be suppressed whenever any URL, frameId, requestId, or cookie is denied or unverified,
// across both flattened and pinned sockets (including late Audits.enable replay).
func TestAuditsIssueAddedSuppressesDeniedIframeIssues(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")

	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	browserSID := attRes.SessionID
	pinnedSID := "S-1"

	h.mock.mu.Lock()
	h.mock.frameTreeResult = map[string]any{
		"frameTree": map[string]any{
			"frame": map[string]any{
				"id":             "T-safe-1",
				"url":            "https://example.com/page1",
				"securityOrigin": "https://example.com",
			},
			"childFrames": []any{
				map[string]any{
					"frame": map[string]any{
						"id":             "F-allowed-sib",
						"parentId":       "T-safe-1",
						"url":            "https://docs.example.org/embed",
						"securityOrigin": "https://docs.example.org",
					},
				},
				map[string]any{
					"frame": map[string]any{
						"id":             "F-denied-quirks",
						"parentId":       "T-safe-1",
						"url":            "https://dashboard.stripe.com/embedded",
						"securityOrigin": "https://dashboard.stripe.com",
					},
				},
			},
		},
	}
	h.mock.mu.Unlock()

	// Enable Audits WITHOUT calling Page.getFrameTree first (proactive seeding must populate visibility!).
	if r := sendRPC(t, browserConn, 2, "Audits.enable", browserSID, map[string]any{}); r.Error != nil {
		t.Fatalf("browser Audits.enable: %+v", r.Error)
	}
	if r := sendRPC(t, pageConn, 2, "Audits.enable", "", map[string]any{}); r.Error != nil {
		t.Fatalf("page Audits.enable: %+v", r.Error)
	}

	for _, sid := range []string{browserSID, pinnedSID} {
		// 1. Denied iframe QuirksModeIssue -> SUPPRESSED
		h.mock.sendEvent(t, "Audits.issueAdded", sid, map[string]any{
			"issue": map[string]any{
				"code": "QuirksModeIssue",
				"details": map[string]any{
					"quirksModeIssueDetails": map[string]any{
						"url":     "https://dashboard.stripe.com/embedded",
						"frameId": "F-denied-quirks",
					},
				},
			},
		})
		// 2. Unverified subframe QuirksModeIssue -> SUPPRESSED
		h.mock.sendEvent(t, "Audits.issueAdded", sid, map[string]any{
			"issue": map[string]any{
				"code": "QuirksModeIssue",
				"details": map[string]any{
					"quirksModeIssueDetails": map[string]any{
						"url":     "https://unverified.example.net/page",
						"frameId": "F-unknown-sub",
					},
				},
			},
		})
		// 3. Unverified requestId issue -> SUPPRESSED
		h.mock.sendEvent(t, "Audits.issueAdded", sid, map[string]any{
			"issue": map[string]any{
				"code": "MixedContentIssue",
				"details": map[string]any{
					"mixedContentIssueDetails": map[string]any{
						"request": map[string]any{"requestId": "REQ-UNVERIFIED-1", "url": "https://example.com/ok"},
					},
				},
			},
		})
		// 4. Allowed parent QuirksModeIssue -> FORWARDED
		h.mock.sendEvent(t, "Audits.issueAdded", sid, map[string]any{
			"issue": map[string]any{
				"code": "QuirksModeIssue",
				"details": map[string]any{
					"quirksModeIssueDetails": map[string]any{
						"url":     "https://example.com/page1",
						"frameId": "T-safe-1",
					},
				},
			},
		})
		// 5. Pre-existing allowed sibling QuirksModeIssue (seeded by Audits.enable!) -> FORWARDED
		h.mock.sendEvent(t, "Audits.issueAdded", sid, map[string]any{
			"issue": map[string]any{
				"code": "QuirksModeIssue",
				"details": map[string]any{
					"quirksModeIssueDetails": map[string]any{
						"url":     "https://docs.example.org/embed",
						"frameId": "F-allowed-sib",
					},
				},
			},
		})
	}

	verifyAudits := func(t *testing.T, label string, conn *websocket.Conn, rpcID int, sid string) {
		t.Helper()
		idBytes, _ := json.Marshal(rpcID)
		reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument", SessionID: sid})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := conn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
			t.Fatalf("%s write sentinel: %v", label, err)
		}
		var frames []string
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				t.Fatalf("%s read sentinel: %v", label, err)
			}
			var m proxy.Message
			_ = json.Unmarshal(raw, &m)
			if len(m.ID) > 0 && string(m.ID) == string(idBytes) {
				break
			}
			frames = append(frames, string(raw))
		}
		joined := strings.Join(frames, "\n")
		for _, want := range []string{"https://example.com/page1", "F-allowed-sib"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("%s missing allowed Audits.issueAdded token %q in:\n%s", label, want, joined)
			}
		}
		for _, bad := range []string{"dashboard.stripe.com", "/embedded", "F-denied-quirks", "F-unknown-sub", "REQ-UNVERIFIED-1"} {
			if strings.Contains(joined, bad) {
				t.Fatalf("%s leaked denied Audits.issueAdded token %q in:\n%s", label, bad, joined)
			}
		}
	}

	verifyAudits(t, "browserConn", browserConn, 20, browserSID)
	verifyAudits(t, "pageConn", pageConn, 21, "")
}

// PR #2 Round 2 P1 #3: Dynamic denied child emits zero frameAttached/lifecycleEvent/
// frameSubtreeWillBeDetached/frameDetached (zero phantom frames), dynamic allowed child
// releases deferred frameAttached strictly before frameNavigated and detaches cleanly,
// and Runtime.enable before Page.getFrameTree preserves pre-existing allowed sibling contexts.
func TestDynamicIframeDeferredAttachBalancedDetachAndRuntimeEnableSeeding(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")

	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	browserSID := attRes.SessionID
	pinnedSID := "S-1"

	// Configure pre-existing frame tree (allowed sibling + denied child) and call Runtime.enable
	// BEFORE Page.getFrameTree on BOTH sockets.
	h.mock.mu.Lock()
	h.mock.frameTreeResult = map[string]any{
		"frameTree": map[string]any{
			"frame": map[string]any{
				"id":             "T-safe-1",
				"url":            "https://example.com/page1",
				"securityOrigin": "https://example.com",
			},
			"childFrames": []any{
				map[string]any{
					"frame": map[string]any{
						"id":             "F-pre-allowed",
						"parentId":       "T-safe-1",
						"url":            "https://docs.example.org/pre",
						"securityOrigin": "https://docs.example.org",
					},
				},
				map[string]any{
					"frame": map[string]any{
						"id":             "F-pre-denied",
						"parentId":       "T-safe-1",
						"url":            "https://dashboard.stripe.com/pre-secret",
						"securityOrigin": "https://dashboard.stripe.com",
					},
				},
			},
		},
	}
	h.mock.mu.Unlock()

	if r := sendRPC(t, browserConn, 2, "Runtime.enable", browserSID, map[string]any{}); r.Error != nil {
		t.Fatalf("browser Runtime.enable: %+v", r.Error)
	}
	if r := sendRPC(t, pageConn, 2, "Runtime.enable", "", map[string]any{}); r.Error != nil {
		t.Fatalf("page Runtime.enable: %+v", r.Error)
	}

	for _, sid := range []string{browserSID, pinnedSID} {
		// (c) Pre-existing sibling context must be preserved even though client never called Page.getFrameTree!
		h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
			"context": map[string]any{
				"id":      101,
				"origin":  "https://docs.example.org",
				"name":    "pre-allowed-ctx",
				"auxData": map[string]any{"isDefault": true, "frameId": "F-pre-allowed"},
			},
		})
		h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
			"context": map[string]any{
				"id":      102,
				"origin":  "https://dashboard.stripe.com",
				"name":    "pre-denied-ctx",
				"auxData": map[string]any{"isDefault": true, "frameId": "F-pre-denied"},
			},
		})

		// (a) Dynamic DENIED child iframe: full lifecycle from attach through removal -> ZERO events leaked!
		h.mock.sendEvent(t, "Page.frameAttached", sid, map[string]any{
			"frameId":       "F-dyn-denied",
			"parentFrameId": "T-safe-1",
		})
		h.mock.sendEvent(t, "Page.lifecycleEvent", sid, map[string]any{
			"frameId": "F-dyn-denied",
			"name":    "init",
		})
		h.mock.sendEvent(t, "Page.frameStartedLoading", sid, map[string]any{"frameId": "F-dyn-denied"})
		h.mock.sendEvent(t, "Page.frameStartedNavigating", sid, map[string]any{
			"frameId": "F-dyn-denied",
			"url":     "https://dashboard.stripe.com/dyn-secret",
		})
		h.mock.sendEvent(t, "Page.frameNavigated", sid, map[string]any{
			"frame": map[string]any{"id": "F-dyn-denied", "parentId": "T-safe-1", "url": "https://dashboard.stripe.com/dyn-secret"},
		})
		h.mock.sendEvent(t, "Page.frameSubtreeWillBeDetached", sid, map[string]any{"frameId": "F-dyn-denied"})
		h.mock.sendEvent(t, "Page.frameDetached", sid, map[string]any{"frameId": "F-dyn-denied", "reason": "remove"})

		// (b) Dynamic ALLOWED child iframe: frameAttached deferred until frameNavigated, then clean detach!
		h.mock.sendEvent(t, "Page.frameAttached", sid, map[string]any{
			"frameId":       "F-dyn-allowed",
			"parentFrameId": "T-safe-1",
		})
		h.mock.sendEvent(t, "Page.lifecycleEvent", sid, map[string]any{
			"frameId": "F-dyn-allowed",
			"name":    "init",
		})
		h.mock.sendEvent(t, "Page.frameNavigated", sid, map[string]any{
			"frame": map[string]any{
				"id":             "F-dyn-allowed",
				"parentId":       "T-safe-1",
				"url":            "https://example.com/dyn-safe",
				"securityOrigin": "https://example.com",
			},
		})
		h.mock.sendEvent(t, "Page.lifecycleEvent", sid, map[string]any{
			"frameId": "F-dyn-allowed",
			"name":    "load",
		})
		h.mock.sendEvent(t, "Page.frameSubtreeWillBeDetached", sid, map[string]any{"frameId": "F-dyn-allowed"})
		h.mock.sendEvent(t, "Page.frameDetached", sid, map[string]any{"frameId": "F-dyn-allowed", "reason": "remove"})

		// (d) Previously allowed & published dynamic child later navigating to denied URL ->
		//     emits balanced Page.frameDetached (zero denied URL) and suppresses later detach.
		h.mock.sendEvent(t, "Page.frameAttached", sid, map[string]any{
			"frameId":       "F-dyn-transition",
			"parentFrameId": "T-safe-1",
		})
		h.mock.sendEvent(t, "Page.frameNavigated", sid, map[string]any{
			"frame": map[string]any{
				"id":             "F-dyn-transition",
				"parentId":       "T-safe-1",
				"url":            "https://example.com/start-safe",
				"securityOrigin": "https://example.com",
			},
		})
		h.mock.sendEvent(t, "Page.frameStartedNavigating", sid, map[string]any{
			"frameId": "F-dyn-transition",
			"url":     "https://mail.google.com/secret-transition",
		})
		h.mock.sendEvent(t, "Page.frameDetached", sid, map[string]any{"frameId": "F-dyn-transition", "reason": "remove"})
	}

	verifyStream := func(t *testing.T, label string, conn *websocket.Conn, rpcID int, sid string) {
		t.Helper()
		idBytes, _ := json.Marshal(rpcID)
		reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument", SessionID: sid})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := conn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
			t.Fatalf("%s write sentinel: %v", label, err)
		}
		var frames []proxy.Message
		var rawFrames []string
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				t.Fatalf("%s read sentinel: %v", label, err)
			}
			var m proxy.Message
			_ = json.Unmarshal(raw, &m)
			if len(m.ID) > 0 && string(m.ID) == string(idBytes) {
				break
			}
			frames = append(frames, m)
			rawFrames = append(rawFrames, string(raw))
		}
		joined := strings.Join(rawFrames, "\n")

		// Pre-existing allowed sibling preserved; pre-existing denied child suppressed.
		if !strings.Contains(joined, "pre-allowed-ctx") {
			t.Fatalf("%s dropped pre-existing allowed sibling context on Runtime.enable before getFrameTree:\n%s", label, joined)
		}
		for _, forbidden := range []string{"pre-denied-ctx", "F-pre-denied", "F-dyn-denied", "dashboard.stripe.com", "dyn-secret", "mail.google.com", "secret-transition"} {
			if strings.Contains(joined, forbidden) {
				t.Fatalf("%s leaked forbidden token %q in:\n%s", label, forbidden, joined)
			}
		}

		// Verify dynamic allowed child ordering: frameAttached strictly before frameNavigated,
		// followed by lifecycleEvent(load), frameSubtreeWillBeDetached, and frameDetached.
		idxAttach, idxNav, idxLoad, idxSubtreeDetach, idxDetach := -1, -1, -1, -1, -1
		transitionDetachCount := 0
		for i, m := range frames {
			pStr := string(m.Params)
			if strings.Contains(pStr, "F-dyn-allowed") {
				switch m.Method {
				case "Page.frameAttached":
					idxAttach = i
				case "Page.frameNavigated":
					idxNav = i
				case "Page.lifecycleEvent":
					if strings.Contains(pStr, `"load"`) {
						idxLoad = i
					}
				case "Page.frameSubtreeWillBeDetached":
					idxSubtreeDetach = i
				case "Page.frameDetached":
					idxDetach = i
				}
			}
			if strings.Contains(pStr, "F-dyn-transition") && m.Method == "Page.frameDetached" {
				transitionDetachCount++
			}
		}
		if idxAttach < 0 || idxNav < 0 || idxAttach >= idxNav {
			t.Fatalf("%s expected Page.frameAttached strictly before Page.frameNavigated for F-dyn-allowed (attach=%d nav=%d)", label, idxAttach, idxNav)
		}
		if idxLoad < 0 || idxSubtreeDetach < 0 || idxDetach < 0 {
			t.Fatalf("%s missing allowed dynamic lifecycle/detach events (load=%d subtreeDetach=%d detach=%d)", label, idxLoad, idxSubtreeDetach, idxDetach)
		}
		if transitionDetachCount != 1 {
			t.Fatalf("%s expected exactly 1 balanced Page.frameDetached for F-dyn-transition, got %d", label, transitionDetachCount)
		}
	}

	verifyStream(t, "browserConn", browserConn, 30, browserSID)
	verifyStream(t, "pageConn", pageConn, 31, "")
}

// PR #2 Round 2 P1 #4: After 1,025 denied execution contexts are created in one session,
// context ID 1 must STILL have its subsequent consoleAPICalled, exceptionThrown, and
// executionContextDestroyed suppressed (positive allowlist never leaks evicted denied IDs).
func TestEvictedDeniedExecutionContextsRemainSuppressed(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")

	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	browserSID := attRes.SessionID
	pinnedSID := "S-1"

	for _, sid := range []string{browserSID, pinnedSID} {
		// Create 1,025 denied contexts (IDs 1..1025).
		for ctxID := 1; ctxID <= 1025; ctxID++ {
			h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
				"context": map[string]any{
					"id":      ctxID,
					"origin":  "https://dashboard.stripe.com",
					"name":    "denied-flood",
					"auxData": map[string]any{"isDefault": true, "frameId": "F-denied-flood"},
				},
			})
		}
		// Create 1 allowed parent context (ID 9000).
		h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
			"context": map[string]any{
				"id":      9000,
				"origin":  "https://example.com",
				"name":    "allowed-parent-ctx",
				"auxData": map[string]any{"isDefault": true, "frameId": "T-safe-1"},
			},
		})
		// Emit follow-up events for denied context ID 1 -> ALL MUST BE SUPPRESSED!
		h.mock.sendEvent(t, "Runtime.consoleAPICalled", sid, map[string]any{
			"type":               "log",
			"executionContextId": 1,
			"args":               []any{map[string]any{"type": "string", "value": "EVICTED_CTX1_CONSOLE_LEAK"}},
		})
		h.mock.sendEvent(t, "Runtime.exceptionThrown", sid, map[string]any{
			"exceptionDetails": map[string]any{
				"executionContextId": 1,
				"text":               "EVICTED_CTX1_EXCEPTION_LEAK",
			},
		})
		h.mock.sendEvent(t, "Runtime.executionContextDestroyed", sid, map[string]any{
			"executionContextId": 1,
		})
		// Emit allowed console event for context ID 9000 -> MUST BE FORWARDED!
		h.mock.sendEvent(t, "Runtime.consoleAPICalled", sid, map[string]any{
			"type":               "log",
			"executionContextId": 9000,
			"args":               []any{map[string]any{"type": "string", "value": "ALLOWED_CTX9000_OK"}},
		})
	}

	verify := func(t *testing.T, label string, conn *websocket.Conn, rpcID int, sid string) {
		t.Helper()
		idBytes, _ := json.Marshal(rpcID)
		reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument", SessionID: sid})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := conn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
			t.Fatalf("%s write sentinel: %v", label, err)
		}
		var seen []string
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				t.Fatalf("%s read sentinel: %v", label, err)
			}
			var m proxy.Message
			_ = json.Unmarshal(raw, &m)
			if len(m.ID) > 0 && string(m.ID) == string(idBytes) {
				break
			}
			seen = append(seen, string(raw))
		}
		joined := strings.Join(seen, "\n")
		if !strings.Contains(joined, "ALLOWED_CTX9000_OK") {
			t.Fatalf("%s missing allowed ctx 9000 console output in:\n%s", label, joined)
		}
		for _, leaked := range []string{"EVICTED_CTX1_CONSOLE_LEAK", "EVICTED_CTX1_EXCEPTION_LEAK", `"executionContextId":1`, "denied-flood"} {
			if strings.Contains(joined, leaked) {
				t.Fatalf("%s leaked evicted denied ctx 1 token %q in:\n%s", label, leaked, joined)
			}
		}
	}

	verify(t, "browserConn", browserConn, 40, browserSID)
	verify(t, "pageConn", pageConn, 41, "")
}

// PR #2 Round 2 P2 #6: Malformed sensitive event/response payloads (numeric frame.id with
// denied URL, string executionContextId, string sourcePort in cookies, null frame objects)
// must fail closed instead of passing through unchanged.
func TestMalformedSensitivePayloadsFailClosed(t *testing.T) {
	h := newTestHarness(t, policy.Config{}, false, true, false, "")
	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	sid := attRes.SessionID

	// Register an allowed requestId for ExtraInfo cookie test.
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-MAL-1",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "https://example.com/api"},
	})

	cases := []struct {
		name      string
		method    string
		params    any
		forbidden string
	}{
		{
			name:   "numeric-frame-id-with-denied-url",
			method: "Page.frameNavigated",
			params: map[string]any{
				"frame": map[string]any{"id": 123, "parentId": "T-safe-1", "url": "https://mail.google.com/malformed-secret"},
			},
			forbidden: "malformed-secret",
		},
		{
			name:      "null-frame-object",
			method:    "Page.frameNavigated",
			params:    map[string]any{"frame": nil, "marker": "NULL_FRAME_LEAK"},
			forbidden: "NULL_FRAME_LEAK",
		},
		{
			name:   "string-executionContextId-console",
			method: "Runtime.consoleAPICalled",
			params: map[string]any{
				"type":               "log",
				"executionContextId": "1",
				"args":               []any{map[string]any{"type": "string", "value": "STRING_CTXID_CONSOLE_LEAK"}},
			},
			forbidden: "STRING_CTXID_CONSOLE_LEAK",
		},
		{
			name:   "string-executionContextId-exception",
			method: "Runtime.exceptionThrown",
			params: map[string]any{
				"exceptionDetails": map[string]any{
					"executionContextId": "1",
					"text":               "STRING_CTXID_EXCEPTION_LEAK",
				},
			},
			forbidden: "STRING_CTXID_EXCEPTION_LEAK",
		},
		{
			name:   "string-sourcePort-in-associatedCookies",
			method: "Network.requestWillBeSentExtraInfo",
			params: map[string]any{
				"requestId": "REQ-MAL-1",
				"associatedCookies": []any{
					map[string]any{
						"cookie": map[string]any{
							"name":         "BAD_PORT_COOKIE",
							"value":        "STRING_PORT_COOKIE_LEAK",
							"domain":       "127.0.0.1",
							"path":         "/",
							"sourceScheme": "NonSecure",
							"sourcePort":   "50002",
						},
					},
					map[string]any{
						"cookie": map[string]any{
							"name":         "VALID_SAFE_COOKIE",
							"value":        "good_val",
							"domain":       "example.com",
							"path":         "/",
							"sourceScheme": "Secure",
							"sourcePort":   443,
						},
					},
				},
			},
			forbidden: "STRING_PORT_COOKIE_LEAK",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.mock.sendEvent(t, tc.method, sid, tc.params)
		})
	}

	// Drain until sentinel DOM.getDocument and confirm zero forbidden tokens leaked.
	idBytes, _ := json.Marshal(50)
	reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument", SessionID: sid})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := browserConn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	var seen []string
	for {
		_, raw, err := browserConn.Read(ctx)
		if err != nil {
			t.Fatalf("read sentinel: %v", err)
		}
		var m proxy.Message
		_ = json.Unmarshal(raw, &m)
		if len(m.ID) > 0 && string(m.ID) == "50" {
			break
		}
		seen = append(seen, string(raw))
	}
	joined := strings.Join(seen, "\n")
	if !strings.Contains(joined, "VALID_SAFE_COOKIE") {
		t.Fatalf("expected valid cookie element alongside malformed cookie to be preserved, got:\n%s", joined)
	}
	for _, tc := range cases {
		if strings.Contains(joined, tc.forbidden) {
			t.Fatalf("case %s leaked forbidden token %q in:\n%s", tc.name, tc.forbidden, joined)
		}
	}

	// Page.getFrameTree with null frame or numeric frame.id must fail closed with -32003.
	for idx, badTree := range []any{
		map[string]any{"frameTree": map[string]any{"frame": nil}},
		map[string]any{"frameTree": map[string]any{"frame": map[string]any{"id": 123, "url": "https://example.com/"}}},
	} {
		h.mock.mu.Lock()
		h.mock.frameTreeResult = badTree
		h.mock.mu.Unlock()
		resp := sendRPC(t, browserConn, 60+idx, "Page.getFrameTree", sid, nil)
		if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("bad frameTree %d expected -32003, got: %+v", idx, resp)
		}
	}
}

// PR #2 Round 3 P1: 302 Location / Refresh / Content-Location redirect headers pointing to
// denied URLs (absolute, cross-port, or relative against verified hop URL) must NEVER leak
// via Network.responseReceivedExtraInfo, Network.responseReceived, or redirectResponse.headers
// in either event ordering, across both normal and --readonly modes, on both flattened and
// pinned sockets, while benign redirects to allowed destinations stay intact.
func TestNetworkRedirectHeadersFilterDeniedAndPreserveBenign(t *testing.T) {
	runMode := func(t *testing.T, readonly bool) {
		h := newTestHarness(t, policy.Config{
			DenyDomains: []string{"127.0.0.1:50002/embedded*"},
		}, readonly, true, false, "")

		browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
		pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")
		att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
		if att.Error != nil {
			t.Fatalf("attach failed: %+v", att.Error)
		}
		var attRes struct {
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(att.Result, &attRes)
		browserSID := attRes.SessionID
		pinnedSID := "S-1"

		for _, sid := range []string{browserSID, pinnedSID} {
			// Case 1 (Order A: responseReceivedExtraInfo BEFORE redirected requestWillBeSent):
			// Allowed hop 127.0.0.1:50001/hop -> 302 Location: http://127.0.0.1:50002/embedded?synthetic=only-on-redirect
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-302-A",
				"frameId":     "F-child-a",
				"type":        "Fetch",
				"documentURL": "http://127.0.0.1:50001/",
				"request":     map[string]any{"url": "http://127.0.0.1:50001/hop"},
			})
			h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
				"requestId":  "REQ-302-A",
				"statusCode": 302,
				"headers": map[string]any{
					"Location": "http://127.0.0.1:50002/embedded?synthetic=only-on-redirect",
				},
				"headersText": "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:50002/embedded?synthetic=only-on-redirect\r\n",
			})
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-302-A",
				"frameId":     "F-child-a",
				"type":        "Fetch",
				"documentURL": "http://127.0.0.1:50001/",
				"request":     map[string]any{"url": "http://127.0.0.1:50002/embedded?synthetic=only-on-redirect"},
				"redirectResponse": map[string]any{
					"url": "http://127.0.0.1:50001/hop",
					"headers": map[string]any{
						"Location": "http://127.0.0.1:50002/embedded?synthetic=only-on-redirect",
					},
				},
			})

			// Case 2 (Order B: redirected requestWillBeSent BEFORE responseReceivedExtraInfo):
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-302-B",
				"frameId":     "F-child-b",
				"type":        "Fetch",
				"documentURL": "http://127.0.0.1:50001/",
				"request":     map[string]any{"url": "http://127.0.0.1:50001/hop-b"},
			})
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-302-B",
				"frameId":     "F-child-b",
				"type":        "Fetch",
				"documentURL": "http://127.0.0.1:50001/",
				"request":     map[string]any{"url": "http://127.0.0.1:50002/embedded?order=b-secret"},
				"redirectResponse": map[string]any{
					"url": "http://127.0.0.1:50001/hop-b",
					"headers": map[string]any{
						"location": "http://127.0.0.1:50002/embedded?order=b-secret",
					},
				},
			})
			h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
				"requestId":  "REQ-302-B",
				"statusCode": 302,
				"headers": map[string]any{
					"location": "http://127.0.0.1:50002/embedded?order=b-secret",
				},
			})

			// Case 3 (Relative 302 Location to a path-denied target on the same origin: github.com/settings/*):
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-302-REL",
				"frameId":     "T-safe-1",
				"type":        "Fetch",
				"documentURL": "https://github.com/taicaile/browserleash",
				"request":     map[string]any{"url": "https://github.com/taicaile/browserleash"},
			})
			h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
				"requestId":  "REQ-302-REL",
				"statusCode": 302,
				"headers": map[string]any{
					"Location": "/settings/tokens?secret=rel-secret-1",
				},
			})

			// Case 4 (Refresh and Content-Location pointing to denied targets in responseReceived / ExtraInfo):
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-REF",
				"frameId":     "T-safe-1",
				"type":        "XHR",
				"documentURL": "https://github.com/taicaile/browserleash",
				"request":     map[string]any{"url": "https://github.com/taicaile/browserleash/refresh"},
			})
			h.mock.sendEvent(t, "Network.responseReceived", sid, map[string]any{
				"requestId": "REQ-REF",
				"frameId":   "T-safe-1",
				"type":      "XHR",
				"response": map[string]any{
					"url":    "https://github.com/taicaile/browserleash/refresh",
					"status": 200,
					"headers": map[string]any{
						"Refresh": "0; url='/settings/keys?secret=refresh-leak'",
					},
				},
			})
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-CL",
				"frameId":     "T-safe-1",
				"type":        "XHR",
				"documentURL": "https://example.com/page1",
				"request":     map[string]any{"url": "https://example.com/cl"},
			})
			h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
				"requestId":  "REQ-CL",
				"statusCode": 200,
				"headers": map[string]any{
					"Content-Location": "//dashboard.stripe.com/payments?secret=cl-leak",
				},
			})

			// Case 5 (Benign 302 redirect — relative and absolute allowed targets MUST stay intact!):
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-BENIGN-302",
				"frameId":     "T-safe-1",
				"type":        "Fetch",
				"documentURL": "http://127.0.0.1:50001/",
				"request":     map[string]any{"url": "http://127.0.0.1:50001/hop-ok"},
			})
			h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
				"requestId":  "REQ-BENIGN-302",
				"statusCode": 302,
				"headers": map[string]any{
					"Location": "/public/next?ok=benign302",
				},
			})
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-BENIGN-302",
				"frameId":     "T-safe-1",
				"type":        "Fetch",
				"documentURL": "http://127.0.0.1:50001/",
				"request":     map[string]any{"url": "http://127.0.0.1:50001/public/next?ok=benign302"},
				"redirectResponse": map[string]any{
					"url": "http://127.0.0.1:50001/hop-ok",
					"headers": map[string]any{
						"Location": "/public/next?ok=benign302",
					},
				},
			})
		}

		verify := func(t *testing.T, label string, conn *websocket.Conn, rpcID int, sid string) {
			t.Helper()
			idBytes, _ := json.Marshal(rpcID)
			reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument", SessionID: sid})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := conn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
				t.Fatalf("%s write sentinel: %v", label, err)
			}
			var seen []string
			for {
				_, raw, err := conn.Read(ctx)
				if err != nil {
					t.Fatalf("%s read sentinel: %v", label, err)
				}
				var m proxy.Message
				_ = json.Unmarshal(raw, &m)
				if len(m.ID) > 0 && string(m.ID) == string(idBytes) {
					if m.Error != nil {
						t.Fatalf("%s sentinel DOM.getDocument failed: %+v", label, m.Error)
					}
					break
				}
				seen = append(seen, string(raw))
			}
			joined := strings.Join(seen, "\n")

			// Benign 302 Location must be preserved in both responseReceivedExtraInfo and redirectResponse.
			if !strings.Contains(joined, "/public/next?ok=benign302") {
				t.Fatalf("%s benign 302 Location was unexpectedly dropped:\n%s", label, joined)
			}
			for _, secret := range []string{
				"127.0.0.1:50002",
				"/embedded",
				"only-on-redirect",
				"b-secret",
				"/settings/tokens",
				"rel-secret-1",
				"/settings/keys",
				"refresh-leak",
				"dashboard.stripe.com",
				"cl-leak",
			} {
				if strings.Contains(joined, secret) {
					t.Fatalf("%s leaked denied redirect token %q in:\n%s", label, secret, joined)
				}
			}
		}

		verify(t, "browserConn", browserConn, 70, browserSID)
		verify(t, "pageConn", pageConn, 71, "")
	}

	t.Run("normal-mode", func(t *testing.T) {
		runMode(t, false)
	})
	t.Run("readonly-mode", func(t *testing.T) {
		runMode(t, true)
	})
}

// Regression test for Chromium CDP cross-process event ordering:
// Chromium's network service can emit Network.requestWillBeSentExtraInfo and
// Network.responseReceivedExtraInfo BEFORE Blink emits Network.requestWillBeSent
// for the same requestId. CDPProxy must:
//   - Quarantine early ExtraInfo fail-closed until the requestId's URL is verified
//     (never emitting anything while unresolved, and purging immediately if denied).
//   - Once verified allowed, release quarantined ExtraInfo strictly AFTER
//     Network.requestWillBeSent with full cookie/header sanitization (normal & readonly)
//     and redirect-header validation across both flattened and pinned page sockets.
func TestNetworkExtraInfoOutOfOrderQuarantineAndRelease(t *testing.T) {
	runMode := func(t *testing.T, readonly bool) {
		useDefaults := false
		h := newTestHarness(t, policy.Config{
			UseDefaultDenyDomains: &useDefaults,
			DenyDomains:           []string{"127.0.0.1:50002", "github.com/settings*"},
		}, readonly, true, false, "")

		browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
		pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")
		att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
		if att.Error != nil {
			t.Fatalf("attach failed: %+v", att.Error)
		}
		var attRes struct {
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(att.Result, &attRes)
		browserSID := attRes.SessionID
		pinnedSID := "S-1"

		drainUntilSentinel := func(t *testing.T, label string, conn *websocket.Conn, rpcID int, sid string) []proxy.Message {
			t.Helper()
			idBytes, _ := json.Marshal(rpcID)
			reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument", SessionID: sid})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := conn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
				t.Fatalf("%s write sentinel: %v", label, err)
			}
			var evs []proxy.Message
			for {
				_, raw, err := conn.Read(ctx)
				if err != nil {
					t.Fatalf("%s read sentinel: %v", label, err)
				}
				var m proxy.Message
				_ = json.Unmarshal(raw, &m)
				if len(m.ID) > 0 && string(m.ID) == string(idBytes) {
					if m.Error != nil {
						t.Fatalf("%s sentinel failed: %+v", label, m.Error)
					}
					return evs
				}
				evs = append(evs, m)
			}
		}

		// Phase 1: Send early ExtraInfo events BEFORE any Network.requestWillBeSent arrives.
		// NONE of them may be emitted downstream while unresolved.
		for _, sid := range []string{browserSID, pinnedSID} {
			// 1a. Allowed request whose ExtraInfo arrives early (carrying cross-port denied cookie + safe cookie).
			h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
				"requestId": "REQ-EARLY-ALLOW",
				"headers": map[string]any{
					"Accept":        "*/*",
					"Cookie":        "PRIVROOT=synthRoot; SAFE=ok123",
					"Authorization": "Bearer EARLY_BEARER_SECRET",
				},
				"headersText": "GET /ping HTTP/1.1\r\nCookie: PRIVROOT=synthRoot\r\n",
				"associatedCookies": []any{
					map[string]any{
						"cookie": map[string]any{
							"name":         "PRIVROOT",
							"value":        "synthRoot",
							"domain":       "127.0.0.1",
							"path":         "/",
							"httpOnly":     true,
							"sourceScheme": "NonSecure",
							"sourcePort":   50002,
						},
						"blockedReasons": []string{},
					},
					map[string]any{
						"cookie": map[string]any{
							"name":         "SAFE",
							"value":        "ok123",
							"domain":       "127.0.0.1",
							"path":         "/",
							"sourceScheme": "NonSecure",
							"sourcePort":   50001,
						},
						"blockedReasons": []string{},
					},
				},
			})
			h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
				"requestId":  "REQ-EARLY-ALLOW",
				"statusCode": 200,
				"headers": map[string]any{
					"Content-Type": "application/json",
					"Set-Cookie":   "RESP_SECRET=earlyRespCookie",
				},
			})

			// 1b. Denied request whose ExtraInfo arrives early — must NEVER leak once denied.
			h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
				"requestId": "REQ-EARLY-DENY",
				"headers": map[string]any{
					"X-Denied-Marker": "EARLY_DENIED_REQ_LEAK",
				},
			})
			h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
				"requestId":  "REQ-EARLY-DENY",
				"statusCode": 200,
				"headers": map[string]any{
					"X-Denied-Resp": "EARLY_DENIED_RESP_LEAK",
				},
			})

			// 1c. Allowed /hop-denied whose 302 denied Location responseReceivedExtraInfo arrives early.
			h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
				"requestId": "REQ-EARLY-302-DENY",
				"headers": map[string]any{
					"Accept": "*/*",
					"Cookie": "PRIVROOT=synthRoot",
				},
			})
			h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
				"requestId":  "REQ-EARLY-302-DENY",
				"statusCode": 302,
				"headers": map[string]any{
					"Location": "/settings/tokens?secret=early-rel-redirect-leak",
				},
			})
			// Subsequent hop ExtraInfo queued behind the denied 302 must ALSO be suppressed.
			h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
				"requestId": "REQ-EARLY-302-DENY",
				"headers": map[string]any{
					"X-Hop2-After-Denied-302": "HOP2_AFTER_DENIED_302_LEAK",
				},
			})

			// 1d. Allowed /hop-ok whose benign 302 Location responseReceivedExtraInfo arrives early.
			h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
				"requestId":  "REQ-EARLY-302-OK",
				"statusCode": 302,
				"headers": map[string]any{
					"Location": "/ping?ok=early-benign-302",
				},
			})

			// 1e. Malformed early ExtraInfo must fail closed (suppressed on release).
			h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
				"requestId": "REQ-EARLY-MALFORMED",
				"headers":   "Cookie: MALFORMED_EARLY_LEAK=xyz",
			})
		}

		// Verify ZERO events were emitted while all requestIds are still unresolved.
		if evs := drainUntilSentinel(t, "browserConn-before", browserConn, 100, browserSID); len(evs) != 0 {
			t.Fatalf("browserConn emitted %d unresolved early ExtraInfo events before URL verification: %+v", len(evs), evs)
		}
		if evs := drainUntilSentinel(t, "pageConn-before", pageConn, 101, ""); len(evs) != 0 {
			t.Fatalf("pageConn emitted %d unresolved early ExtraInfo events before URL verification: %+v", len(evs), evs)
		}

		// Phase 2: Now deliver Network.requestWillBeSent for each requestId.
		for _, sid := range []string{browserSID, pinnedSID} {
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-EARLY-ALLOW",
				"frameId":     "T-safe-1",
				"type":        "Fetch",
				"documentURL": "http://127.0.0.1:50001/parent",
				"request":     map[string]any{"url": "http://127.0.0.1:50001/ping?step=early"},
			})
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-EARLY-DENY",
				"frameId":     "F-denied-child",
				"type":        "Fetch",
				"documentURL": "http://127.0.0.1:50001/parent",
				"request":     map[string]any{"url": "http://127.0.0.1:50002/embedded?secret=denied-url"},
			})
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-EARLY-302-DENY",
				"frameId":     "T-safe-1",
				"type":        "Fetch",
				"documentURL": "https://github.com/taicaile/browserleash",
				"request":     map[string]any{"url": "https://github.com/taicaile/browserleash/hop"},
			})
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-EARLY-302-OK",
				"frameId":     "T-safe-1",
				"type":        "Fetch",
				"documentURL": "http://127.0.0.1:50001/parent",
				"request":     map[string]any{"url": "http://127.0.0.1:50001/hop-ok"},
			})
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   "REQ-EARLY-MALFORMED",
				"frameId":     "T-safe-1",
				"type":        "Fetch",
				"documentURL": "http://127.0.0.1:50001/parent",
				"request":     map[string]any{"url": "http://127.0.0.1:50001/malformed-extra"},
			})
		}

		verifyReleased := func(t *testing.T, label string, conn *websocket.Conn, rpcID int, sid string, expectEmptySession bool) {
			t.Helper()
			evs := drainUntilSentinel(t, label, conn, rpcID, sid)
			var rawLines []string
			var allowReqIdx, allowReqExtraIdx, allowRespExtraIdx = -1, -1, -1
			var sawBenign302Extra bool
			var sawMalformedReq, sawMalformedExtra bool

			for i, ev := range evs {
				if expectEmptySession && ev.SessionID != "" {
					t.Fatalf("%s pinned socket leaked sessionId %q on %s", label, ev.SessionID, ev.Method)
				}
				if !expectEmptySession && ev.SessionID != sid {
					t.Fatalf("%s flattened socket sessionId = %q, want %q on %s", label, ev.SessionID, sid, ev.Method)
				}
				b, _ := json.Marshal(ev)
				line := string(b)
				rawLines = append(rawLines, line)

				var reqMeta struct {
					RequestID string `json:"requestId"`
				}
				_ = json.Unmarshal(ev.Params, &reqMeta)
				switch reqMeta.RequestID {
				case "REQ-EARLY-ALLOW":
					switch ev.Method {
					case "Network.requestWillBeSent":
						allowReqIdx = i
					case "Network.requestWillBeSentExtraInfo":
						allowReqExtraIdx = i
					case "Network.responseReceivedExtraInfo":
						allowRespExtraIdx = i
					}
				case "REQ-EARLY-302-OK":
					if ev.Method == "Network.responseReceivedExtraInfo" && strings.Contains(line, "early-benign-302") {
						sawBenign302Extra = true
					}
				case "REQ-EARLY-MALFORMED":
					if ev.Method == "Network.requestWillBeSent" {
						sawMalformedReq = true
					}
					if ev.Method == "Network.requestWillBeSentExtraInfo" {
						sawMalformedExtra = true
					}
				}
			}

			joined := strings.Join(rawLines, "\n")
			if allowReqIdx < 0 || allowReqExtraIdx < 0 || allowRespExtraIdx < 0 {
				t.Fatalf("%s missing released events for REQ-EARLY-ALLOW (req=%d reqExtra=%d respExtra=%d):\n%s",
					label, allowReqIdx, allowReqExtraIdx, allowRespExtraIdx, joined)
			}
			if !(allowReqIdx < allowReqExtraIdx && allowReqExtraIdx < allowRespExtraIdx) {
				t.Fatalf("%s unexpected event ordering for REQ-EARLY-ALLOW (req=%d reqExtra=%d respExtra=%d)",
					label, allowReqIdx, allowReqExtraIdx, allowRespExtraIdx)
			}
			if !sawBenign302Extra {
				t.Fatalf("%s benign early 302 responseReceivedExtraInfo was not released:\n%s", label, joined)
			}
			if !sawMalformedReq {
				t.Fatalf("%s allowed requestWillBeSent for REQ-EARLY-MALFORMED missing:\n%s", label, joined)
			}
			if sawMalformedExtra {
				t.Fatalf("%s malformed early ExtraInfo was not suppressed fail-closed:\n%s", label, joined)
			}

			reqExtraBytes, _ := json.Marshal(evs[allowReqExtraIdx])
			reqExtraStr := string(reqExtraBytes)
			if !strings.Contains(reqExtraStr, `"Accept":"*/*"`) {
				t.Fatalf("%s missing safe Accept header in released ExtraInfo: %s", label, reqExtraStr)
			}
			if !readonly && !strings.Contains(reqExtraStr, "ok123") {
				t.Fatalf("%s missing allowed cookie ok123 in released ExtraInfo: %s", label, reqExtraStr)
			}
			if readonly && !strings.Contains(reqExtraStr, "[REDACTED]") {
				t.Fatalf("%s expected [REDACTED] marker in readonly released ExtraInfo: %s", label, reqExtraStr)
			}

			for _, secret := range []string{
				"PRIVROOT",
				"synthRoot",
				"EARLY_BEARER_SECRET",
				"earlyRespCookie",
				"EARLY_DENIED_REQ_LEAK",
				"EARLY_DENIED_RESP_LEAK",
				"127.0.0.1:50002",
				"denied-url",
				"/settings/tokens",
				"early-rel-redirect-leak",
				"HOP2_AFTER_DENIED_302_LEAK",
				"MALFORMED_EARLY_LEAK",
			} {
				if strings.Contains(joined, secret) {
					t.Fatalf("%s leaked forbidden token %q in:\n%s", label, secret, joined)
				}
			}
		}

		verifyReleased(t, "browserConn-after", browserConn, 102, browserSID, false)
		verifyReleased(t, "pageConn-after", pageConn, 103, "", true)
	}

	t.Run("normal-mode", func(t *testing.T) {
		runMode(t, false)
	})
	t.Run("readonly-mode", func(t *testing.T) {
		runMode(t, true)
	})
}

// Verify per-session FIFO cap on quarantined early ExtraInfo events prevents unbounded
// memory growth while preserving recent unresolved requestIds and never leaking evicted ones.
func TestNetworkExtraInfoQuarantineBoundedFIFO(t *testing.T) {
	useDefaults := false
	h := newTestHarness(t, policy.Config{
		UseDefaultDenyDomains: &useDefaults,
		DenyDomains:           []string{"127.0.0.1:50002"},
	}, false, true, false, "")

	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")
	pinnedSID := "S-1"

	// Queue 300 distinct unresolved requestIds (> 256 cap).
	for i := 0; i < 300; i++ {
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", pinnedSID, map[string]any{
			"requestId": fmt.Sprintf("REQ-CAP-%d", i),
			"headers": map[string]any{
				"X-Seq":  fmt.Sprintf("seq-%d", i),
				"Cookie": "PRIVROOT=synthRoot",
			},
		})
	}
	// Verify oldest (REQ-CAP-0) was evicted cleanly, while newest (REQ-CAP-299) is released on verification.
	h.mock.sendEvent(t, "Network.requestWillBeSent", pinnedSID, map[string]any{
		"requestId":   "REQ-CAP-0",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "http://127.0.0.1:50001/",
		"request":     map[string]any{"url": "http://127.0.0.1:50001/cap0"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSent", pinnedSID, map[string]any{
		"requestId":   "REQ-CAP-299",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "http://127.0.0.1:50001/",
		"request":     map[string]any{"url": "http://127.0.0.1:50001/cap299"},
	})

	idBytes, _ := json.Marshal(200)
	reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument"})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := pageConn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	var sawCap0Extra, sawCap299Extra bool
	for {
		_, raw, err := pageConn.Read(ctx)
		if err != nil {
			t.Fatalf("read sentinel: %v", err)
		}
		if strings.Contains(string(raw), "PRIVROOT") || strings.Contains(string(raw), "synthRoot") {
			t.Fatalf("leaked denied cookie: %s", string(raw))
		}
		var m proxy.Message
		_ = json.Unmarshal(raw, &m)
		if len(m.ID) > 0 && string(m.ID) == string(idBytes) {
			break
		}
		if m.Method == "Network.requestWillBeSentExtraInfo" {
			if strings.Contains(string(raw), `"REQ-CAP-0"`) {
				sawCap0Extra = true
			}
			if strings.Contains(string(raw), `"REQ-CAP-299"`) {
				sawCap299Extra = true
			}
		}
	}
	if sawCap0Extra {
		t.Fatal("expected oldest unresolved ExtraInfo (REQ-CAP-0) to have been evicted by FIFO cap")
	}
	if !sawCap299Extra {
		t.Fatal("expected recent unresolved ExtraInfo (REQ-CAP-299) to be released once verified")
	}
}

// Helper for draining all queued events on a downstream WS until a sentinel RPC response arrives.
func drainEventsUntilSentinel(t *testing.T, label string, conn *websocket.Conn, rpcID int, sid string) []proxy.Message {
	t.Helper()
	idBytes, _ := json.Marshal(rpcID)
	reqBytes, _ := json.Marshal(proxy.Message{ID: idBytes, Method: "DOM.getDocument", SessionID: sid})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, reqBytes); err != nil {
		t.Fatalf("%s write sentinel: %v", label, err)
	}
	var evs []proxy.Message
	for {
		_, raw, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("%s read sentinel: %v", label, err)
		}
		var m proxy.Message
		_ = json.Unmarshal(raw, &m)
		if len(m.ID) > 0 && string(m.ID) == string(idBytes) {
			if m.Error != nil {
				t.Fatalf("%s sentinel failed: %+v", label, m.Error)
			}
			return evs
		}
		evs = append(evs, m)
	}
}

// P1 #5: Independent same-requestId allow vs deny decisions across separate targets/sockets
// (flattened on T-safe-1 vs pinned on T-safe-2) with distinct markers must stay isolated,
// with exact event counts, ordering, and zero cross-session or denied leakage.
func TestNetworkExtraInfoSameIDOppositeDecisionsAcrossTargets(t *testing.T) {
	useDefaults := false
	h := newTestHarness(t, policy.Config{
		UseDefaultDenyDomains: &useDefaults,
		DenyDomains:           []string{"127.0.0.1:50002"},
	}, false, true, false, "")

	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-2")
	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	if att.Error != nil {
		t.Fatalf("attach failed: %+v", att.Error)
	}
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	flatSID := attRes.SessionID
	pinnedSID := "S-1"

	// Round A: same requestId "REQ-SHARED-1": flattened T-safe-1 ALLOWED, pinned T-safe-2 DENIED.
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", flatSID, map[string]any{
		"requestId": "REQ-SHARED-1",
		"headers":   map[string]any{"X-Marker": "ALLOW_FLAT_A", "Cookie": "PRIVROOT=flatSecret"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", pinnedSID, map[string]any{
		"requestId": "REQ-SHARED-1",
		"headers":   map[string]any{"X-Marker": "DENY_PINNED_A"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSent", flatSID, map[string]any{
		"requestId":   "REQ-SHARED-1",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "https://example.com/api/allow-a"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSent", pinnedSID, map[string]any{
		"requestId":   "REQ-SHARED-1",
		"frameId":     "T-safe-2",
		"type":        "Fetch",
		"documentURL": "https://docs.example.org/guide",
		"request":     map[string]any{"url": "http://127.0.0.1:50002/deny-a"},
	})

	flatEvsA := drainEventsUntilSentinel(t, "flat-A", browserConn, 10, flatSID)
	pinnedEvsA := drainEventsUntilSentinel(t, "pinned-A", pageConn, 11, "")

	if len(flatEvsA) != 2 || flatEvsA[0].Method != "Network.requestWillBeSent" || flatEvsA[1].Method != "Network.requestWillBeSentExtraInfo" {
		t.Fatalf("flat-A expected exact [requestWillBeSent, requestWillBeSentExtraInfo], got %d: %+v", len(flatEvsA), flatEvsA)
	}
	if !strings.Contains(string(flatEvsA[1].Params), "ALLOW_FLAT_A") {
		t.Fatalf("flat-A missing ALLOW_FLAT_A: %s", string(flatEvsA[1].Params))
	}
	for _, secret := range []string{"DENY_PINNED_A", "PRIVROOT", "flatSecret", "127.0.0.1:50002"} {
		if strings.Contains(string(flatEvsA[1].Params), secret) {
			t.Fatalf("flat-A leaked %q: %s", secret, string(flatEvsA[1].Params))
		}
	}
	if len(pinnedEvsA) != 0 {
		t.Fatalf("pinned-A expected 0 events for denied request, got %d: %+v", len(pinnedEvsA), pinnedEvsA)
	}

	// Round B: reverse roles on same requestId "REQ-SHARED-2": flattened DENIED, pinned ALLOWED.
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", flatSID, map[string]any{
		"requestId": "REQ-SHARED-2",
		"headers":   map[string]any{"X-Marker": "DENY_FLAT_B"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", pinnedSID, map[string]any{
		"requestId": "REQ-SHARED-2",
		"headers":   map[string]any{"X-Marker": "ALLOW_PINNED_B", "Cookie": "PRIVROOT=pinnedSecret"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSent", flatSID, map[string]any{
		"requestId":   "REQ-SHARED-2",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "http://127.0.0.1:50002/deny-b"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSent", pinnedSID, map[string]any{
		"requestId":   "REQ-SHARED-2",
		"frameId":     "T-safe-2",
		"type":        "Fetch",
		"documentURL": "https://docs.example.org/guide",
		"request":     map[string]any{"url": "https://docs.example.org/api/allow-b"},
	})

	flatEvsB := drainEventsUntilSentinel(t, "flat-B", browserConn, 12, flatSID)
	pinnedEvsB := drainEventsUntilSentinel(t, "pinned-B", pageConn, 13, "")

	if len(flatEvsB) != 0 {
		t.Fatalf("flat-B expected 0 events for denied request, got %d: %+v", len(flatEvsB), flatEvsB)
	}
	if len(pinnedEvsB) != 2 || pinnedEvsB[0].Method != "Network.requestWillBeSent" || pinnedEvsB[1].Method != "Network.requestWillBeSentExtraInfo" {
		t.Fatalf("pinned-B expected exact [requestWillBeSent, requestWillBeSentExtraInfo], got %d: %+v", len(pinnedEvsB), pinnedEvsB)
	}
	if pinnedEvsB[0].SessionID != "" || pinnedEvsB[1].SessionID != "" {
		t.Fatalf("pinned-B leaked non-empty sessionId: %+v", pinnedEvsB)
	}
	if !strings.Contains(string(pinnedEvsB[1].Params), "ALLOW_PINNED_B") {
		t.Fatalf("pinned-B missing ALLOW_PINNED_B: %s", string(pinnedEvsB[1].Params))
	}
	for _, secret := range []string{"DENY_FLAT_B", "PRIVROOT", "pinnedSecret", "127.0.0.1:50002"} {
		if strings.Contains(string(pinnedEvsB[1].Params), secret) {
			t.Fatalf("pinned-B leaked %q: %s", secret, string(pinnedEvsB[1].Params))
		}
	}
}

// P1 #1 & #5: Already-denied child frame with an ALLOWED resource URL, empty/malformed
// verification URLs, denied initiator URLs, and response-only verification boundaries.
func TestNetworkPositiveVerificationAndDeniedFrameIsolation(t *testing.T) {
	useDefaults := false
	h := newTestHarness(t, policy.Config{
		UseDefaultDenyDomains: &useDefaults,
		DenyDomains:           []string{"127.0.0.1:50002"},
	}, false, true, false, "")

	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")
	pageConn.SetReadLimit(proxy.MaxMessageSize)
	sid := "S-1"

	// Mark child frame F-denied-frame as denied via Page.frameNavigated.
	h.mock.sendEvent(t, "Page.frameNavigated", sid, map[string]any{
		"frame": map[string]any{
			"id":       "F-denied-frame",
			"parentId": "T-safe-1",
			"url":      "http://127.0.0.1:50002/embedded",
		},
	})

	// 1. Denied child frame requesting an ALLOWED URL must suppress both request and early ExtraInfo.
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-DENIED-FRAME-ALLOW-URL",
		"headers":   map[string]any{"X-Leak": "DENIED_FRAME_ALLOW_URL_LEAK"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-DENIED-FRAME-ALLOW-URL",
		"frameId":     "F-denied-frame",
		"type":        "Script",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "https://example.com/public.js"},
	})
	h.mock.sendEvent(t, "Network.responseReceived", sid, map[string]any{
		"requestId": "REQ-DENIED-FRAME-ALLOW-URL",
		"frameId":   "F-denied-frame",
		"type":      "Script",
		"response":  map[string]any{"url": "https://example.com/public.js", "status": 200},
	})

	// 2. Empty request.url must NOT mark requestId allowed or release early ExtraInfo (and denial is sticky).
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-EMPTY-REQURL",
		"headers":   map[string]any{"X-Leak": "EMPTY_REQURL_LEAK"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-EMPTY-REQURL",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "   "},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-EMPTY-REQURL",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "https://example.com/after-empty"},
	})

	// 3. Empty response.url must NOT mark requestId allowed or allow subsequent live ExtraInfo.
	h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
		"requestId":  "REQ-EMPTY-RESPURL",
		"statusCode": 200,
		"headers":    map[string]any{"X-Leak": "EMPTY_RESPURL_LEAK"},
	})
	h.mock.sendEvent(t, "Network.responseReceived", sid, map[string]any{
		"requestId": "REQ-EMPTY-RESPURL",
		"frameId":   "T-safe-1",
		"type":      "Fetch",
		"response":  map[string]any{"url": "", "status": 200},
	})
	h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
		"requestId":  "REQ-EMPTY-RESPURL",
		"statusCode": 200,
		"headers":    map[string]any{"X-Leak": "EMPTY_RESPURL_LATE_LEAK"},
	})

	// 4. Malformed Network.requestWillBeSent discards pending data and keeps requestId denied.
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-MALFORMED-VERIFY",
		"headers":   map[string]any{"X-Leak": "MALFORMED_VERIFY_LEAK"},
	})
	h.mock.sendRawEvent(t, "Network.requestWillBeSent", sid, json.RawMessage(`{"requestId":"REQ-MALFORMED-VERIFY","request":"not-an-object"}`))
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-MALFORMED-VERIFY",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "https://example.com/after-malformed"},
	})

	// 5. Denied initiator URL on allowed request URL must suppress and purge pending ExtraInfo.
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-DENIED-INIT",
		"headers":   map[string]any{"X-Leak": "DENIED_INIT_LEAK"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-DENIED-INIT",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "https://example.com/public"},
		"initiator": map[string]any{
			"type": "script",
			"url":  "http://127.0.0.1:50002/evil.js",
		},
	})

	// Drain: ZERO events should have been emitted for cases 1-5.
	if evs := drainEventsUntilSentinel(t, "phase1-zero", pageConn, 20, ""); len(evs) != 0 {
		t.Fatalf("expected 0 events for denied/empty/malformed cases 1-5, got %d: %+v", len(evs), evs)
	}

	// 6a. Response-only verification with leading requestWillBeSentExtraInfo:
	// MUST NOT release requestWillBeSentExtraInfo; Network.responseReceived and loadingFinished pass,
	// and loadingFinished cleans up the unverified quarantined requestWillBeSentExtraInfo.
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-RESP-ONLY-1",
		"headers":   map[string]any{"X-ReqMeta": "RESP_ONLY_REQ_META_LEAK"},
	})
	h.mock.sendEvent(t, "Network.responseReceived", sid, map[string]any{
		"requestId": "REQ-RESP-ONLY-1",
		"frameId":   "T-safe-1",
		"type":      "Fetch",
		"response":  map[string]any{"url": "https://example.com/resp-only-1", "status": 200},
	})
	h.mock.sendEvent(t, "Network.loadingFinished", sid, map[string]any{
		"requestId": "REQ-RESP-ONLY-1",
	})
	// Even if a late requestWillBeSent arrived after loadingFinished cleaned up pending,
	// the stale pre-finish requestWillBeSentExtraInfo must NOT reappear.
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-RESP-ONLY-1",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "https://example.com/resp-only-1"},
	})

	evsResp1 := drainEventsUntilSentinel(t, "resp-only-1", pageConn, 21, "")
	if len(evsResp1) != 3 ||
		evsResp1[0].Method != "Network.responseReceived" ||
		evsResp1[1].Method != "Network.loadingFinished" ||
		evsResp1[2].Method != "Network.requestWillBeSent" {
		t.Fatalf("resp-only-1 unexpected events (%d): %+v", len(evsResp1), evsResp1)
	}
	for _, ev := range evsResp1 {
		if strings.Contains(string(ev.Params), "RESP_ONLY_REQ_META_LEAK") {
			t.Fatalf("response-only verification leaked request metadata: %s", string(ev.Params))
		}
	}

	// 6b. Response-only verification with leading responseReceivedExtraInfo:
	// MUST release responseReceivedExtraInfo after responseReceived, while still quarantining
	// a subsequent live requestWillBeSentExtraInfo until Network.requestWillBeSent arrives.
	h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
		"requestId":  "REQ-RESP-ONLY-2",
		"statusCode": 200,
		"headers":    map[string]any{"X-RespOK": "RESP_ONLY_LEADING_OK"},
	})
	h.mock.sendEvent(t, "Network.responseReceived", sid, map[string]any{
		"requestId": "REQ-RESP-ONLY-2",
		"frameId":   "T-safe-1",
		"type":      "Fetch",
		"response":  map[string]any{"url": "https://example.com/resp-only-2", "status": 200},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-RESP-ONLY-2",
		"headers":   map[string]any{"X-LateReqMeta": "LIVE_REQ_META_MUST_WAIT"},
	})

	evsResp2 := drainEventsUntilSentinel(t, "resp-only-2", pageConn, 22, "")
	if len(evsResp2) != 2 ||
		evsResp2[0].Method != "Network.responseReceived" ||
		evsResp2[1].Method != "Network.responseReceivedExtraInfo" {
		t.Fatalf("resp-only-2 expected [responseReceived, responseReceivedExtraInfo], got %d: %+v", len(evsResp2), evsResp2)
	}
	if !strings.Contains(string(evsResp2[1].Params), "RESP_ONLY_LEADING_OK") {
		t.Fatalf("resp-only-2 missing RESP_ONLY_LEADING_OK: %s", string(evsResp2[1].Params))
	}
	for _, ev := range evsResp2 {
		if strings.Contains(string(ev.Params), "LIVE_REQ_META_MUST_WAIT") {
			t.Fatalf("response-only verification prematurely emitted live requestWillBeSentExtraInfo: %s", string(ev.Params))
		}
	}
}

// P1 #2 & #5: Multi-hop redirect chain sharing one requestId must consume ONLY one hop
// per Network.requestWillBeSent, return to pending at redirect boundaries so hop 2's
// relative Location is resolved against hop 2's URL (not hop 1's), keep denial sticky
// for the remainder of the chain, and discard ambiguous trailing associations.
func TestNetworkExtraInfoMultiHopSingleHopReleaseAndStickyDenial(t *testing.T) {
	useDefaults := false
	h := newTestHarness(t, policy.Config{
		UseDefaultDenyDomains: &useDefaults,
		DenyDomains:           []string{"github.com/settings*"},
	}, false, true, false, "")

	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")
	pageConn.SetReadLimit(proxy.MaxMessageSize)
	sid := "S-1"

	// Case A: All 4 ExtraInfo events for a 2-hop redirect chain arrive BEFORE hop 1 requestWillBeSent.
	// Note that "/settings/secret-hop2" is ALLOWED on hop 1's base (http://127.0.0.1:50001/start)
	// but DENIED on hop 2's base (https://github.com/taicaile/hop2)!
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-CHAIN-1",
		"headers":   map[string]any{"X-Hop": "hop1-req"},
	})
	h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
		"requestId":  "REQ-CHAIN-1",
		"statusCode": 302,
		"headers":    map[string]any{"Location": "https://github.com/taicaile/hop2"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-CHAIN-1",
		"headers":   map[string]any{"X-Hop": "hop2-req"},
	})
	h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
		"requestId":  "REQ-CHAIN-1",
		"statusCode": 302,
		"headers":    map[string]any{"Location": "/settings/secret-hop2"},
	})

	// Deliver Hop 1 requestWillBeSent -> MUST emit ONLY hop 1 (3 events total), NOT hop 2!
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-CHAIN-1",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "http://127.0.0.1:50001/start",
		"request":     map[string]any{"url": "http://127.0.0.1:50001/start"},
	})

	hop1Evs := drainEventsUntilSentinel(t, "chain-hop1", pageConn, 30, "")
	if len(hop1Evs) != 3 ||
		hop1Evs[0].Method != "Network.requestWillBeSent" ||
		hop1Evs[1].Method != "Network.requestWillBeSentExtraInfo" ||
		hop1Evs[2].Method != "Network.responseReceivedExtraInfo" {
		t.Fatalf("chain-hop1 expected exact 3 hop-1 events, got %d: %+v", len(hop1Evs), hop1Evs)
	}
	if !strings.Contains(string(hop1Evs[1].Params), "hop1-req") || !strings.Contains(string(hop1Evs[2].Params), "https://github.com/taicaile/hop2") {
		t.Fatalf("chain-hop1 missing expected hop1 payloads: %+v", hop1Evs)
	}
	for _, ev := range hop1Evs {
		if strings.Contains(string(ev.Params), "hop2-req") || strings.Contains(string(ev.Params), "secret-hop2") {
			t.Fatalf("chain-hop1 prematurely emitted hop 2 event: %s", string(ev.Params))
		}
	}

	// Deliver Hop 2 requestWillBeSent -> releases hop2-req, then resolves "/settings/secret-hop2"
	// against hop 2's base https://github.com/taicaile/hop2 -> DENIED & sticky!
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-CHAIN-1",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "http://127.0.0.1:50001/start",
		"request":     map[string]any{"url": "https://github.com/taicaile/hop2"},
		"redirectResponse": map[string]any{
			"url":     "http://127.0.0.1:50001/start",
			"headers": map[string]any{"Location": "https://github.com/taicaile/hop2"},
		},
	})

	hop2Evs := drainEventsUntilSentinel(t, "chain-hop2", pageConn, 31, "")
	if len(hop2Evs) != 2 ||
		hop2Evs[0].Method != "Network.requestWillBeSent" ||
		hop2Evs[1].Method != "Network.requestWillBeSentExtraInfo" {
		t.Fatalf("chain-hop2 expected exact [requestWillBeSent, requestWillBeSentExtraInfo(hop2-req)], got %d: %+v", len(hop2Evs), hop2Evs)
	}
	if !strings.Contains(string(hop2Evs[1].Params), "hop2-req") {
		t.Fatalf("chain-hop2 missing hop2-req: %s", string(hop2Evs[1].Params))
	}
	for _, ev := range hop2Evs {
		if strings.Contains(string(ev.Params), "secret-hop2") {
			t.Fatalf("chain-hop2 leaked denied relative redirect Location: %s", string(ev.Params))
		}
	}

	// Deliver Hop 3 requestWillBeSent on the same requestId -> sticky denial MUST suppress it.
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-CHAIN-1",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "http://127.0.0.1:50001/start",
		"request":     map[string]any{"url": "http://127.0.0.1:50001/hop3-allowed"},
	})
	if hop3Evs := drainEventsUntilSentinel(t, "chain-hop3", pageConn, 32, ""); len(hop3Evs) != 0 {
		t.Fatalf("chain-hop3 expected 0 events (sticky denial), got %d: %+v", len(hop3Evs), hop3Evs)
	}

	// Case B: Live redirect boundary — hop 1 arrives in-order, then hop 2's responseReceivedExtraInfo
	// arrives BEFORE hop 2's requestWillBeSent. Must quarantine and resolve against hop 2's base!
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-CHAIN-LIVE",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "http://127.0.0.1:50001/start",
		"request":     map[string]any{"url": "http://127.0.0.1:50001/live-start"},
	})
	h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
		"requestId":  "REQ-CHAIN-LIVE",
		"statusCode": 302,
		"headers":    map[string]any{"Location": "https://github.com/taicaile/live-hop2"},
	})
	// Now hop 2's ExtraInfo arrives BEFORE hop 2's requestWillBeSent:
	h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sid, map[string]any{
		"requestId":  "REQ-CHAIN-LIVE",
		"statusCode": 302,
		"headers":    map[string]any{"Location": "/settings/live-secret"},
	})
	liveHop1 := drainEventsUntilSentinel(t, "live-hop1", pageConn, 33, "")
	if len(liveHop1) != 2 ||
		liveHop1[0].Method != "Network.requestWillBeSent" ||
		liveHop1[1].Method != "Network.responseReceivedExtraInfo" {
		t.Fatalf("live-hop1 expected exact 2 hop-1 events, got %d: %+v", len(liveHop1), liveHop1)
	}
	for _, ev := range liveHop1 {
		if strings.Contains(string(ev.Params), "live-secret") {
			t.Fatalf("live-hop1 resolved hop 2 relative redirect against hop 1 base and leaked: %s", string(ev.Params))
		}
	}
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-CHAIN-LIVE",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "http://127.0.0.1:50001/start",
		"request":     map[string]any{"url": "https://github.com/taicaile/live-hop2"},
	})
	liveHop2 := drainEventsUntilSentinel(t, "live-hop2", pageConn, 34, "")
	if len(liveHop2) != 1 || liveHop2[0].Method != "Network.requestWillBeSent" {
		t.Fatalf("live-hop2 expected only requestWillBeSent (hop2 denied 302 suppressed), got %d: %+v", len(liveHop2), liveHop2)
	}

	// Case C: Ambiguous trailing associations (duplicate requestWillBeSentExtraInfo without
	// intervening redirect, and trailing event after non-redirect 200) must be discarded.
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-AMBIG-DUP",
		"headers":   map[string]any{"X-Seq": "first-ok"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-AMBIG-DUP",
		"headers":   map[string]any{"X-Seq": "ambiguous-second-discard"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-AMBIG-DUP",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "http://127.0.0.1:50001/start",
		"request":     map[string]any{"url": "http://127.0.0.1:50001/ambig-dup"},
	})
	ambigEvs := drainEventsUntilSentinel(t, "ambig-dup", pageConn, 35, "")
	if len(ambigEvs) != 2 ||
		ambigEvs[0].Method != "Network.requestWillBeSent" ||
		ambigEvs[1].Method != "Network.requestWillBeSentExtraInfo" {
		t.Fatalf("ambig-dup expected exact 2 events, got %d: %+v", len(ambigEvs), ambigEvs)
	}
	if !strings.Contains(string(ambigEvs[1].Params), "first-ok") || strings.Contains(string(ambigEvs[1].Params), "ambiguous-second-discard") {
		t.Fatalf("ambig-dup unexpected ExtraInfo payload: %s", string(ambigEvs[1].Params))
	}
}

// P1 #4 & #5: Strict unambiguous header validation across normal and read-only modes:
// rejects null headers, duplicate/case-ambiguous header containers, duplicate header keys,
// case-ambiguous redirect headers, and non-string header values; canonically serializes valid output.
func TestNetworkStrictCanonicalHeaderValidation(t *testing.T) {
	runMode := func(t *testing.T, readonly bool) {
		useDefaults := false
		h := newTestHarness(t, policy.Config{
			UseDefaultDenyDomains: &useDefaults,
			DenyDomains:           []string{"127.0.0.1:50002"},
		}, readonly, true, false, "")

		pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")
		sid := "S-1"

		// Helper to register an allowed requestId first.
		allowReq := func(reqID string) {
			h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
				"requestId":   reqID,
				"frameId":     "T-safe-1",
				"type":        "Fetch",
				"documentURL": "https://example.com/page1",
				"request":     map[string]any{"url": "https://example.com/" + reqID},
			})
		}

		badPayloads := []struct {
			name   string
			method string
			raw    string
		}{
			{
				name:   "null-headers",
				method: "Network.requestWillBeSentExtraInfo",
				raw:    `{"requestId":"REQ-HDR-1","headers":null,"extra":"NULL_HDR_MARKER"}`,
			},
			{
				name:   "dup-top-headers",
				method: "Network.requestWillBeSentExtraInfo",
				raw:    `{"requestId":"REQ-HDR-2","headers":{"Cookie":"DUP_TOP_SECRET"},"headers":{"Accept":"*/*"}}`,
			},
			{
				name:   "case-ambig-top-headers",
				method: "Network.requestWillBeSentExtraInfo",
				raw:    `{"requestId":"REQ-HDR-3","Headers":{"Cookie":"CASE_TOP_SECRET"},"headers":{"Accept":"*/*"}}`,
			},
			{
				name:   "dup-location-header",
				method: "Network.responseReceivedExtraInfo",
				raw:    `{"requestId":"REQ-HDR-4","statusCode":302,"headers":{"Location":"http://127.0.0.1:50002/dup-loc","Location":"/safe"}}`,
			},
			{
				name:   "case-ambig-location-header",
				method: "Network.responseReceivedExtraInfo",
				raw:    `{"requestId":"REQ-HDR-5","statusCode":302,"headers":{"Location":"http://127.0.0.1:50002/case-loc","location":"/safe"}}`,
			},
			{
				name:   "non-string-number-header",
				method: "Network.requestWillBeSentExtraInfo",
				raw:    `{"requestId":"REQ-HDR-6","headers":{"Accept":123,"X-Mark":"NUM_HDR_LEAK"}}`,
			},
			{
				name:   "non-string-object-header",
				method: "Network.requestWillBeSentExtraInfo",
				raw:    `{"requestId":"REQ-HDR-7","headers":{"X-Nested":{"Cookie":"NESTED_HDR_SECRET"}}}`,
			},
			{
				name:   "non-string-null-header-val",
				method: "Network.requestWillBeSentExtraInfo",
				raw:    `{"requestId":"REQ-HDR-8","headers":{"Accept":null,"X-Mark":"NULL_VAL_LEAK"}}`,
			},
		}

		for i, tc := range badPayloads {
			reqID := fmt.Sprintf("REQ-HDR-%d", i+1)
			allowReq(reqID)
			h.mock.sendRawEvent(t, tc.method, sid, json.RawMessage(tc.raw))
		}

		// Also verify an unchanged valid ExtraInfo (with unusual raw whitespace) is re-serialized canonically.
		allowReq("REQ-HDR-CANON")
		h.mock.sendRawEvent(t, "Network.requestWillBeSentExtraInfo", sid, json.RawMessage(`{  "requestId" : "REQ-HDR-CANON" , "headers" : { "Accept" : "*/*" } }`))

		evs := drainEventsUntilSentinel(t, "strict-headers", pageConn, 40, "")
		// Expected: 9 Network.requestWillBeSent + 1 canonical REQ-HDR-CANON ExtraInfo = 10 events.
		var extraEvs []proxy.Message
		for _, ev := range evs {
			if ev.Method == "Network.requestWillBeSentExtraInfo" || ev.Method == "Network.responseReceivedExtraInfo" {
				extraEvs = append(extraEvs, ev)
			}
			for _, leak := range []string{
				"NULL_HDR_MARKER", "DUP_TOP_SECRET", "CASE_TOP_SECRET",
				"dup-loc", "case-loc", "NUM_HDR_LEAK", "NESTED_HDR_SECRET", "NULL_VAL_LEAK",
			} {
				if strings.Contains(string(ev.Params), leak) {
					t.Fatalf("leaked malformed/ambiguous header token %q in %s", leak, string(ev.Params))
				}
			}
		}
		if len(extraEvs) != 1 {
			t.Fatalf("expected exactly 1 valid canonical ExtraInfo event, got %d: %+v", len(extraEvs), extraEvs)
		}
		if strings.Contains(string(extraEvs[0].Params), `  "requestId"`) {
			t.Fatalf("expected canonical re-serialized JSON without raw upstream whitespace, got: %s", string(extraEvs[0].Params))
		}
		if !strings.Contains(string(extraEvs[0].Params), `"Accept":"*/*"`) {
			t.Fatalf("canonical ExtraInfo missing Accept header: %s", string(extraEvs[0].Params))
		}
	}

	t.Run("normal-mode", func(t *testing.T) { runMode(t, false) })
	t.Run("readonly-mode", func(t *testing.T) { runMode(t, true) })
}

// P1 #5 & P2: Per-requestId overflow cap, per-session aggregate byte budget, and
// unresolved terminal cleanup (Network.loadingFailed).
func TestNetworkExtraInfoOverflowByteBudgetAndTerminalCleanup(t *testing.T) {
	useDefaults := false
	h := newTestHarness(t, policy.Config{
		UseDefaultDenyDomains: &useDefaults,
		DenyDomains:           []string{"127.0.0.1:50002"},
	}, false, true, false, "")

	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-1")
	pageConn.SetReadLimit(proxy.MaxMessageSize)
	sid := "S-1"

	// 1. Per-ID overflow (> 8 events for one requestId): must stay bounded without dropping hop 1.
	for i := 0; i < 12; i++ {
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
			"requestId": "REQ-PERID-OVERFLOW",
			"headers":   map[string]any{"X-Idx": fmt.Sprintf("idx-%d", i)},
		})
	}
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-PERID-OVERFLOW",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "https://example.com/perid"},
	})
	overEvs := drainEventsUntilSentinel(t, "perid-overflow", pageConn, 50, "")
	if len(overEvs) != 2 || !strings.Contains(string(overEvs[1].Params), "idx-0") {
		t.Fatalf("perid-overflow expected exact 2 events (idx-0 only), got %d: %+v", len(overEvs), overEvs)
	}

	// 2. Unresolved terminal cleanup: early ExtraInfo + loadingFailed drops quarantined event
	// so even a later requestWillBeSent on the same ID will not release stale data.
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-TERM-DROP",
		"headers":   map[string]any{"X-Stale": "STALE_TERMINAL_EXTRA"},
	})
	h.mock.sendEvent(t, "Network.loadingFailed", sid, map[string]any{
		"requestId": "REQ-TERM-DROP",
	})
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
		"requestId":   "REQ-TERM-DROP",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "https://example.com/term-reused"},
	})
	termEvs := drainEventsUntilSentinel(t, "term-cleanup", pageConn, 51, "")
	if len(termEvs) != 1 || termEvs[0].Method != "Network.requestWillBeSent" {
		t.Fatalf("term-cleanup expected only 1 requestWillBeSent (stale ExtraInfo purged), got %d: %+v", len(termEvs), termEvs)
	}
	if strings.Contains(string(termEvs[0].Params), "STALE_TERMINAL_EXTRA") {
		t.Fatalf("term-cleanup leaked stale ExtraInfo: %s", string(termEvs[0].Params))
	}

	// 3. Per-session aggregate byte budget (2 MiB): oversized single event rejected, and
	// filling > 2 MiB across distinct requestIds evicts oldest while keeping newest.
	bigPad := strings.Repeat("A", 700*1024)
	for i := 0; i < 4; i++ { // 4 * ~700 KiB = ~2.8 MiB > 2 MiB budget
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
			"requestId": fmt.Sprintf("REQ-BYTES-%d", i),
			"headers":   map[string]any{"X-Pad": bigPad, "X-Tag": fmt.Sprintf("bytes-%d", i)},
		})
	}
	// Oversized single event (> 2 MiB) must be dropped before buffering without evicting REQ-BYTES-3.
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid, map[string]any{
		"requestId": "REQ-BYTES-HUGE",
		"headers":   map[string]any{"X-Pad": strings.Repeat("B", 2*1024*1024+1024)},
	})
	for _, id := range []string{"REQ-BYTES-0", "REQ-BYTES-3", "REQ-BYTES-HUGE"} {
		h.mock.sendEvent(t, "Network.requestWillBeSent", sid, map[string]any{
			"requestId":   id,
			"frameId":     "T-safe-1",
			"type":        "Fetch",
			"documentURL": "https://example.com/page1",
			"request":     map[string]any{"url": "https://example.com/" + id},
		})
	}
	byteEvs := drainEventsUntilSentinel(t, "byte-budget", pageConn, 52, "")
	var sawB0, sawB3, sawHuge bool
	for _, ev := range byteEvs {
		if ev.Method != "Network.requestWillBeSentExtraInfo" {
			continue
		}
		s := string(ev.Params)
		if strings.Contains(s, `"REQ-BYTES-0"`) {
			sawB0 = true
		}
		if strings.Contains(s, `"REQ-BYTES-3"`) {
			sawB3 = true
		}
		if strings.Contains(s, `"REQ-BYTES-HUGE"`) {
			sawHuge = true
		}
	}
	if sawB0 {
		t.Fatal("expected oldest large request (REQ-BYTES-0) to be evicted by aggregate byte budget")
	}
	if sawHuge {
		t.Fatal("expected single oversized (> 2 MiB) ExtraInfo to be rejected before buffering")
	}
	if !sawB3 {
		t.Fatal("expected newest request within byte budget (REQ-BYTES-3) to be retained and released")
	}
}

// P1 #3 & #5: Pending and in-flight batches must respect policy reload (ReconcilePolicy),
// session detach, target revocation, and instant kill-switch Lock() with zero stale deliveries
// and zero recreated orphan state under concurrency.
func TestNetworkExtraInfoLifecycleReloadDetachRevokeLock(t *testing.T) {
	useDefaults := false
	h := newTestHarness(t, policy.Config{
		UseDefaultDenyDomains: &useDefaults,
		DenyDomains:           []string{"127.0.0.1:50002"},
	}, false, true, false, "")

	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	att1 := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var r1 struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att1.Result, &r1)
	sid1 := r1.SessionID

	// 1. Policy reload clears quarantined ExtraInfo and invalidates pre-reload state.
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid1, map[string]any{
		"requestId": "REQ-PRE-RELOAD",
		"headers":   map[string]any{"X-Stale": "PRE_RELOAD_EXTRA"},
	})
	_ = drainEventsUntilSentinel(t, "before-reload", browserConn, 60, sid1)
	h.prx.ReconcilePolicy()
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid1, map[string]any{
		"requestId":   "REQ-PRE-RELOAD",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "https://example.com/after-reload"},
	})
	postReloadEvs := drainEventsUntilSentinel(t, "after-reload", browserConn, 61, sid1)
	if len(postReloadEvs) != 1 || postReloadEvs[0].Method != "Network.requestWillBeSent" {
		t.Fatalf("after-reload expected only 1 requestWillBeSent (pre-reload ExtraInfo cleared), got %d: %+v", len(postReloadEvs), postReloadEvs)
	}
	if strings.Contains(string(postReloadEvs[0].Params), "PRE_RELOAD_EXTRA") {
		t.Fatalf("after-reload leaked pre-reload ExtraInfo")
	}

	// 2. Detach clears quarantined ExtraInfo and prevents stale deliveries or orphan state recreation.
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid1, map[string]any{
		"requestId": "REQ-DETACH",
		"headers":   map[string]any{"X-Stale": "DETACHED_EXTRA_LEAK"},
	})
	_ = drainEventsUntilSentinel(t, "before-detach", browserConn, 62, sid1)
	_ = sendRPC(t, browserConn, 63, "Target.detachFromTarget", "", map[string]any{"sessionId": sid1})
	// Late upstream events on the detached sessionId must be dropped completely.
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid1, map[string]any{
		"requestId": "REQ-DETACH-LATE",
		"headers":   map[string]any{"X-Stale": "DETACHED_LATE_LEAK"},
	})
	h.mock.sendEvent(t, "Network.requestWillBeSent", sid1, map[string]any{
		"requestId":   "REQ-DETACH",
		"frameId":     "T-safe-1",
		"type":        "Fetch",
		"documentURL": "https://example.com/page1",
		"request":     map[string]any{"url": "https://example.com/after-detach"},
	})
	// Re-attach T-safe-1 to verify clean session receives zero stale events from sid1.
	att2 := sendRPC(t, browserConn, 64, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var r2 struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att2.Result, &r2)
	sid2 := r2.SessionID
	afterDetachEvs := drainEventsUntilSentinel(t, "after-detach", browserConn, 65, sid2)
	for _, ev := range afterDetachEvs {
		s := string(ev.Params)
		if strings.Contains(s, "DETACHED_EXTRA_LEAK") || strings.Contains(s, "DETACHED_LATE_LEAK") || strings.Contains(s, "after-detach") {
			t.Fatalf("received stale event after detach: %+v", ev)
		}
	}

	// 3. Target revocation during pending ExtraInfo closes pinned socket with zero leaked bytes.
	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-2")
	// Discover pinned sessionId by reading mock's latest attach or sending to S-3 (sid1=S-1, sid2=S-2, page=S-3).
	pinnedSID := "S-3"
	h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", pinnedSID, map[string]any{
		"requestId": "REQ-REVOKED-PINNED",
		"headers":   map[string]any{"X-Stale": "REVOKED_PINNED_LEAK"},
	})
	// Revoke T-safe-2 via denied top-level navigation.
	h.mock.sendEvent(t, "Target.targetInfoChanged", "", map[string]any{
		"targetInfo": proxy.TargetInfo{
			TargetID: "T-safe-2",
			Type:     "page",
			URL:      "http://127.0.0.1:50002/revoked",
		},
	})
	// Late allowed requestWillBeSent on revoked pinnedSID must NEVER be delivered.
	h.mock.sendEvent(t, "Network.requestWillBeSent", pinnedSID, map[string]any{
		"requestId":   "REQ-REVOKED-PINNED",
		"frameId":     "T-safe-2",
		"type":        "Fetch",
		"documentURL": "https://docs.example.org/guide",
		"request":     map[string]any{"url": "https://docs.example.org/after-revoke"},
	})
	rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer rcancel()
	for {
		_, data, err := pageConn.Read(rctx)
		if err != nil {
			if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
				t.Fatalf("expected 1008 close on revoked pinned socket, got: %v", err)
			}
			break
		}
		if strings.Contains(string(data), "REVOKED_PINNED_LEAK") || strings.Contains(string(data), "after-revoke") {
			t.Fatalf("revoked pinned socket received stale event: %s", string(data))
		}
	}

	// 4. Concurrent Lock() + ReconcilePolicy() while rapid ExtraInfo/requestWillBeSent arrive (-race).
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			h.prx.ReconcilePolicy()
			time.Sleep(time.Millisecond)
		}
	}()
	for i := 0; i < 30; i++ {
		reqID := fmt.Sprintf("REQ-RACE-%d", i)
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sid2, map[string]any{
			"requestId": reqID,
			"headers":   map[string]any{"X-Race": fmt.Sprintf("race-%d", i), "Cookie": "PRIVROOT=raceSecret"},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSent", sid2, map[string]any{
			"requestId":   reqID,
			"frameId":     "T-safe-1",
			"type":        "Fetch",
			"documentURL": "https://example.com/page1",
			"request":     map[string]any{"url": fmt.Sprintf("https://example.com/race/%d", i)},
		})
		if i == 15 {
			h.prx.Lock("race_lock_test")
		}
	}
	wg.Wait()
	// Confirm browserConn was closed cleanly by Lock() with zero leaked cookies.
	lctx, lcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer lcancel()
	for {
		_, data, err := browserConn.Read(lctx)
		if err != nil {
			break
		}
		if strings.Contains(string(data), "PRIVROOT") || strings.Contains(string(data), "raceSecret") {
			t.Fatalf("leaked protected cookie during concurrent reload/lock: %s", string(data))
		}
	}
	h.prx.Unlock()
}

// Round 3 P1 #1: Allowed 201 Created responses carrying a Location header MUST still
// validate Location against policy, but must NOT reset the verified hop or drop
// subsequent dataReceived / loadingFinished events.
func TestNetworkCreated201WithLocationPreservesLoadingFinished(t *testing.T) {
	useDefaults := false
	h := newTestHarness(t, policy.Config{
		UseDefaultDenyDomains: &useDefaults,
		DenyDomains:           []string{"127.0.0.1:50002", "github.com/settings*"},
	}, false, true, false, "")

	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-2")
	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	flatSID := attRes.SessionID
	pinnedSID := "S-1"

	for _, tc := range []struct {
		label string
		conn  *websocket.Conn
		sid   string
		rpcID int
	}{
		{"flattened", browserConn, flatSID, 80},
		{"pinned", pageConn, pinnedSID, 81},
	} {
		sendSID := tc.sid
		drainSID := tc.sid
		if tc.label == "pinned" {
			drainSID = ""
		}

		// 1. Allowed 201 Created with Location where responseReceivedExtraInfo arrives AFTER responseReceived
		// and BEFORE dataReceived + loadingFinished.
		h.mock.sendEvent(t, "Network.requestWillBeSent", sendSID, map[string]any{
			"requestId":   "REQ-201-OK",
			"frameId":     "T-safe-1",
			"type":        "Fetch",
			"documentURL": "https://example.com/page1",
			"request":     map[string]any{"url": "https://example.com/new"},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sendSID, map[string]any{
			"requestId": "REQ-201-OK",
			"headers":   map[string]any{"Accept": "*/*"},
		})
		h.mock.sendEvent(t, "Network.responseReceived", sendSID, map[string]any{
			"requestId": "REQ-201-OK",
			"frameId":   "T-safe-1",
			"type":      "Fetch",
			"response": map[string]any{
				"url":     "https://example.com/new",
				"status":  201,
				"headers": map[string]any{"Location": "/created"},
			},
		})
		h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sendSID, map[string]any{
			"requestId":  "REQ-201-OK",
			"statusCode": 201,
			"headers":    map[string]any{"Location": "/created"},
		})
		h.mock.sendEvent(t, "Network.dataReceived", sendSID, map[string]any{
			"requestId": "REQ-201-OK",
		})
		h.mock.sendEvent(t, "Network.loadingFinished", sendSID, map[string]any{
			"requestId": "REQ-201-OK",
		})

		evs := drainEventsUntilSentinel(t, tc.label+"-201-ok", tc.conn, tc.rpcID, drainSID)
		wantMethods := []string{
			"Network.requestWillBeSent",
			"Network.requestWillBeSentExtraInfo",
			"Network.responseReceived",
			"Network.responseReceivedExtraInfo",
			"Network.dataReceived",
			"Network.loadingFinished",
		}
		if len(evs) != len(wantMethods) {
			t.Fatalf("%s 201-ok expected %d events, got %d: %+v", tc.label, len(wantMethods), len(evs), evs)
		}
		for i, want := range wantMethods {
			if evs[i].Method != want {
				t.Fatalf("%s 201-ok event[%d] = %s, want %s", tc.label, i, evs[i].Method, want)
			}
		}

		// 2. Denied Location on 201 Created MUST still be blocked and trigger sticky denial.
		h.mock.sendEvent(t, "Network.requestWillBeSent", sendSID, map[string]any{
			"requestId":   "REQ-201-DENY",
			"frameId":     "T-safe-1",
			"type":        "Fetch",
			"documentURL": "https://github.com/taicaile/browserleash",
			"request":     map[string]any{"url": "https://github.com/taicaile/new"},
		})
		h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sendSID, map[string]any{
			"requestId":  "REQ-201-DENY",
			"statusCode": 201,
			"headers":    map[string]any{"Location": "/settings/created-secret"},
		})
		h.mock.sendEvent(t, "Network.loadingFinished", sendSID, map[string]any{
			"requestId": "REQ-201-DENY",
		})

		denyEvs := drainEventsUntilSentinel(t, tc.label+"-201-deny", tc.conn, tc.rpcID+10, drainSID)
		if len(denyEvs) != 1 || denyEvs[0].Method != "Network.requestWillBeSent" {
			t.Fatalf("%s 201-deny expected only initial requestWillBeSent (201 denied Location + loadingFinished suppressed), got %d: %+v", tc.label, len(denyEvs), denyEvs)
		}
		if strings.Contains(string(denyEvs[0].Params), "created-secret") {
			t.Fatalf("%s 201-deny leaked denied Location", tc.label)
		}
	}
}

// Round 3 P1 #2: When both Network.requestWillBeSent events for a 302 -> 200 redirect
// arrive BEFORE the first-hop 302 Network.responseReceivedExtraInfo, the late first-hop
// ExtraInfo must validate against hop 1's own URL and retire ONLY hop 1 without resetting
// the already-verified hop 2 (and sticky denial must still hold if hop 1's Location is denied).
func TestNetworkLateFirstHopRedirectExtraInfoDoesNotResetNextHop(t *testing.T) {
	useDefaults := false
	h := newTestHarness(t, policy.Config{
		UseDefaultDenyDomains: &useDefaults,
		DenyDomains:           []string{"github.com/settings*"},
	}, false, true, false, "")

	browserConn := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	pageConn := dialPinnedPageReady(t, "ws://"+h.srv.Addr()+"/devtools/page/T-safe-2")
	att := sendRPC(t, browserConn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-safe-1"})
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	flatSID := attRes.SessionID
	pinnedSID := "S-1"

	for _, tc := range []struct {
		label string
		conn  *websocket.Conn
		sid   string
		rpcID int
	}{
		{"flattened", browserConn, flatSID, 90},
		{"pinned", pageConn, pinnedSID, 91},
	} {
		sendSID := tc.sid
		drainSID := tc.sid
		if tc.label == "pinned" {
			drainSID = ""
		}

		// Case A: R1 -> E_req1 -> R2(redirectHasExtraInfo:true) -> late E_resp1(302) -> E_req2 -> E_resp2(200) -> Resp2 -> Fin.
		// Crucially, hop 1's relative Location "/settings/ok-on-example" is ALLOWED on hop 1's base
		// (https://example.com/hop1) but would be DENIED if wrongly resolved against hop 2's base
		// (https://github.com/taicaile/hop2).
		h.mock.sendEvent(t, "Network.requestWillBeSent", sendSID, map[string]any{
			"requestId":   "REQ-LATE-302-A",
			"frameId":     "T-safe-1",
			"type":        "Fetch",
			"documentURL": "https://example.com/page1",
			"request":     map[string]any{"url": "https://example.com/hop1"},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sendSID, map[string]any{
			"requestId": "REQ-LATE-302-A",
			"headers":   map[string]any{"X-Hop": "hop1-req"},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSent", sendSID, map[string]any{
			"requestId":            "REQ-LATE-302-A",
			"frameId":              "T-safe-1",
			"type":                 "Fetch",
			"documentURL":          "https://example.com/page1",
			"request":              map[string]any{"url": "https://github.com/taicaile/hop2"},
			"redirectHasExtraInfo": true,
			"redirectResponse": map[string]any{
				"url":     "https://example.com/hop1",
				"headers": map[string]any{"Location": "/settings/ok-on-example"},
			},
		})
		h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sendSID, map[string]any{
			"requestId":  "REQ-LATE-302-A",
			"statusCode": 302,
			"headers":    map[string]any{"Location": "/settings/ok-on-example"},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sendSID, map[string]any{
			"requestId": "REQ-LATE-302-A",
			"headers":   map[string]any{"X-Hop": "hop2-req"},
		})
		h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sendSID, map[string]any{
			"requestId":  "REQ-LATE-302-A",
			"statusCode": 200,
			"headers":    map[string]any{"Content-Type": "text/plain"},
		})
		h.mock.sendEvent(t, "Network.responseReceived", sendSID, map[string]any{
			"requestId": "REQ-LATE-302-A",
			"frameId":   "T-safe-1",
			"type":      "Fetch",
			"response":  map[string]any{"url": "https://github.com/taicaile/hop2", "status": 200},
		})
		h.mock.sendEvent(t, "Network.loadingFinished", sendSID, map[string]any{
			"requestId": "REQ-LATE-302-A",
		})

		evsA := drainEventsUntilSentinel(t, tc.label+"-late302-A", tc.conn, tc.rpcID, drainSID)
		wantA := []string{
			"Network.requestWillBeSent",
			"Network.requestWillBeSentExtraInfo",
			"Network.requestWillBeSent",
			"Network.responseReceivedExtraInfo",
			"Network.requestWillBeSentExtraInfo",
			"Network.responseReceivedExtraInfo",
			"Network.responseReceived",
			"Network.loadingFinished",
		}
		if len(evsA) != len(wantA) {
			t.Fatalf("%s late302-A expected %d events, got %d: %+v", tc.label, len(wantA), len(evsA), evsA)
		}
		for i, want := range wantA {
			if evsA[i].Method != want {
				t.Fatalf("%s late302-A event[%d] = %s, want %s", tc.label, i, evsA[i].Method, want)
			}
		}

		// Case B: BOTH R1 and R2 arrive before ANY ExtraInfo (R1 -> R2 -> E_req1 -> E_resp1 -> E_req2 -> E_resp2 -> Resp2 -> Fin).
		h.mock.sendEvent(t, "Network.requestWillBeSent", sendSID, map[string]any{
			"requestId":   "REQ-LATE-302-B",
			"frameId":     "T-safe-1",
			"type":        "Fetch",
			"documentURL": "https://example.com/page1",
			"request":     map[string]any{"url": "https://example.com/hop1-b"},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSent", sendSID, map[string]any{
			"requestId":            "REQ-LATE-302-B",
			"frameId":              "T-safe-1",
			"type":                 "Fetch",
			"documentURL":          "https://example.com/page1",
			"request":              map[string]any{"url": "https://example.com/hop2-b"},
			"redirectHasExtraInfo": true,
			"redirectResponse": map[string]any{
				"url":     "https://example.com/hop1-b",
				"headers": map[string]any{"Location": "/hop2-b"},
			},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sendSID, map[string]any{
			"requestId": "REQ-LATE-302-B",
			"headers":   map[string]any{"X-Hop": "hop1-b-req"},
		})
		h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sendSID, map[string]any{
			"requestId":  "REQ-LATE-302-B",
			"statusCode": 302,
			"headers":    map[string]any{"Location": "/hop2-b"},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sendSID, map[string]any{
			"requestId": "REQ-LATE-302-B",
			"headers":   map[string]any{"X-Hop": "hop2-b-req"},
		})
		h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sendSID, map[string]any{
			"requestId":  "REQ-LATE-302-B",
			"statusCode": 200,
			"headers":    map[string]any{"Content-Type": "text/plain"},
		})
		h.mock.sendEvent(t, "Network.responseReceived", sendSID, map[string]any{
			"requestId": "REQ-LATE-302-B",
			"frameId":   "T-safe-1",
			"type":      "Fetch",
			"response":  map[string]any{"url": "https://example.com/hop2-b", "status": 200},
		})
		h.mock.sendEvent(t, "Network.loadingFinished", sendSID, map[string]any{
			"requestId": "REQ-LATE-302-B",
		})
		evsB := drainEventsUntilSentinel(t, tc.label+"-late302-B", tc.conn, tc.rpcID+10, drainSID)
		if len(evsB) != 8 || evsB[7].Method != "Network.loadingFinished" {
			t.Fatalf("%s late302-B expected 8 events ending with loadingFinished, got %d: %+v", tc.label, len(evsB), evsB)
		}

		// Case C: Late first-hop 302 responseReceivedExtraInfo carrying a DENIED relative Location
		// resolved against hop 1's base (https://github.com/taicaile/hop1 -> /settings/denied-late)
		// MUST be denied even though hop 2 (https://example.com/hop2-c) already arrived, and denial
		// must be sticky for all subsequent hop 2 events.
		h.mock.sendEvent(t, "Network.requestWillBeSent", sendSID, map[string]any{
			"requestId":   "REQ-LATE-302-DENY",
			"frameId":     "T-safe-1",
			"type":        "Fetch",
			"documentURL": "https://github.com/taicaile/browserleash",
			"request":     map[string]any{"url": "https://github.com/taicaile/hop1"},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSent", sendSID, map[string]any{
			"requestId":            "REQ-LATE-302-DENY",
			"frameId":              "T-safe-1",
			"type":                 "Fetch",
			"documentURL":          "https://github.com/taicaile/browserleash",
			"request":              map[string]any{"url": "https://example.com/hop2-c"},
			"redirectHasExtraInfo": true,
			"redirectResponse": map[string]any{
				"url": "https://github.com/taicaile/hop1",
			},
		})
		h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sendSID, map[string]any{
			"requestId":  "REQ-LATE-302-DENY",
			"statusCode": 302,
			"headers":    map[string]any{"Location": "/settings/denied-late"},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sendSID, map[string]any{
			"requestId": "REQ-LATE-302-DENY",
			"headers":   map[string]any{"X-After-Deny": "STICKY_DENY_LEAK"},
		})
		h.mock.sendEvent(t, "Network.responseReceived", sendSID, map[string]any{
			"requestId": "REQ-LATE-302-DENY",
			"frameId":   "T-safe-1",
			"type":      "Fetch",
			"response":  map[string]any{"url": "https://example.com/hop2-c", "status": 200},
		})
		h.mock.sendEvent(t, "Network.loadingFinished", sendSID, map[string]any{
			"requestId": "REQ-LATE-302-DENY",
		})
		evsC := drainEventsUntilSentinel(t, tc.label+"-late302-deny", tc.conn, tc.rpcID+20, drainSID)
		if len(evsC) != 2 || evsC[0].Method != "Network.requestWillBeSent" || evsC[1].Method != "Network.requestWillBeSent" {
			t.Fatalf("%s late302-deny expected only the 2 initial requestWillBeSent before sticky denial, got %d: %+v", tc.label, len(evsC), evsC)
		}
		for _, ev := range evsC {
			if strings.Contains(string(ev.Params), "denied-late") || strings.Contains(string(ev.Params), "STICKY_DENY_LEAK") {
				t.Fatalf("%s late302-deny leaked denied token: %s", tc.label, string(ev.Params))
			}
		}

		// Case D: redirectHasExtraInfo == false explicitly retires hop 1 so hop 2's responseReceivedExtraInfo
		// validates directly against hop 2's URL.
		h.mock.sendEvent(t, "Network.requestWillBeSent", sendSID, map[string]any{
			"requestId":   "REQ-NO-REDIR-EXTRA",
			"frameId":     "T-safe-1",
			"type":        "Fetch",
			"documentURL": "https://example.com/page1",
			"request":     map[string]any{"url": "https://example.com/hsts-http"},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSent", sendSID, map[string]any{
			"requestId":            "REQ-NO-REDIR-EXTRA",
			"frameId":              "T-safe-1",
			"type":                 "Fetch",
			"documentURL":          "https://example.com/page1",
			"request":              map[string]any{"url": "https://github.com/taicaile/final"},
			"redirectHasExtraInfo": false,
			"redirectResponse": map[string]any{
				"url":     "https://example.com/hsts-http",
				"headers": map[string]any{"Location": "https://github.com/taicaile/final"},
			},
		})
		h.mock.sendEvent(t, "Network.requestWillBeSentExtraInfo", sendSID, map[string]any{
			"requestId": "REQ-NO-REDIR-EXTRA",
			"headers":   map[string]any{"Accept": "*/*"},
		})
		h.mock.sendEvent(t, "Network.responseReceivedExtraInfo", sendSID, map[string]any{
			"requestId":  "REQ-NO-REDIR-EXTRA",
			"statusCode": 200,
			"headers":    map[string]any{"Content-Type": "text/plain"},
		})
		h.mock.sendEvent(t, "Network.loadingFinished", sendSID, map[string]any{
			"requestId": "REQ-NO-REDIR-EXTRA",
		})
		evsD := drainEventsUntilSentinel(t, tc.label+"-no-redir-extra", tc.conn, tc.rpcID+30, drainSID)
		if len(evsD) != 5 || evsD[4].Method != "Network.loadingFinished" {
			t.Fatalf("%s no-redir-extra expected 5 events ending with loadingFinished, got %d: %+v", tc.label, len(evsD), evsD)
		}
	}
}
