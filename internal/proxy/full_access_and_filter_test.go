package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
)

func setupPR27ServerAndProxy(t *testing.T, initial []proxy.TargetInfo, mode policy.Mode) (*mockUpstreamCDP, *proxy.Proxy, *server.Server, *audit.Logger) {
	t.Helper()
	up := newMockUpstreamCDP(t, initial)
	eng, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	eng.SetMode(mode)
	tmpDir := t.TempDir()
	aud, err := audit.NewLogger(filepath.Join(tmpDir, "audit.jsonl"), 512)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	p, err := proxy.New(proxy.Options{
		UpstreamWSURL:   up.wsURL,
		UpstreamHTTPURL: up.httpURL,
		BrowserName:     "chrome",
		NoFocus:         true,
		Policy:          eng,
		Audit:           aud,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := p.Connect(context.Background()); err != nil {
		t.Fatalf("proxy.Connect: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	srv, err := server.New(server.Config{
		ListenAddr: "127.0.0.1:0",
		StateDir:   tmpDir,
		Proxy:      p,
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

	return up, p, srv, aud
}

func dialProxyWS(t *testing.T, url string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("websocket.Dial(%s): %v", url, err)
	}
	t.Cleanup(func() { _ = conn.Close(websocket.StatusNormalClosure, "") })
	return conn
}

func sendCDPAndReadResp(t *testing.T, conn *websocket.Conn, id int, method string, params any) proxy.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req := map[string]any{"id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	raw, _ := json.Marshal(req)
	if err := conn.Write(ctx, websocket.MessageText, raw); err != nil {
		t.Fatalf("write %s: %v", method, err)
	}
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read %s: %v", method, err)
		}
		var msg proxy.Message
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		if len(msg.ID) == 0 {
			continue
		}
		var gotID int
		if err := json.Unmarshal(msg.ID, &gotID); err == nil && gotID == id {
			return msg
		}
	}
}

func TestPR27_AlwaysBlocksExtensionAndBrowserUITargetsEvenDuringFullAccess(t *testing.T) {
	initial := []proxy.TargetInfo{
		{TargetID: "t-github", Type: "page", Title: "GitHub", URL: "https://github.com/taicaile/browserleash"},
		{TargetID: "t-blank", Type: "page", Title: "Blank", URL: "about:blank"},
		{TargetID: "t-bank", Type: "page", Title: "Bank", URL: "https://secure.chase.com/dashboard"},
		{TargetID: "t-newtab", Type: "page", Title: "New Tab", URL: "chrome://newtab/"},
		{TargetID: "t-edge-newtab", Type: "page", Title: "Edge New Tab", URL: "edge://newtab/"},
		{TargetID: "t-ext-sw", Type: "service_worker", Title: "Extension SW", URL: "chrome-extension://abcdefghijklmnop/background.js"},
		{TargetID: "t-ext-bg", Type: "background_page", Title: "Extension BG", URL: "chrome-extension://abcdefghijklmnop/_generated_background_page.html"},
		{TargetID: "t-omnibox", Type: "browser_ui", Title: "Omnibox Popup", URL: "chrome://omnibox-popup.top-chrome/"},
		{TargetID: "t-settings", Type: "page", Title: "Settings", URL: "chrome://settings/passwords"},
		{TargetID: "t-devtools", Type: "other", Title: "DevTools", URL: "devtools://devtools/bundled/inspector.html"},
		{TargetID: "t-edge", Type: "page", Title: "Edge Settings", URL: "edge://settings/profiles"},
		{TargetID: "t-nested", Type: "page", Title: "Deep Nested", URL: strings.Repeat("view-source:", 10) + "chrome://settings/passwords"},
	}

	_, p, srv, _ := setupPR27ServerAndProxy(t, initial, policy.ModeAskRisky)
	baseHTTP := "http://" + srv.Addr()
	baseWS := "ws://" + srv.Addr()

	alwaysBlocked := []string{
		"t-newtab", "t-edge-newtab", "t-ext-sw", "t-ext-bg",
		"t-omnibox", "t-settings", "t-devtools", "t-edge", "t-nested",
	}

	assertFiltered := func(t *testing.T, expectBankVisible bool) {
		t.Helper()
		// 1. /json/list and /json MUST hide extension, browser_ui, newtab, settings, devtools, edge, and overly nested targets.
		for _, path := range []string{"/json/list", "/json"} {
			resp, err := http.Get(baseHTTP + path)
			if err != nil {
				t.Fatalf("GET %s: %v", path, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s status = %d", path, resp.StatusCode)
			}
			var items []map[string]any
			if err := json.Unmarshal(body, &items); err != nil {
				t.Fatalf("unmarshal %s: %v", path, err)
			}
			seen := make(map[string]bool)
			for _, it := range items {
				if id, _ := it["id"].(string); id != "" {
					seen[id] = true
				}
			}
			if !seen["t-github"] || !seen["t-blank"] {
				t.Fatalf("%s missing allowed targets: %v", path, seen)
			}
			if seen["t-bank"] != expectBankVisible {
				t.Fatalf("%s t-bank visible = %v, want %v", path, seen["t-bank"], expectBankVisible)
			}
			for _, forbidden := range alwaysBlocked {
				if seen[forbidden] {
					t.Fatalf("%s leaked always-blocked internal/extension target %s", path, forbidden)
				}
			}
		}

		// 2. Target.getTargets over browser WebSocket MUST filter them too.
		ws := dialProxyWS(t, baseWS+"/devtools/browser")
		resp := sendCDPAndReadResp(t, ws, 1, "Target.getTargets", nil)
		if resp.Error != nil {
			t.Fatalf("Target.getTargets error: %+v", resp.Error)
		}
		var result struct {
			TargetInfos []proxy.TargetInfo `json:"targetInfos"`
		}
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			t.Fatalf("unmarshal getTargets: %v", err)
		}
		seen := make(map[string]bool)
		for _, ti := range result.TargetInfos {
			seen[ti.TargetID] = true
		}
		if !seen["t-github"] || !seen["t-blank"] {
			t.Fatalf("Target.getTargets missing allowed targets: %v", seen)
		}
		if seen["t-bank"] != expectBankVisible {
			t.Fatalf("Target.getTargets t-bank visible = %v, want %v", seen["t-bank"], expectBankVisible)
		}
		for _, forbidden := range alwaysBlocked {
			if seen[forbidden] {
				t.Fatalf("Target.getTargets leaked always-blocked internal/extension target %s", forbidden)
			}
		}

		// 3. Direct Target.attachToTarget MUST return -32003 for every always-blocked target.
		for idx, forbidden := range alwaysBlocked {
			att := sendCDPAndReadResp(t, ws, 10+idx, "Target.attachToTarget", map[string]any{
				"targetId": forbidden,
				"flatten":  true,
			})
			if att.Error == nil || att.Error.Code != -32003 {
				t.Fatalf("attachToTarget(%s) = %+v, want error -32003", forbidden, att.Error)
			}
		}

		// 4. Direct /devtools/page/<id> MUST close with policy violation for extension / browser_ui / internal target.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		pageConn, _, err := websocket.Dial(ctx, baseWS+"/devtools/page/t-ext-sw", nil)
		if err == nil {
			_, _, readErr := pageConn.Read(ctx)
			_ = pageConn.CloseNow()
			if readErr == nil {
				t.Fatalf("expected /devtools/page/t-ext-sw to be rejected")
			}
		}
	}

	// Normal mode: banking tab hidden, extension/browser_ui/newtab/nested hidden.
	assertFiltered(t, false)

	// Enable Temporary Full Access: banking tab becomes visible, yet extension/browser_ui/newtab/settings/nested STAY HARD-ISOLATED!
	if _, err := p.EnableFullAccess(5); err != nil {
		t.Fatalf("EnableFullAccess(5): %v", err)
	}
	assertFiltered(t, true)

	// Overly nested wrapper URL in method parameters MUST also fail closed during Temporary Full Access (Finding #8).
	deepNested := strings.Repeat("view-source:", 10) + "https://example.com/"
	if res := p.CheckMethodAllowed("Page.navigate", "https://github.com/", deepNested); res.Allowed {
		t.Fatalf("expected overly nested wrapper URL to be denied fail-closed during Temporary Full Access")
	}
}

func TestPR27_TemporaryFullAccess_DurationValidation_HardTimerAutoExpiry_AndCancelPaths(t *testing.T) {
	initial := []proxy.TargetInfo{
		{TargetID: "t-gh", Type: "page", Title: "GitHub", URL: "https://github.com/taicaile/browserleash"},
		{TargetID: "t-bank", Type: "page", Title: "Bank", URL: "https://secure.chase.com/dashboard"},
	}

	_, p, srv, aud := setupPR27ServerAndProxy(t, initial, policy.ModeAskRisky)
	baseHTTP := "http://" + srv.Addr()
	baseWS := "ws://" + srv.Addr()

	// 1. Invalid durations rejected fail-closed.
	for _, bad := range []int{0, -5, 1, 10, 60, 999} {
		if _, err := p.EnableFullAccess(bad); err == nil {
			t.Fatalf("EnableFullAccess(%d) expected error, got nil", bad)
		}
	}

	// 2. Control API rejects invalid minutes and enables/disables cleanly.
	reqBody, _ := json.Marshal(map[string]any{"enabled": true, "minutes": 45})
	req, _ := http.NewRequest(http.MethodPost, baseHTTP+"/control/full-access", bytes.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /control/full-access bad minutes: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /control/full-access(45) status = %d, want 400", resp.StatusCode)
	}

	// 3. Enable fast 180ms full access to test automatic hard timer expiry & session revocation on bank tab.
	faState, err := p.EnableFullAccessForTest(180*time.Millisecond, 5)
	if err != nil {
		t.Fatalf("EnableFullAccessForTest: %v", err)
	}
	if !faState.Active || faState.DurationMinutes != 5 || faState.PreviousMode != policy.ModeAskRisky {
		t.Fatalf("unexpected FullAccessState: %+v", faState)
	}

	// While active, attaching to bank tab succeeds AND Runtime.evaluate bypasses HITL without blocking!
	ws := dialProxyWS(t, baseWS+"/devtools/browser")
	att := sendCDPAndReadResp(t, ws, 1, "Target.attachToTarget", map[string]any{
		"targetId": "t-bank",
		"flatten":  true,
	})
	if att.Error != nil {
		t.Fatalf("expected bank attach allowed during full access, got error: %+v", att.Error)
	}

	// Wait for hard timer auto-expiry.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !p.IsFullAccessActive() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if p.IsFullAccessActive() {
		t.Fatal("expected Temporary Full Access hard timer to auto-expire")
	}

	// Immediately after auto-expiry, bank tab MUST be blocked again!
	attAfter := sendCDPAndReadResp(t, ws, 2, "Target.attachToTarget", map[string]any{
		"targetId": "t-bank",
		"flatten":  true,
	})
	if attAfter.Error == nil || attAfter.Error.Code != -32003 {
		t.Fatalf("expected bank attach blocked after auto-expiry, got: %+v", attAfter.Error)
	}

	// 4. Verify immediate termination on End now, Pause All AI (Lock), and mode switch.
	if _, err := p.EnableFullAccess(15); err != nil {
		t.Fatalf("EnableFullAccess(15): %v", err)
	}
	p.DisableFullAccess("manual_end")
	if p.IsFullAccessActive() {
		t.Fatal("expected DisableFullAccess to end full access immediately")
	}

	if _, err := p.EnableFullAccess(15); err != nil {
		t.Fatalf("EnableFullAccess(15) before Lock: %v", err)
	}
	p.Lock("kill_switch")
	if p.IsFullAccessActive() {
		t.Fatal("expected Lock (Pause All AI) to immediately terminate Temporary Full Access")
	}
	p.Unlock()

	// Control API /control/mode switch MUST also terminate Temporary Full Access!
	if _, err := p.EnableFullAccess(30); err != nil {
		t.Fatalf("EnableFullAccess(30) before mode switch: %v", err)
	}
	modeBody, _ := json.Marshal(map[string]any{"mode": "look_only"})
	modeReq, _ := http.NewRequest(http.MethodPost, baseHTTP+"/control/mode", bytes.NewReader(modeBody))
	modeReq.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	modeResp, err := http.DefaultClient.Do(modeReq)
	if err != nil {
		t.Fatalf("POST /control/mode: %v", err)
	}
	modeResp.Body.Close()
	if modeResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /control/mode status = %d, want 200", modeResp.StatusCode)
	}
	if p.IsFullAccessActive() {
		t.Fatal("expected switching protection mode via /control/mode to terminate Temporary Full Access")
	}

	// 5. Verify audit log recorded enable, expired, and accurate mode_switched disable entries.
	entries := aud.Tail(50)
	var sawEnable, sawExpired, sawDisable, sawAccurateModeSwitch bool
	for _, e := range entries {
		switch e.Method {
		case "control_full_access_enable":
			sawEnable = true
		case "control_full_access_expired":
			sawExpired = true
		case "control_full_access_disable":
			sawDisable = true
			if strings.Contains(e.Reason, "mode_switched;previous=ask_risky;active=look_only") {
				sawAccurateModeSwitch = true
			}
		}
	}
	if !sawEnable || !sawExpired || !sawDisable || !sawAccurateModeSwitch {
		t.Fatalf("expected enable/expired/disable/accurate-mode-switch audit entries, got enable=%v expired=%v disable=%v modeSwitch=%v (entries=%+v)",
			sawEnable, sawExpired, sawDisable, sawAccurateModeSwitch, entries)
	}
}

func TestPR27_FullAccess_FrameTree_BankRootAllowedAndExtensionChildStripped(t *testing.T) {
	initial := []proxy.TargetInfo{
		{TargetID: "t-bank", Type: "page", Title: "Chase Checking", URL: "https://secure.chase.com/dashboard"},
	}
	up, p, srv, _ := setupPR27ServerAndProxy(t, initial, policy.ModeAskRisky)
	up.mu.Lock()
	up.frameTreeResult = map[string]any{
		"frameTree": map[string]any{
			"frame": map[string]any{
				"id":             "root-bank",
				"url":            "https://secure.chase.com/dashboard",
				"securityOrigin": "https://secure.chase.com",
			},
			"childFrames": []map[string]any{
				{
					"frame": map[string]any{
						"id":             "child-web",
						"parentId":       "root-bank",
						"url":            "https://mail.google.com/widget",
						"securityOrigin": "https://mail.google.com",
					},
				},
				{
					"frame": map[string]any{
						"id":             "child-ext",
						"parentId":       "root-bank",
						"url":            "chrome-extension://abcdefghijklmnop/injected.html",
						"securityOrigin": "chrome-extension://abcdefghijklmnop",
					},
				},
			},
		},
	}
	up.mu.Unlock()

	if _, err := p.EnableFullAccess(15); err != nil {
		t.Fatalf("EnableFullAccess(15): %v", err)
	}

	ws := dialProxyWS(t, "ws://"+srv.Addr()+"/devtools/browser")
	att := sendCDPAndReadResp(t, ws, 1, "Target.attachToTarget", map[string]any{
		"targetId": "t-bank",
		"flatten":  true,
	})
	if att.Error != nil {
		t.Fatalf("attachToTarget(t-bank) failed during full access: %+v", att.Error)
	}
	var attRes struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(att.Result, &attRes)
	if attRes.SessionID == "" {
		t.Fatal("missing sessionId from attachToTarget")
	}

	sendSessionCDP := func(id int, method string) proxy.Message {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		raw, _ := json.Marshal(map[string]any{
			"id":        id,
			"method":    method,
			"sessionId": attRes.SessionID,
		})
		if err := ws.Write(ctx, websocket.MessageText, raw); err != nil {
			t.Fatalf("write %s: %v", method, err)
		}
		for {
			_, data, err := ws.Read(ctx)
			if err != nil {
				t.Fatalf("read %s: %v", method, err)
			}
			var msg proxy.Message
			if err := json.Unmarshal(data, &msg); err != nil || len(msg.ID) == 0 {
				continue
			}
			var gotID int
			if json.Unmarshal(msg.ID, &gotID) == nil && gotID == id {
				return msg
			}
		}
	}

	// Finding #6: Runtime.enable (which seeds frame tree) and Page.getFrameTree MUST succeed on bank tab
	// during Temporary Full Access while still stripping chrome-extension:// child frames!
	rtResp := sendSessionCDP(2, "Runtime.enable")
	if rtResp.Error != nil {
		t.Fatalf("Runtime.enable on bank tab during full access failed: %+v", rtResp.Error)
	}
	ftResp := sendSessionCDP(3, "Page.getFrameTree")
	if ftResp.Error != nil {
		t.Fatalf("Page.getFrameTree on bank tab during full access failed: %+v", ftResp.Error)
	}
	ftJSON := string(ftResp.Result)
	if !strings.Contains(ftJSON, "root-bank") || !strings.Contains(ftJSON, "child-web") {
		t.Fatalf("expected bank root and web child frame in Page.getFrameTree during full access, got: %s", ftJSON)
	}
	if strings.Contains(ftJSON, "child-ext") || strings.Contains(ftJSON, "chrome-extension://") {
		t.Fatalf("chrome-extension:// child frame leaked in Page.getFrameTree during full access: %s", ftJSON)
	}

	// Finding #7: RunSafeGuardSelfTest MUST NOT report "Guard verified" during Temporary Full Access!
	selfRes, selfErr := p.RunSafeGuardSelfTest()
	if selfErr == nil || selfRes.BlockedCheck {
		t.Fatalf("expected RunSafeGuardSelfTest to fail during Temporary Full Access, got res=%+v err=%v", selfRes, selfErr)
	}
	if !strings.Contains(selfErr.Error(), "Temporary Full Access") {
		t.Fatalf("unexpected RunSafeGuardSelfTest error: %v", selfErr)
	}
}

func TestPR27_FullAccess_RevokedOnUpstreamDisconnectAndCloseAudited(t *testing.T) {
	initial := []proxy.TargetInfo{
		{TargetID: "t-gh", Type: "page", Title: "GitHub", URL: "https://github.com/"},
	}
	up, p, _, aud := setupPR27ServerAndProxy(t, initial, policy.ModeSafeAssist)

	// Finding #4: Upstream disconnect MUST fail-closed revoke Temporary Full Access and never survive Reconnect.
	if _, err := p.EnableFullAccess(15); err != nil {
		t.Fatalf("EnableFullAccess(15): %v", err)
	}
	up.mu.Lock()
	upConn := up.upstreamConn
	up.mu.Unlock()
	if upConn == nil {
		t.Fatal("expected live upstream conn")
	}
	_ = upConn.CloseNow()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !p.Status().UpstreamConnected && !p.IsFullAccessActive() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if p.IsFullAccessActive() {
		t.Fatal("expected Temporary Full Access revoked on upstream disconnect")
	}
	if err := p.Reconnect(context.Background()); err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	if p.IsFullAccessActive() {
		t.Fatal("expected Temporary Full Access to remain OFF after upstream reconnect")
	}

	// Finding #9: Close() while Temporary Full Access is active MUST emit a control_full_access_disable audit entry.
	if _, err := p.EnableFullAccess(5); err != nil {
		t.Fatalf("EnableFullAccess(5) before Close: %v", err)
	}
	_ = p.Close()

	entries := aud.Tail(50)
	var sawDisconnectAudit, sawCloseAudit bool
	for _, e := range entries {
		if e.Method == "control_full_access_disable" {
			if strings.Contains(e.Reason, "upstream_disconnected") {
				sawDisconnectAudit = true
			}
			if strings.Contains(e.Reason, "proxy_closed") {
				sawCloseAudit = true
			}
		}
	}
	if !sawDisconnectAudit || !sawCloseAudit {
		t.Fatalf("expected upstream_disconnected and proxy_closed full-access audit entries, got disc=%v close=%v (entries=%+v)",
			sawDisconnectAudit, sawCloseAudit, entries)
	}
}
