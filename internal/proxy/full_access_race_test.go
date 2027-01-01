package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
)

type pr27RaceUpstream struct {
	srv         *httptest.Server
	wsURL       string
	httpURL     string
	mu          sync.Mutex
	writeMu     sync.Mutex
	conn        *websocket.Conn
	targets     map[string]TargetInfo
	calls       []string
	detachDelay time.Duration
	detachHit   chan struct{}
}

func newPR27RaceUpstream(t *testing.T, initial []TargetInfo) *pr27RaceUpstream {
	t.Helper()
	u := &pr27RaceUpstream{
		targets:   make(map[string]TargetInfo),
		detachHit: make(chan struct{}, 4),
	}
	for _, ti := range initial {
		u.targets[ti.TargetID] = ti
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/devtools/browser/race", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		u.mu.Lock()
		u.conn = conn
		u.mu.Unlock()
		for {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			var req Message
			if err := json.Unmarshal(data, &req); err != nil {
				continue
			}
			u.mu.Lock()
			u.calls = append(u.calls, req.Method)
			delay := u.detachDelay
			u.mu.Unlock()

			var result any = map[string]any{}
			switch req.Method {
			case "Target.getTargets":
				u.mu.Lock()
				list := make([]TargetInfo, 0, len(u.targets))
				for _, ti := range u.targets {
					list = append(list, ti)
				}
				u.mu.Unlock()
				result = map[string]any{"targetInfos": list}
			case "Target.attachToTarget":
				result = map[string]any{"sessionId": "sid-race-1"}
			case "Target.detachFromTarget":
				select {
				case u.detachHit <- struct{}{}:
				default:
				}
				if delay > 0 {
					time.Sleep(delay)
				}
			}
			rawRes, _ := json.Marshal(result)
			resp, _ := json.Marshal(Message{
				ID:        req.ID,
				Result:    rawRes,
				SessionID: req.SessionID,
			})
			u.writeMu.Lock()
			_ = conn.Write(r.Context(), websocket.MessageText, resp)
			u.writeMu.Unlock()
		}
	})
	u.srv = httptest.NewServer(mux)
	u.httpURL = u.srv.URL
	u.wsURL = "ws" + strings.TrimPrefix(u.srv.URL, "http") + "/devtools/browser/race"
	t.Cleanup(u.srv.Close)
	return u
}

func (u *pr27RaceUpstream) sendTargetInfoChanged(t *testing.T, ti TargetInfo) {
	t.Helper()
	u.mu.Lock()
	u.targets[ti.TargetID] = ti
	conn := u.conn
	u.mu.Unlock()
	if conn == nil {
		t.Fatal("upstream conn nil")
	}
	params, _ := json.Marshal(map[string]any{"targetInfo": ti})
	raw, _ := json.Marshal(Message{Method: "Target.targetInfoChanged", Params: params})
	u.writeMu.Lock()
	err := conn.Write(context.Background(), websocket.MessageText, raw)
	u.writeMu.Unlock()
	if err != nil {
		t.Fatalf("send targetInfoChanged: %v", err)
	}
}

func (u *pr27RaceUpstream) sendSessionEvent(sessionID, method string, params any) error {
	u.mu.Lock()
	conn := u.conn
	u.mu.Unlock()
	if conn == nil {
		return errors.New("upstream conn nil")
	}
	pBytes, err := json.Marshal(params)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(Message{
		Method:    method,
		Params:    pBytes,
		SessionID: sessionID,
	})
	if err != nil {
		return err
	}
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	return conn.Write(context.Background(), websocket.MessageText, raw)
}

func (u *pr27RaceUpstream) hasMethod(method string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, m := range u.calls {
		if m == method {
			return true
		}
	}
	return false
}

func newPR27RaceProxy(t *testing.T, up *pr27RaceUpstream, mode policy.Mode) (*Proxy, string) {
	t.Helper()
	eng, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	_, _ = eng.SetMode(mode)
	aud, err := audit.NewLogger(filepath.Join(t.TempDir(), "audit.jsonl"), 128)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	prx, err := New(Options{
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
	if err := prx.Connect(context.Background()); err != nil {
		t.Fatalf("proxy.Connect: %v", err)
	}
	t.Cleanup(func() { _ = prx.Close() })

	dsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		prx.HandleBrowserWS(r.Context(), conn)
	}))
	t.Cleanup(dsSrv.Close)
	return prx, "ws" + strings.TrimPrefix(dsSrv.URL, "http")
}

// TestPR27_P0_1_InFlightRiskyOpBlockedWhenFullAccessExpiresOrEndsBeforeWrite reproduces the
// exact Codex P0 #1 concurrency race: a risky Runtime.evaluate enters handleDownstreamRequest
// while Temporary Full Access is active in ask_risky mode, pauses before upstreamWriteMu, and
// Temporary Full Access either expires or is manually ended ("End now") before the write lock
// is released. It MUST be rejected with -32003 and NEVER forwarded to upstream without approval.
func TestPR27_P0_1_InFlightRiskyOpBlockedWhenFullAccessExpiresOrEndsBeforeWrite(t *testing.T) {
	for _, tc := range []struct {
		name      string
		endAction func(t *testing.T, prx *Proxy)
	}{
		{
			name: "manual_end_now",
			endAction: func(t *testing.T, prx *Proxy) {
				if !prx.DisableFullAccess("manual_end") {
					t.Fatal("expected DisableFullAccess to terminate active full access")
				}
			},
		},
		{
			name: "hard_timer_expiry",
			endAction: func(t *testing.T, prx *Proxy) {
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					if !prx.IsFullAccessActive() {
						return
					}
					time.Sleep(15 * time.Millisecond)
				}
				t.Fatal("timed out waiting for Temporary Full Access to auto-expire")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := newPR27RaceUpstream(t, []TargetInfo{
				{TargetID: "t-web", Type: "page", Title: "Docs", URL: "https://example.com/"},
			})
			prx, dsWS := newPR27RaceProxy(t, up, policy.ModeAskRisky)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, _, err := websocket.Dial(ctx, dsWS, nil)
			if err != nil {
				t.Fatalf("dial downstream: %v", err)
			}
			defer conn.CloseNow()

			sendAndRead := func(id int, method, sid string, params any) Message {
				req := map[string]any{"id": id, "method": method}
				if sid != "" {
					req["sessionId"] = sid
				}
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
					var msg Message
					if err := json.Unmarshal(data, &msg); err != nil || len(msg.ID) == 0 {
						continue
					}
					var gotID int
					if json.Unmarshal(msg.ID, &gotID) == nil && gotID == id {
						return msg
					}
				}
			}

			att := sendAndRead(1, "Target.attachToTarget", "", map[string]any{"targetId": "t-web", "flatten": true})
			if att.Error != nil {
				t.Fatalf("attach failed: %+v", att.Error)
			}
			sid := extractStringField(att.Result, "sessionId")

			if tc.name == "hard_timer_expiry" {
				if _, err := prx.enableFullAccessDuration(140*time.Millisecond, 5); err != nil {
					t.Fatalf("enableFullAccessDuration: %v", err)
				}
			} else {
				if _, err := prx.EnableFullAccess(15); err != nil {
					t.Fatalf("EnableFullAccess: %v", err)
				}
			}

			reachedWriter := make(chan struct{})
			var once sync.Once
			hook := func() {
				once.Do(func() { close(reachedWriter) })
			}
			prx.testBeforeWriterLock.Store(&hook)
			prx.upstreamWriteMu.Lock()

			evalReq, _ := json.Marshal(map[string]any{
				"id":        2,
				"method":    "Runtime.evaluate",
				"sessionId": sid,
				"params":    map[string]any{"expression": "1+1"},
			})
			if err := conn.Write(ctx, websocket.MessageText, evalReq); err != nil {
				prx.upstreamWriteMu.Unlock()
				t.Fatalf("write Runtime.evaluate: %v", err)
			}

			select {
			case <-reachedWriter:
			case <-time.After(2 * time.Second):
				prx.upstreamWriteMu.Unlock()
				t.Fatal("timed out waiting for Runtime.evaluate to reach testBeforeWriterLock")
			}
			prx.testBeforeWriterLock.Store(nil)
			time.Sleep(15 * time.Millisecond)

			tc.endAction(t, prx)
			prx.upstreamWriteMu.Unlock()

			var resp Message
			for {
				_, data, err := conn.Read(ctx)
				if err != nil {
					t.Fatalf("read Runtime.evaluate reply: %v", err)
				}
				if err := json.Unmarshal(data, &resp); err != nil || len(resp.ID) == 0 {
					continue
				}
				var gotID int
				if json.Unmarshal(resp.ID, &gotID) == nil && gotID == 2 {
					break
				}
			}
			if resp.Error == nil || resp.Error.Code != ErrCodePolicyBlocked {
				t.Fatalf("expected Runtime.evaluate denied with -32003 after full access ended, got: %+v", resp)
			}
			if up.hasMethod("Runtime.evaluate") {
				t.Fatal("SECURITY BUG: Runtime.evaluate was forwarded upstream without approval after Temporary Full Access ended!")
			}
		})
	}
}

// TestPR27_P0_2_PauseAllAIDoesNotOverwriteUserLookOnlyMode reproduces Codex P0 #2:
// base safe_assist -> EnableFullAccess -> Lock (slow upstream detach cleanup) -> while Lock is
// cleaning up, user switches to Look Only -> Unlock -> mode MUST remain Look Only!
func TestPR27_P0_2_PauseAllAIDoesNotOverwriteUserLookOnlyMode(t *testing.T) {
	up := newPR27RaceUpstream(t, []TargetInfo{
		{TargetID: "t-web", Type: "page", Title: "Docs", URL: "https://example.com/"},
	})
	up.detachDelay = 120 * time.Millisecond
	prx, dsWS := newPR27RaceProxy(t, up, policy.ModeSafeAssist)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, dsWS, nil)
	if err != nil {
		t.Fatalf("dial downstream: %v", err)
	}
	defer conn.CloseNow()

	// Attach one session so Lock() performs upstream detach cleanup after releasing p.mu.
	attReq, _ := json.Marshal(map[string]any{
		"id":     1,
		"method": "Target.attachToTarget",
		"params": map[string]any{"targetId": "t-web", "flatten": true},
	})
	if err := conn.Write(ctx, websocket.MessageText, attReq); err != nil {
		t.Fatalf("write attach: %v", err)
	}
	_, _, err = conn.Read(ctx)
	if err != nil {
		t.Fatalf("read attach: %v", err)
	}

	if _, err := prx.EnableFullAccess(15); err != nil {
		t.Fatalf("EnableFullAccess: %v", err)
	}

	lockDone := make(chan struct{})
	go func() {
		defer close(lockDone)
		prx.Lock("kill_switch")
	}()

	select {
	case <-up.detachHit:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Lock() to enter upstream detach cleanup")
	}

	// While Lock() is running cleanup, user switches protection mode to Look Only.
	if activeMode, _, _, err := prx.SetProtectionMode(policy.ModeLookOnly); err != nil || activeMode != policy.ModeLookOnly {
		t.Fatalf("SetProtectionMode(look_only) failed: mode=%s err=%v", activeMode, err)
	}

	<-lockDone
	prx.Unlock()

	if got := prx.Policy().Mode(); got != policy.ModeLookOnly {
		t.Fatalf("Lock() clobbered user-chosen Look Only mode: got %q, want %q", got, policy.ModeLookOnly)
	}
	if prx.IsFullAccessActive() {
		t.Fatal("expected Temporary Full Access to stay OFF after Lock/Unlock")
	}
}

// TestPR27_P1_3_DirectCloseTargetBlockedIfTargetNavigatesToInternalBeforeWrite reproduces
// Codex P1 #3: browser-level Target.closeTarget queued while target is https://example.com/,
// target changes to chrome://settings/ before upstream write -> MUST be rejected with -32003
// and NEVER forwarded upstream!
func TestPR27_P1_3_DirectCloseTargetBlockedIfTargetNavigatesToInternalBeforeWrite(t *testing.T) {
	up := newPR27RaceUpstream(t, []TargetInfo{
		{TargetID: "t-morph", Type: "page", Title: "Example", URL: "https://example.com/"},
	})
	prx, dsWS := newPR27RaceProxy(t, up, policy.ModeSafeAssist)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, dsWS, nil)
	if err != nil {
		t.Fatalf("dial downstream: %v", err)
	}
	defer conn.CloseNow()

	reachedWriter := make(chan struct{})
	var once sync.Once
	hook := func() {
		once.Do(func() { close(reachedWriter) })
	}
	prx.testBeforeWriterLock.Store(&hook)
	prx.upstreamWriteMu.Lock()

	closeReq, _ := json.Marshal(map[string]any{
		"id":     1,
		"method": "Target.closeTarget",
		"params": map[string]any{"targetId": "t-morph"},
	})
	if err := conn.Write(ctx, websocket.MessageText, closeReq); err != nil {
		prx.upstreamWriteMu.Unlock()
		t.Fatalf("write Target.closeTarget: %v", err)
	}

	select {
	case <-reachedWriter:
	case <-time.After(2 * time.Second):
		prx.upstreamWriteMu.Unlock()
		t.Fatal("timed out waiting for Target.closeTarget to reach testBeforeWriterLock")
	}
	prx.testBeforeWriterLock.Store(nil)
	time.Sleep(15 * time.Millisecond)

	// Target navigates to chrome://settings/ while closeTarget is waiting on upstreamWriteMu!
	up.sendTargetInfoChanged(t, TargetInfo{
		TargetID: "t-morph",
		Type:     "page",
		Title:    "Settings",
		URL:      "chrome://settings/",
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ti, ok := prx.getTarget("t-morph"); ok && ti.URL == "chrome://settings/" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	prx.upstreamWriteMu.Unlock()

	var resp Message
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read closeTarget reply: %v", err)
		}
		if err := json.Unmarshal(data, &resp); err != nil || len(resp.ID) == 0 {
			continue
		}
		var gotID int
		if json.Unmarshal(resp.ID, &gotID) == nil && gotID == 1 {
			break
		}
	}
	if resp.Error == nil || resp.Error.Code != ErrCodePolicyBlocked {
		t.Fatalf("expected Target.closeTarget denied with -32003 after target navigated to chrome://settings/, got: %+v", resp)
	}
	if up.hasMethod("Target.closeTarget") {
		t.Fatal("SECURITY BUG: Target.closeTarget was forwarded upstream for chrome://settings/!")
	}
}

// TestPR27_R2_P0_ProtectedSubframeNoConsoleOrNetworkLeakAfterFullAccessEnds reproduces
// Codex R2 P0 #1: a protected subframe (https://mail.google.com/mail) embedded inside a
// normal parent page (https://example.com/) has its executionContextId and network requestIds
// allowed while Temporary Full Access is active. Once Full Access ends ("End now"), expires,
// or mode switches to Look Only, ReconcilePolicy MUST evict the protected subframe's
// execution contexts and mark its requests sticky reqDenied so ZERO console, exception,
// or network follow-up events leak downstream while normal parent events still flow.
func TestPR27_R2_P0_ProtectedSubframeNoConsoleOrNetworkLeakAfterFullAccessEnds(t *testing.T) {
	for _, tc := range []struct {
		name      string
		shortTTL  bool
		endAction func(t *testing.T, prx *Proxy)
	}{
		{
			name: "manual_end_now",
			endAction: func(t *testing.T, prx *Proxy) {
				if !prx.DisableFullAccess("manual_end") {
					t.Fatal("expected DisableFullAccess to end active full access")
				}
			},
		},
		{
			name:     "hard_timer_expiry",
			shortTTL: true,
			endAction: func(t *testing.T, prx *Proxy) {
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					if !prx.IsFullAccessActive() {
						// Allow async expireFullAccess -> ReconcilePolicy to finish.
						time.Sleep(40 * time.Millisecond)
						return
					}
					time.Sleep(15 * time.Millisecond)
				}
				t.Fatal("timed out waiting for Temporary Full Access to auto-expire")
			},
		},
		{
			name: "switch_to_look_only",
			endAction: func(t *testing.T, prx *Proxy) {
				mode, wasFA, _, err := prx.SetProtectionMode(policy.ModeLookOnly)
				if err != nil || mode != policy.ModeLookOnly || !wasFA {
					t.Fatalf("SetProtectionMode(look_only) got mode=%s wasFA=%v err=%v", mode, wasFA, err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := newPR27RaceUpstream(t, []TargetInfo{
				{TargetID: "t-parent", Type: "page", Title: "Parent", URL: "https://example.com/"},
			})
			prx, dsWS := newPR27RaceProxy(t, up, policy.ModeAskRisky)

			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			conn, _, err := websocket.Dial(ctx, dsWS, nil)
			if err != nil {
				t.Fatalf("dial downstream: %v", err)
			}
			defer conn.CloseNow()

			attReq, _ := json.Marshal(map[string]any{
				"id":     1,
				"method": "Target.attachToTarget",
				"params": map[string]any{"targetId": "t-parent", "flatten": true},
			})
			if err := conn.Write(ctx, websocket.MessageText, attReq); err != nil {
				t.Fatalf("write attach: %v", err)
			}
			_, rawAtt, err := conn.Read(ctx)
			if err != nil {
				t.Fatalf("read attach: %v", err)
			}
			var attResp Message
			if err := json.Unmarshal(rawAtt, &attResp); err != nil || attResp.Error != nil {
				t.Fatalf("attach failed: err=%v resp=%+v", err, attResp)
			}
			sid := extractStringField(attResp.Result, "sessionId")

			if tc.shortTTL {
				if _, err := prx.enableFullAccessDuration(220*time.Millisecond, 5); err != nil {
					t.Fatalf("enableFullAccessDuration: %v", err)
				}
			} else {
				if _, err := prx.EnableFullAccess(15); err != nil {
					t.Fatalf("EnableFullAccess: %v", err)
				}
			}

			// Emit parent + protected subframe setup events while Temporary Full Access is active.
			setupEvents := []struct {
				method string
				params any
			}{
				{"Page.frameNavigated", map[string]any{
					"frame": map[string]any{"id": "t-parent", "url": "https://example.com/", "securityOrigin": "https://example.com"},
				}},
				{"Page.frameAttached", map[string]any{
					"frameId": "sub-gmail", "parentFrameId": "t-parent",
				}},
				{"Page.frameNavigated", map[string]any{
					"frame": map[string]any{"id": "sub-gmail", "parentId": "t-parent", "url": "https://mail.google.com/mail/u/0/", "securityOrigin": "https://mail.google.com"},
				}},
				{"Runtime.executionContextCreated", map[string]any{
					"context": map[string]any{"id": 10, "origin": "https://example.com", "auxData": map[string]any{"frameId": "t-parent", "isDefault": true}},
				}},
				{"Runtime.executionContextCreated", map[string]any{
					"context": map[string]any{"id": 42, "origin": "https://mail.google.com", "auxData": map[string]any{"frameId": "sub-gmail", "isDefault": true}},
				}},
				{"Network.requestWillBeSent", map[string]any{
					"requestId": "req-parent-1", "frameId": "t-parent", "documentURL": "https://example.com/",
					"request": map[string]any{"url": "https://example.com/app.js"},
				}},
				{"Network.requestWillBeSent", map[string]any{
					"requestId": "req-gmail-1", "frameId": "sub-gmail", "documentURL": "https://mail.google.com/mail/u/0/",
					"request": map[string]any{"url": "https://mail.google.com/mail/u/0/inbox.json"},
				}},
				{"Network.requestWillBeSent", map[string]any{
					"requestId": "req-gmail-cdn", "frameId": "sub-gmail", "documentURL": "https://mail.google.com/mail/u/0/",
					"request": map[string]any{"url": "https://cdn.example.com/gmail-helper.js"},
				}},
			}
			for _, ev := range setupEvents {
				if err := up.sendSessionEvent(sid, ev.method, ev.params); err != nil {
					t.Fatalf("send setup %s: %v", ev.method, err)
				}
			}

			// Confirm the protected subframe's context & request were indeed allowed during Full Access.
			var sawSubCtx, sawSubReq bool
			for !(sawSubCtx && sawSubReq) {
				_, data, err := conn.Read(ctx)
				if err != nil {
					t.Fatalf("read setup events: %v", err)
				}
				rawStr := string(data)
				if strings.Contains(rawStr, `"id":42`) {
					sawSubCtx = true
				}
				if strings.Contains(rawStr, `"req-gmail-cdn"`) {
					sawSubReq = true
				}
			}

			// End Temporary Full Access / switch to Look Only.
			tc.endAction(t, prx)

			// Now emit follow-up console, exception, and network events for the protected subframe,
			// followed by parent-page sentinel events.
			followUpEvents := []struct {
				method string
				params any
			}{
				{"Runtime.consoleAPICalled", map[string]any{
					"executionContextId": 42, "type": "log",
					"args": []any{map[string]any{"type": "string", "value": "LEAKED_SUBFRAME_CONSOLE"}},
				}},
				{"Runtime.exceptionThrown", map[string]any{
					"exceptionDetails": map[string]any{
						"executionContextId": 42, "text": "LEAKED_SUBFRAME_EXCEPTION",
					},
				}},
				{"Network.dataReceived", map[string]any{
					"requestId": "req-gmail-1", "dataLength": 512, "encodedDataLength": 512,
				}},
				{"Network.loadingFinished", map[string]any{
					"requestId": "req-gmail-1", "encodedDataLength": 512,
				}},
				{"Network.responseReceivedExtraInfo", map[string]any{
					"requestId": "req-gmail-1", "headers": map[string]any{"set-cookie": "SID=secret"},
				}},
				{"Network.dataReceived", map[string]any{
					"requestId": "req-gmail-cdn", "dataLength": 128, "encodedDataLength": 128,
				}},
				{"Network.loadingFinished", map[string]any{
					"requestId": "req-gmail-cdn", "encodedDataLength": 128,
				}},
				{"Network.requestWillBeSent", map[string]any{
					"requestId": "req-gmail-new", "frameId": "sub-gmail",
					"request": map[string]any{"url": "https://cdn.example.com/after-end.js"},
				}},
				// Parent sentinel events MUST still arrive downstream.
				{"Runtime.consoleAPICalled", map[string]any{
					"executionContextId": 10, "type": "log",
					"args": []any{map[string]any{"type": "string", "value": "PARENT_CONSOLE_SENTINEL"}},
				}},
				{"Network.loadingFinished", map[string]any{
					"requestId": "req-parent-1", "encodedDataLength": 64,
				}},
			}
			for _, ev := range followUpEvents {
				if err := up.sendSessionEvent(sid, ev.method, ev.params); err != nil {
					t.Fatalf("send follow-up %s: %v", ev.method, err)
				}
			}

			var sawParentConsole, sawParentNet bool
			for !(sawParentConsole && sawParentNet) {
				_, data, err := conn.Read(ctx)
				if err != nil {
					t.Fatalf("read post-end events: %v", err)
				}
				rawStr := string(data)
				for _, forbidden := range []string{
					"LEAKED_SUBFRAME_CONSOLE",
					"LEAKED_SUBFRAME_EXCEPTION",
					"req-gmail-1",
					"req-gmail-cdn",
					"req-gmail-new",
					"SID=secret",
				} {
					if strings.Contains(rawStr, forbidden) {
						t.Fatalf("SECURITY BUG: protected subframe event leaked downstream after %s: %s", tc.name, rawStr)
					}
				}
				if strings.Contains(rawStr, "PARENT_CONSOLE_SENTINEL") {
					sawParentConsole = true
				}
				if strings.Contains(rawStr, "req-parent-1") {
					sawParentNet = true
				}
			}
		})
	}
}

// TestPR27_R2_AuditsIssueAddedFullAccessNoDeadlock reproduces Codex R2 P1 #2:
// concurrent Audits.issueAdded events (calling containsDeniedURLOrOrigin) alongside
// concurrent EnableFullAccess / DisableFullAccess / SetProtectionMode write locks.
// Previously containsDeniedURLOrOrigin recursively called p.mu.RLock() inside p.mu.RLock(),
// permanently deadlocking whenever a writer called p.mu.Lock() in between.
func TestPR27_R2_AuditsIssueAddedFullAccessNoDeadlock(t *testing.T) {
	up := newPR27RaceUpstream(t, []TargetInfo{
		{TargetID: "t-audit", Type: "page", Title: "AuditPage", URL: "https://example.com/"},
	})
	prx, dsWS := newPR27RaceProxy(t, up, policy.ModeAskRisky)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, dsWS, nil)
	if err != nil {
		t.Fatalf("dial downstream: %v", err)
	}
	defer conn.CloseNow()

	attReq, _ := json.Marshal(map[string]any{
		"id":     1,
		"method": "Target.attachToTarget",
		"params": map[string]any{"targetId": "t-audit", "flatten": true},
	})
	if err := conn.Write(ctx, websocket.MessageText, attReq); err != nil {
		t.Fatalf("write attach: %v", err)
	}
	_, rawAtt, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read attach: %v", err)
	}
	var attResp Message
	if err := json.Unmarshal(rawAtt, &attResp); err != nil || attResp.Error != nil {
		t.Fatalf("attach failed: err=%v resp=%+v", err, attResp)
	}
	sid := extractStringField(attResp.Result, "sessionId")

	// Drain downstream so the client send buffer never backpressures.
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}()

	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Writer goroutine: hammer p.mu.Lock() via Full Access + mode toggles.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_, _ = prx.EnableFullAccess(5)
			prx.DisableFullAccess("stress_toggle")
			if i%2 == 0 {
				_, _, _, _ = prx.SetProtectionMode(policy.ModeLookOnly)
			} else {
				_, _, _, _ = prx.SetProtectionMode(policy.ModeAskRisky)
			}
		}
	}()

	// Upstream Audits.issueAdded flood: exercises url, origin, and bare URL string paths
	// inside containsDeniedURLOrOrigin concurrently with p.mu.Lock() writers.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			targetURL := "https://example.com/resource"
			origin := "https://example.com"
			note := fmt.Sprintf("https://example.com/note/%d", i)
			if i%2 == 1 {
				targetURL = "https://mail.google.com/mail/u/0/"
				origin = "https://mail.google.com"
				note = fmt.Sprintf("https://mail.google.com/leak/%d", i)
			}
			_ = up.sendSessionEvent(sid, "Audits.issueAdded", map[string]any{
				"issue": map[string]any{
					"code": "MixedContentIssue",
					"details": map[string]any{
						"mixedContentIssueDetails": map[string]any{
							"mainResourceURL": targetURL,
							"securityOrigin":  origin,
							"extraRef":        note,
						},
					},
				},
			})
		}
	}()

	time.Sleep(180 * time.Millisecond)
	close(stop)

	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("DEADLOCK detected between Audits.issueAdded (containsDeniedURLOrOrigin) and Full Access toggling")
	}

	cancel()
	<-drainDone
}

// TestPR27_R2_P1_CreateAITabForGenBlockedWhenFullAccessEndsBeforeWrite reproduces Codex R2 P1 #3
// at the proxy writer-lock boundary: CreateAITabForGen enters while Temporary Full Access is
// active over base Look Only, pauses at testBeforeWriterLock, and Full Access ends/expires
// before upstreamWriteMu is acquired. It MUST return ErrPolicyBlocked and NEVER send
// Target.createTarget upstream.
func TestPR27_R2_P1_CreateAITabForGenBlockedWhenFullAccessEndsBeforeWrite(t *testing.T) {
	for _, tc := range []struct {
		name      string
		shortTTL  bool
		endAction func(t *testing.T, prx *Proxy)
	}{
		{
			name: "manual_end_now",
			endAction: func(t *testing.T, prx *Proxy) {
				if !prx.DisableFullAccess("manual_end") {
					t.Fatal("expected DisableFullAccess to end active full access")
				}
			},
		},
		{
			name:     "hard_timer_expiry",
			shortTTL: true,
			endAction: func(t *testing.T, prx *Proxy) {
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					if !prx.IsFullAccessActive() {
						return
					}
					time.Sleep(15 * time.Millisecond)
				}
				t.Fatal("timed out waiting for Temporary Full Access to expire")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := newPR27RaceUpstream(t, []TargetInfo{
				{TargetID: "t-web", Type: "page", Title: "Docs", URL: "https://example.com/"},
			})
			prx, _ := newPR27RaceProxy(t, up, policy.ModeLookOnly)

			if tc.shortTTL {
				if _, err := prx.enableFullAccessDuration(140*time.Millisecond, 5); err != nil {
					t.Fatalf("enableFullAccessDuration: %v", err)
				}
			} else {
				if _, err := prx.EnableFullAccess(15); err != nil {
					t.Fatalf("EnableFullAccess: %v", err)
				}
			}
			faGen := prx.FullAccessActiveGen()
			if faGen == 0 {
				t.Fatal("expected non-zero FullAccessActiveGen")
			}

			reachedWriter := make(chan struct{})
			var once sync.Once
			hook := func() {
				once.Do(func() { close(reachedWriter) })
			}
			prx.testBeforeWriterLock.Store(&hook)
			prx.upstreamWriteMu.Lock()

			errCh := make(chan error, 1)
			go func() {
				_, err := prx.CreateAITabForGen(context.Background(), "https://example.com/new", faGen)
				errCh <- err
			}()

			select {
			case <-reachedWriter:
			case <-time.After(2 * time.Second):
				prx.upstreamWriteMu.Unlock()
				t.Fatal("timed out waiting for CreateAITabForGen to reach testBeforeWriterLock")
			}
			prx.testBeforeWriterLock.Store(nil)
			time.Sleep(15 * time.Millisecond)

			tc.endAction(t, prx)
			prx.upstreamWriteMu.Unlock()

			select {
			case err := <-errCh:
				if !errors.Is(err, ErrPolicyBlocked) {
					t.Fatalf("expected ErrPolicyBlocked after %s, got: %v", tc.name, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for CreateAITabForGen result")
			}
			if up.hasMethod("Target.createTarget") {
				t.Fatal("SECURITY BUG: Target.createTarget was forwarded upstream after Look Only was restored!")
			}
		})
	}
}

// TestPR27_R2_P1_PageWSAttachBlockedIfTargetMorphsToInternalBeforeWrite reproduces Codex R2 P1 #4:
// /devtools/page/<id> (HandlePageWS) passes initial target checks while target is https://example.com/,
// queues at testBeforeWriterLock, and target morphs to chrome://settings/ before upstreamWriteMu is
// released. HandlePageWS MUST close downstream with StatusPolicyViolation and send ZERO upstream
// Target.attachToTarget frames.
func TestPR27_R2_P1_PageWSAttachBlockedIfTargetMorphsToInternalBeforeWrite(t *testing.T) {
	up := newPR27RaceUpstream(t, []TargetInfo{
		{TargetID: "t-morph", Type: "page", Title: "Example", URL: "https://example.com/"},
	})
	prx, _ := newPR27RaceProxy(t, up, policy.ModeSafeAssist)

	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		prx.HandlePageWS(r.Context(), conn, "t-morph")
	}))
	defer pageSrv.Close()
	pageWSURL := "ws" + strings.TrimPrefix(pageSrv.URL, "http")

	reachedWriter := make(chan struct{})
	var once sync.Once
	hook := func() {
		once.Do(func() { close(reachedWriter) })
	}
	prx.testBeforeWriterLock.Store(&hook)
	prx.upstreamWriteMu.Lock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, pageWSURL, nil)
	if err != nil {
		prx.upstreamWriteMu.Unlock()
		t.Fatalf("dial page WS: %v", err)
	}
	defer conn.CloseNow()

	select {
	case <-reachedWriter:
	case <-time.After(2 * time.Second):
		prx.upstreamWriteMu.Unlock()
		t.Fatal("timed out waiting for HandlePageWS to reach testBeforeWriterLock")
	}
	prx.testBeforeWriterLock.Store(nil)
	time.Sleep(15 * time.Millisecond)

	// Target morphs to chrome://settings/ before upstreamWriteMu is released!
	up.sendTargetInfoChanged(t, TargetInfo{
		TargetID: "t-morph",
		Type:     "page",
		Title:    "Settings",
		URL:      "chrome://settings/",
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ti, ok := prx.getTarget("t-morph"); ok && ti.URL == "chrome://settings/" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	prx.upstreamWriteMu.Unlock()

	_, _, readErr := conn.Read(ctx)
	if readErr == nil {
		t.Fatal("expected HandlePageWS to close downstream connection with policy violation")
	}
	if status := websocket.CloseStatus(readErr); status != websocket.StatusPolicyViolation {
		t.Fatalf("expected websocket.StatusPolicyViolation (1008), got status=%v err=%v", status, readErr)
	}
	if up.hasMethod("Target.attachToTarget") {
		t.Fatal("SECURITY BUG: HandlePageWS forwarded Target.attachToTarget upstream for chrome://settings/!")
	}
}

// TestPR27_R3_P0_1_DeniedSubtreeGrandchildNoConsoleOrLoadingFailedLeak reproduces
// Codex R3 P0 path 1: a protected iframe (https://mail.google.com/mail) under a normal
// parent page (https://example.com/) contains an ordinary grandchild iframe
// (https://widget.example.com/embed). When Temporary Full Access ends, ReconcilePolicy
// MUST compute the complete denied subtree (including the grandchild) BEFORE revoking
// execution contexts and network requests so ZERO consoleAPICalled, exceptionThrown,
// loadingFailed, dataReceived, or responseReceived events leak from the grandchild after
// Page.frameDetached.
func TestPR27_R3_P0_1_DeniedSubtreeGrandchildNoConsoleOrLoadingFailedLeak(t *testing.T) {
	up := newPR27RaceUpstream(t, []TargetInfo{
		{TargetID: "t-parent", Type: "page", Title: "Parent", URL: "https://example.com/"},
	})
	prx, dsWS := newPR27RaceProxy(t, up, policy.ModeAskRisky)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, dsWS, nil)
	if err != nil {
		t.Fatalf("dial downstream: %v", err)
	}
	defer conn.CloseNow()

	attReq, _ := json.Marshal(map[string]any{
		"id":     1,
		"method": "Target.attachToTarget",
		"params": map[string]any{"targetId": "t-parent", "flatten": true},
	})
	if err := conn.Write(ctx, websocket.MessageText, attReq); err != nil {
		t.Fatalf("write attach: %v", err)
	}
	_, rawAtt, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read attach: %v", err)
	}
	var attResp Message
	if err := json.Unmarshal(rawAtt, &attResp); err != nil || attResp.Error != nil {
		t.Fatalf("attach failed: err=%v resp=%+v", err, attResp)
	}
	sid := extractStringField(attResp.Result, "sessionId")

	if _, err := prx.EnableFullAccess(15); err != nil {
		t.Fatalf("EnableFullAccess: %v", err)
	}

	setupEvents := []struct {
		method string
		params any
	}{
		{"Page.frameNavigated", map[string]any{
			"frame": map[string]any{"id": "t-parent", "url": "https://example.com/", "securityOrigin": "https://example.com"},
		}},
		{"Page.frameAttached", map[string]any{
			"frameId": "sub-gmail", "parentFrameId": "t-parent",
		}},
		{"Page.frameNavigated", map[string]any{
			"frame": map[string]any{"id": "sub-gmail", "parentId": "t-parent", "url": "https://mail.google.com/mail/u/0/", "securityOrigin": "https://mail.google.com"},
		}},
		{"Page.frameAttached", map[string]any{
			"frameId": "sub-grandchild", "parentFrameId": "sub-gmail",
		}},
		{"Page.frameNavigated", map[string]any{
			"frame": map[string]any{"id": "sub-grandchild", "parentId": "sub-gmail", "url": "https://widget.example.com/embed", "securityOrigin": "https://widget.example.com"},
		}},
		{"Runtime.executionContextCreated", map[string]any{
			"context": map[string]any{"id": 10, "origin": "https://example.com", "auxData": map[string]any{"frameId": "t-parent", "isDefault": true}},
		}},
		{"Runtime.executionContextCreated", map[string]any{
			"context": map[string]any{"id": 99, "origin": "https://widget.example.com", "auxData": map[string]any{"frameId": "sub-grandchild", "isDefault": true}},
		}},
		{"Network.requestWillBeSent", map[string]any{
			"requestId": "req-parent-1", "frameId": "t-parent", "documentURL": "https://example.com/",
			"request": map[string]any{"url": "https://example.com/app.js"},
		}},
		{"Network.requestWillBeSent", map[string]any{
			"requestId": "req-grand-1", "frameId": "sub-grandchild", "documentURL": "https://widget.example.com/embed",
			"request": map[string]any{"url": "https://widget.example.com/data.json"},
		}},
	}
	for _, ev := range setupEvents {
		if err := up.sendSessionEvent(sid, ev.method, ev.params); err != nil {
			t.Fatalf("send setup %s: %v", ev.method, err)
		}
	}

	var sawGrandCtx, sawGrandReq bool
	for !(sawGrandCtx && sawGrandReq) {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read setup events: %v", err)
		}
		rawStr := string(data)
		if strings.Contains(rawStr, `"id":99`) {
			sawGrandCtx = true
		}
		if strings.Contains(rawStr, `"req-grand-1"`) {
			sawGrandReq = true
		}
	}

	if !prx.DisableFullAccess("manual_end") {
		t.Fatal("expected DisableFullAccess to end active full access")
	}

	// Emit grandchild console/exception/network follow-up events + parent sentinels.
	followUpEvents := []struct {
		method string
		params any
	}{
		{"Runtime.consoleAPICalled", map[string]any{
			"executionContextId": 99, "type": "log",
			"args": []any{map[string]any{"type": "string", "value": "LEAKED_GRANDCHILD_CONSOLE"}},
		}},
		{"Runtime.exceptionThrown", map[string]any{
			"exceptionDetails": map[string]any{
				"executionContextId": 99, "text": "LEAKED_GRANDCHILD_EXCEPTION",
			},
		}},
		{"Network.loadingFailed", map[string]any{
			"requestId": "req-grand-1", "errorText": "net::ERR_ABORTED",
		}},
		{"Network.dataReceived", map[string]any{
			"requestId": "req-grand-1", "dataLength": 256, "encodedDataLength": 256,
		}},
		{"Network.responseReceived", map[string]any{
			"requestId": "req-grand-late", "frameId": "sub-grandchild", "type": "XHR",
			"response": map[string]any{"url": "https://widget.example.com/late.json", "headers": map[string]any{}},
		}},
		// Parent sentinels MUST still arrive downstream.
		{"Runtime.consoleAPICalled", map[string]any{
			"executionContextId": 10, "type": "log",
			"args": []any{map[string]any{"type": "string", "value": "PARENT_GRANDCHILD_SENTINEL"}},
		}},
		{"Network.loadingFinished", map[string]any{
			"requestId": "req-parent-1", "encodedDataLength": 64,
		}},
	}
	for _, ev := range followUpEvents {
		if err := up.sendSessionEvent(sid, ev.method, ev.params); err != nil {
			t.Fatalf("send follow-up %s: %v", ev.method, err)
		}
	}

	var sawGrandDetached, sawParentConsole, sawParentNet bool
	for !(sawParentConsole && sawParentNet) {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read post-end events: %v", err)
		}
		rawStr := string(data)
		if strings.Contains(rawStr, `"Page.frameDetached"`) && strings.Contains(rawStr, `"sub-grandchild"`) {
			sawGrandDetached = true
			continue
		}
		for _, forbidden := range []string{
			"LEAKED_GRANDCHILD_CONSOLE",
			"LEAKED_GRANDCHILD_EXCEPTION",
			"req-grand-1",
			"req-grand-late",
		} {
			if strings.Contains(rawStr, forbidden) {
				t.Fatalf("SECURITY BUG: grandchild event leaked downstream after denied subtree reconciliation: %s", rawStr)
			}
		}
		if strings.Contains(rawStr, "PARENT_GRANDCHILD_SENTINEL") {
			sawParentConsole = true
		}
		if strings.Contains(rawStr, "req-parent-1") {
			sawParentNet = true
		}
	}
	if !sawGrandDetached {
		t.Fatal("expected Page.frameDetached for sub-grandchild when parent protected iframe was denied")
	}
}

// TestPR27_R3_P0_2_MultiRoundReloadRetainsSubframeEvidenceForPathScopedDeny reproduces
// Codex R3 P0 path 2: repeated ReconcilePolicy (/control/reload) rounds MUST preserve
// subframe URL/origin evidence (never wiping frameURL/frameOrigin on reload or denial) so
// path-scoped subframes (https://example.com/admin under https://example.com/) never leak
// Runtime.consoleAPICalled or Network.responseReceived across multiple reload rounds.
func TestPR27_R3_P0_2_MultiRoundReloadRetainsSubframeEvidenceForPathScopedDeny(t *testing.T) {
	up := newPR27RaceUpstream(t, []TargetInfo{
		{TargetID: "t-parent", Type: "page", Title: "Parent", URL: "https://example.com/"},
	})
	prx, dsWS := newPR27RaceProxy(t, up, policy.ModeAskRisky)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, dsWS, nil)
	if err != nil {
		t.Fatalf("dial downstream: %v", err)
	}
	defer conn.CloseNow()

	attReq, _ := json.Marshal(map[string]any{
		"id":     1,
		"method": "Target.attachToTarget",
		"params": map[string]any{"targetId": "t-parent", "flatten": true},
	})
	if err := conn.Write(ctx, websocket.MessageText, attReq); err != nil {
		t.Fatalf("write attach: %v", err)
	}
	_, rawAtt, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read attach: %v", err)
	}
	var attResp Message
	if err := json.Unmarshal(rawAtt, &attResp); err != nil || attResp.Error != nil {
		t.Fatalf("attach failed: err=%v resp=%+v", err, attResp)
	}
	sid := extractStringField(attResp.Result, "sessionId")

	// Initially https://example.com/admin/billing is allowed (same origin as parent).
	setupEvents := []struct {
		method string
		params any
	}{
		{"Page.frameNavigated", map[string]any{
			"frame": map[string]any{"id": "t-parent", "url": "https://example.com/", "securityOrigin": "https://example.com"},
		}},
		{"Page.frameAttached", map[string]any{
			"frameId": "sub-admin", "parentFrameId": "t-parent",
		}},
		{"Page.frameNavigated", map[string]any{
			"frame": map[string]any{"id": "sub-admin", "parentId": "t-parent", "url": "https://example.com/admin/billing", "securityOrigin": "https://example.com"},
		}},
		{"Runtime.executionContextCreated", map[string]any{
			"context": map[string]any{"id": 10, "origin": "https://example.com", "auxData": map[string]any{"frameId": "t-parent", "isDefault": true}},
		}},
		{"Runtime.executionContextCreated", map[string]any{
			"context": map[string]any{"id": 55, "origin": "https://example.com", "auxData": map[string]any{"frameId": "sub-admin", "isDefault": true}},
		}},
		{"Network.requestWillBeSent", map[string]any{
			"requestId": "req-parent-1", "frameId": "t-parent", "documentURL": "https://example.com/",
			"request": map[string]any{"url": "https://example.com/app.js"},
		}},
		{"Network.requestWillBeSent", map[string]any{
			"requestId": "req-admin-1", "frameId": "sub-admin", "documentURL": "https://example.com/admin/billing",
			"request": map[string]any{"url": "https://example.com/static/admin.js"},
		}},
	}
	for _, ev := range setupEvents {
		if err := up.sendSessionEvent(sid, ev.method, ev.params); err != nil {
			t.Fatalf("send setup %s: %v", ev.method, err)
		}
	}

	var sawAdminCtx, sawAdminReq bool
	for !(sawAdminCtx && sawAdminReq) {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read setup events: %v", err)
		}
		rawStr := string(data)
		if strings.Contains(rawStr, `"id":55`) {
			sawAdminCtx = true
		}
		if strings.Contains(rawStr, `"req-admin-1"`) {
			sawAdminReq = true
		}
	}

	// Reload #1 BEFORE path-scoped deny rule is added: must NOT discard frameURL["sub-admin"].
	prx.ReconcilePolicy()

	// Reload #2 WITH path-scoped deny rule on example.com/admin/*: must revoke ctx 55, req-admin-1,
	// and mark sub-admin frameDenied while retaining frameURL["sub-admin"].
	if err := prx.Policy().ApplyConfig(policy.Config{
		DenyDomains: []string{"example.com/admin/*"},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	if prx.Policy().CheckURL("https://example.com/admin/billing").Allowed {
		t.Fatal("expected https://example.com/admin/billing to be denied by example.com/admin/*")
	}
	if !prx.Policy().CheckURL("https://example.com/").Allowed {
		t.Fatal("expected parent https://example.com/ to remain allowed")
	}
	prx.ReconcilePolicy()

	// Reload #3 (repeated /control/reload with same denied policy): must STILL keep sub-admin
	// frameDenied (never forgetting its URL evidence after Reload #2 marked it denied).
	prx.ReconcilePolicy()

	followUpEvents := []struct {
		method string
		params any
	}{
		{"Runtime.consoleAPICalled", map[string]any{
			"executionContextId": 55, "type": "log",
			"args": []any{map[string]any{"type": "string", "value": "LEAKED_PATH_SUBFRAME_CONSOLE"}},
		}},
		{"Network.loadingFailed", map[string]any{
			"requestId": "req-admin-1", "errorText": "net::ERR_ABORTED",
		}},
		{"Network.responseReceived", map[string]any{
			"requestId": "req-admin-resp-after-reloads", "frameId": "sub-admin", "type": "XHR",
			"response": map[string]any{"url": "https://cdn.example.com/admin-payload.json", "headers": map[string]any{}},
		}},
		// Parent sentinels MUST still arrive downstream.
		{"Runtime.consoleAPICalled", map[string]any{
			"executionContextId": 10, "type": "log",
			"args": []any{map[string]any{"type": "string", "value": "PARENT_RELOAD_SENTINEL"}},
		}},
		{"Network.loadingFinished", map[string]any{
			"requestId": "req-parent-1", "encodedDataLength": 64,
		}},
	}
	for _, ev := range followUpEvents {
		if err := up.sendSessionEvent(sid, ev.method, ev.params); err != nil {
			t.Fatalf("send follow-up %s: %v", ev.method, err)
		}
	}

	var sawParentConsole, sawParentNet bool
	for !(sawParentConsole && sawParentNet) {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read post-reload events: %v", err)
		}
		rawStr := string(data)
		for _, forbidden := range []string{
			"LEAKED_PATH_SUBFRAME_CONSOLE",
			"req-admin-1",
			"req-admin-resp-after-reloads",
			"admin-payload.json",
		} {
			if strings.Contains(rawStr, forbidden) {
				t.Fatalf("SECURITY BUG: path-scoped subframe event leaked after multi-round reload: %s", rawStr)
			}
		}
		if strings.Contains(rawStr, "PARENT_RELOAD_SENTINEL") {
			sawParentConsole = true
		}
		if strings.Contains(rawStr, "req-parent-1") {
			sawParentNet = true
		}
	}
}

// TestPR27_R3_P0_3_SimulatedClockPastExpiry1msNoSubframeLeak reproduces Codex R3 P0 path 3:
// under -race -cpu=1 with a simulated clock advancing 1ms past fullAccessExpiresAt (without
// waiting for the Go time.AfterFunc goroutine), event dispatch MUST synchronously enforce
// Temporary Full Access expiry and reconcile session state so a directly protected subframe
// leaks 0/10 consoleAPICalled or Network.loadingFailed events.
func TestPR27_R3_P0_3_SimulatedClockPastExpiry1msNoSubframeLeak(t *testing.T) {
	var clockMu sync.Mutex
	curTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clockFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	up := newPR27RaceUpstream(t, []TargetInfo{
		{TargetID: "t-parent", Type: "page", Title: "Parent", URL: "https://example.com/"},
	})
	eng, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	_, _ = eng.SetMode(policy.ModeAskRisky)
	aud, err := audit.NewLogger(filepath.Join(t.TempDir(), "audit.jsonl"), 128)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	prx, err := New(Options{
		UpstreamWSURL:   up.wsURL,
		UpstreamHTTPURL: up.httpURL,
		BrowserName:     "chrome",
		NoFocus:         true,
		Policy:          eng,
		Audit:           aud,
		Clock:           clockFn,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := prx.Connect(context.Background()); err != nil {
		t.Fatalf("proxy.Connect: %v", err)
	}
	t.Cleanup(func() { _ = prx.Close() })

	dsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		prx.HandleBrowserWS(r.Context(), conn)
	}))
	t.Cleanup(dsSrv.Close)
	dsWS := "ws" + strings.TrimPrefix(dsSrv.URL, "http")

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, dsWS, nil)
	if err != nil {
		t.Fatalf("dial downstream: %v", err)
	}
	defer conn.CloseNow()

	attReq, _ := json.Marshal(map[string]any{
		"id":     1,
		"method": "Target.attachToTarget",
		"params": map[string]any{"targetId": "t-parent", "flatten": true},
	})
	if err := conn.Write(ctx, websocket.MessageText, attReq); err != nil {
		t.Fatalf("write attach: %v", err)
	}
	_, rawAtt, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read attach: %v", err)
	}
	var attResp Message
	if err := json.Unmarshal(rawAtt, &attResp); err != nil || attResp.Error != nil {
		t.Fatalf("attach failed: err=%v resp=%+v", err, attResp)
	}
	sid := extractStringField(attResp.Result, "sessionId")

	// Enable 5m Temporary Full Access: the real time.AfterFunc(5m) will NOT fire during this test.
	if _, err := prx.EnableFullAccess(5); err != nil {
		t.Fatalf("EnableFullAccess: %v", err)
	}

	setupEvents := []struct {
		method string
		params any
	}{
		{"Page.frameNavigated", map[string]any{
			"frame": map[string]any{"id": "t-parent", "url": "https://example.com/", "securityOrigin": "https://example.com"},
		}},
		{"Page.frameAttached", map[string]any{
			"frameId": "sub-gmail", "parentFrameId": "t-parent",
		}},
		{"Page.frameNavigated", map[string]any{
			"frame": map[string]any{"id": "sub-gmail", "parentId": "t-parent", "url": "https://mail.google.com/mail/u/0/", "securityOrigin": "https://mail.google.com"},
		}},
		{"Runtime.executionContextCreated", map[string]any{
			"context": map[string]any{"id": 10, "origin": "https://example.com", "auxData": map[string]any{"frameId": "t-parent", "isDefault": true}},
		}},
		{"Runtime.executionContextCreated", map[string]any{
			"context": map[string]any{"id": 42, "origin": "https://mail.google.com", "auxData": map[string]any{"frameId": "sub-gmail", "isDefault": true}},
		}},
		{"Network.requestWillBeSent", map[string]any{
			"requestId": "req-parent-1", "frameId": "t-parent", "documentURL": "https://example.com/",
			"request": map[string]any{"url": "https://example.com/app.js"},
		}},
		{"Network.requestWillBeSent", map[string]any{
			"requestId": "req-gmail-1", "frameId": "sub-gmail", "documentURL": "https://mail.google.com/mail/u/0/",
			"request": map[string]any{"url": "https://mail.google.com/mail/u/0/inbox.json"},
		}},
	}
	for _, ev := range setupEvents {
		if err := up.sendSessionEvent(sid, ev.method, ev.params); err != nil {
			t.Fatalf("send setup %s: %v", ev.method, err)
		}
	}

	var sawSubCtx, sawSubReq bool
	for !(sawSubCtx && sawSubReq) {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read setup events: %v", err)
		}
		rawStr := string(data)
		if strings.Contains(rawStr, `"id":42`) {
			sawSubCtx = true
		}
		if strings.Contains(rawStr, `"req-gmail-1"`) {
			sawSubReq = true
		}
	}

	// Advance simulated clock to EXACTLY 1ms past expiry without sleeping or calling ReconcilePolicy.
	advanceClock(5*time.Minute + 1*time.Millisecond)

	// Immediately emit protected-subframe consoleAPICalled + loadingFailed + parent sentinels.
	followUpEvents := []struct {
		method string
		params any
	}{
		{"Runtime.consoleAPICalled", map[string]any{
			"executionContextId": 42, "type": "log",
			"args": []any{map[string]any{"type": "string", "value": "LEAKED_1MS_EXPIRED_CONSOLE"}},
		}},
		{"Network.loadingFailed", map[string]any{
			"requestId": "req-gmail-1", "errorText": "net::ERR_ABORTED",
		}},
		{"Network.dataReceived", map[string]any{
			"requestId": "req-gmail-1", "dataLength": 128, "encodedDataLength": 128,
		}},
		// Parent sentinels MUST still arrive downstream after synchronous expiry reconciliation.
		{"Runtime.consoleAPICalled", map[string]any{
			"executionContextId": 10, "type": "log",
			"args": []any{map[string]any{"type": "string", "value": "PARENT_1MS_EXPIRED_SENTINEL"}},
		}},
		{"Network.loadingFinished", map[string]any{
			"requestId": "req-parent-1", "encodedDataLength": 64,
		}},
	}
	for _, ev := range followUpEvents {
		if err := up.sendSessionEvent(sid, ev.method, ev.params); err != nil {
			t.Fatalf("send follow-up %s: %v", ev.method, err)
		}
	}

	var sawParentConsole, sawParentNet bool
	for !(sawParentConsole && sawParentNet) {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read post-expiry events: %v", err)
		}
		rawStr := string(data)
		for _, forbidden := range []string{
			"LEAKED_1MS_EXPIRED_CONSOLE",
			"req-gmail-1",
		} {
			if strings.Contains(rawStr, forbidden) {
				t.Fatalf("SECURITY BUG: protected subframe event leaked 1ms past expiry under -cpu=1: %s", rawStr)
			}
		}
		if strings.Contains(rawStr, "PARENT_1MS_EXPIRED_SENTINEL") {
			sawParentConsole = true
		}
		if strings.Contains(rawStr, "req-parent-1") {
			sawParentNet = true
		}
	}
}

// TestPR27_R4_1_SameDocumentSubframeNavDuringFullAccessBlockedAfterEnd reproduces Codex R4 #1:
// a subframe starts on an allowed path (https://example.com/public), enters a path-scoped
// denied route (https://example.com/admin/billing) via Page.navigatedWithinDocument during
// Temporary Full Access, and then Full Access ends. ReconcilePolicy MUST see the updated
// same-document URL and block consoleAPICalled, loadingFailed, and responseReceived.
func TestPR27_R4_1_SameDocumentSubframeNavDuringFullAccessBlockedAfterEnd(t *testing.T) {
	up := newPR27RaceUpstream(t, []TargetInfo{
		{TargetID: "t-parent", Type: "page", Title: "Parent", URL: "https://example.com/"},
	})
	prx, dsWS := newPR27RaceProxy(t, up, policy.ModeAskRisky)
	if err := prx.Policy().ApplyConfig(policy.Config{
		DenyDomains: []string{"example.com/admin/*"},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, dsWS, nil)
	if err != nil {
		t.Fatalf("dial downstream: %v", err)
	}
	defer conn.CloseNow()

	attReq, _ := json.Marshal(map[string]any{
		"id":     1,
		"method": "Target.attachToTarget",
		"params": map[string]any{"targetId": "t-parent", "flatten": true},
	})
	if err := conn.Write(ctx, websocket.MessageText, attReq); err != nil {
		t.Fatalf("write attach: %v", err)
	}
	_, rawAtt, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read attach: %v", err)
	}
	var attResp Message
	if err := json.Unmarshal(rawAtt, &attResp); err != nil || attResp.Error != nil {
		t.Fatalf("attach failed: err=%v resp=%+v", err, attResp)
	}
	sid := extractStringField(attResp.Result, "sessionId")

	if _, err := prx.EnableFullAccess(15); err != nil {
		t.Fatalf("EnableFullAccess: %v", err)
	}

	setupEvents := []struct {
		method string
		params any
	}{
		{"Page.frameNavigated", map[string]any{
			"frame": map[string]any{"id": "t-parent", "url": "https://example.com/", "securityOrigin": "https://example.com"},
		}},
		{"Page.frameAttached", map[string]any{
			"frameId": "sub-spa", "parentFrameId": "t-parent",
		}},
		{"Page.frameNavigated", map[string]any{
			"frame": map[string]any{"id": "sub-spa", "parentId": "t-parent", "url": "https://example.com/public", "securityOrigin": "https://example.com"},
		}},
		{"Runtime.executionContextCreated", map[string]any{
			"context": map[string]any{"id": 10, "origin": "https://example.com", "auxData": map[string]any{"frameId": "t-parent", "isDefault": true}},
		}},
		{"Runtime.executionContextCreated", map[string]any{
			"context": map[string]any{"id": 77, "origin": "https://example.com", "auxData": map[string]any{"frameId": "sub-spa", "isDefault": true}},
		}},
		{"Network.requestWillBeSent", map[string]any{
			"requestId": "req-parent-1", "frameId": "t-parent", "documentURL": "https://example.com/",
			"request": map[string]any{"url": "https://example.com/app.js"},
		}},
		{"Network.requestWillBeSent", map[string]any{
			"requestId": "req-spa-1", "frameId": "sub-spa", "documentURL": "https://example.com/public",
			"request": map[string]any{"url": "https://example.com/static/spa.js"},
		}},
		// SPA pushState into protected path while Full Access is active!
		{"Page.navigatedWithinDocument", map[string]any{
			"frameId": "sub-spa", "url": "https://example.com/admin/billing",
		}},
	}
	for _, ev := range setupEvents {
		if err := up.sendSessionEvent(sid, ev.method, ev.params); err != nil {
			t.Fatalf("send setup %s: %v", ev.method, err)
		}
	}

	var sawSPANav bool
	for !sawSPANav {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read setup events: %v", err)
		}
		if strings.Contains(string(data), "https://example.com/admin/billing") {
			sawSPANav = true
		}
	}

	if !prx.DisableFullAccess("manual_end") {
		t.Fatal("expected DisableFullAccess to end active full access")
	}

	followUpEvents := []struct {
		method string
		params any
	}{
		{"Runtime.consoleAPICalled", map[string]any{
			"executionContextId": 77, "type": "log",
			"args": []any{map[string]any{"type": "string", "value": "LEAKED_SPA_CONSOLE"}},
		}},
		{"Network.loadingFailed", map[string]any{
			"requestId": "req-spa-1", "errorText": "net::ERR_ABORTED",
		}},
		{"Network.responseReceived", map[string]any{
			"requestId": "req-spa-late", "frameId": "sub-spa", "type": "XHR",
			"response": map[string]any{"url": "https://cdn.example.com/spa-late.json", "headers": map[string]any{}},
		}},
		{"Runtime.consoleAPICalled", map[string]any{
			"executionContextId": 10, "type": "log",
			"args": []any{map[string]any{"type": "string", "value": "PARENT_SPA_SENTINEL"}},
		}},
		{"Network.loadingFinished", map[string]any{
			"requestId": "req-parent-1", "encodedDataLength": 64,
		}},
	}
	for _, ev := range followUpEvents {
		if err := up.sendSessionEvent(sid, ev.method, ev.params); err != nil {
			t.Fatalf("send follow-up %s: %v", ev.method, err)
		}
	}

	var sawParentConsole, sawParentNet bool
	for !(sawParentConsole && sawParentNet) {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read post-end events: %v", err)
		}
		rawStr := string(data)
		for _, forbidden := range []string{
			"LEAKED_SPA_CONSOLE",
			"req-spa-1",
			"req-spa-late",
			"spa-late.json",
		} {
			if strings.Contains(rawStr, forbidden) {
				t.Fatalf("SECURITY BUG: SPA same-document protected subframe event leaked after Full Access ended: %s", rawStr)
			}
		}
		if strings.Contains(rawStr, "PARENT_SPA_SENTINEL") {
			sawParentConsole = true
		}
		if strings.Contains(rawStr, "req-parent-1") {
			sawParentNet = true
		}
	}
}

// TestPR27_R4_2_DeepNestedSubframeBeyond64LevelsDeniedOnReconcile reproduces Codex R4 #2:
// a 70-level deeply nested ordinary iframe chain rooted under a protected iframe
// (https://mail.google.com/mail) MUST be 100% included in the denied subtree on
// ReconcilePolicy (no 64-level cap), revoking its execution context & network requests
// and blocking follow-up consoleAPICalled, loadingFailed, and responseReceived.
func TestPR27_R4_2_DeepNestedSubframeBeyond64LevelsDeniedOnReconcile(t *testing.T) {
	up := newPR27RaceUpstream(t, []TargetInfo{
		{TargetID: "t-parent", Type: "page", Title: "Parent", URL: "https://example.com/"},
	})
	prx, dsWS := newPR27RaceProxy(t, up, policy.ModeAskRisky)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, dsWS, nil)
	if err != nil {
		t.Fatalf("dial downstream: %v", err)
	}
	defer conn.CloseNow()

	attReq, _ := json.Marshal(map[string]any{
		"id":     1,
		"method": "Target.attachToTarget",
		"params": map[string]any{"targetId": "t-parent", "flatten": true},
	})
	if err := conn.Write(ctx, websocket.MessageText, attReq); err != nil {
		t.Fatalf("write attach: %v", err)
	}
	_, rawAtt, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read attach: %v", err)
	}
	var attResp Message
	if err := json.Unmarshal(rawAtt, &attResp); err != nil || attResp.Error != nil {
		t.Fatalf("attach failed: err=%v resp=%+v", err, attResp)
	}
	sid := extractStringField(attResp.Result, "sessionId")

	if _, err := prx.EnableFullAccess(15); err != nil {
		t.Fatalf("EnableFullAccess: %v", err)
	}

	if err := up.sendSessionEvent(sid, "Page.frameNavigated", map[string]any{
		"frame": map[string]any{"id": "t-parent", "url": "https://example.com/", "securityOrigin": "https://example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := up.sendSessionEvent(sid, "Page.frameAttached", map[string]any{
		"frameId": "sub-root-gmail", "parentFrameId": "t-parent",
	}); err != nil {
		t.Fatal(err)
	}
	if err := up.sendSessionEvent(sid, "Page.frameNavigated", map[string]any{
		"frame": map[string]any{"id": "sub-root-gmail", "parentId": "t-parent", "url": "https://mail.google.com/mail/u/0/", "securityOrigin": "https://mail.google.com"},
	}); err != nil {
		t.Fatal(err)
	}

	// Build a 70-level chain (> 64!) of ordinary iframes nested under sub-root-gmail.
	const depth = 70
	parentID := "sub-root-gmail"
	var leafID string
	for i := 1; i <= depth; i++ {
		fid := fmt.Sprintf("sub-depth-%d", i)
		if err := up.sendSessionEvent(sid, "Page.frameAttached", map[string]any{
			"frameId": fid, "parentFrameId": parentID,
		}); err != nil {
			t.Fatal(err)
		}
		if err := up.sendSessionEvent(sid, "Page.frameNavigated", map[string]any{
			"frame": map[string]any{"id": fid, "parentId": parentID, "url": fmt.Sprintf("https://widget.example.com/level/%d", i), "securityOrigin": "https://widget.example.com"},
		}); err != nil {
			t.Fatal(err)
		}
		parentID = fid
		leafID = fid
	}

	for _, ev := range []struct {
		method string
		params any
	}{
		{"Runtime.executionContextCreated", map[string]any{
			"context": map[string]any{"id": 10, "origin": "https://example.com", "auxData": map[string]any{"frameId": "t-parent", "isDefault": true}},
		}},
		{"Runtime.executionContextCreated", map[string]any{
			"context": map[string]any{"id": 700, "origin": "https://widget.example.com", "auxData": map[string]any{"frameId": leafID, "isDefault": true}},
		}},
		{"Network.requestWillBeSent", map[string]any{
			"requestId": "req-parent-1", "frameId": "t-parent", "documentURL": "https://example.com/",
			"request": map[string]any{"url": "https://example.com/app.js"},
		}},
		{"Network.requestWillBeSent", map[string]any{
			"requestId": "req-deep-leaf", "frameId": leafID, "documentURL": "https://widget.example.com/level/70",
			"request": map[string]any{"url": "https://widget.example.com/leaf.json"},
		}},
	} {
		if err := up.sendSessionEvent(sid, ev.method, ev.params); err != nil {
			t.Fatalf("send %s: %v", ev.method, err)
		}
	}

	var sawLeafCtx, sawLeafReq bool
	for !(sawLeafCtx && sawLeafReq) {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read setup events: %v", err)
		}
		rawStr := string(data)
		if strings.Contains(rawStr, `"id":700`) {
			sawLeafCtx = true
		}
		if strings.Contains(rawStr, `"req-deep-leaf"`) {
			sawLeafReq = true
		}
	}

	if !prx.DisableFullAccess("manual_end") {
		t.Fatal("expected DisableFullAccess to end active full access")
	}

	for _, ev := range []struct {
		method string
		params any
	}{
		{"Runtime.consoleAPICalled", map[string]any{
			"executionContextId": 700, "type": "log",
			"args": []any{map[string]any{"type": "string", "value": "LEAKED_DEPTH70_CONSOLE"}},
		}},
		{"Network.loadingFailed", map[string]any{
			"requestId": "req-deep-leaf", "errorText": "net::ERR_ABORTED",
		}},
		{"Network.responseReceived", map[string]any{
			"requestId": "req-deep-late", "frameId": leafID, "type": "XHR",
			"response": map[string]any{"url": "https://widget.example.com/late70.json", "headers": map[string]any{}},
		}},
		{"Runtime.consoleAPICalled", map[string]any{
			"executionContextId": 10, "type": "log",
			"args": []any{map[string]any{"type": "string", "value": "PARENT_DEPTH70_SENTINEL"}},
		}},
		{"Network.loadingFinished", map[string]any{
			"requestId": "req-parent-1", "encodedDataLength": 64,
		}},
	} {
		if err := up.sendSessionEvent(sid, ev.method, ev.params); err != nil {
			t.Fatalf("send follow-up %s: %v", ev.method, err)
		}
	}

	var sawParentConsole, sawParentNet bool
	for !(sawParentConsole && sawParentNet) {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read post-end events: %v", err)
		}
		rawStr := string(data)
		for _, forbidden := range []string{
			"LEAKED_DEPTH70_CONSOLE",
			"req-deep-leaf",
			"req-deep-late",
			"late70.json",
		} {
			if strings.Contains(rawStr, forbidden) {
				t.Fatalf("SECURITY BUG: depth-70 descendant event leaked after Full Access ended: %s", rawStr)
			}
		}
		if strings.Contains(rawStr, "PARENT_DEPTH70_SENTINEL") {
			sawParentConsole = true
		}
		if strings.Contains(rawStr, "req-parent-1") {
			sawParentNet = true
		}
	}
}
