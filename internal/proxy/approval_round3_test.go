package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
)

func TestP0ExtractExplicitPolicyURLsAndScopeForSetPermission(t *testing.T) {
	t.Run("extracts both origin and embeddedOrigin and disables single-site grant", func(t *testing.T) {
		params := json.RawMessage(`{
			"permission": {"name": "geolocation"},
			"setting": "granted",
			"origin": "https://parent.test",
			"embeddedOrigin": "https://child.test"
		}`)
		urls, errReason := extractExplicitPolicyURLs("Browser.setPermission", params)
		if errReason != "" {
			t.Fatalf("unexpected error reason: %q", errReason)
		}
		if len(urls) != 2 || urls[0] != "https://parent.test" || urls[1] != "https://child.test" {
			t.Fatalf("expected both origins extracted, got %v", urls)
		}

		scope := resolveApprovalScope("Browser.setPermission", "https://parent.test/page", "", urls)
		if scope.canGrantSite || scope.originKey != "" {
			t.Fatalf("multi-origin setPermission MUST disallow single-site 15m grant, got %+v", scope)
		}
	})

	t.Run("extracts both origin and embeddingOrigin and disables single-site grant", func(t *testing.T) {
		params := json.RawMessage(`{
			"permission": {"name": "notifications"},
			"setting": "granted",
			"origin": "https://embedded.test",
			"embeddingOrigin": "https://embedding.test"
		}`)
		urls, errReason := extractExplicitPolicyURLs("Browser.setPermission", params)
		if errReason != "" {
			t.Fatalf("unexpected error reason: %q", errReason)
		}
		if len(urls) != 2 || urls[0] != "https://embedded.test" || urls[1] != "https://embedding.test" {
			t.Fatalf("expected both origins extracted, got %v", urls)
		}

		scope := resolveApprovalScope("Browser.setPermission", "https://embedded.test/app", "", urls)
		if scope.canGrantSite || scope.originKey != "" {
			t.Fatalf("multi-origin setPermission MUST disallow single-site 15m grant, got %+v", scope)
		}
	})

	t.Run("only exact CDP origin field satisfies required-origin check", func(t *testing.T) {
		cases := []struct {
			name   string
			method string
			params string
		}{
			{"grantPermissions url alias", "Browser.grantPermissions", `{"permissions":["notifications"],"url":"https://example.test"}`},
			{"grantPermissions domain alias", "Browser.grantPermissions", `{"permissions":["notifications"],"domain":"example.test"}`},
			{"grantPermissions capitalized Origin", "Browser.grantPermissions", `{"permissions":["notifications"],"Origin":"https://example.test"}`},
			{"setPermission embeddedOrigin without origin", "Browser.setPermission", `{"permission":{"name":"geolocation"},"setting":"granted","embeddedOrigin":"https://example.test"}`},
			{"setPermission embeddingOrigin without origin", "Browser.setPermission", `{"permission":{"name":"geolocation"},"setting":"granted","embeddingOrigin":"https://example.test"}`},
			{"setPermission url alias", "Browser.setPermission", `{"permission":{"name":"geolocation"},"setting":"granted","url":"https://example.test"}`},
			{"setPermission non-canonical EmbeddedOrigin", "Browser.setPermission", `{"permission":{"name":"geolocation"},"setting":"granted","origin":"https://a.test","EmbeddedOrigin":"https://b.test"}`},
			{"setPermission empty embeddedOrigin", "Browser.setPermission", `{"permission":{"name":"geolocation"},"setting":"granted","origin":"https://a.test","embeddedOrigin":""}`},
			{"setPermission wildcard embeddedOrigin", "Browser.setPermission", `{"permission":{"name":"geolocation"},"setting":"granted","origin":"https://a.test","embeddedOrigin":"https://*.test"}`},
			{"setPermission null embeddedOrigin", "Browser.setPermission", `{"permission":{"name":"geolocation"},"setting":"granted","origin":"https://a.test","embeddedOrigin":null}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if urls, reason := extractExplicitPolicyURLs(tc.method, json.RawMessage(tc.params)); reason == "" {
					t.Fatalf("expected %s %s to be rejected, got urls=%v", tc.method, tc.params, urls)
				}
			})
		}
	})
}

func TestP1ExpiredDecisionUnderMutexContentionNeverCreatesLiveGrant(t *testing.T) {
	askMode := policy.ModeAskRisky
	pol, err := policy.NewEngineWithMode(policy.Config{}, &askMode, false, policy.ModeAskRisky, "")
	if err != nil {
		t.Fatalf("NewEngineWithMode: %v", err)
	}

	t.Run("decision waiting on manager mutex crossing expiry returns ErrApprovalExpired and leaves zero grants", func(t *testing.T) {
		var clockMu sync.Mutex
		now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}

		mgr := newApprovalManager(60*time.Second, 15*time.Minute, 32, clock, nil)
		entry := &pendingApprovalEntry{
			info: PendingApproval{
				Origin:        "https://example.test:443",
				Domain:        "example.test",
				ActionSummary: "Run JavaScript on page",
				Method:        "Runtime.evaluate",
				Category:      "script",
				CanGrantSite:  true,
			},
			originKey:         "https://example.test:443",
			boundTargetOrigin: "https://example.test:443",
			host:              "example.test",
			currentURL:        "https://example.test/app",
		}
		info, ok := mgr.Enqueue(entry)
		if !ok {
			t.Fatal("Enqueue failed")
		}

		// Hold mgr.mu while clock is still BEFORE expiry (+30s < 60s).
		clockMu.Lock()
		now = now.Add(30 * time.Second)
		clockMu.Unlock()

		mgr.mu.Lock()
		errCh := make(chan error, 1)
		started := make(chan struct{})
		go func() {
			close(started)
			errCh <- mgr.Decide(info.ID, ApprovalAllowSite15m, pol)
		}()
		<-started
		// Give the goroutine a brief moment to enter Decide() and block on mgr.mu.Lock()
		// while the clock is still before expiry, then cross the deadline under contention.
		time.Sleep(15 * time.Millisecond)
		clockMu.Lock()
		now = now.Add(31 * time.Second) // +61s total (> 60s expiry)
		clockMu.Unlock()
		mgr.mu.Unlock()

		if err := <-errCh; !errors.Is(err, ErrApprovalExpired) {
			t.Fatalf("expected ErrApprovalExpired when decision crossed expiry waiting on mutex, got %v", err)
		}
		if mgr.HasActiveGrant("https://example.test:443") {
			t.Fatal("expired decision illegally created an active site grant!")
		}
		if _, grants := mgr.Snapshot(); len(grants) != 0 {
			t.Fatalf("expected 0 active grants after expired decision, got %+v", grants)
		}
		select {
		case out := <-entry.resultCh:
			if out.allowed || out.event != "timed_out" {
				t.Fatalf("expected timed_out denial outcome, got %+v", out)
			}
		default:
			t.Fatal("expected outcome delivered on entry.resultCh")
		}
	})

	t.Run("deterministic clock advancement between lock entry and decision commit creates zero grants", func(t *testing.T) {
		base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		var reads atomic.Int32
		clock := func() time.Time {
			switch reads.Add(1) {
			case 1:
				return base // Enqueue at T0 (ExpiresAt = T0 + 60s)
			case 2:
				return base.Add(59 * time.Second) // First check inside Decide under lock
			default:
				return base.Add(61 * time.Second) // Commit check inside Decide under lock -> expired!
			}
		}

		mgr := newApprovalManager(60*time.Second, 15*time.Minute, 32, clock, nil)
		entry := &pendingApprovalEntry{
			info: PendingApproval{
				Origin:        "https://example.test:443",
				Domain:        "example.test",
				ActionSummary: "Run JavaScript on page",
				Method:        "Runtime.evaluate",
				Category:      "script",
				CanGrantSite:  true,
			},
			originKey:         "https://example.test:443",
			boundTargetOrigin: "https://example.test:443",
			host:              "example.test",
			currentURL:        "https://example.test/app",
		}
		info, ok := mgr.Enqueue(entry)
		if !ok {
			t.Fatal("Enqueue failed")
		}

		err := mgr.Decide(info.ID, ApprovalAllowSite15m, pol)
		if !errors.Is(err, ErrApprovalExpired) {
			t.Fatalf("expected ErrApprovalExpired at commit point, got %v", err)
		}
		if mgr.HasActiveGrant("https://example.test:443") {
			t.Fatal("expired commit illegally created an active site grant!")
		}
		if _, grants := mgr.Snapshot(); len(grants) != 0 {
			t.Fatalf("expected 0 active grants, got %+v", grants)
		}
	})
}

type writerContentionUpstream struct {
	srv         *httptest.Server
	wsURL       string
	mu          sync.Mutex
	conn        *websocket.Conn
	targets     map[string]TargetInfo
	recorded    []string
	nextSession int
}

func newWriterContentionUpstream(t *testing.T, initial []TargetInfo) *writerContentionUpstream {
	t.Helper()
	u := &writerContentionUpstream{
		targets: make(map[string]TargetInfo, len(initial)),
	}
	for _, ti := range initial {
		u.targets[ti.TargetID] = ti
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/devtools/browser/up", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		u.mu.Lock()
		u.conn = conn
		u.mu.Unlock()
		defer conn.CloseNow()

		ctx := r.Context()
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var msg Message
			if err := json.Unmarshal(data, &msg); err != nil {
				continue
			}
			u.mu.Lock()
			u.recorded = append(u.recorded, msg.Method)
			u.mu.Unlock()

			var res any = map[string]any{}
			switch msg.Method {
			case "Target.getTargets":
				u.mu.Lock()
				list := make([]TargetInfo, 0, len(u.targets))
				for _, ti := range u.targets {
					list = append(list, ti)
				}
				u.mu.Unlock()
				res = map[string]any{"targetInfos": list}
			case "Target.attachToTarget":
				var p struct {
					TargetID string `json:"targetId"`
				}
				_ = json.Unmarshal(msg.Params, &p)
				u.mu.Lock()
				u.nextSession++
				sid := fmt.Sprintf("S-%d", u.nextSession)
				u.mu.Unlock()
				res = map[string]any{"sessionId": sid}
			case "Target.getTargetInfo":
				var p struct {
					TargetID string `json:"targetId"`
				}
				_ = json.Unmarshal(msg.Params, &p)
				u.mu.Lock()
				ti, ok := u.targets[p.TargetID]
				u.mu.Unlock()
				if !ok {
					ti = TargetInfo{TargetID: p.TargetID, Type: "page", URL: "about:blank"}
				}
				res = map[string]any{"targetInfo": ti}
			case "Runtime.evaluate":
				res = map[string]any{"result": map[string]any{"type": "number", "value": 42}}
			}
			rawRes, _ := json.Marshal(res)
			out, _ := json.Marshal(Message{ID: msg.ID, SessionID: msg.SessionID, Result: rawRes})
			_ = conn.Write(ctx, websocket.MessageText, out)
		}
	})
	u.srv = httptest.NewServer(mux)
	u.wsURL = "ws" + strings.TrimPrefix(u.srv.URL, "http") + "/devtools/browser/up"
	t.Cleanup(u.srv.Close)
	return u
}

func (u *writerContentionUpstream) sendTargetInfoChanged(t *testing.T, ti TargetInfo) {
	t.Helper()
	u.mu.Lock()
	u.targets[ti.TargetID] = ti
	conn := u.conn
	u.mu.Unlock()
	if conn == nil {
		t.Fatal("upstream not connected")
	}
	params, _ := json.Marshal(map[string]any{"targetInfo": ti})
	raw, _ := json.Marshal(Message{Method: "Target.targetInfoChanged", Params: params})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, raw); err != nil {
		t.Fatalf("sendTargetInfoChanged: %v", err)
	}
}

func (u *writerContentionUpstream) countMethod(method string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for _, m := range u.recorded {
		if m == method {
			n++
		}
	}
	return n
}

func TestP1GrantReuseFinalScopeCheckDuringWriterContention(t *testing.T) {
	runContentionCase := func(
		t *testing.T,
		name string,
		mutateDuringContention func(t *testing.T, prx *Proxy, up *writerContentionUpstream, advanceClock func(time.Duration)),
		wantReasonSubstr string,
	) {
		t.Run(name, func(t *testing.T) {
			up := newWriterContentionUpstream(t, []TargetInfo{
				{TargetID: "T1", Type: "page", Title: "Example", URL: "https://example.test/app"},
			})
			askMode := policy.ModeAskRisky
			pol, err := policy.NewEngineWithMode(policy.Config{}, &askMode, false, policy.ModeAskRisky, "")
			if err != nil {
				t.Fatalf("NewEngineWithMode: %v", err)
			}
			aud, err := audit.NewLogger("", 256)
			if err != nil {
				t.Fatalf("NewLogger: %v", err)
			}

			var clockMu sync.Mutex
			now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
			advanceClock := func(d time.Duration) {
				clockMu.Lock()
				now = now.Add(d)
				clockMu.Unlock()
			}

			prx, err := New(Options{
				UpstreamWSURL:       up.wsURL,
				BrowserName:         "chrome",
				NoFocus:             true,
				Policy:              pol,
				Audit:               aud,
				ApprovalTimeout:     5 * time.Second,
				SiteGrantTTL:        15 * time.Minute,
				MaxPendingApprovals: 32,
				Clock: func() time.Time {
					clockMu.Lock()
					defer clockMu.Unlock()
					return now
				},
			})
			if err != nil {
				t.Fatalf("proxy.New: %v", err)
			}
			if err := prx.Connect(context.Background()); err != nil {
				t.Fatalf("prx.Connect: %v", err)
			}
			t.Cleanup(func() { _ = prx.Close() })

			// Serve proxy WebSocket directly over httptest.Server.
			dsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wsConn, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				prx.HandleBrowserWS(r.Context(), wsConn)
			}))
			t.Cleanup(dsSrv.Close)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(dsSrv.URL, "http"), nil)
			if err != nil {
				t.Fatalf("dial downstream: %v", err)
			}
			t.Cleanup(func() { _ = conn.CloseNow() })

			send := func(id int, method, sid string, params any) {
				rawParams, _ := json.Marshal(params)
				b, _ := json.Marshal(Message{ID: json.RawMessage(fmt.Sprintf("%d", id)), Method: method, SessionID: sid, Params: rawParams})
				if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
					t.Fatalf("send %s: %v", method, err)
				}
			}
			readResp := func() Message {
				for {
					_, data, err := conn.Read(ctx)
					if err != nil {
						t.Fatalf("readResp: %v", err)
					}
					var m Message
					if err := json.Unmarshal(data, &m); err != nil {
						t.Fatalf("unmarshal: %v", err)
					}
					if len(m.ID) > 0 && string(m.ID) != "null" {
						return m
					}
				}
			}

			// 1. Attach to T1 and issue a 15m site grant on https://example.test:443.
			send(1, "Target.attachToTarget", "", map[string]any{"targetId": "T1", "flatten": true})
			var attachRes struct {
				SessionID string `json:"sessionId"`
			}
			_ = json.Unmarshal(readResp().Result, &attachRes)
			sid := attachRes.SessionID

			send(2, "Runtime.evaluate", sid, map[string]any{"expression": "1"})
			deadline := time.Now().Add(2 * time.Second)
			var pending []PendingApproval
			for time.Now().Before(deadline) {
				pending, _ = prx.Approvals()
				if len(pending) == 1 {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if len(pending) != 1 {
				t.Fatalf("expected 1 pending approval, got %d", len(pending))
			}
			if err := prx.DecideApproval(pending[0].ID, ApprovalAllowSite15m); err != nil {
				t.Fatalf("DecideApproval(allow_site_15m): %v", err)
			}
			if r := readResp(); r.Error != nil {
				t.Fatalf("initial Runtime.evaluate failed: %+v", r.Error)
			}
			evalCountBefore := up.countMethod("Runtime.evaluate")

			// 2. Simulate writer contention: hold upstreamWriteMu before sending a grant-reusing command.
			reachedWriter := make(chan struct{})
			var reachedOnce sync.Once
			hook := func() {
				reachedOnce.Do(func() {
					close(reachedWriter)
				})
			}
			prx.testBeforeWriterLock.Store(&hook)
			prx.upstreamWriteMu.Lock()

			// Send a second Runtime.evaluate that takes the active-grant reuse path and blocks on upstreamWriteMu.
			send(3, "Runtime.evaluate", sid, map[string]any{"expression": "2"})

			select {
			case <-reachedWriter:
			case <-time.After(2 * time.Second):
				prx.upstreamWriteMu.Unlock()
				t.Fatal("timed out waiting for grant-reusing command to reach writer lock")
			}
			// Clear hook and allow the goroutine to settle on upstreamWriteMu.Lock().
			prx.testBeforeWriterLock.Store(nil)
			time.Sleep(15 * time.Millisecond)

			// 3. Mutate state while writer is contended, then release writer lock.
			mutateDuringContention(t, prx, up, advanceClock)
			prx.upstreamWriteMu.Unlock()

			// 4. Verify the contended grant-reusing command was rejected fail-closed and NEVER forwarded upstream!
			resp := readResp()
			if resp.Error == nil || resp.Error.Code != ErrCodePolicyBlocked {
				t.Fatalf("expected -32003 rejection after %s during writer contention, got %+v", name, resp)
			}
			if wantReasonSubstr != "" && !strings.Contains(strings.ToLower(resp.Error.Message), strings.ToLower(wantReasonSubstr)) {
				t.Fatalf("expected error message containing %q, got %q", wantReasonSubstr, resp.Error.Message)
			}
			if got := up.countMethod("Runtime.evaluate"); got != evalCountBefore {
				t.Fatalf("contended Runtime.evaluate leaked upstream after %s (before=%d, after=%d)", name, evalCountBefore, got)
			}
		})
	}

	runContentionCase(t, "navigation to different origin", func(t *testing.T, prx *Proxy, up *writerContentionUpstream, _ func(time.Duration)) {
		up.sendTargetInfoChanged(t, TargetInfo{TargetID: "T1", Type: "page", Title: "Other", URL: "https://other.test/page"})
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			prx.mu.RLock()
			cur := prx.targets["T1"].URL
			prx.mu.RUnlock()
			if cur == "https://other.test/page" {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("timed out waiting for target navigation to be observed")
	}, "origin changed")

	runContentionCase(t, "grant revocation", func(t *testing.T, prx *Proxy, _ *writerContentionUpstream, _ func(time.Duration)) {
		if cleared := prx.ClearSiteGrants("https://example.test:443"); cleared != 1 {
			t.Fatalf("expected 1 cleared grant, got %d", cleared)
		}
	}, "site grant")

	runContentionCase(t, "grant expiry", func(t *testing.T, _ *Proxy, _ *writerContentionUpstream, advanceClock func(time.Duration)) {
		advanceClock(15*time.Minute + 1*time.Second)
	}, "site grant")

	runContentionCase(t, "policy switch to look_only", func(t *testing.T, prx *Proxy, _ *writerContentionUpstream, _ func(time.Duration)) {
		if _, err := prx.opts.Policy.SetMode(policy.ModeLookOnly); err != nil {
			t.Fatalf("SetMode(look_only): %v", err)
		}
	}, "denied by active policy")
}

func TestP2CrossTabGetTargetInfoPreservesSessionAndDestinationPolicy(t *testing.T) {
	up := newWriterContentionUpstream(t, []TargetInfo{
		{TargetID: "T-A", Type: "page", Title: "Tab A", URL: "about:blank"},
		{TargetID: "T-B", Type: "page", Title: "Tab B", URL: "about:blank"},
		{TargetID: "T-DENIED", Type: "page", Title: "Gmail", URL: "https://mail.google.com/"},
	})
	askMode := policy.ModeAskRisky
	pol, err := policy.NewEngineWithMode(policy.Config{}, &askMode, false, policy.ModeAskRisky, "")
	if err != nil {
		t.Fatalf("NewEngineWithMode: %v", err)
	}
	aud, err := audit.NewLogger("", 256)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	prx, err := New(Options{
		UpstreamWSURL:       up.wsURL,
		BrowserName:         "chrome",
		NoFocus:             true,
		Policy:              pol,
		Audit:               aud,
		ApprovalTimeout:     5 * time.Second,
		SiteGrantTTL:        15 * time.Minute,
		MaxPendingApprovals: 32,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := prx.Connect(context.Background()); err != nil {
		t.Fatalf("prx.Connect: %v", err)
	}
	t.Cleanup(func() { _ = prx.Close() })

	dsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wsConn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		prx.HandleBrowserWS(r.Context(), wsConn)
	}))
	t.Cleanup(dsSrv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(dsSrv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial downstream: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })

	send := func(id int, method, sid string, params any) {
		rawParams, _ := json.Marshal(params)
		b, _ := json.Marshal(Message{ID: json.RawMessage(fmt.Sprintf("%d", id)), Method: method, SessionID: sid, Params: rawParams})
		if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
			t.Fatalf("send %s: %v", method, err)
		}
	}
	readResp := func() Message {
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				t.Fatalf("readResp: %v", err)
			}
			var m Message
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if len(m.ID) > 0 && string(m.ID) != "null" {
				return m
			}
		}
	}

	// Attach flattened session S-A to allowed tab A.
	send(1, "Target.attachToTarget", "", map[string]any{"targetId": "T-A", "flatten": true})
	var attachRes struct {
		SessionID string `json:"sessionId"`
	}
	if r := readResp(); r.Error != nil {
		t.Fatalf("attach T-A failed: %+v", r.Error)
	} else {
		_ = json.Unmarshal(r.Result, &attachRes)
	}
	sidA := attachRes.SessionID

	// 1. Target.getTargetInfo for A over session A succeeds.
	send(2, "Target.getTargetInfo", sidA, map[string]any{"targetId": "T-A"})
	if r := readResp(); r.Error != nil {
		t.Fatalf("Target.getTargetInfo(T-A) over S-A failed: %+v", r.Error)
	}

	// 2. Target.getTargetInfo for allowed tab B over session A MUST succeed (not report session revoked!).
	send(3, "Target.getTargetInfo", sidA, map[string]any{"targetId": "T-B"})
	respB := readResp()
	if respB.Error != nil {
		t.Fatalf("Target.getTargetInfo(T-B) over S-A unexpectedly failed: %+v", respB.Error)
	}
	var infoB struct {
		TargetInfo TargetInfo `json:"targetInfo"`
	}
	if err := json.Unmarshal(respB.Result, &infoB); err != nil || infoB.TargetInfo.TargetID != "T-B" {
		t.Fatalf("expected T-B targetInfo, got err=%v info=%+v", err, infoB)
	}

	// 3. Target.getTargetInfo for denied destination target over session A MUST stay blocked (-32003).
	send(4, "Target.getTargetInfo", sidA, map[string]any{"targetId": "T-DENIED"})
	if r := readResp(); r.Error == nil || r.Error.Code != ErrCodePolicyBlocked {
		t.Fatalf("expected denied Target.getTargetInfo(T-DENIED) to return -32003, got %+v", r)
	}

	// 4. Destination target navigating to denied domain during writer contention MUST block fail-closed.
	reachedWriter := make(chan struct{})
	var reachedOnce sync.Once
	hook := func() {
		reachedOnce.Do(func() {
			close(reachedWriter)
		})
	}
	prx.testBeforeWriterLock.Store(&hook)
	prx.upstreamWriteMu.Lock()
	send(5, "Target.getTargetInfo", sidA, map[string]any{"targetId": "T-B"})
	select {
	case <-reachedWriter:
	case <-time.After(2 * time.Second):
		prx.upstreamWriteMu.Unlock()
		t.Fatal("timed out waiting for Target.getTargetInfo(T-B) to reach writer lock")
	}
	prx.testBeforeWriterLock.Store(nil)
	time.Sleep(15 * time.Millisecond)

	// Navigate T-B to a denied domain while waiting on writer.
	up.sendTargetInfoChanged(t, TargetInfo{TargetID: "T-B", Type: "page", Title: "Gmail", URL: "https://mail.google.com/"})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		prx.mu.RLock()
		cur := prx.targets["T-B"].URL
		prx.mu.RUnlock()
		if cur == "https://mail.google.com/" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	prx.upstreamWriteMu.Unlock()
	if r := readResp(); r.Error == nil || r.Error.Code != ErrCodePolicyBlocked {
		t.Fatalf("expected Target.getTargetInfo(T-B) blocked after T-B navigated to denied domain, got %+v", r)
	}

	// Restore T-B to allowed about:blank, then genuinely revoke S-A by navigating T-A to a denied domain.
	up.sendTargetInfoChanged(t, TargetInfo{TargetID: "T-B", Type: "page", Title: "Tab B", URL: "about:blank"})
	up.sendTargetInfoChanged(t, TargetInfo{TargetID: "T-A", Type: "page", Title: "Gmail", URL: "https://mail.google.com/"})
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		prx.mu.RLock()
		_, stillOwned := prx.sessionOwners[sidA]
		bURL := prx.targets["T-B"].URL
		prx.mu.RUnlock()
		if !stillOwned && bURL == "about:blank" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 5. Truly revoked session S-A MUST still be rejected when querying allowed tab B.
	send(6, "Target.getTargetInfo", sidA, map[string]any{"targetId": "T-B"})
	if r := readResp(); r.Error == nil || r.Error.Code != ErrCodePolicyBlocked {
		t.Fatalf("expected revoked session S-A querying T-B to fail with -32003, got %+v", r)
	}
}

func TestP1UnicodeAndExpandedIPv6OriginGrantClearRoundTrip(t *testing.T) {
	askMode := policy.ModeAskRisky
	pol, err := policy.NewEngineWithMode(policy.Config{}, &askMode, false, policy.ModeAskRisky, "")
	if err != nil {
		t.Fatalf("NewEngineWithMode: %v", err)
	}

	cases := []struct {
		name           string
		url8443        string
		url443         string
		wantOrigin8443 string
		wantOrigin443  string
		mismatchedKey  string
	}{
		{
			name:           "unicode_idn",
			url8443:        "https://bücher.test:8443/checkout",
			url443:         "https://bücher.test/home",
			wantOrigin8443: "https://bücher.test:8443",
			wantOrigin443:  "https://bücher.test:443",
			mismatchedKey:  "https://xn--bcher-kva.test:8443",
		},
		{
			name:           "expanded_ipv6",
			url8443:        "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:8443/admin",
			url443:         "https://[2001:0db8:0000:0000:0000:0000:0000:0001]/index",
			wantOrigin8443: "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:8443",
			wantOrigin443:  "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:443",
			mismatchedKey:  "https://[2001:db8::1]:8443",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
			mgr := newApprovalManager(60*time.Second, 15*time.Minute, 32, func() time.Time { return now }, nil)

			for _, rawURL := range []string{tc.url8443, tc.url443} {
				scope := resolveApprovalScope("Runtime.evaluate", rawURL, "", nil)
				if !scope.canGrantSite || scope.originKey == "" {
					t.Fatalf("resolveApprovalScope(%q) failed: %+v", rawURL, scope)
				}
				entry := &pendingApprovalEntry{
					info: PendingApproval{
						Origin:        scope.originKey,
						Domain:        scope.displayLabel,
						ActionSummary: "Run JavaScript on page",
						Method:        "Runtime.evaluate",
						Category:      "script",
						CanGrantSite:  true,
					},
					originKey:         scope.originKey,
					boundTargetOrigin: scope.originKey,
					host:              scope.host,
					currentURL:        rawURL,
				}
				info, ok := mgr.Enqueue(entry)
				if !ok {
					t.Fatalf("Enqueue(%q) failed", rawURL)
				}
				if err := mgr.Decide(info.ID, ApprovalAllowSite15m, pol); err != nil {
					t.Fatalf("Decide(%q): %v", rawURL, err)
				}
			}

			_, grants := mgr.Snapshot()
			if len(grants) != 2 {
				t.Fatalf("expected 2 active grants, got %+v", grants)
			}

			// Rewritten Punycode/compressed key must NOT clear the stored grant (cleared=0).
			if cleared := mgr.ClearGrants(tc.mismatchedKey); cleared != 0 {
				t.Fatalf("expected mismatched key %q to clear 0 grants, got %d", tc.mismatchedKey, cleared)
			}

			// Exact stored backend origin clears :8443 (cleared=1) and leaves :443 intact.
			if cleared := mgr.ClearGrants(tc.wantOrigin8443); cleared != 1 {
				t.Fatalf("expected exact origin %q to clear 1 grant, got %d", tc.wantOrigin8443, cleared)
			}
			_, rem := mgr.Snapshot()
			if len(rem) != 1 || rem[0].Origin != tc.wantOrigin443 {
				t.Fatalf("expected only %q remaining after revoking :8443, got %+v", tc.wantOrigin443, rem)
			}

			// Exact stored :443 origin clears remaining grant (cleared=1, 0 remaining).
			if cleared := mgr.ClearGrants(tc.wantOrigin443); cleared != 1 {
				t.Fatalf("expected exact origin %q to clear 1 grant, got %d", tc.wantOrigin443, cleared)
			}
			if _, rem := mgr.Snapshot(); len(rem) != 0 {
				t.Fatalf("expected 0 remaining grants, got %+v", rem)
			}
		})
	}
}
