package proxy_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
)

// TestExtensionIsolatedContextDoesNotRevokeOrdinaryPage verifies that browser extension
// content scripts injected into an ordinary allowed webpage (or an allowed subframe)
// are suppressed without revoking the page session or breaking concurrent chrome-devtools-mcp
// initialization (Performance.enable / Log.enable / Audits.enable / Runtime.enable).
func TestExtensionIsolatedContextDoesNotRevokeOrdinaryPage(t *testing.T) {
	h := newTestHarness(t, policy.Config{
		Mode:        policy.ModeSafeAssist,
		DenyDomains: []string{"mail.google.com", "dashboard.stripe.com"},
	}, false, true, false, "")

	h.mock.mu.Lock()
	h.mock.frameTreeResult = map[string]any{
		"frameTree": map[string]any{
			"frame": map[string]any{
				"id":             "T-safe-1",
				"url":            "https://example.com/",
				"securityOrigin": "https://example.com",
			},
			"childFrames": []any{
				map[string]any{
					"frame": map[string]any{
						"id":             "F-allowed-sub",
						"parentId":       "T-safe-1",
						"url":            "https://docs.example.org/guide",
						"securityOrigin": "https://docs.example.org",
					},
				},
			},
		},
	}
	// Mirror Chrome 159: when Runtime.enable arrives, Chrome emits executionContextCreated
	// for the page default world AND every injected extension isolated content-script world
	// BEFORE replying to Runtime.enable.
	h.mock.beforeResponse = func(conn *websocket.Conn, req proxy.Message, _ map[string]any) {
		if req.Method != "Runtime.enable" || req.SessionID == "" {
			return
		}
		events := []map[string]any{
			{
				"context": map[string]any{
					"id":       1,
					"uniqueId": "uid-main-1",
					"origin":   "https://example.com",
					"name":     "main-default",
					"auxData":  map[string]any{"isDefault": true, "type": "default", "frameId": "T-safe-1"},
				},
			},
			{
				"context": map[string]any{
					"id":       2,
					"uniqueId": "uid-ext-chrome",
					"origin":   "chrome-extension://abcdefghijklmnop",
					"name":     "Test Extension Content Script",
					"auxData":  map[string]any{"isDefault": false, "type": "isolated", "frameId": "T-safe-1"},
				},
			},
			{
				"context": map[string]any{
					"id":       3,
					"uniqueId": "uid-ext-moz",
					"origin":   "moz-extension://12345678-1234-1234-1234-1234567890ab",
					"name":     "Firefox Content Script",
					"auxData":  map[string]any{"isDefault": false, "frameId": "T-safe-1"},
				},
			},
			{
				"context": map[string]any{
					"id":       4,
					"uniqueId": "uid-ext-safari",
					"origin":   "safari-web-extension://fedcba9876543210",
					"name":     "Safari Content Script",
					"auxData":  map[string]any{"type": "isolated", "frameId": "T-safe-1"},
				},
			},
			{
				"context": map[string]any{
					"id":       5,
					"uniqueId": "uid-sub-5",
					"origin":   "https://docs.example.org",
					"name":     "allowed-subframe-default",
					"auxData":  map[string]any{"isDefault": true, "type": "default", "frameId": "F-allowed-sub"},
				},
			},
			{
				"context": map[string]any{
					"id":       6,
					"uniqueId": "uid-ext-sub",
					"origin":   "chrome-extension://abcdefghijklmnop",
					"name":     "Extension In Allowed Subframe",
					"auxData":  map[string]any{"isDefault": false, "type": "isolated", "frameId": "F-allowed-sub"},
				},
			},
		}
		for _, ev := range events {
			pBytes, _ := json.Marshal(ev)
			msgBytes, _ := json.Marshal(proxy.Message{
				Method:    "Runtime.executionContextCreated",
				Params:    pBytes,
				SessionID: req.SessionID,
			})
			_ = conn.Write(context.Background(), websocket.MessageText, msgBytes)
		}
	}
	h.mock.mu.Unlock()

	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	defer c.Close(websocket.StatusNormalClosure, "")

	attResp := sendRPC(t, c, 1, "Target.attachToTarget", "", map[string]any{
		"targetId": "T-safe-1",
		"flatten":  true,
	})
	if attResp.Error != nil {
		t.Fatalf("Target.attachToTarget failed: %+v", attResp.Error)
	}
	var att struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(attResp.Result, &att); err != nil || att.SessionID == "" {
		t.Fatalf("unexpected attach result: %s", string(attResp.Result))
	}
	sid := att.SessionID

	// Send the exact concurrent 4-domain initialization burst performed by chrome-devtools-mcp.
	burst := []struct {
		id     int
		method string
	}{
		{10, "Performance.enable"},
		{11, "Log.enable"},
		{12, "Audits.enable"},
		{13, "Runtime.enable"},
	}
	for _, b := range burst {
		reqBytes, _ := json.Marshal(proxy.Message{
			ID:        json.RawMessage(fmt.Sprintf("%d", b.id)),
			Method:    b.method,
			SessionID: sid,
			Params:    json.RawMessage(`{}`),
		})
		if err := c.Write(context.Background(), websocket.MessageText, reqBytes); err != nil {
			t.Fatalf("write %s: %v", b.method, err)
		}
	}

	gotReplies := make(map[string]proxy.Message)
	var seenEvents []string
	deadline := time.Now().Add(5 * time.Second)
	for len(gotReplies) < len(burst) && time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, data, err := c.Read(ctx)
		cancel()
		if err != nil {
			t.Fatalf("read burst reply: %v", err)
		}
		var m proxy.Message
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatalf("unmarshal msg: %v", err)
		}
		if len(m.ID) > 0 && string(m.ID) != "null" {
			gotReplies[string(m.ID)] = m
		} else {
			seenEvents = append(seenEvents, string(data))
		}
	}
	for _, b := range burst {
		key := fmt.Sprintf("%d", b.id)
		resp, ok := gotReplies[key]
		if !ok {
			t.Fatalf("missing response for %s (id=%d)", b.method, b.id)
		}
		if resp.Error != nil {
			t.Fatalf("%s unexpectedly failed on ordinary page with extension content script: %+v", b.method, resp.Error)
		}
	}

	// Emit follow-up Runtime events for both the suppressed extension contexts and the allowed main context.
	h.mock.sendEvent(t, "Runtime.consoleAPICalled", sid, map[string]any{
		"type":               "log",
		"executionContextId": 2,
		"args":               []any{map[string]any{"type": "string", "value": "EXT_SECRET_CONSOLE_LEAK"}},
	})
	h.mock.sendEvent(t, "Runtime.exceptionThrown", sid, map[string]any{
		"exceptionDetails": map[string]any{
			"executionContextId": 6,
			"text":               "EXT_SUBFRAME_EXCEPTION_LEAK",
		},
	})
	for _, extCtx := range []int{2, 3, 4, 6} {
		h.mock.sendEvent(t, "Runtime.executionContextDestroyed", sid, map[string]any{
			"executionContextId": extCtx,
		})
	}
	h.mock.sendEvent(t, "Runtime.consoleAPICalled", sid, map[string]any{
		"type":               "log",
		"executionContextId": 1,
		"args":               []any{map[string]any{"type": "string", "value": "MAIN_PAGE_OK_LOG"}},
	})

	// Verify session remains alive for follow-up CDP calls (new_page / frame tree / evaluate).
	ftResp := sendRPC(t, c, 20, "Page.getFrameTree", sid, map[string]any{})
	if ftResp.Error != nil {
		t.Fatalf("Page.getFrameTree failed after extension isolated context: %+v", ftResp.Error)
	}
	evalResp := sendRPC(t, c, 21, "Runtime.evaluate", sid, map[string]any{
		"expression": "document.title",
		"contextId":  1,
	})
	if evalResp.Error != nil {
		t.Fatalf("Runtime.evaluate on allowed main context failed: %+v", evalResp.Error)
	}
	newPageResp := sendRPC(t, c, 22, "Target.createTarget", "", map[string]any{
		"url": "https://example.com/",
	})
	if newPageResp.Error != nil {
		t.Fatalf("Target.createTarget failed: %+v", newPageResp.Error)
	}

	// Drain any pending events briefly to ensure we capture all forwarded events.
	drainDeadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(drainDeadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		_, data, err := c.Read(ctx)
		cancel()
		if err != nil {
			break
		}
		seenEvents = append(seenEvents, string(data))
	}

	joined := strings.Join(seenEvents, "\n")
	for _, want := range []string{"main-default", "allowed-subframe-default"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected allowed context %q in forwarded events, got:\n%s", want, joined)
		}
	}
	for _, forbidden := range []string{
		"Target.detachedFromTarget",
		"Page.frameDetached",
		"chrome-extension://",
		"moz-extension://",
		"safari-web-extension://",
		"Test Extension Content Script",
		"Firefox Content Script",
		"Safari Content Script",
		"Extension In Allowed Subframe",
		"EXT_SECRET_CONSOLE_LEAK",
		"EXT_SUBFRAME_EXCEPTION_LEAK",
		`"executionContextId":2`,
		`"executionContextId":3`,
		`"executionContextId":4`,
		`"executionContextId":6`,
	} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("forbidden extension or detachment artifact %q leaked to client:\n%s", forbidden, joined)
		}
	}
}

// TestExtensionIsolatedContextExecutionStillDeniedOnOrdinaryPage verifies that even though
// an ordinary page stays alive when extensions inject isolated worlds, any client attempt
// to execute or inspect inside a suppressed extension context (or any unverified/guessed
// context) is strictly denied with -32003 — including during Temporary Full Access — while
// legitimate execution in the main world or an allowed Page.createIsolatedWorld succeeds.
func TestExtensionIsolatedContextExecutionStillDeniedOnOrdinaryPage(t *testing.T) {
	h := newTestHarness(t, policy.Config{
		Mode:        policy.ModeSafeAssist,
		DenyDomains: []string{"dashboard.stripe.com"},
	}, false, true, false, "")

	h.mock.mu.Lock()
	h.mock.frameTreeResult = map[string]any{
		"frameTree": map[string]any{
			"frame": map[string]any{
				"id":             "T-safe-1",
				"url":            "https://example.com/",
				"securityOrigin": "https://example.com",
			},
			"childFrames": []any{
				map[string]any{
					"frame": map[string]any{
						"id":             "F-denied-sub",
						"parentId":       "T-safe-1",
						"url":            "https://dashboard.stripe.com/payments",
						"securityOrigin": "https://dashboard.stripe.com",
					},
				},
			},
		},
	}
	h.mock.mu.Unlock()

	c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
	defer c.Close(websocket.StatusNormalClosure, "")

	attResp := sendRPC(t, c, 1, "Target.attachToTarget", "", map[string]any{
		"targetId": "T-safe-1",
		"flatten":  true,
	})
	if attResp.Error != nil {
		t.Fatalf("Target.attachToTarget failed: %+v", attResp.Error)
	}
	var att struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(attResp.Result, &att)
	sid := att.SessionID

	if r := sendRPC(t, c, 2, "Runtime.enable", sid, map[string]any{}); r.Error != nil {
		t.Fatalf("Runtime.enable failed: %+v", r.Error)
	}

	// Emit allowed main world (id=1, uniqueId=uid-main-1) and suppressed extension isolated world (id=2, uniqueId=uid-ext-2).
	h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
		"context": map[string]any{
			"id":       1,
			"uniqueId": "uid-main-1",
			"origin":   "https://example.com",
			"auxData":  map[string]any{"isDefault": true, "type": "default", "frameId": "T-safe-1"},
		},
	})
	h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
		"context": map[string]any{
			"id":       2,
			"uniqueId": "uid-ext-2",
			"origin":   "chrome-extension://abcdefghijklmnop",
			"auxData":  map[string]any{"isDefault": false, "type": "isolated", "frameId": "T-safe-1"},
		},
	})
	// Wait until the allowed main context event reaches the client so both events are processed.
	waitCtx, cancelWait := context.WithTimeout(context.Background(), 2*time.Second)
	_, evData, err := c.Read(waitCtx)
	cancelWait()
	if err != nil {
		t.Fatalf("waiting for main executionContextCreated: %v", err)
	}
	if !strings.Contains(string(evData), "uid-main-1") {
		t.Fatalf("expected main context event, got: %s", string(evData))
	}

	// Clear recorded upstream calls so we can prove NONE of the denied attempts reach Chrome.
	h.mock.mu.Lock()
	h.mock.recordedMethods = nil
	h.mock.mu.Unlock()

	deniedCases := []struct {
		name      string
		method    string
		rawParams string
	}{
		{
			name:      "Runtime.evaluate extension contextId",
			method:    "Runtime.evaluate",
			rawParams: `{"expression":"chrome.runtime.id","contextId":2}`,
		},
		{
			name:      "Runtime.evaluate extension uniqueContextId",
			method:    "Runtime.evaluate",
			rawParams: `{"expression":"chrome.runtime.id","uniqueContextId":"uid-ext-2"}`,
		},
		{
			name:      "Runtime.callFunctionOn extension executionContextId",
			method:    "Runtime.callFunctionOn",
			rawParams: `{"functionDeclaration":"function(){return chrome.runtime.id}","executionContextId":2}`,
		},
		{
			name:      "Runtime.callFunctionOn extension uniqueContextId",
			method:    "Runtime.callFunctionOn",
			rawParams: `{"functionDeclaration":"function(){return 1}","uniqueContextId":"uid-ext-2"}`,
		},
		{
			name:      "Runtime.compileScript extension executionContextId",
			method:    "Runtime.compileScript",
			rawParams: `{"expression":"1","sourceURL":"","persistScript":false,"executionContextId":2}`,
		},
		{
			name:      "Runtime.runScript extension executionContextId",
			method:    "Runtime.runScript",
			rawParams: `{"scriptId":"script-1","executionContextId":2}`,
		},
		{
			name:      "Runtime.globalLexicalScopeNames extension executionContextId",
			method:    "Runtime.globalLexicalScopeNames",
			rawParams: `{"executionContextId":2}`,
		},
		{
			name:      "DOM.resolveNode extension executionContextId",
			method:    "DOM.resolveNode",
			rawParams: `{"nodeId":1,"executionContextId":2}`,
		},
		{
			name:      "guessed unknown contextId",
			method:    "Runtime.evaluate",
			rawParams: `{"expression":"1+1","contextId":999}`,
		},
		{
			name:      "mismatched allowed contextId and extension uniqueContextId",
			method:    "Runtime.evaluate",
			rawParams: `{"expression":"1+1","contextId":1,"uniqueContextId":"uid-ext-2"}`,
		},
		{
			name:      "duplicate contextId smuggling",
			method:    "Runtime.evaluate",
			rawParams: `{"expression":"1+1","contextId":1,"contextId":2}`,
		},
		{
			name:      "case-ambiguous ContextId smuggling",
			method:    "Runtime.evaluate",
			rawParams: `{"expression":"1+1","contextId":1,"ContextId":2}`,
		},
		{
			name:      "invalid null contextId",
			method:    "Runtime.evaluate",
			rawParams: `{"expression":"1+1","contextId":null}`,
		},
		{
			name:      "invalid string contextId",
			method:    "Runtime.evaluate",
			rawParams: `{"expression":"1+1","contextId":"2"}`,
		},
		{
			name:      "Page.createIsolatedWorld on denied subframe",
			method:    "Page.createIsolatedWorld",
			rawParams: `{"frameId":"F-denied-sub","worldName":"sneaky"}`,
		},
	}

	nextID := 100
	runDeniedChecks := func(phase string) {
		for _, tc := range deniedCases {
			nextID++
			reqBytes, _ := json.Marshal(proxy.Message{
				ID:        json.RawMessage(fmt.Sprintf("%d", nextID)),
				Method:    tc.method,
				SessionID: sid,
				Params:    json.RawMessage(tc.rawParams),
			})
			if err := c.Write(context.Background(), websocket.MessageText, reqBytes); err != nil {
				t.Fatalf("[%s] write %s: %v", phase, tc.name, err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, respData, err := c.Read(ctx)
			cancel()
			if err != nil {
				t.Fatalf("[%s] read %s: %v", phase, tc.name, err)
			}
			var resp proxy.Message
			if err := json.Unmarshal(respData, &resp); err != nil {
				t.Fatalf("[%s] unmarshal %s: %v", phase, tc.name, err)
			}
			if resp.Error == nil || resp.Error.Code != proxy.ErrCodePolicyBlocked {
				t.Fatalf("[%s] %s: expected -32003 policy block, got: %+v", phase, tc.name, resp)
			}
		}
		h.mock.mu.Lock()
		leakedCalls := append([]recordedCall(nil), h.mock.recordedMethods...)
		h.mock.mu.Unlock()
		if len(leakedCalls) > 0 {
			t.Fatalf("[%s] SECURITY BUG: denied execution-context requests leaked upstream: %+v", phase, leakedCalls)
		}
	}

	// Verify denials in default Auto (safe) mode.
	runDeniedChecks("safe_assist")

	// Verify denials STILL hold during Temporary Full Access (extension isolation is unconditional).
	if _, err := h.prx.EnableFullAccess(5); err != nil {
		t.Fatalf("EnableFullAccess: %v", err)
	}
	runDeniedChecks("temporary_full_access")
	_ = h.prx.DisableFullAccess("test_done")

	// Verify legitimate execution on the same session still works seamlessly.
	allowedCalls := []struct {
		name   string
		method string
		params map[string]any
	}{
		{
			name:   "Runtime.evaluate without contextId",
			method: "Runtime.evaluate",
			params: map[string]any{"expression": "1+1"},
		},
		{
			name:   "Runtime.evaluate with allowed main contextId",
			method: "Runtime.evaluate",
			params: map[string]any{"expression": "document.title", "contextId": 1},
		},
		{
			name:   "Runtime.evaluate with allowed main uniqueContextId",
			method: "Runtime.evaluate",
			params: map[string]any{"expression": "document.title", "uniqueContextId": "uid-main-1"},
		},
		{
			name:   "Runtime.callFunctionOn with allowed main executionContextId",
			method: "Runtime.callFunctionOn",
			params: map[string]any{"functionDeclaration": "function(){return 42}", "executionContextId": 1},
		},
	}
	for _, tc := range allowedCalls {
		nextID++
		resp := sendRPC(t, c, nextID, tc.method, sid, tc.params)
		if resp.Error != nil {
			t.Fatalf("expected %s to succeed, got error: %+v", tc.name, resp.Error)
		}
	}

	// Verify Page.createIsolatedWorld on the allowed main frame registers its returned
	// executionContextId so Puppeteer/Playwright utility-world evaluation continues to work.
	nextID++
	iwResp := sendRPC(t, c, nextID, "Page.createIsolatedWorld", sid, map[string]any{
		"frameId":   "T-safe-1",
		"worldName": "__puppeteer_utility_world__",
	})
	if iwResp.Error != nil {
		t.Fatalf("Page.createIsolatedWorld on main frame failed: %+v", iwResp.Error)
	}
	var iw struct {
		ExecutionContextID int64 `json:"executionContextId"`
	}
	if err := json.Unmarshal(iwResp.Result, &iw); err != nil || iw.ExecutionContextID <= 0 {
		t.Fatalf("unexpected Page.createIsolatedWorld result: %s", string(iwResp.Result))
	}
	nextID++
	iwEval := sendRPC(t, c, nextID, "Runtime.evaluate", sid, map[string]any{
		"expression": "document.body.innerText",
		"contextId":  iw.ExecutionContextID,
	})
	if iwEval.Error != nil {
		t.Fatalf("Runtime.evaluate in client-created isolated world %d failed: %+v", iw.ExecutionContextID, iwEval.Error)
	}
}

// TestRestrictedTopLevelContextsStillRevokeSession verifies that genuine restricted
// top-level documents (extension pages with default worlds, malformed/missing auxData,
// chrome:// pages, and denied web domains) still immediately revoke the entire session,
// and that embedded extension iframes still get denied and detached without killing the parent.
func TestRestrictedTopLevelContextsStillRevokeSession(t *testing.T) {
	revokeCases := []struct {
		name    string
		origin  string
		auxData map[string]any
	}{
		{
			name:    "extension_default_world",
			origin:  "chrome-extension://abcdefghijklmnop",
			auxData: map[string]any{"isDefault": true, "type": "default", "frameId": "T-safe-1"},
		},
		{
			name:    "extension_missing_isolated_markers_fail_closed",
			origin:  "chrome-extension://abcdefghijklmnop",
			auxData: map[string]any{"frameId": "T-safe-1"},
		},
		{
			name:    "extension_contradictory_default_type",
			origin:  "chrome-extension://abcdefghijklmnop",
			auxData: map[string]any{"isDefault": false, "type": "default", "frameId": "T-safe-1"},
		},
		{
			name:    "extension_worker_type",
			origin:  "chrome-extension://abcdefghijklmnop",
			auxData: map[string]any{"isDefault": false, "type": "worker", "frameId": "T-safe-1"},
		},
		{
			name:    "chrome_internal_even_isolated",
			origin:  "chrome://settings",
			auxData: map[string]any{"isDefault": false, "type": "isolated", "frameId": "T-safe-1"},
		},
		{
			name:    "denied_sensitive_domain_default",
			origin:  "https://mail.google.com",
			auxData: map[string]any{"isDefault": true, "type": "default", "frameId": "T-safe-1"},
		},
		{
			name:    "denied_sensitive_domain_isolated",
			origin:  "https://mail.google.com",
			auxData: map[string]any{"isDefault": false, "type": "isolated", "frameId": "T-safe-1"},
		},
	}

	for _, tc := range revokeCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t, policy.Config{
				Mode:        policy.ModeSafeAssist,
				DenyDomains: []string{"mail.google.com"},
			}, false, true, false, "")

			c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
			defer c.Close(websocket.StatusNormalClosure, "")

			attResp := sendRPC(t, c, 1, "Target.attachToTarget", "", map[string]any{
				"targetId": "T-safe-1",
				"flatten":  true,
			})
			if attResp.Error != nil {
				t.Fatalf("attach failed: %+v", attResp.Error)
			}
			var att struct {
				SessionID string `json:"sessionId"`
			}
			_ = json.Unmarshal(attResp.Result, &att)
			sid := att.SessionID

			h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
				"context": map[string]any{
					"id":      10,
					"origin":  tc.origin,
					"auxData": tc.auxData,
				},
			})

			// Expect immediate Target.detachedFromTarget revocation event.
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, data, err := c.Read(ctx)
			cancel()
			if err != nil {
				t.Fatalf("expected Target.detachedFromTarget on %s, read err: %v", tc.name, err)
			}
			var ev proxy.Message
			if err := json.Unmarshal(data, &ev); err != nil {
				t.Fatalf("unmarshal detach event: %v", err)
			}
			if ev.Method != "Target.detachedFromTarget" {
				t.Fatalf("expected Target.detachedFromTarget for %s, got: %s", tc.name, string(data))
			}

			// Subsequent command on revoked session must fail with -32003.
			after := sendRPC(t, c, 2, "Page.getFrameTree", sid, map[string]any{})
			if after.Error == nil || after.Error.Code != proxy.ErrCodePolicyBlocked {
				t.Fatalf("expected revoked session to fail with -32003, got: %+v", after)
			}
		})
	}

	// Verify an embedded chrome-extension:// iframe (default world on child frameId) is
	// still denied and unpublished while keeping the ordinary parent page alive.
	t.Run("embedded_extension_iframe_detached_without_killing_parent", func(t *testing.T) {
		h := newTestHarness(t, policy.Config{
			Mode: policy.ModeSafeAssist,
		}, false, true, false, "")

		h.mock.mu.Lock()
		h.mock.frameTreeResult = map[string]any{
			"frameTree": map[string]any{
				"frame": map[string]any{
					"id":             "T-safe-1",
					"url":            "https://example.com/",
					"securityOrigin": "https://example.com",
				},
				"childFrames": []any{
					map[string]any{
						"frame": map[string]any{
							"id":             "F-ext-iframe",
							"parentId":       "T-safe-1",
							"url":            "https://example.com/placeholder",
							"securityOrigin": "https://example.com",
						},
					},
				},
			},
		}
		h.mock.mu.Unlock()

		c := dialWS(t, "ws://"+h.srv.Addr()+"/devtools/browser", nil)
		defer c.Close(websocket.StatusNormalClosure, "")

		attResp := sendRPC(t, c, 1, "Target.attachToTarget", "", map[string]any{
			"targetId": "T-safe-1",
			"flatten":  true,
		})
		var att struct {
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(attResp.Result, &att)
		sid := att.SessionID

		// Publish F-ext-iframe initially via Page.getFrameTree.
		if r := sendRPC(t, c, 2, "Page.getFrameTree", sid, map[string]any{}); r.Error != nil {
			t.Fatalf("Page.getFrameTree: %+v", r.Error)
		}

		// Now the child iframe transitions to an extension document default world.
		h.mock.sendEvent(t, "Runtime.executionContextCreated", sid, map[string]any{
			"context": map[string]any{
				"id":      20,
				"origin":  "chrome-extension://abcdefghijklmnop",
				"auxData": map[string]any{"isDefault": true, "type": "default", "frameId": "F-ext-iframe"},
			},
		})

		// Client should receive synthetic Page.frameDetached for F-ext-iframe, NOT Target.detachedFromTarget.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, data, err := c.Read(ctx)
		cancel()
		if err != nil {
			t.Fatalf("expected Page.frameDetached, read err: %v", err)
		}
		var ev proxy.Message
		_ = json.Unmarshal(data, &ev)
		if ev.Method != "Page.frameDetached" || !strings.Contains(string(ev.Params), "F-ext-iframe") {
			t.Fatalf("expected Page.frameDetached for F-ext-iframe, got: %s", string(data))
		}

		// Parent session remains alive.
		if r := sendRPC(t, c, 3, "Runtime.evaluate", sid, map[string]any{"expression": "1+1"}); r.Error != nil {
			t.Fatalf("expected parent session to remain alive, got: %+v", r.Error)
		}
	})
}
