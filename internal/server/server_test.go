package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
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

func setupServerTest(t *testing.T, requireToken bool, clientToken string) (*server.Server, string) {
	t.Helper()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json/version":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"Browser":              "Chrome/136.0",
				"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/up",
			})
		case "/devtools/browser/up":
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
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
				resp, _ := json.Marshal(proxy.Message{
					ID:     req.ID,
					Result: json.RawMessage(`{"targetInfos":[]}`),
				})
				_ = conn.Write(context.Background(), websocket.MessageText, resp)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)

	pol, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	aud, _ := audit.NewLogger("", 64)
	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL:   "ws" + strings.TrimPrefix(upstream.URL, "http") + "/devtools/browser/up",
		UpstreamHTTPURL: upstream.URL,
		BrowserName:     "chrome",
		NoFocus:         true,
		Policy:          pol,
		Audit:           aud,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := prx.Connect(context.Background()); err != nil {
		t.Fatalf("proxy.Connect: %v", err)
	}
	t.Cleanup(func() { _ = prx.Close() })

	stateDir := t.TempDir()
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
	return srv, stateDir
}

func TestLoopbackEnforcement(t *testing.T) {
	if err := server.ValidateListenAddr("0.0.0.0:9333", false); err == nil {
		t.Fatal("expected non-loopback bind to be rejected by default")
	}
	if err := server.ValidateListenAddr("192.168.1.10:9333", false); err == nil {
		t.Fatal("expected LAN IP bind to be rejected by default")
	}
	if err := server.ValidateListenAddr("0.0.0.0:9333", true); err != nil {
		t.Fatalf("expected non-loopback allowed when flag true: %v", err)
	}
	for _, okAddr := range []string{"127.0.0.1:0", "localhost:9333", "[::1]:9333"} {
		if err := server.ValidateListenAddr(okAddr, false); err != nil {
			t.Fatalf("expected loopback %q allowed: %v", okAddr, err)
		}
	}
}

func TestAntiDNSRebindingAndOriginRejection(t *testing.T) {
	srv, stateDir := setupServerTest(t, false, "")
	baseURL := "http://" + srv.Addr()

	// Verify state.json permissions are 0600 on Unix.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(server.StateFilePath(stateDir))
		if err != nil {
			t.Fatalf("stat state.json: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("state.json mode = %o, want 0600", perm)
		}
	}

	// 1. Non-loopback Host header rejected with 403 (anti-DNS-rebinding).
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/json/version", nil)
	req.Host = "attacker.evil.com:9333"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("DNS rebinding Host status = %d, want 403", resp.StatusCode)
	}

	// 2. Non-empty Origin header rejected on HTTP with 403 (including multiple Origin headers).
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/json/version", nil)
	req.Header.Add("Origin", "")
	req.Header.Add("Origin", "https://evil.example.com")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("HTTP multi-Origin status = %d, want 403", resp.StatusCode)
	}

	// 2b. Out-of-range Host port rejected with 403.
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/json/version", nil)
	req.Host = "127.0.0.1:99999"
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("invalid Host port status = %d, want 403", resp.StatusCode)
	}

	// 3. Non-empty Origin header rejected on WebSocket upgrade with 403.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_, wsResp, wsErr := websocket.Dial(ctx, "ws://"+srv.Addr()+"/devtools/browser", &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{"http://127.0.0.1:8080"}},
	})
	cancel()
	if wsErr == nil || wsResp == nil || wsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("WS Origin expected 403, got err=%v resp=%v", wsErr, wsResp)
	}

	// 4. Control API rejects unauthenticated and wrong-token requests with 401.
	ctrlReq, _ := http.NewRequest(http.MethodGet, baseURL+"/control/status", nil)
	ctrlResp, err := http.DefaultClient.Do(ctrlReq)
	if err != nil {
		t.Fatalf("control status req: %v", err)
	}
	ctrlResp.Body.Close()
	if ctrlResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /control/status = %d, want 401", ctrlResp.StatusCode)
	}

	ctrlReq.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	ctrlResp, err = http.DefaultClient.Do(ctrlReq)
	if err != nil {
		t.Fatalf("control status authed req: %v", err)
	}
	ctrlResp.Body.Close()
	if ctrlResp.StatusCode != http.StatusOK {
		t.Fatalf("authed /control/status = %d, want 200", ctrlResp.StatusCode)
	}
}

func TestClientTokenModeBearerAndPathPrefix(t *testing.T) {
	const secret = "test-client-secret-token"
	srv, _ := setupServerTest(t, true, secret)
	baseURL := "http://" + srv.Addr()

	// Unauthenticated request rejected with 401.
	resp, err := http.Get(baseURL + "/json/version")
	if err != nil {
		t.Fatalf("GET /json/version: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", resp.StatusCode)
	}

	// Bearer token accepted.
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/json/version", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Bearer GET /json/version: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Bearer status = %d, want 200", resp.StatusCode)
	}

	// URL prefix /t/<token>/json/version accepted and preserves /t/<token> in webSocketDebuggerUrl.
	resp, err = http.Get(baseURL + "/t/" + secret + "/json/version")
	if err != nil {
		t.Fatalf("path token GET /json/version: %v", err)
	}
	var ver map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&ver)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("path token status = %d, want 200", resp.StatusCode)
	}
	wantWS := "ws://" + srv.Addr() + "/t/" + secret + "/devtools/browser"
	if ver["webSocketDebuggerUrl"] != wantWS {
		t.Fatalf("webSocketDebuggerUrl = %q, want %q", ver["webSocketDebuggerUrl"], wantWS)
	}

	// Follow rewritten tokenized WebSocket URL directly.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	conn, _, err := websocket.Dial(ctx, wantWS, nil)
	cancel()
	if err != nil {
		t.Fatalf("tokenized WS dial failed: %v", err)
	}
	_ = conn.Close(websocket.StatusNormalClosure, "")
}

// P1 #7: Playwright HTTP discovery sends trailing-slash endpoints (/json/version/, /json/list/, /json/).
func TestTrailingSlashCDPEndpoints(t *testing.T) {
	srv, _ := setupServerTest(t, false, "")
	baseURL := "http://" + srv.Addr()

	for _, path := range []string{"/json/version", "/json/version/", "/json/list", "/json/list/", "/json", "/json/"} {
		resp, err := http.Get(baseURL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, resp.StatusCode)
		}
	}

	// Also verify trailing-slash works behind /t/<token>/...
	const secret = "slash-token"
	tokSrv, _ := setupServerTest(t, true, secret)
	tokBase := "http://" + tokSrv.Addr()
	for _, path := range []string{"/t/" + secret + "/json/version/", "/t/" + secret + "/json/list/", "/t/" + secret + "/json/"} {
		resp, err := http.Get(tokBase + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, resp.StatusCode)
		}
	}
}

func TestControlReadOnlyEndpointAuthValidationAndLiveToggle(t *testing.T) {
	srv, _ := setupServerTest(t, false, "")
	baseURL := "http://" + srv.Addr()

	// 1. Unauthenticated request -> 401.
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/control/readonly", strings.NewReader(`{"readonly":true}`))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("unauthed POST /control/readonly: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthed status = %d, want 401", resp.StatusCode)
	}

	// 2. Wrong method -> 405.
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/control/readonly", nil)
	req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /control/readonly: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", resp.StatusCode)
	}

	// 3. Invalid JSON / missing boolean / duplicate keys / trailing junk -> 400.
	badBodies := []string{
		"",
		"{bad",
		"{}",
		"true",
		"[true]",
		`{"readonly":null}`,
		`{"readonly":"true"}`,
		`{"readonly":1}`,
		`{"readonly":true,"unknown":1}`,
		`{"readonly":true,"readonly":false}`,
		`{"readonly":true}{"readonly":false}`,
		`{"readonly":true} trailing`,
	}
	for _, body := range badBodies {
		req, _ = http.NewRequest(http.MethodPost, baseURL+"/control/readonly", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("bad body %q request: %v", body, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad body %q status = %d, want 400", body, resp.StatusCode)
		}
	}

	// 3b. Oversized body (> 4096 bytes) -> 413 Request Entity Too Large.
	oversized := `{"readonly":true}` + strings.Repeat(" ", 4100)
	req, _ = http.NewRequest(http.MethodPost, baseURL+"/control/readonly", strings.NewReader(oversized))
	req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("oversized POST /control/readonly: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", resp.StatusCode)
	}

	// Connect a live CDP client to verify live read-only enforcement.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(ctx, "ws://"+srv.Addr()+"/devtools/browser", nil)
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	defer wsConn.Close(websocket.StatusNormalClosure, "")

	sendEval := func(id int) proxy.Message {
		t.Helper()
		payload := []byte(`{"id":` + string(rune('0'+id)) + `,"method":"Runtime.evaluate","params":{"expression":"1+1"}}`)
		if err := wsConn.Write(ctx, websocket.MessageText, payload); err != nil {
			t.Fatalf("ws write: %v", err)
		}
		_, data, err := wsConn.Read(ctx)
		if err != nil {
			t.Fatalf("ws read: %v", err)
		}
		var msg proxy.Message
		if err := json.Unmarshal(data, &msg); err != nil {
			t.Fatalf("unmarshal msg: %v", err)
		}
		return msg
	}

	// Initially read-write: Runtime.evaluate passes through to mock upstream.
	if msg := sendEval(1); msg.Error != nil {
		t.Fatalf("expected Runtime.evaluate allowed initially, got error: %+v", msg.Error)
	}

	// 4. Enable read-only live.
	req, _ = http.NewRequest(http.MethodPost, baseURL+"/control/readonly", strings.NewReader(`{"readonly":true}`))
	req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("enable readonly: %v", err)
	}
	var roResp struct {
		ReadOnly bool `json:"readonly"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&roResp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !roResp.ReadOnly {
		t.Fatalf("enable readonly got status=%d resp=%+v", resp.StatusCode, roResp)
	}

	// Verify /control/status reflects readonly=true.
	statusReq, _ := http.NewRequest(http.MethodGet, baseURL+"/control/status", nil)
	statusReq.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	statusResp, err := http.DefaultClient.Do(statusReq)
	if err != nil {
		t.Fatalf("status req: %v", err)
	}
	var st struct {
		ReadOnly       bool     `json:"readonly"`
		BlockedDomains []string `json:"blocked_domains"`
	}
	_ = json.NewDecoder(statusResp.Body).Decode(&st)
	statusResp.Body.Close()
	if !st.ReadOnly {
		t.Fatal("expected /control/status readonly=true")
	}
	if len(st.BlockedDomains) == 0 {
		t.Fatal("expected /control/status to report active blocked_domains")
	}

	// Live CDP client now receives policy denial (-32003) on Runtime.evaluate.
	if msg := sendEval(2); msg.Error == nil || msg.Error.Code != -32003 {
		t.Fatalf("expected Runtime.evaluate blocked with -32003 in readonly mode, got: %+v", msg)
	}

	// 5. Disable read-only live.
	req, _ = http.NewRequest(http.MethodPost, baseURL+"/control/readonly", strings.NewReader(`{"readonly":false}`))
	req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("disable readonly: %v", err)
	}
	_ = json.NewDecoder(resp.Body).Decode(&roResp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || roResp.ReadOnly {
		t.Fatalf("disable readonly got status=%d resp=%+v", resp.StatusCode, roResp)
	}

	// Live CDP client can run Runtime.evaluate again.
	if msg := sendEval(3); msg.Error != nil {
		t.Fatalf("expected Runtime.evaluate allowed after disabling readonly, got error: %+v", msg.Error)
	}

	// 6. Verify audit log recorded control_readonly events.
	auditReq, _ := http.NewRequest(http.MethodGet, baseURL+"/control/audit?tail=20", nil)
	auditReq.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	auditResp, err := http.DefaultClient.Do(auditReq)
	if err != nil {
		t.Fatalf("audit req: %v", err)
	}
	var aud struct {
		Entries []audit.Entry `json:"entries"`
	}
	_ = json.NewDecoder(auditResp.Body).Decode(&aud)
	auditResp.Body.Close()
	foundOn, foundOff := false, false
	for _, e := range aud.Entries {
		if e.Method == "control_readonly" && e.Reason == "readonly=true" {
			foundOn = true
		}
		if e.Method == "control_readonly" && e.Reason == "readonly=false" {
			foundOff = true
		}
	}
	if !foundOn || !foundOff {
		t.Fatalf("expected control_readonly audit entries for on and off, got: %+v", aud.Entries)
	}
}

func TestControlReloadPreservesLiveReadOnlyAndReloadsDomains(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/devtools/browser/up":
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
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
				resp, _ := json.Marshal(proxy.Message{
					ID:     req.ID,
					Result: json.RawMessage(`{"targetInfos":[]}`),
				})
				_ = conn.Write(context.Background(), websocket.MessageText, resp)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)

	polPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(polPath, []byte("deny_domains:\n  - \"first-blocked.example\"\nreadonly: false\n"), 0o600); err != nil {
		t.Fatalf("write initial policy: %v", err)
	}
	cfg, err := policy.LoadConfigFile(polPath)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}
	pol, err := policy.NewEngine(cfg, false, polPath)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	aud, _ := audit.NewLogger("", 64)
	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL:   "ws" + strings.TrimPrefix(upstream.URL, "http") + "/devtools/browser/up",
		UpstreamHTTPURL: upstream.URL,
		BrowserName:     "chrome",
		NoFocus:         true,
		Policy:          pol,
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
		ListenAddr: "127.0.0.1:0",
		StateDir:   t.TempDir(),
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

	baseURL := "http://" + srv.Addr()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wsConn, _, err := websocket.Dial(ctx, "ws://"+srv.Addr()+"/devtools/browser", nil)
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	defer wsConn.Close(websocket.StatusNormalClosure, "")

	sendEval := func(id int) proxy.Message {
		t.Helper()
		payload := []byte(`{"id":` + string(rune('0'+id)) + `,"method":"Runtime.evaluate","params":{"expression":"1+1"}}`)
		if err := wsConn.Write(ctx, websocket.MessageText, payload); err != nil {
			t.Fatalf("ws write: %v", err)
		}
		_, data, err := wsConn.Read(ctx)
		if err != nil {
			t.Fatalf("ws read: %v", err)
		}
		var msg proxy.Message
		if err := json.Unmarshal(data, &msg); err != nil {
			t.Fatalf("unmarshal msg: %v", err)
		}
		return msg
	}

	// 1. Enable read-only live.
	roReq, _ := http.NewRequest(http.MethodPost, baseURL+"/control/readonly", strings.NewReader(`{"readonly":true}`))
	roReq.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	roResp, err := http.DefaultClient.Do(roReq)
	if err != nil {
		t.Fatalf("POST /control/readonly: %v", err)
	}
	roResp.Body.Close()
	if roResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /control/readonly status = %d, want 200", roResp.StatusCode)
	}

	// Verify writes blocked with -32003.
	if msg := sendEval(1); msg.Error == nil || msg.Error.Code != -32003 {
		t.Fatalf("expected Runtime.evaluate blocked -32003 after readonly toggle, got: %+v", msg)
	}

	// 2. Update policy file with an additional denied domain (keeping readonly: false) and reload.
	if err := os.WriteFile(polPath, []byte("deny_domains:\n  - \"first-blocked.example\"\n  - \"second-blocked.example\"\nreadonly: false\n"), 0o600); err != nil {
		t.Fatalf("update policy: %v", err)
	}
	reloadReq, _ := http.NewRequest(http.MethodPost, baseURL+"/control/reload", nil)
	reloadReq.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	reloadResp, err := http.DefaultClient.Do(reloadReq)
	if err != nil {
		t.Fatalf("POST /control/reload: %v", err)
	}
	var reloadBody struct {
		Reloaded bool `json:"reloaded"`
		ReadOnly bool `json:"readonly"`
	}
	_ = json.NewDecoder(reloadResp.Body).Decode(&reloadBody)
	reloadResp.Body.Close()
	if reloadResp.StatusCode != http.StatusOK || !reloadBody.Reloaded || !reloadBody.ReadOnly {
		t.Fatalf("POST /control/reload got status=%d body=%+v, want reloaded=true readonly=true", reloadResp.StatusCode, reloadBody)
	}

	// 3. Writes MUST STILL be blocked with -32003 AND both domain rules MUST be intact.
	if msg := sendEval(2); msg.Error == nil || msg.Error.Code != -32003 {
		t.Fatalf("expected Runtime.evaluate STILL blocked -32003 after reload, got: %+v", msg)
	}
	if pol.CheckURL("https://first-blocked.example/").Allowed {
		t.Fatal("expected first-blocked.example to remain denied after reload")
	}
	if pol.CheckURL("https://second-blocked.example/").Allowed {
		t.Fatal("expected second-blocked.example to be denied after reload")
	}
}

func TestControlStatusLockGenerationMonotonic(t *testing.T) {
	srv, _ := setupServerTest(t, false, "")
	baseURL := "http://" + srv.Addr()

	fetchStatus := func() (bool, uint64) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/control/status", nil)
		req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /control/status: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /control/status status = %d, want 200", resp.StatusCode)
		}
		var body struct {
			Locked         bool   `json:"locked"`
			LockGeneration uint64 `json:"lock_generation"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode status: %v", err)
		}
		return body.Locked, body.LockGeneration
	}

	postControl := func(path string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, baseURL+path, nil)
		req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status = %d, want 200", path, resp.StatusCode)
		}
	}

	locked, gen := fetchStatus()
	if locked || gen != 0 {
		t.Fatalf("initial status locked=%v lock_generation=%d, want false/0", locked, gen)
	}

	postControl("/control/lock")
	locked, gen = fetchStatus()
	if !locked || gen != 1 {
		t.Fatalf("after 1st lock: locked=%v lock_generation=%d, want true/1", locked, gen)
	}

	postControl("/control/unlock")
	locked, gen = fetchStatus()
	if locked || gen != 1 {
		t.Fatalf("after unlock: locked=%v lock_generation=%d, want false/1", locked, gen)
	}

	postControl("/control/lock")
	locked, gen = fetchStatus()
	if !locked || gen != 2 {
		t.Fatalf("after 2nd lock: locked=%v lock_generation=%d, want true/2", locked, gen)
	}
}

func TestServer_ShutdownBeforeServeReleasesListener(t *testing.T) {
	p, err := proxy.New(proxy.Options{UpstreamWSURL: "ws://127.0.0.1:9222/devtools/browser/test"})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer p.Close()

	stateDir := t.TempDir()
	srv, err := server.New(server.Config{
		ListenAddr: "127.0.0.1:0",
		StateDir:   stateDir,
		Proxy:      p,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	boundAddr := srv.Addr()
	if boundAddr == "" {
		t.Fatal("expected non-empty boundAddr")
	}

	// Shutdown BEFORE Serve() is ever invoked — listener MUST be closed cleanly.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	// Verify the exact TCP port is immediately reusable.
	ln, err := net.Listen("tcp", boundAddr)
	if err != nil {
		t.Fatalf("expected port %s to be immediately reusable after pre-Serve Shutdown: %v", boundAddr, err)
	}
	_ = ln.Close()

	if _, err := os.Stat(server.StateFilePath(stateDir)); !os.IsNotExist(err) {
		t.Fatalf("expected state.json to be removed after pre-Serve Shutdown, got err=%v", err)
	}
}

func TestServer_ClaimStateRefusesLiveForeignPIDAndInstanceIDGuardsRemoval(t *testing.T) {
	liveForeignPID := os.Getppid()
	if liveForeignPID <= 0 || liveForeignPID == os.Getpid() || !server.IsProcessAlive(liveForeignPID) {
		t.Fatalf("expected live parent PID != self, got ppid=%d self=%d", liveForeignPID, os.Getpid())
	}

	stateDir := t.TempDir()
	foreignState := server.RuntimeState{
		PID:          liveForeignPID,
		InstanceID:   "foreign-instance-id",
		ListenAddr:   "127.0.0.1:19333",
		ControlToken: "foreign-control-token",
		RequireToken: true,
		ClientToken:  "foreign-client-token",
		StartedAt:    time.Now().UTC(),
	}
	if err := server.WriteState(stateDir, foreignState); err != nil {
		t.Fatalf("WriteState: %v", err)
	}

	p, err := proxy.New(proxy.Options{UpstreamWSURL: "ws://127.0.0.1:9222/devtools/browser/test"})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer p.Close()

	srv, err := server.New(server.Config{
		ListenAddr: "127.0.0.1:0",
		StateDir:   stateDir,
		Proxy:      p,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	// Listen MUST fail closed without overwriting the live foreign instance's state.json.
	err = srv.Listen()
	if !errors.Is(err, server.ErrStateOwnedByLiveProcess) {
		t.Fatalf("expected ErrStateOwnedByLiveProcess, got %v", err)
	}

	// Shutdown MUST NOT delete the live foreign instance's state.json.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)

	got, err := server.ReadState(stateDir)
	if err != nil {
		t.Fatalf("ReadState after refused Listen: %v", err)
	}
	if got.PID != foreignState.PID || got.InstanceID != foreignState.InstanceID || got.ControlToken != foreignState.ControlToken {
		t.Fatalf("foreign state.json was altered: got %+v want %+v", got, foreignState)
	}

	// Verify RemoveStateIfOwned checks BOTH PID and InstanceID.
	samePIDDir := t.TempDir()
	ownState := server.RuntimeState{
		PID:          os.Getpid(),
		InstanceID:   "instance-B",
		ListenAddr:   "127.0.0.1:19334",
		ControlToken: "tok-b",
		StartedAt:    time.Now().UTC(),
	}
	if err := server.WriteState(samePIDDir, ownState); err != nil {
		t.Fatalf("WriteState samePIDDir: %v", err)
	}
	server.RemoveStateIfOwned(samePIDDir, os.Getpid(), "instance-A")
	if _, err := os.Stat(server.StateFilePath(samePIDDir)); err != nil {
		t.Fatalf("RemoveStateIfOwned with mismatched InstanceID deleted state.json: %v", err)
	}
	server.RemoveStateIfOwned(samePIDDir, os.Getpid(), "instance-B")
	if _, err := os.Stat(server.StateFilePath(samePIDDir)); !os.IsNotExist(err) {
		t.Fatalf("RemoveStateIfOwned with matching PID+InstanceID failed to remove state.json: err=%v", err)
	}

	// Verify stale state.lock owned by a non-existent PID is recovered cleanly.
	staleDir := t.TempDir()
	deadPID := 99999999
	for server.IsProcessAlive(deadPID) {
		deadPID--
	}
	if err := os.WriteFile(server.StateLockPath(staleDir), []byte(strconv.Itoa(deadPID)+"\n"), 0o600); err != nil {
		t.Fatalf("write stale lock: %v", err)
	}
	if err := server.ClaimState(staleDir, server.RuntimeState{
		PID:          os.Getpid(),
		InstanceID:   "recovered-instance",
		ListenAddr:   "127.0.0.1:19335",
		ControlToken: "tok-recovered",
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatalf("ClaimState failed to recover stale lock: %v", err)
	}
}

func TestStateLockHelperProcess(t *testing.T) {
	dir := os.Getenv("CDPPROXY_TEST_LOCK_DIR")
	if dir == "" {
		return
	}
	st := server.RuntimeState{
		PID:          os.Getpid(),
		InstanceID:   "child-" + strconv.Itoa(os.Getpid()),
		ListenAddr:   "127.0.0.1:19999",
		ControlToken: "child-token",
		StartedAt:    time.Now().UTC(),
	}
	lock, err := server.ClaimStateLock(dir, st)
	if err != nil {
		if errors.Is(err, server.ErrStateOwnedByLiveProcess) {
			os.Exit(2)
		}
		os.Exit(3)
	}
	// Hold the OS lock briefly so any racing sibling MUST contend while alive.
	time.Sleep(120 * time.Millisecond)
	_ = lock.Release()
	os.Exit(0)
}

func TestServer_OSStateLockMultiContenderZeroDoubleStarts(t *testing.T) {
	// 1. 200 trials of 4 concurrent contenders racing on a pre-existing state.lock file.
	for trial := 0; trial < 200; trial++ {
		dir := t.TempDir()
		if err := os.WriteFile(server.StateLockPath(dir), []byte("99999999\n"), 0o600); err != nil {
			t.Fatalf("trial %d: write pre-existing state.lock: %v", trial, err)
		}

		const contenders = 4
		start := make(chan struct{})
		var (
			wg      sync.WaitGroup
			wins    atomic.Int32
			refused atomic.Int32
			other   atomic.Int32
			lockMu  sync.Mutex
			wonLock *server.StateLock
		)
		for i := 0; i < contenders; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				<-start
				st := server.RuntimeState{
					PID:          os.Getpid(),
					InstanceID:   "contender-" + strconv.Itoa(id),
					ListenAddr:   "127.0.0.1:19400",
					ControlToken: "tok",
					StartedAt:    time.Now().UTC(),
				}
				lock, err := server.ClaimStateLock(dir, st)
				if err == nil {
					wins.Add(1)
					lockMu.Lock()
					wonLock = lock
					lockMu.Unlock()
					return
				}
				if errors.Is(err, server.ErrStateOwnedByLiveProcess) {
					refused.Add(1)
				} else {
					other.Add(1)
				}
			}(i)
		}
		close(start)
		wg.Wait()

		if wonLock != nil {
			_ = wonLock.Release()
		}
		if wins.Load() != 1 || refused.Load() != contenders-1 || other.Load() != 0 {
			t.Fatalf("trial %d: wins=%d refused=%d other=%d (want 1/%d/0)",
				trial, wins.Load(), refused.Load(), other.Load(), contenders-1)
		}
		// state.lock MUST NEVER be unlinked.
		if _, err := os.Stat(server.StateLockPath(dir)); err != nil {
			t.Fatalf("trial %d: state.lock was unexpectedly removed: %v", trial, err)
		}
	}

	// 2. Real separate-OS-process race on a pre-existing state.lock file (10 trials x 2 processes).
	for trial := 0; trial < 10; trial++ {
		dir := t.TempDir()
		if err := os.WriteFile(server.StateLockPath(dir), []byte("99999999\n"), 0o600); err != nil {
			t.Fatalf("proc trial %d: write pre-existing state.lock: %v", trial, err)
		}

		cmds := make([]*exec.Cmd, 2)
		for i := range cmds {
			cmd := exec.Command(os.Args[0], "-test.run=^TestStateLockHelperProcess$")
			cmd.Env = append(os.Environ(), "CDPPROXY_TEST_LOCK_DIR="+dir)
			cmds[i] = cmd
		}
		for i, cmd := range cmds {
			if err := cmd.Start(); err != nil {
				t.Fatalf("proc trial %d child %d start: %v", trial, i, err)
			}
		}

		wins, refused := 0, 0
		for i, cmd := range cmds {
			err := cmd.Wait()
			if err == nil {
				wins++
				continue
			}
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) && exitErr.ExitCode() == 2 {
				refused++
				continue
			}
			t.Fatalf("proc trial %d child %d unexpected error: %v", trial, i, err)
		}
		if wins != 1 || refused != 1 {
			t.Fatalf("proc trial %d: wins=%d refused=%d, want 1/1", trial, wins, refused)
		}
	}

	// 3. Server holds OS lock for its full lifetime: second Server.Listen fails closed and
	// standalone RemoveStateIfOwned cannot delete state.json while srv1 is live.
	dir := t.TempDir()
	p, err := proxy.New(proxy.Options{UpstreamWSURL: "ws://127.0.0.1:9222/devtools/browser/test"})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	srv1, err := server.New(server.Config{ListenAddr: "127.0.0.1:0", StateDir: dir, Proxy: p})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv1.Listen(); err != nil {
		t.Fatalf("srv1.Listen: %v", err)
	}

	srv2, err := server.New(server.Config{ListenAddr: "127.0.0.1:0", StateDir: dir, Proxy: p})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Listen(); !errors.Is(err, server.ErrStateOwnedByLiveProcess) {
		t.Fatalf("expected srv2.Listen to fail with ErrStateOwnedByLiveProcess while srv1 holds lock, got %v", err)
	}

	// Standalone RemoveStateIfOwned MUST NOT touch state.json while srv1 holds state.lock.
	server.RemoveStateIfOwned(dir, os.Getpid())
	if _, err := os.Stat(server.StateFilePath(dir)); err != nil {
		t.Fatalf("RemoveStateIfOwned deleted state.json while srv1 still held state.lock: %v", err)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv1.Shutdown(shutCtx); err != nil {
		t.Fatalf("srv1.Shutdown: %v", err)
	}

	// After srv1 releases the OS lock, srv3 can cleanly claim the same stateDir.
	srv3, err := server.New(server.Config{ListenAddr: "127.0.0.1:0", StateDir: dir, Proxy: p})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv3.Listen(); err != nil {
		t.Fatalf("srv3.Listen after srv1 shutdown failed: %v", err)
	}
	_ = srv3.Shutdown(shutCtx)
}

func TestControlModeApprovalsGrantsAndAITabsEndpoints(t *testing.T) {
	var closedTargets []string
	var closedMu sync.Mutex

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json/new":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                   "AI-HTTP-TAB-1",
				"type":                 "page",
				"title":                "New HTTP Tab",
				"url":                  "https://example.com/http-new",
				"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/page/AI-HTTP-TAB-1",
				"devtoolsFrontendUrl":  "/devtools/inspector.html",
			})
		case "/devtools/browser/up":
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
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
				var res any = map[string]any{"ok": true}
				switch req.Method {
				case "Target.getTargets":
					res = map[string]any{
						"targetInfos": []proxy.TargetInfo{
							{TargetID: "USER-1", Type: "page", Title: "User", URL: "https://example.com/user"},
						},
					}
				case "Target.attachToTarget":
					res = map[string]any{"sessionId": "S-1"}
				case "Target.closeTarget":
					var p struct {
						TargetID string `json:"targetId"`
					}
					_ = json.Unmarshal(req.Params, &p)
					closedMu.Lock()
					closedTargets = append(closedTargets, p.TargetID)
					closedMu.Unlock()
					res = map[string]any{"success": true}
				}
				resBytes, _ := json.Marshal(res)
				resp, _ := json.Marshal(proxy.Message{ID: req.ID, Result: resBytes, SessionID: req.SessionID})
				_ = conn.Write(context.Background(), websocket.MessageText, resp)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)

	pol, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	aud, _ := audit.NewLogger("", 128)
	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL:   "ws" + strings.TrimPrefix(upstream.URL, "http") + "/devtools/browser/up",
		UpstreamHTTPURL: upstream.URL,
		BrowserName:     "chrome",
		NoFocus:         true,
		Policy:          pol,
		Audit:           aud,
		ApprovalTimeout: 5 * time.Second,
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
		StateDir:   t.TempDir(),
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

	baseURL := "http://" + srv.Addr()
	doCtrl := func(method, path, body string) *http.Response {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, baseURL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	// 1. Strict validation on POST /control/mode
	badModePayloads := []string{
		`{}`,
		`{"mode":null}`,
		`{"mode":""}`,
		`{"mode":"invalid"}`,
		`{"mode":"ask_risky","extra":1}`,
		`{"mode":"ask_risky","mode":"look_only"}`,
		`{"mode":"ask_risky"} trailing`,
	}
	for _, bad := range badModePayloads {
		resp := doCtrl(http.MethodPost, "/control/mode", bad)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /control/mode %q status = %d, want 400", bad, resp.StatusCode)
		}
	}
	oversized := `{"mode":"ask_risky"}` + strings.Repeat(" ", 4100)
	resp := doCtrl(http.MethodPost, "/control/mode", oversized)
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST /control/mode status = %d, want 413", resp.StatusCode)
	}

	// Valid switch to ask_risky.
	resp = doCtrl(http.MethodPost, "/control/mode", `{"mode":"ask_risky"}`)
	var modeResp struct {
		Mode     string `json:"mode"`
		ReadOnly bool   `json:"readonly"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&modeResp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || modeResp.Mode != "ask_risky" || modeResp.ReadOnly {
		t.Fatalf("POST /control/mode ask_risky got %d %+v", resp.StatusCode, modeResp)
	}

	// 2. GET /control/approvals & GET /control/status return non-nil [] arrays (never null).
	resp = doCtrl(http.MethodGet, "/control/approvals", "")
	rawApprovals, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(rawApprovals), `"pending":[]`) || !strings.Contains(string(rawApprovals), `"site_grants":[]`) {
		t.Fatalf("expected non-nil empty arrays from /control/approvals, got %s", string(rawApprovals))
	}

	resp = doCtrl(http.MethodGet, "/control/status", "")
	rawStatus, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(rawStatus), `"mode":"ask_risky"`) ||
		!strings.Contains(string(rawStatus), `"pending_approvals":[]`) ||
		!strings.Contains(string(rawStatus), `"site_grants":[]`) {
		t.Fatalf("unexpected /control/status JSON: %s", string(rawStatus))
	}

	// 3. Trigger a pending approval over WS, decide allow_site_15m via API, test duplicate 409 and unknown 404.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(ctx, "ws://"+srv.Addr()+"/devtools/browser", nil)
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	defer wsConn.CloseNow()

	_ = wsConn.Write(ctx, websocket.MessageText, []byte(`{"id":1,"method":"Target.attachToTarget","params":{"targetId":"USER-1","flatten":true}}`))
	_, _, _ = wsConn.Read(ctx)
	_ = wsConn.Write(ctx, websocket.MessageText, []byte(`{"id":2,"method":"Runtime.evaluate","sessionId":"S-1","params":{"expression":"1+1"}}`))

	var approvalID string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r := doCtrl(http.MethodGet, "/control/approvals", "")
		var ap struct {
			Pending []proxy.PendingApproval `json:"pending"`
		}
		_ = json.NewDecoder(r.Body).Decode(&ap)
		r.Body.Close()
		if len(ap.Pending) == 1 {
			approvalID = ap.Pending[0].ID
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if approvalID == "" {
		t.Fatal("timed out waiting for pending approval via /control/approvals")
	}

	// Unknown ID -> 404
	resp = doCtrl(http.MethodPost, "/control/approvals/apr_nonexistent/decide", `{"decision":"deny"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown approval ID status = %d, want 404", resp.StatusCode)
	}

	// Invalid decision -> 400
	resp = doCtrl(http.MethodPost, "/control/approvals/"+approvalID+"/decide", `{"decision":"allow_forever"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid decision status = %d, want 400", resp.StatusCode)
	}

	// Valid decision allow_site_15m -> 200
	resp = doCtrl(http.MethodPost, "/control/approvals/"+approvalID+"/decide", `{"decision":"allow_site_15m"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decide allow_site_15m status = %d, want 200", resp.StatusCode)
	}

	// Duplicate decision on same ID -> 409
	resp = doCtrl(http.MethodPost, "/control/approvals/"+approvalID+"/decide", `{"decision":"deny"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate decide status = %d, want 409", resp.StatusCode)
	}

	// Clear site grant via POST /control/approvals/grants/clear
	resp = doCtrl(http.MethodPost, "/control/approvals/grants/clear", `{"domain":"example.com"}`)
	var clearResp struct {
		Cleared    int               `json:"cleared"`
		SiteGrants []proxy.SiteGrant `json:"site_grants"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&clearResp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || clearResp.Cleared != 1 || len(clearResp.SiteGrants) != 0 {
		t.Fatalf("clear grants got status=%d resp=%+v", resp.StatusCode, clearResp)
	}

	// 4. Proxied /json/new blocks denied domain and tracks allowed AI tab for /control/ai-tabs/close.
	deniedNewReq, _ := http.NewRequest(http.MethodPut, baseURL+"/json/new?https://mail.google.com/", nil)
	deniedNewResp, err := http.DefaultClient.Do(deniedNewReq)
	if err != nil {
		t.Fatalf("PUT /json/new denied: %v", err)
	}
	deniedNewResp.Body.Close()
	if deniedNewResp.StatusCode != http.StatusForbidden {
		t.Fatalf("PUT /json/new denied domain status = %d, want 403", deniedNewResp.StatusCode)
	}

	okNewReq, _ := http.NewRequest(http.MethodPut, baseURL+"/json/new?https://example.com/http-new", nil)
	okNewResp, err := http.DefaultClient.Do(okNewReq)
	if err != nil {
		t.Fatalf("PUT /json/new allowed: %v", err)
	}
	var newTab map[string]any
	_ = json.NewDecoder(okNewResp.Body).Decode(&newTab)
	okNewResp.Body.Close()
	if okNewResp.StatusCode != http.StatusOK || newTab["id"] != "AI-HTTP-TAB-1" {
		t.Fatalf("PUT /json/new allowed got status=%d body=%+v", okNewResp.StatusCode, newTab)
	}
	if _, hasDevtools := newTab["devtoolsFrontendUrl"]; hasDevtools {
		t.Fatal("expected devtoolsFrontendUrl stripped from /json/new response")
	}

	// Oversized 4097-byte body and invalid non-empty body on POST /control/ai-tabs/close MUST be rejected.
	resp = doCtrl(http.MethodPost, "/control/ai-tabs/close", strings.Repeat(" ", 4097))
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST /control/ai-tabs/close status = %d, want 413", resp.StatusCode)
	}
	resp = doCtrl(http.MethodPost, "/control/ai-tabs/close", `{"unexpected":true}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid JSON POST /control/ai-tabs/close status = %d, want 400", resp.StatusCode)
	}

	resp = doCtrl(http.MethodPost, "/control/ai-tabs/close", "")
	var closeResp struct {
		Closed    int `json:"closed"`
		Remaining int `json:"remaining"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&closeResp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || closeResp.Closed != 1 || closeResp.Remaining != 0 {
		t.Fatalf("POST /control/ai-tabs/close got status=%d resp=%+v", resp.StatusCode, closeResp)
	}

	closedMu.Lock()
	defer closedMu.Unlock()
	if len(closedTargets) != 1 || closedTargets[0] != "AI-HTTP-TAB-1" {
		t.Fatalf("expected ONLY AI-HTTP-TAB-1 closed, got %v", closedTargets)
	}
}

func TestControlEndpointsRejectDuplicateKeysAndExpiredDecisionReturns410(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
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
			var res any = map[string]any{"ok": true}
			switch req.Method {
			case "Target.getTargets":
				res = map[string]any{
					"targetInfos": []proxy.TargetInfo{
						{TargetID: "T-exp", Type: "page", Title: "Example", URL: "https://example.com/"},
					},
				}
			case "Target.attachToTarget":
				res = map[string]any{"sessionId": "S-exp"}
			}
			resBytes, _ := json.Marshal(res)
			resp, _ := json.Marshal(proxy.Message{ID: req.ID, Result: resBytes, SessionID: req.SessionID})
			_ = conn.Write(context.Background(), websocket.MessageText, resp)
		}
	}))
	t.Cleanup(upstream.Close)

	askMode := policy.ModeAskRisky
	pol, err := policy.NewEngineWithMode(policy.Config{}, &askMode, false, policy.ModeAskRisky, "")
	if err != nil {
		t.Fatalf("NewEngineWithMode: %v", err)
	}
	aud, _ := audit.NewLogger("", 64)

	var clockMu sync.Mutex
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL:   "ws" + strings.TrimPrefix(upstream.URL, "http") + "/devtools/browser/up",
		UpstreamHTTPURL: upstream.URL,
		BrowserName:     "chrome",
		NoFocus:         true,
		Policy:          pol,
		Audit:           aud,
		ApprovalTimeout: 80 * time.Millisecond,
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
		t.Fatalf("proxy.Connect: %v", err)
	}
	t.Cleanup(func() { _ = prx.Close() })

	srv, err := server.New(server.Config{
		ListenAddr: "127.0.0.1:0",
		StateDir:   t.TempDir(),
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

	baseURL := "http://" + srv.Addr()
	doCtrl := func(method, path, body string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, baseURL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	// Duplicate JSON keys MUST fail with 400 on every control JSON endpoint.
	dupCases := []struct {
		path string
		body string
	}{
		{"/control/mode", `{"mode":"look_only","mode":"safe_assist"}`},
		{"/control/mode", `{"mode":"look_only","Mode":"safe_assist"}`},
		{"/control/readonly", `{"readonly":true,"readonly":false}`},
		{"/control/readonly", `{"readonly":true,"ReadOnly":false}`},
		{"/control/approvals/apr_1/decide", `{"decision":"deny","decision":"allow_once"}`},
		{"/control/approvals/grants/clear", `{"domain":"a.com","domain":"b.com"}`},
	}
	for _, tc := range dupCases {
		resp := doCtrl(http.MethodPost, tc.path, tc.body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST %s %s status = %d, want 400", tc.path, tc.body, resp.StatusCode)
		}
	}

	// Late HTTP decide after virtual clock passes ExpiresAt MUST return 410 Gone.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(ctx, "ws://"+srv.Addr()+"/devtools/browser", nil)
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	defer wsConn.CloseNow()

	_ = wsConn.Write(ctx, websocket.MessageText, []byte(`{"id":1,"method":"Target.attachToTarget","params":{"targetId":"T-exp","flatten":true}}`))
	_, _, _ = wsConn.Read(ctx)
	_ = wsConn.Write(ctx, websocket.MessageText, []byte(`{"id":2,"method":"Runtime.evaluate","sessionId":"S-exp","params":{"expression":"1"}}`))

	var approvalID string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pending, _ := prx.Approvals()
		if len(pending) == 1 {
			approvalID = pending[0].ID
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if approvalID == "" {
		t.Fatal("timed out waiting for pending approval")
	}

	clockMu.Lock()
	now = now.Add(150 * time.Millisecond)
	clockMu.Unlock()

	resp := doCtrl(http.MethodPost, "/control/approvals/"+approvalID+"/decide", `{"decision":"allow_once"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("late POST /control/approvals/%s/decide status = %d, want 410 Gone", approvalID, resp.StatusCode)
	}
}

func TestControlTestApprovalEndpoint_AuthDryRunAndZeroUpstreamTraffic(t *testing.T) {
	var (
		upMu      sync.Mutex
		upMethods []string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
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
			upMu.Lock()
			upMethods = append(upMethods, req.Method)
			upMu.Unlock()
			var res any = map[string]any{"ok": true}
			if req.Method == "Target.getTargets" {
				res = map[string]any{"targetInfos": []proxy.TargetInfo{}}
			}
			resBytes, _ := json.Marshal(res)
			resp, _ := json.Marshal(proxy.Message{ID: req.ID, Result: resBytes, SessionID: req.SessionID})
			_ = conn.Write(context.Background(), websocket.MessageText, resp)
		}
	}))
	t.Cleanup(upstream.Close)

	askMode := policy.ModeAskRisky
	pol, err := policy.NewEngineWithMode(policy.Config{}, &askMode, false, policy.ModeAskRisky, "")
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.NewLogger("", 64)
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()

	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL: "ws" + strings.TrimPrefix(upstream.URL, "http"),
		Policy:        pol,
		Audit:         aud,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := prx.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer prx.Close()

	srv, err := server.New(server.Config{ListenAddr: "127.0.0.1:0", Proxy: prx})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	defer func() { _ = srv.Shutdown(context.Background()) }()

	base := "http://" + srv.Addr()
	// 1. Unauthorized POST /control/test-approval must fail with 401.
	unauthResp, err := http.Post(base+"/control/test-approval", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth POST /control/test-approval = %d, want 401", unauthResp.StatusCode)
	}

	// 2. Authenticated POST /control/test-approval enqueues a dry-run approval and returns exact ID.
	req, _ := http.NewRequest(http.MethodPost, base+"/control/test-approval", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /control/test-approval status = %d, want 200", resp.StatusCode)
	}
	var payload struct {
		ApprovalID string                `json:"approval_id"`
		Approval   proxy.PendingApproval `json:"approval"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.ApprovalID == "" || payload.Approval.ID != payload.ApprovalID || payload.Approval.CanGrantSite {
		t.Fatalf("unexpected test-approval payload: %+v", payload)
	}

	// 3. Approving with Allow Once must NEVER send Runtime.evaluate upstream!
	decideReq, _ := http.NewRequest(http.MethodPost, base+"/control/approvals/"+payload.ApprovalID+"/decide", strings.NewReader(`{"decision":"allow_once"}`))
	decideReq.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	decideReq.Header.Set("Content-Type", "application/json")
	decideResp, err := http.DefaultClient.Do(decideReq)
	if err != nil {
		t.Fatal(err)
	}
	decideResp.Body.Close()
	if decideResp.StatusCode != http.StatusOK {
		t.Fatalf("decide allow_once status = %d, want 200", decideResp.StatusCode)
	}

	upMu.Lock()
	for _, m := range upMethods {
		if m == "Runtime.evaluate" {
			upMu.Unlock()
			t.Fatalf("dry-run test approval forwarded Runtime.evaluate upstream! methods=%v", upMethods)
		}
	}
	upMu.Unlock()

	// 4. GET /control/status includes non-empty instance_id matching srv.InstanceID().
	stReq, _ := http.NewRequest(http.MethodGet, base+"/control/status", nil)
	stReq.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	stResp, err := http.DefaultClient.Do(stReq)
	if err != nil {
		t.Fatal(err)
	}
	defer stResp.Body.Close()
	var stBody struct {
		InstanceID              string `json:"instance_id"`
		DecisionInstanceBinding bool   `json:"decision_instance_binding"`
	}
	if err := json.NewDecoder(stResp.Body).Decode(&stBody); err != nil {
		t.Fatal(err)
	}
	if stBody.InstanceID == "" || stBody.InstanceID != srv.InstanceID() || !stBody.DecisionInstanceBinding {
		t.Fatalf("expected status instance_id=%q and decision_instance_binding=true, got %+v", srv.InstanceID(), stBody)
	}

	// 5. POST /control/test-guard (R2 P1 #1 + P2 #4): auth check + atomic server-side self-test across all 3 modes with ZERO upstream mutations!
	unauthGuard, err := http.Post(base+"/control/test-guard", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	unauthGuard.Body.Close()
	if unauthGuard.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth POST /control/test-guard = %d, want 401", unauthGuard.StatusCode)
	}

	callTestGuard := func() proxy.GuardSelfTestResult {
		t.Helper()
		gReq, _ := http.NewRequest(http.MethodPost, base+"/control/test-guard", strings.NewReader("{}"))
		gReq.Header.Set("Authorization", "Bearer "+srv.ControlToken())
		gResp, err := http.DefaultClient.Do(gReq)
		if err != nil {
			t.Fatalf("POST /control/test-guard: %v", err)
		}
		defer gResp.Body.Close()
		if gResp.StatusCode != http.StatusOK {
			t.Fatalf("POST /control/test-guard status = %d, want 200", gResp.StatusCode)
		}
		var out proxy.GuardSelfTestResult
		if err := json.NewDecoder(gResp.Body).Decode(&out); err != nil {
			t.Fatalf("decode /control/test-guard: %v", err)
		}
		return out
	}

	setMode := func(m string) {
		t.Helper()
		mReq, _ := http.NewRequest(http.MethodPost, base+"/control/mode", strings.NewReader(`{"mode":"`+m+`"}`))
		mReq.Header.Set("Authorization", "Bearer "+srv.ControlToken())
		mResp, err := http.DefaultClient.Do(mReq)
		if err != nil {
			t.Fatalf("POST /control/mode(%s): %v", m, err)
		}
		mResp.Body.Close()
		if mResp.StatusCode != http.StatusOK {
			t.Fatalf("POST /control/mode(%s) status = %d, want 200", m, mResp.StatusCode)
		}
	}

	// 5a. Ask on Risky -> returns issuing instance_id + dry-run approval_id (dry_run=true), rejects wrong instance_id on decide (409), never forwards upstream.
	askGuard := callTestGuard()
	if askGuard.InstanceID != srv.InstanceID() || askGuard.Mode != policy.ModeAskRisky || askGuard.ApprovalID == "" || askGuard.Approval == nil || askGuard.Approval.CanGrantSite || !askGuard.Approval.DryRun {
		t.Fatalf("unexpected ask_risky /control/test-guard result: %+v", askGuard)
	}
	wrongInstReq, _ := http.NewRequest(http.MethodPost, base+"/control/approvals/"+askGuard.ApprovalID+"/decide", strings.NewReader(`{"decision":"allow_once","instance_id":"wrong-instance"}`))
	wrongInstReq.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	wrongInstResp, err := http.DefaultClient.Do(wrongInstReq)
	if err != nil {
		t.Fatal(err)
	}
	wrongInstResp.Body.Close()
	if wrongInstResp.StatusCode != http.StatusConflict {
		t.Fatalf("decide with wrong instance_id status = %d, want 409", wrongInstResp.StatusCode)
	}

	decReq2, _ := http.NewRequest(http.MethodPost, base+"/control/approvals/"+askGuard.ApprovalID+"/decide", strings.NewReader(`{"decision":"allow_once","instance_id":"`+srv.InstanceID()+`"}`))
	decReq2.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	decResp2, err := http.DefaultClient.Do(decReq2)
	if err != nil {
		t.Fatal(err)
	}
	decResp2.Body.Close()
	if decResp2.StatusCode != http.StatusOK {
		t.Fatalf("decide with matching instance_id status = %d, want 200", decResp2.StatusCode)
	}

	// 5b. Look Only -> blocked by read-only policy with typed category & exact tested_method, never forwards Runtime.evaluate upstream.
	setMode("look_only")
	lookGuard := callTestGuard()
	if lookGuard.InstanceID != srv.InstanceID() ||
		lookGuard.Mode != policy.ModeLookOnly ||
		!lookGuard.BlockedCheck ||
		lookGuard.TestedMethod != "Runtime.evaluate" ||
		lookGuard.DenialCategory != proxy.GuardDenialReadOnlyMode ||
		!proxy.IsReadOnlyDenyReasonForMethod("Runtime.evaluate", lookGuard.DenyReason) {
		t.Fatalf("unexpected look_only /control/test-guard result: %+v", lookGuard)
	}

	// 5c. Safe Assist -> blocked by domain policy with typed category & exact tested_method, never forwards Page.navigate upstream.
	setMode("safe_assist")
	safeGuard := callTestGuard()
	if safeGuard.InstanceID != srv.InstanceID() ||
		safeGuard.Mode != policy.ModeSafeAssist ||
		!safeGuard.BlockedCheck ||
		safeGuard.TestedMethod != "Page.navigate" ||
		safeGuard.DenialCategory != proxy.GuardDenialDomainPolicy ||
		!proxy.IsProtectedSiteDenyReason(safeGuard.DenyReason) {
		t.Fatalf("unexpected safe_assist /control/test-guard result: %+v", safeGuard)
	}

	upMu.Lock()
	for _, m := range upMethods {
		if m == "Runtime.evaluate" || m == "Page.navigate" {
			upMu.Unlock()
			t.Fatalf("/control/test-guard forwarded mutating method %q upstream! methods=%v", m, upMethods)
		}
	}
	upMu.Unlock()
}

// TestPR27_R2_P1_JSONNewFallbackBlockedWhenFullAccessEndsOrExpires verifies the full HTTP
// /json/new fallback path (upstream /json/new fails -> fallback to CreateAITabForGen):
// when Temporary Full Access over base Look Only is ended ("End now") or expires via the
// server-side clock while /json/new is transitioning to fallback, the server MUST return
// HTTP 403 Forbidden and send ZERO Target.createTarget requests upstream.
func TestPR27_R2_P1_JSONNewFallbackBlockedWhenFullAccessEndsOrExpires(t *testing.T) {
	for _, tc := range []struct {
		name         string
		triggerClose func(t *testing.T, prx *proxy.Proxy, advanceClock func(time.Duration))
	}{
		{
			name: "manual_end_now",
			triggerClose: func(t *testing.T, prx *proxy.Proxy, _ func(time.Duration)) {
				if !prx.DisableFullAccess("manual_end") {
					t.Fatal("expected DisableFullAccess to end active full access")
				}
			},
		},
		{
			name: "timer_expiry",
			triggerClose: func(t *testing.T, prx *proxy.Proxy, advanceClock func(time.Duration)) {
				advanceClock(6 * time.Minute)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var clockMu sync.Mutex
			now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
			clockFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return now
			}
			advanceClock := func(d time.Duration) {
				clockMu.Lock()
				now = now.Add(d)
				clockMu.Unlock()
			}

			var prx *proxy.Proxy
			var upMu sync.Mutex
			var upMethods []string

			mux := http.NewServeMux()
			mux.HandleFunc("/json/new", func(w http.ResponseWriter, r *http.Request) {
				// Simulate End now / expiry happening right before upstream /json/new returns 404
				// and triggers the server's CreateAITabForGen fallback path.
				tc.triggerClose(t, prx, advanceClock)
				http.NotFound(w, r)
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
					var req struct {
						ID     json.RawMessage `json:"id"`
						Method string          `json:"method"`
					}
					if json.Unmarshal(data, &req) != nil {
						continue
					}
					upMu.Lock()
					upMethods = append(upMethods, req.Method)
					upMu.Unlock()
					var res any = map[string]any{}
					if req.Method == "Target.getTargets" {
						res = map[string]any{"targetInfos": []any{
							map[string]any{"targetId": "t-1", "type": "page", "url": "https://example.com/", "title": "Example"},
						}}
					} else if req.Method == "Target.createTarget" {
						res = map[string]any{"targetId": "t-leaked"}
					}
					rawRes, _ := json.Marshal(res)
					resp, _ := json.Marshal(map[string]any{"id": req.ID, "result": json.RawMessage(rawRes)})
					_ = conn.Write(r.Context(), websocket.MessageText, resp)
				}
			})
			upSrv := httptest.NewServer(mux)
			defer upSrv.Close()

			eng, err := policy.NewEngine(policy.Config{}, false, "")
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			_, _ = eng.SetMode(policy.ModeLookOnly)

			aud, err := audit.NewLogger(filepath.Join(t.TempDir(), "audit.jsonl"), 128)
			if err != nil {
				t.Fatalf("NewLogger: %v", err)
			}
			defer aud.Close()

			wsURL := "ws" + strings.TrimPrefix(upSrv.URL, "http") + "/devtools/browser/test"
			prx, err = proxy.New(proxy.Options{
				UpstreamWSURL:   wsURL,
				UpstreamHTTPURL: upSrv.URL,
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
			defer prx.Close()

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
			defer func() { _ = srv.Shutdown(context.Background()) }()

			if _, err := prx.EnableFullAccess(5); err != nil {
				t.Fatalf("EnableFullAccess: %v", err)
			}

			req, _ := http.NewRequest(http.MethodPut, "http://"+srv.Addr()+"/json/new?https://example.com/fallback", nil)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("PUT /json/new: %v", err)
			}
			resp.Body.Close()

			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("PUT /json/new fallback status = %d, want 403 Forbidden", resp.StatusCode)
			}
			upMu.Lock()
			defer upMu.Unlock()
			for _, m := range upMethods {
				if m == "Target.createTarget" {
					t.Fatalf("SECURITY BUG: /json/new fallback forwarded Target.createTarget upstream after %s! calls=%v", tc.name, upMethods)
				}
			}
		})
	}
}

func TestControlAuditDecisionDenyAndStatusDeniedCount(t *testing.T) {
	eng, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	aud, err := audit.NewLogger("", 8)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	defer aud.Close()

	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL: "ws://127.0.0.1:1/devtools/browser/unused",
		Policy:        eng,
		Audit:         aud,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer prx.Close()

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
	defer func() { _ = srv.Shutdown(context.Background()) }()

	aud.Record(audit.Entry{
		ClientID: "c-1",
		Method:   "Target.attachToTarget",
		Host:     "mail.google.com",
		Decision: audit.DecisionDeny,
		Reason:   "blocked by domain policy",
	})
	aud.Record(audit.Entry{
		ClientID: "c-1",
		Method:   "Runtime.evaluate",
		Host:     "docs.google.com",
		Decision: audit.DecisionDeny,
		Reason:   "denied_by_user",
	})
	for i := 0; i < 20; i++ {
		aud.Record(audit.Entry{
			ClientID: "c-1",
			Method:   "DOM.getDocument",
			Host:     "docs.google.com",
			Decision: audit.DecisionAllow,
		})
	}

	baseURL := "http://" + srv.Addr()
	doControlGet := func(path string) *http.Response {
		req, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
		if err != nil {
			t.Fatalf("NewRequest(%s): %v", path, err)
		}
		req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		return resp
	}

	// 1. /control/status exposes denied_count alongside audit_count.
	stResp := doControlGet("/control/status")
	defer stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("/control/status status = %d, want 200", stResp.StatusCode)
	}
	var stBody struct {
		AuditCount  int64 `json:"audit_count"`
		DeniedCount int64 `json:"denied_count"`
	}
	if err := json.NewDecoder(stResp.Body).Decode(&stBody); err != nil {
		t.Fatalf("decode /control/status: %v", err)
	}
	if stBody.AuditCount != 22 || stBody.DeniedCount != 2 {
		t.Fatalf("status counts = (%d, %d), want (22, 2)", stBody.AuditCount, stBody.DeniedCount)
	}

	// 2. Default /control/audit?tail=5 only sees latest allowed entries, but includes denied total.
	allResp := doControlGet("/control/audit?tail=5")
	defer allResp.Body.Close()
	var allBody struct {
		Total   int64         `json:"total"`
		Denied  int64         `json:"denied"`
		Entries []audit.Entry `json:"entries"`
	}
	if err := json.NewDecoder(allResp.Body).Decode(&allBody); err != nil {
		t.Fatalf("decode /control/audit: %v", err)
	}
	if allBody.Total != 22 || allBody.Denied != 2 || len(allBody.Entries) != 5 {
		t.Fatalf("unexpected /control/audit response: total=%d denied=%d entries=%d", allBody.Total, allBody.Denied, len(allBody.Entries))
	}

	// 3. /control/audit?tail=10&decision=deny returns the specific denied entries despite allowed flood.
	denyResp := doControlGet("/control/audit?tail=10&decision=deny")
	defer denyResp.Body.Close()
	if denyResp.StatusCode != http.StatusOK {
		t.Fatalf("/control/audit?decision=deny status = %d, want 200", denyResp.StatusCode)
	}
	var denyBody struct {
		Total   int64         `json:"total"`
		Denied  int64         `json:"denied"`
		Entries []audit.Entry `json:"entries"`
	}
	if err := json.NewDecoder(denyResp.Body).Decode(&denyBody); err != nil {
		t.Fatalf("decode /control/audit?decision=deny: %v", err)
	}
	if denyBody.Denied != 2 || len(denyBody.Entries) != 2 {
		t.Fatalf("unexpected denied audit response: %+v", denyBody)
	}
	if denyBody.Entries[0].Host != "mail.google.com" || denyBody.Entries[1].Host != "docs.google.com" {
		t.Fatalf("unexpected denied entries: %+v", denyBody.Entries)
	}

	// 4. Invalid decision filter fails closed with 400.
	badResp := doControlGet("/control/audit?decision=bogus")
	defer badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("/control/audit?decision=bogus status = %d, want 400", badResp.StatusCode)
	}
}
