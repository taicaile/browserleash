package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
	"github.com/taicaile/browserleash/internal/updater"
	"github.com/taicaile/browserleash/internal/version"
)

func TestCLIVersionAndMCPConfig(t *testing.T) {
	origVer, origCommit, origDate := version.Version, version.Commit, version.BuildDate
	t.Cleanup(func() {
		version.Version, version.Commit, version.BuildDate = origVer, origCommit, origDate
	})
	version.Version = "0.2.0"
	version.Commit = "abc1234"
	version.BuildDate = "2026-06-01T00:00:00Z"

	var out, errBuf bytes.Buffer
	if err := run([]string{"version"}, &out, &errBuf); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "browserleash v0.2.0") || !strings.Contains(got, "abc1234") || !strings.Contains(got, "2026-06-01T00:00:00Z") {
		t.Fatalf("unexpected version output: %q", got)
	}

	out.Reset()
	if err := run([]string{"--version", "--short"}, &out, &errBuf); err != nil {
		t.Fatalf("--version --short failed: %v", err)
	}
	if strings.TrimSpace(out.String()) != "v0.2.0" {
		t.Fatalf("unexpected --short output: %q", out.String())
	}

	out.Reset()
	if err := run([]string{"version", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("version --json failed: %v", err)
	}
	var verInfo version.Info
	if err := json.Unmarshal(out.Bytes(), &verInfo); err != nil {
		t.Fatalf("unmarshal version --json: %v (raw=%q)", err, out.String())
	}
	if verInfo.Version != "0.2.0" || verInfo.Commit != "abc1234" || verInfo.BuildDate != "2026-06-01T00:00:00Z" {
		t.Fatalf("unexpected version --json payload: %+v", verInfo)
	}

	out.Reset()
	if err := run([]string{"mcp-config", "--client", "all", "--url", "http://127.0.0.1:9333"}, &out, &errBuf); err != nil {
		t.Fatalf("mcp-config failed: %v", err)
	}
	s := out.String()
	for _, want := range []string{"chrome-devtools-mcp@latest", "--browserUrl", "Claude Code", "Codex", "Gemini CLI (~/.gemini/settings.json)", "Cursor"} {
		if !strings.Contains(s, want) {
			t.Fatalf("mcp-config output missing %q:\n%s", want, s)
		}
	}

	out.Reset()
	if err := run([]string{"mcp-config", "--client", "gemini", "--url", "http://127.0.0.1:9333"}, &out, &errBuf); err != nil {
		t.Fatalf("mcp-config --client gemini failed: %v", err)
	}
	if !strings.Contains(out.String(), "Gemini CLI (~/.gemini/settings.json)") || !strings.Contains(out.String(), `"mcpServers"`) {
		t.Fatalf("unexpected gemini mcp-config output:\n%s", out.String())
	}

	// Verify --chrome-ws and --chrome-url validation in `up`.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"up", "--chrome-ws", "ws://127.0.0.1:9222/devtools/browser/a", "--chrome-url", "http://127.0.0.1:9222"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "at most one") {
		t.Fatalf("expected conflicting --chrome-ws/--chrome-url error, got %v", err)
	}
	if err := run([]string{"up", "--chrome-ws", "http://127.0.0.1:9222"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "ws://") {
		t.Fatalf("expected --chrome-ws scheme error, got %v", err)
	}
	if err := run([]string{"up", "--chrome-url", "ws://127.0.0.1:9222/devtools/browser/a"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "http://") {
		t.Fatalf("expected --chrome-url scheme error, got %v", err)
	}

	// P1 #1 regression: CLI errors must NEVER disclose credentials, path tokens, or query secrets
	// (including commas, brackets, literal quotes in query strings, and opaque URLs without //).
	secretCases := [][]string{
		{"up", "--chrome-ws", "ws://admin:DUMMY_PASS@127.0.0.1:badport/t/DUMMY_SECRET/devtools/browser/demo?token=DUMMY_TOKEN"},
		{"up", "--chrome-url", "http://admin:DUMMY_PASS@127.0.0.1:badport/t/DUMMY_SECRET?token=DUMMY_TOKEN"},
		{"up", "--chrome-ws", "ws://[::1]:1/t/DUMMY_SECRET/devtools/browser/demo?token=DUMMY_TOKEN", "--connect-timeout", "500ms"},
		{"up", "--chrome-ws", "ws://[::1]:1/t/DUMMY_PATH/devtools/browser/demo?fields=a,b&token=DUMMY_TOKEN", "--connect-timeout", "500ms"},
		{"up", "--chrome-ws", "ws://127.0.0.1:1/t/DUMMY_PATH/devtools/browser/demo?ids[]=abc&token=DUMMY_TOKEN", "--connect-timeout", "500ms"},
		{"up", "--chrome-ws", `ws://[::1]:1/t/DUMMY_PATH/devtools/browser/demo?fields="a,b"&token=DUMMY_TOKEN`, "--connect-timeout", "500ms"},
		{"up", "--chrome-ws", `ws://127.0.0.1:1/devtools/browser/demo?launch={"headless":true}&token=DUMMY_TOKEN`, "--connect-timeout", "500ms"},
		{"up", "--chrome-ws", "ws:dummy:DUMMY_PASS@127.0.0.1:1/t/DUMMY_PATH?token=DUMMY_TOKEN"},
	}
	for _, args := range secretCases {
		out.Reset()
		errBuf.Reset()
		err := run(args, &out, &errBuf)
		if err == nil {
			t.Fatalf("expected error for %v", args)
		}
		combined := out.String() + "\n" + errBuf.String() + "\n" + err.Error()
		for _, marker := range []string{"DUMMY_PASS", "DUMMY_PATH", "DUMMY_SECRET", "DUMMY_TOKEN", "headless"} {
			if strings.Contains(combined, marker) {
				t.Fatalf("CLI output for %v leaked %q: %q", args, marker, combined)
			}
		}
	}

	// P2 #2 regression: CLI approval wait is bounded by --connect-timeout.
	hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(5 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer hangSrv.Close()

	out.Reset()
	errBuf.Reset()
	start := time.Now()
	hangWS := "ws" + strings.TrimPrefix(hangSrv.URL, "http") + "/devtools/browser/hang"
	err := run([]string{"up", "--chrome-ws", hangWS, "--connect-timeout", "150ms", "--state-dir", t.TempDir()}, &out, &errBuf)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "timed out") {
		t.Fatalf("expected bounded connect timeout error, got err=%v (elapsed=%v)", err, elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("CLI approval wait took %v despite --connect-timeout 150ms", elapsed)
	}
}

func TestCLICheckUpdate(t *testing.T) {
	origFactory := newUpdateChecker
	t.Cleanup(func() {
		newUpdateChecker = origFactory
	})

	t.Run("update_available", func(t *testing.T) {
		var gotUA string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotUA = r.Header.Get("User-Agent")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"tag_name": "v0.3.0",
				"html_url": "https://github.com/taicaile/browserleash/releases/tag/v0.3.0",
				"draft": false,
				"prerelease": false
			}`))
		}))
		defer srv.Close()

		newUpdateChecker = func() *updater.Checker {
			return &updater.Checker{
				Endpoint:       srv.URL,
				CurrentVersion: "0.2.0",
				HTTPClient:     srv.Client(),
			}
		}

		var out, errBuf bytes.Buffer
		if err := run([]string{"check-update"}, &out, &errBuf); err != nil {
			t.Fatalf("check-update failed: %v", err)
		}
		got := out.String()
		for _, want := range []string{
			"Update available: v0.2.0 -> v0.3.0",
			"https://github.com/taicaile/browserleash/releases/tag/v0.3.0",
			"brew upgrade browserleash",
			"brew upgrade --cask browserleash",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("check-update output missing %q:\n%s", want, got)
			}
		}
		if gotUA != updater.UserAgent {
			t.Fatalf("expected versionless User-Agent %q, got %q", updater.UserAgent, gotUA)
		}
	})

	t.Run("up_to_date_and_json", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"tag_name": "v0.2.0",
				"html_url": "https://github.com/taicaile/browserleash/releases/tag/v0.2.0"
			}`))
		}))
		defer srv.Close()

		newUpdateChecker = func() *updater.Checker {
			return &updater.Checker{
				Endpoint:       srv.URL,
				CurrentVersion: "0.2.0",
				HTTPClient:     srv.Client(),
			}
		}

		var out, errBuf bytes.Buffer
		if err := run([]string{"check-update"}, &out, &errBuf); err != nil {
			t.Fatalf("check-update failed: %v", err)
		}
		if !strings.Contains(out.String(), "up to date (v0.2.0)") {
			t.Fatalf("unexpected up-to-date output: %q", out.String())
		}

		out.Reset()
		if err := run([]string{"check-update", "--json"}, &out, &errBuf); err != nil {
			t.Fatalf("check-update --json failed: %v", err)
		}
		var res updater.Result
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal check-update --json: %v", err)
		}
		if res.Status != updater.StatusUpToDate || res.CurrentVersion != "0.2.0" {
			t.Fatalf("unexpected JSON result: %+v", res)
		}
	})

	t.Run("no_releases", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		}))
		defer srv.Close()

		newUpdateChecker = func() *updater.Checker {
			return &updater.Checker{
				Endpoint:       srv.URL,
				CurrentVersion: "0.2.0",
				HTTPClient:     srv.Client(),
			}
		}

		var out, errBuf bytes.Buffer
		if err := run([]string{"check-update"}, &out, &errBuf); err != nil {
			t.Fatalf("check-update 404 failed: %v", err)
		}
		if !strings.Contains(out.String(), "No public releases published yet") {
			t.Fatalf("unexpected no-releases output: %q", out.String())
		}
	})

	t.Run("error_returns_nonzero", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()

		newUpdateChecker = func() *updater.Checker {
			return &updater.Checker{
				Endpoint:       srv.URL,
				CurrentVersion: "0.2.0",
				HTTPClient:     srv.Client(),
			}
		}

		var out, errBuf bytes.Buffer
		err := run([]string{"check-update"}, &out, &errBuf)
		if err == nil || !strings.Contains(err.Error(), "rate limit") {
			t.Fatalf("expected rate limit error, got %v", err)
		}
	})

	t.Run("custom_timeout_propagates_to_http_client", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(80 * time.Millisecond):
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{
					"tag_name": "v0.3.0",
					"html_url": "https://github.com/taicaile/browserleash/releases/tag/v0.3.0"
				}`))
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()

		newUpdateChecker = func() *updater.Checker {
			shortClient := srv.Client()
			shortClient.Timeout = 20 * time.Millisecond
			return &updater.Checker{
				Endpoint:       srv.URL,
				CurrentVersion: "0.2.0",
				HTTPClient:     shortClient,
			}
		}

		var out, errBuf bytes.Buffer
		if err := run([]string{"check-update", "--timeout", "500ms"}, &out, &errBuf); err != nil {
			t.Fatalf("expected --timeout 500ms to override shorter default HTTPClient timeout, got: %v", err)
		}
		if !strings.Contains(out.String(), "Update available: v0.2.0 -> v0.3.0") {
			t.Fatalf("unexpected output: %q", out.String())
		}

		out.Reset()
		err := run([]string{"check-update", "--timeout", "20ms"}, &out, &errBuf)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "timed out") {
			t.Fatalf("expected timeout error for --timeout 20ms, got %v", err)
		}
	})
}

func TestCLIControlSubcommands(t *testing.T) {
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
			_ = json.Unmarshal(data, &req)
			resp, _ := json.Marshal(proxy.Message{ID: req.ID, Result: json.RawMessage(`{"targetInfos":[]}`)})
			_ = conn.Write(context.Background(), websocket.MessageText, resp)
		}
	}))
	defer upstream.Close()

	pol, _ := policy.NewEngine(policy.Config{}, false, "")
	aud, _ := audit.NewLogger("", 64)
	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL:   "ws" + strings.TrimPrefix(upstream.URL, "http"),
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
	defer prx.Close()

	stateDir := t.TempDir()
	srv, err := server.New(server.Config{
		ListenAddr: "127.0.0.1:0",
		StateDir:   stateDir,
		Proxy:      prx,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("server.Listen: %v", err)
	}
	go func() { _ = srv.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	var out, errBuf bytes.Buffer

	// status --json
	if err := run([]string{"status", "--state-dir", stateDir, "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("status failed: %v", err)
	}
	if !strings.Contains(out.String(), `"upstream_connected": true`) {
		t.Fatalf("unexpected status JSON: %s", out.String())
	}

	// lock
	out.Reset()
	if err := run([]string{"lock", "--state-dir", stateDir}, &out, &errBuf); err != nil {
		t.Fatalf("lock failed: %v", err)
	}
	if !strings.Contains(out.String(), "LOCKED") {
		t.Fatalf("unexpected lock output: %s", out.String())
	}

	// unlock
	out.Reset()
	if err := run([]string{"unlock", "--state-dir", stateDir}, &out, &errBuf); err != nil {
		t.Fatalf("unlock failed: %v", err)
	}
	if !strings.Contains(out.String(), "UNLOCKED") {
		t.Fatalf("unexpected unlock output: %s", out.String())
	}

	// readonly on (positional before --state-dir)
	out.Reset()
	if err := run([]string{"readonly", "on", "--state-dir", stateDir}, &out, &errBuf); err != nil {
		t.Fatalf("readonly on failed: %v", err)
	}
	if !strings.Contains(out.String(), "ON") {
		t.Fatalf("unexpected readonly on output: %s", out.String())
	}

	// readonly off (--state-dir before positional)
	out.Reset()
	if err := run([]string{"readonly", "--state-dir", stateDir, "off"}, &out, &errBuf); err != nil {
		t.Fatalf("readonly off failed: %v", err)
	}
	if !strings.Contains(out.String(), "OFF") {
		t.Fatalf("unexpected readonly off output: %s", out.String())
	}

	// readonly invalid mode fails cleanly
	out.Reset()
	if err := run([]string{"readonly", "invalid", "--state-dir", stateDir}, &out, &errBuf); err == nil {
		t.Fatal("expected error for invalid readonly mode")
	}

	// mode ask_risky
	out.Reset()
	if err := run([]string{"mode", "ask_risky", "--state-dir", stateDir}, &out, &errBuf); err != nil {
		t.Fatalf("mode ask_risky failed: %v", err)
	}
	if !strings.Contains(out.String(), "ask_risky") {
		t.Fatalf("unexpected mode output: %s", out.String())
	}

	// status human output includes Mode, Pending Approvals, Active Grants, AI Tabs
	out.Reset()
	if err := run([]string{"status", "--state-dir", stateDir}, &out, &errBuf); err != nil {
		t.Fatalf("status human failed: %v", err)
	}
	for _, want := range []string{"Mode:", "ask_risky", "Pending Approvals:", "Active Grants:", "AI Tabs:"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("expected status output to contain %q, got:\n%s", want, out.String())
		}
	}

	// close-tabs
	out.Reset()
	if err := run([]string{"close-tabs", "--state-dir", stateDir}, &out, &errBuf); err != nil {
		t.Fatalf("close-tabs failed: %v", err)
	}
	if !strings.Contains(out.String(), "Closed 0 AI-created tab(s)") {
		t.Fatalf("unexpected close-tabs output: %s", out.String())
	}

	// up --mode=invalid, --mode="", and --mode="   " all fail closed before discovery
	for _, badArgs := range [][]string{
		{"up", "--mode=invalid"},
		{"up", "--mode", ""},
		{"up", "--mode", "   "},
		{"up", "--mode="},
	} {
		out.Reset()
		if err := run(badArgs, &out, &errBuf); err == nil {
			t.Fatalf("expected error for invalid CLI args %v", badArgs)
		}
	}

	// audit --tail 10 --json
	out.Reset()
	if err := run([]string{"audit", "--state-dir", stateDir, "--tail", "10", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("audit failed: %v", err)
	}
	if !strings.Contains(out.String(), "Control.lock") || !strings.Contains(out.String(), "Control.unlock") || !strings.Contains(out.String(), "control_readonly") {
		t.Fatalf("unexpected audit output: %s", out.String())
	}
}

func TestCLIMCPConfigTokenRedaction(t *testing.T) {
	stateDir := t.TempDir()
	const secret = "super-secret-client-token-xyz"
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          1234,
		ListenAddr:   "127.0.0.1:9333",
		ControlToken: "ctrl",
		RequireToken: true,
		ClientToken:  secret,
	}); err != nil {
		t.Fatalf("WriteState: %v", err)
	}

	var out, errBuf bytes.Buffer
	if err := run([]string{"mcp-config", "--client", "cursor", "--state-dir", stateDir}, &out, &errBuf); err != nil {
		t.Fatalf("mcp-config default failed: %v", err)
	}
	if strings.Contains(out.String(), secret) || !strings.Contains(out.String(), "<YOUR_TOKEN>") {
		t.Fatalf("expected token redacted by default, got:\n%s", out.String())
	}

	out.Reset()
	if err := run([]string{"mcp-config", "--client", "cursor", "--state-dir", stateDir, "--show-token"}, &out, &errBuf); err != nil {
		t.Fatalf("mcp-config --show-token failed: %v", err)
	}
	if !strings.Contains(out.String(), "/t/"+secret) {
		t.Fatalf("expected token shown with --show-token, got:\n%s", out.String())
	}
}
