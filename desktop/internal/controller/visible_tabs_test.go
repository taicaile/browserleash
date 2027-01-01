package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/desktop/internal/platform"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
)

func TestControllerVisibleTabsAndFocusConnectedBrowser(t *testing.T) {
	var (
		mu             sync.Mutex
		activatedIDs   []string
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"Browser":              "Chrome/136.0.0.0",
			"Protocol-Version":     "1.3",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/pr26",
		})
	})
	mux.HandleFunc("/devtools/browser/pr26", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		for {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			var msg struct {
				ID     int64          `json:"id"`
				Method string         `json:"method"`
				Params map[string]any `json:"params"`
			}
			_ = json.Unmarshal(data, &msg)
			var result any = map[string]any{}
			switch msg.Method {
			case "Browser.getVersion":
				result = map[string]any{"protocolVersion": "1.3", "product": "Chrome/136.0.0.0"}
			case "Target.getTargets":
				result = map[string]any{
					"targetInfos": []map[string]any{
						{"targetId": "p-bank", "type": "page", "title": "Chase Secret", "url": "https://secure.chase.com/dashboard"},
						{"targetId": "p-gh", "type": "page", "title": "PR #26 \u202eSpoof", "url": "https://github.com/taicaile/browserleash?token=xyz"},
						{"targetId": "p-docs", "type": "page", "title": "Go Docs", "url": "https://pkg.go.dev/net/http"},
					},
				}
			case "Target.activateTarget":
				tid, _ := msg.Params["targetId"].(string)
				mu.Lock()
				activatedIDs = append(activatedIDs, tid)
				mu.Unlock()
			}
			resp, _ := json.Marshal(map[string]any{"id": msg.ID, "result": result})
			if err := conn.Write(r.Context(), websocket.MessageText, resp); err != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	stateDir := t.TempDir()
	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(_ context.Context, _ discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				HTTPBaseURL: srv.URL,
				WSURL:       "ws" + strings.TrimPrefix(srv.URL, "http") + "/devtools/browser/pr26",
				Browser:     "chrome",
				Source:      discovery.SourceDevToolsActivePort,
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	ctx := context.Background()

	// 1. Disconnected FocusConnectedBrowser fails cleanly with a friendly message.
	if _, err := ctrl.FocusConnectedBrowser(ctx); err == nil || !strings.Contains(strings.ToLower(err.Error()), "connect your browser") {
		t.Fatalf("FocusConnectedBrowser while stopped = %v, want friendly connect error", err)
	}

	// 2. Connect embedded proxy -> zero automatic focus calls, sanitized VisibleTabsList matches counts atomically.
	snap, err := ctrl.StartProxyWithTarget(ctx, "chrome", 0)
	if err != nil {
		t.Fatalf("StartProxyWithTarget: %v", err)
	}
	if !snap.VisibleTabsAvailable || snap.VisibleTabs == nil || snap.HiddenTabs == nil {
		t.Fatalf("expected VisibleTabsAvailable and tab counts on connected snapshot: %+v", snap)
	}
	if *snap.VisibleTabs != 2 || *snap.HiddenTabs != 1 || len(snap.VisibleTabsList) != 2 {
		t.Fatalf("tab snapshot mismatch: visible=%d hidden=%d list=%+v", *snap.VisibleTabs, *snap.HiddenTabs, snap.VisibleTabsList)
	}
	for _, tab := range snap.VisibleTabsList {
		if strings.Contains(tab.Host, "chase") || strings.Contains(tab.Title, "Chase") || strings.Contains(tab.Title, "\u202e") || strings.Contains(tab.Host, "token") {
			t.Fatalf("sanitization/privacy violation in VisibleTabsList: %+v", tab)
		}
	}

	mu.Lock()
	autoFocusCount := len(activatedIDs)
	mu.Unlock()
	if autoFocusCount != 0 {
		t.Fatalf("expected 0 automatic Target.activateTarget calls on connect, got %d", autoFocusCount)
	}

	// 3. Explicit FocusConnectedBrowser activates an allowed page target (never p-bank)
	//    and returns a concise message without repeating raw huge hostnames.
	res, err := ctrl.FocusConnectedBrowser(ctx)
	if err != nil {
		t.Fatalf("FocusConnectedBrowser: %v", err)
	}
	if !res.Focused || res.Host == "" || strings.Contains(res.Host, "chase") {
		t.Fatalf("unexpected FocusBrowserResult: %+v", res)
	}
	if res.Message != "Brought Chrome window to front." {
		t.Fatalf("FocusBrowserResult.Message = %q, want concise %q", res.Message, "Brought Chrome window to front.")
	}
	mu.Lock()
	gotActivated := append([]string(nil), activatedIDs...)
	mu.Unlock()
	if len(gotActivated) != 1 || gotActivated[0] == "p-bank" {
		t.Fatalf("Target.activateTarget calls = %v, want single allowed page", gotActivated)
	}
}

func TestControllerExternalCLIVisibleTabsSanitizationAndFriendlyFocusError(t *testing.T) {
	const ctrlTok = "tok_ext_ctrl_secret_987654321"
	const cliTok = "tok_ext_cli_secret_123456789"

	extPID := os.Getpid() + 100000
	extMux := http.NewServeMux()
	extMux.HandleFunc("/control/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ctrlTok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":                   "0.2.0",
			"instance_id":               "ext_inst_pr26",
			"decision_instance_binding": true,
			"pid":                       extPID,
			"listen_addr":               r.Host,
			"upstream_ws_url":           "ws://127.0.0.1:9222/devtools/browser/ext",
			"upstream_http_url":         "http://127.0.0.1:9222",
			"browser":                   "chrome",
			"upstream_connected":        true,
			"locked":                    false,
			"mode":                      "look_only",
			"readonly":                  true,
			"visible_tabs":              3,
			"hidden_tabs":               1,
			"visible_tabs_list": []proxy.VisibleTabSummary{
				{Host: "https://github.com/secret?t=" + ctrlTok, Title: "Repo \u202e" + cliTok},
				{Host: "docs.example.com/path?x=1", Title: "docs.example.com/oauth/callback?token=SECRET_EXT#frag"},
				{Host: "about:review-secret/token", Title: "about:review-secret/token"},
			},
			"blocked_domains": []string{"mail.google.com"},
		})
	})
	extSrv := httptest.NewServer(extMux)
	defer extSrv.Close()

	stateDir := t.TempDir()
	extAddr := strings.TrimPrefix(extSrv.URL, "http://")
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          extPID,
		InstanceID:   "ext_inst_pr26",
		ListenAddr:   extAddr,
		ControlToken: ctrlTok,
		ClientToken:  cliTok,
		RequireToken: true,
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	defer ctrl.Shutdown(context.Background())

	snap := ctrl.Status(context.Background())
	if !snap.ManagedByCLI || !snap.VisibleTabsAvailable || len(snap.VisibleTabsList) != 3 {
		t.Fatalf("expected external CLI visible tabs list, got managed=%v avail=%v list=%+v",
			snap.ManagedByCLI, snap.VisibleTabsAvailable, snap.VisibleTabsList)
	}
	raw, _ := json.Marshal(snap.VisibleTabsList)
	rawStr := string(raw)
	for _, forbidden := range []string{ctrlTok, cliTok, "\u202e", "\x00", "\x1b", "/secret", "/path", "?x=1", "SECRET_EXT", "oauth/callback", "review-secret"} {
		if strings.Contains(rawStr, forbidden) {
			t.Fatalf("external CLI VisibleTabsList leaked %q in %s", forbidden, rawStr)
		}
	}
	if snap.VisibleTabsList[0].Host != "github.com" ||
		snap.VisibleTabsList[1].Host != "docs.example.com" ||
		snap.VisibleTabsList[1].Title != "" ||
		snap.VisibleTabsList[2].Host != "about:page" ||
		snap.VisibleTabsList[2].Title != "" {
		t.Fatalf("unexpected sanitized external tabs: %+v", snap.VisibleTabsList)
	}

	// External CLI FocusConnectedBrowser returns a clear friendly message.
	_, err := ctrl.FocusConnectedBrowser(context.Background())
	if err == nil || !strings.Contains(err.Error(), "External CLI") {
		t.Fatalf("FocusConnectedBrowser in external CLI mode = %v, want friendly External CLI message", err)
	}
}
