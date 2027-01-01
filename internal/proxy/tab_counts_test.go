package proxy_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
)

func TestProxyPageOnlyTabCountsAndLiveUpdates(t *testing.T) {
	initial := []proxy.TargetInfo{
		{TargetID: "page-docs", Type: "page", Title: "Docs", URL: "https://example.com/docs"},
		{TargetID: "page-news", Type: "page", Title: "News", URL: "https://news.example.org/"},
		{TargetID: "page-bank", Type: "page", Title: "Bank", URL: "https://secure.chase.com/dashboard"},
		{TargetID: "page-mail", Type: "page", Title: "Mail", URL: "https://mail.google.com/mail/u/0/"},
		// Non-page targets must NEVER be counted as visible or hidden user tabs.
		{TargetID: "tab-wrapper-1", Type: "tab", Title: "Docs", URL: "https://example.com/docs"},
		{TargetID: "sw-1", Type: "service_worker", Title: "SW", URL: "https://example.com/sw.js"},
		{TargetID: "sw-bank", Type: "service_worker", Title: "Bank SW", URL: "https://secure.chase.com/sw.js"},
		{TargetID: "worker-1", Type: "worker", Title: "Worker", URL: "https://example.com/worker.js"},
		{TargetID: "bg-1", Type: "background_page", Title: "Extension", URL: "chrome-extension://abc/bg.html"},
		{TargetID: "ui-1", Type: "browser_ui", Title: "Chrome UI", URL: "chrome://new-tab-page"},
		{TargetID: "iframe-1", Type: "iframe", Title: "Frame", URL: "https://mail.google.com/frame"},
	}

	up := newMockUpstreamCDP(t, initial)
	eng, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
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

	// Initial snapshot from Target.getTargets: strictly 2 visible pages + 2 hidden pages.
	st := p.Status()
	if st.VisibleTabs != 2 || st.HiddenTabs != 2 {
		t.Fatalf("initial page-only tab counts = (visible=%d, hidden=%d), want (2, 2) [known_targets=%d]", st.VisibleTabs, st.HiddenTabs, st.KnownTargets)
	}
	if up.wsConnectCount.Load() != 1 {
		t.Fatalf("expected exactly 1 upstream WS connection (0 extra probes), got %d", up.wsConnectCount.Load())
	}

	// Verify /control/status exposes visible_tabs and hidden_tabs.
	srv, err := server.New(server.Config{
		ListenAddr: "127.0.0.1:0",
		StateDir:   filepath.Join(tmpDir, "state"),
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
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	})

	req, _ := http.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/control/status", nil)
	req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /control/status: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /control/status status = %d, want 200", resp.StatusCode)
	}
	var ctrlPayload struct {
		VisibleTabs int `json:"visible_tabs"`
		HiddenTabs  int `json:"hidden_tabs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ctrlPayload); err != nil {
		t.Fatalf("decode /control/status: %v", err)
	}
	if ctrlPayload.VisibleTabs != 2 || ctrlPayload.HiddenTabs != 2 {
		t.Fatalf("/control/status tab counts = (%d, %d), want (2, 2)", ctrlPayload.VisibleTabs, ctrlPayload.HiddenTabs)
	}

	// Live Target.targetCreated (new allowed page + new service_worker) -> visible becomes 3, hidden stays 2.
	up.sendEvent(t, "Target.targetCreated", "", map[string]any{
		"targetInfo": proxy.TargetInfo{
			TargetID: "page-new",
			Type:     "page",
			Title:    "Wiki",
			URL:      "https://wikipedia.org/wiki/Test",
		},
	})
	up.sendEvent(t, "Target.targetCreated", "", map[string]any{
		"targetInfo": proxy.TargetInfo{
			TargetID: "sw-new",
			Type:     "service_worker",
			Title:    "New SW",
			URL:      "https://wikipedia.org/sw.js",
		},
	})
	waitForTabCounts(t, p, 3, 2)

	// Live Target.targetInfoChanged: page-docs navigates to a blocked site -> visible=2, hidden=3.
	up.sendEvent(t, "Target.targetInfoChanged", "", map[string]any{
		"targetInfo": proxy.TargetInfo{
			TargetID: "page-docs",
			Type:     "page",
			Title:    "PayPal",
			URL:      "https://www.paypal.com/myaccount/summary",
		},
	})
	waitForTabCounts(t, p, 2, 3)

	// Live Target.targetDestroyed: hidden page-bank closes -> visible=2, hidden=2.
	up.sendEvent(t, "Target.targetDestroyed", "", map[string]any{
		"targetId": "page-bank",
	})
	waitForTabCounts(t, p, 2, 2)

	// Still strictly 1 upstream connection (0 extra prompts / polls).
	if up.wsConnectCount.Load() != 1 {
		t.Fatalf("expected still 1 upstream WS connection, got %d", up.wsConnectCount.Load())
	}
}

func waitForTabCounts(t *testing.T, p *proxy.Proxy, wantVisible, wantHidden int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := p.Status()
		if st.VisibleTabs == wantVisible && st.HiddenTabs == wantHidden {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	st := p.Status()
	t.Fatalf("timed out waiting for tab counts (%d, %d); got (%d, %d)", wantVisible, wantHidden, st.VisibleTabs, st.HiddenTabs)
}

func TestProxyTabCountsConsistentUnderConcurrentPolicyReload(t *testing.T) {
	const totalPages = 100
	const testURL = "https://toggle-target.example.com/workspace"

	initial := make([]proxy.TargetInfo, 0, totalPages)
	for i := 0; i < totalPages; i++ {
		initial = append(initial, proxy.TargetInfo{
			TargetID: fmt.Sprintf("page-%03d", i),
			Type:     "page",
			Title:    "Identical Tab",
			URL:      testURL,
		})
	}

	up := newMockUpstreamCDP(t, initial)
	denyCfg := policy.Config{DenyDomains: []string{"toggle-target.example.com"}}
	allowCfg := policy.Config{AllowDomains: []string{"toggle-target.example.com"}}

	eng, err := policy.NewEngine(allowCfg, false, "")
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	aud, err := audit.NewLogger(filepath.Join(t.TempDir(), "audit.jsonl"), 512)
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

	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		deny := false
		for {
			select {
			case <-stopCh:
				return
			default:
				deny = !deny
				if deny {
					_ = eng.ApplyConfig(denyCfg)
				} else {
					_ = eng.ApplyConfig(allowCfg)
				}
			}
		}
	}()

	sawAllVisible := false
	sawAllHidden := false
	for i := 0; i < 600; i++ {
		st := p.Status()
		if st.VisibleTabs == totalPages && st.HiddenTabs == 0 {
			sawAllVisible = true
			continue
		}
		if st.VisibleTabs == 0 && st.HiddenTabs == totalPages {
			sawAllHidden = true
			continue
		}
		close(stopCh)
		wg.Wait()
		t.Fatalf("inconsistent mixed tab count split under concurrent policy reload on iteration %d: visible=%d hidden=%d (want %d/0 or 0/%d)",
			i, st.VisibleTabs, st.HiddenTabs, totalPages, totalPages)
	}

	close(stopCh)
	wg.Wait()
	if !sawAllVisible && !sawAllHidden {
		t.Fatal("expected at least one consistent snapshot observation")
	}
}

func TestLargePolicy400x400FastCompileAndKillSwitchLatency(t *testing.T) {
	// R4 P1-2 regression: 400 allow + 400 deny path rules on one host MUST compile quickly
	// (O(1) prefix mismatch in globCovers) AND Proxy.Status() MUST NEVER stall Proxy.Lock()
	// (immediate Kill Switch < 50ms even under -race!).
	allow := make([]string, 0, 400)
	deny := make([]string, 0, 400)
	for i := 0; i < 400; i++ {
		allow = append(allow, fmt.Sprintf("app.example.com/public/p%03d/*", i))
		deny = append(deny, fmt.Sprintf("app.example.com/private/d%03d/*", i))
	}

	compileStart := time.Now()
	eng, err := policy.NewEngine(policy.Config{
		AllowDomains: allow,
		DenyDomains:  deny,
	}, false, "")
	compileElapsed := time.Since(compileStart)
	if err != nil {
		t.Fatalf("policy.NewEngine(400x400): %v", err)
	}
	if compileElapsed > 500*time.Millisecond {
		t.Fatalf("400x400 policy compile took %v (want < 500ms)", compileElapsed)
	}
	lists := eng.DomainListsSnapshot()
	if len(lists.Custom) != 400 {
		t.Fatalf("expected 400 active custom deny rules, got %d", len(lists.Custom))
	}

	up := newMockUpstreamCDP(t, []proxy.TargetInfo{
		{TargetID: "p-pub", Type: "page", Title: "Pub", URL: "https://app.example.com/public/p001/index"},
		{TargetID: "p-priv", Type: "page", Title: "Priv", URL: "https://app.example.com/private/d001/secret"},
	})
	aud, err := audit.NewLogger(filepath.Join(t.TempDir(), "audit.jsonl"), 512)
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

	stopStatus := make(chan struct{})
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopStatus:
					return
				default:
					st := p.Status()
					if len(st.CustomBlockedDomains) != 400 || st.VisibleTabs != 1 || st.HiddenTabs != 1 {
						return
					}
				}
			}
		}()
	}

	// Measure Kill Switch (Lock) latency while 4 goroutines continuously hammer Proxy.Status().
	for i := 0; i < 10; i++ {
		lockStart := time.Now()
		p.Lock("kill_switch_latency_test")
		lockElapsed := time.Since(lockStart)
		if lockElapsed > 50*time.Millisecond {
			close(stopStatus)
			wg.Wait()
			t.Fatalf("Proxy.Lock() iteration %d took %v while concurrent Status() ran (want < 50ms)", i, lockElapsed)
		}
		p.Unlock()
	}

	close(stopStatus)
	wg.Wait()
}

func TestCompoundWildcard400x400LiveControlReloadUnderTimeout(t *testing.T) {
	// R5 P1 end-to-end regression: 400 allow + 400 deny rules with shared wildcard prefix & suffix
	// (example.com/teams/*/projects/{000..399}/{175 a's}/{allow|deny}/*) reloaded over authenticated
	// POST /control/reload MUST complete well under the 3s ControlClient timeout with all 400 rules
	// active and sub-millisecond Proxy.Lock() latency.
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.yaml")

	pad := strings.Repeat("a", 175)
	var sb strings.Builder
	sb.WriteString("allow_domains:\n")
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&sb, "  - example.com/teams/*/projects/%03d/%s/allow/*\n", i, pad)
	}
	sb.WriteString("deny_domains:\n")
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&sb, "  - example.com/teams/*/projects/%03d/%s/deny/*\n", i, pad)
	}
	if err := os.WriteFile(policyPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	up := newMockUpstreamCDP(t, []proxy.TargetInfo{
		{TargetID: "p-allow", Type: "page", Title: "Allow", URL: fmt.Sprintf("https://example.com/teams/acme/projects/007/%s/allow/doc", pad)},
		{TargetID: "p-deny", Type: "page", Title: "Deny", URL: fmt.Sprintf("https://example.com/teams/acme/projects/007/%s/deny/secret", pad)},
	})
	eng, err := policy.NewEngine(policy.Config{}, false, policyPath)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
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
		StateDir:   filepath.Join(tmpDir, "state"),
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
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	})

	client := &http.Client{Timeout: 3 * time.Second}
	reloadStart := time.Now()
	req, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/control/reload", nil)
	req.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	resp, err := client.Do(req)
	reloadElapsed := time.Since(reloadStart)
	if err != nil {
		t.Fatalf("POST /control/reload failed after %v: %v", reloadElapsed, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /control/reload status = %d, want 200", resp.StatusCode)
	}
	t.Logf("R5 400x400 live POST /control/reload took %v", reloadElapsed)
	if reloadElapsed > 500*time.Millisecond {
		t.Fatalf("live /control/reload took %v (want < 500ms, well under 3s timeout)", reloadElapsed)
	}

	st := p.Status()
	if len(st.CustomBlockedDomains) != 400 || st.VisibleTabs != 1 || st.HiddenTabs != 1 {
		t.Fatalf("unexpected post-reload status: custom=%d visible=%d hidden=%d",
			len(st.CustomBlockedDomains), st.VisibleTabs, st.HiddenTabs)
	}

	lockStart := time.Now()
	p.Lock("r5_kill_switch_check")
	lockElapsed := time.Since(lockStart)
	p.Unlock()
	t.Logf("R5 Proxy.Lock() after 400x400 compound reload took %v", lockElapsed)
	if lockElapsed > 10*time.Millisecond {
		t.Fatalf("Proxy.Lock() took %v (want < 10ms)", lockElapsed)
	}
}
