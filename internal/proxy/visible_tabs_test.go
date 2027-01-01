package proxy_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
)

func TestVisibleTabsListSanitizationAtomicCountsAndNoBlockedLeakage(t *testing.T) {
	initial := []proxy.TargetInfo{
		{
			TargetID: "p-gh",
			Type:     "page",
			Title:    "PR #26 \u202eEvil\u2066Title\x00\x1b[31m\x9b\u2028Line2",
			URL:      "https://user:pass@GitHub.COM:443/taicaile/browserleash/pull/26?token=secret_tok#frag",
		},
		{
			TargetID: "p-local",
			Type:     "page",
			Title:    "  Local   Dev \t App  ",
			URL:      "http://localhost:3000/admin/keys?api_key=12345",
		},
		{
			TargetID: "p-chrome",
			Type:     "page",
			Title:    "New Tab",
			URL:      "chrome://newtab/secret?q=1",
		},
		{
			TargetID: "p-file",
			Type:     "page",
			Title:    "Local PDF",
			URL:      "file:///home/alice/private/taxes-2026.pdf?foo=bar",
		},
		{
			TargetID: "p-about",
			Type:     "page",
			Title:    "",
			URL:      "about:blank?x=1",
		},
		// Blocked/sensitive pages: MUST be counted in HiddenTabs and NEVER appear in VisibleTabsList.
		{
			TargetID: "p-bank",
			Type:     "page",
			Title:    "Chase Checking Balance $999,999",
			URL:      "https://secure.chase.com/web/auth/dashboard",
		},
		{
			TargetID: "p-mail",
			Type:     "page",
			Title:    "Confidential Inbox - Gmail",
			URL:      "https://mail.google.com/mail/u/0/#inbox",
		},
		{
			TargetID: "p-custom",
			Type:     "page",
			Title:    "Secret Corp Intranet",
			URL:      "https://intranet.secretcorp.test/hr",
		},
		// Non-page targets MUST never appear in VisibleTabsList or tab counts.
		{
			TargetID: "sw-1",
			Type:     "service_worker",
			Title:    "Worker",
			URL:      "https://github.com/sw.js",
		},
		{
			TargetID: "iframe-1",
			Type:     "iframe",
			Title:    "Frame",
			URL:      "https://example.com/frame",
		},
	}

	up := newMockUpstreamCDP(t, initial)
	eng, err := policy.NewEngine(policy.Config{
		DenyDomains: []string{"intranet.secretcorp.test"},
	}, false, "")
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

	// Direct unit checks for defense-in-depth host sanitization across non-HTTP schemes.
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"file:///home/alice/private/taxes-2026.pdf?foo=bar", "file://"},
		{"data:text/html,<script>alert(1)</script>", "data:"},
		{"blob:https://secret.bank.com/1234", "blob:"},
		{"chrome-extension://abcdefghijklmnop/options.html", "chrome-extension://"},
		{"chrome://newtab/secret?q=1", "chrome://newtab"},
		{"about:blank?x=1", "about:blank"},
		{"https://user:pass@GitHub.COM:443/org/repo?token=xyz#hash", "github.com"},
		{"http://localhost:3000/admin?k=1", "localhost:3000"},
	} {
		if got := proxy.SanitizeVisibleTabHost(tc.raw); got != tc.want {
			t.Fatalf("SanitizeVisibleTabHost(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	st := p.Status()
	// Note: chrome:// and file:// are unconditionally blocked internal URLs, so 3 allowed (gh, local, about) + 5 hidden (bank, mail, custom, file, chrome://newtab).
	if st.VisibleTabs != 3 || st.HiddenTabs != 5 {
		t.Fatalf("Status counts = (visible=%d, hidden=%d), want (3, 5)", st.VisibleTabs, st.HiddenTabs)
	}
	if len(st.VisibleTabsList) != st.VisibleTabs {
		t.Fatalf("len(VisibleTabsList) = %d, want exact atomic match with VisibleTabs=%d", len(st.VisibleTabsList), st.VisibleTabs)
	}

	// Verify zero blocked/sensitive tab leakage and zero URL path/query/token/bidi/control leakage.
	rawJSON, err := json.Marshal(st.VisibleTabsList)
	if err != nil {
		t.Fatalf("json.Marshal(VisibleTabsList): %v", err)
	}
	payload := string(rawJSON)
	for _, forbidden := range []string{
		"chase.com",
		"Checking Balance",
		"mail.google.com",
		"Confidential Inbox",
		"secretcorp.test",
		"Secret Corp",
		"secret_tok",
		"api_key",
		"user:pass",
		"taxes-2026.pdf",
		"/home/alice",
		"/taicaile/browserleash",
		"/admin/keys",
		"\u202e",
		"\u2066",
		"\x00",
		"\x1b",
		"\x9b",
		"\u2028",
	} {
		if strings.Contains(payload, forbidden) {
			t.Fatalf("VisibleTabsList leaked forbidden substring %q in %s", forbidden, payload)
		}
	}

	// Verify exact sanitized hosts & titles in deterministic sorted order.
	want := []proxy.VisibleTabSummary{
		{Host: "about:blank", Title: ""},
		{Host: "github.com", Title: "PR #26 EvilTitle[31m Line2"},
		{Host: "localhost:3000", Title: "Local Dev App"},
	}
	for i, w := range want {
		if st.VisibleTabsList[i] != w {
			t.Fatalf("VisibleTabsList[%d] = %+v, want %+v (full=%+v)", i, st.VisibleTabsList[i], w, st.VisibleTabsList)
		}
	}

	// Verify /control/status serves the exact same VisibleTabsList atomically.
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
	var ctrlStatus struct {
		VisibleTabs     int                       `json:"visible_tabs"`
		HiddenTabs      int                       `json:"hidden_tabs"`
		VisibleTabsList []proxy.VisibleTabSummary `json:"visible_tabs_list"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ctrlStatus); err != nil {
		t.Fatalf("decode /control/status: %v", err)
	}
	if ctrlStatus.VisibleTabs != 3 || ctrlStatus.HiddenTabs != 5 || len(ctrlStatus.VisibleTabsList) != 3 {
		t.Fatalf("/control/status mismatch: visible=%d hidden=%d list=%d", ctrlStatus.VisibleTabs, ctrlStatus.HiddenTabs, len(ctrlStatus.VisibleTabsList))
	}

	// Live navigation of github.com tab to a blocked domain immediately drops it from VisibleTabsList atomically.
	up.sendEvent(t, "Target.targetInfoChanged", "", map[string]any{
		"targetInfo": proxy.TargetInfo{
			TargetID: "p-gh",
			Type:     "page",
			Title:    "Login - Chase",
			URL:      "https://secure.chase.com/login",
		},
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur := p.Status()
		if cur.VisibleTabs == 2 && cur.HiddenTabs == 6 && len(cur.VisibleTabsList) == 2 {
			for _, item := range cur.VisibleTabsList {
				if strings.Contains(item.Host, "chase") || strings.Contains(item.Host, "github") {
					t.Fatalf("navigated blocked tab still present in VisibleTabsList: %+v", cur.VisibleTabsList)
				}
			}
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for atomic VisibleTabsList update after navigation to blocked URL: %+v", p.Status())
}

func TestVisibleTabsListCappedAtMaxAndDeterministicOrder(t *testing.T) {
	initial := make([]proxy.TargetInfo, 0, 65)
	for i := 0; i < 65; i++ {
		initial = append(initial, proxy.TargetInfo{
			TargetID: fmt.Sprintf("p-%03d", i),
			Type:     "page",
			Title:    fmt.Sprintf("Tab %03d", i),
			URL:      fmt.Sprintf("https://site-%03d.example.com/page/%d", i, i),
		})
	}
	up := newMockUpstreamCDP(t, initial)
	eng, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	p, err := proxy.New(proxy.Options{
		UpstreamWSURL:   up.wsURL,
		UpstreamHTTPURL: up.httpURL,
		BrowserName:     "chrome",
		NoFocus:         true,
		Policy:          eng,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := p.Connect(context.Background()); err != nil {
		t.Fatalf("proxy.Connect: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	st1 := p.Status()
	st2 := p.Status()
	if st1.VisibleTabs != 65 {
		t.Fatalf("VisibleTabs = %d, want 65", st1.VisibleTabs)
	}
	if len(st1.VisibleTabsList) != proxy.MaxVisibleTabsSummary {
		t.Fatalf("len(VisibleTabsList) = %d, want cap %d", len(st1.VisibleTabsList), proxy.MaxVisibleTabsSummary)
	}
	for i := range st1.VisibleTabsList {
		if st1.VisibleTabsList[i] != st2.VisibleTabsList[i] {
			t.Fatalf("non-deterministic VisibleTabsList order at index %d: %+v vs %+v", i, st1.VisibleTabsList[i], st2.VisibleTabsList[i])
		}
	}
}

func TestFocusVisibleTabActivatesOnlyAllowedPageAndPreservesNoFocus(t *testing.T) {
	initial := []proxy.TargetInfo{
		{TargetID: "p-bank", Type: "page", Title: "Chase", URL: "https://secure.chase.com/dashboard"},
		{TargetID: "p-mail", Type: "page", Title: "Gmail", URL: "https://mail.google.com/mail/u/0/"},
		{TargetID: "sw-allowed", Type: "service_worker", Title: "SW", URL: "https://example.com/sw.js"},
		{TargetID: "p-blank", Type: "page", Title: "Blank", URL: "about:blank"},
		{TargetID: "p-docs", Type: "page", Title: "Docs", URL: "https://docs.example.com/guide?token=abc"},
	}

	up := newMockUpstreamCDP(t, initial)
	eng, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	p, err := proxy.New(proxy.Options{
		UpstreamWSURL:   up.wsURL,
		UpstreamHTTPURL: up.httpURL,
		BrowserName:     "chrome",
		NoFocus:         true,
		Policy:          eng,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := p.Connect(context.Background()); err != nil {
		t.Fatalf("proxy.Connect: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	// 1. Connecting and polling Status() must NEVER automatically invoke Target.activateTarget.
	_ = p.Status()
	up.mu.Lock()
	for _, call := range up.recordedMethods {
		if call.Method == "Target.activateTarget" || call.Method == "Page.bringToFront" {
			up.mu.Unlock()
			t.Fatalf("automatic focus method %q was sent without explicit user action!", call.Method)
		}
	}
	up.mu.Unlock()

	// 2. Explicit FocusVisibleTab MUST activate the allowed web page ("p-docs"), NEVER blocked tabs or service workers.
	summary, err := p.FocusVisibleTab(context.Background())
	if err != nil {
		t.Fatalf("FocusVisibleTab: %v", err)
	}
	if summary.Host != "docs.example.com" || summary.Title != "Docs" {
		t.Fatalf("FocusVisibleTab summary = %+v, want {Host:docs.example.com Title:Docs}", summary)
	}

	up.mu.Lock()
	var activated []string
	for _, call := range up.recordedMethods {
		if call.Method == "Target.activateTarget" {
			tid, _ := call.Params["targetId"].(string)
			activated = append(activated, tid)
		}
	}
	up.mu.Unlock()
	if len(activated) != 1 || activated[0] != "p-docs" {
		t.Fatalf("Target.activateTarget calls = %v, want [p-docs]", activated)
	}

	// 3. After closing/blocking all allowed pages, FocusVisibleTab MUST return ErrNoVisibleTabs
	//    and NEVER activate blocked tabs or service workers.
	up.sendEvent(t, "Target.targetDestroyed", "", map[string]any{"targetId": "p-docs"})
	up.sendEvent(t, "Target.targetDestroyed", "", map[string]any{"targetId": "p-blank"})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p.Status().VisibleTabs == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	_, err = p.FocusVisibleTab(context.Background())
	if !errors.Is(err, proxy.ErrNoVisibleTabs) {
		t.Fatalf("FocusVisibleTab with only blocked tabs = %v, want ErrNoVisibleTabs", err)
	}
	up.mu.Lock()
	for _, call := range up.recordedMethods {
		if call.Method == "Target.activateTarget" {
			tid, _ := call.Params["targetId"].(string)
			if tid == "p-bank" || tid == "p-mail" || tid == "sw-allowed" {
				up.mu.Unlock()
				t.Fatalf("FocusVisibleTab illegally activated blocked/non-page target %q!", tid)
			}
		}
	}
	up.mu.Unlock()

	// 4. Disconnected proxy MUST return ErrBrowserNotConnected cleanly.
	_ = p.Close()
	_, err = p.FocusVisibleTab(context.Background())
	if !errors.Is(err, proxy.ErrBrowserNotConnected) {
		t.Fatalf("FocusVisibleTab after Close = %v, want ErrBrowserNotConnected", err)
	}
}

func TestR1P1SuppressesURLLikeFallbackTitlesAndRestrictsAboutLabels(t *testing.T) {
	// Restrict about: labels strictly to known safe constants.
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"about:blank", "about:blank"},
		{"about:blank?x=secret", "about:blank"},
		{"about:srcdoc", "about:srcdoc"},
		{"about:newtab", "about:newtab"},
		{"about:review-secret/token", "about:page"},
		{"about:private-workspace?key=123", "about:page"},
		{"view-source:https://127.0.0.1:8080/secret?token=abc", "view-source:"},
	} {
		if got := proxy.SanitizeVisibleTabHost(tc.raw); got != tc.want {
			t.Fatalf("SanitizeVisibleTabHost(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	// Suppress URL-like / token-bearing titles BEFORE truncation while preserving benign titles.
	longPrefix := strings.Repeat("a", 140)
	for _, tc := range []struct {
		title string
		url   string
		want  string
	}{
		{"127.0.0.1:8443/oauth/callback?token=SECRET_TOK#frag", "http://127.0.0.1:8443/oauth/callback?token=SECRET_TOK#frag", ""},
		{"example.com/oauth/callback?code=OAUTH_CODE#state=1", "https://example.com/oauth/callback?code=OAUTH_CODE#state=1", ""},
		{"https://example.com/private?api_key=XYZ", "https://example.com/private?api_key=XYZ", ""},
		{"about:review-secret/token", "about:review-secret/token", ""},
		{"user:supersecret@example.com/dashboard", "https://example.com/dashboard", ""},
		{longPrefix + " ?token=test", "https://example.com/docs", ""},
		// R2 P1-1: IDN Unicode fallback, Bearer credential, Redirect:https://..., relative /oauth/recover?ticket=...
		{"bücher.example/reset?ticket=IDN_PRIVATE#secret", "http://xn--bcher-kva.example/reset?ticket=IDN_PRIVATE#secret", ""},
		{"bücher.example/reset", "http://xn--bcher-kva.example/reset", ""},
		{"Authorization: Bearer DEMO_CREDENTIAL", "https://example.com/app", ""},
		{longPrefix + " Authorization: Bearer LATE_CREDENTIAL", "https://example.com/app", ""},
		{"Redirect:https://login.test/reset?ticket=EXPLICIT_PRIVATE", "https://example.com/app", ""},
		{"/oauth/recover?ticket=RELATIVE_PRIVATE", "https://example.com/app", ""},
		// R3 P1-2: Bracketed IPv6 fallback titles without port & query-only / fragment-only titles
		{"[::1]/private/INTERNAL_PATH#IP_SECRET", "http://[::1]/private/INTERNAL_PATH#IP_SECRET", ""},
		{"[2001:db8::1]/private#FRAGMENT_PRIVATE", "https://[2001:db8::1]/private#FRAGMENT_PRIVATE", ""},
		{"?ticket=QUERY_PRIVATE", "https://example.com/app", ""},
		{longPrefix + " ?ticket=LATE_QUERY_PRIVATE", "https://example.com/app", ""},
		{"#ticket=FRAG_PRIVATE", "https://example.com/app", ""},
		// R4 P1-1 & P1-2: Whole query-only/fragment-only titles & punctuation-bracketed URLs
		{"?filter[]=QUERY_PRIVATE", "https://example.com/app", ""},
		{"?QUERY_PRIVATE", "https://example.com/app", ""},
		{"#FRAGMENT_PRIVATE", "https://example.com/app", ""},
		{"#auth/FRAGMENT_PRIVATE", "https://example.com/app", ""},
		{"[square.test/private/PRIVATE_PATH#PRIVATE_FRAGMENT]", "https://square.test/app", ""},
		{"[bücher.example/private/IDN_PATH]", "http://xn--bcher-kva.example/app", ""},
		{"PR #26 · Code Review", "https://github.com/taicaile/browserleash/pull/26", "PR #26 · Code Review"},
		{"Home / X — Long timeline title", "https://x.com/home", "Home / X — Long timeline title"},
		{"taicaile/browserleash · Pull Requests & Code Review", "https://github.com/taicaile/browserleash/pulls", "taicaile/browserleash · Pull Requests & Code Review"},
	} {
		if got := proxy.SanitizeVisibleTabTitleForURL(tc.title, tc.url); got != tc.want {
			t.Fatalf("SanitizeVisibleTabTitleForURL(%q, %q) = %q, want %q", tc.title, tc.url, got, tc.want)
		}
	}

	initial := []proxy.TargetInfo{
		{
			TargetID: "p-oauth",
			Type:     "page",
			Title:    "127.0.0.1:8443/oauth/callback?token=SUPER_SECRET_123#frag",
			URL:      "http://127.0.0.1:8443/oauth/callback?token=SUPER_SECRET_123#frag",
		},
		{
			TargetID: "p-about",
			Type:     "page",
			Title:    "about:review-secret/token",
			URL:      "about:review-secret/token",
		},
		{
			TargetID: "p-idn",
			Type:     "page",
			Title:    "bücher.example/reset?ticket=IDN_PRIVATE#secret",
			URL:      "http://xn--bcher-kva.example/reset?ticket=IDN_PRIVATE#secret",
		},
		{
			TargetID: "p-bearer",
			Type:     "page",
			Title:    "Authorization: Bearer DEMO_CREDENTIAL",
			URL:      "https://api.example.org/status",
		},
		{
			TargetID: "p-redirect",
			Type:     "page",
			Title:    "Redirect:https://login.test/reset?ticket=EXPLICIT_PRIVATE",
			URL:      "https://redirect.example.org/go",
		},
		{
			TargetID: "p-rel",
			Type:     "page",
			Title:    "/oauth/recover?ticket=RELATIVE_PRIVATE",
			URL:      "https://rel.example.org/app",
		},
		{
			TargetID: "p-ipv6-lo",
			Type:     "page",
			Title:    "[::1]/private/INTERNAL_PATH#IP_SECRET",
			URL:      "http://[::1]/private/INTERNAL_PATH#IP_SECRET",
		},
		{
			TargetID: "p-ipv6-doc",
			Type:     "page",
			Title:    "[2001:db8::1]/private#FRAGMENT_PRIVATE",
			URL:      "https://[2001:db8::1]/private#FRAGMENT_PRIVATE",
		},
		{
			TargetID: "p-query-only",
			Type:     "page",
			Title:    "?ticket=QUERY_PRIVATE",
			URL:      "https://query.example.org/app",
		},
		{
			TargetID: "p-query-filter",
			Type:     "page",
			Title:    "?filter[]=QUERY_PRIVATE",
			URL:      "https://query2.example.org/app",
		},
		{
			TargetID: "p-query-bare",
			Type:     "page",
			Title:    "?QUERY_PRIVATE",
			URL:      "https://query3.example.org/app",
		},
		{
			TargetID: "p-frag-bare",
			Type:     "page",
			Title:    "#FRAGMENT_PRIVATE",
			URL:      "https://frag1.example.org/app",
		},
		{
			TargetID: "p-frag-path",
			Type:     "page",
			Title:    "#auth/FRAGMENT_PRIVATE",
			URL:      "https://frag2.example.org/app",
		},
		{
			TargetID: "p-bracket-ascii",
			Type:     "page",
			Title:    "[square.test/private/PRIVATE_PATH#PRIVATE_FRAGMENT]",
			URL:      "https://square.test/app",
		},
		{
			TargetID: "p-bracket-idn",
			Type:     "page",
			Title:    "[bücher.example/private/IDN_PATH]",
			URL:      "http://xn--bcher-kva.example/app",
		},
	}

	up := newMockUpstreamCDP(t, initial)
	eng, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	p, err := proxy.New(proxy.Options{
		UpstreamWSURL:   up.wsURL,
		UpstreamHTTPURL: up.httpURL,
		BrowserName:     "chrome",
		NoFocus:         true,
		Policy:          eng,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := p.Connect(context.Background()); err != nil {
		t.Fatalf("proxy.Connect: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	st := p.Status()
	raw, _ := json.Marshal(st.VisibleTabsList)
	payload := string(raw)
	for _, forbidden := range []string{
		"SUPER_SECRET_123", "oauth/callback", "review-secret", "#frag",
		"IDN_PRIVATE", "DEMO_CREDENTIAL", "EXPLICIT_PRIVATE", "RELATIVE_PRIVATE",
		"bücher.example/reset", "login.test", "Bearer",
		"INTERNAL_PATH", "IP_SECRET", "FRAGMENT_PRIVATE", "QUERY_PRIVATE",
		"PRIVATE_PATH", "PRIVATE_FRAGMENT", "IDN_PATH",
	} {
		if strings.Contains(payload, forbidden) {
			t.Fatalf("VisibleTabsList leaked %q in %s", forbidden, payload)
		}
	}
	if len(st.VisibleTabsList) != 15 {
		t.Fatalf("len(VisibleTabsList) = %d, want 15 (%+v)", len(st.VisibleTabsList), st.VisibleTabsList)
	}
	for _, item := range st.VisibleTabsList {
		if item.Title != "" {
			t.Fatalf("expected suppressed empty title for %+v", item)
		}
	}

	// FocusVisibleTab MUST also return sanitized title (never leaking SUPER_SECRET_123).
	focused, err := p.FocusVisibleTab(context.Background())
	if err != nil {
		t.Fatalf("FocusVisibleTab: %v", err)
	}
	if focused.Host != "127.0.0.1:8443" || focused.Title != "" {
		t.Fatalf("FocusVisibleTab leaked title: %+v", focused)
	}
}

func TestR1P2WrapperSchemesRespectInnerURLPolicy(t *testing.T) {
	eng, err := policy.NewEngine(policy.Config{
		DenyDomains: []string{"127.0.0.1"},
	}, false, "")
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}

	deniedURLs := []string{
		"view-source:https://127.0.0.1/secret",
		"view-source:view-source:https://127.0.0.1/nested",
		"view-source:https://mail.google.com/mail/u/0/",
		"view-source:file:///etc/passwd",
		"view-source:chrome://settings",
		"view-source:",
		"view-source:not-a-url",
		"blob:https://mail.google.com/550e8400-e29b-41d4-a716-446655440000",
		"blob:https://127.0.0.1/uuid",
		"blob:null/550e8400",
		"filesystem:https://mail.google.com/temporary/file.txt",
		"filesystem:file:///etc/passwd",
	}
	for _, u := range deniedURLs {
		if res := eng.CheckURL(u); res.Allowed {
			t.Fatalf("CheckURL(%q) = Allowed, want Denied", u)
		}
	}
	if res := eng.CheckURL("view-source:https://example.com/public"); !res.Allowed {
		t.Fatalf("CheckURL(view-source allowed origin) = Denied (%s), want Allowed", res.Reason)
	}

	// Proxy Status & FocusVisibleTab must treat blocked view-source/blob/filesystem pages as hidden and unfocusable.
	initial := []proxy.TargetInfo{
		{TargetID: "p-vs-denied", Type: "page", Title: "Source", URL: "view-source:https://127.0.0.1/admin"},
		{TargetID: "p-vs-mail", Type: "page", Title: "Mail Source", URL: "view-source:https://mail.google.com/mail"},
		{TargetID: "p-blob-mail", Type: "page", Title: "Blob", URL: "blob:https://mail.google.com/1234"},
		{TargetID: "p-fs-mail", Type: "page", Title: "FS", URL: "filesystem:https://mail.google.com/temporary/x"},
	}
	up := newMockUpstreamCDP(t, initial)
	p, err := proxy.New(proxy.Options{
		UpstreamWSURL:   up.wsURL,
		UpstreamHTTPURL: up.httpURL,
		BrowserName:     "chrome",
		NoFocus:         true,
		Policy:          eng,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := p.Connect(context.Background()); err != nil {
		t.Fatalf("proxy.Connect: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	st := p.Status()
	if st.VisibleTabs != 0 || st.HiddenTabs != 4 || len(st.VisibleTabsList) != 0 {
		t.Fatalf("blocked wrapper pages leaked into visible tabs: visible=%d hidden=%d list=%+v",
			st.VisibleTabs, st.HiddenTabs, st.VisibleTabsList)
	}

	if _, err := p.FocusVisibleTab(context.Background()); !errors.Is(err, proxy.ErrNoVisibleTabs) {
		t.Fatalf("FocusVisibleTab on blocked wrapper tabs = %v, want ErrNoVisibleTabs", err)
	}
	up.mu.Lock()
	for _, call := range up.recordedMethods {
		if call.Method == "Target.activateTarget" {
			up.mu.Unlock()
			t.Fatalf("FocusVisibleTab illegally sent Target.activateTarget for blocked wrapper tab: %+v", call)
		}
	}
	up.mu.Unlock()

	// R2 P1-2: Outer wrapper scheme MUST remain preserved for Look Only navigation checks and
	// FormatOriginLabel (wrappers must NEVER become grantable https origins or bypass Look Only).
	lookOnlyEng, err := policy.NewEngine(policy.Config{Mode: policy.ModeLookOnly}, true, "")
	if err != nil {
		t.Fatalf("policy.NewEngine(look_only): %v", err)
	}
	wrapperDests := []string{
		"view-source:https://example.com/page",
		"blob:https://example.com/550e8400-e29b-41d4-a716-446655440000",
		"filesystem:https://example.com/temporary/file.html",
	}
	for _, dest := range wrapperDests {
		if cu := policy.ParseCanonicalURL(dest); cu.Kind != policy.URLKindOtherScheme {
			t.Fatalf("ParseCanonicalURL(%q).Kind = %v, want URLKindOtherScheme", dest, cu.Kind)
		}
		if res := lookOnlyEng.CheckMethod("Page.navigate", "https://example.com/", dest); res.Allowed {
			t.Fatalf("Look Only Page.navigate from https://example.com/ to %q was ALLOWED, want Denied", dest)
		}
		if orig, label, ok := proxy.FormatOriginLabel(dest); ok {
			t.Fatalf("FormatOriginLabel(%q) = (%q, %q, true), want ok=false for wrapper scheme", dest, orig, label)
		}
	}
	// Normal same-origin HTTPS navigation still passes in Look Only mode.
	if res := lookOnlyEng.CheckMethod("Page.navigate", "https://example.com/", "https://example.com/docs"); !res.Allowed {
		t.Fatalf("Look Only same-origin HTTPS Page.navigate denied unexpectedly: %s", res.Reason)
	}

	// R3 P1-1: Per-domain readonly_domains MUST protect wrapped URLs (view-source:, blob:, filesystem:)
	// across IsReadOnlyURL, mutating CheckMethod (Input.dispatchKeyEvent), and cross-host Page.navigate.
	roEng, err := policy.NewEngine(policy.Config{
		ReadOnlyDomains: []string{"prod.example.com"},
	}, false, "")
	if err != nil {
		t.Fatalf("policy.NewEngine(readonly_domains): %v", err)
	}
	roWrappers := []string{
		"view-source:https://prod.example.com/admin",
		"view-source:view-source:https://prod.example.com/admin",
		"blob:https://prod.example.com/550e8400-e29b-41d4-a716-446655440000",
		"filesystem:https://prod.example.com/temporary/export.csv",
	}
	for _, wURL := range roWrappers {
		if !roEng.IsReadOnlyURL(wURL) {
			t.Fatalf("IsReadOnlyURL(%q) = false, want true for readonly_domains=[prod.example.com]", wURL)
		}
		if res := roEng.CheckMethod("Input.dispatchKeyEvent", wURL, ""); res.Allowed {
			t.Fatalf("CheckMethod(Input.dispatchKeyEvent, %q) = Allowed, want Denied in readonly_domains", wURL)
		}
		if res := roEng.CheckMethod("Page.navigate", "https://other.example.com/", wURL); res.Allowed {
			t.Fatalf("CheckMethod(Page.navigate -> %q) from other host = Allowed, want Denied in readonly_domains", wURL)
		}
		if !roEng.IsProtectedCookieScope(wURL) {
			t.Fatalf("IsProtectedCookieScope(%q) = false, want true for readonly_domains", wURL)
		}
		// Wrapper must still never turn into a grantable https origin.
		if orig, label, ok := proxy.FormatOriginLabel(wURL); ok {
			t.Fatalf("FormatOriginLabel(%q) = (%q, %q, true), want ok=false", wURL, orig, label)
		}
	}
}
