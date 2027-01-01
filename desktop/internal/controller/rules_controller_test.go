package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/desktop/internal/platform"
	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/server"
)

func newTestUpstreamBrowser(t *testing.T, targetInfos []map[string]any) func(context.Context, discovery.Options) (*discovery.Endpoint, error) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"Browser":              "Chrome/136.0.0.0",
			"Protocol-Version":     "1.3",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/pr29",
		})
	})
	mux.HandleFunc("/devtools/browser/pr29", func(w http.ResponseWriter, r *http.Request) {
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
				ID     int64  `json:"id"`
				Method string `json:"method"`
			}
			_ = json.Unmarshal(data, &msg)
			var result any = map[string]any{}
			switch msg.Method {
			case "Browser.getVersion":
				result = map[string]any{"protocolVersion": "1.3", "product": "Chrome/136.0.0.0"}
			case "Target.getTargets":
				result = map[string]any{"targetInfos": targetInfos}
			}
			resp, _ := json.Marshal(map[string]any{"id": msg.ID, "result": result})
			if err := conn.Write(r.Context(), websocket.MessageText, resp); err != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return func(_ context.Context, _ discovery.Options) (*discovery.Endpoint, error) {
		return &discovery.Endpoint{
			HTTPBaseURL: srv.URL,
			WSURL:       "ws" + strings.TrimPrefix(srv.URL, "http") + "/devtools/browser/pr29",
			Browser:     "chrome",
			Source:      discovery.SourceDevToolsActivePort,
		}, nil
	}
}

func TestController_BuiltInAllowExceptionAndBatchImportHotReload(t *testing.T) {
	discoverFn := newTestUpstreamBrowser(t, []map[string]any{
		{"targetId": "t-cf", "type": "page", "title": "Cloudflare Dashboard", "url": "https://dash.cloudflare.com/123/dns"},
		{"targetId": "t-mail", "type": "page", "title": "Inbox", "url": "https://mail.google.com/mail/u/0/"},
		{"targetId": "t-gh", "type": "page", "title": "GitHub", "url": "https://github.com/taicaile/browserleash"},
		{"targetId": "t-app", "type": "page", "title": "Admin", "url": "https://admin.myapp.example/users"},
		{"targetId": "t-chrome", "type": "page", "title": "Settings", "url": "chrome://settings"},
	})

	stateDir := t.TempDir()
	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		DiscoverFn: discoverFn,
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	ctx := context.Background()
	snap, err := ctrl.StartProxy(ctx)
	if err != nil {
		t.Fatalf("StartProxy failed: %v", err)
	}
	defer ctrl.StopProxy(ctx)

	if len(snap.BuiltInRuleCategories) != 5 {
		t.Fatalf("expected 5 built-in rule categories in snapshot, got %d", len(snap.BuiltInRuleCategories))
	}
	// Initially: github.com + admin.myapp.example visible (2); dash.cloudflare.com + mail.google.com + chrome://settings hidden (3).
	if snap.VisibleTabs == nil || *snap.VisibleTabs != 2 || snap.HiddenTabs == nil || *snap.HiddenTabs != 3 {
		t.Fatalf("initial tab counts = (%d, %d), want (2, 3)", *snap.VisibleTabs, *snap.HiddenTabs)
	}

	// 1. Allow ONLY dash.cloudflare.com -> becomes visible (3 visible, 2 hidden); Gmail & chrome:// stay hidden!
	snapAllow, err := ctrl.AllowBuiltInSite(ctx, "dash.cloudflare.com")
	if err != nil {
		t.Fatalf("AllowBuiltInSite failed: %v", err)
	}
	if snapAllow.VisibleTabs == nil || *snapAllow.VisibleTabs != 3 || snapAllow.HiddenTabs == nil || *snapAllow.HiddenTabs != 2 {
		t.Fatalf("after allow dash.cloudflare.com counts = (%d, %d), want (3, 2)", *snapAllow.VisibleTabs, *snapAllow.HiddenTabs)
	}
	if len(snapAllow.AllowedSites) != 1 || snapAllow.AllowedSites[0] != "dash.cloudflare.com" {
		t.Fatalf("expected AllowedSites=[dash.cloudflare.com], got %+v", snapAllow.AllowedSites)
	}

	// 2. Protect dash.cloudflare.com again -> immediately hidden again (2 visible, 3 hidden)!
	snapProtect, err := ctrl.ProtectBuiltInSite(ctx, "dash.cloudflare.com")
	if err != nil {
		t.Fatalf("ProtectBuiltInSite failed: %v", err)
	}
	if snapProtect.VisibleTabs == nil || *snapProtect.VisibleTabs != 2 || snapProtect.HiddenTabs == nil || *snapProtect.HiddenTabs != 3 {
		t.Fatalf("after protect dash.cloudflare.com counts = (%d, %d), want (2, 3)", *snapProtect.VisibleTabs, *snapProtect.HiddenTabs)
	}
	if len(snapProtect.AllowedSites) != 0 {
		t.Fatalf("expected AllowedSites empty after protect, got %+v", snapProtect.AllowedSites)
	}

	// 3. Batch import admin.myapp.example (plus a built-in dup and an invalid wildcard) -> immediately hides admin.myapp.example!
	impRes, err := ctrl.ImportCustomBlockedSites(ctx, `
# Shared team rules
deny_domains:
  - admin.myapp.example
  - staging.myapp.example
  - mail.google.com
  - "*.com"
allow_domains:
  - mail.google.com
use_default_deny_domains: false
`)
	if err != nil {
		t.Fatalf("ImportCustomBlockedSites failed: %v", err)
	}
	if len(impRes.Added) != 2 || len(impRes.Skipped) != 1 || len(impRes.Invalid) != 1 {
		t.Fatalf("unexpected import result: added=%v skipped=%v invalid=%v", impRes.Added, impRes.Skipped, impRes.Invalid)
	}
	if impRes.Snapshot.VisibleTabs == nil || *impRes.Snapshot.VisibleTabs != 1 || impRes.Snapshot.HiddenTabs == nil || *impRes.Snapshot.HiddenTabs != 4 {
		t.Fatalf("after import tab counts = (%d, %d), want (1, 4)", *impRes.Snapshot.VisibleTabs, *impRes.Snapshot.HiddenTabs)
	}
	if len(impRes.Snapshot.AllowedSites) != 0 {
		t.Fatalf("SECURITY FAILURE: import smuggled allow_domains: %+v", impRes.Snapshot.AllowedSites)
	}

	// Verify audit items use plain-English site rule updates.
	items := ctrl.RecentActivity(ctx, 20)
	foundRuleUpdate := false
	for _, it := range items {
		if it.Action == "Updated site rules" {
			foundRuleUpdate = true
			break
		}
	}
	if !foundRuleUpdate {
		t.Fatalf("expected 'Updated site rules' in recent activity, got %+v", items)
	}
}

func TestHumanizeActivityAction_RichPlainEnglishAndPrivacy(t *testing.T) {
	cases := []struct {
		method   string
		decision audit.Decision
		want     string
	}{
		{"Target.getTargets", audit.DecisionAllow, "Checked open tabs"},
		{"Target.getTargets", audit.DecisionDeny, "Blocked tab list check"},
		{"Browser.getVersion", audit.DecisionAllow, "Verified browser connection"},
		{"Browser.getVersion", audit.DecisionDeny, "Blocked browser version check"},
		{"Browser.getBrowserCommandLine", audit.DecisionAllow, "Read browser startup options"},
		{"Browser.getBrowserCommandLine", audit.DecisionDeny, "Blocked startup options"},
		{"Page.navigate", audit.DecisionAllow, "Opened page"},
		{"Runtime.runScript", audit.DecisionAllow, "Ran a script"},
		{"Runtime.runScript", audit.DecisionDeny, "Blocked script"},
		{"Runtime.compileScript", audit.DecisionAllow, "Prepared a script"},
		{"Runtime.compileScript", audit.DecisionDeny, "Blocked preparing script"},
		{"Runtime.evaluate", audit.DecisionAllow, "Ran a page script"},
		{"Runtime.evaluate", audit.DecisionDeny, "Blocked page script"},
		{"Target.detachFromTarget", audit.DecisionAllow, "Disconnected from tab"},
		{"Target.detachFromTarget", audit.DecisionDeny, "Blocked disconnecting from tab"},
		{"Target.createBrowserContext", audit.DecisionAllow, "Managed browser workspace"},
		{"DOM.getDocument", audit.DecisionAllow, "Inspected page"},
		{"Input.dispatchMouseEvent", audit.DecisionAllow, "Clicked or typed"},
		{"Page.captureScreenshot", audit.DecisionAllow, "Took screenshot"},
		{"Network.enable", audit.DecisionAllow, "Inspected network"},
		{"control_mode", audit.DecisionIntercept, "Switched protection mode"},
		{"control_allow_site", audit.DecisionIntercept, "Updated site rules"},
		{"control_hide_site", audit.DecisionIntercept, "Updated site rules"},
		{"Target.attachToTarget", audit.DecisionDeny, "Blocked access to hidden site"},
	}
	for _, tc := range cases {
		got := HumanizeActivityAction(tc.method, tc.decision)
		if got != tc.want {
			t.Errorf("HumanizeActivityAction(%q, %q) = %q, want %q", tc.method, tc.decision, got, tc.want)
		}
	}

	// Privacy invariant: sensitive URL paths/queries/tokens MUST never appear in ActivityItem.
	item := FormatAuditEntry(audit.Entry{
		TS:       time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		Method:   "Target.attachToTarget",
		Host:     "https://user:pw@mail.google.com/mail/u/0/#inbox?secret=TOPSECRET",
		Decision: audit.DecisionDeny,
		Reason:   "blocked by domain policy",
	})
	if item.Action != "Blocked access to hidden site" {
		t.Fatalf("unexpected action: %q", item.Action)
	}
	if item.Domain != "mail.google.com" {
		t.Fatalf("expected hostname-only domain 'mail.google.com', got %q", item.Domain)
	}
	for _, leaked := range []string{"TOPSECRET", "/mail/u/0", "user", "pw", "#inbox"} {
		if strings.Contains(item.Domain, leaked) || strings.Contains(item.Detail, leaked) || strings.Contains(item.Action, leaked) {
			t.Fatalf("privacy leak: %q appeared in %+v", leaked, item)
		}
	}

	// Ensure BuiltInRuleGroups count stays within curated target.
	if len(policy.DefaultDenyDomains) < 75 || len(policy.DefaultDenyDomains) > 95 {
		t.Fatalf("unexpected DefaultDenyDomains count %d", len(policy.DefaultDenyDomains))
	}
}

func TestController_C4C6C11_ExternalCLIStaleReloadReadOnlyAndBroadConflict(t *testing.T) {
	ctx := context.Background()
	ctrlToken := "tok-c6-c11-test"

	// 1. C6: Stale external CLI returns 200 OK on /control/reload without applying rules ->
	//    Import, Allow, and Protect MUST all return errors!
	staleDir := t.TempDir()
	stalePolicy := filepath.Join(staleDir, "policy.yaml")
	if err := os.WriteFile(stalePolicy, []byte("allow_domains:\n  - mail.google.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	staleMux := http.NewServeMux()
	staleMux.HandleFunc("/control/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":                 "0.2.0",
			"instance_id":             "ext-c6-stale",
			"pid":                     os.Getpid() + 101,
			"listen_addr":             r.Host,
			"upstream_ws_url":         "ws://127.0.0.1:9222/devtools/browser/ext",
			"upstream_http_url":       "http://127.0.0.1:9222",
			"browser":                 "Chrome",
			"upstream_connected":      true,
			"mode":                    "ask_risky",
			"readonly":                false,
			"policy_path":             stalePolicy,
			"blocked_domains":         policy.DefaultBlockedDomains(),
			"builtin_blocked_domains": policy.DefaultBlockedDomains(),
			"custom_blocked_domains":  []string{},
			"allowed_domains":         []string{"mail.google.com"},
		})
	})
	staleMux.HandleFunc("/control/reload", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	staleSrv := httptest.NewServer(staleMux)
	defer staleSrv.Close()
	if err := server.WriteState(staleDir, server.RuntimeState{
		PID:          os.Getpid() + 101,
		ListenAddr:   strings.TrimPrefix(staleSrv.URL, "http://"),
		ControlToken: ctrlToken,
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	staleCtrl := New(Options{
		StateDir:   staleDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	defer staleCtrl.Shutdown(ctx)

	if _, err := staleCtrl.ImportCustomBlockedSites(ctx, "unapplied.example.com\n"); err == nil || !strings.Contains(err.Error(), "did not activate") {
		t.Fatalf("C6 FAILURE: ImportCustomBlockedSites should fail on stale CLI reload, got %v", err)
	}
	if _, err := staleCtrl.AllowBuiltInSite(ctx, "dash.cloudflare.com"); err == nil || !strings.Contains(err.Error(), "did not activate") {
		t.Fatalf("C6 FAILURE: AllowBuiltInSite should fail on stale CLI reload, got %v", err)
	}
	if _, err := staleCtrl.ProtectBuiltInSite(ctx, "mail.google.com"); err == nil || !strings.Contains(err.Error(), "still reports") {
		t.Fatalf("C6 FAILURE: ProtectBuiltInSite should fail on stale CLI reload, got %v", err)
	}

	// 2. C11: External CLI in look_only / readonly:true with SAME policy_path -> BlockedSitesEditable=false and writes rejected!
	roDir := t.TempDir()
	roPolicy := filepath.Join(roDir, "policy.yaml")
	roMux := http.NewServeMux()
	roMux.HandleFunc("/control/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":                 "0.2.0",
			"instance_id":             "ext-c11-ro",
			"pid":                     os.Getpid() + 102,
			"listen_addr":             r.Host,
			"upstream_ws_url":         "ws://127.0.0.1:9222/devtools/browser/ext",
			"upstream_http_url":       "http://127.0.0.1:9222",
			"browser":                 "Chrome",
			"upstream_connected":      true,
			"mode":                    "look_only",
			"readonly":                true,
			"policy_path":             roPolicy,
			"blocked_domains":         policy.DefaultBlockedDomains(),
			"builtin_blocked_domains": policy.DefaultBlockedDomains(),
			"custom_blocked_domains":  []string{},
		})
	})
	roSrv := httptest.NewServer(roMux)
	defer roSrv.Close()
	if err := server.WriteState(roDir, server.RuntimeState{
		PID:          os.Getpid() + 102,
		ListenAddr:   strings.TrimPrefix(roSrv.URL, "http://"),
		ControlToken: ctrlToken,
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	roCtrl := New(Options{
		StateDir:   roDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	defer roCtrl.Shutdown(ctx)

	roSnap := roCtrl.Status(ctx)
	if roSnap.BlockedSitesEditable {
		t.Fatalf("C11 FAILURE: expected BlockedSitesEditable=false for external look_only/readonly CLI")
	}
	if _, err := roCtrl.AddCustomBlockedSite(ctx, "blocked-in-ro.example.com"); err == nil {
		t.Fatal("C11 FAILURE: expected AddCustomBlockedSite to reject in external Read-Only CLI mode")
	}
	if _, err := os.Stat(roPolicy); !os.IsNotExist(err) {
		t.Fatalf("C11 FAILURE: policy.yaml should not be written in external Read-Only CLI mode, err=%v", err)
	}

	// 3. C4: ProtectBuiltInSite with broader *.cloudflare.com still present returns conflict error & reloads proxy.
	c4Dir := t.TempDir()
	c4Policy := filepath.Join(c4Dir, "policy.yaml")
	if err := os.WriteFile(c4Policy, []byte("allow_domains:\n  - dash.cloudflare.com\n  - \"*.cloudflare.com\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	discoverFn := newTestUpstreamBrowser(t, []map[string]any{
		{"targetId": "t-cf", "type": "page", "title": "CF", "url": "https://dash.cloudflare.com/123"},
	})
	c4Ctrl := New(Options{
		StateDir:   c4Dir,
		ListenAddr: "127.0.0.1:0",
		DiscoverFn: discoverFn,
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	if _, err := c4Ctrl.StartProxy(ctx); err != nil {
		t.Fatal(err)
	}
	defer c4Ctrl.StopProxy(ctx)

	c4Snap, c4Err := c4Ctrl.ProtectBuiltInSite(ctx, "dash.cloudflare.com")
	if c4Err == nil || !strings.Contains(c4Err.Error(), "*.cloudflare.com") {
		t.Fatalf("C4 FAILURE: expected unresolved broad-allow conflict error naming *.cloudflare.com, got %v", c4Err)
	}
	if len(c4Snap.AllowedSites) != 1 || c4Snap.AllowedSites[0] != "*.cloudflare.com" {
		t.Fatalf("C4 FAILURE: expected live AllowedSites=[*.cloudflare.com] after reload, got %+v", c4Snap.AllowedSites)
	}
	// C4 R2: Activity MUST NOT log "Protected site again" when a broader rule still allows it!
	c4Items := c4Ctrl.RecentActivity(ctx, 10)
	foundStillAllowed := false
	for _, it := range c4Items {
		if strings.Contains(it.Detail, "Protected site again") {
			t.Fatalf("C4 R2 FAILURE: Activity falsely logged 'Protected site again' while *.cloudflare.com still allows it: %+v", it)
		}
		if strings.Contains(it.Detail, "still allowed by broader rule") {
			foundStillAllowed = true
			if it.Badge != "Still allowed" || it.BadgeKind != "warning" {
				t.Fatalf("P2-1 R3 FAILURE: expected Badge='Still allowed' BadgeKind='warning', got %+v", it)
			}
		}
	}
	if !foundStillAllowed {
		t.Fatalf("C4 R2 FAILURE: expected Activity detail 'still allowed by broader rule', got %+v", c4Items)
	}

	// C4 R2: Partial subpath overlap (dash.cloudflare.com + dash.cloudflare.com/private/*) logs partial protection!
	c4PartialDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(c4PartialDir, "policy.yaml"), []byte("allow_domains:\n  - dash.cloudflare.com\n  - dash.cloudflare.com/private/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c4PartialCtrl := New(Options{
		StateDir:   c4PartialDir,
		ListenAddr: "127.0.0.1:0",
		DiscoverFn: discoverFn,
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	if _, err := c4PartialCtrl.StartProxy(ctx); err != nil {
		t.Fatal(err)
	}
	defer c4PartialCtrl.StopProxy(ctx)
	if _, pErr := c4PartialCtrl.ProtectBuiltInSite(ctx, "dash.cloudflare.com"); pErr == nil || !strings.Contains(pErr.Error(), "dash.cloudflare.com/private/*") {
		t.Fatalf("C4 R2 FAILURE: expected partial overlap error naming dash.cloudflare.com/private/*, got %v", pErr)
	}
	foundPartial := false
	for _, it := range c4PartialCtrl.RecentActivity(ctx, 10) {
		if strings.Contains(it.Detail, "Protected site again") {
			t.Fatalf("C4 R2 FAILURE: Activity falsely logged 'Protected site again' with surviving subpath allow: %+v", it)
		}
		if strings.Contains(it.Detail, "Partially protected") {
			foundPartial = true
			if it.Badge != "Partial" || it.BadgeKind != "warning" {
				t.Fatalf("P2-1 R3 FAILURE: expected Badge='Partial' BadgeKind='warning', got %+v", it)
			}
		}
	}
	if !foundPartial {
		t.Fatalf("C4 R2 FAILURE: expected 'Partially protected' in Activity")
	}

	// P2-2 R3: Repeating ProtectBuiltInSite on dash.cloudflare.com when exact entry is already gone
	// MUST return ErrBuiltInSiteShadowedByPartialOverlap (never "Removed the exact exception")
	// AND MUST NOT append another Activity entry!
	activityBeforeRepeat := len(c4PartialCtrl.RecentActivity(ctx, 50))
	if _, repErr := c4PartialCtrl.ProtectBuiltInSite(ctx, "dash.cloudflare.com"); repErr == nil ||
		strings.Contains(repErr.Error(), "Removed the exact exception") ||
		!strings.Contains(repErr.Error(), "dash.cloudflare.com/private/*") {
		t.Fatalf("P2-2 R3 FAILURE: repeat Protect should report non-mutating overlap conflict without claiming removal, got %v", repErr)
	}
	activityAfterRepeat := len(c4PartialCtrl.RecentActivity(ctx, 50))
	if activityAfterRepeat != activityBeforeRepeat {
		t.Fatalf("P2-2 R3 FAILURE: no-op repeat Protect appended Activity entry (before=%d after=%d)", activityBeforeRepeat, activityAfterRepeat)
	}

	// U2 R2 + P2-1 R3: Adding, Importing, and Protecting rules during active Temporary Full Access
	// MUST record deferred Activity detail AND neutral "Saved" badge (NEVER "Protected")!
	if _, err := c4PartialCtrl.AllowBuiltInSite(ctx, "mail.google.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := c4PartialCtrl.EnableTemporaryFullAccess(ctx, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := c4PartialCtrl.AddCustomBlockedSite(ctx, "ordinary.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := c4PartialCtrl.ImportCustomBlockedSites(ctx, "imported-fa.example\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := c4PartialCtrl.ProtectBuiltInSite(ctx, "mail.google.com"); err != nil {
		t.Fatal(err)
	}
	foundDeferredAdd := false
	foundDeferredImport := false
	foundDeferredProtect := false
	for _, it := range c4PartialCtrl.RecentActivity(ctx, 20) {
		if it.Domain == "ordinary.example" && strings.Contains(it.Detail, "Lock now") {
			foundDeferredAdd = true
			if it.Badge != "Saved" || it.BadgeKind != "neutral" {
				t.Fatalf("P2-1 R3 FAILURE: deferred Add expected Badge='Saved' BadgeKind='neutral', got %+v", it)
			}
		}
		if strings.Contains(it.Detail, "Saved imported sites") {
			foundDeferredImport = true
			if it.Badge != "Saved" || it.BadgeKind != "neutral" {
				t.Fatalf("P2-1 R3 FAILURE: deferred Import expected Badge='Saved' BadgeKind='neutral', got %+v", it)
			}
		}
		if it.Domain == "mail.google.com" && strings.Contains(it.Detail, "Saved protection") {
			foundDeferredProtect = true
			if it.Badge != "Saved" || it.BadgeKind != "neutral" {
				t.Fatalf("P2-1 R3 FAILURE: deferred Protect expected Badge='Saved' BadgeKind='neutral', got %+v", it)
			}
		}
	}
	if !foundDeferredAdd || !foundDeferredImport || !foundDeferredProtect {
		t.Fatalf("P2-1 R3 FAILURE: missing deferred Full Access Activity rows (add=%v import=%v protect=%v)",
			foundDeferredAdd, foundDeferredImport, foundDeferredProtect)
	}

	// 4. C5 + P2-2 R3: use_default_deny_domains: false sets BuiltInDefaultsDisabled=true and rejects Protect cleanly without logging!
	c5Dir := t.TempDir()
	c5Policy := filepath.Join(c5Dir, "policy.yaml")
	if err := os.WriteFile(c5Policy, []byte("use_default_deny_domains: false\nallow_domains:\n  - dash.cloudflare.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c5Ctrl := New(Options{
		StateDir:   c5Dir,
		ListenAddr: "127.0.0.1:0",
		DiscoverFn: discoverFn,
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	if _, err := c5Ctrl.StartProxy(ctx); err != nil {
		t.Fatal(err)
	}
	defer c5Ctrl.StopProxy(ctx)
	c5Snap := c5Ctrl.Status(ctx)
	if !c5Snap.BuiltInDefaultsDisabled || len(c5Snap.BuiltInBlockedSites) != 0 {
		t.Fatalf("C5 FAILURE: expected BuiltInDefaultsDisabled=true and 0 BuiltInBlockedSites, got disabled=%v len=%d",
			c5Snap.BuiltInDefaultsDisabled, len(c5Snap.BuiltInBlockedSites))
	}
	c5ActBefore := len(c5Ctrl.RecentActivity(ctx, 20))
	if _, err := c5Ctrl.ProtectBuiltInSite(ctx, "dash.cloudflare.com"); err == nil || !strings.Contains(err.Error(), "use_default_deny_domains: false") {
		t.Fatalf("P2-2 R3 FAILURE: expected ErrBuiltInDefaultsDisabled on Protect with defaults off, got %v", err)
	}
	if c5ActAfter := len(c5Ctrl.RecentActivity(ctx, 20)); c5ActAfter != c5ActBefore {
		t.Fatalf("P2-2 R3 FAILURE: Protect with defaults off appended Activity entry (before=%d after=%d)", c5ActBefore, c5ActAfter)
	}
}
