package controller

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/taicaile/browserleash/internal/proxy"
)

func TestExactSiteAndUntilQuitLifecycle(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	options := Options{StateDir: dir, ListenAddr: "127.0.0.1:0", DiscoverFn: newTestUpstreamBrowser(t, []map[string]any{
		{"targetId": "mail", "type": "page", "url": "https://mail.google.com/"},
		{"targetId": "bank", "type": "page", "url": "https://secure.chase.com/"},
		{"targetId": "internal", "type": "page", "url": "chrome://settings"},
		{"targetId": "ext", "type": "page", "url": "chrome-extension://aaaa/index.html"},
	})}
	c := New(options)
	defer c.Shutdown(ctx)
	if _, err := c.AllowBuiltInSite(ctx, "https://*.okta.com"); err == nil {
		t.Fatal("broad desktop allow")
	}
	if _, err := c.EnableFullAccessUntilQuit(ctx); err == nil {
		t.Fatal("enabled while disconnected")
	}
	if snap, err := c.ChangeAllowedException(ctx, "MAIL.Google.com", true); err != nil || len(snap.AllowedExceptions) != 1 {
		t.Fatal(snap, err)
	}
	if snap, err := c.StartProxy(ctx); err != nil || *snap.VisibleTabs != 1 {
		t.Fatal(snap, err)
	}
	if snap, err := c.ChangeAllowedException(ctx, "mail.google.com", false); err != nil || *snap.VisibleTabs != 0 {
		t.Fatal(snap, err)
	}
	if _, err := c.EnableTemporaryFullAccess(ctx, 5); err != nil {
		t.Fatal(err)
	}
	snap, err := c.EnableFullAccessUntilQuit(ctx)
	if err != nil || !snap.FullAccess.Active || !snap.FullAccess.UntilQuit || !snap.FullAccess.ExpiresAt.IsZero() || snap.FullAccess.RemainingSeconds != 0 || *snap.VisibleTabs != 2 {
		t.Fatal(snap, err)
	}
	if items := c.RecentActivity(ctx, 20); len(items) < 2 || items[0].BadgeKind != "warning" ||
		items[0].Detail != "Active until quit" || items[1].Detail != "Active for 5m (auto-reverts)" {
		t.Fatalf("expected distinct session and timed grants: %v", items)
	}
	gen := c.prx.FullAccessActiveGen()
	if gen == 0 {
		t.Fatal("missing generation")
	}
	if snap, err = c.DisableTemporaryFullAccess(ctx); err != nil || snap.FullAccess.Active || *snap.VisibleTabs != 0 {
		t.Fatal(snap, err)
	}
	if c.prx.CheckTargetAllowedForGen(gen, proxy.TargetInfo{Type: "page", URL: "https://mail.google.com"}).Allowed {
		t.Fatal("old generation still authorized")
	}
	if _, err = c.EnableFullAccessUntilQuit(ctx); err != nil {
		t.Fatal(err)
	}
	c.Shutdown(ctx)
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		raw, err := os.ReadFile(filepath.Join(dir, file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if file.Name() == "audit.jsonl" {
			// Only the reason field in historical enable events may mention until_quit.
			raw = []byte(strings.ReplaceAll(string(raw), `"reason":"full_access_enabled=until_quit"`, ""))
		}
		if strings.Contains(string(raw), "until_quit") || file.Name() != "audit.jsonl" && strings.Contains(string(raw), "full_access") {
			t.Errorf("persisted access in %s", file.Name())
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	for _, event := range []string{"control_allow_site", "control_hide_site", "mail.google.com", "control_full_access_disable", "manual_end", "full_access_enabled=5m", "full_access_enabled=until_quit"} {
		if err != nil || !strings.Contains(string(raw), event) {
			t.Errorf("missing %s: %v", event, err)
		}
	}
	c2 := New(options)
	defer c2.Shutdown(ctx)
	if snap, err = c2.StartProxy(ctx); err != nil || snap.FullAccess.Active || *snap.VisibleTabs != 0 {
		t.Fatal(snap, err)
	}
}

func TestRemoveExceptionDuringFullAccess(t *testing.T) {
	for _, mode := range []string{"timed", "until_quit"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			c := New(Options{StateDir: dir, ListenAddr: "127.0.0.1:0", DiscoverFn: newTestUpstreamBrowser(t, []map[string]any{
				{"targetId": "mail", "type": "page", "url": "https://mail.google.com/"},
			})})
			defer c.Shutdown(ctx)
			if _, err := c.StartProxy(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := c.ChangeAllowedException(ctx, "mail.google.com", true); err != nil {
				t.Fatal(err)
			}
			var err error
			if mode == "timed" {
				_, err = c.EnableTemporaryFullAccess(ctx, 15)
			} else {
				_, err = c.EnableFullAccessUntilQuit(ctx)
			}
			if err != nil {
				t.Fatal(err)
			}
			snap, err := c.ChangeAllowedException(ctx, "mail.google.com", false)
			if err != nil || len(snap.AllowedExceptions) != 0 || !snap.FullAccess.Active || *snap.VisibleTabs != 1 {
				t.Fatalf("removal should be saved while tab stays visible: %+v, %v", snap, err)
			}
			items := c.RecentActivity(ctx, 20)
			if len(items) == 0 || items[0].Badge != "Saved" || items[0].Detail != "Removed exact site exception (takes effect after Lock now)" {
				t.Fatalf("missing deferred activity: %+v", items)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
			if err != nil || !strings.Contains(string(raw), `"reason":"removed_exact_site_exception_deferred"`) {
				t.Fatalf("missing deferred reason: %s, %v", raw, err)
			}
			if snap, err = c.DisableTemporaryFullAccess(ctx); err != nil || snap.FullAccess.Active || *snap.VisibleTabs != 0 {
				t.Fatalf("lock did not hide tab: %+v, %v", snap, err)
			}
		})
	}
}

func TestHiddenRuleRemovesExceptionFromLiveStatus(t *testing.T) {
	ctx := t.Context()
	c := New(Options{StateDir: t.TempDir(), ListenAddr: "127.0.0.1:0", DiscoverFn: newTestUpstreamBrowser(t, []map[string]any{
		{"targetId": "mail", "type": "page", "url": "https://mail.google.com/"},
	})})
	defer c.Shutdown(ctx)
	if _, err := c.StartProxy(ctx); err != nil {
		t.Fatal(err)
	}
	const host = "mail.google.com"
	const deny = "*.google.com"
	for _, edit := range []string{"add", "import"} {
		snap, err := c.ChangeAllowedException(ctx, host, true)
		if err != nil || *snap.VisibleTabs != 1 || len(snap.AllowedExceptions) != 1 {
			t.Fatal(snap, err)
		}
		if edit == "add" {
			snap, err = c.AddCustomBlockedSite(ctx, deny)
		} else {
			imported, importErr := c.ImportCustomBlockedSites(ctx, deny)
			snap, err = imported.Snapshot, importErr
		}
		if err != nil || *snap.VisibleTabs != 0 || len(snap.AllowedExceptions) != 0 || len(snap.AllowedSites) != 0 {
			t.Fatalf("%s left the tab or exception visible: %+v, %v", edit, snap, err)
		}
		if snap, err = c.RemoveCustomBlockedSite(ctx, deny); err != nil || *snap.VisibleTabs != 0 || len(snap.AllowedExceptions) != 0 {
			t.Fatalf("exception resurrected after %s: %+v, %v", edit, snap, err)
		}
	}
}

func TestAddCustomBlockedSiteAutoRestoresBuiltInException(t *testing.T) {
	t.Run("connected live proxy", func(t *testing.T) {
		ctx := t.Context()
		dir := t.TempDir()
		c := New(Options{StateDir: dir, ListenAddr: "127.0.0.1:0", DiscoverFn: newTestUpstreamBrowser(t, []map[string]any{
			{"targetId": "mail", "type": "page", "url": "https://mail.google.com/"},
		})})
		defer c.Shutdown(ctx)
		if _, err := c.StartProxy(ctx); err != nil {
			t.Fatal(err)
		}
		snap, err := c.ChangeAllowedException(ctx, "mail.google.com", true)
		if err != nil || *snap.VisibleTabs != 1 || len(snap.AllowedExceptions) != 1 {
			t.Fatalf("allow exception failed: %+v, %v", snap, err)
		}
		snap, err = c.AddCustomBlockedSite(ctx, "MAIL.Google.com")
		if err != nil || *snap.VisibleTabs != 0 || len(snap.AllowedExceptions) != 0 || len(snap.CustomBlockedSites) != 0 {
			t.Fatalf("expected auto-restore without custom duplicate: %+v, %v", snap, err)
		}
		items := c.RecentActivity(ctx, 20)
		if len(items) == 0 || items[0].Badge != "Saved" || items[0].Detail != "Removed exact site exception" {
			t.Fatalf("unexpected activity entry: %+v", items)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
		if err != nil || !strings.Contains(string(raw), `"method":"control_hide_site"`) || !strings.Contains(string(raw), `"reason":"removed exact site exception"`) {
			t.Fatalf("missing clean audit entry: %s, %v", raw, err)
		}
	})

	t.Run("connected during Full Access defers cleanly", func(t *testing.T) {
		ctx := t.Context()
		dir := t.TempDir()
		c := New(Options{StateDir: dir, ListenAddr: "127.0.0.1:0", DiscoverFn: newTestUpstreamBrowser(t, []map[string]any{
			{"targetId": "mail", "type": "page", "url": "https://mail.google.com/"},
		})})
		defer c.Shutdown(ctx)
		if _, err := c.StartProxy(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := c.ChangeAllowedException(ctx, "mail.google.com", true); err != nil {
			t.Fatal(err)
		}
		if _, err := c.EnableFullAccessUntilQuit(ctx); err != nil {
			t.Fatal(err)
		}
		snap, err := c.AddCustomBlockedSite(ctx, "mail.google.com")
		if err != nil || len(snap.AllowedExceptions) != 0 || len(snap.CustomBlockedSites) != 0 || !snap.FullAccess.Active || *snap.VisibleTabs != 1 {
			t.Fatalf("expected deferred auto-restore during Full Access: %+v, %v", snap, err)
		}
		items := c.RecentActivity(ctx, 20)
		if len(items) == 0 || items[0].Badge != "Saved" || items[0].Detail != "Removed exact site exception (takes effect after Lock now)" {
			t.Fatalf("missing deferred activity: %+v", items)
		}
		if snap, err = c.DisableTemporaryFullAccess(ctx); err != nil || *snap.VisibleTabs != 0 {
			t.Fatalf("Lock now did not restore hiding: %+v, %v", snap, err)
		}
	})

	t.Run("disconnected offline edit records audit", func(t *testing.T) {
		ctx := t.Context()
		dir := t.TempDir()
		c := New(Options{StateDir: dir, ListenAddr: "127.0.0.1:0"})
		defer c.Shutdown(ctx)
		if _, err := c.ChangeAllowedException(ctx, "mail.google.com", true); err != nil {
			t.Fatal(err)
		}
		snap, err := c.AddCustomBlockedSite(ctx, "mail.google.com")
		if err != nil || len(snap.AllowedExceptions) != 0 || len(snap.CustomBlockedSites) != 0 {
			t.Fatalf("offline auto-restore failed: %+v, %v", snap, err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
		if err != nil || !strings.Contains(string(raw), `"method":"control_hide_site"`) || !strings.Contains(string(raw), `"reason":"removed exact site exception"`) {
			t.Fatalf("missing offline audit entry: %s, %v", raw, err)
		}
	})
}
