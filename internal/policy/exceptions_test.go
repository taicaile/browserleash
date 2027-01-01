package policy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestImportRejectsConflictingExactExceptionsBeforeSkippingDefaults(t *testing.T) {
	for _, tc := range []struct {
		deny, host string
		existing   bool
	}{
		{"mail.google.com", "mail.google.com", true},
		{"*.okta.com", "team.okta.com", true},
		{"github.com/login/*", "github.com", true},
		{"MAIL.Google.com", "mail.google.com", false},
		{"*.okta.com", "team.okta.com", false},
		{"github.com/login/*", "github.com", false},
		{"*.google.com", "mail.google.com", false},
		{"team.okta.com", "team.okta.com", false},
	} {
		t.Run(fmt.Sprintf("%s/existing=%t", tc.deny, tc.existing), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "policy.yaml")
			before := "deny_domains: [keep.example]\n"
			add := []string{tc.host}
			if tc.existing {
				before += "allowed_exceptions: [" + tc.host + "]\n"
				add = nil
			}
			if err := os.WriteFile(path, []byte(before), 0600); err != nil {
				t.Fatal(err)
			}
			hidden := fmt.Sprintf(`{"deny_domains":["other.example",%q]}`, tc.deny)
			res, err := EditRules(t.Context(), path, hidden, add, "", nil)
			if err == nil || !strings.Contains(err.Error(), tc.host) || len(res.Skipped)+len(res.Added)+len(res.Allowed) != 0 {
				t.Fatalf("want explicit conflict naming %s, got %+v, %v", tc.host, res, err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != before {
				t.Fatalf("partial import: %s, %v", data, err)
			}
		})
	}
}

func TestCustomDenyPrunesOnlyFullyCoveredExceptions(t *testing.T) {
	for _, edit := range []string{"add", "import"} {
		for _, tc := range []struct {
			deny, host string
			prune      bool
		}{
			{"team.okta.com", "team.okta.com", true},
			{"*.google.com", "mail.google.com", true},
			{"mail.google.com/private/*", "mail.google.com", false},
			{"team.okta.com:8443", "team.okta.com", false},
		} {
			t.Run(edit+"/"+tc.deny, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "policy.yaml")
				const other = "dash.cloudflare.com"
				if _, err := EditRules(t.Context(), path, "", []string{tc.host, other}, "", nil); err != nil {
					t.Fatal(err)
				}
				if edit == "add" {
					if _, err := AddCustomBlockedSiteToFile(path, tc.deny); err != nil {
						t.Fatal(err)
					}
				} else if res, err := ImportCustomBlockedSitesToFile(path, "other.example\n"+tc.deny); err != nil || len(res.Added) != 2 {
					t.Fatalf("import: %+v, %v", res, err)
				}
				for _, removed := range []bool{false, true} {
					if removed {
						if _, err := RemoveCustomBlockedSiteFromFile(path, tc.deny); err != nil {
							t.Fatal(err)
						}
					}
					cfg, err := LoadConfigFileSafe(path)
					if err != nil {
						t.Fatal(err)
					}
					e, err := NewEngine(cfg, false, path)
					if err != nil {
						t.Fatal(err)
					}
					lists := e.DomainListsSnapshot()
					if !slices.Contains(cfg.AllowedExceptions, other) || slices.Contains(cfg.AllowedExceptions, tc.host) == tc.prune ||
						!slices.Equal(cfg.AllowedExceptions, lists.AllowedExceptions) || slices.Contains(lists.Allowed, tc.host) == tc.prune {
						t.Fatalf("removed=%t, saved %v, live %v", removed, cfg.AllowedExceptions, lists.Allowed)
					}
					if e.CheckURL("https://"+tc.host+"/inbox").Allowed == tc.prune ||
						e.CheckURL("https://"+tc.host+":8443/private/1").Allowed != (removed && !tc.prune) {
						t.Fatalf("incorrect access for %s after removal=%t", tc.host, removed)
					}
				}
			})
		}
	}
}

func TestAllowedExceptionsExactHostOnly(t *testing.T) {
	for _, bad := range []string{"", " ", "*", "*.okta.com", "chrome://settings", "chrome-extension://mail.google.com", "https://mail.google.com", "mail.google.com/path", "mail.google.com:80", "evil@okta.com", "a..okta.com", "mail.google.com\n", "-a.okta.com", "mail.google.com.evil.example", "*.com", "x\u200b.okta.com", "K.okta.com"} {
		if _, err := NewEngine(Config{AllowedExceptions: []string{bad}}, false, ""); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, mode := range []Mode{ModeLookOnly, ModeAskRisky, ModeSafeAssist} {
		e, err := NewEngine(Config{Mode: mode, AllowedExceptions: []string{" MAIL.Google.com. ", "team.okta.com"}, DenyDomains: []string{"mail.google.com/private/*"}}, false, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range []string{"https://mail.google.com/inbox", "https://team.okta.com/"} {
			if !e.CheckURL(u).Allowed || !e.CheckMethod("DOM.getDocument", u, "").Allowed {
				t.Errorf("blocked %s", u)
			}
			if e.CheckMethod("Storage.getCookies", u, "").Allowed || e.CheckMethod("Network.getAllCookies", u, "").Allowed {
				t.Fatal("unscoped credentials allowed")
			}
			if mode == ModeLookOnly && e.CheckMethod("Input.dispatchMouseEvent", u, "").Allowed {
				t.Fatal("click in read-only")
			}
		}
		for _, u := range []string{"https://mail.google.com/private/1", "https://sub.team.okta.com", "https://other.okta.com", "https://okta.com", "https://dash.cloudflare.com", "https://accounts.google.com", "chrome://settings", "chrome-extension://mail.google.com/index.html"} {
			if e.CheckURL(u).Allowed {
				t.Errorf("unexpectedly visible %s", u)
			}
		}
		lists := e.DomainListsSnapshot()
		if len(lists.BuiltIn) != len(DefaultDenyDomains)-1 || !slices.Contains(lists.BuiltIn, "*.okta.com") {
			t.Fatalf("incorrect defaults: %v", lists)
		}
	}
}

func TestConfirmedImportAtomicAndLegacyHiddenOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	ctx := context.Background()
	if _, err := ImportCustomBlockedSitesToFile(path, `{"deny_domains":["my.example"],"allowed_exceptions":["mail.google.com"]}`); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	cfg, err := ParseConfigBytes(before)
	if err != nil || len(cfg.AllowedExceptions) != 0 {
		t.Fatal("unconfirmed import", err)
	}
	for _, sites := range [][]string{{"mail.google.com", "*.okta.com"}, {"mail.google.com", "chrome://settings"}} {
		if _, err := EditRules(ctx, path, "second.example", sites, "", nil); err == nil {
			t.Fatal("invalid import accepted")
		}
		if after, _ := os.ReadFile(path); string(before) != string(after) {
			t.Fatal("partial import")
		}
	}
	res, err := EditRules(ctx, path, `{"deny_domains":["second.example"]}`, []string{"Mail.google.com", "mail.google.com"}, "", nil)
	if err != nil || len(res.Allowed) != 1 {
		t.Fatal(res, err)
	}
	raw, _ := os.ReadFile(path)
	cfg, err = ParseConfigBytes(raw)
	if err != nil || !slices.Equal(cfg.AllowedExceptions, []string{"mail.google.com"}) || len(cfg.DenyDomains) != 2 {
		t.Fatal(string(raw), err)
	}
	// Single-site Hide on an excepted built-in host restores built-in protection without duplicating into deny_domains.
	got, restored, err := AddCustomBlockedSiteToFileWithHookOutcome(ctx, path, "mail.google.com", nil)
	if err != nil || got != "mail.google.com" || !restored {
		t.Fatalf("expected auto-restore of mail.google.com, got %q restored=%t err=%v", got, restored, err)
	}
	raw, _ = os.ReadFile(path)
	cfg, err = ParseConfigBytes(raw)
	if err != nil || len(cfg.AllowedExceptions) != 0 || len(cfg.DenyDomains) != 2 || slices.Contains(cfg.DenyDomains, "mail.google.com") {
		t.Fatalf("expected mail.google.com removed from allowed_exceptions without duplicate deny_domains: %s, err=%v", string(raw), err)
	}
}

func TestAddCustomBlockedSiteAutoRemovesBuiltInException(t *testing.T) {
	ctx := context.Background()
	t.Run("restores exact built-in host and preserves other rules", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "policy.yaml")
		if _, err := EditRules(ctx, path, "admin.myapp.com\n", []string{"mail.google.com", "dash.cloudflare.com"}, "", nil); err != nil {
			t.Fatal(err)
		}
		got, restored, err := AddCustomBlockedSiteToFileWithHookOutcome(ctx, path, "https://MAIL.Google.com/", nil)
		if err != nil || got != "mail.google.com" || !restored {
			t.Fatalf("got=(%q, %t, %v), want (mail.google.com, true, nil)", got, restored, err)
		}
		cfg, err := LoadConfigFileSafe(path)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cfg.AllowedExceptions, []string{"dash.cloudflare.com"}) {
			t.Fatalf("allowed_exceptions = %v, want [dash.cloudflare.com]", cfg.AllowedExceptions)
		}
		if !slices.Equal(cfg.DenyDomains, []string{"admin.myapp.com"}) {
			t.Fatalf("deny_domains = %v, want [admin.myapp.com] (no duplicate built-in)", cfg.DenyDomains)
		}
		e, err := NewEngine(cfg, false, path)
		if err != nil {
			t.Fatal(err)
		}
		if e.CheckURL("https://mail.google.com/mail/u/0/").Allowed {
			t.Fatal("mail.google.com should be hidden again")
		}
		if !e.CheckURL("https://dash.cloudflare.com/").Allowed {
			t.Fatal("unrelated exception dash.cloudflare.com should stay allowed")
		}
		// Calling Hide a second time now reports already protected by built-in defaults.
		if _, restored2, err := AddCustomBlockedSiteToFileWithHookOutcome(ctx, path, "mail.google.com", nil); err != ErrDuplicateBuiltInSite || restored2 {
			t.Fatalf("second Hide got restored=%t err=%v, want false, ErrDuplicateBuiltInSite", restored2, err)
		}
	})

	t.Run("non-exact built-in patterns still fail closed against narrower exceptions", func(t *testing.T) {
		for _, tc := range []struct {
			deny, host string
		}{
			{"*.okta.com", "team.okta.com"},
			{"github.com/login/*", "github.com"},
		} {
			path := filepath.Join(t.TempDir(), "policy.yaml")
			before := "allowed_exceptions: [" + tc.host + "]\n"
			if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, restored, err := AddCustomBlockedSiteToFileWithHookOutcome(ctx, path, tc.deny, nil); err == nil || restored || !strings.Contains(err.Error(), tc.host) {
				t.Fatalf("%s vs %s: want conflict error, got restored=%t err=%v", tc.deny, tc.host, restored, err)
			}
			if after, err := os.ReadFile(path); err != nil || string(after) != before {
				t.Fatalf("disk modified on rejected conflict: %s, %v", after, err)
			}
		}
	})

	t.Run("fails closed if manual allow_domains still exposes host", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "policy.yaml")
		before := "allow_domains: [\"*.google.com\"]\nallowed_exceptions: [mail.google.com]\n"
		if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, restored, err := AddCustomBlockedSiteToFileWithHookOutcome(ctx, path, "mail.google.com", nil); err == nil || restored {
			t.Fatalf("expected fail-closed error while manual allow_domains covers host, got restored=%t err=%v", restored, err)
		}
		if after, err := os.ReadFile(path); err != nil || string(after) != before {
			t.Fatalf("disk modified on manual allow_domains conflict: %s, %v", after, err)
		}
	})

	t.Run("overrides exception inherited via YAML merge cleanly", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "policy.yaml")
		before := "base: &b\n  allowed_exceptions: [mail.google.com]\n<<: *b\n"
		if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
		got, restored, err := AddCustomBlockedSiteToFileWithHookOutcome(ctx, path, "mail.google.com", nil)
		if err != nil || got != "mail.google.com" || !restored {
			t.Fatalf("expected merge override to succeed, got (%q, %t, %v)", got, restored, err)
		}
		cfg, err := LoadConfigFileSafe(path)
		if err != nil || len(cfg.AllowedExceptions) != 0 {
			t.Fatalf("expected mail.google.com cleared after merge override, got %v, %v", cfg.AllowedExceptions, err)
		}
	})
}
