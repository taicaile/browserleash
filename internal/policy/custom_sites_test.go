package policy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNormalizeCustomBlockedSite(t *testing.T) {
	valid := []struct {
		in      string
		want    string
		liveURL string
	}{
		{"x.com", "x.com", "https://x.com/home"},
		{"  X.COM  ", "x.com", "https://x.com/"},
		{"https://X.COM/", "x.com", "https://x.com/login"},
		{"http://Sub.Example.Com/Admin/*", "sub.example.com/Admin/*", "https://sub.example.com/Admin/users"},
		{"*.internal.company.com", "*.internal.company.com", "https://api.internal.company.com/v1"},
		{"*.example.co.uk", "*.example.co.uk", "https://app.example.co.uk/"},
		{"*.example.co.il", "*.example.co.il", "https://app.example.co.il/"},
		{"*.internal.company.local", "*.internal.company.local", "https://app.internal.company.local/"},
		{"github.com/myorg/*", "github.com/myorg/*", "https://github.com/myorg/repo"},
		{"localhost:3000", "localhost:3000", "http://localhost:3000/app"},
		{"127.0.0.1:8080", "127.0.0.1:8080", "http://127.0.0.1:8080/"},
		{"[::1]:8080", "[::1]:8080", "http://[::1]:8080/"},
	}
	for _, tc := range valid {
		got, err := NormalizeCustomBlockedSite(tc.in)
		if err != nil {
			t.Fatalf("NormalizeCustomBlockedSite(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeCustomBlockedSite(%q) = %q, want %q", tc.in, got, tc.want)
		}
		// P1-2 invariant: every accepted custom rule MUST actually block its live HTTPS/HTTP URL.
		eng, err := NewEngine(Config{DenyDomains: []string{got}}, false, "")
		if err != nil {
			t.Fatalf("NewEngine(%q): %v", got, err)
		}
		if res := eng.CheckURL(tc.liveURL); res.Allowed {
			t.Fatalf("accepted rule %q failed to block live URL %q", got, tc.liveURL)
		}
	}

	invalid := []string{
		"",
		"   ",
		"x.com y.com",
		"x.com/foo\u00a0bar", // P2-7: embedded Unicode NBSP
		"\tx.com",            // P2-7: leading tab before trim
		"x.com\n",            // P2-7: trailing newline before trim
		"user:pass@x.com",
		"user\uff20x.com",
		"x.com?foo=bar",
		"x.com#section",
		"x.com/secret%20file", // P1-2: percent-encoded space
		"x.com/ho%6De",        // P1-2: percent-encoded path char
		"file:///etc/passwd",
		"javascript://x.com",
		"ftp://example.com",
		"*",
		"*.*",
		"*.*.*",
		"*.*.com",   // P2-6: repeated/nested wildcard
		"*.*.co.uk", // P2-6: repeated wildcard over public suffix
		"*.example.*",
		"*.com",
		"*.org",
		"*.io",
		"*.co.uk",  // P2-6 / P2-4: public suffix
		"*.co.il",  // P2-4: ICANN public suffix via publicsuffix list
		"*.org.nz", // P2-4: ICANN public suffix via publicsuffix list
		"*.com.co", // P2-4: ICANN public suffix via publicsuffix list
		"*.com.au", // P2-6: two-part public suffix
		"*.co.jp",  // P2-6: two-part public suffix
		"*.org.uk", // P2-6: two-part public suffix
		"*.com.cn", // P2-6: two-part public suffix
		"sub.*.com",
		"sub.*.co.uk",
		"com.*",
		"http://*",
		"*/admin",
		"notadomain",
		".example.com",
		"example..com",
		"-bad.example.com",
		"x\u009b.com",
		"x\u202e.com",
		"x.com\\admin",
		strings.Repeat("a", 250) + ".com",
	}
	for _, raw := range invalid {
		if got, err := NormalizeCustomBlockedSite(raw); err == nil {
			t.Fatalf("NormalizeCustomBlockedSite(%q) expected error, got %q", raw, got)
		}
	}
}

func TestAddRemoveCustomBlockedSiteFilePersistenceAndSafety(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested-state")
	policyPath := filepath.Join(dir, "policy.yaml")

	// 1. Creating policy.yaml from scratch creates 0700 dir and 0600 file.
	norm, err := AddCustomBlockedSiteToFile(policyPath, "https://X.COM/")
	if err != nil {
		t.Fatalf("AddCustomBlockedSiteToFile: %v", err)
	}
	if norm != "x.com" {
		t.Fatalf("normalized = %q, want x.com", norm)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(policyPath)
		if err != nil {
			t.Fatalf("stat policy.yaml: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("policy.yaml mode = %o, want 0600", fi.Mode().Perm())
		}
	}

	// 2. Duplicate custom and built-in entries are rejected cleanly.
	if _, err := AddCustomBlockedSiteToFile(policyPath, "x.com"); err != ErrDuplicateCustomSite {
		t.Fatalf("expected ErrDuplicateCustomSite, got %v", err)
	}
	if _, err := AddCustomBlockedSiteToFile(policyPath, "https://MAIL.GOOGLE.COM/"); err != ErrDuplicateBuiltInSite {
		t.Fatalf("expected ErrDuplicateBuiltInSite, got %v", err)
	}

	// 3. Built-in defaults cannot be removed; trailing newline on remove is rejected (P2-7) and does NOT delete x.com.
	if _, err := RemoveCustomBlockedSiteFromFile(policyPath, "mail.google.com"); err != ErrBuiltInSiteImmutable {
		t.Fatalf("expected ErrBuiltInSiteImmutable, got %v", err)
	}
	if _, err := RemoveCustomBlockedSiteFromFile(policyPath, "x.com\n"); !errors.Is(err, ErrInvalidBlockedSite) {
		t.Fatalf("expected ErrInvalidBlockedSite for trailing newline on remove, got %v", err)
	}
	if _, err := RemoveCustomBlockedSiteFromFile(policyPath, "x.com\u00a0"); !errors.Is(err, ErrInvalidBlockedSite) {
		t.Fatalf("expected ErrInvalidBlockedSite for NBSP on remove, got %v", err)
	}
	cfgStillPresent, err := LoadConfigFileSafe(policyPath)
	if err != nil || !slices.Equal(cfgStillPresent.DenyDomains, []string{"x.com"}) {
		t.Fatalf("invalid remove mutated policy.yaml: err=%v cfg=%+v", err, cfgStillPresent)
	}

	// 4. Preserve ALL unrelated YAML fields and comments when adding/removing custom sites.
	richYAML := `# Keep this comment
mode: ask_risky
allow_domains:
  - docs.google.com
readonly_domains:
  - staging.example.com
deny_methods:
  - Browser.crash
deny_domains:
  - x.com
`
	if err := os.WriteFile(policyPath, []byte(richYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AddCustomBlockedSiteToFile(policyPath, "*.internal.company.com"); err != nil {
		t.Fatalf("add second custom site: %v", err)
	}
	cfg, err := LoadConfigFileSafe(policyPath)
	if err != nil {
		t.Fatalf("LoadConfigFileSafe after add: %v", err)
	}
	if cfg.Mode != ModeAskRisky {
		t.Fatalf("mode clobbered: got %q, want ask_risky", cfg.Mode)
	}
	if len(cfg.AllowDomains) != 1 || cfg.AllowDomains[0] != "docs.google.com" {
		t.Fatalf("allow_domains clobbered: %+v", cfg.AllowDomains)
	}
	if len(cfg.ReadOnlyDomains) != 1 || cfg.ReadOnlyDomains[0] != "staging.example.com" {
		t.Fatalf("readonly_domains clobbered: %+v", cfg.ReadOnlyDomains)
	}
	if len(cfg.DenyMethods) != 1 || cfg.DenyMethods[0] != "Browser.crash" {
		t.Fatalf("deny_methods clobbered: %+v", cfg.DenyMethods)
	}

	// Verify Engine atomic DomainListsSnapshot separation and exact deduplicated count.
	eng, err := NewEngine(cfg, false, policyPath)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	lists := eng.DomainListsSnapshot()
	if len(lists.BuiltIn) != len(DefaultDenyDomains) {
		t.Fatalf("len(builtIn) = %d, want %d", len(lists.BuiltIn), len(DefaultDenyDomains))
	}
	if !slices.Equal(lists.Custom, []string{"*.internal.company.com", "x.com"}) {
		t.Fatalf("unexpected custom domains: %+v", lists.Custom)
	}
	if len(lists.Blocked) != len(lists.BuiltIn)+len(lists.Custom) {
		t.Fatalf("len(all) = %d, want %d", len(lists.Blocked), len(lists.BuiltIn)+len(lists.Custom))
	}

	// 5. Remove custom site preserves unrelated fields.
	removed, err := RemoveCustomBlockedSiteFromFile(policyPath, "x.com")
	if err != nil || removed != "x.com" {
		t.Fatalf("RemoveCustomBlockedSiteFromFile(x.com) = (%q, %v)", removed, err)
	}
	cfg2, err := LoadConfigFileSafe(policyPath)
	if err != nil {
		t.Fatalf("LoadConfigFileSafe after remove: %v", err)
	}
	if cfg2.Mode != ModeAskRisky || !slices.Equal(cfg2.DenyDomains, []string{"*.internal.company.com"}) {
		t.Fatalf("unexpected config after remove: %+v", cfg2)
	}

	// 6. Reject symlink policy file cleanly.
	if runtime.GOOS != "windows" {
		symDir := t.TempDir()
		targetFile := filepath.Join(symDir, "real.yaml")
		if err := os.WriteFile(targetFile, []byte("mode: look_only\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		symPath := filepath.Join(symDir, "policy.yaml")
		if err := os.Symlink(targetFile, symPath); err != nil {
			t.Fatal(err)
		}
		if _, err := AddCustomBlockedSiteToFile(symPath, "example.org"); err != ErrPolicySymlink {
			t.Fatalf("expected ErrPolicySymlink, got %v", err)
		}
	}

	// 7. Enforce MaxCustomBlockedSitesCount (500) cap.
	capPath := filepath.Join(t.TempDir(), "cap-policy.yaml")
	var sb strings.Builder
	sb.WriteString("deny_domains:\n")
	for i := 0; i < MaxCustomBlockedSitesCount; i++ {
		fmt.Fprintf(&sb, "  - site-%d.example.com\n", i)
	}
	if err := os.WriteFile(capPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AddCustomBlockedSiteToFile(capPath, "overflow.example.com"); err != ErrCustomSiteLimitReached {
		t.Fatalf("expected ErrCustomSiteLimitReached, got %v", err)
	}
}

func TestCustomBlockedSitesR1Regressions(t *testing.T) {
	t.Run("P1-1 case-sensitive path removal keeps example.com/Admin blocked when removing example.com/admin", func(t *testing.T) {
		policyPath := filepath.Join(t.TempDir(), "policy.yaml")
		initial := "deny_domains:\n  - example.com/Admin\n  - example.com/admin\n"
		if err := os.WriteFile(policyPath, []byte(initial), 0o600); err != nil {
			t.Fatal(err)
		}
		removed, err := RemoveCustomBlockedSiteFromFile(policyPath, "example.com/admin")
		if err != nil || removed != "example.com/admin" {
			t.Fatalf("RemoveCustomBlockedSiteFromFile(example.com/admin) = (%q, %v)", removed, err)
		}
		cfg, err := LoadConfigFileSafe(policyPath)
		if err != nil {
			t.Fatalf("LoadConfigFileSafe: %v", err)
		}
		if !slices.Equal(cfg.DenyDomains, []string{"example.com/Admin"}) {
			t.Fatalf("expected only example.com/Admin to remain, got %v", cfg.DenyDomains)
		}
		eng, err := NewEngine(cfg, false, policyPath)
		if err != nil {
			t.Fatal(err)
		}
		if eng.CheckURL("https://example.com/Admin").Allowed {
			t.Fatal("expected https://example.com/Admin to remain blocked")
		}
		if !eng.CheckURL("https://example.com/admin").Allowed {
			t.Fatal("expected https://example.com/admin to be allowed after removal")
		}
	})

	t.Run("P1-5 rejects edit that would exceed 1 MiB policy file size cap leaving original untouched", func(t *testing.T) {
		policyPath := filepath.Join(t.TempDir(), "policy.yaml")
		// Build a valid YAML file right under 1 MiB (e.g. 1 MiB - 10 bytes) via a comment block.
		header := "deny_domains:\n  - existing.example.com\n"
		commentPrefix := "# "
		padLen := maxPolicyFileBytes - len(header) - len(commentPrefix) - 12
		nearLimit := []byte(header + commentPrefix + strings.Repeat("p", padLen) + "\n")
		if len(nearLimit) >= maxPolicyFileBytes {
			t.Fatalf("test fixture already >= 1 MiB: %d", len(nearLimit))
		}
		if err := os.WriteFile(policyPath, nearLimit, 0o600); err != nil {
			t.Fatal(err)
		}
		// Sanity-check the original file parses cleanly.
		if _, err := LoadConfigFileSafe(policyPath); err != nil {
			t.Fatalf("fixture failed to load: %v", err)
		}

		if _, err := AddCustomBlockedSiteToFile(policyPath, "extra-domain.example.com"); !errors.Is(err, ErrPolicyFileTooLarge) {
			t.Fatalf("expected ErrPolicyFileTooLarge, got %v", err)
		}
		afterBytes, err := os.ReadFile(policyPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(afterBytes, nearLimit) {
			t.Fatalf("original near-limit policy file was modified on rejected oversized write (before=%d after=%d)", len(nearLimit), len(afterBytes))
		}
	})

	t.Run("P2-8 rejects adding custom block rule shadowed by existing allow_domains", func(t *testing.T) {
		policyPath := filepath.Join(t.TempDir(), "policy.yaml")
		initial := "allow_domains:\n  - \"*.example.com\"\n"
		if err := os.WriteFile(policyPath, []byte(initial), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := AddCustomBlockedSiteToFile(policyPath, "secret.example.com"); !errors.Is(err, ErrShadowedByAllowRule) {
			t.Fatalf("expected ErrShadowedByAllowRule, got %v", err)
		}
		cfg, err := LoadConfigFileSafe(policyPath)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.DenyDomains) != 0 || !slices.Equal(cfg.AllowDomains, []string{"*.example.com"}) {
			t.Fatalf("policy file unexpectedly mutated on allow-list conflict: %+v", cfg)
		}
	})

	t.Run("P2-9 removing last custom rule under YAML merge writes explicit empty deny_domains and drops rule", func(t *testing.T) {
		policyPath := filepath.Join(t.TempDir(), "policy.yaml")
		mergedYAML := `base: &base
  deny_domains:
    - inherited.example.com
<<: *base
`
		if err := os.WriteFile(policyPath, []byte(mergedYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		removed, err := RemoveCustomBlockedSiteFromFile(policyPath, "inherited.example.com")
		if err != nil || removed != "inherited.example.com" {
			t.Fatalf("RemoveCustomBlockedSiteFromFile under YAML merge = (%q, %v)", removed, err)
		}
		cfg, err := LoadConfigFileSafe(policyPath)
		if err != nil {
			t.Fatalf("LoadConfigFileSafe after merge removal: %v", err)
		}
		if len(cfg.DenyDomains) != 0 {
			t.Fatalf("expected inherited.example.com to be genuinely removed, still got %v", cfg.DenyDomains)
		}
		eng, err := NewEngine(cfg, false, policyPath)
		if err != nil {
			t.Fatal(err)
		}
		if !eng.CheckURL("https://inherited.example.com/").Allowed {
			t.Fatal("expected inherited.example.com to be allowed after removal")
		}
	})

	t.Run("R2 P1-1 rejects path glob allow_domains shadowing concrete deny path", func(t *testing.T) {
		policyPath := filepath.Join(t.TempDir(), "policy.yaml")
		initial := "allow_domains:\n  - \"x.com/private*\"\n"
		if err := os.WriteFile(policyPath, []byte(initial), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := AddCustomBlockedSiteToFile(policyPath, "x.com/private/file"); !errors.Is(err, ErrShadowedByAllowRule) {
			t.Fatalf("expected ErrShadowedByAllowRule for x.com/private/file shadowed by x.com/private*, got %v", err)
		}
		if _, err := AddCustomBlockedSiteToFile(policyPath, "x.com/private/sub/*"); !errors.Is(err, ErrShadowedByAllowRule) {
			t.Fatalf("expected ErrShadowedByAllowRule for x.com/private/sub/* shadowed by x.com/private*, got %v", err)
		}
		// R3 P1-1: wildcard deny path x.com/private/data* under x.com/private* MUST be rejected as shadowed.
		if _, err := AddCustomBlockedSiteToFile(policyPath, "x.com/private/data*"); !errors.Is(err, ErrShadowedByAllowRule) {
			t.Fatalf("expected ErrShadowedByAllowRule for x.com/private/data* shadowed by x.com/private*, got %v", err)
		}
		// R3 P1-1: compound allow glob x.com/teams/*/private/* MUST reject concrete and wildcard shadowed paths.
		compoundPath := filepath.Join(t.TempDir(), "compound-policy.yaml")
		if err := os.WriteFile(compoundPath, []byte("allow_domains:\n  - \"x.com/teams/*/private/*\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := AddCustomBlockedSiteToFile(compoundPath, "x.com/teams/acme/private/file"); !errors.Is(err, ErrShadowedByAllowRule) {
			t.Fatalf("expected ErrShadowedByAllowRule for x.com/teams/acme/private/file shadowed by x.com/teams/*/private/*, got %v", err)
		}
		if _, err := AddCustomBlockedSiteToFile(compoundPath, "x.com/teams/acme/private/*"); !errors.Is(err, ErrShadowedByAllowRule) {
			t.Fatalf("expected ErrShadowedByAllowRule for x.com/teams/acme/private/* shadowed by x.com/teams/*/private/*, got %v", err)
		}
		if _, err := AddCustomBlockedSiteToFile(compoundPath, "x.com/teams/acme/public/file"); err != nil {
			t.Fatalf("expected non-shadowed x.com/teams/acme/public/file to succeed, got %v", err)
		}
		// Non-shadowed sibling path must still succeed.
		if _, err := AddCustomBlockedSiteToFile(policyPath, "x.com/public/file"); err != nil {
			t.Fatalf("expected non-shadowed x.com/public/file to succeed, got %v", err)
		}
		// Verify Engine.DomainListsSnapshot agrees with CheckURL when a glob-shadowed rule exists in YAML.
		eng, err := NewEngine(Config{
			AllowDomains: []string{"x.com/private*"},
			DenyDomains:  []string{"x.com/private/file", "x.com/public/file"},
		}, false, "")
		if err != nil {
			t.Fatal(err)
		}
		if !eng.CheckURL("https://x.com/private/file").Allowed {
			t.Fatal("expected https://x.com/private/file to be allowed by x.com/private*")
		}
		lists := eng.DomainListsSnapshot()
		if slices.Contains(lists.Custom, "x.com/private/file") {
			t.Fatalf("glob-shadowed rule x.com/private/file should not be listed as active custom block: %v", lists.Custom)
		}
		if !slices.Contains(lists.Custom, "x.com/public/file") {
			t.Fatalf("expected x.com/public/file to remain active custom block: %v", lists.Custom)
		}
	})

	t.Run("R2 P2-5 removes ALL canonical host duplicates in a single pass", func(t *testing.T) {
		policyPath := filepath.Join(t.TempDir(), "policy.yaml")
		initial := "deny_domains:\n  - Example.com\n  - example.com\n  - EXAMPLE.COM/\n  - keep.example.org\n"
		if err := os.WriteFile(policyPath, []byte(initial), 0o600); err != nil {
			t.Fatal(err)
		}
		removed, err := RemoveCustomBlockedSiteFromFile(policyPath, "example.com")
		if err != nil || removed == "" {
			t.Fatalf("RemoveCustomBlockedSiteFromFile(example.com) with canonical duplicates = (%q, %v)", removed, err)
		}
		cfg, err := LoadConfigFileSafe(policyPath)
		if err != nil {
			t.Fatalf("LoadConfigFileSafe: %v", err)
		}
		if !slices.Equal(cfg.DenyDomains, []string{"keep.example.org"}) {
			t.Fatalf("expected all canonical example.com duplicates removed leaving only keep.example.org, got %v", cfg.DenyDomains)
		}
	})

	t.Run("R5 P1 linear-time globCovers edge cases and 400x400 shared wildcard prefix/suffix compile speed", func(t *testing.T) {
		cases := []struct {
			allow string
			deny  string
			want  bool
		}{
			{"/*", "/anything/here", true},
			{"/private*", "/private/data*", true},
			{"/teams/*/private/*", "/teams/acme/private/file", true},
			{"/teams/*/private/*", "/teams/acme/private/*", true},
			{"/teams/*/private/*", "/teams/acme/private", true},
			{"/a*b*c", "/aXbYc", true},
			{"/a*b*c", "/a*b*c", true},
			{"/a*b*c", "/aXb*c", true},
			{"/*a*", "/a", true},
			{"/a*a", "/a", false},
			{"/*xy*", "/x*y", false},
			{"/private/data", "/private/*", false},
		}
		for _, tc := range cases {
			if got := pathPatternCovers(tc.allow, tc.deny); got != tc.want {
				t.Fatalf("pathPatternCovers(%q, %q) = %v, want %v", tc.allow, tc.deny, got, tc.want)
			}
		}

		// Exact Codex R5 400x400 shared wildcard prefix & suffix fixture (160,000 long pairs).
		pad := strings.Repeat("a", 175)
		allow := make([]string, 0, 400)
		deny := make([]string, 0, 400)
		for i := 0; i < 400; i++ {
			allow = append(allow, fmt.Sprintf("example.com/teams/*/projects/%03d/%s/allow/*", i, pad))
			deny = append(deny, fmt.Sprintf("example.com/teams/*/projects/%03d/%s/deny/*", i, pad))
		}
		start := time.Now()
		eng, err := NewEngine(Config{
			AllowDomains: allow,
			DenyDomains:  deny,
		}, false, "")
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("NewEngine(400x400 compound): %v", err)
		}
		t.Logf("R5 400x400 compound wildcard policy compile took %v", elapsed)
		if elapsed > 200*time.Millisecond {
			t.Fatalf("400x400 compound wildcard compile took %v (want < 200ms)", elapsed)
		}
		lists := eng.DomainListsSnapshot()
		if len(lists.Custom) != 400 {
			t.Fatalf("expected 400 active custom deny rules, got %d", len(lists.Custom))
		}
	})

	t.Run("removing last custom rule writes BrowserLeash local policy header", func(t *testing.T) {
		policyPath := filepath.Join(t.TempDir(), "policy.yaml")
		if _, err := AddCustomBlockedSiteToFile(policyPath, "temp-only.example.com"); err != nil {
			t.Fatalf("AddCustomBlockedSiteToFile: %v", err)
		}
		if _, err := RemoveCustomBlockedSiteFromFile(policyPath, "temp-only.example.com"); err != nil {
			t.Fatalf("RemoveCustomBlockedSiteFromFile: %v", err)
		}
		raw, err := os.ReadFile(policyPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != "# BrowserLeash local policy\n" {
			t.Fatalf("empty policy header = %q, want %q", string(raw), "# BrowserLeash local policy\n")
		}
	})
}
