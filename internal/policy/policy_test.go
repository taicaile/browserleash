package policy

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestDefaultSensitiveDomains(t *testing.T) {
	eng, err := NewEngine(Config{}, false, "")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	blocked := []string{
		"https://accounts.google.com/signin",
		"https://mail.google.com/mail/u/0/#inbox",
		"https://my.1password.com/vaults",
		"https://1password.eu/",
		"https://vault.bitwarden.com/#/vault",
		"https://dashboard.stripe.com/payments",
		"https://www.paypal.com/myaccount",
		"https://paypal.com/signin",
		"https://console.aws.amazon.com/iam",
		"https://dash.cloudflare.com/abc",
		"https://github.com/settings/tokens",
		"https://github.com/settings",
		"https://github.com/login",
	}
	for _, u := range blocked {
		if res := eng.CheckURL(u); res.Allowed {
			t.Errorf("expected %q to be blocked by default deny list", u)
		}
	}

	allowed := []string{
		"https://example.com/",
		"https://github.com/taicaile/browserleash",
		"https://docs.python.org/3/",
		"about:blank",
	}
	for _, u := range allowed {
		if res := eng.CheckURL(u); !res.Allowed {
			t.Errorf("expected %q to be allowed, got reason: %s", u, res.Reason)
		}
	}
}

func TestAllowOverridesDenyAndDisableDefaults(t *testing.T) {
	eng, err := NewEngine(Config{
		AllowDomains: []string{"mail.google.com"},
		DenyDomains:  []string{"*.corp.example.com"},
	}, false, "")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	if res := eng.CheckURL("https://mail.google.com/mail"); !res.Allowed {
		t.Errorf("expected allow_domains to override default deny, got: %s", res.Reason)
	}
	if res := eng.CheckURL("https://accounts.google.com/"); res.Allowed {
		t.Error("expected accounts.google.com to remain blocked")
	}
	if res := eng.CheckURL("https://app.corp.example.com/home"); res.Allowed {
		t.Error("expected custom deny_domains pattern to block")
	}

	useDefaults := false
	engNoDefaults, err := NewEngine(Config{
		UseDefaultDenyDomains: &useDefaults,
	}, false, "")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	if res := engNoDefaults.CheckURL("https://accounts.google.com/"); !res.Allowed {
		t.Errorf("expected defaults disabled, got: %s", res.Reason)
	}
}

func TestReadOnlyModeMethods(t *testing.T) {
	eng, err := NewEngine(Config{}, true, "")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	allowed := []string{
		"Page.captureScreenshot",
		"DOM.getDocument",
		"DOM.querySelector",
		"Accessibility.getFullAXTree",
		"Log.enable",
		"Console.enable",
		"Runtime.enable",
		"Network.enable",
		"Target.getTargets",
		"Target.attachToTarget",
	}
	for _, m := range allowed {
		if res := eng.CheckMethod(m, "https://example.com", ""); !res.Allowed {
			t.Errorf("expected read-only mode to allow %s, got: %s", m, res.Reason)
		}
	}

	blocked := []string{
		"Input.dispatchMouseEvent",
		"Input.insertText",
		"Network.getCookies",
		"Network.getAllCookies",
		"Storage.getCookies",
		"Storage.setCookies",
		"Storage.clearCookies",
		"Runtime.evaluate",
		"Runtime.callFunctionOn",
		"DOM.setOuterHTML",
		"Page.setDocumentContent",
		"Browser.setDownloadBehavior",
	}
	for _, m := range blocked {
		if res := eng.CheckMethod(m, "https://example.com", ""); res.Allowed {
			t.Errorf("expected read-only mode to block %s", m)
		}
	}

	// External Page.navigate blocked in read-only mode, same-origin allowed.
	if res := eng.CheckMethod("Page.navigate", "https://example.com/a", "https://other.org/"); res.Allowed {
		t.Error("expected external Page.navigate to be blocked in read-only mode")
	}
	if res := eng.CheckMethod("Page.navigate", "about:blank", "https://example.com/"); res.Allowed {
		t.Error("expected about:blank -> external Page.navigate to be blocked in read-only mode")
	}
	if res := eng.CheckMethod("Page.navigate", "https://example.com/a", "https://example.com/b"); !res.Allowed {
		t.Errorf("expected same-origin Page.navigate to be allowed, got: %s", res.Reason)
	}
}

func TestPerDomainReadOnlyAndCustomDenyMethods(t *testing.T) {
	eng, err := NewEngine(Config{
		ReadOnlyDomains: []string{"prod.example.com"},
		DenyMethods:     []string{"Browser.setDownloadBehavior", "Fetch.*"},
	}, false, "")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	if res := eng.CheckMethod("Runtime.evaluate", "https://dev.example.com", ""); !res.Allowed {
		t.Errorf("expected dev.example.com to allow Runtime.evaluate, got: %s", res.Reason)
	}
	if res := eng.CheckMethod("Runtime.evaluate", "https://prod.example.com/dashboard", ""); res.Allowed {
		t.Error("expected prod.example.com to block Runtime.evaluate via readonly_domains")
	}
	if res := eng.CheckMethod("Page.captureScreenshot", "https://prod.example.com/dashboard", ""); !res.Allowed {
		t.Errorf("expected prod.example.com to allow Page.captureScreenshot, got: %s", res.Reason)
	}
	if res := eng.CheckMethod("Fetch.enable", "https://dev.example.com", ""); res.Allowed {
		t.Error("expected Fetch.enable to be blocked by custom deny_methods")
	}
}

func TestLiveReloadYAMLAndErrorPreservation(t *testing.T) {
	tmpDir := t.TempDir()
	polPath := filepath.Join(tmpDir, "policy.yaml")

	initial := `
deny_domains:
  - "secret.example.com"
readonly: false
`
	if err := os.WriteFile(polPath, []byte(initial), 0o600); err != nil {
		t.Fatalf("write initial policy: %v", err)
	}
	cfg, err := LoadConfigFile(polPath)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}
	eng, err := NewEngine(cfg, false, polPath)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if eng.CheckURL("https://secret.example.com").Allowed {
		t.Fatal("expected secret.example.com blocked initially")
	}
	if !eng.CheckURL("https://newly-blocked.example.com").Allowed {
		t.Fatal("expected newly-blocked.example.com allowed initially")
	}

	// Update policy file and reload.
	updated := `
deny_domains:
  - "newly-blocked.example.com"
readonly: true
`
	if err := os.WriteFile(polPath, []byte(updated), 0o600); err != nil {
		t.Fatalf("write updated policy: %v", err)
	}
	if err := eng.Reload(); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if eng.CheckURL("https://newly-blocked.example.com").Allowed {
		t.Fatal("expected newly-blocked.example.com blocked after reload")
	}
	if !eng.GlobalReadOnly() {
		t.Fatal("expected readonly=true after reload")
	}

	// Corrupt policy file should fail Reload() while keeping last good policy intact.
	if err := os.WriteFile(polPath, []byte("deny_domains: [unclosed"), 0o600); err != nil {
		t.Fatalf("write corrupt policy: %v", err)
	}
	if err := eng.Reload(); err == nil {
		t.Fatal("expected error reloading invalid YAML")
	}
	if eng.CheckURL("https://newly-blocked.example.com").Allowed {
		t.Fatal("previous valid policy should remain active after failed reload")
	}
}

func TestURLCanonicalizationEdgeCases(t *testing.T) {
	eng, err := NewEngine(Config{
		DenyDomains: []string{
			"example.org/Admin/*",
			"port.example.com:8443/secret/*",
			"[::1]:9443/private/*",
		},
		AllowDomains: []string{
			"mail.google.com./AllowedCase/*",
		},
	}, false, "")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	cases := []struct {
		name    string
		url     string
		allowed bool
	}{
		// Terminal DNS dot normalization
		{"terminal-dot-default-deny", "https://accounts.google.com./signin", false},
		{"double-terminal-dot", "https://mail.google.com../mail", false},
		{"terminal-dot-allow-override", "https://mail.google.com/AllowedCase/item", true},

		// Path case sensitivity preserved (do NOT lowercase configured paths)
		{"case-sensitive-deny-match", "https://example.org/Admin/users", false},
		{"case-sensitive-deny-different-case", "https://example.org/admin/users", true},
		{"case-sensitive-allow-different-case", "https://mail.google.com/allowedcase/item", false},

		// Dot-segment and percent-encoding traversal normalization
		{"dot-segment-traversal-github", "https://github.com/foo/../settings/tokens", false},
		{"dot-segment-nested", "https://github.com/settings/./tokens", false},
		{"percent-encoded-settings", "https://github.com/%73ettings/tokens", false},
		{"dot-segment-admin", "https://example.org/public/../Admin/panel", false},

		// Explicit vs default ports & IPv6 brackets
		{"explicit-port-match", "https://port.example.com:8443/secret/keys", false},
		{"explicit-port-mismatch", "https://port.example.com:443/secret/keys", true},
		{"ipv6-bracketed-deny", "https://[::1]:9443/private/data", false},
		{"ipv6-bracketed-other-port", "https://[::1]:8080/private/data", true},

		// Safe internal vs always-blocked internal browser URLs
		{"about-blank", "about:blank", true},
		{"about-srcdoc", "about:srcdoc", true},
		{"chrome-newtab-denied", "chrome://newtab/", false},
		{"edge-newtab-denied", "edge://newtab/", false},
		{"chrome-settings-denied", "chrome://settings/passwords", false},
		{"chrome-password-manager-denied", "chrome://password-manager/passwords", false},
		{"file-scheme-denied", "file:///etc/passwd", false},
		{"overly-nested-wrapper-denied", "view-source:view-source:view-source:view-source:view-source:view-source:view-source:view-source:view-source:view-source:https://example.com/", false},

		// Malformed / ambiguous URLs fail closed
		{"malformed-scheme", "://missing-scheme", false},
		{"malformed-empty-host", "http://:80/test", false},
		{"malformed-port-overflow", "http://example.com:99999/", false},
		{"malformed-unbracketed-ipv6", "http://::1/test", false},
		{"malformed-control-char", "https://example.com/\nfoo", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := eng.CheckURL(tc.url)
			if res.Allowed != tc.allowed {
				t.Errorf("CheckURL(%q) allowed=%v (reason=%q), want %v", tc.url, res.Allowed, res.Reason, tc.allowed)
			}
		})
	}
}

func TestReadOnlySameOriginIncludesEffectivePort(t *testing.T) {
	eng, err := NewEngine(Config{}, true, "")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	if res := eng.CheckMethod("Page.navigate", "http://example.com:80/a", "http://example.com/b"); !res.Allowed {
		t.Errorf("expected http:80 and default http to be same-origin, got: %s", res.Reason)
	}
	if res := eng.CheckMethod("Page.navigate", "https://example.com:443/a", "https://example.com/b"); !res.Allowed {
		t.Errorf("expected https:443 and default https to be same-origin, got: %s", res.Reason)
	}
	if res := eng.CheckMethod("Page.navigate", "http://example.com/a", "http://example.com:8080/b"); res.Allowed {
		t.Error("expected different port http:8080 to be treated as external navigation in read-only mode")
	}
	if res := eng.CheckMethod("Page.navigate", "https://example.com/a", "https://example.com./b"); !res.Allowed {
		t.Errorf("expected canonical terminal dot host to be same-origin, got: %s", res.Reason)
	}
}

func TestUnscopedCredentialMethodsDeniedWhenProtectedDomainsExist(t *testing.T) {
	// Even with readonly=false, unscoped cross-origin credential methods must be blocked
	// whenever domain protections are active.
	eng, err := NewEngine(Config{}, false, "")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	for _, m := range []string{
		"Network.getAllCookies",
		"Storage.getCookies",
		"Storage.setCookies",
		"Storage.clearCookies",
		"Network.clearBrowserCookies",
	} {
		if res := eng.CheckMethod(m, "https://example.com", ""); res.Allowed {
			t.Errorf("expected unscoped credential method %s to be denied while domain rules active", m)
		}
	}

	// Network.getCookies without explicit URLs denied; with safe URLs allowed; with denied URL blocked.
	if res := eng.CheckMethod("Network.getCookies", "https://example.com", ""); res.Allowed {
		t.Error("expected Network.getCookies without explicit urls to be denied")
	}
	if res := eng.CheckMethod("Network.getCookies", "https://example.com", "", "https://example.com/"); !res.Allowed {
		t.Errorf("expected Network.getCookies with explicit safe url allowed in non-readonly mode, got: %s", res.Reason)
	}
	if res := eng.CheckMethod("Network.getCookies", "https://example.com", "", "https://example.com/", "https://mail.google.com/"); res.Allowed {
		t.Error("expected Network.getCookies with denied url in list to be denied")
	}
}

func TestReadOnlyMCPInitAndExplicitAllowlist(t *testing.T) {
	eng, err := NewEngine(Config{}, true, "")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	mcpInitMethods := []string{
		"Browser.getVersion",
		"Target.setDiscoverTargets",
		"Target.setAutoAttach",
		"Page.enable",
		"Page.setLifecycleEventsEnabled",
		"WebMCP.enable",
		"Emulation.setFocusEmulationEnabled",
		"Runtime.enable",
		"Log.enable",
		"Network.enable",
		"DOM.getDocument",
		"Accessibility.getFullAXTree",
		"Page.captureScreenshot",
	}
	for _, m := range mcpInitMethods {
		if res := eng.CheckMethod(m, "https://example.com", ""); !res.Allowed {
			t.Errorf("expected read-only mode to allow MCP init/read method %s, got: %s", m, res.Reason)
		}
	}

	// Explicit allowlist rejects unknown/unreviewed DOM or WebMCP methods (no broad wildcards).
	for _, m := range []string{
		"DOM.unreviewedMutationMethod",
		"WebMCP.invokeTool",
		"Runtime.evaluate",
		"Input.dispatchMouseEvent",
		"Network.getCookies",
	} {
		if res := eng.CheckMethod(m, "https://example.com", "", "https://example.com"); res.Allowed {
			t.Errorf("expected read-only mode to block %s", m)
		}
	}
}

func TestReadOnlyDomainsBlocksExplicitCookieMethods(t *testing.T) {
	// Case 1: readonly_domains with default deny_domains enabled.
	eng, err := NewEngine(Config{
		ReadOnlyDomains: []string{"readonly.example"},
	}, false, "")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	// Ordinary session requesting cookies for a readonly_domains URL must be denied.
	if res := eng.CheckMethod("Network.getCookies", "https://example.com/", "", "https://readonly.example/"); res.Allowed {
		t.Fatal("expected Network.getCookies targeting readonly_domains URL to be denied")
	}
	// Mixed [allowed, readonly] array must be denied.
	if res := eng.CheckMethod("Network.getCookies", "https://example.com/", "", "https://example.com/", "https://readonly.example/app"); res.Allowed {
		t.Fatal("expected Network.getCookies with mixed allowed + readonly URLs to be denied")
	}
	// Mutating cookie methods targeting readonly_domains URL must also be denied.
	if res := eng.CheckMethod("Network.setCookie", "https://example.com/", "", "https://readonly.example/"); res.Allowed {
		t.Fatal("expected Network.setCookie targeting readonly_domains URL to be denied")
	}
	// Explicit safe URL remains allowed on ordinary session.
	if res := eng.CheckMethod("Network.getCookies", "https://example.com/", "", "https://example.com/"); !res.Allowed {
		t.Fatalf("expected Network.getCookies for ordinary safe URL allowed, got: %s", res.Reason)
	}

	// Case 2: Policy with ONLY readonly_domains (no deny_domains at all).
	useDefaults := false
	engROOnly, err := NewEngine(Config{
		UseDefaultDenyDomains: &useDefaults,
		ReadOnlyDomains:       []string{"readonly.example"},
	}, false, "")
	if err != nil {
		t.Fatalf("NewEngine readonly-only failed: %v", err)
	}

	for _, unscoped := range []string{"Network.getAllCookies", "Storage.getCookies", "Network.getCookies"} {
		if res := engROOnly.CheckMethod(unscoped, "https://example.com/", ""); res.Allowed {
			t.Errorf("expected unscoped %s denied when readonly_domains is active without deny_domains", unscoped)
		}
	}
	if res := engROOnly.CheckMethod("Network.getCookies", "https://example.com/", "", "https://readonly.example/"); res.Allowed {
		t.Fatal("expected explicit readonly_domains Network.getCookies denied in readonly-only policy")
	}
	if res := engROOnly.CheckMethod("Network.getCookies", "https://example.com/", "", "https://example.com/"); !res.Allowed {
		t.Fatalf("expected explicit safe URL Network.getCookies allowed in readonly-only policy, got: %s", res.Reason)
	}
}

func TestSetGlobalReadOnlyLiveAndConcurrent(t *testing.T) {
	eng, err := NewEngine(Config{}, false, "")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	if eng.GlobalReadOnly() {
		t.Fatal("expected initial GlobalReadOnly=false")
	}
	if res := eng.CheckMethod("Runtime.evaluate", "https://example.com/", ""); !res.Allowed {
		t.Fatalf("expected Runtime.evaluate allowed before readonly, got: %s", res.Reason)
	}

	if got := eng.SetGlobalReadOnly(true); !got {
		t.Fatal("expected SetGlobalReadOnly(true) to return true")
	}
	if !eng.GlobalReadOnly() {
		t.Fatal("expected GlobalReadOnly()=true after toggle")
	}
	if res := eng.CheckMethod("Runtime.evaluate", "https://example.com/", ""); res.Allowed {
		t.Fatal("expected Runtime.evaluate blocked after SetGlobalReadOnly(true)")
	}
	if res := eng.CheckMethod("Page.captureScreenshot", "https://example.com/", ""); !res.Allowed {
		t.Fatalf("expected read-only observation method allowed, got: %s", res.Reason)
	}

	// Concurrent toggle and evaluation under -race detector.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if id%2 == 0 {
					eng.SetGlobalReadOnly(j%2 == 0)
				} else {
					_ = eng.GlobalReadOnly()
					_ = eng.CheckMethod("Runtime.evaluate", "https://example.com/", "")
					_ = eng.IsReadOnlyURL("https://example.com/")
				}
			}
		}(i)
	}
	wg.Wait()

	if got := eng.SetGlobalReadOnly(false); got {
		t.Fatal("expected SetGlobalReadOnly(false) to return false")
	}
	if eng.GlobalReadOnly() {
		t.Fatal("expected GlobalReadOnly()=false after turning off")
	}
	if res := eng.CheckMethod("Runtime.evaluate", "https://example.com/", ""); !res.Allowed {
		t.Fatalf("expected Runtime.evaluate allowed again, got: %s", res.Reason)
	}
}

func TestReloadPreservesLiveSetGlobalReadOnly(t *testing.T) {
	tmpDir := t.TempDir()
	polPath := filepath.Join(tmpDir, "policy.yaml")

	v1 := `
deny_domains:
  - "old-denied.example.com"
readonly: false
`
	if err := os.WriteFile(polPath, []byte(v1), 0o600); err != nil {
		t.Fatalf("write v1 policy: %v", err)
	}
	cfg, err := LoadConfigFile(polPath)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}
	eng, err := NewEngine(cfg, false, polPath)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Toggle read-only ON live.
	eng.SetGlobalReadOnly(true)
	if !eng.GlobalReadOnly() {
		t.Fatal("expected GlobalReadOnly=true")
	}

	// Update policy file (keeping readonly: false) and reload.
	v2 := `
deny_domains:
  - "new-denied.example.com"
readonly: false
`
	if err := os.WriteFile(polPath, []byte(v2), 0o600); err != nil {
		t.Fatalf("write v2 policy: %v", err)
	}
	if err := eng.Reload(); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}

	// Live read-only override MUST survive Reload(), AND new domain rules MUST take effect.
	if !eng.GlobalReadOnly() {
		t.Fatal("expected live GlobalReadOnly=true to persist across Reload()")
	}
	if res := eng.CheckMethod("Runtime.evaluate", "https://example.com/", ""); res.Allowed {
		t.Fatal("expected writes to remain blocked after Reload()")
	}
	if res := eng.CheckURL("https://new-denied.example.com/"); res.Allowed {
		t.Fatal("expected reloaded deny_domains rule to block new-denied.example.com")
	}
}

func TestBlockedDomainsSortedAndDeduplicated(t *testing.T) {
	eng, err := NewEngine(Config{
		DenyDomains:  []string{"z.example.com", "a.example.com", "mail.google.com", "a.example.com"},
		AllowDomains: []string{"mail.google.com"},
	}, false, "")
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	blocked := eng.BlockedDomains()
	if len(blocked) < len(DefaultDenyDomains) {
		t.Fatalf("expected at least %d blocked domains, got %d", len(DefaultDenyDomains), len(blocked))
	}
	foundA, foundZ, foundMail := false, false, false
	for i, d := range blocked {
		if i > 0 && blocked[i-1] >= d {
			t.Fatalf("BlockedDomains not strictly sorted/deduplicated at %d: %q >= %q", i, blocked[i-1], d)
		}
		if d == "a.example.com" {
			foundA = true
		}
		if d == "z.example.com" {
			foundZ = true
		}
		if d == "mail.google.com" {
			foundMail = true
		}
	}
	if !foundA || !foundZ {
		t.Fatalf("expected custom domains a.example.com and z.example.com in %v", blocked)
	}
	if foundMail {
		t.Fatalf("expected allow_domains override mail.google.com to be omitted from %v", blocked)
	}

	defaults := DefaultBlockedDomains()
	if len(defaults) != len(DefaultDenyDomains) {
		t.Fatalf("expected %d default blocked domains, got %d", len(DefaultDenyDomains), len(defaults))
	}
}

func TestLoadConfigFileSafeRejectsSymlinkAndTracksExplicitReadOnly(t *testing.T) {
	tmpDir := t.TempDir()
	realPath := filepath.Join(tmpDir, "real-policy.yaml")
	if err := os.WriteFile(realPath, []byte("deny_domains:\n  - secret.example.com\nreadonly: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfigFileSafe(realPath)
	if err != nil {
		t.Fatalf("LoadConfigFileSafe(real): %v", err)
	}
	if cfg.ReadOnlyExplicit == nil || *cfg.ReadOnlyExplicit {
		t.Fatalf("expected ReadOnlyExplicit=false, got %v", cfg.ReadOnlyExplicit)
	}

	// DefaultReadOnly=true honors explicit readonly: false from YAML.
	eng, err := NewEngineWithDefaultReadOnly(cfg, false, true, realPath)
	if err != nil {
		t.Fatalf("NewEngineWithDefaultReadOnly: %v", err)
	}
	if eng.GlobalReadOnly() {
		t.Fatal("expected explicit readonly: false in YAML to override defaultReadOnly=true")
	}

	// Omitting readonly in YAML keeps defaultReadOnly=true.
	noROPath := filepath.Join(tmpDir, "no-ro.yaml")
	if err := os.WriteFile(noROPath, []byte("deny_domains:\n  - another.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgNoRO, err := LoadConfigFileSafe(noROPath)
	if err != nil {
		t.Fatalf("LoadConfigFileSafe(noRO): %v", err)
	}
	if cfgNoRO.ReadOnlyExplicit != nil {
		t.Fatalf("expected ReadOnlyExplicit=nil when readonly omitted, got %v", *cfgNoRO.ReadOnlyExplicit)
	}
	if err := eng.ApplyConfig(cfgNoRO); err != nil {
		t.Fatalf("ApplyConfig(noRO): %v", err)
	}
	if !eng.GlobalReadOnly() {
		t.Fatal("expected defaultReadOnly=true when YAML omits readonly")
	}

	// Symlink MUST be rejected.
	linkPath := filepath.Join(tmpDir, "policy.yaml")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Skipf("symlink creation unsupported in this environment: %v", err)
	}
	if _, err := LoadConfigFileSafe(linkPath); err == nil {
		t.Fatal("expected LoadConfigFileSafe to reject symlink")
	}
}

func TestParseConfigBytes_StrictSingleDocumentAndExplicitBooleans(t *testing.T) {
	// 1. Blank `readonly:` MUST fail closed (never decode as false).
	if _, err := ParseConfigBytes([]byte("readonly:\n")); err == nil {
		t.Fatal("expected blank `readonly:` to fail closed")
	}
	// 2. Explicit YAML `readonly: null` MUST fail closed.
	if _, err := ParseConfigBytes([]byte("readonly: null\n")); err == nil {
		t.Fatal("expected `readonly: null` to fail closed")
	}
	// 3. String `"false"` for readonly MUST fail closed.
	if _, err := ParseConfigBytes([]byte("readonly: \"false\"\n")); err == nil {
		t.Fatal("expected string `readonly: \"false\"` to fail closed")
	}
	// 4. JSON `{"readonly": null}` MUST fail closed.
	if _, err := ParseConfigBytes([]byte(`{"readonly": null}`)); err == nil {
		t.Fatal("expected JSON `{\"readonly\": null}` to fail closed")
	}
	// 5. Blank `use_default_deny_domains:` or `disable_builtin_defaults:` MUST fail closed.
	if _, err := ParseConfigBytes([]byte("use_default_deny_domains:\n")); err == nil {
		t.Fatal("expected blank `use_default_deny_domains:` to fail closed")
	}
	if _, err := ParseConfigBytes([]byte("disable_builtin_defaults:\n")); err == nil {
		t.Fatal("expected blank `disable_builtin_defaults:` to fail closed")
	}
	// 6. Multi-document YAML with trailing malformed document MUST fail closed!
	multiBad := "use_default_deny_domains: false\n---\nmalformed: [\n"
	if _, err := ParseConfigBytes([]byte(multiBad)); err == nil {
		t.Fatal("expected multi-document YAML with trailing syntax error to fail closed")
	}
	// 7. Even a second valid YAML document MUST be rejected.
	multiTwo := "readonly: true\n---\nreadonly: false\n"
	if _, err := ParseConfigBytes([]byte(multiTwo)); err == nil {
		t.Fatal("expected multi-document YAML stream to be rejected")
	}
	// 8. Multi-document with disable_builtin_defaults: true + malformed doc MUST fail closed.
	multiDisable := "disable_builtin_defaults: true\n---\nmalformed: [\n"
	if _, err := ParseConfigBytes([]byte(multiDisable)); err == nil {
		t.Fatal("expected multi-document disable_builtin_defaults + malformed doc to fail closed")
	}

	// Verify Engine.Reload() keeps active built-in blocks and Look Only intact when disk file becomes invalid.
	tmpDir := t.TempDir()
	polPath := filepath.Join(tmpDir, "policy.yaml")
	if err := os.WriteFile(polPath, []byte("readonly: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFileSafe(polPath)
	if err != nil {
		t.Fatalf("LoadConfigFileSafe valid: %v", err)
	}
	eng, err := NewEngineWithDefaultReadOnly(cfg, false, true, polPath)
	if err != nil {
		t.Fatalf("NewEngineWithDefaultReadOnly: %v", err)
	}

	for _, badContent := range []string{
		"readonly:\n",
		`{"readonly": null}`,
		"use_default_deny_domains: false\n---\nmalformed: [\n",
		"disable_builtin_defaults: true\n---\nmalformed: [\n",
	} {
		if err := os.WriteFile(polPath, []byte(badContent), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := eng.Reload(); err == nil {
			t.Fatalf("expected Reload to reject %q", badContent)
		}
		if !eng.GlobalReadOnly() {
			t.Fatalf("GlobalReadOnly weakened after rejected reload %q", badContent)
		}
		if res := eng.CheckMethod("Input.dispatchMouseEvent", "https://example.com/", ""); res.Allowed {
			t.Fatalf("Input.dispatchMouseEvent must remain denied after rejected reload %q", badContent)
		}
		if res := eng.CheckURL("https://mail.google.com/"); res.Allowed {
			t.Fatalf("mail.google.com must remain blocked after rejected reload %q", badContent)
		}
		if len(eng.BlockedDomains()) != len(DefaultDenyDomains) {
			t.Fatalf("built-in blocked domains changed after rejected reload %q: got %d", badContent, len(eng.BlockedDomains()))
		}
	}
}

func TestBlockedDomainsExcludesWildcardAllowedOverrides(t *testing.T) {
	eng, err := NewEngine(Config{
		AllowDomains: []string{"*.google.com", "github.com", "my.chase.com"},
	}, false, "")
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	blocked := eng.BlockedDomains()
	blockedSet := make(map[string]bool, len(blocked))
	for _, d := range blocked {
		blockedSet[d] = true
	}

	// Wildcard *.google.com overrides mail.google.com, accounts.google.com, myaccount.google.com, console.cloud.google.com!
	for _, overridden := range []string{
		"mail.google.com",
		"accounts.google.com",
		"myaccount.google.com",
		"console.cloud.google.com",
		"github.com/login/*",
		"github.com/settings/*",
		"github.com/sessions/*",
	} {
		if blockedSet[overridden] {
			t.Fatalf("expected %q to be excluded from BlockedDomains() when overridden by allow_domains", overridden)
		}
	}

	// Partial allow (my.chase.com) must NOT remove wildcard *.chase.com from BlockedDomains().
	if !blockedSet["*.chase.com"] {
		t.Fatal("expected *.chase.com to remain in BlockedDomains() when only my.chase.com is allowed")
	}

	// AllowedDomains exposes custom exceptions cleanly sorted.
	allowed := eng.AllowedDomains()
	wantAllowed := []string{"*.google.com", "github.com", "my.chase.com"}
	if len(allowed) != len(wantAllowed) {
		t.Fatalf("AllowedDomains = %v, want %v", allowed, wantAllowed)
	}
	for i := range wantAllowed {
		if allowed[i] != wantAllowed[i] {
			t.Fatalf("AllowedDomains[%d] = %q, want %q", i, allowed[i], wantAllowed[i])
		}
	}
}

func TestGuardModesParsingAndFailClosed(t *testing.T) {
	validPayloads := []struct {
		name     string
		payload  string
		wantMode Mode
		wantRO   bool
	}{
		{"yaml look_only", "mode: look_only\n", ModeLookOnly, true},
		{"yaml ask_risky", "mode: ask_risky\n", ModeAskRisky, false},
		{"yaml safe_assist", "mode: safe_assist\n", ModeSafeAssist, false},
		{"json ask_risky", `{"mode":"ask_risky"}`, ModeAskRisky, false},
		{"yaml legacy readonly true", "readonly: true\n", ModeLookOnly, true},
		{"yaml consistent pair", "readonly: true\nmode: look_only\n", ModeLookOnly, true},
		{"json consistent pair", `{"readonly":false,"mode":"ask_risky"}`, ModeAskRisky, false},
	}
	for _, tc := range validPayloads {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseConfigBytes([]byte(tc.payload))
			if err != nil {
				t.Fatalf("ParseConfigBytes(%q) failed: %v", tc.payload, err)
			}
			eng, err := NewEngine(cfg, false, "")
			if err != nil {
				t.Fatalf("NewEngine failed: %v", err)
			}
			if eng.Mode() != tc.wantMode {
				t.Fatalf("Mode() = %q, want %q", eng.Mode(), tc.wantMode)
			}
			if eng.GlobalReadOnly() != tc.wantRO {
				t.Fatalf("GlobalReadOnly() = %v, want %v", eng.GlobalReadOnly(), tc.wantRO)
			}
		})
	}

	invalidPayloads := []string{
		"mode:\n",
		"mode: null\n",
		"mode: \"\"\n",
		"mode: invalid\n",
		"mode: LOOK_ONLY\n",
		"mode: true\n",
		"mode: 123\n",
		`{"mode": null}`,
		`{"mode": ""}`,
		`{"mode": "invalid"}`,
		`{"mode": true}`,
		`{"mode": 42}`,
		`{"mode": "look_only", "mode": "safe_assist"}`,
		`{"readonly": true, "readonly": false}`,
		`{"Mode": "look_only", "mode": "safe_assist"}`,
		`{"Mode": null}`,
		`{"Mode": ""}`,
		`{"ReadOnly": null}`,
		`{"Mode": "safe_assist"}`,
		`{"ReadOnly": false}`,
		`{"Use_Default_Deny_Domains": false}`,
		"Mode: null\n",
		"Mode: \"\"\n",
		"ReadOnly: null\n",
		"Mode: safe_assist\n",
		"base: &b\n  Mode: null\n<<: *b\n",
		"base: &b\n  mode: null\n<<: *b\n",
		"base: &b\n  readonly: null\n<<: *b\n",
		"base: &b\n  mode: invalid\n<<: *b\n",
		"a: &a\n  mode: null\nb: &b\n  readonly: false\n<<: [*a, *b]\n",
		"readonly: true\nmode: ask_risky\n",
		"readonly: true\nmode: safe_assist\n",
		"readonly: false\nmode: look_only\n",
		`{"readonly": true, "mode": "safe_assist"}`,
		`{"readonly": false, "mode": "look_only"}`,
	}
	for _, bad := range invalidPayloads {
		if _, err := ParseConfigBytes([]byte(bad)); err == nil {
			t.Errorf("expected ParseConfigBytes(%q) to fail closed, but got nil error", bad)
		}
	}

	// Verify case-insensitive method matching & unconditional Target.sendMessageToTarget block.
	roEng, err := NewEngine(Config{}, true, "")
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if res := roEng.CheckMethod("runtime.evaluate", "https://example.com/", ""); res.Allowed {
		t.Fatal("expected alternate-case runtime.evaluate blocked in look_only")
	}
	saEng, err := NewEngine(Config{}, false, "")
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if res := saEng.CheckMethod("Target.sendMessageToTarget", "https://example.com/", ""); res.Allowed {
		t.Fatal("expected Target.sendMessageToTarget unconditionally blocked")
	}
	if res := saEng.CheckMethod("target.sendmessagetotarget", "https://example.com/", ""); res.Allowed {
		t.Fatal("expected lowercase target.sendmessagetotarget unconditionally blocked")
	}
}

func TestGuardModeRuntimeAndCLIOverrides(t *testing.T) {
	ask := ModeAskRisky
	if _, err := NewEngineWithMode(Config{}, &ask, true, ModeLookOnly, ""); err == nil {
		t.Fatal("expected CLI conflict between --readonly and --mode=ask_risky to fail closed")
	}

	eng, err := NewEngineWithMode(Config{}, &ask, false, ModeLookOnly, "")
	if err != nil {
		t.Fatalf("NewEngineWithMode failed: %v", err)
	}
	if eng.Mode() != ModeAskRisky || eng.GlobalReadOnly() {
		t.Fatalf("expected ask_risky / readonly=false, got mode=%q ro=%v", eng.Mode(), eng.GlobalReadOnly())
	}

	// SetMode rejects invalid values fail-closed without mutating active mode.
	if _, err := eng.SetMode("bogus"); err == nil {
		t.Fatal("expected SetMode(bogus) to fail closed")
	}
	if eng.Mode() != ModeAskRisky {
		t.Fatalf("mode changed after rejected SetMode: got %q", eng.Mode())
	}

	// SetGlobalReadOnly maps cleanly: true -> look_only, false -> safe_assist.
	eng.SetGlobalReadOnly(true)
	if eng.Mode() != ModeLookOnly || !eng.GlobalReadOnly() {
		t.Fatalf("expected look_only / readonly=true, got mode=%q ro=%v", eng.Mode(), eng.GlobalReadOnly())
	}
	eng.SetGlobalReadOnly(false)
	if eng.Mode() != ModeSafeAssist || eng.GlobalReadOnly() {
		t.Fatalf("expected safe_assist / readonly=false, got mode=%q ro=%v", eng.Mode(), eng.GlobalReadOnly())
	}

	// Runtime override persists across ApplyConfig reloads.
	if _, err := eng.SetMode(ModeAskRisky); err != nil {
		t.Fatalf("SetMode(ask_risky): %v", err)
	}
	if err := eng.ApplyConfig(Config{Mode: ModeSafeAssist}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	if eng.Mode() != ModeAskRisky {
		t.Fatalf("expected runtime mode ask_risky to persist across ApplyConfig, got %q", eng.Mode())
	}
}

func TestSafeAssistBackwardCompatibility(t *testing.T) {
	// Ensure existing policy.yaml configs and wire/CLI clients using "safe_assist"
	// continue working seamlessly even after user-facing labels updated to "Auto (Safe)".
	cfg, err := ParseConfigBytes([]byte("mode: safe_assist\n"))
	if err != nil {
		t.Fatalf("ParseConfigBytes(mode: safe_assist) failed: %v", err)
	}
	if cfg.Mode != ModeSafeAssist {
		t.Fatalf("expected ModeSafeAssist, got %q", cfg.Mode)
	}
	eng, err := NewEngine(cfg, false, "")
	if err != nil {
		t.Fatalf("NewEngine(safe_assist): %v", err)
	}
	if eng.Mode() != ModeSafeAssist || eng.GlobalReadOnly() {
		t.Fatalf("expected safe_assist / readonly=false, got mode=%q ro=%v", eng.Mode(), eng.GlobalReadOnly())
	}
	if res := eng.CheckMethod("Input.dispatchMouseEvent", "https://example.com/", ""); !res.Allowed {
		t.Fatalf("expected safe_assist to allow Input.dispatchMouseEvent on normal site, got %+v", res)
	}
	if res := eng.CheckMethod("Page.navigate", "https://mail.google.com/", ""); res.Allowed {
		t.Fatalf("expected safe_assist to keep banking/mail/login sites blocked, got %+v", res)
	}
}

func TestModeSafeAssist_AuditedSafetyInvariants(t *testing.T) {
	eng, err := NewEngine(Config{Mode: ModeSafeAssist}, false, "")
	if err != nil {
		t.Fatalf("NewEngine(ModeSafeAssist) failed: %v", err)
	}

	// 1. Out-of-the-box Auto (safe) MUST hide & block private/bank/email/password-manager/cloud tabs.
	protectedURLs := []string{
		"https://mail.google.com/mail/u/0/",
		"https://accounts.google.com/signin",
		"https://my.1password.com/vaults",
		"https://vault.bitwarden.com/",
		"https://chase.com/personal/banking",
		"https://www.paypal.com/myaccount/summary",
		"https://dashboard.stripe.com/payments",
		"https://console.aws.amazon.com/",
		"https://web.whatsapp.com/",
		"chrome://settings/passwords",
		"chrome-extension://abcdefghijklmnop/popup.html",
		"file:///home/alice/.ssh/id_rsa",
		"view-source:https://mail.google.com/",
	}
	for _, u := range protectedURLs {
		if res := eng.CheckURL(u); res.Allowed {
			t.Fatalf("Auto (safe) MUST block protected/internal URL %q, got allowed: %+v", u, res)
		}
		if res := eng.CheckMethod("Input.dispatchMouseEvent", u, ""); res.Allowed {
			t.Fatalf("Auto (safe) MUST block interaction on protected URL %q, got allowed: %+v", u, res)
		}
	}

	// 2. Out-of-the-box Auto (safe) MUST block downloads, file uploads, permission grants,
	// unscoped cookies/storage, Target.sendMessageToTarget, and browser crash methods even on ordinary sites.
	highRiskMethods := []string{
		"Browser.setDownloadBehavior",
		"Page.setDownloadBehavior",
		"DOM.setFileInputFiles",
		"Page.setInterceptFileChooserDialog",
		"Browser.grantPermissions",
		"Browser.resetPermissions",
		"Browser.setPermission",
		"Browser.crash",
		"Browser.crashGpuProcess",
		"Network.getAllCookies",
		"Storage.getCookies",
		"Target.sendMessageToTarget",
	}
	for _, m := range highRiskMethods {
		if res := eng.CheckMethod(m, "https://example.com/docs", ""); res.Allowed {
			t.Fatalf("Auto (safe) MUST block high-risk method %q on ordinary site, got allowed: %+v", m, res)
		}
	}
	// Case-insensitive enforcement check.
	if res := eng.CheckMethod("browser.setdownloadbehavior", "https://example.com/docs", ""); res.Allowed {
		t.Fatalf("Auto (safe) MUST block lowercase browser.setdownloadbehavior, got allowed: %+v", res)
	}

	// 3. Ordinary visible site interaction (click/type/navigate/screenshot) MUST work smoothly.
	safeMethods := []string{
		"Page.navigate",
		"Page.captureScreenshot",
		"Input.dispatchMouseEvent",
		"Input.dispatchKeyEvent",
		"Input.insertText",
		"Runtime.evaluate",
		"DOM.getDocument",
	}
	for _, m := range safeMethods {
		if res := eng.CheckMethod(m, "https://example.com/docs", ""); !res.Allowed {
			t.Fatalf("Auto (safe) MUST allow ordinary method %q on https://example.com/docs, got denied: %+v", m, res)
		}
	}

	// 4. Explicit allow_methods in user policy.yaml can opt into a method in Auto (safe),
	// while Target.sendMessageToTarget remains unconditionally blocked.
	optInEng, err := NewEngine(Config{
		Mode:         ModeSafeAssist,
		AllowMethods: []string{"Page.setDownloadBehavior", "Target.sendMessageToTarget"},
	}, false, "")
	if err != nil {
		t.Fatalf("NewEngine(optIn) failed: %v", err)
	}
	if res := optInEng.CheckMethod("Page.setDownloadBehavior", "https://example.com/docs", ""); !res.Allowed {
		t.Fatalf("expected explicit allow_methods to permit Page.setDownloadBehavior, got %+v", res)
	}
	if res := optInEng.CheckMethod("Target.sendMessageToTarget", "https://example.com/docs", ""); res.Allowed {
		t.Fatalf("expected Target.sendMessageToTarget to stay unconditionally blocked, got %+v", res)
	}

	// 5. Ask first mode does NOT hard-deny downloads & file uploads at policy layer
	// so the proxy can route them through 1-click HITL approval instead.
	askEng, err := NewEngine(Config{Mode: ModeAskRisky}, false, "")
	if err != nil {
		t.Fatalf("NewEngine(ModeAskRisky) failed: %v", err)
	}
	for _, m := range []string{"Browser.setDownloadBehavior", "DOM.setFileInputFiles"} {
		res := askEng.CheckMethod(m, "https://example.com/docs", "")
		if !res.Allowed {
			t.Fatalf("expected Ask first mode to pass %q to HITL approval instead of hard-denying, got %+v", m, res)
		}
	}
}

func TestIsExtensionOrigin(t *testing.T) {
	allowed := []string{
		"chrome-extension://abcdefghijklmnop",
		"CHROME-EXTENSION://abcdefghijklmnop/popup.html",
		"moz-extension://12345678-1234-1234-1234-1234567890ab",
		"safari-web-extension://fedcba9876543210",
		"extension://abcdef",
	}
	for _, raw := range allowed {
		if !IsExtensionOrigin(raw) {
			t.Errorf("IsExtensionOrigin(%q) = false, want true", raw)
		}
	}

	denied := []string{
		"",
		"null",
		"://",
		"https://example.com",
		"https://mail.google.com",
		"chrome://settings",
		"chrome-untrusted://media-app",
		"devtools://devtools/bundled/inspector.html",
		"file:///etc/passwd",
		"blob:chrome-extension://abcdefghijklmnop/1",
		"view-source:chrome-extension://abcdefghijklmnop/index.html",
		"chrome-extension://abc\ndef",
	}
	for _, raw := range denied {
		if IsExtensionOrigin(raw) {
			t.Errorf("IsExtensionOrigin(%q) = true, want false", raw)
		}
	}
}
