package policy

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestBuiltInRuleGroups_ComprehensiveMatchingAndNoOverblocking(t *testing.T) {
	groups := DefaultBuiltInRuleCategories()
	if len(groups) != 5 {
		t.Fatalf("expected 5 built-in rule categories, got %d", len(groups))
	}

	// Verify zero duplicates across all categories and exact match with DefaultDenyDomains.
	seen := make(map[string]string)
	total := 0
	for _, g := range groups {
		if strings.TrimSpace(g.ID) == "" || strings.TrimSpace(g.Label) == "" {
			t.Fatalf("category missing id/label: %+v", g)
		}
		if len(g.Domains) == 0 {
			t.Fatalf("category %q has zero domains", g.ID)
		}
		for _, d := range g.Domains {
			k := canonicalSiteKey(d)
			if prev, dup := seen[k]; dup {
				t.Fatalf("duplicate built-in domain %q (already in %q, repeated in %q)", d, prev, g.ID)
			}
			seen[k] = g.ID
			total++
		}
	}
	if total != len(DefaultDenyDomains) {
		t.Fatalf("flattened category count %d != len(DefaultDenyDomains) %d", total, len(DefaultDenyDomains))
	}
	if total < 75 || total > 95 {
		t.Fatalf("expected ~75-95 curated built-in domains, got %d", total)
	}

	eng, err := NewEngine(Config{}, false, "")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	// Every single built-in rule MUST block its real sensitive URL!
	sensitiveSamples := map[string]string{
		// Email & Messaging
		"mail.google.com":       "https://mail.google.com/mail/u/0/#inbox",
		"outlook.live.com":      "https://outlook.live.com/mail/0/",
		"outlook.office.com":    "https://outlook.office.com/mail/",
		"outlook.office365.com": "https://outlook.office365.com/mail/",
		"mail.proton.me":        "https://mail.proton.me/u/0/inbox",
		"mail.yahoo.com":        "https://mail.yahoo.com/d/folders/1",
		"*.fastmail.com":        "https://app.fastmail.com/mail/Inbox/",
		"mail.qq.com":           "https://mail.qq.com/cgi-bin/frame_html",
		"mail.163.com":          "https://mail.163.com/js6/main.jsp",
		"web.whatsapp.com":      "https://web.whatsapp.com/",
		"web.telegram.org":      "https://web.telegram.org/k/",
		"app.slack.com":         "https://app.slack.com/client/T12345/C12345",
		"discord.com/channels/*": "https://discord.com/channels/@me",
		"discord.com/login/*":    "https://discord.com/login",
		"discord.com/app":        "https://discord.com/app",
		// Passwords & Identity
		"accounts.google.com":       "https://accounts.google.com/signin",
		"myaccount.google.com":      "https://myaccount.google.com/security",
		"id.apple.com":              "https://id.apple.com/account/manage",
		"login.microsoftonline.com": "https://login.microsoftonline.com/common/oauth2/authorize",
		"login.live.com":            "https://login.live.com/login.srf",
		"*.okta.com":                "https://acme.okta.com/app/UserHome",
		"*.auth0.com":               "https://acme.us.auth0.com/u/login",
		"*.1password.com":           "https://my.1password.com/vaults/all",
		"*.1password.eu":            "https://my.1password.eu/vaults/all",
		"*.1password.ca":            "https://my.1password.ca/vaults/all",
		"vault.bitwarden.com":       "https://vault.bitwarden.com/#/vault",
		"vault.bitwarden.eu":        "https://vault.bitwarden.eu/#/vault",
		"*.lastpass.com":            "https://lastpass.com/vault/",
		"*.dashlane.com":            "https://app.dashlane.com/",
		"pass.proton.me":            "https://pass.proton.me/u/0/",
		"*.nordpass.com":            "https://app.nordpass.com/",
		"*.keepersecurity.com":      "https://keepersecurity.com/vault/",
		"*.roboform.com":            "https://online.roboform.com/",
		"github.com/login/*":        "https://github.com/login/oauth/authorize?client_id=abc",
		"github.com/sessions/*":     "https://github.com/sessions/two-factor",
		"github.com/settings/*":     "https://github.com/settings/tokens",
		// Banking, Brokers & Payments
		"*.chase.com":                "https://secure.chase.com/web/auth/dashboard",
		"*.bankofamerica.com":        "https://secure.bankofamerica.com/myaccounts/",
		"*.wellsfargo.com":           "https://connect.secure.wellsfargo.com/auth/login",
		"*.citi.com":                 "https://online.citi.com/US/login.do",
		"*.capitalone.com":           "https://verified.capitalone.com/auth/signin",
		"*.americanexpress.com":      "https://global.americanexpress.com/dashboard",
		"*.hsbc.com":                 "https://www.hsbc.com/security/",
		"*.hsbc.co.uk":               "https://www.hsbc.co.uk/security/",
		"*.hsbc.com.hk":              "https://www.ebanking.hsbc.com.hk/",
		"wise.com":                   "https://wise.com/home",
		"*.revolut.com":              "https://app.revolut.com/home",
		"*.mercury.com":              "https://app.mercury.com/dashboard",
		"*.brex.com":                 "https://dashboard.brex.com/",
		"*.schwab.com":               "https://client.schwab.com/app/accounts/positions/",
		"*.fidelity.com":             "https://digital.fidelity.com/ftgw/digital/portfolio/summary",
		"*.robinhood.com":            "https://robinhood.com/account",
		"*.interactivebrokers.com":   "https://portal.interactivebrokers.com/portal/",
		"dashboard.stripe.com":       "https://dashboard.stripe.com/payments",
		"www.paypal.com":             "https://www.paypal.com/myaccount/summary",
		"paypal.com":                 "https://paypal.com/signin",
		"*.coinbase.com":             "https://www.coinbase.com/home",
		"*.binance.com":              "https://www.binance.com/en/my/wallet",
		"vendors.paddle.com":         "https://vendors.paddle.com/dashboard",
		"app.lemonsqueezy.com":       "https://app.lemonsqueezy.com/dashboard",
		"app.gumroad.com":            "https://app.gumroad.com/dashboard",
		"polar.sh/dashboard/*":       "https://polar.sh/dashboard/my-org",
		"*.alipay.com":               "https://auth.alipay.com/login/index.htm",
		"appstoreconnect.apple.com":  "https://appstoreconnect.apple.com/apps",
		"play.google.com/console/*":  "https://play.google.com/console/u/0/developers",
		// Cloud, DevOps & Registrars
		"*.console.aws.amazon.com": "https://us-east-1.console.aws.amazon.com/console/home",
		"signin.aws.amazon.com":    "https://signin.aws.amazon.com/signin",
		"dash.cloudflare.com":      "https://dash.cloudflare.com/12345/dns",
		"portal.azure.com":         "https://portal.azure.com/#home",
		"console.cloud.google.com": "https://console.cloud.google.com/home/dashboard",
		"supabase.com/dashboard/*": "https://supabase.com/dashboard/project/abc",
		"app.netlify.com":          "https://app.netlify.com/teams/acme/sites",
		"fly.io/dashboard/*":       "https://fly.io/dashboard/personal",
		"dashboard.render.com":     "https://dashboard.render.com/web/srv-123",
		"railway.app":              "https://railway.app/dashboard",
		"*.namecheap.com":          "https://ap.www.namecheap.com/domains/list/",
		"porkbun.com/account/*":    "https://porkbun.com/account/domainsSpeedy",
		"*.godaddy.com":            "https://dcc.godaddy.com/domains",
		"www.npmjs.com/settings/*": "https://www.npmjs.com/settings/alice/tokens",
		"pypi.org/manage/*":        "https://pypi.org/manage/account/",
		// Personal Cloud & Photos
		"*.icloud.com":              "https://www.icloud.com/photos/",
		"drive.google.com":          "https://drive.google.com/drive/my-drive",
		"photos.google.com":         "https://photos.google.com/u/0/",
		"onedrive.live.com":         "https://onedrive.live.com/",
		"www.dropbox.com/home/*":    "https://www.dropbox.com/home",
		"www.dropbox.com/scl/*":     "https://www.dropbox.com/scl/fi/abc/doc.pdf",
		"www.dropbox.com/account/*": "https://www.dropbox.com/account/security",
		"www.dropbox.com/login/*":   "https://www.dropbox.com/login",
	}

	if len(sensitiveSamples) != len(DefaultDenyDomains) {
		t.Fatalf("test coverage gap: sensitiveSamples has %d entries, DefaultDenyDomains has %d", len(sensitiveSamples), len(DefaultDenyDomains))
	}

	for rule, sampleURL := range sensitiveSamples {
		if !IsDefaultBlockedDomain(rule) {
			t.Fatalf("rule %q not recognized as default blocked domain", rule)
		}
		res := eng.CheckURL(sampleURL)
		if res.Allowed {
			t.Errorf("expected rule %q to BLOCK sensitive URL %q, but it was ALLOWED", rule, sampleURL)
		}
	}
	// Extra U3 sensitive checks: apex console.aws.amazon.com, apex icloud.com, bare github.com/login
	for _, extraSensitive := range []string{
		"https://console.aws.amazon.com/iam/home",
		"https://us-east-1.console.aws.amazon.com/console/home",
		"https://icloud.com/",
		"https://github.com/login",
		"https://github.com/login/oauth/authorize",
	} {
		if eng.CheckURL(extraSensitive).Allowed {
			t.Errorf("expected %q to be BLOCKED by built-in defaults", extraSensitive)
		}
	}

	// Verify NO built-in rule covers any OTHER built-in rule (zero silent wildcard overlap!).
	builtInRules, err := parseDomainRules(DefaultDenyDomains)
	if err != nil {
		t.Fatalf("parseDomainRules(DefaultDenyDomains): %v", err)
	}
	for i := range builtInRules {
		for j := range builtInRules {
			if i == j {
				continue
			}
			if domainRuleCoversPtr(&builtInRules[i], &builtInRules[j]) {
				t.Errorf("built-in rule overlap: %q covers %q", builtInRules[i].raw, builtInRules[j].raw)
			}
		}
	}

	// Verify public docs / homepages / ordinary repos (including all C12 negative controls!) are NOT over-blocked!
	publicAllowedSamples := []string{
		"https://github.com/taicaile/browserleash",
		"https://github.com/golang/go/issues",
		"https://docs.stripe.com/api",
		"https://stripe.com/pricing",
		"https://supabase.com/docs/guides/getting-started",
		"https://fly.io/docs/reference/",
		"https://porkbun.com/",
		"https://polar.sh/",
		"https://polar.sh/docs",
		"https://play.google.com/store/apps",
		"https://www.npmjs.com/package/vite",
		"https://pypi.org/project/requests/",
		"https://docs.cloudflare.com/workers/",
		"https://aws.amazon.com/ec2/",
		"https://docs.aws.amazon.com/ec2/",
		"https://cloud.google.com/docs",
		"https://developer.apple.com/documentation/",
		"https://www.google.com/search?q=golang",
		"https://www.yahoo.com/",
		"https://www.qq.com/",
		"https://www.163.com/",
		"https://slack.com/features",
		"https://netlify.com/pricing/",
		"https://render.com/docs",
		"https://paddle.com/pricing",
		"https://lemonsqueezy.com/pricing",
		"https://gumroad.com/discover",
		"https://dropbox.com/features",
		// C12 explicit public negative controls:
		"https://discord.com/developers/docs/intro",
		"https://www.dropbox.com/developers/documentation",
		"https://docs.wise.com/api-docs",
		"https://developer.paypal.com/docs/api/overview/",
		"https://portal.hsbc.example.org/login",
		"https://evil.1password.example.org/",
		"https://vault.bitwarden.example.org/",
	}
	for _, pubURL := range publicAllowedSamples {
		res := eng.CheckURL(pubURL)
		if !res.Allowed {
			t.Errorf("expected public URL %q to be ALLOWED, but it was BLOCKED: %s", pubURL, res.Reason)
		}
	}
}

func TestBuiltInAllowAndProtectException_IsolatedToSingleSite(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")

	// Reject non-built-in or wildcard sites.
	if _, err := AllowBuiltInSiteInFile(policyPath, "*"); !errors.Is(err, ErrNotBuiltInSite) {
		t.Fatalf("expected ErrNotBuiltInSite for '*', got %v", err)
	}
	if _, err := AllowBuiltInSiteInFile(policyPath, "example.com"); !errors.Is(err, ErrNotBuiltInSite) {
		t.Fatalf("expected ErrNotBuiltInSite for 'example.com', got %v", err)
	}

	// Allow ONLY dash.cloudflare.com
	allowed, err := AllowBuiltInSiteInFile(policyPath, "DASH.CLOUDFLARE.COM")
	if err != nil {
		t.Fatalf("AllowBuiltInSiteInFile failed: %v", err)
	}
	if allowed != "dash.cloudflare.com" {
		t.Fatalf("expected canonical 'dash.cloudflare.com', got %q", allowed)
	}

	// Verify 0600 permissions on Unix.
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(policyPath)
		if err != nil {
			t.Fatalf("stat policy: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions, got %o", fi.Mode().Perm())
		}
	}

	// Duplicate allow returns ErrBuiltInSiteAlreadyAllowed.
	if _, err := AllowBuiltInSiteInFile(policyPath, "dash.cloudflare.com"); !errors.Is(err, ErrBuiltInSiteAlreadyAllowed) {
		t.Fatalf("expected ErrBuiltInSiteAlreadyAllowed, got %v", err)
	}

	// Load into Engine: ONLY dash.cloudflare.com is visible; Gmail, Chase, chrome://, extensions stay 100% hidden!
	cfg, err := LoadConfigFileSafe(policyPath)
	if err != nil {
		t.Fatalf("LoadConfigFileSafe failed: %v", err)
	}
	eng, err := NewEngine(cfg, false, policyPath)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	if !eng.CheckURL("https://dash.cloudflare.com/12345/dns").Allowed {
		t.Fatal("expected dash.cloudflare.com to be ALLOWED via allow_domains exception")
	}
	for _, mustStayHidden := range []string{
		"https://mail.google.com/mail/u/0/",
		"https://secure.chase.com/web/auth/",
		"https://outlook.live.com/mail/",
		"chrome://settings",
		"chrome-extension://abcdefghijklmnop/popup.html",
	} {
		if eng.CheckURL(mustStayHidden).Allowed {
			t.Fatalf("expected %q to remain HIDDEN while only dash.cloudflare.com is allowed", mustStayHidden)
		}
	}

	// Protect again removes dash.cloudflare.com cleanly.
	protected, err := ProtectBuiltInSiteInFile(policyPath, "dash.cloudflare.com")
	if err != nil {
		t.Fatalf("ProtectBuiltInSiteInFile failed: %v", err)
	}
	if protected != "dash.cloudflare.com" {
		t.Fatalf("expected 'dash.cloudflare.com', got %q", protected)
	}
	cfg2, err := LoadConfigFileSafe(policyPath)
	if err != nil {
		t.Fatalf("LoadConfigFileSafe after protect failed: %v", err)
	}
	eng2, err := NewEngine(cfg2, false, policyPath)
	if err != nil {
		t.Fatalf("NewEngine after protect failed: %v", err)
	}
	if eng2.CheckURL("https://dash.cloudflare.com/12345/dns").Allowed {
		t.Fatal("expected dash.cloudflare.com to be BLOCKED again after ProtectBuiltInSiteInFile")
	}

	// Also verify wildcard built-in like *.1password.com can be allowed & re-protected.
	if got, err := AllowBuiltInSiteInFile(policyPath, "*.1password.com"); err != nil || got != "*.1password.com" {
		t.Fatalf("AllowBuiltInSiteInFile(*.1password.com) = %q, %v", got, err)
	}
	if got, err := ProtectBuiltInSiteInFile(policyPath, "*.1password.com"); err != nil || got != "*.1password.com" {
		t.Fatalf("ProtectBuiltInSiteInFile(*.1password.com) = %q, %v", got, err)
	}
}

func TestBuiltInAllowPreservesCustomDenyAndHidePrunesBuiltInAllow(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")

	// C3 Scenario 1: custom deny dash.cloudflare.com/private/* + Allow built-in dash.cloudflare.com
	if _, err := AddCustomBlockedSiteToFile(policyPath, "dash.cloudflare.com/private/*"); err != nil {
		t.Fatalf("AddCustomBlockedSiteToFile failed: %v", err)
	}
	if _, err := AllowBuiltInSiteInFile(policyPath, "dash.cloudflare.com"); err != nil {
		t.Fatalf("AllowBuiltInSiteInFile failed: %v", err)
	}
	cfg, err := LoadConfigFileSafe(policyPath)
	if err != nil {
		t.Fatalf("LoadConfigFileSafe failed: %v", err)
	}
	eng, err := NewEngine(cfg, false, policyPath)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	if !eng.CheckURL("https://dash.cloudflare.com/workers").Allowed {
		t.Fatal("expected https://dash.cloudflare.com/workers to be ALLOWED")
	}
	if eng.CheckURL("https://dash.cloudflare.com/private/keys").Allowed {
		t.Fatal("SECURITY FAILURE (C3): custom deny dash.cloudflare.com/private/* was bypassed by built-in Allow dash.cloudflare.com")
	}

	// C3 Scenario 3: Allow github.com/settings/*, then Hide github.com -> blocks /settings/tokens AND prunes superseded built-in allow!
	if _, err := AllowBuiltInSiteInFile(policyPath, "github.com/settings/*"); err != nil {
		t.Fatalf("AllowBuiltInSiteInFile(github.com/settings/*) failed: %v", err)
	}
	if _, err := AddCustomBlockedSiteToFile(policyPath, "github.com"); err != nil {
		t.Fatalf("AddCustomBlockedSiteToFile(github.com) failed: %v", err)
	}
	cfg2, err := LoadConfigFileSafe(policyPath)
	if err != nil {
		t.Fatalf("LoadConfigFileSafe after hide github.com failed: %v", err)
	}
	eng2, err := NewEngine(cfg2, false, policyPath)
	if err != nil {
		t.Fatalf("NewEngine after hide github.com failed: %v", err)
	}
	if eng2.CheckURL("https://github.com/settings/tokens").Allowed {
		t.Fatal("SECURITY FAILURE (C3): github.com/settings/tokens remained visible after Hide on github.com")
	}
	for _, a := range cfg2.AllowDomains {
		if SameBlockedSiteRule(a, "github.com/settings/*") {
			t.Fatalf("expected superseded built-in allow github.com/settings/* to be pruned, got %v", cfg2.AllowDomains)
		}
	}

	// C3 R2: Attempting to Allow built-in github.com/settings/* while custom deny github.com wins MUST fail clearly!
	if _, err := AllowBuiltInSiteInFile(policyPath, "github.com/settings/*"); !errors.Is(err, ErrBuiltInAllowBlockedByCustomDeny) || !strings.Contains(err.Error(), "github.com") {
		t.Fatalf("C3 R2 FAILURE: expected ErrBuiltInAllowBlockedByCustomDeny naming github.com, got %v", err)
	}

	// C3 R2: Hide on explicitly allowed built-in dash.cloudflare.com MUST report active allow exception (NOT ErrDuplicateBuiltInSite)!
	if _, err := AddCustomBlockedSiteToFile(policyPath, "dash.cloudflare.com"); !errors.Is(err, ErrBuiltInSiteCurrentlyAllowed) || !strings.Contains(err.Error(), "dash.cloudflare.com") {
		t.Fatalf("C3 R2 FAILURE: expected ErrBuiltInSiteCurrentlyAllowed for Hide on allowed dash.cloudflare.com, got %v", err)
	}

	// C3 R2: Cross-dimension intersection (allow_domains: ["*.example.com/private/*"] vs Hide/Import "team.example.com")!
	interPath := filepath.Join(dir, "intersect.yaml")
	if err := os.WriteFile(interPath, []byte("allow_domains:\n  - \"*.example.com/private/*\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AddCustomBlockedSiteToFile(interPath, "team.example.com"); !errors.Is(err, ErrShadowedByAllowRule) || !strings.Contains(err.Error(), "*.example.com/private/*") {
		t.Fatalf("C3 R2 FAILURE: expected ErrShadowedByAllowRule for intersecting team.example.com, got %v", err)
	}
	impRes, err := ImportCustomBlockedSitesToFile(interPath, "team.example.com\nclean.other.org\n")
	if err != nil {
		t.Fatalf("ImportCustomBlockedSitesToFile failed: %v", err)
	}
	if len(impRes.Added) != 1 || impRes.Added[0] != "clean.other.org" {
		t.Fatalf("C3 R2 FAILURE: expected only clean.other.org added, got added=%v", impRes.Added)
	}
	if len(impRes.Invalid) != 1 || !strings.Contains(impRes.Invalid[0].Reason, "*.example.com/private/*") {
		t.Fatalf("C3 R2 FAILURE: expected team.example.com rejected with conflict reason, got invalid=%+v", impRes.Invalid)
	}
}

func TestProtectBuiltInSite_BroadAllowConflictDetection(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")
	initial := "allow_domains:\n  - dash.cloudflare.com\n  - \"*.cloudflare.com\"\n"
	if err := os.WriteFile(policyPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ProtectBuiltInSiteInFile(policyPath, "dash.cloudflare.com")
	if !errors.Is(err, ErrBuiltInSiteStillShadowedByBroadAllow) || got != "dash.cloudflare.com" {
		t.Fatalf("expected (dash.cloudflare.com, ErrBuiltInSiteStillShadowedByBroadAllow), got (%q, %v)", got, err)
	}
	if !strings.Contains(err.Error(), "*.cloudflare.com") {
		t.Fatalf("expected unresolved conflict error to name *.cloudflare.com, got %q", err.Error())
	}
	cfg, err := LoadConfigFileSafe(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.AllowDomains) != 1 || cfg.AllowDomains[0] != "*.cloudflare.com" {
		t.Fatalf("expected exact entry removed leaving only *.cloudflare.com, got %v", cfg.AllowDomains)
	}

	// C4 R2: Narrower subpath allow (dash.cloudflare.com/private/*) surviving after removing dash.cloudflare.com
	// MUST return ErrBuiltInSitePartiallyAllowedByOverlap naming dash.cloudflare.com/private/*!
	partialPath := filepath.Join(dir, "partial.yaml")
	partialInit := "allow_domains:\n  - dash.cloudflare.com\n  - dash.cloudflare.com/private/*\n"
	if err := os.WriteFile(partialPath, []byte(partialInit), 0o600); err != nil {
		t.Fatal(err)
	}
	gotPartial, errPartial := ProtectBuiltInSiteInFile(partialPath, "dash.cloudflare.com")
	if !errors.Is(errPartial, ErrBuiltInSitePartiallyAllowedByOverlap) || gotPartial != "dash.cloudflare.com" {
		t.Fatalf("C4 R2 FAILURE: expected (dash.cloudflare.com, ErrBuiltInSitePartiallyAllowedByOverlap), got (%q, %v)", gotPartial, errPartial)
	}
	if !strings.Contains(errPartial.Error(), "dash.cloudflare.com/private/*") {
		t.Fatalf("C4 R2 FAILURE: expected partial overlap error to name dash.cloudflare.com/private/*, got %q", errPartial.Error())
	}

	// P2-2 R3: Repeating ProtectBuiltInSiteInFile when exact entry is already gone MUST be a no-op
	// (empty mutated pattern, ErrBuiltInSiteShadowedByPartialOverlap, never claiming "Removed the exact exception").
	beforeSecond, err := os.ReadFile(partialPath)
	if err != nil {
		t.Fatal(err)
	}
	gotRepeat, errRepeat := ProtectBuiltInSiteInFile(partialPath, "dash.cloudflare.com")
	if !errors.Is(errRepeat, ErrBuiltInSiteShadowedByPartialOverlap) || gotRepeat != "" {
		t.Fatalf("P2-2 R3 FAILURE: expected ('', ErrBuiltInSiteShadowedByPartialOverlap) on repeat Protect, got (%q, %v)", gotRepeat, errRepeat)
	}
	if strings.Contains(errRepeat.Error(), "Removed the exact exception") {
		t.Fatalf("P2-2 R3 FAILURE: no-op repeat Protect falsely claimed removal: %q", errRepeat.Error())
	}
	if !strings.Contains(errRepeat.Error(), "dash.cloudflare.com/private/*") {
		t.Fatalf("P2-2 R3 FAILURE: repeat Protect error should name dash.cloudflare.com/private/*, got %q", errRepeat.Error())
	}
	afterSecond, err := os.ReadFile(partialPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(beforeSecond) != string(afterSecond) {
		t.Fatalf("P2-2 R3 FAILURE: no-op repeat Protect modified policy.yaml")
	}
}

func TestUseDefaultDenyDomainsFalse_ImportAddAndAllow(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte("use_default_deny_domains: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// AllowBuiltInSiteInFile must reject cleanly when defaults are disabled.
	if _, err := AllowBuiltInSiteInFile(policyPath, "dash.cloudflare.com"); !errors.Is(err, ErrBuiltInDefaultsDisabled) {
		t.Fatalf("expected ErrBuiltInDefaultsDisabled, got %v", err)
	}

	// P2-2 R3: ProtectBuiltInSiteInFile must ALSO reject cleanly under the lock when defaults are disabled
	// (even if an exact allow_domains entry exists), without mutating policy.yaml!
	defaultsOffAllowPath := filepath.Join(dir, "defaults_off_allow.yaml")
	defaultsOffRaw := "use_default_deny_domains: false\nallow_domains:\n  - dash.cloudflare.com\n"
	if err := os.WriteFile(defaultsOffAllowPath, []byte(defaultsOffRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ProtectBuiltInSiteInFile(defaultsOffAllowPath, "dash.cloudflare.com"); !errors.Is(err, ErrBuiltInDefaultsDisabled) || got != "" {
		t.Fatalf("P2-2 R3 FAILURE: expected ('', ErrBuiltInDefaultsDisabled) when defaults are off, got (%q, %v)", got, err)
	}
	afterDefaultsOff, err := os.ReadFile(defaultsOffAllowPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterDefaultsOff) != defaultsOffRaw {
		t.Fatalf("P2-2 R3 FAILURE: ProtectBuiltInSiteInFile mutated policy.yaml while defaults are off")
	}

	// Importing dash.cloudflare.com MUST add (not skip!) and block https://dash.cloudflare.com!
	res, err := ImportCustomBlockedSitesToFile(policyPath, "dash.cloudflare.com\n")
	if err != nil {
		t.Fatalf("ImportCustomBlockedSitesToFile failed: %v", err)
	}
	if len(res.Added) != 1 || res.Added[0] != "dash.cloudflare.com" {
		t.Fatalf("expected dash.cloudflare.com to be added when defaults are off, got added=%v skipped=%v", res.Added, res.Skipped)
	}
	cfg, err := LoadConfigFileSafe(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(cfg, false, policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if eng.BuiltInDefaultsEnabled() {
		t.Fatal("expected BuiltInDefaultsEnabled() == false")
	}
	if eng.CheckURL("https://dash.cloudflare.com/123").Allowed {
		t.Fatal("expected dash.cloudflare.com to be BLOCKED after import with use_default_deny_domains: false")
	}

	// C5 R2: Removing user-imported dash.cloudflare.com when use_default_deny_domains: false MUST succeed cleanly!
	removed, err := RemoveCustomBlockedSiteFromFile(policyPath, "dash.cloudflare.com")
	if err != nil || removed != "dash.cloudflare.com" {
		t.Fatalf("C5 R2 FAILURE: expected custom dash.cloudflare.com removable with defaults off, got (%q, %v)", removed, err)
	}
	cfgAfterRm, err := LoadConfigFileSafe(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	engAfterRm, err := NewEngine(cfgAfterRm, false, policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !engAfterRm.CheckURL("https://dash.cloudflare.com/123").Allowed {
		t.Fatal("C5 R2 FAILURE: expected dash.cloudflare.com allowed after removal with defaults off")
	}
}

func TestCheckURL_GenericDenyReasonNeverLeaksSecretPath(t *testing.T) {
	eng, err := NewEngine(Config{
		DenyDomains: []string{"private.example/account/SECRETpath"},
	}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	res := eng.CheckURL("https://private.example/account/SECRETpath")
	if res.Allowed {
		t.Fatal("expected private.example/account/SECRETpath to be denied")
	}
	if res.Reason != "blocked by domain policy" {
		t.Fatalf("expected generic denial reason 'blocked by domain policy', got %q", res.Reason)
	}
	if strings.Contains(res.Reason, "SECRETpath") || strings.Contains(res.Reason, "/account") {
		t.Fatalf("SECURITY FAILURE (C7): denial reason leaked rule path: %q", res.Reason)
	}
}

func TestImportPreservesInlineYAMLComments(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")
	initial := "# File header comment\ndeny_domains: [before.example] # keep inline flow comment\n"
	if err := os.WriteFile(policyPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportCustomBlockedSitesToFile(policyPath, "new.example\n"); err != nil {
		t.Fatalf("ImportCustomBlockedSitesToFile failed: %v", err)
	}
	raw, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "# File header comment") {
		t.Fatalf("header comment lost:\n%s", text)
	}
	if !strings.Contains(text, "# keep inline flow comment") {
		t.Fatalf("C10 FAILURE: inline comment after deny_domains: [before.example] lost:\n%s", text)
	}

	// Block-style item comment preservation
	blockPath := filepath.Join(dir, "block.yaml")
	blockInitial := "deny_domains:\n  - before.example # keep item comment\n"
	if err := os.WriteFile(blockPath, []byte(blockInitial), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportCustomBlockedSitesToFile(blockPath, "second.example\n"); err != nil {
		t.Fatalf("ImportCustomBlockedSitesToFile(block) failed: %v", err)
	}
	rawBlock, err := os.ReadFile(blockPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawBlock), "# keep item comment") {
		t.Fatalf("C10 FAILURE: block item comment lost:\n%s", string(rawBlock))
	}
}

func TestImportCustomBlockedSites_YAMLAndPlainTextSecurityInvariants(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")

	// Pre-populate one existing custom rule and one comment.
	initial := "# Team comment preserved\ndeny_domains:\n  - existing.internal.example\n"
	if err := os.WriteFile(policyPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. YAML import attempting to smuggle allow_domains & use_default_deny_domains: false MUST ignore them!
	yamlPayload := `
use_default_deny_domains: false
mode: safe_assist
readonly: false
allow_domains:
  - mail.google.com
  - "*.chase.com"
deny_domains:
  - admin.myapp.com
  - "*.staging.corp.example"
  - mail.google.com
  - existing.internal.example
  - admin.myapp.com
  - "*.com"
`
	res, err := ImportCustomBlockedSitesToFile(policyPath, yamlPayload)
	if err != nil {
		t.Fatalf("ImportCustomBlockedSitesToFile(YAML) failed: %v", err)
	}
	if len(res.Added) != 2 || res.Added[0] != "admin.myapp.com" || res.Added[1] != "*.staging.corp.example" {
		t.Fatalf("unexpected Added: %+v", res.Added)
	}
	// Skipped: mail.google.com (built-in), existing.internal.example (already custom), admin.myapp.com (batch dup)
	if len(res.Skipped) != 3 {
		t.Fatalf("expected 3 skipped, got %+v", res.Skipped)
	}
	// Invalid: *.com (too broad)
	if len(res.Invalid) != 1 {
		t.Fatalf("expected 1 invalid, got %+v", res.Invalid)
	}

	// Verify policy.yaml NEVER imported allow_domains or use_default_deny_domains: false!
	cfg, err := LoadConfigFileSafe(policyPath)
	if err != nil {
		t.Fatalf("LoadConfigFileSafe failed: %v", err)
	}
	if cfg.UseDefaultDenyDomains != nil && !*cfg.UseDefaultDenyDomains {
		t.Fatal("SECURITY FAILURE: import disabled use_default_deny_domains!")
	}
	if len(cfg.AllowDomains) != 0 {
		t.Fatalf("SECURITY FAILURE: import smuggled allow_domains: %+v", cfg.AllowDomains)
	}
	if cfg.Mode != "" {
		t.Fatalf("SECURITY FAILURE: import smuggled mode: %q", cfg.Mode)
	}
	rawBytes, _ := os.ReadFile(policyPath)
	if !strings.Contains(string(rawBytes), "# Team comment preserved") {
		t.Fatalf("expected existing YAML comments to be preserved, got:\n%s", string(rawBytes))
	}

	// 2. Plain-text import with comments, blanks, leading dashes, inline comments.
	plainPayload := `
# Custom corporate tools
  erp.company.example
- hr.company.example # HR portal
https://billing.company.example/
admin.myapp.com
not-a-valid-host!
`
	res2, err := ImportCustomBlockedSitesToFile(policyPath, plainPayload)
	if err != nil {
		t.Fatalf("ImportCustomBlockedSitesToFile(plain) failed: %v", err)
	}
	if len(res2.Added) != 3 {
		t.Fatalf("expected 3 added from plain text, got %+v", res2.Added)
	}
	if len(res2.Skipped) != 1 || res2.Skipped[0] != "admin.myapp.com" {
		t.Fatalf("expected 1 skipped (admin.myapp.com), got %+v", res2.Skipped)
	}
	if len(res2.Invalid) != 1 {
		t.Fatalf("expected 1 invalid, got %+v", res2.Invalid)
	}

	// 3. Oversized (> 1 MiB) payload rejected fail-closed.
	huge := strings.Repeat("a.example.com\n", (maxPolicyFileBytes/14)+10)
	if _, err := ImportCustomBlockedSitesToFile(policyPath, huge); !errors.Is(err, ErrImportPayloadTooLarge) {
		t.Fatalf("expected ErrImportPayloadTooLarge, got %v", err)
	}

	// 4. YAML containing ONLY allow_domains (no deny_domains) returns ErrImportEmpty and never mutates policy.
	if _, err := ImportCustomBlockedSitesToFile(policyPath, "allow_domains:\n  - mail.google.com\n"); !errors.Is(err, ErrImportEmpty) {
		t.Fatalf("expected ErrImportEmpty for allow_domains-only YAML, got %v", err)
	}
}

func TestRulesIO_RejectsSymlinkPolicyFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.yaml")
	if err := os.WriteFile(realFile, []byte("deny_domains:\n  - a.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "policy.yaml")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}

	if _, err := AllowBuiltInSiteInFile(linkPath, "dash.cloudflare.com"); !errors.Is(err, ErrPolicySymlink) {
		t.Fatalf("AllowBuiltInSiteInFile expected ErrPolicySymlink, got %v", err)
	}
	if _, err := ProtectBuiltInSiteInFile(linkPath, "dash.cloudflare.com"); !errors.Is(err, ErrPolicySymlink) {
		t.Fatalf("ProtectBuiltInSiteInFile expected ErrPolicySymlink, got %v", err)
	}
	if _, err := ImportCustomBlockedSitesToFile(linkPath, "new.example.com\n"); !errors.Is(err, ErrPolicySymlink) {
		t.Fatalf("ImportCustomBlockedSitesToFile expected ErrPolicySymlink, got %v", err)
	}
}
