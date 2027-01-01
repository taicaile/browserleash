package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/taicaile/browserleash/desktop/internal/platform"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/server"
)

func TestDesktopProtectionModePersistence_SaveReloadAndSecurityInvariants(t *testing.T) {
	dir := t.TempDir()

	// 1. Fresh directory has no saved preference -> defaults to Auto (safe) (safe_assist, found=false).
	mode, found, err := LoadDesktopProtectionMode(dir)
	if err != nil || found || mode != policy.ModeSafeAssist {
		t.Fatalf("fresh load = (%q, %v, %v), want (safe_assist, false, nil)", mode, found, err)
	}

	// 2. Save look_only -> reload returns look_only with 0600 permissions.
	if err := SaveDesktopProtectionMode(dir, policy.ModeLookOnly); err != nil {
		t.Fatalf("SaveDesktopProtectionMode(look_only) failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(DesktopPrefsPath(dir))
		if err != nil {
			t.Fatalf("stat prefs file: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("prefs permissions = %o, want 0600", fi.Mode().Perm())
		}
	}
	mode, found, err = LoadDesktopProtectionMode(dir)
	if err != nil || !found || mode != policy.ModeLookOnly {
		t.Fatalf("reloaded mode = (%q, %v, %v), want (look_only, true, nil)", mode, found, err)
	}

	// 3. Save ask_risky -> overwrites atomically.
	if err := SaveDesktopProtectionMode(dir, policy.ModeAskRisky); err != nil {
		t.Fatalf("SaveDesktopProtectionMode(ask_risky) failed: %v", err)
	}
	mode, found, err = LoadDesktopProtectionMode(dir)
	if err != nil || !found || mode != policy.ModeAskRisky {
		t.Fatalf("reloaded mode = (%q, %v, %v), want (ask_risky, true, nil)", mode, found, err)
	}

	// 4. Temporary Full Access / unknown mode MUST NEVER be persisted!
	if err := SaveDesktopProtectionMode(dir, policy.Mode("full_access")); err == nil {
		t.Fatal("expected SaveDesktopProtectionMode(\"full_access\") to fail")
	}
	if err := SaveDesktopProtectionMode(dir, policy.Mode("")); err == nil {
		t.Fatal("expected SaveDesktopProtectionMode(\"\") to fail")
	}

	// 5. Corrupt JSON or unknown mode on disk fails closed to ModeLookOnly (found=false).
	if err := os.WriteFile(DesktopPrefsPath(dir), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	mode, found, err = LoadDesktopProtectionMode(dir)
	if err == nil || found || mode != policy.ModeLookOnly {
		t.Fatalf("corrupt JSON = (%q, %v, %v), want (look_only, false, err)", mode, found, err)
	}

	if err := os.WriteFile(DesktopPrefsPath(dir), []byte(`{"protection_mode":"full_access"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mode, found, err = LoadDesktopProtectionMode(dir)
	if err == nil || found || mode != policy.ModeLookOnly {
		t.Fatalf("unsafe full_access mode = (%q, %v, %v), want (look_only, false, err)", mode, found, err)
	}

	// 6. C1 strict JSON parser: reject duplicate keys, whitespace-padded values, unknown keys, empty objects, trailing tokens.
	strictInvalidPayloads := []string{
		`{"protection_mode":"look_only","protection_mode":"safe_assist"}`,
		`{"protection_mode":" safe_assist "}`,
		`{"protection_mode":"SAFE_ASSIST"}`,
		`{"protection_mode":"safe_assist","extra":true}`,
		`{}`,
		`{"protection_mode":"safe_assist"} trailing`,
		`{"protection_mode":null}`,
	}
	for _, payload := range strictInvalidPayloads {
		if err := os.WriteFile(DesktopPrefsPath(dir), []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		mode, found, err = LoadDesktopProtectionMode(dir)
		if err == nil || found || mode != policy.ModeLookOnly {
			t.Fatalf("strict invalid payload %q = (%q, %v, %v), want (look_only, false, err)", payload, mode, found, err)
		}
	}
}

func TestController_C1InvalidPrefsPinnedToLookOnlyAcrossStartConnectAndReload(t *testing.T) {
	discoverFn := newTestUpstreamBrowser(t, []map[string]any{
		{"targetId": "p1", "type": "page", "title": "Docs", "url": "https://example.com/docs"},
	})
	stateDir := t.TempDir()
	policyPath := filepath.Join(stateDir, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte("readonly: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Malformed JSON prefs file must pin StartProxy, connect, and policy reload strictly to look_only!
	if err := os.WriteFile(DesktopPrefsPath(stateDir), []byte("{malformed"), 0o600); err != nil {
		t.Fatal(err)
	}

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

	if snap.ProtectionMode != ProtectionModeLookOnly || !snap.ReadOnly {
		t.Fatalf("C1 FAILURE: StartProxy fell open to %q (readonly=%v) with malformed prefs + readonly:false policy", snap.ProtectionMode, snap.ReadOnly)
	}

	// Import custom rule (triggers policy reload) -> MUST remain pinned to look_only!
	impRes, err := ctrl.ImportCustomBlockedSites(ctx, "internal.example.com\n")
	if err != nil {
		t.Fatalf("ImportCustomBlockedSites failed: %v", err)
	}
	if impRes.Snapshot.ProtectionMode != ProtectionModeLookOnly || !impRes.Snapshot.ReadOnly {
		t.Fatalf("C1 FAILURE: post-import reload fell open to %q", impRes.Snapshot.ProtectionMode)
	}
}

func TestController_C2ModeSaveFailureKeepsLiveStricterModeAndSurfacesWarning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory chmod 0500 test not applicable on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses chmod 0500 write restrictions")
	}

	stateDir := t.TempDir()
	ctrl := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	ctx := context.Background()

	// 1. Save Auto (safe) successfully.
	if _, err := ctrl.SetProtectionMode(ctx, ProtectionModeSafeAssist); err != nil {
		t.Fatalf("initial SetProtectionMode(safe_assist) failed: %v", err)
	}

	// 2. Make stateDir unwritable, then switch to stricter Read only.
	if err := os.Chmod(stateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(stateDir, 0o700) })

	snap, err := ctrl.SetProtectionMode(ctx, ProtectionModeLookOnly)
	if err == nil {
		t.Fatal("C2 FAILURE: expected explicit save failure error when stateDir is unwritable")
	}
	if snap.ProtectionMode != ProtectionModeLookOnly || !snap.ReadOnly {
		t.Fatalf("C2 FAILURE: stricter live mode look_only not kept, got %q (readonly=%v)", snap.ProtectionMode, snap.ReadOnly)
	}
	if !strings.Contains(snap.ModeSaveWarning, "restart") || !strings.Contains(snap.ModeSaveWarning, "retry") {
		t.Fatalf("C2 FAILURE: expected explicit restart & retry warning, got %q", snap.ModeSaveWarning)
	}

	// 3. Restore permissions and retry -> succeeds, clears warning, and next restart restores look_only!
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	snapRetry, err := ctrl.SetProtectionMode(ctx, ProtectionModeLookOnly)
	if err != nil {
		t.Fatalf("retry SetProtectionMode(look_only) failed: %v", err)
	}
	if snapRetry.ModeSaveWarning != "" {
		t.Fatalf("expected ModeSaveWarning cleared after retry, got %q", snapRetry.ModeSaveWarning)
	}
	ctrlNext := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	if got := ctrlNext.Status(ctx).ProtectionMode; got != ProtectionModeLookOnly {
		t.Fatalf("next controller restored %q, want look_only", got)
	}
}

func TestDesktopProtectionModePersistence_RejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "other.json")
	if err := os.WriteFile(target, []byte(`{"protection_mode":"safe_assist"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := DesktopPrefsPath(dir)
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatal(err)
	}

	mode, found, err := LoadDesktopProtectionMode(dir)
	if !errors.Is(err, ErrPrefsSymlink) || found || mode != policy.ModeLookOnly {
		t.Fatalf("symlink load = (%q, %v, %v), want (look_only, false, ErrPrefsSymlink)", mode, found, err)
	}
	if err := SaveDesktopProtectionMode(dir, policy.ModeAskRisky); !errors.Is(err, ErrPrefsSymlink) {
		t.Fatalf("symlink save err = %v, want ErrPrefsSymlink", err)
	}
}

func TestController_PersistsProtectionModeAcrossRestartWithoutClobberingPolicyComments(t *testing.T) {
	stateDir := t.TempDir()
	policyPath := filepath.Join(stateDir, "policy.yaml")
	originalPolicy := "# My hand-crafted policy comments\ndeny_domains:\n  - secret.internal.example\n"
	if err := os.WriteFile(policyPath, []byte(originalPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. First launch (no persisted preference yet) defaults to Auto (safe) (safe_assist).
	ctrl1 := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	snap1 := ctrl1.Status(context.Background())
	if snap1.ProtectionMode != ProtectionModeSafeAssist || snap1.ReadOnly {
		t.Fatalf("first launch mode = %q (readonly=%v), want safe_assist", snap1.ProtectionMode, snap1.ReadOnly)
	}

	// 2. Switch to Read only (look_only) -> persisted to desktop_prefs.json; policy.yaml untouched!
	snap2, err := ctrl1.SetProtectionMode(context.Background(), ProtectionModeLookOnly)
	if err != nil {
		t.Fatalf("SetProtectionMode(look_only) failed: %v", err)
	}
	if snap2.ProtectionMode != ProtectionModeLookOnly || !snap2.ReadOnly {
		t.Fatalf("after switch mode = %q (readonly=%v), want look_only", snap2.ProtectionMode, snap2.ReadOnly)
	}

	rawPolicy, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(rawPolicy) != originalPolicy {
		t.Fatalf("policy.yaml was modified by mode switch!\ngot:\n%s\nwant:\n%s", string(rawPolicy), originalPolicy)
	}

	// 3. Simulated app restart (new Controller pointing at same StateDir) restores Read only cleanly!
	ctrl2 := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	snap3 := ctrl2.Status(context.Background())
	if snap3.ProtectionMode != ProtectionModeLookOnly || !snap3.ReadOnly {
		t.Fatalf("after restart mode = %q (readonly=%v), want look_only", snap3.ProtectionMode, snap3.ReadOnly)
	}

	// 3b. Switch to Ask first (ask_risky) -> restart preserves Ask first cleanly!
	if _, err := ctrl2.SetProtectionMode(context.Background(), ProtectionModeAskRisky); err != nil {
		t.Fatalf("SetProtectionMode(ask_risky) failed: %v", err)
	}
	ctrl2b := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	snap3b := ctrl2b.Status(context.Background())
	if snap3b.ProtectionMode != ProtectionModeAskRisky || snap3b.ReadOnly {
		t.Fatalf("after ask_risky restart mode = %q (readonly=%v), want ask_risky", snap3b.ProtectionMode, snap3b.ReadOnly)
	}

	// 4. Corrupt prefs file on disk before next restart -> fails closed safely to look_only!
	if err := os.WriteFile(DesktopPrefsPath(stateDir), []byte(`{"protection_mode":"bogus_full_access"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ctrl3 := New(Options{
		StateDir: stateDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	snap4 := ctrl3.Status(context.Background())
	if snap4.ProtectionMode != ProtectionModeLookOnly || !snap4.ReadOnly {
		t.Fatalf("corrupt prefs restart = %q (readonly=%v), want look_only fail-closed", snap4.ProtectionMode, snap4.ReadOnly)
	}
}

func TestController_TemporaryFullAccessNeverPersistedAcrossRestart(t *testing.T) {
	discoverFn := newTestUpstreamBrowser(t, []map[string]any{
		{"targetId": "p1", "type": "page", "title": "Docs", "url": "https://example.com/docs"},
		{"targetId": "p2", "type": "page", "title": "Mail", "url": "https://mail.google.com/mail/u/0/"},
	})
	stateDir := t.TempDir()

	ctrl1 := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		DiscoverFn: discoverFn,
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	ctx := context.Background()
	if _, err := ctrl1.SetProtectionMode(ctx, ProtectionModeAskRisky); err != nil {
		t.Fatalf("SetProtectionMode(ask_risky) failed: %v", err)
	}
	if _, err := ctrl1.StartProxy(ctx); err != nil {
		t.Fatalf("StartProxy failed: %v", err)
	}
	defer ctrl1.StopProxy(ctx)

	// Confirm saved ask_risky was applied on connect!
	if snap := ctrl1.Status(ctx); snap.ProtectionMode != ProtectionModeAskRisky {
		t.Fatalf("connected protection mode = %q, want ask_risky", snap.ProtectionMode)
	}

	// Enable Temporary Full Access.
	faSnap, err := ctrl1.EnableTemporaryFullAccess(ctx, 15)
	if err != nil {
		t.Fatalf("EnableTemporaryFullAccess failed: %v", err)
	}
	if !faSnap.FullAccess.Active {
		t.Fatalf("expected FullAccess.Active=true, got %+v", faSnap.FullAccess)
	}

	// Prefs file on disk MUST still be ask_risky and NEVER mention full_access!
	rawPrefs, err := os.ReadFile(DesktopPrefsPath(stateDir))
	if err != nil {
		t.Fatalf("read prefs: %v", err)
	}
	if strings.Contains(strings.ToLower(string(rawPrefs)), "full_access") {
		t.Fatalf("SECURITY FAILURE: Temporary Full Access leaked into desktop_prefs.json: %s", string(rawPrefs))
	}

	// Stop and restart a fresh Controller -> FullAccess MUST be inactive, and saved ask_risky restored!
	ctrl1.StopProxy(ctx)
	ctrl2 := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		DiscoverFn: discoverFn,
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	snapAfterRestart := ctrl2.Status(ctx)
	if snapAfterRestart.FullAccess.Active {
		t.Fatalf("SECURITY FAILURE: FullAccess remained active after restart: %+v", snapAfterRestart.FullAccess)
	}
	if snapAfterRestart.ProtectionMode != ProtectionModeAskRisky {
		t.Fatalf("after restart mode = %q, want ask_risky", snapAfterRestart.ProtectionMode)
	}
}

func TestLegacyCDPProxyConfigMigrationAndFallback(t *testing.T) {
	homeDir := t.TempDir()
	legacyDir := filepath.Join(homeDir, ".cdpproxy")
	primaryDir := filepath.Join(homeDir, ".browserleash")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Seed legacy ~/.cdpproxy with saved look_only preference and custom blocked site rule.
	if err := SaveDesktopProtectionMode(legacyDir, policy.ModeLookOnly); err != nil {
		t.Fatalf("SaveDesktopProtectionMode(legacy): %v", err)
	}
	legacyPolicy := "# Legacy CDPProxy rules\ndeny_domains:\n  - legacy-secret.example.com\n"
	if err := os.WriteFile(filepath.Join(legacyDir, "policy.yaml"), []byte(legacyPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. First launch under canonical HomeDir resolves StateDir to ~/.browserleash,
	// inherits saved look_only mode and migrates legacy policy.yaml intact.
	ctrl := New(Options{
		HomeDir:  homeDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	snap := ctrl.Status(context.Background())
	if snap.ProtectionMode != ProtectionModeLookOnly || !snap.ReadOnly {
		t.Fatalf("expected legacy look_only preference preserved, got %q (readonly=%v)", snap.ProtectionMode, snap.ReadOnly)
	}
	foundLegacySite := false
	for _, s := range snap.CustomBlockedSites {
		if s == "legacy-secret.example.com" {
			foundLegacySite = true
			break
		}
	}
	if !foundLegacySite {
		t.Fatalf("expected legacy policy.yaml rule migrated to ~/.browserleash, got custom=%v", snap.CustomBlockedSites)
	}
	// Legacy directory must remain untouched.
	if raw, err := os.ReadFile(filepath.Join(legacyDir, "policy.yaml")); err != nil || string(raw) != legacyPolicy {
		t.Fatalf("legacy policy.yaml was altered or removed: err=%v raw=%q", err, string(raw))
	}

	// 2. Switching mode in ~/.browserleash writes primary prefs and takes precedence over legacy.
	if _, err := ctrl.SetProtectionMode(context.Background(), ProtectionModeAskRisky); err != nil {
		t.Fatalf("SetProtectionMode(ask_risky): %v", err)
	}
	ctrlNext := New(Options{
		HomeDir:  homeDir,
		Platform: &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	if got := ctrlNext.Status(context.Background()).ProtectionMode; got != ProtectionModeAskRisky {
		t.Fatalf("expected primary ask_risky to override legacy look_only, got %q", got)
	}

	// 3. Isolated custom StateDir must NEVER fall back to ~/.cdpproxy.
	if got := LegacyStateDirFor(t.TempDir(), homeDir); got != "" {
		t.Fatalf("expected empty LegacyStateDirFor custom dir, got %q", got)
	}
	if got := LegacyStateDirFor(primaryDir, homeDir); got != legacyDir {
		t.Fatalf("LegacyStateDirFor(primaryDir) = %q, want %q", got, legacyDir)
	}

	// 4. Corrupt legacy prefs fails closed to look_only when primary prefs does not exist.
	corruptPrimary := t.TempDir()
	corruptLegacy := t.TempDir()
	if err := os.WriteFile(DesktopPrefsPath(corruptLegacy), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	mode, found, err := LoadDesktopProtectionModeWithLegacyFallback(corruptPrimary, corruptLegacy)
	if err == nil || found || mode != policy.ModeLookOnly {
		t.Fatalf("corrupt legacy fallback = (%q, %v, %v), want (look_only, false, err)", mode, found, err)
	}
}

// Regression test for P1 #1: when primary policy.yaml exists but is malformed while a valid
// legacy ~/.cdpproxy/policy.yaml also exists, BOTH idle UI and Connect MUST surface the primary
// parse warning and NEVER silently fall back to legacy rules.
func TestController_MalformedPrimaryPolicyNeverFallsBackToLegacy(t *testing.T) {
	discoverFn := newTestUpstreamBrowser(t, []map[string]any{
		{"targetId": "p1", "type": "page", "title": "Docs", "url": "https://example.com/docs"},
	})
	homeDir := t.TempDir()
	legacyDir := filepath.Join(homeDir, ".cdpproxy")
	primaryDir := filepath.Join(homeDir, ".browserleash")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(primaryDir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(legacyDir, "policy.yaml"), []byte("deny_domains:\n  - legacy-only.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Primary policy.yaml exists and is malformed.
	if err := os.WriteFile(filepath.Join(primaryDir, "policy.yaml"), []byte("deny_domains: [broken-yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		HomeDir:    homeDir,
		ListenAddr: "127.0.0.1:0",
		DiscoverFn: discoverFn,
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	ctx := context.Background()

	// 1. Idle snapshot must surface PolicyWarning and NOT show legacy-only.example.com.
	idleSnap := ctrl.Status(ctx)
	if idleSnap.PolicyWarning == "" {
		t.Fatalf("P1 #1 FAILURE: idle snapshot hid malformed primary policy warning: %+v", idleSnap)
	}
	for _, s := range idleSnap.CustomBlockedSites {
		if s == "legacy-only.example.com" {
			t.Fatalf("P1 #1 FAILURE: idle snapshot fell back to legacy rule despite malformed primary policy: %v", idleSnap.CustomBlockedSites)
		}
	}

	// 2. Connect (StartProxy) must match idle consistently: PolicyWarning set, no legacy fallback.
	connSnap, err := ctrl.StartProxy(ctx)
	if err != nil {
		t.Fatalf("StartProxy failed: %v", err)
	}
	defer ctrl.StopProxy(ctx)
	if connSnap.PolicyWarning == "" {
		t.Fatalf("P1 #1 FAILURE: connected snapshot missing malformed primary policy warning: %+v", connSnap)
	}
	for _, s := range connSnap.CustomBlockedSites {
		if s == "legacy-only.example.com" {
			t.Fatalf("P1 #1 FAILURE: connected snapshot fell back to legacy rule: %v", connSnap.CustomBlockedSites)
		}
	}
}

// Regression test for P1 #2: after one-time migration from ~/.cdpproxy, deleting primary
// policy.yaml MUST revert to built-in defaults and NEVER resurrect ~/.cdpproxy/policy.yaml
// on idle refresh, Connect, or restart.
func TestController_DeletedPrimaryPolicyNeverResurrectsLegacy(t *testing.T) {
	discoverFn := newTestUpstreamBrowser(t, []map[string]any{
		{"targetId": "p1", "type": "page", "title": "Docs", "url": "https://example.com/docs"},
	})
	homeDir := t.TempDir()
	legacyDir := filepath.Join(homeDir, ".cdpproxy")
	primaryDir := filepath.Join(homeDir, ".browserleash")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "policy.yaml"), []byte("deny_domains:\n  - zombie-legacy.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	ctrl1 := New(Options{
		HomeDir:    homeDir,
		ListenAddr: "127.0.0.1:0",
		DiscoverFn: discoverFn,
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	// Initial migration copies legacy rule once.
	if snap := ctrl1.Status(ctx); len(snap.CustomBlockedSites) != 1 || snap.CustomBlockedSites[0] != "zombie-legacy.example.com" {
		t.Fatalf("expected initial migrated rule, got %v", snap.CustomBlockedSites)
	}

	// User deletes primary policy.yaml -> idle, Connect, and restart MUST stay clean!
	if err := os.Remove(filepath.Join(primaryDir, "policy.yaml")); err != nil {
		t.Fatal(err)
	}

	idleAfterDelete := ctrl1.Status(ctx)
	if len(idleAfterDelete.CustomBlockedSites) != 0 {
		t.Fatalf("P1 #2 FAILURE: idle snapshot resurrected legacy rules after primary delete: %v", idleAfterDelete.CustomBlockedSites)
	}

	connAfterDelete, err := ctrl1.StartProxy(ctx)
	if err != nil {
		t.Fatalf("StartProxy failed: %v", err)
	}
	ctrl1.StopProxy(ctx)
	if len(connAfterDelete.CustomBlockedSites) != 0 {
		t.Fatalf("P1 #2 FAILURE: StartProxy resurrected legacy rules after primary delete: %v", connAfterDelete.CustomBlockedSites)
	}

	// Restart fresh Controller -> still MUST NOT resurrect legacy policy!
	ctrl2 := New(Options{
		HomeDir:    homeDir,
		ListenAddr: "127.0.0.1:0",
		DiscoverFn: discoverFn,
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	restartSnap := ctrl2.Status(ctx)
	if len(restartSnap.CustomBlockedSites) != 0 {
		t.Fatalf("P1 #2 FAILURE: restart resurrected legacy rules after primary delete: %v", restartSnap.CustomBlockedSites)
	}
}

// Regression test for P1 #3: atomic non-clobbering migration helpers NEVER overwrite
// an existing primary policy.yaml or desktop_prefs.json written concurrently.
func TestLegacyMigration_AtomicNoClobberNeverOverwritesExistingPrimary(t *testing.T) {
	primaryDir := t.TempDir()
	legacyDir := t.TempDir()

	// Seed primary with newer settings BEFORE migration attempts.
	if err := SaveDesktopProtectionMode(primaryDir, policy.ModeAskRisky); err != nil {
		t.Fatal(err)
	}
	newerPolicy := "deny_domains:\n  - newer-primary.example.com\n"
	if err := os.WriteFile(filepath.Join(primaryDir, "policy.yaml"), []byte(newerPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "policy.yaml"), []byte("deny_domains:\n  - older-legacy.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// SaveDesktopProtectionModeIfAbsent must NOT clobber newer ask_risky with older look_only.
	createdPrefs, err := SaveDesktopProtectionModeIfAbsent(primaryDir, policy.ModeLookOnly)
	if err != nil || createdPrefs {
		t.Fatalf("SaveDesktopProtectionModeIfAbsent = (%v, %v), want (false, nil)", createdPrefs, err)
	}
	gotMode, found, err := LoadDesktopProtectionMode(primaryDir)
	if err != nil || !found || gotMode != policy.ModeAskRisky {
		t.Fatalf("primary prefs clobbered: got (%q, %v, %v), want (ask_risky, true, nil)", gotMode, found, err)
	}

	// MigrateLegacyPolicyIfNeeded must NOT clobber newer policy.yaml.
	createdPol, err := MigrateLegacyPolicyIfNeeded(primaryDir, legacyDir)
	if err != nil || createdPol {
		t.Fatalf("MigrateLegacyPolicyIfNeeded = (%v, %v), want (false, nil)", createdPol, err)
	}
	gotPol, err := os.ReadFile(filepath.Join(primaryDir, "policy.yaml"))
	if err != nil || string(gotPol) != newerPolicy {
		t.Fatalf("primary policy.yaml clobbered: got %q, want %q", string(gotPol), newerPolicy)
	}
}

// Regression test for P2 #4: when policy.yaml sets mode: ask_risky or look_only without
// desktop_prefs.json overriding, idle UI MUST reflect that exact mode BEFORE Connect.
func TestController_IdleModeMatchesPolicyYAMLBeforeConnect(t *testing.T) {
	discoverFn := newTestUpstreamBrowser(t, []map[string]any{
		{"targetId": "p1", "type": "page", "title": "Docs", "url": "https://example.com/docs"},
	})
	for _, tc := range []struct {
		name     string
		yaml     string
		wantMode string
		wantRO   bool
	}{
		{name: "ask_risky", yaml: "mode: ask_risky\n", wantMode: ProtectionModeAskRisky, wantRO: false},
		{name: "look_only", yaml: "mode: look_only\n", wantMode: ProtectionModeLookOnly, wantRO: true},
		{name: "readonly_true", yaml: "readonly: true\n", wantMode: ProtectionModeLookOnly, wantRO: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(stateDir, "policy.yaml"), []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			ctrl := New(Options{
				StateDir:   stateDir,
				ListenAddr: "127.0.0.1:0",
				DiscoverFn: discoverFn,
				Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
			})
			ctx := context.Background()

			idle := ctrl.Status(ctx)
			if idle.ProtectionMode != tc.wantMode || idle.ReadOnly != tc.wantRO {
				t.Fatalf("P2 #4 FAILURE: idle mode = (%q, ro=%v), want (%q, ro=%v)", idle.ProtectionMode, idle.ReadOnly, tc.wantMode, tc.wantRO)
			}

			conn, err := ctrl.StartProxy(ctx)
			if err != nil {
				t.Fatalf("StartProxy failed: %v", err)
			}
			defer ctrl.StopProxy(ctx)
			if conn.ProtectionMode != tc.wantMode || conn.ReadOnly != tc.wantRO {
				t.Fatalf("connected mode = (%q, ro=%v), want (%q, ro=%v)", conn.ProtectionMode, conn.ReadOnly, tc.wantMode, tc.wantRO)
			}
		})
	}
}

// Regression test for R2 P1 #1: valid legacy ~/.cdpproxy/policy.yaml paired with malformed
// legacy ~/.cdpproxy/desktop_prefs.json MUST track migration per file so deleting primary
// policy.yaml + manual reload NEVER resurrects the deleted legacy policy (idle, connected,
// or after restart), while still keeping malformed legacy prefs fail-closed to look_only.
func TestController_ValidLegacyPolicyWithMalformedLegacyPrefs_DeleteAndReloadNeverResurrects(t *testing.T) {
	discoverFn := newTestUpstreamBrowser(t, []map[string]any{
		{"targetId": "p1", "type": "page", "title": "Docs", "url": "https://example.com/docs"},
	})
	homeDir := t.TempDir()
	legacyDir := filepath.Join(homeDir, ".cdpproxy")
	primaryDir := filepath.Join(homeDir, ".browserleash")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "policy.yaml"), []byte("deny_domains:\n  - zombie-with-bad-prefs.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(DesktopPrefsPath(legacyDir), []byte("{corrupt-legacy-prefs"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	ctrl1 := New(Options{
		HomeDir:    homeDir,
		ListenAddr: "127.0.0.1:0",
		DiscoverFn: discoverFn,
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})

	// 1. Initial launch migrates valid policy.yaml AND fails closed to look_only on corrupt legacy prefs.
	initSnap := ctrl1.Status(ctx)
	if initSnap.ProtectionMode != ProtectionModeLookOnly || !initSnap.ReadOnly {
		t.Fatalf("expected corrupt legacy prefs to fail closed to look_only, got %q", initSnap.ProtectionMode)
	}
	if len(initSnap.CustomBlockedSites) != 1 || initSnap.CustomBlockedSites[0] != "zombie-with-bad-prefs.example.com" {
		t.Fatalf("expected initial migrated policy rule, got %v", initSnap.CustomBlockedSites)
	}

	// 2. Connect, delete primary policy.yaml, and trigger manual ReloadPolicy.
	if _, err := ctrl1.StartProxy(ctx); err != nil {
		t.Fatalf("StartProxy failed: %v", err)
	}
	if err := os.Remove(filepath.Join(primaryDir, "policy.yaml")); err != nil {
		t.Fatal(err)
	}
	reloadedSnap, err := ctrl1.ReloadPolicy(ctx)
	if err != nil {
		t.Fatalf("ReloadPolicy after delete failed: %v", err)
	}
	if len(reloadedSnap.CustomBlockedSites) != 0 {
		t.Fatalf("R2 P1 #1 FAILURE: manual reload resurrected legacy policy: %v", reloadedSnap.CustomBlockedSites)
	}

	// 3. Stop proxy -> idle snapshot must NOT resurrect legacy policy!
	ctrl1.StopProxy(ctx)
	idleSnap := ctrl1.Status(ctx)
	if len(idleSnap.CustomBlockedSites) != 0 {
		t.Fatalf("R2 P1 #1 FAILURE: idle snapshot after stop resurrected legacy policy: %v", idleSnap.CustomBlockedSites)
	}

	// 4. Restart fresh Controller -> must NOT resurrect legacy policy, and still pins look_only on corrupt legacy prefs!
	ctrl2 := New(Options{
		HomeDir:    homeDir,
		ListenAddr: "127.0.0.1:0",
		DiscoverFn: discoverFn,
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	restartSnap := ctrl2.Status(ctx)
	if len(restartSnap.CustomBlockedSites) != 0 {
		t.Fatalf("R2 P1 #1 FAILURE: restart resurrected legacy policy: %v", restartSnap.CustomBlockedSites)
	}
	if restartSnap.ProtectionMode != ProtectionModeLookOnly || !restartSnap.ReadOnly {
		t.Fatalf("expected corrupt legacy prefs to remain fail-closed to look_only across restart, got %q", restartSnap.ProtectionMode)
	}
}

func TestQuitBehaviorDefaultsAndPersistence(t *testing.T) {
	for _, initial := range []string{"", `{"protection_mode":"ask_risky"}`, `{"protection_mode":"ask_risky","quit_behavior":""}`} {
		dir := t.TempDir()
		path := DesktopPrefsPath(dir)
		if initial != "" {
			if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		policyFile := filepath.Join(dir, "policy.yaml")
		const rules = "# private\ndeny_domains:\n  - private.example.org\n"
		if err := os.WriteFile(policyFile, []byte(rules), 0o600); err != nil {
			t.Fatal(err)
		}
		opts := Options{StateDir: dir, HomeDir: t.TempDir()}
		c := New(opts)
		if snap := c.Status(context.Background()); snap.QuitBehavior != QuitBehaviorRestoreOnQuit {
			t.Fatalf("default for %q: %+v", initial, snap)
		}
		snap, err := c.SetQuitBehavior(QuitBehaviorKeepProtected)
		if err != nil || snap.QuitBehavior != QuitBehaviorKeepProtected {
			t.Fatalf("save: %+v %v", snap, err)
		}
		if fi, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0600 {
			t.Fatalf("mode: %v %v", fi, err)
		}
		if got, found, err := LoadDesktopProtectionMode(dir); err != nil || found != (initial != "") || found && got != policy.ModeAskRisky {
			t.Fatalf("mode changed: %q %v %v", got, found, err)
		}
		if _, err := c.SetProtectionMode(context.Background(), ProtectionModeLookOnly); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"", "keep_protected ", "KEEP_PROTECTED", "unknown"} {
			if _, err := c.SetQuitBehavior(bad); err == nil {
				t.Errorf("accepted %q", bad)
			}
		}
		next := New(opts)
		if snap := next.Status(context.Background()); snap.QuitBehavior != QuitBehaviorKeepProtected || snap.ProtectionMode != ProtectionModeLookOnly {
			t.Fatalf("restart: %+v", snap)
		}
		if _, err := next.SetQuitBehavior(QuitBehaviorRestoreOnQuit); err != nil {
			t.Fatal(err)
		}
		if New(opts).QuitBehavior() != QuitBehaviorRestoreOnQuit {
			t.Fatal("restore did not persist")
		}
		if got, err := os.ReadFile(policyFile); err != nil || string(got) != rules {
			t.Fatalf("rules changed: %q %v", got, err)
		}
	}
}

func TestQuitBehaviorStateLockAndOwnedProxy(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	c := New(Options{StateDir: dir, HomeDir: t.TempDir(), ListenAddr: "127.0.0.1:0", DiscoverFn: newTestUpstreamBrowser(t, []map[string]any{{"targetId": "p1", "type": "page", "url": "https://example.com"}})})
	lock, err := server.TryAcquireStateLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetQuitBehavior(QuitBehaviorKeepProtected); !errors.Is(err, server.ErrStateOwnedByLiveProcess) || c.QuitBehavior() != QuitBehaviorRestoreOnQuit {
		t.Fatalf("foreign ownership: %v", err)
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartProxy(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Shutdown(ctx)
	if snap, err := c.SetQuitBehavior(QuitBehaviorKeepProtected); err != nil || !snap.Running || snap.QuitBehavior != QuitBehaviorKeepProtected {
		t.Fatalf("owned proxy: %+v %v", snap, err)
	}
	if lock, err := server.TryAcquireStateLock(dir); err == nil {
		lock.Release()
		t.Fatal("released live server lock")
	}
}

func TestQuitOnlyPreferenceDoesNotCompleteBrokenLegacyMigration(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".browserleash")
	legacy := filepath.Join(home, ".cdpproxy")
	if err := os.MkdirAll(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	path := DesktopPrefsPath(legacy)
	if err := os.WriteFile(path, []byte("{bad"), 0600); err != nil {
		t.Fatal(err)
	}
	opts := Options{HomeDir: home, StateDir: dir}
	if snap, err := New(opts).SetQuitBehavior(QuitBehaviorKeepProtected); err != nil || snap.ProtectionMode != ProtectionModeLookOnly {
		t.Fatalf("change: %s %v", snap.ProtectionMode, err)
	}
	for range 2 {
		snap := New(opts).Status(context.Background())
		if !snap.ReadOnly || snap.QuitBehavior != QuitBehaviorKeepProtected || server.HasLegacyPrefsMigrated(dir) {
			t.Fatalf("legacy fallback lost: %s %s", snap.ProtectionMode, snap.QuitBehavior)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != "{bad" {
			t.Fatalf("legacy file changed %q %v", got, err)
		}
	}
	if err := os.WriteFile(path, []byte(`{"protection_mode":"ask_risky"}`), 0600); err != nil {
		t.Fatal(err)
	}
	snap := New(opts).Status(context.Background())
	if snap.ProtectionMode != ProtectionModeAskRisky || snap.QuitBehavior != QuitBehaviorKeepProtected || !server.HasLegacyPrefsMigrated(dir) {
		t.Fatalf("repaired migration: %s %s", snap.ProtectionMode, snap.QuitBehavior)
	}
}

func TestNormalQuitRunsToolDiscoveryOnce(t *testing.T) {
	lookups := 0
	c := New(Options{
		HomeDir: t.TempDir(), StateDir: t.TempDir(),
		LookPathFn: func(string) (string, error) {
			lookups++
			return "", os.ErrNotExist
		},
	})
	for _, tool := range []string{"cursor", "codex", "gemini"} {
		if _, err := c.AutoConnectTool(tool); err != nil {
			t.Fatal(err)
		}
	}
	lookups = 0
	before := c.GetToolStatuses()
	perScan := lookups
	if before.ManagedCount != 3 || perScan == 0 {
		t.Fatalf("expected three managed tools and active discovery, got %d tools and %d lookups", before.ManagedCount, perScan)
	}

	lookups = 0
	res := c.PrepareNormalQuit()
	if len(res.Failed) != 0 || len(res.Restored) != 3 || res.Statuses.ManagedCount != 0 || len(res.Statuses.Tools) != len(before.Tools) {
		t.Fatalf("expected a complete post-restore snapshot, got %+v", res)
	}
	if lookups != perScan {
		t.Fatalf("normal quit performed %d executable lookups, want one scan (%d)", lookups, perScan)
	}
}

func TestNormalQuitReadsLatestBehaviorUnderStateLock(t *testing.T) {
	for _, behavior := range []string{QuitBehaviorKeepProtected, QuitBehaviorRestoreOnQuit} {
		t.Run(behavior, func(t *testing.T) {
			f := newRestoreFixture(t, "codex")
			f.connect()
			if behavior == QuitBehaviorRestoreOnQuit {
				if _, err := f.SetQuitBehavior(QuitBehaviorKeepProtected); err != nil {
					t.Fatal(err)
				}
			}
			other := New(f.opts)
			if _, err := other.SetQuitBehavior(behavior); err != nil {
				t.Fatal(err)
			}
			if f.QuitBehavior() == behavior {
				t.Fatal("need stale controller")
			}
			before := f.read(f.path)
			lock, err := server.TryAcquireStateLock(f.opts.StateDir)
			if err != nil {
				t.Fatal(err)
			}
			if res := f.PrepareNormalQuit(); res.Failed["quit_behavior"] == "" || f.ToolMutationsLocked() {
				t.Fatal("quit did not honor foreign state.lock")
			}
			f.expectLive(before)
			if err := lock.Release(); err != nil {
				t.Fatal(err)
			}
			res := f.PrepareNormalQuit()
			if len(res.Failed) > 0 || !f.ToolMutationsLocked() || f.QuitBehavior() != behavior {
				t.Fatalf("quit: %+v", res)
			}
			if behavior == QuitBehaviorKeepProtected {
				f.expectLive(before)
			} else {
				f.expectLive("")
			}
		})
	}
}
