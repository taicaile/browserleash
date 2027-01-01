package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
)

func TestServer_BrowserLeashBrandingInJSONVersionAndLockedResponse(t *testing.T) {
	pol, err := policy.NewEngine(policy.Config{Mode: policy.ModeSafeAssist}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.NewLogger("", 16)
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()
	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL: "ws://127.0.0.1:1/devtools/browser",
		Policy:        pol,
		Audit:         aud,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer prx.Close()

	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		StateDir:   t.TempDir(),
		Proxy:      prx,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unlocked fallback /json/version advertises BrowserLeash/<version>, never CDPProxy/.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9333/json/version", nil)
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /json/version status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var ver map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &ver); err != nil {
		t.Fatal(err)
	}
	browser, _ := ver["Browser"].(string)
	if !strings.HasPrefix(browser, "BrowserLeash/") || strings.Contains(browser, "CDPProxy") {
		t.Fatalf("Browser header = %q, want BrowserLeash/...", browser)
	}

	// 2. Locked /json/version returns 423 with "BrowserLeash is locked", never "CDPProxy".
	prx.Lock("test")
	recLocked := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(recLocked, req)
	if recLocked.Code != http.StatusLocked {
		t.Fatalf("locked GET /json/version status = %d, want 423", recLocked.Code)
	}
	if !strings.Contains(recLocked.Body.String(), "BrowserLeash is locked") || strings.Contains(recLocked.Body.String(), "CDPProxy") {
		t.Fatalf("locked /json/version body = %q, want BrowserLeash is locked", recLocked.Body.String())
	}
}

func TestWriteFileNoClobber_ConcurrentRaceSingleWinnerNoClobber(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "desktop_prefs.json")

	// Seed an initial file first — concurrent no-clobber writes MUST all return created=false
	// and never alter the existing bytes.
	want := `{"protection_mode":"ask_risky"}` + "\n"
	if err := os.WriteFile(target, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			created, err := SaveProtectionModeIfAbsent(dir, policy.ModeLookOnly)
			if err != nil {
				t.Errorf("SaveProtectionModeIfAbsent error: %v", err)
			}
			if created {
				t.Errorf("SaveProtectionModeIfAbsent unexpectedly reported created=true on existing file")
			}
		}()
	}
	wg.Wait()

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("existing file clobbered: got %q, want %q", string(got), want)
	}

	// Fresh file race: exactly one goroutine wins created=true, file is valid JSON.
	freshDir := t.TempDir()
	var (
		mu      sync.Mutex
		winners int
	)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			m := policy.ModeAskRisky
			if idx%2 == 0 {
				m = policy.ModeLookOnly
			}
			created, err := SaveProtectionModeIfAbsent(freshDir, m)
			if err != nil {
				t.Errorf("concurrent SaveProtectionModeIfAbsent error: %v", err)
				return
			}
			if created {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if winners != 1 {
		t.Fatalf("expected exactly 1 atomic winner, got %d", winners)
	}
	mode, found, err := LoadProtectionMode(freshDir)
	if err != nil || !found || (mode != policy.ModeAskRisky && mode != policy.ModeLookOnly) {
		t.Fatalf("post-race LoadProtectionMode = (%q, %v, %v)", mode, found, err)
	}
}

// Regression tests for R4 P2: writeFileNoClobber publishes strictly via atomic os.Link:
// 1. Existing destinations and concurrently created replacements return os.ErrExist and are never clobbered.
// 2. When hard links are unsupported, migration declines cleanly without creating a truncated
//    primary file or marking policy.yaml / desktop_prefs.json migration complete.
func TestWriteFileNoClobber_AtomicLinkAndUnsupportedHardlinkDecline(t *testing.T) {
	t.Run("existing_destination_returns_err_exist_without_clobbering", func(t *testing.T) {
		dir := t.TempDir()
		dst := filepath.Join(dir, "policy.yaml")
		existing := "deny_domains:\n  - existing-winner.example.com\n"
		if err := os.WriteFile(dst, []byte(existing), 0o600); err != nil {
			t.Fatal(err)
		}

		created, err := writeFileNoClobber(dst, []byte("deny_domains:\n  - stale.example.com\n"), 0o600)
		if created || !errors.Is(err, os.ErrExist) {
			t.Fatalf("writeFileNoClobber(existing) = (%v, %v), want (false, os.ErrExist)", created, err)
		}
		got, err := os.ReadFile(dst)
		if err != nil || string(got) != existing {
			t.Fatalf("existing dst clobbered: got (%q, %v), want %q", string(got), err, existing)
		}
	})

	t.Run("concurrent_replacement_before_link_is_preserved", func(t *testing.T) {
		dir := t.TempDir()
		dst := filepath.Join(dir, "policy.yaml")
		newerContent := "deny_domains:\n  - newer-concurrent.example.com\n"

		origLink := atomicLinkFile
		t.Cleanup(func() { atomicLinkFile = origLink })
		atomicLinkFile = func(oldname, newname string) error {
			// Simulate another instance creating dst right before our atomic os.Link runs.
			if err := os.WriteFile(newname, []byte(newerContent), 0o600); err != nil {
				t.Fatalf("simulate concurrent dst write: %v", err)
			}
			return os.Link(oldname, newname)
		}

		created, err := writeFileNoClobber(dst, []byte("deny_domains:\n  - stale.example.com\n"), 0o600)
		if created || !errors.Is(err, os.ErrExist) {
			t.Fatalf("writeFileNoClobber(concurrent) = (%v, %v), want (false, os.ErrExist)", created, err)
		}
		got, err := os.ReadFile(dst)
		if err != nil || string(got) != newerContent {
			t.Fatalf("concurrent dst clobbered: got (%q, %v), want %q", string(got), err, newerContent)
		}
	})

	t.Run("hardlink_unsupported_declines_migration_cleanly_without_partial_files_or_markers", func(t *testing.T) {
		primaryDir := t.TempDir()
		legacyDir := t.TempDir()

		legacyPolicy := "deny_domains:\n  - legacy-rule-1.example.com\n  - legacy-rule-2.example.com\n"
		if err := os.WriteFile(filepath.Join(legacyDir, "policy.yaml"), []byte(legacyPolicy), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := SaveProtectionMode(legacyDir, policy.ModeLookOnly); err != nil {
			t.Fatal(err)
		}

		origLink := atomicLinkFile
		t.Cleanup(func() { atomicLinkFile = origLink })
		atomicLinkFile = func(oldname, newname string) error {
			return errors.New("operation not supported: hard links unavailable")
		}

		// Direct helpers must return an error without creating dst.
		if created, err := MigrateLegacyPolicyIfNeeded(primaryDir, legacyDir); created || err == nil {
			t.Fatalf("MigrateLegacyPolicyIfNeeded = (%v, %v), want (false, err)", created, err)
		}
		if created, err := SaveProtectionModeIfAbsent(primaryDir, policy.ModeLookOnly); created || err == nil {
			t.Fatalf("SaveProtectionModeIfAbsent = (%v, %v), want (false, err)", created, err)
		}

		// Full migration coordinator must decline cleanly without creating partial primary files or markers.
		MigrateLegacyStateIfNeeded(primaryDir, legacyDir)

		for _, mustNotExist := range []string{
			filepath.Join(primaryDir, "policy.yaml"),
			DesktopPrefsPath(primaryDir),
			LegacyPolicyMigrationMarkerPath(primaryDir),
			LegacyPrefsMigrationMarkerPath(primaryDir),
		} {
			if _, statErr := os.Lstat(mustNotExist); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("R4 P2 FAILURE: unexpected file %s created when hard links unsupported (statErr=%v)", mustNotExist, statErr)
			}
		}

		if !CanFallbackToLegacyPolicy(primaryDir, legacyDir) {
			t.Fatal("expected CanFallbackToLegacyPolicy=true when migration declined cleanly")
		}
		if !CanFallbackToLegacyPrefs(primaryDir, legacyDir) {
			t.Fatal("expected CanFallbackToLegacyPrefs=true when migration declined cleanly")
		}

		// Legacy prefs remains intact and readable via fallback.
		mode, found, err := LoadProtectionModeWithLegacyFallback(primaryDir, legacyDir)
		if err != nil || !found || mode != policy.ModeLookOnly {
			t.Fatalf("LoadProtectionModeWithLegacyFallback = (%q, %v, %v), want (look_only, true, nil)", mode, found, err)
		}
	})
}

func TestSaveQuitBehaviorDoesNotMarkLegacyPrefsMigrated(t *testing.T) {
	dir := t.TempDir()
	if created, err := SaveProtectionModeIfAbsent(dir, policy.ModeLookOnly); err != nil || !created {
		t.Fatalf("seed prefs: %v, %v", created, err)
	}
	if err := (*Server)(nil).SaveQuitBehavior(dir, QuitBehaviorKeepProtected); err != nil {
		t.Fatal(err)
	}
	if HasLegacyPrefsMigrated(dir) {
		t.Fatal("quit-only update marked protection mode migrated")
	}
	if mode, found, err := LoadProtectionMode(dir); err != nil || !found || mode != policy.ModeLookOnly {
		t.Fatalf("lost mode: %s, %v, %v", mode, found, err)
	}
}

// Pause a quit-only writer after its initial read. A first migration must
// never publish a mode and marker underneath that stale snapshot.
func TestFirstMigrationHonorsInFlightPrefsWrite(t *testing.T) {
	primary, legacy := t.TempDir(), t.TempDir()
	if err := SaveProtectionMode(legacy, policy.ModeLookOnly); err != nil {
		t.Fatal(err)
	}
	read, resume := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- updateDesktopPrefs(primary, func(p *DesktopPrefs) {
			close(read)
			<-resume
			p.QuitBehavior = QuitBehaviorKeepProtected
		})
	}()
	select {
	case <-read:
	case err := <-done:
		t.Fatalf("writer stopped before read: %v", err)
	}
	MigrateLegacyStateIfNeeded(primary, legacy)
	claimed := HasLegacyPrefsMigrated(primary)
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	mode, found, err := LoadProtectionModeWithLegacyFallback(primary, legacy)
	if claimed || err != nil || !found || mode != policy.ModeLookOnly {
		t.Fatalf("migration raced writer: marker=%v mode=%q found=%v err=%v", claimed, mode, found, err)
	}
	// Once the writer exits, merge the legacy mode into its quit-only file.
	MigrateLegacyStateIfNeeded(primary, legacy)
	assertMigratedQuitPrefs(t, primary)
}

func TestFirstMigrationConcurrentSaveQuitBehavior(t *testing.T) {
	legacy := t.TempDir()
	if err := SaveProtectionMode(legacy, policy.ModeLookOnly); err != nil {
		t.Fatal(err)
	}
	for range 16 {
		primary := t.TempDir()
		start := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			<-start
			done <- (*Server)(nil).SaveQuitBehavior(primary, QuitBehaviorKeepProtected)
		}()
		close(start)
		MigrateLegacyStateIfNeeded(primary, legacy)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		assertMigratedQuitPrefs(t, primary)
	}
}

func assertMigratedQuitPrefs(t *testing.T, dir string) {
	t.Helper()
	prefs, err := readDesktopPrefs(DesktopPrefsPath(dir))
	if err != nil || prefs.ProtectionMode != string(policy.ModeLookOnly) || prefs.QuitBehavior != QuitBehaviorKeepProtected || !HasLegacyPrefsMigrated(dir) {
		t.Fatalf("incomplete migration: %+v marker=%v err=%v", prefs, HasLegacyPrefsMigrated(dir), err)
	}
}
