package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"github.com/taicaile/browserleash/desktop/internal/controller"
	"github.com/taicaile/browserleash/desktop/internal/tray"
	"github.com/taicaile/browserleash/desktop/internal/updater"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
	"github.com/taicaile/browserleash/internal/version"
	"github.com/taicaile/browserleash/registry"
)

type fakeTrayManager struct {
	fence    tray.CallbackFence
	mu       sync.Mutex
	updates  []tray.State
	onUpdate func(tray.State)
}

func (f *fakeTrayManager) Start(cb tray.Callbacks) {
	f.fence.Bind(cb)
}

func (f *fakeTrayManager) Update(st tray.State) {
	f.mu.Lock()
	hook := f.onUpdate
	f.mu.Unlock()
	if hook != nil {
		hook(st)
	}
	f.mu.Lock()
	f.updates = append(f.updates, st)
	f.mu.Unlock()
}

func (f *fakeTrayManager) allUpdates() []tray.State {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]tray.State, len(f.updates))
	copy(out, f.updates)
	return out
}

func (f *fakeTrayManager) updateCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.updates)
}

func (f *fakeTrayManager) lastUpdate() (tray.State, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.updates) == 0 {
		return tray.State{}, false
	}
	return f.updates[len(f.updates)-1], true
}

func (f *fakeTrayManager) Stop() {
	f.fence.Close()
}

func TestDefaultWindowOptions(t *testing.T) {
	opts := newAppOptions(NewApp())
	if opts.Width != 460 || defaultWindowWidth != 460 {
		t.Fatalf("expected default window width 460, got opts=%d const=%d", opts.Width, defaultWindowWidth)
	}
	wantHeight := defaultWindowHeight
	wantMinHeight := minWindowHeight
	if runtime.GOOS == "windows" {
		wantHeight += windowsNativeFrameHeightPx
		wantMinHeight += windowsNativeFrameHeightPx
	}
	if opts.Height != wantHeight || defaultWindowHeight != 596 {
		t.Fatalf("expected default window height %d (const 596), got opts=%d const=%d", wantHeight, opts.Height, defaultWindowHeight)
	}
	if opts.MinWidth != 440 || minWindowWidth != 440 {
		t.Fatalf("expected min window width 440, got opts=%d const=%d", opts.MinWidth, minWindowWidth)
	}
	if opts.MinHeight != wantMinHeight || minWindowHeight != 540 {
		t.Fatalf("expected min window height %d (const 540), got opts=%d const=%d", wantMinHeight, opts.MinHeight, minWindowHeight)
	}
	if opts.MinHeight >= opts.Height {
		t.Fatalf("expected MinHeight (%d) < Height (%d)", opts.MinHeight, opts.Height)
	}
	if opts.MaxWidth != 560 || maxWindowWidth != 560 {
		t.Fatalf("expected max window width 560, got opts=%d const=%d", opts.MaxWidth, maxWindowWidth)
	}
	if opts.DisableResize {
		t.Fatal("expected window resize to remain enabled")
	}
	if opts.BackgroundColour == nil || opts.BackgroundColour.R != 246 || opts.BackgroundColour.G != 248 || opts.BackgroundColour.B != 250 || opts.BackgroundColour.A != 255 {
		t.Fatalf("expected Plan A AdGuard Emerald Light BackgroundColour #F6F8FA, got %+v", opts.BackgroundColour)
	}
	if opts.Mac == nil || opts.Windows == nil || opts.Linux == nil {
		t.Fatal("expected Mac, Windows, and Linux platform options to be configured")
	}
	if opts.Mac.Appearance != mac.NSAppearanceNameAqua {
		t.Fatalf("expected macOS default light appearance NSAppearanceNameAqua, got %q", opts.Mac.Appearance)
	}
	if opts.Windows.Theme != windows.Light {
		t.Fatalf("expected Windows default light theme, got %v", opts.Windows.Theme)
	}
	if opts.OnStartup == nil || opts.OnDomReady == nil || opts.OnShutdown == nil {
		t.Fatal("expected OnStartup, OnDomReady, and OnShutdown lifecycle hooks to be wired")
	}
}

func TestSetWindowTheme(t *testing.T) {
	app := NewApp()
	var calls []bool
	app.setThemeFn = func(_ context.Context, dark bool) {
		calls = append(calls, dark)
	}

	// Safe no-op before startup context is attached.
	app.SetWindowTheme("dark")
	if len(calls) != 0 {
		t.Fatalf("expected no native theme call before startup, got %v", calls)
	}

	app.mu.Lock()
	app.ctx = context.Background()
	app.mu.Unlock()

	app.SetWindowTheme("dark")
	app.SetWindowTheme("light")
	app.SetWindowTheme("unexpected")
	if len(calls) != 3 || !calls[0] || calls[1] || calls[2] {
		t.Fatalf("expected [true, false, false] theme calls, got %v", calls)
	}

	app.shuttingDown.Store(true)
	app.SetWindowTheme("dark")
	if len(calls) != 3 {
		t.Fatalf("expected SetWindowTheme to be fenced during shutdown, got %v", calls)
	}
}

func TestReadRegularImportFile_RejectsSymlinksAndOversize(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "rules.txt")
	if err := os.WriteFile(goodPath, []byte("admin.myapp.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readRegularImportFile(goodPath)
	if err != nil || got != "admin.myapp.com\n" {
		t.Fatalf("readRegularImportFile(good) = (%q, %v), want (admin.myapp.com\\n, nil)", got, err)
	}

	// Directory rejected
	if _, err := readRegularImportFile(dir); err == nil {
		t.Fatal("expected directory to be rejected by readRegularImportFile")
	}

	// > 1 MiB file rejected
	bigPath := filepath.Join(dir, "huge.txt")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte("a"), 1024*1024+16), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularImportFile(bigPath); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("expected 1 MiB error for oversized file, got %v", err)
	}

	// Symlink rejected (C9 P2)
	if runtime.GOOS != "windows" {
		linkPath := filepath.Join(dir, "link.txt")
		if err := os.Symlink(goodPath, linkPath); err != nil {
			t.Fatal(err)
		}
		if _, err := readRegularImportFile(linkPath); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("C9 FAILURE: expected symlink rejection, got %v", err)
		}
	}
}

func TestAppIconIsValid1024PNG(t *testing.T) {
	iconPath := filepath.Join("build", "appicon.png")
	data, err := os.ReadFile(iconPath)
	if err != nil {
		t.Fatalf("read %s: %v", iconPath, err)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode png config: %v", err)
	}
	if cfg.Width != 1024 || cfg.Height != 1024 {
		t.Fatalf("expected 1024x1024 appicon.png, got %dx%d", cfg.Width, cfg.Height)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode full png: %v", err)
	}
	// Verify Direction B ("Leash Hound") refined warm porcelain / light-slate squircle
	// background at top-left inside squircle (220,200), deep slate hound head at (512,420),
	// and signature emerald #10b981 leash collar around (512,658).
	r, g, b, a := img.At(220, 200).RGBA()
	r8, g8, b8, a8 := r>>8, g>>8, b>>8, a>>8
	if a8 < 240 || r8 < 225 || g8 < 230 || b8 < 235 {
		t.Fatalf("expected Leash Hound porcelain squircle pixel at (220,200), got rgba(%d,%d,%d,%d)", r8, g8, b8, a8)
	}
	hr, hg, hb, ha := img.At(512, 420).RGBA()
	if ha>>8 < 240 || hr>>8 > 65 || hg>>8 > 75 || hb>>8 > 95 {
		t.Fatalf("expected deep slate Leash Hound head pixel at (512,420), got rgba(%d,%d,%d,%d)", hr>>8, hg>>8, hb>>8, ha>>8)
	}
	cr, cg, cb, ca := img.At(512, 658).RGBA()
	if ca>>8 < 240 || cg>>8 < 130 || cg>>8 <= cr>>8+40 || cg>>8 <= cb>>8+20 {
		t.Fatalf("expected emerald Leash Hound collar pixel at (512,658), got rgba(%d,%d,%d,%d)", cr>>8, cg>>8, cb>>8, ca>>8)
	}
	// Verify HIG outer corner transparency.
	_, _, _, cornerA := img.At(10, 10).RGBA()
	if cornerA != 0 {
		t.Fatalf("expected transparent HIG padding at (10,10), got alpha=%d", cornerA>>8)
	}
	// Verify macOS .icns embeds all 10 Apple HIG sizes (including native 16x16 frame),
	// and monochrome tray template assets exist and are valid.
	icnsPath := filepath.Join("build", "darwin", "iconfile.icns")
	assertICNSHasFull10Frames(t, icnsPath)
	builtICNS := filepath.Join("build", "bin", "BrowserLeash.app", "Contents", "Resources", "iconfile.icns")
	if fileExistsRegular(builtICNS) || os.Getenv("BROWSERLEASH_REQUIRE_BUILT_APP_ICNS") == "1" {
		assertICNSHasFull10Frames(t, builtICNS)
	}
	for _, tmpl := range []struct {
		file string
		dim  int
	}{
		{file: "tray-template-1x.png", dim: 18},
		{file: "tray-template.png", dim: 36},
	} {
		tb, err := os.ReadFile(filepath.Join("build", tmpl.file))
		if err != nil {
			t.Fatalf("read build/%s: %v", tmpl.file, err)
		}
		tcfg, err := png.DecodeConfig(bytes.NewReader(tb))
		if err != nil || tcfg.Width != tmpl.dim || tcfg.Height != tmpl.dim {
			t.Fatalf("expected %dx%d %s, got %dx%d err=%v", tmpl.dim, tmpl.dim, tmpl.file, tcfg.Width, tcfg.Height, err)
		}
	}
}

func fileExistsRegular(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

func assertICNSHasFull10Frames(t *testing.T, icnsPath string) {
	t.Helper()
	icnsBytes, err := os.ReadFile(icnsPath)
	if err != nil || len(icnsBytes) < 1024 || string(icnsBytes[:4]) != "icns" {
		t.Fatalf("expected valid ICNS at %s, err=%v len=%d", icnsPath, err, len(icnsBytes))
	}
	foundTags := map[string]bool{}
	off := 8
	for off+8 <= len(icnsBytes) {
		tag := string(icnsBytes[off : off+4])
		size := int(binary.BigEndian.Uint32(icnsBytes[off+4 : off+8]))
		if size < 8 || off+size > len(icnsBytes) {
			t.Fatalf("corrupt ICNS chunk %q in %s (offset=%d size=%d total=%d)", tag, icnsPath, off, size, len(icnsBytes))
		}
		foundTags[tag] = true
		off += size
	}
	wantTags := []string{"ic04", "ic11", "ic05", "ic12", "ic07", "ic13", "ic08", "ic14", "ic09", "ic10"}
	for _, tag := range wantTags {
		if !foundTags[tag] {
			t.Fatalf("ICNS %s missing required chunk %q (found=%v)", icnsPath, tag, foundTags)
		}
	}
	if runtime.GOOS == "darwin" {
		iconsetDir := filepath.Join(t.TempDir(), "verify.iconset")
		if out, err := exec.Command("iconutil", "-c", "iconset", icnsPath, "-o", iconsetDir).CombinedOutput(); err != nil {
			t.Fatalf("iconutil unpack %s failed: %v\n%s", icnsPath, err, string(out))
		}
		wantFrames := []string{
			"icon_16x16.png", "icon_16x16@2x.png",
			"icon_32x32.png", "icon_32x32@2x.png",
			"icon_128x128.png", "icon_128x128@2x.png",
			"icon_256x256.png", "icon_256x256@2x.png",
			"icon_512x512.png", "icon_512x512@2x.png",
		}
		for _, frame := range wantFrames {
			fi, err := os.Stat(filepath.Join(iconsetDir, frame))
			if err != nil || fi.Size() == 0 {
				t.Fatalf("ICNS %s missing unpacked frame %s (err=%v)", icnsPath, frame, err)
			}
		}
	}
}

func TestAppCheckChromeDebuggingStatus(t *testing.T) {
	want := discovery.ChromeDebuggingStatus{
		State:   discovery.ChromeDebugReady,
		Port:    9222,
		Browser: "chrome",
		Source:  discovery.SourceDevToolsActivePort,
	}
	ctrl := controller.New(controller.Options{
		StateDir: t.TempDir(),
		ProbeChromeDebuggingFn: func(context.Context, discovery.ProbeOptions) discovery.ChromeDebuggingStatus {
			return want
		},
	})
	app := newAppWithDeps(ctrl, updater.NewChecker(), &fakeTrayManager{})
	got := app.CheckChromeDebuggingStatus()
	if got != want {
		t.Fatalf("CheckChromeDebuggingStatus() = %+v, want %+v", got, want)
	}
	app.shuttingDown.Store(true)
	gotShutdown := app.CheckChromeDebuggingStatus()
	if gotShutdown.State != discovery.ChromeDebugNotRunning {
		t.Fatalf("expected shutdown probe to return %q, got %+v", discovery.ChromeDebugNotRunning, gotShutdown)
	}
}

func TestOpenReleasesPageRejectsUntrustedURLs(t *testing.T) {
	app := NewApp()
	if app.OpenReleasesPage("https://evil.example.com/releases/v0.3.0") {
		t.Fatal("expected OpenReleasesPage to reject untrusted URL")
	}
	if app.OpenReleasesPage("javascript:alert(1)") {
		t.Fatal("expected OpenReleasesPage to reject javascript URL")
	}
}

// Regression test for P1 #2: a stale tray "Pause All AI" click against an ALREADY-locked
// external CLI MUST NEVER send POST /control/unlock, and post-shutdown tray clicks MUST be no-ops.
func TestTrayStalePauseNeverUnlocksAndShutdownFencesCallbacks(t *testing.T) {
	var (
		mu       sync.Mutex
		requests []string
	)
	mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/control/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            "0.2.0",
				"pid":                os.Getpid() + 400000,
				"listen_addr":        strings.TrimPrefix(r.Host, "http://"),
				"browser":            "chrome",
				"upstream_connected": true,
				"locked":             true, // Already locked by external CLI!
				"lock_generation":    2,
			})
		case "/control/lock":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"locked":               true,
				"disconnected_clients": 0,
			})
		case "/control/unlock":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"locked": false,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockCLI.Close()

	stateDir := t.TempDir()
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getpid() + 400000,
		ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
		ControlToken: "tray-test-control-token",
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	ftm := &fakeTrayManager{}
	ctrl := controller.New(controller.Options{StateDir: stateDir, HomeDir: t.TempDir()})
	app := newAppWithDeps(ctrl, updater.NewChecker(), ftm)
	ftm.Start(app.trayCallbacks())

	// Attach to the already-locked external CLI.
	snap := app.GetStatus()
	if !snap.ManagedByCLI || !snap.Locked {
		t.Fatalf("expected locked external CLI snapshot, got %+v", snap)
	}

	// Simulate stale "Pause All AI" menu click while external CLI is ALREADY locked.
	if !ftm.fence.DispatchSync(tray.ActionPauseAI) {
		t.Fatal("expected ActionPauseAI to dispatch while app is running")
	}

	mu.Lock()
	for _, req := range requests {
		if strings.Contains(req, "/control/unlock") {
			mu.Unlock()
			t.Fatalf("stale tray Pause click triggered %q!", req)
		}
	}
	countBeforeShutdown := len(requests)
	mu.Unlock()

	// Shut down app -> all subsequent tray callbacks (even Resume or Pause) MUST be strict no-ops.
	app.shutdown(context.Background())

	if ftm.fence.DispatchSync(tray.ActionResumeAI) {
		t.Fatal("expected ActionResumeAI to be rejected after shutdown")
	}
	// Even direct invocation of stale callback reference must be fenced by shuttingDown.
	cbs := app.trayCallbacks()
	cbs.OnResumeAI()
	cbs.OnPauseAI()
	cbs.OnStartProxy()
	cbs.OnStopProxy()

	mu.Lock()
	countAfterShutdown := len(requests)
	mu.Unlock()
	if countAfterShutdown != countBeforeShutdown {
		t.Fatalf("post-shutdown tray callbacks sent %d unexpected HTTP requests", countAfterShutdown-countBeforeShutdown)
	}
}

func TestAppCleanBindings_ToolPresetsAndBlockedSites(t *testing.T) {
	ctrl := controller.New(controller.Options{StateDir: t.TempDir()})
	app := newAppWithDeps(ctrl, updater.NewChecker(), &fakeTrayManager{})

	sites := app.GetBlockedSites()
	if len(sites) == 0 {
		t.Fatal("expected non-empty default blocked sites")
	}

	var copiedTexts []string
	app.clipboardSetFn = func(_ context.Context, text string) error {
		copiedTexts = append(copiedTexts, text)
		return nil
	}
	app.mu.Lock()
	app.ctx = context.Background()
	app.mu.Unlock()

	for _, tool := range []string{"claude", "codex", "gemini", "cursor", "other"} {
		preset := app.GetToolConfig(tool)
		if preset.Tool != tool || preset.Config == "" || preset.PasteHint == "" || preset.ConfigPath == "" || preset.NextStep == "" {
			t.Fatalf("unexpected preset for %q: %+v", tool, preset)
		}
		copied, err := app.CopyToolConfig(tool)
		if err != nil || copied.Config != preset.Config {
			t.Fatalf("CopyToolConfig(%q) failed: err=%v preset=%+v", tool, err, copied)
		}
	}
	if len(copiedTexts) != 5 {
		t.Fatalf("expected 5 native clipboard writes, got %d", len(copiedTexts))
	}
	if gemini := app.GetToolConfig("gemini"); gemini.ConfigPath != "~/.gemini/settings.json" {
		t.Fatalf("expected gemini ConfigPath ~/.gemini/settings.json, got %q", gemini.ConfigPath)
	}
	// P2 #4 regression: JSON presets with outer "mcpServers" must never instruct pasting into "mcpServers".
	for _, jsonTool := range []string{"claude", "gemini", "cursor", "other"} {
		p := app.GetToolConfig(jsonTool)
		if strings.Contains(p.NextStep, "Paste into mcpServers") {
			t.Fatalf("preset %q still instructs invalid nested merge: %q", jsonTool, p.NextStep)
		}
		if !strings.Contains(p.NextStep, "chrome-devtools") {
			t.Fatalf("preset %q NextStep should explain merging chrome-devtools entry: %q", jsonTool, p.NextStep)
		}
	}

	snap, err := app.SetProtectionMode("safe_assist")
	if err != nil || snap.ReadOnly {
		t.Fatalf("SetProtectionMode(safe_assist) failed: err=%v snap=%+v", err, snap)
	}
	snap, err = app.SetProtectionMode("look_only")
	if err != nil || !snap.ReadOnly {
		t.Fatalf("SetProtectionMode(look_only) failed: err=%v snap=%+v", err, snap)
	}
	if _, err := app.SetProtectionMode("invalid_mode"); err == nil {
		t.Fatal("expected invalid protection mode to return error")
	}

	if got := app.GetVersion(); got != version.Short() {
		t.Fatalf("GetVersion() = %q, want %q", got, version.Short())
	}
}

// Regression test for PR #9 P0 blank WKWebView window:
// 1. OnStartup MUST return immediately without blocking on external CLI HTTP probes.
// 2. ZERO EventsEmit (WKWebView evaluateJavaScript) calls may fire before OnDomReady.
// 3. After OnDomReady, status emits once immediately, deduplicates unchanged polls,
//    and deduplicates unchanged tray updates.
func TestStartupNonBlockingAndGatesEventsUntilDomReady(t *testing.T) {
	var (
		stateMu sync.Mutex
		locked  bool
	)
	mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		stateMu.Lock()
		isLocked := locked
		stateMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":            "0.2.0",
			"pid":                os.Getppid(),
			"listen_addr":        r.Host,
			"browser":            "chrome",
			"upstream_connected": true,
			"locked":             isLocked,
			"lock_generation":    1,
			"readonly":           false,
			"known_targets":      6,
			"blocked_domains":    []string{"mail.google.com"},
		})
	}))
	defer mockCLI.Close()

	stateDir := t.TempDir()
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "ext-pr9-test",
		ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
		ControlToken: "ext-pr9-token",
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	ftm := &fakeTrayManager{}
	ctrl := controller.New(controller.Options{StateDir: stateDir, HomeDir: t.TempDir()})
	app := newAppWithDeps(ctrl, updater.NewChecker(), ftm)

	var (
		emitMu  sync.Mutex
		emitted []controller.StatusSnapshot
	)
	app.emitFn = func(_ context.Context, eventName string, data ...any) {
		if eventName != "browserleash:status" || len(data) == 0 {
			return
		}
		if snap, ok := data[0].(controller.StatusSnapshot); ok {
			emitMu.Lock()
			emitted = append(emitted, snap)
			emitMu.Unlock()
		}
	}
	emitCount := func() int {
		emitMu.Lock()
		defer emitMu.Unlock()
		return len(emitted)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. startup() must return immediately even though mockCLI takes 150ms.
	start := time.Now()
	app.startup(ctx)
	if elapsed := time.Since(start); elapsed > 80*time.Millisecond {
		app.shutdown(context.Background())
		t.Fatalf("startup() blocked for %v; expected immediate non-blocking return", elapsed)
	}
	defer app.shutdown(context.Background())

	// Wait for initial async external CLI probe to update tray.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := ftm.lastUpdate(); ok && st.Running && st.ExternalCLI {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, ok := ftm.lastUpdate()
	if !ok || !st.Running || !st.ExternalCLI {
		t.Fatalf("expected async startup probe to update tray for external CLI, got ok=%v st=%+v", ok, st)
	}

	// 2. ZERO EventsEmit calls may have fired before OnDomReady!
	if got := emitCount(); got != 0 {
		t.Fatalf("expected 0 EventsEmit calls before OnDomReady, got %d", got)
	}

	// Another unchanged status poll before OnDomReady must keep tray deduplicated and emit count at 0.
	_ = app.GetStatus()
	if got := emitCount(); got != 0 {
		t.Fatalf("expected 0 EventsEmit calls before OnDomReady after poll, got %d", got)
	}
	trayBeforeDomReady := ftm.updateCount()

	// 3. Fire OnDomReady -> emits once with external CLI snapshot!
	app.domReady(ctx)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && emitCount() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := emitCount(); got != 1 {
		t.Fatalf("expected exactly 1 EventsEmit after OnDomReady, got %d", got)
	}
	emitMu.Lock()
	firstSnap := emitted[0]
	emitMu.Unlock()
	if !firstSnap.Running || !firstSnap.ManagedByCLI || firstSnap.Locked {
		t.Fatalf("unexpected initial domReady snapshot: %+v", firstSnap)
	}

	// 4. Unchanged poll must NOT emit duplicate JS event or duplicate tray update!
	_ = app.GetStatus()
	if got := emitCount(); got != 1 {
		t.Fatalf("expected unchanged poll to deduplicate EventsEmit (still 1), got %d", got)
	}
	if got := ftm.updateCount(); got != trayBeforeDomReady {
		t.Fatalf("expected unchanged poll to deduplicate tray updates (%d), got %d", trayBeforeDomReady, got)
	}

	// 5. Real state transition (external CLI locked) MUST update both tray and frontend!
	stateMu.Lock()
	locked = true
	stateMu.Unlock()
	_ = app.GetStatus()
	if got := emitCount(); got != 2 {
		t.Fatalf("expected locked transition to emit updated snapshot (count 2), got %d", got)
	}
	emitMu.Lock()
	lockedSnap := emitted[1]
	emitMu.Unlock()
	if !lockedSnap.Locked {
		t.Fatalf("expected locked snapshot after transition, got %+v", lockedSnap)
	}
	if lastSt, _ := ftm.lastUpdate(); !lastSt.Paused {
		t.Fatalf("expected tray to reflect Paused=true after lock transition, got %+v", lastSt)
	}
}

// Regression test for PR #9 Round 1 P1 #1:
// Concurrent or out-of-order handleStateChange calls MUST NEVER deliver a stale locked=true
// state after a newer locked=false state, and MUST NEVER desync the dedup cache on either
// the JS event sink or the native tray sink.
func TestConcurrentOutOfOrderDeliveryNeverLeavesStaleLockedState(t *testing.T) {
	snapLocked := controller.StatusSnapshot{
		SnapshotSeq:       10,
		Version:           "0.2.0",
		Mode:              controller.ModeExternalCLI,
		ManagedByCLI:      true,
		Running:           true,
		UpstreamConnected: true,
		Locked:            true,
		BlockedSites:      []string{},
	}
	snapUnlocked := snapLocked
	snapUnlocked.SnapshotSeq = 11
	snapUnlocked.Locked = false

	t.Run("overlapping_tray_sink_delivery_preserves_order_and_dedup_cache", func(t *testing.T) {
		ftm := &fakeTrayManager{}
		ctrl := controller.New(controller.Options{StateDir: t.TempDir()})
		app := newAppWithDeps(ctrl, updater.NewChecker(), ftm)

		trayEntered := make(chan struct{}, 1)
		trayRelease := make(chan struct{})
		ftm.onUpdate = func(st tray.State) {
			if st.Paused {
				select {
				case trayEntered <- struct{}{}:
				default:
				}
				<-trayRelease
			}
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			app.syncTray(snapLocked)
		}()

		<-trayEntered
		go func() {
			defer wg.Done()
			app.syncTray(snapUnlocked)
		}()
		time.Sleep(25 * time.Millisecond)
		close(trayRelease)
		wg.Wait()

		trayUpdates := ftm.allUpdates()
		if len(trayUpdates) != 2 || !trayUpdates[0].Paused || trayUpdates[1].Paused {
			t.Fatalf("expected tray sequence [paused=true, paused=false], got %+v", trayUpdates)
		}

		// Subsequent unchanged unlocked poll with newer seq must be deduplicated cleanly.
		snapUnlockedPoll := snapUnlocked
		snapUnlockedPoll.SnapshotSeq = 12
		app.syncTray(snapUnlockedPoll)
		if got := ftm.updateCount(); got != 2 {
			t.Fatalf("expected unchanged unlocked poll to deduplicate tray updates (2), got %d", got)
		}
	})

	t.Run("overlapping_js_sink_delivery_preserves_order_and_dedup_cache", func(t *testing.T) {
		ftm := &fakeTrayManager{}
		ctrl := controller.New(controller.Options{StateDir: t.TempDir()})
		app := newAppWithDeps(ctrl, updater.NewChecker(), ftm)

		var (
			emitMu    sync.Mutex
			emitLocks []bool
		)
		emitEntered := make(chan struct{}, 1)
		emitRelease := make(chan struct{})
		app.emitFn = func(_ context.Context, eventName string, data ...any) {
			if eventName != "browserleash:status" || len(data) == 0 {
				return
			}
			snap, ok := data[0].(controller.StatusSnapshot)
			if !ok {
				return
			}
			if snap.Locked {
				select {
				case emitEntered <- struct{}{}:
				default:
				}
				<-emitRelease
			}
			emitMu.Lock()
			emitLocks = append(emitLocks, snap.Locked)
			emitMu.Unlock()
		}

		app.mu.Lock()
		app.ctx = context.Background()
		app.mu.Unlock()
		app.domReadyFlag.Store(true)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			app.emitStatus(snapLocked)
		}()

		<-emitEntered
		go func() {
			defer wg.Done()
			app.emitStatus(snapUnlocked)
		}()
		time.Sleep(25 * time.Millisecond)
		close(emitRelease)
		wg.Wait()

		emitMu.Lock()
		gotEmits := append([]bool(nil), emitLocks...)
		emitMu.Unlock()
		if len(gotEmits) != 2 || !gotEmits[0] || gotEmits[1] {
			t.Fatalf("expected JS emit sequence [locked=true, locked=false], got %v", gotEmits)
		}

		// Subsequent unchanged unlocked poll with newer seq must be deduplicated cleanly.
		snapUnlockedPoll := snapUnlocked
		snapUnlockedPoll.SnapshotSeq = 12
		app.emitStatus(snapUnlockedPoll)
		emitMu.Lock()
		afterPollLen := len(emitLocks)
		emitMu.Unlock()
		if afterPollLen != 2 {
			t.Fatalf("expected unchanged unlocked poll to deduplicate JS emits (2), got %d", afterPollLen)
		}
	})

	t.Run("older_snapshot_seq_arriving_after_newer_is_strictly_discarded", func(t *testing.T) {
		ftm := &fakeTrayManager{}
		ctrl := controller.New(controller.Options{StateDir: t.TempDir()})
		app := newAppWithDeps(ctrl, updater.NewChecker(), ftm)

		var (
			emitMu    sync.Mutex
			emitLocks []bool
		)
		app.emitFn = func(_ context.Context, eventName string, data ...any) {
			if eventName == "browserleash:status" && len(data) > 0 {
				if snap, ok := data[0].(controller.StatusSnapshot); ok {
					emitMu.Lock()
					emitLocks = append(emitLocks, snap.Locked)
					emitMu.Unlock()
				}
			}
		}

		app.mu.Lock()
		app.ctx = context.Background()
		app.mu.Unlock()
		app.domReadyFlag.Store(true)

		newerUnlocked := controller.StatusSnapshot{
			SnapshotSeq:       20,
			Version:           "0.2.0",
			Mode:              controller.ModeExternalCLI,
			ManagedByCLI:      true,
			Running:           true,
			UpstreamConnected: true,
			Locked:            false,
			BlockedSites:      []string{},
		}
		staleLocked := newerUnlocked
		staleLocked.SnapshotSeq = 19
		staleLocked.Locked = true

		app.handleStateChange(newerUnlocked)
		app.handleStateChange(staleLocked)

		trayUpdates := ftm.allUpdates()
		if len(trayUpdates) != 1 || trayUpdates[0].Paused {
			t.Fatalf("expected stale SnapshotSeq=19 dropped by tray sink, got %+v", trayUpdates)
		}
		emitMu.Lock()
		gotEmits := append([]bool(nil), emitLocks...)
		emitMu.Unlock()
		if len(gotEmits) != 1 || gotEmits[0] {
			t.Fatalf("expected stale SnapshotSeq=19 dropped by JS sink, got %v", gotEmits)
		}
	})
}

// Regression test for PR #11 Codex P1:
// 1. After POST /control/unlock succeeds (200) for an external CLI, if the immediate
//    GET /control/status fails (truncated read or 503) and 3 subsequent polls also fail,
//    BOTH JS and tray sinks MUST immediately clear Paused (locked=false) with an unconfirmed
//    status warning and stay non-paused through all failed polls until recovery.
// 2. Any delayed pre-unlock locked=true callback (lower SnapshotSeq) arriving after unlock
//    MUST be fenced/dropped and NEVER delivered to JS or tray.
func TestResumeGuardPostUnlockFailedRefreshAndDelayedLockedCallback(t *testing.T) {
	t.Run("unlock_200_then_truncated_and_503_polls_clear_paused_on_js_and_tray", func(t *testing.T) {
		var (
			stateMu    sync.Mutex
			locked     = true
			auditCount = int64(1)
			statusMode = "ok" // "ok" | "truncated" | "503"
		)

		mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/control/unlock":
				stateMu.Lock()
				locked = false
				auditCount = 2
				stateMu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"locked": false})
				return
			case r.Method == http.MethodGet && r.URL.Path == "/control/status":
				stateMu.Lock()
				mode := statusMode
				snapLocked := locked
				snapAudit := auditCount
				stateMu.Unlock()
				switch mode {
				case "truncated":
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"version":"0.2.0","locked":false`))
					return
				case "503":
					http.Error(w, `{"error":"temporarily unavailable"}`, http.StatusServiceUnavailable)
					return
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"version":            "0.2.0",
						"pid":                os.Getppid(),
						"listen_addr":        r.Host,
						"browser":            "chrome",
						"upstream_connected": true,
						"locked":             snapLocked,
						"lock_generation":    1,
						"readonly":           true,
						"known_targets":      4,
						"audit_count":        snapAudit,
						"blocked_domains":    []string{"mail.google.com"},
					})
					return
				}
			default:
				http.NotFound(w, r)
			}
		}))
		defer mockCLI.Close()

		stateDir := t.TempDir()
		if err := server.WriteState(stateDir, server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "ext-app-p1-truncated-test",
			ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
			ControlToken: "ext-app-p1-truncated-token",
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		ftm := &fakeTrayManager{}
		ctrl := controller.New(controller.Options{StateDir: stateDir})
		app := newAppWithDeps(ctrl, updater.NewChecker(), ftm)

		var (
			emitMu  sync.Mutex
			emitted []controller.StatusSnapshot
		)
		app.emitFn = func(_ context.Context, eventName string, data ...any) {
			if eventName != "browserleash:status" || len(data) == 0 {
				return
			}
			if snap, ok := data[0].(controller.StatusSnapshot); ok {
				emitMu.Lock()
				emitted = append(emitted, snap)
				emitMu.Unlock()
			}
		}

		app.mu.Lock()
		app.ctx = context.Background()
		app.mu.Unlock()
		app.domReadyFlag.Store(true)

		// 1. Initial status observes locked=true on both JS and tray.
		initial := app.GetStatus()
		if !initial.ManagedByCLI || !initial.Locked {
			t.Fatalf("expected initial external locked snapshot, got %+v", initial)
		}
		if st, ok := ftm.lastUpdate(); !ok || !st.Paused {
			t.Fatalf("expected tray Paused=true initially, got ok=%v st=%+v", ok, st)
		}
		emitMu.Lock()
		if len(emitted) == 0 || !emitted[len(emitted)-1].Locked {
			emitMu.Unlock()
			t.Fatalf("expected JS emitter to observe initial locked=true, got %+v", emitted)
		}
		emitCountBeforeUnlock := len(emitted)
		emitMu.Unlock()

		// 2. POST /control/unlock succeeds (200), immediate GET /control/status returns truncated JSON.
		stateMu.Lock()
		statusMode = "truncated"
		stateMu.Unlock()

		resumed, err := app.ResumeGuard()
		if err == nil {
			t.Fatalf("expected ResumeGuard to return refresh error when GET /control/status fails, got nil (snap=%+v)", resumed)
		}
		if resumed.Locked || !resumed.Running || !resumed.ManagedByCLI {
			t.Fatalf("expected non-paused unconfirmed external snapshot, got %+v", resumed)
		}
		if resumed.SnapshotSeq <= initial.SnapshotSeq {
			t.Fatalf("expected ResumeGuard SnapshotSeq (%d) > initial (%d)", resumed.SnapshotSeq, initial.SnapshotSeq)
		}
		if strings.TrimSpace(resumed.UserMessage) == "" {
			t.Fatalf("expected clear warning UserMessage on unconfirmed unlock snapshot, got %+v", resumed)
		}

		// BOTH tray and JS MUST immediately stop showing Paused!
		if st, ok := ftm.lastUpdate(); !ok || st.Paused || !st.Running || !st.ExternalCLI {
			t.Fatalf("expected tray to immediately clear Paused after unlock+failed refresh, got ok=%v st=%+v", ok, st)
		}
		emitMu.Lock()
		if len(emitted) <= emitCountBeforeUnlock {
			emitMu.Unlock()
			t.Fatalf("expected JS sink to receive unconfirmed unlocked snapshot after ResumeGuard, count stayed %d", len(emitted))
		}
		lastJS := emitted[len(emitted)-1]
		emitMu.Unlock()
		if lastJS.Locked || !lastJS.Running || !lastJS.ManagedByCLI || strings.TrimSpace(lastJS.UserMessage) == "" {
			t.Fatalf("expected JS sink last snapshot to be unlocked with warning message, got %+v", lastJS)
		}

		// 3. Three consecutive 503 failed polls must keep BOTH JS and tray non-paused.
		stateMu.Lock()
		statusMode = "503"
		stateMu.Unlock()

		prevSeq := resumed.SnapshotSeq
		for i := 0; i < 3; i++ {
			pollSnap := app.GetStatus()
			if pollSnap.Locked || !pollSnap.Running || !pollSnap.ManagedByCLI {
				t.Fatalf("failed poll %d reverted to paused or invalid state: %+v", i+1, pollSnap)
			}
			if pollSnap.SnapshotSeq <= prevSeq {
				t.Fatalf("failed poll %d did not advance SnapshotSeq: got %d, prev %d", i+1, pollSnap.SnapshotSeq, prevSeq)
			}
			prevSeq = pollSnap.SnapshotSeq
			if st, ok := ftm.lastUpdate(); !ok || st.Paused {
				t.Fatalf("tray reverted to Paused on failed poll %d: %+v", i+1, st)
			}
			emitMu.Lock()
			curJS := emitted[len(emitted)-1]
			emitMu.Unlock()
			if curJS.Locked {
				t.Fatalf("JS reverted to locked=true on failed poll %d: %+v", i+1, curJS)
			}
		}

		// 4. When external CLI recovers (200 OK), JS and tray transition cleanly to confirmed guarding.
		stateMu.Lock()
		statusMode = "ok"
		stateMu.Unlock()

		recovered := app.GetStatus()
		if recovered.Locked || !recovered.UpstreamConnected || recovered.UserMessage != "" || recovered.AuditCount != 2 {
			t.Fatalf("expected confirmed unlocked snapshot after recovery, got %+v", recovered)
		}
		if st, ok := ftm.lastUpdate(); !ok || st.Paused {
			t.Fatalf("expected tray Paused=false after recovery, got %+v", st)
		}
		emitMu.Lock()
		finalJS := emitted[len(emitted)-1]
		emitMu.Unlock()
		if finalJS.Locked || !finalJS.UpstreamConnected || finalJS.UserMessage != "" {
			t.Fatalf("expected JS confirmed unlocked snapshot after recovery, got %+v", finalJS)
		}
	})

	t.Run("delayed_pre_unlock_locked_callback_fenced_after_unlock", func(t *testing.T) {
		var (
			stateMu      sync.Mutex
			locked       = true
			statusCalls  int
			failAfter    = false
			probeEntered = make(chan struct{})
			probeRelease = make(chan struct{})
		)

		mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/control/unlock":
				stateMu.Lock()
				locked = false
				stateMu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"locked": false})
				return
			case r.Method == http.MethodGet && r.URL.Path == "/control/status":
				stateMu.Lock()
				statusCalls++
				callNum := statusCalls
				snapLocked := locked
				shouldFail := failAfter
				stateMu.Unlock()

				if callNum == 2 {
					close(probeEntered)
					<-probeRelease
				}
				if callNum > 2 && shouldFail {
					http.Error(w, `{"error":"unavailable"}`, http.StatusServiceUnavailable)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"version":            "0.2.0",
					"pid":                os.Getppid(),
					"listen_addr":        r.Host,
					"browser":            "chrome",
					"upstream_connected": true,
					"locked":             snapLocked,
					"lock_generation":    1,
					"readonly":           true,
					"known_targets":      4,
					"audit_count":        1,
					"blocked_domains":    []string{"mail.google.com"},
				})
				return
			default:
				http.NotFound(w, r)
			}
		}))
		defer mockCLI.Close()

		stateDir := t.TempDir()
		if err := server.WriteState(stateDir, server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "ext-app-p1-delayed-cb-test",
			ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
			ControlToken: "ext-app-p1-delayed-cb-token",
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		ftm := &fakeTrayManager{}
		ctrl := controller.New(controller.Options{StateDir: stateDir})
		app := newAppWithDeps(ctrl, updater.NewChecker(), ftm)

		var (
			emitMu  sync.Mutex
			emitted []controller.StatusSnapshot
		)
		app.emitFn = func(_ context.Context, eventName string, data ...any) {
			if eventName != "browserleash:status" || len(data) == 0 {
				return
			}
			if snap, ok := data[0].(controller.StatusSnapshot); ok {
				emitMu.Lock()
				emitted = append(emitted, snap)
				emitMu.Unlock()
			}
		}

		app.mu.Lock()
		app.ctx = context.Background()
		app.mu.Unlock()
		app.domReadyFlag.Store(true)

		// 1. Initial locked poll (seq 1).
		initial := app.GetStatus()
		if !initial.Locked {
			t.Fatalf("expected initial locked snapshot, got %+v", initial)
		}

		// 2. Start a pre-unlock poll that captures locked=true and stalls before returning.
		delayedDone := make(chan controller.StatusSnapshot, 1)
		go func() {
			delayedDone <- app.GetStatus()
		}()
		select {
		case <-probeEntered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for pre-unlock poll to enter handler")
		}

		// 3. ResumeGuard succeeds on POST /control/unlock while immediate GET /control/status returns 503.
		stateMu.Lock()
		failAfter = true
		stateMu.Unlock()

		resumed, err := app.ResumeGuard()
		if err == nil {
			close(probeRelease)
			t.Fatalf("expected ResumeGuard refresh error on 503, got nil")
		}
		if resumed.Locked || resumed.SnapshotSeq <= initial.SnapshotSeq {
			close(probeRelease)
			t.Fatalf("expected unlocked higher-seq snapshot after ResumeGuard, got %+v", resumed)
		}

		emitMu.Lock()
		emitCountAfterResume := len(emitted)
		emitMu.Unlock()
		trayCountAfterResume := ftm.updateCount()

		// 4a. Release the stalled pre-unlock HTTP poll.
		close(probeRelease)
		delayedHTTP := <-delayedDone
		if delayedHTTP.Locked {
			t.Fatalf("stalled pre-unlock HTTP poll returned stale locked=true: %+v", delayedHTTP)
		}

		// 4b. Inject a delayed pre-unlock handleStateChange callback with lower SnapshotSeq (e.g. seq < resumed.SnapshotSeq).
		delayedPreUnlockCallback := initial
		delayedPreUnlockCallback.SnapshotSeq = resumed.SnapshotSeq - 1
		delayedPreUnlockCallback.Locked = true
		app.handleStateChange(delayedPreUnlockCallback)

		// Also verify duplicate-seq stale locked replay is strictly dropped.
		dupSeqStale := initial
		dupSeqStale.SnapshotSeq = resumed.SnapshotSeq
		dupSeqStale.Locked = true
		app.handleStateChange(dupSeqStale)

		// Neither JS nor tray may receive any stale locked=true update!
		if got := ftm.updateCount(); got != trayCountAfterResume {
			t.Fatalf("expected zero tray updates from delayed pre-unlock callbacks, got %d extra (%+v)",
				got-trayCountAfterResume, ftm.allUpdates()[trayCountAfterResume:])
		}
		if st, ok := ftm.lastUpdate(); !ok || st.Paused {
			t.Fatalf("tray must remain Paused=false after delayed callbacks, got %+v", st)
		}
		emitMu.Lock()
		defer emitMu.Unlock()
		if len(emitted) != emitCountAfterResume {
			t.Fatalf("expected zero JS emissions from delayed pre-unlock callbacks, got %d extra: %+v",
				len(emitted)-emitCountAfterResume, emitted[emitCountAfterResume:])
		}
		if emitted[len(emitted)-1].Locked {
			t.Fatalf("last JS snapshot must remain unlocked, got %+v", emitted[len(emitted)-1])
		}
	})
}

func TestApprovalAttentionDeduplication(t *testing.T) {
	t.Run("tracker_triggers_once_per_distinct_approval_id", func(t *testing.T) {
		tracker := newApprovalAttentionTracker(4)

		base := controller.StatusSnapshot{
			SnapshotSeq:       1,
			Running:           true,
			UpstreamConnected: true,
			Locked:            false,
		}
		if tracker.ShouldBringToFront(base) {
			t.Fatal("must not trigger when no pending approvals exist")
		}

		// First approval ID triggers once.
		snap1 := base
		snap1.SnapshotSeq = 2
		snap1.PendingApprovals = []proxy.PendingApproval{{ID: "apr_1"}}
		if !tracker.ShouldBringToFront(snap1) {
			t.Fatal("expected first pending approval apr_1 to trigger attention")
		}

		// Repeated poll ticks with the same approval ID MUST NOT re-trigger.
		for seq := uint64(3); seq <= 8; seq++ {
			poll := snap1
			poll.SnapshotSeq = seq
			if tracker.ShouldBringToFront(poll) {
				t.Fatalf("poll seq=%d re-triggered attention for already-seen apr_1", seq)
			}
		}

		// Stale out-of-order snapshot with an unseen ID MUST be dropped.
		stale := snap1
		stale.SnapshotSeq = 5
		stale.PendingApprovals = []proxy.PendingApproval{{ID: "apr_stale"}}
		if tracker.ShouldBringToFront(stale) {
			t.Fatal("expected stale lower SnapshotSeq to be ignored")
		}

		// Next distinct approval ID triggers once (even while apr_1 is still queued).
		snap2 := base
		snap2.SnapshotSeq = 9
		snap2.PendingApprovals = []proxy.PendingApproval{{ID: "apr_1"}, {ID: "apr_2"}}
		if !tracker.ShouldBringToFront(snap2) {
			t.Fatal("expected new pending approval apr_2 to trigger attention")
		}
		// Repeated poll with both apr_1 and apr_2 MUST NOT re-trigger.
		snap2Poll := snap2
		snap2Poll.SnapshotSeq = 10
		if tracker.ShouldBringToFront(snap2Poll) {
			t.Fatal("must not re-trigger when apr_1 and apr_2 were already seen")
		}

		// Paused/locked or stopped snapshots MUST NEVER trigger attention even with unseen IDs.
		lockedSnap := base
		lockedSnap.SnapshotSeq = 11
		lockedSnap.Locked = true
		lockedSnap.PendingApprovals = []proxy.PendingApproval{{ID: "apr_locked"}}
		if tracker.ShouldBringToFront(lockedSnap) {
			t.Fatal("must not trigger attention while locked")
		}
		stoppedSnap := base
		stoppedSnap.SnapshotSeq = 12
		stoppedSnap.Running = false
		stoppedSnap.PendingApprovals = []proxy.PendingApproval{{ID: "apr_stopped"}}
		if tracker.ShouldBringToFront(stoppedSnap) {
			t.Fatal("must not trigger attention while stopped")
		}

		// Next distinct approval after previous cleared triggers cleanly.
		snap3 := base
		snap3.SnapshotSeq = 13
		snap3.PendingApprovals = []proxy.PendingApproval{{ID: "apr_3"}}
		if !tracker.ShouldBringToFront(snap3) {
			t.Fatal("expected new pending approval apr_3 to trigger attention")
		}
	})

	t.Run("reconnect_with_new_instance_id_re_alerts_on_fresh_apr_1", func(t *testing.T) {
		tracker := newApprovalAttentionTracker(16)

		cycle1 := controller.StatusSnapshot{
			SnapshotSeq:       1,
			InstanceID:        "inst_cycle_1",
			Running:           true,
			UpstreamConnected: true,
			PendingApprovals:  []proxy.PendingApproval{{ID: "apr_1"}},
		}
		if !tracker.ShouldBringToFront(cycle1) {
			t.Fatal("expected cycle 1 apr_1 to trigger attention")
		}
		for seq := uint64(2); seq <= 6; seq++ {
			poll := cycle1
			poll.SnapshotSeq = seq
			if tracker.ShouldBringToFront(poll) {
				t.Fatalf("cycle 1 poll seq=%d must not re-trigger apr_1", seq)
			}
		}

		// Disconnect and reconnect -> brand-new proxy instance also issues apr_1.
		stopped := controller.StatusSnapshot{SnapshotSeq: 7, Running: false}
		if tracker.ShouldBringToFront(stopped) {
			t.Fatal("stopped snapshot must not trigger")
		}
		cycle2 := controller.StatusSnapshot{
			SnapshotSeq:       8,
			InstanceID:        "inst_cycle_2",
			Running:           true,
			UpstreamConnected: true,
			PendingApprovals:  []proxy.PendingApproval{{ID: "apr_1"}},
		}
		if !tracker.ShouldBringToFront(cycle2) {
			t.Fatal("expected cycle 2 fresh apr_1 from new proxy instance to trigger attention")
		}
		for seq := uint64(9); seq <= 13; seq++ {
			poll := cycle2
			poll.SnapshotSeq = seq
			if tracker.ShouldBringToFront(poll) {
				t.Fatalf("cycle 2 poll seq=%d must not re-trigger apr_1", seq)
			}
		}
	})

	t.Run("app_handleStateChange_surfaces_window_once_per_approval_and_fences_shutdown", func(t *testing.T) {
		ctrl := controller.New(controller.Options{StateDir: t.TempDir(), HomeDir: t.TempDir()})
		app := newAppWithDeps(ctrl, updater.NewChecker(), &fakeTrayManager{})

		var (
			attMu    sync.Mutex
			attCalls int
		)
		app.attentionFn = func(_ context.Context) {
			attMu.Lock()
			attCalls++
			attMu.Unlock()
		}
		app.emitFn = func(_ context.Context, _ string, _ ...any) {}
		app.mu.Lock()
		app.ctx = context.Background()
		app.mu.Unlock()

		snap := controller.StatusSnapshot{
			SnapshotSeq:       1,
			Running:           true,
			UpstreamConnected: true,
			PendingApprovals:  []proxy.PendingApproval{{ID: "apr_101", Domain: "example.com"}},
		}
		app.handleStateChange(snap)
		// Simulate 5 polling ticks while apr_101 remains pending.
		for seq := uint64(2); seq <= 6; seq++ {
			poll := snap
			poll.SnapshotSeq = seq
			app.handleStateChange(poll)
		}
		attMu.Lock()
		gotAfterFirst := attCalls
		attMu.Unlock()
		if gotAfterFirst != 1 {
			t.Fatalf("expected exactly 1 attention call for apr_101 across polls, got %d", gotAfterFirst)
		}

		// New distinct approval apr_102 triggers once more.
		snap2 := snap
		snap2.SnapshotSeq = 7
		snap2.PendingApprovals = []proxy.PendingApproval{{ID: "apr_102", Domain: "example.com"}}
		app.handleStateChange(snap2)
		attMu.Lock()
		gotAfterSecond := attCalls
		attMu.Unlock()
		if gotAfterSecond != 2 {
			t.Fatalf("expected 2 total attention calls after apr_102, got %d", gotAfterSecond)
		}

		// Once shutting down, new approval MUST NOT trigger attention.
		app.shuttingDown.Store(true)
		snap3 := snap
		snap3.SnapshotSeq = 8
		snap3.PendingApprovals = []proxy.PendingApproval{{ID: "apr_103", Domain: "example.com"}}
		app.handleStateChange(snap3)
		attMu.Lock()
		gotAfterShutdown := attCalls
		attMu.Unlock()
		if gotAfterShutdown != 2 {
			t.Fatalf("expected attention fenced during shutdown, got %d", gotAfterShutdown)
		}
	})
}

func TestAppAutoConnectAndStatusesBindings(t *testing.T) {
	home := t.TempDir()
	ctrl := controller.New(controller.Options{StateDir: t.TempDir(), HomeDir: home})
	app := newAppWithDeps(ctrl, updater.NewChecker(), &fakeTrayManager{})

	st0 := app.GetToolStatuses()
	if st0.ConfiguredCount != 0 || len(st0.Tools) != len(registry.Tools)+1 {
		t.Fatalf("unexpected initial tool statuses: %+v", st0)
	}

	res, err := app.AutoConnectTool("gemini")
	if err != nil {
		t.Fatalf("AutoConnectTool(gemini) failed: %v", err)
	}
	if res.Statuses.ConfiguredCount != 1 || res.ConfigPath != "~/.gemini/settings.json" {
		t.Fatalf("unexpected auto-connect result: %+v", res)
	}
}

func TestAppBrowserTargetBindings(t *testing.T) {
	var gotProbe discovery.ProbeOptions
	ctrl := controller.New(controller.Options{
		StateDir: t.TempDir(),
		HomeDir:  t.TempDir(),
		ProbeChromeDebuggingFn: func(_ context.Context, opts discovery.ProbeOptions) discovery.ChromeDebuggingStatus {
			gotProbe = opts
			if opts.CustomPort > 0 {
				return discovery.ChromeDebuggingStatus{
					State:   discovery.ChromeDebugReady,
					Port:    opts.CustomPort,
					Browser: "custom",
					Source:  "custom-port",
				}
			}
			return discovery.ChromeDebuggingStatus{
				State:   discovery.ChromeDebugReady,
				Port:    9222,
				Browser: string(opts.Browser),
				Source:  discovery.SourceDevToolsActivePort,
			}
		},
	})
	app := newAppWithDeps(ctrl, updater.NewChecker(), &fakeTrayManager{})

	target, err := app.SetBrowserTarget("brave", 0)
	if err != nil || target.Browser != "brave" || target.CustomPort != 0 {
		t.Fatalf("SetBrowserTarget(brave, 0) = %+v, %v", target, err)
	}
	if cur := app.GetBrowserTarget(); cur != target {
		t.Fatalf("GetBrowserTarget() = %+v, want %+v", cur, target)
	}

	st := app.ProbeChromeDebugging("custom", 9226)
	if gotProbe.CustomPort != 9226 || st.State != discovery.ChromeDebugReady || st.Port != 9226 {
		t.Fatalf("ProbeChromeDebugging(custom, 9226) got opts=%+v status=%+v", gotProbe, st)
	}

	if _, err := app.SetBrowserTarget("custom", 70000); err == nil {
		t.Fatal("expected SetBrowserTarget(custom, 70000) to fail validation")
	}
	if _, err := app.ConnectWithTarget("custom", 0); err == nil {
		t.Fatal("expected ConnectWithTarget(custom, 0) to fail validation")
	}
}

func TestProbeChromeDebuggingTimeoutAndShutdownPreserveTargetBrowser(t *testing.T) {
	ctrl := controller.New(controller.Options{
		StateDir:   t.TempDir(),
		ListenAddr: "127.0.0.1:0",
	})
	app := newAppWithDeps(ctrl, updater.NewChecker(), &fakeTrayManager{})

	// 1. Semaphore saturation / context cancellation preserves explicit browser and custom port.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	app.mu.Lock()
	app.ctx = ctx
	app.mu.Unlock()
	app.probeSem <- struct{}{}
	defer func() { <-app.probeSem }()

	braveTimedOut := app.ProbeChromeDebugging("brave", 0)
	if braveTimedOut.State != discovery.ChromeDebugNotRunning || braveTimedOut.Browser != "brave" {
		t.Fatalf("expected brave timeout status to preserve browser=brave, got %+v", braveTimedOut)
	}

	customTimedOut := app.ProbeChromeDebugging("custom", 9223)
	if customTimedOut.State != discovery.ChromeDebugOff || customTimedOut.Source != "custom-port" || customTimedOut.Port != 9223 {
		t.Fatalf("expected custom timeout status to preserve port 9223, got %+v", customTimedOut)
	}

	// 2. Shutdown path also preserves explicit browser target instead of unnamed Chrome fallback.
	app.shuttingDown.Store(true)
	edgeShutdown := app.ProbeChromeDebugging("edge", 0)
	if edgeShutdown.State != discovery.ChromeDebugNotRunning || edgeShutdown.Browser != "edge" {
		t.Fatalf("expected edge shutdown status to preserve browser=edge, got %+v", edgeShutdown)
	}
}

func TestAppRestoreAllToolsAndQuitAndTrayAction(t *testing.T) {
	setupHome := func(t *testing.T) (string, string, string, string) {
		t.Helper()
		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, ".gemini"), 0o755); err != nil {
			t.Fatal(err)
		}
		geminiPath := filepath.Join(home, ".gemini", "settings.json")
		if err := os.WriteFile(geminiPath, []byte(`{"theme":"Light","mcpServers":{"docs":{"command":"npx","args":["-y","docs-mcp"]}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(home, ".cursor"), 0o755); err != nil {
			t.Fatal(err)
		}
		cursorPath := filepath.Join(home, ".cursor", "mcp.json")
		if err := os.WriteFile(cursorPath, []byte(`{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9222"]}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
			t.Fatal(err)
		}
		codexPath := filepath.Join(home, ".codex", "config.toml")
		if err := os.WriteFile(codexPath, []byte("model = \"gpt-5.4\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return home, geminiPath, cursorPath, codexPath
	}

	// 1. UI RestoreAllToolsAndQuit restores all 3 tools cleanly, locks subsequent AutoConnectTool
	//    mutations during the quit delay window (P2 #9), and invokes quitFn.
	t.Run("UI_RestoreAllToolsAndQuit_LocksMutationsDuringQuitWindow", func(t *testing.T) {
		home, geminiPath, cursorPath, _ := setupHome(t)
		ctrl := controller.New(controller.Options{
			StateDir:   t.TempDir(),
			HomeDir:    home,
			ListenAddr: "127.0.0.1:9333",
		})
		ftm := &fakeTrayManager{}
		app := newAppWithDeps(ctrl, updater.NewChecker(), ftm)
		app.quitDelay = 80 * time.Millisecond
		quitCh := make(chan struct{}, 1)
		app.quitFn = func(_ context.Context) {
			quitCh <- struct{}{}
		}
		app.mu.Lock()
		app.ctx = context.Background()
		app.mu.Unlock()

		for _, id := range []string{"gemini", "cursor", "codex"} {
			if _, err := app.AutoConnectTool(id); err != nil {
				t.Fatalf("AutoConnectTool(%s) failed: %v", id, err)
			}
		}

		res := app.RestoreAllToolsAndQuit()
		if len(res.Failed) != 0 || len(res.Restored) != 3 || res.Statuses.ConfiguredCount != 0 {
			t.Fatalf("unexpected RestoreAllToolsAndQuit result: %+v", res)
		}

		// P2 #9: Attempting to reconnect during the quitDelay window MUST be rejected by BOTH App and Controller!
		if _, err := app.AutoConnectTool("gemini"); err == nil {
			t.Fatal("expected App.AutoConnectTool to fail closed during quit-after-restore window")
		}
		if _, err := ctrl.AutoConnectTool("gemini"); err == nil {
			t.Fatal("expected Controller.AutoConnectTool to fail closed during quit-after-restore window")
		}
		if st := app.GetToolStatuses(); st.ConfiguredCount != 0 {
			t.Fatalf("expected 0 configured tools at quit, got %d", st.ConfiguredCount)
		}

		select {
		case <-quitCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for quitFn after RestoreAllToolsAndQuit")
		}

		cursorRaw, _ := os.ReadFile(cursorPath)
		if !strings.Contains(string(cursorRaw), "127.0.0.1:9222") || strings.Contains(string(cursorRaw), "9333") {
			t.Fatalf("cursor was not restored to :9222:\n%s", string(cursorRaw))
		}
		geminiRaw, _ := os.ReadFile(geminiPath)
		if strings.Contains(string(geminiRaw), "chrome-devtools") || !strings.Contains(string(geminiRaw), "docs-mcp") {
			t.Fatalf("gemini restore did not preserve docs-mcp / remove chrome-devtools:\n%s", string(geminiRaw))
		}
	})

	// 2. Tray ActionRestoreAndQuit succeeds when all tools restore cleanly.
	t.Run("Tray_RestoreAllToolsAndQuit_Success", func(t *testing.T) {
		home, _, _, _ := setupHome(t)
		ctrl := controller.New(controller.Options{
			StateDir:   t.TempDir(),
			HomeDir:    home,
			ListenAddr: "127.0.0.1:9333",
		})
		ftm := &fakeTrayManager{}
		app := newAppWithDeps(ctrl, updater.NewChecker(), ftm)
		quitCh := make(chan struct{}, 1)
		app.quitFn = func(_ context.Context) {
			quitCh <- struct{}{}
		}
		app.mu.Lock()
		app.ctx = context.Background()
		app.mu.Unlock()
		ftm.Start(app.trayCallbacks())

		if _, err := app.AutoConnectTool("gemini"); err != nil {
			t.Fatalf("connect gemini failed: %v", err)
		}
		if !ftm.fence.DispatchSync(tray.ActionRestoreAndQuit) {
			t.Fatal("expected tray ActionRestoreAndQuit to dispatch")
		}
		select {
		case <-quitCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for quitFn after tray ActionRestoreAndQuit")
		}
		if st := app.GetToolStatuses(); st.ConfiguredCount != 0 {
			t.Fatalf("expected 0 configured tools after tray ActionRestoreAndQuit, got %d", st.ConfiguredCount)
		}
	})

	// 3. P1 #5: Partial restore failure MUST abort quit across ALL entry points (UI, Tray, and macOS File menu),
	//    bring the window to front, and emit "browserleash:restore-failed" so the user sees the exact error!
	t.Run("P1_5_PartialRestoreAbortsQuitAcrossUI_Tray_And_MacFileMenu", func(t *testing.T) {
		home, _, _, codexPath := setupHome(t)
		ctrl := controller.New(controller.Options{
			StateDir:   t.TempDir(),
			HomeDir:    home,
			ListenAddr: "127.0.0.1:9333",
		})
		ftm := &fakeTrayManager{}
		app := newAppWithDeps(ctrl, updater.NewChecker(), ftm)
		app.quitDelay = 0
		app.domReadyFlag.Store(true)

		quitCh := make(chan struct{}, 2)
		app.quitFn = func(_ context.Context) {
			quitCh <- struct{}{}
		}
		var (
			mu            sync.Mutex
			shownCount    int
			emittedEvents []string
		)
		app.attentionFn = func(_ context.Context) {
			mu.Lock()
			shownCount++
			mu.Unlock()
		}
		app.emitFn = func(_ context.Context, eventName string, _ ...any) {
			mu.Lock()
			emittedEvents = append(emittedEvents, eventName)
			mu.Unlock()
		}
		app.mu.Lock()
		app.ctx = context.Background()
		app.mu.Unlock()
		ftm.Start(app.trayCallbacks())

		if _, err := app.AutoConnectTool("gemini"); err != nil {
			t.Fatalf("connect gemini failed: %v", err)
		}
		if _, err := app.AutoConnectTool("codex"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(codexPath, []byte("[broken\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// 3A. UI RestoreAllToolsAndQuit aborts quit & keeps mutations unlocked so user can retry after fixing.
		uiRes := app.RestoreAllToolsAndQuit()
		if len(uiRes.Failed) != 1 || uiRes.Failed["codex"] == "" || len(uiRes.Restored) != 1 {
			t.Fatalf("unexpected UI partial restore result: %+v", uiRes)
		}
		if ctrl.ToolMutationsLocked() {
			t.Fatal("partial restore failure must NOT lock future tool mutations")
		}
		select {
		case <-quitCh:
			t.Fatal("UI RestoreAllToolsAndQuit must abort quit on partial restore failure")
		case <-time.After(60 * time.Millisecond):
		}

		// 3B. Tray ActionRestoreAndQuit ALSO aborts quit, brings window to front, and emits restore-failed!
		if _, err := app.AutoConnectTool("gemini"); err != nil {
			t.Fatalf("reconnect gemini after aborted quit failed: %v", err)
		}
		if !ftm.fence.DispatchSync(tray.ActionRestoreAndQuit) {
			t.Fatal("expected tray ActionRestoreAndQuit to dispatch")
		}
		select {
		case <-quitCh:
			t.Fatal("Tray ActionRestoreAndQuit must abort quit on partial restore failure")
		case <-time.After(60 * time.Millisecond):
		}
		mu.Lock()
		gotShown := shownCount
		gotEvents := append([]string(nil), emittedEvents...)
		mu.Unlock()
		if gotShown < 1 {
			t.Fatalf("expected tray partial restore failure to bring window to front, shownCount=%d", gotShown)
		}
		foundEvent := false
		for _, ev := range gotEvents {
			if ev == "browserleash:restore-failed" {
				foundEvent = true
			}
		}
		if !foundEvent {
			t.Fatalf("expected browserleash:restore-failed event emitted on tray partial failure, got %v", gotEvents)
		}

		// 3C. macOS File menu "Restore All Tools & Quit" also aborts quit and alerts UI!
		if runtime.GOOS == "darwin" {
			opts := newAppOptions(app)
			if opts.Menu == nil {
				t.Fatal("expected macOS native application menu to be configured")
			}
			var clickFn func()
			for _, item := range opts.Menu.Items {
				if item.SubMenu == nil {
					continue
				}
				for _, sub := range item.SubMenu.Items {
					if sub.Label == "Restore All Tools & Quit" && sub.Click != nil {
						cb := sub.Click
						clickFn = func() { cb(nil) }
					}
				}
			}
			if clickFn == nil {
				t.Fatal("expected macOS application menu to include clickable 'Restore All Tools & Quit'")
			}
			beforeShown := gotShown
			clickFn()
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				mu.Lock()
				cur := shownCount
				mu.Unlock()
				if cur > beforeShown {
					break
				}
				time.Sleep(15 * time.Millisecond)
			}
			mu.Lock()
			afterShown := shownCount
			mu.Unlock()
			if afterShown <= beforeShown {
				t.Fatalf("expected macOS File menu partial restore failure to bring window to front")
			}
			select {
			case <-quitCh:
				t.Fatal("macOS File menu Restore All Tools & Quit must abort quit on partial restore failure")
			case <-time.After(60 * time.Millisecond):
			}
		}
	})
}

func TestRestoreQuitRejectsCorruptStateAfterPortChange(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	opts := controller.Options{StateDir: state, HomeDir: home, ListenAddr: "127.0.0.1:9333"}
	if _, err := controller.New(opts).AutoConnectTool("cursor"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "tool_restore_state.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	opts.ListenAddr = "127.0.0.1:9444"
	ctrl := controller.New(opts)
	app := newAppWithDeps(ctrl, updater.NewChecker(), &fakeTrayManager{})
	app.ctx = context.Background()
	app.quitDelay = 0
	quit := make(chan struct{}, 1)
	app.quitFn = func(context.Context) { quit <- struct{}{} }
	res := app.RestoreAllToolsAndQuit()
	if len(res.Failed) == 0 || ctrl.ToolMutationsLocked() || app.restoreQuitCommitted.Load() {
		t.Fatalf("quit accepted corrupt state: %+v", res)
	}
	select {
	case <-quit:
		t.Fatal("unexpected quit callback")
	case <-time.After(60 * time.Millisecond):
	}
	if data, err := os.ReadFile(filepath.Join(home, ".cursor", "mcp.json")); err != nil || !strings.Contains(string(data), "127.0.0.1:9333") {
		t.Fatalf("live config changed: %s (%v)", data, err)
	}
}

func TestMenuQuitPreservesManualToolAndRestoresLegacyTool(t *testing.T) {
	home := t.TempDir()
	ctrl := controller.New(controller.Options{
		HomeDir: home, StateDir: t.TempDir(), ListenAddr: "127.0.0.1:9333",
	})
	app := newAppWithDeps(ctrl, updater.NewChecker(), &fakeTrayManager{})
	app.ctx = context.Background()
	quit := make(chan struct{})
	app.quitFn = func(context.Context) { close(quit) }

	if _, err := app.AutoConnectTool("cursor"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.DisconnectTool("cursor"); err != nil {
		t.Fatal(err)
	}
	cursor := filepath.Join(home, ".cursor", "mcp.json")
	manual := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9333"],"env":{"X":"keep"}}}}`
	codex := filepath.Join(home, ".codex", "config.toml")
	legacy := `[mcp_servers.chrome_devtools]
command = "npx"
args = ["-y", "chrome-devtools-mcp@latest", "--browserUrl", "http://127.0.0.1:9444"]
`
	original := strings.Replace(legacy, ":9444", ":9222", 1)
	if err := os.MkdirAll(filepath.Dir(codex), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{cursor: manual, codex: legacy, codex + ".cdpproxy.bak": original} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res := app.restoreAllToolsAndQuitFromMenu()
	if len(res.Failed) != 0 || len(res.Restored) != 1 || res.Statuses.ManagedCount != 0 {
		t.Fatalf("unexpected menu restore result: %+v", res)
	}
	select {
	case <-quit:
	case <-time.After(2 * time.Second):
		t.Fatal("menu did not request quit")
	}
	for path, want := range map[string]string{cursor: manual, codex: original} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Fatalf("unexpected file %s: %q, %v", path, got, err)
		}
	}
}

func TestMenuQuitSkipsManualEndpointOutsideManagedHistory(t *testing.T) {
	for _, tool := range []string{"cursor", "codex"} {
		t.Run(tool, func(t *testing.T) {
			opts := controller.Options{HomeDir: t.TempDir(), StateDir: t.TempDir(), ListenAddr: "127.0.0.1:9444"}
			if _, err := controller.New(opts).AutoConnectTool(tool); err != nil {
				t.Fatal(err)
			}
			// Replace the entry without disconnecting. Only :9444 was ever managed.
			path := filepath.Join(opts.HomeDir, ".cursor", "mcp.json")
			manual := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9333"],"env":{"X":"keep"}}}}`
			if tool == "codex" {
				path = filepath.Join(opts.HomeDir, ".codex", "config.toml")
				manual = `[mcp_servers.chrome_devtools]
command = "npx"
args = ["-y", "chrome-devtools-mcp@latest", "--browserUrl", "http://127.0.0.1:9333"]
[mcp_servers.chrome_devtools.env]
X = "keep"
`
			}
			if err := os.WriteFile(path, []byte(manual), 0o600); err != nil {
				t.Fatal(err)
			}
			opts.ListenAddr = "127.0.0.1:9333"
			app := newAppWithDeps(controller.New(opts), updater.NewChecker(), &fakeTrayManager{})
			app.ctx = context.Background()
			quit := make(chan struct{})
			app.quitFn = func(context.Context) { close(quit) }
			if _, err := app.AutoConnectTool("gemini"); err != nil {
				t.Fatal(err)
			}
			if st := app.GetToolStatuses(); st.ManagedCount != 1 || st.ConfiguredCount != 2 {
				t.Fatalf("expected only Gemini managed and both tools on :9333, got %+v", st)
			}
			res := app.restoreAllToolsAndQuitFromMenu()
			if len(res.Failed) != 0 || len(res.Restored) != 1 || res.Restored[0] != "Gemini" || res.Statuses.ManagedCount != 0 {
				t.Errorf("expected only Gemini restored, got %+v", res)
			}
			select {
			case <-quit:
			case <-time.After(2 * time.Second):
				t.Fatal("menu did not request quit")
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != manual {
				t.Fatalf("manual configuration changed: %q, %v", got, err)
			}
			if _, err := os.Stat(path + ".browserleash.bak"); !os.IsNotExist(err) {
				t.Fatal("unexpected backup for initially absent file")
			}
		})
	}
}

func quitTestOptions(t *testing.T) controller.Options {
	t.Helper()
	// Keep quit deadlines independent of the host's PATH and installed tools.
	return controller.Options{
		HomeDir: t.TempDir(), StateDir: t.TempDir(),
		LookPathFn: func(string) (string, error) { return "", os.ErrNotExist },
	}
}

func TestNormalQuitLifecycle(t *testing.T) {
	for _, route := range []string{"native", "tray", "shutdown", "strict", "strict-explicit"} {
		t.Run(route, func(t *testing.T) {
			cfg := quitTestOptions(t)
			home := cfg.HomeDir
			ctrl := controller.New(cfg)
			app := newAppWithDeps(ctrl, updater.NewChecker(), &fakeTrayManager{})
			app.ctx = context.Background()
			app.quitDelay = 0
			opts := newAppOptions(app)
			if opts.HideWindowOnClose != (runtime.GOOS == "darwin") || opts.OnBeforeClose == nil {
				t.Fatal("window close must hide only on Mac")
			}
			quit := make(chan struct{}, 2)
			app.quitFn = func(ctx context.Context) {
				if opts.OnBeforeClose(ctx) {
					t.Error("committed native quit vetoed")
				}
				quit <- struct{}{}
			}
			if strings.HasPrefix(route, "strict") {
				if _, err := app.SetQuitBehavior(controller.QuitBehaviorKeepProtected); err != nil {
					t.Fatal(err)
				}
			}
			cursor := filepath.Join(home, ".cursor", "mcp.json")
			gemini := filepath.Join(home, ".gemini", "settings.json")
			codex := filepath.Join(home, ".codex", "config.toml")
			manual := filepath.Join(home, ".claude.json")
			const original = `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9222"]},"docs":{"command":"docs"}}}`
			const toml = "# keep this comment\r\n[mcp_servers.docs]\r\ncommand = \"docs\"\r\n"
			files := map[string]string{cursor: original, gemini: original, codex: toml, manual: strings.Replace(original, "9222", "9333", 1)}
			for path, content := range files {
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for _, tool := range []string{"cursor", "codex", "gemini"} {
				if _, err := app.AutoConnectTool(tool); err != nil {
					t.Fatal(err)
				}
			}
			connected := map[string]string{}
			for path := range files {
				data, err := os.ReadFile(path)
				if err != nil || !bytes.Contains(data, []byte(":9333")) {
					t.Fatalf("connect %s: %q %v", path, data, err)
				}
				connected[path] = string(data)
			}
			switch route {
			case "native":
				// Drain an in-flight restore before TempDir cleanup even if the wait fails.
				t.Cleanup(func() { opts.OnShutdown(app.ctx) })
				if !opts.OnBeforeClose(app.ctx) {
					t.Fatal("first native request must defer until restore")
				}
			case "shutdown":
				opts.OnShutdown(app.ctx)
			case "strict-explicit":
				if res := app.RestoreAllToolsAndQuit(); len(res.Restored) != 3 || len(res.Failed) != 0 {
					t.Fatalf("explicit: %+v", res)
				}
			default:
				app.trayCallbacks().OnQuit()
			}
			if route != "shutdown" {
				select {
				case <-quit:
				case <-time.After(3 * time.Second):
					t.Fatal("quit stalled")
				}
				lock, err := server.TryAcquireStateLock(cfg.StateDir)
				if err != nil {
					t.Fatalf("state lock still held at quit: %v", err)
				}
				if err := lock.Release(); err != nil {
					t.Fatal(err)
				}
				app.trayCallbacks().OnQuit()
				if !opts.OnBeforeClose(app.ctx) || len(quit) > 0 {
					t.Fatal("duplicate exit")
				}
				opts.OnShutdown(app.ctx)
			}
			for path, want := range files {
				got, err := os.ReadFile(path)
				if route == "strict" {
					want = connected[path]
				}
				if err != nil || string(got) != want {
					t.Errorf("%s got %q want %q err %v", path, got, want, err)
				}
			}
		})
	}
}

func TestNormalQuitFailureRetryOrForce(t *testing.T) {
	for _, force := range []bool{false, true} {
		home := t.TempDir()
		app := newAppWithDeps(controller.New(controller.Options{HomeDir: home, StateDir: t.TempDir()}), updater.NewChecker(), &fakeTrayManager{})
		app.ctx = context.Background()
		app.quitDelay = 0
		app.domReadyFlag.Store(true)
		quit := make(chan struct{}, 1)
		app.quitFn = func(context.Context) { quit <- struct{}{} }
		if err := app.ForceQuit(); err == nil {
			t.Fatal("force quit before restore failure")
		}
		var failure controller.RestoreAllToolsResult
		app.emitFn = func(_ context.Context, event string, data ...any) {
			if event == "browserleash:restore-failed" {
				failure = data[0].(controller.RestoreAllToolsResult)
			}
		}
		for _, id := range []string{"gemini", "codex"} {
			if _, err := app.AutoConnectTool(id); err != nil {
				t.Fatal(err)
			}
		}
		path := filepath.Join(home, ".codex", "config.toml")
		good, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("[broken\n"), 0600); err != nil {
			t.Fatal(err)
		}
		app.normalQuit()
		if failure.Failed["codex"] == "" || len(failure.Restored) != 1 || len(quit) != 0 || app.ctrl.ToolMutationsLocked() {
			t.Fatalf("partial failure: %+v", failure)
		}
		if force {
			if err := app.ForceQuit(); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.WriteFile(path, good, 0600); err != nil {
				t.Fatal(err)
			}
			if res := app.RetryQuit(); len(res.Failed) > 0 || len(res.Restored) != 1 {
				t.Fatalf("retry: %+v", res)
			}
		}
		select {
		case <-quit:
		case <-time.After(time.Second):
			t.Fatal("quit stalled")
		}
		app.shutdown(app.ctx)
		data, err := os.ReadFile(path)
		if err != nil || bytes.Contains(data, []byte(":9333")) || force && string(data) != "[broken\n" {
			t.Fatalf("unexpected config %q %v", data, err)
		}
	}
}

func TestNormalQuitConcurrentRequestsAndNoManagedTools(t *testing.T) {
	cfg := quitTestOptions(t)
	path := filepath.Join(cfg.HomeDir, ".claude.json")
	if err := os.WriteFile(path, []byte("{unfinished"), 0600); err != nil {
		t.Fatal(err)
	}
	tm := &fakeTrayManager{}
	app := newAppWithDeps(controller.New(cfg), updater.NewChecker(), tm)
	app.ctx = context.Background()
	tm.Start(app.trayCallbacks())
	done := make(chan struct{})
	app.quitFn = func(ctx context.Context) {
		if app.beforeClose(ctx) {
			t.Error("unexpected second exit")
			return
		}
		app.shutdown(ctx)
		close(done)
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() { defer wg.Done(); tm.fence.DispatchSync(tray.ActionQuit) }()
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("tray callback deadlock or unmanaged file blocked quit")
	}
	wg.Wait()
	if got, err := os.ReadFile(path); err != nil || string(got) != "{unfinished" {
		t.Fatalf("unmanaged file modified: %q %v", got, err)
	}
}

func newQuitTestApp(t *testing.T) (*App, string, <-chan struct{}) {
	t.Helper()
	cfg := quitTestOptions(t)
	app := newAppWithDeps(controller.New(cfg), updater.NewChecker(), &fakeTrayManager{})
	app.ctx = context.Background()
	app.domReadyFlag.Store(true)
	app.attentionFn = func(context.Context) {}
	app.emitFn = nil
	app.quitDelay = 0
	quit := make(chan struct{}, 2)
	app.quitFn = func(ctx context.Context) {
		if app.beforeClose(ctx) {
			t.Error("committed native quit was vetoed")
		}
		quit <- struct{}{}
	}
	t.Cleanup(app.stopQuitTimer)
	if _, err := app.AutoConnectTool("codex"); err != nil {
		t.Fatal(err)
	}
	return app, cfg.HomeDir, quit
}

func TestNativeQuitFailureDeadline(t *testing.T) {
	for _, action := range []string{"timeout", "retry", "cancel"} {
		t.Run(action, func(t *testing.T) {
			app, home, quit := newQuitTestApp(t)
			app.nativeQuitTimeout = time.Second
			path := filepath.Join(home, ".codex", "config.toml")
			manual := filepath.Join(home, ".claude.json")
			good, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			write := func(path string, data []byte) {
				t.Helper()
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(path, []byte("[broken"))
			write(manual, []byte("{unfinished"))
			failures := make(chan controller.RestoreAllToolsResult, 1)
			app.emitFn = func(_ context.Context, event string, data ...any) {
				if event == "browserleash:restore-failed" {
					failures <- data[0].(controller.RestoreAllToolsResult)
				}
			}
			if !app.beforeClose(app.ctx) {
				t.Fatal("original native event must be deferred")
			}
			select {
			case failure := <-failures:
				if !failure.NativeQuitPending || len(failure.Failed) != 1 || failure.Failed["codex"] == "" {
					t.Fatalf("unexpected failure: %+v", failure)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("no failure reported")
			}
			switch action {
			case "retry":
				write(path, good)
				if res := app.RetryQuit(); len(res.Failed) != 0 || len(res.Restored) != 1 {
					t.Fatalf("retry expanded restore scope: %+v", res)
				}
			case "cancel":
				app.CancelQuit()
				if app.ForceQuit() == nil || app.RetryQuit().Failed["quit"] == "" {
					t.Fatal("stale failed attempt")
				}
				select {
				case <-quit:
					t.Fatal("exit after cancel")
				case <-time.After(app.nativeQuitTimeout):
				}
				write(path, good)
			}
			if action != "cancel" {
				select {
				case <-quit:
				case <-time.After(2 * time.Second):
					t.Fatal("native termination stalled")
				}
				if !app.ctrl.ToolMutationsLocked() || !app.beforeClose(app.ctx) {
					t.Fatal("duplicate native exit or mutable tool configs")
				}
			}
			app.shutdown(app.ctx)
			want := ""
			if action == "timeout" {
				want = "[broken"
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != want {
				t.Fatalf("Codex after shutdown: %q, %v", data, err)
			}
			if data, err := os.ReadFile(manual); err != nil || string(data) != "{unfinished" {
				t.Fatalf("unmanaged Claude changed: %q, %v", data, err)
			}
		})
	}
}

func TestNativeQuitDeadlineDoesNotWaitForRestoreMutex(t *testing.T) {
	app, _, quit := newQuitTestApp(t)
	app.nativeQuitTimeout = 50 * time.Millisecond
	app.restoreQuitMu.Lock()
	defer app.restoreQuitMu.Unlock()
	app.beforeClose(app.ctx)
	select {
	case <-quit:
	case <-time.After(time.Second):
		t.Fatal("native deadline blocked on restore")
	}
}

func TestStrictQuitFencesQueuedToolMutations(t *testing.T) {
	app, home, quit := newQuitTestApp(t)
	if _, err := app.SetQuitBehavior(controller.QuitBehaviorKeepProtected); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".codex", "config.toml")
	good, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(good, []byte(":9333")) {
		t.Fatalf("missing proxy routing: %q, %v", good, err)
	}
	app.normalQuit()
	// Hold off on shutdown, as if the native event loop were still draining.
	if _, err := app.DisconnectTool("codex"); err == nil || len(app.RestoreAllTools().Failed) == 0 {
		t.Fatal("app allowed disconnect during quit")
	}
	if _, err := app.ctrl.DisconnectTool("codex"); err == nil {
		t.Fatal("queued disconnect reached disk")
	}
	for _, bulk := range []func() controller.RestoreAllToolsResult{app.ctrl.DisconnectAllTools, app.ctrl.DisconnectAllToolsForQuit} {
		if len(bulk().Failed) == 0 {
			t.Fatal("queued bulk restore reached disk")
		}
	}
	select {
	case <-quit:
	case <-time.After(time.Second):
		t.Fatal("strict exit stalled")
	}
	app.shutdown(app.ctx)
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, good) {
		t.Fatalf("strict routing changed: %q, %v", got, err)
	}
}

func TestRetryQuitRetainsOriginalIntent(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		app, home, quit := newQuitTestApp(t)
		path := filepath.Join(home, ".codex", "config.toml")
		good, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("[broken"), 0600); err != nil {
			t.Fatal(err)
		}
		if explicit {
			if res := app.RestoreAllToolsAndQuit(); res.Failed["codex"] == "" {
				t.Fatal("expected explicit restore failure")
			}
		} else {
			app.normalQuit()
		}
		if _, err := app.SetQuitBehavior(controller.QuitBehaviorKeepProtected); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, good, 0600); err != nil {
			t.Fatal(err)
		}
		if res := app.RetryQuit(); len(res.Failed) != 0 || (len(res.Restored) == 1) != explicit {
			t.Fatalf("explicit=%v, unexpected retry result: %+v", explicit, res)
		}
		select {
		case <-quit:
		case <-time.After(time.Second):
			t.Fatal("retry stalled")
		}
		app.shutdown(app.ctx)
		data, err := os.ReadFile(path)
		if err != nil || (explicit && len(data) != 0) || (!explicit && !bytes.Equal(data, good)) {
			t.Fatalf("explicit=%v, unexpected config %q %v", explicit, data, err)
		}
	}
}

func TestApp_GetBlockedActivity_EmptyMarshalsAsArray(t *testing.T) {
	app := newAppWithDeps(
		controller.New(controller.Options{StateDir: t.TempDir()}),
		updater.NewChecker(),
		&fakeTrayManager{},
	)
	items := app.GetBlockedActivity(50)
	raw, err := json.Marshal(items)
	if err != nil || string(raw) != "[]" {
		t.Fatalf("GetBlockedActivity when stopped = %q (err=%v), want []", string(raw), err)
	}
}
