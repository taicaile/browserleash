package controller

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/taicaile/browserleash/registry"
)

func TestGetToolStatusesReadOnlyOSAutoDetection(t *testing.T) {
	home := t.TempDir()

	// 1. Gemini configured on disk (Connected state).
	geminiDir := filepath.Join(home, ".gemini")
	if err := os.MkdirAll(geminiDir, 0o700); err != nil {
		t.Fatal(err)
	}
	geminiCfg := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9333"]}}}`
	if err := os.WriteFile(filepath.Join(geminiDir, "settings.json"), []byte(geminiCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Cursor config directory exists without mcp.json (Detected via config_dir, not yet connected).
	if err := os.MkdirAll(filepath.Join(home, ".cursor"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 3. Claude executable found in PATH (Detected via path, not yet connected).
	// 4. Codex neither in PATH nor config dir (Not detected).
	fakeLookPath := func(bin string) (string, error) {
		if bin == "claude" {
			return "/usr/local/bin/claude", nil
		}
		return "", errors.New("not found")
	}

	ctrl := New(Options{
		HomeDir:    home,
		StateDir:   t.TempDir(),
		LookPathFn: fakeLookPath,
	})

	snap := ctrl.GetToolStatuses()
	if snap.ConfiguredCount != 1 {
		t.Fatalf("ConfiguredCount = %d, want 1", snap.ConfiguredCount)
	}
	if snap.DetectedCount != 3 {
		t.Fatalf("DetectedCount = %d, want 3 (gemini, claude, cursor)", snap.DetectedCount)
	}

	gemini := findToolStatus(t, snap, "gemini")
	if !gemini.Installed || gemini.State != ToolStateConfigured {
		t.Fatalf("gemini status = %+v, want installed=true state=configured", gemini)
	}

	claude := findToolStatus(t, snap, "claude")
	if !claude.Installed || claude.InstallSource != "path" || claude.State != ToolStateNotConfigured {
		t.Fatalf("claude status = %+v, want installed=true source=path state=not_configured", claude)
	}

	cursor := findToolStatus(t, snap, "cursor")
	if !cursor.Installed || cursor.InstallSource != "config_dir" || cursor.State != ToolStateNotConfigured {
		t.Fatalf("cursor status = %+v, want installed=true source=config_dir state=not_configured", cursor)
	}

	codex := findToolStatus(t, snap, "codex")
	if codex.Installed || codex.State != ToolStateNotConfigured {
		t.Fatalf("codex status = %+v, want installed=false state=not_configured", codex)
	}

	// Strictly read-only: detection MUST NOT create ~/.claude.json, ~/.cursor/mcp.json, or ~/.codex!
	for _, untouched := range []string{
		filepath.Join(home, ".claude.json"),
		filepath.Join(home, ".cursor", "mcp.json"),
		filepath.Join(home, ".codex"),
	} {
		if _, err := os.Stat(untouched); !os.IsNotExist(err) {
			t.Fatalf("read-only GetToolStatuses unexpectedly created %s", untouched)
		}
	}
}

func TestGetToolStatusesClaudeCodeAndDesktopStrictSeparation(t *testing.T) {
	neverFound := func(string) (string, error) {
		return "", errors.New("not found")
	}
	onlyClaudeCLI := func(bin string) (string, error) {
		if bin == "claude" {
			return "/usr/local/bin/claude", nil
		}
		return "", errors.New("not found")
	}

	t.Run("Desktop-only empty JSON detects Claude Desktop without falsely detecting Claude Code", func(t *testing.T) {
		home := t.TempDir()
		desktopCfg, desktopDisplay := claudeDesktopConfigPath(home)
		if err := os.MkdirAll(filepath.Dir(desktopCfg), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(desktopCfg, []byte(`{"mcpServers":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		ctrl := New(Options{
			HomeDir:    home,
			StateDir:   t.TempDir(),
			LookPathFn: neverFound,
		})
		snap := ctrl.GetToolStatuses()
		claude := findToolStatus(t, snap, "claude")
		if claude.Installed {
			t.Fatalf("Desktop-only empty JSON must NOT detect Claude Code: %+v", claude)
		}
		if claude.ConfigPath != "~/.claude.json" {
			t.Fatalf("expected ~/.claude.json, got %q", claude.ConfigPath)
		}
		desktop := findToolStatus(t, snap, "claude_desktop")
		if !desktop.Installed || desktop.State != ToolStateNotConfigured || desktop.ConfigPath != desktopDisplay {
			t.Fatalf("expected Claude Desktop detected at %q, got %+v", desktopDisplay, desktop)
		}
		if snap.DetectedCount != 1 {
			t.Fatalf("DetectedCount = %d, want 1 (claude_desktop only)", snap.DetectedCount)
		}
	})

	t.Run("Claude CLI plus Desktop config detects both separately and writes strictly to each own file", func(t *testing.T) {
		home := t.TempDir()
		desktopCfg, desktopDisplay := claudeDesktopConfigPath(home)
		if err := os.MkdirAll(filepath.Dir(desktopCfg), 0o700); err != nil {
			t.Fatal(err)
		}
		const origDesktop = `{"mcpServers":{"existing":{"command":"echo"}}}`
		if err := os.WriteFile(desktopCfg, []byte(origDesktop), 0o600); err != nil {
			t.Fatal(err)
		}
		ctrl := New(Options{
			HomeDir:    home,
			StateDir:   t.TempDir(),
			LookPathFn: onlyClaudeCLI,
		})
		snap := ctrl.GetToolStatuses()
		claude := findToolStatus(t, snap, "claude")
		if !claude.Installed || claude.InstallSource != "path" || claude.ConfigPath != "~/.claude.json" {
			t.Fatalf("unexpected Claude Code status when CLI + Desktop exist: %+v", claude)
		}
		desktop := findToolStatus(t, snap, "claude_desktop")
		if !desktop.Installed || desktop.ConfigPath != desktopDisplay {
			t.Fatalf("unexpected Claude Desktop status when CLI + Desktop exist: %+v", desktop)
		}
		res, err := ctrl.AutoConnectTool("claude")
		if err != nil {
			t.Fatalf("AutoConnectTool(claude) failed: %v", err)
		}
		if res.ConfigPath != "~/.claude.json" {
			t.Fatalf("AutoConnectTool(claude) wrote %q, want ~/.claude.json", res.ConfigPath)
		}
		if _, err := os.Stat(filepath.Join(home, ".claude.json")); err != nil {
			t.Fatalf("expected ~/.claude.json to be created: %v", err)
		}
		afterDesktop, err := os.ReadFile(desktopCfg)
		if err != nil {
			t.Fatal(err)
		}
		if string(afterDesktop) != origDesktop {
			t.Fatalf("Claude Desktop config was unexpectedly modified by Claude Code connect: %s", string(afterDesktop))
		}
		// Connecting Claude Desktop updates only claude_desktop_config.json and reports configured.
		deskRes, err := ctrl.AutoConnectTool("claude_desktop")
		if err != nil {
			t.Fatalf("AutoConnectTool(claude_desktop) failed: %v", err)
		}
		if deskRes.ConfigPath != desktopDisplay || findToolStatus(t, deskRes.Statuses, "claude_desktop").State != ToolStateConfigured {
			t.Fatalf("unexpected claude_desktop connect result: %+v", deskRes)
		}
	})

	t.Run("Claude CLI only detects and writes ~/.claude.json without detecting Claude Desktop", func(t *testing.T) {
		home := t.TempDir()
		ctrl := New(Options{
			HomeDir:    home,
			StateDir:   t.TempDir(),
			LookPathFn: onlyClaudeCLI,
		})
		snap := ctrl.GetToolStatuses()
		claude := findToolStatus(t, snap, "claude")
		if !claude.Installed || claude.InstallSource != "path" || claude.ConfigPath != "~/.claude.json" {
			t.Fatalf("unexpected Claude CLI-only status: %+v", claude)
		}
		if findToolStatus(t, snap, "claude_desktop").Installed {
			t.Fatalf("Claude CLI-only must NOT detect Claude Desktop")
		}
		res, err := ctrl.AutoConnectTool("claude")
		if err != nil {
			t.Fatalf("AutoConnectTool(claude) failed: %v", err)
		}
		if res.ConfigPath != "~/.claude.json" {
			t.Fatalf("ConfigPath = %q, want ~/.claude.json", res.ConfigPath)
		}
		if findToolStatus(t, res.Statuses, "claude").State != ToolStateConfigured {
			t.Fatalf("expected claude configured after AutoConnectTool")
		}
	})
}

func TestSafeLookPathSkipsTCCProtectedDirsAndSymlinks(t *testing.T) {
	home := t.TempDir()

	// 1. Direct TCC-protected folders + nested subdir.
	tccBins := []string{
		filepath.Join(home, "Documents", "bin"),
		filepath.Join(home, "Desktop", "bin"),
		filepath.Join(home, "Downloads", "bin"),
	}
	for _, dir := range tccBins {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "claude"), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 2. Intermediate directory symlink (~/.local/docs-link -> ~/Documents), so PATH has ~/.local/docs-link/bin.
	localDir := filepath.Join(home, ".local")
	if err := os.MkdirAll(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	intermLink := filepath.Join(localDir, "docs-link")
	if err := os.Symlink(filepath.Join(home, "Documents"), intermLink); err != nil {
		t.Fatal(err)
	}

	// 3. Multi-hop symlink inside safe bin: ~/.local/bin/claude -> ~/.local/hop1 -> ~/Documents/bin/claude
	safeBin := filepath.Join(localDir, "bin")
	if err := os.MkdirAll(safeBin, 0o700); err != nil {
		t.Fatal(err)
	}
	hop1 := filepath.Join(localDir, "hop1")
	if err := os.Symlink(filepath.Join(home, "Documents", "bin", "claude"), hop1); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hop1, filepath.Join(safeBin, "claude")); err != nil {
		t.Fatal(err)
	}
	// 4. Legitimate non-TCC executable "gemini" in safeBin.
	if err := os.WriteFile(filepath.Join(safeBin, "gemini"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Include case-alias ~/documents/bin and ~/DESKTOP/bin as well as intermediate symlink dir and multi-hop symlink.
	t.Setenv("PATH", strings.Join([]string{
		filepath.Join(home, "documents", "bin"),
		filepath.Join(home, "DESKTOP", "bin"),
		filepath.Join(home, "Downloads", "bin"),
		filepath.Join(intermLink, "bin"),
		safeBin,
	}, string(os.PathListSeparator)))

	lookup := safeLookPathForHome(home, "darwin")
	if p, err := lookup("claude"); err == nil {
		t.Fatalf("expected direct, case-alias, intermediate-dir-symlink, and multi-hop-symlink claude binaries to be skipped, got %q", p)
	}
	// Check traversal independently of executable bits, which Windows does
	// not store. Both symlinks must be rejected before the mode check.
	for _, path := range []string{filepath.Join(intermLink, "bin", "claude"), filepath.Join(safeBin, "claude")} {
		if _, _, ok := resolveSafePathNoTCC(home, path, "darwin"); ok {
			t.Fatalf("unexpected protected path: %q", path)
		}
	}
	safeGemini := filepath.Join(safeBin, "gemini")
	if _, info, ok := resolveSafePathNoTCC(home, safeGemini, "darwin"); !ok || !info.Mode().IsRegular() {
		t.Fatalf("expected a safe regular file at %q", safeGemini)
	}
	if runtime.GOOS == "windows" {
		t.Setenv("PATHEXT", ".EXE")
		safeGemini += ".exe"
		if err := os.WriteFile(safeGemini, nil, 0o755); err != nil {
			t.Fatal(err)
		}
		lookup = safeLookPathForHome(home, "windows")
	}
	gotGemini, err := lookup("gemini")
	if err != nil {
		t.Fatalf("expected non-TCC gemini binary to be found, got err: %v", err)
	}
	if gotGemini != safeGemini {
		t.Fatalf("gemini path = %q, want %q", gotGemini, safeGemini)
	}

	// Directly assert case-insensitive macOS TCC helper.
	for _, tc := range []string{
		filepath.Join(home, "documents", "bin", "claude"),
		filepath.Join(home, "DoCuMeNtS"),
		filepath.Join(home, "desktop", "tools"),
		filepath.Join(home, "DOWNLOADS", "x"),
		filepath.Join(home, "library", "mobile documents", "bin"),
	} {
		if !isTCCProtectedPath(home, tc, "darwin") {
			t.Fatalf("expected isTCCProtectedPath(%q) = true on darwin", tc)
		}
	}
}

func claudeDesktopConfigPath(home string) (string, string) {
	spec := resolveToolTarget("claude_desktop", home)
	return spec.absPath, spec.displayPath
}

func TestRegistryGuidedDetectionIsReadOnly(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{HomeDir: home, StateDir: t.TempDir(), LookPathFn: func(string) (string, error) { return "", os.ErrNotExist }})
	if findToolStatus(t, ctrl.GetToolStatuses(), "orca").Installed {
		t.Fatal("unexpected installation")
	}
	for _, rel := range []string{".orca", ".vscode/extensions/saoudrizwan.claude-dev-3.2.1"} {
		if err := os.MkdirAll(filepath.Join(home, rel), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"orca", "cline"} {
		st := findToolStatus(t, ctrl.GetToolStatuses(), id)
		if !st.Installed || st.AutoConnectSupported || st.ManagedByBrowserLeash || st.State != ToolStateManualOnly || st.ConfigPath != "" {
			t.Fatalf("unexpected guided status %+v", st)
		}
		if _, err := ctrl.AutoConnectTool(id); err == nil {
			t.Fatal("guided tool accepted a config write")
		}
		if _, err := ctrl.DisconnectTool(id); err == nil {
			t.Fatal("guided tool accepted a restore")
		}
	}
	entries, err := os.ReadDir(filepath.Join(home, ".orca"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected untouched Orca directory: %v %v", entries, err)
	}
	appHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(appHome, "Applications", "Orca.app"), 0700); err != nil {
		t.Fatal(err)
	}
	if source, path := detectToolInstallation(registry.Lookup("orca"), appHome, nil, "darwin", false); source != "app_bundle" || filepath.Base(path) != "Orca.app" {
		t.Fatalf("Orca bundle only: source=%q path=%q", source, path)
	}
}

func TestDarwinAppIconsIndependentOfInstallSource(t *testing.T) {
	// Resolve the fixture root once so both paths use the same spelling
	// when Windows supplies an 8.3 alias for the temporary directory.
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{".orca", "Applications/Orca.app", "Applications/Antigravity.app", "Applications/Claude.app", "Downloads/Cursor.app"} {
		if err := os.MkdirAll(filepath.Join(home, path), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(home, "Downloads/Cursor.app"), filepath.Join(home, "Applications/Cursor.app")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "Applications/Zed.app"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	lookup := func(bin string) (string, error) { return "/bin/" + bin, nil }
	for _, tc := range []struct{ id, source, bundle string }{
		{"orca", "config_dir", "Orca.app"},
		{"antigravity", "path", "Antigravity.app"},
		{"claude_desktop", "app_bundle", "Claude.app"},
		{"claude", "path", ""},
		{"gemini", "path", ""},
		{"codex", "path", ""},
		{"windsurf", "path", ""},
		{"cursor", "path", ""}, // Symlink into Downloads.
		{"zed", "path", ""},    // File masquerading as a bundle.
	} {
		source, path := detectToolInstallation(registry.Lookup(tc.id), home, lookup, "darwin", false)
		want := ""
		if tc.bundle != "" {
			var err error
			want, err = filepath.EvalSymlinks(filepath.Join(home, "Applications", tc.bundle))
			if err != nil {
				t.Fatal(err)
			}
		}
		if source != tc.source || path != want {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", tc.id, source, path, tc.source, want)
		}
	}
}

func TestRegistryWindsurfConnectAndQuitRestore(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".codeium", "windsurf", "mcp_config.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	const original = `{"mcpServers":{"keep":{"command":"echo"}}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	ctrl := New(Options{HomeDir: home, StateDir: t.TempDir(), ListenAddr: "127.0.0.1:9456"})
	res, err := ctrl.AutoConnectTool("windsurf")
	if err != nil || !res.BackupCreated || !findToolStatus(t, res.Statuses, "windsurf").ManagedByBrowserLeash {
		t.Fatalf("connect: %+v %v", res, err)
	}
	check := func(p string, want string) {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(b), want) {
			t.Fatalf("unexpected %s: %q, %v", p, b, err)
		}
	}
	check(path, "http://127.0.0.1:9456")
	check(path+".browserleash.bak", original)
	all := ctrl.DisconnectAllTools()
	if len(all.Failed) != 0 || len(all.Restored) != 1 || all.Restored[0] != "Windsurf" {
		t.Fatalf("restore: %+v", all)
	}
	check(path, original)
}
