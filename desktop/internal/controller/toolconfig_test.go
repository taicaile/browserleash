package controller

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	toml "github.com/pelletier/go-toml/v2"

	"github.com/taicaile/browserleash/desktop/internal/platform"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
)

func findToolStatus(t *testing.T, snap ToolStatusesSnapshot, tool string) ToolStatus {
	t.Helper()
	for _, ts := range snap.Tools {
		if ts.Tool == tool {
			return ts
		}
	}
	t.Fatalf("tool %q not found in statuses: %+v", tool, snap.Tools)
	return ToolStatus{}
}

func TestToolConfig_JSONAutoConnectPreservesKeysAndCreatesBackup(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
	})

	// 1. Initially none configured.
	st0 := ctrl.GetToolStatuses()
	if st0.ConfiguredCount != 0 {
		t.Fatalf("expected 0 configured initially, got %d", st0.ConfiguredCount)
	}
	for _, id := range []string{"claude", "codex", "gemini", "cursor"} {
		ts := findToolStatus(t, st0, id)
		if ts.State != ToolStateNotConfigured || !ts.AutoConnectSupported {
			t.Fatalf("expected %s not_configured + autoConnectSupported, got %+v", id, ts)
		}
	}
	other := findToolStatus(t, st0, "other")
	if other.State != ToolStateManualOnly || other.AutoConnectSupported {
		t.Fatalf("expected other manual_only, got %+v", other)
	}

	// 2. Seed existing ~/.gemini/settings.json with unrelated keys & sibling MCP server.
	geminiDir := filepath.Join(home, ".gemini")
	if err := os.MkdirAll(geminiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	geminiPath := filepath.Join(geminiDir, "settings.json")
	origGemini := `{
  "theme": "Default",
  "selectedAuthType": "oauth-personal",
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
    }
  }
}
`
	if err := os.WriteFile(geminiPath, []byte(origGemini), 0o640); err != nil {
		t.Fatal(err)
	}

	res, err := ctrl.AutoConnectTool("gemini")
	if err != nil {
		t.Fatalf("AutoConnectTool(gemini) failed: %v", err)
	}
	if !res.BackupCreated || res.ConfigPath != "~/.gemini/settings.json" {
		t.Fatalf("expected backup created for ~/.gemini/settings.json, got %+v", res)
	}
	if res.Statuses.ConfiguredCount != 1 {
		t.Fatalf("expected ConfiguredCount=1, got %d", res.Statuses.ConfiguredCount)
	}
	if got := findToolStatus(t, res.Statuses, "gemini"); got.State != ToolStateConfigured {
		t.Fatalf("expected gemini configured, got %+v", got)
	}

	// Verify exact backup bytes.
	bakBytes, err := os.ReadFile(geminiPath + ".browserleash.bak")
	if err != nil {
		t.Fatalf("expected backup file: %v", err)
	}
	if string(bakBytes) != origGemini {
		t.Fatalf("backup mismatch:\ngot:\n%s\nwant:\n%s", string(bakBytes), origGemini)
	}

	// Verify preserved permissions on Unix.
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(geminiPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o640 {
			t.Fatalf("expected preserved mode 0640, got %o", fi.Mode().Perm())
		}
	}

	// Verify existing keys and sibling mcpServers survived untouched.
	var parsed map[string]any
	updatedBytes, err := os.ReadFile(geminiPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(updatedBytes, &parsed); err != nil {
		t.Fatalf("updated gemini JSON invalid: %v", err)
	}
	if parsed["theme"] != "Default" || parsed["selectedAuthType"] != "oauth-personal" {
		t.Fatalf("lost existing top-level keys: %+v", parsed)
	}
	servers := parsed["mcpServers"].(map[string]any)
	if _, ok := servers["filesystem"]; !ok {
		t.Fatalf("lost sibling filesystem mcpServer: %+v", servers)
	}
	cd := servers["chrome-devtools"].(map[string]any)
	if cd["command"] != "npx" {
		t.Fatalf("unexpected command: %+v", cd)
	}

	// 3. Auto-Connect Claude when ~/.claude.json does NOT exist yet -> creates file with 0600 and BackupCreated=false.
	claudeRes, err := ctrl.AutoConnectTool("claude")
	if err != nil {
		t.Fatalf("AutoConnectTool(claude) failed: %v", err)
	}
	if claudeRes.BackupCreated || claudeRes.ConfigPath != "~/.claude.json" {
		t.Fatalf("unexpected new claude result: %+v", claudeRes)
	}
	claudePath := filepath.Join(home, ".claude.json")
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(claudePath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on newly created ~/.claude.json, got %o", fi.Mode().Perm())
		}
	}
	if claudeRes.Statuses.ConfiguredCount != 2 {
		t.Fatalf("expected ConfiguredCount=2, got %d", claudeRes.Statuses.ConfiguredCount)
	}

	// 4. Cursor on a different port triggers needs_update, then Auto-Connect fixes it.
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")
	staleCursor := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9222"]}}}`
	if err := os.WriteFile(cursorPath, []byte(staleCursor), 0o600); err != nil {
		t.Fatal(err)
	}
	stBefore := ctrl.GetToolStatuses()
	cursorSt := findToolStatus(t, stBefore, "cursor")
	if cursorSt.State != ToolStateNeedsUpdate || cursorSt.DetectedURL != "http://127.0.0.1:9222" {
		t.Fatalf("expected cursor needs_update with detected 9222, got %+v", cursorSt)
	}
	cursorRes, err := ctrl.AutoConnectTool("cursor")
	if err != nil {
		t.Fatalf("AutoConnectTool(cursor) failed: %v", err)
	}
	if findToolStatus(t, cursorRes.Statuses, "cursor").State != ToolStateConfigured {
		t.Fatalf("expected cursor configured after update, got %+v", cursorRes.Statuses)
	}
}

func TestToolConfig_RefusesMalformedJSONAndSymlinkWithoutOverwriting(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
	})

	// 1. Malformed JSON in ~/.gemini/settings.json
	geminiPath := filepath.Join(home, ".gemini", "settings.json")
	if err := os.MkdirAll(filepath.Dir(geminiPath), 0o755); err != nil {
		t.Fatal(err)
	}
	badJSON := `{"theme": "Default", broken json`
	if err := os.WriteFile(geminiPath, []byte(badJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	st := ctrl.GetToolStatuses()
	if got := findToolStatus(t, st, "gemini"); got.State != ToolStateInvalidConfig {
		t.Fatalf("expected invalid_config for broken JSON, got %+v", got)
	}
	if _, err := ctrl.AutoConnectTool("gemini"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse malformed JSON")
	}
	after, err := os.ReadFile(geminiPath)
	if err != nil || string(after) != badJSON {
		t.Fatalf("malformed file was modified! err=%v content=%q", err, string(after))
	}
	if _, err := os.Stat(geminiPath + ".browserleash.bak"); !os.IsNotExist(err) {
		t.Fatal("must not create backup when refusing malformed file")
	}

	// 2. Wrong type for mcpServers (string instead of object)
	claudePath := filepath.Join(home, ".claude.json")
	badServers := `{"mcpServers": "not-an-object"}`
	if err := os.WriteFile(claudePath, []byte(badServers), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AutoConnectTool("claude"); err == nil {
		t.Fatal("expected refusal when mcpServers is not a JSON object")
	}

	// 3. Symlink refusal on Unix
	if runtime.GOOS != "windows" {
		target := filepath.Join(home, "real-mcp.json")
		if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cursorDir := filepath.Join(home, ".cursor")
		if err := os.MkdirAll(cursorDir, 0o755); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(cursorDir, "mcp.json")
		if err := os.Symlink(target, linkPath); err != nil {
			t.Fatal(err)
		}
		if _, err := ctrl.AutoConnectTool("cursor"); err == nil {
			t.Fatal("expected refusal for symlink target")
		}
	}

	// 4. "other" is manual-only
	if _, err := ctrl.AutoConnectTool("other"); err == nil {
		t.Fatal("expected error for AutoConnectTool(other)")
	}
}

func TestToolConfig_CodexTOMLSurgicalPreserveUpdateAndValidation(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
	})

	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	codexPath := filepath.Join(codexDir, "config.toml")

	// 1. Existing complex config.toml with comments, quoted project path, inline table, and another MCP server.
	origTOML := `# User Codex settings
model = "gpt-5.4"
approval_policy = "on-request"

[projects."/home/alice/my app"]
trust_level = "trusted"

[mcp_servers.github]
command = "npx"
args = [
  "-y",
  "@modelcontextprotocol/server-github",
]
env = { GITHUB_PERSONAL_ACCESS_TOKEN = "demo" }
`
	if err := os.WriteFile(codexPath, []byte(origTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ctrl.AutoConnectTool("codex")
	if err != nil {
		t.Fatalf("AutoConnectTool(codex) append failed: %v", err)
	}
	if !res.BackupCreated || findToolStatus(t, res.Statuses, "codex").State != ToolStateConfigured {
		t.Fatalf("unexpected codex result: %+v", res)
	}

	contentBytes, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(contentBytes)
	if !strings.Contains(content, "# User Codex settings") ||
		!strings.Contains(content, `[projects."/home/alice/my app"]`) ||
		!strings.Contains(content, `[mcp_servers.github]`) ||
		!strings.Contains(content, `env = { GITHUB_PERSONAL_ACCESS_TOKEN = "demo" }`) {
		t.Fatalf("existing TOML content was not preserved verbatim:\n%s", content)
	}
	if !strings.Contains(content, `[mcp_servers.chrome_devtools]`) || !strings.Contains(content, `"http://127.0.0.1:9333"`) {
		t.Fatalf("missing appended cdpproxy section:\n%s", content)
	}

	// 2. Existing hyphenated [mcp_servers.chrome-devtools] on stale port with extra keys & comments -> surgically updated in place!
	hyphenTOML := `# Keep this comment
model = "gpt-5.4"

[mcp_servers.chrome-devtools]
# Keep section comment
startup_timeout_sec = 30
command = "npx"
args = [
  "-y",
  "chrome-devtools-mcp@latest",
  "--browserUrl",
  "http://127.0.0.1:9222",
]

[features]
shell_snapshot = true
`
	if err := os.WriteFile(codexPath, []byte(hyphenTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	stStale := ctrl.GetToolStatuses()
	if got := findToolStatus(t, stStale, "codex"); got.State != ToolStateNeedsUpdate || got.DetectedURL != "http://127.0.0.1:9222" {
		t.Fatalf("expected codex needs_update with 9222, got %+v", got)
	}
	res2, err := ctrl.AutoConnectTool("codex")
	if err != nil {
		t.Fatalf("AutoConnectTool(codex) surgical update failed: %v", err)
	}
	if findToolStatus(t, res2.Statuses, "codex").State != ToolStateConfigured {
		t.Fatalf("expected codex configured after surgical update, got %+v", res2.Statuses)
	}
	updatedBytes, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := string(updatedBytes)
	if !strings.Contains(updated, "# Keep section comment") ||
		!strings.Contains(updated, "startup_timeout_sec = 30") ||
		!strings.Contains(updated, "[features]\nshell_snapshot = true") {
		t.Fatalf("surgical TOML update dropped sibling keys/comments:\n%s", updated)
	}
	if strings.Contains(updated, "9222") || !strings.Contains(updated, "http://127.0.0.1:9333") {
		t.Fatalf("surgical TOML update did not update port cleanly:\n%s", updated)
	}
	if strings.Count(updated, "[mcp_servers.chrome") != 1 {
		t.Fatalf("surgical TOML update duplicated chrome-devtools section:\n%s", updated)
	}

	// 3. Malformed TOML must be refused cleanly without overwriting!
	malformedCases := []string{
		"[broken_header\nmodel = \"gpt-5.4\"\n",
		"model = \"unterminated string\n",
		"this is not valid toml at all\n",
		"args = [\"a\", \"b\"\n",
	}
	for _, bad := range malformedCases {
		if err := os.WriteFile(codexPath, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := findToolStatus(t, ctrl.GetToolStatuses(), "codex"); got.State != ToolStateInvalidConfig {
			t.Fatalf("expected invalid_config for %q, got %+v", bad, got)
		}
		if _, err := ctrl.AutoConnectTool("codex"); err == nil {
			t.Fatalf("expected AutoConnectTool to refuse malformed TOML %q", bad)
		}
		after, err := os.ReadFile(codexPath)
		if err != nil || string(after) != bad {
			t.Fatalf("malformed TOML %q was overwritten: %q", bad, string(after))
		}
	}
}

func TestToolConfig_ClaudeDesktopFallbackWhenOnlyDesktopConfigExists(t *testing.T) {
	home := t.TempDir()
	desktopAbs, desktopDisplay := claudeDesktopConfigPath(home)
	if err := os.MkdirAll(filepath.Dir(desktopAbs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(desktopAbs, []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
		LookPathFn: func(string) (string, error) { return "", os.ErrNotExist },
	})
	// P2-2: Claude Code ("claude") stays strictly bound to ~/.claude.json even when Claude Desktop exists,
	// while explicit "claude_desktop" targets claude_desktop_config.json cleanly.
	codePreset := ctrl.GetToolConfig("claude")
	if codePreset.ConfigPath != "~/.claude.json" {
		t.Fatalf("expected Claude Code path ~/.claude.json, got %q", codePreset.ConfigPath)
	}
	desktopRes, err := ctrl.AutoConnectTool("claude_desktop")
	if err != nil {
		t.Fatalf("AutoConnectTool(claude_desktop) failed: %v", err)
	}
	if desktopRes.ConfigPath != desktopDisplay || !desktopRes.BackupCreated {
		t.Fatalf("unexpected claude_desktop result: %+v", desktopRes)
	}
}

func TestController_TestGuard_AllModes(t *testing.T) {
	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				Browser:     "chrome",
				WSURL:       wsURL,
				HTTPBaseURL: httpURL,
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	// Disconnected must fail cleanly.
	if _, err := ctrl.TestGuard(context.Background()); err == nil {
		t.Fatal("expected TestGuard to fail when disconnected")
	}

	if _, err := ctrl.StartProxy(context.Background()); err != nil {
		t.Fatalf("StartProxy failed: %v", err)
	}

	// 0. Fresh first-run default is Auto (safe) -> allowed check + blocked protected site.
	defaultSafeRes, err := ctrl.TestGuard(context.Background())
	if err != nil {
		t.Fatalf("TestGuard(default safe_assist) failed: %v", err)
	}
	if !defaultSafeRes.AllowedCheck || !defaultSafeRes.BlockedCheck || defaultSafeRes.Mode != ProtectionModeSafeAssist || defaultSafeRes.InstanceID == "" {
		t.Fatalf("unexpected default safe_assist TestGuard result: %+v", defaultSafeRes)
	}

	// 1. Look Only mode -> allowed read-only check + blocked script check, and EXACTLY ONE new "Checked open tabs" row (R3 P2 #4).
	if _, err := ctrl.SetProtectionMode(context.Background(), ProtectionModeLookOnly); err != nil {
		t.Fatal(err)
	}
	beforeLookRows := ctrl.RecentActivity(context.Background(), 20)
	beforeCheckedTabs := 0
	for _, row := range beforeLookRows {
		if row.Action == "Checked open tabs" {
			beforeCheckedTabs++
		}
	}
	lookRes, err := ctrl.TestGuard(context.Background())
	if err != nil {
		t.Fatalf("TestGuard(look_only) failed: %v", err)
	}
	if !lookRes.AllowedCheck || !lookRes.BlockedCheck || lookRes.Mode != ProtectionModeLookOnly || lookRes.InstanceID == "" {
		t.Fatalf("unexpected look_only TestGuard result: %+v", lookRes)
	}
	if lookRes.Snapshot.BlockedEventCount < 1 || lookRes.Snapshot.AuditCount < 2 {
		t.Fatalf("expected audit & blocked counts to increment, got %+v", lookRes.Snapshot)
	}
	actRows := ctrl.RecentActivity(context.Background(), 20)
	checkedTabsCount := 0
	for _, row := range actRows {
		if row.Action == "Checked open tabs" {
			checkedTabsCount++
		}
	}
	if checkedTabsCount-beforeCheckedTabs != 1 {
		t.Fatalf("R3 P2 #4: expected exactly 1 new 'Checked open tabs' row in Look Only self-test, got delta=%d (before=%d after=%d rows=%+v)", checkedTabsCount-beforeCheckedTabs, beforeCheckedTabs, checkedTabsCount, actRows)
	}

	// 2. Ask on Risky mode -> allowed check + live safe pending approval (CanGrantSite=false).
	if _, err := ctrl.SetProtectionMode(context.Background(), ProtectionModeAskRisky); err != nil {
		t.Fatal(err)
	}
	askRes, err := ctrl.TestGuard(context.Background())
	if err != nil {
		t.Fatalf("TestGuard(ask_risky) failed: %v", err)
	}
	if !askRes.AllowedCheck || askRes.ApprovalID == "" || len(askRes.Snapshot.PendingApprovals) != 1 {
		t.Fatalf("unexpected ask_risky TestGuard result: %+v", askRes)
	}
	if askRes.Snapshot.PendingApprovals[0].CanGrantSite {
		t.Fatalf("expected CanGrantSite=false for safe approval self-test, got %+v", askRes.Snapshot.PendingApprovals[0])
	}
	// Resolve the approval via real DecideApproval!
	if _, err := ctrl.DecideApproval(context.Background(), askRes.ApprovalID, "deny"); err != nil {
		t.Fatalf("DecideApproval failed: %v", err)
	}

	// 3. Safe Assist mode -> allowed check + blocked protected site.
	if _, err := ctrl.SetProtectionMode(context.Background(), ProtectionModeSafeAssist); err != nil {
		t.Fatal(err)
	}
	safeRes, err := ctrl.TestGuard(context.Background())
	if err != nil {
		t.Fatalf("TestGuard(safe_assist) failed: %v", err)
	}
	if !safeRes.AllowedCheck || !safeRes.BlockedCheck || safeRes.Mode != ProtectionModeSafeAssist {
		t.Fatalf("unexpected safe_assist TestGuard result: %+v", safeRes)
	}

	// 4. Paused must refuse cleanly.
	if _, err := ctrl.PauseAI(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.TestGuard(context.Background()); err == nil {
		t.Fatal("expected TestGuard to fail while paused")
	}
}

// --- Round 1 Review Regression Tests (P1 #1-#6 and P2 #1-#5) ---

func TestToolConfig_P1_2_ConformingTOMLValidationAndUnmergeableShapes(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	codexPath := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(codexPath), 0o755); err != nil {
		t.Fatal(err)
	}

	unmergeableCases := []struct {
		name    string
		content string
		wantSt  ToolConfigState
	}{
		{
			name: "dotted_keys_chrome_devtools",
			content: `mcp_servers.chrome_devtools.command = 'npx'
mcp_servers.chrome_devtools.args = ['-y', 'chrome-devtools-mcp@latest', '--browserUrl', 'http://127.0.0.1:9222']
`,
			wantSt: ToolStateNeedsUpdate,
		},
		{
			name:    "root_inline_mcp_servers_table",
			content: "mcp_servers = { other = { command = 'example' } }\n",
			wantSt:  ToolStateNotConfigured,
		},
		{
			name: "duplicate_model_keys",
			content: `model = "gpt-5"
model = "gpt-5.4"
`,
			wantSt: ToolStateInvalidConfig,
		},
	}

	for _, tc := range unmergeableCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(codexPath, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			gotSt := findToolStatus(t, ctrl.GetToolStatuses(), "codex")
			if gotSt.State != tc.wantSt {
				t.Fatalf("state = %q, want %q (detail=%q)", gotSt.State, tc.wantSt, gotSt.Detail)
			}
			if _, err := ctrl.AutoConnectTool("codex"); err == nil {
				t.Fatalf("expected AutoConnectTool to refuse unmergeable/invalid shape %s", tc.name)
			}
			after, err := os.ReadFile(codexPath)
			if err != nil || string(after) != tc.content {
				t.Fatalf("file was modified on refused edit: %q", string(after))
			}
		})
	}
}

func TestToolConfig_P1_3_InlineCodexTablePreservesAllSiblingKeys(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	codexPath := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(codexPath), 0o755); err != nil {
		t.Fatal(err)
	}

	orig := `[mcp_servers]
chrome_devtools = { command = 'npx', args = ['-y', 'chrome-devtools-mcp@latest', '--browserUrl', 'http://127.0.0.1:9222'], enabled = false, disabled_tools = ['evaluate_script'], env = { FOO = 'keep#me' } }
`
	if err := os.WriteFile(codexPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ctrl.AutoConnectTool("codex")
	if err != nil {
		t.Fatalf("AutoConnectTool(codex) inline table failed: %v", err)
	}
	if findToolStatus(t, res.Statuses, "codex").State != ToolStateConfigured {
		t.Fatalf("expected codex configured, got %+v", res.Statuses)
	}

	updatedBytes, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := toml.Unmarshal(updatedBytes, &parsed); err != nil {
		t.Fatalf("updated inline TOML failed conforming parse: %v\n%s", err, string(updatedBytes))
	}
	cd := parsed["mcp_servers"].(map[string]any)["chrome_devtools"].(map[string]any)
	if cd["enabled"] != false {
		t.Fatalf("lost enabled=false sibling key: %+v", cd)
	}
	disabled, _ := cd["disabled_tools"].([]any)
	if len(disabled) != 1 || disabled[0] != "evaluate_script" {
		t.Fatalf("lost disabled_tools sibling key: %+v", cd)
	}
	envMap, _ := cd["env"].(map[string]any)
	if envMap["FOO"] != "keep#me" {
		t.Fatalf("lost env sibling key: %+v", cd)
	}
}

func TestToolConfig_P1_4_NeverHijacksUnrelatedPythonServerAndFlagsAmbiguous(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	codexPath := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(codexPath), 0o755); err != nil {
		t.Fatal(err)
	}

	unrelated := `[mcp_servers.unrelated]
command = "python"
args = ["/opt/not-chrome-devtools-mcp.py"]
`
	if err := os.WriteFile(codexPath, []byte(unrelated), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "codex"); st.State != ToolStateNotConfigured {
		t.Fatalf("unrelated python server must not match chrome-devtools-mcp, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("codex"); err != nil {
		t.Fatalf("AutoConnectTool(codex) failed: %v", err)
	}
	after, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := toml.Unmarshal(after, &parsed); err != nil {
		t.Fatalf("invalid TOML after append: %v", err)
	}
	servers := parsed["mcp_servers"].(map[string]any)
	unrel := servers["unrelated"].(map[string]any)
	if unrel["command"] != "python" {
		t.Fatalf("unrelated server was overwritten! %+v", unrel)
	}
	if _, ok := servers["chrome_devtools"]; !ok {
		t.Fatalf("expected new chrome_devtools section alongside unrelated: %+v", servers)
	}

	// Multiple competing chrome-devtools entries must be flagged and refused!
	ambiguous := `[mcp_servers.chrome_devtools]
command = "npx"
args = ["-y", "chrome-devtools-mcp@latest", "--browserUrl", "http://127.0.0.1:9222"]

[mcp_servers.chrome-devtools]
command = "npx"
args = ["-y", "chrome-devtools-mcp@latest", "--browserUrl", "http://127.0.0.1:9333"]
`
	if err := os.WriteFile(codexPath, []byte(ambiguous), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "codex"); st.State != ToolStateInvalidConfig {
		t.Fatalf("expected multiple competing TOML entries flagged as invalid_config, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("codex"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse ambiguous multiple TOML entries")
	}
}

func TestToolConfig_P1_5_JSONUpdatesExactDetectedKeyAndFlagsCompetingEntries(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorPath := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cursorPath), 0o755); err != nil {
		t.Fatal(err)
	}

	// Existing chrome_devtools (underscore) pointing at :9222 must be updated IN PLACE!
	orig := `{
  "mcpServers": {
    "chrome_devtools": {
      "command": "npx",
      "args": ["chrome-devtools-mcp", "--browserUrl", "http://127.0.0.1:9222"]
    }
  }
}
`
	if err := os.WriteFile(cursorPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateNeedsUpdate {
		t.Fatalf("expected needs_update for :9222 chrome_devtools, got %+v", st)
	}
	res, err := ctrl.AutoConnectTool("cursor")
	if err != nil {
		t.Fatalf("AutoConnectTool(cursor) failed: %v", err)
	}
	if findToolStatus(t, res.Statuses, "cursor").State != ToolStateConfigured {
		t.Fatalf("expected cursor configured, got %+v", res.Statuses)
	}
	raw, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "9222") {
		t.Fatalf("direct :9222 entry was left behind:\n%s", string(raw))
	}
	parsed, err := parseStrictJSONObject(raw)
	if err != nil {
		t.Fatal(err)
	}
	servers := parsed["mcpServers"].(map[string]any)
	if len(servers) != 1 || servers["chrome_devtools"] == nil {
		t.Fatalf("expected chrome_devtools updated in place with no duplicate key, got %+v", servers)
	}

	// Multiple competing JSON entries must be flagged and refused!
	competing := `{
  "mcpServers": {
    "chrome_devtools": {"command":"npx","args":["chrome-devtools-mcp","--browserUrl","http://127.0.0.1:9222"]},
    "chrome-devtools": {"command":"npx","args":["chrome-devtools-mcp","--browserUrl","http://127.0.0.1:9333"]}
  }
}`
	if err := os.WriteFile(cursorPath, []byte(competing), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateInvalidConfig {
		t.Fatalf("expected competing JSON entries flagged as invalid_config, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse competing JSON entries")
	}
}

func TestToolConfig_P1_6_ConcurrentSaveAbortsOnExternalModification(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorPath := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cursorPath), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := `{"mcpServers":{"other":{"command":"echo"}}}`
	if err := os.WriteFile(cursorPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	concurrentWrite := `{"concurrent_edit":true,"keep_me":42}`
	_, err := ctrl.autoConnectToolWithHook("cursor", func() {
		// Simulate an external writer saving a new object right after .cdpproxy.bak appears!
		_ = os.WriteFile(cursorPath, []byte(concurrentWrite), 0o600)
	})
	if err == nil {
		t.Fatal("expected CAS conflict error when target changed after backup")
	}
	after, readErr := os.ReadFile(cursorPath)
	if readErr != nil || string(after) != concurrentWrite {
		t.Fatalf("concurrent writer's changes were lost! err=%v got=%q", readErr, string(after))
	}
}

func TestToolConfig_P2_1_RefusesParentDirSymlinkAndBackupSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	home := t.TempDir()
	outside := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})

	// 1. Symlinked parent directory (.cursor -> outside) must be refused!
	cursorDirLink := filepath.Join(home, ".cursor")
	if err := os.Symlink(outside, cursorDirLink); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateInvalidConfig {
		t.Fatalf("expected symlinked parent dir flagged as invalid_config, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse writing through symlinked parent dir")
	}
	if _, err := os.Stat(filepath.Join(outside, "mcp.json")); !os.IsNotExist(err) {
		t.Fatal("AutoConnectTool wrote into symlinked outside directory!")
	}

	// 2. Pre-existing .browserleash.bak symlink must be refused without replacing it!
	geminiDir := filepath.Join(home, ".gemini")
	if err := os.MkdirAll(geminiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	geminiPath := filepath.Join(geminiDir, "settings.json")
	if err := os.WriteFile(geminiPath, []byte(`{"theme":"Default"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	decoyTarget := filepath.Join(outside, "decoy.txt")
	if err := os.WriteFile(decoyTarget, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	bakLink := geminiPath + ".browserleash.bak"
	if err := os.Symlink(decoyTarget, bakLink); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AutoConnectTool("gemini"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse symlink at .browserleash.bak")
	}
	fi, err := os.Lstat(bakLink)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected .browserleash.bak symlink to remain untouched, err=%v mode=%v", err, fi.Mode())
	}
}

func TestToolConfig_P2_2_LosslessJSONInt64DuplicateKeysAndExplicitNull(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	claudePath := filepath.Join(home, ".claude.json")

	// 1. 64-bit integer precision preserved losslessly!
	int64JSON := `{"id": 9007199254740993, "theme": "warm"}`
	if err := os.WriteFile(claudePath, []byte(int64JSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AutoConnectTool("claude"); err != nil {
		t.Fatalf("AutoConnectTool(claude) failed: %v", err)
	}
	raw, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "9007199254740993") || strings.Contains(string(raw), "9007199254740992") {
		t.Fatalf("64-bit integer lost precision during JSON round-trip:\n%s", string(raw))
	}

	// 2. Explicit "mcpServers": null must be rejected, not silently overwritten!
	nullSection := `{"id": 9007199254740993, "mcpServers": null}`
	if err := os.WriteFile(claudePath, []byte(nullSection), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "claude"); st.State != ToolStateInvalidConfig {
		t.Fatalf("expected explicit mcpServers:null to be invalid_config, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("claude"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse explicit mcpServers:null")
	}

	// 3. Duplicate JSON keys must be rejected!
	dupKeys := `{"theme": "a", "theme": "b"}`
	if err := os.WriteFile(claudePath, []byte(dupKeys), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "claude"); st.State != ToolStateInvalidConfig {
		t.Fatalf("expected duplicate JSON keys to be invalid_config, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("claude"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse duplicate JSON keys")
	}
}

func TestToolConfig_P2_3_And_P2_4_ExactAuthorityAndZeroCredentialLeak(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	geminiPath := filepath.Join(home, ".gemini", "settings.json")
	if err := os.MkdirAll(filepath.Dir(geminiPath), 0o755); err != nil {
		t.Fatal(err)
	}

	// P2 #3: Different loopback listeners on port 9333 MUST NOT count as configured!
	for _, wrongURL := range []string{"http://127.0.0.2:9333", "http://[::1]:9333", "http://localhost:9333"} {
		cfg := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","` + wrongURL + `"]}}}`
		if err := os.WriteFile(geminiPath, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if st := findToolStatus(t, ctrl.GetToolStatuses(), "gemini"); st.State != ToolStateNeedsUpdate {
			t.Fatalf("wrong authority %q must report needs_update, got %+v", wrongURL, st)
		}
	}

	// P2 #4: URL credentials, paths, and query tokens must NEVER leak into DetectedURL or Detail!
	credURL := "http://alice:TOPSECRET_PASS@127.0.0.1:9222/t/DUMMY_TOKEN?auth=SECRET_QUERY"
	credCfg := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","` + credURL + `"]}}}`
	if err := os.WriteFile(geminiPath, []byte(credCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	st := findToolStatus(t, ctrl.GetToolStatuses(), "gemini")
	if st.State != ToolStateNeedsUpdate {
		t.Fatalf("expected needs_update, got %+v", st)
	}
	for _, secret := range []string{"alice", "TOPSECRET_PASS", "DUMMY_TOKEN", "SECRET_QUERY"} {
		if strings.Contains(st.DetectedURL, secret) || strings.Contains(st.Detail, secret) {
			t.Fatalf("leaked secret %q in ToolStatus: DetectedURL=%q Detail=%q", secret, st.DetectedURL, st.Detail)
		}
	}

	// P2 #4: Malformed TOML values must NEVER echo raw secret values!
	codexPath := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(codexPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(codexPath, []byte("api_key = SUPER_SECRET_UNQUOTED_VALUE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	codexSt := findToolStatus(t, ctrl.GetToolStatuses(), "codex")
	if codexSt.State != ToolStateInvalidConfig {
		t.Fatalf("expected invalid_config, got %+v", codexSt)
	}
	if strings.Contains(codexSt.Detail, "SUPER_SECRET_UNQUOTED_VALUE") {
		t.Fatalf("leaked raw TOML value in Detail: %q", codexSt.Detail)
	}
	if _, err := ctrl.AutoConnectTool("codex"); err == nil || strings.Contains(err.Error(), "SUPER_SECRET_UNQUOTED_VALUE") {
		t.Fatalf("AutoConnectTool error must refuse without leaking raw TOML value: %v", err)
	}
}

func TestController_TestGuard_P1_1_And_P2_5_ExternalCLIAndStrictDenialCheck(t *testing.T) {
	t.Run("external_ask_risky_uses_control_endpoint_and_rejects_older_cli", func(t *testing.T) {
		var (
			mu                 sync.Mutex
			supportTestEp      = true
			wsMethods          []string
			testApprovalCalled int
		)
		mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/devtools/browser" {
				conn, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer conn.Close(websocket.StatusNormalClosure, "")
				for {
					_, data, err := conn.Read(context.Background())
					if err != nil {
						return
					}
					var req struct {
						ID     int64  `json:"id"`
						Method string `json:"method"`
					}
					if err := json.Unmarshal(data, &req); err != nil {
						continue
					}
					mu.Lock()
					wsMethods = append(wsMethods, req.Method)
					mu.Unlock()
					reply, _ := json.Marshal(map[string]any{
						"id":     req.ID,
						"result": map[string]any{"targetInfos": []any{}},
					})
					_ = conn.Write(context.Background(), websocket.MessageText, reply)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/control/status":
				mu.Lock()
				triggered := testApprovalCalled > 0
				mu.Unlock()
				pending := []proxy.PendingApproval{
					{ID: "apr_existing", Domain: "real-site.example", ActionSummary: "Click or type on page"},
				}
				if triggered {
					pending = append(pending, proxy.PendingApproval{
						ID:            "apr_dryrun_99",
						Domain:        "guard-test.local",
						ActionSummary: "Test risky action (safe dry-run)",
						CanGrantSite:  false,
						DryRun:        true,
					})
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"version":                   "0.2.0",
					"instance_id":               "ext-test-inst",
					"decision_instance_binding": true,
					"pid":                       os.Getppid(),
					"listen_addr":        r.Host,
					"browser":            "chrome",
					"upstream_connected": true,
					"locked":             false,
					"mode":               "ask_risky",
					"readonly":           false,
					"blocked_domains":    []string{"mail.google.com"},
					"pending_approvals":  pending,
				})
			case "/control/test-guard":
				mu.Lock()
				supported := supportTestEp
				if supported {
					testApprovalCalled++
				}
				mu.Unlock()
				if !supported {
					http.Error(w, `{"error":"unknown control endpoint"}`, http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(proxy.GuardSelfTestResult{
					InstanceID:   "ext-test-inst",
					Mode:         "ask_risky",
					AllowedCheck: true,
					TestedMethod: "Runtime.evaluate",
					ApprovalID:   "apr_dryrun_99",
					Approval: &proxy.PendingApproval{
						ID:            "apr_dryrun_99",
						Domain:        "guard-test.local",
						ActionSummary: "Test risky action (safe dry-run)",
						CanGrantSite:  false,
						DryRun:        true,
					},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer mockCLI.Close()

		stateDir := t.TempDir()
		if err := server.WriteState(stateDir, server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "ext-test-inst",
			ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
			ControlToken: "ext-test-token",
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		ctrl := New(Options{StateDir: stateDir, HomeDir: t.TempDir()})
		snap := ctrl.Status(context.Background())
		if !snap.ManagedByCLI {
			t.Fatalf("expected external CLI attachment, got %+v", snap)
		}

		// 1. Newer external CLI: calls POST /control/test-approval and returns exact dry-run ID (never apr_existing, never WS Runtime.evaluate).
		res, err := ctrl.TestGuard(context.Background())
		if err != nil {
			t.Fatalf("TestGuard(external ask_risky) failed: %v", err)
		}
		if res.ApprovalID != "apr_dryrun_99" {
			t.Fatalf("expected exact dry-run ID apr_dryrun_99, got %q", res.ApprovalID)
		}
		mu.Lock()
		for _, m := range wsMethods {
			if m == "Runtime.evaluate" {
				mu.Unlock()
				t.Fatalf("external Ask on Risky test sent real Runtime.evaluate over WS! methods=%v", wsMethods)
			}
		}
		if testApprovalCalled != 1 {
			mu.Unlock()
			t.Fatalf("expected 1 POST /control/test-approval call, got %d", testApprovalCalled)
		}
		// 2. Older external CLI (404 on /control/test-approval): MUST return ErrExternalTestApprovalUnsupported
		//    and NEVER claim apr_existing or send Runtime.evaluate!
		supportTestEp = false
		wsMethods = nil
		mu.Unlock()

		resOld, errOld := ctrl.TestGuard(context.Background())
		if !errors.Is(errOld, ErrExternalTestApprovalUnsupported) {
			t.Fatalf("expected ErrExternalTestApprovalUnsupported, got err=%v res=%+v", errOld, resOld)
		}
		if resOld.ApprovalID != "" {
			t.Fatalf("must not return unrelated apr_existing on older CLI, got %q", resOld.ApprovalID)
		}
	})

	t.Run("look_only_and_safe_assist_fail_closed_on_null_targets_or_wrong_denial_reason", func(t *testing.T) {
		var (
			mu          sync.Mutex
			mode        = "look_only"
			step1Result = map[string]any{"targetInfos": []any{}}
			guardReply  = proxy.GuardSelfTestResult{
				Mode:         "look_only",
				AllowedCheck: true,
				BlockedCheck: false,
			}
		)
		mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/devtools/browser" {
				conn, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer conn.Close(websocket.StatusNormalClosure, "")
				for {
					_, data, err := conn.Read(context.Background())
					if err != nil {
						return
					}
					var req struct {
						ID int64 `json:"id"`
					}
					if err := json.Unmarshal(data, &req); err != nil {
						continue
					}
					mu.Lock()
					s1 := step1Result
					mu.Unlock()
					raw, _ := json.Marshal(map[string]any{"id": req.ID, "result": s1})
					_ = conn.Write(context.Background(), websocket.MessageText, raw)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/control/status":
				mu.Lock()
				curMode := mode
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"version":                   "0.2.0",
					"instance_id":               "ext-p2-5",
					"decision_instance_binding": true,
					"pid":                       os.Getppid(),
					"listen_addr":        r.Host,
					"browser":            "chrome",
					"upstream_connected": true,
					"locked":             false,
					"mode":               curMode,
					"readonly":           curMode == "look_only",
					"blocked_domains":    []string{"mail.google.com"},
				})
			case "/control/test-guard":
				mu.Lock()
				rep := guardReply
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(rep)
			default:
				http.NotFound(w, r)
			}
		}))
		defer mockCLI.Close()

		stateDir := t.TempDir()
		if err := server.WriteState(stateDir, server.RuntimeState{
			PID:          os.Getppid(),
			InstanceID:   "ext-p2-5",
			ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
			ControlToken: "ext-p2-5-tok",
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		ctrl := New(Options{StateDir: stateDir, HomeDir: t.TempDir()})
		_ = ctrl.Status(context.Background())

		// 1. BlockedCheck=false in Look Only -> MUST fail!
		res1, err1 := ctrl.TestGuard(context.Background())
		if err1 == nil || res1.BlockedCheck {
			t.Fatalf("expected error & BlockedCheck=false when block check failed in look_only, got err=%v res=%+v", err1, res1)
		}

		// 2. Unrelated denial reason ("session revoked") in Look Only -> MUST fail (P2 #4)!
		mu.Lock()
		guardReply = proxy.GuardSelfTestResult{
			Mode:         "look_only",
			AllowedCheck: true,
			BlockedCheck: true,
			DenyReason:   "session revoked",
		}
		mu.Unlock()
		res2, err2 := ctrl.TestGuard(context.Background())
		if err2 == nil || res2.BlockedCheck {
			t.Fatalf("expected error & BlockedCheck=false for unrelated session-revoked reason in look_only, got err=%v res=%+v", err2, res2)
		}

		// 3. Unrelated denial reason ("session revoked") in Safe Assist -> MUST fail (P2 #4)!
		mu.Lock()
		mode = "safe_assist"
		guardReply = proxy.GuardSelfTestResult{
			Mode:         "safe_assist",
			AllowedCheck: true,
			BlockedCheck: true,
			DenyReason:   "session revoked",
		}
		mu.Unlock()
		_ = ctrl.Status(context.Background())
		res3, err3 := ctrl.TestGuard(context.Background())
		if err3 == nil || res3.BlockedCheck {
			t.Fatalf("expected error & BlockedCheck=false for unrelated session-revoked reason in safe_assist, got err=%v res=%+v", err3, res3)
		}

		// 4. Malformed step 1 result (targetInfos: null) -> MUST fail (P2 #4)!
		mu.Lock()
		mode = "look_only"
		step1Result = map[string]any{"targetInfos": nil}
		guardReply = proxy.GuardSelfTestResult{
			InstanceID:     "ext-p2-5",
			Mode:           "look_only",
			AllowedCheck:   true,
			BlockedCheck:   true,
			TestedMethod:   "Runtime.evaluate",
			DenialCategory: proxy.GuardDenialReadOnlyMode,
			DenyReason:     "method Runtime.evaluate not permitted in read-only mode",
		}
		mu.Unlock()
		if _, err4 := ctrl.TestGuard(context.Background()); err4 == nil {
			t.Fatal("expected error when Target.getTargets returns {\"targetInfos\":null}")
		}

		// 5. R3 P2 #3: Typed denial mismatch, unrelated method, and negated reason MUST ALL FAIL!
		mu.Lock()
		step1Result = map[string]any{"targetInfos": []any{}}
		mu.Unlock()
		badReplies := []proxy.GuardSelfTestResult{
			{
				InstanceID:     "ext-p2-5",
				Mode:           "look_only",
				AllowedCheck:   true,
				BlockedCheck:   true,
				TestedMethod:   "Page.navigate",
				DenialCategory: proxy.GuardDenialReadOnlyMode,
				DenyReason:     "external Page.navigate blocked in read-only mode",
			},
			{
				InstanceID:     "ext-p2-5",
				Mode:           "look_only",
				AllowedCheck:   true,
				BlockedCheck:   true,
				TestedMethod:   "Runtime.evaluate",
				DenialCategory: proxy.GuardDenialReadOnlyMode,
				DenyReason:     "not blocked by read-only mode",
			},
			{
				InstanceID:     "ext-p2-5",
				Mode:           "look_only",
				AllowedCheck:   true,
				BlockedCheck:   true,
				TestedMethod:   "Runtime.evaluate",
				DenialCategory: proxy.GuardDenialDomainPolicy,
				DenyReason:     "method Runtime.evaluate not permitted in read-only mode",
			},
			{
				InstanceID:     "ext-p2-5",
				Mode:           "safe_assist",
				AllowedCheck:   true,
				BlockedCheck:   true,
				TestedMethod:   "Page.navigate",
				DenialCategory: proxy.GuardDenialDomainPolicy,
				DenyReason:     "not blocked by domain policy",
			},
		}
		for idx, bad := range badReplies {
			mu.Lock()
			mode = string(bad.Mode)
			guardReply = bad
			mu.Unlock()
			if resBad, errBad := ctrl.TestGuard(context.Background()); errBad == nil || resBad.BlockedCheck {
				t.Fatalf("bad reply #%d unexpectedly passed: err=%v res=%+v", idx, errBad, resBad)
			}
		}
	})
}

// --- Round 2 Review Regression Tests (P1 #1-#5 and P2 #1-#4) ---

func TestController_TestGuard_R2_P1_1_ModeChangeRaceZeroUpstreamMutation(t *testing.T) {
	var (
		upMu      sync.Mutex
		upMethods []string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"Browser": "Chrome/136.0"})
		case "/devtools/browser/up":
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close(websocket.StatusNormalClosure, "")
			for {
				_, data, err := conn.Read(context.Background())
				if err != nil {
					return
				}
				var req proxy.Message
				if err := json.Unmarshal(data, &req); err != nil {
					continue
				}
				upMu.Lock()
				upMethods = append(upMethods, req.Method)
				upMu.Unlock()
				var res any = map[string]any{"ok": true}
				if req.Method == "Target.getTargets" {
					res = map[string]any{"targetInfos": []proxy.TargetInfo{}}
				}
				resBytes, _ := json.Marshal(res)
				resp, _ := json.Marshal(proxy.Message{ID: req.ID, Result: resBytes, SessionID: req.SessionID})
				_ = conn.Write(context.Background(), websocket.MessageText, resp)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	// Start real external server in look_only mode.
	lookMode := policy.ModeLookOnly
	pol, err := policy.NewEngineWithMode(policy.Config{}, &lookMode, false, policy.ModeLookOnly, "")
	if err != nil {
		t.Fatal(err)
	}
	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL: "ws" + strings.TrimPrefix(upstream.URL, "http") + "/devtools/browser/up",
		Policy:        pol,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := prx.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer prx.Close()

	srv, err := server.New(server.Config{ListenAddr: "127.0.0.1:0", Proxy: prx})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	defer func() { _ = srv.Shutdown(context.Background()) }()

	stateDir := t.TempDir()
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   srv.InstanceID(),
		ListenAddr:   srv.Addr(),
		ControlToken: srv.ControlToken(),
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{StateDir: stateDir, HomeDir: t.TempDir()})
	st := ctrl.Status(context.Background())
	if !st.ManagedByCLI || st.ProtectionMode != ProtectionModeLookOnly {
		t.Fatalf("expected attached external CLI in look_only, got %+v", st)
	}

	// Simulate race: external CLI switches to ask_risky BEFORE controller's cached mode refreshes!
	modeReq, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/control/mode", strings.NewReader(`{"mode":"ask_risky"}`))
	modeReq.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	modeResp, err := http.DefaultClient.Do(modeReq)
	if err != nil {
		t.Fatal(err)
	}
	modeResp.Body.Close()
	if modeResp.StatusCode != http.StatusOK {
		t.Fatalf("switch external mode failed: %d", modeResp.StatusCode)
	}

	// Run TestGuard immediately while controller still has cached look_only!
	res, err := ctrl.TestGuard(context.Background())
	if err != nil {
		t.Fatalf("TestGuard during mode race failed: %v", err)
	}
	if res.Mode != ProtectionModeAskRisky || res.ApprovalID == "" {
		t.Fatalf("expected atomic ask_risky dry-run approval after mode race, got %+v", res)
	}

	// Approve with Allow Once and verify ZERO mutating commands reached upstream Chrome!
	if _, err := ctrl.DecideApproval(context.Background(), res.ApprovalID, "allow_once"); err != nil {
		t.Fatalf("DecideApproval failed: %v", err)
	}

	upMu.Lock()
	for _, m := range upMethods {
		if m == "Runtime.evaluate" || m == "Page.navigate" {
			upMu.Unlock()
			t.Fatalf("mode-change race sent real mutating command %q upstream! methods=%v", m, upMethods)
		}
	}
	upMu.Unlock()
}

func TestToolConfig_R2_P1_3_RefusesOccupiedCanonicalKeyAndAmbiguousPackageRunner(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})

	// 1. JSON canonical key chrome-devtools running unrelated python script -> MUST REFUSE!
	cursorPath := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cursorPath), 0o755); err != nil {
		t.Fatal(err)
	}
	occupiedJSON := `{"mcpServers":{"chrome-devtools":{"command":"python","args":["/opt/other.py"]}}}`
	if err := os.WriteFile(cursorPath, []byte(occupiedJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateInvalidConfig {
		t.Fatalf("expected invalid_config for occupied canonical JSON key running python, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse overwriting occupied canonical JSON key")
	}
	if after, _ := os.ReadFile(cursorPath); string(after) != occupiedJSON {
		t.Fatalf("occupied canonical JSON key was overwritten! got=%s", string(after))
	}

	// 2. TOML canonical key chrome_devtools running unrelated python script -> MUST REFUSE!
	codexPath := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(codexPath), 0o755); err != nil {
		t.Fatal(err)
	}
	occupiedTOML := "[mcp_servers.chrome_devtools]\ncommand = \"python\"\nargs = [\"/opt/other.py\"]\n"
	if err := os.WriteFile(codexPath, []byte(occupiedTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "codex"); st.State != ToolStateInvalidConfig {
		t.Fatalf("expected invalid_config for occupied canonical TOML key running python, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("codex"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse overwriting occupied canonical TOML key")
	}
	if after, _ := os.ReadFile(codexPath); string(after) != occupiedTOML {
		t.Fatalf("occupied canonical TOML key was overwritten! got=%s", string(after))
	}

	// 3. Ambiguous `npx --package=chrome-devtools-mcp some-other-server` in both JSON & TOML -> MUST REFUSE!
	ambigJSON := `{"mcpServers":{"custom":{"command":"npx","args":["--package=chrome-devtools-mcp","some-other-server"]}}}`
	if err := os.WriteFile(cursorPath, []byte(ambigJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateInvalidConfig {
		t.Fatalf("expected invalid_config for ambiguous --package runner in JSON, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse ambiguous --package runner in JSON")
	}

	ambigTOML := "[mcp_servers.custom]\ncommand = \"npx\"\nargs = [\"--package=chrome-devtools-mcp\", \"some-other-server\"]\n"
	if err := os.WriteFile(codexPath, []byte(ambigTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "codex"); st.State != ToolStateInvalidConfig {
		t.Fatalf("expected invalid_config for ambiguous --package runner in TOML, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("codex"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse ambiguous --package runner in TOML")
	}
}

func TestToolConfig_R2_P1_4_NpmExecDoubleDashDetectedUpdatedAndCountedInAmbiguity(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorPath := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cursorPath), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Single entry using `npm exec -- chrome-devtools-mcp --browserUrl http://127.0.0.1:9222`
	//    must be detected as needs_update and updated IN PLACE without leaving :9222 behind!
	npmExecJSON := `{
  "mcpServers": {
    "browser": {
      "command": "npm",
      "args": ["exec", "--", "chrome-devtools-mcp", "--browserUrl", "http://127.0.0.1:9222"]
    }
  }
}`
	if err := os.WriteFile(cursorPath, []byte(npmExecJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor")
	if st.State != ToolStateNeedsUpdate || st.DetectedURL != "http://127.0.0.1:9222" {
		t.Fatalf("expected npm exec -- chrome-devtools-mcp detected as needs_update (:9222), got %+v", st)
	}
	res, err := ctrl.AutoConnectTool("cursor")
	if err != nil {
		t.Fatalf("AutoConnectTool(cursor) failed: %v", err)
	}
	if findToolStatus(t, res.Statuses, "cursor").State != ToolStateConfigured {
		t.Fatalf("expected cursor configured after updating npm exec entry, got %+v", res.Statuses)
	}
	after, _ := os.ReadFile(cursorPath)
	if strings.Contains(string(after), "9222") {
		t.Fatalf("direct :9222 entry was left behind:\n%s", string(after))
	}
	parsed, err := parseStrictJSONObject(after)
	if err != nil {
		t.Fatal(err)
	}
	servers := parsed["mcpServers"].(map[string]any)
	if len(servers) != 1 || servers["browser"] == nil {
		t.Fatalf("expected browser key updated in place without duplicate entry, got %+v", servers)
	}

	// 2. When paired with another chrome-devtools entry, npm exec -- entry MUST count in ambiguity detection!
	competing := `{
  "mcpServers": {
    "browser": {"command":"npm","args":["exec","--","chrome-devtools-mcp","--browserUrl","http://127.0.0.1:9222"]},
    "chrome-devtools": {"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9333"]}
  }
}`
	if err := os.WriteFile(cursorPath, []byte(competing), 0o600); err != nil {
		t.Fatal(err)
	}
	if st2 := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st2.State != ToolStateInvalidConfig {
		t.Fatalf("expected competing npm exec + chrome-devtools entries flagged invalid_config, got %+v", st2)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse competing npm exec + chrome-devtools entries")
	}
}

func TestToolConfig_R2_P2_3_ConflictingBrowserURLFlagsNotConfigured(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})

	// JSON with 9333 followed by 9222 MUST report needs_update, NEVER configured!
	geminiPath := filepath.Join(home, ".gemini", "settings.json")
	if err := os.MkdirAll(filepath.Dir(geminiPath), 0o755); err != nil {
		t.Fatal(err)
	}
	conflictJSON := `{
  "mcpServers": {
    "chrome-devtools": {
      "command": "npx",
      "args": ["-y", "chrome-devtools-mcp@latest", "--browserUrl", "http://127.0.0.1:9333", "--browserUrl", "http://127.0.0.1:9222"]
    }
  }
}`
	if err := os.WriteFile(geminiPath, []byte(conflictJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	stJSON := findToolStatus(t, ctrl.GetToolStatuses(), "gemini")
	if stJSON.State != ToolStateNeedsUpdate || stJSON.DetectedURL != "" {
		t.Fatalf("conflicting --browserUrl flags in JSON must report needs_update (never configured), got %+v", stJSON)
	}

	// TOML with 9333 followed by --browser-url=9222 MUST report needs_update, NEVER configured!
	codexPath := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(codexPath), 0o755); err != nil {
		t.Fatal(err)
	}
	conflictTOML := `[mcp_servers.chrome_devtools]
command = "npx"
args = ["-y", "chrome-devtools-mcp@latest", "--browserUrl", "http://127.0.0.1:9333", "--browser-url=http://127.0.0.1:9222"]
`
	if err := os.WriteFile(codexPath, []byte(conflictTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	stTOML := findToolStatus(t, ctrl.GetToolStatuses(), "codex")
	if stTOML.State != ToolStateNeedsUpdate || stTOML.DetectedURL != "" {
		t.Fatalf("conflicting --browserUrl flags in TOML must report needs_update (never configured), got %+v", stTOML)
	}
}

// --- Round 3 Review Regression Tests (P1 #1-#4, P2 #3-#4) ---

func TestController_TestGuard_R3_P1_1_RejectsInstanceMismatchAndMissingApproval(t *testing.T) {
	var (
		mu              sync.Mutex
		statusInstance  = "inst_A"
		includeApproval = true
	)
	mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/devtools/browser" {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close(websocket.StatusNormalClosure, "")
			for {
				_, data, err := conn.Read(context.Background())
				if err != nil {
					return
				}
				var req struct {
					ID int64 `json:"id"`
				}
				if json.Unmarshal(data, &req) != nil {
					continue
				}
				raw, _ := json.Marshal(map[string]any{"id": req.ID, "result": map[string]any{"targetInfos": []any{}}})
				_ = conn.Write(context.Background(), websocket.MessageText, raw)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/control/status":
			mu.Lock()
			inst := statusInstance
			inc := includeApproval
			mu.Unlock()
			pending := []proxy.PendingApproval{}
			if inc {
				pending = append(pending, proxy.PendingApproval{ID: "apr_1", Domain: "real-site.example"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":                   "0.2.0",
				"instance_id":               inst,
				"decision_instance_binding": true,
				"pid":                       os.Getppid(),
				"listen_addr":        r.Host,
				"browser":            "chrome",
				"upstream_connected": true,
				"locked":             false,
				"mode":               "ask_risky",
				"pending_approvals":  pending,
			})
		case "/control/test-guard":
			// Simulate reconnect: /control/test-guard issued apr_1 on inst_A, then immediately
			// the refreshed /control/status comes from inst_B (or omits apr_1)!
			mu.Lock()
			statusInstance = "inst_B"
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(proxy.GuardSelfTestResult{
				InstanceID:   "inst_A",
				Mode:         "ask_risky",
				AllowedCheck: true,
				ApprovalID:   "apr_1",
				Approval:     &proxy.PendingApproval{ID: "apr_1", Domain: "guard-test.local", CanGrantSite: false, DryRun: true},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockCLI.Close()

	stateDir := t.TempDir()
	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "inst_A",
		ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
		ControlToken: "r3-p1-1-tok",
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{StateDir: stateDir, HomeDir: t.TempDir()})
	_ = ctrl.Status(context.Background())

	// 1. Cross-instance reconnect (inst_A -> inst_B) must return an error, NEVER nil + apr_1!
	if res, err := ctrl.TestGuard(context.Background()); err == nil || res.ApprovalID != "" {
		t.Fatalf("expected error on cross-instance reconnect during TestGuard, got err=%v res=%+v", err, res)
	}

	// 2. Same instance but missing approval_id in refreshed snapshot must return an error!
	mu.Lock()
	statusInstance = "inst_A"
	includeApproval = false
	mu.Unlock()
	_ = ctrl.Status(context.Background())
	// Re-point mock so status stays inst_A while omitting apr_1.
	mockCLI2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/devtools/browser" {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close(websocket.StatusNormalClosure, "")
			for {
				_, data, err := conn.Read(context.Background())
				if err != nil {
					return
				}
				var req struct {
					ID int64 `json:"id"`
				}
				if json.Unmarshal(data, &req) != nil {
					continue
				}
				raw, _ := json.Marshal(map[string]any{"id": req.ID, "result": map[string]any{"targetInfos": []any{}}})
				_ = conn.Write(context.Background(), websocket.MessageText, raw)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/control/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":                   "0.2.0",
				"instance_id":               "inst_A",
				"decision_instance_binding": true,
				"pid":                       os.Getppid(),
				"listen_addr":        r.Host,
				"browser":            "chrome",
				"upstream_connected": true,
				"locked":             false,
				"mode":               "ask_risky",
				"pending_approvals":  []proxy.PendingApproval{},
			})
		case "/control/test-guard":
			_ = json.NewEncoder(w).Encode(proxy.GuardSelfTestResult{
				InstanceID:   "inst_A",
				Mode:         "ask_risky",
				AllowedCheck: true,
				ApprovalID:   "apr_missing",
				Approval:     &proxy.PendingApproval{ID: "apr_missing", Domain: "guard-test.local", CanGrantSite: false, DryRun: true},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockCLI2.Close()

	stateDir2 := t.TempDir()
	_ = server.WriteState(stateDir2, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "inst_A",
		ListenAddr:   strings.TrimPrefix(mockCLI2.URL, "http://"),
		ControlToken: "r3-p1-1-tok2",
		StartedAt:    time.Now().UTC(),
	})
	ctrl2 := New(Options{StateDir: stateDir2, HomeDir: t.TempDir()})
	_ = ctrl2.Status(context.Background())
	if res, err := ctrl2.TestGuard(context.Background()); err == nil || res.ApprovalID != "" {
		t.Fatalf("expected error when approval_id is missing from refreshed snapshot, got err=%v res=%+v", err, res)
	}
}

func TestController_DecideApproval_R3_P1_2_RejectsMismatchedInstanceID(t *testing.T) {
	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{Browser: "chrome", WSURL: wsURL, HTTPBaseURL: httpURL}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	if _, err := ctrl.StartProxy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.SetProtectionMode(context.Background(), ProtectionModeAskRisky); err != nil {
		t.Fatal(err)
	}
	res, err := ctrl.TestGuard(context.Background())
	if err != nil || res.ApprovalID == "" || res.InstanceID == "" {
		t.Fatalf("TestGuard(ask_risky) failed: err=%v res=%+v", err, res)
	}

	// Wrong instance_id MUST be rejected and leave approval pending!
	snapWrong, errWrong := ctrl.DecideApproval(context.Background(), res.ApprovalID, "allow_once", "stale-previous-instance")
	if errWrong == nil {
		t.Fatal("expected DecideApproval to reject mismatched expectedInstanceID")
	}
	if len(snapWrong.PendingApprovals) != 1 || snapWrong.PendingApprovals[0].ID != res.ApprovalID {
		t.Fatalf("approval should remain pending after mismatched-instance rejection, got %+v", snapWrong.PendingApprovals)
	}

	// Matching instance_id succeeds cleanly!
	snapOK, errOK := ctrl.DecideApproval(context.Background(), res.ApprovalID, "allow_once", res.InstanceID)
	if errOK != nil {
		t.Fatalf("DecideApproval with matching instance_id failed: %v", errOK)
	}
	if len(snapOK.PendingApprovals) != 0 {
		t.Fatalf("expected approval resolved, got %+v", snapOK.PendingApprovals)
	}
}

func TestToolConfig_R3_P1_3_And_P1_4_StrictRunnerParsingAndCallForms(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorPath := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cursorPath), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. P1 #3: `npx --tag chrome-devtools-mcp other-server` under non-canonical key must NEVER hijack other-server!
	tagOther := `{
  "mcpServers": {
    "other": {
      "command": "npx",
      "args": ["--tag", "chrome-devtools-mcp", "other-server"]
    }
  }
}`
	if err := os.WriteFile(cursorPath, []byte(tagOther), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateNotConfigured {
		t.Fatalf("npx --tag chrome-devtools-mcp other-server must not match chrome-devtools-mcp, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err != nil {
		t.Fatalf("AutoConnectTool(cursor) failed: %v", err)
	}
	raw, _ := os.ReadFile(cursorPath)
	parsed, err := parseStrictJSONObject(raw)
	if err != nil {
		t.Fatal(err)
	}
	servers := parsed["mcpServers"].(map[string]any)
	otherEntry := servers["other"].(map[string]any)
	otherArgs, _ := extractStringSliceStrict(otherEntry["args"])
	if len(otherArgs) != 3 || otherArgs[2] != "other-server" {
		t.Fatalf("other-server was hijacked! got %+v", otherEntry)
	}
	if servers["chrome-devtools"] == nil {
		t.Fatalf("expected chrome-devtools added alongside preserved other-server, got %+v", servers)
	}

	// 2. P1 #3: Unknown runner flag with chrome-devtools-mcp in args -> refused for manual review (never hijacks)!
	unknownFlag := `{"mcpServers":{"other":{"command":"npx","args":["--unknown-opt","chrome-devtools-mcp","other-server"]}}}`
	if err := os.WriteFile(cursorPath, []byte(unknownFlag), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateInvalidConfig {
		t.Fatalf("unknown runner flag mentioning chrome-devtools-mcp must be flagged invalid_config, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse unknown runner flag mentioning chrome-devtools-mcp")
	}

	// 3. P1 #4: `npm --silent exec -- chrome-devtools-mcp --browserUrl http://127.0.0.1:9222` -> detected & updated IN PLACE!
	npmSilent := `{
  "mcpServers": {
    "browser": {
      "command": "npm",
      "args": ["--silent", "exec", "--", "chrome-devtools-mcp", "--browserUrl", "http://127.0.0.1:9222"]
    }
  }
}`
	if err := os.WriteFile(cursorPath, []byte(npmSilent), 0o600); err != nil {
		t.Fatal(err)
	}
	stSilent := findToolStatus(t, ctrl.GetToolStatuses(), "cursor")
	if stSilent.State != ToolStateNeedsUpdate || stSilent.DetectedURL != "http://127.0.0.1:9222" {
		t.Fatalf("expected npm --silent exec -- chrome-devtools-mcp detected as needs_update (:9222), got %+v", stSilent)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err != nil {
		t.Fatalf("AutoConnectTool(cursor) failed on npm --silent exec: %v", err)
	}
	rawSilent, _ := os.ReadFile(cursorPath)
	if strings.Contains(string(rawSilent), "9222") {
		t.Fatalf("direct :9222 entry was left behind:\n%s", string(rawSilent))
	}
	parsedSilent, _ := parseStrictJSONObject(rawSilent)
	if len(parsedSilent["mcpServers"].(map[string]any)) != 1 {
		t.Fatalf("expected in-place update without duplicate entry: %+v", parsedSilent["mcpServers"])
	}

	// 4. P1 #4: `npx --call "chrome-devtools-mcp --browserUrl http://127.0.0.1:9222"` -> flagged ambiguous/refused, NEVER adds duplicate!
	npxCall := `{
  "mcpServers": {
    "wrapped": {
      "command": "npx",
      "args": ["--call", "chrome-devtools-mcp --browserUrl http://127.0.0.1:9222"]
    }
  }
}`
	if err := os.WriteFile(cursorPath, []byte(npxCall), 0o600); err != nil {
		t.Fatal(err)
	}
	if stCall := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); stCall.State != ToolStateInvalidConfig {
		t.Fatalf("expected npx --call chrome-devtools-mcp flagged as invalid_config, got %+v", stCall)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse opaque npx --call chrome-devtools-mcp")
	}
	if afterCall, _ := os.ReadFile(cursorPath); string(afterCall) != npxCall {
		t.Fatalf("opaque npx --call file was modified: %s", string(afterCall))
	}
}

// --- Round 4 Review Regression Tests (P1.1-P1.4, P2.1) ---

func TestController_TestGuard_R4_P1_1_ConflictingApprovalIDAndDryRunMarker(t *testing.T) {
	var (
		mu          sync.Mutex
		guardResp   proxy.GuardSelfTestResult
		statusQueue []proxy.PendingApproval
	)
	mockCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/devtools/browser" {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close(websocket.StatusNormalClosure, "")
			for {
				_, data, err := conn.Read(context.Background())
				if err != nil {
					return
				}
				var req struct {
					ID int64 `json:"id"`
				}
				if json.Unmarshal(data, &req) != nil {
					continue
				}
				raw, _ := json.Marshal(map[string]any{"id": req.ID, "result": map[string]any{"targetInfos": []any{}}})
				_ = conn.Write(context.Background(), websocket.MessageText, raw)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/control/status":
			mu.Lock()
			q := append([]proxy.PendingApproval(nil), statusQueue...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":                   "0.2.0",
				"instance_id":               "inst_r4",
				"decision_instance_binding": true,
				"pid":                       os.Getppid(),
				"listen_addr":               r.Host,
				"browser":                   "chrome",
				"upstream_connected":        true,
				"locked":                    false,
				"mode":                      "ask_risky",
				"pending_approvals":         q,
			})
		case "/control/test-guard":
			mu.Lock()
			resp := guardResp
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockCLI.Close()

	stateDir := t.TempDir()
	_ = server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "inst_r4",
		ListenAddr:   strings.TrimPrefix(mockCLI.URL, "http://"),
		ControlToken: "r4-p1-1-tok",
		StartedAt:    time.Now().UTC(),
	})
	ctrl := New(Options{StateDir: stateDir, HomeDir: t.TempDir()})
	_ = ctrl.Status(context.Background())

	// 1. Conflicting top-level approval_id vs nested approval.id -> MUST REJECT!
	mu.Lock()
	guardResp = proxy.GuardSelfTestResult{
		InstanceID:   "inst_r4",
		Mode:         "ask_risky",
		AllowedCheck: true,
		ApprovalID:   "apr_outer",
		Approval:     &proxy.PendingApproval{ID: "apr_inner", Domain: "guard-test.local", DryRun: true},
	}
	statusQueue = []proxy.PendingApproval{{ID: "apr_outer", Domain: "guard-test.local", DryRun: true}}
	mu.Unlock()
	if res, err := ctrl.TestGuard(context.Background()); err == nil || res.ApprovalID != "" {
		t.Fatalf("expected error on conflicting approval_id vs approval.id, got err=%v res=%+v", err, res)
	}

	// 2. Status snapshot has matching ID but dry_run=false (a real CDP approval!) -> MUST REJECT!
	mu.Lock()
	guardResp = proxy.GuardSelfTestResult{
		InstanceID:   "inst_r4",
		Mode:         "ask_risky",
		AllowedCheck: true,
		ApprovalID:   "apr_real",
		Approval:     &proxy.PendingApproval{ID: "apr_real", Domain: "guard-test.local", DryRun: true},
	}
	statusQueue = []proxy.PendingApproval{{ID: "apr_real", Domain: "github.com", DryRun: false}}
	mu.Unlock()
	if res, err := ctrl.TestGuard(context.Background()); err == nil || res.ApprovalID != "" {
		t.Fatalf("expected error when refreshed snapshot approval has dry_run=false, got err=%v res=%+v", err, res)
	}
}

func TestController_DecideApproval_R4_P1_2_OlderCLILackingInstanceBindingFailsClosed(t *testing.T) {
	decideCalls := 0
	mockOldCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/control/status":
			// Older CLI omits decision_instance_binding!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            "0.2.0",
				"instance_id":        "old-cli-inst",
				"pid":                os.Getppid(),
				"listen_addr":        r.Host,
				"browser":            "chrome",
				"upstream_connected": true,
				"locked":             false,
				"mode":               "ask_risky",
				"pending_approvals":  []proxy.PendingApproval{{ID: "apr_1", Domain: "github.com"}},
			})
		case "/control/approvals/apr_1/decide":
			decideCalls++
			http.Error(w, `{"error":"unknown field instance_id"}`, http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOldCLI.Close()

	stateDir := t.TempDir()
	_ = server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "old-cli-inst",
		ListenAddr:   strings.TrimPrefix(mockOldCLI.URL, "http://"),
		ControlToken: "old-cli-tok",
		StartedAt:    time.Now().UTC(),
	})
	ctrl := New(Options{StateDir: stateDir, HomeDir: t.TempDir()})
	snap := ctrl.Status(context.Background())
	if !snap.ManagedByCLI || snap.DecisionInstanceBinding {
		t.Fatalf("expected ManagedByCLI=true and DecisionInstanceBinding=false, got %+v", snap)
	}

	_, err := ctrl.DecideApproval(context.Background(), "apr_1", "allow_once", "old-cli-inst")
	if !errors.Is(err, ErrExternalDecisionInstanceBindingUnsupported) {
		t.Fatalf("expected ErrExternalDecisionInstanceBindingUnsupported, got %v", err)
	}
	if decideCalls != 0 {
		t.Fatalf("must fail closed before calling /control/approvals/apr_1/decide, got %d calls", decideCalls)
	}
}

func TestToolConfig_R4_P1_3_P1_4_P2_1_CaseSensitiveFlagsNpmXSemverAndMissingDoubleDash(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorPath := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cursorPath), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. P1.3: `pnpm exec -F chrome-devtools-mcp some-other-server` (`-F` is case-sensitive `--filter`!)
	//    must NOT hijack `some-other-server`!
	pnpmFilter := `{
  "mcpServers": {
    "other": {
      "command": "pnpm",
      "args": ["exec", "-F", "chrome-devtools-mcp", "some-other-server"]
    }
  }
}`
	if err := os.WriteFile(cursorPath, []byte(pnpmFilter), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateNotConfigured {
		t.Fatalf("pnpm exec -F chrome-devtools-mcp some-other-server must not match chrome-devtools-mcp, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err != nil {
		t.Fatalf("AutoConnectTool(cursor) failed: %v", err)
	}
	rawPnpm, _ := os.ReadFile(cursorPath)
	parsedPnpm, err := parseStrictJSONObject(rawPnpm)
	if err != nil {
		t.Fatal(err)
	}
	serversPnpm := parsedPnpm["mcpServers"].(map[string]any)
	otherArgs, _ := extractStringSliceStrict(serversPnpm["other"].(map[string]any)["args"])
	if len(otherArgs) != 4 || otherArgs[3] != "some-other-server" {
		t.Fatalf("pnpm -F other server was hijacked! got %+v", otherArgs)
	}

	// 2. P1.4: `npm x -- chrome-devtools-mcp --browserUrl http://127.0.0.1:9222` detected & updated IN PLACE!
	npmX := `{
  "mcpServers": {
    "browser": {
      "command": "npm",
      "args": ["x", "--", "chrome-devtools-mcp", "--browserUrl", "http://127.0.0.1:9222"]
    }
  }
}`
	if err := os.WriteFile(cursorPath, []byte(npmX), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateNeedsUpdate || st.DetectedURL != "http://127.0.0.1:9222" {
		t.Fatalf("expected npm x -- chrome-devtools-mcp detected as needs_update (:9222), got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err != nil {
		t.Fatalf("AutoConnectTool failed on npm x --: %v", err)
	}
	if rawAfter, _ := os.ReadFile(cursorPath); strings.Contains(string(rawAfter), "9222") {
		t.Fatalf("direct :9222 entry left behind after npm x update:\n%s", string(rawAfter))
	}

	// 3. P1.4: Semver range `npx chrome-devtools-mcp@^0.13.0 --browserUrl http://127.0.0.1:9222` detected & updated IN PLACE!
	semverRange := `{
  "mcpServers": {
    "browser": {
      "command": "npx",
      "args": ["-y", "chrome-devtools-mcp@^0.13.0", "--browserUrl", "http://127.0.0.1:9222"]
    }
  }
}`
	if err := os.WriteFile(cursorPath, []byte(semverRange), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateNeedsUpdate || st.DetectedURL != "http://127.0.0.1:9222" {
		t.Fatalf("expected chrome-devtools-mcp@^0.13.0 detected as needs_update (:9222), got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err != nil {
		t.Fatalf("AutoConnectTool failed on semver range: %v", err)
	}
	if rawAfter, _ := os.ReadFile(cursorPath); strings.Contains(string(rawAfter), "9222") {
		t.Fatalf("direct :9222 entry left behind after semver range update:\n%s", string(rawAfter))
	}

	// 4. P1.4 catch-all invariant: wrapper `sh -c "chrome-devtools-mcp --browserUrl http://127.0.0.1:9222"`
	//    MUST be flagged invalid_config/manual review rather than adding a duplicate :9333!
	wrapper := `{"mcpServers":{"wrapped":{"command":"sh","args":["-c","chrome-devtools-mcp --browserUrl http://127.0.0.1:9222"]}}}`
	if err := os.WriteFile(cursorPath, []byte(wrapper), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateInvalidConfig {
		t.Fatalf("expected shell wrapper mentioning chrome-devtools-mcp flagged invalid_config, got %+v", st)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err == nil {
		t.Fatal("expected AutoConnectTool to refuse shell wrapper mentioning chrome-devtools-mcp")
	}

	// 5. P2.1: `npm exec chrome-devtools-mcp --browserUrl=http://127.0.0.1:9333` (MISSING `--`!)
	//    MUST classify as needs_update, NEVER configured!
	npmMissingDD := `{
  "mcpServers": {
    "chrome-devtools": {
      "command": "npm",
      "args": ["exec", "chrome-devtools-mcp", "--browserUrl=http://127.0.0.1:9333"]
    }
  }
}`
	if err := os.WriteFile(cursorPath, []byte(npmMissingDD), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateNeedsUpdate {
		t.Fatalf("npm exec without '--' before --browserUrl must be needs_update (never configured), got %+v", st)
	}

	// With `--` present, `npm exec -- chrome-devtools-mcp --browserUrl=http://127.0.0.1:9333` IS configured!
	npmWithDD := `{
  "mcpServers": {
    "chrome-devtools": {
      "command": "npm",
      "args": ["exec", "--", "chrome-devtools-mcp", "--browserUrl=http://127.0.0.1:9333"]
    }
  }
}`
	if err := os.WriteFile(cursorPath, []byte(npmWithDD), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateConfigured {
		t.Fatalf("npm exec with '--' before --browserUrl should be configured, got %+v", st)
	}
}

// --- Round 5 Review Regression Tests (P1.1-P1.3, P2.1) ---

func TestToolConfig_R5_P1_1_P1_2_NpxTFlagAndCatchAllMentions(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorPath := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cursorPath), 0o755); err != nil {
		t.Fatal(err)
	}

	ambiguousCases := []struct {
		name string
		json string
	}{
		{
			name: "npx_minus_t_unknown_flag",
			json: `{"mcpServers":{"other":{"command":"npx","args":["-t","some-other-server","chrome-devtools-mcp"]}}}`,
		},
		{
			name: "npm_global_call_before_exec",
			json: `{"mcpServers":{"wrapped":{"command":"npm","args":["--call=chrome-devtools-mcp --browserUrl http://127.0.0.1:9222","exec"]}}}`,
		},
		{
			name: "pnpm_exec_local_bin_path",
			json: `{"mcpServers":{"localbin":{"command":"pnpm","args":["exec","./node_modules/.bin/chrome-devtools-mcp","--browserUrl","http://127.0.0.1:9222"]}}}`,
		},
		{
			name: "node_package_path_segment",
			json: `{"mcpServers":{"directjs":{"command":"node","args":["node_modules/chrome-devtools-mcp/build/src/index.js","--browserUrl","http://127.0.0.1:9222"]}}}`,
		},
	}

	for _, tc := range ambiguousCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(cursorPath, []byte(tc.json), 0o600); err != nil {
				t.Fatal(err)
			}
			if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateInvalidConfig {
				t.Fatalf("%s: expected invalid_config (manual review), got %+v", tc.name, st)
			}
			if _, err := ctrl.AutoConnectTool("cursor"); err == nil {
				t.Fatalf("%s: expected AutoConnectTool to refuse ambiguous invocation", tc.name)
			}
			if after, _ := os.ReadFile(cursorPath); string(after) != tc.json {
				t.Fatalf("%s: file was modified! got=%s", tc.name, string(after))
			}
		})
	}

	// Known non-executable filter flag (`pnpm exec --filter=chrome-devtools-mcp some-other-server`) stays cleanly excluded!
	filterEq := `{"mcpServers":{"other":{"command":"pnpm","args":["exec","--filter=chrome-devtools-mcp","some-other-server"]}}}`
	if err := os.WriteFile(cursorPath, []byte(filterEq), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateNotConfigured {
		t.Fatalf("pnpm --filter=chrome-devtools-mcp other must stay not_configured, got %+v", st)
	}
}

func TestToolConfig_R5_P1_3_WindowsReplaceFile1177PartialFailureRecovery(t *testing.T) {
	t.Run("error_1177_restores_absent_target_from_displaced_file", func(t *testing.T) {
		dir := t.TempDir()
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()

		orig := []byte(`{"original":true}`)
		staged := []byte(`{"staged":true}`)
		if err := root.WriteFile("mcp.json", orig, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(".cdpproxy-tmp-1", staged, 0o600); err != nil {
			t.Fatal(err)
		}

		// Simulate Windows ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 (1177): target was already moved
		// to displaced backup, leaving target absent, while ReplaceFileW returned error 1177!
		ok, saveErr := commitExistingWithReplaceFile(
			root,
			"mcp.json",
			"~/.cursor/mcp.json",
			".cdpproxy-tmp-1",
			int64(len(orig)),
			sha256.Sum256(orig),
			sha256.Sum256(staged),
			func(targetName, replacementName, backupName string) error {
				if err := root.Rename(targetName, backupName); err != nil {
					return err
				}
				return errors.New("windows error 1177: ERROR_UNABLE_TO_MOVE_REPLACEMENT_2")
			},
			nil,
		)
		if ok || saveErr == nil || !strings.Contains(saveErr.Error(), "1177") {
			t.Fatalf("expected error 1177, got ok=%t err=%v", ok, saveErr)
		}
		// Original file MUST be restored intact at mcp.json!
		got, err := root.ReadFile("mcp.json")
		if err != nil || string(got) != string(orig) {
			t.Fatalf("expected mcp.json restored after 1177, err=%v got=%q", err, string(got))
		}
		// Staged temp should have been cleaned up.
		if fileExistsInRoot(root, ".cdpproxy-tmp-1") {
			t.Fatal("staged temp file was not cleaned up")
		}
	})

	t.Run("error_1177_with_concurrent_recreator_preserves_both_files_visibly", func(t *testing.T) {
		dir := t.TempDir()
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()

		orig := []byte(`{"original":true}`)
		staged := []byte(`{"staged":true}`)
		concurrentNew := []byte(`{"concurrent_recreator":true}`)
		if err := root.WriteFile("mcp.json", orig, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(".cdpproxy-tmp-2", staged, 0o600); err != nil {
			t.Fatal(err)
		}

		// Simulate 1177 where target moved to backup AND another process already created a new target!
		_, saveErr := commitExistingWithReplaceFile(
			root,
			"mcp.json",
			"~/.cursor/mcp.json",
			".cdpproxy-tmp-2",
			int64(len(orig)),
			sha256.Sum256(orig),
			sha256.Sum256(staged),
			func(targetName, replacementName, backupName string) error {
				if err := root.Rename(targetName, backupName); err != nil {
					return err
				}
				if err := root.WriteFile(targetName, concurrentNew, 0o600); err != nil {
					return err
				}
				return errors.New("windows error 1177: ERROR_UNABLE_TO_MOVE_REPLACEMENT_2")
			},
			nil,
		)
		if saveErr == nil || !strings.Contains(saveErr.Error(), ".cdpproxy-recovered-") {
			t.Fatalf("expected recovery path in error, got %v", saveErr)
		}
		gotLive, err := root.ReadFile("mcp.json")
		if err != nil || string(gotLive) != string(concurrentNew) {
			t.Fatalf("concurrent live file was overwritten! err=%v got=%q", err, string(gotLive))
		}
		matches, err := filepath.Glob(filepath.Join(dir, "mcp.json.cdpproxy-recovered-*"))
		if err != nil || len(matches) != 1 {
			t.Fatalf("expected 1 visible recovery file, err=%v matches=%v", err, matches)
		}
		gotRec, err := os.ReadFile(matches[0])
		if err != nil || string(gotRec) != string(orig) {
			t.Fatalf("displaced file content mismatch: err=%v got=%q", err, string(gotRec))
		}
	})
}

func TestController_TestGuard_R5_P2_1_LegacyExternalCLIFailsClosedBeforeEnqueue(t *testing.T) {
	testGuardCalls := 0
	mockLegacyCLI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/control/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            "0.2.0",
				"instance_id":        "legacy-cli-inst",
				"pid":                os.Getppid(),
				"listen_addr":        r.Host,
				"browser":            "chrome",
				"upstream_connected": true,
				"locked":             false,
				"mode":               "ask_risky",
			})
		case "/control/test-guard":
			testGuardCalls++
			_ = json.NewEncoder(w).Encode(proxy.GuardSelfTestResult{
				InstanceID:   "legacy-cli-inst",
				Mode:         "ask_risky",
				AllowedCheck: true,
				ApprovalID:   "apr_should_never_enqueue",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockLegacyCLI.Close()

	stateDir := t.TempDir()
	_ = server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getppid(),
		InstanceID:   "legacy-cli-inst",
		ListenAddr:   strings.TrimPrefix(mockLegacyCLI.URL, "http://"),
		ControlToken: "legacy-cli-tok",
		StartedAt:    time.Now().UTC(),
	})
	ctrl := New(Options{StateDir: stateDir, HomeDir: t.TempDir()})
	_ = ctrl.Status(context.Background())

	_, err := ctrl.TestGuard(context.Background())
	if !errors.Is(err, ErrExternalDecisionInstanceBindingUnsupported) {
		t.Fatalf("expected ErrExternalDecisionInstanceBindingUnsupported before enqueue, got %v", err)
	}
	if testGuardCalls != 0 {
		t.Fatalf("TestGuard called /control/test-guard %d times on legacy CLI (must fail closed before enqueue)", testGuardCalls)
	}
}

// --- Round 6 Review Regression Tests (P1.1, P1.2) ---

func TestToolConfig_R6_P1_1_P1_2_CaseSensitiveFlagsOpaqueShellAndBinSuffixes(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorPath := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cursorPath), 0o755); err != nil {
		t.Fatal(err)
	}

	ambiguousCases := []struct {
		name string
		json string
	}{
		{
			name: "npx_uppercase_TAG",
			json: `{"mcpServers":{"other":{"command":"npx","args":["--TAG","chrome-devtools-mcp","other-server"]}}}`,
		},
		{
			name: "npx_mixedcase_Registry",
			json: `{"mcpServers":{"other":{"command":"npx","args":["--Registry","some-other-server","chrome-devtools-mcp"]}}}`,
		},
		{
			name: "npm_call_subshell_parens",
			json: `{"mcpServers":{"wrapped":{"command":"npm","args":["--call=(chrome-devtools-mcp --browserUrl http://127.0.0.1:9222)","exec"]}}}`,
		},
		{
			name: "npm_call_multiline_newline",
			json: `{"mcpServers":{"wrapped":{"command":"npm","args":["--call=set -e\nchrome-devtools-mcp --browserUrl http://127.0.0.1:9222","exec"]}}}`,
		},
		{
			name: "pnpm_exec_cmd_suffix_bin_path",
			json: `{"mcpServers":{"localbin":{"command":"pnpm","args":["exec","./node_modules/.bin/chrome-devtools-mcp.cmd","--browserUrl","http://127.0.0.1:9222"]}}}`,
		},
	}

	for _, tc := range ambiguousCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(cursorPath, []byte(tc.json), 0o600); err != nil {
				t.Fatal(err)
			}
			if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateInvalidConfig {
				t.Fatalf("%s: expected invalid_config (manual review), got %+v", tc.name, st)
			}
			if _, err := ctrl.AutoConnectTool("cursor"); err == nil {
				t.Fatalf("%s: expected AutoConnectTool to refuse ambiguous invocation", tc.name)
			}
			if after, _ := os.ReadFile(cursorPath); string(after) != tc.json {
				t.Fatalf("%s: file was modified! got=%s", tc.name, string(after))
			}
		})
	}

	// Lowercase `--tag` and `-F` remain cleanly recognized non-executable exclusions.
	for _, okJSON := range []string{
		`{"mcpServers":{"other":{"command":"npx","args":["--tag","chrome-devtools-mcp","other-server"]}}}`,
		`{"mcpServers":{"other":{"command":"pnpm","args":["exec","-F","chrome-devtools-mcp","other-server"]}}}`,
	} {
		if err := os.WriteFile(cursorPath, []byte(okJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateNotConfigured {
			t.Fatalf("expected %s to remain not_configured, got %+v", okJSON, st)
		}
	}
}

// --- Round 7 Review Regression Tests (P1.1) ---

func TestToolConfig_R7_P1_1_ExactRawArgvTokensJSONAndTOML(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorPath := filepath.Join(home, ".cursor", "mcp.json")
	codexPath := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cursorPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(codexPath), 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		json string
		toml string
	}{
		{
			name: "npx_trailing_space_tag",
			json: `{"mcpServers":{"other":{"command":"npx","args":["--tag ","chrome-devtools-mcp","other-server"]}}}`,
			toml: "[mcp_servers.other]\ncommand = \"npx\"\nargs = [\"--tag \", \"chrome-devtools-mcp\", \"other-server\"]\n",
		},
		{
			name: "npx_trailing_space_registry",
			json: `{"mcpServers":{"other":{"command":"npx","args":["--registry ","https://example.invalid","chrome-devtools-mcp"]}}}`,
			toml: "[mcp_servers.other]\ncommand = \"npx\"\nargs = [\"--registry \", \"https://example.invalid\", \"chrome-devtools-mcp\"]\n",
		},
		{
			name: "pnpm_uppercase_EXEC_with_filter",
			json: `{"mcpServers":{"other":{"command":"pnpm","args":["EXEC","-F","chrome-devtools-mcp","other-server"]}}}`,
			toml: "[mcp_servers.other]\ncommand = \"pnpm\"\nargs = [\"EXEC\", \"-F\", \"chrome-devtools-mcp\", \"other-server\"]\n",
		},
		{
			name: "pnpm_uppercase_EXEC_direct_9222",
			json: `{"mcpServers":{"other":{"command":"pnpm","args":["EXEC","chrome-devtools-mcp","--browserUrl","http://127.0.0.1:9222"]}}}`,
			toml: "[mcp_servers.other]\ncommand = \"pnpm\"\nargs = [\"EXEC\", \"chrome-devtools-mcp\", \"--browserUrl\", \"http://127.0.0.1:9222\"]\n",
		},
	}

	for _, tc := range cases {
		t.Run("cursor_"+tc.name, func(t *testing.T) {
			if err := os.WriteFile(cursorPath, []byte(tc.json), 0o600); err != nil {
				t.Fatal(err)
			}
			if st := findToolStatus(t, ctrl.GetToolStatuses(), "cursor"); st.State != ToolStateInvalidConfig {
				t.Fatalf("cursor %s: expected invalid_config (manual review), got %+v", tc.name, st)
			}
			if _, err := ctrl.AutoConnectTool("cursor"); err == nil {
				t.Fatalf("cursor %s: expected AutoConnectTool to refuse non-exact raw argv token", tc.name)
			}
			if after, err := os.ReadFile(cursorPath); err != nil || string(after) != tc.json {
				t.Fatalf("cursor %s: file bytes changed! err=%v got=%q want=%q", tc.name, err, string(after), tc.json)
			}
		})

		t.Run("codex_"+tc.name, func(t *testing.T) {
			if err := os.WriteFile(codexPath, []byte(tc.toml), 0o600); err != nil {
				t.Fatal(err)
			}
			if st := findToolStatus(t, ctrl.GetToolStatuses(), "codex"); st.State != ToolStateInvalidConfig {
				t.Fatalf("codex %s: expected invalid_config (manual review), got %+v", tc.name, st)
			}
			if _, err := ctrl.AutoConnectTool("codex"); err == nil {
				t.Fatalf("codex %s: expected AutoConnectTool to refuse non-exact raw argv token", tc.name)
			}
			if after, err := os.ReadFile(codexPath); err != nil || string(after) != tc.toml {
				t.Fatalf("codex %s: file bytes changed! err=%v got=%q want=%q", tc.name, err, string(after), tc.toml)
			}
		})
	}
}
