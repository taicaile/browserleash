package controller

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestToolConfig_DisconnectJSONPreservesSubsequentUserEdits(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
	})

	geminiDir := filepath.Join(home, ".gemini")
	if err := os.MkdirAll(geminiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	geminiPath := filepath.Join(geminiDir, "settings.json")
	origJSON := `{
  "theme": "Default",
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
    }
  }
}
`
	if err := os.WriteFile(geminiPath, []byte(origJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Connect Gemini CLI.
	connRes, err := ctrl.AutoConnectTool("gemini")
	if err != nil {
		t.Fatalf("AutoConnectTool(gemini) failed: %v", err)
	}
	if findToolStatus(t, connRes.Statuses, "gemini").State != ToolStateConfigured {
		t.Fatalf("expected gemini configured, got %+v", connRes.Statuses)
	}

	// 2. User edits ANOTHER MCP server AND changes top-level theme AFTER connecting.
	rawAfterConnect, err := os.ReadFile(geminiPath)
	if err != nil {
		t.Fatal(err)
	}
	var edited map[string]any
	if err := json.Unmarshal(rawAfterConnect, &edited); err != nil {
		t.Fatal(err)
	}
	edited["theme"] = "Solarized"
	servers := edited["mcpServers"].(map[string]any)
	servers["github"] = map[string]any{
		"command": "npx",
		"args":    []string{"-y", "@modelcontextprotocol/server-github"},
	}
	editedBytes, err := json.MarshalIndent(edited, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(geminiPath, append(editedBytes, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Disconnect Gemini CLI -> removes ONLY chrome-devtools, preserving theme="Solarized", filesystem, AND github!
	discRes, err := ctrl.DisconnectTool("gemini")
	if err != nil {
		t.Fatalf("DisconnectTool(gemini) failed: %v", err)
	}
	if !discRes.RemovedEntry || discRes.RestoredPrevious || discRes.AlreadyDisconnected {
		t.Fatalf("expected RemovedEntry=true, got %+v", discRes)
	}
	if st := findToolStatus(t, discRes.Statuses, "gemini"); st.State != ToolStateNotConfigured || !st.Installed {
		t.Fatalf("expected gemini not_configured + installed after disconnect, got %+v", st)
	}

	afterBytes, err := os.ReadFile(geminiPath)
	if err != nil {
		t.Fatal(err)
	}
	var after map[string]any
	if err := json.Unmarshal(afterBytes, &after); err != nil {
		t.Fatalf("restored JSON invalid: %v\n%s", err, string(afterBytes))
	}
	if after["theme"] != "Solarized" {
		t.Fatalf("user theme edit was lost! got %v", after["theme"])
	}
	afterServers := after["mcpServers"].(map[string]any)
	if _, ok := afterServers["chrome-devtools"]; ok {
		t.Fatalf("chrome-devtools entry was not removed: %+v", afterServers)
	}
	if _, ok := afterServers["filesystem"]; !ok {
		t.Fatalf("original filesystem MCP server was lost: %+v", afterServers)
	}
	if _, ok := afterServers["github"]; !ok {
		t.Fatalf("user-added github MCP server was lost: %+v", afterServers)
	}
}

func TestToolConfig_DisconnectJSONRestoresExistingCustomChromeDevToolsAndPreservesOtherEdits(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
	})

	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")
	origCursor := `{
  "mcpServers": {
    "chrome-devtools": {
      "command": "pnpm",
      "args": ["dlx", "chrome-devtools-mcp@0.12.0", "--browserUrl", "http://127.0.0.1:9222", "--headless"],
      "env": {
        "DEBUG": "1"
      }
    },
    "postgres": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-postgres"]
    }
  }
}
`
	if err := os.WriteFile(cursorPath, []byte(origCursor), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Connect Cursor over existing custom chrome-devtools.
	if _, err := ctrl.AutoConnectTool("cursor"); err != nil {
		t.Fatalf("AutoConnectTool(cursor) failed: %v", err)
	}

	// 2. Idempotent second AutoConnectTool must NOT clobber original restore snapshot or backup!
	idemRes, err := ctrl.AutoConnectTool("cursor")
	if err != nil {
		t.Fatalf("second AutoConnectTool(cursor) failed: %v", err)
	}
	if idemRes.BackupCreated {
		t.Fatalf("expected idempotent connect not to rewrite backup, got %+v", idemRes)
	}

	// 3. User edits Cursor config after connecting to add linear MCP server.
	raw, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	var edited map[string]any
	if err := json.Unmarshal(raw, &edited); err != nil {
		t.Fatal(err)
	}
	servers := edited["mcpServers"].(map[string]any)
	servers["linear"] = map[string]any{"command": "npx", "args": []string{"-y", "@linear/mcp"}}
	editedBytes, _ := json.MarshalIndent(edited, "", "  ")
	if err := os.WriteFile(cursorPath, append(editedBytes, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Disconnect Cursor -> restores original pnpm dlx :9222 + env AND preserves linear + postgres!
	discRes, err := ctrl.DisconnectTool("cursor")
	if err != nil {
		t.Fatalf("DisconnectTool(cursor) failed: %v", err)
	}
	if !discRes.RestoredPrevious || discRes.RemovedEntry {
		t.Fatalf("expected RestoredPrevious=true, got %+v", discRes)
	}
	cursorSt := findToolStatus(t, discRes.Statuses, "cursor")
	if cursorSt.State != ToolStateNeedsUpdate || cursorSt.DetectedURL != "http://127.0.0.1:9222" {
		t.Fatalf("expected cursor restored to :9222 (needs_update), got %+v", cursorSt)
	}

	afterBytes, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	var after map[string]any
	if err := json.Unmarshal(afterBytes, &after); err != nil {
		t.Fatal(err)
	}
	afterServers := after["mcpServers"].(map[string]any)
	if _, ok := afterServers["linear"]; !ok {
		t.Fatalf("user-added linear server was lost: %+v", afterServers)
	}
	if _, ok := afterServers["postgres"]; !ok {
		t.Fatalf("existing postgres server was lost: %+v", afterServers)
	}
	cd := afterServers["chrome-devtools"].(map[string]any)
	if cd["command"] != "pnpm" {
		t.Fatalf("expected restored command=pnpm, got %v", cd["command"])
	}
	args, ok := extractStringSliceStrict(cd["args"])
	if !ok || len(args) != 5 || args[3] != "http://127.0.0.1:9222" || args[4] != "--headless" {
		t.Fatalf("expected original custom args restored, got %v", cd["args"])
	}
	envMap, _ := cd["env"].(map[string]any)
	if envMap["DEBUG"] != "1" {
		t.Fatalf("expected original env preserved, got %v", cd["env"])
	}

	// 5. Disconnecting again when already restored to :9222 MUST be an idempotent no-op (never wipes :9222!).
	idemDisc, err := ctrl.DisconnectTool("cursor")
	if err != nil {
		t.Fatalf("second DisconnectTool(cursor) failed: %v", err)
	}
	if !idemDisc.AlreadyDisconnected {
		t.Fatalf("expected AlreadyDisconnected=true on non-BrowserLeash entry, got %+v", idemDisc)
	}
	afterSecondBytes, _ := os.ReadFile(cursorPath)
	if string(afterSecondBytes) != string(afterBytes) {
		t.Fatalf("idempotent disconnect modified user's custom :9222 config!")
	}
}

func TestToolConfig_DisconnectFromEmptyCreatedConfig(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
	})

	// ~/.claude.json does not exist before Connect.
	if _, err := ctrl.AutoConnectTool("claude"); err != nil {
		t.Fatalf("AutoConnectTool(claude) failed: %v", err)
	}
	claudePath := filepath.Join(home, ".claude.json")
	if _, err := os.Stat(claudePath); err != nil {
		t.Fatalf("expected ~/.claude.json to exist: %v", err)
	}

	discRes, err := ctrl.DisconnectTool("claude")
	if err != nil {
		t.Fatalf("DisconnectTool(claude) failed: %v", err)
	}
	if !discRes.RemovedEntry {
		t.Fatalf("expected RemovedEntry=true, got %+v", discRes)
	}
	if st := findToolStatus(t, discRes.Statuses, "claude"); st.State != ToolStateNotConfigured {
		t.Fatalf("expected claude not_configured after disconnect, got %+v", st)
	}
	raw, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseStrictJSONObject(raw)
	if err != nil {
		t.Fatalf("expected valid JSON after disconnect from newly created file: %v (%q)", err, string(raw))
	}
	if _, hasServers := parsed["mcpServers"]; hasServers {
		t.Fatalf("expected empty auto-created mcpServers section to be cleaned up, got %+v", parsed)
	}
}

func TestToolConfig_DisconnectTOMLPreservesEditsAndRestoresCustomEntry(t *testing.T) {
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

	// Case A: Existing config WITHOUT chrome-devtools -> Connect -> user adds [mcp_servers.linear] -> Disconnect.
	origNoEntry := `# User Codex settings
model = "gpt-5.4"

[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
`
	if err := os.WriteFile(codexPath, []byte(origNoEntry), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AutoConnectTool("codex"); err != nil {
		t.Fatalf("AutoConnectTool(codex) failed: %v", err)
	}
	// User appends another MCP server after connecting.
	connectedBytes, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	withUserServer := string(connectedBytes) + "\n[mcp_servers.linear]\ncommand = \"npx\"\nargs = [\"-y\", \"@linear/mcp\"]\n"
	if err := os.WriteFile(codexPath, []byte(withUserServer), 0o600); err != nil {
		t.Fatal(err)
	}

	discA, err := ctrl.DisconnectTool("codex")
	if err != nil {
		t.Fatalf("DisconnectTool(codex) Case A failed: %v", err)
	}
	if !discA.RemovedEntry || findToolStatus(t, discA.Statuses, "codex").State != ToolStateNotConfigured {
		t.Fatalf("expected codex removed + not_configured, got %+v", discA)
	}
	afterA, _ := os.ReadFile(codexPath)
	strA := string(afterA)
	if strings.Contains(strA, "chrome_devtools") || strings.Contains(strA, "9333") {
		t.Fatalf("BrowserLeash entry still present after TOML disconnect:\n%s", strA)
	}
	if !strings.Contains(strA, "# User Codex settings") ||
		!strings.Contains(strA, "[mcp_servers.github]") ||
		!strings.Contains(strA, "[mcp_servers.linear]") {
		t.Fatalf("existing comments or user MCP servers were lost on TOML disconnect:\n%s", strA)
	}

	// Case B: Existing custom [mcp_servers.chrome-devtools] on :9222 with comments & sibling key -> Connect -> edit -> Disconnect.
	origCustom := `# Top comment
model = "gpt-5.4"

[mcp_servers.chrome-devtools]
# Keep section comment
startup_timeout_sec = 45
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
	if err := os.WriteFile(codexPath, []byte(origCustom), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AutoConnectTool("codex"); err != nil {
		t.Fatalf("AutoConnectTool(codex) Case B failed: %v", err)
	}
	connB, _ := os.ReadFile(codexPath)
	editedB := string(connB) + "\n[mcp_servers.sentry]\ncommand = \"npx\"\nargs = [\"-y\", \"@sentry/mcp\"]\n"
	if err := os.WriteFile(codexPath, []byte(editedB), 0o600); err != nil {
		t.Fatal(err)
	}

	discB, err := ctrl.DisconnectTool("codex")
	if err != nil {
		t.Fatalf("DisconnectTool(codex) Case B failed: %v", err)
	}
	if !discB.RestoredPrevious {
		t.Fatalf("expected RestoredPrevious=true for Case B, got %+v", discB)
	}
	stB := findToolStatus(t, discB.Statuses, "codex")
	if stB.State != ToolStateNeedsUpdate || stB.DetectedURL != "http://127.0.0.1:9222" {
		t.Fatalf("expected codex restored to :9222, got %+v", stB)
	}
	afterBBytes, _ := os.ReadFile(codexPath)
	strB := string(afterBBytes)
	if !strings.Contains(strB, "# Keep section comment") ||
		!strings.Contains(strB, "startup_timeout_sec = 45") ||
		!strings.Contains(strB, "http://127.0.0.1:9222") ||
		!strings.Contains(strB, "[mcp_servers.sentry]") ||
		strings.Contains(strB, "9333") {
		t.Fatalf("Case B surgical TOML restore failed:\n%s", strB)
	}

	// Case C: Inline table inside [mcp_servers] -> Connect -> Disconnect restores original inline table values!
	origInline := `[mcp_servers]
github = { command = "npx", args = ["-y", "@modelcontextprotocol/server-github"] }
chrome_devtools = { command = "npx", args = ["-y", "chrome-devtools-mcp@latest", "--browserUrl", "http://127.0.0.1:9222"], timeout = 20 }
`
	if err := os.WriteFile(codexPath, []byte(origInline), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AutoConnectTool("codex"); err != nil {
		t.Fatalf("AutoConnectTool(codex) inline table failed: %v", err)
	}
	discC, err := ctrl.DisconnectTool("codex")
	if err != nil {
		t.Fatalf("DisconnectTool(codex) inline table failed: %v", err)
	}
	if !discC.RestoredPrevious {
		t.Fatalf("expected RestoredPrevious=true for inline table, got %+v", discC)
	}
	afterCBytes, _ := os.ReadFile(codexPath)
	strC := string(afterCBytes)
	if !strings.Contains(strC, "timeout = 20") ||
		!strings.Contains(strC, "http://127.0.0.1:9222") ||
		!strings.Contains(strC, "@modelcontextprotocol/server-github") ||
		strings.Contains(strC, "9333") {
		t.Fatalf("inline table TOML restore failed:\n%s", strC)
	}
}

func TestToolConfig_DisconnectFallsBackToLegacyCDPProxyBackup(t *testing.T) {
	home := t.TempDir()
	// Fresh StateDir with NO tool_restore_state.json (simulates upgrade from older cdpproxy install).
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
	})

	geminiDir := filepath.Join(home, ".gemini")
	if err := os.MkdirAll(geminiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	geminiPath := filepath.Join(geminiDir, "settings.json")
	legacyBak := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9222"]}}}`
	currentLive := `{"theme":"Dark","mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9333"]},"added_later":{"command":"npx","args":["-y","some-server"]}}}`

	if err := os.WriteFile(geminiPath+".cdpproxy.bak", []byte(legacyBak), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(geminiPath, []byte(currentLive), 0o600); err != nil {
		t.Fatal(err)
	}

	discRes, err := ctrl.DisconnectTool("gemini")
	if err != nil {
		t.Fatalf("DisconnectTool with legacy .cdpproxy.bak failed: %v", err)
	}
	if !discRes.RestoredPrevious {
		t.Fatalf("expected RestoredPrevious=true from legacy .cdpproxy.bak, got %+v", discRes)
	}
	if st := findToolStatus(t, discRes.Statuses, "gemini"); st.State != ToolStateNeedsUpdate || st.DetectedURL != "http://127.0.0.1:9222" {
		t.Fatalf("expected restored :9222 from legacy backup, got %+v", st)
	}
	afterBytes, _ := os.ReadFile(geminiPath)
	var after map[string]any
	if err := json.Unmarshal(afterBytes, &after); err != nil {
		t.Fatal(err)
	}
	if after["theme"] != "Dark" {
		t.Fatalf("lost live theme edit during legacy backup restore: %+v", after)
	}
	if _, ok := after["mcpServers"].(map[string]any)["added_later"]; !ok {
		t.Fatalf("lost added_later server during legacy backup restore: %+v", after)
	}
}

func TestToolConfig_DisconnectMalformedAndSymlinkZeroDataLoss(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
	})

	// 1. Malformed JSON -> clear error, file untouched.
	geminiPath := filepath.Join(home, ".gemini", "settings.json")
	if err := os.MkdirAll(filepath.Dir(geminiPath), 0o755); err != nil {
		t.Fatal(err)
	}
	badJSON := `{"mcpServers": broken`
	if err := os.WriteFile(geminiPath, []byte(badJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.DisconnectTool("gemini"); err == nil {
		t.Fatal("expected DisconnectTool to refuse malformed JSON")
	}
	if got, _ := os.ReadFile(geminiPath); string(got) != badJSON {
		t.Fatalf("malformed JSON was modified: %q", string(got))
	}

	// 2. Malformed TOML -> clear error, file untouched.
	codexPath := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(codexPath), 0o755); err != nil {
		t.Fatal(err)
	}
	badTOML := "[broken\n"
	if err := os.WriteFile(codexPath, []byte(badTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.DisconnectTool("codex"); err == nil {
		t.Fatal("expected DisconnectTool to refuse malformed TOML")
	}
	if got, _ := os.ReadFile(codexPath); string(got) != badTOML {
		t.Fatalf("malformed TOML was modified: %q", string(got))
	}

	// 3. Disconnecting a tool whose config file doesn't exist is an idempotent no-op and never creates dirs/files.
	discMissing, err := ctrl.DisconnectTool("cursor")
	if err != nil || !discMissing.AlreadyDisconnected {
		t.Fatalf("expected AlreadyDisconnected no-op for missing cursor config, got res=%+v err=%v", discMissing, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".cursor")); !os.IsNotExist(err) {
		t.Fatalf("DisconnectTool must not create missing .cursor directory")
	}

	// 4. Symlink refusal on Unix.
	if runtime.GOOS != "windows" {
		target := filepath.Join(home, "outside.json")
		if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(home, ".cursor"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(home, ".cursor", "mcp.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := ctrl.DisconnectTool("cursor"); err == nil {
			t.Fatal("expected DisconnectTool to refuse symlink target")
		}
	}
}

func TestToolConfig_DisconnectAllToolsAtomicallyAndRaceFree(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
	})

	// Seed Gemini (empty), Cursor (custom :9222), Codex (sibling server), Claude Code (new file).
	if err := os.MkdirAll(filepath.Join(home, ".gemini"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".gemini", "settings.json"), []byte(`{"theme":"Light"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".cursor", "mcp.json"), []byte(`{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9222"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("model = \"gpt-5.4\"\n\n[mcp_servers.docs]\ncommand = \"npx\"\nargs = [\"-y\", \"docs-mcp\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"gemini", "cursor", "codex", "claude"} {
		if _, err := ctrl.AutoConnectTool(id); err != nil {
			t.Fatalf("AutoConnectTool(%s) failed: %v", id, err)
		}
	}
	if st := ctrl.GetToolStatuses(); st.ConfiguredCount != 4 {
		t.Fatalf("expected 4 configured tools, got %d", st.ConfiguredCount)
	}

	// DisconnectAllTools restores all 4 atomically and skips unconnected claude_desktop cleanly.
	allRes := ctrl.DisconnectAllTools()
	if len(allRes.Failed) != 0 {
		t.Fatalf("unexpected DisconnectAllTools failures: %+v", allRes.Failed)
	}
	if len(allRes.Restored) != 4 {
		t.Fatalf("expected 4 restored tools, got %+v", allRes)
	}
	if allRes.Statuses.ConfiguredCount != 0 {
		t.Fatalf("expected 0 configured tools after DisconnectAllTools, got %d", allRes.Statuses.ConfiguredCount)
	}
	if st := findToolStatus(t, allRes.Statuses, "cursor"); st.State != ToolStateNeedsUpdate || st.DetectedURL != "http://127.0.0.1:9222" {
		t.Fatalf("expected cursor restored to :9222, got %+v", st)
	}
	if st := findToolStatus(t, allRes.Statuses, "gemini"); st.State != ToolStateNotConfigured {
		t.Fatalf("expected gemini not_configured, got %+v", st)
	}
	if st := findToolStatus(t, allRes.Statuses, "codex"); st.State != ToolStateNotConfigured {
		t.Fatalf("expected codex not_configured, got %+v", st)
	}

	// Race stress test: concurrent connect/disconnect/probe cycles on the same tool stay race-free & valid JSON.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, _ = ctrl.AutoConnectTool("gemini")
		}()
		go func() {
			defer wg.Done()
			_, _ = ctrl.DisconnectTool("gemini")
		}()
		go func() {
			defer wg.Done()
			_ = ctrl.GetToolStatuses()
		}()
	}
	wg.Wait()

	finalRaw, err := os.ReadFile(filepath.Join(home, ".gemini", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	finalObj, err := parseStrictJSONObject(finalRaw)
	if err != nil {
		t.Fatalf("concurrent connect/disconnect produced invalid JSON: %v\n%s", err, string(finalRaw))
	}
	if finalObj["theme"] != "Light" {
		t.Fatalf("concurrent connect/disconnect lost theme key: %+v", finalObj)
	}
}

func TestToolConfig_P1_1_TOMLDeletePreservesNextSectionCommentsAndUnrelatedMultilineStrings(t *testing.T) {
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

	// Existing TOML with an unrelated server containing a multiline string with \n\n\n.
	orig := `model = "gpt-5.4"

[mcp_servers.notes]
command = "node"
args = ["""first paragraph


second paragraph"""]
`
	if err := os.WriteFile(codexPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AutoConnectTool("codex"); err != nil {
		t.Fatalf("AutoConnectTool(codex) failed: %v", err)
	}

	// User adds a commented following server right after [mcp_servers.chrome_devtools].
	connectedBytes, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	withNextCommented := string(connectedBytes) + "\n# Comment belonging to linear server\n[mcp_servers.linear]\ncommand = \"npx\"\nargs = [\"-y\", \"@linear/mcp\"]\n"
	if err := os.WriteFile(codexPath, []byte(withNextCommented), 0o600); err != nil {
		t.Fatal(err)
	}

	discRes, err := ctrl.DisconnectTool("codex")
	if err != nil {
		t.Fatalf("DisconnectTool(codex) failed: %v", err)
	}
	if !discRes.RemovedEntry {
		t.Fatalf("expected RemovedEntry=true, got %+v", discRes)
	}

	afterBytes, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterBytes)
	if strings.Contains(after, "chrome_devtools") {
		t.Fatalf("managed chrome_devtools section was not removed:\n%s", after)
	}
	if !strings.Contains(after, "# Comment belonging to linear server\n[mcp_servers.linear]") {
		t.Fatalf("leading comment before next server was deleted:\n%s", after)
	}
	if !strings.Contains(after, "\"\"\"first paragraph\n\n\nsecond paragraph\"\"\"") {
		t.Fatalf("unrelated multiline string with \\n\\n\\n was corrupted:\n%s", after)
	}
}

func TestToolConfig_P1_2_DisconnectRefusesUnmanagedCustomAlias(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
	})

	// 1. JSON custom alias manually pointing at :9333 with NO history and NO backup -> MUST refuse & preserve!
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")
	manualAliasJSON := `{"mcpServers":{"my-browser-alias":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9333"]}}}`
	if err := os.WriteFile(cursorPath, []byte(manualAliasJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.DisconnectTool("cursor"); err == nil {
		t.Fatal("expected DisconnectTool to refuse deleting unmanaged JSON custom alias")
	}
	if got, _ := os.ReadFile(cursorPath); string(got) != manualAliasJSON {
		t.Fatalf("unmanaged JSON custom alias was modified: %s", string(got))
	}

	// 2. TOML custom alias manually pointing at :9333 with NO history and NO backup -> MUST refuse & preserve!
	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	codexPath := filepath.Join(codexDir, "config.toml")
	manualAliasTOML := "[mcp_servers.my_custom_chrome]\ncommand = \"npx\"\nargs = [\"-y\", \"chrome-devtools-mcp@latest\", \"--browserUrl\", \"http://127.0.0.1:9333\"]\n"
	if err := os.WriteFile(codexPath, []byte(manualAliasTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.DisconnectTool("codex"); err == nil {
		t.Fatal("expected DisconnectTool to refuse deleting unmanaged TOML custom alias")
	}
	if got, _ := os.ReadFile(codexPath); string(got) != manualAliasTOML {
		t.Fatalf("unmanaged TOML custom alias was modified: %s", string(got))
	}

	// 3. Canonical key with manual custom flags (e.g. --headless) and NO history/backup -> MUST refuse!
	geminiDir := filepath.Join(home, ".gemini")
	if err := os.MkdirAll(geminiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	geminiPath := filepath.Join(geminiDir, "settings.json")
	manualCustomFlags := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9333","--headless"]}}}`
	if err := os.WriteFile(geminiPath, []byte(manualCustomFlags), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.DisconnectTool("gemini"); err == nil {
		t.Fatal("expected DisconnectTool to refuse deleting unmanaged canonical entry with custom flags")
	}
	if got, _ := os.ReadFile(geminiPath); string(got) != manualCustomFlags {
		t.Fatalf("unmanaged canonical entry with custom flags was modified: %s", string(got))
	}

	// 4. Conversely, a custom alias that BrowserLeash DID connect over (explicit ownership) IS restored cleanly!
	ownedAliasJSON := `{"mcpServers":{"my-browser-alias":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9222"]}}}`
	if err := os.WriteFile(cursorPath, []byte(ownedAliasJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err != nil {
		t.Fatalf("AutoConnectTool over existing custom alias failed: %v", err)
	}
	discOwned, err := ctrl.DisconnectTool("cursor")
	if err != nil || !discOwned.RestoredPrevious {
		t.Fatalf("expected BrowserLeash-managed custom alias to restore cleanly, got res=%+v err=%v", discOwned, err)
	}
	if got, _ := os.ReadFile(cursorPath); !strings.Contains(string(got), "127.0.0.1:9222") {
		t.Fatalf("expected managed custom alias restored to :9222, got %s", string(got))
	}
}

func TestToolConfig_P1_3_PortChangePreservesOriginalSnapshotOnDisconnectAndReconnect(t *testing.T) {
	home := t.TempDir()
	stateDir := t.TempDir()

	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")
	orig9222 := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9222"]}}}`
	if err := os.WriteFile(cursorPath, []byte(orig9222), 0o600); err != nil {
		t.Fatal(err)
	}

	ctrl9333 := New(Options{StateDir: stateDir, HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	ctrl9444 := New(Options{StateDir: stateDir, HomeDir: home, ListenAddr: "127.0.0.1:9444"})

	// A. Connect on :9333, then switch proxy to :9444, then Disconnect -> MUST restore :9222 (not skip :9333!).
	if _, err := ctrl9333.AutoConnectTool("cursor"); err != nil {
		t.Fatalf("Connect on :9333 failed: %v", err)
	}
	discAfterPortChange, err := ctrl9444.DisconnectTool("cursor")
	if err != nil {
		t.Fatalf("Disconnect on :9444 after connecting on :9333 failed: %v", err)
	}
	if discAfterPortChange.AlreadyDisconnected || !discAfterPortChange.RestoredPrevious {
		t.Fatalf("expected Disconnect after port change to restore :9222, got %+v", discAfterPortChange)
	}
	if got, _ := os.ReadFile(cursorPath); !strings.Contains(string(got), "127.0.0.1:9222") || strings.Contains(string(got), "9333") {
		t.Fatalf("expected :9222 restored after port change, got:\n%s", string(got))
	}

	// B. Connect on :9333, switch to :9444, Reconnect (Update to :9444), then Disconnect -> MUST STILL restore :9222!
	if _, err := ctrl9333.AutoConnectTool("cursor"); err != nil {
		t.Fatalf("Connect on :9333 failed: %v", err)
	}
	reconnRes, err := ctrl9444.AutoConnectTool("cursor")
	if err != nil {
		t.Fatalf("Reconnect on :9444 failed: %v", err)
	}
	if reconnRes.BackupCreated {
		t.Fatalf("port-migration reconnect must NOT overwrite original .browserleash.bak, got %+v", reconnRes)
	}
	if bak, _ := os.ReadFile(cursorPath + ".browserleash.bak"); !strings.Contains(string(bak), "127.0.0.1:9222") {
		t.Fatalf("original :9222 backup was clobbered during port change reconnect:\n%s", string(bak))
	}
	discAfterReconn, err := ctrl9444.DisconnectTool("cursor")
	if err != nil || !discAfterReconn.RestoredPrevious {
		t.Fatalf("Disconnect after port-change reconnect failed: res=%+v err=%v", discAfterReconn, err)
	}
	if got, _ := os.ReadFile(cursorPath); !strings.Contains(string(got), "127.0.0.1:9222") || strings.Contains(string(got), "9333") || strings.Contains(string(got), "9444") {
		t.Fatalf("expected original :9222 restored after :9333->:9444 reconnect, got:\n%s", string(got))
	}
}

func TestToolConfig_P1_4_MetadataWriteFailureAndNewerBackupReconciliation(t *testing.T) {
	// A. Unwritable / read-only stateDir fails closed BEFORE mutating user's config file!
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		home := t.TempDir()
		roStateDir := filepath.Join(t.TempDir(), "ro-state")
		if err := os.MkdirAll(roStateDir, 0o500); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(roStateDir, 0o700) }()

		geminiDir := filepath.Join(home, ".gemini")
		if err := os.MkdirAll(geminiDir, 0o755); err != nil {
			t.Fatal(err)
		}
		geminiPath := filepath.Join(geminiDir, "settings.json")
		orig := `{"theme":"Light"}`
		if err := os.WriteFile(geminiPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		ctrlRO := New(Options{StateDir: roStateDir, HomeDir: home, ListenAddr: "127.0.0.1:9333"})
		if _, err := ctrlRO.AutoConnectTool("gemini"); err == nil {
			t.Fatal("expected AutoConnectTool to fail closed when stateDir is read-only")
		}
		if got, _ := os.ReadFile(geminiPath); string(got) != orig {
			t.Fatalf("user config was mutated despite unwritable stateDir: %s", string(got))
		}
	}

	// B. Stale metadata (:9222) MUST NEVER override a newer valid .browserleash.bak (:9555)!
	home := t.TempDir()
	stateDir := t.TempDir()
	ctrl := New(Options{StateDir: stateDir, HomeDir: home, ListenAddr: "127.0.0.1:9333"})

	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")
	orig9222 := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9222"]}}}`
	if err := os.WriteFile(cursorPath, []byte(orig9222), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err != nil {
		t.Fatalf("Cycle 1 connect failed: %v", err)
	}

	// Backdate metadata UpdatedAtUnixNano & BackupModTimeNano to simulate stale Cycle 1 metadata,
	// and write a newer Cycle 2 .browserleash.bak with :9555!
	st, err := loadToolRestoreState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	st.Tools["cursor"].UpdatedAtUnixNano -= int64(5_000_000_000)
	st.Tools["cursor"].BackupModTimeNano -= int64(5_000_000_000)
	if err := saveToolRestoreState(stateDir, st); err != nil {
		t.Fatal(err)
	}

	newer9555 := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9555"]}}}`
	if err := os.WriteFile(cursorPath+".browserleash.bak", []byte(newer9555), 0o600); err != nil {
		t.Fatal(err)
	}

	discRes, err := ctrl.DisconnectTool("cursor")
	if err != nil || !discRes.RestoredPrevious {
		t.Fatalf("DisconnectTool with fresher backup failed: res=%+v err=%v", discRes, err)
	}
	if got, _ := os.ReadFile(cursorPath); !strings.Contains(string(got), "127.0.0.1:9555") || strings.Contains(string(got), "9222") {
		t.Fatalf("stale metadata (:9222) overrode newer backup (:9555)! got:\n%s", string(got))
	}
}

func TestToolConfig_P2_6_SelfReferencingBrowserLeashBakFallsThroughToLegacyCDPProxyBak(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
	})

	geminiDir := filepath.Join(home, ".gemini")
	if err := os.MkdirAll(geminiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	geminiPath := filepath.Join(geminiDir, "settings.json")
	live9333 := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9333"]}}}`
	legacy9222 := `{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9222"]}}}`

	// .browserleash.bak is self-referencing (:9333), while .cdpproxy.bak holds valid original :9222!
	if err := os.WriteFile(geminiPath, []byte(live9333), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(geminiPath+".browserleash.bak", []byte(live9333), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(geminiPath+".cdpproxy.bak", []byte(legacy9222), 0o600); err != nil {
		t.Fatal(err)
	}

	discRes, err := ctrl.DisconnectTool("gemini")
	if err != nil {
		t.Fatalf("DisconnectTool failed: %v", err)
	}
	if !discRes.RestoredPrevious || discRes.RemovedEntry {
		t.Fatalf("expected fallthrough to legacy .cdpproxy.bak (RestoredPrevious=true), got %+v", discRes)
	}
	if got, _ := os.ReadFile(geminiPath); !strings.Contains(string(got), "127.0.0.1:9222") {
		t.Fatalf("expected :9222 restored from .cdpproxy.bak, got:\n%s", string(got))
	}
}

func TestToolConfig_P2_7_JSONDisconnectPreservesFormattingKeyOrderEscapesAndRawBytes(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{
		StateDir:   t.TempDir(),
		HomeDir:    home,
		ListenAddr: "127.0.0.1:9333",
	})

	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")

	// Build a raw JSON file with 4-space indentation, reverse key order ("zeta" before "alpha"),
	// explicit JSON escapes (\/ and \u0026), AND a raw non-UTF-8 byte (0xff) in an unrelated value.
	rawPrefix := append(
		[]byte("{\n    \"zeta\": \"https:\\/\\/example.com\\/a\\u0026b\",\n    \"raw_bytes\": \"keep-"),
		0xff,
	)
	rawPrefix = append(rawPrefix, []byte("-byte\",\n    \"alpha\": 1,\n    \"mcpServers\": {\n        \"other\": {\n            \"command\": \"node\",\n            \"args\": [\"server.js\"]\n        },\n        \"chrome-devtools\": {\n            \"command\": \"npx\",\n            \"args\": [\"-y\", \"chrome-devtools-mcp@latest\", \"--browserUrl\", \"http://127.0.0.1:9333\"]\n        }\n    }\n}\n")...)
	rawBackup := []byte("{\n    \"mcpServers\": {\n        \"chrome-devtools\": {\n            \"command\": \"pnpm\",\n            \"args\": [\"dlx\", \"chrome-devtools-mcp@latest\", \"--browserUrl\", \"http://127.0.0.1:9222\"]\n        }\n    }\n}\n")

	// Case 1: Surgical restore over existing custom entry preserves every byte outside chrome-devtools!
	if err := os.WriteFile(cursorPath, rawPrefix, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cursorPath+".browserleash.bak", rawBackup, 0o600); err != nil {
		t.Fatal(err)
	}
	disc1, err := ctrl.DisconnectTool("cursor")
	if err != nil || !disc1.RestoredPrevious {
		t.Fatalf("Case 1 DisconnectTool failed: res=%+v err=%v", disc1, err)
	}
	out1, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out1), `"zeta": "https:\/\/example.com\/a\u0026b"`) {
		t.Fatalf("JSON escapes or 4-space indentation were altered:\n%s", string(out1))
	}
	if strings.Index(string(out1), `"zeta"`) > strings.Index(string(out1), `"alpha"`) {
		t.Fatalf("JSON key order was re-sorted:\n%s", string(out1))
	}
	if !strings.Contains(string(out1), string([]byte{'k', 'e', 'e', 'p', '-', 0xff, '-', 'b', 'y', 't', 'e'})) {
		t.Fatalf("raw 0xff byte in unrelated string was replaced (e.g. with U+FFFD): %x", out1)
	}
	if !strings.Contains(string(out1), `"pnpm"`) || !strings.Contains(string(out1), `127.0.0.1:9222`) {
		t.Fatalf("chrome-devtools entry was not restored:\n%s", string(out1))
	}

	// Case 2: Surgical removal of BrowserLeash entry ALSO preserves every byte outside chrome-devtools!
	// Establish fresh ownership instead of asking Disconnect to delete
	// a manually recreated entry after the preceding disconnect.
	withoutServer, err := patchJSONMCPServerDeleteLossless(rawPrefix, "chrome-devtools", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cursorPath, withoutServer, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AutoConnectTool("cursor"); err != nil {
		t.Fatal(err)
	}
	disc2, err := ctrl.DisconnectTool("cursor")
	if err != nil || !disc2.RemovedEntry {
		t.Fatalf("Case 2 DisconnectTool failed: res=%+v err=%v", disc2, err)
	}
	out2, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out2), "chrome-devtools") {
		t.Fatalf("chrome-devtools was not removed:\n%s", string(out2))
	}
	if !strings.Contains(string(out2), `"zeta": "https:\/\/example.com\/a\u0026b"`) {
		t.Fatalf("JSON escapes or indentation were altered on removal:\n%s", string(out2))
	}
	if !strings.Contains(string(out2), string([]byte{'k', 'e', 'e', 'p', '-', 0xff, '-', 'b', 'y', 't', 'e'})) {
		t.Fatalf("raw 0xff byte in unrelated string was replaced on removal: %x", out2)
	}
}

func TestToolConfig_P2_8_TOMLRestorePreservesCommentsOnCommandArgsAndOmitsInlineArgs(t *testing.T) {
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

	// A. Quoted table header with inline comments on command & args -> preserved across Connect + Disconnect!
	quotedOrig := `[mcp_servers."chrome-devtools"]
command = "pnpm" # custom runner comment
args = ["dlx", "chrome-devtools-mcp@latest", "--browserUrl", "http://127.0.0.1:9222"] # custom args comment
`
	if err := os.WriteFile(codexPath, []byte(quotedOrig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AutoConnectTool("codex"); err != nil {
		t.Fatalf("AutoConnectTool(codex) quoted table failed: %v", err)
	}
	discA, err := ctrl.DisconnectTool("codex")
	if err != nil || !discA.RestoredPrevious {
		t.Fatalf("DisconnectTool(codex) quoted table failed: res=%+v err=%v", discA, err)
	}
	gotA, _ := os.ReadFile(codexPath)
	if string(gotA) != quotedOrig {
		t.Fatalf("quoted table comments/formatting not preserved verbatim:\ngot:\n%s\nwant:\n%s", string(gotA), quotedOrig)
	}

	// B. Inline table that originally omitted `args` -> Connect adds args -> Disconnect MUST remove `args` (NO `args = []`)!
	inlineNoArgs := `[mcp_servers]
chrome_devtools = { command = "chrome-devtools-mcp", timeout = 20 }
`
	if err := os.WriteFile(codexPath, []byte(inlineNoArgs), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AutoConnectTool("codex"); err != nil {
		t.Fatalf("AutoConnectTool(codex) inline without args failed: %v", err)
	}
	discB, err := ctrl.DisconnectTool("codex")
	if err != nil || !discB.RestoredPrevious {
		t.Fatalf("DisconnectTool(codex) inline without args failed: res=%+v err=%v", discB, err)
	}
	gotBBytes, _ := os.ReadFile(codexPath)
	gotB := string(gotBBytes)
	if strings.Contains(gotB, "args") {
		t.Fatalf("inline table restore erroneously left/inserted args field:\n%s", gotB)
	}
	if !strings.Contains(gotB, `command = "chrome-devtools-mcp"`) || !strings.Contains(gotB, `timeout = 20`) {
		t.Fatalf("inline table original command/timeout lost:\n%s", gotB)
	}
}
