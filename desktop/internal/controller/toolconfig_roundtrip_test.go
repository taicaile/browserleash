package controller

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type restoreFixture struct {
	*testing.T
	*Controller
	tool, path, state string
}

func newRestoreFixture(t *testing.T, tool string) restoreFixture {
	t.Helper()
	home, state := t.TempDir(), t.TempDir()
	path := resolveToolTarget(tool, home).absPath
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	return restoreFixture{t, New(Options{HomeDir: home, StateDir: state, ListenAddr: "127.0.0.1:9333"}), tool, path, toolRestoreStatePath(state)}
}

func (f restoreFixture) switchPort() restoreFixture {
	f.Controller = New(Options{HomeDir: f.opts.HomeDir, StateDir: f.opts.StateDir, ListenAddr: "127.0.0.1:9444"})
	return f
}

func (f restoreFixture) write(path, data string) {
	f.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		f.Fatal(err)
	}
}

func (f restoreFixture) read(path string) string {
	f.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	return string(data)
}

func (f restoreFixture) connect() {
	f.Helper()
	if _, err := f.AutoConnectTool(f.tool); err != nil {
		f.Fatal(err)
	}
}

func (f restoreFixture) disconnect() {
	f.Helper()
	if _, err := f.DisconnectTool(f.tool); err != nil {
		f.Fatal(err)
	}
}

func (f restoreFixture) expectLive(want string) {
	f.Helper()
	if got := f.read(f.path); got != want {
		f.Fatalf("expected %.400q, got %.400q", want, got)
	}
}

func cursorJSON(port int) string {
	return fmt.Sprintf(`{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:%d"]}}}`, port)
}

func TestCodexDisconnectOverlappingSubtables(t *testing.T) {
	for _, gap := range []string{"", "\n", "\n\n", "\r\n\r\n", "  \n\t\n"} {
		t.Run(fmt.Sprintf("%q", gap), func(t *testing.T) {
			f := newRestoreFixture(t, "codex")
			f.connect()
			f.write(f.path, f.read(f.path)+gap+"[mcp_servers.chrome_devtools.env]\nX=\"a\"\n")
			edited := f.read(f.path)
			if _, err := f.DisconnectTool(f.tool); err == nil {
				t.Fatal("deleting an added subtable would lose user settings")
			}
			f.expectLive(edited)
		})
	}
}

func TestRetainedBackupCannotClaimManualConfig(t *testing.T) {
	for _, key := range []string{"alias", "chrome-devtools"} {
		t.Run(key, func(t *testing.T) {
			f := newRestoreFixture(t, "cursor")
			original := strings.Replace(cursorJSON(9222), "chrome-devtools", key, 1)
			f.write(f.path, original)
			f.connect()
			f.disconnect()
			f.expectLive(original)
			backup := original
			if key == "chrome-devtools" {
				backup = "{}"
			}
			f.write(f.path+".browserleash.bak", backup)
			manual := strings.Replace(strings.Replace(original, "9222", "9333", 1), `"]`, `","--headless"]`, 1)
			f.write(f.path, manual)
			_, _ = f.DisconnectTool(f.tool)
			f.expectLive(manual)
		})
	}
}

func TestPortUpdateOntoOriginalBaseline(t *testing.T) {
	for _, tool := range []string{"cursor", "codex"} {
		t.Run(tool, func(t *testing.T) {
			f := newRestoreFixture(t, tool)
			original := cursorJSON(9444)
			if tool == "codex" {
				original = "[mcp_servers.chrome_devtools]\ncommand = \"npx\"\nargs = [\"-y\", \"chrome-devtools-mcp@latest\", \"--browserUrl\", \"http://127.0.0.1:9444\"]\n"
			}
			f.write(f.path, original)
			f.connect()
			f = f.switchPort()
			st := findToolStatus(t, f.GetToolStatuses(), tool)
			if !st.ManagedByBrowserLeash || st.State != ToolStateNeedsUpdate {
				t.Fatalf("missing stale-port ownership %+v", st)
			}
			f.connect()
			if f.read(f.path+".browserleash.bak") != original {
				t.Fatal("overwrote baseline")
			}
			f.disconnect()
			f.expectLive(original)
			f.disconnect()
			f.expectLive(original)
		})
	}
}

func TestDisconnectDamagedBackupRecovery(t *testing.T) {
	for _, source := range []string{"metadata", "legacy", "none"} {
		for _, bad := range []string{"", "{"} {
			t.Run(fmt.Sprintf("%s/%q", source, bad), func(t *testing.T) {
				f := newRestoreFixture(t, "cursor")
				f.write(f.path, cursorJSON(9222))
				f.connect()
				f.write(f.path+".browserleash.bak", bad)
				if source != "metadata" {
					if err := os.Remove(f.state); err != nil {
						t.Fatal(err)
					}
				}
				if source == "legacy" {
					f.write(f.path+".cdpproxy.bak", cursorJSON(9222))
				}
				if source == "none" {
					if _, err := f.DisconnectTool(f.tool); err == nil {
						t.Error("accepted damaged backup")
					}
					f.expectLive(cursorJSON(9333))
				} else {
					f.disconnect()
					f.expectLive(cursorJSON(9222))
				}
			})
		}
	}
}

func TestCorruptStateBlocksDisconnectAndQuit(t *testing.T) {
	for _, bad := range []string{"{", "", "null", "{}", `{"version":1,"tools":{"cursor":{}}}`} {
		t.Run(bad, func(t *testing.T) {
			f := newRestoreFixture(t, "cursor")
			f.write(f.path, cursorJSON(9222))
			f.connect()
			if err := os.Remove(f.path + ".browserleash.bak"); err != nil {
				t.Fatal(err)
			}
			f.write(f.state, bad)
			if _, err := f.DisconnectTool(f.tool); err == nil {
				t.Error("accepted corrupt state")
			}
			f.expectLive(cursorJSON(9333))
			f = f.switchPort()
			if res := f.DisconnectAllToolsForQuit(); len(res.Failed) == 0 || f.ToolMutationsLocked() {
				t.Errorf("quit accepted corrupt state: %+v", res)
			}
			f.expectLive(cursorJSON(9333))
		})
	}
}

func TestDisconnectNeverRestoresDeletedCredentials(t *testing.T) {
	f := newRestoreFixture(t, "cursor")
	env := `"env":{"TOKEN":"obsolete"},`
	f.write(f.path, strings.Replace(cursorJSON(9222), `"command"`, env+`"command"`, 1))
	f.connect()
	if strings.Contains(f.read(f.state), "obsolete") {
		t.Fatal("stored unrelated credentials")
	}
	f.write(f.path, strings.Replace(f.read(f.path), env, `"timeout":5,`, 1))
	f.disconnect()
	f.expectLive(strings.Replace(cursorJSON(9222), `"command"`, `"timeout":5,"command"`, 1))
}

func TestLegacyUpdateKeepsOriginalBackup(t *testing.T) {
	f := newRestoreFixture(t, "cursor").switchPort()
	f.write(f.path, cursorJSON(9333))
	f.write(f.path+".cdpproxy.bak", cursorJSON(9222))
	f.connect()
	f.expectLive(cursorJSON(9444))
	f.disconnect()
	f.expectLive(cursorJSON(9222))
}

func TestLargeEntryDoesNotPoisonRestoreState(t *testing.T) {
	f := newRestoreFixture(t, "cursor")
	original := strings.Replace(cursorJSON(9222), `"command"`, `"blob":"`+strings.Repeat("x", 2<<20)+`","command"`, 1)
	f.write(f.path, original)
	f.connect()
	if len(f.read(f.state)) > 4096 {
		t.Fatal("metadata contains unrelated blob")
	}
	f.connect()
	f.disconnect()
	f.expectLive(original)
	oversized := strings.Replace(cursorJSON(9222), `"]`, `","`+strings.Repeat("a", 2<<20)+`"]`, 1)
	f.write(f.path, oversized)
	if _, err := f.AutoConnectTool(f.tool); err == nil {
		t.Fatal("accepted oversized managed args")
	}
	f.expectLive(oversized)
}

func TestInlineCodexMultilineArgsCommentRoundTrip(t *testing.T) {
	f := newRestoreFixture(t, "codex")
	original := `[mcp_servers]
chrome_devtools = { command = "npx", args = [
 "-y", # keep
 "chrome-devtools-mcp@latest", "--browserUrl", "http://127.0.0.1:9222",
] }
`
	f.write(f.path, original)
	f.connect()
	f.disconnect()
	f.expectLive(original)
}

func TestCompactJSONConnectDisconnectRoundTrip(t *testing.T) {
	const prefix = `{"zeta":"\u0026","alpha":1`
	for _, tail := range []string{"}", `,"mcpServers":{}}`, "," + cursorJSON(9222)[1:]} {
		f := newRestoreFixture(t, "cursor")
		f.write(f.path, prefix+tail)
		f.connect()
		if got := f.read(f.path); !strings.HasPrefix(got, prefix) || strings.Contains(got, "\n") {
			t.Fatalf("reformatted: %s", got)
		}
		f.disconnect()
		f.expectLive(prefix + tail)
	}
}

func TestQuitSkipsReadOnlyAbsentTool(t *testing.T) {
	f := newRestoreFixture(t, "cursor")
	dir := filepath.Dir(f.path)
	if err := os.Chmod(dir, 0555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if res := f.DisconnectAllToolsForQuit(); len(res.Failed) != 0 || !f.ToolMutationsLocked() {
		t.Fatalf("quit blocked by absent config: %+v", res)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("expected untouched directory, got %v, %v", entries, err)
	}
}

func TestEmptyBackupDoesNotOwnCanonicalEntry(t *testing.T) {
	f := newRestoreFixture(t, "cursor")
	manual := strings.Replace(cursorJSON(9333), `"command"`, `"env":{"X":"keep"},"command"`, 1)
	f.write(f.path, manual)
	f.write(f.path+".browserleash.bak", "{}")
	if _, err := f.DisconnectTool(f.tool); err == nil {
		t.Fatal("empty backup should not authorize deletion")
	}
	f.expectLive(manual)
}

func TestDisconnectRefusesReplacedManagedInvocation(t *testing.T) {
	f := newRestoreFixture(t, "cursor")
	f.write(f.path, cursorJSON(9222))
	f.connect()
	manual := strings.Replace(cursorJSON(9333), `"]`, `","--headless"]`, 1)
	f.write(f.path, manual)
	if _, err := f.DisconnectTool(f.tool); err == nil {
		t.Fatal("expected to preserve manually changed invocation")
	}
	f.expectLive(manual)
}

func TestDisconnectedManualEntrySurvivesRestoreQuit(t *testing.T) {
	for _, tool := range []string{"cursor", "codex"} {
		t.Run(tool, func(t *testing.T) {
			f := newRestoreFixture(t, tool)
			f.connect()
			managed := f.read(f.path)
			f.disconnect()
			if _, err := os.Stat(f.path + ".browserleash.bak"); !os.IsNotExist(err) {
				t.Fatal("expected no backup")
			}
			manual := strings.Replace(managed, `"command"`, `"env":{"X":"keep"},"command"`, 1)
			if tool == "codex" {
				manual = managed + "\n[mcp_servers.chrome_devtools.env]\nX='keep'\n"
			}
			f.write(f.path, manual)
			if findToolStatus(t, f.GetToolStatuses(), tool).ManagedByBrowserLeash {
				t.Fatal("manual entry was claimed")
			}
			res := f.DisconnectAllToolsForQuit()
			if len(res.Failed) != 0 || len(res.Restored) != 0 || !f.ToolMutationsLocked() {
				t.Errorf("unexpected quit result %+v", res)
			}
			f.expectLive(manual)
			if _, err := f.DisconnectTool(tool); err == nil {
				t.Fatal("post-commit disconnect was not fenced")
			}
			f.expectLive(manual)
		})
	}
}

func TestManagedPortUpdateChangesOnlyBrowserURL(t *testing.T) {
	for _, tool := range []string{"cursor", "codex"} {
		t.Run(tool, func(t *testing.T) {
			f := newRestoreFixture(t, tool)
			f.connect()
			edited := `{"mcpServers":{"chrome-devtools":{"env":{"URL":"http://127.0.0.1:9333"},"command":"npx","args":["-y", "chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9333","--headless","--label=\\x"]}}}`
			if tool == "codex" {
				edited = `[mcp_servers.chrome_devtools]
command = 'npx'
args = [
 "-y", "chrome-devtools-mcp@latest", # keep
 "--browserUrl", "http://127.0.0.1:9333", "--headless",
]
[mcp_servers.chrome_devtools.env]
URL="http://127.0.0.1:9333"
`
			}
			f.write(f.path, edited)
			f = f.switchPort()
			f.connect()
			want := strings.Replace(edited, `:9333",`, `:9444",`, 1)
			f.expectLive(want)
			if _, err := f.DisconnectTool(tool); err == nil {
				t.Fatal("expected to refuse deleting user flags")
			}
			f.expectLive(want)
		})
	}
}

func TestIncompletePriorRecordRecoversIntactBackup(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		keepPrior, keepBackup bool
	}{
		{"missing baseline", false, true},
		{"missing baseline and backup", false, false},
		{"missing presence bit only", true, true},
		{"missing presence bit and backup", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRestoreFixture(t, "cursor")
			f.write(f.path, cursorJSON(9222))
			f.connect()
			state, err := parseStrictJSONObject([]byte(f.read(f.state)))
			if err != nil {
				t.Fatal(err)
			}
			entry := state["tools"].(map[string]any)["cursor"].(map[string]any)
			for key := range entry {
				if key == "had_prior_entry" || (!tc.keepPrior && strings.HasPrefix(key, "prior_")) {
					delete(entry, key)
				}
			}
			raw, err := encodeJSONNoEscape(state)
			if err != nil {
				t.Fatal(err)
			}
			f.write(f.state, string(raw))
			if tc.keepBackup {
				f.disconnect()
				f.expectLive(cursorJSON(9222))
			} else {
				if err := os.Remove(f.path + ".browserleash.bak"); err != nil {
					t.Fatal(err)
				}
				if _, err := f.DisconnectTool("cursor"); err == nil {
					t.Error("missing baseline was treated as explicit absence")
				}
				f.expectLive(cursorJSON(9333))
			}
		})
	}
}

func TestLegacyStalePortRestoreQuit(t *testing.T) {
	f := newRestoreFixture(t, "cursor").switchPort()
	f.write(f.path, cursorJSON(9333))
	f.write(f.path+".cdpproxy.bak", cursorJSON(9222))
	if st := findToolStatus(t, f.GetToolStatuses(), "cursor"); !st.ManagedByBrowserLeash || st.State != ToolStateNeedsUpdate {
		t.Errorf("stale legacy tool missing: %+v", st)
	}
	if res := f.DisconnectAllToolsForQuit(); len(res.Failed) != 0 || len(res.Restored) != 1 || !f.ToolMutationsLocked() {
		t.Errorf("expected legacy restore: %+v", res)
	}
	f.expectLive(cursorJSON(9222))
}

func TestConcurrentLargeRestoreEntries(t *testing.T) {
	// The first pair fits after deduplication. The second pair can fit
	// only one entry and must reject the other before publishing any writes.
	for _, tc := range []struct{ size, wantConnected int }{{500000, 2}, {900000, 1}} {
		t.Run(fmt.Sprint(tc.size), func(t *testing.T) {
			f := newRestoreFixture(t, "cursor")
			tools := []string{"cursor", "claude"}
			original := strings.Replace(cursorJSON(9222), `"]`, `","`+strings.Repeat("x", tc.size)+`"]`, 1)
			paths := map[string]string{}
			for _, tool := range tools {
				paths[tool] = resolveToolTarget(tool, f.opts.HomeDir).absPath
				f.write(paths[tool], original)
			}
			start := make(chan struct{})
			type result struct {
				tool string
				err  error
			}
			done := make(chan result, len(tools))
			for _, tool := range tools {
				go func() {
					<-start
					_, err := f.AutoConnectTool(tool)
					done <- result{tool, err}
				}()
			}
			close(start)
			connected := 0
			for range tools {
				r := <-done
				if r.err == nil {
					connected++
					continue
				}
				if !strings.Contains(r.err.Error(), "size limit") || f.read(paths[r.tool]) != original {
					t.Errorf("%s failed without preserving its original config or expected size error: %v", r.tool, r.err)
				}
				if _, err := os.Stat(paths[r.tool] + ".browserleash.bak"); !os.IsNotExist(err) {
					t.Errorf("unexpected backup for %s", r.tool)
				}
			}
			if connected != tc.wantConnected {
				t.Errorf("connected %d, want %d", connected, tc.wantConnected)
			}
			f = f.switchPort()
			if res := f.DisconnectAllToolsForQuit(); len(res.Failed) != 0 || len(res.Restored) != tc.wantConnected {
				t.Errorf("unexpected restore result: %+v", res)
			}
			for _, tool := range tools {
				if f.read(paths[tool]) != original {
					t.Errorf("lost %s baseline", tool)
				}
			}
		})
	}
}

func TestConnectRejectsOutputAboveReadLimit(t *testing.T) {
	f := newRestoreFixture(t, "cursor")
	original := `{"x":"` + strings.Repeat("x", maxToolConfigBytes-20-len(`{"x":""}`)) + `"}`
	f.write(f.path, original)
	if _, err := f.AutoConnectTool("cursor"); err == nil {
		t.Error("accepted oversized output")
	}
	f.expectLive(original)
	for _, p := range []string{f.path + ".browserleash.bak", f.state} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("unexpected write to %s", p)
		}
	}
}

func TestGeneratedEntryEditsSurviveDisconnectAndQuit(t *testing.T) {
	for _, tc := range []struct{ tool, name, before, after string }{
		{"cursor", "env", `"command"`, `"env":{"X":"keep"},"command"`},
		{"cursor", "timeout", `"command"`, `"timeout":15,"command"`},
		{"codex", "env", "command =", "env = { X = 'keep' }\r\ncommand ="},
		{"codex", "timeout", "command =", "timeout = 15\r\ncommand ="},
		{"codex", "subtable", "", "\r\n[mcp_servers.chrome_devtools.env]\r\nX = 'keep'\r\n"},
		{"codex", "header", "chrome_devtools]", "chrome_devtools] # keep"},
		{"codex", "between", "args =", "# keep\r\nargs ="},
		{"codex", "inline", "args = [", "args = [ # keep\r\n"},
		{"codex", "trailing", `"npx"`, `"npx" # keep`},
	} {
		t.Run(tc.tool+"/"+tc.name, func(t *testing.T) {
			f := newRestoreFixture(t, tc.tool)
			other := `{"mcpServers":{"docs":{"url":"https://example.org"}}}`
			if tc.tool == "codex" {
				other = "[mcp_servers.docs]\r\nurl = 'https://example.org'\r\n"
			}
			f.write(f.path, other)
			f.connect()
			live := f.read(f.path)
			edited := strings.Replace(live, tc.before, tc.after, 1)
			if tc.before == "" {
				edited = live + tc.after
			}
			if live == edited {
				t.Fatal("edit not applied")
			}
			f.write(f.path, edited)
			if _, err := f.DisconnectTool(tc.tool); err == nil {
				t.Fatal("disconnect accepted destructive deletion")
			}
			f.expectLive(edited)
			for _, quit := range []func() RestoreAllToolsResult{f.PrepareNormalQuit, f.DisconnectAllToolsForQuit} {
				res := quit()
				if res.Failed[tc.tool] == "" || f.ToolMutationsLocked() {
					t.Fatalf("expected retriable failure: %+v", res)
				}
				f.expectLive(edited)
			}
			f.write(f.path, live)
			if res := f.PrepareNormalQuit(); len(res.Failed) != 0 || len(res.Restored) != 1 {
				t.Fatalf("repair failed: %+v", res)
			}
			f.expectLive(other)
		})
	}
}

func TestManualSamePortExcludedFromManagedTools(t *testing.T) {
	for _, tool := range []string{"cursor", "codex"} {
		t.Run(tool, func(t *testing.T) {
			f := newRestoreFixture(t, tool)
			data := cursorJSON(9333)
			if tool == "codex" {
				data = "[mcp_servers.chrome_devtools]\ncommand = 'npx'\nargs=['-y','chrome-devtools-mcp@latest','--browserUrl','http://127.0.0.1:9333']\n"
			}
			f.write(f.path, data)
			st := f.GetToolStatuses()
			if st.ConfiguredCount != 1 || st.ManagedCount != 0 || findToolStatus(t, st, tool).ManagedByBrowserLeash {
				t.Fatalf("manual endpoint claimed: %+v", st)
			}
			if _, err := f.DisconnectTool(tool); err == nil {
				t.Fatal("manual entry was not protected")
			}
			if res := f.DisconnectAllToolsForQuit(); len(res.Restored) != 0 || len(res.Failed) != 0 {
				t.Fatalf("unexpected restore: %+v", res)
			}
			f.expectLive(data)
		})
	}
}

func TestCodexRestoreProtectsCommentsAddedAfterConnect(t *testing.T) {
	const args = `["-y", "chrome-devtools-mcp@latest", "--browserUrl", "http://127.0.0.1:9222"]`
	for _, tc := range []struct{ name, original string }{
		{"table", "[mcp_servers.chrome_devtools]\ncommand = \"npx\"\nargs = " + args + " # outside\n"},
		{"inline", "[mcp_servers]\nchrome_devtools = { command = \"npx\", args = " + args + ", timeout = 20 }\n"},
		{"added_args", "[mcp_servers.chrome_devtools]\ncommand = \"chrome-devtools-mcp\"\n"},
		{"inline_added_args", "[mcp_servers]\nchrome_devtools = { command = \"chrome-devtools-mcp\", timeout = 20 }\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRestoreFixture(t, "codex")
			original := strings.ReplaceAll(tc.original, "\n", "\r\n")
			f.write(f.path, original)
			f.connect()
			live, state := f.read(f.path), f.read(f.state)
			edited := strings.Replace(live, `"--browserUrl"`, "# keep\r\n \"--browserUrl\"", 1)
			if edited == live || !strings.Contains(live, ":9333") {
				t.Fatal("expected managed invocation")
			}
			f.write(f.path, edited)
			if _, err := f.DisconnectTool("codex"); err == nil || !strings.Contains(err.Error(), "comment") {
				t.Fatalf("disconnect should flag user comments: %v", err)
			}
			f.expectLive(edited)
			if res := f.PrepareNormalQuit(); !strings.Contains(res.Failed["codex"], "comment") || f.ToolMutationsLocked() {
				t.Fatalf("quit did not flag user comments: %+v", res)
			}
			f.expectLive(edited)
			if f.read(f.state) != state {
				t.Fatal("failed restore retired ownership")
			}
			f.write(f.path, live)
			f.disconnect()
			f.expectLive(original)
		})
	}
}

func TestToolMutationFenceAtPublish(t *testing.T) {
	for _, create := range []bool{false, true} {
		t.Run(fmt.Sprintf("create=%t", create), func(t *testing.T) {
			f := newRestoreFixture(t, "cursor")
			live := cursorJSON(9333)
			if !create {
				f.write(f.path, live)
			}
			committed := false
			opts := transactionalSaveOptions{
				fenced:          f.ToolMutationsLocked,
				createIfMissing: create,
				afterCommit: func(bool) error {
					committed = true
					return nil
				},
			}
			// The hook runs after the temp file has been flushed, immediately
			// before the atomic link/swap. Earlier fence checks cannot help.
			_, err := transactionalModifyConfigFile(f.opts.HomeDir, f.path, f.path, "", opts,
				func([]byte, bool) ([]byte, error) { return []byte("{}"), nil },
				nil, f.FenceToolMutations, nil)
			if !errors.Is(err, errToolMutationsLockedOut) || committed {
				t.Fatalf("committed=%v, error=%v", committed, err)
			}
			if !create {
				f.expectLive(live)
			} else if _, err := os.Stat(f.path); !os.IsNotExist(err) {
				t.Fatalf("unexpected publication: %v", err)
			}
			if files, err := filepath.Glob(filepath.Join(filepath.Dir(f.path), ".cdpproxy-tmp-*")); err != nil || len(files) > 0 {
				t.Fatalf("staging files leaked: %v, %v", files, err)
			}
		})
	}
}
