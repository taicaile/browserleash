//go:build !windows

package controller

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestToolConfig_R2_P1_5_AtomicRenameDuringTargetFlockWaitAbortsCleanly proves that if an
// external writer holds flock on the original mcp.json inode, atomically renames a newer file
// over mcp.json, and then releases flock, AutoConnectTool re-inspects the LIVE directory entry
// after waiting and aborts cleanly instead of overwriting the newer file!
func TestToolConfig_R2_P1_5_AtomicRenameDuringTargetFlockWaitAbortsCleanly(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")
	orig := `{"mcpServers":{"other":{"command":"echo"}}}`
	if err := os.WriteFile(cursorPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	// External process holds exclusive flock on the original inode.
	extFD, err := unix.Open(cursorPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(extFD, unix.LOCK_EX); err != nil {
		_ = unix.Close(extFD)
		t.Fatal(err)
	}
	extClosed := false
	defer func() {
		if !extClosed {
			_ = unix.Flock(extFD, unix.LOCK_UN)
			_ = unix.Close(extFD)
		}
	}()

	hookHit := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, saveErr := ctrl.autoConnectToolWithHook("cursor", func() {
			close(hookHit)
		})
		done <- saveErr
	}()

	select {
	case <-hookHit:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for afterBackupHook")
	}

	// Give AutoConnectTool a moment to enter the target flock wait, then atomically rename
	// a brand-new file over mcp.json (new inode!) and release the old inode's flock.
	time.Sleep(40 * time.Millisecond)
	newer := `{"newer_atomic_save":true,"keep":"preserved"}`
	tmpNew := filepath.Join(cursorDir, "external-new.tmp")
	if err := os.WriteFile(tmpNew, []byte(newer), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpNew, cursorPath); err != nil {
		t.Fatal(err)
	}
	_ = unix.Flock(extFD, unix.LOCK_UN)
	_ = unix.Close(extFD)
	extClosed = true

	select {
	case saveErr := <-done:
		if saveErr == nil {
			t.Fatal("expected AutoConnectTool to abort when live entry was replaced by atomic rename during flock wait")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("AutoConnectTool timed out after flock release")
	}

	got, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != newer {
		t.Fatalf("external atomic-rename save was clobbered! got=%q want=%q", string(got), newer)
	}
}

// TestToolConfig_R2_P2_1_ParentDirSymlinkSwapDuringLockWaitAborts proves that moving .cursor
// and replacing .cursor with a symlink to an outside directory during lock wait is detected
// and aborted without writing to either the symlink target or the moved directory.
func TestToolConfig_R2_P2_1_ParentDirSymlinkSwapDuringLockWaitAborts(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")
	orig := `{"mcpServers":{"other":{"command":"echo"}}}`
	if err := os.WriteFile(cursorPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	extFD, err := unix.Open(cursorPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(extFD, unix.LOCK_EX); err != nil {
		_ = unix.Close(extFD)
		t.Fatal(err)
	}
	extClosed := false
	defer func() {
		if !extClosed {
			_ = unix.Flock(extFD, unix.LOCK_UN)
			_ = unix.Close(extFD)
		}
	}()

	hookHit := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, saveErr := ctrl.autoConnectToolWithHook("cursor", func() {
			close(hookHit)
		})
		done <- saveErr
	}()

	select {
	case <-hookHit:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for afterBackupHook")
	}

	time.Sleep(40 * time.Millisecond)
	movedDir := filepath.Join(home, ".cursor-moved")
	if err := os.Rename(cursorDir, movedDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, cursorDir); err != nil {
		t.Fatal(err)
	}
	_ = unix.Flock(extFD, unix.LOCK_UN)
	_ = unix.Close(extFD)
	extClosed = true

	select {
	case saveErr := <-done:
		if saveErr == nil {
			t.Fatal("expected AutoConnectTool to abort when .cursor was swapped for a symlink during lock wait")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("AutoConnectTool timed out after flock release")
	}

	if _, err := os.Stat(filepath.Join(outside, "mcp.json")); !os.IsNotExist(err) {
		t.Fatal("AutoConnectTool wrote into symlinked outside directory!")
	}
	movedContent, err := os.ReadFile(filepath.Join(movedDir, "mcp.json"))
	if err != nil || string(movedContent) != orig {
		t.Fatalf("moved original mcp.json was modified! err=%v got=%q", err, string(movedContent))
	}
}

// TestToolConfig_R2_P2_2_FIFOAtConfigPathNeverHangsStatusOrSave proves that a named pipe (FIFO)
// at a config path never blocks GetToolStatuses or AutoConnectTool (O_NONBLOCK + S_ISREG).
func TestToolConfig_R2_P2_2_FIFOAtConfigPathNeverHangsStatusOrSave(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(cursorDir, "mcp.json")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}

	statusDone := make(chan ToolStatusesSnapshot, 1)
	go func() {
		statusDone <- ctrl.GetToolStatuses()
	}()
	select {
	case snap := <-statusDone:
		st := findToolStatus(t, snap, "cursor")
		if st.State != ToolStateInvalidConfig {
			t.Fatalf("expected FIFO config to report invalid_config, got %+v", st)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("GetToolStatuses hung on FIFO at ~/.cursor/mcp.json!")
	}

	saveDone := make(chan error, 1)
	go func() {
		_, err := ctrl.AutoConnectTool("cursor")
		saveDone <- err
	}()
	select {
	case err := <-saveDone:
		if err == nil {
			t.Fatal("expected AutoConnectTool to refuse FIFO at ~/.cursor/mcp.json")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("AutoConnectTool hung on FIFO at ~/.cursor/mcp.json!")
	}
}

// TestToolConfig_R3_P1_5_RenameSwapRecoversConcurrentAtomicEditAfterFinalRead proves that even if
// a non-cooperating editor atomically renames a newer file over mcp.json in the microsecond window
// AFTER our final pre-commit read and BEFORE commit, atomic RENAME_SWAP / RENAME_EXCHANGE catches
// the mismatched displaced inode, swaps the editor's newer file back intact, and returns an error!
func TestToolConfig_R3_P1_5_RenameSwapRecoversConcurrentAtomicEditAfterFinalRead(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")
	orig := `{"mcpServers":{"other":{"command":"echo"}}}`
	if err := os.WriteFile(cursorPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	nonCoopEdit := `{"non_cooperating_editor":true,"must_survive":"100%"}`
	_, saveErr := ctrl.autoConnectToolWithHooks("cursor", nil, func() {
		// Simulate a non-cooperating editor atomically replacing mcp.json RIGHT AFTER our final read!
		tmp := filepath.Join(cursorDir, "editor-atomic.tmp")
		if err := os.WriteFile(tmp, []byte(nonCoopEdit), 0o600); err != nil {
			t.Errorf("failed writing editor temp: %v", err)
			return
		}
		if err := os.Rename(tmp, cursorPath); err != nil {
			t.Errorf("failed atomic rename: %v", err)
		}
	})
	if saveErr == nil {
		t.Fatal("expected RENAME_SWAP commit to detect post-read concurrent edit and return conflict error")
	}

	got, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != nonCoopEdit {
		t.Fatalf("non-cooperating editor's newer atomic edit was lost! got=%q want=%q", string(got), nonCoopEdit)
	}

	// Also verify brand-new file creation uses no-replace linkat so a concurrent creator before commit is preserved!
	geminiPath := filepath.Join(home, ".gemini", "settings.json")
	concurrentCreate := `{"created_concurrently":true}`
	_, newErr := ctrl.autoConnectToolWithHooks("gemini", nil, func() {
		if err := os.WriteFile(geminiPath, []byte(concurrentCreate), 0o600); err != nil {
			t.Errorf("failed creating concurrent gemini config: %v", err)
		}
	})
	if newErr == nil {
		t.Fatal("expected no-replace linkat to abort when another process created settings.json concurrently")
	}
	gotGemini, err := os.ReadFile(geminiPath)
	if err != nil || string(gotGemini) != concurrentCreate {
		t.Fatalf("concurrent creator's brand-new file was clobbered! err=%v got=%q", err, string(gotGemini))
	}
}

// TestToolConfig_R4_P1_5_SecondConcurrentEditPreservedAndFirstSavedVisibly proves that if
// concurrent edit #1 lands before swap AND concurrent edit #2 replaces target while we are
// hashing the displaced edit #1, rollback does NOT overwrite edit #2: edit #2 stays in place
// at target and edit #1 is promoted to a clear visible recovery path surfaced in the error!
func TestToolConfig_R4_P1_5_SecondConcurrentEditPreservedAndFirstSavedVisibly(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")
	orig := `{"mcpServers":{"other":{"command":"echo"}}}`
	if err := os.WriteFile(cursorPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	edit1 := `{"concurrent_edit":1,"first":"saved_visibly"}`
	edit2 := `{"concurrent_edit":2,"newest":"stays_at_target"}`

	_, saveErr := ctrl.autoConnectToolWithAllHooks(
		"cursor",
		nil,
		func() {
			// Edit #1 lands right before RENAME_SWAP.
			tmp1 := filepath.Join(cursorDir, "ed1.tmp")
			_ = os.WriteFile(tmp1, []byte(edit1), 0o600)
			_ = os.Rename(tmp1, cursorPath)
		},
		func() {
			// Edit #2 lands right after RENAME_SWAP displaced Edit #1, BEFORE rollback checks target!
			tmp2 := filepath.Join(cursorDir, "ed2.tmp")
			_ = os.WriteFile(tmp2, []byte(edit2), 0o600)
			_ = os.Rename(tmp2, cursorPath)
		},
	)
	if saveErr == nil {
		t.Fatal("expected conflict error when two concurrent edits raced commit")
	}
	if !strings.Contains(saveErr.Error(), ".cdpproxy-recovered-") ||
		!strings.Contains(saveErr.Error(), "preserved the displaced file at") ||
		strings.Contains(saveErr.Error(), "kept ") ||
		strings.Contains(saveErr.Error(), "in place") ||
		strings.Contains(saveErr.Error(), "newest edit") {
		t.Fatalf("expected neutral confirmed-recovery wording without claiming target stayed in place, got: %v", saveErr)
	}

	// Edit #2 MUST remain intact at mcp.json!
	liveBytes, err := os.ReadFile(cursorPath)
	if err != nil || string(liveBytes) != edit2 {
		t.Fatalf("live edit #2 was lost or displaced! err=%v got=%q want=%q", err, string(liveBytes), edit2)
	}

	// Edit #1 MUST exist at a visible mcp.json.cdpproxy-recovered-* file!
	matches, err := filepath.Glob(filepath.Join(cursorDir, "mcp.json.cdpproxy-recovered-*"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 visible recovery file for displaced edit #1, err=%v matches=%v", err, matches)
	}
	recBytes, err := os.ReadFile(matches[0])
	if err != nil || string(recBytes) != edit1 {
		t.Fatalf("visible recovery file content mismatch: err=%v got=%q want=%q", err, string(recBytes), edit1)
	}
}

// TestToolConfig_R5_P2_3_RollbackRacePreservesBothWithoutUnconditionalCorrectiveSwap proves that
// if a 2nd concurrent edit races the swap-back itself, we do NOT perform a 3rd unconditional
// corrective swap; instead both versions are preserved safely with neutral recovery wording.
func TestToolConfig_R5_P2_3_RollbackRacePreservesBothWithoutUnconditionalCorrectiveSwap(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")
	orig := `{"mcpServers":{"other":{"command":"echo"}}}`
	if err := os.WriteFile(cursorPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	edit1 := `{"concurrent_edit":1}`
	edit2 := `{"concurrent_edit":2}`

	origSwap := renameSwapAtFn
	swapCalls := 0
	renameSwapAtFn = func(dirFD int, nameA, nameB string) error {
		swapCalls++
		if swapCalls == 2 {
			// Simulate edit #2 replacing target right before the rollback swap executes!
			tmp2 := filepath.Join(cursorDir, "ed2-race.tmp")
			_ = os.WriteFile(tmp2, []byte(edit2), 0o600)
			_ = os.Rename(tmp2, cursorPath)
		}
		return origSwap(dirFD, nameA, nameB)
	}
	t.Cleanup(func() {
		renameSwapAtFn = origSwap
	})

	_, saveErr := ctrl.autoConnectToolWithHooks("cursor", nil, func() {
		tmp1 := filepath.Join(cursorDir, "ed1-race.tmp")
		_ = os.WriteFile(tmp1, []byte(edit1), 0o600)
		_ = os.Rename(tmp1, cursorPath)
	})
	if saveErr == nil {
		t.Fatal("expected conflict error when 2nd edit raced swap-back")
	}
	if swapCalls != 2 {
		t.Fatalf("expected exactly 2 renameSwap calls (no unconditional 3rd corrective swap), got %d", swapCalls)
	}
	if !strings.Contains(saveErr.Error(), ".cdpproxy-recovered-") ||
		!strings.Contains(saveErr.Error(), "preserved the displaced file at") ||
		strings.Contains(saveErr.Error(), "kept ") ||
		strings.Contains(saveErr.Error(), "in place") ||
		strings.Contains(saveErr.Error(), "newest edit") {
		t.Fatalf("expected neutral confirmed-recovery wording without claiming target stayed in place, got: %v", saveErr)
	}

	// Both edit1 and edit2 must survive intact across mcp.json and the visible recovery file!
	liveBytes, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	matches, err := filepath.Glob(filepath.Join(cursorDir, "mcp.json.cdpproxy-recovered-*"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 visible recovery file, err=%v matches=%v", err, matches)
	}
	recBytes, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	gotPair := map[string]bool{string(liveBytes): true, string(recBytes): true}
	if !gotPair[edit1] || !gotPair[edit2] {
		t.Fatalf("expected both edit1 and edit2 preserved without data loss, live=%q recovered=%q", string(liveBytes), string(recBytes))
	}
}

// TestToolConfig_R6_P2_2_UnixRollbackWhenTargetConcurrentlyDeleted proves that when live target
// is concurrently deleted (ENOENT) before rollback, we NEVER claim "kept <target> in place";
// instead we restore the displaced edit cleanly via atomic no-replace linkat and accurately report
// that the file was removed concurrently.
func TestToolConfig_R6_P2_2_UnixRollbackWhenTargetConcurrentlyDeleted(t *testing.T) {
	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")
	orig := `{"mcpServers":{"other":{"command":"echo"}}}`
	if err := os.WriteFile(cursorPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	edit1 := `{"concurrent_edit_before_delete":true}`
	_, saveErr := ctrl.autoConnectToolWithAllHooks(
		"cursor",
		nil,
		func() {
			tmp1 := filepath.Join(cursorDir, "ed1-del.tmp")
			_ = os.WriteFile(tmp1, []byte(edit1), 0o600)
			_ = os.Rename(tmp1, cursorPath)
		},
		func() {
			// Delete live target right after RENAME_SWAP displaced edit1!
			_ = os.Remove(cursorPath)
		},
	)
	if saveErr == nil {
		t.Fatal("expected error when target was concurrently deleted during rollback")
	}
	if !strings.Contains(saveErr.Error(), "removed concurrently") || strings.Contains(saveErr.Error(), "kept ~/.cursor/mcp.json in place") {
		t.Fatalf("expected accurate concurrent-removal wording (never 'kept in place'), got: %v", saveErr)
	}
	// Displaced edit1 MUST have been restored atomically to mcp.json via no-replace linkat!
	restored, err := os.ReadFile(cursorPath)
	if err != nil || string(restored) != edit1 {
		t.Fatalf("expected edit1 restored to mcp.json after concurrent deletion, err=%v got=%q", err, string(restored))
	}
}

// TestToolConfig_R4_P1_6_RenameSwapENOTSUPFailsClosedWithoutDataLoss proves that when atomic
// exchange returns ENOTSUP, AutoConnectTool fails closed directing the user to Copy config
// instead of falling back to destructive renameat.
func TestToolConfig_R4_P1_6_RenameSwapENOTSUPFailsClosedWithoutDataLoss(t *testing.T) {
	origSwap := renameSwapAtFn
	renameSwapAtFn = func(dirFD int, nameA, nameB string) error {
		return unix.ENOTSUP
	}
	t.Cleanup(func() {
		renameSwapAtFn = origSwap
	})

	home := t.TempDir()
	ctrl := New(Options{StateDir: t.TempDir(), HomeDir: home, ListenAddr: "127.0.0.1:9333"})
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(cursorDir, "mcp.json")
	orig := `{"mcpServers":{"other":{"command":"echo"}}}`
	if err := os.WriteFile(cursorPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := ctrl.AutoConnectTool("cursor")
	if err == nil || !strings.Contains(err.Error(), "Copy config") {
		t.Fatalf("expected ENOTSUP fail-closed error mentioning Copy config, got: %v", err)
	}
	after, readErr := os.ReadFile(cursorPath)
	if readErr != nil || string(after) != orig {
		t.Fatalf("original file was modified on ENOTSUP fail-closed! err=%v got=%q", readErr, string(after))
	}
}

func TestDisconnectReadsBackupAfterTargetLock(t *testing.T) {
	for _, suffix := range []string{".cdpproxy.lock", ""} {
		t.Run("lock"+suffix, func(t *testing.T) {
			f := newRestoreFixture(t, "cursor")
			f.write(f.path, cursorJSON(9222))
			f.write(f.path+".browserleash.bak", cursorJSON(9222))
			lock, err := os.OpenFile(f.path+suffix, os.O_CREATE|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { _, err := f.DisconnectTool(f.tool); done <- err }()
			select {
			case err := <-done:
				t.Fatalf("disconnect bypassed lock: %v", err)
			case <-time.After(150 * time.Millisecond):
			}
			f.write(f.path+".browserleash.bak", cursorJSON(9555))
			f.write(f.path, cursorJSON(9333))
			if err := unix.Flock(int(lock.Fd()), unix.LOCK_UN); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			f.expectLive(cursorJSON(9555))
		})
	}
}

func TestDisconnectChecksStateWritableBeforeCommit(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write through mode 0500")
	}
	f := newRestoreFixture(t, "cursor")
	f.write(f.path, "{}")
	f.connect()
	before, state := f.read(f.path), f.read(f.state)
	if err := os.Chmod(f.opts.StateDir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(f.opts.StateDir, 0700)
	if _, err := f.DisconnectTool(f.tool); err == nil {
		t.Error("accepted read-only restore state")
	}
	f.expectLive(before)
	if f.read(f.state) != state {
		t.Fatal("changed state during failed disconnect")
	}
	if err := os.Chmod(f.opts.StateDir, 0700); err != nil {
		t.Fatal(err)
	}
	f.disconnect()
	f.expectLive("{}")
	if st, err := loadToolRestoreState(f.opts.StateDir); err != nil || st.Tools[f.tool].isActive() {
		t.Fatalf("ownership still active after retry: %v", err)
	}
}

func TestDisconnectRejectsLockedReplacementInode(t *testing.T) {
	f := newRestoreFixture(t, "cursor")
	f.connect()
	live := f.read(f.path)
	lock := func(path string) *os.File {
		h, err := os.OpenFile(path, os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { h.Close() })
		if err := unix.Flock(int(h.Fd()), unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		return h
	}
	old := lock(f.path)
	other := f.path + ".new"
	f.write(other, live)
	editor := lock(other)
	done := make(chan error, 1)
	go func() { _, err := f.DisconnectTool(f.tool); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("ignored lock: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if err := os.Rename(other, f.path); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(old.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Error("replaced a separately locked inode")
	}
	const edit = "\n "
	if _, err := editor.WriteAt([]byte(edit), int64(len(live))); err != nil {
		t.Fatal(err)
	}
	if err := editor.Sync(); err != nil {
		t.Fatal(err)
	}
	f.expectLive(live + edit)
}
