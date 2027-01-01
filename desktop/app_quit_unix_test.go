//go:build !windows

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Hold the editor's inode lock and wait for the real restore transaction
// to take its sidecar lock. Only then arm the native quit deadline.
func TestNativeQuitTimeoutWhileCodexLocked(t *testing.T) {
	app, home, quit := newQuitTestApp(t)
	path := filepath.Join(home, ".codex", "config.toml")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	open := func(name string) int {
		t.Helper()
		f, err := os.OpenFile(name, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return int(f.Fd())
	}
	editor, sidecar := open(path), open(path+".cdpproxy.lock")
	if err := unix.Flock(editor, unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		app.normalQuit()
		close(done)
	}()
	until := time.Now().Add(2 * time.Second)
	for {
		err := unix.Flock(sidecar, unix.LOCK_EX|unix.LOCK_NB)
		if errors.Is(err, unix.EWOULDBLOCK) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Flock(sidecar, unix.LOCK_UN); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(until) {
			t.Fatal("restore never acquired the sidecar")
		}
		time.Sleep(time.Millisecond)
	}
	app.nativeQuitTimeout = 30 * time.Millisecond
	if !app.beforeClose(app.ctx) {
		t.Fatal("expected initial veto")
	}
	select {
	case <-quit:
	case <-time.After(time.Second):
		t.Fatal("deadline blocked by file lock")
	}
	if !app.ctrl.ToolMutationsLocked() {
		t.Fatal("native exit did not fence writes")
	}
	if err := unix.Flock(editor, unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("restore did not abort after lock release")
	}
	app.shutdown(app.ctx)
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before) {
		t.Fatalf("restore wrote after the deadline: %q, %v", got, err)
	}
	if app.ctrl.GetToolStatuses().ManagedCount != 1 {
		t.Fatal("timed-out restore retired ownership")
	}
}
