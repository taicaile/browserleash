package platform

import (
	"testing"
	"time"
)

func TestAutoAllowWindow_StartsManualOnlyAndExpiresDeterministically(t *testing.T) {
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	w := NewAutoAllowWindow(func() time.Time { return now })
	cap := Capability{OS: "darwin", AutoAllowSupported: true}

	st := w.Snapshot(cap, true)
	if st.Active || st.Mode != "manual_only" || st.RemainingSeconds != 0 {
		t.Fatalf("expected initial manual_only state, got %+v", st)
	}

	if err := w.Activate(Preset15m, true, true, true, false, 7); err != nil {
		t.Fatalf("Activate failed: %v", err)
	}
	st = w.Snapshot(cap, true)
	if !st.Active || st.Mode != "timed_active" || st.RemainingSeconds != 900 || st.Countdown != "15:00" {
		t.Fatalf("unexpected active state: %+v", st)
	}

	// Advance 14m59s
	now = now.Add(14*time.Minute + 59*time.Second)
	st = w.Snapshot(cap, true)
	if !st.Active || st.RemainingSeconds != 1 || st.Countdown != "00:01" {
		t.Fatalf("expected 1s remaining, got %+v", st)
	}

	// Advance 1 more second -> must expire automatically
	now = now.Add(time.Second)
	st = w.Snapshot(cap, true)
	if st.Active || st.Mode != "manual_only" || st.LastStopReason != StopReasonExpired {
		t.Fatalf("expected expired state, got %+v", st)
	}
}

func TestAutoAllowWindow_FailClosedPreconditionsAndKillSwitch(t *testing.T) {
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	w := NewAutoAllowWindow(func() time.Time { return now })
	cap := Capability{OS: "darwin", AutoAllowSupported: true}

	if err := w.Activate(Preset15m, false, true, true, false, 1); err == nil {
		t.Fatal("expected error when unsupported")
	}
	if err := w.Activate(Preset15m, true, false, true, false, 1); err == nil {
		t.Fatal("expected error without accessibility permission")
	}
	if err := w.Activate(Preset15m, true, true, false, false, 1); err == nil {
		t.Fatal("expected error when disconnected")
	}
	if err := w.Activate(Preset15m, true, true, true, true, 1); err == nil {
		t.Fatal("expected error when locked")
	}
	if err := w.Activate(Preset("99h"), true, true, true, false, 1); err == nil {
		t.Fatal("expected error for invalid preset")
	}

	// Arm 2h window
	if err := w.Activate(Preset2h, true, true, true, false, 3); err != nil {
		t.Fatalf("expected activation to succeed: %v", err)
	}
	st := w.Snapshot(cap, true)
	if st.Countdown != "2:00:00" {
		t.Fatalf("expected 2:00:00 countdown, got %q", st.Countdown)
	}

	// External CLI lock+unlock changes lockGen from 3 to 4 -> must immediately cancel window
	w.SyncLockState(true, false, true, 4)
	st = w.Snapshot(cap, true)
	if st.Active || st.LastStopReason != StopReasonKillSwitchLocked {
		t.Fatalf("expected external lockGen change to cancel window, got %+v", st)
	}

	// Re-arm and cancel on Kill Switch
	if err := w.Activate(Preset30m, true, true, true, false, 4); err != nil {
		t.Fatalf("re-arm failed: %v", err)
	}
	w.Cancel(StopReasonKillSwitchLocked)
	st = w.Snapshot(cap, true)
	if st.Active || st.LastStopReason != StopReasonKillSwitchLocked {
		t.Fatalf("expected kill switch cancellation, got %+v", st)
	}
}
