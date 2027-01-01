package platform

import (
	"fmt"
	"math"
	"sync"
	"time"
)

// Preset identifies an explicit finite timed auto-allow duration.
type Preset string

const (
	Preset15m Preset = "15m"
	Preset30m Preset = "30m"
	Preset2h  Preset = "2h"
)

// Duration returns the duration for a valid preset.
func (p Preset) Duration() (time.Duration, bool) {
	switch p {
	case Preset15m:
		return 15 * time.Minute, true
	case Preset30m:
		return 30 * time.Minute, true
	case Preset2h:
		return 2 * time.Hour, true
	default:
		return 0, false
	}
}

// StopReason describes why a timed auto-allow window ended.
type StopReason string

const (
	StopReasonNone                 StopReason = ""
	StopReasonManualStop           StopReason = "manual_stop"
	StopReasonExpired              StopReason = "expired"
	StopReasonKillSwitchLocked     StopReason = "kill_switch_locked"
	StopReasonProxyStopped         StopReason = "proxy_stopped"
	StopReasonAppQuit              StopReason = "app_quit"
	StopReasonAccessibilityRevoked StopReason = "accessibility_revoked"
)

// AutoAllowState is the JSON-friendly snapshot exposed to the desktop UI.
type AutoAllowState struct {
	Supported            bool       `json:"supported"`
	Active               bool       `json:"active"`
	Mode                 string     `json:"mode"` // "manual_only" or "timed_active"
	Preset               string     `json:"preset,omitempty"`
	RemainingSeconds     int        `json:"remaining_seconds"`
	Countdown            string     `json:"countdown,omitempty"`
	LastStopReason       StopReason `json:"last_stop_reason,omitempty"`
	AccessibilityGranted bool       `json:"accessibility_granted"`
	PlatformNote         string     `json:"platform_note,omitempty"`
}

// AutoAllowWindow manages a strictly ephemeral, opt-in Layer B timed auto-allow window.
// It always starts in manual_only mode on every app launch and NEVER persists active state.
type AutoAllowWindow struct {
	mu             sync.Mutex
	clock          func() time.Time
	active         bool
	preset         Preset
	expiresAt      time.Time
	lastStopReason StopReason
	armedLockGen   uint64
	hasArmedGen    bool
}

// NewAutoAllowWindow creates a fresh window in manual_only mode.
func NewAutoAllowWindow(clock func() time.Time) *AutoAllowWindow {
	if clock == nil {
		clock = time.Now
	}
	return &AutoAllowWindow{
		clock: clock,
	}
}

// Activate arms a finite timed window if and only if all safety preconditions hold:
// platform supports Layer B, Accessibility is granted, proxy is connected, and Kill Switch is off.
func (w *AutoAllowWindow) Activate(preset Preset, supported, accessibilityGranted, connected, locked bool, lockGen uint64) error {
	dur, ok := preset.Duration()
	if !ok {
		return fmt.Errorf("unsupported timed auto-allow preset %q", preset)
	}
	if !supported {
		return fmt.Errorf("timed auto-allow is not supported on this platform")
	}
	if !accessibilityGranted {
		return fmt.Errorf("accessibility permission is required before enabling timed auto-allow")
	}
	if !connected {
		return fmt.Errorf("start BrowserLeash before enabling timed auto-allow")
	}
	if locked {
		w.Cancel(StopReasonKillSwitchLocked)
		return fmt.Errorf("resume AI access before enabling timed auto-allow")
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.clock()
	w.active = true
	w.preset = preset
	w.expiresAt = now.Add(dur)
	w.lastStopReason = StopReasonNone
	w.armedLockGen = lockGen
	w.hasArmedGen = true
	return nil
}

// Cancel immediately reverts the window to manual_only mode.
func (w *AutoAllowWindow) Cancel(reason StopReason) {
	w.mu.Lock()
	defer w.mu.Unlock()
	wasActive := w.active
	w.active = false
	w.preset = ""
	w.expiresAt = time.Time{}
	w.hasArmedGen = false
	if wasActive || reason == StopReasonKillSwitchLocked || reason == StopReasonAppQuit {
		w.lastStopReason = reason
	}
}

// SyncLockState invalidates any active timed window if the proxy is locked, disconnected,
// Accessibility was revoked, or an external CLI lock+unlock changed lockGeneration.
func (w *AutoAllowWindow) SyncLockState(connected, locked, accessibilityGranted bool, lockGen uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.active {
		return
	}
	if locked {
		w.deactivateLocked(StopReasonKillSwitchLocked)
		return
	}
	if !connected {
		w.deactivateLocked(StopReasonProxyStopped)
		return
	}
	if !accessibilityGranted {
		w.deactivateLocked(StopReasonAccessibilityRevoked)
		return
	}
	if w.hasArmedGen && lockGen != w.armedLockGen {
		// An external CLI lock+unlock occurred since this window was armed.
		w.deactivateLocked(StopReasonKillSwitchLocked)
		return
	}
	if !w.clock().Before(w.expiresAt) {
		w.deactivateLocked(StopReasonExpired)
	}
}

// Snapshot returns the current UI state, automatically expiring the window if time has elapsed.
func (w *AutoAllowWindow) Snapshot(cap Capability, accessibilityGranted bool) AutoAllowState {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.active && !accessibilityGranted {
		w.deactivateLocked(StopReasonAccessibilityRevoked)
	}

	remaining := 0
	if w.active {
		rem := w.expiresAt.Sub(w.clock())
		if rem <= 0 {
			w.deactivateLocked(StopReasonExpired)
		} else {
			remaining = int(math.Ceil(rem.Seconds()))
		}
	}

	mode := "manual_only"
	countdown := ""
	preset := ""
	if w.active {
		mode = "timed_active"
		countdown = FormatCountdown(remaining)
		preset = string(w.preset)
	}

	return AutoAllowState{
		Supported:            cap.AutoAllowSupported,
		Active:               w.active,
		Mode:                 mode,
		Preset:               preset,
		RemainingSeconds:     remaining,
		Countdown:            countdown,
		LastStopReason:       w.lastStopReason,
		AccessibilityGranted: accessibilityGranted,
		PlatformNote:         cap.PlatformNote,
	}
}

func (w *AutoAllowWindow) deactivateLocked(reason StopReason) {
	w.active = false
	w.preset = ""
	w.expiresAt = time.Time{}
	w.hasArmedGen = false
	w.lastStopReason = reason
}

// FormatCountdown renders remaining seconds as MM:SS or H:MM:SS for tabular display.
func FormatCountdown(seconds int) string {
	if seconds < 0 {
		seconds = 0
	}
	hours := seconds / 3600
	mins := (seconds % 3600) / 60
	secs := seconds % 60
	if hours > 0 {
		return fmt.Sprintf("%d:%02d:%02d", hours, mins, secs)
	}
	return fmt.Sprintf("%02d:%02d", mins, secs)
}
