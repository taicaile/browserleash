package tray

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestFormatLabels(t *testing.T) {
	stopped := FormatLabels(State{})
	if stopped.ProxyLabel != "Connect Browser" || !stopped.ProxyEnabled || stopped.PauseEnabled || stopped.StatusLine != "BrowserLeash · Ready to Guard" || stopped.Tooltip != "BrowserLeash — Permission Firewall for AI in Chrome" {
		t.Fatalf("unexpected stopped labels: %+v", stopped)
	}

	running := FormatLabels(State{Running: true})
	if running.ProxyLabel != "Disconnect" || !running.ProxyEnabled || running.PauseLabel != "Pause All AI" || !running.PauseEnabled {
		t.Fatalf("unexpected running labels: %+v", running)
	}

	paused := FormatLabels(State{Running: true, Paused: true})
	if paused.PauseLabel != "Resume Guard" || paused.StatusLine != "BrowserLeash · All AI Paused" {
		t.Fatalf("unexpected paused labels: %+v", paused)
	}

	extCLI := FormatLabels(State{Running: true, ExternalCLI: true})
	if extCLI.ProxyEnabled || extCLI.ProxyLabel != "Managed by CLI" || !extCLI.PauseEnabled {
		t.Fatalf("unexpected external CLI labels: %+v", extCLI)
	}

	onePending := FormatLabels(State{Running: true, PendingApprovals: 1})
	if onePending.StatusLine != "BrowserLeash · 1 Approval Waiting" || onePending.Tooltip != "BrowserLeash — 1 Approval Waiting" {
		t.Fatalf("unexpected 1-pending labels: %+v", onePending)
	}

	threePending := FormatLabels(State{Running: true, PendingApprovals: 3})
	if threePending.StatusLine != "BrowserLeash · 3 Approvals Waiting" || threePending.Tooltip != "BrowserLeash — 3 Approvals Waiting" {
		t.Fatalf("unexpected 3-pending labels: %+v", threePending)
	}

	pausedWithPending := FormatLabels(State{Running: true, Paused: true, PendingApprovals: 2})
	if pausedWithPending.StatusLine != "BrowserLeash · All AI Paused" {
		t.Fatalf("paused must take precedence over pending count: %+v", pausedWithPending)
	}
}

func TestCallbackFence_ExplicitIntentsAndShutdownDrain(t *testing.T) {
	var fence CallbackFence
	var pauses, resumes atomic.Int32
	inFlight := make(chan struct{})
	release := make(chan struct{})

	fence.Bind(Callbacks{
		OnPauseAI: func() {
			pauses.Add(1)
			close(inFlight)
			<-release
		},
		OnResumeAI: func() {
			resumes.Add(1)
		},
	})

	if !fence.Dispatch(ActionPauseAI) {
		t.Fatal("expected ActionPauseAI dispatch to succeed while open")
	}
	<-inFlight

	// Close must block until in-flight Pause callback completes, and reject subsequent calls.
	closedDone := make(chan struct{})
	go func() {
		fence.Close()
		close(closedDone)
	}()

	select {
	case <-closedDone:
		t.Fatal("Close returned before in-flight callback finished")
	case <-time.After(30 * time.Millisecond):
	}

	// Post-Close dispatch must be rejected immediately.
	if fence.Dispatch(ActionResumeAI) || fence.DispatchSync(ActionResumeAI) {
		t.Fatal("expected post-Close dispatch to be rejected")
	}

	close(release)
	<-closedDone

	if pauses.Load() != 1 || resumes.Load() != 0 {
		t.Fatalf("expected pauses=1 resumes=0, got pauses=%d resumes=%d", pauses.Load(), resumes.Load())
	}
}

func TestCallbackFence_RestoreAndQuitIntent(t *testing.T) {
	var fence CallbackFence
	var restoreQuits atomic.Int32

	fence.Bind(Callbacks{
		OnRestoreAndQuit: func() {
			restoreQuits.Add(1)
		},
	})

	if !fence.DispatchSync(ActionRestoreAndQuit) {
		t.Fatal("expected ActionRestoreAndQuit dispatch to succeed while open")
	}
	if restoreQuits.Load() != 1 {
		t.Fatalf("expected restoreQuits=1, got %d", restoreQuits.Load())
	}

	fence.Close()
	if fence.DispatchSync(ActionRestoreAndQuit) {
		t.Fatal("expected ActionRestoreAndQuit to be rejected after Close")
	}
}
