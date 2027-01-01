package tray

import (
	"fmt"
	"sync"
)

// Action identifies an explicit tray menu intent (never a blind toggle).
type Action string

const (
	ActionShow           Action = "show"
	ActionStartProxy     Action = "start_proxy"
	ActionStopProxy      Action = "stop_proxy"
	ActionPauseAI        Action = "pause_ai"
	ActionResumeAI       Action = "resume_ai"
	ActionRestoreAndQuit Action = "restore_and_quit"
	ActionQuit           Action = "quit"
)

// Callbacks wires explicit native tray menu intents back into the desktop app.
// Using separate Start/Stop and Pause/Resume callbacks ensures a stale menu click
// can NEVER invert intent (e.g., a stale Pause click can never trigger Unlock).
type Callbacks struct {
	OnShow           func()
	OnStartProxy     func()
	OnStopProxy      func()
	OnPauseAI        func()
	OnResumeAI       func()
	OnRestoreAndQuit func()
	OnQuit           func()
}

// CallbackFence coordinates explicit tray actions and drains/fences callbacks on shutdown.
type CallbackFence struct {
	mu     sync.Mutex
	closed bool
	cb     Callbacks
	wg     sync.WaitGroup
}

// Bind installs callbacks and opens the fence for dispatch.
func (f *CallbackFence) Bind(cb Callbacks) {
	f.mu.Lock()
	f.cb = cb
	f.closed = false
	f.mu.Unlock()
}

// Dispatch executes the matching explicit callback asynchronously if the fence is open.
// Returns false without running anything if Close() has been called or no handler is bound.
func (f *CallbackFence) Dispatch(action Action) bool {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return false
	}
	fn := f.lookupLocked(action)
	if fn == nil {
		f.mu.Unlock()
		return false
	}
	f.wg.Add(1)
	f.mu.Unlock()

	go func() {
		defer f.wg.Done()
		fn()
	}()
	return true
}

// DispatchSync executes the matching explicit callback synchronously if the fence is open.
// Useful for deterministic tests and synchronous callers.
func (f *CallbackFence) DispatchSync(action Action) bool {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return false
	}
	fn := f.lookupLocked(action)
	if fn == nil {
		f.mu.Unlock()
		return false
	}
	f.wg.Add(1)
	f.mu.Unlock()

	defer f.wg.Done()
	fn()
	return true
}

// Close fences all future dispatches, clears callbacks, and waits for any in-flight
// callbacks to complete before returning.
func (f *CallbackFence) Close() {
	f.mu.Lock()
	f.closed = true
	f.cb = Callbacks{}
	f.mu.Unlock()
	f.wg.Wait()
}

func (f *CallbackFence) lookupLocked(action Action) func() {
	switch action {
	case ActionShow:
		return f.cb.OnShow
	case ActionStartProxy:
		return f.cb.OnStartProxy
	case ActionStopProxy:
		return f.cb.OnStopProxy
	case ActionPauseAI:
		return f.cb.OnPauseAI
	case ActionResumeAI:
		return f.cb.OnResumeAI
	case ActionRestoreAndQuit:
		return f.cb.OnRestoreAndQuit
	case ActionQuit:
		return f.cb.OnQuit
	default:
		return nil
	}
}

// State summarizes live proxy state for tray menu labels and icons.
type State struct {
	KeepProtected    bool
	Running          bool
	ExternalCLI      bool
	Paused           bool
	Clients          int
	PendingApprovals int
}

// Labels holds rendered plain-English tray menu item strings.
type Labels struct {
	StatusLine   string
	ProxyLabel   string
	ProxyEnabled bool
	PauseLabel   string
	PauseEnabled bool
	Tooltip      string
}

// FormatLabels computes consistent, human-friendly tray labels from live state.
func FormatLabels(st State) Labels {
	if !st.Running {
		return Labels{
			StatusLine:   "BrowserLeash · Ready to Guard",
			ProxyLabel:   "Connect Browser",
			ProxyEnabled: true,
			PauseLabel:   "Pause All AI",
			PauseEnabled: false,
			Tooltip:      "BrowserLeash — Permission Firewall for AI in Chrome",
		}
	}

	statusLine := "BrowserLeash · Guarding Chrome"
	tooltip := "BrowserLeash — Guarding Chrome"
	if st.ExternalCLI {
		statusLine = "BrowserLeash · Guarding (External)"
		tooltip = "BrowserLeash — Guarding (External)"
	}
	if st.Paused {
		statusLine = "BrowserLeash · All AI Paused"
		tooltip = "BrowserLeash — All AI Paused"
	} else if st.PendingApprovals == 1 {
		statusLine = "BrowserLeash · 1 Approval Waiting"
		tooltip = "BrowserLeash — 1 Approval Waiting"
	} else if st.PendingApprovals > 1 {
		statusLine = fmt.Sprintf("BrowserLeash · %d Approvals Waiting", st.PendingApprovals)
		tooltip = fmt.Sprintf("BrowserLeash — %d Approvals Waiting", st.PendingApprovals)
	}

	proxyLabel := "Disconnect"
	proxyEnabled := true
	if st.ExternalCLI {
		proxyLabel = "Managed by CLI"
		proxyEnabled = false
	}

	pauseLabel := "Pause All AI"
	if st.Paused {
		pauseLabel = "Resume Guard"
	}

	return Labels{
		StatusLine:   statusLine,
		ProxyLabel:   proxyLabel,
		ProxyEnabled: proxyEnabled,
		PauseLabel:   pauseLabel,
		PauseEnabled: true,
		Tooltip:      tooltip,
	}
}

// Manager controls the optional OS system tray / menu bar item.
type Manager interface {
	Start(cb Callbacks)
	Update(st State)
	Stop()
}

// New creates the platform-appropriate tray Manager.
func New() Manager {
	return newPlatformManager()
}
