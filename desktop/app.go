package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/taicaile/browserleash/desktop/internal/controller"
	"github.com/taicaile/browserleash/desktop/internal/tray"
	"github.com/taicaile/browserleash/desktop/internal/updater"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/version"
)

// App exposes BrowserLeash's in-process controller, manual updater, and safe system actions
// directly to the Wails v2 frontend.
type App struct {
	mu           sync.Mutex
	ctx          context.Context
	ctrl         *controller.Controller
	updater      *updater.Checker
	trayMgr      tray.Manager
	stopPol      chan struct{}
	shuttingDown atomic.Bool
	domReadyFlag atomic.Bool

	emitFn         func(ctx context.Context, eventName string, data ...any)
	setThemeFn     func(ctx context.Context, dark bool)
	clipboardSetFn func(ctx context.Context, text string) error
	attentionFn    func(ctx context.Context)
	quitFn         func(ctx context.Context)
	quitDelay      time.Duration

	restoreQuitMu        sync.Mutex
	restoreQuitCommitted atomic.Bool
	nativeQuitAllowed    atomic.Bool
	restoreFailure       *controller.RestoreAllToolsResult
	normalQuitBusy       atomic.Bool
	failedIntent         quitIntent

	// Independent of restoreQuitMu so a stuck file operation cannot prevent
	// a native termination request from releasing the Wails event loop.
	deadlineMu        sync.Mutex
	nativeQuitTimer   *time.Timer
	nativeQuitTimeout time.Duration

	approvalAttention *approvalAttentionTracker

	trayMu       sync.Mutex
	hasTrayState bool
	lastTray     tray.State
	lastTraySeq  uint64

	emitMu       sync.Mutex
	lastEmitJSON string
	lastEmitSeq  uint64

	probeSem chan struct{}
}

// NewApp constructs the Wails application shell. It starts safely stopped and makes
// zero network calls on startup.
func NewApp() *App {
	opts := controller.Options{ToolIconFn: newToolIconLoader()}
	// Isolated desktop QA can coexist with a running installation. Never
	// change the default listener when using the user's normal state directory.
	if strings.TrimSpace(os.Getenv("BROWSERLEASH_STATE_DIR")) != "" && os.Getenv("BROWSERLEASH_EPHEMERAL_PORT") == "1" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	return newAppWithDeps(
		controller.New(opts),
		updater.NewChecker(),
		tray.New(),
	)
}

func newAppWithDeps(ctrl *controller.Controller, upd *updater.Checker, tm tray.Manager) *App {
	a := &App{
		ctrl:              ctrl,
		updater:           upd,
		trayMgr:           tm,
		emitFn:            wailsruntime.EventsEmit,
		setThemeFn:        applyWailsWindowTheme,
		clipboardSetFn:    setNativeClipboardText,
		attentionFn:       bringWindowToFrontPlatform,
		quitFn:            wailsruntime.Quit,
		quitDelay:         120 * time.Millisecond,
		nativeQuitTimeout: 5 * time.Second,
		approvalAttention: newApprovalAttentionTracker(defaultAttentionHistoryCap),
		probeSem:          make(chan struct{}, 1),
	}
	a.ctrl.SetOnChange(a.handleStateChange)
	return a
}

func setNativeClipboardText(ctx context.Context, text string) error {
	if ctx == nil {
		return nil
	}
	return wailsruntime.ClipboardSetText(ctx, text)
}

func applyWailsWindowTheme(ctx context.Context, dark bool) {
	if dark {
		wailsruntime.WindowSetDarkTheme(ctx)
		wailsruntime.WindowSetBackgroundColour(ctx, 17, 21, 27, 255)
		return
	}
	wailsruntime.WindowSetLightTheme(ctx)
	wailsruntime.WindowSetBackgroundColour(ctx, 246, 248, 250, 255)
}

// trayCallbacks builds explicit-intent tray handlers fenced against shutdown.
// A stale Pause click ALWAYS calls PauseAI (never ResumeAI / unlock), and all handlers
// become strict no-ops once shutdown begins.
func (a *App) trayCallbacks() tray.Callbacks {
	return tray.Callbacks{
		OnShow: func() {
			if a.shuttingDown.Load() {
				return
			}
			a.showWindow()
		},
		OnStartProxy: func() {
			if a.shuttingDown.Load() {
				return
			}
			_, _ = a.StartProxy()
		},
		OnStopProxy: func() {
			if a.shuttingDown.Load() {
				return
			}
			snap := a.GetStatus()
			if snap.Running && !snap.ManagedByCLI {
				a.StopProxy()
			}
		},
		OnPauseAI: func() {
			if a.shuttingDown.Load() {
				return
			}
			_, _ = a.PauseAI()
		},
		OnResumeAI: func() {
			if a.shuttingDown.Load() {
				return
			}
			_, _ = a.ResumeAI()
		},
		OnRestoreAndQuit: func() {
			if a.shuttingDown.Load() {
				return
			}
			a.restoreAllToolsAndQuitFromMenu()
		},
		OnQuit: func() {
			if a.shuttingDown.Load() {
				return
			}
			a.normalQuit()
		},
	}
}

// startup is called by Wails during launch before WKWebView finishes loading the page.
// It returns IMMEDIATELY without blocking on loopback HTTP probes and NEVER emits JS events
// before OnDomReady fires (preventing pre-load WKWebView evaluateJavaScript stalls).
func (a *App) startup(ctx context.Context) {
	a.shuttingDown.Store(false)
	a.domReadyFlag.Store(false)

	a.trayMu.Lock()
	a.hasTrayState = false
	a.lastTray = tray.State{}
	a.lastTraySeq = 0
	a.trayMu.Unlock()

	a.emitMu.Lock()
	a.lastEmitJSON = ""
	a.lastEmitSeq = 0
	a.emitMu.Unlock()

	if a.approvalAttention != nil {
		a.approvalAttention.Reset()
	}

	a.mu.Lock()
	a.ctx = ctx
	a.stopPol = make(chan struct{})
	stopCh := a.stopPol
	a.mu.Unlock()

	a.trayMgr.Start(a.trayCallbacks())

	// Perform initial safe read-only status sync and periodic 1s local refresh asynchronously.
	// Status() notifies handleStateChange(), which updates the tray immediately (deduplicated)
	// and only emits JS events once OnDomReady has fired.
	go a.pollLoop(ctx, stopCh)
}

func (a *App) pollLoop(ctx context.Context, stopCh <-chan struct{}) {
	if !a.shuttingDown.Load() {
		a.ctrl.Status(ctx)
	}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			if a.shuttingDown.Load() {
				return
			}
			a.ctrl.Status(ctx)
		}
	}
}

// domReady is called by Wails once the WKWebView main frame has finished loading and
// window.wails / window.runtime are ready to receive EventsEmit calls safely.
func (a *App) domReady(ctx context.Context) {
	if a.shuttingDown.Load() {
		return
	}
	a.emitMu.Lock()
	a.lastEmitJSON = ""
	a.emitMu.Unlock()
	a.domReadyFlag.Store(true)
	a.restoreQuitMu.Lock()
	failed := a.restoreFailure
	a.restoreQuitMu.Unlock()
	if failed != nil {
		a.emitRestoreFailed(*failed)
	}

	go func() {
		if a.shuttingDown.Load() {
			return
		}
		snap := a.ctrl.Status(ctx)
		a.emitStatus(snap)
	}()
}

// shutdown is called by Wails when the application exits.
// Fences & drains tray callbacks first, cleanly shuts down owned in-process server/proxy,
// and NEVER touches an external CLI process.
func (a *App) shutdown(ctx context.Context) {
	if a.shuttingDown.Swap(true) {
		return
	}
	a.stopQuitTimer()
	a.domReadyFlag.Store(false)

	a.mu.Lock()
	if a.stopPol != nil {
		close(a.stopPol)
		a.stopPol = nil
	}
	a.mu.Unlock()

	// A platform shutdown may bypass OnBeforeClose. Never open a dialog
	// after the event loop exits, or block logout on filesystem I/O.
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.trayMgr.Stop()
		a.restoreQuitMu.Lock()
		if !a.restoreQuitCommitted.Load() {
			if res := a.ctrl.PrepareNormalQuit(); len(res.Failed) != 0 {
				log.Printf("BrowserLeash shutdown restore failed: %v", res.Failed)
			}
		}
		a.restoreQuitMu.Unlock()
		a.ctrl.Shutdown(shutCtx)
	}()
	select {
	case <-done:
	case <-shutCtx.Done():
		a.ctrl.FenceToolMutations()
		log.Print("BrowserLeash shutdown timed out. Tool restoration and proxy shutdown could not be verified.")
	}
}

func (a *App) handleStateChange(snap controller.StatusSnapshot) {
	if a.shuttingDown.Load() {
		return
	}
	a.maybeAlertForApprovals(snap)
	a.syncTray(snap)
	a.emitStatus(snap)
}

func (a *App) maybeAlertForApprovals(snap controller.StatusSnapshot) {
	if a.shuttingDown.Load() || a.approvalAttention == nil {
		return
	}
	if !a.approvalAttention.ShouldBringToFront(snap) {
		return
	}
	a.mu.Lock()
	ctx := a.ctx
	fn := a.attentionFn
	a.mu.Unlock()
	if ctx == nil || fn == nil || a.shuttingDown.Load() {
		return
	}
	fn(ctx)
}

func (a *App) syncTray(snap controller.StatusSnapshot) {
	if a.shuttingDown.Load() {
		return
	}
	st := tray.State{
		KeepProtected:    snap.QuitBehavior == controller.QuitBehaviorKeepProtected,
		Running:          snap.Running,
		ExternalCLI:      snap.ManagedByCLI,
		Paused:           snap.Locked,
		Clients:          snap.ActiveClients,
		PendingApprovals: len(snap.PendingApprovals),
	}
	// Serialize revision check, dedup state update, and sink delivery so concurrent
	// callbacks can never deliver an older state after a newer one or desync the cache.
	a.trayMu.Lock()
	defer a.trayMu.Unlock()
	if a.shuttingDown.Load() {
		return
	}
	if snap.SnapshotSeq > 0 {
		if snap.SnapshotSeq < a.lastTraySeq {
			return
		}
		if snap.SnapshotSeq == a.lastTraySeq && a.hasTrayState {
			return
		}
		a.lastTraySeq = snap.SnapshotSeq
	}
	if a.hasTrayState && a.lastTray == st {
		return
	}
	a.hasTrayState = true
	a.lastTray = st
	a.trayMgr.Update(st)
}

func (a *App) emitStatus(snap controller.StatusSnapshot) {
	if a.shuttingDown.Load() {
		return
	}
	if !a.domReadyFlag.Load() {
		// Advance the JS sink's monotonic SnapshotSeq fence even before OnDomReady so
		// delayed pre-unlock callbacks can never slip through once the WebView loads.
		if snap.SnapshotSeq > 0 {
			a.emitMu.Lock()
			if snap.SnapshotSeq > a.lastEmitSeq {
				a.lastEmitSeq = snap.SnapshotSeq
			}
			a.emitMu.Unlock()
		}
		return
	}
	a.mu.Lock()
	ctx := a.ctx
	emit := a.emitFn
	a.mu.Unlock()
	if ctx == nil || emit == nil || a.shuttingDown.Load() {
		return
	}

	// Exclude monotonic SnapshotSeq from dedup comparison so unchanged polls stay deduplicated.
	dedupSnap := snap
	dedupSnap.SnapshotSeq = 0
	encoded := ""
	hasEncoded := false
	if raw, err := json.Marshal(dedupSnap); err == nil {
		encoded = string(raw)
		hasEncoded = true
	}

	// Serialize revision check, dedup update, and sink delivery so out-of-order callbacks
	// can never deliver stale snapshots after newer ones or poison the dedup cache.
	a.emitMu.Lock()
	defer a.emitMu.Unlock()
	if !a.domReadyFlag.Load() || a.shuttingDown.Load() {
		return
	}
	if snap.SnapshotSeq > 0 {
		if snap.SnapshotSeq < a.lastEmitSeq {
			return
		}
		if snap.SnapshotSeq == a.lastEmitSeq && a.lastEmitJSON != "" {
			return
		}
		a.lastEmitSeq = snap.SnapshotSeq
	}
	if hasEncoded && encoded == a.lastEmitJSON {
		return
	}
	if hasEncoded {
		a.lastEmitJSON = encoded
	}
	emit(ctx, "browserleash:status", snap)
}

func (a *App) showWindow() {
	a.mu.Lock()
	ctx := a.ctx
	fn := a.attentionFn
	a.mu.Unlock()
	if ctx != nil && !a.shuttingDown.Load() {
		if fn != nil {
			fn(ctx)
			return
		}
		if hasWailsFrontend(ctx) {
			wailsruntime.WindowShow(ctx)
			wailsruntime.WindowUnminimise(ctx)
		}
	}
}

func (a *App) quitApp() {
	a.mu.Lock()
	ctx := a.ctx
	fn := a.quitFn
	a.mu.Unlock()
	if ctx != nil && fn != nil && !a.shuttingDown.Load() {
		fn(ctx)
	}
}

func (a *App) emitRestoreFailed(res controller.RestoreAllToolsResult) {
	if a.shuttingDown.Load() || !a.domReadyFlag.Load() {
		return
	}
	a.mu.Lock()
	ctx := a.ctx
	emit := a.emitFn
	a.mu.Unlock()
	if ctx == nil || emit == nil || a.shuttingDown.Load() {
		return
	}
	emit(ctx, "browserleash:restore-failed", res)
}

// Wails v2 sends Cmd+Q, Dock Quit and non-Mac close through this hook.
// Veto the initial event and perform I/O off the window thread. Only the
// committed runtime.Quit may pass, once. Never hold a mutex across Quit.
func (a *App) beforeClose(context.Context) bool {
	if a.shuttingDown.Load() {
		return true
	}
	if a.restoreQuitCommitted.Load() {
		return !a.nativeQuitAllowed.CompareAndSwap(false, true)
	}
	a.startQuitTimer()
	go a.normalQuit()
	return true
}

// Wails can veto AppKit termination before OnShutdown ever runs. Bound
// that veto here, including when the window is hidden or JS is unavailable.
// Repeated Q events do not extend the deadline.
func (a *App) startQuitTimer() {
	a.deadlineMu.Lock()
	defer a.deadlineMu.Unlock()
	if a.nativeQuitTimer != nil || a.shuttingDown.Load() || a.restoreQuitCommitted.Load() {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(a.nativeQuitTimeout, func() {
		a.deadlineMu.Lock()
		expire := a.nativeQuitTimer == timer && !a.shuttingDown.Load() && a.restoreQuitCommitted.CompareAndSwap(false, true)
		if expire {
			// Publish the fence before logging or dispatching native exit.
			a.ctrl.FenceToolMutations()
		}
		a.deadlineMu.Unlock()
		if expire {
			log.Print("Native quit timed out. Exiting without further tool changes.")
			a.quitApp()
		}
	})
	a.nativeQuitTimer = timer
}

func (a *App) stopQuitTimer() {
	a.deadlineMu.Lock()
	defer a.deadlineMu.Unlock()
	if a.nativeQuitTimer != nil {
		a.nativeQuitTimer.Stop()
		a.nativeQuitTimer = nil
	}
}

type quitIntent int

const (
	quitNormally quitIntent = iota
	quitRestoring
	retryPreviousQuit
)

func (a *App) normalQuit() {
	if !a.normalQuitBusy.CompareAndSwap(false, true) {
		return
	}
	defer a.normalQuitBusy.Store(false)
	a.requestQuit(quitNormally, false)
}

func (a *App) restoreAllToolsAndQuitFromMenu() controller.RestoreAllToolsResult {
	return a.requestQuit(quitRestoring, false)
}

func (a *App) requestQuit(intent quitIntent, fromUI bool) controller.RestoreAllToolsResult {
	a.restoreQuitMu.Lock()
	if a.restoreQuitCommitted.Load() || a.shuttingDown.Load() {
		a.restoreQuitMu.Unlock()
		return controller.RestoreAllToolsResult{}
	}
	if intent == retryPreviousQuit {
		if a.restoreFailure == nil {
			a.restoreQuitMu.Unlock()
			return controller.RestoreAllToolsResult{Failed: map[string]string{"quit": "No failed quit to retry."}}
		}
		intent = a.failedIntent
	}
	a.restoreFailure = nil
	var res controller.RestoreAllToolsResult
	if intent == quitRestoring {
		res = a.ctrl.DisconnectAllToolsForQuit()
	} else {
		res = a.ctrl.PrepareNormalQuit()
	}
	if len(res.Failed) != 0 {
		if a.restoreQuitCommitted.Load() || a.shuttingDown.Load() {
			a.restoreQuitMu.Unlock()
			return res
		}
		a.deadlineMu.Lock()
		if a.nativeQuitTimer != nil {
			res.NativeQuitPending = true
		}
		a.deadlineMu.Unlock()
		a.failedIntent = intent
		a.restoreFailure = &res
		a.restoreQuitMu.Unlock()
		if !fromUI {
			a.showWindow()
			a.emitRestoreFailed(res)
		}
		return res
	}
	committed := a.restoreQuitCommitted.CompareAndSwap(false, true)
	a.restoreQuitMu.Unlock()
	if !committed {
		return res
	}
	a.stopQuitTimer()
	if fromUI {
		time.AfterFunc(a.quitDelay, a.quitApp)
	} else {
		// The tray fence drains callbacks in OnShutdown. Return to it
		// before any synchronous frontend can wait for shutdown.
		go a.quitApp()
	}
	return res
}

// CancelQuit dismisses a failed attempt. A later OS shutdown must make
// a fresh decision even if the user repaired the file outside the app.
func (a *App) CancelQuit() {
	a.restoreQuitMu.Lock()
	defer a.restoreQuitMu.Unlock()
	if a.restoreFailure != nil {
		a.stopQuitTimer()
		a.restoreFailure = nil
	}
}

func (a *App) RetryQuit() controller.RestoreAllToolsResult {
	return a.requestQuit(retryPreviousQuit, true)
}

// ForceQuit is only available after a failed restore. Leave remaining
// connections routed to the stopped proxy without changing the preference.
func (a *App) ForceQuit() error {
	a.restoreQuitMu.Lock()
	defer a.restoreQuitMu.Unlock()
	if a.restoreFailure == nil || a.shuttingDown.Load() || !a.restoreQuitCommitted.CompareAndSwap(false, true) {
		return errors.New("no failed restore pending")
	}
	a.stopQuitTimer()
	a.restoreFailure = nil
	a.ctrl.FenceToolMutations()
	time.AfterFunc(a.quitDelay, a.quitApp)
	return nil
}

func (a *App) activeContext() context.Context {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

// --- Bound Methods Callable from Frontend ---

func (a *App) GetStatus() controller.StatusSnapshot {
	return a.ctrl.Status(a.activeContext())
}

func (a *App) ConnectBrowser() (controller.StatusSnapshot, error) {
	return a.ctrl.StartProxy(a.activeContext())
}

// ConnectWithTarget validates and connects to the selected browser ("auto"|"chrome"|"brave"|"edge"|"arc"|"custom")
// and optional strictly-loopback customPort (1..65535 when browser == "custom").
func (a *App) ConnectWithTarget(browser string, customPort int) (controller.StatusSnapshot, error) {
	return a.ctrl.StartProxyWithTarget(a.activeContext(), browser, customPort)
}

// SetBrowserTarget updates the active browser/loopback port target for readiness probes and Connect.
func (a *App) SetBrowserTarget(browser string, customPort int) (controller.BrowserTarget, error) {
	return a.ctrl.SetBrowserTarget(browser, customPort)
}

// GetBrowserTarget returns the currently selected browser target.
func (a *App) GetBrowserTarget() controller.BrowserTarget {
	return a.ctrl.BrowserTarget()
}

func (a *App) DisconnectBrowser() controller.StatusSnapshot {
	return a.ctrl.StopProxy(a.activeContext())
}

func (a *App) PauseAllAI() (controller.StatusSnapshot, error) {
	return a.ctrl.PauseAI(a.activeContext())
}

func (a *App) ResumeGuard() (controller.StatusSnapshot, error) {
	snap, err := a.ctrl.ResumeAI(a.activeContext())
	if snap.SnapshotSeq > 0 {
		a.handleStateChange(snap)
	}
	return snap, err
}

func (a *App) SetProtectionMode(mode string) (controller.StatusSnapshot, error) {
	return a.ctrl.SetProtectionMode(a.activeContext(), mode)
}

func (a *App) EnableFullAccessUntilQuit() (controller.StatusSnapshot, error) {
	return a.ctrl.EnableFullAccessUntilQuit(a.activeContext())
}

func (a *App) EnableTemporaryFullAccess(durationMinutes int) (controller.StatusSnapshot, error) {
	return a.ctrl.EnableTemporaryFullAccess(a.activeContext(), durationMinutes)
}

func (a *App) DisableTemporaryFullAccess() (controller.StatusSnapshot, error) {
	return a.ctrl.DisableTemporaryFullAccess(a.activeContext())
}

func (a *App) DecideApproval(id string, decision string, expectedInstanceID string) (controller.StatusSnapshot, error) {
	return a.ctrl.DecideApproval(a.activeContext(), id, decision, expectedInstanceID)
}

func (a *App) ClearSiteGrants(domain string) (controller.StatusSnapshot, error) {
	return a.ctrl.ClearSiteGrants(a.activeContext(), domain)
}

func (a *App) CloseAITabs() (controller.CloseAITabsResult, error) {
	return a.ctrl.CloseAITabs(a.activeContext())
}

// FocusConnectedBrowser explicitly brings the connected browser window to the front
// by activating one visible non-blocked page tab over CDP. Called ONLY on user click.
func (a *App) FocusConnectedBrowser() (controller.FocusBrowserResult, error) {
	return a.ctrl.FocusConnectedBrowser(a.activeContext())
}

func (a *App) GetToolConfig(tool string) controller.ToolConfigPreset {
	return a.ctrl.GetToolConfig(tool)
}

func (a *App) GetToolStatuses() controller.ToolStatusesSnapshot {
	return a.ctrl.GetToolStatuses()
}

func (a *App) AutoConnectTool(tool string) (controller.AutoConnectResult, error) {
	if a.shuttingDown.Load() || a.restoreQuitCommitted.Load() {
		return controller.AutoConnectResult{Statuses: a.ctrl.GetToolStatuses()}, errors.New("BrowserLeash is quitting.")
	}
	return a.ctrl.AutoConnectTool(tool)
}

func (a *App) DisconnectTool(tool string) (controller.DisconnectToolResult, error) {
	if a.shuttingDown.Load() || a.restoreQuitCommitted.Load() {
		return controller.DisconnectToolResult{}, errors.New("BrowserLeash is quitting")
	}
	return a.ctrl.DisconnectTool(tool)
}

func (a *App) RestoreAllTools() controller.RestoreAllToolsResult {
	if a.shuttingDown.Load() || a.restoreQuitCommitted.Load() {
		return controller.RestoreAllToolsResult{Failed: map[string]string{"quit": "BrowserLeash is quitting."}}
	}
	return a.ctrl.DisconnectAllTools()
}

// RestoreAllToolsAndQuit losslessly restores all BrowserLeash-connected AI tool configs,
// locks further tool connect mutations, stops the local proxy, and quits BrowserLeash
// ONLY when every connected tool restores with zero failures.
func (a *App) RestoreAllToolsAndQuit() controller.RestoreAllToolsResult {
	return a.requestQuit(quitRestoring, true)
}

func (a *App) SetQuitBehavior(behavior string) (controller.StatusSnapshot, error) {
	if a.shuttingDown.Load() || a.restoreQuitCommitted.Load() {
		return controller.StatusSnapshot{}, errors.New("BrowserLeash is quitting")
	}
	return a.ctrl.SetQuitBehavior(behavior)
}

func (a *App) TestGuard() (controller.TestGuardResult, error) {
	return a.ctrl.TestGuard(a.activeContext())
}

func (a *App) RunShieldSelfTest() (controller.ShieldSelfTestResult, error) {
	return a.ctrl.RunShieldSelfTest(a.activeContext())
}

func (a *App) copyText(text string) error {
	a.mu.Lock()
	ctx := a.ctx
	fn := a.clipboardSetFn
	a.mu.Unlock()
	if ctx == nil || fn == nil {
		return nil
	}
	return fn(ctx, text)
}

func (a *App) CopyToolConfig(tool string) (controller.ToolConfigPreset, error) {
	preset := a.ctrl.GetToolConfig(tool)
	if err := a.copyText(preset.Config); err != nil {
		return preset, err
	}
	return preset, nil
}

func (a *App) GetBlockedSites() []string {
	return a.ctrl.BlockedSites()
}

func (a *App) AddCustomBlockedSite(pattern string) (controller.StatusSnapshot, error) {
	return a.ctrl.AddCustomBlockedSite(a.activeContext(), pattern)
}

func (a *App) RemoveCustomBlockedSite(pattern string) (controller.StatusSnapshot, error) {
	return a.ctrl.RemoveCustomBlockedSite(a.activeContext(), pattern)
}

func (a *App) AllowBuiltInSite(pattern string) (controller.StatusSnapshot, error) {
	return a.ctrl.AllowBuiltInSite(a.activeContext(), pattern)
}

func (a *App) ProtectBuiltInSite(pattern string) (controller.StatusSnapshot, error) {
	return a.ctrl.ProtectBuiltInSite(a.activeContext(), pattern)
}

func (a *App) ChangeAllowedException(host string, allow bool) (controller.StatusSnapshot, error) {
	return a.ctrl.ChangeAllowedException(a.activeContext(), host, allow)
}

func (a *App) ImportConfirmedRules(hidden string, hosts []string) (controller.ImportBlockedSitesResult, error) {
	return a.ctrl.ImportConfirmedRules(a.activeContext(), hidden, hosts)
}

func (a *App) ImportCustomBlockedSites(rawPayload string) (controller.ImportBlockedSitesResult, error) {
	return a.ctrl.ImportCustomBlockedSites(a.activeContext(), rawPayload)
}

// CopyText copies bounded plain text (up to 1 MiB) to the native OS clipboard.
func (a *App) CopyText(text string) error {
	if len(text) > 1024*1024 {
		return errors.New("clipboard text exceeds 1 MiB limit")
	}
	return a.copyText(text)
}

// OpenImportRulesFile opens a native file picker and safely reads a regular (non-symlink)
// rules file capped at 1 MiB, preventing symlink following and TOCTOU file swaps.
func (a *App) OpenImportRulesFile() (string, error) {
	ctx := a.activeContext()
	if !hasWailsFrontend(ctx) {
		return "", errors.New("native file dialog is unavailable in this runtime")
	}
	selectedPath, err := wailsruntime.OpenFileDialog(ctx, wailsruntime.OpenDialogOptions{
		Title: "Import BrowserLeash Private Sites",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "Rules Files (*.json, *.yaml, *.yml, *.txt)", Pattern: "*.json;*.yaml;*.yml;*.txt"},
			{DisplayName: "All Files (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil {
		return "", err
	}
	selectedPath = strings.TrimSpace(selectedPath)
	if selectedPath == "" {
		return "", nil
	}
	return readRegularImportFile(selectedPath)
}

func readRegularImportFile(path string) (string, error) {
	const maxImportBytes = 1024 * 1024
	lfi, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("could not inspect selected file: %w", err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return "", errors.New("selected file cannot be a symlink or non-regular file")
	}
	if lfi.Size() > maxImportBytes {
		return "", errors.New("selected file exceeds the 1 MiB safety limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("could not open selected file: %w", err)
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("could not inspect open file: %w", err)
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return "", errors.New("selected file cannot be a symlink or non-regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxImportBytes+1))
	if err != nil {
		return "", fmt.Errorf("could not read selected file: %w", err)
	}
	if len(data) > maxImportBytes {
		return "", errors.New("selected file exceeds the 1 MiB safety limit")
	}
	return string(data), nil
}

// SaveExportedRulesFile opens a native Save dialog and atomically writes the exported
// custom rules (capped at 1 MiB, 0600 permissions, rejecting symlinks).
func (a *App) SaveExportedRulesFile(content string, format string) (string, error) {
	if len(content) > 1024*1024 {
		return "", errors.New("exported rules exceed 1 MiB limit")
	}
	ctx := a.activeContext()
	if !hasWailsFrontend(ctx) {
		return "", errors.New("native file dialog is unavailable in this runtime")
	}
	defaultName := "browserleash-rules.yaml"
	filterPattern := "*.yaml;*.yml"
	filterDisplay := "YAML Files (*.yaml, *.yml)"
	if format == "json" {
		defaultName, filterPattern, filterDisplay = "browserleash-rules.json", "*.json", "JSON Files (*.json)"
	} else if strings.EqualFold(strings.TrimSpace(format), "text") {
		defaultName = "browserleash-rules.txt"
		filterPattern = "*.txt"
		filterDisplay = "Text Files (*.txt)"
	}
	targetPath, err := wailsruntime.SaveFileDialog(ctx, wailsruntime.SaveDialogOptions{
		Title:           "Export BrowserLeash Custom Rules",
		DefaultFilename: defaultName,
		Filters: []wailsruntime.FileFilter{
			{DisplayName: filterDisplay, Pattern: filterPattern},
			{DisplayName: "All Files (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil {
		return "", err
	}
	targetPath = strings.TrimSpace(targetPath)
	if targetPath == "" {
		return "", nil
	}
	if fi, err := os.Lstat(targetPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return "", errors.New("cannot overwrite a symlink or non-regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	dir := filepath.Dir(targetPath)
	tmpFile, err := os.CreateTemp(dir, ".browserleash-export-*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmpFile.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return "", err
	}
	if _, err := tmpFile.WriteString(content); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return "", err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		cleanup()
		return "", err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		cleanup()
		return "", err
	}
	return targetPath, nil
}

func (a *App) StartProxy() (controller.StatusSnapshot, error) {
	return a.ConnectBrowser()
}

func (a *App) StopProxy() controller.StatusSnapshot {
	return a.DisconnectBrowser()
}

func (a *App) PauseAI() (controller.StatusSnapshot, error) {
	return a.PauseAllAI()
}

func (a *App) ResumeAI() (controller.StatusSnapshot, error) {
	return a.ResumeGuard()
}

func (a *App) SetReadOnly(enabled bool) (controller.StatusSnapshot, error) {
	return a.ctrl.SetReadOnly(a.activeContext(), enabled)
}

func (a *App) ReloadPolicy() (controller.StatusSnapshot, error) {
	return a.ctrl.ReloadPolicy(a.activeContext())
}

func (a *App) GetRecentActivity(limit int) []controller.ActivityItem {
	return a.ctrl.RecentActivity(a.activeContext(), limit)
}

func (a *App) GetBlockedActivity(limit int) []controller.ActivityItem {
	return a.ctrl.RecentBlockedActivity(a.activeContext(), limit)
}

func (a *App) GetMCPConfig() controller.MCPConfigSnippet {
	return a.ctrl.GetMCPConfig()
}

func (a *App) CopyMCPConfig() (controller.MCPConfigSnippet, error) {
	snippet := a.ctrl.GetMCPConfig()
	if err := a.copyText(snippet.JSON); err != nil {
		return snippet, err
	}
	return snippet, nil
}

func (a *App) CopyBrowserSetupURL() (string, error) {
	if err := a.copyText(controller.BrowserSetupURL); err != nil {
		return controller.BrowserSetupURL, err
	}
	return controller.BrowserSetupURL, nil
}

func (a *App) CopyVerifyPrompt() (string, error) {
	if err := a.copyText(controller.DefaultVerifyPrompt); err != nil {
		return controller.DefaultVerifyPrompt, err
	}
	return controller.DefaultVerifyPrompt, nil
}

// CopyProxyURL copies the active local loopback proxy URL (e.g. http://127.0.0.1:9333)
// without exposing any secret client token.
func (a *App) CopyProxyURL() (string, error) {
	snippet := a.ctrl.GetMCPConfig()
	proxyURL := strings.TrimSpace(snippet.BrowserURL)
	if proxyURL == "" {
		proxyURL = "http://" + controller.DefaultListenAddr
	}
	if err := a.copyText(proxyURL); err != nil {
		return proxyURL, err
	}
	return proxyURL, nil
}

// CheckChromeDebuggingStatus performs a fast, prompt-free check of Chrome's remote
// debugging availability (DevToolsActivePort + pure loopback TCP connect/close + OS process check).
// Bounded to a single concurrent worker under a 1s deadline so stalled filesystem reads can never pile up.
func (a *App) CheckChromeDebuggingStatus() discovery.ChromeDebuggingStatus {
	target := a.ctrl.BrowserTarget()
	return a.ProbeChromeDebugging(target.Browser, target.CustomPort)
}

func probeTimeoutFallbackStatus(browser string, customPort int) discovery.ChromeDebuggingStatus {
	b := strings.ToLower(strings.TrimSpace(browser))
	if b == "custom" {
		st := discovery.ChromeDebuggingStatus{
			State:   discovery.ChromeDebugOff,
			Browser: "custom",
			Source:  "custom-port",
		}
		if customPort >= 1 && customPort <= 65535 {
			st.Port = customPort
		}
		return st
	}
	switch b {
	case string(discovery.BrowserChrome),
		string(discovery.BrowserBrave),
		string(discovery.BrowserEdge),
		string(discovery.BrowserArc):
		return discovery.ChromeDebuggingStatus{
			State:   discovery.ChromeDebugNotRunning,
			Browser: b,
		}
	default:
		return discovery.ChromeDebuggingStatus{
			State: discovery.ChromeDebugNotRunning,
		}
	}
}

// ProbeChromeDebugging performs a fast, prompt-free readiness check for the exact selected browser
// or loopback custom port without ever triggering a Chrome permission dialog.
func (a *App) ProbeChromeDebugging(browser string, customPort int) discovery.ChromeDebuggingStatus {
	if a.shuttingDown.Load() {
		return probeTimeoutFallbackStatus(browser, customPort)
	}
	ctx, cancel := context.WithTimeout(a.activeContext(), 1*time.Second)
	defer cancel()

	if a.probeSem != nil {
		select {
		case a.probeSem <- struct{}{}:
			defer func() { <-a.probeSem }()
		case <-ctx.Done():
			return probeTimeoutFallbackStatus(browser, customPort)
		}
	}
	return a.ctrl.CheckChromeDebuggingStatusForTarget(ctx, browser, customPort)
}

// GetVersion returns the active BrowserLeash version string injected at build time.
func (a *App) GetVersion() string {
	return version.Short()
}

// CheckForUpdates performs a strictly manual single-request release check against GitHub Releases.
func (a *App) CheckForUpdates() updater.Result {
	return a.updater.Check(a.activeContext())
}

// OpenReleasesPage opens a validated GitHub Releases URL in the user's default browser.
func (a *App) OpenReleasesPage(rawURL string) bool {
	validURL, ok := updater.ValidateReleaseURL(rawURL)
	if !ok {
		return false
	}
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx != nil {
		wailsruntime.BrowserOpenURL(ctx, validURL)
		return true
	}
	return false
}

// SetWindowTheme syncs the native window frame and background color with the UI theme ("light" or "dark").
func (a *App) SetWindowTheme(theme string) {
	if a.shuttingDown.Load() {
		return
	}
	a.mu.Lock()
	ctx := a.ctx
	fn := a.setThemeFn
	a.mu.Unlock()
	if ctx == nil || fn == nil || a.shuttingDown.Load() {
		return
	}
	fn(ctx, strings.EqualFold(strings.TrimSpace(theme), "dark"))
}
