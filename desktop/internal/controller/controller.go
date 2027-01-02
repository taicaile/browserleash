package controller

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/taicaile/browserleash/desktop/internal/platform"
	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
	"github.com/taicaile/browserleash/internal/version"
	"github.com/taicaile/browserleash/registry"
)

// Mode represents the lifecycle state of the desktop controller.
type Mode string

const (
	ModeStopped     Mode = "stopped"
	ModeStarting    Mode = "starting"
	ModeRunning     Mode = "running"
	ModeExternalCLI Mode = "external_cli"
)

const (
	// DefaultListenAddr is the default loopback proxy port.
	DefaultListenAddr = "127.0.0.1:9333"
	// BrowserSetupURL is the Chrome remote debugging settings URL.
	BrowserSetupURL = "chrome://inspect/#remote-debugging"
	// DefaultVerifyPrompt is the 3-second verification prompt novices can copy into their AI tool.
	DefaultVerifyPrompt = "What tabs do I have open?"
	// DefaultPolicyWatchInterval is the polling cadence for automatic policy hot-reload while running.
	DefaultPolicyWatchInterval = 500 * time.Millisecond
)

// Protection mode constants for the consumer-facing segmented control.
const (
	ProtectionModeLookOnly   = "look_only"
	ProtectionModeAskRisky   = "ask_risky"
	ProtectionModeSafeAssist = "safe_assist"
)

// CloseAITabsResult reports how many AI-created tabs were closed along with the refreshed status.
type CloseAITabsResult struct {
	Closed    int            `json:"closed"`
	Remaining int            `json:"remaining"`
	Snapshot  StatusSnapshot `json:"snapshot"`
}

// FocusBrowserResult reports the outcome of an explicit user-triggered FocusConnectedBrowser call.
type FocusBrowserResult struct {
	Focused bool   `json:"focused"`
	Host    string `json:"host,omitempty"`
	Title   string `json:"title,omitempty"`
	Message string `json:"message"`
}

// BrowserTarget represents the user-selected browser or strictly loopback custom port target.
type BrowserTarget struct {
	Browser    string `json:"browser"`
	CustomPort int    `json:"custom_port,omitempty"`
}

// ValidateBrowserTarget validates browser selector ("auto"|"chrome"|"brave"|"edge"|"arc"|"custom")
// and strictly validates customPort (1..65535, strictly loopback-only) when browser == "custom".
func ValidateBrowserTarget(browser string, customPort int) (BrowserTarget, error) {
	b := strings.ToLower(strings.TrimSpace(browser))
	if b == "" {
		b = string(discovery.BrowserAuto)
	}
	switch b {
	case string(discovery.BrowserAuto),
		string(discovery.BrowserChrome),
		string(discovery.BrowserBrave),
		string(discovery.BrowserEdge),
		string(discovery.BrowserArc):
		return BrowserTarget{Browser: b, CustomPort: 0}, nil
	case "custom":
		if customPort < 1 || customPort > 65535 {
			return BrowserTarget{}, fmt.Errorf("custom port must be between 1 and 65535 (got %d)", customPort)
		}
		return BrowserTarget{Browser: "custom", CustomPort: customPort}, nil
	default:
		return BrowserTarget{}, fmt.Errorf("unsupported browser target %q (expected auto|chrome|brave|edge|arc|custom)", browser)
	}
}

var errExternalProxyBusy = errors.New("Another BrowserLeash proxy is already running and did not respond in time. Please try again in a moment.")

const errMsgExternalUnlockUnconfirmed = "Guard resumed, but external CLI status could not be confirmed yet. Retrying automatically."

type externalProbeOutcome int

const (
	probeNone externalProbeOutcome = iota
	probeConnected
	probeBusyLivePID
)

// Options configures a Controller.
type Options struct {
	StateDir       string
	HomeDir        string
	ListenAddr     string
	PolicyPath     string
	Browser        discovery.Browser
	Upstream       string
	NoFocus        *bool
	ConnectTimeout           time.Duration
	ProbeTimeout             time.Duration
	VersionProbeTimeout      time.Duration
	DiscoverFn               func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error)
	ProbeChromeDebuggingFn   func(ctx context.Context, opts discovery.ProbeOptions) discovery.ChromeDebuggingStatus
	LookPathFn               func(file string) (string, error)
	ToolIconFn               func(toolID, appPath string) string
	Platform                 platform.Provider
	Clock          func() time.Time
	OnChange       func(StatusSnapshot)
}

// StatusSnapshot is the complete live UI model returned to the frontend.
type StatusSnapshot struct {
	SnapshotSeq             uint64                  `json:"snapshot_seq"`
	InstanceID              string                  `json:"instance_id,omitempty"`
	DecisionInstanceBinding bool                    `json:"decision_instance_binding"`
	Version                 string                  `json:"version"`
	Mode                Mode                    `json:"mode"`
	StatusLabel         string                  `json:"status_label"`
	ManagedByCLI        bool                    `json:"managed_by_cli"`
	Running             bool                    `json:"running"`
	UpstreamConnected   bool                    `json:"upstream_connected"`
	Browser             string                  `json:"browser"`
	ConnectedBrowser    string                  `json:"connected_browser,omitempty"`
	ConnectedPort       int                     `json:"connected_port,omitempty"`
	ConnectedProfile    string                  `json:"connected_profile,omitempty"`
	ListenAddr          string                  `json:"listen_addr"`
	ProxyURL            string                  `json:"proxy_url"`
	RequireToken        bool                    `json:"require_token"`
	HasCustomPolicy         bool                         `json:"has_custom_policy"`
	PolicyWarning           string                       `json:"policy_warning,omitempty"`
	ModeSaveWarning         string                       `json:"mode_save_warning,omitempty"`
	BlockedSites            []string                     `json:"blocked_sites"`
	BuiltInBlockedSites     []string                     `json:"builtin_blocked_sites"`
	BuiltInDefaultsDisabled bool                         `json:"builtin_defaults_disabled,omitempty"`
	BuiltInRuleCategories   []policy.BuiltInRuleCategory `json:"builtin_rule_categories,omitempty"`
	CustomBlockedSites    []string                     `json:"custom_blocked_sites"`
	BlockedSitesCount    int                     `json:"blocked_sites_count"`
	BlockedSitesUnknown  bool                    `json:"blocked_sites_unknown,omitempty"`
	BlockedSitesEditable bool                    `json:"blocked_sites_editable"`
	BlockedSitesEditNote string                  `json:"blocked_sites_edit_note,omitempty"`
	AllowedExceptions       []string                     `json:"allowed_exceptions,omitempty"`
	AllowedSites        []string                `json:"allowed_sites,omitempty"`
	BlockedEventCount   int                     `json:"blocked_event_count"`
	Locked              bool                    `json:"locked"`
	LockGeneration      uint64                  `json:"lock_generation"`
	QuitBehavior            string                       `json:"quit_behavior"`
	ProtectionMode      string                  `json:"protection_mode"`
	ReadOnly            bool                    `json:"readonly"`
	FullAccess          proxy.FullAccessState   `json:"full_access"`
	ActiveClients       int                     `json:"active_clients"`
	ExternalAIRequests  int64                   `json:"external_ai_requests"`
	ActiveSessions      int                     `json:"active_sessions"`
	KnownTargets         int                       `json:"known_targets"`
	VisibleTabs          *int                      `json:"visible_tabs,omitempty"`
	HiddenTabs           *int                      `json:"hidden_tabs,omitempty"`
	VisibleTabsList      []proxy.VisibleTabSummary `json:"visible_tabs_list,omitempty"`
	VisibleTabsAvailable bool                      `json:"visible_tabs_available,omitempty"`
	AITabsCount          int                       `json:"ai_tabs_count"`
	PendingApprovals    []proxy.PendingApproval `json:"pending_approvals"`
	SiteGrants          []proxy.SiteGrant       `json:"site_grants"`
	AuditCount          int64                   `json:"audit_count"`
	NeedsBrowserSetup   bool                    `json:"needs_browser_setup"`
	UserMessage         string                  `json:"user_message,omitempty"`
	AutoAllow           platform.AutoAllowState `json:"auto_allow"`
}

// ToolConfigPreset holds a 1-click copy-pasteable config snippet for a specific AI tool.
type ToolConfigPreset struct {
	Tool       string `json:"tool"`
	Label      string `json:"label"`
	Config     string `json:"config"`
	PasteHint  string `json:"paste_hint"`
	ConfigPath string `json:"config_path,omitempty"`
	NextStep   string `json:"next_step,omitempty"`
}

type policyFileStamp struct {
	exists  bool
	modTime time.Time
	size    int64
	mode    os.FileMode
	isBad   bool
	hash    [32]byte
	hasHash bool
}

// ActivityItem is a human-friendly, strictly metadata-only audit entry for the UI.
type ActivityItem struct {
	Timestamp  string `json:"timestamp"`
	Badge      string `json:"badge"`
	BadgeKind  string `json:"badge_kind"` // "allowed" | "blocked" | "protected" | "warning" | "neutral"
	Action     string `json:"action"`
	Domain     string `json:"domain,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Source     string `json:"source,omitempty"`
	IsSelfTest bool   `json:"is_self_test,omitempty"`
}

// MCPConfigSnippet holds copy-pasteable MCP configuration for AI tools.
type MCPConfigSnippet struct {
	BrowserURL       string `json:"browser_url"`
	JSON             string `json:"json"`
	ClaudeCLICommand string `json:"claude_cli_command"`
}

// Controller orchestrates BrowserLeash's Go proxy/policy/audit core directly in-process
// and smoothly coexists with any externally started CLI instance.
type Controller struct {
	quitBehavior           string
	quitPrefsMu            sync.Mutex
	opts                   Options
	discoverFn             func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error)
	probeChromeDebuggingFn func(ctx context.Context, opts discovery.ProbeOptions) discovery.ChromeDebuggingStatus
	plat                   platform.Provider
	autoAllow  *platform.AutoAllowWindow
	controlAPI *ControlClient

	mu                sync.Mutex
	mode              Mode
	connectingBrowser string
	targetBrowser     string
	targetCustomPort  int
	connectedBrowser  string
	connectedPort     int
	connectedProfile  string
	explicitGuardMode *policy.Mode
	modeSaveWarning   string
	needsBrowserSetup bool
	userMessage       string
	onChange          func(StatusSnapshot)

	// In-process owned resources (nil when stopped or in external CLI mode).
	srv             *server.Server
	prx             *proxy.Proxy
	auditLogger     *audit.Logger
	serveDone       chan struct{}
	watchStop       chan struct{}
	watchDone       chan struct{}
	hasCustomPolicy bool
	policyWarning   string
	startCancel     context.CancelFunc
	startSeq        uint64

	// policyMu serializes all owned policy reloads (automatic watcher ticks, Controller.ReloadPolicy,
	// and authenticated POST /control/reload) so cached policyStamp never goes stale across manual reloads.
	// Lock ordering: policyMu -> snapMu -> c.mu.
	policyMu    sync.Mutex
	policyStamp policyFileStamp

	// snapMu serializes snapshot capture and assigns strictly monotonic SnapshotSeq numbers
	// so downstream UI/tray sinks can discard stale out-of-order snapshots deterministically.
	snapMu      sync.Mutex
	snapSeq     uint64
	lastSnap    StatusSnapshot
	hasLastSnap bool

	// stateEpoch increments on every state-changing control/lifecycle mutation so any
	// unlocked external CLI probe started before the mutation is strictly discarded.
	// probeSeq / extAppliedProbeSeq prevent slower earlier probes from overwriting
	// fresher later probes even when external CLI state changes outside this Controller.
	stateEpoch         uint64
	probeSeq           uint64
	extAppliedProbeSeq uint64

	// Cached external CLI state when ModeExternalCLI is active.
	// extListenAddr is strictly pinned from validated 0600 state.json (never from HTTP body).
	extState         server.RuntimeState
	extListenAddr    string
	extStatus        ControlStatus
	extBlockedEvents int
	extStatusStale   bool
	extStatusWarning string

	// toolOpsMu + toolMutationsLocked gate AI tool config writes during a quit-after-restore
	// sequence so no concurrent AutoConnectTool can reconnect an AI tool after Restore All & Quit.
	toolOpsMu           sync.RWMutex
	toolMutationsLocked atomic.Bool
}

// New initializes a Controller in safe stopped state (NEVER auto-starts a proxy).
func New(opts Options) *Controller {
	if opts.ListenAddr == "" {
		opts.ListenAddr = DefaultListenAddr
	}
	if opts.Browser == "" {
		opts.Browser = discovery.BrowserAuto
	}
	if opts.StateDir == "" {
		if envDir := strings.TrimSpace(os.Getenv("BROWSERLEASH_STATE_DIR")); envDir != "" {
			opts.StateDir = envDir
		} else if envDir := strings.TrimSpace(os.Getenv("CDPPROXY_STATE_DIR")); envDir != "" {
			opts.StateDir = envDir
		} else if opts.HomeDir != "" {
			opts.StateDir = filepath.Join(opts.HomeDir, ".browserleash")
		} else if dir, err := server.DefaultStateDir(); err == nil {
			opts.StateDir = dir
		}
	}
	if opts.ConnectTimeout <= 0 {
		opts.ConnectTimeout = 45 * time.Second
	}
	if opts.ProbeTimeout <= 0 {
		opts.ProbeTimeout = 1500 * time.Millisecond
	}
	if opts.VersionProbeTimeout <= 0 {
		opts.VersionProbeTimeout = 2500 * time.Millisecond
	}
	discoverFn := opts.DiscoverFn
	if discoverFn == nil {
		discoverFn = discovery.Discover
	}
	probeFn := opts.ProbeChromeDebuggingFn
	if probeFn == nil {
		probeFn = discovery.ProbeChromeDebugging
	}
	plat := opts.Platform
	if plat == nil {
		plat = platform.DefaultProvider()
	}

	legacyDir := LegacyStateDirFor(opts.StateDir, opts.HomeDir)
	if strings.TrimSpace(opts.PolicyPath) == "" && legacyDir != "" {
		MigrateLegacyStateIfNeeded(opts.StateDir, legacyDir)
	}

	var restoredMode *policy.Mode
	if savedMode, ok, err := LoadDesktopProtectionModeWithLegacyFallback(opts.StateDir, legacyDir); err == nil && ok {
		m := savedMode
		restoredMode = &m
	} else if err != nil {
		// Fail closed: invalid/corrupt/tampered preferences strictly pin to look_only
		// across direct StartProxy, connect, and policy reloads.
		m := policy.ModeLookOnly
		restoredMode = &m
	}

	return &Controller{
		opts:                   opts,
		discoverFn:             discoverFn,
		probeChromeDebuggingFn: probeFn,
		plat:                   plat,
		autoAllow:              platform.NewAutoAllowWindow(opts.Clock),
		controlAPI:             NewControlClient(3 * time.Second),
		mode:                   ModeStopped,
		targetBrowser:          string(opts.Browser),
		explicitGuardMode:      restoredMode,
		quitBehavior:           server.LoadQuitBehavior(opts.StateDir),
		onChange:               opts.OnChange,
	}
}

// SetOnChange registers or replaces the state change callback.
func (c *Controller) SetOnChange(fn func(StatusSnapshot)) {
	c.mu.Lock()
	c.onChange = fn
	c.mu.Unlock()
}

// StateDir returns the resolved state directory path.
func (c *Controller) StateDir() string {
	return c.opts.StateDir
}

// SetBrowserTarget validates and saves the target browser or loopback custom port used by
// prompt-free readiness checks and subsequent Connect calls. When changed while stopped or
// starting, any in-flight start attempt or stale setup error from the previous target is
// canceled and cleared cleanly so switching browsers mid-connect never connects the old target.
func (c *Controller) SetBrowserTarget(browser string, customPort int) (BrowserTarget, error) {
	target, err := ValidateBrowserTarget(browser, customPort)
	if err != nil {
		return BrowserTarget{}, err
	}
	var (
		clearedOrCanceled bool
		cancelStart       context.CancelFunc
		snap              StatusSnapshot
	)
	c.snapMu.Lock()
	c.mu.Lock()
	changed := c.targetBrowser != target.Browser || c.targetCustomPort != target.CustomPort
	c.targetBrowser = target.Browser
	c.targetCustomPort = target.CustomPort
	if changed && c.srv == nil && c.mode == ModeStarting {
		cancelStart = c.startCancel
		c.startCancel = nil
		c.mode = ModeStopped
		c.connectingBrowser = ""
		c.needsBrowserSetup = false
		c.userMessage = ""
		c.startSeq++
		c.stateEpoch++
		clearedOrCanceled = true
	} else if changed && c.srv == nil && c.mode == ModeStopped && (c.needsBrowserSetup || c.userMessage != "") {
		c.needsBrowserSetup = false
		c.userMessage = ""
		c.stateEpoch++
		clearedOrCanceled = true
	}
	c.mu.Unlock()
	if clearedOrCanceled {
		snap = c.snapshotNonOwnedLocked()
	}
	c.snapMu.Unlock()
	if cancelStart != nil {
		cancelStart()
	}
	if clearedOrCanceled {
		c.notify(snap)
	}
	return target, nil
}

// BrowserTarget returns the currently selected browser target.
func (c *Controller) BrowserTarget() BrowserTarget {
	c.mu.Lock()
	b := c.targetBrowser
	p := c.targetCustomPort
	c.mu.Unlock()
	if b == "" {
		b = string(c.opts.Browser)
	}
	if b == "" {
		b = string(discovery.BrowserAuto)
	}
	return BrowserTarget{Browser: b, CustomPort: p}
}

// CheckChromeDebuggingStatus performs a fast, prompt-free check of remote debugging readiness
// for the currently selected browser target.
func (c *Controller) CheckChromeDebuggingStatus(ctx context.Context) discovery.ChromeDebuggingStatus {
	target := c.BrowserTarget()
	return c.CheckChromeDebuggingStatusForTarget(ctx, target.Browser, target.CustomPort)
}

// CheckChromeDebuggingStatusForTarget performs a fast, prompt-free readiness check for a specific
// browser selector ("auto"|"chrome"|"brave"|"edge"|"arc"|"custom") and optional loopback customPort.
func (c *Controller) CheckChromeDebuggingStatusForTarget(ctx context.Context, browser string, customPort int) discovery.ChromeDebuggingStatus {
	if ctx == nil {
		ctx = context.Background()
	}
	target, err := ValidateBrowserTarget(browser, customPort)
	if err != nil {
		return discovery.ChromeDebuggingStatus{
			State:   discovery.ChromeDebugOff,
			Browser: "custom",
			Source:  "custom-port",
		}
	}
	if target.Browser == "custom" {
		return c.probeChromeDebuggingFn(ctx, discovery.ProbeOptions{
			CustomPort: target.CustomPort,
			HomeDir:    c.opts.HomeDir,
		})
	}
	return c.probeChromeDebuggingFn(ctx, discovery.ProbeOptions{
		Browser: discovery.Browser(target.Browser),
		HomeDir: c.opts.HomeDir,
	})
}

// Status refreshes and returns the live StatusSnapshot.
// When stopped, it checks whether an external CLI instance is alive on loopback.
func (c *Controller) Status(ctx context.Context) StatusSnapshot {
	snap, _, _ := c.refreshStatus(ctx)
	return snap
}

func (c *Controller) refreshStatus(ctx context.Context) (StatusSnapshot, externalProbeOutcome, error) {
	c.mu.Lock()
	ownedSrv := c.srv
	ownedPrx := c.prx
	mode := c.mode
	var probeEpoch, probeSeq uint64
	if (ownedSrv == nil || ownedPrx == nil) && mode != ModeStarting {
		c.probeSeq++
		probeEpoch = c.stateEpoch
		probeSeq = c.probeSeq
	}
	c.mu.Unlock()

	if ownedSrv != nil && ownedPrx != nil {
		snap := c.snapshotOwned(ownedSrv, ownedPrx)
		c.notify(snap)
		return snap, probeNone, nil
	}

	if mode == ModeStarting {
		return c.snapshotNonOwned(), probeNone, nil
	}

	// Probe for a live external CLI instance (safe loopback check with centralized Read-Only enforcement).
	probeOutcome, extState, extAddr, extStatus, probeErr := c.probeExternalCLI(ctx)
	if probeOutcome == probeConnected {
		snap, _ := c.commitExternalAttachment(ctx, false, 0, true, probeEpoch, probeSeq, extState, extAddr, extStatus)
		return snap, probeOutcome, nil
	}

	if probeOutcome == probeNone {
		c.mu.Lock()
		if c.stateEpoch != probeEpoch || probeSeq < c.extAppliedProbeSeq {
			c.mu.Unlock()
			return c.cachedSnapshot(), probeOutcome, probeErr
		}
		if c.srv == nil && c.mode == ModeExternalCLI {
			c.mode = ModeStopped
			c.extState = server.RuntimeState{}
			c.extListenAddr = ""
			c.extStatus = ControlStatus{}
			c.extBlockedEvents = 0
			c.extStatusStale = false
			c.extStatusWarning = ""
			c.extAppliedProbeSeq = probeSeq
			c.autoAllow.Cancel(platform.StopReasonProxyStopped)
		}
		c.mu.Unlock()
	} else {
		c.mu.Lock()
		superseded := c.stateEpoch != probeEpoch || probeSeq < c.extAppliedProbeSeq
		if !superseded && c.srv == nil && c.mode == ModeExternalCLI && c.extStatusStale {
			c.extStatusWarning = errMsgExternalUnlockUnconfirmed
		}
		c.mu.Unlock()
		if superseded {
			return c.cachedSnapshot(), probeOutcome, probeErr
		}
	}

	snap := c.snapshotNonOwned()
	c.notify(snap)
	return snap, probeOutcome, probeErr
}

// StartProxyWithTarget validates and atomically captures a browser/loopback port target before connecting.
func (c *Controller) StartProxyWithTarget(ctx context.Context, browser string, customPort int) (StatusSnapshot, error) {
	target, err := ValidateBrowserTarget(browser, customPort)
	if err != nil {
		return c.Status(ctx), err
	}
	return c.startProxy(ctx, &target)
}

// StartProxy starts the in-process proxy & server (or attaches to an existing external CLI).
func (c *Controller) StartProxy(ctx context.Context) (StatusSnapshot, error) {
	return c.startProxy(ctx, nil)
}

func (c *Controller) startProxy(ctx context.Context, explicitTarget *BrowserTarget) (StatusSnapshot, error) {
	c.mu.Lock()
	if c.srv != nil && c.prx != nil {
		srv, prx := c.srv, c.prx
		c.mu.Unlock()
		return c.snapshotOwned(srv, prx), nil
	}
	if c.mode == ModeStarting {
		c.mu.Unlock()
		return c.snapshotNonOwned(), nil
	}

	var (
		targetBrowser    string
		targetCustomPort int
	)
	if explicitTarget != nil {
		// Atomically persist and capture the explicit target in the same critical section
		// that enters ModeStarting so a concurrent SetBrowserTarget cannot swap it mid-start.
		c.targetBrowser = explicitTarget.Browser
		c.targetCustomPort = explicitTarget.CustomPort
		targetBrowser = explicitTarget.Browser
		targetCustomPort = explicitTarget.CustomPort
	} else {
		targetBrowser = c.targetBrowser
		targetCustomPort = c.targetCustomPort
		if targetBrowser == "" {
			targetBrowser = string(c.opts.Browser)
		}
		if targetBrowser == "" {
			targetBrowser = string(discovery.BrowserAuto)
		}
	}

	startCtx, cancel := context.WithCancel(ctx)
	c.mode = ModeStarting
	c.connectingBrowser = ""
	if targetBrowser != string(discovery.BrowserAuto) && targetBrowser != "custom" {
		if friendly := FriendlyBrowserName(targetBrowser); friendly != "Browser" {
			c.connectingBrowser = friendly
		}
	}
	c.startCancel = cancel
	c.startSeq++
	c.stateEpoch++
	mySeq := c.startSeq
	c.needsBrowserSetup = false
	c.userMessage = ""
	c.mu.Unlock()

	c.notify(c.snapshotNonOwned())

	// 1. Check if an external CLI is already running on this stateDir.
	_, probeSeq1 := c.beginExternalProbe()
	switch outcome, extState, extAddr, extStatus, _ := c.probeExternalCLI(startCtx); outcome {
	case probeConnected:
		snap, attachErr := c.attachExternalAfterStart(startCtx, mySeq, probeSeq1, extState, extAddr, extStatus)
		cancel()
		return snap, attachErr
	case probeBusyLivePID:
		cancel()
		c.abortStart(mySeq, false, errExternalProxyBusy.Error())
		return c.snapshotNonOwned(), errExternalProxyBusy
	}

	// 2. Discover an active browser remote-debugging port for the chosen target.
	discoverOpts := discovery.Options{
		Upstream: c.opts.Upstream,
		Browser:  c.opts.Browser,
		HomeDir:  c.opts.HomeDir,
	}
	if strings.TrimSpace(discoverOpts.Upstream) == "" {
		if targetBrowser == "custom" {
			if targetCustomPort < 1 || targetCustomPort > 65535 {
				cancel()
				c.abortStart(mySeq, false, "Custom port must be between 1 and 65535.")
				return c.snapshotNonOwned(), fmt.Errorf("custom port must be between 1 and 65535 (got %d)", targetCustomPort)
			}
			// Strictly pin custom port to 127.0.0.1 loopback (never allow remote hosts).
			discoverOpts.Upstream = fmt.Sprintf("http://127.0.0.1:%d", targetCustomPort)
			discoverOpts.Browser = discovery.BrowserAuto
		} else {
			discoverOpts.Browser = discovery.Browser(targetBrowser)
		}
	}
	ep, err := c.discoverFn(startCtx, discoverOpts)
	if err != nil {
		wasCanceled := errors.Is(startCtx.Err(), context.Canceled)
		cancel()
		if wasCanceled {
			return c.abortStart(mySeq, false, ""), nil
		}
		if targetBrowser == "custom" && targetCustomPort > 0 {
			return c.abortStart(mySeq, false, fmt.Sprintf("Could not find a Chromium debugging endpoint on 127.0.0.1:%d. Check that remote debugging is active on that port and try again.", targetCustomPort)), nil
		}
		setupBrowser := "your browser"
		if targetBrowser != "" && targetBrowser != string(discovery.BrowserAuto) {
			if friendly := FriendlyBrowserName(targetBrowser); friendly != "Browser" {
				setupBrowser = friendly
			}
		}
		return c.abortStart(mySeq, true, fmt.Sprintf("Click Try Again below and click Allow once in %s.", setupBrowser)), nil
	}

	// Defense-in-depth: reject conflicting browser identities when an explicit named target was requested.
	if strings.TrimSpace(c.opts.Upstream) == "" &&
		targetBrowser != "" &&
		targetBrowser != string(discovery.BrowserAuto) &&
		targetBrowser != "custom" {
		wantFriendly := FriendlyBrowserName(targetBrowser)
		gotFriendly := ResolveConnectedBrowserName(ep.Browser, ep.UserDataDir)
		conflict := gotFriendly != "Browser" && gotFriendly != wantFriendly &&
			!(wantFriendly == "Chrome" && gotFriendly == "Chromium")
		if conflict {
			cancel()
			c.abortStart(mySeq, true, fmt.Sprintf("Found %s instead of %s. Open %s with remote debugging enabled and click Try Again.", gotFriendly, wantFriendly, wantFriendly))
			return c.snapshotNonOwned(), nil
		}
	}

	// 3. Load policy file (explicit PolicyPath or default <stateDir>/policy.yaml).
	// Desktop defaults to Auto (safe) (safe_assist) on fresh first run unless user explicitly
	// selected another mode (persisted in desktop_prefs.json) or a custom policy file sets mode/readonly.
	watchPath := c.resolvedPolicyWatchPath()
	explicitPolicyPath := strings.TrimSpace(c.opts.PolicyPath) != ""
	var (
		polCfg          policy.Config
		initialStamp    policyFileStamp
		hasCustomPolicy bool
		policyWarning   string
	)
	if explicitPolicyPath {
		polCfg, initialStamp, err = loadPolicyWithStamp(watchPath)
		if err != nil {
			cancel()
			if errors.Is(err, policy.ErrPolicySymlink) {
				c.abortStart(mySeq, false, "Custom policy file cannot be a symlink. Please use a regular file.")
			} else {
				c.abortStart(mySeq, false, "Could not load your policy file. Please check its formatting and try again.")
			}
			return c.snapshotNonOwned(), fmt.Errorf("load policy: %w", err)
		}
		hasCustomPolicy = true
	} else if watchPath != "" {
		cfg, stamp, warn, loaded := probeOptionalPolicyFile(watchPath)
		if !stamp.exists && !loaded && warn == "" {
			if legacyDir := LegacyStateDirFor(c.opts.StateDir, c.opts.HomeDir); server.CanFallbackToLegacyPolicy(c.opts.StateDir, legacyDir) {
				legacyPolicyPath := filepath.Join(legacyDir, "policy.yaml")
				if lCfg, _, lWarn, lLoaded := probeOptionalPolicyFile(legacyPolicyPath); lLoaded {
					cfg = lCfg
					loaded = true
				} else if lWarn != "" {
					warn = lWarn
				}
			}
		}
		polCfg = cfg
		initialStamp = stamp
		policyWarning = warn
		hasCustomPolicy = loaded
	}

	polEngine, err := policy.NewEngineWithMode(polCfg, nil, false, DefaultDesktopProtectionMode, watchPath)
	if err != nil {
		cancel()
		c.abortStart(mySeq, false, "Could not initialize safety policy.")
		return c.snapshotNonOwned(), err
	}
	c.mu.Lock()
	explicitMode, hasExplicit := c.lockedExplicitGuardMode()
	if !hasExplicit {
		legacyDir := LegacyStateDirFor(c.opts.StateDir, c.opts.HomeDir)
		if savedMode, ok, prefsErr := LoadDesktopProtectionModeWithLegacyFallback(c.opts.StateDir, legacyDir); prefsErr != nil {
			m := policy.ModeLookOnly
			c.explicitGuardMode = &m
			explicitMode = m
			hasExplicit = true
		} else if ok {
			m := savedMode
			c.explicitGuardMode = &m
			explicitMode = m
			hasExplicit = true
		}
	}
	if hasExplicit {
		_, _ = polEngine.SetMode(explicitMode)
	}
	c.mu.Unlock()

	auditPath := ""
	if c.opts.StateDir != "" {
		auditPath = filepath.Join(c.opts.StateDir, "audit.jsonl")
	}
	auditLogger, err := audit.NewLogger(auditPath, audit.DefaultRingCapacity)
	if err != nil {
		cancel()
		c.abortStart(mySeq, false, "Could not open local activity log.")
		return c.snapshotNonOwned(), err
	}

	noFocus := true
	if c.opts.NoFocus != nil {
		noFocus = *c.opts.NoFocus
	}

	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL:   ep.WSURL,
		UpstreamHTTPURL: ep.HTTPBaseURL,
		BrowserName:     ep.Browser,
		NoFocus:         noFocus,
		Policy:          polEngine,
		Audit:           auditLogger,
	})
	if err != nil {
		_ = auditLogger.Close()
		cancel()
		c.abortStart(mySeq, false, "Could not create browser proxy.")
		return c.snapshotNonOwned(), err
	}

	// 4. Connect to browser upstream (gives the user time to click "Allow" once).
	resolvedBrowser := ResolveConnectedBrowserName(ep.Browser, ep.UserDataDir)
	resolvedPort := ExtractEndpointPort(ep.HTTPBaseURL, ep.WSURL)
	if resolvedPort == 0 && targetBrowser == "custom" && targetCustomPort > 0 {
		resolvedPort = targetCustomPort
	}
	resolvedProfile := discovery.SanitizeProfileDisplayName(ep.ProfileName)
	if resolvedProfile == "" {
		resolvedProfile = SanitizeProfileLabel(ep.UserDataDir)
	}
	browserLabel := resolvedBrowser
	browserSubject := resolvedBrowser
	if browserLabel == "Browser" {
		browserLabel = "your browser"
		browserSubject = "Your browser"
	}
	var (
		notifyStarting bool
		startingSnap   StatusSnapshot
	)
	c.snapMu.Lock()
	c.mu.Lock()
	if c.startSeq == mySeq && c.mode == ModeStarting && c.srv == nil {
		if resolvedBrowser != "Browser" {
			c.connectingBrowser = resolvedBrowser
		} else {
			c.connectingBrowser = ""
		}
		c.userMessage = fmt.Sprintf("Check %s and click Allow to finish connecting.", browserLabel)
		notifyStarting = true
	}
	c.mu.Unlock()
	if notifyStarting {
		startingSnap = c.snapshotNonOwnedLocked()
	}
	c.snapMu.Unlock()
	if notifyStarting {
		c.notify(startingSnap)
	}

	connectCtx, connectCancel := context.WithTimeout(startCtx, c.opts.ConnectTimeout)
	err = prx.Connect(connectCtx)
	connectCancel()
	if err != nil {
		wasCanceled := errors.Is(startCtx.Err(), context.Canceled)
		_ = prx.Close()
		_ = auditLogger.Close()
		cancel()
		if wasCanceled {
			return c.abortStart(mySeq, false, ""), nil
		}
		switch {
		case errors.Is(err, proxy.ErrUpstreamApprovalDenied):
			return c.abortStart(mySeq, false, fmt.Sprintf("%s denied the connection request. Click Connect Browser and choose Allow in %s.", browserSubject, browserLabel)), nil
		case errors.Is(err, proxy.ErrUpstreamApprovalTimeout):
			return c.abortStart(mySeq, false, fmt.Sprintf("Timed out waiting for %s approval. Click Connect Browser and click Allow in %s.", browserLabel, browserLabel)), nil
		case errors.Is(err, proxy.ErrUpstreamEndpointStale):
			if ep.IsSyntheticDevToolsBrowserFallback() {
				return c.abortStart(mySeq, true, fmt.Sprintf("Local port did not accept a %s remote debugging connection. Turn on remote debugging and click Try Again.", browserLabel)), nil
			}
			return c.abortStart(mySeq, false, fmt.Sprintf("%s debugging session expired or changed. Click Connect Browser to rediscover and reconnect.", browserSubject)), nil
		case errors.Is(err, proxy.ErrUpstreamInvalidProtocol):
			if ep.IsSyntheticDevToolsBrowserFallback() {
				return c.abortStart(mySeq, true, fmt.Sprintf("Local port did not respond like a %s remote debugging endpoint. Turn on remote debugging and click Try Again.", browserLabel)), nil
			}
			return c.abortStart(mySeq, false, fmt.Sprintf("Could not finish connecting to %s. Click Connect Browser and try again.", browserLabel)), nil
		case errors.Is(err, proxy.ErrUpstreamUnreachable):
			return c.abortStart(mySeq, true, fmt.Sprintf("Click Try Again below and click Allow once in %s.", browserLabel)), nil
		default:
			return c.abortStart(mySeq, false, fmt.Sprintf("Could not finish connecting to %s. Click Connect Browser and click Allow in %s.", browserLabel, browserLabel)), nil
		}
	}

	// 4b. Establish real browser product identity over CDP Browser.getVersion (bounded
	// by VersionProbeTimeout, default 2.5s) so stale HTTP 404 DevToolsActivePort records can
	// never silently connect an explicit target to a conflicting browser, and Auto/Custom
	// targets get exact labels. For explicit named targets lacking independent HTTP 200
	// ownership confirmation (ep.RequiresApproval), fail closed on timeout or unavailable
	// identity and offer retry.
	explicitNamedTarget := strings.TrimSpace(c.opts.Upstream) == "" &&
		targetBrowser != "" &&
		targetBrowser != string(discovery.BrowserAuto) &&
		targetBrowser != "custom"
	verCtx, verCancel := context.WithTimeout(startCtx, c.opts.VersionProbeTimeout)
	cdpProduct := prx.ProbeBrowserProduct(verCtx)
	verCancel()
	productBrowser := FriendlyBrowserName(cdpProduct)
	if explicitNamedTarget && ep.RequiresApproval && (cdpProduct == "" || productBrowser == "Browser") {
		wantFriendly := FriendlyBrowserName(targetBrowser)
		_ = prx.Close()
		_ = auditLogger.Close()
		cancel()
		c.abortStart(mySeq, true, fmt.Sprintf("Could not verify that the debugging port belongs to %s. Check %s and click Try Again.", wantFriendly, wantFriendly))
		return c.snapshotNonOwned(), nil
	}
	if cdpProduct != "" && productBrowser != "Browser" {
		if explicitNamedTarget {
			wantFriendly := FriendlyBrowserName(targetBrowser)
			definiteConflict := false
			switch productBrowser {
			case "Edge", "Brave", "Arc":
				definiteConflict = wantFriendly != productBrowser
			case "Chrome", "Chromium":
				// Real Edge always reports Edg/..., whereas Chromium forks (Brave/Arc)
				// often report Chrome/... in Browser.getVersion.
				definiteConflict = wantFriendly == "Edge"
			}
			if definiteConflict {
				_ = prx.Close()
				_ = auditLogger.Close()
				cancel()
				c.abortStart(mySeq, true, fmt.Sprintf("Found %s instead of %s. Open %s with remote debugging enabled and click Try Again.", productBrowser, wantFriendly, wantFriendly))
				return c.snapshotNonOwned(), nil
			}
		}
		authoritativeOverride := resolvedBrowser == "Browser" ||
			((productBrowser == "Edge" || productBrowser == "Brave" || productBrowser == "Arc") && resolvedBrowser != productBrowser) ||
			(productBrowser == "Chromium" && resolvedBrowser == "Chrome") ||
			((productBrowser == "Chrome" || productBrowser == "Chromium") && resolvedBrowser == "Edge")
		if authoritativeOverride {
			if resolvedBrowser != "Browser" && resolvedBrowser != productBrowser && !(resolvedBrowser == "Chrome" && productBrowser == "Chromium") {
				// Clear stale profile derived from another browser's UserDataDir.
				resolvedProfile = ""
			}
			resolvedBrowser = productBrowser
		}
	}

	// 5. Re-check for an external CLI that may have started during discovery/connect
	// BEFORE binding or touching state.json, so we NEVER overwrite or delete its state.
	_, probeSeq2 := c.beginExternalProbe()
	switch outcome, extState, extAddr, extStatus, _ := c.probeExternalCLI(startCtx); outcome {
	case probeConnected:
		_ = prx.Close()
		_ = auditLogger.Close()
		snap, attachErr := c.attachExternalAfterStart(startCtx, mySeq, probeSeq2, extState, extAddr, extStatus)
		cancel()
		return snap, attachErr
	case probeBusyLivePID:
		_ = prx.Close()
		_ = auditLogger.Close()
		cancel()
		c.abortStart(mySeq, false, errExternalProxyBusy.Error())
		return c.snapshotNonOwned(), errExternalProxyBusy
	}

	// Re-apply explicit UI guard mode override (if any) right before exposing the server.
	c.mu.Lock()
	if explicitMode, hasExplicit := c.lockedExplicitGuardMode(); hasExplicit && polEngine.Mode() != explicitMode {
		_, _ = polEngine.SetMode(explicitMode)
		prx.ReconcilePolicy()
	}
	c.mu.Unlock()

	// 6. Start hardened loopback HTTP/WS server + atomically claim 0600 state.json.
	srv, err := server.New(server.Config{
		ListenAddr: c.opts.ListenAddr,
		StateDir:   c.opts.StateDir,
		Proxy:      prx,
		ReloadPolicyFunc: func() error {
			return c.reloadOwnedPolicyFromDisk(prx, watchPath)
		},
	})
	if err != nil {
		_ = prx.Close()
		_ = auditLogger.Close()
		cancel()
		c.abortStart(mySeq, false, "Invalid local proxy address configuration.")
		return c.snapshotNonOwned(), err
	}
	if err := srv.Listen(); err != nil {
		_ = prx.Close()
		_ = auditLogger.Close()
		// If Listen failed because an external CLI just bound the port or claimed state.json,
		// attach if responsive or fail closed if busy/live.
		_, probeSeq3 := c.beginExternalProbe()
		switch outcome, extState, extAddr, extStatus, _ := c.probeExternalCLI(startCtx); outcome {
		case probeConnected:
			snap, attachErr := c.attachExternalAfterStart(startCtx, mySeq, probeSeq3, extState, extAddr, extStatus)
			cancel()
			return snap, attachErr
		case probeBusyLivePID:
			cancel()
			c.abortStart(mySeq, false, errExternalProxyBusy.Error())
			return c.snapshotNonOwned(), errExternalProxyBusy
		}
		if errors.Is(err, server.ErrStateOwnedByLiveProcess) {
			cancel()
			c.abortStart(mySeq, false, errExternalProxyBusy.Error())
			return c.snapshotNonOwned(), errExternalProxyBusy
		}
		cancel()
		c.abortStart(mySeq, false, "Local port is already in use by another application.")
		return c.snapshotNonOwned(), err
	}

	// 7. Commit owned state unless StopProxy/Shutdown interrupted us while starting.
	// Also apply any final explicit UI Read-Only override atomically inside the commit lock.
	c.mu.Lock()
	if c.startSeq != mySeq || startCtx.Err() != nil {
		c.mu.Unlock()
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(shutCtx)
		shutCancel()
		_ = prx.Close()
		_ = auditLogger.Close()
		return c.snapshotNonOwned(), nil
	}

	if explicitMode, hasExplicit := c.lockedExplicitGuardMode(); hasExplicit && polEngine.Mode() != explicitMode {
		_, _ = polEngine.SetMode(explicitMode)
		prx.ReconcilePolicy()
	}

	prx.SetOnStateChange(func() {
		go c.notifyOwnedProxyChange(srv, prx)
	})

	serveDone := make(chan struct{})
	var watchStop, watchDone chan struct{}
	if watchPath != "" {
		watchStop = make(chan struct{})
		watchDone = make(chan struct{})
	}
	c.srv = srv
	c.prx = prx
	c.auditLogger = auditLogger
	c.serveDone = serveDone
	c.watchStop = watchStop
	c.watchDone = watchDone
	c.hasCustomPolicy = hasCustomPolicy
	c.policyWarning = policyWarning
	c.startCancel = nil
	c.connectingBrowser = ""
	c.connectedBrowser = resolvedBrowser
	c.connectedPort = resolvedPort
	c.connectedProfile = resolvedProfile
	c.mode = ModeRunning
	c.extStatusStale = false
	c.extStatusWarning = ""
	c.stateEpoch++
	c.needsBrowserSetup = false
	c.userMessage = ""
	c.mu.Unlock()
	cancel()

	c.policyMu.Lock()
	c.policyStamp = initialStamp
	c.policyMu.Unlock()

	go func() {
		_ = srv.Serve()
		close(serveDone)
	}()
	if watchStop != nil {
		go c.watchPolicyLoop(watchPath, prx, watchStop, watchDone)
	}

	snap := c.snapshotOwned(srv, prx)
	c.notify(snap)
	return snap, nil
}

func (c *Controller) lockedExplicitGuardMode() (policy.Mode, bool) {
	if c.explicitGuardMode == nil {
		return "", false
	}
	return *c.explicitGuardMode, true
}

func (c *Controller) notifyOwnedProxyChange(srv *server.Server, prx *proxy.Proxy) {
	c.mu.Lock()
	stillOwned := c.srv == srv && c.prx == prx
	c.mu.Unlock()
	if !stillOwned {
		return
	}
	snap := c.snapshotOwned(srv, prx)
	c.notify(snap)
}

func resolveExternalGuardMode(st ControlStatus) policy.Mode {
	if parsed, err := policy.ParseMode(strings.ToLower(strings.TrimSpace(st.Mode))); err == nil {
		return parsed
	}
	if st.ReadOnly {
		return policy.ModeLookOnly
	}
	return policy.ModeSafeAssist
}

func modeStrictness(m policy.Mode) int {
	switch m {
	case policy.ModeLookOnly:
		return 2
	case policy.ModeAskRisky:
		return 1
	default:
		return 0
	}
}

func (c *Controller) bumpStateEpoch() {
	c.mu.Lock()
	c.stateEpoch++
	c.mu.Unlock()
}

func (c *Controller) beginExternalProbe() (epoch uint64, seq uint64) {
	c.mu.Lock()
	c.probeSeq++
	epoch = c.stateEpoch
	seq = c.probeSeq
	c.mu.Unlock()
	return epoch, seq
}

func (c *Controller) attachExternalAfterStart(ctx context.Context, seq uint64, probeSeq uint64, extState server.RuntimeState, extAddr string, extStatus ControlStatus) (StatusSnapshot, error) {
	return c.commitExternalAttachment(ctx, true, seq, false, 0, probeSeq, extState, extAddr, extStatus)
}

// commitExternalAttachment centralizes ALL external CLI attachment paths (StartProxy AND Status polls)
// so that explicitReadOnly == true is ALWAYS enforced before entering ModeExternalCLI.
// If the external CLI is writable and enabling Read-Only fails, this fails closed without attaching.
func (c *Controller) commitExternalAttachment(
	ctx context.Context,
	requireSeq bool,
	seq uint64,
	checkEpoch bool,
	expectedEpoch uint64,
	probeSeq uint64,
	extState server.RuntimeState,
	extAddr string,
	extStatus ControlStatus,
) (StatusSnapshot, error) {
	const errMsg = "Could not enable Read-Only Mode on the running CLI proxy."

	for {
		c.mu.Lock()
		if checkEpoch && (c.stateEpoch != expectedEpoch || probeSeq < c.extAppliedProbeSeq) {
			c.mu.Unlock()
			return c.cachedSnapshot(), nil
		}
		if c.srv != nil && c.prx != nil {
			srv, prx := c.srv, c.prx
			c.mu.Unlock()
			return c.snapshotOwned(srv, prx), nil
		}
		if requireSeq {
			if c.startSeq != seq {
				c.mu.Unlock()
				return c.snapshotNonOwned(), nil
			}
		} else if c.mode == ModeStarting {
			c.mu.Unlock()
			return c.snapshotNonOwned(), nil
		}

		extMode := resolveExternalGuardMode(extStatus)
		var desiredEnforceMode policy.Mode
		// Only enforce a stricter pre-attach user selection when transitioning INTO ModeExternalCLI.
		// Passive status polling on an already-attached external CLI MUST NEVER overwrite or
		// downgrade the external CLI's authoritative mode (especially look_only).
		if c.mode != ModeExternalCLI && c.explicitGuardMode != nil &&
			modeStrictness(*c.explicitGuardMode) > modeStrictness(extMode) {
			desiredEnforceMode = *c.explicitGuardMode
		}
		if desiredEnforceMode == "" {
			if requireSeq {
				c.startCancel = nil
			}
			c.mode = ModeExternalCLI
			c.extState = extState
			c.extListenAddr = extAddr
			c.extStatus = extStatus
			c.extStatusStale = false
			c.extStatusWarning = ""
			if probeSeq > c.extAppliedProbeSeq {
				c.extAppliedProbeSeq = probeSeq
			}
			c.needsBrowserSetup = false
			c.userMessage = ""
			c.mu.Unlock()

			axTrusted := c.plat.IsAccessibilityTrusted()
			c.autoAllow.SyncLockState(true, extStatus.Locked, axTrusted, extStatus.LockGeneration)

			snap := c.snapshotNonOwned()
			c.notify(snap)
			return snap, nil
		}
		c.mu.Unlock()

		enforceCtx, enforceCancel := context.WithTimeout(ctx, 2*time.Second)
		activeMode, err := c.controlAPI.SetMode(enforceCtx, extState, string(desiredEnforceMode))
		enforceCancel()
		if err != nil || activeMode != string(desiredEnforceMode) {
			failMsg := errMsg
			if desiredEnforceMode == policy.ModeAskRisky {
				failMsg = "Could not enable Ask on Risky mode on the running CLI proxy."
			}
			if !c.failExternalAttachment(requireSeq, seq, checkEpoch, expectedEpoch, probeSeq, failMsg) {
				return c.cachedSnapshot(), nil
			}
			if err != nil {
				return c.snapshotNonOwned(), fmt.Errorf("%s: %w", failMsg, err)
			}
			return c.snapshotNonOwned(), errors.New(failMsg)
		}
		extStatus.Mode = string(desiredEnforceMode)
		extStatus.ReadOnly = desiredEnforceMode == policy.ModeLookOnly
	}
}

func (c *Controller) failExternalAttachment(requireSeq bool, seq uint64, checkEpoch bool, expectedEpoch uint64, probeSeq uint64, msg string) bool {
	c.mu.Lock()
	if !requireSeq && checkEpoch && (c.stateEpoch != expectedEpoch || probeSeq < c.extAppliedProbeSeq) {
		c.mu.Unlock()
		return false
	}
	if c.srv == nil {
		if requireSeq {
			if c.startSeq == seq {
				c.mode = ModeStopped
				c.startCancel = nil
				c.stateEpoch++
				c.extState = server.RuntimeState{}
				c.extListenAddr = ""
				c.extStatus = ControlStatus{}
				c.extBlockedEvents = 0
				c.extStatusStale = false
				c.extStatusWarning = ""
				c.needsBrowserSetup = false
				c.userMessage = msg
			}
		} else if c.mode != ModeStarting {
			if c.mode == ModeExternalCLI {
				c.autoAllow.Cancel(platform.StopReasonProxyStopped)
			}
			c.mode = ModeStopped
			c.stateEpoch++
			if probeSeq > c.extAppliedProbeSeq {
				c.extAppliedProbeSeq = probeSeq
			}
			c.extState = server.RuntimeState{}
			c.extListenAddr = ""
			c.extStatus = ControlStatus{}
			c.extBlockedEvents = 0
			c.extStatusStale = false
			c.extStatusWarning = ""
			c.needsBrowserSetup = false
			c.userMessage = msg
		}
	}
	c.mu.Unlock()
	c.notify(c.snapshotNonOwned())
	return true
}

func (c *Controller) abortStart(seq uint64, needsSetup bool, msg string) StatusSnapshot {
	var (
		aborted bool
		snap    StatusSnapshot
	)
	c.snapMu.Lock()
	c.mu.Lock()
	if c.startSeq == seq && c.srv == nil {
		c.mode = ModeStopped
		c.connectingBrowser = ""
		c.startCancel = nil
		c.stateEpoch++
		c.needsBrowserSetup = needsSetup
		c.userMessage = msg
		aborted = true
	}
	c.mu.Unlock()
	snap = c.snapshotNonOwnedLocked()
	c.snapMu.Unlock()
	if aborted {
		c.notify(snap)
	}
	return snap
}

// StopProxy stops the in-process proxy & server cleanly and releases the bound port.
// If connected to an external CLI, it NEVER stops or kills the external CLI process
// and NEVER modifies or deletes its state.json.
func (c *Controller) StopProxy(ctx context.Context) StatusSnapshot {
	return c.stopInternal(ctx, platform.StopReasonProxyStopped)
}

// Shutdown cleanly stops any owned in-process proxy on application exit without touching
// an external CLI instance.
func (c *Controller) Shutdown(ctx context.Context) {
	_ = c.stopInternal(ctx, platform.StopReasonAppQuit)
}

func (c *Controller) stopInternal(ctx context.Context, stopReason platform.StopReason) StatusSnapshot {
	// Always cancel Layer B timed auto-allow immediately.
	c.autoAllow.Cancel(stopReason)

	c.mu.Lock()
	// External CLI coexistence: NEVER kill or stop an external CLI process.
	if c.mode == ModeExternalCLI && c.srv == nil {
		c.mu.Unlock()
		return c.snapshotNonOwned()
	}

	cancelStart := c.startCancel
	c.startCancel = nil
	c.startSeq++
	c.stateEpoch++

	srv := c.srv
	prx := c.prx
	logger := c.auditLogger
	serveDone := c.serveDone
	watchStop := c.watchStop
	watchDone := c.watchDone

	c.srv = nil
	c.prx = nil
	c.auditLogger = nil
	c.serveDone = nil
	c.watchStop = nil
	c.watchDone = nil
	c.hasCustomPolicy = false
	c.policyWarning = ""
	c.connectedBrowser = ""
	c.connectedPort = 0
	c.connectedProfile = ""
	c.mode = ModeStopped
	c.needsBrowserSetup = false
	c.userMessage = ""
	c.mu.Unlock()

	if cancelStart != nil {
		cancelStart()
	}
	if watchStop != nil {
		close(watchStop)
		if watchDone != nil {
			<-watchDone
		}
	}

	if srv != nil {
		shutCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
		if serveDone != nil {
			<-serveDone
		}
	}
	if prx != nil {
		_ = prx.Close()
	}
	if logger != nil {
		_ = logger.Close()
	}

	snap := c.snapshotNonOwned()
	c.notify(snap)
	return snap
}

// PauseAI engages the Instant Kill Switch and immediately cancels any active Layer B window.
// It is strictly idempotent and NEVER unlocks.
func (c *Controller) PauseAI(ctx context.Context) (StatusSnapshot, error) {
	c.autoAllow.Cancel(platform.StopReasonKillSwitchLocked)

	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	mode := c.mode
	extState := c.extState
	c.mu.Unlock()

	if srv != nil && prx != nil {
		prx.Lock("desktop_kill_switch")
		c.bumpStateEpoch()
		snap := c.snapshotOwned(srv, prx)
		c.notify(snap)
		return snap, nil
	}

	if mode == ModeExternalCLI {
		_, err := c.controlAPI.Lock(ctx, extState)
		if err == nil {
			c.clearExternalStaleOnLock(extState)
		} else {
			c.bumpStateEpoch()
		}
		if err != nil {
			return c.Status(ctx), err
		}
		return c.Status(ctx), nil
	}

	return c.snapshotNonOwned(), errors.New("BrowserLeash is not currently running")
}

// ResumeAI releases the Kill Switch. It is strictly idempotent and NEVER locks.
func (c *Controller) ResumeAI(ctx context.Context) (StatusSnapshot, error) {
	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	mode := c.mode
	extState := c.extState
	c.mu.Unlock()

	if srv != nil && prx != nil {
		prx.Unlock()
		c.bumpStateEpoch()
		snap := c.snapshotOwned(srv, prx)
		c.notify(snap)
		return snap, nil
	}

	if mode == ModeExternalCLI {
		err := c.controlAPI.Unlock(ctx, extState)
		if err != nil {
			c.bumpStateEpoch()
			return c.Status(ctx), err
		}
		// POST /control/unlock was acknowledged for this external CLI.
		// Immediately invalidate pre-unlock cached locked=true state, advance SnapshotSeq,
		// and notify sinks so both JS and tray clear Paused immediately and fence any
		// delayed pre-unlock callbacks with lower SnapshotSeq.
		if unconfirmedSnap, invalidated := c.invalidateExternalLockedState(extState); invalidated {
			c.notify(unconfirmedSnap)
		}
		snap, outcome, probeErr := c.refreshStatus(ctx)
		if outcome == probeBusyLivePID {
			if probeErr != nil {
				return snap, fmt.Errorf("guard resumed, but could not refresh external CLI status: %w", probeErr)
			}
			return snap, errors.New("guard resumed, but could not refresh external CLI status")
		}
		return snap, nil
	}

	return c.snapshotNonOwned(), errors.New("BrowserLeash is not currently running")
}

func sameExternalCLI(a, b server.RuntimeState) bool {
	if a.InstanceID != "" || b.InstanceID != "" {
		return a.InstanceID == b.InstanceID && a.PID == b.PID
	}
	return a.PID == b.PID && a.ListenAddr == b.ListenAddr && a.ControlToken == b.ControlToken
}

func (c *Controller) invalidateExternalLockedState(extState server.RuntimeState) (StatusSnapshot, bool) {
	c.snapMu.Lock()
	defer c.snapMu.Unlock()

	c.mu.Lock()
	c.stateEpoch++
	matched := c.srv == nil && c.mode == ModeExternalCLI && sameExternalCLI(c.extState, extState)
	if matched {
		c.extStatus.Locked = false
		c.extStatusStale = true
		c.extStatusWarning = ""
	}
	c.mu.Unlock()
	if !matched {
		return StatusSnapshot{}, false
	}
	return c.snapshotNonOwnedLocked(), true
}

func (c *Controller) clearExternalStaleOnLock(extState server.RuntimeState) {
	c.snapMu.Lock()
	c.mu.Lock()
	c.stateEpoch++
	if c.srv == nil && c.mode == ModeExternalCLI && sameExternalCLI(c.extState, extState) && c.extStatusStale {
		c.extStatus.Locked = true
		c.extStatusStale = false
		c.extStatusWarning = ""
	}
	c.mu.Unlock()
	c.snapMu.Unlock()
}

// SetReadOnly toggles global Read-Only Mode live (or saves the preference before/during startup).
func (c *Controller) SetReadOnly(ctx context.Context, enabled bool) (StatusSnapshot, error) {
	if enabled {
		return c.SetProtectionMode(ctx, ProtectionModeLookOnly)
	}
	return c.SetProtectionMode(ctx, ProtectionModeSafeAssist)
}

func friendlyProtectionModeLabel(mode policy.Mode) string {
	switch mode {
	case policy.ModeLookOnly:
		return "Read only"
	case policy.ModeAskRisky:
		return "Ask first"
	case policy.ModeSafeAssist:
		return "Auto (safe)"
	default:
		return string(mode)
	}
}

func formatModeSaveWarning(mode policy.Mode) string {
	lbl := friendlyProtectionModeLabel(mode)
	return fmt.Sprintf(
		"Switched to %s for this session, but could not save your preference for future restarts. Check permissions on your BrowserLeash config folder and click %s again to retry.",
		lbl,
		lbl,
	)
}

func (c *Controller) QuitBehavior() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.quitBehavior
}

func (c *Controller) SetQuitBehavior(behavior string) (StatusSnapshot, error) {
	c.quitPrefsMu.Lock()
	if c.toolMutationsLocked.Load() {
		c.quitPrefsMu.Unlock()
		return c.snapshotNonOwned(), errors.New("BrowserLeash is quitting")
	}
	c.mu.Lock()
	srv := c.srv
	c.mu.Unlock()
	err := srv.SaveQuitBehavior(c.opts.StateDir, behavior)
	if err == nil {
		c.mu.Lock()
		c.quitBehavior = behavior
		c.mu.Unlock()
	}
	c.quitPrefsMu.Unlock()
	snap := c.snapshotNonOwned()
	if err == nil {
		c.notify(snap)
	}
	return snap, err
}

// SetProtectionMode switches between "look_only", "ask_risky", and "safe_assist".
func (c *Controller) SetProtectionMode(ctx context.Context, mode string) (StatusSnapshot, error) {
	parsedMode, err := policy.ParseMode(strings.ToLower(strings.TrimSpace(mode)))
	if err != nil {
		return c.Status(ctx), fmt.Errorf("unknown protection mode %q", mode)
	}

	c.mu.Lock()
	val := parsedMode
	c.explicitGuardMode = &val
	c.stateEpoch++
	srv := c.srv
	prx := c.prx
	ctrlMode := c.mode
	extState := c.extState
	c.mu.Unlock()

	if srv != nil && prx != nil {
		activeMode, _, _, setErr := prx.SetProtectionMode(parsedMode)
		if setErr != nil {
			return c.snapshotOwned(srv, prx), setErr
		}
		saveErr := SaveDesktopProtectionMode(c.opts.StateDir, activeMode)
		var warnMsg string
		if saveErr != nil {
			warnMsg = formatModeSaveWarning(activeMode)
		}
		c.mu.Lock()
		c.modeSaveWarning = warnMsg
		c.mu.Unlock()
		prx.Audit().Record(audit.Entry{
			ClientID: "desktop",
			Method:   "control_mode",
			Decision: audit.DecisionIntercept,
			Reason:   "mode=" + string(activeMode),
		})
		c.bumpStateEpoch()
		snap := c.snapshotOwned(srv, prx)
		c.notify(snap)
		if saveErr != nil {
			return snap, errors.New(warnMsg)
		}
		return snap, nil
	}

	if ctrlMode == ModeExternalCLI {
		_, err := c.controlAPI.SetMode(ctx, extState, string(parsedMode))
		c.bumpStateEpoch()
		if err != nil {
			return c.Status(ctx), err
		}
		saveErr := SaveDesktopProtectionMode(c.opts.StateDir, parsedMode)
		var warnMsg string
		if saveErr != nil {
			warnMsg = formatModeSaveWarning(parsedMode)
		}
		c.mu.Lock()
		c.modeSaveWarning = warnMsg
		c.mu.Unlock()
		snap := c.Status(ctx)
		if saveErr != nil {
			return snap, errors.New(warnMsg)
		}
		return snap, nil
	}

	saveErr := SaveDesktopProtectionMode(c.opts.StateDir, parsedMode)
	var warnMsg string
	if saveErr != nil {
		warnMsg = formatModeSaveWarning(parsedMode)
	}
	c.mu.Lock()
	c.modeSaveWarning = warnMsg
	c.mu.Unlock()
	snap := c.snapshotNonOwned()
	c.notify(snap)
	if saveErr != nil {
		return snap, errors.New(warnMsg)
	}
	return snap, nil
}

// EnableFullAccessUntilQuit requires ownership. An external CLI may outlive the app.
func (c *Controller) EnableFullAccessUntilQuit(ctx context.Context) (StatusSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return c.cachedSnapshot(), err
	}
	c.mu.Lock()
	srv, prx := c.srv, c.prx
	c.mu.Unlock()
	if srv == nil || prx == nil {
		return c.Status(ctx), errors.New("Until quit requires a browser connected by this desktop app.")
	}
	if _, err := prx.EnableFullAccessUntilQuit(); err != nil {
		return c.snapshotOwned(srv, prx), err
	}
	c.bumpStateEpoch()
	snap := c.snapshotOwned(srv, prx)
	c.notify(snap)
	return snap, nil
}

// EnableTemporaryFullAccess enables server-enforced Temporary Full Access for 5, 15, or 30 minutes.
// Strictly in-memory (NEVER written to policy.yaml); automatically reverts on timer expiry, Pause,
// Disconnect, End now, or switching to any safe mode.
func (c *Controller) EnableTemporaryFullAccess(ctx context.Context, durationMinutes int) (StatusSnapshot, error) {
	if !proxy.ValidFullAccessMinutes(durationMinutes) {
		return c.Status(ctx), fmt.Errorf("choose 5, 15, or 30 minutes for Temporary Full Access")
	}

	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	ctrlMode := c.mode
	extState := c.extState
	c.mu.Unlock()

	if srv != nil && prx != nil {
		if _, err := prx.EnableFullAccess(durationMinutes); err != nil {
			return c.snapshotOwned(srv, prx), err
		}
		c.bumpStateEpoch()
		snap := c.snapshotOwned(srv, prx)
		c.notify(snap)
		return snap, nil
	}

	if ctrlMode == ModeExternalCLI {
		if _, err := c.controlAPI.EnableFullAccess(ctx, extState, durationMinutes); err != nil {
			return c.Status(ctx), err
		}
		c.bumpStateEpoch()
		return c.Status(ctx), nil
	}

	return c.snapshotNonOwned(), errors.New("Connect your browser first to enable Temporary Full Access.")
}

// DisableTemporaryFullAccess immediately terminates Temporary Full Access and restores the prior safe mode.
func (c *Controller) DisableTemporaryFullAccess(ctx context.Context) (StatusSnapshot, error) {
	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	ctrlMode := c.mode
	extState := c.extState
	c.mu.Unlock()

	if srv != nil && prx != nil {
		prx.DisableFullAccess("manual_end")
		c.bumpStateEpoch()
		snap := c.snapshotOwned(srv, prx)
		c.notify(snap)
		return snap, nil
	}

	if ctrlMode == ModeExternalCLI {
		if _, err := c.controlAPI.DisableFullAccess(ctx, extState); err != nil {
			return c.Status(ctx), err
		}
		c.bumpStateEpoch()
		return c.Status(ctx), nil
	}

	return c.snapshotNonOwned(), nil
}

// DecideApproval resolves a pending HITL approval ("allow_once", "allow_site_15m", or "deny").
// When expectedInstanceID is provided, it rejects the decision if the active proxy instance_id
// has changed so an in-flight click from a previous connection can never decide a new instance's approval.
func (c *Controller) DecideApproval(ctx context.Context, id, decision string, expectedInstanceID ...string) (StatusSnapshot, error) {
	parsedDecision, err := proxy.ParseApprovalDecision(strings.ToLower(strings.TrimSpace(decision)))
	if err != nil {
		return c.Status(ctx), err
	}
	wantInst := ""
	if len(expectedInstanceID) > 0 {
		wantInst = strings.TrimSpace(expectedInstanceID[0])
	}

	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	ctrlMode := c.mode
	extState := c.extState
	extDecisionBinding := c.extStatus.DecisionInstanceBinding
	extInst := strings.TrimSpace(c.extStatus.InstanceID)
	if extInst == "" {
		extInst = strings.TrimSpace(extState.InstanceID)
	}
	c.mu.Unlock()

	if srv != nil && prx != nil {
		activeInst := strings.TrimSpace(srv.InstanceID())
		if wantInst != "" && activeInst != wantInst {
			snap := c.snapshotOwned(srv, prx)
			c.notify(snap)
			return snap, errors.New("Approval belongs to a previous BrowserLeash connection. Review the current request before deciding.")
		}
		err := prx.DecideApproval(strings.TrimSpace(id), parsedDecision)
		c.bumpStateEpoch()
		snap := c.snapshotOwned(srv, prx)
		c.notify(snap)
		return snap, err
	}

	if ctrlMode == ModeExternalCLI {
		if !extDecisionBinding {
			return c.Status(ctx), ErrExternalDecisionInstanceBindingUnsupported
		}
		if wantInst != "" && extInst != "" && extInst != wantInst {
			return c.Status(ctx), errors.New("Approval belongs to a previous BrowserLeash connection. Review the current request before deciding.")
		}
		if wantInst == "" {
			wantInst = extInst
		}
		err := c.controlAPI.DecideApproval(ctx, extState, id, string(parsedDecision), wantInst)
		c.bumpStateEpoch()
		return c.Status(ctx), err
	}

	return c.snapshotNonOwned(), errors.New("BrowserLeash is not currently running")
}

// ClearSiteGrants revokes a single domain's 15-minute grant or all active site grants when domain is empty.
func (c *Controller) ClearSiteGrants(ctx context.Context, domain string) (StatusSnapshot, error) {
	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	ctrlMode := c.mode
	extState := c.extState
	c.mu.Unlock()

	target := strings.TrimSpace(domain)

	if srv != nil && prx != nil {
		cleared := prx.ClearSiteGrants(target)
		c.bumpStateEpoch()
		snap := c.snapshotOwned(srv, prx)
		c.notify(snap)
		if target != "" && cleared == 0 {
			return snap, fmt.Errorf("could not revoke 15-minute access: matching site grant was not removed")
		}
		if target == "" && len(snap.SiteGrants) > 0 {
			return snap, fmt.Errorf("could not revoke all temporary site access")
		}
		return snap, nil
	}

	if ctrlMode == ModeExternalCLI {
		cleared, err := c.controlAPI.ClearSiteGrants(ctx, extState, target)
		c.bumpStateEpoch()
		snap := c.Status(ctx)
		if err != nil {
			return snap, err
		}
		if target != "" && cleared == 0 {
			return snap, fmt.Errorf("could not revoke 15-minute access: matching site grant was not removed")
		}
		if target == "" && len(snap.SiteGrants) > 0 {
			return snap, fmt.Errorf("could not revoke all temporary site access")
		}
		return snap, nil
	}

	return c.snapshotNonOwned(), errors.New("BrowserLeash is not currently running")
}

// CloseAITabs closes ONLY tabs created through CDPProxy, leaving user tabs untouched.
func (c *Controller) CloseAITabs(ctx context.Context) (CloseAITabsResult, error) {
	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	ctrlMode := c.mode
	extState := c.extState
	c.mu.Unlock()

	if srv != nil && prx != nil {
		closed, remaining := prx.CloseAITabs(ctx)
		c.bumpStateEpoch()
		snap := c.snapshotOwned(srv, prx)
		c.notify(snap)
		return CloseAITabsResult{
			Closed:    closed,
			Remaining: remaining,
			Snapshot:  snap,
		}, nil
	}

	if ctrlMode == ModeExternalCLI {
		closed, remaining, err := c.controlAPI.CloseAITabs(ctx, extState)
		c.bumpStateEpoch()
		snap := c.Status(ctx)
		return CloseAITabsResult{
			Closed:    closed,
			Remaining: remaining,
			Snapshot:  snap,
		}, err
	}

	return CloseAITabsResult{Snapshot: c.snapshotNonOwned()}, errors.New("BrowserLeash is not currently running")
}

// FocusConnectedBrowser explicitly brings the connected browser window to the front by
// activating one currently visible, non-blocked page tab over the embedded upstream CDP
// connection. It is ONLY called on explicit user action (never automatically on connect/poll).
func (c *Controller) FocusConnectedBrowser(ctx context.Context) (FocusBrowserResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	ctrlMode := c.mode
	browserName := c.connectedBrowser
	c.mu.Unlock()

	if srv != nil && prx != nil {
		tab, err := prx.FocusVisibleTab(ctx)
		if err != nil {
			switch {
			case errors.Is(err, proxy.ErrBrowserNotConnected):
				return FocusBrowserResult{}, errors.New("The browser is currently reconnecting. Try again once connected.")
			case errors.Is(err, proxy.ErrNoVisibleTabs):
				return FocusBrowserResult{}, errors.New("No visible tabs are open in the connected browser right now.")
			case errors.Is(err, context.DeadlineExceeded):
				return FocusBrowserResult{}, errors.New("Timed out waiting for the browser window to respond.")
			default:
				return FocusBrowserResult{}, errors.New("Could not bring the connected browser window to the front.")
			}
		}
		label := strings.TrimSpace(browserName)
		if label == "" || strings.EqualFold(label, "browser") {
			label = "browser"
		}
		msg := fmt.Sprintf("Brought %s window to front.", label)
		return FocusBrowserResult{
			Focused: true,
			Host:    tab.Host,
			Title:   tab.Title,
			Message: msg,
		}, nil
	}

	if ctrlMode == ModeExternalCLI {
		return FocusBrowserResult{}, errors.New("Show window is only available when connected directly from BrowserLeash Desktop (not External CLI mode).")
	}

	return FocusBrowserResult{}, errors.New("Connect your browser first to locate its window.")
}

// BlockedSites returns the cleanly sorted list of currently protected domains.
// When attached to an older external CLI that does not report blocked_domains,
// returns an empty slice rather than falsely advertising built-in defaults.
func (c *Controller) BlockedSites() []string {
	c.mu.Lock()
	prx := c.prx
	mode := c.mode
	extState := c.extState
	extStatus := c.extStatus
	c.mu.Unlock()
	if prx != nil {
		sites := prx.Policy().BlockedDomains()
		if sites == nil {
			return []string{}
		}
		return sites
	}
	if mode == ModeExternalCLI {
		if extStatus.BlockedDomains == nil {
			return []string{}
		}
		return sanitizeExternalDomainList(extStatus.BlockedDomains, extState.ControlToken, extState.ClientToken)
	}
	blocked, _, _, _, _, _, _, _, _ := c.idlePolicyPreview()
	return blocked
}

// AddCustomBlockedSite validates, normalizes, and atomically persists a custom blocked site
// rule to the local policy file (~/.browserleash/policy.yaml), then immediately reloads the
// live proxy policy so tab visibility and counts update without restarting.
func (c *Controller) AddCustomBlockedSite(ctx context.Context, pattern string) (StatusSnapshot, error) {
	return c.mutateCustomBlockedSite(ctx, pattern, true)
}

// RemoveCustomBlockedSite removes a user-added custom blocked site from the local policy
// file (~/.browserleash/policy.yaml) while keeping built-in defaults immutable, then immediately
// reloads the live proxy policy.
func (c *Controller) RemoveCustomBlockedSite(ctx context.Context, pattern string) (StatusSnapshot, error) {
	return c.mutateCustomBlockedSite(ctx, pattern, false)
}

func friendlyBlockedSiteError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, policy.ErrInvalidBlockedSite) {
		msg := strings.TrimPrefix(err.Error(), policy.ErrInvalidBlockedSite.Error()+": ")
		return errors.New(msg)
	}
	if errors.Is(err, policy.ErrPolicySymlink) {
		return errors.New("Custom policy file cannot be edited because symlinks are not allowed.")
	}
	return err
}

func samePolicyFilePath(a, b string) bool {
	ta := strings.TrimSpace(a)
	tb := strings.TrimSpace(b)
	if ta == "" || tb == "" {
		return false
	}
	absA, errA := filepath.Abs(filepath.Clean(ta))
	absB, errB := filepath.Abs(filepath.Clean(tb))
	if errA != nil || errB != nil {
		return filepath.Clean(ta) == filepath.Clean(tb)
	}
	if absA == absB {
		return true
	}
	evalA, errEA := filepath.EvalSymlinks(absA)
	evalB, errEB := filepath.EvalSymlinks(absB)
	if errEA == nil && errEB == nil {
		return evalA == evalB
	}
	return false
}

func externalPolicyEditEligibility(extPolicyPath, localWatchPath string, blockedUnknown bool, extReadOnly bool) (editable bool, note string) {
	if blockedUnknown {
		return false, "Protected sites are managed by your external CLI. Check your running CLI policy to view or update its protected domains."
	}
	if strings.TrimSpace(localWatchPath) == "" {
		return false, "Local policy file path is not configured."
	}
	extTrim := strings.TrimSpace(extPolicyPath)
	if extTrim == "" {
		return false, "Your running external CLI was started without a policy file. Restart the CLI with --policy ~/.browserleash/policy.yaml to edit blocked sites here."
	}
	if !samePolicyFilePath(extTrim, localWatchPath) {
		return false, "Your running external CLI uses a separate policy file. Edit that file directly or restart the CLI with the default policy path."
	}
	if extReadOnly {
		return false, "Your running external CLI is in Read-Only mode. Switch the CLI out of Read-Only mode or edit policy.yaml directly."
	}
	return true, ""
}

func (c *Controller) mutateCustomBlockedSite(ctx context.Context, pattern string, add bool) (StatusSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return c.cachedSnapshot(), err
	}
	watchPath := c.resolvedPolicyWatchPath()
	if watchPath == "" {
		return c.Status(ctx), errors.New("Local policy file path is not configured.")
	}

	// When not running an owned in-process proxy, perform a fresh live probe BEFORE waiting
	// on the file lock AND revalidate AFTER acquiring the file lock (before writing/renaming)
	// so an external CLI switching instance or policy_path while waiting can never cause a
	// stale disk write or reload of an unrelated CLI.
	c.mu.Lock()
	hasOwnedProxy := c.srv != nil && c.prx != nil
	c.mu.Unlock()

	var (
		expectedExtInstanceID string
		expectedExtListenAddr string
		lockedIsExternal      bool
		lockedExtState        server.RuntimeState
		preCommitCheck        func(context.Context) error
	)
	if !hasOwnedProxy {
		freshSnap, probeOutcome, _ := c.refreshStatus(ctx)
		if probeOutcome == probeBusyLivePID {
			return freshSnap, errors.New("Another BrowserLeash process is currently busy. Please try again in a moment.")
		}
		if freshSnap.Mode == ModeExternalCLI {
			if !freshSnap.BlockedSitesEditable {
				msg := strings.TrimSpace(freshSnap.BlockedSitesEditNote)
				if msg == "" {
					msg = "Cannot edit blocked sites while attached to this external CLI."
				}
				return freshSnap, errors.New(msg)
			}
			expectedExtInstanceID = freshSnap.InstanceID
			c.mu.Lock()
			expectedExtListenAddr = c.extListenAddr
			c.mu.Unlock()
		}

		preCommitCheck = func(checkCtx context.Context) error {
			c.mu.Lock()
			nowOwned := c.srv != nil && c.prx != nil
			c.mu.Unlock()
			if nowOwned {
				lockedIsExternal = false
				return nil
			}
			reSnap, reOutcome, reErr := c.refreshStatus(checkCtx)
			if reOutcome == probeBusyLivePID {
				return errors.New("Another BrowserLeash process is currently busy. Please try again in a moment.")
			}
			if reOutcome == probeConnected && reErr == nil && reSnap.Mode == ModeExternalCLI {
				if !reSnap.BlockedSitesEditable {
					msg := strings.TrimSpace(reSnap.BlockedSitesEditNote)
					if msg == "" {
						msg = "Cannot edit blocked sites while attached to this external CLI."
					}
					return errors.New(msg)
				}
				if expectedExtInstanceID != "" && reSnap.InstanceID != expectedExtInstanceID {
					return errors.New("The running external CLI instance changed while saving. Please retry.")
				}
				c.mu.Lock()
				curAddr := c.extListenAddr
				curState := c.extState
				curPolicyPath := c.extStatus.PolicyPath
				c.mu.Unlock()
				if expectedExtListenAddr != "" && curAddr != expectedExtListenAddr {
					return errors.New("The running external CLI changed while saving. Please retry.")
				}
				if !samePolicyFilePath(curPolicyPath, watchPath) {
					return errors.New("The running external CLI policy path changed while saving. Please retry.")
				}
				if expectedExtInstanceID == "" {
					expectedExtInstanceID = reSnap.InstanceID
					expectedExtListenAddr = curAddr
				}
				lockedIsExternal = true
				lockedExtState = curState
				return nil
			}
			if expectedExtInstanceID != "" {
				return errors.New("Could not verify the running external CLI after acquiring the policy lock. Please retry.")
			}
			lockedIsExternal = false
			return nil
		}
	}

	// Perform the context-bounded file lock + atomic write BEFORE acquiring c.policyMu so a
	// contended external file lock can NEVER stall the policy watcher or StopProxy shutdown.
	var (
		mutated           string
		restoredException bool
		err               error
	)
	if add {
		mutated, restoredException, err = policy.AddCustomBlockedSiteToFileWithHookOutcome(ctx, watchPath, pattern, preCommitCheck)
	} else {
		mutated, err = policy.RemoveCustomBlockedSiteFromFileWithHook(ctx, watchPath, pattern, preCommitCheck)
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return c.cachedSnapshot(), err
		}
		return c.Status(ctx), friendlyBlockedSiteError(err)
	}

	if restoredException {
		verifyExternalRestore := func(after StatusSnapshot) error {
			if slices.Contains(after.AllowedExceptions, mutated) {
				return errors.New("Saved removal, but the external CLI still lists the exception.")
			}
			if !after.BuiltInDefaultsDisabled && !containsBlockedSiteRule(after.BuiltInBlockedSites, mutated) {
				return errors.New("Saved to your local policy file, but the running external CLI did not restore protection for this site. Verify your CLI policy path and reload.")
			}
			return nil
		}
		return c.reloadAfterPolicyEdit(
			ctx,
			watchPath,
			"",
			"",
			"",
			lockedIsExternal,
			lockedExtState,
			expectedExtInstanceID,
			expectedExtListenAddr,
			verifyExternalRestore,
			audit.Entry{
				ClientID: "desktop",
				Method:   "control_hide_site",
				Host:     audit.SanitizeHost(mutated),
				Decision: audit.DecisionIntercept,
				Reason:   "removed exact site exception",
			},
		)
	}

	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	c.mu.Unlock()

	if srv != nil && prx != nil {
		c.policyMu.Lock()
		cfg, stamp, loadErr := loadPolicyWithStamp(watchPath)
		if loadErr != nil {
			c.policyMu.Unlock()
			return c.snapshotOwned(srv, prx), fmt.Errorf("saved policy file could not be reloaded: %w", loadErr)
		}
		if applyErr := prx.Policy().ApplyConfig(cfg); applyErr != nil {
			c.policyMu.Unlock()
			return c.snapshotOwned(srv, prx), fmt.Errorf("saved policy file could not be applied: %w", applyErr)
		}
		prx.ReconcilePolicy()
		reason := "added custom blocked site"
		if add && prx.IsFullAccessActive() {
			reason = "added_custom_blocked_site_deferred"
		} else if !add {
			reason = "removed custom blocked site"
		}
		prx.Audit().Record(audit.Entry{
			ClientID: "desktop",
			Method:   "control_policy",
			Host:     audit.SanitizeHost(mutated),
			Decision: audit.DecisionIntercept,
			Reason:   reason,
		})
		c.policyStamp = stamp
		c.updateOwnedPolicyState(prx, true, "")
		c.policyMu.Unlock()

		c.bumpStateEpoch()
		snap := c.snapshotOwned(srv, prx)
		c.notify(snap)
		return snap, nil
	}

	if lockedIsExternal {
		// Fail-closed fresh pre-reload probe: require an explicitly successful live probe
		// (probeConnected && err == nil) confirming the EXACT same instance_id, listen addr,
		// and canonical policy_path BEFORE sending reload (never fall back to cached status!).
		preReloadSnap, preReloadOutcome, preReloadErr := c.refreshStatus(ctx)
		c.mu.Lock()
		preReloadAddr := c.extListenAddr
		preReloadPolicyPath := c.extStatus.PolicyPath
		c.mu.Unlock()
		if preReloadOutcome != probeConnected ||
			preReloadErr != nil ||
			preReloadSnap.Mode != ModeExternalCLI ||
			!preReloadSnap.BlockedSitesEditable ||
			(expectedExtInstanceID != "" && preReloadSnap.InstanceID != expectedExtInstanceID) ||
			(expectedExtListenAddr != "" && preReloadAddr != expectedExtListenAddr) ||
			!samePolicyFilePath(preReloadPolicyPath, watchPath) {
			return preReloadSnap, errors.New("Saved to your local policy file, but could not verify the running external CLI before reload. Reload or restart your CLI to apply.")
		}

		reloadErr := c.controlAPI.ReloadPolicy(ctx, lockedExtState)
		c.bumpStateEpoch()
		afterSnap, afterOutcome, afterErr := c.refreshStatus(ctx)
		if reloadErr != nil {
			return afterSnap, fmt.Errorf("Saved to your local policy file, but the running external CLI failed to reload it (%v). Reload or restart your CLI to apply.", reloadErr)
		}
		// Fail-closed fresh post-reload probe: require an explicitly successful live probe
		// confirming the exact same CLI instance, listen addr, policy path, and updated rule set.
		c.mu.Lock()
		afterAddr := c.extListenAddr
		afterPolicyPath := c.extStatus.PolicyPath
		c.mu.Unlock()
		if afterOutcome != probeConnected ||
			afterErr != nil ||
			afterSnap.Mode != ModeExternalCLI ||
			!afterSnap.BlockedSitesEditable ||
			(expectedExtInstanceID != "" && afterSnap.InstanceID != expectedExtInstanceID) ||
			(expectedExtListenAddr != "" && afterAddr != expectedExtListenAddr) ||
			!samePolicyFilePath(afterPolicyPath, watchPath) {
			return afterSnap, errors.New("Saved to your local policy file, but could not verify that the running external CLI applied the updated rule. Reload or restart your CLI to confirm.")
		}
		presentInCustom := false
		for _, item := range afterSnap.CustomBlockedSites {
			if policy.SameBlockedSiteRule(item, mutated) {
				presentInCustom = true
				break
			}
		}
		if add && !presentInCustom {
			return afterSnap, errors.New("Saved to your local policy file, but the running external CLI did not activate the added rule. Verify your CLI policy path and reload.")
		}
		if !add && presentInCustom {
			return afterSnap, errors.New("Saved to your local policy file, but the running external CLI still reports the removed rule. Verify your CLI policy path and reload.")
		}
		return afterSnap, nil
	}

	c.bumpStateEpoch()
	snap := c.snapshotNonOwned()
	c.notify(snap)
	return snap, nil
}

// ReloadPolicy reloads the active policy file and reconciles active sessions.
func (c *Controller) ReloadPolicy(ctx context.Context) (StatusSnapshot, error) {
	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	mode := c.mode
	extState := c.extState
	c.mu.Unlock()

	if srv != nil && prx != nil {
		watchPath := c.resolvedPolicyWatchPath()
		if err := c.reloadOwnedPolicyFromDisk(prx, watchPath); err != nil {
			return c.snapshotOwned(srv, prx), err
		}
		if !prx.Status().UpstreamConnected {
			_ = prx.Reconnect(ctx)
		}
		c.bumpStateEpoch()
		snap := c.snapshotOwned(srv, prx)
		c.notify(snap)
		return snap, nil
	}

	if mode == ModeExternalCLI {
		err := c.controlAPI.ReloadPolicy(ctx, extState)
		c.bumpStateEpoch()
		if err != nil {
			return c.Status(ctx), err
		}
		return c.Status(ctx), nil
	}

	return c.snapshotNonOwned(), errors.New("BrowserLeash is not currently running")
}

// reloadOwnedPolicyFromDisk serializes manual reloads (Controller.ReloadPolicy and
// POST /control/reload) against the background policy watcher and keeps c.policyStamp
// synchronized with the exact bytes/existence applied to prx so quick rollbacks or
// deletions before the next watcher tick are always detected and re-applied.
func (c *Controller) reloadOwnedPolicyFromDisk(prx *proxy.Proxy, watchPath string) error {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()

	if watchPath == "" {
		prx.ReconcilePolicy()
		return nil
	}

	fi, err := os.Lstat(watchPath)
	if errors.Is(err, os.ErrNotExist) {
		if strings.TrimSpace(c.opts.PolicyPath) == "" {
			_ = server.MarkLegacyPolicyMigrated(c.opts.StateDir)
		}
		if err := prx.Policy().ApplyConfig(policy.Config{}); err != nil {
			return err
		}
		prx.ReconcilePolicy()
		c.policyStamp = policyFileStamp{exists: false}
		c.updateOwnedPolicyState(prx, false, "")
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return policy.ErrPolicySymlink
	}

	data, sum, err := policy.ReadConfigFileSafeBytes(watchPath)
	if err != nil {
		return err
	}
	cfg, err := policy.ParseConfigBytes(data)
	if err != nil {
		return err
	}
	if err := prx.Policy().ApplyConfig(cfg); err != nil {
		return err
	}
	prx.ReconcilePolicy()
	c.policyStamp = policyFileStamp{
		exists:  true,
		modTime: fi.ModTime(),
		size:    fi.Size(),
		mode:    fi.Mode(),
		isBad:   false,
		hash:    sum,
		hasHash: true,
	}
	c.updateOwnedPolicyState(prx, true, "")
	return nil
}

func (c *Controller) resolvedPolicyWatchPath() string {
	if p := strings.TrimSpace(c.opts.PolicyPath); p != "" {
		return p
	}
	if d := strings.TrimSpace(c.opts.StateDir); d != "" {
		return filepath.Join(d, "policy.yaml")
	}
	return ""
}

func loadPolicyWithStamp(path string) (policy.Config, policyFileStamp, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return policy.Config{}, policyFileStamp{}, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return policy.Config{}, policyFileStamp{
			exists:  true,
			modTime: fi.ModTime(),
			size:    fi.Size(),
			mode:    fi.Mode(),
			isBad:   true,
		}, policy.ErrPolicySymlink
	}
	data, sum, err := policy.ReadConfigFileSafeBytes(path)
	if err != nil {
		return policy.Config{}, policyFileStamp{
			exists:  true,
			modTime: fi.ModTime(),
			size:    fi.Size(),
			mode:    fi.Mode(),
			isBad:   true,
		}, err
	}
	cfg, err := policy.ParseConfigBytes(data)
	if err != nil {
		return policy.Config{}, policyFileStamp{
			exists:  true,
			modTime: fi.ModTime(),
			size:    fi.Size(),
			mode:    fi.Mode(),
			isBad:   true,
			hash:    sum,
			hasHash: true,
		}, err
	}
	return cfg, policyFileStamp{
		exists:  true,
		modTime: fi.ModTime(),
		size:    fi.Size(),
		mode:    fi.Mode(),
		isBad:   false,
		hash:    sum,
		hasHash: true,
	}, nil
}

func probeOptionalPolicyFile(path string) (cfg policy.Config, stamp policyFileStamp, warning string, loaded bool) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return policy.Config{}, policyFileStamp{exists: false}, "", false
	}
	if err != nil {
		return policy.Config{}, policyFileStamp{exists: true, isBad: true}, "Could not read custom policy file. Built-in protection rules remain active.", false
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return policy.Config{}, policyFileStamp{
			exists:  true,
			modTime: fi.ModTime(),
			size:    fi.Size(),
			mode:    fi.Mode(),
			isBad:   true,
		}, "Custom policy file was ignored because symlinks are not allowed.", false
	}
	loadedCfg, loadedStamp, err := loadPolicyWithStamp(path)
	if err != nil {
		return policy.Config{}, loadedStamp, "Custom policy file has an error. Built-in protection rules remain active.", false
	}
	return loadedCfg, loadedStamp, "", true
}

func (c *Controller) watchPolicyLoop(watchPath string, prx *proxy.Proxy, stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	ticker := time.NewTicker(DefaultPolicyWatchInterval)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			select {
			case <-stopCh:
				return
			default:
			}
			c.pollPolicyFile(watchPath, prx)
		}
	}
}

func (c *Controller) pollPolicyFile(watchPath string, prx *proxy.Proxy) {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	last := &c.policyStamp
	fi, err := os.Lstat(watchPath)
	if errors.Is(err, os.ErrNotExist) {
		if !last.exists && !last.isBad {
			return
		}
		// Cleanly revert to built-in default rules when policy.yaml is deleted.
		if strings.TrimSpace(c.opts.PolicyPath) == "" {
			_ = server.MarkLegacyPolicyMigrated(c.opts.StateDir)
		}
		if applyErr := prx.Policy().ApplyConfig(policy.Config{}); applyErr == nil {
			prx.ReconcilePolicy()
			prx.Audit().Record(audit.Entry{
				ClientID: "desktop",
				Method:   "control_policy",
				Decision: audit.DecisionIntercept,
				Reason:   "reverted to built-in protection rules",
			})
		}
		*last = policyFileStamp{exists: false}
		c.updateOwnedPolicyState(prx, false, "")
		return
	}
	if err != nil {
		if last.isBad && last.exists {
			return
		}
		last.exists = true
		last.isBad = true
		c.updateOwnedPolicyState(prx, c.ownedHasCustomPolicy(prx), "Could not read custom policy file. Previous protection rules remain active.")
		return
	}

	isSymlinkOrSpecial := fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular()
	if isSymlinkOrSpecial {
		if last.exists && last.isBad && !last.hasHash && last.mode == fi.Mode() {
			return
		}
		*last = policyFileStamp{
			exists:  true,
			modTime: fi.ModTime(),
			size:    fi.Size(),
			mode:    fi.Mode(),
			isBad:   true,
		}
		c.updateOwnedPolicyState(prx, c.ownedHasCustomPolicy(prx), "Custom policy file was ignored because symlinks are not allowed.")
		return
	}

	// Always read the bounded regular file and compare its SHA-256 content digest
	// so same-size, same-second-mtime edits are never missed.
	data, sum, readErr := policy.ReadConfigFileSafeBytes(watchPath)
	if readErr != nil {
		warn := "Custom policy file has an error. Previous protection rules remain active."
		if errors.Is(readErr, policy.ErrPolicySymlink) {
			warn = "Custom policy file was ignored because symlinks are not allowed."
		}
		if last.exists && last.isBad && !last.hasHash && last.size == fi.Size() && last.modTime.Equal(fi.ModTime()) {
			return
		}
		*last = policyFileStamp{
			exists:  true,
			modTime: fi.ModTime(),
			size:    fi.Size(),
			mode:    fi.Mode(),
			isBad:   true,
		}
		c.updateOwnedPolicyState(prx, c.ownedHasCustomPolicy(prx), warn)
		return
	}

	if last.exists && last.hasHash && last.hash == sum {
		return
	}

	cfg, parseErr := policy.ParseConfigBytes(data)
	if parseErr != nil {
		*last = policyFileStamp{
			exists:  true,
			modTime: fi.ModTime(),
			size:    fi.Size(),
			mode:    fi.Mode(),
			isBad:   true,
			hash:    sum,
			hasHash: true,
		}
		c.updateOwnedPolicyState(prx, c.ownedHasCustomPolicy(prx), "Custom policy file has an error. Previous protection rules remain active.")
		return
	}

	if applyErr := prx.Policy().ApplyConfig(cfg); applyErr != nil {
		*last = policyFileStamp{
			exists:  true,
			modTime: fi.ModTime(),
			size:    fi.Size(),
			mode:    fi.Mode(),
			isBad:   true,
			hash:    sum,
			hasHash: true,
		}
		c.updateOwnedPolicyState(prx, c.ownedHasCustomPolicy(prx), "Custom policy file has invalid rules. Previous protection rules remain active.")
		return
	}

	prx.ReconcilePolicy()
	prx.Audit().Record(audit.Entry{
		ClientID: "desktop",
		Method:   "control_policy",
		Decision: audit.DecisionIntercept,
		Reason:   "policy auto-reloaded",
	})
	*last = policyFileStamp{
		exists:  true,
		modTime: fi.ModTime(),
		size:    fi.Size(),
		mode:    fi.Mode(),
		isBad:   false,
		hash:    sum,
		hasHash: true,
	}
	c.updateOwnedPolicyState(prx, true, "")
}

func (c *Controller) ownedHasCustomPolicy(prx *proxy.Proxy) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.prx != prx {
		return false
	}
	return c.hasCustomPolicy
}

func (c *Controller) updateOwnedPolicyState(prx *proxy.Proxy, hasCustom bool, warning string) {
	c.mu.Lock()
	if c.prx != prx || c.srv == nil {
		c.mu.Unlock()
		return
	}
	c.hasCustomPolicy = hasCustom
	c.policyWarning = warning
	srv := c.srv
	c.mu.Unlock()

	snap := c.snapshotOwned(srv, prx)
	c.notify(snap)
}

// RecentActivity returns recent metadata-only activity items in reverse-chronological order (newest first).
func (c *Controller) RecentActivity(ctx context.Context, limit int) []ActivityItem {
	if limit <= 0 {
		limit = 30
	}
	if limit > 200 {
		limit = 200
	}

	c.mu.Lock()
	prx := c.prx
	srv := c.srv
	mode := c.mode
	extState := c.extState
	epoch := c.stateEpoch
	c.mu.Unlock()

	var (
		entries      []audit.Entry
		controlToken string
		clientToken  string
	)
	if prx != nil {
		entries = prx.Audit().Tail(limit)
		if srv != nil {
			controlToken = srv.ControlToken()
			clientToken = srv.ClientToken()
		}
	} else if mode == ModeExternalCLI {
		controlToken = extState.ControlToken
		clientToken = extState.ClientToken
		_, fetched, err := c.controlAPI.FetchAudit(ctx, extState, limit)
		if err == nil {
			entries = fetched
			denied := 0
			for _, e := range fetched {
				if e.Decision == audit.DecisionDeny {
					denied++
				}
			}
			c.mu.Lock()
			if c.mode == ModeExternalCLI && c.stateEpoch == epoch && c.extStatus.DeniedCount == nil && denied > c.extBlockedEvents {
				c.extBlockedEvents = denied
			}
			c.mu.Unlock()
		}
	}

	items := make([]ActivityItem, 0, len(entries))
	// Reverse so newest activity appears at the top of the feed.
	for i := len(entries) - 1; i >= 0; i-- {
		items = append(items, formatAuditEntryRedacted(entries[i], controlToken, clientToken))
	}
	return items
}

// RecentBlockedActivity returns recent denied (blocked) metadata-only activity items in
// reverse-chronological order (newest first), backed by the dedicated denied ring buffer so
// high-frequency allowed chatter cannot push blocked details out of view.
func (c *Controller) RecentBlockedActivity(ctx context.Context, limit int) []ActivityItem {
	if limit <= 0 {
		limit = 100
	}
	if limit > 200 {
		limit = 200
	}

	c.mu.Lock()
	prx := c.prx
	srv := c.srv
	mode := c.mode
	extState := c.extState
	epoch := c.stateEpoch
	c.mu.Unlock()

	var (
		entries      []audit.Entry
		controlToken string
		clientToken  string
	)
	if prx != nil {
		entries = prx.Audit().TailDenied(limit)
		if srv != nil {
			controlToken = srv.ControlToken()
			clientToken = srv.ClientToken()
		}
	} else if mode == ModeExternalCLI {
		controlToken = extState.ControlToken
		clientToken = extState.ClientToken
		_, deniedTotal, fetched, err := c.controlAPI.FetchBlockedAudit(ctx, extState, limit)
		if err == nil {
			entries = fetched
			c.mu.Lock()
			if c.mode == ModeExternalCLI && c.stateEpoch == epoch {
				c.extBlockedEvents = max(0, int(deniedTotal))
			}
			c.mu.Unlock()
		}
	}

	items := make([]ActivityItem, 0, len(entries))
	// Reverse so newest blocked event appears at the top of the feed.
	for i := len(entries) - 1; i >= 0; i-- {
		items = append(items, formatAuditEntryRedacted(entries[i], controlToken, clientToken))
	}
	return items
}

// BuildToolConfig generates a safe, 1-click copy-pasteable config snippet for
// registry tools or "other". It strictly pins a validated loopback
// address (defaulting to 127.0.0.1:9333) and NEVER embeds any secret token.
func BuildToolConfig(tool string, listenAddr string) ToolConfigPreset {
	return buildToolConfigWithPlaceholder(tool, listenAddr, false)
}

func buildToolConfigWithPlaceholder(tool, listenAddr string, requireToken bool) ToolConfigPreset {
	addr := DefaultListenAddr
	if validated, err := ValidateLoopbackAddr(listenAddr); err == nil {
		addr = validated
	}
	browserURL := "http://" + addr
	if requireToken {
		browserURL += "/t/<YOUR_TOKEN>"
	}

	standardJSON := fmt.Sprintf(`{
  "mcpServers": {
    "chrome-devtools": {
      "command": "npx",
      "args": [
        "-y",
        "chrome-devtools-mcp@latest",
        "--browserUrl",
        %q
      ]
    }
  }
}`, browserURL)

	t := registry.Lookup(strings.ToLower(strings.TrimSpace(tool)))
	if !t.AutoFile() {
		return ToolConfigPreset{Tool: "other", Label: "Other", Config: standardJSON,
			PasteHint: "Paste in any MCP-compatible AI tool", ConfigPath: "Your MCP client config",
			NextStep: "Merge the chrome-devtools entry into mcpServers and restart your app."}
	}
	spec := resolveToolTarget(t.ID, "")
	snippet := standardJSON
	if spec.format == "toml" {
		snippet = fmt.Sprintf(`[mcp_servers.chrome_devtools]
command = "npx"
args = ["-y", "chrome-devtools-mcp@latest", "--browserUrl", %q]`, browserURL)
	}
	return ToolConfigPreset{Tool: t.ID, Label: t.Label, Config: snippet, ConfigPath: spec.displayPath,
		PasteHint: fmt.Sprintf("Paste in %s config (%s)", t.Name, spec.displayPath),
		NextStep:  fmt.Sprintf("Merge the chrome-devtools entry into %s. %s", spec.displayPath, spec.restartHint)}
}

// GetToolConfig returns the 1-click AI tool config preset pinned to the current
// validated loopback proxy address without leaking any bearer or client token.
func (c *Controller) GetToolConfig(tool string) ToolConfigPreset {
	addr, requireToken := c.currentPinnedListenAddr()
	return buildToolConfigWithPlaceholder(tool, addr, requireToken)
}

func (c *Controller) currentPinnedListenAddr() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.srv != nil && c.srv.Addr() != "" {
		return c.srv.Addr(), c.srv.ClientToken() != ""
	}
	if c.mode == ModeExternalCLI && c.extListenAddr != "" {
		return c.extListenAddr, c.extState.RequireToken || c.extStatus.RequireToken
	}
	addr := c.opts.ListenAddr
	if addr == "" || strings.HasSuffix(addr, ":0") {
		addr = DefaultListenAddr
	}
	return addr, false
}

// GetMCPConfig builds the clean copy-pasteable chrome-devtools-mcp config snippet.
// It strictly pins validated loopback addresses and NEVER embeds raw bearer or client tokens.
func (c *Controller) GetMCPConfig() MCPConfigSnippet {
	browserURL := c.currentPublicProxyURL()
	preset := c.GetToolConfig("claude")
	cliCmd := fmt.Sprintf("claude mcp add chrome-devtools -- npx -y chrome-devtools-mcp@latest --browserUrl %s", browserURL)

	return MCPConfigSnippet{
		BrowserURL:       browserURL,
		JSON:             preset.Config,
		ClaudeCLICommand: cliCmd,
	}
}

func (c *Controller) currentPublicProxyURL() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.srv != nil && c.srv.Addr() != "" {
		u := "http://" + c.srv.Addr()
		if c.srv.ClientToken() != "" {
			u += "/t/<YOUR_TOKEN>"
		}
		return u
	}
	if c.mode == ModeExternalCLI && c.extListenAddr != "" {
		// Strictly pin validated loopback address from 0600 state.json (never from HTTP JSON body).
		u := "http://" + c.extListenAddr
		if c.extState.RequireToken || c.extStatus.RequireToken {
			u += "/t/<YOUR_TOKEN>"
		}
		return u
	}
	addr := c.opts.ListenAddr
	if addr == "" || strings.HasSuffix(addr, ":0") {
		addr = DefaultListenAddr
	}
	return "http://" + addr
}

func (c *Controller) probeExternalCLI(ctx context.Context) (externalProbeOutcome, server.RuntimeState, string, ControlStatus, error) {
	if c.opts.StateDir == "" {
		return probeNone, server.RuntimeState{}, "", ControlStatus{}, nil
	}
	st, err := server.ReadState(c.opts.StateDir)
	if err != nil || st.ListenAddr == "" || st.ControlToken == "" {
		return probeNone, server.RuntimeState{}, "", ControlStatus{}, nil
	}
	if st.PID == os.Getpid() {
		return probeNone, server.RuntimeState{}, "", ControlStatus{}, nil
	}
	liveOtherPID := st.PID > 0 && server.IsProcessAlive(st.PID)
	validatedAddr, err := ValidateLoopbackAddr(st.ListenAddr)
	if err != nil {
		if liveOtherPID {
			return probeBusyLivePID, st, "", ControlStatus{}, err
		}
		return probeNone, server.RuntimeState{}, "", ControlStatus{}, nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, c.opts.ProbeTimeout)
	defer cancel()
	status, err := c.controlAPI.FetchStatus(probeCtx, st)
	if err != nil {
		if liveOtherPID {
			return probeBusyLivePID, st, validatedAddr, ControlStatus{}, err
		}
		return probeNone, server.RuntimeState{}, "", ControlStatus{}, nil
	}
	return probeConnected, st, validatedAddr, status, nil
}

func (c *Controller) idlePolicyPreview() (blocked []string, builtIn []string, custom []string, allowed []string, exceptions []string, hasCustom bool, defaultsDisabled bool, policyWarning string, effectiveMode policy.Mode) {
	defaultBlocked := policy.DefaultBlockedDomains()
	if defaultBlocked == nil {
		defaultBlocked = []string{}
	}
	explicitPath := strings.TrimSpace(c.opts.PolicyPath) != ""
	watchPath := c.resolvedPolicyWatchPath()
	if watchPath == "" {
		return defaultBlocked, slices.Clone(defaultBlocked), []string{}, []string{}, nil, explicitPath, false, "", DefaultDesktopProtectionMode
	}

	var (
		cfg    policy.Config
		loaded bool
		warn   string
	)
	if explicitPath {
		parsed, _, err := loadPolicyWithStamp(watchPath)
		if err == nil {
			cfg = parsed
			loaded = true
		} else if errors.Is(err, policy.ErrPolicySymlink) {
			warn = "Custom policy file was ignored because symlinks are not allowed."
		} else {
			warn = "Custom policy file has an error. Built-in protection rules remain active."
		}
	} else {
		parsed, stamp, pWarn, ok := probeOptionalPolicyFile(watchPath)
		warn = pWarn
		if !stamp.exists && !ok && warn == "" {
			if legacyDir := LegacyStateDirFor(c.opts.StateDir, c.opts.HomeDir); server.CanFallbackToLegacyPolicy(c.opts.StateDir, legacyDir) {
				lCfg, _, lWarn, lOk := probeOptionalPolicyFile(filepath.Join(legacyDir, "policy.yaml"))
				if lOk {
					parsed = lCfg
					ok = true
				} else if lWarn != "" {
					warn = lWarn
				}
			}
		}
		if ok {
			cfg = parsed
			loaded = true
		}
	}

	if !loaded {
		return defaultBlocked, slices.Clone(defaultBlocked), []string{}, []string{}, nil, explicitPath, false, warn, DefaultDesktopProtectionMode
	}
	eng, err := policy.NewEngineWithMode(cfg, nil, false, DefaultDesktopProtectionMode, watchPath)
	if err != nil {
		return defaultBlocked, slices.Clone(defaultBlocked), []string{}, []string{}, nil, true, false, "Custom policy file has an error. Built-in protection rules remain active.", DefaultDesktopProtectionMode
	}
	lists := eng.DomainListsSnapshot()
	b := lists.Blocked
	if b == nil {
		b = []string{}
	}
	bi := lists.BuiltIn
	if bi == nil {
		bi = []string{}
	}
	cu := lists.Custom
	if cu == nil {
		cu = []string{}
	}
	a := lists.Allowed
	if a == nil {
		a = []string{}
	}
	return b, bi, cu, a, lists.AllowedExceptions, true, !lists.BuiltInDefaultsEnabled, warn, eng.Mode()
}

func (c *Controller) snapshotOwned(srv *server.Server, prx *proxy.Proxy) StatusSnapshot {
	c.snapMu.Lock()
	defer c.snapMu.Unlock()
	return c.snapshotOwnedLocked(srv, prx)
}

func (c *Controller) snapshotOwnedLocked(srv *server.Server, prx *proxy.Proxy) StatusSnapshot {

	ps := prx.Status()
	axTrusted := c.plat.IsAccessibilityTrusted()
	c.autoAllow.SyncLockState(true, ps.Locked, axTrusted, ps.LockGeneration)

	label := "Connected"
	if ps.Locked {
		label = "AI Access Paused"
	} else if !ps.UpstreamConnected {
		label = "Browser Disconnected"
	}

	proxyURL := "http://" + srv.Addr()
	if srv.ClientToken() != "" {
		proxyURL += "/t/<YOUR_TOKEN>"
	}

	c.mu.Lock()
	hasCustomPolicy := c.hasCustomPolicy
	policyWarning := c.policyWarning
	quitBehavior := c.quitBehavior
	modeSaveWarning := c.modeSaveWarning
	connectedBrowser := c.connectedBrowser
	connectedPort := c.connectedPort
	connectedProfile := c.connectedProfile
	c.mu.Unlock()

	if connectedBrowser == "" {
		connectedBrowser = FriendlyBrowserName(ps.Browser)
	}
	if connectedPort == 0 {
		connectedPort = ExtractEndpointPort(ps.UpstreamHTTPURL, ps.UpstreamWSURL)
	}

	blockedSites := ps.BlockedDomains
	if blockedSites == nil {
		blockedSites = []string{}
	}
	builtInSites := ps.BuiltInBlockedDomains
	if builtInSites == nil {
		builtInSites = []string{}
	}
	customSites := ps.CustomBlockedDomains
	if customSites == nil {
		customSites = []string{}
	}
	allowedSites := ps.AllowedDomains
	if allowedSites == nil {
		allowedSites = []string{}
	}

	pendingApprovals := ps.PendingApprovals
	if pendingApprovals == nil {
		pendingApprovals = []proxy.PendingApproval{}
	}
	siteGrants := ps.SiteGrants
	if siteGrants == nil {
		siteGrants = []proxy.SiteGrant{}
	}
	visibleTabsList := ps.VisibleTabsList
	if visibleTabsList == nil {
		visibleTabsList = []proxy.VisibleTabSummary{}
	} else {
		visibleTabsList = slices.Clone(visibleTabsList)
	}

	c.snapSeq++
	seq := c.snapSeq

	snap := StatusSnapshot{
		SnapshotSeq:             seq,
		InstanceID:              srv.InstanceID(),
		DecisionInstanceBinding: true,
		Version:                 version.Version,
		Mode:                ModeRunning,
		StatusLabel:         label,
		ManagedByCLI:        false,
		Running:             true,
		UpstreamConnected:   ps.UpstreamConnected,
		Browser:             connectedBrowser,
		ConnectedBrowser:    connectedBrowser,
		ConnectedPort:       connectedPort,
		ConnectedProfile:    connectedProfile,
		ListenAddr:          srv.Addr(),
		ProxyURL:            proxyURL,
		RequireToken:        srv.ClientToken() != "",
		HasCustomPolicy:         hasCustomPolicy,
		PolicyWarning:           policyWarning,
		ModeSaveWarning:         modeSaveWarning,
		BlockedSites:            blockedSites,
		BuiltInBlockedSites:     builtInSites,
		BuiltInDefaultsDisabled: ps.BuiltInDefaultsDisabled,
		BuiltInRuleCategories:   policy.DefaultBuiltInRuleCategories(),
		CustomBlockedSites:    customSites,
		BlockedSitesCount:    len(blockedSites),
		BlockedSitesUnknown:  false,
		BlockedSitesEditable: c.resolvedPolicyWatchPath() != "",
		AllowedSites:         allowedSites,
		AllowedExceptions:       ps.AllowedExceptions,
		BlockedEventCount:   int(prx.Audit().DeniedCount()),
		Locked:              ps.Locked,
		LockGeneration:      ps.LockGeneration,
		QuitBehavior:            quitBehavior,
		ProtectionMode:       string(ps.Mode),
		ReadOnly:             ps.ReadOnly,
		FullAccess:           ps.FullAccess,
		ActiveClients:       ps.ActiveClients,
		ExternalAIRequests:  ps.ExternalAIRequests,
		ActiveSessions:      ps.ActiveSessions,
		KnownTargets:         ps.KnownTargets,
		VisibleTabs:          intPtr(ps.VisibleTabs),
		HiddenTabs:           intPtr(ps.HiddenTabs),
		VisibleTabsList:      visibleTabsList,
		VisibleTabsAvailable: true,
		AITabsCount:          ps.AITabsCount,
		PendingApprovals:    pendingApprovals,
		SiteGrants:          siteGrants,
		AuditCount:          prx.Audit().TotalCount(),
		NeedsBrowserSetup:   false,
		AutoAllow:           c.autoAllow.Snapshot(c.plat.Capability(), axTrusted),
	}
	c.lastSnap = cloneSnapshot(snap)
	c.hasLastSnap = true
	return snap
}

func (c *Controller) snapshotNonOwned() StatusSnapshot {
	c.snapMu.Lock()
	defer c.snapMu.Unlock()
	return c.snapshotNonOwnedLocked()
}

// snapshotNonOwnedLocked builds and caches a non-owned snapshot with a strictly incremented
// SnapshotSeq. Caller must hold c.snapMu. If an owned proxy is already live (e.g. a replacement
// start succeeded while an older start was unwinding), it delegates to snapshotOwnedLocked so
// a superseded non-owned call can never publish a bogus Running=false snapshot.
func (c *Controller) snapshotNonOwnedLocked() StatusSnapshot {
	c.mu.Lock()
	if c.srv != nil && c.prx != nil {
		srv, prx := c.srv, c.prx
		c.mu.Unlock()
		return c.snapshotOwnedLocked(srv, prx)
	}
	mode := c.mode
	connectingBrowser := c.connectingBrowser
	hasExplicitGuardMode := c.explicitGuardMode != nil
	explicitGuardMode := DefaultDesktopProtectionMode
	if c.explicitGuardMode != nil {
		explicitGuardMode = *c.explicitGuardMode
	}
	needsSetup := c.needsBrowserSetup
	userMsg := c.userMessage
	quitBehavior := c.quitBehavior
	modeSaveWarning := c.modeSaveWarning
	extState := c.extState
	extListenAddr := c.extListenAddr
	extStatus := c.extStatus
	extBlockedEvents := c.extBlockedEvents
	extStatusStale := c.extStatusStale
	extStatusWarning := c.extStatusWarning
	c.mu.Unlock()

	axTrusted := c.plat.IsAccessibilityTrusted()
	cap := c.plat.Capability()

	c.snapSeq++
	seq := c.snapSeq

	if mode == ModeExternalCLI {
		label := "Connected (External CLI)"
		upstreamConnected := extStatus.UpstreamConnected
		if extStatusStale {
			label = "Reconnecting (External CLI)"
			upstreamConnected = false
		} else if extStatus.Locked {
			label = "AI Access Paused"
		} else if !extStatus.UpstreamConnected {
			label = "Browser Disconnected"
		}
		// Strictly pin ListenAddr & ProxyURL from validated 0600 state.json.
		proxyURL := "http://" + extListenAddr
		if extState.RequireToken || extStatus.RequireToken {
			proxyURL += "/t/<YOUR_TOKEN>"
		}
		extBlocked := []string{}
		extBuiltIn := []string{}
		extCustom := []string{}
		extAllowed := []string{}
		extBlockedUnknown := false
		if extStatus.BlockedDomains != nil {
			extBlocked = sanitizeExternalDomainList(extStatus.BlockedDomains, extState.ControlToken, extState.ClientToken)
			extAllowed = sanitizeExternalDomainList(extStatus.AllowedDomains, extState.ControlToken, extState.ClientToken)
			if extStatus.BuiltInBlockedDomains != nil || extStatus.CustomBlockedDomains != nil {
				extBuiltIn = sanitizeExternalDomainList(extStatus.BuiltInBlockedDomains, extState.ControlToken, extState.ClientToken)
				extCustom = sanitizeExternalDomainList(extStatus.CustomBlockedDomains, extState.ControlToken, extState.ClientToken)
			} else {
				for _, site := range extBlocked {
					if policy.IsDefaultBlockedDomain(site) {
						extBuiltIn = append(extBuiltIn, site)
					} else {
						extCustom = append(extCustom, site)
					}
				}
			}
		} else {
			extBlockedUnknown = true
		}
		extGuardMode := resolveExternalGuardMode(extStatus)
		extPending := sanitizeExternalApprovals(extStatus.PendingApprovals, extState.ControlToken, extState.ClientToken)
		extGrants := sanitizeExternalGrants(extStatus.SiteGrants, extState.ControlToken, extState.ClientToken)
		extInstanceID := strings.TrimSpace(extStatus.InstanceID)
		if extInstanceID == "" {
			extInstanceID = strings.TrimSpace(extState.InstanceID)
		}
		if extInstanceID == "" {
			extInstanceID = fmt.Sprintf("ext:%d:%s", extState.PID, extListenAddr)
		}
		extFriendlyBrowser := FriendlyBrowserName(extStatus.Browser)
		extPort := ExtractEndpointPort(extStatus.UpstreamHTTPURL, extStatus.UpstreamWSURL)
		var extVisibleTabs, extHiddenTabs *int
		if extStatus.VisibleTabs != nil && extStatus.HiddenTabs != nil {
			extVisibleTabs = intPtr(max(0, *extStatus.VisibleTabs))
			extHiddenTabs = intPtr(max(0, *extStatus.HiddenTabs))
		}
		var extVisibleTabsList []proxy.VisibleTabSummary
		extVisibleTabsAvailable := false
		if extStatus.VisibleTabsList != nil {
			extVisibleTabsAvailable = true
			extVisibleTabsList = sanitizeExternalVisibleTabs(extStatus.VisibleTabsList, extState.ControlToken, extState.ClientToken)
			if extVisibleTabs != nil && *extVisibleTabs == 0 {
				extVisibleTabsList = []proxy.VisibleTabSummary{}
			}
		}
		extEditable, extEditNote := externalPolicyEditEligibility(
			extStatus.PolicyPath,
			c.resolvedPolicyWatchPath(),
			extBlockedUnknown,
			extGuardMode == policy.ModeLookOnly || extStatus.ReadOnly,
		)
		extDefaultsDisabled, extCategories := builtInCategoriesForExternal(
			extBlockedUnknown,
			extStatus.BuiltInDefaultsDisabled,
			extStatus.BuiltInRuleCategories,
			extBuiltIn,
			extAllowed,
			extState.ControlToken,
			extState.ClientToken,
		)
		snap := StatusSnapshot{
			SnapshotSeq:             seq,
			InstanceID:              extInstanceID,
			DecisionInstanceBinding: extStatus.DecisionInstanceBinding,
			Version:                 version.Version,
			Mode:                 ModeExternalCLI,
			StatusLabel:          label,
			ManagedByCLI:         true,
			Running:              true,
			UpstreamConnected:    upstreamConnected,
			Browser:              extFriendlyBrowser,
			ConnectedBrowser:     extFriendlyBrowser,
			ConnectedPort:        extPort,
			ListenAddr:           extListenAddr,
			ProxyURL:             proxyURL,
			RequireToken:         extState.RequireToken || extStatus.RequireToken,
			HasCustomPolicy:      strings.TrimSpace(extStatus.PolicyPath) != "",
			ModeSaveWarning:      modeSaveWarning,
			BlockedSites:            extBlocked,
			BuiltInBlockedSites:     extBuiltIn,
			BuiltInDefaultsDisabled: extDefaultsDisabled,
			BuiltInRuleCategories:   extCategories,
			CustomBlockedSites:    extCustom,
			BlockedSitesCount:    len(extBlocked),
			BlockedSitesUnknown:  extBlockedUnknown,
			BlockedSitesEditable: extEditable,
			BlockedSitesEditNote: extEditNote,
			AllowedSites:         extAllowed,
			AllowedExceptions:       sanitizeExternalDomainList(extStatus.AllowedExceptions, extState.ControlToken, extState.ClientToken),
			BlockedEventCount: func() int {
				if extStatus.DeniedCount != nil {
					return max(0, int(*extStatus.DeniedCount))
				}
				return extBlockedEvents
			}(),
			Locked:              extStatus.Locked,
			LockGeneration:      extStatus.LockGeneration,
			QuitBehavior:            quitBehavior,
			ProtectionMode:       string(extGuardMode),
			ReadOnly:             extGuardMode == policy.ModeLookOnly,
			FullAccess:           sanitizeExternalFullAccess(extStatus.FullAccess),
			ActiveClients:       extStatus.ActiveClients,
			ExternalAIRequests:  max(int64(0), extStatus.ExternalAIRequests),
			ActiveSessions:      extStatus.ActiveSessions,
			KnownTargets:         extStatus.KnownTargets,
			VisibleTabs:          extVisibleTabs,
			HiddenTabs:           extHiddenTabs,
			VisibleTabsList:      extVisibleTabsList,
			VisibleTabsAvailable: extVisibleTabsAvailable,
			AITabsCount:          extStatus.AITabsCount,
			PendingApprovals:    extPending,
			SiteGrants:          extGrants,
			AuditCount:          extStatus.AuditCount,
			NeedsBrowserSetup:   false,
			UserMessage:         extStatusWarning,
			AutoAllow:           c.autoAllow.Snapshot(cap, axTrusted),
		}
		c.lastSnap = cloneSnapshot(snap)
		c.hasLastSnap = true
		return snap
	}

	label := "Ready to Start"
	browserName := ""
	if mode == ModeStarting {
		label = "Starting…"
		browserName = connectingBrowser
	}

	addr := c.opts.ListenAddr
	if addr == "" || strings.HasSuffix(addr, ":0") {
		addr = DefaultListenAddr
	}

	idleBlocked, idleBuiltIn, idleCustom, idleAllowed, idleExceptions, idleHasCustom, idleDefaultsDisabled, idlePolicyWarning, idleEffectiveMode := c.idlePolicyPreview()
	desiredGuardMode := idleEffectiveMode
	if hasExplicitGuardMode {
		desiredGuardMode = explicitGuardMode
	}

	snap := StatusSnapshot{
		SnapshotSeq:       seq,
		Version:           version.Version,
		Mode:              mode,
		StatusLabel:       label,
		ManagedByCLI:      false,
		Running:           false,
		UpstreamConnected: false,
		Browser:           browserName,
		ListenAddr:        addr,
		ProxyURL:          "http://" + addr,
		HasCustomPolicy:   idleHasCustom,
		PolicyWarning:     idlePolicyWarning,
		ModeSaveWarning:   modeSaveWarning,
		BlockedSites:            idleBlocked,
		BuiltInBlockedSites:     idleBuiltIn,
		BuiltInDefaultsDisabled: idleDefaultsDisabled,
		BuiltInRuleCategories:   policy.DefaultBuiltInRuleCategories(),
		CustomBlockedSites:    idleCustom,
		BlockedSitesCount:    len(idleBlocked),
		BlockedSitesEditable: c.resolvedPolicyWatchPath() != "",
		AllowedSites:         idleAllowed,
		AllowedExceptions:       idleExceptions,
		BlockedEventCount: 0,
		QuitBehavior:            quitBehavior,
		ProtectionMode:    string(desiredGuardMode),
		ReadOnly:          desiredGuardMode == policy.ModeLookOnly,
		AITabsCount:       0,
		PendingApprovals:  []proxy.PendingApproval{},
		SiteGrants:        []proxy.SiteGrant{},
		NeedsBrowserSetup: needsSetup,
		UserMessage:       userMsg,
		AutoAllow:         c.autoAllow.Snapshot(cap, axTrusted),
	}
	c.lastSnap = cloneSnapshot(snap)
	c.hasLastSnap = true
	return snap
}

func intPtr(v int) *int {
	return &v
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneSnapshot(s StatusSnapshot) StatusSnapshot {
	s.VisibleTabs = cloneIntPtr(s.VisibleTabs)
	s.HiddenTabs = cloneIntPtr(s.HiddenTabs)
	if s.VisibleTabsList != nil {
		s.VisibleTabsList = slices.Clone(s.VisibleTabsList)
	}
	if s.BlockedSites == nil {
		s.BlockedSites = []string{}
	} else {
		s.BlockedSites = slices.Clone(s.BlockedSites)
	}
	if s.BuiltInBlockedSites == nil {
		s.BuiltInBlockedSites = []string{}
	} else {
		s.BuiltInBlockedSites = slices.Clone(s.BuiltInBlockedSites)
	}
	if len(s.BuiltInRuleCategories) > 0 {
		cats := make([]policy.BuiltInRuleCategory, len(s.BuiltInRuleCategories))
		for i, cat := range s.BuiltInRuleCategories {
			cats[i] = policy.BuiltInRuleCategory{
				ID:      cat.ID,
				Label:   cat.Label,
				Domains: slices.Clone(cat.Domains),
			}
		}
		s.BuiltInRuleCategories = cats
	}
	if s.CustomBlockedSites == nil {
		s.CustomBlockedSites = []string{}
	} else {
		s.CustomBlockedSites = slices.Clone(s.CustomBlockedSites)
	}
	s.AllowedExceptions = slices.Clone(s.AllowedExceptions)
	if s.AllowedSites != nil {
		s.AllowedSites = slices.Clone(s.AllowedSites)
	}
	if s.PendingApprovals == nil {
		s.PendingApprovals = []proxy.PendingApproval{}
	} else {
		s.PendingApprovals = slices.Clone(s.PendingApprovals)
	}
	if s.SiteGrants == nil {
		s.SiteGrants = []proxy.SiteGrant{}
	} else {
		s.SiteGrants = slices.Clone(s.SiteGrants)
	}
	return s
}

const maxCanonicalOriginBytes = 512

// preserveValidatedOrigin validates raw as a canonical network origin without truncating it.
// If the canonical origin exceeds maxCanonicalOriginBytes or would be mutated by token redaction,
// it fails closed (ok=false) so a truncated string can never collide with or revoke another origin.
func preserveValidatedOrigin(raw, controlToken, clientToken string) (origin string, domain string, ok bool) {
	orig, label, valid := proxy.FormatOriginLabel(raw)
	if !valid || len(orig) > maxCanonicalOriginBytes || len(label) > maxCanonicalOriginBytes {
		return "", "", false
	}
	redactedOrig := RedactAndTruncate(orig, controlToken, clientToken, 0)
	redactedLabel := RedactAndTruncate(label, controlToken, clientToken, 0)
	if redactedOrig != orig || redactedLabel != label {
		return "", "", false
	}
	return orig, label, true
}

func sanitizeExternalOriginAndDomain(rawOrigin, rawDomain, controlToken, clientToken string) (origin string, domain string, preserved bool) {
	trimmedOrigin := strings.TrimSpace(rawOrigin)
	if trimmedOrigin != "" {
		// Reject malformed, oversized, or token-contaminated origins fail-closed instead of truncating or falling back.
		return preserveValidatedOrigin(trimmedOrigin, controlToken, clientToken)
	}

	trimmedDomain := strings.TrimSpace(rawDomain)
	if trimmedDomain == "" {
		return "", "", false
	}
	if strings.Contains(trimmedDomain, "://") {
		return preserveValidatedOrigin(trimmedDomain, controlToken, clientToken)
	}
	if strings.Contains(trimmedDomain, ":") && !strings.ContainsAny(trimmedDomain, "/\\?#@ ") {
		if orig, label, ok := preserveValidatedOrigin("https://"+trimmedDomain, controlToken, clientToken); ok {
			return orig, label, true
		}
		return "", "", false
	}
	host := audit.SanitizeHost(trimmedDomain)
	if host == "" || len(host) > maxCanonicalOriginBytes {
		return "", "", false
	}
	if RedactAndTruncate(host, controlToken, clientToken, 0) != host {
		return "", "", false
	}
	return "", host, true
}

func sanitizeExternalApprovals(raw []proxy.PendingApproval, controlToken, clientToken string) []proxy.PendingApproval {
	if len(raw) == 0 {
		return []proxy.PendingApproval{}
	}
	const maxItems = 64
	out := make([]proxy.PendingApproval, 0, min(len(raw), maxItems))
	for _, item := range raw {
		if len(out) >= maxItems {
			break
		}
		id := RedactAndTruncate(strings.TrimSpace(item.ID), controlToken, clientToken, 64)
		if id == "" {
			continue
		}
		origin, domain, preserved := sanitizeExternalOriginAndDomain(item.Origin, item.Domain, controlToken, clientToken)
		summary := RedactAndTruncate(strings.TrimSpace(item.ActionSummary), controlToken, clientToken, 120)
		out = append(out, proxy.PendingApproval{
			ID:            id,
			Origin:        origin,
			Domain:        domain,
			ActionSummary: summary,
			Method:        RedactAndTruncate(strings.TrimSpace(item.Method), controlToken, clientToken, 80),
			Category:      RedactAndTruncate(strings.TrimSpace(item.Category), controlToken, clientToken, 40),
			CreatedAt:     item.CreatedAt,
			ExpiresAt:     item.ExpiresAt,
			CanGrantSite:  item.CanGrantSite && preserved && domain != "",
			DryRun:        item.DryRun && !item.CanGrantSite,
		})
	}
	return out
}

func sanitizeExternalGrants(raw []proxy.SiteGrant, controlToken, clientToken string) []proxy.SiteGrant {
	if len(raw) == 0 {
		return []proxy.SiteGrant{}
	}
	const maxItems = 128
	out := make([]proxy.SiteGrant, 0, min(len(raw), maxItems))
	for _, g := range raw {
		if len(out) >= maxItems {
			break
		}
		origin, domain, preserved := sanitizeExternalOriginAndDomain(g.Origin, g.Domain, controlToken, clientToken)
		if !preserved || domain == "" {
			continue
		}
		out = append(out, proxy.SiteGrant{
			Origin:    origin,
			Domain:    domain,
			GrantedAt: g.GrantedAt,
			ExpiresAt: g.ExpiresAt,
		})
	}
	return out
}

func sanitizeExternalFullAccess(raw proxy.FullAccessState) proxy.FullAccessState {
	if !raw.Active || (!raw.UntilQuit && raw.RemainingSeconds <= 0) {
		return proxy.FullAccessState{}
	}
	dur := raw.DurationMinutes
	if !proxy.ValidFullAccessMinutes(dur) {
		dur = 0
	}
	prev := raw.PreviousMode
	if _, err := policy.ParseMode(string(prev)); err != nil {
		prev = policy.ModeAskRisky
	}
	if raw.UntilQuit {
		return proxy.FullAccessState{Active: true, UntilQuit: true, PreviousMode: prev}
	}
	return proxy.FullAccessState{
		Active:           true,
		ExpiresAt:        raw.ExpiresAt,
		RemainingSeconds: min(raw.RemainingSeconds, 30*60),
		DurationMinutes:  dur,
		PreviousMode:     prev,
	}
}

func sanitizeExternalVisibleTabs(raw []proxy.VisibleTabSummary, controlToken, clientToken string) []proxy.VisibleTabSummary {
	if len(raw) == 0 {
		return []proxy.VisibleTabSummary{}
	}
	out := make([]proxy.VisibleTabSummary, 0, min(len(raw), proxy.MaxVisibleTabsSummary))
	for _, item := range raw {
		if len(out) >= proxy.MaxVisibleTabsSummary {
			break
		}
		redactedHost := RedactAndTruncate(strings.TrimSpace(item.Host), controlToken, clientToken, 0)
		var host string
		lowerHost := strings.ToLower(redactedHost)
		if strings.Contains(redactedHost, "://") ||
			strings.HasPrefix(lowerHost, "about:") ||
			strings.HasPrefix(lowerHost, "data:") ||
			strings.HasPrefix(lowerHost, "blob:") ||
			strings.HasPrefix(lowerHost, "view-source:") ||
			strings.HasPrefix(lowerHost, "filesystem:") ||
			strings.HasPrefix(lowerHost, "javascript:") {
			host = proxy.SanitizeVisibleTabHost(redactedHost)
		} else {
			// Strip any accidental path, query, fragment, or userinfo before sanitizing.
			if idx := strings.IndexAny(redactedHost, "/?#"); idx >= 0 {
				redactedHost = redactedHost[:idx]
			}
			if idx := strings.LastIndex(redactedHost, "@"); idx >= 0 {
				redactedHost = redactedHost[idx+1:]
			}
			host = proxy.SanitizeVisibleTabText(strings.ToLower(strings.TrimSuffix(redactedHost, ".")), 128)
		}
		redactedTitle := RedactAndTruncate(item.Title, controlToken, clientToken, 0)
		title := proxy.SanitizeVisibleTabTitleForURL(redactedTitle, host)
		if host == "" && title == "" {
			continue
		}
		out = append(out, proxy.VisibleTabSummary{
			Host:  host,
			Title: title,
		})
	}
	return out
}

func (c *Controller) cachedSnapshot() StatusSnapshot {
	c.snapMu.Lock()
	if c.hasLastSnap {
		snap := cloneSnapshot(c.lastSnap)
		c.snapMu.Unlock()
		return snap
	}
	c.snapMu.Unlock()
	return c.snapshotNonOwned()
}

func (c *Controller) notify(snap StatusSnapshot) {
	c.mu.Lock()
	cb := c.onChange
	c.mu.Unlock()
	if cb != nil {
		cb(snap)
	}
}

func sanitizeExternalDomainList(raw []string, controlToken, clientToken string) []string {
	if raw == nil {
		return []string{}
	}
	// Cap comfortably above built-in defaults (~78) + MaxCustomBlockedSitesCount (500).
	const maxItems = 700
	out := make([]string, 0, min(len(raw), maxItems))
	for _, entry := range raw {
		if len(out) >= maxItems {
			break
		}
		clean := strings.TrimSpace(entry)
		clean = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, clean)
		if clean == "" {
			continue
		}
		// Never truncate valid rule keys (up to MaxCustomBlockedSiteLength = 253 bytes),
		// and reject entries that contain secret tokens or exceed the valid rule length.
		if len(clean) > policy.MaxCustomBlockedSiteLength {
			continue
		}
		if RedactAndTruncate(clean, controlToken, clientToken, 0) != clean {
			continue
		}
		out = append(out, clean)
	}
	return out
}

// FriendlyBrowserName maps known browser selectors to clean display names.
// Unknown/untrusted strings are never echoed verbatim into the UI.
func FriendlyBrowserName(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if slash := strings.IndexByte(lower, '/'); slash > 0 {
		lower = strings.TrimSpace(lower[:slash])
	}
	switch lower {
	case "chrome", "google chrome", "google-chrome", "headlesschrome":
		return "Chrome"
	case "chromium", "chromium-browser":
		return "Chromium"
	case "brave", "brave browser", "brave-browser":
		return "Brave"
	case "edge", "microsoft edge", "microsoft-edge", "msedge", "edg":
		return "Edge"
	case "arc":
		return "Arc"
	default:
		return "Browser"
	}
}

// ResolveConnectedBrowserName derives an accurate friendly browser display label
// ("Chrome", "Brave", "Edge", "Arc", "Chromium", or "Browser") from Endpoint.Browser
// and Endpoint.UserDataDir without ever leaking raw paths or untrusted strings.
func ResolveConnectedBrowserName(browser, userDataDir string) string {
	dirBrowser := inferBrowserFromUserDataDir(userDataDir)
	friendly := FriendlyBrowserName(browser)
	if dirBrowser == "Chromium" && (friendly == "Chrome" || friendly == "Browser") {
		return "Chromium"
	}
	if friendly != "Browser" {
		return friendly
	}
	if dirBrowser != "" {
		return dirBrowser
	}
	return "Browser"
}

func inferBrowserFromUserDataDir(userDataDir string) string {
	normalized := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(userDataDir), "\\", "/"))
	if normalized == "" {
		return ""
	}
	parts := strings.Split(normalized, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		seg := strings.TrimSpace(parts[i])
		if seg == "" {
			continue
		}
		switch {
		case strings.Contains(seg, "brave"):
			return "Brave"
		case strings.Contains(seg, "microsoft edge") || strings.Contains(seg, "microsoft-edge") || seg == "edge":
			return "Edge"
		case seg == "arc":
			return "Arc"
		case seg == "chromium" || seg == "chromium-browser":
			return "Chromium"
		case seg == "chrome" || strings.HasPrefix(seg, "chrome ") || strings.HasPrefix(seg, "google-chrome"):
			return "Chrome"
		}
	}
	return ""
}

// ExtractEndpointPort extracts the validated TCP port (1..65535) from an upstream HTTP or WS URL.
func ExtractEndpointPort(httpBaseURL, wsURL string) int {
	for _, raw := range []string{httpBaseURL, wsURL} {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		u, err := url.Parse(trimmed)
		if err != nil {
			continue
		}
		pStr := strings.TrimSpace(u.Port())
		if pStr == "" {
			continue
		}
		if port, err := strconv.Atoi(pStr); err == nil && port >= 1 && port <= 65535 {
			return port
		}
	}
	return 0
}

// SanitizeProfileLabel derives a short, safe profile/directory label (e.g. "Default", "Profile 1",
// or the custom folder basename like "Work") from UserDataDir without EVER exposing full home
// directory paths or OS usernames.
func SanitizeProfileLabel(userDataDir string) string {
	raw := strings.TrimSpace(userDataDir)
	if raw == "" {
		return ""
	}
	normalized := strings.ReplaceAll(raw, "\\", "/")
	normalized = strings.TrimRight(normalized, "/")
	if normalized == "" || normalized == "." || normalized == ".." {
		return ""
	}

	rawParts := strings.Split(normalized, "/")
	parts := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return ""
	}

	// Never display a username when the input is a home directory.
	if len(parts) >= 2 {
		parent := strings.ToLower(parts[len(parts)-2])
		if parent == "users" || parent == "home" {
			return ""
		}
	}

	rawBase := parts[len(parts)-1]
	if discovery.HasDisallowedProfileRune(rawBase) {
		return ""
	}
	base := strings.TrimSpace(rawBase)
	// Reject Windows drive roots (e.g. "C:") or dot segments.
	if base == "" || base == "." || base == ".." || strings.HasSuffix(base, ":") {
		return ""
	}
	// Clean path separators and colons.
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == ':' {
			return -1
		}
		return r
	}, base)
	clean = strings.TrimSpace(strings.TrimLeft(clean, "."))
	if clean == "" {
		return ""
	}

	lower := strings.ToLower(clean)
	switch lower {
	case "default",
		"user data",
		"chrome",
		"google-chrome",
		"google-chrome-stable",
		"chromium",
		"chromium-browser",
		"brave-browser",
		"microsoft edge",
		"microsoft-edge":
		return "Default"
	case "chrome beta", "google-chrome-beta", "brave-browser-beta", "microsoft edge beta", "microsoft-edge-beta":
		return "Beta"
	case "chrome dev", "google-chrome-unstable", "microsoft edge dev", "microsoft-edge-dev":
		return "Dev"
	case "chrome canary", "chrome sxs", "microsoft edge canary", "microsoft edge sxs":
		return "Canary"
	case "brave-browser-nightly":
		return "Nightly"
	}

	// Collapse internal whitespace and bound display length.
	fields := strings.Fields(clean)
	label := strings.Join(fields, " ")
	const maxProfileLen = 32
	if len(label) > maxProfileLen {
		label = strings.TrimSpace(label[:maxProfileLen])
	}
	return label
}

// FormatAuditEntry converts a metadata-only audit.Entry into human-readable UI text.
func FormatAuditEntry(e audit.Entry) ActivityItem {
	return formatAuditEntryRedacted(e, "", "")
}

func activityBadgeForEntry(e audit.Entry) (badge string, kind string) {
	switch e.Decision {
	case audit.DecisionDeny:
		return "Blocked", "blocked"
	case audit.DecisionIntercept:
		if e.Method == "control_full_access_enable" {
			return "Full access", "warning"
		}
		// Derive badge & tone from the concrete rule outcome BEFORE defaulting intercepts
		// to "Protected" so unresolved/partial conflicts and Temporary Full Access deferred
		// saves never show a contradictory "Protected" badge.
		switch strings.ToLower(strings.TrimSpace(e.Reason)) {
		case "removed exact site exception", "removed_exact_site_exception_deferred":
			return "Saved", "neutral"
		case "allowed built-in site":
			return "Allowed", "warning"
		case "protected_built_in_still_allowed":
			return "Still allowed", "warning"
		case "protected_built_in_partial_overlap", "protected_built_in_partial_overlap_deferred":
			return "Partial", "warning"
		case "added_custom_blocked_site_deferred",
			"imported_custom_blocked_sites_deferred",
			"protected_built_in_site_deferred":
			return "Saved", "neutral"
		default:
			return "Protected", "protected"
		}
	default:
		return "Allowed", "allowed"
	}
}

func formatAuditEntryRedacted(e audit.Entry, controlToken, clientToken string) ActivityItem {
	badge, kind := activityBadgeForEntry(e)

	domain := audit.SanitizeHost(e.Host)
	domain = RedactAndTruncate(domain, controlToken, clientToken, 120)
	action := RedactAndTruncate(HumanizeActivityAction(e.Method, e.Decision), controlToken, clientToken, 120)
	detail := RedactAndTruncate(HumanizeReason(e.Reason), controlToken, clientToken, 160)

	isSelfTest := e.Source == audit.SourceSelfTest ||
		e.ClientID == "guard-test" ||
		e.ClientID == "self-test" ||
		strings.HasPrefix(e.ClientID, "self-test-")
	source := strings.TrimSpace(e.Source)
	if isSelfTest && source == "" {
		source = audit.SourceSelfTest
	}

	return ActivityItem{
		Timestamp:  e.TS.UTC().Format(time.RFC3339),
		Badge:      badge,
		BadgeKind:  kind,
		Action:     action,
		Domain:     domain,
		Detail:     detail,
		Source:     source,
		IsSelfTest: isSelfTest,
	}
}

// HumanizeActivityAction translates a raw CDP/control method + decision into plain consumer English.
func HumanizeActivityAction(method string, decision audit.Decision) string {
	blocked := decision == audit.DecisionDeny
	switch method {
	case "control_readonly", "control_mode":
		return "Switched protection mode"
	case "control_full_access_enable":
		return "Enabled temporary full access"
	case "control_full_access_disable":
		return "Ended temporary full access"
	case "control_full_access_expired":
		return "Temporary full access expired"
	case "control_policy", "control_allow_site", "control_hide_site":
		return "Updated site rules"
	case "control_ai_tabs_close":
		return "Closed AI tabs"
	case "control_grants_clear":
		return "Revoked temporary site access"
	case "Control.lock", "control_lock", "desktop_kill_switch", "kill_switch":
		return "Paused all AI tools"
	case "Control.unlock", "control_unlock":
		return "Resumed AI guard"
	case "Browser.getVersion":
		if blocked {
			return "Blocked browser version check"
		}
		return "Verified browser connection"
	case "Browser.getBrowserCommandLine":
		if blocked {
			return "Blocked startup options"
		}
		return "Read browser startup options"
	case "Browser.getHistograms", "Browser.getWindowBounds", "Browser.getWindowForTarget":
		if blocked {
			return "Blocked browser info check"
		}
		return "Checked browser info"
	case "DOM.setFileInputFiles", "Page.setInterceptFileChooserDialog":
		if blocked {
			return "Blocked local file upload"
		}
		return "Uploaded local file"
	case "Browser.setDownloadBehavior", "Page.setDownloadBehavior":
		if blocked {
			return "Blocked download setting"
		}
		return "Changed download settings"
	case "Browser.grantPermissions", "Browser.resetPermissions", "Browser.setPermission":
		if blocked {
			return "Blocked browser permission"
		}
		return "Changed browser permission"
	case "Emulation.setGeolocationOverride":
		if blocked {
			return "Blocked location override"
		}
		return "Overrode location"
	case "Page.addScriptToEvaluateOnNewDocument":
		if blocked {
			return "Blocked startup script"
		}
		return "Added startup script"
	case "Browser.close":
		return "Prevented closing browser"
	case "Page.bringToFront", "Target.activateTarget":
		return "Kept browser in background"
	case "Page.navigate":
		if blocked {
			return "Blocked page navigation"
		}
		return "Opened page"
	case "Page.captureScreenshot":
		if blocked {
			return "Blocked screenshot"
		}
		return "Took screenshot"
	case "Page.printToPDF":
		if blocked {
			return "Blocked PDF export"
		}
		return "Exported page PDF"
	case "Target.attachToTarget":
		if blocked {
			return "Blocked access to hidden site"
		}
		return "Viewed tab"
	case "Target.detachFromTarget":
		if blocked {
			return "Blocked disconnecting from tab"
		}
		return "Disconnected from tab"
	case "Target.closeTarget":
		if blocked {
			return "Blocked closing tab"
		}
		return "Closed tab"
	case "Target.createTarget":
		if blocked {
			return "Blocked new tab"
		}
		return "Opened new tab"
	case "Target.getTargets":
		if blocked {
			return "Blocked tab list check"
		}
		return "Checked open tabs"
	case "Target.getTargetInfo":
		if blocked {
			return "Blocked tab info check"
		}
		return "Checked tab info"
	case "Target.setDiscoverTargets":
		if blocked {
			return "Blocked tab watch"
		}
		return "Watched open tabs"
	case "Target.setAutoAttach":
		if blocked {
			return "Blocked tab connection"
		}
		return "Connected to browser tabs"
	case "Target.getBrowserContexts", "Target.createBrowserContext", "Target.disposeBrowserContext":
		if blocked {
			return "Blocked workspace change"
		}
		return "Managed browser workspace"
	case "Runtime.runScript":
		if blocked {
			return "Blocked script"
		}
		return "Ran a script"
	case "Runtime.compileScript":
		if blocked {
			return "Blocked preparing script"
		}
		return "Prepared a script"
	case "Runtime.evaluate", "Runtime.callFunctionOn":
		if blocked {
			return "Blocked page script"
		}
		return "Ran a page script"
	case "Network.getCookies", "Network.getAllCookies", "Storage.getCookies":
		if blocked {
			return "Blocked cookie read"
		}
		return "Read browser cookies"
	case "Network.setCookie", "Network.setCookies", "Network.deleteCookies", "Network.clearBrowserCookies",
		"Storage.setCookies", "Storage.clearCookies", "Storage.clearDataForOrigin", "Storage.clearDataForStorageKey":
		if blocked {
			return "Blocked cookie change"
		}
		return "Updated browser cookies"
	case "Input.dispatchMouseEvent", "Input.dispatchKeyEvent", "Input.insertText":
		if blocked {
			return "Blocked click / typing"
		}
		return "Clicked or typed"
	default:
		if strings.HasPrefix(method, "Input.") {
			if blocked {
				return "Blocked click / typing"
			}
			return "Clicked or typed"
		}
		if strings.HasPrefix(method, "DOM.") || strings.HasPrefix(method, "Accessibility.") ||
			strings.HasPrefix(method, "DOMSnapshot.") || strings.HasPrefix(method, "CSS.") ||
			strings.HasPrefix(method, "Runtime.") {
			if blocked {
				return "Blocked page edit"
			}
			return "Inspected page"
		}
		if strings.HasPrefix(method, "Page.") {
			if blocked {
				return "Blocked page action"
			}
			return "Inspected page"
		}
		if strings.HasPrefix(method, "Network.") {
			if blocked {
				return "Blocked network action"
			}
			return "Inspected network"
		}
		if strings.HasPrefix(method, "Log.") || strings.HasPrefix(method, "Console.") ||
			strings.HasPrefix(method, "Performance.") || strings.HasPrefix(method, "Audits.") ||
			strings.HasPrefix(method, "Security.") || strings.HasPrefix(method, "Emulation.") ||
			strings.HasPrefix(method, "WebMCP.") || strings.HasPrefix(method, "SystemInfo.") ||
			strings.HasPrefix(method, "Schema.") || strings.HasPrefix(method, "Inspector.") ||
			strings.HasPrefix(method, "Debugger.") || strings.HasPrefix(method, "Profiler.") {
			if blocked {
				return "Blocked browser tool"
			}
			return "Inspected browser"
		}
		if blocked {
			return "Blocked browser action"
		}
		return "Browser action"
	}
}

// HumanizeMethod maps raw CDP/control method names to plain-English labels.
func HumanizeMethod(method string) string {
	return HumanizeActivityAction(method, audit.DecisionAllow)
}

var (
	explicitDomainBlockPattern = regexp.MustCompile(`(?i)blocked\s+by\s+domain\s+policy|blocked\s+sensitive\s+internal\s+url|protected\s+site`)
	readOnlyReasonPattern      = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:read[\s-]?only|readonly)(?:$|[^a-z])|look\s+only\s+mode`)
	unlockReasonPattern        = regexp.MustCompile(`(?i)kill[\s_-]?switch[\s_-]?released|(?:^|[^a-z])unlock(?:ed)?(?:$|[^a-z])`)
	lockReasonPattern          = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:lock(?:ed)?|paused)(?:$|[^a-z])|kill[\s_-]?switch`)
	domainDenyReasonPattern    = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:domain|deny|denied|sensitive|policy)(?:$|[^a-z])|deny_methods|protected\s+site`)
)

// HumanizeReason translates internal policy reasons into friendly copy without raw CDP jargon.
func HumanizeReason(reason string) string {
	r := strings.TrimSpace(reason)
	if r == "" {
		return ""
	}
	lower := strings.ToLower(r)
	switch {
	case lower == "readonly=true" || lower == "mode=look_only" || lower == "look only mode on":
		return "Look Only mode on"
	case lower == "mode=ask_risky" || lower == "ask on risky mode on":
		return "Ask on Risky mode on"
	case lower == "readonly=false" || lower == "mode=safe_assist" || lower == "safe assist mode on" || lower == "auto (safe) mode on":
		return "Auto (Safe) mode on"
	case lower == "approval_requested":
		return "Waiting for your approval"
	case lower == "approved_once":
		return "Approved once"
	case lower == "approved_site_ttl":
		return "Approved for 15 minutes"
	case lower == "timed_out":
		return "Timed out (blocked safely)"
	case lower == "denied" || lower == "denied_by_user":
		return "Denied by you"
	case lower == "approval_queue_full":
		return "Too many pending requests"
	case lower == "client_disconnected":
		return "AI disconnected before approval"
	case lower == "session_revoked" || strings.Contains(lower, "session not owned by client") || strings.Contains(lower, "cannot detach session not owned"):
		return "Tab session revoked"
	case lower == "target_origin_changed":
		return "Page navigated to a different site"
	case lower == "target_unavailable":
		return "Tab closed or hidden"
	case lower == "denied_after_state_change":
		return "Guard state changed"
	case lower == "context_canceled":
		return "Request canceled"
	case strings.Contains(lower, "cannot dispose browser context"):
		return "Protected browser workspace"
	case strings.Contains(lower, "safe_assist mode"):
		return "Blocked in Auto (safe) mode"
	case lower == "mode_changed_to_look_only":
		return "Look Only mode"
	case lower == "full_access_enabled=until_quit":
		return "Active until quit"
	case strings.HasPrefix(lower, "full_access_enabled="):
		dur := strings.TrimPrefix(lower, "full_access_enabled=")
		return fmt.Sprintf("Active for %s (auto-reverts)", dur)
	case lower == "full_access_enabled":
		return "Temporary full access enabled"
	case strings.HasPrefix(lower, "full_access_expired"):
		return "Auto-restored safe protection"
	case lower == "manual_end" || strings.HasPrefix(lower, "manual_end;"):
		return "Ended manually · Safe protection restored"
	case strings.HasPrefix(lower, "kill_switch;"):
		return "Ended by Pause All AI"
	case lower == "mode_switched" || strings.HasPrefix(lower, "mode_switched;"):
		return "Ended by mode switch"
	case strings.HasPrefix(lower, "upstream_disconnected;") || strings.HasPrefix(lower, "upstream_reconnected;"):
		return "Ended on browser disconnect"
	case strings.HasPrefix(lower, "proxy_closed;"):
		return "Ended on disconnect"
	case lower == "temporary_full_access_expired":
		return "Temporary full access expired"
	case strings.Contains(lower, "browser_ui") || strings.Contains(lower, "extension") || strings.Contains(lower, "internal browser url"):
		return "Internal browser protection"
	case strings.HasPrefix(lower, "ai_tabs_closed"):
		return "Closed AI-opened tabs"
	case lower == "site_grants_cleared" || lower == "site_grant_revoked":
		return "15-minute access revoked"
	case lower == "added custom blocked site":
		return "Hidden site from AI"
	case lower == "added_custom_blocked_site_deferred":
		return "Saved hidden site (takes effect after Lock now)"
	case lower == "removed custom blocked site":
		return "Removed custom hidden site"
	case lower == "imported custom blocked sites":
		return "Imported custom hidden sites"
	case lower == "imported_custom_blocked_sites_deferred":
		return "Saved imported sites (takes effect after Lock now)"
	case lower == "removed exact site exception":
		return "Removed exact site exception"
	case lower == "removed_exact_site_exception_deferred":
		return "Removed exact site exception (takes effect after Lock now)"
	case lower == "allowed built-in site":
		return "Allowed built-in site"
	case lower == "protected built-in site":
		return "Protected site again"
	case lower == "protected_built_in_site_deferred":
		return "Saved protection (takes effect after Lock now)"
	case lower == "protected_built_in_still_allowed":
		return "Removed exception · still allowed by broader rule"
	case lower == "protected_built_in_partial_overlap":
		return "Partially protected · overlapping allow rule remains"
	case lower == "protected_built_in_partial_overlap_deferred":
		return "Saved partial protection · overlapping allow rule remains (takes effect after Lock now)"
	case lower == "virtualized_target_discovery":
		return "Watching open tabs"
	case lower == "virtualized_auto_attach":
		return "Connected to browser tabs"
	case strings.Contains(lower, "auto-reloaded"):
		return "Custom rules auto-applied"
	case strings.Contains(lower, "reverted to built-in"):
		return "Built-in protection restored"
	case explicitDomainBlockPattern.MatchString(lower):
		return "Protected site"
	case unlockReasonPattern.MatchString(lower):
		return "Guard resumed"
	case readOnlyReasonPattern.MatchString(lower):
		return "Look Only mode"
	case lockReasonPattern.MatchString(lower):
		return "All AI paused"
	case domainDenyReasonPattern.MatchString(lower):
		return "Protected site"
	case strings.Contains(lower, "focus") || strings.Contains(lower, "background"):
		return "Kept browser in background"
	case strings.Contains(lower, "browser.close") || strings.Contains(lower, "browser_close"):
		return "Browser close blocked"
	default:
		return "Protected by BrowserLeash"
	}
}
