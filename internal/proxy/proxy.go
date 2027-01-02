package proxy

import (
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
)

// Sentinel errors returned by Proxy.Connect so callers (CLI & Desktop UI) can
// distinguish Chrome remote-debugging approval denial/timeout, stale endpoint paths,
// and an unreachable debugging port.
var (
	ErrUpstreamApprovalDenied  = errors.New("browser denied remote debugging connection")
	ErrUpstreamApprovalTimeout = errors.New("timed out waiting for browser remote debugging approval")
	ErrUpstreamEndpointStale   = errors.New("browser remote debugging endpoint is stale or invalid")
	ErrUpstreamInvalidProtocol = errors.New("upstream endpoint did not respond with valid Chrome DevTools Protocol target metadata")
	ErrUpstreamUnreachable     = errors.New("browser remote debugging port is unreachable")
)

const (
	// MaxMessageSize accommodates large CDP payloads such as screenshots and DOM snapshots.
	MaxMessageSize = 64 * 1024 * 1024
	// clientSendBuffer is the per-client outbound message queue depth.
	clientSendBuffer = 256
	// defaultInternalCallTimeout bounds internal proxy housekeeping CDP calls.
	defaultInternalCallTimeout = 5 * time.Second
	// lockCleanupTimeout caps total parallel upstream cleanup time during Lock().
	lockCleanupTimeout = 1500 * time.Millisecond
	// maxTrackedRequestsPerSession bounds per-session Network requestId safety entries.
	maxTrackedRequestsPerSession = 1024
	// maxPendingRequestEventsPerSession bounds how many unresolved requestIds may buffer
	// early Network.*ExtraInfo events awaiting Network.requestWillBeSent URL verification.
	maxPendingRequestEventsPerSession = 256
	// maxPendingEventsPerRequest bounds buffered early ExtraInfo events per unresolved requestId.
	maxPendingEventsPerRequest = 8
	// maxHopsPerRequest bounds per-requestId verified redirect hop records awaiting late ExtraInfo.
	maxHopsPerRequest = 24
	// maxPendingRequestBytesPerSession caps total quarantined ExtraInfo payload bytes per session.
	maxPendingRequestBytesPerSession = 2 * 1024 * 1024
	// maxTrackedContextsPerSession bounds per-session Runtime executionContextId safety entries.
	maxTrackedContextsPerSession = 1024
	// maxTrackedFramesPerSession bounds per-session subframe parentage/visibility entries.
	maxTrackedFramesPerSession = 1024
	// publicPolicyDeniedReason is the constant external close/cancel reason used so
	// literal configured policy rules are not leaked on WS 1008 close frames or cancelled RPCs.
	publicPolicyDeniedReason = "target denied by policy"
)

// Options configures a Proxy instance.
type Options struct {
	UpstreamWSURL       string
	UpstreamHTTPURL     string
	BrowserName         string
	NoFocus             bool
	Policy              *policy.Engine
	Audit               *audit.Logger
	InternalCallTimeout time.Duration // defaults to 5s when <= 0
	ApprovalTimeout     time.Duration // defaults to 60s when <= 0
	SiteGrantTTL        time.Duration // defaults to 15m when <= 0
	MaxPendingApprovals int           // defaults to 32 when <= 0
	Clock               func() time.Time
	OnStateChange       func()
}

// Status summarizes live proxy state for /control/status and CLI status output.
type Status struct {
	UpstreamWSURL     string            `json:"upstream_ws_url"`
	UpstreamHTTPURL   string            `json:"upstream_http_url"`
	Browser           string            `json:"browser"`
	UpstreamConnected bool              `json:"upstream_connected"`
	LastUpstreamError string            `json:"last_upstream_error,omitempty"`
	Locked            bool              `json:"locked"`
	LockGeneration    uint64            `json:"lock_generation"`
	Mode              policy.Mode       `json:"mode"`
	ReadOnly          bool              `json:"readonly"`
	NoFocus               bool              `json:"no_focus"`
	ActiveClients         int               `json:"active_clients"`
	ExternalAIRequests    int64             `json:"external_ai_requests"`
	ActiveSessions        int               `json:"active_sessions"`
	KnownTargets          int                 `json:"known_targets"`
	VisibleTabs           int                 `json:"visible_tabs"`
	HiddenTabs            int                 `json:"hidden_tabs"`
	VisibleTabsList       []VisibleTabSummary `json:"visible_tabs_list"`
	BlockedDomains          []string          `json:"blocked_domains,omitempty"`
	BuiltInBlockedDomains   []string          `json:"builtin_blocked_domains,omitempty"`
	BuiltInDefaultsDisabled bool              `json:"builtin_defaults_disabled,omitempty"`
	CustomBlockedDomains    []string          `json:"custom_blocked_domains,omitempty"`
	AllowedExceptions       []string            `json:"allowed_exceptions,omitempty"`
	AllowedDomains        []string          `json:"allowed_domains,omitempty"`
	FullAccess            FullAccessState   `json:"full_access"`
	AITabsCount           int               `json:"ai_tabs_count"`
	PendingApprovals  []PendingApproval `json:"pending_approvals"`
	SiteGrants        []SiteGrant       `json:"site_grants"`
	StartedAt         time.Time         `json:"started_at"`
}

type clientMode int

const (
	modeBrowser clientMode = iota
	modePage
)

type autoAttachConfig struct {
	enabled                bool
	waitForDebuggerOnStart bool
	filter                 []targetFilterEntry
}

type downstreamClient struct {
	id              string
	mode            clientMode
	isSelfTest      bool
	conn            *websocket.Conn
	sendCh          chan []byte
	flushCh         chan chan struct{}
	done            chan struct{}
	closeOnce       sync.Once
	pinnedSessionID string // non-empty for /devtools/page/<targetId> clients
	pinnedTargetID  string // non-empty for /devtools/page/<targetId> clients
	approvalWG      sync.WaitGroup

	mu                sync.Mutex
	sessions          map[string]string            // sessionId -> targetId
	browserContexts   map[string]struct{}          // browserContextId created by this client
	discoverTargets   bool                         // virtualized Target.setDiscoverTargets state
	discoverFilter    []targetFilterEntry          // optional filter from Target.setDiscoverTargets
	browserAutoAttach *autoAttachConfig            // virtualized browser-level Target.setAutoAttach
	sessionAutoAttach map[string]*autoAttachConfig // per-parent-session auto-attach state
	attachingTargets  map[string]bool              // prevents duplicate concurrent auto-attaches
}

func (c *downstreamClient) enqueue(data []byte) bool {
	select {
	case <-c.done:
		return false
	default:
	}
	select {
	case c.sendCh <- data:
		return true
	case <-c.done:
		return false
	default:
		// Outbound buffer full (slow consumer); drop client safely rather than stalling others.
		c.close(websocket.StatusPolicyViolation, "downstream client too slow")
		return false
	}
}

func (c *downstreamClient) flush(timeout time.Duration) {
	if c == nil || c.flushCh == nil {
		return
	}
	ack := make(chan struct{})
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case c.flushCh <- ack:
	case <-c.done:
		return
	case <-timer.C:
		return
	}
	select {
	case <-ack:
	case <-c.done:
	case <-timer.C:
	}
}

func (c *downstreamClient) close(code websocket.StatusCode, reason string) {
	c.closeOnce.Do(func() {
		close(c.done)
		go func() {
			done := make(chan struct{})
			go func() {
				_ = c.conn.Close(code, reason)
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(250 * time.Millisecond):
				_ = c.conn.CloseNow()
			}
		}()
	})
}

func (c *downstreamClient) hasSessionForTargetLocked(targetID string) bool {
	for _, tid := range c.sessions {
		if tid == targetID {
			return true
		}
	}
	return false
}

type pendingRequest struct {
	client               *downstreamClient
	origID               json.RawMessage
	method               string
	sessionID            string
	targetID             string
	detachSessionID      string // for Target.detachFromTarget confirmation
	disposeContextID     string // for Target.disposeBrowserContext confirmation
	isolatedWorldFrameID string // for Page.createIsolatedWorld context registration
	stripSessionOnResp   bool
	orphaned             bool // client disconnected or locked while request was in flight
	lockGen              uint64
	upstreamGen          uint64
	internalCh           chan Message
}

type requestSafety uint8

const (
	reqUnknown requestSafety = iota
	reqRespAllowed
	reqAllowed
	reqDenied
)

type verifiedRequestHop struct {
	url                 string
	allowRequestMeta    bool
	expectReqExtra      bool
	expectRespExtra     bool
	sawResponseReceived bool
	redirectRetired     bool
}

type frameSafety uint8

const (
	frameUnknown frameSafety = iota
	frameAllowed
	frameDenied
)

type contextOriginMeta struct {
	frameID  string
	origin   string
	uniqueID string
}

type requestOriginMeta struct {
	frameID     string
	documentURL string
}

type sessionTrackState struct {
	// Root (top-level) frame metadata is kept separate from child subframe maps so
	// repeated root navigations/replacements never grow child tracking maps.
	mainFrameID     string
	mainFrameOrigin string
	frameTreeSeeded bool

	// Bounded FIFO subframe tracking (strictly <= maxTrackedFramesPerSession).
	// Each live subframe ID has at most one element in frameQueue/frameElem.
	subframeIDs     map[string]struct{}
	frameParent     map[string]string
	frameVisibility map[string]frameSafety
	frameOrigin     map[string]string
	frameURL        map[string]string
	publishedFrames map[string]bool
	pendingAttach   map[string]json.RawMessage
	frameQueue      *list.List
	frameElem       map[string]*list.Element

	// Positive allowlist for Runtime executionContextId follow-up events and
	// explicit execution-context commands (strictly <= maxTrackedContextsPerSession).
	// Evicted or denied IDs are never allowed.
	allowedContexts       map[int64]struct{}
	allowedUniqueContexts map[string]int64
	contextMeta           map[int64]contextOriginMeta
	contextQueue          *list.List
	contextElem           map[int64]*list.Element

	requests            map[string]requestSafety
	requestURLs         map[string]string
	requestHops         map[string][]verifiedRequestHop
	requestMeta         map[string]requestOriginMeta
	requestOrder        []string
	pendingRequestEvs   map[string][]Message
	pendingRequestQueue *list.List
	pendingRequestElem  map[string]*list.Element
	pendingRequestBytes int
}

// ctxMutex is a single-slot lock supporting both blocking Lock/Unlock and context-cancellable
// LockContext so upstream writer contention immediately honors ctx.Done().
type ctxMutex struct {
	ch chan struct{}
}

func newCtxMutex() ctxMutex {
	return ctxMutex{ch: make(chan struct{}, 1)}
}

func (m *ctxMutex) Lock() {
	m.ch <- struct{}{}
}

func (m *ctxMutex) Unlock() {
	<-m.ch
}

func (m *ctxMutex) LockContext(ctx context.Context) error {
	if ctx == nil {
		m.Lock()
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case m.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Proxy maintains a single persistent upstream CDP browser WebSocket and multiplexes
// concurrent downstream CDP clients with session isolation, policy guardrails, focus
// protection, instant kill switch, and metadata-only audit logging.
type Proxy struct {
	opts                Options
	startedAt           time.Time
	internalCallTimeout time.Duration
	approvals           *approvalManager

	stateChangeMu sync.RWMutex
	onStateChange func()

	upstreamWriteMu      ctxMutex
	testBeforeWriterLock atomic.Pointer[func()]
	nextUpID             atomic.Int64
	nextClientID         atomic.Int64
	externalAIRequests   atomic.Int64

	mu                sync.RWMutex
	upstreamConn      *websocket.Conn
	upstreamConnected bool
	lastUpstreamError string
	upstreamGen       uint64
	lockGen           uint64
	policyGen         uint64
	closed            bool
	locked            bool

	fullAccessActive      bool
	fullAccessExpiresAt   time.Time
	fullAccessDurationMin int
	fullAccessPrevMode    policy.Mode
	fullAccessUpstreamGen uint64
	fullAccessGen         uint64
	fullAccessTimer       *time.Timer

	pending       map[int64]*pendingRequest
	clients       map[string]*downstreamClient
	sessionOwners map[string]*downstreamClient  // sessionId -> owning client
	sessionTarget map[string]string             // sessionId -> targetId
	sessionParent map[string]string             // child sessionId -> parent sessionId
	sessionState  map[string]*sessionTrackState // sessionId -> nav/request safety state
	targets       map[string]TargetInfo
	visibleTarget map[string]bool // tracks whether a target was last visible (not blocked)
	aiTabs        map[string]*list.Element
	aiTabsOrder   *list.List
}

// New creates a new Proxy instance. Call Connect to establish the persistent upstream connection.
func New(opts Options) (*Proxy, error) {
	if opts.UpstreamWSURL == "" {
		return nil, errors.New("upstream WebSocket URL is required")
	}
	if opts.Policy == nil {
		eng, err := policy.NewEngine(policy.Config{}, false, "")
		if err != nil {
			return nil, err
		}
		opts.Policy = eng
	}
	if opts.Audit == nil {
		l, err := audit.NewLogger("", audit.DefaultRingCapacity)
		if err != nil {
			return nil, err
		}
		opts.Audit = l
	}
	callTimeout := opts.InternalCallTimeout
	if callTimeout <= 0 {
		callTimeout = defaultInternalCallTimeout
	}
	p := &Proxy{
		opts:                opts,
		startedAt:           time.Now().UTC(),
		internalCallTimeout: callTimeout,
		onStateChange:       opts.OnStateChange,
		upstreamWriteMu:     newCtxMutex(),
		pending:             make(map[int64]*pendingRequest),
		clients:             make(map[string]*downstreamClient),
		sessionOwners:       make(map[string]*downstreamClient),
		sessionTarget:       make(map[string]string),
		sessionParent:       make(map[string]string),
		sessionState:        make(map[string]*sessionTrackState),
		targets:             make(map[string]TargetInfo),
		visibleTarget:       make(map[string]bool),
		aiTabs:              make(map[string]*list.Element),
		aiTabsOrder:         list.New(),
	}
	p.approvals = newApprovalManager(
		opts.ApprovalTimeout,
		opts.SiteGrantTTL,
		opts.MaxPendingApprovals,
		opts.Clock,
		p.notifyStateChange,
	)
	return p, nil
}

// SetOnStateChange registers or replaces a callback invoked when approvals, site grants,
// or tracked AI tabs change so UI layers can push updates immediately.
func (p *Proxy) SetOnStateChange(fn func()) {
	p.stateChangeMu.Lock()
	p.onStateChange = fn
	p.stateChangeMu.Unlock()
}

func (p *Proxy) notifyStateChange() {
	p.stateChangeMu.RLock()
	fn := p.onStateChange
	p.stateChangeMu.RUnlock()
	if fn != nil {
		fn()
	}
}

// Connect establishes (or re-establishes) the single persistent upstream WebSocket connection.
// On reconnect, stale targets and sessions from any prior upstream generation are replaced cleanly.
func (p *Proxy) Connect(ctx context.Context) error {
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return errors.New("proxy is closed")
	}
	wsURL := p.opts.UpstreamWSURL
	p.mu.RUnlock()

	dialClient, dialTransport := newUpstreamDialHTTPClient(isLoopbackURL(wsURL))
	defer dialTransport.CloseIdleConnections()
	dialOpts := &websocket.DialOptions{
		HTTPClient: dialClient,
	}
	conn, resp, err := websocket.Dial(ctx, wsURL, dialOpts)
	if err != nil {
		classified := classifyUpstreamDialError(ctx, resp, err)
		redactedErr := sanitizeStructuredErrorText(err)
		p.mu.Lock()
		p.upstreamConnected = false
		p.lastUpstreamError = redactedErr
		p.mu.Unlock()
		if classified != nil {
			return fmt.Errorf("dial upstream CDP %s: %w (%s)", SanitizeURLForDisplay(wsURL), classified, redactedErr)
		}
		return fmt.Errorf("dial upstream CDP %s: %s", SanitizeURLForDisplay(wsURL), redactedErr)
	}
	conn.SetReadLimit(MaxMessageSize)

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = conn.CloseNow()
		return errors.New("proxy is closed")
	}
	oldConn := p.upstreamConn
	p.upstreamConn = conn
	p.upstreamConnected = true
	p.lastUpstreamError = ""
	p.upstreamGen++
	gen := p.upstreamGen
	// Temporary Full Access is strictly bound to a single upstream Chrome connection generation
	// and MUST NOT survive across disconnects or reconnects.
	wasFullAccess, prevFullAccessMode := p.disableFullAccessLocked()
	// Replace any leftover state from a previous upstream generation cleanly.
	p.resetUpstreamStateLocked()
	p.mu.Unlock()

	if wasFullAccess {
		p.opts.Audit.Record(audit.Entry{
			ClientID: "control",
			Method:   "control_full_access_disable",
			Decision: audit.DecisionIntercept,
			Reason:   fmt.Sprintf("upstream_reconnected;previous=%s;active=%s", prevFullAccessMode, p.opts.Policy.Mode()),
		})
		p.notifyStateChange()
	}

	// Clear any pending approvals or temporary 15m site grants from prior upstream generation.
	p.approvals.DenyAllAndClearGrants("upstream_reconnected", false)

	if oldConn != nil {
		_ = oldConn.CloseNow()
	}

	go p.readUpstreamLoop(conn, gen)

	// Enable target discovery on the persistent upstream connection (including "tab" targets
	// required by Puppeteer/chrome-devtools-mcp) and seed a fresh target snapshot.
	initTimeout := p.internalCallTimeout
	if p.opts.InternalCallTimeout <= 0 {
		if deadline, ok := ctx.Deadline(); ok {
			if rem := time.Until(deadline); rem > initTimeout {
				initTimeout = min(rem, 15*time.Second)
			}
		}
	}
	initCtx, cancel := context.WithTimeout(ctx, initTimeout)
	defer cancel()

	discResp, err := p.callInternal(initCtx, "Target.setDiscoverTargets", map[string]any{
		"discover": true,
		"filter":   allUpstreamTargetsFilter,
	}, "")
	if err != nil || discResp.Error != nil {
		initErr := err
		if initErr == nil && discResp.Error != nil {
			initErr = fmt.Errorf("Target.setDiscoverTargets failed: %s", discResp.Error.Message)
		}
		p.failConnectInit(conn, gen, initErr)
		if wrapped := classifyConnectInitError(ctx, initErr); wrapped != nil {
			return fmt.Errorf("initialize upstream discovery: %w (%v)", wrapped, initErr)
		}
		return fmt.Errorf("initialize upstream discovery: %w", initErr)
	}

	gtResp, err := p.callInternal(initCtx, "Target.getTargets", map[string]any{
		"filter": allUpstreamTargetsFilter,
	}, "")
	if err != nil || gtResp.Error != nil {
		initErr := err
		if initErr == nil && gtResp.Error != nil {
			initErr = fmt.Errorf("Target.getTargets failed: %s", gtResp.Error.Message)
		}
		p.failConnectInit(conn, gen, initErr)
		if wrapped := classifyConnectInitError(ctx, initErr); wrapped != nil {
			return fmt.Errorf("initialize upstream targets: %w (%v)", wrapped, initErr)
		}
		return fmt.Errorf("initialize upstream targets: %w", initErr)
	}
	if err := p.replaceTargetsSnapshot(gtResp.Result); err != nil {
		p.failConnectInit(conn, gen, err)
		return fmt.Errorf("parse initial upstream targets: %w", err)
	}
	return nil
}

func sanitizeStructuredErrorText(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr != nil {
		// Reconstruct from sanitized structured fields instead of calling err.Error() on
		// the outer *url.Error wrapper, so Go %q-escaped query quotes never leak secrets.
		inner := sanitizeStructuredErrorText(urlErr.Err)
		if inner == "" {
			return fmt.Sprintf("%s %q", urlErr.Op, SanitizeURLForDisplay(urlErr.URL))
		}
		return fmt.Sprintf("%s %q: %s", urlErr.Op, SanitizeURLForDisplay(urlErr.URL), inner)
	}
	return RedactURLsInText(err.Error())
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return isLoopbackHostname(u.Hostname())
}

func newUpstreamDialHTTPClient(pinLoopback bool) (*http.Client, *http.Transport) {
	tr := &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			if pinLoopback || (req != nil && req.URL != nil && isLoopbackHostname(req.URL.Hostname())) {
				return nil, nil
			}
			return http.ProxyFromEnvironment(req)
		},
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		// Failed WebSocket upgrades (403/404/302) and handshake timeouts must never
		// retain idle keep-alive sockets or transport goroutines across retries.
		DisableKeepAlives: true,
		MaxIdleConns:      2,
		IdleConnTimeout:   10 * time.Second,
	}
	client := &http.Client{
		Transport: tr,
	}
	if pinLoopback {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return errors.New("refusing HTTP redirect on loopback upstream")
		}
	}
	return client, tr
}

func isLoopbackHostname(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func classifyUpstreamDialError(ctx context.Context, resp *http.Response, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return ErrUpstreamApprovalTimeout
	}
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return nil
	}
	if resp != nil {
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return ErrUpstreamApprovalDenied
		case http.StatusNotFound, http.StatusGone:
			return ErrUpstreamEndpointStale
		default:
			if resp.StatusCode != http.StatusSwitchingProtocols {
				return ErrUpstreamEndpointStale
			}
		}
	}
	if errors.Is(err, websocket.ErrBadStatus) {
		return ErrUpstreamEndpointStale
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrUpstreamApprovalDenied
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return ErrUpstreamUnreachable
	}
	errLower := strings.ToLower(err.Error())
	if strings.Contains(errLower, "refusing http redirect") {
		return ErrUpstreamEndpointStale
	}
	if strings.Contains(errLower, "connection refused") || strings.Contains(errLower, "no route to host") {
		return ErrUpstreamUnreachable
	}
	if strings.Contains(errLower, "eof") || strings.Contains(errLower, "connection reset") || strings.Contains(errLower, "broken pipe") {
		return ErrUpstreamApprovalDenied
	}
	return nil
}

func classifyConnectInitError(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return ErrUpstreamApprovalTimeout
	}
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return nil
	}
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "upstream disconnected") {
		return ErrUpstreamApprovalDenied
	}
	return nil
}

func (p *Proxy) failConnectInit(conn *websocket.Conn, gen uint64, err error) {
	p.mu.Lock()
	if p.upstreamGen == gen {
		p.upstreamConnected = false
		p.upstreamConn = nil
		if err != nil {
			p.lastUpstreamError = RedactURLsInText(err.Error())
		}
	}
	p.mu.Unlock()
	_ = conn.CloseNow()
}

// Reconnect closes any stale upstream connection and reconnects cleanly.
func (p *Proxy) Reconnect(ctx context.Context) error {
	return p.Connect(ctx)
}

// Close shuts down the proxy, disconnecting all downstream clients and closing upstream.
func (p *Proxy) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	wasFullAccess, prevFullAccessMode := p.disableFullAccessLocked()
	up := p.upstreamConn
	p.upstreamConn = nil
	p.upstreamConnected = false

	clients := make([]*downstreamClient, 0, len(p.clients))
	for _, c := range p.clients {
		clients = append(clients, c)
	}
	p.mu.Unlock()

	if wasFullAccess {
		p.opts.Audit.Record(audit.Entry{
			ClientID: "control",
			Method:   "control_full_access_disable",
			Decision: audit.DecisionIntercept,
			Reason:   fmt.Sprintf("proxy_closed;previous=%s;active=%s", prevFullAccessMode, p.opts.Policy.Mode()),
		})
	}

	for _, c := range clients {
		c.close(websocket.StatusGoingAway, "proxy shutting down")
	}
	p.approvals.DenyAllAndClearGrants("proxy_closed", false)
	if up != nil {
		_ = up.CloseNow()
	}
	return nil
}

// Policy returns the active policy engine.
func (p *Proxy) Policy() *policy.Engine {
	return p.opts.Policy
}

// Audit returns the metadata-only audit logger.
func (p *Proxy) Audit() *audit.Logger {
	return p.opts.Audit
}

// IsLocked reports whether the instant kill switch is currently engaged.
func (p *Proxy) IsLocked() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.locked
}

// Lock engages the instant kill switch: immediately invalidates and closes all active
// downstream clients BEFORE running bounded parallel upstream detach/dispose cleanup,
// and blocks new downstream connections until Unlock is called. Does NOT close the browser.
func (p *Proxy) Lock(reason string) int {
	if reason == "" {
		reason = "kill_switch_engaged"
	}

	p.mu.Lock()
	p.locked = true
	p.lockGen++
	wasFullAccess, prevFullAccessMode := p.disableFullAccessLocked()

	active := make([]*downstreamClient, 0, len(p.clients))
	var sessionsToDetach []string
	var contextsToDispose []string

	for id, c := range p.clients {
		active = append(active, c)
		delete(p.clients, id)
		sids, bcids := p.drainClientResourcesLocked(c)
		sessionsToDetach = append(sessionsToDetach, sids...)
		contextsToDispose = append(contextsToDispose, bcids...)
	}

	// Mark in-flight allocating requests (both downstream and internal attach/context calls)
	// as orphaned so late upstream replies are immediately detached/disposed instead of leaking,
	// and cancel in-flight internal attach handshakes immediately.
	var cancelledInternal []chan Message
	for upID, req := range p.pending {
		if req.internalCh != nil {
			if isAllocatingMethod(req.method) {
				cancelledInternal = append(cancelledInternal, req.internalCh)
				req.internalCh = nil
				req.orphaned = true
			}
			continue
		}
		if isAllocatingMethod(req.method) {
			req.orphaned = true
			req.client = nil
		} else {
			delete(p.pending, upID)
		}
	}
	connected := p.upstreamConnected && !p.closed
	p.mu.Unlock()

	for _, ch := range cancelledInternal {
		close(ch)
	}

	// Atomically deny all pending HITL approvals and revoke all temporary 15m site grants.
	// Enqueue deterministic JSON-RPC -32003 replies and flush briefly before closing sockets
	// so waiting clients receive the denial error before observing WebSocket closure.
	cancelledApprovals := p.approvals.DenyAllAndClearGrants(reason, true)
	if len(cancelledApprovals) > 0 {
		clientsToFlush := make(map[*downstreamClient]struct{}, len(cancelledApprovals))
		for _, entry := range cancelledApprovals {
			if entry.client != nil {
				p.sendError(entry.client, entry.origID, respSessionID(entry.sessionID, entry.stripSessionOnResp), ErrCodePolicyBlocked, "action denied: "+reason)
				clientsToFlush[entry.client] = struct{}{}
			}
		}
		var flushWG sync.WaitGroup
		for c := range clientsToFlush {
			c := c
			flushWG.Add(1)
			go func() {
				defer flushWG.Done()
				c.flush(150 * time.Millisecond)
			}()
		}
		flushWG.Wait()
	}

	// 1. Immediately close all downstream WebSockets before waiting on upstream cleanup.
	for _, c := range active {
		c.close(websocket.StatusPolicyViolation, "BrowserLeash locked: kill switch engaged")
	}

	// 2. Bounded parallel upstream cleanup so Lock returns promptly under CLI timeouts.
	if connected && (len(sessionsToDetach) > 0 || len(contextsToDispose) > 0) {
		p.cleanupUpstreamResourcesParallel(sessionsToDetach, contextsToDispose, lockCleanupTimeout)
	}

	p.opts.Audit.Record(audit.Entry{
		ClientID: "control",
		Method:   "Control.lock",
		Decision: audit.DecisionIntercept,
		Reason:   reason,
	})
	if wasFullAccess {
		// Never overwrite the live base Policy.Mode() after releasing p.mu; Temporary Full Access
		// does not mutate base mode, so any concurrent user mode change (e.g. Look Only) is preserved.
		p.opts.Audit.Record(audit.Entry{
			ClientID: "control",
			Method:   "control_full_access_disable",
			Decision: audit.DecisionIntercept,
			Reason:   fmt.Sprintf("kill_switch;previous=%s;active=%s", prevFullAccessMode, p.opts.Policy.Mode()),
		})
		p.notifyStateChange()
	}
	return len(active)
}

// Unlock disengages the kill switch, allowing downstream CDP connections again.
func (p *Proxy) Unlock() {
	p.mu.Lock()
	p.locked = false
	p.mu.Unlock()

	p.opts.Audit.Record(audit.Entry{
		ClientID: "control",
		Method:   "Control.unlock",
		Decision: audit.DecisionIntercept,
		Reason:   "kill_switch_released",
	})
}

// ReconcilePolicy re-evaluates all known targets against the active policy (e.g. after
// POST /control/reload): immediately revokes live sessions & pinned sockets for newly
// denied targets, hides newly denied targets from discoverers, and announces newly allowed ones.
func (p *Proxy) ReconcilePolicy() {
	p.mu.Lock()
	newlyDenied, newlyAllowed, upGen := p.reconcilePolicyLocked()
	p.mu.Unlock()
	p.finishReconcilePolicy(newlyDenied, newlyAllowed, upGen)
}

// reconcilePolicyLocked updates target visibility, bumps policyGen, and reconciles every
// active session's subframe denial subtrees, execution contexts, and network request states
// while the caller holds p.mu.Lock().
func (p *Proxy) reconcilePolicyLocked() (newlyDenied []TargetInfo, newlyAllowed []TargetInfo, upGen uint64) {
	upGen = p.upstreamGen
	polSnap := p.opts.Policy.URLSnapshot()
	fullAccess := p.isFullAccessActiveLocked()
	for tid, ti := range p.targets {
		allowed := checkTargetAllowedWithSnapshot(polSnap, fullAccess, ti).Allowed
		wasVisible := p.visibleTarget[tid]
		p.visibleTarget[tid] = allowed
		if !allowed {
			newlyDenied = append(newlyDenied, ti)
			if wasVisible {
				destroyed, err := json.Marshal(Message{
					Method: "Target.targetDestroyed",
					Params: json.RawMessage(fmt.Sprintf(`{"targetId":%q}`, tid)),
				})
				if err == nil {
					for _, c := range p.discoveringClientsLocked() {
						c.enqueue(destroyed)
					}
				}
			}
		} else if !wasVisible {
			newlyAllowed = append(newlyAllowed, ti)
			for _, c := range p.discoveringClientsLocked() {
				p.sendTargetEvent(c, "Target.targetCreated", ti)
			}
		}
	}
	// Re-evaluate tracked subframes, execution contexts, and network requests across all
	// active sessions so newly denied iframe rules (e.g. after Temporary Full Access ends,
	// expires, or mode/policy reloads) immediately stop leaking console/exception/network
	// follow-up events even under an allowed parent page, and bump policyGen so any
	// in-flight event batches are cancelled before delivery.
	p.policyGen++
	for sid, st := range p.sessionState {
		tid := p.sessionTarget[sid]
		st.frameTreeSeeded = false

		// 1. Compute the COMPLETE denied subtree (directly denied subframes PLUS all
		// descendant subframes at any depth, including grandchildren with ordinary URLs)
		// BEFORE revoking execution contexts and network requests.
		directDeniedSubframes := make(map[string]bool)
		for fid := range st.subframeIDs {
			furl := st.frameURL[fid]
			forigin := st.frameOrigin[fid]
			if (furl != "" && !checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{URL: furl}).Allowed) ||
				(forigin != "" && !p.isOriginAllowedWithSnapshot(polSnap, fullAccess, forigin)) {
				directDeniedSubframes[fid] = true
			} else if !fullAccess && st.frameVisibility[fid] == frameDenied && furl == "" && forigin == "" {
				// Preserve fail-closed denial across reloads for frames denied without URL/origin evidence.
				directDeniedSubframes[fid] = true
			}
		}
		deniedSubtree := make(map[string]bool, len(directDeniedSubframes))
		if len(directDeniedSubframes) > 0 {
			childrenByParent := make(map[string][]string, len(st.frameParent))
			for childID, parentID := range st.frameParent {
				if parentID != "" && parentID != childID {
					childrenByParent[parentID] = append(childrenByParent[parentID], childID)
				}
			}
			queue := make([]string, 0, len(directDeniedSubframes))
			for fid := range directDeniedSubframes {
				deniedSubtree[fid] = true
				queue = append(queue, fid)
			}
			for len(queue) > 0 {
				cur := queue[0]
				queue = queue[1:]
				for _, childID := range childrenByParent[cur] {
					if !deniedSubtree[childID] {
						deniedSubtree[childID] = true
						queue = append(queue, childID)
					}
				}
			}
		}

		// 2. Evict any allowed execution contexts whose origin or subframe falls inside the
		// complete denied subtree or is no longer allowed under the reconciled policy
		// (fail-closed for unverified subframes without URL/origin evidence).
		for ctxID := range st.allowedContexts {
			meta := st.contextMeta[ctxID]
			revokeCtx := false
			if meta.origin != "" && !p.isOriginAllowedWithSnapshot(polSnap, fullAccess, meta.origin) {
				revokeCtx = true
			} else if meta.frameID != "" && !isConfirmedTopLevelFrame(st, tid, meta.frameID) {
				furl := st.frameURL[meta.frameID]
				forigin := st.frameOrigin[meta.frameID]
				if deniedSubtree[meta.frameID] {
					revokeCtx = true
				} else if furl != "" && !checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{URL: furl}).Allowed {
					revokeCtx = true
				} else if forigin != "" && !p.isOriginAllowedWithSnapshot(polSnap, fullAccess, forigin) {
					revokeCtx = true
				} else if furl == "" && forigin == "" {
					revokeCtx = true
				}
			}
			if revokeCtx {
				st.removeAllowedContext(ctxID)
			}
		}

		// 3. Flip any allowed/response-allowed requests whose URL, hop, documentURL, or
		// subframe falls inside the complete denied subtree or is no longer allowed under
		// the reconciled policy to sticky reqDenied BEFORE clearing pending request state.
		for reqID, safety := range st.requests {
			if safety != reqAllowed && safety != reqRespAllowed {
				continue
			}
			revokeReq := false
			reqURL := st.requestURLs[reqID]
			if reqURL == "" || !checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{URL: reqURL}).Allowed {
				revokeReq = true
			}
			if !revokeReq {
				for _, hop := range st.requestHops[reqID] {
					if hop.url == "" || !checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{URL: hop.url}).Allowed {
						revokeReq = true
						break
					}
				}
			}
			if !revokeReq {
				meta := st.requestMeta[reqID]
				if meta.documentURL != "" && !checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{URL: meta.documentURL}).Allowed {
					revokeReq = true
				} else if meta.frameID != "" && !isConfirmedTopLevelFrame(st, tid, meta.frameID) {
					furl := st.frameURL[meta.frameID]
					forigin := st.frameOrigin[meta.frameID]
					if deniedSubtree[meta.frameID] {
						revokeReq = true
					} else if furl != "" && !checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{URL: furl}).Allowed {
						revokeReq = true
					} else if forigin != "" && !p.isOriginAllowedWithSnapshot(polSnap, fullAccess, forigin) {
						revokeReq = true
					} else if furl == "" && forigin == "" {
						revokeReq = true
					}
				}
			}
			if revokeReq {
				st.setRequestSafety(reqID, reqDenied)
			}
		}

		// 4. Mark the entire denied subtree as frameDenied & unpublish it (notifying the
		// session owner with Page.frameDetached), while resetting visibility caches for
		// remaining subframes WITHOUT discarding frameURL/frameOrigin evidence needed by
		// subsequent policy reloads.
		owner := p.sessionOwners[sid]
		for fid := range directDeniedSubframes {
			unpubIDs := st.markSubframeDeniedAndUnpublish(fid, "")
			if owner != nil {
				for _, unpubID := range unpubIDs {
					ev := makeFrameDetachedEvent(unpubID)
					if owner.mode != modePage || owner.pinnedSessionID != sid {
						ev.SessionID = sid
					}
					if raw, err := json.Marshal(ev); err == nil {
						owner.enqueue(raw)
					}
				}
			}
		}
		for fid := range deniedSubtree {
			st.frameVisibility[fid] = frameDenied
			delete(st.pendingAttach, fid)
		}
		for fid := range st.subframeIDs {
			if deniedSubtree[fid] {
				continue
			}
			delete(st.frameVisibility, fid)
			delete(st.pendingAttach, fid)
		}
		st.clearPendingRequestEvents()
	}
	return newlyDenied, newlyAllowed, upGen
}

func (p *Proxy) finishReconcilePolicy(newlyDenied, newlyAllowed []TargetInfo, upGen uint64) {
	for _, ti := range newlyDenied {
		p.revokeTargetSessions(ti.TargetID, publicPolicyDeniedReason)
	}
	for _, ti := range newlyAllowed {
		go p.autoAttachNewTarget(ti, upGen)
	}
	p.approvals.ReconcilePolicy(p.opts.Policy)
}

// Approvals returns non-nil slices of pending HITL approvals and active 15m site grants.
func (p *Proxy) Approvals() ([]PendingApproval, []SiteGrant) {
	return p.approvals.Snapshot()
}

// DecideApproval applies a user decision ("allow_once", "allow_site_15m", or "deny") to a pending approval.
func (p *Proxy) DecideApproval(id string, decision ApprovalDecision) error {
	if p.IsLocked() {
		p.approvals.DenyAllAndClearGrants("kill_switch_engaged", false)
		return ErrApprovalAlreadyDecided
	}
	return p.approvals.Decide(id, decision, p.opts.Policy)
}

// ClearSiteGrants revokes either a single hostname's 15m grant or all active site grants when domain is empty.
func (p *Proxy) ClearSiteGrants(domain string) int {
	cleared := p.approvals.ClearGrants(domain)
	reason := "site_grants_cleared"
	if host := audit.SanitizeHost(domain); host != "" {
		reason = "site_grant_revoked"
	}
	p.opts.Audit.Record(audit.Entry{
		ClientID: "control",
		Method:   "control_grants_clear",
		Host:     audit.SanitizeHost(domain),
		Decision: audit.DecisionIntercept,
		Reason:   reason,
	})
	return cleared
}

// TrackAITab records a targetId created through CDPProxy (Target.createTarget or /json/new)
// in a bounded thread-safe set so CloseAITabs closes ONLY AI-created tabs.
func (p *Proxy) TrackAITab(targetID string) {
	tid := strings.TrimSpace(targetID)
	if tid == "" {
		return
	}
	p.mu.Lock()
	changed := p.trackAITabLocked(tid)
	p.mu.Unlock()
	if changed {
		p.notifyStateChange()
	}
}

func (p *Proxy) trackAITabLocked(tid string) bool {
	if tid == "" {
		return false
	}
	if elem, exists := p.aiTabs[tid]; exists {
		p.aiTabsOrder.MoveToBack(elem)
		return false
	}
	elem := p.aiTabsOrder.PushBack(tid)
	p.aiTabs[tid] = elem
	for len(p.aiTabs) > maxTrackedAITabs {
		front := p.aiTabsOrder.Front()
		if front == nil {
			break
		}
		p.aiTabsOrder.Remove(front)
		if oldID, ok := front.Value.(string); ok {
			delete(p.aiTabs, oldID)
		}
	}
	return true
}

func (p *Proxy) untrackAITabLocked(tid string) bool {
	elem, exists := p.aiTabs[tid]
	if !exists {
		return false
	}
	p.aiTabsOrder.Remove(elem)
	delete(p.aiTabs, tid)
	return true
}

// AITabsCount returns the number of currently tracked AI-created tabs.
func (p *Proxy) AITabsCount() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.aiTabs)
}

// CreateAITab creates a new browser tab via upstream Target.createTarget (respecting --no-focus)
// and tracks its targetId as AI-created. Used by proxied /json/new fallback.
func (p *Proxy) CreateAITab(ctx context.Context, destURL string) (TargetInfo, error) {
	return p.CreateAITabForGen(ctx, destURL, p.fullAccessActiveGen())
}

// CreateAITabForGen creates a new browser tab via upstream Target.createTarget while
// atomically re-validating lock state, active policy, and fullAccessGen AFTER acquiring
// upstreamWriteMu and BEFORE writing to upstream. Returns ErrPolicyBlocked if policy
// tightened (e.g. Temporary Full Access ended/expired back to Look Only) before dispatch.
func (p *Proxy) CreateAITabForGen(ctx context.Context, destURL string, fullAccessGen uint64) (TargetInfo, error) {
	urlArg := strings.TrimSpace(destURL)
	if urlArg == "" {
		urlArg = "about:blank"
	}
	params := map[string]any{"url": urlArg}
	if p.opts.NoFocus {
		params["background"] = true
	}
	callCtx, cancel := context.WithTimeout(ctx, p.internalCallTimeout)
	defer cancel()
	resp, err := p.callInternalChecked(callCtx, "Target.createTarget", params, "", func() error {
		if p.locked {
			return ErrPolicyBlocked
		}
		faValid := fullAccessGen != 0 && p.isFullAccessGenActiveLocked(fullAccessGen)
		if res := p.checkMethodAllowedWithFullAccess(faValid, "Target.createTarget", "", urlArg); !res.Allowed {
			return fmt.Errorf("%w: %s", ErrPolicyBlocked, res.Reason)
		}
		return nil
	})
	if err != nil {
		return TargetInfo{}, err
	}
	if resp.Error != nil {
		return TargetInfo{}, fmt.Errorf("Target.createTarget failed: %s", resp.Error.Message)
	}
	tid := extractStringField(resp.Result, "targetId")
	if tid == "" {
		return TargetInfo{}, errors.New("upstream returned empty targetId")
	}
	p.TrackAITab(tid)
	if ti, ok := p.getTarget(tid); ok {
		return ti, nil
	}
	return TargetInfo{
		TargetID: tid,
		Type:     "page",
		URL:      urlArg,
	}, nil
}

// CloseAITabs sends Target.closeTarget upstream ONLY for tabs created through CDPProxy.
// Pre-existing user tabs and tabs not created through CDPProxy are NEVER touched.
func (p *Proxy) CloseAITabs(ctx context.Context) (closed int, remaining int) {
	p.mu.RLock()
	tracked := make([]string, 0, len(p.aiTabs))
	for elem := p.aiTabsOrder.Front(); elem != nil; elem = elem.Next() {
		if tid, ok := elem.Value.(string); ok {
			tracked = append(tracked, tid)
		}
	}
	connected := p.upstreamConnected && !p.closed
	p.mu.RUnlock()

	if len(tracked) == 0 {
		return 0, 0
	}
	if !connected {
		return 0, len(tracked)
	}

	callCtx, cancel := context.WithTimeout(ctx, p.internalCallTimeout)
	defer cancel()

	var (
		wg        sync.WaitGroup
		closedCnt atomic.Int64
		evictMu   sync.Mutex
		toEvict   []string
	)
	for _, tid := range tracked {
		tid := tid
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := p.callInternal(callCtx, "Target.closeTarget", map[string]any{"targetId": tid}, "")
			if err != nil {
				return
			}
			if resp.Error != nil {
				// Evict stale already-closed target IDs cleanly without counting them as newly closed.
				msgLower := strings.ToLower(resp.Error.Message)
				if strings.Contains(msgLower, "no target") || strings.Contains(msgLower, "not found") {
					evictMu.Lock()
					toEvict = append(toEvict, tid)
					evictMu.Unlock()
				}
				return
			}
			// Chromium returns {"success": true} (or {} in some mocks); respect explicit success:false.
			if success, hasSuccess := extractBoolField(resp.Result, "success"); hasSuccess && !success {
				return
			}
			closedCnt.Add(1)
			evictMu.Lock()
			toEvict = append(toEvict, tid)
			evictMu.Unlock()
		}()
	}
	wg.Wait()

	changed := false
	p.mu.Lock()
	for _, tid := range toEvict {
		if p.untrackAITabLocked(tid) {
			changed = true
		}
	}
	remaining = len(p.aiTabs)
	p.mu.Unlock()

	closed = int(closedCnt.Load())
	if changed {
		p.notifyStateChange()
	}

	p.opts.Audit.Record(audit.Entry{
		ClientID: "control",
		Method:   "control_ai_tabs_close",
		Decision: audit.DecisionIntercept,
		Reason:   fmt.Sprintf("ai_tabs_closed=%d", closed),
	})
	return closed, remaining
}

// ProbeBrowserProduct queries Browser.getVersion on the connected upstream CDP session
// (best-effort, bounded by ctx) and returns the raw CDP "product" string (e.g. "Edg/159.0.0.0").
// Returns "" if unavailable or unsupported.
func (p *Proxy) ProbeBrowserProduct(ctx context.Context) string {
	if ctx == nil {
		ctx = context.Background()
	}
	resp, err := p.callInternal(ctx, "Browser.getVersion", nil, "")
	if err != nil || resp.Error != nil || len(resp.Result) == 0 {
		return ""
	}
	var payload struct {
		Product string `json:"product"`
	}
	if err := json.Unmarshal(resp.Result, &payload); err != nil {
		return ""
	}
	return strings.TrimSpace(payload.Product)
}

// Status returns a point-in-time snapshot of proxy runtime state where tab counts,
// mode, readonly flag, and domain lists are all derived from ONE immutable policy revision.
// Expensive policy checks and slice copies run AFTER releasing p.mu.RLock so Proxy.Lock()
// (the immediate Kill Switch) is never delayed by status polling.
func (p *Proxy) Status() Status {
	pending, grants := p.approvals.Snapshot()

	p.mu.RLock()
	polSnap := p.opts.Policy.URLSnapshot()
	fullAccessState, expiredFullAccessGen := p.fullAccessStateLocked()
	fullAccess := fullAccessState.Active
	type pageTargetSnap struct {
		targetID   string
		targetType string
		url        string
		title      string
	}
	pageTargets := make([]pageTargetSnap, 0, len(p.targets))
	for _, ti := range p.targets {
		if strings.EqualFold(strings.TrimSpace(ti.Type), "page") {
			pageTargets = append(pageTargets, pageTargetSnap{
				targetID:   ti.TargetID,
				targetType: ti.Type,
				url:        ti.URL,
				title:      ti.Title,
			})
		}
	}
	upstreamConnected := p.upstreamConnected
	lastUpstreamError := p.lastUpstreamError
	locked := p.locked
	lockGen := p.lockGen
	activeClients := 0
	for _, cl := range p.clients {
		if !cl.isSelfTest {
			activeClients++
		}
	}
	activeSessions := len(p.sessionOwners)
	knownTargets := len(p.targets)
	aiTabsCount := len(p.aiTabs)
	p.mu.RUnlock()

	if expiredFullAccessGen != 0 {
		p.expireFullAccess(expiredFullAccessGen)
	}

	type visibleTabSortEntry struct {
		summary  VisibleTabSummary
		targetID string
	}
	visibleTabs, hiddenTabs := 0, 0
	visibleEntries := make([]visibleTabSortEntry, 0, len(pageTargets))
	for _, pt := range pageTargets {
		if checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{TargetID: pt.targetID, Type: pt.targetType, URL: pt.url}).Allowed {
			visibleTabs++
			visibleEntries = append(visibleEntries, visibleTabSortEntry{
				summary: VisibleTabSummary{
					Host:  SanitizeVisibleTabHost(pt.url),
					Title: SanitizeVisibleTabTitleForURL(pt.title, pt.url),
				},
				targetID: pt.targetID,
			})
		} else {
			hiddenTabs++
		}
	}
	sort.Slice(visibleEntries, func(i, j int) bool {
		hi, hj := strings.ToLower(visibleEntries[i].summary.Host), strings.ToLower(visibleEntries[j].summary.Host)
		if hi != hj {
			return hi < hj
		}
		ti, tj := strings.ToLower(visibleEntries[i].summary.Title), strings.ToLower(visibleEntries[j].summary.Title)
		if ti != tj {
			return ti < tj
		}
		return visibleEntries[i].targetID < visibleEntries[j].targetID
	})
	listCap := len(visibleEntries)
	if listCap > MaxVisibleTabsSummary {
		listCap = MaxVisibleTabsSummary
	}
	visibleTabsList := make([]VisibleTabSummary, listCap)
	for i := 0; i < listCap; i++ {
		visibleTabsList[i] = visibleEntries[i].summary
	}
	domainLists := polSnap.DomainLists()

	return Status{
		UpstreamWSURL:         SanitizeURLForDisplay(p.opts.UpstreamWSURL),
		UpstreamHTTPURL:       SanitizeURLForDisplay(p.opts.UpstreamHTTPURL),
		Browser:               p.opts.BrowserName,
		UpstreamConnected:     upstreamConnected,
		LastUpstreamError:     lastUpstreamError,
		Locked:                locked,
		LockGeneration:        lockGen,
		Mode:                  polSnap.Mode(),
		ReadOnly:              polSnap.GlobalReadOnly(),
		NoFocus:               p.opts.NoFocus,
		ActiveClients:         activeClients,
		ExternalAIRequests:    p.externalAIRequests.Load(),
		ActiveSessions:        activeSessions,
		KnownTargets:          knownTargets,
		VisibleTabs:           visibleTabs,
		HiddenTabs:            hiddenTabs,
		VisibleTabsList:       visibleTabsList,
		BlockedDomains:          domainLists.Blocked,
		BuiltInBlockedDomains:   domainLists.BuiltIn,
		BuiltInDefaultsDisabled: !domainLists.BuiltInDefaultsEnabled,
		CustomBlockedDomains:    domainLists.Custom,
		AllowedDomains:        domainLists.Allowed,
		AllowedExceptions:       domainLists.AllowedExceptions,
		FullAccess:            fullAccessState,
		AITabsCount:           aiTabsCount,
		PendingApprovals:      pending,
		SiteGrants:            grants,
		StartedAt:             p.startedAt,
	}
}

// RawUpstreamHTTPURL returns the unsanitized upstream HTTP base URL for internal proxy HTTP fetches.
func (p *Proxy) RawUpstreamHTTPURL() string {
	return p.opts.UpstreamHTTPURL
}

// VisibleTargets returns all currently known targets that are NOT blocked by domain policy
// or internal browser/extension target isolation.
func (p *Proxy) VisibleTargets() []TargetInfo {
	p.mu.RLock()
	polSnap := p.opts.Policy.URLSnapshot()
	fullAccess := p.isFullAccessActiveLocked()
	out := make([]TargetInfo, 0, len(p.targets))
	for _, ti := range p.targets {
		if checkTargetAllowedWithSnapshot(polSnap, fullAccess, ti).Allowed {
			out = append(out, ti)
		}
	}
	p.mu.RUnlock()
	return out
}

// CheckTargetAccess verifies whether a downstream client may access targetID.
// If targetID is not yet in the cache, it queries upstream Target.getTargetInfo.
// Unknown or unresolvable targets FAIL CLOSED (denied).
func (p *Proxy) CheckTargetAccess(ctx context.Context, targetID string) (TargetInfo, policy.Result) {
	if strings.TrimSpace(targetID) == "" {
		return TargetInfo{}, policy.Result{Allowed: false, Reason: "missing targetId (fail-closed)"}
	}
	if ti, ok := p.getTarget(targetID); ok {
		return ti, p.checkTargetAllowed(ti)
	}
	if ti, ok := p.fetchTargetInfo(ctx, targetID); ok {
		return ti, p.checkTargetAllowed(ti)
	}
	return TargetInfo{TargetID: targetID}, policy.Result{
		Allowed: false,
		Reason:  "unknown or unresolvable target metadata (fail-closed)",
	}
}

// RecordExternalAIRequest records a real external AI client request arriving at the proxy
// (excluding BrowserLeash's own authenticated self-test probes) and notifies listeners on
// the 0 -> 1 transition so the UI can confirm live AI protection immediately.
func (p *Proxy) RecordExternalAIRequest() {
	if p == nil {
		return
	}
	if p.externalAIRequests.Add(1) == 1 {
		p.notifyStateChange()
	}
}

func clientAuditSource(c *downstreamClient) string {
	if c != nil && c.isSelfTest {
		return audit.SourceSelfTest
	}
	return ""
}

// HandleBrowserWS serves a browser-level downstream WebSocket (/devtools/browser).
func (p *Proxy) HandleBrowserWS(ctx context.Context, conn *websocket.Conn) {
	p.HandleBrowserWSWithOptions(ctx, conn, false)
}

// HandleBrowserWSWithOptions serves a browser-level downstream WebSocket (/devtools/browser).
// When isSelfTest is true (strictly authenticated by the server's control token), requests on
// this connection are tagged with source="self_test" and excluded from external AI traffic counts.
func (p *Proxy) HandleBrowserWSWithOptions(ctx context.Context, conn *websocket.Conn, isSelfTest bool) {
	conn.SetReadLimit(MaxMessageSize)
	client := p.registerClientWithOptions(conn, modeBrowser, "", "", isSelfTest)
	if client == nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "BrowserLeash locked")
		return
	}
	defer p.cleanupClient(client)
	p.serveClient(ctx, client)
}

// HandlePageWS serves a page-level downstream WebSocket (/devtools/page/<targetId>)
// by multiplexing it over the single persistent upstream browser connection via
// Target.attachToTarget(flatten: true). Enforces both target access and method policy.
func (p *Proxy) HandlePageWS(ctx context.Context, conn *websocket.Conn, targetID string) {
	conn.SetReadLimit(MaxMessageSize)

	p.mu.RLock()
	locked := p.locked || p.closed
	lockGen := p.lockGen
	upGen := p.upstreamGen
	p.mu.RUnlock()
	if locked {
		_ = conn.Close(websocket.StatusPolicyViolation, "BrowserLeash locked")
		return
	}
	fullAccessGen := p.fullAccessActiveGen()

	ti, res := p.CheckTargetAccess(ctx, targetID)
	if !res.Allowed {
		p.opts.Audit.Record(audit.Entry{
			ClientID: "page-ws",
			Method:   "Target.attachToTarget",
			TargetID: targetID,
			Host:     audit.ExtractHost(ti.URL),
			Decision: audit.DecisionDeny,
			Reason:   res.Reason,
		})
		_ = conn.Close(websocket.StatusPolicyViolation, publicPolicyDeniedReason)
		return
	}
	if mres := p.CheckMethodAllowedForGen(fullAccessGen, "Target.attachToTarget", ti.URL, ""); !mres.Allowed {
		p.opts.Audit.Record(audit.Entry{
			ClientID: "page-ws",
			Method:   "Target.attachToTarget",
			TargetID: targetID,
			Host:     audit.ExtractHost(ti.URL),
			Decision: audit.DecisionDeny,
			Reason:   mres.Reason,
		})
		_ = conn.Close(websocket.StatusPolicyViolation, publicPolicyDeniedReason)
		return
	}

	attachCtx, cancel := context.WithTimeout(ctx, p.internalCallTimeout)
	resp, err := p.callInternalChecked(attachCtx, "Target.attachToTarget", map[string]any{
		"targetId": targetID,
		"flatten":  true,
	}, "", func() error {
		if p.locked || p.closed || p.lockGen != lockGen || p.upstreamGen != upGen {
			return ErrPolicyBlocked
		}
		curTI, known := p.targets[targetID]
		if !known {
			return ErrPolicyBlocked
		}
		fa := fullAccessGen != 0 && p.isFullAccessGenActiveLocked(fullAccessGen)
		if res := checkTargetAllowedWithSnapshot(p.opts.Policy.URLSnapshot(), fa, curTI); !res.Allowed {
			return fmt.Errorf("%w: %s", ErrPolicyBlocked, res.Reason)
		}
		if mres := p.checkMethodAllowedWithFullAccess(fa, "Target.attachToTarget", curTI.URL, ""); !mres.Allowed {
			return fmt.Errorf("%w: %s", ErrPolicyBlocked, mres.Reason)
		}
		return nil
	})
	cancel()
	if err != nil {
		if errors.Is(err, ErrPolicyBlocked) {
			curURL := ti.URL
			if latest, ok := p.getTarget(targetID); ok && latest.URL != "" {
				curURL = latest.URL
			}
			p.opts.Audit.Record(audit.Entry{
				ClientID: "page-ws",
				Method:   "Target.attachToTarget",
				TargetID: targetID,
				Host:     audit.ExtractHost(curURL),
				Decision: audit.DecisionDeny,
				Reason:   err.Error(),
			})
			_ = conn.Close(websocket.StatusPolicyViolation, publicPolicyDeniedReason)
			return
		}
		_ = conn.Close(websocket.StatusInternalError, err.Error())
		return
	}
	if resp.Error != nil {
		_ = conn.Close(websocket.StatusInternalError, resp.Error.Message)
		return
	}

	sessionID := extractStringField(resp.Result, "sessionId")
	if sessionID == "" {
		_ = conn.Close(websocket.StatusInternalError, "upstream returned empty sessionId")
		return
	}

	// Re-check lockGen, upGen, fullAccessGen, and current target policy atomically before registering.
	p.mu.Lock()
	currentTI, known := p.targets[targetID]
	faStillValid := fullAccessGen != 0 && p.isFullAccessGenActiveLocked(fullAccessGen)
	stillAllowed := known && checkTargetAllowedWithSnapshot(p.opts.Policy.URLSnapshot(), faStillValid, currentTI).Allowed
	if p.locked || p.closed || p.lockGen != lockGen || p.upstreamGen != upGen || !stillAllowed {
		p.mu.Unlock()
		go p.detachSilently(sessionID)
		_ = conn.Close(websocket.StatusPolicyViolation, "BrowserLeash locked or target denied")
		return
	}
	client := p.registerClientLocked(conn, modePage, sessionID, targetID, false)
	p.mu.Unlock()

	defer p.cleanupClient(client)
	p.serveClient(ctx, client)
}

func (p *Proxy) registerClient(conn *websocket.Conn, mode clientMode, pinnedSessionID, pinnedTargetID string) *downstreamClient {
	return p.registerClientWithOptions(conn, mode, pinnedSessionID, pinnedTargetID, false)
}

func (p *Proxy) registerClientWithOptions(conn *websocket.Conn, mode clientMode, pinnedSessionID, pinnedTargetID string, isSelfTest bool) *downstreamClient {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.locked || p.closed {
		return nil
	}
	return p.registerClientLocked(conn, mode, pinnedSessionID, pinnedTargetID, isSelfTest)
}

func (p *Proxy) registerClientLocked(conn *websocket.Conn, mode clientMode, pinnedSessionID, pinnedTargetID string, isSelfTest bool) *downstreamClient {
	id := fmt.Sprintf("c-%d", p.nextClientID.Add(1))
	if isSelfTest {
		id = fmt.Sprintf("self-test-%d", p.nextClientID.Load())
	}
	c := &downstreamClient{
		id:                id,
		mode:              mode,
		isSelfTest:        isSelfTest,
		conn:              conn,
		sendCh:            make(chan []byte, clientSendBuffer),
		flushCh:           make(chan chan struct{}, 4),
		done:              make(chan struct{}),
		pinnedSessionID:   pinnedSessionID,
		pinnedTargetID:    pinnedTargetID,
		sessions:          make(map[string]string),
		browserContexts:   make(map[string]struct{}),
		sessionAutoAttach: make(map[string]*autoAttachConfig),
		attachingTargets:  make(map[string]bool),
	}

	p.clients[id] = c
	if pinnedSessionID != "" {
		c.sessions[pinnedSessionID] = pinnedTargetID
		p.sessionOwners[pinnedSessionID] = c
		p.sessionTarget[pinnedSessionID] = pinnedTargetID
	}
	return c
}

func (p *Proxy) serveClient(ctx context.Context, c *downstreamClient) {
	writeDone := make(chan struct{})
	writeFrame := func(data []byte) bool {
		wctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := c.conn.Write(wctx, websocket.MessageText, data)
		cancel()
		if err != nil {
			c.close(websocket.StatusGoingAway, "write error")
			return false
		}
		return true
	}
	go func() {
		defer close(writeDone)
		for {
			select {
			case <-c.done:
				return
			case data := <-c.sendCh:
				if !writeFrame(data) {
					return
				}
			case ack := <-c.flushCh:
				// Drain all currently queued frames before acknowledging flush.
				for {
					select {
					case data := <-c.sendCh:
						if !writeFrame(data) {
							close(ack)
							return
						}
					default:
						close(ack)
						goto nextLoop
					}
				}
			}
		nextLoop:
		}
	}()

	for {
		_, data, err := c.conn.Read(ctx)
		if err != nil {
			c.close(websocket.StatusNormalClosure, "")
			break
		}
		p.handleDownstreamMessage(ctx, c, data)
	}
	c.approvalWG.Wait()
	<-writeDone
}

func (p *Proxy) drainClientResourcesLocked(c *downstreamClient) (sessions []string, contexts []string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for sid := range c.sessions {
		sessions = append(sessions, sid)
		if owner, ok := p.sessionOwners[sid]; ok && owner == c {
			delete(p.sessionOwners, sid)
		}
		delete(p.sessionTarget, sid)
		delete(p.sessionParent, sid)
		delete(p.sessionState, sid)
	}
	c.sessions = make(map[string]string)

	for bcid := range c.browserContexts {
		contexts = append(contexts, bcid)
	}
	c.browserContexts = make(map[string]struct{})
	c.browserAutoAttach = nil
	c.sessionAutoAttach = make(map[string]*autoAttachConfig)
	c.discoverTargets = false
	return sessions, contexts
}

func (p *Proxy) cleanupClient(c *downstreamClient) {
	p.mu.Lock()
	delete(p.clients, c.id)
	sessions, contexts := p.drainClientResourcesLocked(c)

	// Mark in-flight attach/context requests as orphaned so late upstream replies
	// still trigger detach/dispose instead of leaking resources in the browser.
	for upID, req := range p.pending {
		if req.client == c {
			if req.method == "Target.attachToTarget" || req.method == "Target.createBrowserContext" {
				req.orphaned = true
				req.client = nil
			} else {
				delete(p.pending, upID)
			}
		}
	}
	connected := p.upstreamConnected && !p.closed
	p.mu.Unlock()

	if !connected || (len(sessions) == 0 && len(contexts) == 0) {
		return
	}

	p.cleanupUpstreamResourcesParallel(sessions, contexts, p.internalCallTimeout)
}

func (p *Proxy) cleanupUpstreamResourcesParallel(sessions, contexts []string, timeout time.Duration) {
	cleanCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var wg sync.WaitGroup
	for _, sid := range sessions {
		sid := sid
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = p.callInternal(cleanCtx, "Target.detachFromTarget", map[string]any{"sessionId": sid}, "")
		}()
	}
	for _, bcid := range contexts {
		bcid := bcid
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = p.callInternal(cleanCtx, "Target.disposeBrowserContext", map[string]any{"browserContextId": bcid}, "")
		}()
	}
	wg.Wait()
}

func (p *Proxy) handleDownstreamMessage(ctx context.Context, c *downstreamClient, raw []byte) {
	var msg Message
	if err := json.Unmarshal(raw, &msg); err != nil {
		if resp, err := makeErrorResponse(json.RawMessage("null"), "", ErrCodeInvalidRequest, "malformed JSON-RPC message"); err == nil {
			c.enqueue(resp)
		}
		return
	}
	if msg.Method == "" {
		return
	}

	// Capture lock and upstream generations at entry so in-flight checks cannot slip past Lock().
	p.mu.RLock()
	locked := p.locked || p.closed
	lockGen := p.lockGen
	upGen := p.upstreamGen
	p.mu.RUnlock()

	if locked {
		p.sendError(c, msg.ID, msg.SessionID, ErrCodeLocked, "BrowserLeash is locked")
		c.close(websocket.StatusPolicyViolation, "BrowserLeash locked")
		return
	}

	if !c.isSelfTest {
		p.RecordExternalAIRequest()
	}

	// Validate params is omitted/null or a valid JSON object (P1 #9).
	validParams, err := validateParamsObject(msg.Params)
	if err != nil {
		p.sendError(c, msg.ID, msg.SessionID, ErrCodeInvalidParams, err.Error())
		return
	}
	msg.Params = validParams

	// For /devtools/page/<targetId> clients, pin sessionId automatically.
	stripSessionOnResp := false
	effectiveSessionID := msg.SessionID
	if c.mode == modePage && effectiveSessionID == "" {
		effectiveSessionID = c.pinnedSessionID
		stripSessionOnResp = true
	}

	// Verify session ownership and resolve current target metadata (fail-closed if unknown).
	var sessionTargetID string
	var targetID string
	var currentURL string
	if effectiveSessionID != "" {
		p.mu.RLock()
		owner, ok := p.sessionOwners[effectiveSessionID]
		mappedTarget := p.sessionTarget[effectiveSessionID]
		p.mu.RUnlock()
		if !ok || owner != c {
			reason := "session not owned by client"
			p.opts.Audit.Record(audit.Entry{
				ClientID:  c.id,
				Method:    msg.Method,
				SessionID: effectiveSessionID,
				Decision:  audit.DecisionDeny,
				Reason:    reason,
			})
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, reason)
			return
		}
		sessionTargetID = mappedTarget
		targetID = mappedTarget
		if sessionTargetID != "" {
			ti, res := p.CheckTargetAccess(ctx, sessionTargetID)
			if !res.Allowed {
				p.opts.Audit.Record(audit.Entry{
					ClientID:  c.id,
					Method:    msg.Method,
					TargetID:  sessionTargetID,
					SessionID: effectiveSessionID,
					Host:      audit.ExtractHost(ti.URL),
					Decision:  audit.DecisionDeny,
					Reason:    res.Reason,
				})
				p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, res.Reason)
				return
			}
			currentURL = ti.URL
		}
	}

	// Intercept Browser.close locally so exiting agents never quit the user's browser.
	if msg.Method == "Browser.close" {
		p.opts.Audit.Record(audit.Entry{
			ClientID:  c.id,
			Method:    msg.Method,
			TargetID:  targetID,
			SessionID: effectiveSessionID,
			Host:      audit.ExtractHost(currentURL),
			Decision:  audit.DecisionIntercept,
			Reason:    "browser_close_intercepted",
		})
		p.sendResult(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), map[string]any{})
		return
	}

	// Virtualize Target.setDiscoverTargets per client so clients never disable
	// discovery for each other or the proxy.
	if msg.Method == "Target.setDiscoverTargets" && effectiveSessionID == "" {
		var parsed struct {
			Discover bool                `json:"discover"`
			Filter   []targetFilterEntry `json:"filter"`
		}
		_ = json.Unmarshal(msg.Params, &parsed)
		c.mu.Lock()
		c.discoverTargets = parsed.Discover
		c.discoverFilter = parsed.Filter
		c.mu.Unlock()
		p.opts.Audit.Record(audit.Entry{
			ClientID: c.id,
			Method:   msg.Method,
			Decision: audit.DecisionIntercept,
			Reason:   "virtualized_target_discovery",
		})
		p.sendResult(c, msg.ID, "", map[string]any{})
		if parsed.Discover {
			for _, ti := range p.VisibleTargets() {
				if matchesTargetFilter(parsed.Filter, ti.Type) {
					p.sendTargetEvent(c, "Target.targetCreated", ti)
				}
			}
		}
		return
	}

	// Virtualize browser-level Target.setAutoAttach per client (P0 #1) so concurrent
	// Puppeteer/Playwright/chrome-devtools-mcp clients each get their own independent
	// upstream Target.attachToTarget(flatten: true) sessions without colliding.
	if msg.Method == "Target.setAutoAttach" && effectiveSessionID == "" {
		if res := p.CheckMethodAllowed(msg.Method, "", ""); !res.Allowed {
			p.opts.Audit.Record(audit.Entry{
				ClientID: c.id,
				Method:   msg.Method,
				Decision: audit.DecisionDeny,
				Reason:   res.Reason,
			})
			p.sendError(c, msg.ID, "", ErrCodePolicyBlocked, res.Reason)
			return
		}
		p.handleBrowserSetAutoAttach(ctx, c, msg, lockGen, upGen)
		return
	}

	// Extract method-specific targetId, destination URL, and explicit cookie URLs.
	var destURL string
	var extraURLs []string
	var detachSessionID string
	var disposeContextID string

	switch msg.Method {
	case "Target.attachToTarget", "Target.activateTarget", "Target.closeTarget", "Target.getTargetInfo":
		tid := extractStringField(msg.Params, "targetId")
		if tid != "" {
			targetID = tid
			ti, res := p.CheckTargetAccess(ctx, tid)
			if !res.Allowed {
				p.opts.Audit.Record(audit.Entry{
					ClientID:  c.id,
					Method:    msg.Method,
					TargetID:  targetID,
					SessionID: effectiveSessionID,
					Host:      audit.ExtractHost(ti.URL),
					Decision:  audit.DecisionDeny,
					Reason:    res.Reason,
				})
				p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, res.Reason)
				return
			}
			currentURL = ti.URL
		} else if msg.Method == "Target.attachToTarget" || msg.Method == "Target.activateTarget" || msg.Method == "Target.closeTarget" {
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodeInvalidParams, "missing targetId")
			return
		}
	case "Target.createTarget", "Page.navigate":
		destURL = extractStringField(msg.Params, "url")
	case "Target.detachFromTarget":
		detachSessionID = extractStringField(msg.Params, "sessionId")
		if detachSessionID != "" {
			p.mu.RLock()
			owner, ok := p.sessionOwners[detachSessionID]
			p.mu.RUnlock()
			if !ok || owner != c {
				reason := "cannot detach session not owned by client"
				p.opts.Audit.Record(audit.Entry{
					ClientID:  c.id,
					Method:    msg.Method,
					SessionID: detachSessionID,
					Decision:  audit.DecisionDeny,
					Reason:    reason,
				})
				p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, reason)
				return
			}
		}
	case "Target.disposeBrowserContext":
		disposeContextID = extractStringField(msg.Params, "browserContextId")
		if disposeContextID != "" {
			c.mu.Lock()
			_, owned := c.browserContexts[disposeContextID]
			c.mu.Unlock()
			if !owned {
				reason := "cannot dispose browser context not created by client"
				p.opts.Audit.Record(audit.Entry{
					ClientID: c.id,
					Method:   msg.Method,
					Decision: audit.DecisionDeny,
					Reason:   reason,
				})
				p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, reason)
				return
			}
		}
	}

	// Extract explicit origin/url/domain parameters across cookie, storage, browser permission,
	// and emulation methods (case-insensitively) BEFORE policy evaluation or approval queueing.
	if explicitURLs, paramErr := extractExplicitPolicyURLs(msg.Method, msg.Params); paramErr != "" {
		p.opts.Audit.Record(audit.Entry{
			ClientID:  c.id,
			Method:    msg.Method,
			TargetID:  targetID,
			SessionID: effectiveSessionID,
			Host:      audit.ExtractHost(currentURL),
			Decision:  audit.DecisionDeny,
			Reason:    paramErr,
		})
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, paramErr)
		return
	} else if len(explicitURLs) > 0 {
		extraURLs = append(extraURLs, explicitURLs...)
	}

	// Enforce execution-context isolation for session-scoped CDP commands BEFORE
	// policy/approval queueing so extension isolated worlds and denied subframe contexts
	// can never be targeted or executed (even in safe_assist or Temporary Full Access).
	var ctxRef explicitContextRef
	var isolatedWorldFrameID string
	if effectiveSessionID != "" {
		var ctxParamErr string
		ctxRef, ctxParamErr = extractExplicitContextRef(msg.Method, msg.Params)
		if ctxParamErr != "" {
			p.opts.Audit.Record(audit.Entry{
				ClientID:  c.id,
				Method:    msg.Method,
				TargetID:  targetID,
				SessionID: effectiveSessionID,
				Host:      audit.ExtractHost(currentURL),
				Decision:  audit.DecisionDeny,
				Reason:    ctxParamErr,
			})
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, ctxParamErr)
			return
		}
		if ctxRef.hasContextID || ctxRef.hasUniqueContextID {
			p.mu.RLock()
			allowed, ctxReason := p.checkSessionContextAllowedLocked(effectiveSessionID, ctxRef)
			p.mu.RUnlock()
			if !allowed {
				p.opts.Audit.Record(audit.Entry{
					ClientID:  c.id,
					Method:    msg.Method,
					TargetID:  targetID,
					SessionID: effectiveSessionID,
					Host:      audit.ExtractHost(currentURL),
					Decision:  audit.DecisionDeny,
					Reason:    ctxReason,
					Source:    clientAuditSource(c),
				})
				p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, ctxReason)
				return
			}
		}
		if strings.EqualFold(msg.Method, "Page.createIsolatedWorld") {
			isolatedWorldFrameID = strings.TrimSpace(extractStringField(msg.Params, "frameId"))
			if isolatedWorldFrameID != "" {
				p.mu.RLock()
				st := p.sessionState[effectiveSessionID]
				frameAllowed := isConfirmedTopLevelFrame(st, sessionTargetID, isolatedWorldFrameID) ||
					(st != nil && st.isFrameAllowed(isolatedWorldFrameID))
				p.mu.RUnlock()
				if !frameAllowed {
					reason := "isolated world denied for restricted or unverified frame"
					p.opts.Audit.Record(audit.Entry{
						ClientID:  c.id,
						Method:    msg.Method,
						TargetID:  targetID,
						SessionID: effectiveSessionID,
						Host:      audit.ExtractHost(currentURL),
						Decision:  audit.DecisionDeny,
						Reason:    reason,
						Source:    clientAuditSource(c),
					})
					p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, reason)
					return
				}
			}
		}
	}

	auditHost := audit.ExtractHost(destURL)
	if auditHost == "" && len(extraURLs) > 0 {
		auditHost = audit.ExtractHost(extraURLs[0])
	}
	if auditHost == "" {
		auditHost = audit.ExtractHost(currentURL)
	}

	// Evaluate domain and method policy guardrails BEFORE any state mutation.
	// Bind any Temporary Full Access authorization to its monotonic generation so expiry
	// or End now before upstream dispatch can never let an unapproved risky call slip through.
	fullAccessGen := p.fullAccessActiveGen()
	res := p.checkMethodAllowedWithFullAccess(fullAccessGen != 0, msg.Method, currentURL, destURL, extraURLs...)
	if !res.Allowed && fullAccessGen == 0 && strings.EqualFold(msg.Method, "Page.addScriptToEvaluateOnNewDocument") &&
		p.opts.Policy.IsReadOnlyURL(currentURL) &&
		p.opts.Policy.CheckURL(currentURL).Allowed &&
		isReadOnlyNoOpUtilityWorldInit(msg.Params) {
		// Allow Puppeteer/Playwright's comment-only/empty isolated-world init declaration
		// unless explicitly denied via user deny_methods.
		if !strings.Contains(res.Reason, "deny_methods") {
			res = policy.Result{Allowed: true}
		}
	}
	if !res.Allowed {
		p.opts.Audit.Record(audit.Entry{
			ClientID:  c.id,
			Method:    msg.Method,
			TargetID:  targetID,
			SessionID: effectiveSessionID,
			Host:      auditHost,
			Decision:  audit.DecisionDeny,
			Reason:    res.Reason,
			Source:    clientAuditSource(c),
		})
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, res.Reason)
		return
	}
	if c.isSelfTest && strings.EqualFold(msg.Method, "Storage.getCookies") {
		// Fail-safe guard: an authenticated shield self-test probe must NEVER read browser cookies
		// upstream even if a custom policy or concurrent Full Access temporarily permits it.
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "self-test refused to forward Storage.getCookies while protection is disabled")
		return
	}

	// 1-second HITL approval gate for risky actions in ask_risky mode.
	// Skipped when Temporary Full Access is active (explicitly authorized by user with hard timer).
	// Denied domains, deny_methods, readonly_domains, global permission grants, and unscoped
	// credential rules have already been hard-blocked above and NEVER enter the approval queue.
	approvalEvent := ""
	approvalID := ""
	approvalReason := ""
	boundTargetOrigin := ""
	approvalExpiresAt := time.Time{}
	var grantRef activeGrantRef
	if fullAccessGen == 0 && p.opts.Policy.Mode() == policy.ModeAskRisky {
		if risky, isRisky := ClassifyRiskyAction(msg.Method, msg.Params); isRisky {
			scope := resolveApprovalScope(msg.Method, currentURL, destURL, extraURLs)
			if targetID != "" && currentURL != "" {
				if orig, _, _, ok := canonicalOrigin(currentURL); ok {
					boundTargetOrigin = orig
				}
			}
			if scope.canGrantSite && scope.originKey != "" {
				if ref, active := p.approvals.ActiveGrant(scope.originKey); active {
					approvalEvent = "approved_site_ttl"
					approvalReason = "approved_site_ttl"
					grantRef = ref
					approvalExpiresAt = ref.expiresAt
					if boundTargetOrigin == "" && targetID == "" {
						boundTargetOrigin = scope.originKey
					}
				}
			}
			if approvalEvent == "" {
				entry := &pendingApprovalEntry{
					info: PendingApproval{
						Origin:        scope.originKey,
						Domain:        scope.displayLabel,
						ActionSummary: risky.ActionSummary,
						Method:        msg.Method,
						Category:      risky.Category,
						CanGrantSite:  scope.canGrantSite && scope.originKey != "",
					},
					originKey:          scope.originKey,
					boundTargetOrigin:  boundTargetOrigin,
					host:               scope.host,
					client:             c,
					clientID:           c.id,
					origID:             msg.ID,
					stripSessionOnResp: stripSessionOnResp,
					targetID:           targetID,
					sessionID:          effectiveSessionID,
					currentURL:         currentURL,
					destURL:            destURL,
					extraURLs:          append([]string(nil), extraURLs...),
				}
				info, enqueued := p.approvals.Enqueue(entry)
				if !enqueued {
					p.opts.Audit.Record(audit.Entry{
						ClientID:  c.id,
						Method:    msg.Method,
						TargetID:  targetID,
						SessionID: effectiveSessionID,
						Host:      scope.host,
						Decision:  audit.DecisionDeny,
						Reason:    "approval_queue_full",
						Event:     "denied",
					})
					p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "approval queue full (fail-closed)")
					return
				}
				p.opts.Audit.Record(audit.Entry{
					ClientID:   c.id,
					Method:     msg.Method,
					TargetID:   targetID,
					SessionID:  effectiveSessionID,
					Host:       scope.host,
					Decision:   audit.DecisionIntercept,
					Reason:     "approval_requested",
					ApprovalID: info.ID,
					Event:      "approval_requested",
				})
				c.approvalWG.Add(1)
				go p.waitForApprovalAndForward(
					ctx,
					c,
					msg,
					entry,
					effectiveSessionID,
					sessionTargetID,
					targetID,
					currentURL,
					destURL,
					append([]string(nil), extraURLs...),
					detachSessionID,
					disposeContextID,
					ctxRef,
					isolatedWorldFrameID,
					stripSessionOnResp,
					auditHost,
					lockGen,
					upGen,
				)
				return
			}
		}
	}

	p.forwardDownstreamMessage(
		ctx,
		c,
		msg,
		effectiveSessionID,
		sessionTargetID,
		targetID,
		currentURL,
		boundTargetOrigin,
		approvalExpiresAt,
		grantRef,
		destURL,
		extraURLs,
		detachSessionID,
		disposeContextID,
		ctxRef,
		isolatedWorldFrameID,
		stripSessionOnResp,
		auditHost,
		lockGen,
		upGen,
		approvalEvent,
		approvalID,
		approvalReason,
		fullAccessGen,
	)
}

func (p *Proxy) waitForApprovalAndForward(
	ctx context.Context,
	c *downstreamClient,
	msg Message,
	entry *pendingApprovalEntry,
	effectiveSessionID string,
	sessionTargetID string,
	targetID string,
	currentURL string,
	destURL string,
	extraURLs []string,
	detachSessionID string,
	disposeContextID string,
	ctxRef explicitContextRef,
	isolatedWorldFrameID string,
	stripSessionOnResp bool,
	auditHost string,
	lockGen uint64,
	upGen uint64,
) {
	defer c.approvalWG.Done()

	timer := time.NewTimer(p.approvals.timeout)
	defer timer.Stop()

	var outcome approvalOutcome
	select {
	case outcome = <-entry.resultCh:
	case <-timer.C:
		if p.approvals.CancelEntry(entry.info.ID) {
			p.opts.Audit.Record(audit.Entry{
				ClientID:   c.id,
				Method:     msg.Method,
				TargetID:   targetID,
				SessionID:  effectiveSessionID,
				Host:       entry.host,
				Decision:   audit.DecisionDeny,
				Reason:     "timed_out",
				ApprovalID: entry.info.ID,
				Event:      "timed_out",
			})
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "approval timed out (fail-closed)")
			return
		}
		// A concurrent Decide/Lock/Reconcile won the race just as the timer fired.
		outcome = <-entry.resultCh
	case <-c.done:
		if p.approvals.CancelEntry(entry.info.ID) {
			p.opts.Audit.Record(audit.Entry{
				ClientID:   c.id,
				Method:     msg.Method,
				TargetID:   targetID,
				SessionID:  effectiveSessionID,
				Host:       entry.host,
				Decision:   audit.DecisionDeny,
				Reason:     "client_disconnected",
				ApprovalID: entry.info.ID,
				Event:      "denied",
			})
			return
		}
		select {
		case out := <-entry.resultCh:
			if !out.allowed {
				p.opts.Audit.Record(audit.Entry{
					ClientID:   c.id,
					Method:     msg.Method,
					TargetID:   targetID,
					SessionID:  effectiveSessionID,
					Host:       entry.host,
					Decision:   audit.DecisionDeny,
					Reason:     out.reason,
					ApprovalID: entry.info.ID,
					Event:      out.event,
				})
			}
		default:
		}
		return
	case <-ctx.Done():
		if p.approvals.CancelEntry(entry.info.ID) {
			p.opts.Audit.Record(audit.Entry{
				ClientID:   c.id,
				Method:     msg.Method,
				TargetID:   targetID,
				SessionID:  effectiveSessionID,
				Host:       entry.host,
				Decision:   audit.DecisionDeny,
				Reason:     "context_canceled",
				ApprovalID: entry.info.ID,
				Event:      "denied",
			})
			return
		}
		select {
		case out := <-entry.resultCh:
			if !out.allowed {
				p.opts.Audit.Record(audit.Entry{
					ClientID:   c.id,
					Method:     msg.Method,
					TargetID:   targetID,
					SessionID:  effectiveSessionID,
					Host:       entry.host,
					Decision:   audit.DecisionDeny,
					Reason:     out.reason,
					ApprovalID: entry.info.ID,
					Event:      out.event,
				})
			}
		default:
		}
		return
	}

	if !outcome.allowed {
		p.opts.Audit.Record(audit.Entry{
			ClientID:   c.id,
			Method:     msg.Method,
			TargetID:   targetID,
			SessionID:  effectiveSessionID,
			Host:       entry.host,
			Decision:   audit.DecisionDeny,
			Reason:     outcome.reason,
			ApprovalID: entry.info.ID,
			Event:      outcome.event,
		})
		if !outcome.replySent {
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "action denied: "+outcome.reason)
		}
		return
	}

	// Enforce absolute expiry deadline at dispatch even if wakeup raced with timer expiry.
	if !p.approvals.nowFn().UTC().Before(entry.info.ExpiresAt) {
		p.opts.Audit.Record(audit.Entry{
			ClientID:   c.id,
			Method:     msg.Method,
			TargetID:   targetID,
			SessionID:  effectiveSessionID,
			Host:       entry.host,
			Decision:   audit.DecisionDeny,
			Reason:     "timed_out",
			ApprovalID: entry.info.ID,
			Event:      "timed_out",
		})
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "approval timed out (fail-closed)")
		return
	}

	// Re-verify all fail-closed security invariants after user approval to prevent TOCTOU bypasses.
	p.mu.RLock()
	stillLive := !p.locked && !p.closed && p.lockGen == lockGen && p.upstreamGen == upGen && p.clients[c.id] == c
	sessionOK := effectiveSessionID == "" || p.sessionOwners[effectiveSessionID] == c
	if effectiveSessionID != "" && sessionTargetID != "" && p.sessionTarget[effectiveSessionID] != sessionTargetID {
		sessionOK = false
	}
	latestTargetID := targetID
	if effectiveSessionID != "" && targetID == sessionTargetID {
		latestTargetID = p.sessionTarget[effectiveSessionID]
	}
	p.mu.RUnlock()

	if !stillLive {
		p.opts.Audit.Record(audit.Entry{
			ClientID:   c.id,
			Method:     msg.Method,
			TargetID:   latestTargetID,
			SessionID:  effectiveSessionID,
			Host:       entry.host,
			Decision:   audit.DecisionDeny,
			Reason:     "denied_after_state_change",
			ApprovalID: entry.info.ID,
			Event:      "denied",
		})
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "action denied after proxy state changed")
		return
	}
	if !sessionOK || (targetID != "" && targetID == sessionTargetID && latestTargetID != targetID) {
		p.opts.Audit.Record(audit.Entry{
			ClientID:   c.id,
			Method:     msg.Method,
			TargetID:   latestTargetID,
			SessionID:  effectiveSessionID,
			Host:       entry.host,
			Decision:   audit.DecisionDeny,
			Reason:     "session_revoked",
			ApprovalID: entry.info.ID,
			Event:      "denied",
		})
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "session revoked")
		return
	}

	if sessionTargetID != "" && sessionTargetID != latestTargetID {
		if sti, sres := p.CheckTargetAccess(ctx, sessionTargetID); !sres.Allowed {
			p.opts.Audit.Record(audit.Entry{
				ClientID:   c.id,
				Method:     msg.Method,
				TargetID:   sessionTargetID,
				SessionID:  effectiveSessionID,
				Host:       audit.ExtractHost(sti.URL),
				Decision:   audit.DecisionDeny,
				Reason:     sres.Reason,
				ApprovalID: entry.info.ID,
				Event:      "denied",
			})
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, sres.Reason)
			return
		}
	}

	latestURL := currentURL
	if latestTargetID != "" {
		ti, tres := p.CheckTargetAccess(ctx, latestTargetID)
		if !tres.Allowed {
			p.opts.Audit.Record(audit.Entry{
				ClientID:   c.id,
				Method:     msg.Method,
				TargetID:   latestTargetID,
				SessionID:  effectiveSessionID,
				Host:       audit.ExtractHost(ti.URL),
				Decision:   audit.DecisionDeny,
				Reason:     tres.Reason,
				ApprovalID: entry.info.ID,
				Event:      "denied",
			})
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, tres.Reason)
			return
		}
		latestURL = ti.URL
		// TOCTOU protection: if the target navigated to a different origin (even an allowed one),
		// reject the approved command fail-closed so approval for origin A never executes on origin B!
		liveOrigin, _, _, _ := canonicalOrigin(latestURL)
		if entry.boundTargetOrigin != "" && liveOrigin != entry.boundTargetOrigin {
			p.opts.Audit.Record(audit.Entry{
				ClientID:   c.id,
				Method:     msg.Method,
				TargetID:   latestTargetID,
				SessionID:  effectiveSessionID,
				Host:       audit.ExtractHost(latestURL),
				Decision:   audit.DecisionDeny,
				Reason:     "target_origin_changed",
				ApprovalID: entry.info.ID,
				Event:      "denied",
			})
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "target origin changed while awaiting approval")
			return
		}
	}
	if p.opts.Policy.Mode() == policy.ModeLookOnly {
		p.opts.Audit.Record(audit.Entry{
			ClientID:   c.id,
			Method:     msg.Method,
			TargetID:   latestTargetID,
			SessionID:  effectiveSessionID,
			Host:       entry.host,
			Decision:   audit.DecisionDeny,
			Reason:     "mode_changed_to_look_only",
			ApprovalID: entry.info.ID,
			Event:      "denied",
		})
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "mode changed to look_only")
		return
	}
	if mres := p.CheckMethodAllowed(msg.Method, latestURL, destURL, extraURLs...); !mres.Allowed {
		p.opts.Audit.Record(audit.Entry{
			ClientID:   c.id,
			Method:     msg.Method,
			TargetID:   latestTargetID,
			SessionID:  effectiveSessionID,
			Host:       entry.host,
			Decision:   audit.DecisionDeny,
			Reason:     mres.Reason,
			ApprovalID: entry.info.ID,
			Event:      "denied",
		})
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, mres.Reason)
		return
	}

	p.forwardDownstreamMessage(
		ctx,
		c,
		msg,
		effectiveSessionID,
		sessionTargetID,
		latestTargetID,
		latestURL,
		entry.boundTargetOrigin,
		entry.info.ExpiresAt,
		activeGrantRef{},
		destURL,
		extraURLs,
		detachSessionID,
		disposeContextID,
		ctxRef,
		isolatedWorldFrameID,
		stripSessionOnResp,
		auditHost,
		lockGen,
		upGen,
		outcome.event,
		entry.info.ID,
		outcome.reason,
		0,
	)
}

func (p *Proxy) forwardDownstreamMessage(
	ctx context.Context,
	c *downstreamClient,
	msg Message,
	effectiveSessionID string,
	sessionTargetID string,
	targetID string,
	currentURL string,
	boundTargetOrigin string,
	approvalExpiresAt time.Time,
	grantRef activeGrantRef,
	destURL string,
	extraURLs []string,
	detachSessionID string,
	disposeContextID string,
	ctxRef explicitContextRef,
	isolatedWorldFrameID string,
	stripSessionOnResp bool,
	auditHost string,
	lockGen uint64,
	upGen uint64,
	approvalEvent string,
	approvalID string,
	approvalReason string,
	fullAccessGen uint64,
) {

	// Focus protection (--no-focus, enabled by default):
	// - Answer Target.activateTarget and Page.bringToFront locally with {}.
	// - Inject background: true into Target.createTarget unless newWindow: true.
	if p.opts.NoFocus {
		switch msg.Method {
		case "Target.activateTarget", "Page.bringToFront":
			p.opts.Audit.Record(audit.Entry{
				ClientID:  c.id,
				Method:    msg.Method,
				TargetID:  targetID,
				SessionID: effectiveSessionID,
				Host:      auditHost,
				Decision:  audit.DecisionIntercept,
				Reason:    "focus_protection",
			})
			p.sendResult(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), map[string]any{})
			return
		case "Target.createTarget":
			newWindow, _ := extractBoolField(msg.Params, "newWindow")
			if !newWindow {
				updated, err := injectJSONField(msg.Params, "background", true)
				if err != nil {
					p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodeInvalidParams, err.Error())
					return
				}
				msg.Params = updated
			}
		}
	}

	// Force flatten: true on Target.attachToTarget and session-scoped Target.setAutoAttach.
	if msg.Method == "Target.attachToTarget" {
		updated, err := injectJSONField(msg.Params, "flatten", true)
		if err != nil {
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodeInvalidParams, err.Error())
			return
		}
		msg.Params = updated
	}
	if msg.Method == "Target.setAutoAttach" && effectiveSessionID != "" {
		updated, err := injectJSONField(msg.Params, "flatten", true)
		if err != nil {
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodeInvalidParams, err.Error())
			return
		}
		msg.Params = updated
		cfg := parseAutoAttachConfig(msg.Params)
		c.mu.Lock()
		if cfg.enabled {
			c.sessionAutoAttach[effectiveSessionID] = cfg
		} else {
			delete(c.sessionAutoAttach, effectiveSessionID)
		}
		c.mu.Unlock()
	}

	if msg.Method == "Page.disable" && effectiveSessionID != "" {
		p.mu.Lock()
		if st, ok := p.sessionState[effectiveSessionID]; ok {
			st.frameTreeSeeded = false
		}
		p.mu.Unlock()
	}

	// Proactively seed frame visibility via internal Page.getFrameTree before forwarding
	// Runtime.enable / Page.enable / Audits.enable on an already-loaded page session so
	// pre-existing allowed sibling iframe execution contexts are preserved regardless of
	// Runtime.enable vs Page.getFrameTree ordering, while denied children stay hidden.
	if effectiveSessionID != "" && (msg.Method == "Runtime.enable" || msg.Method == "Page.enable" || msg.Method == "Audits.enable") {
		if aborted := p.seedSessionFrameTreeIfNeeded(ctx, c, msg.ID, effectiveSessionID, targetID, stripSessionOnResp); aborted {
			return
		}
	}

	// Final serialized dispatch check right before pending registration + upstream write (P1 #5).
	upID := p.nextUpID.Add(1)
	pending := &pendingRequest{
		client:               c,
		origID:               msg.ID,
		method:               msg.Method,
		sessionID:            effectiveSessionID,
		targetID:             targetID,
		detachSessionID:      detachSessionID,
		disposeContextID:     disposeContextID,
		isolatedWorldFrameID: isolatedWorldFrameID,
		stripSessionOnResp:   stripSessionOnResp,
		lockGen:              lockGen,
		upstreamGen:          upGen,
	}

	outMsg := Message{
		ID:        json.RawMessage(fmt.Sprintf("%d", upID)),
		Method:    msg.Method,
		Params:    msg.Params,
		SessionID: effectiveSessionID,
	}
	payload, err := json.Marshal(outMsg)
	if err != nil {
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodeInvalidRequest, "failed to encode request")
		return
	}

	if hook := p.testBeforeWriterLock.Load(); hook != nil && *hook != nil {
		(*hook)()
	}

	// Serialize upstream write + lock/generation re-verification so Lock() cannot be raced.
	p.upstreamWriteMu.Lock()
	p.mu.Lock()
	if p.locked || p.closed || p.lockGen != lockGen {
		p.mu.Unlock()
		p.upstreamWriteMu.Unlock()
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodeLocked, "BrowserLeash is locked")
		c.close(websocket.StatusPolicyViolation, "BrowserLeash locked")
		return
	}
	if p.clients[c.id] != c {
		p.mu.Unlock()
		p.upstreamWriteMu.Unlock()
		return
	}
	if effectiveSessionID != "" {
		if p.sessionOwners[effectiveSessionID] != c || (sessionTargetID != "" && p.sessionTarget[effectiveSessionID] != sessionTargetID) {
			p.mu.Unlock()
			p.upstreamWriteMu.Unlock()
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "session revoked")
			return
		}
		if ctxRef.hasContextID || ctxRef.hasUniqueContextID {
			if ok, ctxReason := p.checkSessionContextAllowedLocked(effectiveSessionID, ctxRef); !ok {
				p.mu.Unlock()
				p.upstreamWriteMu.Unlock()
				p.opts.Audit.Record(audit.Entry{
					ClientID:   c.id,
					Method:     msg.Method,
					TargetID:   targetID,
					SessionID:  effectiveSessionID,
					Host:       auditHost,
					Decision:   audit.DecisionDeny,
					Reason:     ctxReason,
					ApprovalID: approvalID,
					Event:      "denied",
					Source:     clientAuditSource(c),
				})
				p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, ctxReason)
				return
			}
		}
		if isolatedWorldFrameID != "" && strings.EqualFold(msg.Method, "Page.createIsolatedWorld") {
			st := p.sessionState[effectiveSessionID]
			if !isConfirmedTopLevelFrame(st, sessionTargetID, isolatedWorldFrameID) && (st == nil || !st.isFrameAllowed(isolatedWorldFrameID)) {
				reason := "isolated world denied for restricted or unverified frame"
				p.mu.Unlock()
				p.upstreamWriteMu.Unlock()
				p.opts.Audit.Record(audit.Entry{
					ClientID:   c.id,
					Method:     msg.Method,
					TargetID:   targetID,
					SessionID:  effectiveSessionID,
					Host:       auditHost,
					Decision:   audit.DecisionDeny,
					Reason:     reason,
					ApprovalID: approvalID,
					Event:      "denied",
					Source:     clientAuditSource(c),
				})
				p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, reason)
				return
			}
		}
	}
	// Final serialized TOCTOU check under p.mu right before writing to upstream Chrome.
	hasGrant := grantRef.grantID != 0 || grantRef.originKey != ""
	if hasGrant {
		if ok, reason, pruned := p.approvals.VerifyActiveGrant(grantRef); !ok {
			p.mu.Unlock()
			p.upstreamWriteMu.Unlock()
			if pruned {
				p.approvals.notifyChange()
			}
			p.opts.Audit.Record(audit.Entry{
				ClientID:   c.id,
				Method:     msg.Method,
				TargetID:   targetID,
				SessionID:  effectiveSessionID,
				Host:       auditHost,
				Decision:   audit.DecisionDeny,
				Reason:     reason,
				ApprovalID: approvalID,
				Event:      "denied",
			})
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "site grant no longer valid before dispatch")
			return
		}
	}
	if !approvalExpiresAt.IsZero() && !p.approvals.nowFn().UTC().Before(approvalExpiresAt) {
		p.mu.Unlock()
		p.upstreamWriteMu.Unlock()
		p.opts.Audit.Record(audit.Entry{
			ClientID:   c.id,
			Method:     msg.Method,
			TargetID:   targetID,
			SessionID:  effectiveSessionID,
			Host:       auditHost,
			Decision:   audit.DecisionDeny,
			Reason:     "timed_out",
			ApprovalID: approvalID,
			Event:      "timed_out",
		})
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "approval timed out (fail-closed)")
		return
	}
	liveURL := currentURL
	if targetID != "" {
		isDirectTargetOp := msg.Method == "Target.attachToTarget" ||
			msg.Method == "Target.activateTarget" ||
			msg.Method == "Target.closeTarget" ||
			msg.Method == "Target.getTargetInfo"
		if ti, hasTI := p.targets[targetID]; hasTI {
			liveURL = ti.URL
			// Always re-verify latest target type and URL policy right before upstream write
			// for BOTH browser-level direct target commands (closeTarget/attachToTarget/activateTarget/getTargetInfo)
			// and cross-tab session commands so a target that navigated to chrome://settings or a blocked
			// domain while queued can never be closed, attached, or inspected.
			if isDirectTargetOp || (sessionTargetID != "" && targetID != sessionTargetID) {
				if dres := p.checkTargetAllowedLocked(ti); !dres.Allowed {
					p.mu.Unlock()
					p.upstreamWriteMu.Unlock()
					p.opts.Audit.Record(audit.Entry{
						ClientID:   c.id,
						Method:     msg.Method,
						TargetID:   targetID,
						SessionID:  effectiveSessionID,
						Host:       audit.ExtractHost(ti.URL),
						Decision:   audit.DecisionDeny,
						Reason:     dres.Reason,
						ApprovalID: approvalID,
						Event:      "denied",
					})
					p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, dres.Reason)
					return
				}
			}
			if boundTargetOrigin != "" {
				liveOrigin, _, _, _ := canonicalOrigin(ti.URL)
				if liveOrigin != boundTargetOrigin {
					p.mu.Unlock()
					p.upstreamWriteMu.Unlock()
					p.opts.Audit.Record(audit.Entry{
						ClientID:   c.id,
						Method:     msg.Method,
						TargetID:   targetID,
						SessionID:  effectiveSessionID,
						Host:       audit.ExtractHost(ti.URL),
						Decision:   audit.DecisionDeny,
						Reason:     "target_origin_changed",
						ApprovalID: approvalID,
						Event:      "denied",
					})
					p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "target origin changed before dispatch")
					return
				}
			}
		} else if isDirectTargetOp || boundTargetOrigin != "" || hasGrant {
			p.mu.Unlock()
			p.upstreamWriteMu.Unlock()
			reason := "target_origin_changed"
			errMsg := "target origin changed before dispatch"
			if isDirectTargetOp {
				reason = "target_unavailable"
				errMsg = "target became unavailable or denied"
			}
			p.opts.Audit.Record(audit.Entry{
				ClientID:   c.id,
				Method:     msg.Method,
				TargetID:   targetID,
				SessionID:  effectiveSessionID,
				Host:       auditHost,
				Decision:   audit.DecisionDeny,
				Reason:     reason,
				ApprovalID: approvalID,
				Event:      "denied",
			})
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, errMsg)
			return
		}
	}
	if fullAccessGen != 0 && !p.isFullAccessGenActiveLocked(fullAccessGen) {
		_, isRisky := ClassifyRiskyAction(msg.Method, msg.Params)
		needsApproval := p.opts.Policy.Mode() == policy.ModeAskRisky && isRisky
		if needsApproval || !p.opts.Policy.CheckMethod(msg.Method, liveURL, destURL, extraURLs...).Allowed {
			p.mu.Unlock()
			p.upstreamWriteMu.Unlock()
			p.opts.Audit.Record(audit.Entry{
				ClientID:  c.id,
				Method:    msg.Method,
				TargetID:  targetID,
				SessionID: effectiveSessionID,
				Host:      auditHost,
				Decision:  audit.DecisionDeny,
				Reason:    "temporary_full_access_expired",
			})
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "temporary full access expired before dispatch")
			return
		}
	}
	if hasGrant || boundTargetOrigin != "" || !approvalExpiresAt.IsZero() {
		if !p.isFullAccessActiveLocked() && (p.opts.Policy.Mode() == policy.ModeLookOnly ||
			(hasGrant && !isOriginAllowedForGrant(p.opts.Policy, grantRef.originKey)) ||
			!p.opts.Policy.CheckMethod(msg.Method, liveURL, destURL, extraURLs...).Allowed) {
			p.mu.Unlock()
			p.upstreamWriteMu.Unlock()
			p.opts.Audit.Record(audit.Entry{
				ClientID:   c.id,
				Method:     msg.Method,
				TargetID:   targetID,
				SessionID:  effectiveSessionID,
				Host:       auditHost,
				Decision:   audit.DecisionDeny,
				Reason:     "denied_by_policy",
				ApprovalID: approvalID,
				Event:      "denied",
			})
			p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodePolicyBlocked, "action denied by active policy")
			return
		}
	}
	upConn := p.upstreamConn
	connected := p.upstreamConnected && upConn != nil && p.upstreamGen == upGen
	if connected {
		p.pending[upID] = pending
	}
	p.mu.Unlock()

	if !connected {
		p.upstreamWriteMu.Unlock()
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodeUpstreamUnavailable, "upstream browser disconnected")
		return
	}

	wctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	writeErr := upConn.Write(wctx, websocket.MessageText, payload)
	cancel()
	p.upstreamWriteMu.Unlock()

	if writeErr != nil {
		p.deletePending(upID)
		p.sendError(c, msg.ID, respSessionID(effectiveSessionID, stripSessionOnResp), ErrCodeUpstreamUnavailable, "failed to write to upstream browser")
		return
	}

	p.opts.Audit.Record(audit.Entry{
		ClientID:   c.id,
		Method:     msg.Method,
		TargetID:   targetID,
		SessionID:  effectiveSessionID,
		Host:       auditHost,
		Decision:   audit.DecisionAllow,
		Reason:     approvalReason,
		ApprovalID: approvalID,
		Event:      approvalEvent,
		Source:     clientAuditSource(c),
	})
}

func parseAutoAttachConfig(params json.RawMessage) *autoAttachConfig {
	var parsed struct {
		AutoAttach             bool                `json:"autoAttach"`
		WaitForDebuggerOnStart bool                `json:"waitForDebuggerOnStart"`
		Filter                 []targetFilterEntry `json:"filter"`
	}
	_ = json.Unmarshal(params, &parsed)
	return &autoAttachConfig{
		enabled:                parsed.AutoAttach,
		waitForDebuggerOnStart: parsed.WaitForDebuggerOnStart,
		filter:                 parsed.Filter,
	}
}

func (p *Proxy) handleBrowserSetAutoAttach(ctx context.Context, c *downstreamClient, msg Message, lockGen, upGen uint64) {
	cfg := parseAutoAttachConfig(msg.Params)

	c.mu.Lock()
	if cfg.enabled {
		c.browserAutoAttach = cfg
	} else {
		c.browserAutoAttach = nil
	}
	c.mu.Unlock()

	p.opts.Audit.Record(audit.Entry{
		ClientID: c.id,
		Method:   msg.Method,
		Decision: audit.DecisionIntercept,
		Reason:   "virtualized_auto_attach",
	})

	if !cfg.enabled {
		p.sendResult(c, msg.ID, "", map[string]any{})
		return
	}

	// Refresh live target list from upstream (including "tab" targets) so newly created targets are never missed.
	syncCtx, cancel := context.WithTimeout(ctx, p.internalCallTimeout)
	gtResp, err := p.callInternal(syncCtx, "Target.getTargets", map[string]any{
		"filter": allUpstreamTargetsFilter,
	}, "")
	cancel()
	if err != nil {
		p.sendError(c, msg.ID, "", ErrCodeUpstreamUnavailable, "upstream browser disconnected")
		return
	}
	if gtResp.Error != nil {
		p.sendError(c, msg.ID, "", gtResp.Error.Code, gtResp.Error.Message)
		return
	}
	_ = p.ingestGetTargetsResult(gtResp.Result)

	// Attach this client independently to every matching visible target BEFORE
	// returning the Target.setAutoAttach response (matching Chromium's CDP ordering).
	targets := p.VisibleTargets()
	for _, ti := range targets {
		if !matchesTargetFilter(cfg.filter, ti.Type) {
			continue
		}
		p.attachClientAutoTarget(ctx, c, ti, lockGen, upGen)
	}

	// Confirm client wasn't locked/disconnected while attaching.
	p.mu.RLock()
	stillValid := !p.locked && !p.closed && p.lockGen == lockGen && p.upstreamGen == upGen && p.clients[c.id] == c
	p.mu.RUnlock()
	if !stillValid {
		return
	}

	p.sendResult(c, msg.ID, "", map[string]any{})
}

func (p *Proxy) attachClientAutoTarget(ctx context.Context, c *downstreamClient, ti TargetInfo, lockGen, upGen uint64) {
	fullAccessGen := p.fullAccessActiveGen()
	if !p.CheckTargetAllowedForGen(fullAccessGen, ti).Allowed {
		return
	}
	if !p.CheckMethodAllowedForGen(fullAccessGen, "Target.attachToTarget", ti.URL, "").Allowed {
		return
	}

	c.mu.Lock()
	if c.hasSessionForTargetLocked(ti.TargetID) || c.attachingTargets[ti.TargetID] {
		c.mu.Unlock()
		return
	}
	c.attachingTargets[ti.TargetID] = true
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.attachingTargets, ti.TargetID)
		c.mu.Unlock()
	}()

	attachCtx, cancel := context.WithTimeout(ctx, p.internalCallTimeout)
	resp, err := p.callInternalChecked(attachCtx, "Target.attachToTarget", map[string]any{
		"targetId": ti.TargetID,
		"flatten":  true,
	}, "", func() error {
		if p.locked || p.closed || p.lockGen != lockGen || p.upstreamGen != upGen || p.clients[c.id] != c {
			return ErrPolicyBlocked
		}
		curTI, known := p.targets[ti.TargetID]
		if !known {
			curTI = ti
		}
		fa := fullAccessGen != 0 && p.isFullAccessGenActiveLocked(fullAccessGen)
		if !checkTargetAllowedWithSnapshot(p.opts.Policy.URLSnapshot(), fa, curTI).Allowed {
			return ErrPolicyBlocked
		}
		if !p.checkMethodAllowedWithFullAccess(fa, "Target.attachToTarget", curTI.URL, "").Allowed {
			return ErrPolicyBlocked
		}
		return nil
	})
	cancel()
	if err != nil || resp.Error != nil {
		return
	}

	sid := extractStringField(resp.Result, "sessionId")
	if sid == "" {
		return
	}

	p.mu.Lock()
	latestTI, known := p.targets[ti.TargetID]
	if !known {
		latestTI = ti
	}
	allowed := p.checkTargetAllowedLocked(latestTI).Allowed
	valid := !p.locked && !p.closed && p.lockGen == lockGen && p.upstreamGen == upGen && p.clients[c.id] == c && allowed
	if valid {
		c.mu.Lock()
		// Ensure auto-attach wasn't disabled while the attach was in-flight.
		if c.browserAutoAttach != nil && c.browserAutoAttach.enabled {
			p.sessionOwners[sid] = c
			p.sessionTarget[sid] = ti.TargetID
			c.sessions[sid] = ti.TargetID
		} else {
			valid = false
		}
		c.mu.Unlock()
	}
	p.mu.Unlock()

	if !valid {
		go p.detachSilently(sid)
		return
	}

	p.sendAttachedToTargetEvent(c, sid, latestTI)
}

func (p *Proxy) autoAttachNewTarget(ti TargetInfo, expectedUpGen uint64) {
	if !p.checkTargetAllowed(ti).Allowed {
		return
	}

	p.mu.RLock()
	if p.locked || p.closed || !p.upstreamConnected || p.upstreamGen != expectedUpGen {
		p.mu.RUnlock()
		return
	}
	lockGen := p.lockGen
	var subscribers []*downstreamClient
	for _, c := range p.clients {
		if c.mode != modeBrowser {
			continue
		}
		c.mu.Lock()
		cfg := c.browserAutoAttach
		matches := cfg != nil && cfg.enabled && matchesTargetFilter(cfg.filter, ti.Type)
		c.mu.Unlock()
		if matches {
			subscribers = append(subscribers, c)
		}
	}
	p.mu.RUnlock()

	for _, c := range subscribers {
		p.attachClientAutoTarget(context.Background(), c, ti, lockGen, expectedUpGen)
	}
}

func (p *Proxy) sendAttachedToTargetEvent(c *downstreamClient, sessionID string, ti TargetInfo) {
	ti.Attached = true
	params, err := json.Marshal(struct {
		SessionID          string     `json:"sessionId"`
		TargetInfo         TargetInfo `json:"targetInfo"`
		WaitingForDebugger bool       `json:"waitingForDebugger"`
	}{
		SessionID:          sessionID,
		TargetInfo:         ti,
		WaitingForDebugger: false,
	})
	if err != nil {
		return
	}
	data, err := json.Marshal(Message{
		Method: "Target.attachedToTarget",
		Params: params,
	})
	if err == nil {
		c.enqueue(data)
	}
}

func (p *Proxy) sendDetachedFromTargetEvent(c *downstreamClient, sessionID, targetID string) {
	params, err := json.Marshal(struct {
		SessionID string `json:"sessionId"`
		TargetID  string `json:"targetId,omitempty"`
	}{
		SessionID: sessionID,
		TargetID:  targetID,
	})
	if err != nil {
		return
	}
	data, err := json.Marshal(Message{
		Method: "Target.detachedFromTarget",
		Params: params,
	})
	if err == nil {
		c.enqueue(data)
	}
}

func isAllocatingMethod(method string) bool {
	return method == "Target.attachToTarget" || method == "Target.createBrowserContext"
}

func (p *Proxy) cleanupAllocatedReply(method string, resp Message) {
	if resp.Error != nil {
		return
	}
	switch method {
	case "Target.attachToTarget":
		if sid := extractStringField(resp.Result, "sessionId"); sid != "" {
			go p.detachSilently(sid)
		}
	case "Target.createBrowserContext":
		if bcid := extractStringField(resp.Result, "browserContextId"); bcid != "" {
			go p.disposeContextSilently(bcid)
		}
	}
}

func (p *Proxy) callInternal(ctx context.Context, method string, params any, sessionID string) (Message, error) {
	return p.callInternalChecked(ctx, method, params, sessionID, nil)
}

// internalPreWriteCheck runs AFTER acquiring upstreamWriteMu and BEFORE registering
// p.pending or writing to the upstream WebSocket. If it returns a non-nil error, the
// frame is aborted without writing.
type internalPreWriteCheck func() error

func (p *Proxy) callInternalChecked(
	ctx context.Context,
	method string,
	params any,
	sessionID string,
	preWriteCheck internalPreWriteCheck,
) (Message, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	paramBytes, err := json.Marshal(params)
	if err != nil {
		return Message{}, err
	}
	upID := p.nextUpID.Add(1)
	respCh := make(chan Message, 1)
	allocating := isAllocatingMethod(method)

	payload, err := json.Marshal(Message{
		ID:        json.RawMessage(fmt.Sprintf("%d", upID)),
		Method:    method,
		Params:    paramBytes,
		SessionID: sessionID,
	})
	if err != nil {
		return Message{}, err
	}

	if hook := p.testBeforeWriterLock.Load(); hook != nil && *hook != nil {
		(*hook)()
	}

	if err := p.upstreamWriteMu.LockContext(ctx); err != nil {
		return Message{}, err
	}
	if err := ctx.Err(); err != nil {
		p.upstreamWriteMu.Unlock()
		return Message{}, err
	}

	p.mu.Lock()
	upConn := p.upstreamConn
	connected := !p.closed && p.upstreamConnected && upConn != nil
	var checkErr error
	if connected && preWriteCheck != nil {
		checkErr = preWriteCheck()
	}
	if connected && checkErr == nil {
		p.pending[upID] = &pendingRequest{
			method:      method,
			sessionID:   sessionID,
			upstreamGen: p.upstreamGen,
			lockGen:     p.lockGen,
			internalCh:  respCh,
		}
	}
	p.mu.Unlock()

	if !connected {
		p.upstreamWriteMu.Unlock()
		return Message{}, ErrBrowserNotConnected
	}
	if checkErr != nil {
		p.upstreamWriteMu.Unlock()
		return Message{}, checkErr
	}

	wctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	writeErr := upConn.Write(wctx, websocket.MessageText, payload)
	cancel()
	p.upstreamWriteMu.Unlock()

	if writeErr != nil {
		p.deletePending(upID)
		return Message{}, writeErr
	}

	select {
	case resp, ok := <-respCh:
		if !ok {
			return Message{}, errors.New("upstream browser disconnected or locked")
		}
		return resp, nil
	case <-ctx.Done():
		// For allocating internal calls (Target.attachToTarget / Target.createBrowserContext),
		// retain a generation-scoped orphan record so any late upstream success is immediately
		// detached/disposed instead of leaking upstream sessions (P1 #3).
		p.mu.Lock()
		req, stillPending := p.pending[upID]
		if stillPending {
			if allocating {
				req.orphaned = true
				req.internalCh = nil
			} else {
				delete(p.pending, upID)
			}
		}
		p.mu.Unlock()

		// Handle the edge case where the upstream reply was delivered to respCh
		// right as ctx.Done() fired.
		if !stillPending && allocating {
			select {
			case resp, ok := <-respCh:
				if ok {
					p.cleanupAllocatedReply(method, resp)
				}
			default:
			}
		}
		return Message{}, ctx.Err()
	}
}

func (p *Proxy) readUpstreamLoop(conn *websocket.Conn, gen uint64) {
	for {
		_, data, err := conn.Read(context.Background())
		if err != nil {
			p.handleUpstreamDisconnect(gen, err)
			return
		}
		p.handleUpstreamMessage(data, gen)
	}
}

// resetUpstreamStateLocked clears all upstream-scoped target and session tracking.
// Caller must hold p.mu.Lock().
func (p *Proxy) resetUpstreamStateLocked() (pinnedToClose []*downstreamClient) {
	// Notify browser clients of destroyed targets and detached sessions, and clear
	// stale client session/context maps so dead upstream IDs can never be reused.
	var prevVisibleTargets []string
	for tid, vis := range p.visibleTarget {
		if vis {
			prevVisibleTargets = append(prevVisibleTargets, tid)
		}
	}

	for _, c := range p.clients {
		c.mu.Lock()
		oldSessions := make(map[string]string, len(c.sessions))
		for sid, tid := range c.sessions {
			oldSessions[sid] = tid
		}
		c.sessions = make(map[string]string)
		c.browserContexts = make(map[string]struct{})
		c.sessionAutoAttach = make(map[string]*autoAttachConfig)
		c.attachingTargets = make(map[string]bool)
		discovering := c.discoverTargets
		c.mu.Unlock()

		if c.mode == modePage {
			pinnedToClose = append(pinnedToClose, c)
			continue
		}
		for sid, tid := range oldSessions {
			p.sendDetachedFromTargetEvent(c, sid, tid)
		}
		if discovering {
			for _, tid := range prevVisibleTargets {
				destroyed, err := json.Marshal(Message{
					Method: "Target.targetDestroyed",
					Params: json.RawMessage(fmt.Sprintf(`{"targetId":%q}`, tid)),
				})
				if err == nil {
					c.enqueue(destroyed)
				}
			}
		}
	}

	p.sessionOwners = make(map[string]*downstreamClient)
	p.sessionTarget = make(map[string]string)
	p.sessionParent = make(map[string]string)
	p.sessionState = make(map[string]*sessionTrackState)
	p.targets = make(map[string]TargetInfo)
	p.visibleTarget = make(map[string]bool)
	p.aiTabs = make(map[string]*list.Element)
	p.aiTabsOrder = list.New()
	return pinnedToClose
}

func (p *Proxy) handleUpstreamDisconnect(gen uint64, err error) {
	p.mu.Lock()
	if p.upstreamGen != gen {
		// Stale reader from a previous connection after Reconnect.
		p.mu.Unlock()
		return
	}
	p.upstreamConnected = false
	p.upstreamConn = nil
	if err != nil {
		p.lastUpstreamError = RedactURLsInText(err.Error())
	}
	stalePending := p.pending
	p.pending = make(map[int64]*pendingRequest)
	hadAITabs := len(p.aiTabs) > 0
	wasFullAccess, prevFullAccessMode := p.disableFullAccessLocked()
	pinnedToClose := p.resetUpstreamStateLocked()
	p.mu.Unlock()

	// Clear all pending approvals and temporary 15m site grants when upstream browser disconnects.
	p.approvals.DenyAllAndClearGrants("upstream_disconnected", false)

	if wasFullAccess {
		p.opts.Audit.Record(audit.Entry{
			ClientID: "control",
			Method:   "control_full_access_disable",
			Decision: audit.DecisionIntercept,
			Reason:   fmt.Sprintf("upstream_disconnected;previous=%s;active=%s", prevFullAccessMode, p.opts.Policy.Mode()),
		})
	}
	if hadAITabs || wasFullAccess {
		p.notifyStateChange()
	}

	for _, c := range pinnedToClose {
		c.close(websocket.StatusGoingAway, "upstream browser disconnected")
	}

	for _, req := range stalePending {
		if req.internalCh != nil {
			close(req.internalCh)
			continue
		}
		if req.client != nil && !req.orphaned {
			p.sendError(req.client, req.origID, respSessionID(req.sessionID, req.stripSessionOnResp), ErrCodeUpstreamUnavailable, "upstream browser disconnected")
		}
	}
}

func (p *Proxy) handleUpstreamMessage(raw []byte, gen uint64) {
	var msg Message
	if err := json.Unmarshal(raw, &msg); err != nil {
		return
	}

	// Response to a pending request (has numeric upstream ID).
	if len(msg.ID) > 0 && string(msg.ID) != "null" {
		var upID int64
		if err := json.Unmarshal(msg.ID, &upID); err != nil {
			return
		}
		p.mu.Lock()
		req, ok := p.pending[upID]
		var orphaned bool
		var internalCh chan Message
		if ok {
			delete(p.pending, upID)
			orphaned = req.orphaned
			internalCh = req.internalCh
		}
		p.mu.Unlock()
		if !ok {
			return
		}

		if orphaned {
			if req.upstreamGen == gen {
				p.cleanupAllocatedReply(req.method, msg)
			}
			return
		}
		if internalCh != nil {
			internalCh <- msg
			return
		}
		p.handleDownstreamResponse(req, msg, gen)
		return
	}

	// Event from upstream (no ID).
	if msg.Method != "" {
		p.handleUpstreamEvent(msg, raw, gen)
	}
}

func (p *Proxy) handleDownstreamResponse(req *pendingRequest, resp Message, gen uint64) {
	// Handle orphaned attach/context responses (client disconnected or locked while in-flight).
	if req.orphaned || req.client == nil {
		if resp.Error == nil {
			switch req.method {
			case "Target.createTarget":
				if tid := extractStringField(resp.Result, "targetId"); tid != "" {
					p.TrackAITab(tid)
				}
			case "Target.closeTarget":
				if req.targetID != "" {
					p.mu.Lock()
					changed := p.untrackAITabLocked(req.targetID)
					p.mu.Unlock()
					if changed {
						p.notifyStateChange()
					}
				}
			case "Target.attachToTarget":
				if sid := extractStringField(resp.Result, "sessionId"); sid != "" {
					go p.detachSilently(sid)
				}
			case "Target.createBrowserContext":
				if bcid := extractStringField(resp.Result, "browserContextId"); bcid != "" {
					go p.disposeContextSilently(bcid)
				}
			}
		}
		return
	}

	c := req.client

	// If the session was revoked or its target became denied while this response was in flight,
	// drop the response payload and return -32003 so denied content never leaks.
	if req.sessionID != "" {
		p.mu.RLock()
		owner := p.sessionOwners[req.sessionID]
		tid := p.sessionTarget[req.sessionID]
		ti, hasTI := p.targets[tid]
		locked := p.locked || p.lockGen != req.lockGen || p.upstreamGen != gen
		p.mu.RUnlock()
		if locked {
			return
		}
		if owner != c || (hasTI && !p.checkTargetAllowed(ti).Allowed) {
			p.sendError(c, req.origID, respSessionID(req.sessionID, req.stripSessionOnResp), ErrCodePolicyBlocked, "session revoked by domain policy")
			return
		}
	}

	if resp.Error == nil {
		switch req.method {
		case "Target.createTarget":
			if tid := extractStringField(resp.Result, "targetId"); tid != "" {
				p.TrackAITab(tid)
			}
		case "Target.closeTarget":
			if req.targetID != "" {
				p.mu.Lock()
				changed := p.untrackAITabLocked(req.targetID)
				p.mu.Unlock()
				if changed {
					p.notifyStateChange()
				}
			}
		case "Target.attachToTarget":
			if sid := extractStringField(resp.Result, "sessionId"); sid != "" {
				var leaked bool
				p.mu.Lock()
				ti, known := p.targets[req.targetID]
				stillAllowed := !known || p.checkTargetAllowedLocked(ti).Allowed
				if _, stillConnected := p.clients[c.id]; stillConnected && !p.locked && p.lockGen == req.lockGen && p.upstreamGen == gen && stillAllowed {
					p.sessionOwners[sid] = c
					p.sessionTarget[sid] = req.targetID
					c.mu.Lock()
					c.sessions[sid] = req.targetID
					c.mu.Unlock()
				} else {
					leaked = true
				}
				p.mu.Unlock()
				if leaked {
					go p.detachSilently(sid)
					p.sendError(c, req.origID, respSessionID(req.sessionID, req.stripSessionOnResp), ErrCodePolicyBlocked, "target became unavailable or denied")
					return
				}
			}
		case "Target.detachFromTarget":
			if req.detachSessionID != "" {
				p.removeSessionOwnership(req.detachSessionID, c)
			}
		case "Target.createBrowserContext":
			if bcid := extractStringField(resp.Result, "browserContextId"); bcid != "" {
				var leaked bool
				p.mu.Lock()
				if _, stillConnected := p.clients[c.id]; stillConnected && !p.locked && p.lockGen == req.lockGen && p.upstreamGen == gen {
					c.mu.Lock()
					c.browserContexts[bcid] = struct{}{}
					c.mu.Unlock()
				} else {
					leaked = true
				}
				p.mu.Unlock()
				if leaked {
					go p.disposeContextSilently(bcid)
					return
				}
			}
		case "Target.disposeBrowserContext":
			if req.disposeContextID != "" {
				c.mu.Lock()
				delete(c.browserContexts, req.disposeContextID)
				c.mu.Unlock()
			}
		case "Target.getTargets":
			filtered, err := p.filterGetTargetsResult(resp.Result)
			if err != nil {
				// Fail-closed: NEVER return unfiltered raw target list on parse/filter error (P1 #3).
				p.sendError(c, req.origID, respSessionID(req.sessionID, req.stripSessionOnResp), ErrCodePolicyBlocked, "failed to filter target list")
				return
			}
			resp.Result = filtered
		case "Target.getTargetInfo":
			var res struct {
				TargetInfo TargetInfo `json:"targetInfo"`
			}
			if err := json.Unmarshal(resp.Result, &res); err != nil {
				p.sendError(c, req.origID, respSessionID(req.sessionID, req.stripSessionOnResp), ErrCodePolicyBlocked, "failed to validate target info")
				return
			}
			if res.TargetInfo.TargetID != "" {
				p.upsertTarget(res.TargetInfo)
			}
			if !p.checkTargetAllowed(res.TargetInfo).Allowed {
				p.sendError(c, req.origID, respSessionID(req.sessionID, req.stripSessionOnResp), ErrCodePolicyBlocked, publicPolicyDeniedReason)
				revokeTID := res.TargetInfo.TargetID
				if revokeTID == "" {
					revokeTID = req.targetID
				}
				if revokeTID != "" {
					p.revokeTargetSessions(revokeTID, publicPolicyDeniedReason)
				} else if req.sessionID != "" {
					p.revokeSingleSession(req.sessionID, publicPolicyDeniedReason)
				}
				return
			}
		case "Page.getFrameTree", "Page.getResourceTree":
			filtered, rootDenied, err := p.filterFrameTreeResult(req.sessionID, resp.Result, req.method == "Page.getResourceTree", true)
			if err != nil {
				// Fail-closed: NEVER return unfiltered raw frame tree on parse/filter error.
				p.sendError(c, req.origID, respSessionID(req.sessionID, req.stripSessionOnResp), ErrCodePolicyBlocked, "failed to filter frame tree")
				return
			}
			if rootDenied {
				p.sendError(c, req.origID, respSessionID(req.sessionID, req.stripSessionOnResp), ErrCodePolicyBlocked, publicPolicyDeniedReason)
				if req.targetID != "" {
					p.revokeTargetSessions(req.targetID, publicPolicyDeniedReason)
				} else if req.sessionID != "" {
					p.revokeSingleSession(req.sessionID, publicPolicyDeniedReason)
				}
				return
			}
			resp.Result = filtered
		case "Page.createIsolatedWorld":
			if req.sessionID != "" {
				var iwRes struct {
					ExecutionContextID int64 `json:"executionContextId"`
				}
				if err := json.Unmarshal(resp.Result, &iwRes); err != nil || iwRes.ExecutionContextID <= 0 {
					p.sendError(c, req.origID, respSessionID(req.sessionID, req.stripSessionOnResp), ErrCodePolicyBlocked, "failed to validate isolated world context")
					return
				}
				p.mu.Lock()
				owner := p.sessionOwners[req.sessionID]
				if owner == c && !p.locked && p.lockGen == req.lockGen && p.upstreamGen == gen {
					st := p.getOrCreateSessionStateLocked(req.sessionID)
					fid := req.isolatedWorldFrameID
					if fid != "" && !isConfirmedTopLevelFrame(st, req.targetID, fid) && !st.isFrameAllowed(fid) {
						p.mu.Unlock()
						p.sendError(c, req.origID, respSessionID(req.sessionID, req.stripSessionOnResp), ErrCodePolicyBlocked, publicPolicyDeniedReason)
						return
					}
					effOrigin := ""
					if fid != "" && !isConfirmedTopLevelFrame(st, req.targetID, fid) {
						effOrigin = st.frameOrigin[fid]
					}
					if effOrigin == "" {
						effOrigin = st.mainFrameOrigin
						if effOrigin == "" && req.targetID != "" {
							if ti, ok := p.targets[req.targetID]; ok {
								effOrigin = canonicalOriginKey(ti.URL)
							}
						}
					}
					st.allowContext(iwRes.ExecutionContextID, "", fid, effOrigin)
				}
				p.mu.Unlock()
			}
		}
	}

	out := Message{
		ID:        req.origID,
		Result:    resp.Result,
		Error:     resp.Error,
		SessionID: respSessionID(resp.SessionID, req.stripSessionOnResp),
	}
	if data, err := json.Marshal(out); err == nil {
		c.enqueue(data)
	}
}

// revokeTargetSessions immediately revokes ALL sessions (and descendant child sessions)
// attached to targetID: cancels pending responses with -32003, closes pinned page sockets,
// notifies browser clients with Target.detachedFromTarget, and detaches upstream sessions.
func (p *Proxy) revokeTargetSessions(targetID, reason string) {
	type revokedInfo struct {
		sid    string
		tid    string
		owner  *downstreamClient
		pinned bool
	}
	type cancelledPending struct {
		client    *downstreamClient
		origID    json.RawMessage
		sessionID string
		strip     bool
	}

	p.mu.Lock()
	// Find root sessions for targetID and transitively include all descendant child sessions.
	revokedSet := make(map[string]bool)
	for sid, tid := range p.sessionTarget {
		if tid == targetID {
			revokedSet[sid] = true
		}
	}
	changed := true
	for changed {
		changed = false
		for childSID, parentSID := range p.sessionParent {
			if revokedSet[parentSID] && !revokedSet[childSID] {
				revokedSet[childSID] = true
				changed = true
			}
		}
	}

	if len(revokedSet) == 0 {
		ti, hasTI := p.targets[targetID]
		p.mu.Unlock()
		var origins, hosts []string
		if hasTI {
			if orig, _, host, ok := canonicalOrigin(ti.URL); ok {
				origins = append(origins, orig)
				hosts = append(hosts, host)
			}
		}
		p.approvals.RevokeForTargetOrSession(targetID, nil, origins, hosts, reason)
		return
	}

	var revokedOrigins, revokedHosts []string
	if ti, hasTI := p.targets[targetID]; hasTI {
		if orig, _, host, ok := canonicalOrigin(ti.URL); ok {
			revokedOrigins = append(revokedOrigins, orig)
			revokedHosts = append(revokedHosts, host)
		}
	}
	var revokedList []revokedInfo
	for sid := range revokedSet {
		owner := p.sessionOwners[sid]
		tid := p.sessionTarget[sid]
		delete(p.sessionOwners, sid)
		delete(p.sessionTarget, sid)
		delete(p.sessionParent, sid)
		delete(p.sessionState, sid)
		var isPinned bool
		if owner != nil {
			owner.mu.Lock()
			delete(owner.sessions, sid)
			delete(owner.sessionAutoAttach, sid)
			isPinned = owner.mode == modePage && owner.pinnedSessionID == sid
			owner.mu.Unlock()
		}
		revokedList = append(revokedList, revokedInfo{
			sid:    sid,
			tid:    tid,
			owner:  owner,
			pinned: isPinned,
		})
	}

	// Cancel any in-flight pending requests on revoked sessions so their responses never leak.
	var cancelled []cancelledPending
	for upID, req := range p.pending {
		if req.internalCh != nil {
			continue
		}
		if revokedSet[req.sessionID] {
			delete(p.pending, upID)
			if req.client != nil && !req.orphaned {
				cancelled = append(cancelled, cancelledPending{
					client:    req.client,
					origID:    req.origID,
					sessionID: req.sessionID,
					strip:     req.stripSessionOnResp,
				})
			}
		}
	}
	p.mu.Unlock()

	p.approvals.RevokeForTargetOrSession(targetID, revokedSet, revokedOrigins, revokedHosts, reason)

	for _, cp := range cancelled {
		p.sendError(cp.client, cp.origID, respSessionID(cp.sessionID, cp.strip), ErrCodePolicyBlocked, publicPolicyDeniedReason)
	}
	for _, r := range revokedList {
		if r.owner != nil {
			if r.pinned {
				r.owner.close(websocket.StatusPolicyViolation, publicPolicyDeniedReason)
			} else {
				p.sendDetachedFromTargetEvent(r.owner, r.sid, r.tid)
			}
		}
		go p.detachSilently(r.sid)
	}
}

func (p *Proxy) handleUpstreamEvent(msg Message, raw []byte, gen uint64) {
	// Session-scoped event: route strictly to the owning client after policy verification.
	if msg.SessionID != "" {
		// Synchronously enforce Temporary Full Access deadline BEFORE inspecting or
		// dispatching any session event so expired subframe contexts/requests are
		// reconciled immediately even if the Go timer goroutine has not run yet.
		p.expireFullAccessIfElapsedSync()

		p.mu.RLock()
		owner := p.sessionOwners[msg.SessionID]
		tid := p.sessionTarget[msg.SessionID]
		ti, hasTI := p.targets[tid]
		lockGen := p.lockGen
		policyGen := p.policyGen
		fullAccessGen := p.fullAccessGen
		fullAccessActive := p.isFullAccessActiveLocked()
		live := !p.closed && !p.locked && p.upstreamGen == gen && owner != nil && p.clients[owner.id] == owner
		p.mu.RUnlock()
		if !live {
			return
		}

		// Re-check target policy before forwarding any session event (P0 #2).
		if hasTI && !p.checkTargetAllowed(ti).Allowed {
			p.revokeTargetSessions(tid, publicPolicyDeniedReason)
			return
		}

		guard := sessionEventGuard{
			sessionID:        msg.SessionID,
			owner:            owner,
			targetID:         tid,
			upGen:            gen,
			lockGen:          lockGen,
			policyGen:        policyGen,
			fullAccessGen:    fullAccessGen,
			fullAccessActive: fullAccessActive,
			targetReadOnly:   p.opts.Policy.IsReadOnlyURL(ti.URL),
		}

		// Inspect navigation, frame lifecycle, runtime context, audits, and network events
		// BEFORE forwarding so denied URLs, frameIds, execution contexts, and Set-Cookie/Cookie
		// headers NEVER leak prior to Target.targetInfoChanged, while keeping allowed parent
		// pages and allowed sibling iframes alive and balanced.
		insp := p.inspectSessionEvent(guard, msg.Method, msg.Params)
		if insp.suppress {
			if insp.revoke {
				if tid != "" {
					p.revokeTargetSessions(tid, insp.reason)
				} else {
					p.revokeSingleSession(msg.SessionID, insp.reason)
				}
			} else if len(insp.postEvents) > 0 {
				frames := make([][]byte, 0, len(insp.postEvents))
				for _, postEv := range insp.postEvents {
					if data, ok := p.marshalSessionEvent(owner, msg.SessionID, postEv.Method, postEv.Params); ok {
						frames = append(frames, data)
					}
				}
				p.enqueueSessionFramesIfLive(guard, frames)
			}
			return
		}

		// Handle child Target.* events within a client's own session.
		if msg.Method == "Target.targetCreated" {
			var params struct {
				TargetInfo TargetInfo `json:"targetInfo"`
			}
			if err := json.Unmarshal(msg.Params, &params); err != nil {
				return
			}
			p.upsertTarget(params.TargetInfo)
			if !p.checkTargetAllowed(params.TargetInfo).Allowed {
				return
			}
		}

		if msg.Method == "Target.targetInfoChanged" {
			var params struct {
				TargetInfo TargetInfo `json:"targetInfo"`
			}
			if err := json.Unmarshal(msg.Params, &params); err != nil {
				return
			}
			allowed := p.checkTargetAllowed(params.TargetInfo).Allowed
			var prevURL string
			p.mu.Lock()
			if params.TargetInfo.TargetID != "" {
				if prev, ok := p.targets[params.TargetInfo.TargetID]; ok {
					prevURL = prev.URL
				}
				p.targets[params.TargetInfo.TargetID] = params.TargetInfo
				p.visibleTarget[params.TargetInfo.TargetID] = allowed
				if params.TargetInfo.TargetID == tid {
					guard.targetReadOnly = p.opts.Policy.IsReadOnlyURL(params.TargetInfo.URL)
				}
			}
			p.mu.Unlock()
			if params.TargetInfo.TargetID != "" {
				liveOrig, _, _, _ := canonicalOrigin(params.TargetInfo.URL)
				p.approvals.CancelPendingOnOriginChange(params.TargetInfo.TargetID, liveOrig)
			}
			if !allowed {
				if prevOrig, _, prevHost, ok := canonicalOrigin(prevURL); ok {
					p.approvals.RevokeForTargetOrSession(params.TargetInfo.TargetID, nil, []string{prevOrig}, []string{prevHost}, publicPolicyDeniedReason)
				}
				if params.TargetInfo.TargetID != "" {
					p.revokeTargetSessions(params.TargetInfo.TargetID, publicPolicyDeniedReason)
				}
				return
			}
		}

		if msg.Method == "Target.attachedToTarget" {
			var params struct {
				SessionID  string     `json:"sessionId"`
				TargetInfo TargetInfo `json:"targetInfo"`
			}
			if err := json.Unmarshal(msg.Params, &params); err == nil && params.SessionID != "" {
				p.upsertTarget(params.TargetInfo)
				if !p.checkTargetAllowed(params.TargetInfo).Allowed {
					go p.detachSilently(params.SessionID)
					return
				}
				p.mu.Lock()
				if p.clients[owner.id] == owner && !p.locked && p.upstreamGen == gen {
					p.sessionOwners[params.SessionID] = owner
					p.sessionTarget[params.SessionID] = params.TargetInfo.TargetID
					p.sessionParent[params.SessionID] = msg.SessionID
					owner.mu.Lock()
					owner.sessions[params.SessionID] = params.TargetInfo.TargetID
					owner.mu.Unlock()
				} else {
					p.mu.Unlock()
					go p.detachSilently(params.SessionID)
					return
				}
				p.mu.Unlock()
			}
		}

		if msg.Method == "Target.detachedFromTarget" {
			if sid := extractStringField(msg.Params, "sessionId"); sid != "" {
				p.removeSessionOwnership(sid, owner)
			}
		}

		if msg.Method == "Target.targetDestroyed" {
			if dtid := extractStringField(msg.Params, "targetId"); dtid != "" {
				p.mu.Lock()
				changed := p.untrackAITabLocked(dtid)
				p.mu.Unlock()
				if changed {
					p.notifyStateChange()
				}
			}
		}

		// Redact sensitive HTTP headers/cookies on Network.* events in read-only mode (P1 #3),
		// and sanitize Network.*ExtraInfo headers/headersText/cookie lists when protected
		// domain rules are active. Fail closed (suppress event) on any parse/marshal error.
		forwardParams, changed, ok := p.sanitizeSessionEventParams(ti.URL, msg.Method, msg.Params)
		if !ok {
			return
		}
		forwardRaw := raw
		if changed {
			rewrittenMsg, err := json.Marshal(Message{
				Method:    msg.Method,
				Params:    forwardParams,
				SessionID: msg.SessionID,
			})
			if err != nil {
				return
			}
			forwardRaw = rewrittenMsg
		}

		// Pre-marshal the full delivery batch (preEvents -> triggering event -> sanitized afterEvents)
		// and enqueue atomically under p.mu.RLock() only if owner, target, upstream, lock, and
		// policy generations are still live.
		frames := make([][]byte, 0, len(insp.preEvents)+1+len(insp.afterEvents))
		for _, preEv := range insp.preEvents {
			if data, ok := p.marshalSessionEvent(owner, msg.SessionID, preEv.Method, preEv.Params); ok {
				frames = append(frames, data)
			}
		}

		if owner.mode == modePage && msg.SessionID == owner.pinnedSessionID {
			out := Message{
				Method: msg.Method,
				Params: forwardParams,
			}
			data, err := json.Marshal(out)
			if err != nil {
				return
			}
			frames = append(frames, data)
		} else {
			frames = append(frames, forwardRaw)
		}

		for _, afterEv := range insp.afterEvents {
			sanitizedParams, _, ok := p.sanitizeSessionEventParams(ti.URL, afterEv.Method, afterEv.Params)
			if !ok {
				continue
			}
			if data, ok := p.marshalSessionEvent(owner, msg.SessionID, afterEv.Method, sanitizedParams); ok {
				frames = append(frames, data)
			}
		}

		p.enqueueSessionFramesIfLive(guard, frames)
		return
	}

	// Browser-level events.
	switch msg.Method {
	case "Target.targetCreated":
		var params struct {
			TargetInfo TargetInfo `json:"targetInfo"`
		}
		if err := json.Unmarshal(msg.Params, &params); err != nil {
			return
		}
		allowed := p.checkTargetAllowed(params.TargetInfo).Allowed
		isPage := strings.EqualFold(strings.TrimSpace(params.TargetInfo.Type), "page")
		p.mu.Lock()
		p.targets[params.TargetInfo.TargetID] = params.TargetInfo
		p.visibleTarget[params.TargetInfo.TargetID] = allowed
		discoverers := p.discoveringClientsForTypeLocked(params.TargetInfo.Type)
		p.mu.Unlock()

		if isPage {
			p.notifyStateChange()
		}

		if params.TargetInfo.TargetID != "" {
			liveOrig, _, _, _ := canonicalOrigin(params.TargetInfo.URL)
			p.approvals.CancelPendingOnOriginChange(params.TargetInfo.TargetID, liveOrig)
		}

		if allowed {
			for _, c := range discoverers {
				c.enqueue(raw)
			}
			// Independently auto-attach every subscribed browser client to the new target (P0 #1).
			go p.autoAttachNewTarget(params.TargetInfo, gen)
		}

	case "Target.targetInfoChanged":
		var params struct {
			TargetInfo TargetInfo `json:"targetInfo"`
		}
		if err := json.Unmarshal(msg.Params, &params); err != nil {
			return
		}
		res := p.checkTargetAllowed(params.TargetInfo)
		allowed := res.Allowed
		isPage := strings.EqualFold(strings.TrimSpace(params.TargetInfo.Type), "page")
		var prevURL string
		var wasPage bool
		p.mu.Lock()
		if prev, ok := p.targets[params.TargetInfo.TargetID]; ok {
			prevURL = prev.URL
			wasPage = strings.EqualFold(strings.TrimSpace(prev.Type), "page")
		}
		wasVisible := p.visibleTarget[params.TargetInfo.TargetID]
		p.targets[params.TargetInfo.TargetID] = params.TargetInfo
		p.visibleTarget[params.TargetInfo.TargetID] = allowed
		discoverers := p.discoveringClientsForTypeLocked(params.TargetInfo.Type)
		p.mu.Unlock()

		if isPage != wasPage || (isPage && wasVisible != allowed) {
			p.notifyStateChange()
		}

		if params.TargetInfo.TargetID != "" {
			liveOrig, _, _, _ := canonicalOrigin(params.TargetInfo.URL)
			p.approvals.CancelPendingOnOriginChange(params.TargetInfo.TargetID, liveOrig)
		}

		if allowed {
			if !wasVisible {
				// Target transitioned from blocked -> allowed; announce creation & auto-attach.
				for _, c := range discoverers {
					p.sendTargetEvent(c, "Target.targetCreated", params.TargetInfo)
				}
				go p.autoAttachNewTarget(params.TargetInfo, gen)
			} else {
				for _, c := range discoverers {
					c.enqueue(raw)
				}
			}
		} else {
			// Target transitioned to a blocked domain: IMMEDIATELY revoke all live sessions,
			// purge any prior-origin site grant, close pinned page sockets, and hide from discoverers.
			if prevOrig, _, prevHost, ok := canonicalOrigin(prevURL); ok {
				p.approvals.RevokeForTargetOrSession(params.TargetInfo.TargetID, nil, []string{prevOrig}, []string{prevHost}, publicPolicyDeniedReason)
			}
			p.revokeTargetSessions(params.TargetInfo.TargetID, publicPolicyDeniedReason)
			if wasVisible {
				destroyed, err := json.Marshal(Message{
					Method: "Target.targetDestroyed",
					Params: json.RawMessage(fmt.Sprintf(`{"targetId":%q}`, params.TargetInfo.TargetID)),
				})
				if err == nil {
					for _, c := range discoverers {
						c.enqueue(destroyed)
					}
				}
			}
		}

	case "Target.targetDestroyed":
		tid := extractStringField(msg.Params, "targetId")
		p.mu.Lock()
		prevTI, hadPrev := p.targets[tid]
		wasPage := hadPrev && strings.EqualFold(strings.TrimSpace(prevTI.Type), "page")
		wasVisible := p.visibleTarget[tid]
		delete(p.targets, tid)
		delete(p.visibleTarget, tid)
		aiTabChanged := p.untrackAITabLocked(tid)
		discoverers := p.discoveringClientsLocked()
		p.mu.Unlock()

		if aiTabChanged || wasPage {
			p.notifyStateChange()
		}

		if wasVisible {
			for _, c := range discoverers {
				c.enqueue(raw)
			}
		}

	case "Target.attachedToTarget":
		// Browser-level Target.attachedToTarget is NEVER assigned to an arbitrary map entry (P0 #1).
		// Virtual auto-attach synthesizes Target.attachedToTarget directly to the owning client;
		// only forward if sessionId already has an explicit owner AND the target is allowed.
		var params struct {
			SessionID  string     `json:"sessionId"`
			TargetInfo TargetInfo `json:"targetInfo"`
		}
		if err := json.Unmarshal(msg.Params, &params); err != nil || params.SessionID == "" {
			return
		}
		p.upsertTarget(params.TargetInfo)
		if !p.checkTargetAllowed(params.TargetInfo).Allowed {
			go p.detachSilently(params.SessionID)
			return
		}
		p.mu.RLock()
		owner := p.sessionOwners[params.SessionID]
		p.mu.RUnlock()
		if owner != nil && owner.mode == modeBrowser {
			owner.enqueue(raw)
		}

	case "Target.detachedFromTarget":
		sid := extractStringField(msg.Params, "sessionId")
		if sid == "" {
			return
		}
		p.mu.RLock()
		owner := p.sessionOwners[sid]
		p.mu.RUnlock()
		if owner != nil {
			p.removeSessionOwnership(sid, owner)
			if owner.mode == modeBrowser {
				owner.enqueue(raw)
			} else if owner.pinnedSessionID == sid {
				owner.close(websocket.StatusGoingAway, "target detached")
			}
		}
	}
}

func (p *Proxy) revokeSingleSession(sessionID, reason string) {
	p.mu.Lock()
	owner := p.sessionOwners[sessionID]
	tid := p.sessionTarget[sessionID]
	ti, hasTI := p.targets[tid]
	delete(p.sessionOwners, sessionID)
	delete(p.sessionTarget, sessionID)
	delete(p.sessionParent, sessionID)
	delete(p.sessionState, sessionID)
	var isPinned bool
	if owner != nil {
		owner.mu.Lock()
		delete(owner.sessions, sessionID)
		delete(owner.sessionAutoAttach, sessionID)
		isPinned = owner.mode == modePage && owner.pinnedSessionID == sessionID
		owner.mu.Unlock()
	}
	p.mu.Unlock()

	var origins, hosts []string
	if hasTI {
		if orig, _, host, ok := canonicalOrigin(ti.URL); ok {
			origins = append(origins, orig)
			hosts = append(hosts, host)
		}
	}
	p.approvals.RevokeForTargetOrSession(tid, map[string]bool{sessionID: true}, origins, hosts, reason)

	if owner != nil {
		if isPinned {
			owner.close(websocket.StatusPolicyViolation, publicPolicyDeniedReason)
		} else {
			p.sendDetachedFromTargetEvent(owner, sessionID, tid)
		}
	}
	go p.detachSilently(sessionID)
}

type sessionEventGuard struct {
	sessionID        string
	owner            *downstreamClient
	targetID         string
	upGen            uint64
	lockGen          uint64
	policyGen        uint64
	fullAccessGen    uint64
	fullAccessActive bool
	targetReadOnly   bool
}

type eventInspection struct {
	suppress    bool
	revoke      bool
	reason      string
	preEvents   []Message
	postEvents  []Message
	afterEvents []Message
}

// isSessionLiveLocked verifies under p.mu (RLock or Lock) that the session's owner,
// client registration, target mapping, policy allowance, read-only classification,
// upstream generation, lock generation, and policy generation are all still valid.
func (p *Proxy) isSessionLiveLocked(g sessionEventGuard) (TargetInfo, bool, bool) {
	if p.closed || p.locked || g.owner == nil || g.sessionID == "" {
		return TargetInfo{}, false, false
	}
	if p.upstreamGen != g.upGen || p.lockGen != g.lockGen || p.policyGen != g.policyGen {
		return TargetInfo{}, false, false
	}
	// Fail closed immediately if Temporary Full Access changed generation or elapsed
	// past its deadline before this event batch is inspected or enqueued.
	if p.fullAccessGen != g.fullAccessGen {
		return TargetInfo{}, false, false
	}
	faActive := p.isFullAccessActiveLocked()
	if p.fullAccessActive && !faActive {
		return TargetInfo{}, false, false
	}
	if g.fullAccessActive && !faActive {
		return TargetInfo{}, false, false
	}
	if p.sessionOwners[g.sessionID] != g.owner {
		return TargetInfo{}, false, false
	}
	if p.clients[g.owner.id] != g.owner {
		return TargetInfo{}, false, false
	}
	if p.sessionTarget[g.sessionID] != g.targetID {
		return TargetInfo{}, false, false
	}
	ti, hasTI := p.targets[g.targetID]
	if hasTI {
		if !p.checkTargetAllowedLocked(ti).Allowed {
			return ti, true, false
		}
		if p.opts.Policy.IsReadOnlyURL(ti.URL) != g.targetReadOnly {
			return ti, true, false
		}
	}
	return ti, hasTI, true
}

// getSessionStateIfLiveLocked returns the sessionTrackState for g.sessionID only when
// the session is still live under p.mu.Lock(), preventing concurrent teardown/reload
// from leaving recreated orphan state behind.
func (p *Proxy) getSessionStateIfLiveLocked(g sessionEventGuard) *sessionTrackState {
	if _, _, live := p.isSessionLiveLocked(g); !live {
		return nil
	}
	return p.getOrCreateSessionStateLocked(g.sessionID)
}

// sanitizeSessionEventParams applies read-only Network.* header/cookie redaction or
// protected-domain ExtraInfo cookie/header sanitization. Returns (params, changed, ok);
// ok == false means fail closed (suppress the event).
func (p *Proxy) sanitizeSessionEventParams(targetURL, method string, params json.RawMessage) (json.RawMessage, bool, bool) {
	if strings.HasPrefix(method, "Network.") && p.opts.Policy.IsReadOnlyURL(targetURL) {
		redactedParams, err := redactSensitiveNetworkParams(params)
		if err != nil {
			return nil, false, false
		}
		return redactedParams, true, true
	}
	if method == "Network.requestWillBeSentExtraInfo" || method == "Network.responseReceivedExtraInfo" {
		filteredParams, changed, err := filterDeniedNetworkExtraInfoCookies(params, p.opts.Policy)
		if err != nil {
			return nil, false, false
		}
		return filteredParams, changed, true
	}
	return params, false, true
}

func (p *Proxy) marshalSessionEvent(owner *downstreamClient, sessionID, method string, params json.RawMessage) ([]byte, bool) {
	if owner == nil {
		return nil, false
	}
	outSession := sessionID
	if owner.mode == modePage && sessionID == owner.pinnedSessionID {
		outSession = ""
	}
	data, err := json.Marshal(Message{
		Method:    method,
		Params:    params,
		SessionID: outSession,
	})
	if err != nil {
		return nil, false
	}
	return data, true
}

// enqueueSessionFramesIfLive validates live ownership, target policy, and proxy/policy
// generations under the same p.mu.RLock as the final nonblocking enqueue so teardown,
// revocation, lock, or policy reload immediately invalidates any in-flight batch.
func (p *Proxy) enqueueSessionFramesIfLive(g sessionEventGuard, frames [][]byte) bool {
	if len(frames) == 0 {
		return true
	}
	p.mu.RLock()
	_, _, live := p.isSessionLiveLocked(g)
	if !live {
		expired := p.fullAccessActive &&
			p.upstreamConnected &&
			p.fullAccessUpstreamGen == p.upstreamGen &&
			p.fullAccessExpiredLocked()
		p.mu.RUnlock()
		if expired {
			p.expireFullAccessIfElapsedSync()
		}
		return false
	}
	for _, data := range frames {
		if !g.owner.enqueue(data) {
			p.mu.RUnlock()
			return false
		}
	}
	p.mu.RUnlock()
	return true
}

func makeFrameDetachedEvent(frameID string) Message {
	pBytes, _ := json.Marshal(struct {
		FrameID string `json:"frameId"`
		Reason  string `json:"reason"`
	}{
		FrameID: frameID,
		Reason:  "remove",
	})
	return Message{
		Method: "Page.frameDetached",
		Params: pBytes,
	}
}

// seedSessionFrameTreeIfNeeded proactively runs an internal Page.getFrameTree BEFORE
// forwarding Runtime.enable, Page.enable, or Audits.enable on an already-loaded page/iframe
// session. This populates frameVisibility/frameOrigin for pre-existing allowed sibling
// iframes (preserving their execution contexts even when Runtime.enable precedes
// Page.getFrameTree) while keeping denied children hidden. Returns true if the session
// was revoked due to a denied root frame.
func (p *Proxy) seedSessionFrameTreeIfNeeded(ctx context.Context, c *downstreamClient, origID json.RawMessage, sessionID, targetID string, stripSessionOnResp bool) bool {
	p.mu.RLock()
	st := p.sessionState[sessionID]
	alreadySeeded := st != nil && st.frameTreeSeeded
	ti, hasTI := p.targets[targetID]
	p.mu.RUnlock()
	if alreadySeeded {
		return false
	}
	if hasTI && ti.Type != "" && ti.Type != "page" && ti.Type != "iframe" {
		return false
	}

	seedCtx, cancel := context.WithTimeout(ctx, p.internalCallTimeout)
	resp, err := p.callInternal(seedCtx, "Page.getFrameTree", map[string]any{}, sessionID)
	cancel()
	if err != nil || resp.Error != nil {
		p.mu.Lock()
		if _, ok := p.sessionOwners[sessionID]; ok {
			p.getOrCreateSessionStateLocked(sessionID).frameTreeSeeded = true
		}
		p.mu.Unlock()
		return false
	}

	_, rootDenied, parseErr := p.filterFrameTreeResult(sessionID, resp.Result, false, false)
	if parseErr != nil {
		// Mock upstreams or targets without a frameTree response simply mark seeded and proceed.
		p.mu.Lock()
		if _, ok := p.sessionOwners[sessionID]; ok {
			p.getOrCreateSessionStateLocked(sessionID).frameTreeSeeded = true
		}
		p.mu.Unlock()
		return false
	}
	if rootDenied {
		p.sendError(c, origID, respSessionID(sessionID, stripSessionOnResp), ErrCodePolicyBlocked, publicPolicyDeniedReason)
		if targetID != "" {
			p.revokeTargetSessions(targetID, publicPolicyDeniedReason)
		} else {
			p.revokeSingleSession(sessionID, publicPolicyDeniedReason)
		}
		return true
	}
	return false
}

func newSessionTrackState() *sessionTrackState {
	return &sessionTrackState{
		subframeIDs:         make(map[string]struct{}),
		frameParent:         make(map[string]string),
		frameVisibility:     make(map[string]frameSafety),
		frameOrigin:         make(map[string]string),
		frameURL:            make(map[string]string),
		publishedFrames:     make(map[string]bool),
		pendingAttach:       make(map[string]json.RawMessage),
		frameQueue:          list.New(),
		frameElem:           make(map[string]*list.Element),
		allowedContexts:       make(map[int64]struct{}),
		allowedUniqueContexts: make(map[string]int64),
		contextMeta:           make(map[int64]contextOriginMeta),
		contextQueue:        list.New(),
		contextElem:         make(map[int64]*list.Element),
		requests:            make(map[string]requestSafety),
		requestURLs:         make(map[string]string),
		requestHops:         make(map[string][]verifiedRequestHop),
		requestMeta:         make(map[string]requestOriginMeta),
		pendingRequestEvs:   make(map[string][]Message),
		pendingRequestQueue: list.New(),
		pendingRequestElem:  make(map[string]*list.Element),
	}
}

func (p *Proxy) getOrCreateSessionStateLocked(sessionID string) *sessionTrackState {
	st, ok := p.sessionState[sessionID]
	if !ok {
		st = newSessionTrackState()
		p.sessionState[sessionID] = st
	}
	return st
}

// setRequestSafety tracks requestId safety with a strict FIFO cap of
// maxTrackedRequestsPerSession even when every entry is denied (unknown/evicted
// follow-up requestIds are already suppressed by default).
// Denial is sticky for the lifetime of a tracked requestId.
func (st *sessionTrackState) setRequestSafety(reqID string, s requestSafety) {
	if reqID == "" {
		return
	}
	if st.requests[reqID] == reqDenied && s != reqDenied {
		return
	}
	if _, exists := st.requests[reqID]; !exists {
		for len(st.requests) >= maxTrackedRequestsPerSession && len(st.requestOrder) > 0 {
			oldest := st.requestOrder[0]
			st.requestOrder = st.requestOrder[1:]
			delete(st.requests, oldest)
			delete(st.requestURLs, oldest)
			delete(st.requestHops, oldest)
			delete(st.requestMeta, oldest)
			st.dropPendingRequestEvents(oldest)
		}
		st.requestOrder = append(st.requestOrder, reqID)
	}
	st.requests[reqID] = s
	if s != reqAllowed && s != reqRespAllowed {
		delete(st.requestURLs, reqID)
		delete(st.requestHops, reqID)
		delete(st.requestMeta, reqID)
		if s == reqDenied {
			st.dropPendingRequestEvents(reqID)
		}
	}
}

func (st *sessionTrackState) setRequestAllowed(reqID, verifiedHopURL string) {
	st.addVerifiedRequestHop(reqID, verifiedHopURL, false, nil)
}

// addVerifiedRequestHop records a policy-verified Network.requestWillBeSent hop while
// preserving any prior hop still awaiting late redirect ExtraInfo (unless Chromium
// explicitly signalled redirectHasExtraInfo == false).
func (st *sessionTrackState) addVerifiedRequestHop(reqID, verifiedHopURL string, isRedirectTransition bool, redirectHasExtraInfo *bool) {
	if reqID == "" || strings.TrimSpace(verifiedHopURL) == "" || st.requests[reqID] == reqDenied {
		return
	}
	st.setRequestSafety(reqID, reqAllowed)
	if st.requests[reqID] != reqAllowed {
		return
	}
	st.requestURLs[reqID] = verifiedHopURL

	prev := st.requestHops[reqID]
	kept := make([]verifiedRequestHop, 0, len(prev)+1)
	if isRedirectTransition && redirectHasExtraInfo != nil && !*redirectHasExtraInfo {
		// Chromium explicitly indicated the previous redirect hop will not emit ExtraInfo:
		// retire the immediately preceding hop instead of keeping it awaiting response ExtraInfo.
		if len(prev) > 0 {
			prev = prev[:len(prev)-1]
		}
	}
	for _, h := range prev {
		if h.expectReqExtra || h.expectRespExtra {
			h.redirectRetired = true
			kept = append(kept, h)
		}
	}
	if len(kept) >= maxHopsPerRequest {
		kept = kept[len(kept)-(maxHopsPerRequest-1):]
	}
	kept = append(kept, verifiedRequestHop{
		url:              verifiedHopURL,
		allowRequestMeta: true,
		expectReqExtra:   true,
		expectRespExtra:  true,
	})
	st.requestHops[reqID] = kept
}

// addVerifiedResponseHop records a policy-verified Network.responseReceived.
// For unknown requestIds, promotes only to reqRespAllowed (never authorizing request
// metadata). For already-verified requestIds, marks only the current (newest) active
// hop as having received its final Network.responseReceived without disturbing any
// earlier retired redirect hop's base URL.
func (st *sessionTrackState) addVerifiedResponseHop(reqID, verifiedRespURL string) {
	if reqID == "" || strings.TrimSpace(verifiedRespURL) == "" || st.requests[reqID] == reqDenied {
		return
	}
	if st.requests[reqID] == reqUnknown {
		st.setRequestSafety(reqID, reqRespAllowed)
		if st.requests[reqID] != reqRespAllowed {
			return
		}
		st.requestURLs[reqID] = verifiedRespURL
		st.requestHops[reqID] = []verifiedRequestHop{{
			url:                 verifiedRespURL,
			allowRequestMeta:    false,
			expectReqExtra:      false,
			expectRespExtra:     true,
			sawResponseReceived: true,
		}}
		return
	}
	st.requestURLs[reqID] = verifiedRespURL
	hops := st.requestHops[reqID]
	if len(hops) == 0 {
		st.requestHops[reqID] = []verifiedRequestHop{{
			url:                 verifiedRespURL,
			allowRequestMeta:    st.requests[reqID] == reqAllowed,
			expectReqExtra:      false,
			expectRespExtra:     true,
			sawResponseReceived: true,
		}}
		return
	}
	last := len(hops) - 1
	hops[last].url = verifiedRespURL
	hops[last].sawResponseReceived = true
	st.requestHops[reqID] = hops
}

func (st *sessionTrackState) matchRequestExtraHop(reqID string) (int, bool) {
	for i, h := range st.requestHops[reqID] {
		if h.allowRequestMeta && h.expectReqExtra {
			return i, true
		}
	}
	return -1, false
}

func (st *sessionTrackState) matchResponseExtraHop(reqID string) (int, bool) {
	for i, h := range st.requestHops[reqID] {
		if h.expectRespExtra {
			return i, true
		}
	}
	return -1, false
}

func (st *sessionTrackState) hasAnyRequestMetaHop(reqID string) bool {
	for _, h := range st.requestHops[reqID] {
		if h.allowRequestMeta {
			return true
		}
	}
	return false
}

func (st *sessionTrackState) hasAnyExpectingHop(reqID string) bool {
	for _, h := range st.requestHops[reqID] {
		if h.expectReqExtra || h.expectRespExtra {
			return true
		}
	}
	return false
}

func (st *sessionTrackState) consumeRequestExtraHop(reqID string, idx int) {
	hops := st.requestHops[reqID]
	if idx < 0 || idx >= len(hops) {
		return
	}
	hops[idx].expectReqExtra = false
	if hops[idx].redirectRetired && !hops[idx].expectRespExtra {
		hops = append(hops[:idx], hops[idx+1:]...)
	}
	if len(hops) == 0 {
		delete(st.requestHops, reqID)
	} else {
		st.requestHops[reqID] = hops
	}
}

// consumeResponseExtraHop retires the matched hop's response ExtraInfo slot.
// Only retires the hop (and returns reqID to reqUnknown if no verified next hop exists)
// when the response is an actual redirect (and not a final responseReceived) or when
// the hop was already superseded by a verified next hop.
func (st *sessionTrackState) consumeResponseExtraHop(reqID string, idx int, isRedirect bool) (becamePending bool) {
	hops := st.requestHops[reqID]
	if idx < 0 || idx >= len(hops) {
		return false
	}
	hops[idx].expectRespExtra = false
	shouldRetire := (isRedirect && !hops[idx].sawResponseReceived) || (hops[idx].redirectRetired && !hops[idx].expectReqExtra)
	if shouldRetire {
		hops = append(hops[:idx], hops[idx+1:]...)
	}
	if len(hops) == 0 {
		delete(st.requestHops, reqID)
		if st.requests[reqID] != reqDenied {
			st.requests[reqID] = reqUnknown
			delete(st.requestURLs, reqID)
		}
		return true
	}
	st.requestHops[reqID] = hops
	st.requestURLs[reqID] = hops[len(hops)-1].url
	return false
}

// queuePendingRequestEvent quarantines an early Network.*ExtraInfo event for an
// unresolved requestId with strict FIFO bounds per session (count + aggregate bytes)
// and per requestId, checking the byte budget BEFORE copying params.
func (st *sessionTrackState) queuePendingRequestEvent(reqID, method string, params json.RawMessage) {
	if reqID == "" {
		return
	}
	evBytes := len(params)
	if evBytes > maxPendingRequestBytesPerSession {
		return
	}
	if len(st.pendingRequestEvs[reqID]) >= maxPendingEventsPerRequest {
		return
	}

	// Evict oldest other requestIds until aggregate byte budget fits.
	for st.pendingRequestBytes+evBytes > maxPendingRequestBytesPerSession {
		front := st.pendingRequestQueue.Front()
		if front == nil {
			return
		}
		oldest := front.Value.(string)
		if oldest == reqID {
			// Do not evict reqID's own queued events to admit a later oversized event.
			return
		}
		st.dropPendingRequestEvents(oldest)
	}
	if st.pendingRequestBytes+evBytes > maxPendingRequestBytesPerSession {
		return
	}

	if _, exists := st.pendingRequestElem[reqID]; !exists {
		for st.pendingRequestQueue.Len() >= maxPendingRequestEventsPerSession {
			front := st.pendingRequestQueue.Front()
			if front == nil {
				break
			}
			oldest := front.Value.(string)
			st.dropPendingRequestEvents(oldest)
		}
		elem := st.pendingRequestQueue.PushBack(reqID)
		st.pendingRequestElem[reqID] = elem
	}
	st.pendingRequestEvs[reqID] = append(st.pendingRequestEvs[reqID], Message{
		Method: method,
		Params: append(json.RawMessage(nil), params...),
	})
	st.pendingRequestBytes += evBytes
}

func (st *sessionTrackState) dropPendingRequestEvents(reqID string) {
	if reqID == "" {
		return
	}
	if evs, ok := st.pendingRequestEvs[reqID]; ok {
		for _, ev := range evs {
			st.pendingRequestBytes -= len(ev.Params)
		}
		if st.pendingRequestBytes < 0 {
			st.pendingRequestBytes = 0
		}
		delete(st.pendingRequestEvs, reqID)
	}
	if elem, ok := st.pendingRequestElem[reqID]; ok {
		st.pendingRequestQueue.Remove(elem)
		delete(st.pendingRequestElem, reqID)
	}
}

func (st *sessionTrackState) replacePendingRequestEvents(reqID string, remaining []Message) {
	if len(remaining) == 0 {
		st.dropPendingRequestEvents(reqID)
		return
	}
	if old, ok := st.pendingRequestEvs[reqID]; ok {
		for _, ev := range old {
			st.pendingRequestBytes -= len(ev.Params)
		}
	}
	for _, ev := range remaining {
		st.pendingRequestBytes += len(ev.Params)
	}
	if st.pendingRequestBytes < 0 {
		st.pendingRequestBytes = 0
	}
	copied := make([]Message, len(remaining))
	copy(copied, remaining)
	st.pendingRequestEvs[reqID] = copied
}

func (st *sessionTrackState) clearPendingRequestEvents() {
	st.pendingRequestEvs = make(map[string][]Message)
	st.pendingRequestQueue = list.New()
	st.pendingRequestElem = make(map[string]*list.Element)
	st.pendingRequestBytes = 0
	st.requestHops = make(map[string][]verifiedRequestHop)
}

// releasePendingRequestEventsLocked consumes quarantined ExtraInfo events from the head
// of reqID's queue against ONLY currently verified hops in st.requestHops[reqID]:
//   - Response-only hops (allowRequestMeta == false) NEVER release
//     Network.requestWillBeSentExtraInfo; they only release a leading verified
//     Network.responseReceivedExtraInfo.
//   - Each Network.responseReceivedExtraInfo is validated strictly against its matched
//     hop's own base URL. Malformed or denied redirect headers mark reqID sticky
//     reqDenied and purge all remaining hops and pending events.
//   - When a redirect response retires the last verified hop (becamePending == true),
//     subsequent buffered hop events remain quarantined until the next hop's
//     Network.requestWillBeSent arrives.
//   - Any ambiguous trailing events with no matching expecting hop are discarded.
func (p *Proxy) releasePendingRequestEventsLocked(st *sessionTrackState, reqID string) []Message {
	if reqID == "" || st.requests[reqID] == reqDenied || len(st.requestHops[reqID]) == 0 {
		return nil
	}
	pending := st.pendingRequestEvs[reqID]
	if len(pending) == 0 {
		return nil
	}

	var released []Message
	consumed := 0
	keepRemaining := false

	for i, pev := range pending {
		switch pev.Method {
		case "Network.requestWillBeSentExtraInfo":
			idx, ok := st.matchRequestExtraHop(reqID)
			if !ok {
				if !st.hasAnyRequestMetaHop(reqID) {
					// Response-only verification must never authorize request metadata
					// that requires documentURL, initiator, and frame checks.
					keepRemaining = true
				}
				// Otherwise ambiguous duplicate request ExtraInfo: discard trailing events.
				goto done
			}
			st.consumeRequestExtraHop(reqID, idx)
			released = append(released, pev)
			consumed = i + 1

		case "Network.responseReceivedExtraInfo":
			idx, ok := st.matchResponseExtraHop(reqID)
			if !ok {
				// Ambiguous duplicate response ExtraInfo: discard trailing events.
				goto done
			}
			hopURL := st.requestHops[reqID][idx].url
			isRedir, bad := inspectResponseExtraInfoHeaders(pev.Params, hopURL, p.opts.Policy)
			if bad {
				st.setRequestSafety(reqID, reqDenied)
				return released
			}
			released = append(released, pev)
			consumed = i + 1
			if st.consumeResponseExtraHop(reqID, idx, isRedir) {
				// Retired the last verified hop at a redirect boundary: keep next-hop
				// events quarantined until the next Network.requestWillBeSent arrives.
				keepRemaining = true
				goto done
			}
			if !isRedir && consumed < len(pending) && !st.hasAnyExpectingHop(reqID) {
				// Non-redirect response with no further expecting hops: discard ambiguous remainder.
				goto done
			}

		default:
			goto done
		}
	}

done:
	if keepRemaining {
		st.replacePendingRequestEvents(reqID, pending[consumed:])
		return released
	}
	st.dropPendingRequestEvents(reqID)
	return released
}

// allowContext adds ctxID (and optional uniqueID) to the positive allowlist with a strict
// FIFO cap of maxTrackedContextsPerSession and at most one queue entry per live ID.
// Denied or evicted context IDs are never in allowedContexts.
func (st *sessionTrackState) allowContext(ctxID int64, uniqueID, frameID, origin string) {
	if ctxID <= 0 {
		return
	}
	uniqueID = strings.TrimSpace(uniqueID)
	if _, exists := st.allowedContexts[ctxID]; exists {
		prev := st.contextMeta[ctxID]
		effUniqueID := uniqueID
		if effUniqueID == "" {
			effUniqueID = prev.uniqueID
		} else if prev.uniqueID != "" && prev.uniqueID != effUniqueID && st.allowedUniqueContexts[prev.uniqueID] == ctxID {
			delete(st.allowedUniqueContexts, prev.uniqueID)
		}
		st.contextMeta[ctxID] = contextOriginMeta{frameID: frameID, origin: origin, uniqueID: effUniqueID}
		if effUniqueID != "" {
			st.allowedUniqueContexts[effUniqueID] = ctxID
		}
		return
	}
	for st.contextQueue.Len() >= maxTrackedContextsPerSession {
		front := st.contextQueue.Front()
		if front == nil {
			break
		}
		oldest := front.Value.(int64)
		st.contextQueue.Remove(front)
		delete(st.contextElem, oldest)
		delete(st.allowedContexts, oldest)
		if oldMeta, ok := st.contextMeta[oldest]; ok && oldMeta.uniqueID != "" && st.allowedUniqueContexts[oldMeta.uniqueID] == oldest {
			delete(st.allowedUniqueContexts, oldMeta.uniqueID)
		}
		delete(st.contextMeta, oldest)
	}
	elem := st.contextQueue.PushBack(ctxID)
	st.contextElem[ctxID] = elem
	st.allowedContexts[ctxID] = struct{}{}
	st.contextMeta[ctxID] = contextOriginMeta{frameID: frameID, origin: origin, uniqueID: uniqueID}
	if uniqueID != "" {
		st.allowedUniqueContexts[uniqueID] = ctxID
	}
}

func (st *sessionTrackState) removeAllowedContext(ctxID int64) bool {
	if st == nil || ctxID <= 0 {
		return false
	}
	_, wasAllowed := st.allowedContexts[ctxID]
	if elem, ok := st.contextElem[ctxID]; ok {
		st.contextQueue.Remove(elem)
		delete(st.contextElem, ctxID)
	}
	if oldMeta, ok := st.contextMeta[ctxID]; ok && oldMeta.uniqueID != "" && st.allowedUniqueContexts[oldMeta.uniqueID] == ctxID {
		delete(st.allowedUniqueContexts, oldMeta.uniqueID)
	}
	delete(st.allowedContexts, ctxID)
	delete(st.contextMeta, ctxID)
	return wasAllowed
}

func (st *sessionTrackState) isContextAllowed(ctxID int64) bool {
	if st == nil || ctxID <= 0 {
		return false
	}
	_, ok := st.allowedContexts[ctxID]
	return ok
}

func (st *sessionTrackState) clearContexts() {
	st.allowedContexts = make(map[int64]struct{})
	st.allowedUniqueContexts = make(map[string]int64)
	st.contextMeta = make(map[int64]contextOriginMeta)
	st.contextQueue.Init()
	st.contextElem = make(map[int64]*list.Element)
}

func (p *Proxy) checkSessionContextAllowedLocked(sessionID string, ref explicitContextRef) (bool, string) {
	if !ref.hasContextID && !ref.hasUniqueContextID {
		return true, ""
	}
	st := p.sessionState[sessionID]
	if st == nil {
		return false, "execution context denied by policy"
	}
	if ref.hasContextID && !st.isContextAllowed(ref.contextID) {
		return false, "execution context denied by policy"
	}
	if ref.hasUniqueContextID {
		mappedID, ok := st.allowedUniqueContexts[ref.uniqueContextID]
		if !ok || !st.isContextAllowed(mappedID) {
			return false, "execution context denied by policy"
		}
		if ref.hasContextID && mappedID != ref.contextID {
			return false, "execution context mismatch denied by policy"
		}
	}
	return true, ""
}

// isIsolatedExtensionContext reports whether a Runtime.executionContextCreated payload
// represents a browser extension's isolated content-script world injected into a host frame
// rather than an extension document's default main world.
// Fail-closed: returns false unless origin is a browser extension scheme AND auxData
// explicitly marks a non-default / isolated world (never "default" or "worker").
func isIsolatedExtensionContext(origin string, isDefault *bool, auxType string) bool {
	if !policy.IsExtensionOrigin(origin) {
		return false
	}
	if isDefault != nil && *isDefault {
		return false
	}
	trimmedType := strings.TrimSpace(auxType)
	if trimmedType != "" && !strings.EqualFold(trimmedType, "isolated") {
		return false
	}
	return (isDefault != nil && !*isDefault) || strings.EqualFold(trimmedType, "isolated")
}

// setMainFrame records the session's root (top-level) frame separately from child
// subframe maps so superseded root IDs never accumulate in child maps.
func (st *sessionTrackState) setMainFrame(frameID, originKey string) {
	if frameID == "" {
		return
	}
	if st.isKnownSubframe(frameID) {
		st.detachFrame(frameID)
	}
	st.mainFrameID = frameID
	if originKey != "" {
		st.mainFrameOrigin = originKey
	}
}

func (st *sessionTrackState) isKnownSubframe(frameID string) bool {
	if frameID == "" {
		return false
	}
	_, ok := st.subframeIDs[frameID]
	return ok
}

func (st *sessionTrackState) trackSubframe(frameID, parentID string, vis frameSafety) {
	if frameID == "" || frameID == st.mainFrameID {
		return
	}
	if _, exists := st.subframeIDs[frameID]; !exists {
		for st.frameQueue.Len() >= maxTrackedFramesPerSession {
			front := st.frameQueue.Front()
			if front == nil {
				break
			}
			oldest := front.Value.(string)
			st.frameQueue.Remove(front)
			delete(st.frameElem, oldest)
			delete(st.subframeIDs, oldest)
			delete(st.frameParent, oldest)
			delete(st.frameVisibility, oldest)
			delete(st.frameOrigin, oldest)
			delete(st.frameURL, oldest)
			delete(st.publishedFrames, oldest)
			delete(st.pendingAttach, oldest)
		}
		elem := st.frameQueue.PushBack(frameID)
		st.frameElem[frameID] = elem
		st.subframeIDs[frameID] = struct{}{}
	}
	if parentID != "" && parentID != frameID {
		st.frameParent[frameID] = parentID
	}
	if vis != frameUnknown {
		st.frameVisibility[frameID] = vis
		if vis == frameDenied {
			// Retain frameOrigin/frameURL evidence while the subframe remains tracked so
			// repeated /control/reload reconciliations never forget why it was denied.
			delete(st.pendingAttach, frameID)
		}
	} else if _, hasVis := st.frameVisibility[frameID]; !hasVis {
		st.frameVisibility[frameID] = frameUnknown
	}
}

// recordSubframeEvidence persists the last observed URL and/or origin for a tracked
// subframe so multi-round ReconcilePolicy calls can accurately re-evaluate path-scoped
// and domain-scoped deny rules without losing evidence across reloads.
func (st *sessionTrackState) recordSubframeEvidence(frameID, rawURL, rawOrigin string) {
	if st == nil || frameID == "" || frameID == st.mainFrameID || !st.isKnownSubframe(frameID) {
		return
	}
	trimmedURL := strings.TrimSpace(rawURL)
	if trimmedURL != "" {
		st.frameURL[frameID] = trimmedURL
		if orig := canonicalOriginKey(trimmedURL); orig != "" {
			st.frameOrigin[frameID] = orig
			return
		}
	}
	trimmedOrigin := strings.TrimSpace(rawOrigin)
	if trimmedOrigin != "" && trimmedOrigin != "null" && trimmedOrigin != "://" {
		if orig := canonicalOriginKey(trimmedOrigin); orig != "" {
			st.frameOrigin[frameID] = orig
		} else {
			st.frameOrigin[frameID] = trimmedOrigin
		}
	}
}

func (st *sessionTrackState) markSubframeDenied(frameID, parentID string) {
	st.trackSubframe(frameID, parentID, frameDenied)
}

// markSubframeDeniedAndUnpublish marks frameID denied, drops any buffered Page.frameAttached,
// and unpublishes frameID plus any published descendants (child-first) so downstream clients
// receive balanced Page.frameDetached removals without leaking any denied URL/origin.
func (st *sessionTrackState) markSubframeDeniedAndUnpublish(frameID, parentID string) []string {
	st.trackSubframe(frameID, parentID, frameDenied)
	if frameID == "" {
		return nil
	}
	var unpublished []string
	// Mark all tracked descendants denied (keeping their URL/origin evidence for reloads)
	// and collect any published descendants under frameID.
	for fid := range st.subframeIDs {
		if fid == frameID {
			continue
		}
		if st.isDescendantOf(fid, frameID) {
			st.frameVisibility[fid] = frameDenied
			delete(st.pendingAttach, fid)
			if st.publishedFrames[fid] {
				delete(st.publishedFrames, fid)
				unpublished = append(unpublished, fid)
			}
		}
	}
	if st.publishedFrames[frameID] {
		delete(st.publishedFrames, frameID)
		unpublished = append(unpublished, frameID)
	}
	return unpublished
}

func (st *sessionTrackState) isDescendantOf(frameID, ancestorID string) bool {
	if st == nil || frameID == "" || ancestorID == "" {
		return false
	}
	visited := make(map[string]struct{})
	visited[frameID] = struct{}{}
	for cur := st.frameParent[frameID]; cur != ""; cur = st.frameParent[cur] {
		if cur == ancestorID {
			return true
		}
		if _, seen := visited[cur]; seen {
			break
		}
		visited[cur] = struct{}{}
	}
	return false
}

// flushPendingAttachAndPublishLocked releases any deferred Page.frameAttached events
// along the ancestor chain up to frameID (parent-first) and marks them published.
func (st *sessionTrackState) flushPendingAttachAndPublishLocked(frameID string) []Message {
	if st == nil || frameID == "" {
		return nil
	}
	var chain []string
	visited := make(map[string]struct{})
	for cur := frameID; cur != ""; cur = st.frameParent[cur] {
		if cur == st.mainFrameID {
			break
		}
		if _, seen := visited[cur]; seen {
			break
		}
		visited[cur] = struct{}{}
		if st.isFrameDenied(cur) {
			break
		}
		chain = append(chain, cur)
	}
	var pre []Message
	for i := len(chain) - 1; i >= 0; i-- {
		fid := chain[i]
		if rawAttach, hasPending := st.pendingAttach[fid]; hasPending {
			delete(st.pendingAttach, fid)
			st.publishedFrames[fid] = true
			pre = append(pre, Message{
				Method: "Page.frameAttached",
				Params: rawAttach,
			})
		}
	}
	st.publishedFrames[frameID] = true
	return pre
}

func (st *sessionTrackState) isFrameDenied(frameID string) bool {
	if st == nil || frameID == "" || frameID == st.mainFrameID {
		return false
	}
	visited := make(map[string]struct{})
	for cur := frameID; cur != ""; cur = st.frameParent[cur] {
		if cur == st.mainFrameID {
			return false
		}
		if _, seen := visited[cur]; seen {
			break
		}
		visited[cur] = struct{}{}
		if st.frameVisibility[cur] == frameDenied {
			return true
		}
	}
	return false
}

func (st *sessionTrackState) isFrameAllowed(frameID string) bool {
	if st == nil || frameID == "" {
		return false
	}
	if frameID == st.mainFrameID {
		return true
	}
	return st.frameVisibility[frameID] == frameAllowed && !st.isFrameDenied(frameID)
}

func (st *sessionTrackState) detachFrame(frameID string) (wasDenied bool, wasPublished bool) {
	if st == nil || frameID == "" {
		return false, false
	}
	wasDenied = st.isFrameDenied(frameID)
	wasPublished = st.publishedFrames[frameID]
	if wasDenied {
		for childID, parentID := range st.frameParent {
			if parentID == frameID {
				st.frameVisibility[childID] = frameDenied
				delete(st.pendingAttach, childID)
			}
		}
	}
	if elem, ok := st.frameElem[frameID]; ok {
		st.frameQueue.Remove(elem)
		delete(st.frameElem, frameID)
	}
	delete(st.subframeIDs, frameID)
	delete(st.frameParent, frameID)
	delete(st.frameVisibility, frameID)
	delete(st.frameOrigin, frameID)
	delete(st.frameURL, frameID)
	delete(st.publishedFrames, frameID)
	delete(st.pendingAttach, frameID)
	return wasDenied, wasPublished
}

// isConfirmedTopLevelFrame reports whether frameID is confirmed to be the top-level
// (main) frame of the session's target. Subframes (from Page.frameAttached,
// Page.getFrameTree, or Page.frameNavigated with parentId != "") return false.
// Unresolved frameIDs also return false so denied child iframes cannot disconnect
// an allowed parent page before a top-level transition is confirmed.
func isConfirmedTopLevelFrame(st *sessionTrackState, targetID, frameID string) bool {
	if frameID == "" {
		return false
	}
	if st != nil && st.isKnownSubframe(frameID) {
		return false
	}
	if st != nil && st.mainFrameID != "" {
		return frameID == st.mainFrameID
	}
	if targetID != "" && frameID == targetID {
		return true
	}
	return false
}

type frameMetadata struct {
	ID             string `json:"id"`
	ParentID       string `json:"parentId"`
	URL            string `json:"url"`
	SecurityOrigin string `json:"securityOrigin"`
	UnreachableURL string `json:"unreachableUrl"`
}

func parseStrictFrameMetadata(raw json.RawMessage) (frameMetadata, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] != '{' {
		return frameMetadata{}, errors.New("frame must be a non-null JSON object")
	}
	var fm frameMetadata
	if err := json.Unmarshal(trimmed, &fm); err != nil {
		return frameMetadata{}, err
	}
	if fm.ID == "" {
		return frameMetadata{}, errors.New("frame.id is required")
	}
	return fm, nil
}

func canonicalOriginKey(raw string) string {
	cu := policy.ParseCanonicalURL(raw)
	if cu.Kind != policy.URLKindNetwork {
		return ""
	}
	return fmt.Sprintf("%s://%s:%d", cu.Scheme, cu.Host, cu.EffectivePort)
}

func (p *Proxy) isOriginAllowedWithSnapshot(polSnap policy.URLSnapshot, fullAccess bool, origin string) bool {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" || trimmed == "null" || trimmed == "://" {
		return true
	}
	return checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{URL: trimmed}).Allowed
}

func (p *Proxy) isOriginAllowed(origin string) bool {
	return p.isOriginAllowedWithSnapshot(p.opts.Policy.URLSnapshot(), p.IsFullAccessActive(), origin)
}

func (p *Proxy) isFrameMetaDeniedWithSnapshot(polSnap policy.URLSnapshot, fullAccess bool, fm frameMetadata) bool {
	if fm.URL != "" && !checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{URL: fm.URL}).Allowed {
		return true
	}
	if fm.UnreachableURL != "" && !checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{URL: fm.UnreachableURL}).Allowed {
		return true
	}
	if !p.isOriginAllowedWithSnapshot(polSnap, fullAccess, fm.SecurityOrigin) {
		return true
	}
	return false
}

func (p *Proxy) isFrameMetaDenied(fm frameMetadata) bool {
	return p.isFrameMetaDeniedWithSnapshot(p.opts.Policy.URLSnapshot(), p.IsFullAccessActive(), fm)
}

// filterFrameTreeResult recursively inspects a Page.getFrameTree or Page.getResourceTree
// response, updates internal frame parentage and visibility maps (including denied child
// frames and their descendants), and strips any denied child frame subtrees before returning
// the response to downstream. If the root frame itself is denied, rootDenied is true.
// When publishDownstream is true (downstream Page.getFrameTree/getResourceTree response),
// kept child frames are marked published so subsequent detach events stay balanced.
func (p *Proxy) filterFrameTreeResult(sessionID string, raw json.RawMessage, filterResources bool, publishDownstream bool) (json.RawMessage, bool, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return nil, false, errors.New("invalid frameTree response object")
	}
	rawTree, ok := top["frameTree"]
	trimmedTree := bytes.TrimSpace(rawTree)
	if !ok || len(trimmedTree) == 0 || bytes.Equal(trimmedTree, []byte("null")) || trimmedTree[0] != '{' {
		return nil, false, errors.New("missing or invalid frameTree")
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	polSnap := p.opts.Policy.URLSnapshot()
	fullAccess := p.isFullAccessActiveLocked()

	var st *sessionTrackState
	if sessionID != "" {
		if _, ok := p.sessionOwners[sessionID]; ok {
			st = p.getOrCreateSessionStateLocked(sessionID)
		}
	}

	var walk func(nodeRaw json.RawMessage, parentID string, isRoot bool, ancestorDenied bool) (json.RawMessage, bool, bool, error)
	walk = func(nodeRaw json.RawMessage, parentID string, isRoot bool, ancestorDenied bool) (json.RawMessage, bool, bool, error) {
		trimmedNode := bytes.TrimSpace(nodeRaw)
		if len(trimmedNode) == 0 || bytes.Equal(trimmedNode, []byte("null")) || trimmedNode[0] != '{' {
			return nil, false, false, errors.New("frameTree node must be a non-null JSON object")
		}
		var node map[string]json.RawMessage
		if err := json.Unmarshal(trimmedNode, &node); err != nil || node == nil {
			return nil, false, false, err
		}
		rawFrame, ok := node["frame"]
		if !ok {
			return nil, false, false, errors.New("missing frame in frameTree node")
		}
		fm, err := parseStrictFrameMetadata(rawFrame)
		if err != nil {
			return nil, false, false, err
		}

		effectiveParent := fm.ParentID
		if effectiveParent == "" && !isRoot {
			effectiveParent = parentID
		}

		metaDenied := p.isFrameMetaDeniedWithSnapshot(p.opts.Policy.URLSnapshot(), p.isFullAccessActiveLocked(), fm)
		alreadyDenied := st != nil && !isRoot && st.isFrameDenied(fm.ID)

		if isRoot {
			if metaDenied {
				return nil, false, true, nil
			}
			if st != nil {
				if fm.ParentID == "" {
					st.setMainFrame(fm.ID, canonicalOriginKey(fm.URL))
				} else {
					vis := frameUnknown
					if fm.URL != "" {
						vis = frameAllowed
					}
					st.trackSubframe(fm.ID, fm.ParentID, vis)
					if vis == frameAllowed {
						st.frameOrigin[fm.ID] = canonicalOriginKey(fm.URL)
						st.frameURL[fm.ID] = fm.URL
					}
				}
			}
		}

		nodeDenied := ancestorDenied || metaDenied || alreadyDenied
		if !isRoot && st != nil {
			if nodeDenied {
				st.markSubframeDenied(fm.ID, effectiveParent)
				deniedURL := fm.URL
				if deniedURL == "" {
					deniedURL = fm.UnreachableURL
				}
				st.recordSubframeEvidence(fm.ID, deniedURL, fm.SecurityOrigin)
			} else if fm.URL != "" {
				st.trackSubframe(fm.ID, effectiveParent, frameAllowed)
				st.frameOrigin[fm.ID] = canonicalOriginKey(fm.URL)
				st.frameURL[fm.ID] = fm.URL
				if publishDownstream {
					delete(st.pendingAttach, fm.ID)
					st.publishedFrames[fm.ID] = true
				}
			} else {
				st.trackSubframe(fm.ID, effectiveParent, frameUnknown)
				if publishDownstream {
					delete(st.pendingAttach, fm.ID)
					st.publishedFrames[fm.ID] = true
				}
			}
		}

		// Always recurse into childFrames so internal parentage and denied-frame state
		// record every descendant even when the subtree is stripped from downstream.
		if rawChildren, hasChildren := node["childFrames"]; hasChildren {
			trimmedChildren := bytes.TrimSpace(rawChildren)
			if len(trimmedChildren) > 0 && !bytes.Equal(trimmedChildren, []byte("null")) {
				var children []json.RawMessage
				if err := json.Unmarshal(trimmedChildren, &children); err != nil {
					return nil, false, false, err
				}
				var kept []json.RawMessage
				for _, childRaw := range children {
					filteredChild, keep, _, err := walk(childRaw, fm.ID, false, nodeDenied)
					if err != nil {
						return nil, false, false, err
					}
					if !nodeDenied && keep {
						kept = append(kept, filteredChild)
					}
				}
				if !nodeDenied {
					if len(kept) == 0 {
						delete(node, "childFrames")
					} else {
						encodedChildren, err := json.Marshal(kept)
						if err != nil {
							return nil, false, false, err
						}
						node["childFrames"] = encodedChildren
					}
				}
			}
		}

		if nodeDenied {
			return nil, false, false, nil
		}

		if filterResources {
			if rawRes, hasRes := node["resources"]; hasRes {
				trimmedRes := bytes.TrimSpace(rawRes)
				if len(trimmedRes) > 0 && !bytes.Equal(trimmedRes, []byte("null")) {
					var resources []json.RawMessage
					if err := json.Unmarshal(trimmedRes, &resources); err != nil {
						return nil, false, false, err
					}
					keptRes := make([]json.RawMessage, 0, len(resources))
					for _, rRaw := range resources {
						var resMeta struct {
							URL string `json:"url"`
						}
						if err := json.Unmarshal(rRaw, &resMeta); err != nil {
							// Fail-closed: drop malformed resource entries.
							continue
						}
						if resMeta.URL != "" && !checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{URL: resMeta.URL}).Allowed {
							continue
						}
						keptRes = append(keptRes, rRaw)
					}
					encodedRes, err := json.Marshal(keptRes)
					if err != nil {
						return nil, false, false, err
					}
					node["resources"] = encodedRes
				}
			}
		}

		encodedNode, err := json.Marshal(node)
		if err != nil {
			return nil, false, false, err
		}
		return encodedNode, true, false, nil
	}

	filteredTree, keepRoot, rootDenied, err := walk(trimmedTree, "", true, false)
	if err != nil {
		return nil, false, err
	}
	if rootDenied || !keepRoot {
		return nil, true, nil
	}
	if st != nil {
		st.frameTreeSeeded = true
	}
	top["frameTree"] = filteredTree
	out, err := json.Marshal(top)
	if err != nil {
		return nil, false, err
	}
	return out, false, nil
}

// inspectAuditsIssueAdded recursively validates an Audits.issueAdded payload before
// forwarding. It fails closed (returns true to suppress) if the payload is malformed,
// if any URL or origin is denied by policy, if any frameId belongs to a denied or
// unverified subframe, if any requestId is denied or unverified, or if any cookie
// object matches a protected policy scope.
func (p *Proxy) inspectAuditsIssueAdded(sessionID, targetID string, params json.RawMessage) bool {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] != '{' {
		return true
	}
	var root any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return true
	}
	rootObj, ok := root.(map[string]any)
	if !ok || rootObj == nil {
		return true
	}

	p.mu.RLock()
	st := p.sessionState[sessionID]
	polSnap := p.opts.Policy.URLSnapshot()
	fullAccess := p.isFullAccessActiveLocked()
	var inspect func(v any) bool
	inspect = func(v any) bool {
		switch node := v.(type) {
		case map[string]any:
			for k, val := range node {
				lk := strings.ToLower(k)
				switch lk {
				case "url", "documenturl", "cookieurl", "siteforcookies",
					"insecureurl", "mainresourceurl", "blockedurl", "requesturl",
					"unreachableurl", "frameurl", "targeturl":
					if val == nil {
						continue
					}
					s, ok := val.(string)
					if !ok {
						return true
					}
					if s != "" && !checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{URL: s}).Allowed {
						return true
					}
				case "origin", "initiatororigin", "securityorigin":
					if val == nil {
						continue
					}
					s, ok := val.(string)
					if !ok {
						return true
					}
					if !p.isOriginAllowedWithSnapshot(polSnap, fullAccess, s) {
						return true
					}
				case "frameid", "parentframeid", "openerframeid":
					if val == nil {
						continue
					}
					fid, ok := val.(string)
					if !ok {
						return true
					}
					if fid != "" {
						if st != nil && st.isFrameDenied(fid) {
							return true
						}
						if !isConfirmedTopLevelFrame(st, targetID, fid) && (st == nil || !st.isFrameAllowed(fid)) {
							return true
						}
					}
				case "requestid", "networkrequestid":
					if val == nil {
						continue
					}
					rid, ok := val.(string)
					if !ok {
						return true
					}
					if rid != "" {
						if st == nil || st.requests[rid] != reqAllowed {
							return true
						}
					}
				case "cookie":
					if val == nil {
						continue
					}
					cObj, ok := val.(map[string]any)
					if !ok {
						return true
					}
					rawCookie, err := json.Marshal(cObj)
					if err != nil {
						return true
					}
					var detail cdpCookieDetail
					if err := json.Unmarshal(rawCookie, &detail); err != nil {
						return true
					}
					if isProtectedCookieDetail(detail, p.opts.Policy) {
						return true
					}
				default:
					if inspect(val) {
						return true
					}
				}
			}
		case []any:
			for _, elem := range node {
				if inspect(elem) {
					return true
				}
			}
		case string:
			ls := strings.ToLower(strings.TrimSpace(node))
			for _, prefix := range []string{"http://", "https://", "ws://", "wss://", "file://", "chrome://", "edge://", "brave://", "arc://", "devtools://", "chrome-extension://", "moz-extension://", "safari-web-extension://", "extension://", "chrome-untrusted://"} {
				if strings.HasPrefix(ls, prefix) {
					if !checkTargetAllowedWithSnapshot(polSnap, fullAccess, TargetInfo{URL: node}).Allowed {
						return true
					}
					break
				}
			}
		}
		return false
	}
	denied := inspect(rootObj)
	p.mu.RUnlock()
	return denied
}

// inspectSessionEvent inspects session-scoped navigation, frame lifecycle, runtime context,
// audits, and network events BEFORE they are enqueued to downstream.
//   - Defers Page.frameAttached for newly created child frames until their first verified-allowed
//     Page.frameNavigated/documentOpened so denied dynamic iframes never leak frameId or leave
//     phantom frames in Puppeteer/Playwright.
//   - Denied top-level (main-frame) navigations immediately suppress AND revoke the session.
//   - Denied child iframe or subresource events are suppressed and marked denied (zero leaked
//     URL/origin/path/frameId/Set-Cookie bytes) WITHOUT revoking an allowed parent page.
//   - Runtime follow-up events (executionContextDestroyed, consoleAPICalled, exceptionThrown)
//     use a bounded positive allowlist (allowedContexts) so evicted or denied context IDs
//     are never forwarded.
//   - Audits.issueAdded is inspected recursively and fails closed on any denied URL, denied/
//     unverified frameId or requestId, protected cookie, or malformed payload.
//   - Malformed sensitive payloads fail closed (suppressed).
func (p *Proxy) inspectSessionEvent(guard sessionEventGuard, method string, params json.RawMessage) eventInspection {
	sessionID := guard.sessionID
	targetID := guard.targetID
	switch method {
	case "Page.frameAttached":
		var ev struct {
			FrameID       string `json:"frameId"`
			ParentFrameID string `json:"parentFrameId"`
		}
		if err := json.Unmarshal(params, &ev); err != nil || ev.FrameID == "" || ev.ParentFrameID == "" {
			return eventInspection{suppress: true, reason: "malformed Page.frameAttached"}
		}
		p.mu.Lock()
		st := p.getSessionStateIfLiveLocked(guard)
		if st == nil {
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "session no longer active"}
		}
		if st.mainFrameID == "" && !st.isKnownSubframe(ev.ParentFrameID) && (targetID == "" || ev.ParentFrameID == targetID) {
			st.setMainFrame(ev.ParentFrameID, "")
		}
		if st.isFrameDenied(ev.ParentFrameID) {
			st.markSubframeDenied(ev.FrameID, ev.ParentFrameID)
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "child of denied frame"}
		}
		// Buffer Page.frameAttached until the child frame's URL is verified allowed so
		// denied dynamic iframes never leak frameId or leave phantom frames downstream.
		delete(st.publishedFrames, ev.FrameID)
		st.trackSubframe(ev.FrameID, ev.ParentFrameID, frameUnknown)
		st.pendingAttach[ev.FrameID] = append(json.RawMessage(nil), params...)
		p.mu.Unlock()
		return eventInspection{suppress: true, reason: "deferred until frame URL verified"}

	case "Page.frameSubtreeWillBeDetached":
		var ev struct {
			FrameID string `json:"frameId"`
		}
		if err := json.Unmarshal(params, &ev); err != nil || ev.FrameID == "" {
			return eventInspection{suppress: true, reason: "malformed Page.frameSubtreeWillBeDetached"}
		}
		p.mu.RLock()
		st := p.sessionState[sessionID]
		topLevel := isConfirmedTopLevelFrame(st, targetID, ev.FrameID)
		allowedAndPublished := st != nil && st.isFrameAllowed(ev.FrameID) && st.publishedFrames[ev.FrameID]
		p.mu.RUnlock()
		if !topLevel && !allowedAndPublished {
			return eventInspection{suppress: true, reason: "denied or unpublished subframe subtree detach"}
		}
		return eventInspection{}

	case "Page.frameDetached":
		var ev struct {
			FrameID string `json:"frameId"`
		}
		if err := json.Unmarshal(params, &ev); err != nil || ev.FrameID == "" {
			return eventInspection{suppress: true, reason: "malformed Page.frameDetached"}
		}
		p.mu.Lock()
		st := p.sessionState[sessionID]
		topLevel := isConfirmedTopLevelFrame(st, targetID, ev.FrameID)
		var wasDenied, wasPublished bool
		if st != nil && !topLevel {
			wasDenied, wasPublished = st.detachFrame(ev.FrameID)
		}
		p.mu.Unlock()
		if !topLevel && (wasDenied || !wasPublished) {
			return eventInspection{suppress: true, reason: "denied or unpublished frame detached"}
		}
		return eventInspection{}

	case "Page.frameStartedLoading",
		"Page.frameStoppedLoading",
		"Page.frameClearedScheduledNavigation",
		"Page.lifecycleEvent":
		var ev struct {
			FrameID string `json:"frameId"`
		}
		if err := json.Unmarshal(params, &ev); err != nil || ev.FrameID == "" {
			return eventInspection{suppress: true, reason: "malformed frame lifecycle event"}
		}
		p.mu.RLock()
		st := p.sessionState[sessionID]
		topLevel := isConfirmedTopLevelFrame(st, targetID, ev.FrameID)
		allowedAndPublished := st != nil && st.isFrameAllowed(ev.FrameID) && st.publishedFrames[ev.FrameID]
		p.mu.RUnlock()
		if !topLevel && !allowedAndPublished {
			return eventInspection{suppress: true, reason: "denied or unpublished subframe lifecycle event"}
		}
		return eventInspection{}

	case "Page.frameResized":
		// CDP Page.frameResized normally carries empty params ({}); fail closed on malformed frameId.
		var ev struct {
			FrameID *string `json:"frameId"`
		}
		if err := json.Unmarshal(params, &ev); err != nil {
			return eventInspection{suppress: true, reason: "malformed Page.frameResized"}
		}
		if ev.FrameID != nil && *ev.FrameID != "" {
			p.mu.RLock()
			st := p.sessionState[sessionID]
			topLevel := isConfirmedTopLevelFrame(st, targetID, *ev.FrameID)
			allowedAndPublished := st != nil && st.isFrameAllowed(*ev.FrameID) && st.publishedFrames[*ev.FrameID]
			p.mu.RUnlock()
			if !topLevel && !allowedAndPublished {
				return eventInspection{suppress: true, reason: "denied or unpublished subframe resize"}
			}
		}
		return eventInspection{}

	case "Page.frameStartedNavigating", "Page.frameRequestedNavigation", "Page.frameScheduledNavigation", "Page.navigatedWithinDocument":
		var ev struct {
			FrameID string `json:"frameId"`
			URL     string `json:"url"`
		}
		if err := json.Unmarshal(params, &ev); err != nil {
			return eventInspection{suppress: true, reason: "malformed navigation event"}
		}
		if ev.URL != "" {
			if res := p.checkURLAllowed(ev.URL); !res.Allowed {
				p.mu.Lock()
				st := p.getSessionStateIfLiveLocked(guard)
				if st == nil {
					p.mu.Unlock()
					return eventInspection{suppress: true, reason: "session no longer active"}
				}
				topLevel := isConfirmedTopLevelFrame(st, targetID, ev.FrameID)
				var postEvents []Message
				if !topLevel && ev.FrameID != "" {
					for _, unpubID := range st.markSubframeDeniedAndUnpublish(ev.FrameID, "") {
						postEvents = append(postEvents, makeFrameDetachedEvent(unpubID))
					}
					st.recordSubframeEvidence(ev.FrameID, ev.URL, "")
				}
				p.mu.Unlock()
				return eventInspection{suppress: true, revoke: topLevel, reason: publicPolicyDeniedReason, postEvents: postEvents}
			}
		}
		if ev.FrameID != "" {
			if method == "Page.navigatedWithinDocument" && ev.URL != "" {
				p.mu.Lock()
				st := p.getSessionStateIfLiveLocked(guard)
				if st == nil {
					p.mu.Unlock()
					return eventInspection{suppress: true, reason: "session no longer active"}
				}
				topLevel := isConfirmedTopLevelFrame(st, targetID, ev.FrameID)
				allowedAndPublished := st.isFrameAllowed(ev.FrameID) && st.publishedFrames[ev.FrameID]
				if topLevel {
					if orig := canonicalOriginKey(ev.URL); orig != "" {
						st.mainFrameOrigin = orig
					}
					if guard.targetID != "" {
						if curTI, exists := p.targets[guard.targetID]; exists {
							curTI.URL = ev.URL
							p.targets[guard.targetID] = curTI
						}
					}
				} else if st.isKnownSubframe(ev.FrameID) {
					// Persist committed same-document SPA URL transitions even during
					// Temporary Full Access / allowed state so subsequent policy
					// de-escalation evaluates the latest committed subframe URL.
					st.recordSubframeEvidence(ev.FrameID, ev.URL, "")
				}
				p.mu.Unlock()
				if !topLevel && !allowedAndPublished {
					return eventInspection{suppress: true, reason: "denied or unpublished subframe navigation event"}
				}
			} else {
				p.mu.RLock()
				st := p.sessionState[sessionID]
				topLevel := isConfirmedTopLevelFrame(st, targetID, ev.FrameID)
				allowedAndPublished := st != nil && st.isFrameAllowed(ev.FrameID) && st.publishedFrames[ev.FrameID]
				p.mu.RUnlock()
				if !topLevel && !allowedAndPublished {
					return eventInspection{suppress: true, reason: "denied or unpublished subframe navigation event"}
				}
			}
		}

	case "Page.frameNavigated", "Page.documentOpened":
		var rawTop struct {
			Frame json.RawMessage `json:"frame"`
		}
		if err := json.Unmarshal(params, &rawTop); err != nil {
			return eventInspection{suppress: true, reason: "malformed Page.frameNavigated"}
		}
		fm, err := parseStrictFrameMetadata(rawTop.Frame)
		if err != nil {
			return eventInspection{suppress: true, reason: "invalid frame in Page.frameNavigated"}
		}
		p.mu.Lock()
		st := p.getSessionStateIfLiveLocked(guard)
		if st == nil {
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "session no longer active"}
		}
		metaDenied := p.isFrameMetaDeniedWithSnapshot(p.opts.Policy.URLSnapshot(), p.isFullAccessActiveLocked(), fm)
		if fm.ParentID == "" {
			if metaDenied {
				p.mu.Unlock()
				return eventInspection{suppress: true, revoke: true, reason: publicPolicyDeniedReason}
			}
			st.setMainFrame(fm.ID, canonicalOriginKey(fm.URL))
			if guard.targetID != "" && fm.URL != "" {
				if curTI, exists := p.targets[guard.targetID]; exists {
					curTI.URL = fm.URL
					p.targets[guard.targetID] = curTI
				}
			}
			p.mu.Unlock()
			if guard.targetID != "" && fm.URL != "" {
				liveOrig, _, _, _ := canonicalOrigin(fm.URL)
				p.approvals.CancelPendingOnOriginChange(guard.targetID, liveOrig)
			}
			return eventInspection{}
		}

		parentDenied := st.isFrameDenied(fm.ParentID)
		alreadyDeniedSubframe := st.isFrameDenied(fm.ID)
		if metaDenied || parentDenied {
			var postEvents []Message
			for _, unpubID := range st.markSubframeDeniedAndUnpublish(fm.ID, fm.ParentID) {
				postEvents = append(postEvents, makeFrameDetachedEvent(unpubID))
			}
			deniedURL := fm.URL
			if deniedURL == "" {
				deniedURL = fm.UnreachableURL
			}
			st.recordSubframeEvidence(fm.ID, deniedURL, fm.SecurityOrigin)
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: publicPolicyDeniedReason, postEvents: postEvents}
		}
		if alreadyDeniedSubframe {
			// Do not clear a denied subframe on empty/about:blank/non-network intermediate commits;
			// require an explicit allowed network URL commit before promoting back to frameAllowed.
			if policy.ParseCanonicalURL(fm.URL).Kind != policy.URLKindNetwork {
				p.mu.Unlock()
				return eventInspection{suppress: true, reason: "denied subframe transitional navigation"}
			}
		}
		if fm.URL == "" {
			st.trackSubframe(fm.ID, fm.ParentID, frameUnknown)
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "unverified empty subframe URL"}
		}
		st.trackSubframe(fm.ID, fm.ParentID, frameAllowed)
		st.frameOrigin[fm.ID] = canonicalOriginKey(fm.URL)
		st.frameURL[fm.ID] = fm.URL
		preEvents := st.flushPendingAttachAndPublishLocked(fm.ID)
		p.mu.Unlock()
		return eventInspection{preEvents: preEvents}

	case "Runtime.executionContextCreated":
		var rawTop struct {
			Context json.RawMessage `json:"context"`
		}
		if err := json.Unmarshal(params, &rawTop); err != nil {
			return eventInspection{suppress: true, reason: "malformed Runtime.executionContextCreated"}
		}
		trimmedCtx := bytes.TrimSpace(rawTop.Context)
		if len(trimmedCtx) == 0 || bytes.Equal(trimmedCtx, []byte("null")) || trimmedCtx[0] != '{' {
			return eventInspection{suppress: true, reason: "missing context in Runtime.executionContextCreated"}
		}
		var ctxObj struct {
			ID       int64  `json:"id"`
			Origin   string `json:"origin"`
			UniqueID string `json:"uniqueId"`
			AuxData  struct {
				FrameID   string `json:"frameId"`
				IsDefault *bool  `json:"isDefault"`
				Type      string `json:"type"`
			} `json:"auxData"`
		}
		if err := json.Unmarshal(trimmedCtx, &ctxObj); err != nil || ctxObj.ID <= 0 {
			return eventInspection{suppress: true, reason: "invalid context in Runtime.executionContextCreated"}
		}
		ctxID := ctxObj.ID
		origin := ctxObj.Origin
		uniqueID := strings.TrimSpace(ctxObj.UniqueID)
		frameID := ctxObj.AuxData.FrameID

		if !p.isOriginAllowed(origin) {
			p.mu.Lock()
			st := p.getSessionStateIfLiveLocked(guard)
			if st == nil {
				p.mu.Unlock()
				return eventInspection{suppress: true, reason: "session no longer active"}
			}
			st.removeAllowedContext(ctxID)
			if uniqueID != "" {
				delete(st.allowedUniqueContexts, uniqueID)
			}
			if isIsolatedExtensionContext(origin, ctxObj.AuxData.IsDefault, ctxObj.AuxData.Type) {
				// Extension content scripts run in isolated worlds attached to an allowed
				// page or subframe's frameId. Keep them strictly suppressed and excluded from
				// allowedContexts without revoking the host page or detaching the host frame.
				p.mu.Unlock()
				return eventInspection{suppress: true, reason: "isolated extension execution context suppressed"}
			}
			topLevel := isConfirmedTopLevelFrame(st, targetID, frameID)
			var postEvents []Message
			if !topLevel && frameID != "" {
				for _, unpubID := range st.markSubframeDeniedAndUnpublish(frameID, "") {
					postEvents = append(postEvents, makeFrameDetachedEvent(unpubID))
				}
				st.recordSubframeEvidence(frameID, "", origin)
			}
			p.mu.Unlock()
			return eventInspection{suppress: true, revoke: topLevel, reason: publicPolicyDeniedReason, postEvents: postEvents}
		}

		p.mu.Lock()
		st := p.getSessionStateIfLiveLocked(guard)
		if st == nil {
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "session no longer active"}
		}
		if frameID == "" {
			st.allowContext(ctxID, uniqueID, "", origin)
			p.mu.Unlock()
			return eventInspection{}
		}
		if st.isFrameDenied(frameID) {
			st.removeAllowedContext(ctxID)
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "denied frame execution context"}
		}
		if isConfirmedTopLevelFrame(st, targetID, frameID) {
			st.allowContext(ctxID, uniqueID, frameID, origin)
			p.mu.Unlock()
			return eventInspection{}
		}
		// Subframe (known or unconfirmed): require confirmed allowed visibility AND
		// compatible origin so path-scoped deny rules and unverified iframes cannot leak.
		if !st.isFrameAllowed(frameID) {
			st.trackSubframe(frameID, "", frameUnknown)
			st.removeAllowedContext(ctxID)
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "unverified subframe execution context"}
		}
		if evOriginKey := canonicalOriginKey(origin); evOriginKey != "" {
			expectedOrigin := st.frameOrigin[frameID]
			if expectedOrigin == "" {
				expectedOrigin = st.mainFrameOrigin
				if expectedOrigin == "" && targetID != "" {
					if ti, ok := p.targets[targetID]; ok {
						expectedOrigin = canonicalOriginKey(ti.URL)
					}
				}
			}
			if expectedOrigin != "" && evOriginKey != expectedOrigin {
				st.removeAllowedContext(ctxID)
				p.mu.Unlock()
				return eventInspection{suppress: true, reason: "subframe origin mismatch"}
			}
		}
		effOrigin := origin
		if effOrigin == "" {
			effOrigin = st.frameOrigin[frameID]
		}
		st.allowContext(ctxID, uniqueID, frameID, effOrigin)
		p.mu.Unlock()
		return eventInspection{}

	case "Runtime.executionContextDestroyed":
		var ev struct {
			ExecutionContextID int64 `json:"executionContextId"`
		}
		if err := json.Unmarshal(params, &ev); err != nil || ev.ExecutionContextID <= 0 {
			return eventInspection{suppress: true, reason: "malformed Runtime.executionContextDestroyed"}
		}
		p.mu.Lock()
		st := p.sessionState[sessionID]
		wasAllowed := st != nil && st.removeAllowedContext(ev.ExecutionContextID)
		p.mu.Unlock()
		if !wasAllowed {
			return eventInspection{suppress: true, reason: "unverified or denied execution context destroyed"}
		}
		return eventInspection{}

	case "Runtime.executionContextsCleared":
		p.mu.Lock()
		if st, ok := p.sessionState[sessionID]; ok {
			st.clearContexts()
		}
		p.mu.Unlock()
		return eventInspection{}

	case "Runtime.consoleAPICalled":
		var rawTop map[string]json.RawMessage
		if err := json.Unmarshal(params, &rawTop); err != nil || rawTop == nil {
			return eventInspection{suppress: true, reason: "malformed Runtime.consoleAPICalled"}
		}
		var ev struct {
			ExecutionContextID *int64 `json:"executionContextId"`
			StackTrace         *struct {
				CallFrames []struct {
					URL string `json:"url"`
				} `json:"callFrames"`
			} `json:"stackTrace"`
		}
		if err := json.Unmarshal(params, &ev); err != nil {
			return eventInspection{suppress: true, reason: "invalid field type in Runtime.consoleAPICalled"}
		}
		if _, hasCtxKey := rawTop["executionContextId"]; hasCtxKey {
			if ev.ExecutionContextID == nil || *ev.ExecutionContextID <= 0 {
				return eventInspection{suppress: true, reason: "invalid executionContextId in Runtime.consoleAPICalled"}
			}
			p.mu.RLock()
			_, _, live := p.isSessionLiveLocked(guard)
			st := p.sessionState[sessionID]
			allowed := live && st != nil && st.isContextAllowed(*ev.ExecutionContextID)
			p.mu.RUnlock()
			if !allowed {
				return eventInspection{suppress: true, reason: "unverified or denied execution context console output"}
			}
		}
		if ev.StackTrace != nil {
			for _, cf := range ev.StackTrace.CallFrames {
				if cf.URL != "" && !p.checkURLAllowed(cf.URL).Allowed {
					return eventInspection{suppress: true, reason: "denied URL in console stack trace"}
				}
			}
		}

	case "Runtime.exceptionThrown":
		var rawTop struct {
			ExceptionDetails json.RawMessage `json:"exceptionDetails"`
		}
		if err := json.Unmarshal(params, &rawTop); err != nil {
			return eventInspection{suppress: true, reason: "malformed Runtime.exceptionThrown"}
		}
		trimmedDetails := bytes.TrimSpace(rawTop.ExceptionDetails)
		if len(trimmedDetails) == 0 || bytes.Equal(trimmedDetails, []byte("null")) || trimmedDetails[0] != '{' {
			return eventInspection{suppress: true, reason: "missing exceptionDetails in Runtime.exceptionThrown"}
		}
		var detailsMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmedDetails, &detailsMap); err != nil || detailsMap == nil {
			return eventInspection{suppress: true, reason: "invalid exceptionDetails in Runtime.exceptionThrown"}
		}
		var details struct {
			ExecutionContextID *int64 `json:"executionContextId"`
			URL                string `json:"url"`
			StackTrace         *struct {
				CallFrames []struct {
					URL string `json:"url"`
				} `json:"callFrames"`
			} `json:"stackTrace"`
		}
		if err := json.Unmarshal(trimmedDetails, &details); err != nil {
			return eventInspection{suppress: true, reason: "invalid field type in Runtime.exceptionThrown"}
		}
		if _, hasCtxKey := detailsMap["executionContextId"]; hasCtxKey {
			if details.ExecutionContextID == nil || *details.ExecutionContextID <= 0 {
				return eventInspection{suppress: true, reason: "invalid executionContextId in Runtime.exceptionThrown"}
			}
			p.mu.RLock()
			_, _, live := p.isSessionLiveLocked(guard)
			st := p.sessionState[sessionID]
			allowed := live && st != nil && st.isContextAllowed(*details.ExecutionContextID)
			p.mu.RUnlock()
			if !allowed {
				return eventInspection{suppress: true, reason: "unverified or denied execution context exception"}
			}
		}
		if details.URL != "" && !p.checkURLAllowed(details.URL).Allowed {
			return eventInspection{suppress: true, reason: "denied URL in exception details"}
		}
		if details.StackTrace != nil {
			for _, cf := range details.StackTrace.CallFrames {
				if cf.URL != "" && !p.checkURLAllowed(cf.URL).Allowed {
					return eventInspection{suppress: true, reason: "denied URL in exception stack trace"}
				}
			}
		}

	case "Audits.issueAdded":
		if p.inspectAuditsIssueAdded(sessionID, targetID, params) {
			return eventInspection{suppress: true, reason: "denied or unverified Audits.issueAdded"}
		}

	case "Log.entryAdded":
		var rawTop struct {
			Entry json.RawMessage `json:"entry"`
		}
		if err := json.Unmarshal(params, &rawTop); err != nil {
			return eventInspection{suppress: true, reason: "malformed Log.entryAdded"}
		}
		trimmedEntry := bytes.TrimSpace(rawTop.Entry)
		if len(trimmedEntry) == 0 || bytes.Equal(trimmedEntry, []byte("null")) || trimmedEntry[0] != '{' {
			return eventInspection{suppress: true, reason: "missing entry in Log.entryAdded"}
		}
		var entry struct {
			URL              string `json:"url"`
			NetworkRequestID string `json:"networkRequestId"`
		}
		if err := json.Unmarshal(trimmedEntry, &entry); err != nil {
			return eventInspection{suppress: true, reason: "invalid entry in Log.entryAdded"}
		}
		if entry.URL != "" && !p.checkURLAllowed(entry.URL).Allowed {
			return eventInspection{suppress: true, reason: "denied URL in log entry"}
		}
		if entry.NetworkRequestID != "" {
			p.mu.RLock()
			_, _, live := p.isSessionLiveLocked(guard)
			st := p.sessionState[sessionID]
			allowed := live && st != nil && st.requests[entry.NetworkRequestID] == reqAllowed
			p.mu.RUnlock()
			if !allowed {
				return eventInspection{suppress: true, reason: "unverified or denied request in log entry"}
			}
		}

	case "Network.requestWillBeSent":
		denyPendingIfLive := func(reqID string) {
			if reqID == "" {
				return
			}
			p.mu.Lock()
			if st := p.getSessionStateIfLiveLocked(guard); st != nil {
				st.setRequestSafety(reqID, reqDenied)
			}
			p.mu.Unlock()
		}
		topKVs, strictErr := parseStrictJSONObject(params)
		var ev struct {
			RequestID   string `json:"requestId"`
			Type        string `json:"type"`
			DocumentURL string `json:"documentURL"`
			FrameID     string `json:"frameId"`
			Request     struct {
				URL string `json:"url"`
			} `json:"request"`
			Initiator *struct {
				URL   string `json:"url"`
				Stack *struct {
					CallFrames []struct {
						URL string `json:"url"`
					} `json:"callFrames"`
				} `json:"stack"`
			} `json:"initiator"`
			RedirectResponse *struct {
				URL string `json:"url"`
			} `json:"redirectResponse"`
			RedirectHasExtraInfo *bool `json:"redirectHasExtraInfo"`
		}
		if strictErr != nil || json.Unmarshal(params, &ev) != nil {
			denyPendingIfLive(strings.TrimSpace(extractStringField(params, "requestId")))
			return eventInspection{suppress: true, reason: "malformed Network.requestWillBeSent"}
		}
		reqID := strings.TrimSpace(ev.RequestID)
		reqURL := strings.TrimSpace(ev.Request.URL)

		urlsToCheck := []string{reqURL, strings.TrimSpace(ev.DocumentURL)}
		if ev.RedirectResponse != nil {
			urlsToCheck = append(urlsToCheck, strings.TrimSpace(ev.RedirectResponse.URL))
		}
		if ev.Initiator != nil {
			urlsToCheck = append(urlsToCheck, strings.TrimSpace(ev.Initiator.URL))
			if ev.Initiator.Stack != nil {
				for _, cf := range ev.Initiator.Stack.CallFrames {
					urlsToCheck = append(urlsToCheck, strings.TrimSpace(cf.URL))
				}
			}
		}
		for _, u := range urlsToCheck {
			if u == "" {
				continue
			}
			if res := p.checkURLAllowed(u); !res.Allowed {
				p.mu.Lock()
				st := p.getSessionStateIfLiveLocked(guard)
				if st == nil {
					p.mu.Unlock()
					return eventInspection{suppress: true, reason: "session no longer active"}
				}
				st.setRequestSafety(reqID, reqDenied)
				topLevel := isConfirmedTopLevelFrame(st, targetID, ev.FrameID)
				var postEvents []Message
				if !topLevel && ev.FrameID != "" && strings.EqualFold(ev.Type, "Document") {
					for _, unpubID := range st.markSubframeDeniedAndUnpublish(ev.FrameID, "") {
						postEvents = append(postEvents, makeFrameDetachedEvent(unpubID))
					}
					st.recordSubframeEvidence(ev.FrameID, u, "")
				}
				p.mu.Unlock()
				// Trigger immediate session revocation ONLY on confirmed top-level Document navigation.
				// Denied child iframes and subresources are suppressed without killing the allowed parent.
				isTopLevelDocNav := topLevel && strings.EqualFold(ev.Type, "Document")
				return eventInspection{suppress: true, revoke: isTopLevelDocNav, reason: publicPolicyDeniedReason, postEvents: postEvents}
			}
		}
		// Require a positive non-blank requestId and policy-checked request URL before promotion or release.
		if reqID == "" || reqURL == "" {
			denyPendingIfLive(reqID)
			return eventInspection{suppress: true, reason: "missing requestId or URL in Network.requestWillBeSent"}
		}
		if ev.RedirectResponse != nil {
			var rawRedirectResp json.RawMessage
			for _, kv := range topKVs {
				if strings.ToLower(strings.TrimSpace(kv.Key)) == "redirectresponse" {
					rawRedirectResp = kv.Value
					break
				}
			}
			hdrRaw, hasHeaders, hdrErr := extractStrictHeadersFromObject(rawRedirectResp)
			if hdrErr != nil {
				denyPendingIfLive(reqID)
				return eventInspection{suppress: true, reason: "malformed redirectResponse in Network.requestWillBeSent"}
			}
			if hasHeaders {
				hopBase := strings.TrimSpace(ev.RedirectResponse.URL)
				if hopBase == "" {
					p.mu.RLock()
					if _, _, live := p.isSessionLiveLocked(guard); live {
						if st := p.sessionState[sessionID]; st != nil {
							hopBase = st.requestURLs[reqID]
						}
					}
					p.mu.RUnlock()
				}
				if hasDeniedOrInvalidRedirectHeaders(hdrRaw, hopBase, p.opts.Policy) {
					p.mu.Lock()
					st := p.getSessionStateIfLiveLocked(guard)
					if st == nil {
						p.mu.Unlock()
						return eventInspection{suppress: true, reason: "session no longer active"}
					}
					st.setRequestSafety(reqID, reqDenied)
					topLevel := isConfirmedTopLevelFrame(st, targetID, ev.FrameID)
					var postEvents []Message
					if !topLevel && ev.FrameID != "" && strings.EqualFold(ev.Type, "Document") {
						for _, unpubID := range st.markSubframeDeniedAndUnpublish(ev.FrameID, "") {
							postEvents = append(postEvents, makeFrameDetachedEvent(unpubID))
						}
						st.recordSubframeEvidence(ev.FrameID, reqURL, "")
					}
					p.mu.Unlock()
					return eventInspection{suppress: true, revoke: topLevel && strings.EqualFold(ev.Type, "Document"), reason: publicPolicyDeniedReason, postEvents: postEvents}
				}
			}
		}
		p.mu.Lock()
		st := p.getSessionStateIfLiveLocked(guard)
		if st == nil {
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "session no longer active"}
		}
		if st.requests[reqID] == reqDenied {
			st.dropPendingRequestEvents(reqID)
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "sticky denied request chain"}
		}
		if ev.FrameID != "" && st.isFrameDenied(ev.FrameID) {
			st.setRequestSafety(reqID, reqDenied)
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "denied frame network request"}
		}
		st.addVerifiedRequestHop(reqID, reqURL, ev.RedirectResponse != nil, ev.RedirectHasExtraInfo)
		if st.requests[reqID] == reqAllowed {
			meta := st.requestMeta[reqID]
			if ev.FrameID != "" {
				meta.frameID = ev.FrameID
			}
			if docURL := strings.TrimSpace(ev.DocumentURL); docURL != "" {
				meta.documentURL = docURL
			}
			st.requestMeta[reqID] = meta
		}
		afterEvents := p.releasePendingRequestEventsLocked(st, reqID)
		p.mu.Unlock()
		return eventInspection{afterEvents: afterEvents}

	case "Network.responseReceived":
		denyPendingIfLive := func(reqID string) {
			if reqID == "" {
				return
			}
			p.mu.Lock()
			if st := p.getSessionStateIfLiveLocked(guard); st != nil {
				st.setRequestSafety(reqID, reqDenied)
			}
			p.mu.Unlock()
		}
		topKVs, strictErr := parseStrictJSONObject(params)
		var ev struct {
			RequestID string `json:"requestId"`
			Type      string `json:"type"`
			FrameID   string `json:"frameId"`
			Response  struct {
				URL string `json:"url"`
			} `json:"response"`
		}
		if strictErr != nil || json.Unmarshal(params, &ev) != nil {
			denyPendingIfLive(strings.TrimSpace(extractStringField(params, "requestId")))
			return eventInspection{suppress: true, reason: "malformed Network.responseReceived"}
		}
		reqID := strings.TrimSpace(ev.RequestID)
		respURL := strings.TrimSpace(ev.Response.URL)

		p.mu.Lock()
		st := p.getSessionStateIfLiveLocked(guard)
		if st == nil {
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "session no longer active"}
		}
		existing := st.requests[reqID]
		frameBlocked := ev.FrameID != "" && st.isFrameDenied(ev.FrameID)
		topLevel := isConfirmedTopLevelFrame(st, targetID, ev.FrameID)
		if existing == reqDenied || frameBlocked {
			st.setRequestSafety(reqID, reqDenied)
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "denied request"}
		}
		p.mu.Unlock()

		if respURL != "" {
			if res := p.checkURLAllowed(respURL); !res.Allowed {
				p.mu.Lock()
				st := p.getSessionStateIfLiveLocked(guard)
				if st == nil {
					p.mu.Unlock()
					return eventInspection{suppress: true, reason: "session no longer active"}
				}
				st.setRequestSafety(reqID, reqDenied)
				var postEvents []Message
				if !topLevel && ev.FrameID != "" && strings.EqualFold(ev.Type, "Document") {
					for _, unpubID := range st.markSubframeDeniedAndUnpublish(ev.FrameID, "") {
						postEvents = append(postEvents, makeFrameDetachedEvent(unpubID))
					}
					st.recordSubframeEvidence(ev.FrameID, respURL, "")
				}
				p.mu.Unlock()
				return eventInspection{suppress: true, revoke: topLevel && strings.EqualFold(ev.Type, "Document"), reason: publicPolicyDeniedReason, postEvents: postEvents}
			}
		}
		// Require a positive non-blank requestId and policy-checked response URL before promotion or release.
		if reqID == "" || respURL == "" {
			denyPendingIfLive(reqID)
			return eventInspection{suppress: true, reason: "missing requestId or URL in Network.responseReceived"}
		}

		var rawResp json.RawMessage
		for _, kv := range topKVs {
			if strings.ToLower(strings.TrimSpace(kv.Key)) == "response" {
				rawResp = kv.Value
				break
			}
		}
		if len(bytes.TrimSpace(rawResp)) == 0 {
			denyPendingIfLive(reqID)
			return eventInspection{suppress: true, reason: "missing response object in Network.responseReceived"}
		}
		hdrRaw, hasHeaders, hdrErr := extractStrictHeadersFromObject(rawResp)
		if hdrErr != nil {
			denyPendingIfLive(reqID)
			return eventInspection{suppress: true, reason: "malformed response in Network.responseReceived"}
		}
		if hasHeaders && hasDeniedOrInvalidRedirectHeaders(hdrRaw, respURL, p.opts.Policy) {
			denyPendingIfLive(reqID)
			return eventInspection{suppress: true, reason: "denied redirect header in Network.responseReceived"}
		}

		p.mu.Lock()
		st = p.getSessionStateIfLiveLocked(guard)
		if st == nil {
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "session no longer active"}
		}
		if st.requests[reqID] == reqDenied {
			st.dropPendingRequestEvents(reqID)
			p.mu.Unlock()
			return eventInspection{suppress: true, reason: "sticky denied request"}
		}
		var afterEvents []Message
		if st.requests[reqID] == reqUnknown {
			// Response-only verification authorizes response metadata only, never
			// request metadata that needs documentURL/initiator/frame checks.
			st.addVerifiedResponseHop(reqID, respURL)
			if st.requests[reqID] == reqRespAllowed && ev.FrameID != "" {
				meta := st.requestMeta[reqID]
				meta.frameID = ev.FrameID
				st.requestMeta[reqID] = meta
			}
			afterEvents = p.releasePendingRequestEventsLocked(st, reqID)
		} else {
			st.addVerifiedResponseHop(reqID, respURL)
			if (st.requests[reqID] == reqAllowed || st.requests[reqID] == reqRespAllowed) && ev.FrameID != "" {
				meta := st.requestMeta[reqID]
				if meta.frameID == "" {
					meta.frameID = ev.FrameID
					st.requestMeta[reqID] = meta
				}
			}
		}
		p.mu.Unlock()
		if len(afterEvents) > 0 {
			return eventInspection{afterEvents: afterEvents}
		}

	case "Network.requestWillBeSentExtraInfo",
		"Network.responseReceivedExtraInfo",
		"Network.dataReceived",
		"Network.loadingFinished",
		"Network.loadingFailed",
		"Network.resourceChangedPriority",
		"Network.signedExchangeReceived":
		reqID := strings.TrimSpace(extractStringField(params, "requestId"))
		if reqID == "" {
			// Fail-closed: suppress extraInfo/network follow-up without a verifiable requestId.
			return eventInspection{suppress: true, reason: "missing requestId"}
		}
		if method == "Network.requestWillBeSentExtraInfo" || method == "Network.responseReceivedExtraInfo" {
			p.mu.Lock()
			st := p.getSessionStateIfLiveLocked(guard)
			if st == nil {
				p.mu.Unlock()
				return eventInspection{suppress: true, reason: "session no longer active"}
			}
			safety := st.requests[reqID]
			if safety == reqDenied {
				p.mu.Unlock()
				return eventInspection{suppress: true, reason: "denied requestId"}
			}
			if safety == reqUnknown {
				// Chromium emits Network.*ExtraInfo from the browser/network service on a
				// separate IPC channel from Blink's Network.requestWillBeSent, so ExtraInfo
				// can arrive first. Quarantine it fail-closed until the requestId's URL is
				// verified allowed (or drop it immediately if denied/evicted).
				st.queuePendingRequestEvent(reqID, method, params)
				p.mu.Unlock()
				return eventInspection{suppress: true, reason: "quarantined pending requestId verification"}
			}
			if method == "Network.requestWillBeSentExtraInfo" {
				idx, ok := st.matchRequestExtraHop(reqID)
				if !ok {
					// Either response-only verification (allowRequestMeta == false) or
					// next-hop ExtraInfo arrived before the next Network.requestWillBeSent:
					// quarantine without disturbing any already-verified completed hop.
					st.queuePendingRequestEvent(reqID, method, params)
					p.mu.Unlock()
					return eventInspection{suppress: true, reason: "quarantined pending request verification"}
				}
				st.consumeRequestExtraHop(reqID, idx)
				p.mu.Unlock()
				return eventInspection{}
			}
			// Network.responseReceivedExtraInfo
			idx, ok := st.matchResponseExtraHop(reqID)
			if !ok {
				// Next-hop response ExtraInfo arrived before next Network.requestWillBeSent,
				// or ambiguous extra response ExtraInfo: quarantine without resetting active hop.
				st.queuePendingRequestEvent(reqID, method, params)
				p.mu.Unlock()
				return eventInspection{suppress: true, reason: "quarantined pending next-hop response verification"}
			}
			hopURL := st.requestHops[reqID][idx].url
			isRedir, bad := inspectResponseExtraInfoHeaders(params, hopURL, p.opts.Policy)
			if bad {
				st.setRequestSafety(reqID, reqDenied)
				p.mu.Unlock()
				return eventInspection{suppress: true, reason: "denied or malformed Network.responseReceivedExtraInfo"}
			}
			// Consume only the matched hop (validating against THAT hop's own URL) and
			// retire only that hop without resetting any already-verified subsequent hop.
			st.consumeResponseExtraHop(reqID, idx, isRedir)
			p.mu.Unlock()
			return eventInspection{}
		}
		if method == "Network.loadingFinished" || method == "Network.loadingFailed" {
			p.mu.Lock()
			_, _, live := p.isSessionLiveLocked(guard)
			if !live {
				p.mu.Unlock()
				return eventInspection{suppress: true, reason: "session no longer active"}
			}
			st := p.sessionState[sessionID]
			var safety requestSafety
			if st != nil {
				safety = st.requests[reqID]
				if safety != reqAllowed {
					// Terminal cleanup: drop any unresolved quarantined events for this requestId.
					st.dropPendingRequestEvents(reqID)
				}
			}
			p.mu.Unlock()
			if safety != reqAllowed && safety != reqRespAllowed {
				return eventInspection{suppress: true, reason: "unverified or denied requestId"}
			}
			return eventInspection{}
		}
		p.mu.RLock()
		_, _, live := p.isSessionLiveLocked(guard)
		st := p.sessionState[sessionID]
		var safety requestSafety
		if live && st != nil {
			safety = st.requests[reqID]
		}
		p.mu.RUnlock()
		if !live {
			return eventInspection{suppress: true, reason: "session no longer active"}
		}
		if method == "Network.dataReceived" {
			if safety != reqAllowed && safety != reqRespAllowed {
				return eventInspection{suppress: true, reason: "unverified or denied requestId"}
			}
			return eventInspection{}
		}
		if safety != reqAllowed {
			// Fail-closed: suppress both denied and unresolved network follow-up events.
			return eventInspection{suppress: true, reason: "unverified or denied requestId"}
		}
	}
	return eventInspection{}
}

func (p *Proxy) detachSilently(sessionID string) {
	ctx, cancel := context.WithTimeout(context.Background(), p.internalCallTimeout)
	defer cancel()
	_, _ = p.callInternal(ctx, "Target.detachFromTarget", map[string]any{"sessionId": sessionID}, "")
}

func (p *Proxy) disposeContextSilently(browserContextID string) {
	ctx, cancel := context.WithTimeout(context.Background(), p.internalCallTimeout)
	defer cancel()
	_, _ = p.callInternal(ctx, "Target.disposeBrowserContext", map[string]any{"browserContextId": browserContextID}, "")
}

func (p *Proxy) removeSessionOwnership(sid string, owner *downstreamClient) {
	p.mu.Lock()
	if p.sessionOwners[sid] == owner {
		delete(p.sessionOwners, sid)
	}
	delete(p.sessionTarget, sid)
	delete(p.sessionParent, sid)
	delete(p.sessionState, sid)
	p.mu.Unlock()

	owner.mu.Lock()
	delete(owner.sessions, sid)
	delete(owner.sessionAutoAttach, sid)
	owner.mu.Unlock()
}

// allUpstreamTargetsFilter instructs Chromium to expose both "tab" wrapper targets
// (used by Puppeteer / chrome-devtools-mcp) and normal page/worker/iframe targets.
var allUpstreamTargetsFilter = []targetFilterEntry{
	{Type: "browser", Exclude: true},
	{Type: "tab", Exclude: false},
	{},
}

func (p *Proxy) discoveringClientsLocked() []*downstreamClient {
	out := make([]*downstreamClient, 0, len(p.clients))
	for _, c := range p.clients {
		if c.mode != modeBrowser {
			continue
		}
		c.mu.Lock()
		d := c.discoverTargets
		c.mu.Unlock()
		if d {
			out = append(out, c)
		}
	}
	return out
}

func (p *Proxy) discoveringClientsForTypeLocked(targetType string) []*downstreamClient {
	out := make([]*downstreamClient, 0, len(p.clients))
	for _, c := range p.clients {
		if c.mode != modeBrowser {
			continue
		}
		c.mu.Lock()
		d := c.discoverTargets && matchesTargetFilter(c.discoverFilter, targetType)
		c.mu.Unlock()
		if d {
			out = append(out, c)
		}
	}
	return out
}

func (p *Proxy) upsertTarget(ti TargetInfo) {
	if ti.TargetID == "" {
		return
	}
	p.mu.Lock()
	allowed := p.checkTargetAllowedLocked(ti).Allowed
	p.targets[ti.TargetID] = ti
	p.visibleTarget[ti.TargetID] = allowed
	p.mu.Unlock()
}

func (p *Proxy) getTarget(targetID string) (TargetInfo, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	ti, ok := p.targets[targetID]
	return ti, ok
}

func (p *Proxy) fetchTargetInfo(ctx context.Context, targetID string) (TargetInfo, bool) {
	callCtx, cancel := context.WithTimeout(ctx, p.internalCallTimeout)
	defer cancel()
	resp, err := p.callInternal(callCtx, "Target.getTargetInfo", map[string]any{"targetId": targetID}, "")
	if err != nil || resp.Error != nil {
		return TargetInfo{}, false
	}
	var res struct {
		TargetInfo TargetInfo `json:"targetInfo"`
	}
	if err := json.Unmarshal(resp.Result, &res); err != nil || res.TargetInfo.TargetID == "" {
		return TargetInfo{}, false
	}
	p.upsertTarget(res.TargetInfo)
	return res.TargetInfo, true
}

func (p *Proxy) replaceTargetsSnapshot(raw json.RawMessage) error {
	trimmedRaw := bytes.TrimSpace(raw)
	if len(trimmedRaw) == 0 || trimmedRaw[0] != '{' {
		return fmt.Errorf("%w: Target.getTargets result must be a JSON object", ErrUpstreamInvalidProtocol)
	}
	var res struct {
		TargetInfos *json.RawMessage `json:"targetInfos"`
	}
	if err := json.Unmarshal(trimmedRaw, &res); err != nil {
		return fmt.Errorf("%w: invalid Target.getTargets result: %v", ErrUpstreamInvalidProtocol, err)
	}
	if res.TargetInfos == nil {
		return fmt.Errorf("%w: Target.getTargets response missing targetInfos array", ErrUpstreamInvalidProtocol)
	}
	trimmedInfos := bytes.TrimSpace(*res.TargetInfos)
	if len(trimmedInfos) == 0 || trimmedInfos[0] != '[' {
		return fmt.Errorf("%w: Target.getTargets targetInfos must be a JSON array", ErrUpstreamInvalidProtocol)
	}
	var infos []TargetInfo
	if err := json.Unmarshal(trimmedInfos, &infos); err != nil {
		return fmt.Errorf("%w: invalid Target.getTargets targetInfos: %v", ErrUpstreamInvalidProtocol, err)
	}
	freshTargets := make(map[string]TargetInfo, len(infos))
	freshVisible := make(map[string]bool, len(infos))
	p.mu.Lock()
	polSnap := p.opts.Policy.URLSnapshot()
	fullAccess := p.isFullAccessActiveLocked()
	for _, ti := range infos {
		if ti.TargetID == "" {
			continue
		}
		freshTargets[ti.TargetID] = ti
		freshVisible[ti.TargetID] = checkTargetAllowedWithSnapshot(polSnap, fullAccess, ti).Allowed
	}
	p.targets = freshTargets
	p.visibleTarget = freshVisible
	p.mu.Unlock()
	return nil
}

func (p *Proxy) ingestGetTargetsResult(raw json.RawMessage) error {
	var res struct {
		TargetInfos []TargetInfo `json:"targetInfos"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	p.mu.Lock()
	polSnap := p.opts.Policy.URLSnapshot()
	fullAccess := p.isFullAccessActiveLocked()
	for _, ti := range res.TargetInfos {
		if ti.TargetID == "" {
			continue
		}
		p.targets[ti.TargetID] = ti
		p.visibleTarget[ti.TargetID] = checkTargetAllowedWithSnapshot(polSnap, fullAccess, ti).Allowed
	}
	p.mu.Unlock()
	return nil
}

func (p *Proxy) filterGetTargetsResult(raw json.RawMessage) (json.RawMessage, error) {
	var res struct {
		TargetInfos []TargetInfo `json:"targetInfos"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	filtered := make([]TargetInfo, 0, len(res.TargetInfos))
	p.mu.Lock()
	polSnap := p.opts.Policy.URLSnapshot()
	fullAccess := p.isFullAccessActiveLocked()
	for _, ti := range res.TargetInfos {
		allowed := checkTargetAllowedWithSnapshot(polSnap, fullAccess, ti).Allowed
		if ti.TargetID != "" {
			p.targets[ti.TargetID] = ti
			p.visibleTarget[ti.TargetID] = allowed
		}
		if allowed {
			filtered = append(filtered, ti)
		}
	}
	p.mu.Unlock()
	return json.Marshal(struct {
		TargetInfos []TargetInfo `json:"targetInfos"`
	}{TargetInfos: filtered})
}

func (p *Proxy) deletePending(upID int64) {
	p.mu.Lock()
	delete(p.pending, upID)
	p.mu.Unlock()
}

func (p *Proxy) sendResult(c *downstreamClient, id json.RawMessage, sessionID string, result any) {
	if len(id) == 0 {
		return
	}
	if data, err := makeResultResponse(id, sessionID, result); err == nil {
		c.enqueue(data)
	}
}

func (p *Proxy) sendError(c *downstreamClient, id json.RawMessage, sessionID string, code int, message string) {
	if len(id) == 0 {
		return
	}
	if data, err := makeErrorResponse(id, sessionID, code, message); err == nil {
		c.enqueue(data)
	}
}

func (p *Proxy) sendTargetEvent(c *downstreamClient, method string, ti TargetInfo) {
	params, err := json.Marshal(struct {
		TargetInfo TargetInfo `json:"targetInfo"`
	}{TargetInfo: ti})
	if err != nil {
		return
	}
	data, err := json.Marshal(Message{
		Method: method,
		Params: params,
	})
	if err == nil {
		c.enqueue(data)
	}
}

func respSessionID(sessionID string, strip bool) string {
	if strip {
		return ""
	}
	return sessionID
}
