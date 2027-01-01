package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
)

const (
	// DefaultApprovalTimeout is the fail-closed wait timeout for a pending HITL approval.
	DefaultApprovalTimeout = 60 * time.Second
	// DefaultSiteGrantTTL is the duration of a scoped per-origin temporary approval grant.
	DefaultSiteGrantTTL = 15 * time.Minute
	// DefaultMaxPendingApprovals caps concurrent pending HITL approvals to prevent queue abuse.
	DefaultMaxPendingApprovals = 32
	// maxDecidedApprovalHistory bounds memory for single-decision atomicity checks (409 Conflict).
	maxDecidedApprovalHistory = 512
	// maxTrackedAITabs caps tracked AI-created tab targetIds.
	maxTrackedAITabs = 512
)

// ApprovalDecision represents an explicit user decision on a pending HITL approval.
type ApprovalDecision string

const (
	ApprovalAllowOnce    ApprovalDecision = "allow_once"
	ApprovalAllowSite15m ApprovalDecision = "allow_site_15m"
	ApprovalDeny         ApprovalDecision = "deny"
)

// Sentinel errors returned by approval decision operations.
var (
	ErrApprovalNotFound        = errors.New("approval not found")
	ErrApprovalAlreadyDecided  = errors.New("approval already decided")
	ErrApprovalExpired         = errors.New("approval expired")
	ErrInvalidApprovalDecision = errors.New("invalid approval decision")
	ErrSiteGrantNotAllowed     = errors.New("site grant requires a resolved allowed origin")
	ErrApprovalDeniedByPolicy  = errors.New("approval denied by active policy")
)

// ParseApprovalDecision strictly validates a decision string.
func ParseApprovalDecision(raw string) (ApprovalDecision, error) {
	switch ApprovalDecision(raw) {
	case ApprovalAllowOnce, ApprovalAllowSite15m, ApprovalDeny:
		return ApprovalDecision(raw), nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidApprovalDecision, raw)
	}
}

// PendingApproval is the metadata-only representation of a paused risky CDP request.
// It NEVER contains JS source, passwords, typed text, cookie values, paths, or query strings.
type PendingApproval struct {
	ID            string    `json:"id"`
	Origin        string    `json:"origin,omitempty"`
	Domain        string    `json:"domain"`
	ActionSummary string    `json:"action_summary"`
	Method        string    `json:"method"`
	Category      string    `json:"category"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	CanGrantSite  bool      `json:"can_grant_site"`
	DryRun        bool      `json:"dry_run,omitempty"`
}

// SiteGrant represents an active temporary 15-minute approval grant keyed strictly by canonical origin.
type SiteGrant struct {
	Origin    string    `json:"origin,omitempty"`
	Domain    string    `json:"domain"`
	GrantedAt time.Time `json:"granted_at"`
	ExpiresAt time.Time `json:"expires_at"`
	host      string
	id        uint64
}

// activeGrantRef identifies a specific issued site grant carried through writer dispatch
// so final pre-write checks can detect revocation, replacement, or expiry under contention.
type activeGrantRef struct {
	originKey string
	grantID   uint64
	expiresAt time.Time
}

// RiskyAction describes a classified high-risk CDP action requiring HITL approval in ask_risky mode.
type RiskyAction struct {
	Category      string
	ActionSummary string
}

// ClassifyRiskyAction classifies CDP requests that require 1-second HITL approval in ask_risky mode.
// Method matching is case-insensitive so alternate-case names cannot bypass gating.
// Read-only observation, non-sensitive navigation, screenshots, mouse moves/scrolls/releases,
// and keyUp events pass with zero prompts.
func ClassifyRiskyAction(method string, params json.RawMessage) (RiskyAction, bool) {
	switch strings.ToLower(strings.TrimSpace(method)) {
	// 1. Local file access / upload
	case "dom.setfileinputfiles", "page.setinterceptfilechooserdialog":
		return RiskyAction{
			Category:      "file_access",
			ActionSummary: "Upload local file",
		}, true

	// 2. Downloads, browser permissions & cookies
	case "browser.setdownloadbehavior", "page.setdownloadbehavior":
		return RiskyAction{
			Category:      "downloads",
			ActionSummary: "Change download settings",
		}, true

	case "browser.grantpermissions", "browser.resetpermissions", "browser.setpermission":
		return RiskyAction{
			Category:      "permissions",
			ActionSummary: "Grant browser permission",
		}, true

	case "network.setcookie", "network.setcookies", "network.deletecookies", "network.clearbrowsercookies",
		"storage.setcookies", "storage.clearcookies", "storage.cleardatafororigin", "storage.cleardataforstoragekey":
		return RiskyAction{
			Category:      "cookies",
			ActionSummary: "Modify browser cookies",
		}, true

	case "emulation.setgeolocationoverride":
		return RiskyAction{
			Category:      "permissions",
			ActionSummary: "Override location",
		}, true

	// 3. Script execution & destructive input
	case "page.addscripttoevaluateonnewdocument":
		if isReadOnlyNoOpUtilityWorldInit(params) {
			return RiskyAction{}, false
		}
		return RiskyAction{
			Category:      "script",
			ActionSummary: "Inject startup script",
		}, true

	case "page.addscripttoevaluateonload":
		return RiskyAction{
			Category:      "script",
			ActionSummary: "Inject startup script",
		}, true

	case "runtime.evaluate", "runtime.callfunctionon", "runtime.runscript", "runtime.compilescript":
		return RiskyAction{
			Category:      "script",
			ActionSummary: "Run JavaScript on page",
		}, true

	case "input.dispatchmouseevent":
		if strings.EqualFold(extractStringField(params, "type"), "mousePressed") {
			return RiskyAction{
				Category:      "input",
				ActionSummary: "Click or type on page",
			}, true
		}
		return RiskyAction{}, false

	case "input.dispatchkeyevent":
		switch strings.ToLower(extractStringField(params, "type")) {
		case "keydown", "rawkeydown", "char":
			return RiskyAction{
				Category:      "input",
				ActionSummary: "Click or type on page",
			}, true
		default:
			return RiskyAction{}, false
		}

	case "input.inserttext", "input.imesetcomposition":
		return RiskyAction{
			Category:      "input",
			ActionSummary: "Click or type on page",
		}, true

	case "input.dispatchtouchevent":
		if strings.EqualFold(extractStringField(params, "type"), "touchStart") {
			return RiskyAction{
				Category:      "input",
				ActionSummary: "Click or type on page",
			}, true
		}
		return RiskyAction{}, false

	default:
		return RiskyAction{}, false
	}
}

// canonicalOrigin normalizes a network URL into its canonical scheme://host:port origin key,
// human-friendly display label (omitting :443 on https, showing http:// or :port when non-default),
// and bare normalized host. Never includes paths, query strings, fragments, or credentials.
func canonicalOrigin(rawURL string) (originKey string, displayLabel string, host string, ok bool) {
	if strings.TrimSpace(rawURL) == "" {
		return "", "", "", false
	}
	cu := policy.ParseCanonicalURL(rawURL)
	if cu.Kind != policy.URLKindNetwork || cu.Host == "" || cu.EffectivePort <= 0 || cu.EffectivePort > 65535 {
		return "", "", "", false
	}
	if strings.Contains(cu.Host, "*") {
		return "", "", "", false
	}
	cleanHost := audit.SanitizeHost(cu.Host)
	if cleanHost == "" || cleanHost != cu.Host {
		return "", "", "", false
	}
	hostPart := cleanHost
	if strings.Contains(cleanHost, ":") {
		hostPart = "[" + cleanHost + "]"
	}
	originKey = fmt.Sprintf("%s://%s:%d", cu.Scheme, hostPart, cu.EffectivePort)

	switch {
	case cu.Scheme == "https" && cu.EffectivePort == 443:
		displayLabel = cleanHost
	case cu.Scheme == "https":
		displayLabel = fmt.Sprintf("%s:%d", hostPart, cu.EffectivePort)
	case cu.Scheme == "http" && cu.EffectivePort == 80:
		displayLabel = fmt.Sprintf("http://%s", hostPart)
	default:
		displayLabel = originKey
	}
	return originKey, displayLabel, cleanHost, true
}

// FormatOriginLabel validates raw as a canonical network origin and returns its
// canonical origin key ("scheme://host:port") and safe human-friendly display label
// that preserves non-https schemes and non-default ports (never paths, queries, or credentials).
func FormatOriginLabel(raw string) (originKey string, displayLabel string, ok bool) {
	orig, disp, _, valid := canonicalOrigin(raw)
	return orig, disp, valid
}

// isBrowserOrExplicitOriginMethod reports whether a method targets either browser-global state
// or explicit origin/url/domain parameters rather than implicitly inheriting a page tab's origin.
func isBrowserOrExplicitOriginMethod(method string) bool {
	lm := strings.ToLower(strings.TrimSpace(method))
	if strings.HasPrefix(lm, "browser.") {
		return true
	}
	switch lm {
	case "network.setcookie", "network.setcookies", "network.deletecookies", "network.clearbrowsercookies",
		"storage.setcookies", "storage.clearcookies", "storage.cleardatafororigin", "storage.cleardataforstoragekey":
		return true
	default:
		return false
	}
}

type approvalScope struct {
	originKey    string // canonical scheme://host:port (strict grant key)
	displayLabel string // human-friendly host / http://host / host:port
	host         string // bare lowercase hostname (for metadata-only audit log)
	canGrantSite bool
}

// resolveApprovalScope resolves the strict origin key and display label for a risky CDP action.
// Browser-global or explicit-origin methods NEVER silently inherit an unrelated page tab's origin.
func resolveApprovalScope(method, currentURL, destURL string, extraURLs []string) approvalScope {
	if len(extraURLs) > 0 {
		firstOrigin := ""
		firstDisplay := ""
		firstHost := ""
		allSame := true
		for _, raw := range extraURLs {
			orig, disp, host, ok := canonicalOrigin(raw)
			if !ok {
				return approvalScope{}
			}
			if firstOrigin == "" {
				firstOrigin = orig
				firstDisplay = disp
				firstHost = host
			} else if orig != firstOrigin {
				allSame = false
			}
		}
		if allSame && firstOrigin != "" {
			return approvalScope{
				originKey:    firstOrigin,
				displayLabel: firstDisplay,
				host:         firstHost,
				canGrantSite: true,
			}
		}
		return approvalScope{
			displayLabel: "",
			host:         firstHost,
			canGrantSite: false,
		}
	}

	if isBrowserOrExplicitOriginMethod(method) {
		return approvalScope{}
	}

	if orig, disp, host, ok := canonicalOrigin(destURL); ok {
		return approvalScope{
			originKey:    orig,
			displayLabel: disp,
			host:         host,
			canGrantSite: true,
		}
	}
	if orig, disp, host, ok := canonicalOrigin(currentURL); ok {
		return approvalScope{
			originKey:    orig,
			displayLabel: disp,
			host:         host,
			canGrantSite: true,
		}
	}
	return approvalScope{}
}

type approvalOutcome struct {
	allowed   bool
	event     string
	reason    string
	replySent bool
}

type pendingApprovalEntry struct {
	info               PendingApproval
	originKey          string // canonical scheme://host:port for site grant matching
	boundTargetOrigin  string // canonical scheme://host:port of target tab captured at enqueue time (TOCTOU guard)
	host               string
	client             *downstreamClient
	clientID           string
	origID             json.RawMessage
	stripSessionOnResp bool
	targetID           string
	sessionID          string
	currentURL         string
	destURL            string
	extraURLs          []string
	resultCh           chan approvalOutcome
}

type approvalManager struct {
	timeout    time.Duration
	grantTTL   time.Duration
	maxPending int
	nowFn      func() time.Time
	onChange   func()

	mu           sync.Mutex
	nextID       uint64
	nextGrantID  uint64
	pending      map[string]*pendingApprovalEntry
	pendingOrder []string
	decided      map[string]struct{}
	decidedOrder []string
	grants       map[string]SiteGrant // keyed strictly by canonical origin (scheme://host:port)
}

func newApprovalManager(timeout, grantTTL time.Duration, maxPending int, clock func() time.Time, onChange func()) *approvalManager {
	if timeout <= 0 {
		timeout = DefaultApprovalTimeout
	}
	if grantTTL <= 0 {
		grantTTL = DefaultSiteGrantTTL
	}
	if maxPending <= 0 {
		maxPending = DefaultMaxPendingApprovals
	}
	if clock == nil {
		clock = time.Now
	}
	return &approvalManager{
		timeout:    timeout,
		grantTTL:   grantTTL,
		maxPending: maxPending,
		nowFn:      clock,
		onChange:   onChange,
		pending:    make(map[string]*pendingApprovalEntry),
		decided:    make(map[string]struct{}),
		grants:     make(map[string]SiteGrant),
	}
}

func (m *approvalManager) notifyChange() {
	if m.onChange != nil {
		m.onChange()
	}
}

func (m *approvalManager) pruneExpiredGrantsLocked(now time.Time) bool {
	changed := false
	for originKey, g := range m.grants {
		if !now.Before(g.ExpiresAt) {
			delete(m.grants, originKey)
			changed = true
		}
	}
	return changed
}

func (m *approvalManager) pruneExpiredPendingLocked(now time.Time) bool {
	changed := false
	remaining := m.pendingOrder[:0]
	for _, id := range m.pendingOrder {
		entry, ok := m.pending[id]
		if !ok {
			continue
		}
		if !now.Before(entry.info.ExpiresAt) {
			delete(m.pending, id)
			m.recordDecidedLocked(id)
			entry.resultCh <- approvalOutcome{
				allowed: false,
				event:   "timed_out",
				reason:  "timed_out",
			}
			changed = true
			continue
		}
		remaining = append(remaining, id)
	}
	m.pendingOrder = remaining
	return changed
}

func (m *approvalManager) recordDecidedLocked(id string) {
	if _, exists := m.decided[id]; exists {
		return
	}
	m.decided[id] = struct{}{}
	m.decidedOrder = append(m.decidedOrder, id)
	for len(m.decidedOrder) > maxDecidedApprovalHistory {
		oldest := m.decidedOrder[0]
		m.decidedOrder = m.decidedOrder[1:]
		delete(m.decided, oldest)
	}
}

func (m *approvalManager) removePendingLocked(id string) {
	delete(m.pending, id)
	for i, pid := range m.pendingOrder {
		if pid == id {
			m.pendingOrder = append(m.pendingOrder[:i], m.pendingOrder[i+1:]...)
			break
		}
	}
}

func (m *approvalManager) ActiveGrant(originKey string) (activeGrantRef, bool) {
	if originKey == "" {
		return activeGrantRef{}, false
	}
	m.mu.Lock()
	now := m.nowFn().UTC()
	changed := m.pruneExpiredGrantsLocked(now)
	g, ok := m.grants[originKey]
	var ref activeGrantRef
	active := ok && now.Before(g.ExpiresAt)
	if active {
		ref = activeGrantRef{
			originKey: originKey,
			grantID:   g.id,
			expiresAt: g.ExpiresAt,
		}
	}
	m.mu.Unlock()
	if changed {
		m.notifyChange()
	}
	return ref, active
}

func (m *approvalManager) HasActiveGrant(originKey string) bool {
	_, active := m.ActiveGrant(originKey)
	return active
}

// VerifyActiveGrant rechecks under m.mu that the exact grant identity in ref is still live
// (neither revoked, replaced, nor expired). Callers that hold external locks MUST invoke
// notifyChange() only after releasing those locks when expiredPruned is true.
func (m *approvalManager) VerifyActiveGrant(ref activeGrantRef) (ok bool, reason string, expiredPruned bool) {
	if ref.originKey == "" || ref.grantID == 0 {
		return false, "site_grant_invalid", false
	}
	m.mu.Lock()
	now := m.nowFn().UTC()
	g, exists := m.grants[ref.originKey]
	if !exists || g.id != ref.grantID {
		m.mu.Unlock()
		return false, "site_grant_revoked", false
	}
	if !now.Before(g.ExpiresAt) || (!ref.expiresAt.IsZero() && !now.Before(ref.expiresAt)) {
		delete(m.grants, ref.originKey)
		m.mu.Unlock()
		return false, "site_grant_expired", true
	}
	m.mu.Unlock()
	return true, "", false
}

func (m *approvalManager) Enqueue(entry *pendingApprovalEntry) (PendingApproval, bool) {
	m.mu.Lock()
	now := m.nowFn().UTC()
	m.pruneExpiredGrantsLocked(now)
	m.pruneExpiredPendingLocked(now)
	if len(m.pending) >= m.maxPending {
		m.mu.Unlock()
		return PendingApproval{}, false
	}
	m.nextID++
	id := fmt.Sprintf("apr_%d", m.nextID)
	entry.info.ID = id
	entry.info.CreatedAt = now
	entry.info.ExpiresAt = now.Add(m.timeout)
	entry.resultCh = make(chan approvalOutcome, 1)
	m.pending[id] = entry
	m.pendingOrder = append(m.pendingOrder, id)
	info := entry.info
	m.mu.Unlock()

	m.notifyChange()
	return info, true
}

func isOriginAllowedForGrant(pol *policy.Engine, originKey string) bool {
	if pol == nil || originKey == "" {
		return false
	}
	if strings.Contains(originKey, "*") {
		return false
	}
	probeURL := originKey + "/"
	return pol.CheckURL(probeURL).Allowed && !pol.IsReadOnlyURL(probeURL)
}

func (m *approvalManager) Decide(id string, decision ApprovalDecision, pol *policy.Engine) error {
	validDecision, err := ParseApprovalDecision(string(decision))
	if err != nil {
		return err
	}

	m.mu.Lock()
	now := m.nowFn().UTC()
	m.pruneExpiredGrantsLocked(now)

	entry, ok := m.pending[id]
	if !ok {
		_, wasDecided := m.decided[id]
		m.mu.Unlock()
		if wasDecided {
			return ErrApprovalAlreadyDecided
		}
		return ErrApprovalNotFound
	}

	// Enforce absolute deadline under lock so late decisions after expiry are strictly rejected.
	if !now.Before(entry.info.ExpiresAt) {
		m.removePendingLocked(id)
		m.recordDecidedLocked(id)
		entry.resultCh <- approvalOutcome{
			allowed: false,
			event:   "timed_out",
			reason:  "timed_out",
		}
		m.mu.Unlock()
		m.notifyChange()
		return ErrApprovalExpired
	}

	if validDecision == ApprovalAllowSite15m {
		if !entry.info.CanGrantSite || entry.originKey == "" {
			m.mu.Unlock()
			return ErrSiteGrantNotAllowed
		}
		if pol != nil && !isOriginAllowedForGrant(pol, entry.originKey) {
			m.removePendingLocked(id)
			m.recordDecidedLocked(id)
			entry.resultCh <- approvalOutcome{
				allowed: false,
				event:   "denied",
				reason:  "denied_by_policy",
			}
			m.mu.Unlock()
			m.notifyChange()
			return ErrApprovalDeniedByPolicy
		}
	}

	if (validDecision == ApprovalAllowOnce || validDecision == ApprovalAllowSite15m) && pol != nil {
		if pol.Mode() == policy.ModeLookOnly ||
			!pol.CheckMethod(entry.info.Method, entry.currentURL, entry.destURL, entry.extraURLs...).Allowed {
			m.removePendingLocked(id)
			m.recordDecidedLocked(id)
			entry.resultCh <- approvalOutcome{
				allowed: false,
				event:   "denied",
				reason:  "denied_by_policy",
			}
			m.mu.Unlock()
			m.notifyChange()
			return ErrApprovalDeniedByPolicy
		}
	}

	// Re-read the clock under m.mu right at decision commit so a decision racing past expiry
	// can never commit an approval or leave behind a live 15m site grant.
	commitNow := m.nowFn().UTC()
	if !commitNow.Before(entry.info.ExpiresAt) {
		m.removePendingLocked(id)
		m.recordDecidedLocked(id)
		entry.resultCh <- approvalOutcome{
			allowed: false,
			event:   "timed_out",
			reason:  "timed_out",
		}
		m.mu.Unlock()
		m.notifyChange()
		return ErrApprovalExpired
	}

	m.removePendingLocked(id)
	m.recordDecidedLocked(id)

	var outcome approvalOutcome
	switch validDecision {
	case ApprovalAllowOnce:
		outcome = approvalOutcome{
			allowed: true,
			event:   "approved_once",
			reason:  "approved_once",
		}
	case ApprovalAllowSite15m:
		m.nextGrantID++
		m.grants[entry.originKey] = SiteGrant{
			Origin:    entry.originKey,
			Domain:    entry.info.Domain,
			GrantedAt: commitNow,
			ExpiresAt: commitNow.Add(m.grantTTL),
			host:      entry.host,
			id:        m.nextGrantID,
		}
		outcome = approvalOutcome{
			allowed: true,
			event:   "approved_site_ttl",
			reason:  "approved_site_ttl",
		}
	case ApprovalDeny:
		outcome = approvalOutcome{
			allowed: false,
			event:   "denied",
			reason:  "denied_by_user",
		}
	}
	entry.resultCh <- outcome
	m.mu.Unlock()

	m.notifyChange()
	return nil
}

// CancelEntry removes an undecided pending entry (for timeout, client disconnect, or ctx cancel).
// Returns true only if this call atomically claimed and removed the pending entry.
func (m *approvalManager) CancelEntry(id string) bool {
	m.mu.Lock()
	if _, ok := m.pending[id]; !ok {
		m.mu.Unlock()
		return false
	}
	m.removePendingLocked(id)
	m.recordDecidedLocked(id)
	m.mu.Unlock()

	m.notifyChange()
	return true
}

// DenyAllAndClearGrants atomically denies all pending approvals and clears all active 15m site grants.
// If markReplySent is true, the caller is responsible for sending the -32003 JSON-RPC error directly
// to each returned entry's client before tearing down sockets.
func (m *approvalManager) DenyAllAndClearGrants(reason string, markReplySent bool) []*pendingApprovalEntry {
	if reason == "" {
		reason = "kill_switch_engaged"
	}
	m.mu.Lock()
	cancelled := make([]*pendingApprovalEntry, 0, len(m.pendingOrder))
	hadGrants := len(m.grants) > 0
	for _, id := range m.pendingOrder {
		if entry, ok := m.pending[id]; ok {
			m.recordDecidedLocked(id)
			cancelled = append(cancelled, entry)
			entry.resultCh <- approvalOutcome{
				allowed:   false,
				event:     "denied",
				reason:    reason,
				replySent: markReplySent,
			}
		}
	}
	m.pending = make(map[string]*pendingApprovalEntry)
	m.pendingOrder = nil
	m.grants = make(map[string]SiteGrant)
	m.mu.Unlock()

	if len(cancelled) > 0 || hadGrants {
		m.notifyChange()
	}
	return cancelled
}

// CancelPendingOnOriginChange immediately denies any pending approval bound to targetID
// whose captured origin no longer matches liveOrigin (prevents navigation TOCTOU).
func (m *approvalManager) CancelPendingOnOriginChange(targetID, liveOrigin string) int {
	if targetID == "" {
		return 0
	}
	m.mu.Lock()
	cancelled := 0
	remaining := m.pendingOrder[:0]
	for _, id := range m.pendingOrder {
		entry, ok := m.pending[id]
		if !ok {
			continue
		}
		if entry.targetID == targetID && entry.boundTargetOrigin != "" && entry.boundTargetOrigin != liveOrigin {
			delete(m.pending, id)
			m.recordDecidedLocked(id)
			entry.resultCh <- approvalOutcome{
				allowed: false,
				event:   "denied",
				reason:  "target_origin_changed",
			}
			cancelled++
			continue
		}
		remaining = append(remaining, id)
	}
	m.pendingOrder = remaining
	m.mu.Unlock()

	if cancelled > 0 {
		m.notifyChange()
	}
	return cancelled
}

// RevokeForTargetOrSession immediately denies all pending approvals bound to targetID or sessionIDs
// and purges any active 15m site grants matching the affected origin(s) or host(s).
func (m *approvalManager) RevokeForTargetOrSession(targetID string, sessionIDs map[string]bool, originKeys []string, hosts []string, reason string) {
	if reason == "" {
		reason = "session_revoked"
	}
	originSet := make(map[string]struct{}, len(originKeys))
	for _, o := range originKeys {
		if o != "" {
			originSet[o] = struct{}{}
		}
	}
	hostSet := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		if h != "" {
			hostSet[h] = struct{}{}
		}
	}

	m.mu.Lock()
	changed := false

	for okKey, g := range m.grants {
		if _, matchOrigin := originSet[okKey]; matchOrigin {
			delete(m.grants, okKey)
			changed = true
			continue
		}
		if g.host != "" {
			if _, matchHost := hostSet[g.host]; matchHost {
				delete(m.grants, okKey)
				changed = true
			}
		}
	}

	remaining := m.pendingOrder[:0]
	for _, id := range m.pendingOrder {
		entry, ok := m.pending[id]
		if !ok {
			continue
		}
		shouldDeny := (targetID != "" && entry.targetID == targetID) ||
			(entry.sessionID != "" && sessionIDs[entry.sessionID])
		if !shouldDeny && entry.originKey != "" {
			_, shouldDeny = originSet[entry.originKey]
		}
		if shouldDeny {
			delete(m.pending, id)
			m.recordDecidedLocked(id)
			entry.resultCh <- approvalOutcome{
				allowed: false,
				event:   "denied",
				reason:  reason,
			}
			changed = true
			continue
		}
		remaining = append(remaining, id)
	}
	m.pendingOrder = remaining
	m.mu.Unlock()

	if changed {
		m.notifyChange()
	}
}

// ReconcilePolicy purges any active site grants for newly denied/read-only origins
// and immediately denies any pending approvals invalidated by the updated policy or mode.
func (m *approvalManager) ReconcilePolicy(pol *policy.Engine) {
	if pol == nil {
		return
	}
	mode := pol.Mode()

	m.mu.Lock()
	now := m.nowFn().UTC()
	changed := m.pruneExpiredGrantsLocked(now)
	if m.pruneExpiredPendingLocked(now) {
		changed = true
	}

	for originKey := range m.grants {
		if !isOriginAllowedForGrant(pol, originKey) {
			delete(m.grants, originKey)
			changed = true
		}
	}

	remainingOrder := make([]string, 0, len(m.pendingOrder))
	for _, id := range m.pendingOrder {
		entry, ok := m.pending[id]
		if !ok {
			continue
		}
		denyReason := ""
		if mode == policy.ModeLookOnly {
			denyReason = "mode_changed_to_look_only"
		} else if entry.originKey != "" && !isOriginAllowedForGrant(pol, entry.originKey) {
			denyReason = "denied_by_policy_reload"
		} else if !pol.CheckMethod(entry.info.Method, entry.currentURL, entry.destURL, entry.extraURLs...).Allowed {
			denyReason = "denied_by_policy_reload"
		}
		if denyReason != "" {
			delete(m.pending, id)
			m.recordDecidedLocked(id)
			entry.resultCh <- approvalOutcome{
				allowed: false,
				event:   "denied",
				reason:  denyReason,
			}
			changed = true
			continue
		}
		remainingOrder = append(remainingOrder, id)
	}
	m.pendingOrder = remainingOrder
	m.mu.Unlock()

	if changed {
		m.notifyChange()
	}
}

// ClearGrants revokes a specific canonical origin, display label, bare hostname,
// or all active site grants when target is empty.
func (m *approvalManager) ClearGrants(target string) int {
	clean := strings.TrimSpace(target)

	m.mu.Lock()
	now := m.nowFn().UTC()
	m.pruneExpiredGrantsLocked(now)
	cleared := 0
	if clean == "" {
		cleared = len(m.grants)
		m.grants = make(map[string]SiteGrant)
	} else if orig, _, _, ok := canonicalOrigin(clean); ok {
		if _, exists := m.grants[orig]; exists {
			delete(m.grants, orig)
			cleared = 1
		}
	} else {
		normHost := strings.ToLower(strings.TrimRight(clean, "."))
		for origKey, g := range m.grants {
			if origKey == clean || strings.EqualFold(g.Domain, clean) || g.host == normHost {
				delete(m.grants, origKey)
				cleared++
			}
		}
	}
	m.mu.Unlock()

	if cleared > 0 {
		m.notifyChange()
	}
	return cleared
}

// Snapshot returns non-nil slices of currently pending approvals (FIFO) and active site grants (sorted).
func (m *approvalManager) Snapshot() ([]PendingApproval, []SiteGrant) {
	m.mu.Lock()
	now := m.nowFn().UTC()
	changed := m.pruneExpiredGrantsLocked(now)
	if m.pruneExpiredPendingLocked(now) {
		changed = true
	}

	pending := make([]PendingApproval, 0, len(m.pendingOrder))
	for _, id := range m.pendingOrder {
		if entry, ok := m.pending[id]; ok {
			pending = append(pending, entry.info)
		}
	}

	grants := make([]SiteGrant, 0, len(m.grants))
	for _, g := range m.grants {
		grants = append(grants, g)
	}
	m.mu.Unlock()

	if changed {
		m.notifyChange()
	}

	sort.Slice(grants, func(i, j int) bool {
		if grants[i].Domain != grants[j].Domain {
			return grants[i].Domain < grants[j].Domain
		}
		return grants[i].Origin < grants[j].Origin
	})
	return pending, grants
}
