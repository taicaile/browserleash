package proxy

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
)

// ErrPolicyBlocked is returned by internal pre-write checks when lock state, active policy,
// or Temporary Full Access generation fencing denies a command right before upstream dispatch.
var ErrPolicyBlocked = errors.New("blocked by active policy")

// FullAccessState describes the live server-enforced Temporary Full Access window.
// Temporary Full Access is strictly in-memory (NEVER persisted to policy.yaml) and
// automatically reverts to PreviousMode when the Go server-side hard timer expires.
type FullAccessState struct {
	UntilQuit        bool        `json:"until_quit,omitempty"`
	Active           bool        `json:"active"`
	ExpiresAt        time.Time   `json:"expires_at,omitzero"`
	RemainingSeconds int         `json:"remaining_seconds"`
	DurationMinutes  int         `json:"duration_minutes,omitempty"`
	PreviousMode     policy.Mode `json:"previous_mode,omitempty"`
}

// ValidFullAccessMinutes reports whether m is one of the allowed Timed Full Access presets (5, 15, or 30 minutes).
func ValidFullAccessMinutes(m int) bool {
	return m == 5 || m == 15 || m == 30
}

func (p *Proxy) now() time.Time {
	if p.opts.Clock != nil {
		return p.opts.Clock().UTC()
	}
	return time.Now().UTC()
}

// An active generation without a deadline belongs to the current desktop process.
func (p *Proxy) fullAccessExpiredLocked() bool {
	return !p.fullAccessExpiresAt.IsZero() && !p.now().Before(p.fullAccessExpiresAt)
}

// isFullAccessActiveLocked reports whether Temporary Full Access is currently active,
// unexpired, and still bound to the live upstream Chrome connection generation.
// Caller must hold p.mu (RLock or Lock).
func (p *Proxy) isFullAccessActiveLocked() bool {
	if !p.fullAccessActive {
		return false
	}
	if !p.upstreamConnected || p.fullAccessUpstreamGen != p.upstreamGen {
		return false
	}
	return !p.fullAccessExpiredLocked()
}

// isFullAccessGenActiveLocked reports whether the exact full-access authorization generation
// captured when a request entered evaluation is still active and valid right before dispatch.
// Caller must hold p.mu (RLock or Lock).
func (p *Proxy) isFullAccessGenActiveLocked(gen uint64) bool {
	return gen != 0 && p.isFullAccessActiveLocked() && p.fullAccessGen == gen
}

// fullAccessActiveGen returns the current non-zero authorization generation if Temporary Full Access
// is active and unexpired; otherwise returns 0 (synchronously reconciling expiry if elapsed).
func (p *Proxy) fullAccessActiveGen() uint64 {
	p.mu.RLock()
	active := p.fullAccessActive
	expired := p.fullAccessExpiredLocked()
	gen := p.fullAccessGen
	connMatch := p.upstreamConnected && p.fullAccessUpstreamGen == p.upstreamGen
	p.mu.RUnlock()
	if !active || !connMatch {
		return 0
	}
	if expired {
		p.expireFullAccess(gen)
		return 0
	}
	return gen
}

// expireFullAccessIfElapsedSync synchronously expires and reconciles Temporary Full Access
// if the live/simulated clock has reached or passed fullAccessExpiresAt. This ensures zero
// post-deadline leakage even before the Go timer goroutine is scheduled (e.g. -cpu=1).
func (p *Proxy) expireFullAccessIfElapsedSync() bool {
	p.mu.RLock()
	expired := p.fullAccessActive &&
		p.upstreamConnected &&
		p.fullAccessUpstreamGen == p.upstreamGen &&
		p.fullAccessExpiredLocked()
	gen := p.fullAccessGen
	p.mu.RUnlock()
	if !expired {
		return false
	}
	return p.stopFullAccess(gen, "full_access_expired", true)
}

// IsFullAccessActive reports whether Temporary Full Access is currently active.
// If the expiry deadline has elapsed, it fails closed immediately (returns false)
// and synchronously reconciles expiry cleanup.
func (p *Proxy) IsFullAccessActive() bool {
	return p.fullAccessActiveGen() != 0
}

// FullAccessActiveGen returns the current non-zero authorization generation if Temporary Full Access
// is active and unexpired; otherwise returns 0 (synchronously reconciling expiry if elapsed).
func (p *Proxy) FullAccessActiveGen() uint64 {
	return p.fullAccessActiveGen()
}

// FullAccessState returns a point-in-time snapshot of Temporary Full Access state.
func (p *Proxy) FullAccessState() FullAccessState {
	p.mu.RLock()
	st, expiredGen := p.fullAccessStateLocked()
	p.mu.RUnlock()
	if expiredGen != 0 {
		p.expireFullAccess(expiredGen)
	}
	return st
}

func (p *Proxy) fullAccessStateLocked() (FullAccessState, uint64) {
	if !p.fullAccessActive {
		return FullAccessState{}, 0
	}
	if !p.upstreamConnected || p.fullAccessUpstreamGen != p.upstreamGen {
		return FullAccessState{}, 0
	}
	if p.fullAccessExpiresAt.IsZero() {
		return FullAccessState{Active: true, UntilQuit: true, PreviousMode: p.fullAccessPrevMode}, 0
	}
	rem := p.fullAccessExpiresAt.Sub(p.now())
	if rem <= 0 {
		return FullAccessState{}, p.fullAccessGen
	}
	remSec := int(math.Ceil(rem.Seconds()))
	if remSec < 1 {
		remSec = 1
	}
	return FullAccessState{
		Active:           true,
		ExpiresAt:        p.fullAccessExpiresAt,
		RemainingSeconds: remSec,
		DurationMinutes:  p.fullAccessDurationMin,
		PreviousMode:     p.fullAccessPrevMode,
	}, 0
}

// EnableFullAccess activates Temporary Full Access for 5, 15, or 30 minutes with a
// server-side Go hard timer that automatically restores the prior safe protection mode.
// Temporary Full Access is strictly in-memory and NEVER persisted to policy.yaml.
func (p *Proxy) EnableFullAccess(durationMinutes int) (FullAccessState, error) {
	if !ValidFullAccessMinutes(durationMinutes) {
		return FullAccessState{}, fmt.Errorf("duration must be 5, 15, or 30 minutes (got %d)", durationMinutes)
	}
	return p.enableFullAccessDuration(time.Duration(durationMinutes)*time.Minute, durationMinutes)
}

func (p *Proxy) enableFullAccessDuration(dur time.Duration, durationLabelMin int) (FullAccessState, error) {
	if dur <= 0 || dur > 30*time.Minute {
		return FullAccessState{}, errors.New("temporary full access duration must be between 1ms and 30m")
	}
	return p.startFullAccess(dur, durationLabelMin)
}

// EnableFullAccessUntilQuit is only exposed by the desktop owner of this proxy.
// The timed API still rejects zero, missing and unsupported durations.
func (p *Proxy) EnableFullAccessUntilQuit() (FullAccessState, error) {
	return p.startFullAccess(0, 0)
}

func (p *Proxy) startFullAccess(dur time.Duration, durationLabelMin int) (FullAccessState, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return FullAccessState{}, errors.New("proxy is closed")
	}
	if p.locked {
		p.mu.Unlock()
		return FullAccessState{}, errors.New("resume guard before enabling temporary full access")
	}
	if !p.upstreamConnected {
		p.mu.Unlock()
		return FullAccessState{}, errors.New("connect browser before enabling temporary full access")
	}

	prevMode := p.opts.Policy.Mode()
	if prevMode == "" {
		prevMode = policy.ModeAskRisky
	}

	var expiresAt time.Time
	if dur > 0 {
		expiresAt = p.now().Add(dur)
	}
	p.fullAccessGen++
	gen := p.fullAccessGen
	if p.fullAccessTimer != nil {
		p.fullAccessTimer.Stop()
	}
	p.fullAccessActive = true
	p.fullAccessExpiresAt = expiresAt
	p.fullAccessDurationMin = durationLabelMin
	p.fullAccessPrevMode = prevMode
	p.fullAccessUpstreamGen = p.upstreamGen
	p.fullAccessTimer = nil
	if dur > 0 {
		p.fullAccessTimer = time.AfterFunc(dur, func() { p.expireFullAccess(gen) })
	}
	st, _ := p.fullAccessStateLocked()
	newlyDenied, newlyAllowed, upGen := p.reconcilePolicyLocked()
	p.mu.Unlock()

	// Clear any pending HITL prompts since full access temporarily bypasses approval prompts.
	p.approvals.DenyAllAndClearGrants("full_access_enabled", false)
	// Announce newly visible web pages (while browser_ui and chrome-extension:// stay isolated).
	p.finishReconcilePolicy(newlyDenied, newlyAllowed, upGen)

	reason := fmt.Sprintf("full_access_enabled=%dm", durationLabelMin)
	if durationLabelMin <= 0 {
		reason = "full_access_enabled=until_quit"
	}
	p.opts.Audit.Record(audit.Entry{
		ClientID: "control",
		Method:   "control_full_access_enable",
		Decision: audit.DecisionIntercept,
		Reason:   reason,
	})
	p.notifyStateChange()
	return st, nil
}

// DisableFullAccess immediately terminates Temporary Full Access, stops its hard timer,
// restores the prior safe protection mode (defaulting to ask_risky), revokes active
// sessions on newly-hidden sensitive sites, and records an audit event.
func (p *Proxy) DisableFullAccess(reason string) bool {
	if strings.TrimSpace(reason) == "" {
		reason = "manual_end"
	}
	return p.stopFullAccess(0, reason, false)
}

func (p *Proxy) expireFullAccess(expectedGen uint64) {
	p.stopFullAccess(expectedGen, "full_access_expired", true)
}

// SetProtectionMode atomically updates the base protection mode and terminates any active
// Temporary Full Access window under p.mu so concurrent Pause/Resume/expiry paths can never
// overwrite the user's chosen mode with a stale prior value.
func (p *Proxy) SetProtectionMode(targetMode policy.Mode) (policy.Mode, bool, policy.Mode, error) {
	p.mu.Lock()
	activeMode, err := p.opts.Policy.SetMode(targetMode)
	if err != nil {
		p.mu.Unlock()
		return "", false, "", err
	}
	wasFA, prevMode := p.disableFullAccessLocked()
	closed := p.closed
	var newlyDenied, newlyAllowed []TargetInfo
	var upGen uint64
	if !closed {
		newlyDenied, newlyAllowed, upGen = p.reconcilePolicyLocked()
	}
	p.mu.Unlock()

	if !closed {
		p.finishReconcilePolicy(newlyDenied, newlyAllowed, upGen)
	}
	if wasFA {
		p.opts.Audit.Record(audit.Entry{
			ClientID: "control",
			Method:   "control_full_access_disable",
			Decision: audit.DecisionIntercept,
			Reason:   fmt.Sprintf("mode_switched;previous=%s;active=%s", prevMode, activeMode),
		})
	}
	p.notifyStateChange()
	return activeMode, wasFA, prevMode, nil
}

// SetGlobalReadOnly atomically toggles global read-only mode and terminates any active
// Temporary Full Access window under p.mu.
func (p *Proxy) SetGlobalReadOnly(readOnly bool) (bool, policy.Mode, bool, policy.Mode) {
	p.mu.Lock()
	active := p.opts.Policy.SetGlobalReadOnly(readOnly)
	activeMode := p.opts.Policy.Mode()
	wasFA, prevMode := p.disableFullAccessLocked()
	closed := p.closed
	var newlyDenied, newlyAllowed []TargetInfo
	var upGen uint64
	if !closed {
		newlyDenied, newlyAllowed, upGen = p.reconcilePolicyLocked()
	}
	p.mu.Unlock()

	if !closed {
		p.finishReconcilePolicy(newlyDenied, newlyAllowed, upGen)
	}
	if wasFA {
		p.opts.Audit.Record(audit.Entry{
			ClientID: "control",
			Method:   "control_full_access_disable",
			Decision: audit.DecisionIntercept,
			Reason:   fmt.Sprintf("mode_switched;previous=%s;active=%s", prevMode, activeMode),
		})
	}
	p.notifyStateChange()
	return active, activeMode, wasFA, prevMode
}

func (p *Proxy) stopFullAccess(expectedGen uint64, reason string, isExpiry bool) bool {
	p.mu.Lock()
	if !p.fullAccessActive {
		p.mu.Unlock()
		return false
	}
	if expectedGen != 0 && p.fullAccessGen != expectedGen {
		p.mu.Unlock()
		return false
	}
	prevMode := p.fullAccessPrevMode
	activeMode := p.opts.Policy.Mode()
	if activeMode == "" {
		activeMode = policy.ModeAskRisky
	}
	if prevMode == "" {
		prevMode = activeMode
	}
	p.fullAccessActive = false
	p.fullAccessExpiresAt = time.Time{}
	p.fullAccessDurationMin = 0
	p.fullAccessPrevMode = ""
	p.fullAccessUpstreamGen = 0
	p.fullAccessGen++
	if p.fullAccessTimer != nil {
		p.fullAccessTimer.Stop()
		p.fullAccessTimer = nil
	}
	closed := p.closed
	var newlyDenied, newlyAllowed []TargetInfo
	var upGen uint64
	if !closed {
		// Reconcile targets, policyGen, and every session's subframe/context/request
		// authorization atomically under the SAME p.mu.Lock() before unlocking so no
		// event dispatch can observe stale subframe contexts or requests after expiry.
		newlyDenied, newlyAllowed, upGen = p.reconcilePolicyLocked()
	}
	p.mu.Unlock()

	// Temporary Full Access never mutates the base Policy.Mode(), so ending it simply
	// re-enforces the live base policy mode without ever overwriting a newer user mode choice.
	if !closed {
		p.finishReconcilePolicy(newlyDenied, newlyAllowed, upGen)
	}

	method := "control_full_access_disable"
	if isExpiry {
		method = "control_full_access_expired"
	}
	p.opts.Audit.Record(audit.Entry{
		ClientID: "control",
		Method:   method,
		Decision: audit.DecisionIntercept,
		Reason:   fmt.Sprintf("%s;previous=%s;active=%s", reason, prevMode, activeMode),
	})
	p.notifyStateChange()
	return true
}

// disableFullAccessLocked clears full access atomically under p.mu without mutating Policy.Mode().
// Returns (wasActive, prevMode) so the caller can record an accurate audit entry after releasing p.mu.
func (p *Proxy) disableFullAccessLocked() (bool, policy.Mode) {
	if !p.fullAccessActive {
		return false, ""
	}
	prevMode := p.fullAccessPrevMode
	if prevMode == "" {
		prevMode = p.opts.Policy.Mode()
	}
	if prevMode == "" {
		prevMode = policy.ModeAskRisky
	}
	p.fullAccessActive = false
	p.fullAccessExpiresAt = time.Time{}
	p.fullAccessDurationMin = 0
	p.fullAccessPrevMode = ""
	p.fullAccessUpstreamGen = 0
	p.fullAccessGen++
	if p.fullAccessTimer != nil {
		p.fullAccessTimer.Stop()
		p.fullAccessTimer = nil
	}
	return true, prevMode
}

// checkTargetAllowedWithSnapshot evaluates whether a CDP target is visible and attachable
// under one immutable policy snapshot and full-access flag.
// Internal browser_ui, extension background_page, chrome-extension://, devtools://, and
// ALL chrome:// / edge:// / brave:// / arc:// targets (including newtab) as well as malformed
// or overly nested wrapper URLs are ALWAYS blocked even during Temporary Full Access.
func checkTargetAllowedWithSnapshot(polSnap policy.URLSnapshot, fullAccess bool, ti TargetInfo) policy.Result {
	if blocked, reason := policy.IsAlwaysBlockedInternalTarget(ti.Type, ti.URL); blocked {
		return policy.Result{Allowed: false, Reason: reason}
	}
	if fullAccess {
		if cu := policy.ParseDomainRestrictionURL(ti.URL); cu.Kind == policy.URLKindInvalid {
			return policy.Result{Allowed: false, Reason: "malformed or overly nested URL denied (fail-closed)"}
		}
		return policy.Result{Allowed: true}
	}
	return polSnap.CheckURL(ti.URL)
}

func (p *Proxy) checkTargetAllowed(ti TargetInfo) policy.Result {
	return checkTargetAllowedWithSnapshot(p.opts.Policy.URLSnapshot(), p.IsFullAccessActive(), ti)
}

// checkTargetAllowedLocked evaluates target visibility while the caller holds p.mu (RLock or Lock).
func (p *Proxy) checkTargetAllowedLocked(ti TargetInfo) policy.Result {
	return checkTargetAllowedWithSnapshot(p.opts.Policy.URLSnapshot(), p.isFullAccessActiveLocked(), ti)
}

func (p *Proxy) checkURLAllowed(rawURL string) policy.Result {
	return p.checkTargetAllowed(TargetInfo{URL: rawURL})
}

// IsTargetAllowed reports whether a target with the given type and URL may be exposed
// to or attached by downstream AI clients under the current policy and full-access state.
func (p *Proxy) IsTargetAllowed(ti TargetInfo) policy.Result {
	return p.checkTargetAllowed(ti)
}

// CheckTargetAllowedForGen evaluates target access fenced to a specific fullAccessGen
// captured when the operation began. If fullAccessGen is 0 or no longer active/unexpired,
// base policy is enforced.
func (p *Proxy) CheckTargetAllowedForGen(fullAccessGen uint64, ti TargetInfo) policy.Result {
	p.mu.RLock()
	fa := fullAccessGen != 0 && p.isFullAccessGenActiveLocked(fullAccessGen)
	p.mu.RUnlock()
	return checkTargetAllowedWithSnapshot(p.opts.Policy.URLSnapshot(), fa, ti)
}

// CheckMethodAllowed evaluates method policy while respecting Temporary Full Access and
// preserving hard isolation for internal browser_ui / extension / devtools URLs,
// overly nested wrapper URLs, and legacy non-flatten tunneling.
func (p *Proxy) CheckMethodAllowed(method, currentURL, destURL string, extraURLs ...string) policy.Result {
	return p.checkMethodAllowedWithFullAccess(p.IsFullAccessActive(), method, currentURL, destURL, extraURLs...)
}

// CheckMethodAllowedForGen evaluates method policy fenced to a specific fullAccessGen
// captured when the operation began. If fullAccessGen is 0 or no longer active/unexpired,
// base policy is enforced.
func (p *Proxy) CheckMethodAllowedForGen(fullAccessGen uint64, method, currentURL, destURL string, extraURLs ...string) policy.Result {
	p.mu.RLock()
	fa := fullAccessGen != 0 && p.isFullAccessGenActiveLocked(fullAccessGen)
	p.mu.RUnlock()
	return p.checkMethodAllowedWithFullAccess(fa, method, currentURL, destURL, extraURLs...)
}

func (p *Proxy) checkMethodAllowedWithFullAccess(fullAccess bool, method, currentURL, destURL string, extraURLs ...string) policy.Result {
	if !fullAccess {
		return p.opts.Policy.CheckMethod(method, currentURL, destURL, extraURLs...)
	}
	if strings.EqualFold(strings.TrimSpace(method), "Target.sendMessageToTarget") {
		return policy.Result{
			Allowed: false,
			Reason:  "Target.sendMessageToTarget blocked; use flattened CDP sessions",
		}
	}
	checkFullAccessURL := func(u string) policy.Result {
		if strings.TrimSpace(u) == "" {
			return policy.Result{Allowed: true}
		}
		if blocked, reason := policy.IsAlwaysBlockedInternalTarget("", u); blocked {
			return policy.Result{Allowed: false, Reason: reason}
		}
		if cu := policy.ParseDomainRestrictionURL(u); cu.Kind == policy.URLKindInvalid {
			return policy.Result{Allowed: false, Reason: "malformed or overly nested URL denied (fail-closed)"}
		}
		return policy.Result{Allowed: true}
	}
	if res := checkFullAccessURL(currentURL); !res.Allowed {
		return res
	}
	if res := checkFullAccessURL(destURL); !res.Allowed {
		return res
	}
	for _, u := range extraURLs {
		if res := checkFullAccessURL(u); !res.Allowed {
			return res
		}
	}
	return policy.Result{Allowed: true}
}
