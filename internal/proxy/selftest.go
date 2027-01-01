package proxy

import (
	"errors"
	"strings"
	"time"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
)

const selfTestHost = "guard-test.local"

// GuardDenialCategory identifies the exact policy reason class that blocked a guard self-test probe.
type GuardDenialCategory string

const (
	GuardDenialNone         GuardDenialCategory = ""
	GuardDenialReadOnlyMode GuardDenialCategory = "read_only_mode"
	GuardDenialDomainPolicy GuardDenialCategory = "domain_policy"
)

// GuardSelfTestResult reports the outcome of an atomic, zero-side-effect server-side
// guard self-test executed inside CDPProxy without ever forwarding a synthetic
// mutating command to Chrome.
type GuardSelfTestResult struct {
	InstanceID     string              `json:"instance_id,omitempty"`
	Mode           policy.Mode         `json:"mode"`
	AllowedCheck   bool                `json:"allowed_check"`
	BlockedCheck   bool                `json:"blocked_check"`
	TestedMethod   string              `json:"tested_method,omitempty"`
	DenialCategory GuardDenialCategory `json:"denial_category,omitempty"`
	DenyReason     string              `json:"deny_reason,omitempty"`
	ApprovalID     string              `json:"approval_id,omitempty"`
	Approval       *PendingApproval    `json:"approval,omitempty"`
	Message        string              `json:"message"`
}

// RunSafeGuardSelfTest evaluates CDPProxy's live mode and policy engine atomically
// inside the proxy. Regardless of concurrent mode transitions, it NEVER forwards any
// synthetic mutating CDP command upstream to Chrome.
func (p *Proxy) RunSafeGuardSelfTest() (GuardSelfTestResult, error) {
	p.mu.RLock()
	closed := p.closed
	locked := p.locked
	connected := p.upstreamConnected
	lockGen := p.lockGen
	policyGen := p.policyGen
	upGen := p.upstreamGen
	fullAccess := p.isFullAccessActiveLocked()
	fullAccessGen := p.fullAccessGen
	p.mu.RUnlock()

	if closed {
		return GuardSelfTestResult{}, errors.New("proxy is closed")
	}
	if locked {
		return GuardSelfTestResult{}, errors.New("BrowserLeash is paused")
	}
	if !connected {
		return GuardSelfTestResult{}, errors.New("browser is not connected")
	}

	mode := p.opts.Policy.Mode()
	if fullAccess {
		return GuardSelfTestResult{
			Mode:         mode,
			AllowedCheck: true,
			BlockedCheck: false,
			Message:      "Temporary Full Access is active (guard paused for web tabs).",
		}, errors.New("Temporary Full Access is active (guard paused for web tabs). End it first to test protection.")
	}

	// Step 1: Verify safe read-only observation is permitted by active policy.
	// Do NOT record a duplicate synthetic Target.getTargets audit row here; the caller's
	// real loopback WebSocket Target.getTargets probe already records the single allowed read row.
	readCheck := p.opts.Policy.CheckMethod("Target.getTargets", "", "")
	if !readCheck.Allowed {
		return GuardSelfTestResult{Mode: mode}, errors.New("active policy blocks read-only tab observation")
	}

	switch mode {
	case policy.ModeAskRisky:
		info, err := p.TriggerSafeApprovalTest()
		if err != nil {
			return GuardSelfTestResult{
				Mode:         mode,
				AllowedCheck: true,
			}, err
		}
		return GuardSelfTestResult{
			Mode:         mode,
			AllowedCheck: true,
			TestedMethod: info.Method,
			ApprovalID:   info.ID,
			Approval:     &info,
			Message:      "Approval check triggered — try Allow Once or Deny above.",
		}, nil

	case policy.ModeSafeAssist:
		blockedURL := "chrome://settings"
		if !p.opts.Policy.CheckURL("https://mail.google.com/").Allowed {
			blockedURL = "https://mail.google.com/"
		}
		check := p.opts.Policy.CheckMethod("Page.navigate", "", blockedURL)
		if !p.selfTestStateStillMatches(lockGen, policyGen, upGen, fullAccessGen, policy.ModeSafeAssist) {
			return GuardSelfTestResult{Mode: p.opts.Policy.Mode()}, errors.New("BrowserLeash state changed during guard test — please try again.")
		}
		if check.Allowed || !IsProtectedSiteDenyReason(check.Reason) {
			p.notifyStateChange()
			return GuardSelfTestResult{
				Mode:         mode,
				AllowedCheck: true,
				BlockedCheck: false,
				TestedMethod: "Page.navigate",
				DenyReason:   check.Reason,
			}, errors.New("Guard check failed: protected site navigation was not blocked by domain policy.")
		}
		p.opts.Audit.Record(audit.Entry{
			ClientID: "guard-test",
			Method:   "Page.navigate",
			Host:     audit.ExtractHost(blockedURL),
			Decision: audit.DecisionDeny,
			Reason:   check.Reason,
			Source:   audit.SourceSelfTest,
		})
		p.notifyStateChange()
		return GuardSelfTestResult{
			Mode:           mode,
			AllowedCheck:   true,
			BlockedCheck:   true,
			TestedMethod:   "Page.navigate",
			DenialCategory: GuardDenialDomainPolicy,
			DenyReason:     check.Reason,
			Message:        "Guard verified: allowed tab check and blocked protected site.",
		}, nil

	default: // policy.ModeLookOnly
		check := p.opts.Policy.CheckMethod("Runtime.evaluate", "", "")
		if !p.selfTestStateStillMatches(lockGen, policyGen, upGen, fullAccessGen, policy.ModeLookOnly) {
			return GuardSelfTestResult{Mode: p.opts.Policy.Mode()}, errors.New("BrowserLeash state changed during guard test — please try again.")
		}
		if check.Allowed || !IsReadOnlyDenyReasonForMethod("Runtime.evaluate", check.Reason) {
			p.notifyStateChange()
			return GuardSelfTestResult{
				Mode:         mode,
				AllowedCheck: true,
				BlockedCheck: false,
				TestedMethod: "Runtime.evaluate",
				DenyReason:   check.Reason,
			}, errors.New("Guard check failed: risky script was not blocked in Look Only mode.")
		}
		p.opts.Audit.Record(audit.Entry{
			ClientID: "guard-test",
			Method:   "Runtime.evaluate",
			Decision: audit.DecisionDeny,
			Reason:   check.Reason,
			Source:   audit.SourceSelfTest,
		})
		p.notifyStateChange()
		return GuardSelfTestResult{
			Mode:           mode,
			AllowedCheck:   true,
			BlockedCheck:   true,
			TestedMethod:   "Runtime.evaluate",
			DenialCategory: GuardDenialReadOnlyMode,
			DenyReason:     check.Reason,
			Message:        "Guard verified: allowed read-only check and blocked risky script.",
		}, nil
	}
}

func (p *Proxy) selfTestStateStillMatches(lockGen, policyGen, upGen, fullAccessGen uint64, expectedMode policy.Mode) bool {
	p.mu.RLock()
	ok := !p.closed &&
		!p.locked &&
		p.upstreamConnected &&
		!p.isFullAccessActiveLocked() &&
		p.fullAccessGen == fullAccessGen &&
		p.lockGen == lockGen &&
		p.policyGen == policyGen &&
		p.upstreamGen == upGen
	p.mu.RUnlock()
	if !ok {
		return false
	}
	return p.opts.Policy.Mode() == expectedMode
}

// IsReadOnlyDenyReason reports whether reason indicates a genuine Runtime.evaluate Look Only policy block.
func IsReadOnlyDenyReason(reason string) bool {
	return IsReadOnlyDenyReasonForMethod("Runtime.evaluate", reason)
}

// IsReadOnlyDenyReasonForMethod strictly matches the exact canonical read-only denial strings
// emitted by internal/policy for the given CDP method, rejecting unrelated methods (e.g. external Page.navigate)
// and negated/arbitrary substrings (e.g. "not blocked by read-only mode").
func IsReadOnlyDenyReasonForMethod(method, reason string) bool {
	lowerMethod := strings.ToLower(strings.TrimSpace(method))
	lowerReason := strings.ToLower(strings.TrimSpace(reason))
	if lowerMethod == "" || lowerReason == "" {
		return false
	}
	return lowerReason == "method "+lowerMethod+" not permitted in read-only mode" ||
		strings.HasPrefix(lowerReason, "method "+lowerMethod+" blocked in read-only mode (")
}

// IsProtectedSiteDenyReason strictly matches the exact canonical domain/sensitive-URL denial
// prefixes emitted by internal/policy, rejecting negated or unrelated strings.
func IsProtectedSiteDenyReason(reason string) bool {
	lower := strings.ToLower(strings.TrimSpace(reason))
	return lower == "blocked by domain policy" ||
		strings.HasPrefix(lower, "blocked by domain policy (") ||
		strings.HasPrefix(lower, "blocked sensitive internal url (") ||
		strings.HasPrefix(lower, "blocked internal browser url (")
}

// TriggerSafeApprovalTest enqueues a real, metadata-only HITL approval request in ask_risky mode
// for the built-in 1-click "Test guard" check. Even if the user clicks "Allow Once", it NEVER
// forwards any CDP command to Chrome, makes zero network calls, and never creates a site grant.
// It validates lock/policy/upstream generations AFTER enqueue so a concurrent Lock(), Close(),
// or SetMode()+ReconcilePolicy() can never leave an orphaned dry-run approval pending.
func (p *Proxy) TriggerSafeApprovalTest() (PendingApproval, error) {
	p.mu.RLock()
	closed := p.closed
	locked := p.locked
	connected := p.upstreamConnected
	lockGen := p.lockGen
	policyGen := p.policyGen
	upGen := p.upstreamGen
	fullAccess := p.isFullAccessActiveLocked()
	fullAccessGen := p.fullAccessGen
	p.mu.RUnlock()

	if closed {
		return PendingApproval{}, errors.New("proxy is closed")
	}
	if locked {
		return PendingApproval{}, errors.New("BrowserLeash is paused")
	}
	if !connected {
		return PendingApproval{}, errors.New("browser is not connected")
	}
	if fullAccess {
		return PendingApproval{}, errors.New("Temporary Full Access is active (guard paused for web tabs). End it first to test protection.")
	}
	if p.opts.Policy.Mode() != policy.ModeAskRisky {
		return PendingApproval{}, errors.New("approval self-test requires Ask on Risky mode")
	}

	method := "Runtime.evaluate"
	category := "script"
	candidates := []struct {
		method   string
		category string
	}{
		{method: "Runtime.evaluate", category: "script"},
		{method: "Input.dispatchMouseEvent", category: "input"},
		{method: "Page.setDownloadBehavior", category: "downloads"},
	}
	selected := false
	for _, cand := range candidates {
		if p.opts.Policy.CheckMethod(cand.method, "", "").Allowed {
			method = cand.method
			category = cand.category
			selected = true
			break
		}
	}
	if !selected {
		return PendingApproval{}, errors.New("active custom policy blocks all risky methods")
	}

	entry := &pendingApprovalEntry{
		info: PendingApproval{
			Domain:        selfTestHost,
			ActionSummary: "Test risky action (safe dry-run)",
			Method:        method,
			Category:      category,
			CanGrantSite:  false,
			DryRun:        true,
		},
		host:     selfTestHost,
		clientID: "guard-test",
	}

	info, ok := p.approvals.Enqueue(entry)
	if !ok {
		return PendingApproval{}, errors.New("approval queue is full")
	}

	// Post-enqueue generation & state fence (Dekker/seqlock barrier):
	// If Lock(), Close(), upstream reconnect, or SetMode()+ReconcilePolicy() raced with Enqueue,
	// immediately cancel this dry-run entry so no stale pending approval can survive while paused
	// or outside ask_risky mode.
	if !p.selfTestStateStillMatches(lockGen, policyGen, upGen, fullAccessGen, policy.ModeAskRisky) {
		p.approvals.CancelEntry(info.ID)
		p.notifyStateChange()
		return PendingApproval{}, errors.New("BrowserLeash state changed during guard test — please try again.")
	}

	p.opts.Audit.Record(audit.Entry{
		ClientID:   "guard-test",
		Method:     method,
		Host:       selfTestHost,
		Decision:   audit.DecisionIntercept,
		Reason:     "approval_requested",
		ApprovalID: info.ID,
		Event:      "approval_requested",
		Source:     audit.SourceSelfTest,
	})
	p.notifyStateChange()

	go p.awaitSafeApprovalTest(entry, info.ID, method)
	return info, nil
}

func (p *Proxy) awaitSafeApprovalTest(entry *pendingApprovalEntry, approvalID, method string) {
	timer := time.NewTimer(p.approvals.timeout)
	defer timer.Stop()

	var outcome approvalOutcome
	select {
	case outcome = <-entry.resultCh:
	case <-timer.C:
		if p.approvals.CancelEntry(approvalID) {
			p.opts.Audit.Record(audit.Entry{
				ClientID:   "guard-test",
				Method:     method,
				Host:       selfTestHost,
				Decision:   audit.DecisionDeny,
				Reason:     "timed_out",
				ApprovalID: approvalID,
				Event:      "timed_out",
				Source:     audit.SourceSelfTest,
			})
			p.notifyStateChange()
			return
		}
		outcome = <-entry.resultCh
	}

	decision := audit.DecisionDeny
	if outcome.allowed {
		decision = audit.DecisionAllow
	}
	p.opts.Audit.Record(audit.Entry{
		ClientID:   "guard-test",
		Method:     method,
		Host:       selfTestHost,
		Decision:   decision,
		Reason:     outcome.reason,
		ApprovalID: approvalID,
		Event:      outcome.event,
		Source:     audit.SourceSelfTest,
	})
	p.notifyStateChange()
}
