package controller

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/server"
)

// ImportBlockedSitesResult reports the exact outcome of a batch custom hidden-sites import
// together with the refreshed live StatusSnapshot.
type ImportBlockedSitesResult struct {
	Allowed  []string                   `json:"allowed_exceptions,omitempty"`
	Added    []string                   `json:"added"`
	Skipped  []string                   `json:"skipped"`
	Invalid  []policy.ImportInvalidItem `json:"invalid"`
	Snapshot StatusSnapshot             `json:"snapshot"`
}

func builtInCategoriesForExternal(
	blockedUnknown bool,
	reportedDefaultsDisabled bool,
	reportedCategories []policy.BuiltInRuleCategory,
	extBuiltIn []string,
	extAllowed []string,
	controlToken, clientToken string,
) (bool, []policy.BuiltInRuleCategory) {
	if blockedUnknown {
		return false, nil
	}
	if len(reportedCategories) > 0 {
		out := make([]policy.BuiltInRuleCategory, 0, len(reportedCategories))
		for _, cat := range reportedCategories {
			domains := sanitizeExternalDomainList(cat.Domains, controlToken, clientToken)
			if len(domains) == 0 {
				continue
			}
			out = append(out, policy.BuiltInRuleCategory{
				ID:      strings.TrimSpace(cat.ID),
				Label:   strings.TrimSpace(cat.Label),
				Domains: domains,
			})
		}
		return reportedDefaultsDisabled, out
	}

	// Older external CLI without builtin_rule_categories: only expose entries that are
	// actually active or explicitly allowed on that CLI so we NEVER display unblocked rules
	// as protected.
	defaultsDisabled := reportedDefaultsDisabled || (len(extBuiltIn) == 0 && len(extAllowed) == 0)
	if defaultsDisabled {
		return true, policy.DefaultBuiltInRuleCategories()
	}

	known := make(map[string]struct{}, len(extBuiltIn)+len(extAllowed))
	for _, d := range extBuiltIn {
		if canon, ok := policy.CanonicalBuiltInDomain(d); ok {
			known[canon] = struct{}{}
		}
	}
	for _, d := range extAllowed {
		if canon, ok := policy.CanonicalBuiltInDomain(d); ok {
			known[canon] = struct{}{}
		}
	}
	if len(known) == 0 {
		return false, nil
	}
	allCats := policy.DefaultBuiltInRuleCategories()
	filtered := make([]policy.BuiltInRuleCategory, 0, len(allCats))
	for _, cat := range allCats {
		var matched []string
		for _, d := range cat.Domains {
			if _, ok := known[d]; ok {
				matched = append(matched, d)
			}
		}
		if len(matched) > 0 {
			filtered = append(filtered, policy.BuiltInRuleCategory{
				ID:      cat.ID,
				Label:   cat.Label,
				Domains: matched,
			})
		}
	}
	return false, filtered
}

// AllowBuiltInSite adds a single built-in protected site to allow_domains in policy.yaml
// and live-reloads the proxy so ONLY that site becomes visible to AI while all other
// built-in sites, custom rules, chrome://, and extensions stay hidden.
func (c *Controller) AllowBuiltInSite(ctx context.Context, pattern string) (StatusSnapshot, error) {
	if canon, ok := policy.CanonicalBuiltInDomain(pattern); ok && strings.HasPrefix(canon, "*.") {
		return c.cachedSnapshot(), errors.New("Choose one exact domain instead of a wildcard")
	}
	return c.mutateBuiltInSiteException(ctx, pattern, true)
}

// ProtectBuiltInSite removes a built-in site's allow_domains exception from policy.yaml
// and live-reloads the proxy so the site is hidden from AI again.
func (c *Controller) ProtectBuiltInSite(ctx context.Context, pattern string) (StatusSnapshot, error) {
	return c.mutateBuiltInSiteException(ctx, pattern, false)
}

func (c *Controller) preparePolicyEditGuard(ctx context.Context, watchPath string) (
	preCommitCheck func(context.Context) error,
	extStateRef func() (bool, server.RuntimeState, string, string),
	earlySnap StatusSnapshot,
	earlyErr error,
) {
	c.mu.Lock()
	hasOwnedProxy := c.srv != nil && c.prx != nil
	c.mu.Unlock()

	var (
		expectedExtInstanceID string
		expectedExtListenAddr string
		lockedIsExternal      bool
		lockedExtState        server.RuntimeState
	)
	extStateRef = func() (bool, server.RuntimeState, string, string) {
		return lockedIsExternal, lockedExtState, expectedExtInstanceID, expectedExtListenAddr
	}
	if hasOwnedProxy {
		return nil, extStateRef, StatusSnapshot{}, nil
	}

	freshSnap, probeOutcome, _ := c.refreshStatus(ctx)
	if probeOutcome == probeBusyLivePID {
		return nil, extStateRef, freshSnap, errors.New("Another BrowserLeash process is currently busy. Please try again in a moment.")
	}
	if freshSnap.Mode == ModeExternalCLI {
		if !freshSnap.BlockedSitesEditable {
			msg := strings.TrimSpace(freshSnap.BlockedSitesEditNote)
			if msg == "" {
				msg = "Cannot edit blocked sites while attached to this external CLI."
			}
			return nil, extStateRef, freshSnap, errors.New(msg)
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
	return preCommitCheck, extStateRef, StatusSnapshot{}, nil
}

func (c *Controller) reloadAfterPolicyEdit(
	ctx context.Context,
	watchPath string,
	auditMethod string,
	auditHost string,
	auditReason string,
	lockedIsExternal bool,
	lockedExtState server.RuntimeState,
	expectedExtInstanceID string,
	expectedExtListenAddr string,
	verifyExternal func(StatusSnapshot) error,
	exceptions ...audit.Entry,
) (StatusSnapshot, error) {
	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	externalFullAccess := lockedIsExternal && sanitizeExternalFullAccess(c.extStatus.FullAccess).Active
	c.mu.Unlock()

	recordExceptions := func(logger *audit.Logger, fullAccess bool) {
		for _, e := range exceptions {
			if fullAccess && e.Reason == "removed exact site exception" {
				e.Reason = "removed_exact_site_exception_deferred"
			}
			logger.Record(e)
		}
	}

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
		effectiveReason := auditReason
		fullAccess := prx.IsFullAccessActive()
		if fullAccess {
			switch auditReason {
			case "protected built-in site":
				effectiveReason = "protected_built_in_site_deferred"
			case "protected_built_in_partial_overlap":
				effectiveReason = "protected_built_in_partial_overlap_deferred"
			case "imported custom blocked sites":
				effectiveReason = "imported_custom_blocked_sites_deferred"
			}
		}
		recordExceptions(prx.Audit(), fullAccess)
		if auditMethod != "" {
			prx.Audit().Record(audit.Entry{
				ClientID: "desktop",
				Method:   auditMethod,
				Host:     audit.SanitizeHost(auditHost),
				Decision: audit.DecisionIntercept,
				Reason:   effectiveReason,
			})
		}
		c.policyStamp = stamp
		c.updateOwnedPolicyState(prx, true, "")
		c.policyMu.Unlock()

		c.bumpStateEpoch()
		snap := c.snapshotOwned(srv, prx)
		c.notify(snap)
		return snap, nil
	}

	// Rules can also be edited before connecting. Record these changes even
	// when there is no owned proxy logger.
	var auditErr error
	if auditMethod == "control_allow_site" || auditMethod == "control_hide_site" {
		exceptions = append(exceptions, audit.Entry{ClientID: "desktop", Method: auditMethod, Host: auditHost, Decision: audit.DecisionIntercept, Reason: auditReason})
	}
	if len(exceptions) > 0 && c.opts.StateDir != "" {
		logger, err := audit.NewLogger(filepath.Join(c.opts.StateDir, "audit.jsonl"), 1)
		if err != nil {
			auditErr = fmt.Errorf("Rules saved but could not open the audit log: %w", err)
		} else {
			recordExceptions(logger, externalFullAccess)
			auditErr = logger.Close()
		}
	}
	if lockedIsExternal {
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
		if verifyExternal != nil {
			if verifyErr := verifyExternal(afterSnap); verifyErr != nil {
				return afterSnap, verifyErr
			}
		}
		return afterSnap, auditErr
	}

	c.bumpStateEpoch()
	snap := c.snapshotNonOwned()
	c.notify(snap)
	return snap, auditErr
}

func (c *Controller) mutateBuiltInSiteException(ctx context.Context, pattern string, allow bool) (StatusSnapshot, error) {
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

	preCommitCheck, extRef, earlySnap, earlyErr := c.preparePolicyEditGuard(ctx, watchPath)
	if earlyErr != nil {
		return earlySnap, earlyErr
	}

	var (
		mutated         string
		stillAllowedErr error
		err             error
	)
	if allow {
		mutated, err = policy.AllowBuiltInSiteInFileWithHook(ctx, watchPath, pattern, preCommitCheck)
	} else {
		mutated, err = policy.ProtectBuiltInSiteInFileWithHook(ctx, watchPath, pattern, preCommitCheck)
		if errors.Is(err, policy.ErrBuiltInSiteStillShadowedByBroadAllow) ||
			errors.Is(err, policy.ErrBuiltInSitePartiallyAllowedByOverlap) {
			// Exact entry was removed on disk, but another allow_domains rule still covers
			// or partially intersects this site. Reload live proxy so the exact entry is
			// deactivated, record the real partial/unresolved outcome, and surface the warning.
			stillAllowedErr = err
			err = nil
		}
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return c.cachedSnapshot(), err
		}
		return c.Status(ctx), friendlyBlockedSiteError(err)
	}

	auditMethod := "control_allow_site"
	auditReason := "allowed built-in site"
	if !allow {
		auditMethod = "control_hide_site"
		if errors.Is(stillAllowedErr, policy.ErrBuiltInSiteStillShadowedByBroadAllow) {
			auditReason = "protected_built_in_still_allowed"
		} else if errors.Is(stillAllowedErr, policy.ErrBuiltInSitePartiallyAllowedByOverlap) {
			auditReason = "protected_built_in_partial_overlap"
		} else {
			auditReason = "protected built-in site"
		}
	}
	verifyExternal := func(after StatusSnapshot) error {
		inAllowed := containsBlockedSiteRule(after.AllowedSites, mutated)
		inBuiltIn := containsBlockedSiteRule(after.BuiltInBlockedSites, mutated)
		if allow {
			if !inAllowed || inBuiltIn {
				return errors.New("Saved to your local policy file, but the running external CLI did not activate the allowed site exception. Verify your CLI policy path and reload.")
			}
			return nil
		}
		if inAllowed {
			return errors.New("Saved to your local policy file, but the running external CLI still reports this site as allowed. Verify your CLI policy path and reload.")
		}
		if stillAllowedErr == nil && (after.BuiltInDefaultsDisabled || !inBuiltIn) {
			return errors.New("Saved to your local policy file, but the running external CLI did not restore protection for this site. Verify your CLI policy path and reload.")
		}
		return nil
	}
	isExt, extState, extInstID, extAddr := extRef()
	snap, reloadErr := c.reloadAfterPolicyEdit(ctx, watchPath, auditMethod, mutated, auditReason, isExt, extState, extInstID, extAddr, verifyExternal)
	if reloadErr != nil {
		return snap, reloadErr
	}
	if stillAllowedErr != nil {
		return snap, stillAllowedErr
	}
	return snap, nil
}

func containsBlockedSiteRule(list []string, target string) bool {
	for _, item := range list {
		if policy.SameBlockedSiteRule(item, target) {
			return true
		}
	}
	return false
}

// ImportCustomBlockedSites validates and atomically imports a batch of custom hidden domains
// (plain-text multi-line list or YAML deny_domains block) into policy.yaml and hot-reloads
// the live proxy. Security-weakening fields (allow_domains, use_default_deny_domains, etc.)
// are strictly ignored.
func (c *Controller) ImportCustomBlockedSites(ctx context.Context, rawPayload string) (ImportBlockedSitesResult, error) {
	return c.editRules(ctx, rawPayload, nil, "")
}

// ImportConfirmedRules keeps approved exact hosts separate from untrusted
// text/YAML. Only the deny list is read from the hidden-sites payload.
func (c *Controller) ImportConfirmedRules(ctx context.Context, hidden string, hosts []string) (ImportBlockedSitesResult, error) {
	return c.editRules(ctx, hidden, hosts, "")
}

func (c *Controller) ChangeAllowedException(ctx context.Context, raw string, allow bool) (StatusSnapshot, error) {
	host, err := policy.NormalizeAllowedException(raw)
	if err != nil {
		return c.cachedSnapshot(), friendlyBlockedSiteError(err)
	}
	if allow {
		res, err := c.editRules(ctx, "", []string{host}, "")
		if err == nil && len(res.Allowed) == 0 {
			err = policy.ErrBuiltInSiteAlreadyAllowed
		}
		return res.Snapshot, err
	}
	res, err := c.editRules(ctx, "", nil, host)
	return res.Snapshot, err
}

func (c *Controller) editRules(ctx context.Context, rawPayload string, hosts []string, remove string) (ImportBlockedSitesResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ImportBlockedSitesResult{
			Added:    []string{},
			Skipped:  []string{},
			Invalid:  []policy.ImportInvalidItem{},
			Snapshot: c.cachedSnapshot(),
		}, err
	}
	watchPath := c.resolvedPolicyWatchPath()
	if watchPath == "" {
		return ImportBlockedSitesResult{
			Added:    []string{},
			Skipped:  []string{},
			Invalid:  []policy.ImportInvalidItem{},
			Snapshot: c.Status(ctx),
		}, errors.New("Local policy file path is not configured.")
	}

	preCommitCheck, extRef, earlySnap, earlyErr := c.preparePolicyEditGuard(ctx, watchPath)
	if earlyErr != nil {
		return ImportBlockedSitesResult{
			Added:    []string{},
			Skipped:  []string{},
			Invalid:  []policy.ImportInvalidItem{},
			Snapshot: earlySnap,
		}, earlyErr
	}

	res, err := policy.EditRules(ctx, watchPath, rawPayload, hosts, remove, preCommitCheck)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return ImportBlockedSitesResult{
				Added:    res.Added,
				Skipped:  res.Skipped,
				Invalid:  res.Invalid,
				Snapshot: c.cachedSnapshot(),
			}, err
		}
		return ImportBlockedSitesResult{
			Added:    res.Added,
			Skipped:  res.Skipped,
			Invalid:  res.Invalid,
			Snapshot: c.Status(ctx),
		}, friendlyBlockedSiteError(err)
	}

	if len(res.Added) == 0 && len(res.Allowed) == 0 && remove == "" {
		return ImportBlockedSitesResult{
			Added:    res.Added,
			Skipped:  res.Skipped,
			Invalid:  res.Invalid,
			Snapshot: c.Status(ctx),
		}, nil
	}

	isExt, extState, extInstID, extAddr := extRef()
	var events []audit.Entry
	for _, host := range res.Allowed {
		events = append(events, audit.Entry{ClientID: "desktop", Method: "control_allow_site", Host: host, Decision: audit.DecisionIntercept, Reason: "allowed built-in site"})
	}
	if remove != "" {
		events = append(events, audit.Entry{ClientID: "desktop", Method: "control_hide_site", Host: remove, Decision: audit.DecisionIntercept, Reason: "removed exact site exception"})
	}
	method := ""
	if len(res.Added) > 0 {
		method = "control_policy"
	}
	verifyExternalImport := func(after StatusSnapshot) error {
		for _, host := range res.Allowed {
			if !slices.Contains(after.AllowedExceptions, host) {
				return errors.New("Saved exceptions, but the external CLI did not activate them. Update or reload it.")
			}
		}
		if remove != "" && slices.Contains(after.AllowedExceptions, remove) {
			return errors.New("Saved removal, but the external CLI still lists the exception.")
		}
		for _, added := range res.Added {
			if !containsBlockedSiteRule(after.CustomBlockedSites, added) &&
				!containsBlockedSiteRule(after.BlockedSites, added) {
				return errors.New("Saved to your local policy file, but the running external CLI did not activate all imported rules. Verify your CLI policy path and reload.")
			}
		}
		return nil
	}
	snap, reloadErr := c.reloadAfterPolicyEdit(
		ctx,
		watchPath,
		method,
		"",
		"imported custom blocked sites",
		isExt,
		extState,
		extInstID,
		extAddr,
		verifyExternalImport, events...,
	)
	return ImportBlockedSitesResult{
		Allowed:  res.Allowed,
		Added:    res.Added,
		Skipped:  res.Skipped,
		Invalid:  res.Invalid,
		Snapshot: snap,
	}, reloadErr
}
