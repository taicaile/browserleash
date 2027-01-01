package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// ImportInvalidItem describes a single entry rejected during batch hidden-sites import.
type ImportInvalidItem struct {
	Line   int    `json:"line,omitempty"`
	Raw    string `json:"raw"`
	Reason string `json:"reason"`
}

// ImportSitesResult summarizes the outcome of a batch hidden-sites import.
type ImportSitesResult struct {
	Allowed []string            `json:"allowed_exceptions,omitempty"`
	Added   []string            `json:"added"`
	Skipped []string            `json:"skipped"`
	Invalid []ImportInvalidItem `json:"invalid"`
}

type importCandidate struct {
	line int
	raw  string
}

// AllowBuiltInSiteInFile adds a single built-in protected rule to allow_domains in policyPath.
func AllowBuiltInSiteInFile(policyPath string, rawPattern string) (string, error) {
	return AllowBuiltInSiteInFileContext(context.Background(), policyPath, rawPattern)
}

// AllowBuiltInSiteInFileContext is the context-aware variant of AllowBuiltInSiteInFile.
func AllowBuiltInSiteInFileContext(ctx context.Context, policyPath string, rawPattern string) (string, error) {
	return AllowBuiltInSiteInFileWithHook(ctx, policyPath, rawPattern, nil)
}

// AllowBuiltInSiteInFileWithHook strictly validates that rawPattern is an exact built-in
// DefaultDenyDomains entry and atomically adds it to allow_domains in policyPath.
func AllowBuiltInSiteInFileWithHook(
	ctx context.Context,
	policyPath string,
	rawPattern string,
	preCommitCheck func(context.Context) error,
) (string, error) {
	if strings.TrimSpace(policyPath) == "" {
		return "", errors.New("policy file path is not configured")
	}
	if rawPattern == "" {
		return "", ErrNotBuiltInSite
	}
	if err := validateRawSiteInput(rawPattern); err != nil {
		return "", err
	}
	trimmed := strings.Trim(rawPattern, " ")
	if trimmed == "" || strings.ContainsRune(trimmed, ' ') {
		return "", ErrNotBuiltInSite
	}
	canon, ok := CanonicalBuiltInDomain(trimmed)
	if !ok {
		return "", ErrNotBuiltInSite
	}
	targetKey := canonicalSiteKey(canon)

	err := withPolicyFileLock(ctx, policyPath, func() error {
		if preCommitCheck != nil {
			if err := preCommitCheck(ctx); err != nil {
				return err
			}
		}
		existingData, exists, err := readExistingPolicyForEdit(policyPath)
		if err != nil {
			return err
		}

		var cfg Config
		if exists {
			cfg, err = ParseConfigBytes(existingData)
			if err != nil {
				return fmt.Errorf("existing policy.yaml is invalid and cannot be safely edited: %w", err)
			}
		}
		if !cfg.BuiltInDefaultsEnabled() {
			return ErrBuiltInDefaultsDisabled
		}

		for _, item := range cfg.AllowDomains {
			if canonicalSiteKey(item) == targetKey {
				return ErrBuiltInSiteAlreadyAllowed
			}
		}

		// C3: Custom deny_domains beat scoped built-in Allow exceptions. If an existing custom
		// deny rule completely covers canon (e.g. custom deny "github.com" vs Allow "github.com/settings/*"),
		// reject cleanly instead of writing a no-op exception and promising access!
		if len(cfg.DenyDomains) > 0 {
			if targetRules, tErr := parseDomainRules([]string{canon}); tErr == nil && len(targetRules) == 1 {
				if denyRules, dErr := parseDomainRules(cfg.DenyDomains); dErr == nil {
					for i := range denyRules {
						if IsDefaultBlockedDomain(denyRules[i].raw) {
							continue
						}
						if domainRuleCoversPtr(&denyRules[i], &targetRules[0]) {
							return fmt.Errorf("%w (%s)", ErrBuiltInAllowBlockedByCustomDeny, denyRules[i].raw)
						}
					}
				}
			}
		}

		updatedAllow := make([]string, 0, len(cfg.AllowDomains)+1)
		for _, item := range cfg.AllowDomains {
			if t := strings.TrimSpace(item); t != "" {
				updatedAllow = append(updatedAllow, t)
			}
		}
		updatedAllow = append(updatedAllow, canon)

		outBytes, err := rewritePolicyListField(existingData, exists, "allow_domains", updatedAllow)
		if err != nil {
			return err
		}
		if len(outBytes) > maxPolicyFileBytes {
			return ErrPolicyFileTooLarge
		}
		if _, err := ParseConfigBytes(outBytes); err != nil {
			return fmt.Errorf("generated policy validation failed: %w", err)
		}
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		return writePolicyFileAtomic(ctx, policyPath, outBytes)
	})
	if err != nil {
		return "", err
	}
	return canon, nil
}

// ProtectBuiltInSiteInFile removes a single built-in rule's allow_domains exception from policyPath.
func ProtectBuiltInSiteInFile(policyPath string, rawPattern string) (string, error) {
	return ProtectBuiltInSiteInFileContext(context.Background(), policyPath, rawPattern)
}

// ProtectBuiltInSiteInFileContext is the context-aware variant of ProtectBuiltInSiteInFile.
func ProtectBuiltInSiteInFileContext(ctx context.Context, policyPath string, rawPattern string) (string, error) {
	return ProtectBuiltInSiteInFileWithHook(ctx, policyPath, rawPattern, nil)
}

// ProtectBuiltInSiteInFileWithHook removes a built-in site's allow_domains exception atomically.
func ProtectBuiltInSiteInFileWithHook(
	ctx context.Context,
	policyPath string,
	rawPattern string,
	preCommitCheck func(context.Context) error,
) (string, error) {
	if strings.TrimSpace(policyPath) == "" {
		return "", errors.New("policy file path is not configured")
	}
	if rawPattern == "" {
		return "", ErrNotBuiltInSite
	}
	if err := validateRawSiteInput(rawPattern); err != nil {
		return "", err
	}
	trimmed := strings.Trim(rawPattern, " ")
	if trimmed == "" || strings.ContainsRune(trimmed, ' ') {
		return "", ErrNotBuiltInSite
	}
	canon, ok := CanonicalBuiltInDomain(trimmed)
	if !ok {
		return "", ErrNotBuiltInSite
	}
	targetKey := canonicalSiteKey(canon)

	err := withPolicyFileLock(ctx, policyPath, func() error {
		if preCommitCheck != nil {
			if err := preCommitCheck(ctx); err != nil {
				return err
			}
		}
		existingData, exists, err := readExistingPolicyForEdit(policyPath)
		if err != nil {
			return err
		}
		if !exists {
			return ErrBuiltInSiteNotAllowed
		}

		cfg, err := ParseConfigBytes(existingData)
		if err != nil {
			return fmt.Errorf("existing policy.yaml is invalid and cannot be safely edited: %w", err)
		}
		if !cfg.BuiltInDefaultsEnabled() {
			return ErrBuiltInDefaultsDisabled
		}

		updatedAllow := make([]string, 0, len(cfg.AllowDomains))
		removed := false
		for _, item := range cfg.AllowDomains {
			t := strings.TrimSpace(item)
			if t == "" {
				continue
			}
			if canonicalSiteKey(t) == targetKey {
				removed = true
				continue
			}
			updatedAllow = append(updatedAllow, t)
		}
		if !removed {
			if len(cfg.AllowDomains) > 0 {
				if denyRules, err1 := parseDomainRules([]string{canon}); err1 == nil && len(denyRules) == 1 {
					if allowRules, err2 := parseDomainRules(cfg.AllowDomains); err2 == nil {
						if broad, ok := firstCoveringAllowRule(allowRules, denyRules[0]); ok {
							return fmt.Errorf("%w (%s)", ErrBuiltInSiteShadowedByBroadAllow, broad.raw)
						}
						if overlap, ok := firstIntersectingRule(allowRules, denyRules[0]); ok {
							return fmt.Errorf("%w (%s)", ErrBuiltInSiteShadowedByPartialOverlap, overlap.raw)
						}
					}
				}
			}
			return ErrBuiltInSiteNotAllowed
		}

		outBytes, err := rewritePolicyListField(existingData, true, "allow_domains", updatedAllow)
		if err != nil {
			return err
		}
		if len(outBytes) > maxPolicyFileBytes {
			return ErrPolicyFileTooLarge
		}
		parsedAfter, err := ParseConfigBytes(outBytes)
		if err != nil {
			return fmt.Errorf("generated policy validation failed: %w", err)
		}
		for _, remaining := range parsedAfter.AllowDomains {
			if canonicalSiteKey(remaining) == targetKey {
				return ErrInheritedMergeRule
			}
		}
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if err := writePolicyFileAtomic(ctx, policyPath, outBytes); err != nil {
			return err
		}
		// Verify whether any remaining allow_domains rule still covers OR partially intersects
		// canon (e.g. *.cloudflare.com or dash.cloudflare.com/private/*) so callers never
		// falsely promise full protection while subpaths remain visible!
		if len(parsedAfter.AllowDomains) > 0 {
			if denyRules, err1 := parseDomainRules([]string{canon}); err1 == nil && len(denyRules) == 1 {
				if allowRules, err2 := parseDomainRules(parsedAfter.AllowDomains); err2 == nil {
					if broad, ok := firstCoveringAllowRule(allowRules, denyRules[0]); ok {
						return fmt.Errorf("%w (%s)", ErrBuiltInSiteStillShadowedByBroadAllow, broad.raw)
					}
					if overlap, ok := firstIntersectingRule(allowRules, denyRules[0]); ok {
						return fmt.Errorf("%w (%s)", ErrBuiltInSitePartiallyAllowedByOverlap, overlap.raw)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrBuiltInSiteStillShadowedByBroadAllow) ||
			errors.Is(err, ErrBuiltInSitePartiallyAllowedByOverlap) {
			return canon, err
		}
		return "", err
	}
	return canon, nil
}

// ImportCustomBlockedSitesToFile validates and atomically imports a batch of custom hidden
// domains from plain text or a YAML deny_domains block. It NEVER imports allow_domains or
// weakens security flags such as use_default_deny_domains.
func ImportCustomBlockedSitesToFile(policyPath string, rawPayload string) (ImportSitesResult, error) {
	return ImportCustomBlockedSitesToFileContext(context.Background(), policyPath, rawPayload)
}

// ImportCustomBlockedSitesToFileContext is the context-aware variant of ImportCustomBlockedSitesToFile.
func ImportCustomBlockedSitesToFileContext(ctx context.Context, policyPath string, rawPayload string) (ImportSitesResult, error) {
	return ImportCustomBlockedSitesToFileWithHook(ctx, policyPath, rawPayload, nil)
}

// ImportCustomBlockedSitesToFileWithHook parses rawPayload (plain-text domain list or YAML
// deny_domains block), validates every entry through NormalizeCustomBlockedSite, deduplicates
// against built-in and existing custom rules, enforces the 1 MiB and 500-rule caps, and
// atomically writes policyPath with 0600 permissions while rejecting symlinks.
func ImportCustomBlockedSitesToFileWithHook(
	ctx context.Context,
	policyPath string,
	rawPayload string,
	preCommitCheck func(context.Context) error,
) (ImportSitesResult, error) {
	return EditRules(ctx, policyPath, rawPayload, nil, "", preCommitCheck)
}

// EditRules only accepts exception changes as separate, explicit arguments.
// Text and YAML payloads are exclusively sources of hidden sites.
func EditRules(ctx context.Context, policyPath, rawPayload string, add []string, remove string, preCommitCheck func(context.Context) error) (ImportSitesResult, error) {
	res := ImportSitesResult{
		Added:   []string{},
		Skipped: []string{},
		Invalid: []ImportInvalidItem{},
	}
	if strings.TrimSpace(policyPath) == "" {
		return res, errors.New("policy file path is not configured")
	}
	if len(rawPayload) > maxPolicyFileBytes {
		return res, ErrImportPayloadTooLarge
	}

	add, err := normalizedExceptions(add)
	if err != nil {
		return res, err
	}
	if remove != "" {
		if len(add) > 0 || rawPayload != "" {
			return res, errors.New("Remove one exception at a time")
		}
		remove, err = NormalizeAllowedException(remove)
		if err != nil {
			return res, err
		}
	}
	editingExceptions := len(add) > 0 || remove != ""
	var candidates []importCandidate
	var parseInvalid []ImportInvalidItem
	if rawPayload != "" {
		candidates, parseInvalid, err = parseImportedBlockedSites(rawPayload)
		if err != nil {
			return res, err
		}
	}
	res.Invalid = append(res.Invalid, parseInvalid...)
	if !editingExceptions && len(candidates) == 0 && len(res.Invalid) == 0 {
		return res, ErrImportEmpty
	}

	// Validate every candidate strictly through NormalizeCustomBlockedSite BEFORE acquiring disk lock.
	validCandidates := make([]string, 0, len(candidates))
	for _, cand := range candidates {
		norm, normErr := NormalizeCustomBlockedSite(cand.raw)
		if normErr != nil {
			reason := strings.TrimPrefix(normErr.Error(), ErrInvalidBlockedSite.Error()+": ")
			res.Invalid = append(res.Invalid, ImportInvalidItem{
				Line:   cand.line,
				Raw:    truncateImportRaw(cand.raw),
				Reason: reason,
			})
			continue
		}
		validCandidates = append(validCandidates, norm)
	}

	err = withPolicyFileLock(ctx, policyPath, func() error {
		if preCommitCheck != nil {
			if err := preCommitCheck(ctx); err != nil {
				return err
			}
		}
		existingData, exists, err := readExistingPolicyForEdit(policyPath)
		if err != nil {
			return err
		}

		var cfg Config
		if exists {
			cfg, err = ParseConfigBytes(existingData)
			if err != nil {
				return fmt.Errorf("existing policy.yaml is invalid and cannot be safely edited: %w", err)
			}
		}

		builtInActive := cfg.BuiltInDefaultsEnabled()
		var (
			allAllowRules     []domainRule
			manualAllowRules  []domainRule
			builtInAllowRules []domainRule
		)
		if len(cfg.AllowDomains) > 0 {
			allAllowRules, err = parseDomainRules(cfg.AllowDomains)
			if err != nil {
				return err
			}
			manualAllowRules, builtInAllowRules = partitionAllowRules(allAllowRules)
		}

		existingKeys := make(map[string]struct{}, len(cfg.DenyDomains))
		customCount := 0
		updatedList := make([]string, 0, len(cfg.DenyDomains)+len(validCandidates))
		for _, item := range cfg.DenyDomains {
			t := strings.TrimSpace(item)
			if t == "" {
				continue
			}
			updatedList = append(updatedList, t)
			if k := canonicalSiteKey(t); k != "" {
				existingKeys[k] = struct{}{}
			}
			if !builtInActive || !IsDefaultBlockedDomain(t) {
				customCount++
			}
		}

		batchSeen := make(map[string]struct{}, len(validCandidates))
		exactHosts := slices.Concat(cfg.AllowedExceptions, add)
		var addedRules []domainRule
		for _, norm := range validCandidates {
			key := canonicalSiteKey(norm)
			newRules, rErr := parseDomainRules([]string{norm})
			if rErr != nil {
				return rErr
			}
			if len(newRules) != 1 {
				return ErrInvalidBlockedSite
			}
			// Validate before any skip or deduplication. Unlike custom denies,
			// repeated built-in rules do not override exact exceptions at runtime.
			isActiveBuiltIn := builtInActive && IsDefaultBlockedDomain(norm)
			if isActiveBuiltIn {
				if err := checkBuiltInDenyExceptions(newRules[0], exactHosts); err != nil {
					res.Invalid = append(res.Invalid, ImportInvalidItem{Raw: norm, Reason: err.Error()})
					return err
				}
				if isDeniedRuleOverridden(allAllowRules, newRules[0]) {
					isActiveBuiltIn = false
				}
			}
			if isActiveBuiltIn {
				res.Skipped = append(res.Skipped, norm)
				continue
			}
			if _, existsAlready := existingKeys[key]; existsAlready {
				res.Skipped = append(res.Skipped, norm)
				continue
			}
			if _, dupInBatch := batchSeen[key]; dupInBatch {
				res.Skipped = append(res.Skipped, norm)
				continue
			}
			if len(manualAllowRules) > 0 {
				if conflict, ok := firstIntersectingRule(manualAllowRules, newRules[0]); ok {
					res.Invalid = append(res.Invalid, ImportInvalidItem{
						Raw:    norm,
						Reason: fmt.Sprintf("Conflicts with allow_domains rule (%s)", conflict.raw),
					})
					batchSeen[key] = struct{}{}
					continue
				}
			}
			if customCount >= MaxCustomBlockedSitesCount {
				res.Invalid = append(res.Invalid, ImportInvalidItem{
					Raw:    norm,
					Reason: ErrCustomSiteLimitReached.Error(),
				})
				continue
			}
			batchSeen[key] = struct{}{}
			updatedList = append(updatedList, norm)
			res.Added = append(res.Added, norm)
			addedRules = append(addedRules, newRules[0])
			customCount++
		}

		if len(res.Added) == 0 && !editingExceptions {
			return nil
		}
		outBytes := existingData
		if len(res.Added) > 0 {
			outBytes, err = rewritePolicyDenyDomains(existingData, exists, updatedList)
			if err != nil {
				return err
			}
		}
		if len(builtInAllowRules) > 0 && len(addedRules) > 0 {
			pruned := false
			updatedAllow := make([]string, 0, len(cfg.AllowDomains))
			for _, item := range cfg.AllowDomains {
				t := strings.TrimSpace(item)
				if t == "" {
					continue
				}
				parsedItem, pErr := parseDomainRules([]string{t})
				covered := false
				if pErr == nil && len(parsedItem) == 1 && IsDefaultBlockedDomain(t) {
					for i := range addedRules {
						if domainRuleCoversPtr(&addedRules[i], &parsedItem[0]) {
							covered = true
							break
						}
					}
				}
				if covered {
					pruned = true
					continue
				}
				updatedAllow = append(updatedAllow, t)
			}
			if pruned {
				outBytes, err = rewritePolicyListField(outBytes, true, "allow_domains", updatedAllow)
				if err != nil {
					return err
				}
			}
		}
		outBytes, err = pruneCoveredExceptions(outBytes, cfg.AllowedExceptions, addedRules)
		if err != nil {
			return err
		}
		if editingExceptions {
			if len(res.Invalid) > 0 {
				return errors.New("Resolve invalid hidden sites before allowing exceptions")
			}
			outBytes, err = updateExceptions(outBytes, exists || len(res.Added) > 0, add, remove, &res)
			if err != nil {
				return err
			}
			if len(res.Added) == 0 && len(res.Allowed) == 0 && remove == "" {
				return nil
			}
		}
		if len(outBytes) > maxPolicyFileBytes {
			return ErrPolicyFileTooLarge
		}
		if _, err := ParseConfigBytes(outBytes); err != nil {
			return fmt.Errorf("generated policy validation failed: %w", err)
		}
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		return writePolicyFileAtomic(ctx, policyPath, outBytes)
	})
	if err != nil {
		// Added and Allowed are staged in memory until the single rename succeeds.
		res.Added = nil
		res.Allowed = nil
		return res, err
	}
	return res, nil
}

// parseImportedBlockedSites parses either a YAML mapping (extracting ONLY deny_domains while
// strictly ignoring allow_domains, use_default_deny_domains, mode, readonly, etc.) or a plain
// multi-line domain list (ignoring blank lines and # comments).
func parseImportedBlockedSites(rawPayload string) ([]importCandidate, []ImportInvalidItem, error) {
	trimmed := strings.TrimSpace(rawPayload)
	if trimmed == "" {
		return nil, nil, ErrImportEmpty
	}

	// First check if the payload is a YAML mapping (e.g., exported policy.yaml snippet).
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(rawPayload), &doc); err == nil &&
		doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		root := resolveYAMLAlias(doc.Content[0])
		if root != nil && root.Kind == yaml.MappingNode {
			var candidates []importCandidate
			var invalid []ImportInvalidItem
			foundDenyKey := false
			for i := 0; i+1 < len(root.Content); i += 2 {
				kNode := resolveYAMLAlias(root.Content[i])
				vNode := resolveYAMLAlias(root.Content[i+1])
				if kNode == nil || kNode.Kind != yaml.ScalarNode {
					continue
				}
				if strings.TrimSpace(kNode.Value) != "deny_domains" {
					// Strictly ignore allow_domains, use_default_deny_domains, mode, readonly, etc.
					continue
				}
				foundDenyKey = true
				if vNode == nil || vNode.Tag == "!!null" {
					break
				}
				if vNode.Kind != yaml.SequenceNode {
					invalid = append(invalid, ImportInvalidItem{
						Line:   vNode.Line,
						Raw:    truncateImportRaw(vNode.Value),
						Reason: "deny_domains must be a YAML list of domains",
					})
					break
				}
				for _, elem := range vNode.Content {
					elem = resolveYAMLAlias(elem)
					if elem == nil || elem.Kind != yaml.ScalarNode || elem.Tag != "!!str" {
						line := 0
						val := ""
						if elem != nil {
							line = elem.Line
							val = elem.Value
						}
						invalid = append(invalid, ImportInvalidItem{
							Line:   line,
							Raw:    truncateImportRaw(val),
							Reason: "Each deny_domains entry must be a domain string",
						})
						continue
					}
					if strings.TrimSpace(elem.Value) == "" {
						continue
					}
					candidates = append(candidates, importCandidate{
						line: elem.Line,
						raw:  elem.Value,
					})
				}
			}
			if !foundDenyKey {
				return nil, nil, ErrImportEmpty
			}
			return candidates, invalid, nil
		}
	}

	// Plain-text multi-line list (also tolerating bare "- domain" YAML bullet lines).
	lines := strings.Split(rawPayload, "\n")
	candidates := make([]importCandidate, 0, len(lines))
	for idx, line := range lines {
		clean := strings.TrimSuffix(line, "\r")
		trimmedLine := strings.TrimSpace(clean)
		if trimmedLine == "" || strings.HasPrefix(trimmedLine, "#") {
			continue
		}
		if strings.HasPrefix(trimmedLine, "- ") {
			trimmedLine = strings.TrimSpace(trimmedLine[2:])
			if trimmedLine == "" || strings.HasPrefix(trimmedLine, "#") {
				continue
			}
		}
		// Strip trailing inline comment preceded by whitespace (e.g. "x.com # social").
		if hashIdx := strings.Index(trimmedLine, " #"); hashIdx > 0 {
			trimmedLine = strings.TrimSpace(trimmedLine[:hashIdx])
		} else if hashIdx := strings.Index(trimmedLine, "\t#"); hashIdx > 0 {
			trimmedLine = strings.TrimSpace(trimmedLine[:hashIdx])
		}
		if len(trimmedLine) >= 2 &&
			((trimmedLine[0] == '"' && trimmedLine[len(trimmedLine)-1] == '"') ||
				(trimmedLine[0] == '\'' && trimmedLine[len(trimmedLine)-1] == '\'')) {
			trimmedLine = strings.TrimSpace(trimmedLine[1 : len(trimmedLine)-1])
		}
		if trimmedLine == "" {
			continue
		}
		candidates = append(candidates, importCandidate{
			line: idx + 1,
			raw:  trimmedLine,
		})
	}
	return candidates, nil, nil
}

func truncateImportRaw(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}
