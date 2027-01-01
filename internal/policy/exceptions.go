package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// NormalizeAllowedException accepts only one literal DNS host covered by a
// built-in rule. Never pass user input to the glob parser as an allow pattern.
func NormalizeAllowedException(raw string) (string, error) {
	host := strings.Trim(raw, " ")
	if len(host) > MaxCustomBlockedSiteLength+1 || strings.ContainsAny(host, "*/:") || strings.ContainsFunc(host, func(r rune) bool { return r > 127 }) {
		return "", errors.New("Enter one exact domain without a scheme, path, port or wildcard")
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(host) > MaxCustomBlockedSiteLength {
		return "", errors.New("Domain is too long")
	}
	if err := validateCustomHostPattern(host); err != nil {
		return "", err
	}
	ensureBuiltInIndex()
	for _, rule := range preparsedBuiltInRules {
		if matchHostPattern(rule.hostPattern, host) {
			return host, nil
		}
	}
	return "", errors.New("Enter a domain protected by the built-in rules")
}

func normalizedExceptions(raw []string) ([]string, error) {
	if len(raw) > MaxCustomBlockedSitesCount {
		return nil, errors.New("Too many allowed exceptions (max 500)")
	}
	var hosts []string
	for _, s := range raw {
		h, err := NormalizeAllowedException(s)
		if err != nil {
			return nil, fmt.Errorf("allowed_exceptions: %w", err)
		}
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	return slices.Compact(hosts), nil
}

// A built-in deny is normally skipped as redundant. An exact exception can
// expose even one host under a wildcard, or all paths of a path-based default.
func checkBuiltInDenyExceptions(deny domainRule, hosts []string) error {
	for _, host := range hosts {
		if matchHostPattern(deny.hostPattern, host) {
			return fmt.Errorf("Hidden rule %s conflicts with allowed_exceptions entry %s. Remove the exception first", deny.raw, host)
		}
	}
	return nil
}

// Remove superseded exceptions from the pending policy bytes before the
// atomic rename. Path- and port-limited denies leave the rest of a host visible.
func pruneCoveredExceptions(data []byte, hosts []string, added []domainRule) ([]byte, error) {
	if len(hosts) == 0 || len(added) == 0 {
		return data, nil
	}
	exceptions, err := parseDomainRules(hosts)
	if err != nil {
		return nil, err
	}
	kept := make([]string, 0, len(hosts))
nextHost:
	for i := range exceptions {
		for j := range added {
			if domainRuleCoversPtr(&added[j], &exceptions[i]) {
				continue nextHost
			}
		}
		kept = append(kept, exceptions[i].hostPattern)
	}
	if len(kept) == len(hosts) {
		return data, nil
	}
	return rewritePolicyListField(data, true, "allowed_exceptions", kept)
}

// Apply the confirmed hosts under the same lock and atomic rename as any
// imported deny rules. A hidden-only import never calls this with additions.
func updateExceptions(data []byte, exists bool, add []string, remove string, res *ImportSitesResult) ([]byte, error) {
	cfg, err := ParseConfigBytes(data)
	if err != nil {
		return nil, err
	}
	hosts := cfg.AllowedExceptions
	if remove != "" {
		if !slices.Contains(hosts, remove) {
			return nil, ErrBuiltInSiteNotAllowed
		}
		hosts = slices.DeleteFunc(hosts, func(s string) bool { return s == remove })
	} else {
		if !cfg.BuiltInDefaultsEnabled() {
			return nil, ErrBuiltInDefaultsDisabled
		}
		deny, err := parseDomainRules(cfg.DenyDomains)
		if err != nil {
			return nil, err
		}
		allow, err := parseDomainRules(cfg.AllowDomains)
		if err != nil {
			return nil, err
		}
		targets, err := parseDomainRules(add)
		if err != nil {
			return nil, err
		}
		for _, target := range targets {
			host := target.hostPattern
			for _, rule := range deny {
				if !IsDefaultBlockedDomain(rule.raw) && domainRuleCoversPtr(&rule, &target) {
					return nil, fmt.Errorf("%w (%s)", ErrBuiltInAllowBlockedByCustomDeny, host)
				}
			}
			if slices.Contains(hosts, host) || isDeniedRuleOverridden(allow, target) {
				res.Skipped = append(res.Skipped, host)
				continue
			}
			hosts = append(hosts, host)
			res.Allowed = append(res.Allowed, host)
		}
		if len(res.Allowed) == 0 {
			return data, nil
		}
	}
	out, err := rewritePolicyListField(data, exists, "allowed_exceptions", hosts)
	if err != nil {
		return nil, err
	}
	after, err := ParseConfigBytes(out)
	if err != nil {
		return nil, err
	}
	if remove != "" && slices.Contains(after.AllowedExceptions, remove) {
		return nil, ErrInheritedMergeRule
	}
	return out, nil
}
