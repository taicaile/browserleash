package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/publicsuffix"
	"gopkg.in/yaml.v3"
)

const (
	// MaxCustomBlockedSiteLength bounds the normalized length of a custom blocked domain/path rule.
	MaxCustomBlockedSiteLength = 253
	// MaxCustomBlockedSitesCount bounds the maximum number of custom blocked sites in policy.yaml.
	MaxCustomBlockedSitesCount = 500
	// defaultPolicyLockTimeout bounds lock waits when the caller provides a context without a deadline.
	defaultPolicyLockTimeout = 5 * time.Second
)

var (
	// ErrInvalidBlockedSite indicates a malformed or overly broad custom blocked site pattern.
	ErrInvalidBlockedSite = errors.New("invalid blocked site")
	// ErrDuplicateBuiltInSite indicates the requested site is already covered by built-in defaults.
	ErrDuplicateBuiltInSite = errors.New("Already protected by built-in defaults")
	// ErrDuplicateCustomSite indicates the requested site is already in the user's custom list.
	ErrDuplicateCustomSite = errors.New("Already in your custom list")
	// ErrShadowedByAllowRule indicates the requested block rule is shadowed by an existing allow_domains entry.
	ErrShadowedByAllowRule = errors.New("Already allowed by an existing allow_domains exception in your policy file")
	// ErrCustomSiteLimitReached indicates the custom blocked site cap was reached.
	ErrCustomSiteLimitReached = errors.New("Custom blocked sites limit reached (max 500)")
	// ErrBuiltInSiteImmutable indicates an attempt to remove a built-in default site.
	ErrBuiltInSiteImmutable = errors.New("Built-in protected sites cannot be removed")
	// ErrCustomSiteNotFound indicates the requested site was not present in custom deny_domains.
	ErrCustomSiteNotFound = errors.New("Site is not in your custom list")
	// ErrPolicyFileTooLarge indicates saving the updated policy would exceed the 1 MiB file cap.
	ErrPolicyFileTooLarge = errors.New("Saving this change would exceed the 1 MiB policy file size limit")
	// ErrInheritedMergeRule indicates a rule remained active via YAML anchor/merge after removal.
	ErrInheritedMergeRule = errors.New("This rule is inherited from a YAML merge in your policy file and must be edited manually")
	// ErrNotBuiltInSite indicates a site toggled for built-in exception is not a built-in default rule.
	ErrNotBuiltInSite = errors.New("Only built-in protected sites can be toggled here")
	// ErrBuiltInSiteAlreadyAllowed indicates the built-in site is already explicitly allowed.
	ErrBuiltInSiteAlreadyAllowed = errors.New("This site is already allowed")
	// ErrBuiltInSiteNotAllowed indicates the built-in site is not currently in allow_domains.
	ErrBuiltInSiteNotAllowed = errors.New("This site is already protected")
	// ErrBuiltInSiteShadowedByBroadAllow indicates a broader manual allow_domains rule still covers this built-in site.
	ErrBuiltInSiteShadowedByBroadAllow = errors.New("This site is allowed by a broader manual allow_domains rule in policy.yaml")
	// ErrBuiltInSiteShadowedByPartialOverlap indicates no exact exception was present to remove,
	// and an overlapping manual allow_domains rule in policy.yaml still allows matching paths.
	ErrBuiltInSiteShadowedByPartialOverlap = errors.New("This site is partially allowed by an overlapping manual allow_domains rule in policy.yaml")
	// ErrBuiltInSiteStillShadowedByBroadAllow indicates the exact allow entry was removed,
	// but a broader allow_domains rule in policy.yaml still allows the site.
	ErrBuiltInSiteStillShadowedByBroadAllow = errors.New("Removed the exact exception, but a broader allow_domains rule in policy.yaml still allows this site")
	// ErrBuiltInSitePartiallyAllowedByOverlap indicates the exact allow entry was removed,
	// so protection is only partially restored because an overlapping allow_domains rule still allows matching paths.
	ErrBuiltInSitePartiallyAllowedByOverlap = errors.New("Removed the exact exception, but another allow_domains rule in policy.yaml still allows matching paths")
	// ErrBuiltInSiteCurrentlyAllowed indicates Hide/Add targeted a built-in site that is currently visible via allow_domains.
	ErrBuiltInSiteCurrentlyAllowed = errors.New("This built-in site is currently visible because of an allow_domains exception. Use Protect again in Rules to hide it")
	// ErrBuiltInAllowBlockedByCustomDeny indicates Allow targeted a built-in site that is still blocked by a custom deny_domains rule.
	ErrBuiltInAllowBlockedByCustomDeny = errors.New("Cannot allow this built-in site because a custom hidden site rule still blocks it")
	// ErrBuiltInDefaultsDisabled indicates built-in default rules are disabled in policy.yaml.
	ErrBuiltInDefaultsDisabled = errors.New("Built-in protected sites are disabled in policy.yaml (use_default_deny_domains: false)")
	// ErrImportPayloadTooLarge indicates the pasted/uploaded import payload exceeds the 1 MiB cap.
	ErrImportPayloadTooLarge = errors.New("Import payload exceeds the 1 MiB safety limit")
	// ErrImportEmpty indicates no rules were found in the import input.
	ErrImportEmpty = errors.New("Paste one or more domains (or a deny_domains YAML list) to import")
)

// inProcessPolicyLocks serializes same-process edits per canonical policy path using
// context-cancellable 1-slot channel semaphores alongside the OS advisory file lock.
var (
	inProcessPolicyLocksMu sync.Mutex
	inProcessPolicyLocks   = make(map[string]chan struct{})
)

func getInProcessPolicyLock(policyPath string) chan struct{} {
	key := filepath.Clean(policyPath)
	if abs, err := filepath.Abs(key); err == nil {
		key = abs
	}
	inProcessPolicyLocksMu.Lock()
	defer inProcessPolicyLocksMu.Unlock()
	ch, ok := inProcessPolicyLocks[key]
	if !ok {
		ch = make(chan struct{}, 1)
		inProcessPolicyLocks[key] = ch
	}
	return ch
}

func withPolicyFileLock(ctx context.Context, policyPath string, fn func() error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultPolicyLockTimeout)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	memSem := getInProcessPolicyLock(policyPath)
	select {
	case memSem <- struct{}{}:
		defer func() { <-memSem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	dir := filepath.Dir(policyPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create policy directory: %w", err)
	}

	lockPath := filepath.Join(dir, "."+filepath.Base(policyPath)+".lock")
	if fi, err := os.Lstat(lockPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return ErrPolicySymlink
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat policy lock file: %w", err)
	}

	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open policy lock file: %w", err)
	}
	defer lockFile.Close()

	if fi, err := lockFile.Stat(); err != nil || !fi.Mode().IsRegular() {
		return ErrPolicySymlink
	}

	backoff := 10 * time.Millisecond
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		locked, err := tryLockPolicyFile(lockFile)
		if err != nil {
			return fmt.Errorf("lock policy file: %w", err)
		}
		if locked {
			break
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if backoff < 25*time.Millisecond {
			backoff += 5 * time.Millisecond
		}
	}
	defer func() { _ = unlockPolicyFile(lockFile) }()

	// Fail closed immediately if the context expired while acquiring the lock.
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn()
}

// validateRawSiteInput rejects Unicode controls (Cc incl. C0/C1), format/bidi chars (Cf),
// line/paragraph separators (Zl/Zp), non-ASCII whitespace (such as U+00A0 NBSP), and
// tabs/newlines BEFORE trimming, for both add and remove operations.
func validateRawSiteInput(raw string) error {
	for _, r := range raw {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return fmt.Errorf("%w: Domain cannot contain control or hidden formatting characters", ErrInvalidBlockedSite)
		}
		if unicode.IsSpace(r) && r != ' ' {
			return fmt.Errorf("%w: Domain cannot contain tabs, newlines, or special whitespace", ErrInvalidBlockedSite)
		}
		switch r {
		case '@', '\uFF20', '\uFE6B':
			return fmt.Errorf("%w: Domain cannot include credentials or @ characters", ErrInvalidBlockedSite)
		case '\\', '\uFF3C', '\uFF0F':
			return fmt.Errorf("%w: Domain contains invalid slash characters", ErrInvalidBlockedSite)
		}
	}
	return nil
}

// NormalizeCustomBlockedSite strictly validates and normalizes a user-entered blocked site pattern
// (e.g. "x.com", "*.internal.company.com", "github.com/myorg/*").
// It validates raw runes BEFORE trimming, trims surrounding ASCII spaces, strips optional leading
// http:// or https:// scheme, lowercases the host, preserves path case, rejects percent-encoded
// paths (%), query/fragment/credentials, overly broad wildcards (using ICANN public suffix list),
// and enforces the 253-character cap.
func NormalizeCustomBlockedSite(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: Enter a website domain like x.com or *.company.com", ErrInvalidBlockedSite)
	}
	if err := validateRawSiteInput(raw); err != nil {
		return "", err
	}

	trimmed := strings.Trim(raw, " ")
	if trimmed == "" {
		return "", fmt.Errorf("%w: Enter a website domain like x.com or *.company.com", ErrInvalidBlockedSite)
	}
	if strings.ContainsRune(trimmed, ' ') {
		return "", fmt.Errorf("%w: Domain cannot contain spaces", ErrInvalidBlockedSite)
	}
	if strings.ContainsAny(trimmed, "?#") {
		return "", fmt.Errorf("%w: Remove query strings (?) and fragments (#)", ErrInvalidBlockedSite)
	}
	if strings.ContainsRune(trimmed, '%') {
		return "", fmt.Errorf("%w: Percent-encoded paths are not supported; enter the plain path", ErrInvalidBlockedSite)
	}

	rest := trimmed
	lower := strings.ToLower(rest)
	switch {
	case strings.HasPrefix(lower, "https://"):
		rest = rest[len("https://"):]
	case strings.HasPrefix(lower, "http://"):
		rest = rest[len("http://"):]
	default:
		if strings.Contains(rest, "://") {
			return "", fmt.Errorf("%w: Enter a website domain without non-web schemes", ErrInvalidBlockedSite)
		}
	}

	if rest == "" {
		return "", fmt.Errorf("%w: Enter a website domain like x.com or *.company.com", ErrInvalidBlockedSite)
	}

	hostPort := rest
	pathPat := ""
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		hostPort = rest[:idx]
		pathPat = rest[idx:]
	}

	if hostPort == "" {
		return "", fmt.Errorf("%w: Enter a valid website domain", ErrInvalidBlockedSite)
	}

	hostPat, port, err := parseRuleHostPort(hostPort, "")
	if err != nil {
		return "", fmt.Errorf("%w: Enter a valid website domain (e.g. x.com or *.company.com)", ErrInvalidBlockedSite)
	}
	if err := validateCustomHostPattern(hostPat); err != nil {
		return "", err
	}

	// Normalize optional path: strip bare "/" when no path segment was given, preserve explicit paths.
	normPath := ""
	if pathPat != "" && pathPat != "/" {
		normPath = normalizeRulePath(pathPat)
		if normPath == "/" {
			normPath = ""
		}
	}

	// Reconstruct canonical normalized pattern.
	var sb strings.Builder
	if strings.Contains(hostPat, ":") {
		sb.WriteByte('[')
		sb.WriteString(hostPat)
		sb.WriteByte(']')
	} else {
		sb.WriteString(hostPat)
	}
	if port > 0 {
		sb.WriteByte(':')
		sb.WriteString(strconv.Itoa(port))
	}
	if normPath != "" {
		sb.WriteString(normPath)
	}
	normalized := sb.String()

	if len(normalized) > MaxCustomBlockedSiteLength {
		return "", fmt.Errorf("%w: Domain rule must be %d characters or fewer", ErrInvalidBlockedSite, MaxCustomBlockedSiteLength)
	}

	// Verify the policy engine itself compiles this exact pattern without error.
	if _, err := parseDomainRules([]string{normalized}); err != nil {
		return "", fmt.Errorf("%w: Enter a valid website domain", ErrInvalidBlockedSite)
	}
	return normalized, nil
}

func validateCustomHostPattern(host string) error {
	if host == "" {
		return fmt.Errorf("%w: Enter a valid website domain", ErrInvalidBlockedSite)
	}
	// Accept valid IPv4 or IPv6 literals directly (without wildcards).
	if ip := net.ParseIP(host); ip != nil {
		return nil
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return fmt.Errorf("%w: Domain cannot start, end, or repeat dots", ErrInvalidBlockedSite)
	}
	if strings.Contains(host, "**") || strings.Contains(host, "*.*") {
		return fmt.Errorf("%w: Wildcard pattern is too broad", ErrInvalidBlockedSite)
	}

	// Validate allowed hostname/wildcard characters strictly.
	for i := 0; i < len(host); i++ {
		c := host[i]
		isLowerAlpha := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLowerAlpha && !isDigit && c != '.' && c != '-' && c != '*' {
			return fmt.Errorf("%w: Domain contains unsupported character %q", ErrInvalidBlockedSite, string(c))
		}
	}

	labels := strings.Split(host, ".")
	wildcardCount := 0
	wildcardIdx := -1
	nonWildcardLabels := 0

	for i, lbl := range labels {
		if lbl == "" {
			return fmt.Errorf("%w: Domain has an empty label", ErrInvalidBlockedSite)
		}
		if len(lbl) > 63 {
			return fmt.Errorf("%w: Domain label is too long", ErrInvalidBlockedSite)
		}
		if strings.HasPrefix(lbl, "-") || strings.HasSuffix(lbl, "-") {
			return fmt.Errorf("%w: Domain label cannot start or end with a hyphen", ErrInvalidBlockedSite)
		}
		if strings.Contains(lbl, "*") {
			if lbl != "*" {
				return fmt.Errorf("%w: Use clean wildcard labels like *.company.com", ErrInvalidBlockedSite)
			}
			wildcardCount++
			wildcardIdx = i
			continue
		}
		nonWildcardLabels++
	}

	if wildcardCount > 0 {
		// Reject multiple/repeated wildcard labels (e.g. "*.*.com", "*.*.co.uk", "*.example.*").
		if wildcardCount > 1 {
			return fmt.Errorf("%w: Use a single subdomain wildcard like *.company.com", ErrInvalidBlockedSite)
		}
		// Reject "*" or single-label wildcards or trailing wildcards like "company.*".
		if nonWildcardLabels < 2 {
			return fmt.Errorf("%w: Pattern %q is too broad; include a specific domain like *.company.com", ErrInvalidBlockedSite, host)
		}
		tailLabels := labels[wildcardIdx+1:]
		if len(tailLabels) < 2 {
			return fmt.Errorf("%w: Pattern %q is too broad; include a specific domain like *.company.com", ErrInvalidBlockedSite, host)
		}
		// Use the full Public Suffix List so ALL ICANN/managed public suffixes (e.g. "*.co.il",
		// "*.org.nz", "*.com.co", "*.co.uk") are rejected while registrable domains ("*.example.co.uk",
		// "*.company.com", "*.internal.company.local") are accepted.
		tailHost := strings.Join(tailLabels, ".")
		if _, err := publicsuffix.EffectiveTLDPlusOne(tailHost); err != nil {
			return fmt.Errorf("%w: Pattern %q is too broad; include a specific domain name", ErrInvalidBlockedSite, host)
		}
		tld := labels[len(labels)-1]
		if len(tld) < 2 {
			return fmt.Errorf("%w: Domain ending .%s is not valid", ErrInvalidBlockedSite, tld)
		}
		return nil
	}

	// Non-wildcard host: allow "localhost" or multi-label DNS domains with a valid TLD.
	if host == "localhost" {
		return nil
	}
	if len(labels) < 2 {
		return fmt.Errorf("%w: Include a full domain name like x.com or internal.company.com", ErrInvalidBlockedSite)
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return fmt.Errorf("%w: Domain ending .%s is not valid", ErrInvalidBlockedSite, tld)
	}
	return nil
}

// canonicalSiteKey returns a stable comparison key for deduplicating domain/path rules:
// host is case-insensitive while path case is preserved (matching policy evaluation semantics).
func canonicalSiteKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if norm, err := NormalizeCustomBlockedSite(trimmed); err == nil {
		return norm
	}
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "https://"):
		trimmed = trimmed[len("https://"):]
	case strings.HasPrefix(lower, "http://"):
		trimmed = trimmed[len("http://"):]
	}
	if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
		hostPart := strings.ToLower(strings.TrimSuffix(trimmed[:idx], "."))
		pathPart := trimmed[idx:]
		if pathPart == "/" {
			return hostPart
		}
		return hostPart + normalizeRulePath(pathPart)
	}
	return strings.ToLower(strings.TrimSuffix(trimmed, "."))
}

var (
	builtInIndexOnce      sync.Once
	builtInDomainByKey    map[string]string
	preparsedBuiltInRules []domainRule
)

func ensureBuiltInIndex() {
	builtInIndexOnce.Do(func() {
		builtInDomainByKey = make(map[string]string, len(DefaultDenyDomains))
		for _, d := range DefaultDenyDomains {
			if k := canonicalSiteKey(d); k != "" {
				builtInDomainByKey[k] = d
			}
		}
		if rules, err := parseDomainRules(DefaultDenyDomains); err == nil {
			preparsedBuiltInRules = rules
		}
	})
}

func getPreparsedBuiltInRules() []domainRule {
	ensureBuiltInIndex()
	if len(preparsedBuiltInRules) == 0 {
		return nil
	}
	out := make([]domainRule, len(preparsedBuiltInRules))
	copy(out, preparsedBuiltInRules)
	return out
}

func partitionAllowRules(allowRules []domainRule) (manual []domainRule, builtIn []domainRule) {
	if len(allowRules) == 0 {
		return nil, nil
	}
	ensureBuiltInIndex()
	for _, r := range allowRules {
		key := domainRuleCanonicalKey(r)
		if _, isBuiltIn := builtInDomainByKey[key]; isBuiltIn {
			builtIn = append(builtIn, r)
		} else {
			manual = append(manual, r)
		}
	}
	return manual, builtIn
}

// CanonicalBuiltInDomain returns the exact canonical pattern from DefaultDenyDomains
// when pattern matches a built-in default rule (host case-insensitive, path case-sensitive).
func CanonicalBuiltInDomain(pattern string) (string, bool) {
	key := canonicalSiteKey(pattern)
	if key == "" {
		return "", false
	}
	ensureBuiltInIndex()
	d, ok := builtInDomainByKey[key]
	return d, ok
}

// IsDefaultBlockedDomain reports whether pattern matches one of the built-in DefaultDenyDomains.
func IsDefaultBlockedDomain(pattern string) bool {
	_, ok := CanonicalBuiltInDomain(pattern)
	return ok
}

// SameBlockedSiteRule reports whether two blocked site patterns refer to the same canonical rule
// (host compared case-insensitively, path compared case-sensitively).
func SameBlockedSiteRule(a, b string) bool {
	ka := canonicalSiteKey(a)
	kb := canonicalSiteKey(b)
	return ka != "" && ka == kb
}

// AddCustomBlockedSiteToFile validates rawPattern and atomically updates policyPath under
// a bounded advisory file lock while preserving all other fields.
func AddCustomBlockedSiteToFile(policyPath string, rawPattern string) (string, error) {
	return AddCustomBlockedSiteToFileContext(context.Background(), policyPath, rawPattern)
}

// AddCustomBlockedSiteToFileContext is the context-aware variant of AddCustomBlockedSiteToFile.
// If ctx expires or is cancelled before atomic rename, it returns ctx.Err() without modifying disk.
func AddCustomBlockedSiteToFileContext(ctx context.Context, policyPath string, rawPattern string) (string, error) {
	return AddCustomBlockedSiteToFileWithHook(ctx, policyPath, rawPattern, nil)
}

// AddCustomBlockedSiteToFileWithHook executes AddCustomBlockedSiteToFileContext and, when non-nil,
// invokes preCommitCheck AFTER acquiring the advisory file lock and BEFORE reading/writing disk.
func AddCustomBlockedSiteToFileWithHook(
	ctx context.Context,
	policyPath string,
	rawPattern string,
	preCommitCheck func(context.Context) error,
) (string, error) {
	normalized, _, err := AddCustomBlockedSiteToFileWithHookOutcome(ctx, policyPath, rawPattern, preCommitCheck)
	return normalized, err
}

// AddCustomBlockedSiteToFileWithHookOutcome validates rawPattern and atomically updates policyPath.
// When rawPattern normalizes to an exact built-in domain currently present in allowed_exceptions,
// it atomically removes that exact host from allowed_exceptions (restoring built-in protection
// without adding a duplicate deny_domains entry) and returns restoredBuiltInException=true.
func AddCustomBlockedSiteToFileWithHookOutcome(
	ctx context.Context,
	policyPath string,
	rawPattern string,
	preCommitCheck func(context.Context) error,
) (string, bool, error) {
	if strings.TrimSpace(policyPath) == "" {
		return "", false, errors.New("policy file path is not configured")
	}
	normalized, err := NormalizeCustomBlockedSite(rawPattern)
	if err != nil {
		return "", false, err
	}

	restoredBuiltInException := false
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

		newRules, err := parseDomainRules([]string{normalized})
		if err != nil {
			return err
		}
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

		// Check built-in default coverage AFTER checking active allow_domains exceptions so
		// hiding a currently-allowed built-in (e.g. dash.cloudflare.com) reports the active
		// allow exception instead of falsely claiming it is already protected!
		if cfg.BuiltInDefaultsEnabled() && IsDefaultBlockedDomain(normalized) {
			if slices.Contains(cfg.AllowedExceptions, normalized) {
				if len(newRules) == 1 && len(allAllowRules) > 0 {
					if conflict, ok := firstIntersectingRule(allAllowRules, newRules[0]); ok {
						return fmt.Errorf("%w (%s)", ErrBuiltInSiteCurrentlyAllowed, conflict.raw)
					}
				}
				kept := slices.DeleteFunc(slices.Clone(cfg.AllowedExceptions), func(s string) bool {
					return s == normalized
				})
				outBytes, err := rewritePolicyListField(existingData, exists, "allowed_exceptions", kept)
				if err != nil {
					return err
				}
				if len(outBytes) > maxPolicyFileBytes {
					return ErrPolicyFileTooLarge
				}
				after, err := ParseConfigBytes(outBytes)
				if err != nil {
					return fmt.Errorf("generated policy validation failed: %w", err)
				}
				if slices.Contains(after.AllowedExceptions, normalized) {
					return ErrInheritedMergeRule
				}
				if ctx != nil {
					if err := ctx.Err(); err != nil {
						return err
					}
				}
				if err := writePolicyFileAtomic(ctx, policyPath, outBytes); err != nil {
					return err
				}
				restoredBuiltInException = true
				return nil
			}
			if err := checkBuiltInDenyExceptions(newRules[0], cfg.AllowedExceptions); err != nil {
				return err
			}
			if len(newRules) == 1 && len(allAllowRules) > 0 {
				if conflict, ok := firstIntersectingRule(allAllowRules, newRules[0]); ok {
					return fmt.Errorf("%w (%s)", ErrBuiltInSiteCurrentlyAllowed, conflict.raw)
				}
			}
			return ErrDuplicateBuiltInSite
		}

		// Check allow_domains conflicts:
		// 1. Any manual (non-built-in) allow_domains rule that intersects the requested block rule
		//    across host, port, AND path (e.g. "*.example.com/private/*" vs "team.example.com")
		//    fails closed with ErrShadowedByAllowRule so Hide never promises protection while a
		//    matching tab remains visible.
		// 2. Any narrower built-in allow_domains exception strictly covered by the new custom
		//    block rule (e.g. github.com/settings/* when hiding github.com) is pruned cleanly
		//    in the same atomic write so disk and UI stay consistent with CheckURL.
		var updatedAllow []string
		pruneBuiltInAllow := false
		if len(cfg.AllowDomains) > 0 && len(newRules) == 1 {
			if conflict, ok := firstIntersectingRule(manualAllowRules, newRules[0]); ok {
				return fmt.Errorf("%w (%s)", ErrShadowedByAllowRule, conflict.raw)
			}
			if hasCoveredAllowRule(newRules[0], builtInAllowRules) {
				pruneBuiltInAllow = true
				updatedAllow = make([]string, 0, len(cfg.AllowDomains))
				for _, item := range cfg.AllowDomains {
					t := strings.TrimSpace(item)
					if t == "" {
						continue
					}
					parsedItem, pErr := parseDomainRules([]string{t})
					if pErr == nil && len(parsedItem) == 1 &&
						IsDefaultBlockedDomain(t) &&
						domainRuleCoversPtr(&newRules[0], &parsedItem[0]) {
						continue
					}
					updatedAllow = append(updatedAllow, t)
				}
			}
		}

		// Check duplicate & count cap against existing custom deny_domains.
		normKey := canonicalSiteKey(normalized)
		builtInDefaultsOn := cfg.BuiltInDefaultsEnabled()
		customCount := 0
		for _, item := range cfg.DenyDomains {
			itemKey := canonicalSiteKey(item)
			if itemKey == "" {
				continue
			}
			if itemKey == normKey {
				return ErrDuplicateCustomSite
			}
			if !builtInDefaultsOn || !IsDefaultBlockedDomain(item) {
				customCount++
			}
		}
		if customCount >= MaxCustomBlockedSitesCount {
			return ErrCustomSiteLimitReached
		}

		updatedList := make([]string, 0, len(cfg.DenyDomains)+1)
		for _, item := range cfg.DenyDomains {
			if t := strings.TrimSpace(item); t != "" {
				updatedList = append(updatedList, t)
			}
		}
		updatedList = append(updatedList, normalized)

		outBytes, err := rewritePolicyDenyDomains(existingData, exists, updatedList)
		if err != nil {
			return err
		}
		if pruneBuiltInAllow {
			outBytes, err = rewritePolicyListField(outBytes, true, "allow_domains", updatedAllow)
			if err != nil {
				return err
			}
		}
		outBytes, err = pruneCoveredExceptions(outBytes, cfg.AllowedExceptions, newRules)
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
		return "", false, err
	}
	return normalized, restoredBuiltInException, nil
}

// RemoveCustomBlockedSiteFromFile removes all canonical matches of rawPattern from deny_domains
// in policyPath atomically under a bounded advisory file lock.
func RemoveCustomBlockedSiteFromFile(policyPath string, rawPattern string) (string, error) {
	return RemoveCustomBlockedSiteFromFileContext(context.Background(), policyPath, rawPattern)
}

// RemoveCustomBlockedSiteFromFileContext is the context-aware variant of RemoveCustomBlockedSiteFromFile.
// Path matching is strictly case-sensitive (host case-insensitive), ALL canonical host duplicates
// are removed in one pass, and an expired/cancelled ctx never commits changes to disk.
func RemoveCustomBlockedSiteFromFileContext(ctx context.Context, policyPath string, rawPattern string) (string, error) {
	return RemoveCustomBlockedSiteFromFileWithHook(ctx, policyPath, rawPattern, nil)
}

// RemoveCustomBlockedSiteFromFileWithHook executes RemoveCustomBlockedSiteFromFileContext and, when non-nil,
// invokes preCommitCheck AFTER acquiring the advisory file lock and BEFORE reading/writing disk.
func RemoveCustomBlockedSiteFromFileWithHook(
	ctx context.Context,
	policyPath string,
	rawPattern string,
	preCommitCheck func(context.Context) error,
) (string, error) {
	if strings.TrimSpace(policyPath) == "" {
		return "", errors.New("policy file path is not configured")
	}
	if rawPattern == "" {
		return "", ErrCustomSiteNotFound
	}
	if err := validateRawSiteInput(rawPattern); err != nil {
		return "", err
	}
	trimmed := strings.Trim(rawPattern, " ")
	if trimmed == "" || strings.ContainsRune(trimmed, ' ') {
		return "", ErrCustomSiteNotFound
	}
	targetKey := canonicalSiteKey(trimmed)
	if targetKey == "" {
		return "", ErrCustomSiteNotFound
	}

	var removed string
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
			if IsDefaultBlockedDomain(trimmed) {
				return ErrBuiltInSiteImmutable
			}
			return ErrCustomSiteNotFound
		}

		cfg, err := ParseConfigBytes(existingData)
		if err != nil {
			return fmt.Errorf("existing policy.yaml is invalid and cannot be safely edited: %w", err)
		}

		defaultsEnabled := cfg.BuiltInDefaultsEnabled()
		updatedList := make([]string, 0, len(cfg.DenyDomains))
		for _, item := range cfg.DenyDomains {
			t := strings.TrimSpace(item)
			if t == "" {
				continue
			}
			// Remove ALL canonical matches (host case-insensitive, path case-sensitive) in one pass.
			// Only treat DefaultDenyDomains entries as immutable when built-in defaults are enabled;
			// when use_default_deny_domains: false, user-imported entries are removable custom rules.
			if canonicalSiteKey(t) == targetKey {
				if defaultsEnabled && IsDefaultBlockedDomain(t) {
					return ErrBuiltInSiteImmutable
				}
				if removed == "" {
					removed = t
				}
				continue
			}
			updatedList = append(updatedList, t)
		}
		if removed == "" {
			if defaultsEnabled && IsDefaultBlockedDomain(trimmed) {
				return ErrBuiltInSiteImmutable
			}
			return ErrCustomSiteNotFound
		}

		outBytes, err := rewritePolicyDenyDomains(existingData, true, updatedList)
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
		// Verify the removed rule is genuinely absent after YAML merge/anchor expansion.
		for _, remaining := range parsedAfter.DenyDomains {
			if canonicalSiteKey(remaining) == targetKey {
				return ErrInheritedMergeRule
			}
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
	return removed, nil
}

func readExistingPolicyForEdit(policyPath string) ([]byte, bool, error) {
	fi, err := os.Lstat(policyPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("stat policy file: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, false, ErrPolicySymlink
	}
	data, _, err := ReadConfigFileSafeBytes(policyPath)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func rewritePolicyDenyDomains(existingData []byte, exists bool, denyDomains []string) ([]byte, error) {
	return rewritePolicyListField(existingData, exists, "deny_domains", denyDomains)
}

func rewritePolicyListField(existingData []byte, exists bool, fieldName string, values []string) ([]byte, error) {
	trimmed := strings.TrimSpace(string(existingData))
	if exists && strings.HasPrefix(trimmed, "{") {
		return rewriteJSONPolicyListField(existingData, fieldName, values)
	}
	return rewriteYAMLPolicyListField(existingData, exists, fieldName, values)
}

func rewriteJSONPolicyListField(existingData []byte, fieldName string, values []string) ([]byte, error) {
	raw := make(map[string]json.RawMessage)
	if err := json.Unmarshal(existingData, &raw); err != nil {
		return nil, fmt.Errorf("parse JSON policy for edit: %w", err)
	}
	if len(values) == 0 {
		delete(raw, fieldName)
	} else {
		enc, err := json.Marshal(values)
		if err != nil {
			return nil, err
		}
		raw[fieldName] = enc
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buf bytes.Buffer
	buf.WriteString("{\n")
	for i, k := range keys {
		kb, _ := json.Marshal(k)
		buf.WriteString("  ")
		buf.Write(kb)
		buf.WriteString(": ")
		var indented bytes.Buffer
		if err := json.Indent(&indented, raw[k], "  ", "  "); err == nil {
			buf.Write(indented.Bytes())
		} else {
			buf.Write(raw[k])
		}
		if i < len(keys)-1 {
			buf.WriteByte(',')
		}
		buf.WriteByte('\n')
	}
	buf.WriteString("}\n")
	return buf.Bytes(), nil
}

func rewriteYAMLPolicyListField(existingData []byte, exists bool, fieldName string, values []string) ([]byte, error) {
	var doc yaml.Node
	if exists && strings.TrimSpace(string(existingData)) != "" {
		if err := yaml.Unmarshal(existingData, &doc); err != nil {
			return nil, fmt.Errorf("parse YAML policy for edit: %w", err)
		}
	}

	var mapping *yaml.Node
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 && doc.Content[0].Kind == yaml.MappingNode {
		mapping = doc.Content[0]
	} else {
		mapping = &yaml.Node{
			Kind: yaml.MappingNode,
			Tag:  "!!map",
		}
		doc = yaml.Node{
			Kind:    yaml.DocumentNode,
			Content: []*yaml.Node{mapping},
		}
	}

	foundIdx := -1
	hasMergeKey := false
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		keyNode := mapping.Content[i]
		if keyNode.Value == "<<" || keyNode.Tag == "!!merge" {
			hasMergeKey = true
		}
		if keyNode.Value == fieldName {
			foundIdx = i
		}
	}

	seqNode := &yaml.Node{
		Kind: yaml.SequenceNode,
		Tag:  "!!seq",
	}
	// Retain existing YAML sequence and element nodes (and their inline/head/foot comments)
	// when preserving/appending entries so comments on deny_domains or allow_domains survive edits.
	existingElems := make(map[string][]*yaml.Node)
	if foundIdx >= 0 {
		oldVal := mapping.Content[foundIdx+1]
		if oldVal != nil {
			seqNode.HeadComment = oldVal.HeadComment
			seqNode.LineComment = oldVal.LineComment
			seqNode.FootComment = oldVal.FootComment
			if oldVal.Kind == yaml.SequenceNode {
				if oldVal.Style == yaml.FlowStyle {
					// Preserve flow-style list comments cleanly: keep flow style when a line comment
					// sits on the sequence node (e.g. `deny_domains: [a.com] # comment`), or attach
					// the comment onto the key node if switching to block style.
					if oldVal.LineComment != "" && mapping.Content[foundIdx].LineComment == "" {
						mapping.Content[foundIdx].LineComment = oldVal.LineComment
						seqNode.LineComment = ""
					}
				}
				for _, elem := range oldVal.Content {
					if elem != nil && elem.Kind == yaml.ScalarNode {
						k := strings.TrimSpace(elem.Value)
						existingElems[k] = append(existingElems[k], elem)
					}
				}
			}
		}
	}
	for _, d := range values {
		k := strings.TrimSpace(d)
		if queue := existingElems[k]; len(queue) > 0 {
			reused := queue[0]
			existingElems[k] = queue[1:]
			seqNode.Content = append(seqNode.Content, reused)
			continue
		}
		seqNode.Content = append(seqNode.Content, &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: d,
		})
	}

	if len(values) == 0 {
		if hasMergeKey {
			seqNode.Style = yaml.FlowStyle
			if foundIdx >= 0 {
				mapping.Content[foundIdx+1] = seqNode
			} else {
				mapping.Content = append(mapping.Content,
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fieldName},
					seqNode,
				)
			}
		} else if foundIdx >= 0 {
			mapping.Content = append(mapping.Content[:foundIdx], mapping.Content[foundIdx+2:]...)
		}
	} else if foundIdx >= 0 {
		mapping.Content[foundIdx+1] = seqNode
	} else {
		mapping.Content = append(mapping.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fieldName},
			seqNode,
		)
	}

	if len(mapping.Content) == 0 {
		return []byte("# BrowserLeash local policy\n"), nil
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		_ = enc.Close()
		return nil, fmt.Errorf("encode YAML policy: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close YAML encoder: %w", err)
	}
	return buf.Bytes(), nil
}

func writePolicyFileAtomic(ctx context.Context, policyPath string, data []byte) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	dir := filepath.Dir(policyPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create policy directory: %w", err)
	}

	if fi, err := os.Lstat(policyPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return ErrPolicySymlink
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat policy file: %w", err)
	}

	tmpFile, err := os.CreateTemp(dir, ".policy-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp policy file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = os.Remove(tmpPath)
	}

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("chmod temp policy file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("write temp policy file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("sync temp policy file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp policy file: %w", err)
	}

	// Final fail-closed check before atomic rename: an expired/cancelled request never commits.
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			cleanup()
			return err
		}
	}
	if fi, err := os.Lstat(policyPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			cleanup()
			return ErrPolicySymlink
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		cleanup()
		return fmt.Errorf("stat policy file before rename: %w", err)
	}

	if err := os.Rename(tmpPath, policyPath); err != nil {
		cleanup()
		return fmt.Errorf("replace policy file: %w", err)
	}
	return nil
}
