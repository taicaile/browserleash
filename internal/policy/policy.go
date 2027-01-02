package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// ErrPolicySymlink is returned when a policy file is a symlink or non-regular file.
var ErrPolicySymlink = errors.New("policy file must be a regular file (symlinks are rejected)")

const maxPolicyFileBytes = 1 * 1024 * 1024 // 1 MiB safety cap

// BuiltInRuleCategory groups curated built-in protected domain rules for categorized UI display.
type BuiltInRuleCategory struct {
	ID      string   `json:"id"`
	Label   string   `json:"label"`
	Domains []string `json:"domains"`
}

// BuiltInRuleGroups defines the curated, categorized built-in sensitive web domains and paths
// blocked from AI agent access by default. DefaultDenyDomains is derived directly from this list.
var BuiltInRuleGroups = []BuiltInRuleCategory{
	{
		ID:    "email_messaging",
		Label: "Email & Messaging",
		Domains: []string{
			"mail.google.com",
			"outlook.live.com",
			"outlook.office.com",
			"outlook.office365.com",
			"mail.proton.me",
			"mail.yahoo.com",
			"*.fastmail.com",
			"mail.qq.com",
			"mail.163.com",
			"web.whatsapp.com",
			"web.telegram.org",
			"app.slack.com",
			"discord.com/channels/*",
			"discord.com/login/*",
			"discord.com/app",
		},
	},
	{
		ID:    "passwords_identity",
		Label: "Passwords & Identity",
		Domains: []string{
			"accounts.google.com",
			"myaccount.google.com",
			"id.apple.com",
			"login.microsoftonline.com",
			"login.live.com",
			"*.okta.com",
			"*.auth0.com",
			"*.1password.com",
			"*.1password.eu",
			"*.1password.ca",
			"vault.bitwarden.com",
			"vault.bitwarden.eu",
			"*.lastpass.com",
			"*.dashlane.com",
			"pass.proton.me",
			"*.nordpass.com",
			"*.keepersecurity.com",
			"*.roboform.com",
			"github.com/login/*",
			"github.com/sessions/*",
			"github.com/settings/*",
		},
	},
	{
		ID:    "banking_payments",
		Label: "Banking, Brokers & Payments",
		Domains: []string{
			"*.chase.com",
			"*.bankofamerica.com",
			"*.wellsfargo.com",
			"*.citi.com",
			"*.capitalone.com",
			"*.americanexpress.com",
			"*.hsbc.com",
			"*.hsbc.co.uk",
			"*.hsbc.com.hk",
			"wise.com",
			"*.revolut.com",
			"*.mercury.com",
			"*.brex.com",
			"*.schwab.com",
			"*.fidelity.com",
			"*.robinhood.com",
			"*.interactivebrokers.com",
			"dashboard.stripe.com",
			"www.paypal.com",
			"paypal.com",
			"*.coinbase.com",
			"*.binance.com",
			"vendors.paddle.com",
			"app.lemonsqueezy.com",
			"app.gumroad.com",
			"polar.sh/dashboard/*",
			"*.alipay.com",
			"appstoreconnect.apple.com",
			"play.google.com/console/*",
		},
	},
	{
		ID:    "cloud_devops",
		Label: "Cloud, DevOps & Registrars",
		Domains: []string{
			"*.console.aws.amazon.com",
			"signin.aws.amazon.com",
			"dash.cloudflare.com",
			"portal.azure.com",
			"console.cloud.google.com",
			"supabase.com/dashboard/*",
			"app.netlify.com",
			"fly.io/dashboard/*",
			"dashboard.render.com",
			"railway.app",
			"*.namecheap.com",
			"porkbun.com/account/*",
			"*.godaddy.com",
			"www.npmjs.com/settings/*",
			"pypi.org/manage/*",
		},
	},
	{
		ID:    "personal_cloud",
		Label: "Personal Cloud & Photos",
		Domains: []string{
			"*.icloud.com",
			"drive.google.com",
			"photos.google.com",
			"onedrive.live.com",
			"www.dropbox.com/home/*",
			"www.dropbox.com/scl/*",
			"www.dropbox.com/account/*",
			"www.dropbox.com/login/*",
		},
	},
}

func flattenBuiltInRuleGroups(groups []BuiltInRuleCategory) []string {
	total := 0
	for _, g := range groups {
		total += len(g.Domains)
	}
	out := make([]string, 0, total)
	for _, g := range groups {
		out = append(out, g.Domains...)
	}
	return out
}

// DefaultBuiltInRuleCategories returns a deep copy of the categorized built-in protected domain rules.
func DefaultBuiltInRuleCategories() []BuiltInRuleCategory {
	out := make([]BuiltInRuleCategory, len(BuiltInRuleGroups))
	for i, g := range BuiltInRuleGroups {
		out[i] = BuiltInRuleCategory{
			ID:      g.ID,
			Label:   g.Label,
			Domains: slices.Clone(g.Domains),
		}
	}
	return out
}

// DefaultDenyDomains is the built-in list of sensitive web domains and paths blocked
// from AI agent access by default. Users can extend it with deny_domains, override
// specific entries with allow_domains, or disable defaults via use_default_deny_domains: false.
var DefaultDenyDomains = flattenBuiltInRuleGroups(BuiltInRuleGroups)

// unscopedCredentialMethods access or mutate cookies/storage across the entire browser
// or browser context rather than being strictly bound to a single allowed origin.
// Whenever any domain deny rule is active, these methods are denied unless explicitly
// opted into allow_methods.
var unscopedCredentialMethods = []string{
	"Network.getAllCookies",
	"Network.clearBrowserCookies",
	"Storage.getCookies",
	"Storage.setCookies",
	"Storage.clearCookies",
	"Storage.clearDataForOrigin",
	"Storage.clearDataForStorageKey",
}

// defaultSafeAssistDeniedMethods blocks high-risk OS-boundary, permission-escalation,
// download-hijacking, local-file-upload, and browser-crash CDP methods out-of-the-box
// in Auto (safe) (safe_assist) mode unless explicitly opted into allow_methods.
// Ordinary clicking, typing, scrolling, screenshots, DOM inspection, and navigation
// on allowed non-sensitive tabs remain friction-free while private/bank/email/
// password-manager tabs stay hidden.
var defaultSafeAssistDeniedMethods = []string{
	"Browser.setDownloadBehavior",
	"Page.setDownloadBehavior",
	"DOM.setFileInputFiles",
	"Page.setInterceptFileChooserDialog",
	"Browser.grantPermissions",
	"Browser.resetPermissions",
	"Browser.setPermission",
	"Browser.crash",
	"Browser.crashGpuProcess",
}

// defaultReadOnlyDeniedMethods explicitly blocks mutating and credential-accessing
// CDP methods whenever read-only mode applies (globally or per-domain).
var defaultReadOnlyDeniedMethods = []string{
	"Input.*",
	"Network.getCookies",
	"Network.getAllCookies",
	"Network.setCookie",
	"Network.setCookies",
	"Network.deleteCookies",
	"Network.clearBrowserCookies",
	"Network.setExtraHTTPHeaders",
	"Storage.getCookies",
	"Storage.setCookies",
	"Storage.clearCookies",
	"Storage.clearDataForOrigin",
	"Storage.clearDataForStorageKey",
	"Storage.setSharedStorageEntry",
	"Storage.deleteSharedStorageEntry",
	"Storage.clearSharedStorageEntries",
	"Runtime.evaluate",
	"Runtime.callFunctionOn",
	"Runtime.runScript",
	"Runtime.compileScript",
	"DOM.setOuterHTML",
	"DOM.setNodeValue",
	"DOM.setNodeName",
	"DOM.setAttributeValue",
	"DOM.setAttributesAsText",
	"DOM.removeAttribute",
	"DOM.removeNode",
	"DOM.moveTo",
	"DOM.copyTo",
	"DOM.setFileInputFiles",
	"DOM.focus",
	"DOMStorage.setDOMStorageItem",
	"DOMStorage.removeDOMStorageItem",
	"DOMStorage.clear",
	"IndexedDB.deleteDatabase",
	"IndexedDB.clearObjectStore",
	"IndexedDB.deleteObjectStoreEntries",
	"Page.setDocumentContent",
	"Page.addScriptToEvaluateOnNewDocument",
	"Page.addScriptToEvaluateOnLoad",
	"Page.setDownloadBehavior",
	"Page.handleJavaScriptDialog",
	"Browser.setDownloadBehavior",
	"Browser.grantPermissions",
	"Browser.resetPermissions",
	"Browser.setPermission",
	"Browser.crash",
	"Browser.crashGpuProcess",
	"Fetch.*",
}

// defaultReadOnlyAllowedMethods is an explicit, reviewed allowlist of read/observation
// and client-initialization CDP methods permitted in read-only mode. No broad domain
// wildcards (such as DOM.* or Overlay.*) are used here.
var defaultReadOnlyAllowedMethods = []string{
	// Browser metadata & locally intercepted close
	"Browser.getVersion",
	"Browser.getBrowserCommandLine",
	"Browser.getHistograms",
	"Browser.getWindowBounds",
	"Browser.getWindowForTarget",
	"Browser.close", // intercepted locally by proxy

	// Target discovery & session lifecycle
	"Target.getTargets",
	"Target.getTargetInfo",
	"Target.attachToTarget",
	"Target.detachFromTarget",
	"Target.setDiscoverTargets",
	"Target.setAutoAttach",
	"Target.getBrowserContexts",
	"Target.createBrowserContext",
	"Target.disposeBrowserContext",
	"Target.activateTarget", // intercepted locally when --no-focus

	// Page observation & lifecycle init (required by Puppeteer/Playwright/chrome-devtools-mcp)
	"Page.enable",
	"Page.disable",
	"Page.setLifecycleEventsEnabled",
	"Page.createIsolatedWorld",
	"Page.captureScreenshot",
	"Page.getFrameTree",
	"Page.getLayoutMetrics",
	"Page.getNavigationHistory",
	"Page.getResourceTree",
	"Page.getResourceContent",
	"Page.printToPDF",
	"Page.bringToFront", // intercepted locally when --no-focus

	// WebMCP read-only capability discovery (chrome-devtools-mcp on Chrome 136+)
	"WebMCP.enable",
	"WebMCP.disable",

	// Explicit DOM read-only observation methods
	"DOM.enable",
	"DOM.disable",
	"DOM.getDocument",
	"DOM.getFlattenedDocument",
	"DOM.describeNode",
	"DOM.querySelector",
	"DOM.querySelectorAll",
	"DOM.getOuterHTML",
	"DOM.getBoxModel",
	"DOM.getContentQuads",
	"DOM.getAttributes",
	"DOM.requestChildNodes",
	"DOM.resolveNode",
	"DOM.requestNode",
	"DOM.getNodeForLocation",
	"DOM.getFrameOwner",
	"DOM.collectClassNamesFromSubtree",
	"DOM.performSearch",
	"DOM.getSearchResults",
	"DOM.discardSearchResults",

	// DOMSnapshot & CSS observation
	"DOMSnapshot.enable",
	"DOMSnapshot.disable",
	"DOMSnapshot.captureSnapshot",
	"DOMSnapshot.getSnapshot",
	"CSS.enable",
	"CSS.disable",
	"CSS.getComputedStyleForNode",
	"CSS.getMatchedStylesForNode",
	"CSS.getInlineStylesForNode",
	"CSS.getStyleSheetText",
	"CSS.getMediaQueries",
	"CSS.getPlatformFontsForNode",

	// Accessibility tree inspection
	"Accessibility.enable",
	"Accessibility.disable",
	"Accessibility.getFullAXTree",
	"Accessibility.getRootAXNode",
	"Accessibility.getPartialAXTree",
	"Accessibility.getChildAXNodes",
	"Accessibility.queryAXTree",

	// Logging, console, runtime observation (no evaluate/callFunctionOn)
	"Log.enable",
	"Log.disable",
	"Console.enable",
	"Console.disable",
	"Runtime.enable",
	"Runtime.disable",
	"Runtime.getProperties",
	"Runtime.releaseObject",
	"Runtime.releaseObjectGroup",
	"Runtime.runIfWaitingForDebugger",
	"Runtime.getIsolateId",
	"Runtime.getHeapUsage",

	// Network observation (sensitive headers/cookies are redacted by proxy in read-only mode)
	"Network.enable",
	"Network.disable",
	"Network.getResponseBody",
	"Network.getRequestPostData",

	// Performance, audits, security, schema, emulation viewport/focus helpers
	"Performance.enable",
	"Performance.disable",
	"Performance.getMetrics",
	"Audits.enable",
	"Audits.disable",
	"Security.enable",
	"Security.disable",
	"SystemInfo.getInfo",
	"SystemInfo.getProcessInfo",
	"Schema.getDomains",
	"Inspector.enable",
	"Inspector.disable",
	"Debugger.disable",
	"Profiler.disable",
	"Emulation.setDeviceMetricsOverride",
	"Emulation.clearDeviceMetricsOverride",
	"Emulation.setEmulatedMedia",
	"Emulation.setFocusEmulationEnabled",
}

// Mode selects BrowserLeash's global guardrail posture.
type Mode string

const (
	// ModeLookOnly enforces strict read-only observation across all sites.
	ModeLookOnly Mode = "look_only"
	// ModeAskRisky allows read-only inspection and non-sensitive navigation with zero
	// friction while pausing high-risk write/exfiltration actions for 1-second HITL approval.
	ModeAskRisky Mode = "ask_risky"
	// ModeSafeAssist allows interactive browsing on non-sensitive sites while keeping
	// all denied domains strictly isolated.
	ModeSafeAssist Mode = "safe_assist"
)

// ParseMode strictly validates a guard mode string, failing closed on empty,
// unknown, or non-canonical values.
func ParseMode(raw string) (Mode, error) {
	switch Mode(raw) {
	case ModeLookOnly, ModeAskRisky, ModeSafeAssist:
		return Mode(raw), nil
	default:
		return "", fmt.Errorf("invalid guard mode %q (expected %q, %q, or %q)", raw, ModeLookOnly, ModeAskRisky, ModeSafeAssist)
	}
}

// Config represents the user-configurable YAML/JSON policy file.
type Config struct {
	UseDefaultDenyDomains *bool    `yaml:"use_default_deny_domains,omitempty" json:"use_default_deny_domains,omitempty"`
	DenyDomains           []string `yaml:"deny_domains,omitempty" json:"deny_domains,omitempty"`
	AllowedExceptions     []string `yaml:"allowed_exceptions,omitempty" json:"allowed_exceptions,omitempty"`
	AllowDomains          []string `yaml:"allow_domains,omitempty" json:"allow_domains,omitempty"`
	Mode                  Mode     `yaml:"mode,omitempty" json:"mode,omitempty"`
	ModeExplicit          *Mode    `yaml:"-" json:"-"`
	ReadOnly              bool     `yaml:"readonly,omitempty" json:"readonly,omitempty"`
	ReadOnlyExplicit      *bool    `yaml:"-" json:"-"`
	ReadOnlyDomains       []string `yaml:"readonly_domains,omitempty" json:"readonly_domains,omitempty"`
	DenyMethods           []string `yaml:"deny_methods,omitempty" json:"deny_methods,omitempty"`
	AllowMethods          []string `yaml:"allow_methods,omitempty" json:"allow_methods,omitempty"`
}

// BuiltInDefaultsEnabled reports whether built-in DefaultDenyDomains are active for this config.
func (c Config) BuiltInDefaultsEnabled() bool {
	return c.UseDefaultDenyDomains == nil || *c.UseDefaultDenyDomains
}

// Result describes the outcome of a policy check.
type Result struct {
	Allowed bool
	Reason  string
}

// URLKind classifies a canonicalized URL for consistent security policy evaluation.
type URLKind int

const (
	URLKindInvalid URLKind = iota
	URLKindEmpty
	URLKindSafeInternal // about:blank, about:srcdoc
	URLKindData         // data:... URLs (allowed for target visibility, blocked for readonly nav)
	URLKindNetwork      // http, https, ws, wss with valid host & effective port
	URLKindOtherScheme  // non-network schemes (file:, chrome:, edge:, devtools:, chrome-extension:, etc.)
)

// CanonicalURL holds a browser-compatible canonicalized representation of a URL.
type CanonicalURL struct {
	Kind          URLKind
	Scheme        string
	Host          string // lowercase, IPv6 brackets removed, terminal DNS dot(s) stripped
	EffectivePort int    // explicit port or scheme default (80/443)
	Path          string // case-preserved, dot-segments resolved via path.Clean
	Raw           string
}

const maxWrapperSchemeDepth = 8

// ParseCanonicalURL normalizes a URL using one consistent, fail-closed canonicalizer.
// Wrapper schemes (view-source:, blob:, filesystem:) keep their outer scheme as URLKindOtherScheme
// so navigation, explicit-origin, and approval origin checks remain strict; nested inner URLs are
// unwrapped only inside checkURLWithSnapshot for deny / sensitive-site evaluation.
func ParseCanonicalURL(raw string) CanonicalURL {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return CanonicalURL{Kind: URLKindEmpty, Raw: raw}
	}
	// Reject ASCII control characters (CR/LF/NUL/tabs) in URLs.
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return CanonicalURL{Kind: URLKindInvalid, Raw: raw}
		}
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return CanonicalURL{Kind: URLKindInvalid, Raw: raw}
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme == "" {
		return CanonicalURL{Kind: URLKindInvalid, Raw: raw}
	}

	switch scheme {
	case "about":
		opaque := strings.ToLower(strings.TrimSpace(u.Opaque))
		if opaque == "" {
			opaque = strings.ToLower(strings.TrimPrefix(u.Path, "/"))
		}
		if opaque == "blank" || opaque == "srcdoc" {
			return CanonicalURL{
				Kind:   URLKindSafeInternal,
				Scheme: "about",
				Path:   opaque,
				Raw:    raw,
			}
		}
		return CanonicalURL{Kind: URLKindOtherScheme, Scheme: "about", Path: opaque, Raw: raw}

	case "data":
		return CanonicalURL{Kind: URLKindData, Scheme: "data", Raw: raw}

	case "chrome", "edge", "brave", "arc":
		host := normalizeHostname(u.Hostname())
		return CanonicalURL{
			Kind:   URLKindOtherScheme,
			Scheme: scheme,
			Host:   host,
			Path:   normalizePath(u.Path),
			Raw:    raw,
		}

	case "http", "https", "ws", "wss":
		if u.Host == "" {
			return CanonicalURL{Kind: URLKindInvalid, Raw: raw}
		}
		host, port, ok := parseHostAndPort(u.Host, scheme)
		if !ok {
			return CanonicalURL{Kind: URLKindInvalid, Raw: raw}
		}
		return CanonicalURL{
			Kind:          URLKindNetwork,
			Scheme:        scheme,
			Host:          host,
			EffectivePort: port,
			Path:          normalizePath(u.Path),
			Raw:           raw,
		}

	default:
		// file:, javascript:, chrome-extension:, blob:, etc.
		return CanonicalURL{
			Kind:   URLKindOtherScheme,
			Scheme: scheme,
			Host:   normalizeHostname(u.Hostname()),
			Path:   normalizePath(u.Path),
			Raw:    raw,
		}
	}
}

func defaultPortForScheme(scheme string) int {
	switch scheme {
	case "http", "ws":
		return 80
	case "https", "wss":
		return 443
	default:
		return 0
	}
}

func parseHostAndPort(hostPort, scheme string) (string, int, bool) {
	if hostPort == "" {
		return "", 0, false
	}
	var host, portStr string
	if strings.HasPrefix(hostPort, "[") {
		// Bracketed IPv6 literal, with or without :port
		end := strings.IndexByte(hostPort, ']')
		if end <= 1 {
			return "", 0, false
		}
		host = hostPort[1:end]
		rest := hostPort[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", 0, false
			}
			portStr = rest[1:]
			if portStr == "" {
				return "", 0, false
			}
		}
	} else if strings.Count(hostPort, ":") == 1 {
		h, p, err := net.SplitHostPort(hostPort)
		if err != nil || p == "" {
			return "", 0, false
		}
		host = h
		portStr = p
	} else if strings.Count(hostPort, ":") > 1 {
		// Unbracketed IPv6 in URL host is malformed per RFC 3986.
		return "", 0, false
	} else {
		host = hostPort
	}

	normHost := normalizeHostname(host)
	if normHost == "" {
		return "", 0, false
	}
	if strings.ContainsAny(normHost, " \t\r\n/?#@\\") {
		return "", 0, false
	}

	port := defaultPortForScheme(scheme)
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, false
		}
		port = p
	}
	return normHost, port, true
}

func normalizeHostname(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	h = strings.ToLower(h)
	h = strings.TrimRight(h, ".")
	return h
}

// normalizePath resolves dot segments (RFC 3986) while strictly preserving path case sensitivity.
func normalizePath(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}
	cleaned := path.Clean(rawPath)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

type compiledGlob struct {
	raw       string
	hasStar   bool
	segs      []string
	minLitLen int
}

func compileGlob(pattern string) compiledGlob {
	if pattern == "" {
		return compiledGlob{}
	}
	// Collapse consecutive '*' runs (e.g. "**" -> "*") in a single pass.
	collapsed := pattern
	if strings.Contains(pattern, "**") {
		var sb strings.Builder
		sb.Grow(len(pattern))
		prevStar := false
		for i := 0; i < len(pattern); i++ {
			c := pattern[i]
			if c == '*' {
				if prevStar {
					continue
				}
				prevStar = true
			} else {
				prevStar = false
			}
			sb.WriteByte(c)
		}
		collapsed = sb.String()
	}
	if !strings.ContainsRune(collapsed, '*') {
		return compiledGlob{
			raw:       collapsed,
			hasStar:   false,
			segs:      []string{collapsed},
			minLitLen: len(collapsed),
		}
	}
	segs := strings.Split(collapsed, "*")
	minLen := 0
	for _, s := range segs {
		minLen += len(s)
	}
	return compiledGlob{
		raw:       collapsed,
		hasStar:   true,
		segs:      segs,
		minLitLen: minLen,
	}
}

type domainRule struct {
	raw            string
	hostPattern    string // lowercase, terminal dot stripped
	port           int    // 0 means match any port
	pathPattern    string // case-preserved, normalized
	pathGlob       compiledGlob
	hasPrefixSlash bool
	pathPrefixGlob compiledGlob // precompiled strings.TrimSuffix(pathPattern, "/*") when hasPrefixSlash
	effMinLen      int          // sound lower bound on literal path length required for containment
	effCharMask    uint64       // sound 64-bit byte presence mask for O(1) glob containment pruning
}

func computeGlobCharMask(g *compiledGlob) uint64 {
	var mask uint64
	for _, seg := range g.segs {
		for i := 0; i < len(seg); i++ {
			mask |= uint64(1) << (seg[i] & 63)
		}
	}
	return mask
}

func computeEffectivePathSummary(dr *domainRule) {
	if dr.pathPattern == "" || dr.pathPattern == "/*" {
		dr.effMinLen = 0
		dr.effCharMask = 0
		return
	}
	if dr.hasPrefixSlash {
		if dr.pathPrefixGlob.raw == "" {
			dr.effMinLen = 0
			dr.effCharMask = 0
			return
		}
		dr.effMinLen = dr.pathPrefixGlob.minLitLen
		dr.effCharMask = computeGlobCharMask(&dr.pathPrefixGlob)
		return
	}
	dr.effMinLen = dr.pathGlob.minLitLen
	dr.effCharMask = computeGlobCharMask(&dr.pathGlob)
}

type snapshot struct {
	denyDomains            []domainRule
	builtInDenyDomains     []domainRule
	customDenyDomains      []domainRule
	allowDomains           []domainRule
	manualAllowDomains     []domainRule
	builtInAllowDomains    []domainRule
	readOnlyDomains        []domainRule
	builtInDefaultsEnabled bool
	domainLists            DomainListsSnapshot
	mode                   Mode
	globalReadOnly         bool
	denyMethods            []string
	allowMethods           []string
}

// Engine evaluates domain and CDP method guardrails with atomic reload support.
type Engine struct {
	mu          sync.RWMutex
	snap        *snapshot
	policyPath  string
	cliMode     *Mode
	cliReadOnly bool
	defaultMode Mode
	runtimeMode *Mode
}

// NewEngine creates a policy Engine from an optional Config and CLI read-only override.
func NewEngine(cfg Config, cliReadOnly bool, policyPath string) (*Engine, error) {
	return NewEngineWithMode(cfg, nil, cliReadOnly, ModeSafeAssist, policyPath)
}

// NewEngineWithDefaultReadOnly creates a policy Engine with a configurable default read-only
// mode used whenever neither cliReadOnly nor an explicit YAML/JSON readonly or mode field is set.
func NewEngineWithDefaultReadOnly(cfg Config, cliReadOnly, defaultReadOnly bool, policyPath string) (*Engine, error) {
	defaultMode := ModeSafeAssist
	if defaultReadOnly {
		defaultMode = ModeLookOnly
	}
	return NewEngineWithMode(cfg, nil, cliReadOnly, defaultMode, policyPath)
}

// NewEngineWithMode creates a policy Engine with explicit optional CLI mode/readonly overrides
// and a fallback defaultMode when neither CLI nor config specifies a mode.
func NewEngineWithMode(cfg Config, cliMode *Mode, cliReadOnly bool, defaultMode Mode, policyPath string) (*Engine, error) {
	if defaultMode == "" {
		defaultMode = ModeSafeAssist
	}
	if _, err := ParseMode(string(defaultMode)); err != nil {
		return nil, err
	}
	var cliModeCopy *Mode
	if cliMode != nil {
		valid, err := ParseMode(string(*cliMode))
		if err != nil {
			return nil, err
		}
		cliModeCopy = &valid
	}
	snap, err := compileSnapshot(cfg, cliModeCopy, cliReadOnly, defaultMode)
	if err != nil {
		return nil, err
	}
	return &Engine{
		snap:        snap,
		policyPath:  policyPath,
		cliMode:     cliModeCopy,
		cliReadOnly: cliReadOnly,
		defaultMode: defaultMode,
	}, nil
}

// LoadConfigFile reads a YAML or JSON policy file from disk.
func LoadConfigFile(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read policy file: %w", err)
	}
	return ParseConfigBytes(data)
}

// LoadConfigFileSafe reads a YAML or JSON policy file from disk while rejecting
// symlinks, non-regular files, TOCTOU swaps, and oversized inputs.
func LoadConfigFileSafe(path string) (Config, error) {
	cfg, _, err := LoadConfigFileSafeWithHash(path)
	return cfg, err
}

// ReadConfigFileSafeBytes safely reads a regular (non-symlink) policy file once
// within the size cap, defending against TOCTOU symlink swaps, and returns the
// raw bytes together with their SHA-256 digest.
func ReadConfigFileSafeBytes(path string) ([]byte, [32]byte, error) {
	var zero [32]byte
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, zero, fmt.Errorf("stat policy file: %w", err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, zero, ErrPolicySymlink
	}
	if lfi.Size() > maxPolicyFileBytes {
		return nil, zero, fmt.Errorf("policy file exceeds %d bytes", maxPolicyFileBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, zero, fmt.Errorf("open policy file: %w", err)
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return nil, zero, fmt.Errorf("stat open policy file: %w", err)
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return nil, zero, ErrPolicySymlink
	}

	data, err := io.ReadAll(io.LimitReader(f, maxPolicyFileBytes+1))
	if err != nil {
		return nil, zero, fmt.Errorf("read policy file: %w", err)
	}
	if len(data) > maxPolicyFileBytes {
		return nil, zero, fmt.Errorf("policy file exceeds %d bytes", maxPolicyFileBytes)
	}
	return data, sha256.Sum256(data), nil
}

// LoadConfigFileSafeWithHash safely loads a regular (non-symlink) policy file once
// and returns the parsed Config together with the SHA-256 hash of the bytes read.
func LoadConfigFileSafeWithHash(path string) (Config, [32]byte, error) {
	data, sum, err := ReadConfigFileSafeBytes(path)
	if err != nil {
		return Config{}, [32]byte{}, err
	}
	cfg, err := ParseConfigBytes(data)
	if err != nil {
		return Config{}, sum, err
	}
	return cfg, sum, nil
}

// ParseConfigBytes strictly parses a single-document YAML or JSON policy payload.
// Multi-document YAML, trailing malformed content, and blank/null/non-boolean values
// for boolean policy keys (e.g. "readonly:" or {"readonly": null}) fail closed.
func ParseConfigBytes(data []byte) (Config, error) {
	var cfg Config
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return cfg, nil
	}
	var err error
	if strings.HasPrefix(trimmed, "{") {
		cfg, err = parseStrictJSONConfig(data)
	} else {
		cfg, err = parseStrictYAMLConfig(data)
	}
	if err != nil {
		return Config{}, err
	}
	cfg.AllowedExceptions, err = normalizedExceptions(cfg.AllowedExceptions)
	return cfg, err
}

func isCanonicalPolicyKey(lower string) bool {
	switch lower {
	case "mode", "readonly", "use_default_deny_domains", "disable_builtin_defaults",
		"deny_domains", "allow_domains", "allowed_exceptions", "readonly_domains", "deny_methods", "allow_methods":
		return true
	default:
		return false
	}
}

func parseStrictJSONConfig(data []byte) (Config, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return Config{}, fmt.Errorf("parse JSON policy: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return Config{}, fmt.Errorf("parse JSON policy: top-level document must be a JSON object")
	}

	raw := make(map[string]json.RawMessage)
	seenLower := make(map[string]string)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return Config{}, fmt.Errorf("parse JSON policy: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return Config{}, fmt.Errorf("parse JSON policy: expected string object key")
		}
		if _, dup := raw[key]; dup {
			return Config{}, fmt.Errorf("parse JSON policy: duplicate key %q", key)
		}
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		if isCanonicalPolicyKey(lowerKey) && key != lowerKey {
			return Config{}, fmt.Errorf("parse JSON policy: non-canonical key %q (expected %q)", key, lowerKey)
		}
		if prev, dupLower := seenLower[lowerKey]; dupLower {
			return Config{}, fmt.Errorf("parse JSON policy: case-ambiguous duplicate key %q (conflicts with %q)", key, prev)
		}
		seenLower[lowerKey] = key

		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return Config{}, fmt.Errorf("parse JSON policy: %w", err)
		}
		raw[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return Config{}, fmt.Errorf("parse JSON policy: %w", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return Config{}, fmt.Errorf("parse JSON policy: expected closing brace")
	}
	if _, err := dec.Token(); err != io.EOF {
		return Config{}, fmt.Errorf("parse JSON policy: unexpected trailing content")
	}

	var explicitRO *bool
	for _, key := range []string{"readonly", "use_default_deny_domains", "disable_builtin_defaults"} {
		val, present := raw[key]
		if !present {
			continue
		}
		tok := strings.TrimSpace(string(val))
		if tok != "true" && tok != "false" {
			return Config{}, fmt.Errorf("parse JSON policy: field %q must be an explicit boolean (true or false)", key)
		}
		if key == "readonly" {
			b := tok == "true"
			explicitRO = &b
		}
	}

	var explicitMode *Mode
	if val, present := raw["mode"]; present {
		tok := strings.TrimSpace(string(val))
		if len(tok) == 0 || tok[0] != '"' {
			return Config{}, fmt.Errorf("parse JSON policy: field \"mode\" must be an explicit string (%q, %q, or %q)", ModeLookOnly, ModeAskRisky, ModeSafeAssist)
		}
		var rawMode string
		if err := json.Unmarshal(val, &rawMode); err != nil {
			return Config{}, fmt.Errorf("parse JSON policy: invalid string for \"mode\": %w", err)
		}
		parsedMode, err := ParseMode(rawMode)
		if err != nil {
			return Config{}, fmt.Errorf("parse JSON policy: %w", err)
		}
		explicitMode = &parsedMode
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse JSON policy: %w", err)
	}
	cfg.ReadOnlyExplicit = explicitRO
	cfg.ModeExplicit = explicitMode
	if explicitMode != nil {
		cfg.Mode = *explicitMode
	}
	if err := validateModeConflict(cfg); err != nil {
		return Config{}, fmt.Errorf("parse JSON policy: %w", err)
	}
	return cfg, nil
}

func resolveYAMLAlias(node *yaml.Node) *yaml.Node {
	for depth := 0; node != nil && node.Kind == yaml.AliasNode && node.Alias != nil && depth < 16; depth++ {
		node = node.Alias
	}
	return node
}

// collectEffectiveYAMLMapping validates a YAML mapping strictly, expanding YAML merge keys ("<<")
// recursively so merged anchors cannot smuggle null, non-boolean, or invalid policy keys past validation.
func collectEffectiveYAMLMapping(mapping *yaml.Node, stack map[*yaml.Node]bool, depth int) (map[string]*yaml.Node, error) {
	if depth > 16 {
		return nil, fmt.Errorf("YAML merge nesting exceeds safety limit")
	}
	mapping = resolveYAMLAlias(mapping)
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("expected YAML mapping")
	}
	if stack[mapping] {
		return nil, fmt.Errorf("cyclic YAML merge detected")
	}
	stack[mapping] = true
	defer delete(stack, mapping)

	direct := make(map[string]*yaml.Node, len(mapping.Content)/2)
	seenLower := make(map[string]string, len(mapping.Content)/2)
	var mergedMaps []map[string]*yaml.Node

	for i := 0; i+1 < len(mapping.Content); i += 2 {
		kNode := resolveYAMLAlias(mapping.Content[i])
		vNode := resolveYAMLAlias(mapping.Content[i+1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("mapping keys must be scalar strings")
		}
		rawKey := kNode.Value
		key := strings.TrimSpace(rawKey)

		// Handle YAML merge key ("<<").
		if kNode.Tag == "!!merge" || key == "<<" {
			if vNode == nil {
				return nil, fmt.Errorf("invalid empty YAML merge value")
			}
			switch vNode.Kind {
			case yaml.MappingNode:
				sub, err := collectEffectiveYAMLMapping(vNode, stack, depth+1)
				if err != nil {
					return nil, err
				}
				mergedMaps = append(mergedMaps, sub)
			case yaml.SequenceNode:
				for _, elem := range vNode.Content {
					sub, err := collectEffectiveYAMLMapping(elem, stack, depth+1)
					if err != nil {
						return nil, err
					}
					mergedMaps = append(mergedMaps, sub)
				}
			default:
				return nil, fmt.Errorf("YAML merge \"<<\" value must be a mapping or sequence of mappings")
			}
			continue
		}

		if _, dup := direct[key]; dup {
			return nil, fmt.Errorf("duplicate key %q", key)
		}
		lowerKey := strings.ToLower(key)
		if isCanonicalPolicyKey(lowerKey) && rawKey != lowerKey {
			return nil, fmt.Errorf("non-canonical key %q (expected %q)", rawKey, lowerKey)
		}
		if prev, dupLower := seenLower[lowerKey]; dupLower {
			return nil, fmt.Errorf("case-ambiguous duplicate key %q (conflicts with %q)", key, prev)
		}
		seenLower[lowerKey] = key
		direct[key] = vNode
	}

	// Validate strict scalar types inside merged mappings too so merged null/invalid
	// security keys fail closed instead of silently falling open.
	effective := make(map[string]*yaml.Node, len(direct))
	for _, sub := range mergedMaps {
		for k, v := range sub {
			if _, exists := effective[k]; !exists {
				effective[k] = v
			}
			if err := validateStrictYAMLPolicyField(k, v); err != nil {
				return nil, err
			}
		}
	}
	for k, v := range direct {
		effective[k] = v
	}
	return effective, nil
}

func validateStrictYAMLPolicyField(key string, vNode *yaml.Node) error {
	vNode = resolveYAMLAlias(vNode)
	switch key {
	case "readonly", "use_default_deny_domains", "disable_builtin_defaults":
		if vNode == nil || vNode.Kind != yaml.ScalarNode || vNode.Tag != "!!bool" {
			return fmt.Errorf("field %q must be an explicit boolean (true or false)", key)
		}
		var b bool
		if err := vNode.Decode(&b); err != nil {
			return fmt.Errorf("invalid boolean for %q: %w", key, err)
		}
	case "mode":
		if vNode == nil || vNode.Kind != yaml.ScalarNode || vNode.Tag != "!!str" {
			return fmt.Errorf("field \"mode\" must be an explicit string (%q, %q, or %q)", ModeLookOnly, ModeAskRisky, ModeSafeAssist)
		}
		if _, err := ParseMode(vNode.Value); err != nil {
			return err
		}
	}
	return nil
}

func parseStrictYAMLConfig(data []byte) (Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return Config{}, nil
		}
		return Config{}, fmt.Errorf("parse YAML policy: %w", err)
	}

	// Reject multi-document YAML streams or any trailing malformed YAML after the first document.
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return Config{}, fmt.Errorf("parse YAML policy: multiple YAML documents are not allowed")
		}
		return Config{}, fmt.Errorf("parse YAML policy: %w", err)
	}

	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return Config{}, nil
	}
	root := resolveYAMLAlias(doc.Content[0])
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return Config{}, nil
	}
	if root.Kind != yaml.MappingNode {
		return Config{}, fmt.Errorf("parse YAML policy: top-level document must be a mapping")
	}

	effective, err := collectEffectiveYAMLMapping(root, make(map[*yaml.Node]bool), 0)
	if err != nil {
		return Config{}, fmt.Errorf("parse YAML policy: %w", err)
	}

	var explicitRO *bool
	var explicitMode *Mode
	for key, vNode := range effective {
		if err := validateStrictYAMLPolicyField(key, vNode); err != nil {
			return Config{}, fmt.Errorf("parse YAML policy: %w", err)
		}
		switch key {
		case "readonly":
			var b bool
			if err := resolveYAMLAlias(vNode).Decode(&b); err != nil {
				return Config{}, fmt.Errorf("parse YAML policy: invalid boolean for %q: %w", key, err)
			}
			val := b
			explicitRO = &val
		case "mode":
			parsedMode, err := ParseMode(resolveYAMLAlias(vNode).Value)
			if err != nil {
				return Config{}, fmt.Errorf("parse YAML policy: %w", err)
			}
			explicitMode = &parsedMode
		}
	}

	var cfg Config
	if err := doc.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse YAML policy: %w", err)
	}
	cfg.ReadOnlyExplicit = explicitRO
	cfg.ModeExplicit = explicitMode
	if explicitMode != nil {
		cfg.Mode = *explicitMode
	}
	if err := validateModeConflict(cfg); err != nil {
		return Config{}, fmt.Errorf("parse YAML policy: %w", err)
	}
	return cfg, nil
}

// ApplyConfig compiles and atomically applies cfg onto the Engine, preserving any
// explicit runtimeMode override set via SetMode or SetGlobalReadOnly.
// If compilation fails, the previous active policy remains unchanged.
func (e *Engine) ApplyConfig(cfg Config) error {
	e.mu.RLock()
	cliMode := e.cliMode
	cliRO := e.cliReadOnly
	defaultMode := e.defaultMode
	e.mu.RUnlock()

	snap, err := compileSnapshot(cfg, cliMode, cliRO, defaultMode)
	if err != nil {
		return err
	}
	e.mu.Lock()
	if e.runtimeMode != nil {
		snap.mode = *e.runtimeMode
		snap.globalReadOnly = snap.mode == ModeLookOnly
	}
	e.snap = snap
	e.mu.Unlock()
	return nil
}

// Reload reloads the policy file from disk if a policyPath was configured.
// If loading fails, the previous active policy remains unchanged.
func (e *Engine) Reload() error {
	e.mu.RLock()
	path := e.policyPath
	e.mu.RUnlock()

	if path == "" {
		return nil
	}
	cfg, err := LoadConfigFileSafe(path)
	if err != nil {
		return err
	}
	return e.ApplyConfig(cfg)
}

// PolicyPath returns the configured policy file path, if any.
func (e *Engine) PolicyPath() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policyPath
}

// Mode returns the currently active guard mode (look_only, ask_risky, or safe_assist).
func (e *Engine) Mode() Mode {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.snap.mode
}

// SetMode atomically updates the active guard mode at runtime without mutating any
// snapshot currently referenced by concurrent policy checks.
// The runtime override is preserved across policy file Reload() calls.
func (e *Engine) SetMode(mode Mode) (Mode, error) {
	valid, err := ParseMode(string(mode))
	if err != nil {
		return "", err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	override := valid
	e.runtimeMode = &override
	next := *e.snap
	next.mode = valid
	next.globalReadOnly = valid == ModeLookOnly
	e.snap = &next
	return next.mode, nil
}

// GlobalReadOnly reports whether global read-only mode (look_only) is active.
func (e *Engine) GlobalReadOnly() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.snap.globalReadOnly
}

// SetGlobalReadOnly atomically updates global read-only mode at runtime without
// mutating any snapshot currently referenced by concurrent policy checks.
// true maps to look_only; false maps to safe_assist.
// The runtime override is preserved across policy file Reload() calls.
func (e *Engine) SetGlobalReadOnly(enabled bool) bool {
	target := ModeSafeAssist
	if enabled {
		target = ModeLookOnly
	}
	_, _ = e.SetMode(target)
	return enabled
}

// HasProtectedDomains reports whether any domain deny or read-only rules are active.
func (e *Engine) HasProtectedDomains() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.snap.denyDomains) > 0 || len(e.snap.readOnlyDomains) > 0
}

// DomainListsSnapshot holds all active domain rule lists derived atomically from
// a single immutable policy snapshot revision so len(Blocked) == len(BuiltIn) + len(Custom).
type DomainListsSnapshot struct {
	Blocked                []string
	BuiltIn                []string
	Custom                 []string
	Allowed                []string
	AllowedExceptions      []string
	BuiltInDefaultsEnabled bool
}

// DomainListsSnapshot returns blocked, built-in, custom, and allowed domain lists
// computed atomically from one immutable policy snapshot.
func (e *Engine) DomainListsSnapshot() DomainListsSnapshot {
	return e.URLSnapshot().DomainLists()
}

// BuiltInDefaultsEnabled reports whether built-in default protected sites are enabled.
func (e *Engine) BuiltInDefaultsEnabled() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.snap == nil {
		return true
	}
	return e.snap.builtInDefaultsEnabled
}

func domainListsFromSnapshot(snap *snapshot) DomainListsSnapshot {
	if snap == nil {
		return DomainListsSnapshot{
			Blocked:                []string{},
			BuiltIn:                []string{},
			Custom:                 []string{},
			BuiltInDefaultsEnabled: true,
		}
	}
	return DomainListsSnapshot{
		Blocked:                slices.Clone(snap.domainLists.Blocked),
		BuiltIn:                slices.Clone(snap.domainLists.BuiltIn),
		Custom:                 slices.Clone(snap.domainLists.Custom),
		Allowed:                slices.Clone(snap.domainLists.Allowed),
		AllowedExceptions:      slices.Clone(snap.domainLists.AllowedExceptions),
		BuiltInDefaultsEnabled: snap.builtInDefaultsEnabled,
	}
}

func domainRuleCanonicalKey(r domainRule) string {
	if r.hostPattern == "" {
		return ""
	}
	var sb strings.Builder
	if strings.Contains(r.hostPattern, ":") {
		sb.WriteByte('[')
		sb.WriteString(r.hostPattern)
		sb.WriteByte(']')
	} else {
		sb.WriteString(r.hostPattern)
	}
	if r.port > 0 {
		sb.WriteByte(':')
		sb.WriteString(strconv.Itoa(r.port))
	}
	if r.pathPattern != "" && r.pathPattern != "/" {
		sb.WriteString(r.pathPattern)
	}
	return sb.String()
}

type allowRuleIndex struct {
	exactByHost map[string][]domainRule
	wildcards   []domainRule
}

func buildAllowRuleIndex(allowRules []domainRule) allowRuleIndex {
	if len(allowRules) == 0 {
		return allowRuleIndex{}
	}
	idx := allowRuleIndex{
		exactByHost: make(map[string][]domainRule, len(allowRules)),
	}
	for _, r := range allowRules {
		if strings.Contains(r.hostPattern, "*") {
			idx.wildcards = append(idx.wildcards, r)
		} else {
			idx.exactByHost[r.hostPattern] = append(idx.exactByHost[r.hostPattern], r)
		}
	}
	for host, bucket := range idx.exactByHost {
		if len(bucket) > 1 {
			sort.Slice(bucket, func(i, j int) bool {
				return bucket[i].effMinLen < bucket[j].effMinLen
			})
			idx.exactByHost[host] = bucket
		}
	}
	return idx
}

func (idx allowRuleIndex) covers(deny *domainRule) bool {
	if len(idx.exactByHost) > 0 {
		if bucket := idx.exactByHost[deny.hostPattern]; len(bucket) > 0 {
			denyMinLen := deny.effMinLen
			denyMask := deny.effCharMask
			for i := range bucket {
				allow := &bucket[i]
				if allow.effMinLen > denyMinLen {
					break
				}
				if allow.effCharMask&^denyMask != 0 {
					continue
				}
				if allow.port != 0 && allow.port != deny.port {
					continue
				}
				if compiledPathCoversPtr(allow, deny) {
					return true
				}
			}
		}
	}
	for i := range idx.wildcards {
		if domainRuleCoversPtr(&idx.wildcards[i], deny) {
			return true
		}
	}
	return false
}

func computeDomainLists(
	builtInDenyDomains, customDenyDomains, allAllowDomains, manualAllowDomains []domainRule,
	builtInDefaultsEnabled bool,
) DomainListsSnapshot {
	allAllowIdx := buildAllowRuleIndex(allAllowDomains)
	builtIn, builtInKeys := activeDomainListWithKeys(builtInDenyDomains, allAllowIdx, nil)

	// Built-in Allow exceptions (exact DefaultDenyDomains entries) ONLY override built-in
	// rules and NEVER shadow user-configured custom deny rules (e.g. dash.cloudflare.com/private/*).
	var customAllowIdx allowRuleIndex
	if len(manualAllowDomains) == len(allAllowDomains) {
		customAllowIdx = allAllowIdx
	} else {
		customAllowIdx = buildAllowRuleIndex(manualAllowDomains)
	}
	custom, _ := activeDomainListWithKeys(customDenyDomains, customAllowIdx, builtInKeys)

	blocked := make([]string, 0, len(builtIn)+len(custom))
	blocked = append(blocked, builtIn...)
	blocked = append(blocked, custom...)
	sort.Strings(blocked)

	allowed := allowedDomainList(allAllowDomains)
	return DomainListsSnapshot{
		Blocked:                blocked,
		BuiltIn:                builtIn,
		Custom:                 custom,
		Allowed:                allowed,
		BuiltInDefaultsEnabled: builtInDefaultsEnabled,
	}
}

// BlockedDomains returns a cleanly sorted, deduplicated list of active blocked domain patterns,
// excluding any deny entry that is completely overridden by an allow_domains rule (including wildcards).
func (e *Engine) BlockedDomains() []string {
	return e.DomainListsSnapshot().Blocked
}

// BuiltInBlockedDomains returns the sorted, deduplicated list of active built-in default
// protected domains (excluding any entry completely overridden by allow_domains).
func (e *Engine) BuiltInBlockedDomains() []string {
	return e.DomainListsSnapshot().BuiltIn
}

// CustomBlockedDomains returns the sorted, deduplicated list of active user-configured custom
// deny_domains (excluding built-in defaults and any entry completely overridden by allow_domains).
func (e *Engine) CustomBlockedDomains() []string {
	return e.DomainListsSnapshot().Custom
}

func activeDomainListWithKeys(rules []domainRule, allowIdx allowRuleIndex, excludeKeys map[string]struct{}) ([]string, map[string]struct{}) {
	seen := make(map[string]struct{}, len(rules))
	out := make([]string, 0, len(rules))
	for i := range rules {
		r := &rules[i]
		raw := strings.TrimSpace(r.raw)
		if raw == "" {
			continue
		}
		if allowIdx.covers(r) {
			continue
		}
		key := domainRuleCanonicalKey(*r)
		if key == "" {
			key = strings.ToLower(raw)
		}
		if excludeKeys != nil {
			if _, skip := excludeKeys[key]; skip {
				continue
			}
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, raw)
	}
	sort.Strings(out)
	return out, seen
}

// AllowedDomains returns a cleanly sorted, deduplicated list of configured allow_domains exceptions.
func (e *Engine) AllowedDomains() []string {
	e.mu.RLock()
	snap := e.snap
	e.mu.RUnlock()

	return allowedDomainList(snap.allowDomains)
}

func allowedDomainList(rules []domainRule) []string {
	if len(rules) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(rules))
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		raw := strings.TrimSpace(r.raw)
		if raw == "" {
			continue
		}
		key := domainRuleCanonicalKey(r)
		if key == "" {
			key = strings.ToLower(raw)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, raw)
	}
	sort.Strings(out)
	return out
}

func isDeniedRuleOverridden(allowRules []domainRule, deny domainRule) bool {
	_, ok := firstCoveringAllowRule(allowRules, deny)
	return ok
}

func firstCoveringAllowRule(allowRules []domainRule, deny domainRule) (domainRule, bool) {
	for i := range allowRules {
		if domainRuleCoversPtr(&allowRules[i], &deny) {
			return allowRules[i], true
		}
	}
	return domainRule{}, false
}

// hasCoveredAllowRule reports whether deny completely covers any rule in allowRules
// (e.g. hiding github.com while github.com/settings/* is in allow_domains).
func hasCoveredAllowRule(deny domainRule, allowRules []domainRule) bool {
	for i := range allowRules {
		if domainRuleCoversPtr(&deny, &allowRules[i]) {
			return true
		}
	}
	return false
}

// firstIntersectingRule returns the first rule in candidates that shares at least one
// matching URL (host, port, and path) with target — catching partial overlaps like
// allow_domains: ["*.example.com/private/*"] vs hiding "team.example.com", or
// allow_domains: ["dash.cloudflare.com/private/*"] vs protecting "dash.cloudflare.com".
func firstIntersectingRule(candidates []domainRule, target domainRule) (domainRule, bool) {
	for i := range candidates {
		if domainRulesIntersectPtr(&candidates[i], &target) {
			return candidates[i], true
		}
	}
	return domainRule{}, false
}

func domainRulesIntersectPtr(a, b *domainRule) bool {
	if a.port != 0 && b.port != 0 && a.port != b.port {
		return false
	}
	if !hostPatternsIntersect(a.hostPattern, b.hostPattern) {
		return false
	}
	return pathPatternsIntersectPtr(a, b)
}

func hostPatternsIntersect(a, b string) bool {
	if a == b || a == "*" || b == "*" {
		return true
	}
	var aForms [2]string
	aN := 1
	aForms[0] = a
	if strings.HasPrefix(a, "*.") {
		aForms[1] = a[2:]
		aN = 2
	}
	var bForms [2]string
	bN := 1
	bForms[0] = b
	if strings.HasPrefix(b, "*.") {
		bForms[1] = b[2:]
		bN = 2
	}
	for i := 0; i < aN; i++ {
		for j := 0; j < bN; j++ {
			if globsIntersect(aForms[i], bForms[j]) {
				return true
			}
		}
	}
	return false
}

func pathPatternsIntersectPtr(a, b *domainRule) bool {
	if a.pathPattern == "" || b.pathPattern == "" || a.pathPattern == "/*" || b.pathPattern == "/*" {
		return true
	}
	var aForms [2]string
	aN := 1
	aForms[0] = a.pathGlob.raw
	if a.hasPrefixSlash && a.pathPrefixGlob.raw != "" {
		aForms[1] = a.pathPrefixGlob.raw
		aN = 2
	}
	var bForms [2]string
	bN := 1
	bForms[0] = b.pathGlob.raw
	if b.hasPrefixSlash && b.pathPrefixGlob.raw != "" {
		bForms[1] = b.pathPrefixGlob.raw
		bN = 2
	}
	for i := 0; i < aN; i++ {
		for j := 0; j < bN; j++ {
			if globsIntersect(aForms[i], bForms[j]) {
				return true
			}
		}
	}
	return false
}

// globsIntersect reports whether there exists at least one string matched by both
// wildcard patterns p and q ('*' matches zero or more characters).
func globsIntersect(p, q string) bool {
	if p == q {
		return true
	}
	np, nq := len(p), len(q)
	// Fast path when one side has no '*': standard glob match.
	pHasStar := strings.ContainsRune(p, '*')
	qHasStar := strings.ContainsRune(q, '*')
	if !pHasStar && !qHasStar {
		return p == q
	}
	if !pHasStar {
		return wildcardMatch(q, p)
	}
	if !qHasStar {
		return wildcardMatch(p, q)
	}
	// Exact O(|p|*|q|) DP over (i, j) suffixes.
	cols := nq + 1
	dp := make([]bool, (np+1)*cols)
	dp[np*cols+nq] = true
	for i := np - 1; i >= 0; i-- {
		if p[i] == '*' {
			dp[i*cols+nq] = dp[(i+1)*cols+nq]
		}
	}
	for j := nq - 1; j >= 0; j-- {
		if q[j] == '*' {
			dp[np*cols+j] = dp[np*cols+j+1]
		}
	}
	for i := np - 1; i >= 0; i-- {
		pi := p[i]
		row := i * cols
		nextRow := (i + 1) * cols
		for j := nq - 1; j >= 0; j-- {
			qj := q[j]
			if pi == '*' && qj == '*' {
				dp[row+j] = dp[nextRow+j] || dp[row+j+1]
			} else if pi == '*' {
				dp[row+j] = dp[nextRow+j] || dp[row+j+1]
			} else if qj == '*' {
				dp[row+j] = dp[row+j+1] || dp[nextRow+j]
			} else if pi == qj {
				dp[row+j] = dp[nextRow+j+1]
			}
		}
	}
	return dp[0]
}

// domainRuleCovers reports whether allow matches every URL that deny could match.
func domainRuleCovers(allow, deny domainRule) bool {
	return domainRuleCoversPtr(&allow, &deny)
}

func domainRuleCoversPtr(allow, deny *domainRule) bool {
	if allow.port != 0 && allow.port != deny.port {
		return false
	}
	if !hostPatternCovers(allow.hostPattern, deny.hostPattern) {
		return false
	}
	return compiledPathCoversPtr(allow, deny)
}

func hostPatternCovers(allowHost, denyHost string) bool {
	if allowHost == "*" || allowHost == denyHost {
		return true
	}
	if !strings.Contains(denyHost, "*") {
		return matchHostPattern(allowHost, denyHost)
	}
	// Wildcard deny rule like "*.mail.google.com" is covered by "*.google.com" or "*.com".
	if strings.HasPrefix(denyHost, "*.") && !strings.Contains(denyHost[2:], "*") {
		if strings.HasPrefix(allowHost, "*.") {
			return matchHostPattern(allowHost, denyHost[2:])
		}
		return wildcardMatch(allowHost, denyHost)
	}
	return false
}

// compiledGlobCovers reports in linear time with zero heap allocations whether every
// string matched by denyGlob is also matched by allowGlob ('*' matches any substring).
func compiledGlobCovers(a, d compiledGlob) bool {
	return compiledGlobCoversPtr(&a, &d)
}

func compiledGlobCoversPtr(a, d *compiledGlob) bool {
	if !a.hasStar {
		return !d.hasStar && a.raw == d.raw
	}
	if a.minLitLen > d.minLitLen {
		return false
	}
	dSegs := d.segs
	if len(dSegs) == 0 {
		return a.minLitLen == 0
	}

	a0 := a.segs[0]
	ak := a.segs[len(a.segs)-1]
	d0 := dSegs[0]
	m := len(dSegs) - 1

	// 1. Prefix check: a0 must match at the start of d0.
	if !strings.HasPrefix(d0, a0) {
		return false
	}
	first := d0[len(a0):]

	// 2. Suffix check: ak must match at the end of dm (without overlapping a0 when m == 0).
	var last string
	if m == 0 {
		if !strings.HasSuffix(first, ak) {
			return false
		}
		first = first[:len(first)-len(ak)]
		last = first
	} else {
		dm := dSegs[m]
		if !strings.HasSuffix(dm, ak) {
			return false
		}
		last = dm[:len(dm)-len(ak)]
	}

	// 3. Middle literal segments a1..a_{k-1}: greedy left-to-right scan within remaining d segments
	// (never bridging across a '*' in denyGlob).
	segIdx := 0
	seg := first
	for i := 1; i < len(a.segs)-1; i++ {
		needle := a.segs[i]
		if needle == "" {
			continue
		}
		found := false
		for segIdx <= m {
			if idx := strings.Index(seg, needle); idx >= 0 {
				seg = seg[idx+len(needle):]
				found = true
				break
			}
			segIdx++
			if segIdx > m {
				break
			}
			if segIdx == m {
				seg = last
			} else {
				seg = dSegs[segIdx]
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// globCovers reports whether every string matched by denyGlob is also matched by allowGlob.
func globCovers(allowGlob, denyGlob string) bool {
	if allowGlob == denyGlob {
		return true
	}
	return compiledGlobCovers(compileGlob(allowGlob), compileGlob(denyGlob))
}

func allowRuleCoversGlobPtr(allow *domainRule, denyGlob *compiledGlob) bool {
	if compiledGlobCoversPtr(&allow.pathGlob, denyGlob) {
		return true
	}
	// Trailing "/*" in allowPath also matches the bare prefix (e.g. "/teams/*/private/*" matches "/teams/acme/private").
	if allow.hasPrefixSlash {
		if allow.pathPrefixGlob.raw == "" || compiledGlobCoversPtr(&allow.pathPrefixGlob, denyGlob) {
			return true
		}
	}
	return false
}

func compiledPathCovers(allow, deny domainRule) bool {
	return compiledPathCoversPtr(&allow, &deny)
}

func compiledPathCoversPtr(allow, deny *domainRule) bool {
	if allow.pathPattern == "" || allow.pathPattern == "/*" {
		return true
	}
	if deny.pathPattern == "" {
		return false
	}
	if allow.pathPattern == deny.pathPattern {
		return true
	}
	// Concrete deny path (no '*'): delegate directly to the exact runtime path matcher FIRST.
	if !deny.pathGlob.hasStar {
		return matchPathPattern(allow.pathPattern, deny.pathPattern)
	}
	// Wildcard deny path ending in "/*": matches both dBase and dBase + "/*", so allow must cover both.
	if deny.hasPrefixSlash {
		if deny.pathPrefixGlob.raw == "" {
			return false
		}
		return allowRuleCoversGlobPtr(allow, &deny.pathPrefixGlob) && allowRuleCoversGlobPtr(allow, &deny.pathGlob)
	}
	// General wildcard deny path (e.g. "/private/data*"): exact linear-time glob containment.
	return allowRuleCoversGlobPtr(allow, &deny.pathGlob)
}

func pathPatternCovers(allowPath, denyPath string) bool {
	allowRule := domainRule{
		pathPattern:    allowPath,
		pathGlob:       compileGlob(allowPath),
		hasPrefixSlash: strings.HasSuffix(allowPath, "/*"),
	}
	if allowRule.hasPrefixSlash {
		allowRule.pathPrefixGlob = compileGlob(strings.TrimSuffix(allowPath, "/*"))
	}
	denyRule := domainRule{
		pathPattern:    denyPath,
		pathGlob:       compileGlob(denyPath),
		hasPrefixSlash: strings.HasSuffix(denyPath, "/*"),
	}
	if denyRule.hasPrefixSlash {
		denyRule.pathPrefixGlob = compileGlob(strings.TrimSuffix(denyPath, "/*"))
	}
	return compiledPathCovers(allowRule, denyRule)
}

// DefaultBlockedDomains returns a cleanly sorted copy of the built-in protected domain list.
func DefaultBlockedDomains() []string {
	out := make([]string, 0, len(DefaultDenyDomains))
	seen := make(map[string]struct{}, len(DefaultDenyDomains))
	for _, d := range DefaultDenyDomains {
		raw := strings.TrimSpace(d)
		if raw == "" {
			continue
		}
		key := strings.ToLower(raw)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, raw)
	}
	sort.Strings(out)
	return out
}

// URLSnapshot captures a single immutable point-in-time view of domain URL rules so
// callers evaluating multiple URLs (such as tab counts) observe one consistent policy
// revision even during concurrent policy reloads.
type URLSnapshot struct {
	snap *snapshot
}

// URLSnapshot returns an immutable snapshot of the current domain URL policy.
func (e *Engine) URLSnapshot() URLSnapshot {
	e.mu.RLock()
	snap := e.snap
	e.mu.RUnlock()
	return URLSnapshot{snap: snap}
}

// CheckURL checks whether a target or navigation URL is allowed by this immutable snapshot.
// Malformed or ambiguous URLs fail closed (denied).
func (u URLSnapshot) CheckURL(rawURL string) Result {
	return checkURLWithSnapshot(u.snap, rawURL)
}

// DomainLists returns blocked, built-in, custom, and allowed domain lists from this exact
// immutable policy snapshot revision (guaranteed consistent with CheckURL calls on u).
func (u URLSnapshot) DomainLists() DomainListsSnapshot {
	return domainListsFromSnapshot(u.snap)
}

// Mode returns the active guard mode for this immutable policy snapshot.
func (u URLSnapshot) Mode() Mode {
	if u.snap == nil {
		return ModeSafeAssist
	}
	return u.snap.mode
}

// GlobalReadOnly returns whether global read-only mode is active in this immutable snapshot.
func (u URLSnapshot) GlobalReadOnly() bool {
	if u.snap == nil {
		return false
	}
	return u.snap.globalReadOnly
}

// CheckURL checks whether a target or navigation URL is allowed by domain rules.
// Malformed or ambiguous URLs fail closed (denied).
func (e *Engine) CheckURL(rawURL string) Result {
	return e.URLSnapshot().CheckURL(rawURL)
}

func isWrapperScheme(scheme string) bool {
	switch scheme {
	case "view-source", "blob", "filesystem":
		return true
	default:
		return false
	}
}

// parseDomainRestrictionURL canonicalizes rawURL for domain-restriction checks
// (deny_domains, readonly_domains, cookie scope) by unwrapping nested wrapper schemes
// (view-source:, blob:, filesystem:) up to maxWrapperSchemeDepth.
// Navigation, explicit-origin, and approval origin checks call ParseCanonicalURL directly
// so outer wrapper schemes remain strictly enforced.
func parseDomainRestrictionURL(rawURL string) CanonicalURL {
	cur := rawURL
	for depth := 0; depth <= maxWrapperSchemeDepth; depth++ {
		cu := ParseCanonicalURL(cur)
		if cu.Kind != URLKindOtherScheme || !isWrapperScheme(cu.Scheme) {
			return cu
		}
		trimmed := strings.TrimSpace(cur)
		colon := strings.IndexByte(trimmed, ':')
		if colon < 0 || colon+1 >= len(trimmed) {
			return CanonicalURL{Kind: URLKindInvalid, Raw: rawURL}
		}
		inner := strings.TrimSpace(trimmed[colon+1:])
		if inner == "" {
			return CanonicalURL{Kind: URLKindInvalid, Raw: rawURL}
		}
		innerCU := ParseCanonicalURL(inner)
		if innerCU.Kind == URLKindEmpty || innerCU.Kind == URLKindInvalid {
			return CanonicalURL{Kind: URLKindInvalid, Raw: rawURL}
		}
		cur = inner
	}
	return CanonicalURL{Kind: URLKindInvalid, Raw: rawURL}
}

// ParseDomainRestrictionURL canonicalizes rawURL for domain-restriction and internal-URL checks
// by unwrapping nested wrapper schemes (view-source:, blob:, filesystem:) up to maxWrapperSchemeDepth.
// Returns URLKindInvalid fail-closed if nesting exceeds maxWrapperSchemeDepth or any layer is malformed.
func ParseDomainRestrictionURL(rawURL string) CanonicalURL {
	return parseDomainRestrictionURL(rawURL)
}

// IsExtensionOrigin reports whether rawOrigin is a browser extension origin
// (chrome-extension://, moz-extension://, safari-web-extension://, extension://).
// Wrapper schemes such as blob: or view-source: are NOT unwrapped so malformed
// or nested origins fail closed.
func IsExtensionOrigin(rawOrigin string) bool {
	cu := ParseCanonicalURL(rawOrigin)
	if cu.Kind != URLKindOtherScheme {
		return false
	}
	switch cu.Scheme {
	case "chrome-extension", "moz-extension", "safari-web-extension", "extension":
		return true
	default:
		return false
	}
}

// IsAlwaysBlockedInternalTarget reports whether a CDP target must ALWAYS be hidden and
// non-attachable (even during Temporary Full Access or when deny_domains is empty):
//   - internal browser UI / extension targets (type == "browser_ui" or "background_page")
//   - browser extension URLs (chrome-extension://, moz-extension://, safari-web-extension://, extension://)
//   - internal browser / DevTools URLs (devtools://, chrome-untrusted://, and ALL chrome://,
//     edge://, brave://, arc:// URLs including newtab pages)
//   - malformed or overly nested wrapper URLs (fail-closed when ParseDomainRestrictionURL returns URLKindInvalid).
func IsAlwaysBlockedInternalTarget(targetType, rawURL string) (bool, string) {
	t := strings.ToLower(strings.TrimSpace(targetType))
	switch t {
	case "browser_ui":
		return true, "blocked internal browser_ui target"
	case "background_page":
		return true, "blocked extension background_page target"
	}
	cu := parseDomainRestrictionURL(rawURL)
	if cu.Kind == URLKindInvalid {
		return true, "malformed or overly nested URL denied (fail-closed)"
	}
	if cu.Kind == URLKindOtherScheme {
		switch cu.Scheme {
		case "chrome-extension", "moz-extension", "safari-web-extension", "extension":
			return true, fmt.Sprintf("blocked browser extension URL (%s)", cu.Scheme)
		case "devtools", "chrome-untrusted":
			return true, fmt.Sprintf("blocked internal browser URL (%s)", cu.Scheme)
		case "chrome", "edge", "brave", "arc":
			return true, fmt.Sprintf("blocked internal browser URL (%s)", cu.Scheme)
		}
	}
	return false, ""
}

func checkURLWithSnapshot(snap *snapshot, rawURL string) Result {
	cu := parseDomainRestrictionURL(rawURL)
	switch cu.Kind {
	case URLKindEmpty, URLKindSafeInternal, URLKindData:
		return Result{Allowed: true}
	case URLKindInvalid:
		return Result{
			Allowed: false,
			Reason:  "malformed or ambiguous URL denied (fail-closed)",
		}
	case URLKindOtherScheme:
		// Always block browser extensions, DevTools, and internal chrome:// / edge:// / brave:// / arc://
		// pages (non-newtab) even if deny_domains is empty.
		if blocked, reason := IsAlwaysBlockedInternalTarget("", rawURL); blocked {
			return Result{
				Allowed: false,
				Reason:  reason,
			}
		}
		// Block local file:// access by default when domain protections are active.
		hasDeny := snap != nil && len(snap.denyDomains) > 0
		if hasDeny && isSensitiveInternalURL(cu) {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("blocked sensitive internal URL (%s)", cu.Scheme),
			}
		}
		return Result{Allowed: true}
	}

	if snap == nil {
		return Result{Allowed: true}
	}

	// Evaluation precedence:
	// 1. Manual (non-built-in) allow_domains overrides all deny rules (backward-compatible YAML contract).
	// 2. Explicit custom deny_domains ALWAYS beat scoped built-in Allow exceptions (preserving custom
	//    subpath denies like dash.cloudflare.com/private/* or whole-host Hide on github.com).
	// 3. Scoped built-in Allow exceptions override built-in default rules.
	// 4. Built-in default rules deny sensitive domains/paths.
	// Reason is strictly generic so custom rule paths NEVER leak on the wire or in audit.jsonl.
	if matchesAnyDomain(snap.manualAllowDomains, cu) {
		return Result{Allowed: true}
	}
	if _, ok := matchDomainRule(snap.customDenyDomains, cu); ok {
		return Result{
			Allowed: false,
			Reason:  "blocked by domain policy",
		}
	}
	if matchesAnyDomain(snap.builtInAllowDomains, cu) {
		return Result{Allowed: true}
	}
	if _, ok := matchDomainRule(snap.builtInDenyDomains, cu); ok {
		return Result{
			Allowed: false,
			Reason:  "blocked by domain policy",
		}
	}
	return Result{Allowed: true}
}

func isSensitiveInternalURL(cu CanonicalURL) bool {
	switch cu.Scheme {
	case "file", "chrome-extension", "moz-extension", "safari-web-extension", "extension", "devtools", "chrome-untrusted":
		return true
	case "chrome", "edge", "brave", "arc":
		return true
	}
	return false
}

// IsReadOnlyURL reports whether read-only restrictions apply to the given URL
// (either globally or via readonly_domains).
func (e *Engine) IsReadOnlyURL(rawURL string) bool {
	e.mu.RLock()
	snap := e.snap
	e.mu.RUnlock()

	if snap.globalReadOnly {
		return true
	}
	if rawURL == "" || len(snap.readOnlyDomains) == 0 {
		return false
	}
	cu := parseDomainRestrictionURL(rawURL)
	if cu.Kind != URLKindNetwork {
		return false
	}
	return matchesAnyDomain(snap.readOnlyDomains, cu)
}

// IsProtectedCookieScope reports whether a cookie whose canonical scope URL is rawURL
// could originate from or be transmitted to any denied or read-only domain rule.
// Because RFC 6265 cookies with a broader path (such as Path=/) can be set by and sent
// to any descendant path on that host/port (e.g. a Path=/ cookie on github.com overlaps
// github.com/login and github.com/settings/*), broader cookie paths are treated as protected.
func (e *Engine) IsProtectedCookieScope(rawURL string) bool {
	cu := parseDomainRestrictionURL(rawURL)
	if cu.Kind != URLKindNetwork {
		return !e.CheckURL(rawURL).Allowed
	}

	e.mu.RLock()
	snap := e.snap
	e.mu.RUnlock()

	if snap.globalReadOnly {
		return true
	}
	if matchesAnyDomain(snap.manualAllowDomains, cu) {
		return cookieOverlapsRules(snap.readOnlyDomains, cu)
	}
	if cookieOverlapsRules(snap.customDenyDomains, cu) {
		return true
	}
	if matchesAnyDomain(snap.builtInAllowDomains, cu) {
		return cookieOverlapsRules(snap.readOnlyDomains, cu)
	}
	return cookieOverlapsRules(snap.builtInDenyDomains, cu) || cookieOverlapsRules(snap.readOnlyDomains, cu)
}

func cookieOverlapsRules(rules []domainRule, cu CanonicalURL) bool {
	for _, r := range rules {
		if !matchHostPattern(r.hostPattern, cu.Host) {
			continue
		}
		if r.port != 0 && r.port != cu.EffectivePort {
			continue
		}
		if r.pathPattern == "" {
			return true
		}
		if matchPathPattern(r.pathPattern, cu.Path) || cookiePathCoversRule(cu.Path, r.pathPattern) {
			return true
		}
	}
	return false
}

func cookiePathCoversRule(cookiePath, rulePath string) bool {
	if cookiePath == "" || cookiePath == "/" {
		return true
	}
	trimmed := strings.TrimRight(cookiePath, "/")
	if trimmed == "" {
		return true
	}
	ruleBase := strings.TrimRight(strings.TrimSuffix(rulePath, "*"), "/")
	if ruleBase == trimmed || strings.HasPrefix(ruleBase, trimmed+"/") {
		return true
	}
	return strings.HasPrefix(rulePath, trimmed+"/")
}

// CheckMethod evaluates whether a CDP method is allowed on a target with currentURL.
// If the command is Page.navigate or Target.createTarget, destURL should carry the
// requested navigation URL. For cookie/credential methods, extraURLs may carry
// explicit URL arguments (e.g. Network.getCookies params.urls).
func (e *Engine) CheckMethod(method, currentURL, destURL string, extraURLs ...string) Result {
	// 1. Domain checks on current target URL, destination URL, and any explicit URL params.
	if currentURL != "" {
		if res := e.CheckURL(currentURL); !res.Allowed {
			return res
		}
	}
	if destURL != "" {
		if res := e.CheckURL(destURL); !res.Allowed {
			return res
		}
	}
	for _, u := range extraURLs {
		if res := e.CheckURL(u); !res.Allowed {
			return res
		}
	}

	e.mu.RLock()
	snap := e.snap
	e.mu.RUnlock()

	// Block legacy non-flatten CDP tunneling unconditionally so nested payloads cannot
	// bypass domain isolation, look_only, or ask_risky guardrails.
	methodLower := strings.ToLower(strings.TrimSpace(method))
	if methodLower == "target.sendmessagetotarget" {
		return Result{
			Allowed: false,
			Reason:  "Target.sendMessageToTarget blocked; use flattened CDP sessions",
		}
	}

	// 2. Custom deny_methods always block (case-insensitive to prevent alternate-case bypasses).
	if pat, ok := matchAnyMethodPattern(snap.denyMethods, method); ok {
		return Result{
			Allowed: false,
			Reason:  fmt.Sprintf("method %s blocked by deny_methods (%s)", method, pat),
		}
	}

	// 3. Protect cross-origin credential methods whenever ANY domain deny or read-only rules exist.
	hasDomainProtections := len(snap.denyDomains) > 0 || len(snap.readOnlyDomains) > 0
	if hasDomainProtections {
		if _, explicitAllow := matchAnyMethodPattern(snap.allowMethods, method); !explicitAllow {
			if pat, ok := matchAnyMethodPattern(unscopedCredentialMethods, method); ok {
				return Result{
					Allowed: false,
					Reason:  fmt.Sprintf("unscoped credential method %s blocked while domain protections are active (%s)", method, pat),
				}
			}
			// Network.getCookies without explicit safe URLs can expose cookies from
			// cross-origin subframes or browser-wide contexts; require explicit safe URLs.
			if methodLower == "network.getcookies" && len(extraURLs) == 0 {
				return Result{
					Allowed: false,
					Reason:  "Network.getCookies requires explicit allowed urls while domain protections are active",
				}
			}
			if (methodLower == "network.setcookie" || methodLower == "network.setcookies" || methodLower == "network.deletecookies") && len(extraURLs) == 0 {
				return Result{
					Allowed: false,
					Reason:  fmt.Sprintf("%s requires explicit allowed url/domain while domain protections are active", method),
				}
			}
			if (methodLower == "browser.grantpermissions" || methodLower == "browser.setpermission") && len(extraURLs) == 0 {
				return Result{
					Allowed: false,
					Reason:  fmt.Sprintf("%s requires an explicit allowed origin while domain protections are active", method),
				}
			}
		}
	}

	// 4. Read-only mode enforcement (global or per-domain, including explicit URL/domain params).
	readOnly := snap.globalReadOnly || e.urlMatchesRules(snap.readOnlyDomains, currentURL) || e.urlMatchesRules(snap.readOnlyDomains, destURL)
	if !readOnly {
		for _, u := range extraURLs {
			if e.urlMatchesRules(snap.readOnlyDomains, u) {
				readOnly = true
				break
			}
		}
	}
	if !readOnly {
		if snap.mode == ModeSafeAssist {
			if pat, ok := matchAnyMethodPattern(defaultSafeAssistDeniedMethods, method); ok {
				if _, explicitAllow := matchAnyMethodPattern(snap.allowMethods, method); !explicitAllow {
					return Result{
						Allowed: false,
						Reason:  fmt.Sprintf("method %s blocked in safe_assist mode (%s)", method, pat),
					}
				}
			}
		}
		return Result{Allowed: true}
	}

	// Special handling for navigation in read-only mode: block external navigations.
	if methodLower == "page.navigate" {
		if isExternalNavigation(currentURL, destURL) {
			return Result{
				Allowed: false,
				Reason:  "external Page.navigate blocked in read-only mode",
			}
		}
		return Result{Allowed: true}
	}
	if methodLower == "target.createtarget" {
		if destURL != "" && !isBlankURL(destURL) {
			return Result{
				Allowed: false,
				Reason:  "external Target.createTarget blocked in read-only mode",
			}
		}
		return Result{Allowed: true}
	}

	// Explicit mutating/credential deny list takes priority over allowlist.
	if pat, ok := matchAnyMethodPattern(defaultReadOnlyDeniedMethods, method); ok {
		if _, explicitAllow := matchAnyMethodPattern(snap.allowMethods, method); explicitAllow {
			return Result{Allowed: true}
		}
		return Result{
			Allowed: false,
			Reason:  fmt.Sprintf("method %s blocked in read-only mode (%s)", method, pat),
		}
	}

	// Allow explicitly reviewed observation methods and user-configured allow_methods.
	if _, ok := matchAnyMethodPattern(defaultReadOnlyAllowedMethods, method); ok {
		return Result{Allowed: true}
	}
	if _, ok := matchAnyMethodPattern(snap.allowMethods, method); ok {
		return Result{Allowed: true}
	}

	return Result{
		Allowed: false,
		Reason:  fmt.Sprintf("method %s not permitted in read-only mode", method),
	}
}

func (e *Engine) urlMatchesRules(rules []domainRule, rawURL string) bool {
	if rawURL == "" || len(rules) == 0 {
		return false
	}
	cu := parseDomainRestrictionURL(rawURL)
	if cu.Kind != URLKindNetwork {
		return false
	}
	return matchesAnyDomain(rules, cu)
}

func isBlankURL(rawURL string) bool {
	cu := ParseCanonicalURL(rawURL)
	return cu.Kind == URLKindEmpty || cu.Kind == URLKindSafeInternal
}

// isExternalNavigation checks whether navigating from currentURL to destURL crosses
// scheme, canonical host, or effective port boundaries. Malformed or active non-network
// schemes fail closed (treated as external).
func isExternalNavigation(currentURL, destURL string) bool {
	dest := ParseCanonicalURL(destURL)
	switch dest.Kind {
	case URLKindEmpty, URLKindSafeInternal:
		return false
	case URLKindInvalid, URLKindData, URLKindOtherScheme:
		return true
	}

	cur := ParseCanonicalURL(currentURL)
	if cur.Kind != URLKindNetwork {
		return true
	}
	return cur.Scheme != dest.Scheme ||
		cur.Host != dest.Host ||
		cur.EffectivePort != dest.EffectivePort
}

func validateModeConflict(cfg Config) error {
	if cfg.Mode != "" {
		if _, err := ParseMode(string(cfg.Mode)); err != nil {
			return err
		}
	}
	var explicitMode *Mode
	if cfg.ModeExplicit != nil {
		explicitMode = cfg.ModeExplicit
	} else if cfg.Mode != "" {
		m := cfg.Mode
		explicitMode = &m
	}
	if explicitMode == nil {
		return nil
	}
	if cfg.ReadOnlyExplicit != nil {
		if *cfg.ReadOnlyExplicit && *explicitMode != ModeLookOnly {
			return fmt.Errorf("conflicting policy fields: readonly=true conflicts with mode=%q", *explicitMode)
		}
		if !*cfg.ReadOnlyExplicit && *explicitMode == ModeLookOnly {
			return fmt.Errorf("conflicting policy fields: readonly=false conflicts with mode=%q", *explicitMode)
		}
	} else if cfg.ReadOnly && *explicitMode != ModeLookOnly {
		return fmt.Errorf("conflicting policy fields: readonly=true conflicts with mode=%q", *explicitMode)
	}
	return nil
}

func compileSnapshot(cfg Config, cliMode *Mode, cliReadOnly bool, defaultMode Mode) (*snapshot, error) {
	if err := validateModeConflict(cfg); err != nil {
		return nil, err
	}
	if cliMode != nil {
		if _, err := ParseMode(string(*cliMode)); err != nil {
			return nil, err
		}
		if cliReadOnly && *cliMode != ModeLookOnly {
			return nil, fmt.Errorf("conflicting CLI flags: --readonly conflicts with --mode=%q", *cliMode)
		}
	}

	useDefaults := cfg.BuiltInDefaultsEnabled()

	var builtInRules []domainRule
	if useDefaults {
		builtInRules = getPreparsedBuiltInRules()
	}
	parsedCfgDeny, err := parseDomainRules(cfg.DenyDomains)
	if err != nil {
		return nil, err
	}
	var customRules []domainRule
	if useDefaults && len(parsedCfgDeny) > 0 {
		ensureBuiltInIndex()
		customRules = make([]domainRule, 0, len(parsedCfgDeny))
		for _, r := range parsedCfgDeny {
			if _, isBuiltIn := builtInDomainByKey[domainRuleCanonicalKey(r)]; isBuiltIn {
				continue
			}
			customRules = append(customRules, r)
		}
	} else {
		customRules = parsedCfgDeny
	}
	denyRules := make([]domainRule, 0, len(builtInRules)+len(customRules))
	denyRules = append(denyRules, builtInRules...)
	denyRules = append(denyRules, customRules...)
	allowRules, err := parseDomainRules(cfg.AllowDomains)
	if err != nil {
		return nil, err
	}
	manualAllowRules, builtInAllowRules := partitionAllowRules(allowRules)
	exceptions, err := normalizedExceptions(cfg.AllowedExceptions)
	if err != nil {
		return nil, err
	}
	// These literal hosts only override defaults. Never promote them to
	// manual allow_domains, which would take precedence over custom denies.
	exactRules, err := parseDomainRules(exceptions)
	if err != nil {
		return nil, err
	}
	builtInAllowRules = append(builtInAllowRules, exactRules...)
	allowRules = append(allowRules, exactRules...)
	roRules, err := parseDomainRules(cfg.ReadOnlyDomains)
	if err != nil {
		return nil, err
	}

	if defaultMode == "" {
		defaultMode = ModeSafeAssist
	}
	mode := defaultMode
	if cfg.ReadOnlyExplicit != nil {
		if *cfg.ReadOnlyExplicit {
			mode = ModeLookOnly
		} else {
			mode = ModeSafeAssist
		}
	} else if cfg.ReadOnly {
		mode = ModeLookOnly
	}
	if cfg.ModeExplicit != nil {
		mode = *cfg.ModeExplicit
	} else if cfg.Mode != "" {
		mode = cfg.Mode
	}
	if cliMode != nil {
		mode = *cliMode
	} else if cliReadOnly {
		mode = ModeLookOnly
	}

	domainLists := computeDomainLists(builtInRules, customRules, allowRules, manualAllowRules, useDefaults)
	domainLists.AllowedExceptions = exceptions

	return &snapshot{
		denyDomains:            denyRules,
		builtInDenyDomains:     builtInRules,
		customDenyDomains:      customRules,
		allowDomains:           allowRules,
		manualAllowDomains:     manualAllowRules,
		builtInAllowDomains:    builtInAllowRules,
		readOnlyDomains:        roRules,
		builtInDefaultsEnabled: useDefaults,
		domainLists:            domainLists,
		mode:                   mode,
		globalReadOnly:         mode == ModeLookOnly,
		denyMethods:            cleanStrings(cfg.DenyMethods),
		allowMethods:           cleanStrings(cfg.AllowMethods),
	}, nil
}

func cleanStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parseDomainRules(patterns []string) ([]domainRule, error) {
	rules := make([]domainRule, 0, len(patterns))
	for _, p := range patterns {
		raw := strings.TrimSpace(p)
		if raw == "" {
			continue
		}
		rest := raw
		scheme := ""
		lowerPrefix := strings.ToLower(rest)
		switch {
		case strings.HasPrefix(lowerPrefix, "https://"):
			scheme = "https"
			rest = rest[len("https://"):]
		case strings.HasPrefix(lowerPrefix, "http://"):
			scheme = "http"
			rest = rest[len("http://"):]
		}

		// Split host[:port] from case-preserved path.
		hostPort := rest
		pathPat := ""
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			hostPort = rest[:idx]
			pathPat = rest[idx:]
		}

		hostPat, port, err := parseRuleHostPort(hostPort, scheme)
		if err != nil {
			return nil, fmt.Errorf("invalid domain rule %q: %w", raw, err)
		}

		if pathPat != "" {
			pathPat = normalizeRulePath(pathPat)
		}

		dr := domainRule{
			raw:            raw,
			hostPattern:    hostPat,
			port:           port,
			pathPattern:    pathPat,
			pathGlob:       compileGlob(pathPat),
			hasPrefixSlash: strings.HasSuffix(pathPat, "/*"),
		}
		if dr.hasPrefixSlash {
			dr.pathPrefixGlob = compileGlob(strings.TrimSuffix(pathPat, "/*"))
		}
		computeEffectivePathSummary(&dr)
		rules = append(rules, dr)
	}
	return rules, nil
}

func parseRuleHostPort(hostPort, scheme string) (string, int, error) {
	hostPort = strings.TrimSpace(hostPort)
	if hostPort == "" {
		return "", 0, fmt.Errorf("empty host")
	}
	var host, portStr string
	if strings.HasPrefix(hostPort, "[") {
		end := strings.IndexByte(hostPort, ']')
		if end <= 1 {
			return "", 0, fmt.Errorf("malformed IPv6 host")
		}
		host = hostPort[1:end]
		rest := hostPort[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", 0, fmt.Errorf("malformed port after IPv6 host")
			}
			portStr = rest[1:]
		}
	} else if strings.Count(hostPort, ":") == 1 {
		idx := strings.LastIndexByte(hostPort, ':')
		host = hostPort[:idx]
		portStr = hostPort[idx+1:]
	} else if strings.Count(hostPort, ":") > 1 {
		return "", 0, fmt.Errorf("unbracketed IPv6 host")
	} else {
		host = hostPort
	}

	host = normalizeHostname(host)
	if host == "" {
		return "", 0, fmt.Errorf("empty host")
	}
	port := 0
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port %q", portStr)
		}
		port = p
	} else if scheme != "" {
		// If a rule omits port (even with http:// or https://), keep port=0 to match default/any port
		// unless explicitly specified.
		port = 0
	}
	return host, port, nil
}

func normalizeRulePath(p string) string {
	// Preserve trailing "/*" wildcard while resolving dot segments cleanly and keeping path case!
	hasWildcardSuffix := strings.HasSuffix(p, "/*")
	if hasWildcardSuffix {
		base := strings.TrimSuffix(p, "/*")
		if base == "" {
			return "/*"
		}
		cleaned := normalizePath(base)
		if cleaned == "/" {
			return "/*"
		}
		return cleaned + "/*"
	}
	return normalizePath(p)
}

func matchesAnyDomain(rules []domainRule, cu CanonicalURL) bool {
	_, ok := matchDomainRule(rules, cu)
	return ok
}

func matchDomainRule(rules []domainRule, cu CanonicalURL) (domainRule, bool) {
	if cu.Kind != URLKindNetwork {
		return domainRule{}, false
	}
	for _, r := range rules {
		if !matchHostPattern(r.hostPattern, cu.Host) {
			continue
		}
		if r.port != 0 && r.port != cu.EffectivePort {
			continue
		}
		if r.pathPattern != "" && !matchPathPattern(r.pathPattern, cu.Path) {
			continue
		}
		return r, true
	}
	return domainRule{}, false
}

func matchHostPattern(pattern, host string) bool {
	// "*.example.com" matches both "sub.example.com" and apex "example.com".
	// Similarly, "*.1password.*" matches both "my.1password.com" and "1password.com".
	if strings.HasPrefix(pattern, "*.") {
		withoutWildcard := pattern[2:]
		if wildcardMatch(withoutWildcard, host) {
			return true
		}
	}
	return wildcardMatch(pattern, host)
}

func matchPathPattern(pattern, urlPath string) bool {
	if urlPath == "" {
		urlPath = "/"
	}
	// Make "/settings/*" (and compound globs like "/teams/*/private/*") also match bare prefix "/settings" cleanly.
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		if prefix == "" {
			return true
		}
		if wildcardMatch(prefix, urlPath) || strings.HasPrefix(urlPath, prefix+"/") {
			return true
		}
	}
	return wildcardMatch(pattern, urlPath)
}

func matchAnyMethodPattern(patterns []string, method string) (string, bool) {
	lowerMethod := strings.ToLower(strings.TrimSpace(method))
	for _, pat := range patterns {
		if wildcardMatch(strings.ToLower(strings.TrimSpace(pat)), lowerMethod) {
			return pat, true
		}
	}
	return "", false
}

func matchAnyPattern(patterns []string, value string) (string, bool) {
	for _, pat := range patterns {
		if wildcardMatch(pat, value) {
			return pat, true
		}
	}
	return "", false
}

// wildcardMatch performs glob matching where '*' matches zero or more characters.
func wildcardMatch(pattern, s string) bool {
	pIdx, sIdx := 0, 0
	starIdx, matchIdx := -1, 0
	for sIdx < len(s) {
		if pIdx < len(pattern) && pattern[pIdx] == s[sIdx] {
			pIdx++
			sIdx++
		} else if pIdx < len(pattern) && pattern[pIdx] == '*' {
			starIdx = pIdx
			matchIdx = sIdx
			pIdx++
		} else if starIdx != -1 {
			pIdx = starIdx + 1
			matchIdx++
			sIdx = matchIdx
		} else {
			return false
		}
	}
	for pIdx < len(pattern) && pattern[pIdx] == '*' {
		pIdx++
	}
	return pIdx == len(pattern)
}
