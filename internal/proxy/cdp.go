package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/taicaile/browserleash/internal/policy"
)

// JSON-RPC error codes returned locally by CDPProxy.
const (
	ErrCodeInvalidRequest      = -32600
	ErrCodeInvalidParams       = -32602
	ErrCodeUpstreamUnavailable = -32001
	ErrCodeLocked              = -32002
	ErrCodePolicyBlocked       = -32003
)

// Message represents a generic CDP JSON-RPC request, response, or event.
type Message struct {
	ID        json.RawMessage `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *RPCError       `json:"error,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error payload.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// TargetInfo represents a CDP Target.TargetInfo entry.
type TargetInfo struct {
	TargetID         string `json:"targetId"`
	Type             string `json:"type"`
	Title            string `json:"title"`
	URL              string `json:"url"`
	Attached         bool   `json:"attached"`
	OpenerID         string `json:"openerId,omitempty"`
	CanAccessOpener  bool   `json:"canAccessOpener,omitempty"`
	OpenerFrameID    string `json:"openerFrameId,omitempty"`
	BrowserContextID string `json:"browserContextId,omitempty"`
	Subtype          string `json:"subtype,omitempty"`
}

// targetFilterEntry mirrors CDP Target.FilterEntry used by Target.setAutoAttach.
type targetFilterEntry struct {
	Type    string `json:"type,omitempty"`
	Exclude bool   `json:"exclude,omitempty"`
}

func matchesTargetFilter(filter []targetFilterEntry, targetType string) bool {
	if len(filter) == 0 {
		// Default Chromium browser-level auto-attach excludes browser and tab wrapper targets.
		return targetType != "browser" && targetType != "tab"
	}
	for _, entry := range filter {
		if entry.Type == "" || entry.Type == targetType {
			return !entry.Exclude
		}
	}
	return false
}

func makeResultResponse(id json.RawMessage, sessionID string, result any) ([]byte, error) {
	resBytes, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	msg := Message{
		ID:        id,
		Result:    resBytes,
		SessionID: sessionID,
	}
	return json.Marshal(msg)
}

func makeErrorResponse(id json.RawMessage, sessionID string, code int, message string) ([]byte, error) {
	msg := Message{
		ID:        id,
		SessionID: sessionID,
		Error: &RPCError{
			Code:    code,
			Message: message,
		},
	}
	return json.Marshal(msg)
}

// validateParamsObject validates that CDP request params are either omitted/null
// (normalized to "{}") or a valid JSON object. Arrays, scalars, and malformed JSON
// are rejected so the proxy never panics or mutates nil maps.
func validateParamsObject(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return json.RawMessage("{}"), nil
	}
	if trimmed[0] != '{' {
		return nil, errors.New("invalid params: expected JSON object")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, fmt.Errorf("invalid params: %w", err)
	}
	if obj == nil {
		return json.RawMessage("{}"), nil
	}
	return trimmed, nil
}

func extractStringField(raw json.RawMessage, key string) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	v, ok := m[key]
	if !ok {
		return ""
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return ""
	}
	return s
}

func extractBoolField(raw json.RawMessage, key string) (bool, bool) {
	if len(raw) == 0 {
		return false, false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return false, false
	}
	v, ok := m[key]
	if !ok {
		return false, false
	}
	var b bool
	if err := json.Unmarshal(v, &b); err != nil {
		return false, false
	}
	return b, true
}

func injectJSONField(raw json.RawMessage, key string, val any) (json.RawMessage, error) {
	normalized, err := validateParamsObject(raw)
	if err != nil {
		return nil, err
	}
	m := make(map[string]any)
	if err := json.Unmarshal(normalized, &m); err != nil {
		return nil, fmt.Errorf("decode params object: %w", err)
	}
	if m == nil {
		m = make(map[string]any)
	}
	m[key] = val
	out, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// explicitContextRef holds any explicit execution context identifier referenced
// by a session-scoped CDP command (e.g. Runtime.evaluate, Runtime.callFunctionOn,
// Runtime.compileScript, Runtime.runScript, DOM.resolveNode).
type explicitContextRef struct {
	hasContextID       bool
	contextID          int64
	hasUniqueContextID bool
	uniqueContextID    string
}

// extractExplicitContextRef extracts explicit execution context identifiers from a
// session-scoped CDP request. Returns a non-empty error reason if any execution-context
// parameter is malformed, non-positive, empty, duplicated, or ambiguous (fail-closed).
func extractExplicitContextRef(method string, params json.RawMessage) (explicitContextRef, string) {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 {
		return explicitContextRef{}, ""
	}
	kvs, err := parseStrictJSONObject(trimmed)
	if err != nil {
		return explicitContextRef{}, "invalid execution context params"
	}
	isRuntimeMethod := strings.HasPrefix(strings.ToLower(strings.TrimSpace(method)), "runtime.")
	var ref explicitContextRef
	for _, kv := range kvs {
		lk := strings.ToLower(strings.TrimSpace(kv.Key))
		switch {
		case lk == "executioncontextid" || (isRuntimeMethod && lk == "contextid"):
			if ref.hasContextID {
				return explicitContextRef{}, "ambiguous execution context id params"
			}
			valTrimmed := bytes.TrimSpace(kv.Value)
			if len(valTrimmed) == 0 || bytes.Equal(valTrimmed, []byte("null")) {
				return explicitContextRef{}, "invalid execution context id"
			}
			var id int64
			if err := json.Unmarshal(valTrimmed, &id); err != nil || id <= 0 {
				return explicitContextRef{}, "invalid execution context id"
			}
			ref.hasContextID = true
			ref.contextID = id
		case lk == "uniquecontextid":
			if ref.hasUniqueContextID {
				return explicitContextRef{}, "duplicate uniqueContextId param"
			}
			valTrimmed := bytes.TrimSpace(kv.Value)
			if len(valTrimmed) == 0 || bytes.Equal(valTrimmed, []byte("null")) {
				return explicitContextRef{}, "invalid uniqueContextId"
			}
			var uid string
			if err := json.Unmarshal(valTrimmed, &uid); err != nil || strings.TrimSpace(uid) == "" {
				return explicitContextRef{}, "invalid uniqueContextId"
			}
			ref.hasUniqueContextID = true
			ref.uniqueContextID = strings.TrimSpace(uid)
		}
	}
	return ref, ""
}

// extractExplicitPolicyURLs extracts ALL explicit origin, URL, domain, and storageKey arguments
// from cookie, storage, browser permission, and emulation CDP commands so Policy.CheckMethod
// validates every targeted origin against domain rules BEFORE approval or execution.
// Returns an error string when a security-relevant origin/url parameter is malformed, non-string,
// or wildcarded (fail-closed).
func extractExplicitPolicyURLs(method string, params json.RawMessage) ([]string, string) {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "network.getcookies":
		var p struct {
			URLs []string `json:"urls"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, "invalid Network.getCookies params"
		}
		return p.URLs, ""
	case "network.setcookie", "network.deletecookies":
		var p struct {
			URL    string `json:"url"`
			Domain string `json:"domain"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, "invalid cookie params"
		}
		var out []string
		if strings.TrimSpace(p.URL) != "" {
			out = append(out, p.URL)
		}
		if d := domainToURL(p.Domain); d != "" {
			out = append(out, d)
		}
		return out, ""
	case "network.setcookies", "storage.setcookies":
		var p struct {
			Cookies []struct {
				URL    string `json:"url"`
				Domain string `json:"domain"`
			} `json:"cookies"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, "invalid cookies array params"
		}
		var out []string
		for _, c := range p.Cookies {
			// Check BOTH url and domain so a benign url cannot mask a denied domain.
			if strings.TrimSpace(c.URL) != "" {
				out = append(out, c.URL)
			}
			if d := domainToURL(c.Domain); d != "" {
				out = append(out, d)
			}
		}
		return out, ""
	case "storage.cleardatafororigin":
		var p struct {
			Origin string `json:"origin"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, "invalid Storage.clearDataForOrigin params"
		}
		if strings.TrimSpace(p.Origin) != "" {
			return []string{p.Origin}, ""
		}
		return nil, ""
	case "storage.cleardataforstoragekey":
		var p struct {
			StorageKey string `json:"storageKey"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, "invalid Storage.clearDataForStorageKey params"
		}
		sk := strings.TrimSpace(p.StorageKey)
		if sk != "" {
			// Storage keys are "<origin>/" or "<origin>/^<partition>...".
			if idx := strings.IndexByte(sk, '^'); idx >= 0 {
				sk = sk[:idx]
			}
			return []string{sk}, ""
		}
		return nil, ""
	case "browser.grantpermissions", "browser.setpermission", "browser.resetpermissions":
		kvs, err := parseStrictJSONObject(params)
		if err != nil {
			return nil, "invalid browser permission params"
		}
		lm := strings.ToLower(strings.TrimSpace(method))
		var out []string
		hasExactOrigin := false
		for _, kv := range kvs {
			lk := strings.ToLower(strings.TrimSpace(kv.Key))
			switch kv.Key {
			case "origin":
				hasExactOrigin = true
			case "embeddedOrigin", "embeddingOrigin":
				// Additional CDP permission origin scope (e.g. Browser.setPermission embeddedOrigin):
				// MUST be policy-checked alongside "origin", but does NOT satisfy the required
				// exact "origin" field check on its own.
			default:
				if lk == "origin" || lk == "embeddedorigin" || lk == "embeddingorigin" {
					return nil, "non-canonical browser permission origin key blocked"
				}
				continue
			}
			var val string
			if err := json.Unmarshal(kv.Value, &val); err != nil {
				return nil, fmt.Sprintf("browser permission %s must be a string", kv.Key)
			}
			val = strings.TrimSpace(val)
			if val == "" || strings.Contains(val, "*") {
				return nil, "wildcard or empty browser permission origin blocked"
			}
			cu := policy.ParseCanonicalURL(val)
			if cu.Kind != policy.URLKindNetwork {
				return nil, "invalid browser permission origin"
			}
			out = append(out, val)
		}
		if (lm == "browser.grantpermissions" || lm == "browser.setpermission") && (!hasExactOrigin || len(out) == 0) {
			return nil, "global browser permission grant blocked (explicit allowed origin required)"
		}
		return out, ""
	case "emulation.setgeolocationoverride":
		kvs, err := parseStrictJSONObject(params)
		if err != nil {
			return nil, "invalid Emulation.setGeolocationOverride params"
		}
		var out []string
		for _, kv := range kvs {
			lk := strings.ToLower(strings.TrimSpace(kv.Key))
			if lk == "origin" || lk == "url" {
				var val string
				if err := json.Unmarshal(kv.Value, &val); err != nil {
					return nil, "invalid origin parameter"
				}
				if strings.TrimSpace(val) != "" {
					out = append(out, val)
				}
			}
		}
		return out, ""
	default:
		return nil, ""
	}
}

// SanitizeURLForDisplay strips embedded credentials (user:pass@), query parameters,
// opaque payloads, and /t/<token> path secrets before logging or displaying an upstream/proxy URL.
func SanitizeURLForDisplay(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "<invalid-url>"
	}
	if u.Opaque != "" {
		return u.Scheme + ":<redacted>"
	}
	u.User = nil
	if u.RawQuery != "" {
		u.RawQuery = "redacted"
	}
	u.Fragment = ""
	if strings.HasPrefix(u.Path, "/t/") {
		rest := strings.TrimPrefix(u.Path, "/t/")
		if slash := strings.IndexByte(rest, '/'); slash > 0 {
			u.Path = "/t/REDACTED" + rest[slash:]
		} else {
			u.Path = "/t/REDACTED"
		}
		u.RawPath = ""
	}
	return u.String()
}

// RedactURLsInText sanitizes any embedded http/https/ws/wss URLs inside an error
// or diagnostic string so credentials, /t/<token> paths, and query secrets never leak,
// including IPv6 authorities and query strings containing commas or brackets.
func RedactURLsInText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		matchIdx := -1
		matchSchemeLen := 0
		for _, scheme := range []string{"https://", "http://", "wss://", "ws://"} {
			if idx := strings.Index(s[i:], scheme); idx >= 0 {
				if matchIdx == -1 || idx < matchIdx {
					matchIdx = idx
					matchSchemeLen = len(scheme)
				}
			}
		}
		if matchIdx == -1 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+matchIdx])
		start := i + matchIdx
		end := start + matchSchemeLen

		// When the URL is enclosed in quotes (e.g. Go's *url.Error `Get "<url>": ...`),
		// consume until the matching unescaped closing quote so commas, brackets, parens,
		// and escaped quotes (\" inside Go %q strings) are never split out unredacted.
		if start > 0 && (s[start-1] == '"' || s[start-1] == '\'') {
			quote := s[start-1]
			for end < len(s) && s[end] != '\n' && s[end] != '\r' {
				if s[end] == '\\' && end+1 < len(s) {
					end += 2
					continue
				}
				if s[end] == quote {
					break
				}
				end++
			}
			rawToken := s[start:end]
			if quote == '"' {
				if unquoted, err := strconv.Unquote(`"` + rawToken + `"`); err == nil {
					rawToken = unquoted
				}
			}
			b.WriteString(SanitizeURLForDisplay(rawToken))
			i = end
			continue
		}

		// Unquoted URL: consume until whitespace or '>' so query characters like
		// ',' (fields=a,b), '[]' (ids[]=abc), and literal quotes (fields="a,b" / launch={"headless":true})
		// stay inside the redacted URL token.
		for end < len(s) {
			ch := s[end]
			if ch <= ' ' || ch == '>' {
				break
			}
			end++
		}

		// Trim only sentence/enclosure punctuation that trails the URL token itself.
		trailing := ""
		for end > start+matchSchemeLen {
			last := s[end-1]
			if last == ')' || last == ',' || last == ':' || last == ';' {
				trailing = string(last) + trailing
				end--
				continue
			}
			if last == ']' && !strings.Contains(s[start:end], "?") {
				// Preserve IPv6 host closing bracket `ws://[::1]` while trimming outer `[url]`.
				if !strings.Contains(s[start+matchSchemeLen:end-1], "[") {
					trailing = string(last) + trailing
					end--
					continue
				}
			}
			break
		}

		b.WriteString(SanitizeURLForDisplay(s[start:end]))
		b.WriteString(trailing)
		i = end + len(trailing)
	}
	return b.String()
}

// isReadOnlyNoOpUtilityWorldInit reports whether a Page.addScriptToEvaluateOnNewDocument
// call is strictly a no-op isolated-world declaration sent by Puppeteer/Playwright during
// page initialization (non-empty worldName and empty or single-line "//# sourceURL=..." comment
// with zero line terminators, so zero executable JavaScript can ever run).
func isReadOnlyNoOpUtilityWorldInit(params json.RawMessage) bool {
	var p struct {
		Source    string `json:"source"`
		WorldName string `json:"worldName"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return false
	}
	if strings.TrimSpace(p.WorldName) == "" {
		return false
	}
	src := strings.TrimSpace(p.Source)
	if src == "" {
		return true
	}
	if !strings.HasPrefix(src, "//# sourceURL=") {
		return false
	}
	// Reject any JS line terminator (\n, \r, U+2028, U+2029) so nothing can follow the comment.
	for _, r := range src {
		if r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}

func domainToURL(domain string) string {
	d := strings.TrimSpace(strings.TrimPrefix(domain, "."))
	if d == "" {
		return ""
	}
	return "https://" + d + "/"
}

var sensitiveHeaderNames = map[string]struct{}{
	"cookie":              {},
	"set-cookie":          {},
	"authorization":       {},
	"proxy-authorization": {},
	"x-api-key":           {},
	"x-auth-token":        {},
}

type jsonKV struct {
	Key   string
	Value json.RawMessage
}

type headerKV struct {
	Key   string
	Value string
}

// caseSensitiveUniqueKeys lists security-relevant JSON object keys that must not appear
// multiple times under different casings within the same JSON object (e.g., "headers" and
// "Headers"), preventing parser-differential smuggling.
var caseSensitiveUniqueKeys = map[string]struct{}{
	"headers":             {},
	"headerstext":         {},
	"cookie":              {},
	"set-cookie":          {},
	"authorization":       {},
	"proxy-authorization": {},
	"associatedcookies":   {},
	"blockedcookies":      {},
	"exemptedcookies":     {},
	"request":             {},
	"response":            {},
	"redirectresponse":    {},
	"statuscode":          {},
	"requestid":           {},
	"contextid":           {},
	"executioncontextid":  {},
	"uniquecontextid":     {},
}

var redirectHeaderNames = map[string]struct{}{
	"location":         {},
	"content-location": {},
	"refresh":          {},
}

// parseStrictJSONObject decodes a JSON object token-by-token without map key collapsing.
// It rejects non-objects (including null), trailing tokens, duplicate exact keys, and
// case-ambiguous occurrences of security-relevant container/field keys.
func parseStrictJSONObject(raw json.RawMessage) ([]jsonKV, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("expected JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("expected '{'")
	}
	seenExact := make(map[string]struct{})
	seenUniqueLower := make(map[string]struct{})
	var kvs []jsonKV
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("expected object key string")
		}
		if _, dup := seenExact[key]; dup {
			return nil, fmt.Errorf("duplicate JSON key %q", key)
		}
		seenExact[key] = struct{}{}
		lk := strings.ToLower(strings.TrimSpace(key))
		if _, mustBeUnique := caseSensitiveUniqueKeys[lk]; mustBeUnique {
			if _, dupLower := seenUniqueLower[lk]; dupLower {
				return nil, fmt.Errorf("case-ambiguous JSON key %q", key)
			}
			seenUniqueLower[lk] = struct{}{}
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		kvs = append(kvs, jsonKV{Key: key, Value: val})
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, errors.New("expected '}'")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON token")
	}
	return kvs, nil
}

// parseStrictJSONArray decodes a JSON array token-by-token into raw elements.
func parseStrictJSONArray(raw json.RawMessage) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("expected JSON array")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, errors.New("expected '['")
	}
	var elems []json.RawMessage
	for dec.More() {
		var elem json.RawMessage
		if err := dec.Decode(&elem); err != nil {
			return nil, err
		}
		elems = append(elems, elem)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
		return nil, errors.New("expected ']'")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON token")
	}
	return elems, nil
}

// parseStrictHeadersObject parses a CDP HTTP headers JSON object strictly:
//   - Rejects null, non-objects, and trailing tokens.
//   - Rejects duplicate exact keys before any map conversion.
//   - Rejects case-ambiguous duplicate redirect headers (Location/Content-Location/Refresh).
//   - Requires every header value to be a JSON string (no null/number/bool/array/object).
func parseStrictHeadersObject(raw json.RawMessage) ([]headerKV, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("headers must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("headers expected '{'")
	}
	seenExact := make(map[string]struct{})
	seenRedirectLower := make(map[string]struct{})
	var hdrs []headerKV
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("header name must be string")
		}
		if _, dup := seenExact[key]; dup {
			return nil, fmt.Errorf("duplicate header key %q", key)
		}
		seenExact[key] = struct{}{}
		lk := strings.ToLower(strings.TrimSpace(key))
		if _, isRedir := redirectHeaderNames[lk]; isRedir {
			if _, dupRedir := seenRedirectLower[lk]; dupRedir {
				return nil, fmt.Errorf("case-ambiguous redirect header %q", key)
			}
			seenRedirectLower[lk] = struct{}{}
		}
		valTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		valStr, ok := valTok.(string)
		if !ok {
			return nil, fmt.Errorf("header %q value must be string", key)
		}
		hdrs = append(hdrs, headerKV{Key: key, Value: valStr})
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, errors.New("headers expected '}'")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected trailing token in headers")
	}
	return hdrs, nil
}

// extractStrictHeadersFromObject validates a parent JSON object strictly (rejecting
// duplicate or case-ambiguous "headers" containers) and returns the raw headers field
// if present. Returns (raw, present, err).
func extractStrictHeadersFromObject(objRaw json.RawMessage) (json.RawMessage, bool, error) {
	kvs, err := parseStrictJSONObject(objRaw)
	if err != nil {
		return nil, false, err
	}
	for _, kv := range kvs {
		if strings.ToLower(strings.TrimSpace(kv.Key)) == "headers" {
			return kv.Value, true, nil
		}
	}
	return nil, false, nil
}

// redactSensitiveNetworkParams strictly validates and strips sensitive HTTP headers
// (cookies, auth tokens) and raw cookie lists from Network.* CDP events when read-only
// mode is active, serializing the validated canonical representation.
// Returns an error on malformed, null, duplicate, or case-ambiguous containers/values
// so callers fail closed.
func redactSensitiveNetworkParams(params json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(params)) == 0 {
		return nil, errors.New("empty network event params")
	}
	canonical, err := redactStrictJSONObject(params)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(canonical)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func redactStrictJSONObject(raw json.RawMessage) (map[string]any, error) {
	kvs, err := parseStrictJSONObject(raw)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(kvs))
	for _, kv := range kvs {
		lk := strings.ToLower(strings.TrimSpace(kv.Key))
		switch lk {
		case "headers":
			hdrs, err := parseStrictHeadersObject(kv.Value)
			if err != nil {
				return nil, err
			}
			redactedHdrs := make(map[string]string, len(hdrs))
			for _, h := range hdrs {
				if _, sensitive := sensitiveHeaderNames[strings.ToLower(strings.TrimSpace(h.Key))]; sensitive {
					redactedHdrs[h.Key] = "[REDACTED]"
				} else {
					redactedHdrs[h.Key] = h.Value
				}
			}
			out[kv.Key] = redactedHdrs
		case "headerstext", "cookie", "set-cookie", "authorization", "proxy-authorization":
			out[kv.Key] = "[REDACTED]"
		case "associatedcookies", "blockedcookies", "exemptedcookies":
			out[kv.Key] = []any{}
		default:
			val, err := redactStrictJSONValue(kv.Value)
			if err != nil {
				return nil, err
			}
			out[kv.Key] = val
		}
	}
	return out, nil
}

func redactStrictJSONValue(raw json.RawMessage) (any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty JSON value")
	}
	switch trimmed[0] {
	case '{':
		return redactStrictJSONObject(trimmed)
	case '[':
		elems, err := parseStrictJSONArray(trimmed)
		if err != nil {
			return nil, err
		}
		out := make([]any, 0, len(elems))
		for _, elem := range elems {
			v, err := redactStrictJSONValue(elem)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	default:
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		if _, err := dec.Token(); err != io.EOF {
			return nil, errors.New("unexpected trailing JSON scalar token")
		}
		return v, nil
	}
}

var extraInfoSensitiveHeaders = map[string]struct{}{
	"cookie":              {},
	"set-cookie":          {},
	"authorization":       {},
	"proxy-authorization": {},
}

type cdpCookieDetail struct {
	Domain       string `json:"domain"`
	Path         string `json:"path"`
	Secure       bool   `json:"secure"`
	SourceScheme string `json:"sourceScheme"`
	SourcePort   int    `json:"sourcePort"`
}

func isProtectedCookieDetail(c cdpCookieDetail, pol *policy.Engine) bool {
	if pol == nil {
		return false
	}
	host := strings.TrimSpace(strings.TrimPrefix(c.Domain, "."))
	if host == "" {
		// Fail-closed: cannot verify domain of cookie.
		return true
	}
	if c.SourcePort < -1 || c.SourcePort > 65535 {
		return true
	}
	cookiePath := c.Path
	if cookiePath == "" {
		cookiePath = "/"
	} else if !strings.HasPrefix(cookiePath, "/") {
		cookiePath = "/" + cookiePath
	}

	var schemes []string
	switch strings.ToLower(strings.TrimSpace(c.SourceScheme)) {
	case "nonsecure":
		schemes = []string{"http"}
	case "secure":
		schemes = []string{"https"}
	default:
		if c.Secure {
			schemes = []string{"https"}
		} else {
			schemes = []string{"https", "http"}
		}
	}

	hostPort := host
	if c.SourcePort > 0 {
		hostPort = net.JoinHostPort(host, strconv.Itoa(c.SourcePort))
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		hostPort = "[" + host + "]"
	}

	for _, scheme := range schemes {
		u := scheme + "://" + hostPort + cookiePath
		if !pol.CheckURL(u).Allowed || pol.IsReadOnlyURL(u) || pol.IsProtectedCookieScope(u) {
			return true
		}
	}
	return false
}

// filterDeniedNetworkExtraInfoCookies strictly validates and sanitizes
// Network.requestWillBeSentExtraInfo and Network.responseReceivedExtraInfo:
//   - Parses the top-level object and headers container without duplicate-key collapsing,
//     rejecting null/non-object headers, duplicate/case-ambiguous header containers, and
//     non-string header values.
//   - When domain protections are active, strips raw Cookie, Set-Cookie, Authorization,
//     and Proxy-Authorization headers (case-insensitively) as well as headersText, and
//     filters associatedCookies, blockedCookies, and exemptedCookies fail-closed.
//   - Always serializes the validated canonical representation (never returning raw
//     uncanonicalized upstream bytes).
func filterDeniedNetworkExtraInfoCookies(params json.RawMessage, pol *policy.Engine) (json.RawMessage, bool, error) {
	if len(bytes.TrimSpace(params)) == 0 {
		return nil, false, errors.New("empty extraInfo params")
	}
	kvs, err := parseStrictJSONObject(params)
	if err != nil {
		return nil, false, fmt.Errorf("invalid extraInfo params object: %w", err)
	}
	protected := pol != nil && pol.HasProtectedDomains()
	canonical := make(map[string]json.RawMessage, len(kvs))

	for _, kv := range kvs {
		lk := strings.ToLower(strings.TrimSpace(kv.Key))
		if protected {
			if lk == "headerstext" {
				continue
			}
			if _, sens := extraInfoSensitiveHeaders[lk]; sens {
				continue
			}
		}
		if lk == "headers" {
			hdrs, err := parseStrictHeadersObject(kv.Value)
			if err != nil {
				return nil, false, fmt.Errorf("malformed extraInfo headers object: %w", err)
			}
			cleaned := make(map[string]string, len(hdrs))
			for _, h := range hdrs {
				if protected {
					if _, sens := extraInfoSensitiveHeaders[strings.ToLower(strings.TrimSpace(h.Key))]; sens {
						continue
					}
				}
				cleaned[h.Key] = h.Value
			}
			encoded, err := json.Marshal(cleaned)
			if err != nil {
				return nil, false, err
			}
			canonical[kv.Key] = encoded
			continue
		}
		if protected && (lk == "associatedcookies" || lk == "blockedcookies" || lk == "exemptedcookies") {
			trimmedArr := bytes.TrimSpace(kv.Value)
			if len(trimmedArr) == 0 || bytes.Equal(trimmedArr, []byte("null")) {
				return nil, false, fmt.Errorf("malformed %s array: null", kv.Key)
			}
			elems, err := parseStrictJSONArray(trimmedArr)
			if err != nil {
				return nil, false, fmt.Errorf("malformed %s array: %w", kv.Key, err)
			}
			kept := make([]json.RawMessage, 0, len(elems))
			for _, elem := range elems {
				elemKVs, err := parseStrictJSONObject(elem)
				if err != nil {
					continue
				}
				var cookieRaw json.RawMessage
				var hasCookie bool
				for _, ekv := range elemKVs {
					if strings.ToLower(strings.TrimSpace(ekv.Key)) == "cookie" {
						cookieRaw = ekv.Value
						hasCookie = true
						break
					}
				}
				if !hasCookie {
					// Fail-closed: drop unverifiable/cookie-less entries (e.g. raw cookieLine without verified cookie object).
					continue
				}
				trimmedCookie := bytes.TrimSpace(cookieRaw)
				if len(trimmedCookie) == 0 || bytes.Equal(trimmedCookie, []byte("null")) || trimmedCookie[0] != '{' {
					continue
				}
				if _, err := parseStrictJSONObject(trimmedCookie); err != nil {
					continue
				}
				var detail cdpCookieDetail
				if err := json.Unmarshal(trimmedCookie, &detail); err != nil {
					// Fail-closed: drop malformed cookie detail (e.g. string sourcePort or non-string domain).
					continue
				}
				if isProtectedCookieDetail(detail, pol) {
					continue
				}
				kept = append(kept, elem)
			}
			encoded, err := json.Marshal(kept)
			if err != nil {
				return nil, false, err
			}
			canonical[kv.Key] = encoded
			continue
		}
		canonical[kv.Key] = kv.Value
	}

	out, err := json.Marshal(canonical)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func isHTTPRedirectStatusCode(code int) bool {
	switch code {
	case 301, 302, 303, 307, 308:
		return true
	default:
		return false
	}
}

// inspectResponseExtraInfoHeaders validates a Network.responseReceivedExtraInfo payload
// strictly using the same canonical header representation used for redaction.
// Validates Location, Content-Location, and Refresh against policy on EVERY response
// regardless of status code, while returning isRedirect == true ONLY when the status code
// is an HTTP redirect status (301/302/303/307/308) with a usable Location destination.
func inspectResponseExtraInfoHeaders(params json.RawMessage, baseURL string, pol *policy.Engine) (isRedirect bool, deniedOrInvalid bool) {
	kvs, err := parseStrictJSONObject(params)
	if err != nil {
		return false, true
	}
	var statusCode int
	var hasHeaders bool
	var headersRaw json.RawMessage
	for _, kv := range kvs {
		switch strings.ToLower(strings.TrimSpace(kv.Key)) {
		case "statuscode":
			var sc int
			if err := json.Unmarshal(kv.Value, &sc); err != nil {
				return false, true
			}
			statusCode = sc
		case "headers":
			headersRaw = kv.Value
			hasHeaders = true
		}
	}
	hasUsableLocation := false
	if hasHeaders {
		hdrs, err := parseStrictHeadersObject(headersRaw)
		if err != nil {
			return false, true
		}
		var bad bool
		hasUsableLocation, bad = inspectParsedRedirectHeaders(hdrs, baseURL, pol)
		if bad {
			return false, true
		}
	}
	return isHTTPRedirectStatusCode(statusCode) && hasUsableLocation, false
}

// hasDeniedOrInvalidRedirectHeaders strictly validates a CDP headers JSON object
// (rejecting null, non-objects, duplicate exact keys, case-ambiguous redirect headers,
// and non-string header values) and inspects Location, Content-Location, and Refresh
// headers resolved against baseURL.
func hasDeniedOrInvalidRedirectHeaders(headersRaw json.RawMessage, baseURL string, pol *policy.Engine) bool {
	hdrs, err := parseStrictHeadersObject(headersRaw)
	if err != nil {
		return true
	}
	_, bad := inspectParsedRedirectHeaders(hdrs, baseURL, pol)
	return bad
}

func inspectParsedRedirectHeaders(hdrs []headerKV, baseURL string, pol *policy.Engine) (hasUsableLocation bool, deniedOrInvalid bool) {
	for _, h := range hdrs {
		lk := strings.ToLower(strings.TrimSpace(h.Key))
		switch lk {
		case "location", "content-location":
			for _, line := range strings.Split(h.Value, "\n") {
				target := strings.TrimSpace(line)
				if target == "" {
					continue
				}
				if lk == "location" {
					hasUsableLocation = true
				}
				if pol != nil && !isAllowedRedirectTarget(target, baseURL, pol) {
					return hasUsableLocation, true
				}
			}
		case "refresh":
			for _, line := range strings.Split(h.Value, "\n") {
				target, hasTarget, ok := extractRefreshRedirectTarget(line)
				if !ok {
					return hasUsableLocation, true
				}
				if pol != nil && hasTarget && !isAllowedRedirectTarget(target, baseURL, pol) {
					return hasUsableLocation, true
				}
			}
		}
	}
	return hasUsableLocation, false
}

func extractRefreshRedirectTarget(raw string) (target string, hasTarget bool, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, true
	}
	sepIdx := strings.IndexAny(s, ";,")
	if sepIdx < 0 {
		// Pure numeric delay (e.g. "5" or "2.5") reloads the same page with no new URL.
		dotSeen := false
		for i := 0; i < len(s); i++ {
			ch := s[i]
			if ch >= '0' && ch <= '9' {
				continue
			}
			if ch == '.' && !dotSeen {
				dotSeen = true
				continue
			}
			return "", false, false
		}
		return "", false, true
	}
	rest := strings.TrimSpace(s[sepIdx+1:])
	if rest == "" {
		return "", false, true
	}
	if len(rest) >= 4 && strings.EqualFold(rest[:4], "url=") {
		rest = strings.TrimSpace(rest[4:])
	}
	if len(rest) >= 2 && ((rest[0] == '"' && rest[len(rest)-1] == '"') || (rest[0] == '\'' && rest[len(rest)-1] == '\'')) {
		rest = strings.TrimSpace(rest[1 : len(rest)-1])
	} else if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
		rest = strings.TrimSpace(rest[1:])
	}
	if rest == "" {
		return "", false, true
	}
	return rest, true, true
}

func isAllowedRedirectTarget(target, baseURL string, pol *policy.Engine) bool {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return true
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return false
		}
	}
	candidates := []string{trimmed}
	if strings.Contains(trimmed, `\`) {
		// Browsers normalize leading backslashes in Location headers to forward slashes
		// (e.g. \\evil.com -> //evil.com); verify both forms fail-closed.
		candidates = append(candidates, strings.ReplaceAll(trimmed, `\`, "/"))
	}
	for _, cand := range candidates {
		ref, err := url.Parse(cand)
		if err != nil {
			return false
		}
		var resolved string
		if ref.IsAbs() {
			resolved = cand
		} else {
			baseTrimmed := strings.TrimSpace(baseURL)
			if baseTrimmed == "" {
				return false
			}
			base, err := url.Parse(baseTrimmed)
			if err != nil || !base.IsAbs() || base.Host == "" {
				return false
			}
			resolved = base.ResolveReference(ref).String()
		}
		if !pol.CheckURL(resolved).Allowed {
			return false
		}
	}
	return true
}
