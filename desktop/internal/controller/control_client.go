package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
)

var bearerPattern = regexp.MustCompile(`(?i)bearer\s+\S+`)

// ControlStatus mirrors the JSON payload returned by GET /control/status.
type ControlStatus struct {
	Version                 string    `json:"version"`
	InstanceID              string    `json:"instance_id,omitempty"`
	DecisionInstanceBinding bool      `json:"decision_instance_binding,omitempty"`
	PID                     int       `json:"pid"`
	ListenAddr        string    `json:"listen_addr"`
	UpstreamWSURL     string    `json:"upstream_ws_url"`
	UpstreamHTTPURL   string    `json:"upstream_http_url"`
	Browser           string    `json:"browser"`
	UpstreamConnected bool      `json:"upstream_connected"`
	LastUpstreamError string    `json:"last_upstream_error,omitempty"`
	Locked            bool                    `json:"locked"`
	LockGeneration    uint64                  `json:"lock_generation"`
	Mode              string                  `json:"mode,omitempty"`
	ReadOnly          bool                    `json:"readonly"`
	NoFocus           bool                    `json:"no_focus"`
	RequireToken            bool                    `json:"require_token"`
	ActiveClients           int                     `json:"active_clients"`
	ExternalAIRequests      int64                   `json:"external_ai_requests"`
	ActiveSessions          int                     `json:"active_sessions"`
	KnownTargets      int                       `json:"known_targets"`
	VisibleTabs       *int                      `json:"visible_tabs,omitempty"`
	HiddenTabs        *int                      `json:"hidden_tabs,omitempty"`
	VisibleTabsList   []proxy.VisibleTabSummary `json:"visible_tabs_list,omitempty"`
	AITabsCount       int                       `json:"ai_tabs_count,omitempty"`
	PendingApprovals  []proxy.PendingApproval `json:"pending_approvals,omitempty"`
	SiteGrants        []proxy.SiteGrant       `json:"site_grants,omitempty"`
	PolicyPath              string                       `json:"policy_path,omitempty"`
	BlockedDomains          []string                     `json:"blocked_domains"`
	BuiltInBlockedDomains   []string                     `json:"builtin_blocked_domains,omitempty"`
	BuiltInDefaultsDisabled bool                         `json:"builtin_defaults_disabled,omitempty"`
	BuiltInRuleCategories   []policy.BuiltInRuleCategory `json:"builtin_rule_categories,omitempty"`
	CustomBlockedDomains    []string                     `json:"custom_blocked_domains,omitempty"`
	AllowedExceptions       []string                     `json:"allowed_exceptions,omitempty"`
	AllowedDomains        []string              `json:"allowed_domains,omitempty"`
	FullAccess            proxy.FullAccessState `json:"full_access,omitempty"`
	AuditCount            int64                 `json:"audit_count"`
	DeniedCount           *int64                `json:"denied_count,omitempty"`
	StartedAt             time.Time             `json:"started_at"`
}

// ControlClient is a hardened loopback-only HTTP client for coexisting with an
// external BrowserLeash CLI process via <stateDir>/state.json.
type ControlClient struct {
	httpClient *http.Client
}

// NewControlClient constructs a ControlClient that strictly refuses all HTTP redirects
// and NEVER routes loopback control traffic through HTTP_PROXY / HTTPS_PROXY / ALL_PROXY.
func NewControlClient(timeout time.Duration) *ControlClient {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	transport := &http.Transport{
		Proxy: nil, // Explicitly disable environment proxy lookup for loopback bearer calls.
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &ControlClient{
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// ValidateLoopbackAddr validates that addr is strictly a loopback host:port
// (exact case-insensitive "localhost", or strict netip loopback IP without zone,
// IPv4-mapped IPv6, or trailing dots) with a valid TCP port (1..65535) and no
// userinfo/path/query injection.
func ValidateLoopbackAddr(addr string) (string, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n/?#@\\") {
		return "", fmt.Errorf("invalid control API address")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid control API host:port")
	}
	if portStr == "" || (len(portStr) > 1 && portStr[0] == '0') {
		return "", fmt.Errorf("invalid control API port")
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return "", fmt.Errorf("invalid control API port")
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid control API port")
	}

	if strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("localhost", strconv.Itoa(port)), nil
	}

	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() || ip.Is4In6() || ip.Zone() != "" {
		return "", fmt.Errorf("refused non-loopback control API address")
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

// RedactAndTruncate removes literal tokens and any Bearer credentials BEFORE truncating
// so partial secrets can never leak across a truncation boundary.
func RedactAndTruncate(input, controlToken, clientToken string, maxLen int) string {
	out := input
	if controlToken != "" {
		out = strings.ReplaceAll(out, controlToken, "<REDACTED>")
	}
	if clientToken != "" {
		out = strings.ReplaceAll(out, clientToken, "<REDACTED>")
	}
	out = bearerPattern.ReplaceAllString(out, "Bearer <REDACTED>")
	if maxLen > 0 && len(out) > maxLen {
		return out[:maxLen]
	}
	return out
}

func (c *ControlClient) FetchStatus(ctx context.Context, st server.RuntimeState) (ControlStatus, error) {
	var resp ControlStatus
	err := c.do(ctx, st, http.MethodGet, "/control/status", nil, &resp)
	return resp, err
}

func (c *ControlClient) Lock(ctx context.Context, st server.RuntimeState) (int, error) {
	var resp struct {
		Locked              bool `json:"locked"`
		DisconnectedClients int  `json:"disconnected_clients"`
	}
	err := c.do(ctx, st, http.MethodPost, "/control/lock", nil, &resp)
	return resp.DisconnectedClients, err
}

func (c *ControlClient) Unlock(ctx context.Context, st server.RuntimeState) error {
	var resp struct {
		Locked bool `json:"locked"`
	}
	if err := c.do(ctx, st, http.MethodPost, "/control/unlock", nil, &resp); err != nil {
		return err
	}
	if resp.Locked {
		return errors.New("external CLI remained locked after unlock request")
	}
	return nil
}

func (c *ControlClient) SetReadOnly(ctx context.Context, st server.RuntimeState, enabled bool) (bool, error) {
	var resp struct {
		ReadOnly bool `json:"readonly"`
	}
	err := c.do(ctx, st, http.MethodPost, "/control/readonly", map[string]bool{"readonly": enabled}, &resp)
	return resp.ReadOnly, err
}

func (c *ControlClient) SetMode(ctx context.Context, st server.RuntimeState, mode string) (string, error) {
	var resp struct {
		Mode     string `json:"mode"`
		ReadOnly bool   `json:"readonly"`
	}
	err := c.do(ctx, st, http.MethodPost, "/control/mode", map[string]string{"mode": mode}, &resp)
	if err != nil {
		// Graceful fallback for older external CLI versions that only expose /control/readonly.
		if strings.Contains(err.Error(), "HTTP 404") {
			switch mode {
			case ProtectionModeLookOnly:
				if ro, roErr := c.SetReadOnly(ctx, st, true); roErr == nil && ro {
					return ProtectionModeLookOnly, nil
				}
			case ProtectionModeSafeAssist:
				if ro, roErr := c.SetReadOnly(ctx, st, false); roErr == nil && !ro {
					return ProtectionModeSafeAssist, nil
				}
			case ProtectionModeAskRisky:
				return "", errors.New("The running external CLI does not support Ask on Risky mode yet.")
			}
		}
		return "", err
	}
	return resp.Mode, nil
}

// ErrExternalDecisionInstanceBindingUnsupported is returned when an older external CLI
// does not advertise decision_instance_binding in /control/status.
var ErrExternalDecisionInstanceBindingUnsupported = errors.New("The running external BrowserLeash CLI does not support instance-bound approval decisions. Upgrade or restart the CLI before deciding approvals.")

func (c *ControlClient) DecideApproval(ctx context.Context, st server.RuntimeState, id, decision, expectedInstanceID string) error {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" || strings.ContainsAny(cleanID, "/?#@ \t\r\n") {
		return errors.New("invalid approval ID")
	}
	expectedInst := strings.TrimSpace(expectedInstanceID)
	payload := map[string]string{"decision": decision}
	if expectedInst != "" {
		payload["instance_id"] = expectedInst
	}
	var resp map[string]any
	return c.do(ctx, st, http.MethodPost, "/control/approvals/"+cleanID+"/decide", payload, &resp)
}

func (c *ControlClient) ClearSiteGrants(ctx context.Context, st server.RuntimeState, domain string) (int, error) {
	var resp struct {
		Cleared int `json:"cleared"`
	}
	payload := map[string]string{}
	if d := strings.TrimSpace(domain); d != "" {
		payload["domain"] = d
	}
	err := c.do(ctx, st, http.MethodPost, "/control/approvals/grants/clear", payload, &resp)
	return resp.Cleared, err
}

func (c *ControlClient) CloseAITabs(ctx context.Context, st server.RuntimeState) (int, int, error) {
	var resp struct {
		Closed    int `json:"closed"`
		Remaining int `json:"remaining"`
	}
	err := c.do(ctx, st, http.MethodPost, "/control/ai-tabs/close", nil, &resp)
	return resp.Closed, resp.Remaining, err
}

func (c *ControlClient) EnableFullAccess(ctx context.Context, st server.RuntimeState, durationMinutes int) (proxy.FullAccessState, error) {
	var resp proxy.FullAccessState
	err := c.do(ctx, st, http.MethodPost, "/control/full-access", map[string]any{
		"action":           "enable",
		"duration_minutes": durationMinutes,
	}, &resp)
	if err != nil && strings.Contains(err.Error(), "HTTP 404") {
		return proxy.FullAccessState{}, errors.New("The running external CLI does not support Temporary Full Access yet. Upgrade or connect directly from BrowserLeash Desktop.")
	}
	return resp, err
}

func (c *ControlClient) DisableFullAccess(ctx context.Context, st server.RuntimeState) (proxy.FullAccessState, error) {
	var resp proxy.FullAccessState
	err := c.do(ctx, st, http.MethodPost, "/control/full-access", map[string]any{
		"action": "disable",
	}, &resp)
	if err != nil && strings.Contains(err.Error(), "HTTP 404") {
		return proxy.FullAccessState{}, nil
	}
	return resp, err
}

// ErrExternalTestApprovalUnsupported is returned when an older external CLI does not expose
// server-side dry-run self-test endpoints.
var ErrExternalTestApprovalUnsupported = errors.New("The running external CLI does not support dry-run guard tests yet. Update the CLI or connect through the desktop app.")

func (c *ControlClient) RunTestGuard(ctx context.Context, st server.RuntimeState) (proxy.GuardSelfTestResult, error) {
	var resp proxy.GuardSelfTestResult
	err := c.do(ctx, st, http.MethodPost, "/control/test-guard", map[string]any{}, &resp)
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 404") {
			return proxy.GuardSelfTestResult{}, ErrExternalTestApprovalUnsupported
		}
		return proxy.GuardSelfTestResult{}, err
	}
	return resp, nil
}

func (c *ControlClient) TriggerTestApproval(ctx context.Context, st server.RuntimeState) (proxy.PendingApproval, error) {
	var resp struct {
		ApprovalID string                `json:"approval_id"`
		Approval   proxy.PendingApproval `json:"approval"`
	}
	err := c.do(ctx, st, http.MethodPost, "/control/test-approval", map[string]any{}, &resp)
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 404") {
			return proxy.PendingApproval{}, ErrExternalTestApprovalUnsupported
		}
		return proxy.PendingApproval{}, err
	}
	id := strings.TrimSpace(resp.Approval.ID)
	if id == "" {
		id = strings.TrimSpace(resp.ApprovalID)
	}
	if id == "" {
		return proxy.PendingApproval{}, errors.New("external CLI did not return a test approval ID")
	}
	resp.Approval.ID = id
	return resp.Approval, nil
}

func (c *ControlClient) FetchAudit(ctx context.Context, st server.RuntimeState, tail int) (int64, []audit.Entry, error) {
	if tail <= 0 {
		tail = 50
	}
	if tail > 500 {
		tail = 500
	}
	var resp struct {
		Total   int64         `json:"total"`
		Denied  *int64        `json:"denied,omitempty"`
		Entries []audit.Entry `json:"entries"`
	}
	path := fmt.Sprintf("/control/audit?tail=%d", tail)
	err := c.do(ctx, st, http.MethodGet, path, nil, &resp)
	return resp.Total, resp.Entries, err
}

func (c *ControlClient) FetchBlockedAudit(ctx context.Context, st server.RuntimeState, tail int) (int64, int64, []audit.Entry, error) {
	if tail <= 0 {
		tail = 100
	}
	if tail > 500 {
		tail = 500
	}
	var resp struct {
		Total   int64         `json:"total"`
		Denied  *int64        `json:"denied,omitempty"`
		Entries []audit.Entry `json:"entries"`
	}
	path := fmt.Sprintf("/control/audit?tail=%d&decision=deny", tail)
	err := c.do(ctx, st, http.MethodGet, path, nil, &resp)
	if err != nil {
		// Graceful fallback for older external CLI binaries that ignore or reject ?decision=deny.
		total, allEntries, fallbackErr := c.FetchAudit(ctx, st, tail)
		if fallbackErr != nil {
			return 0, 0, nil, err
		}
		filtered := make([]audit.Entry, 0, len(allEntries))
		for _, e := range allEntries {
			if e.Decision == audit.DecisionDeny {
				filtered = append(filtered, e)
			}
		}
		return total, int64(len(filtered)), filtered, nil
	}
	// Defensively filter in case an older CLI ignored the unknown query param and returned all decisions.
	filtered := make([]audit.Entry, 0, len(resp.Entries))
	for _, e := range resp.Entries {
		if e.Decision == audit.DecisionDeny {
			filtered = append(filtered, e)
		}
	}
	deniedCount := int64(len(filtered))
	if resp.Denied != nil {
		deniedCount = max(int64(0), *resp.Denied)
	}
	return resp.Total, deniedCount, filtered, nil
}

func (c *ControlClient) ReloadPolicy(ctx context.Context, st server.RuntimeState) error {
	var resp map[string]any
	return c.do(ctx, st, http.MethodPost, "/control/reload", nil, &resp)
}

func (c *ControlClient) do(ctx context.Context, st server.RuntimeState, method, path string, reqBody any, out any) error {
	authority, err := ValidateLoopbackAddr(st.ListenAddr)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(st.ControlToken)
	if token == "" {
		return errors.New("missing control token in runtime state")
	}

	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode control request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	reqURL := "http://" + authority + path
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return errors.New("could not build control API request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return errors.New(RedactAndTruncate(err.Error(), token, st.ClientToken, 200))
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return errors.New("control API refused unexpected redirect")
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return errors.New("failed to read control API response")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := strings.TrimSpace(string(body))
		var errPayload struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &errPayload) == nil && strings.TrimSpace(errPayload.Error) != "" {
			detail = strings.TrimSpace(errPayload.Error)
		}
		safeDetail := RedactAndTruncate(detail, token, st.ClientToken, 200)
		return fmt.Errorf("control API HTTP %d: %s", resp.StatusCode, safeDetail)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return errors.New("failed to decode control API response")
		}
	}
	return nil
}
