package server

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/version"
)

// SelfTestHeader carries the per-run server control token on loopback self-test probes so
// the server can distinguish authenticated internal self-tests from external AI clients.
const SelfTestHeader = "X-BrowserLeash-Self-Test"

// Config configures the hardened CDPProxy HTTP/WebSocket server.
type Config struct {
	ListenAddr       string
	AllowNonLoopback bool
	RequireToken     bool
	ClientToken      string
	ControlToken     string
	StateDir         string
	Proxy            *proxy.Proxy
	HTTPClient       *http.Client
	// ReloadPolicyFunc optionally overrides /control/reload policy loading so callers
	// (such as the desktop hot-reload controller) can serialize reloads and keep
	// watcher state in sync with manual control API reloads.
	ReloadPolicyFunc func() error
}

// Server serves hardened local CDP endpoints and the authenticated Control API.
type Server struct {
	cfg          Config
	httpServer   *http.Server
	mu           sync.Mutex
	listener     net.Listener
	closed       bool
	listenAddr   string
	instanceID   string
	stateWritten bool
	stateLock    *StateLock
	controlToken   string
	clientToken    string
	httpClient     *http.Client
	ownedTransport *http.Transport
}

// New validates configuration and creates a Server ready to listen.
func New(cfg Config) (*Server, error) {
	if cfg.Proxy == nil {
		return nil, errors.New("proxy instance is required")
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:9333"
	}
	if err := ValidateListenAddr(cfg.ListenAddr, cfg.AllowNonLoopback); err != nil {
		return nil, err
	}

	instanceID, err := GenerateToken()
	if err != nil {
		return nil, err
	}

	controlToken := cfg.ControlToken
	if controlToken == "" {
		controlToken, err = GenerateToken()
		if err != nil {
			return nil, err
		}
	}

	clientToken := cfg.ClientToken
	if cfg.RequireToken && clientToken == "" {
		clientToken, err = GenerateToken()
		if err != nil {
			return nil, err
		}
	}
	if clientToken != "" {
		cfg.RequireToken = true
	}

	var ownedTransport *http.Transport
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		ownedTransport = &http.Transport{
			Proxy: func(req *http.Request) (*url.URL, error) {
				if req != nil && req.URL != nil && isLoopbackHost(req.URL.Hostname()) {
					return nil, nil
				}
				return http.ProxyFromEnvironment(req)
			},
			MaxIdleConns:        8,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     30 * time.Second,
		}
		httpClient = &http.Client{
			Timeout:   3 * time.Second,
			Transport: ownedTransport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) > 0 && via[0].URL != nil && isLoopbackHost(via[0].URL.Hostname()) {
					return http.ErrUseLastResponse
				}
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				return nil
			},
		}
	}

	s := &Server{
		cfg:            cfg,
		instanceID:     instanceID,
		controlToken:   controlToken,
		clientToken:    clientToken,
		httpClient:     httpClient,
		ownedTransport: ownedTransport,
	}
	s.httpServer = &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s, nil
}

// ValidateListenAddr ensures the bind address is loopback unless allowNonLoopback is true.
func ValidateListenAddr(addr string, allowNonLoopback bool) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid listen port %q in %q", portStr, addr)
	}
	if allowNonLoopback {
		return nil
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("refusing to bind non-loopback address %q (pass --allow-non-loopback to override)", addr)
	}
	return nil
}

// Listen binds the TCP listener and writes the 0600 runtime state file (if StateDir is set).
func (s *Server) Listen() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return http.ErrServerClosed
	}
	if s.listener != nil {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	addr := ln.Addr().String()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return http.ErrServerClosed
	}
	s.listener = ln
	s.listenAddr = addr
	s.mu.Unlock()

	if s.cfg.StateDir != "" {
		st := RuntimeState{
			PID:          os.Getpid(),
			InstanceID:   s.instanceID,
			ListenAddr:   addr,
			ControlToken: s.controlToken,
			RequireToken: s.cfg.RequireToken,
			ClientToken:  s.clientToken,
			StartedAt:    time.Now().UTC(),
		}
		lock, err := ClaimStateLock(s.cfg.StateDir, st)
		if err != nil {
			s.mu.Lock()
			s.listener = nil
			s.listenAddr = ""
			s.mu.Unlock()
			_ = ln.Close()
			return err
		}
		s.mu.Lock()
		if s.closed {
			s.listener = nil
			s.listenAddr = ""
			s.mu.Unlock()
			_ = ln.Close()
			removeStateIfOwnedLocked(s.cfg.StateDir, os.Getpid(), s.instanceID)
			_ = lock.Release()
			return http.ErrServerClosed
		}
		s.stateLock = lock
		s.stateWritten = true
		s.mu.Unlock()
	}
	return nil
}

// Serve accepts incoming connections until Shutdown or error.
func (s *Server) Serve() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	ln := s.listener
	s.mu.Unlock()

	if ln == nil {
		if err := s.Listen(); err != nil {
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		}
		s.mu.Lock()
		ln = s.listener
		closed := s.closed
		s.mu.Unlock()
		if closed || ln == nil {
			return nil
		}
	}

	err := s.httpServer.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops the HTTP server, closes any bound listener (even if Serve
// has not started yet), removes state.json while still holding the OS state lock, and releases the lock.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	s.listener = nil
	stateWritten := s.stateWritten
	s.stateWritten = false
	lock := s.stateLock
	s.stateLock = nil
	s.mu.Unlock()

	err := s.httpServer.Shutdown(ctx)
	if ln != nil {
		_ = ln.Close()
	}
	if s.cfg.StateDir != "" && stateWritten {
		if lock != nil {
			removeStateIfOwnedLocked(s.cfg.StateDir, os.Getpid(), s.instanceID)
		} else {
			RemoveStateIfOwned(s.cfg.StateDir, os.Getpid(), s.instanceID)
		}
	}
	if lock != nil {
		_ = lock.Release()
	}
	if s.ownedTransport != nil {
		s.ownedTransport.CloseIdleConnections()
	}
	return err
}

// Addr returns the actual bound host:port after Listen().
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listenAddr
}

// InstanceID returns the unique per-run server instance identifier.
func (s *Server) InstanceID() string {
	return s.instanceID
}

// ControlToken returns the per-run control API bearer token.
func (s *Server) ControlToken() string {
	return s.controlToken
}

// ClientToken returns the optional CDP client token (empty if disabled).
func (s *Server) ClientToken() string {
	return s.clientToken
}

func (s *Server) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Anti-cross-site localhost hijacking: reject ANY request carrying an Origin header
		// (inspecting all Origin header instances, not just the first).
		if hasAnyNonEmptyHeader(r.Header, "Origin") {
			writeJSONError(w, http.StatusForbidden, "cross-origin requests are forbidden")
			return
		}

		// 2. Anti-DNS-rebinding: validate Host header (including strict IPv6/port bounds).
		if !s.validateHostHeader(r.Host) {
			writeJSONError(w, http.StatusForbidden, "forbidden Host header")
			return
		}

		// 3. Control API endpoints (/control/*) — always authenticated with per-run control token.
		if strings.HasPrefix(r.URL.Path, "/control/") {
			s.handleControl(w, r)
			return
		}

		// 4. Optional CDP client token authentication (Bearer header or /t/<token>/... prefix).
		cleanPath := r.URL.Path
		tokenPrefix := ""
		if s.cfg.RequireToken {
			var ok bool
			cleanPath, tokenPrefix, ok = s.authenticateCDPClient(r)
			if !ok {
				writeJSONError(w, http.StatusUnauthorized, "missing or invalid CDP client token")
				return
			}
		}

		// 5. Instant Kill Switch gate: reject all downstream CDP endpoints with 423 Locked.
		if s.cfg.Proxy.IsLocked() {
			writeJSONError(w, http.StatusLocked, "BrowserLeash is locked")
			return
		}

		// 6. Route CDP HTTP & WebSocket endpoints (including trailing-slash variants used by Playwright).
		switch {
		case cleanPath == "/json/version" || cleanPath == "/json/version/":
			s.handleJSONVersion(w, r, tokenPrefix)
		case cleanPath == "/json/list" || cleanPath == "/json/list/" || cleanPath == "/json" || cleanPath == "/json/":
			s.handleJSONList(w, r, tokenPrefix)
		case cleanPath == "/json/new" || cleanPath == "/json/new/":
			s.handleJSONNew(w, r, tokenPrefix)
		case cleanPath == "/devtools/browser" || strings.HasPrefix(cleanPath, "/devtools/browser/"):
			s.handleBrowserWS(w, r)
		case strings.HasPrefix(cleanPath, "/devtools/page/"):
			targetID := strings.TrimPrefix(cleanPath, "/devtools/page/")
			if targetID == "" || strings.Contains(targetID, "/") {
				writeJSONError(w, http.StatusBadRequest, "invalid target ID")
				return
			}
			s.handlePageWS(w, r, targetID)
		default:
			writeJSONError(w, http.StatusNotFound, "not found")
		}
	})
}

func hasAnyNonEmptyHeader(h http.Header, key string) bool {
	for _, v := range h.Values(key) {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func (s *Server) validateHostHeader(rawHost string) bool {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" || strings.ContainsAny(rawHost, " \t\r\n/?#@\\") {
		return false
	}
	var host, portStr string
	if strings.HasPrefix(rawHost, "[") {
		end := strings.IndexByte(rawHost, ']')
		if end <= 1 {
			return false
		}
		host = rawHost[1:end]
		rest := rawHost[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return false
			}
			portStr = rest[1:]
			if portStr == "" {
				return false
			}
		}
	} else if strings.Count(rawHost, ":") == 1 {
		h, p, err := net.SplitHostPort(rawHost)
		if err != nil || p == "" {
			return false
		}
		host = h
		portStr = p
	} else if strings.Count(rawHost, ":") > 1 {
		return false
	} else {
		host = rawHost
	}

	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return false
		}
	}

	if isLoopbackHost(host) {
		return true
	}
	if s.cfg.AllowNonLoopback {
		if listenHost, _, err := net.SplitHostPort(s.cfg.ListenAddr); err == nil {
			if listenHost == "" || listenHost == "0.0.0.0" || listenHost == "::" || strings.EqualFold(host, listenHost) {
				return true
			}
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")))
	h = strings.TrimRight(h, ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) authenticateCDPClient(r *http.Request) (cleanPath string, tokenPrefix string, ok bool) {
	// Check path prefix /t/<token>/...
	if strings.HasPrefix(r.URL.Path, "/t/") {
		rest := strings.TrimPrefix(r.URL.Path, "/t/")
		slash := strings.IndexByte(rest, '/')
		if slash <= 0 {
			return "", "", false
		}
		candidate := rest[:slash]
		if !secureCompare(candidate, s.clientToken) {
			return "", "", false
		}
		return rest[slash:], "/t/" + candidate, true
	}

	// Check Authorization: Bearer <token>
	if bearer, has := extractBearerToken(r.Header.Get("Authorization")); has {
		if secureCompare(bearer, s.clientToken) {
			return r.URL.Path, "", true
		}
	}
	return "", "", false
}

func (s *Server) handleControl(w http.ResponseWriter, r *http.Request) {
	bearer, has := extractBearerToken(r.Header.Get("Authorization"))
	if !has || !secureCompare(bearer, s.controlToken) {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized control API request")
		return
	}

	switch {
	case r.URL.Path == "/control/status":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		ps := s.cfg.Proxy.Status()
		blockedDomains := ps.BlockedDomains
		if blockedDomains == nil {
			blockedDomains = []string{}
		}
		builtInDomains := ps.BuiltInBlockedDomains
		if builtInDomains == nil {
			builtInDomains = []string{}
		}
		customDomains := ps.CustomBlockedDomains
		if customDomains == nil {
			customDomains = []string{}
		}
		allowedDomains := ps.AllowedDomains
		pendingApprovals := ps.PendingApprovals
		if pendingApprovals == nil {
			pendingApprovals = []proxy.PendingApproval{}
		}
		siteGrants := ps.SiteGrants
		if siteGrants == nil {
			siteGrants = []proxy.SiteGrant{}
		}
		visibleTabsList := ps.VisibleTabsList
		if visibleTabsList == nil {
			visibleTabsList = []proxy.VisibleTabSummary{}
		}
		resp := struct {
			Version                 string                  `json:"version"`
			InstanceID              string                  `json:"instance_id,omitempty"`
			DecisionInstanceBinding bool                    `json:"decision_instance_binding"`
			PID                     int                     `json:"pid"`
			ListenAddr        string                  `json:"listen_addr"`
			UpstreamWSURL     string                  `json:"upstream_ws_url"`
			UpstreamHTTPURL   string                  `json:"upstream_http_url"`
			Browser           string                  `json:"browser"`
			UpstreamConnected bool                    `json:"upstream_connected"`
			LastUpstreamError string                  `json:"last_upstream_error,omitempty"`
			Locked            bool                    `json:"locked"`
			LockGeneration    uint64                  `json:"lock_generation"`
			Mode              policy.Mode             `json:"mode"`
			ReadOnly          bool                    `json:"readonly"`
			NoFocus           bool                    `json:"no_focus"`
			RequireToken            bool                    `json:"require_token"`
			ActiveClients           int                     `json:"active_clients"`
			ExternalAIRequests      int64                   `json:"external_ai_requests"`
			ActiveSessions          int                     `json:"active_sessions"`
			KnownTargets      int                     `json:"known_targets"`
			VisibleTabs       int                       `json:"visible_tabs"`
			HiddenTabs        int                       `json:"hidden_tabs"`
			VisibleTabsList   []proxy.VisibleTabSummary `json:"visible_tabs_list"`
			AITabsCount       int                     `json:"ai_tabs_count"`
			PendingApprovals  []proxy.PendingApproval `json:"pending_approvals"`
			SiteGrants        []proxy.SiteGrant       `json:"site_grants"`
			PolicyPath            string                  `json:"policy_path,omitempty"`
			BlockedDomains        []string                `json:"blocked_domains"`
			BuiltInBlockedDomains   []string                     `json:"builtin_blocked_domains,omitempty"`
			BuiltInDefaultsDisabled bool                         `json:"builtin_defaults_disabled,omitempty"`
			BuiltInRuleCategories   []policy.BuiltInRuleCategory `json:"builtin_rule_categories,omitempty"`
			CustomBlockedDomains    []string                     `json:"custom_blocked_domains,omitempty"`
			AllowedExceptions       []string                     `json:"allowed_exceptions,omitempty"`
			AllowedDomains        []string                  `json:"allowed_domains,omitempty"`
			FullAccess            proxy.FullAccessState     `json:"full_access"`
			AuditCount            int64                     `json:"audit_count"`
			DeniedCount           int64                     `json:"denied_count"`
			StartedAt             time.Time               `json:"started_at"`
		}{
			Version:                 version.Version,
			InstanceID:              s.instanceID,
			DecisionInstanceBinding: true,
			PID:                     os.Getpid(),
			ListenAddr:              s.listenAddr,
			UpstreamWSURL:           ps.UpstreamWSURL,
			UpstreamHTTPURL:         ps.UpstreamHTTPURL,
			Browser:                 ps.Browser,
			UpstreamConnected:       ps.UpstreamConnected,
			LastUpstreamError:       ps.LastUpstreamError,
			Locked:                  ps.Locked,
			LockGeneration:          ps.LockGeneration,
			Mode:                    ps.Mode,
			ReadOnly:                ps.ReadOnly,
			NoFocus:                 ps.NoFocus,
			RequireToken:            s.cfg.RequireToken,
			ActiveClients:           ps.ActiveClients,
			ExternalAIRequests:      ps.ExternalAIRequests,
			ActiveSessions:          ps.ActiveSessions,
			KnownTargets:            ps.KnownTargets,
			VisibleTabs:             ps.VisibleTabs,
			HiddenTabs:              ps.HiddenTabs,
			VisibleTabsList:         visibleTabsList,
			AITabsCount:             ps.AITabsCount,
			PendingApprovals:        pendingApprovals,
			SiteGrants:              siteGrants,
			PolicyPath:              s.cfg.Proxy.Policy().PolicyPath(),
			BlockedDomains:          blockedDomains,
			BuiltInBlockedDomains:   builtInDomains,
			BuiltInDefaultsDisabled: ps.BuiltInDefaultsDisabled,
			BuiltInRuleCategories:   policy.DefaultBuiltInRuleCategories(),
			CustomBlockedDomains:    customDomains,
			AllowedDomains:          allowedDomains,
			AllowedExceptions:       ps.AllowedExceptions,
			FullAccess:              ps.FullAccess,
			AuditCount:              s.cfg.Proxy.Audit().TotalCount(),
			DeniedCount:             s.cfg.Proxy.Audit().DeniedCount(),
			StartedAt:               ps.StartedAt,
		}
		writeJSON(w, http.StatusOK, resp)

	case r.URL.Path == "/control/full-access":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		rawBody, status, errMsg := readBoundedControlBody(r.Body)
		if errMsg != "" {
			writeJSONError(w, status, errMsg)
			return
		}
		var req struct {
			Action          string `json:"action"`
			DurationMinutes int    `json:"duration_minutes"`
		}
		if err := json.Unmarshal(rawBody, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, `expected JSON body {"action": "enable"|"disable", "duration_minutes": 5|15|30}`)
			return
		}
		switch strings.ToLower(strings.TrimSpace(req.Action)) {
		case "enable":
			if !proxy.ValidFullAccessMinutes(req.DurationMinutes) {
				writeJSONError(w, http.StatusBadRequest, "duration_minutes must be 5, 15, or 30")
				return
			}
			st, err := s.cfg.Proxy.EnableFullAccess(req.DurationMinutes)
			if err != nil {
				writeJSONError(w, http.StatusConflict, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, st)
		case "disable":
			s.cfg.Proxy.DisableFullAccess("manual_end")
			writeJSON(w, http.StatusOK, s.cfg.Proxy.FullAccessState())
		default:
			writeJSONError(w, http.StatusBadRequest, `action must be "enable" or "disable"`)
		}

	case r.URL.Path == "/control/lock":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		disconnected := s.cfg.Proxy.Lock("control_api_lock")
		writeJSON(w, http.StatusOK, map[string]any{
			"locked":               true,
			"disconnected_clients": disconnected,
		})

	case r.URL.Path == "/control/unlock":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.cfg.Proxy.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"locked": false,
		})

	case r.URL.Path == "/control/mode":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		rawBody, status, errMsg := readBoundedControlBody(r.Body)
		if errMsg != "" {
			writeJSONError(w, status, errMsg)
			return
		}
		targetMode, err := parseStrictModeJSON(rawBody)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, `expected JSON body {"mode": "look_only"|"ask_risky"|"safe_assist"}`)
			return
		}
		activeMode, _, _, err := s.cfg.Proxy.SetProtectionMode(targetMode)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.cfg.Proxy.Audit().Record(audit.Entry{
			ClientID: "control",
			Method:   "control_mode",
			Decision: audit.DecisionIntercept,
			Reason:   "mode=" + string(activeMode),
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"mode":     activeMode,
			"readonly": activeMode == policy.ModeLookOnly,
		})

	case r.URL.Path == "/control/readonly":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		rawBody, status, errMsg := readBoundedControlBody(r.Body)
		if errMsg != "" {
			writeJSONError(w, status, errMsg)
			return
		}
		readonlyVal, err := parseStrictReadOnlyJSON(rawBody)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, `expected JSON body {"readonly": true|false}`)
			return
		}
		active, activeMode, _, _ := s.cfg.Proxy.SetGlobalReadOnly(readonlyVal)
		reason := "readonly=false"
		if active {
			reason = "readonly=true"
		}
		s.cfg.Proxy.Audit().Record(audit.Entry{
			ClientID: "control",
			Method:   "control_readonly",
			Decision: audit.DecisionIntercept,
			Reason:   reason,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"readonly": active,
			"mode":     activeMode,
		})

	case r.URL.Path == "/control/approvals":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		pending, grants := s.cfg.Proxy.Approvals()
		writeJSON(w, http.StatusOK, map[string]any{
			"pending":     pending,
			"site_grants": grants,
		})

	case r.URL.Path == "/control/approvals/grants/clear":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		rawBody, status, errMsg := readBoundedControlBody(r.Body)
		if errMsg != "" {
			writeJSONError(w, status, errMsg)
			return
		}
		domain, err := parseStrictClearGrantsJSON(rawBody)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, `expected empty body or JSON object {"domain": "example.com"}`)
			return
		}
		cleared := s.cfg.Proxy.ClearSiteGrants(domain)
		_, grants := s.cfg.Proxy.Approvals()
		writeJSON(w, http.StatusOK, map[string]any{
			"cleared":     cleared,
			"site_grants": grants,
		})

	case strings.HasPrefix(r.URL.Path, "/control/approvals/") && strings.HasSuffix(r.URL.Path, "/decide"):
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/control/approvals/"), "/decide")
		if id == "" || strings.Contains(id, "/") {
			writeJSONError(w, http.StatusNotFound, "invalid approval ID")
			return
		}
		rawBody, status, errMsg := readBoundedControlBody(r.Body)
		if errMsg != "" {
			writeJSONError(w, status, errMsg)
			return
		}
		decision, expectedInstanceID, err := parseStrictDecisionJSON(rawBody)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, `expected JSON body {"decision": "allow_once"|"allow_site_15m"|"deny"}`)
			return
		}
		if expectedInstanceID != "" && expectedInstanceID != s.instanceID {
			writeJSONError(w, http.StatusConflict, "approval belongs to a different BrowserLeash instance")
			return
		}
		if err := s.cfg.Proxy.DecideApproval(id, decision); err != nil {
			switch {
			case errors.Is(err, proxy.ErrApprovalNotFound):
				writeJSONError(w, http.StatusNotFound, err.Error())
			case errors.Is(err, proxy.ErrApprovalExpired):
				writeJSONError(w, http.StatusGone, err.Error())
			case errors.Is(err, proxy.ErrApprovalAlreadyDecided), errors.Is(err, proxy.ErrApprovalDeniedByPolicy):
				writeJSONError(w, http.StatusConflict, err.Error())
			case errors.Is(err, proxy.ErrSiteGrantNotAllowed), errors.Is(err, proxy.ErrInvalidApprovalDecision):
				writeJSONError(w, http.StatusBadRequest, err.Error())
			default:
				writeJSONError(w, http.StatusBadRequest, err.Error())
			}
			return
		}
		pending, grants := s.cfg.Proxy.Approvals()
		writeJSON(w, http.StatusOK, map[string]any{
			"id":          id,
			"decision":    decision,
			"pending":     pending,
			"site_grants": grants,
		})

	case r.URL.Path == "/control/test-guard":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		rawBody, status, errMsg := readBoundedControlBody(r.Body)
		if errMsg != "" {
			writeJSONError(w, status, errMsg)
			return
		}
		if err := parseStrictEmptyObjectOrBlankJSON(rawBody); err != nil {
			writeJSONError(w, http.StatusBadRequest, "expected empty body or {}")
			return
		}
		res, err := s.cfg.Proxy.RunSafeGuardSelfTest()
		if err != nil {
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		res.InstanceID = s.instanceID
		writeJSON(w, http.StatusOK, res)

	case r.URL.Path == "/control/test-approval":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		rawBody, status, errMsg := readBoundedControlBody(r.Body)
		if errMsg != "" {
			writeJSONError(w, status, errMsg)
			return
		}
		if err := parseStrictEmptyObjectOrBlankJSON(rawBody); err != nil {
			writeJSONError(w, http.StatusBadRequest, "expected empty body or {}")
			return
		}
		info, err := s.cfg.Proxy.TriggerSafeApprovalTest()
		if err != nil {
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"instance_id": s.instanceID,
			"approval_id": info.ID,
			"approval":    info,
		})

	case r.URL.Path == "/control/ai-tabs/close":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		rawBody, status, errMsg := readBoundedControlBody(r.Body)
		if errMsg != "" {
			writeJSONError(w, status, errMsg)
			return
		}
		if err := parseStrictEmptyObjectOrBlankJSON(rawBody); err != nil {
			writeJSONError(w, http.StatusBadRequest, "expected empty body or {}")
			return
		}
		closed, remaining := s.cfg.Proxy.CloseAITabs(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"closed":    closed,
			"remaining": remaining,
		})

	case r.URL.Path == "/control/audit":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		tail := 50
		if rawTail := r.URL.Query().Get("tail"); rawTail != "" {
			if n, err := strconv.Atoi(rawTail); err == nil && n > 0 {
				tail = n
			}
		}
		decisionFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("decision")))
		var entries []audit.Entry
		switch decisionFilter {
		case "", "all":
			entries = s.cfg.Proxy.Audit().Tail(tail)
		case "deny", "blocked":
			entries = s.cfg.Proxy.Audit().TailDenied(tail)
		default:
			writeJSONError(w, http.StatusBadRequest, `decision must be "all" or "deny"`)
			return
		}
		if entries == nil {
			entries = []audit.Entry{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"total":   s.cfg.Proxy.Audit().TotalCount(),
			"denied":  s.cfg.Proxy.Audit().DeniedCount(),
			"entries": entries,
		})

	case r.URL.Path == "/control/reload":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var reloadErr error
		if s.cfg.ReloadPolicyFunc != nil {
			reloadErr = s.cfg.ReloadPolicyFunc()
		} else {
			reloadErr = s.cfg.Proxy.Policy().Reload()
		}
		if reloadErr != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("policy reload failed: %v", reloadErr))
			return
		}
		// Immediately reconcile live target visibility & revoke newly denied sessions (P0 #2).
		s.cfg.Proxy.ReconcilePolicy()

		reconnected := false
		reconnectErr := ""
		if !s.cfg.Proxy.Status().UpstreamConnected {
			if err := s.cfg.Proxy.Reconnect(r.Context()); err != nil {
				reconnectErr = proxy.RedactURLsInText(err.Error())
			} else {
				reconnected = true
			}
		}
		resp := map[string]any{
			"reloaded":    true,
			"reconnected": reconnected,
			"mode":        s.cfg.Proxy.Policy().Mode(),
			"readonly":    s.cfg.Proxy.Policy().GlobalReadOnly(),
		}
		if reconnectErr != "" {
			resp["reconnect_error"] = reconnectErr
		}
		writeJSON(w, http.StatusOK, resp)

	default:
		writeJSONError(w, http.StatusNotFound, "unknown control endpoint")
	}
}

func (s *Server) isAuthenticatedSelfTest(r *http.Request) bool {
	if r == nil || s.controlToken == "" {
		return false
	}
	tok := strings.TrimSpace(r.Header.Get(SelfTestHeader))
	return tok != "" && secureCompare(tok, s.controlToken)
}

func (s *Server) handleJSONVersion(w http.ResponseWriter, r *http.Request, tokenPrefix string) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.isAuthenticatedSelfTest(r) {
		s.cfg.Proxy.RecordExternalAIRequest()
	}
	payload := map[string]any{
		"Browser":          "BrowserLeash/" + version.Version,
		"Protocol-Version": "1.3",
	}
	if upBase := s.cfg.Proxy.RawUpstreamHTTPURL(); upBase != "" {
		if upVer, err := s.fetchUpstreamJSONMap(r.Context(), strings.TrimRight(upBase, "/")+"/json/version"); err == nil {
			for k, v := range upVer {
				payload[k] = v
			}
		}
	}
	payload["webSocketDebuggerUrl"] = fmt.Sprintf("ws://%s%s/devtools/browser", r.Host, tokenPrefix)
	writeJSON(w, http.StatusOK, payload)
}

var errUpstreamMalformedJSON = errors.New("upstream returned malformed JSON")

func (s *Server) handleJSONList(w http.ResponseWriter, r *http.Request, tokenPrefix string) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.isAuthenticatedSelfTest(r) {
		s.cfg.Proxy.RecordExternalAIRequest()
	}

	var filtered []map[string]any
	if upBase := s.cfg.Proxy.RawUpstreamHTTPURL(); upBase != "" {
		items, err := s.fetchUpstreamJSONList(r.Context(), strings.TrimRight(upBase, "/")+"/json/list")
		if err == nil {
			filtered = make([]map[string]any, 0, len(items))
			for _, item := range items {
				targetURL, ok := item["url"].(string)
				if !ok {
					// Fail-closed: skip entries without parseable string URL.
					continue
				}
				targetType, _ := item["type"].(string)
				if !s.cfg.Proxy.IsTargetAllowed(proxy.TargetInfo{Type: targetType, URL: targetURL}).Allowed {
					continue
				}
				id, _ := item["id"].(string)
				if id != "" {
					item["webSocketDebuggerUrl"] = fmt.Sprintf("ws://%s%s/devtools/page/%s", r.Host, tokenPrefix, id)
				}
				delete(item, "devtoolsFrontendUrl")
				filtered = append(filtered, item)
			}
			writeJSON(w, http.StatusOK, filtered)
			return
		}
		if errors.Is(err, errUpstreamMalformedJSON) {
			// Fail-closed: never silently return unfiltered data when upstream /json/list is malformed.
			writeJSONError(w, http.StatusBadGateway, "upstream target list could not be filtered")
			return
		}
	}

	// Fallback when upstream HTTP /json/list is unavailable: synthesize from filtered proxy cache.
	targets := s.cfg.Proxy.VisibleTargets()
	filtered = make([]map[string]any, 0, len(targets))
	for _, ti := range targets {
		filtered = append(filtered, map[string]any{
			"id":                   ti.TargetID,
			"type":                 ti.Type,
			"title":                ti.Title,
			"url":                  ti.URL,
			"webSocketDebuggerUrl": fmt.Sprintf("ws://%s%s/devtools/page/%s", r.Host, tokenPrefix, ti.TargetID),
		})
	}
	writeJSON(w, http.StatusOK, filtered)
}

func (s *Server) handleJSONNew(w http.ResponseWriter, r *http.Request, tokenPrefix string) {
	if r.Method != http.MethodPut && r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.isAuthenticatedSelfTest(r) {
		s.cfg.Proxy.RecordExternalAIRequest()
	}

	destURL := strings.TrimSpace(r.URL.RawQuery)
	if destURL != "" {
		if unescaped, err := url.QueryUnescape(destURL); err == nil {
			destURL = strings.TrimSpace(unescaped)
		}
	}

	faGen := s.cfg.Proxy.FullAccessActiveGen()
	if res := s.cfg.Proxy.CheckMethodAllowedForGen(faGen, "Target.createTarget", "", destURL); !res.Allowed {
		s.cfg.Proxy.Audit().Record(audit.Entry{
			ClientID: "http-json-new",
			Method:   "Target.createTarget",
			Host:     audit.ExtractHost(destURL),
			Decision: audit.DecisionDeny,
			Reason:   res.Reason,
		})
		writeJSONError(w, http.StatusForbidden, res.Reason)
		return
	}

	if upBase := s.cfg.Proxy.RawUpstreamHTTPURL(); upBase != "" {
		// Re-check policy fenced to faGen right before hitting upstream /json/new.
		if s.cfg.Proxy.IsLocked() {
			s.cfg.Proxy.Audit().Record(audit.Entry{
				ClientID: "http-json-new",
				Method:   "Target.createTarget",
				Host:     audit.ExtractHost(destURL),
				Decision: audit.DecisionDeny,
				Reason:   "BrowserLeash locked",
			})
			writeJSONError(w, http.StatusForbidden, "blocked by active policy")
			return
		}
		if res := s.cfg.Proxy.CheckMethodAllowedForGen(faGen, "Target.createTarget", "", destURL); !res.Allowed {
			s.cfg.Proxy.Audit().Record(audit.Entry{
				ClientID: "http-json-new",
				Method:   "Target.createTarget",
				Host:     audit.ExtractHost(destURL),
				Decision: audit.DecisionDeny,
				Reason:   res.Reason,
			})
			writeJSONError(w, http.StatusForbidden, res.Reason)
			return
		}

		endpoint := strings.TrimRight(upBase, "/") + "/json/new"
		if r.URL.RawQuery != "" {
			endpoint += "?" + r.URL.RawQuery
		}
		item, err := s.fetchUpstreamJSONNew(r.Context(), r.Method, endpoint)
		if err == nil {
			if s.cfg.Proxy.IsLocked() {
				writeJSONError(w, http.StatusForbidden, "blocked by active policy")
				return
			}
			if res := s.cfg.Proxy.CheckMethodAllowedForGen(faGen, "Target.createTarget", "", destURL); !res.Allowed {
				s.cfg.Proxy.Audit().Record(audit.Entry{
					ClientID: "http-json-new",
					Method:   "Target.createTarget",
					Host:     audit.ExtractHost(destURL),
					Decision: audit.DecisionDeny,
					Reason:   res.Reason,
				})
				writeJSONError(w, http.StatusForbidden, res.Reason)
				return
			}
			itemType, _ := item["type"].(string)
			if targetURL, ok := item["url"].(string); ok && targetURL != "" && !s.cfg.Proxy.CheckTargetAllowedForGen(faGen, proxy.TargetInfo{Type: itemType, URL: targetURL}).Allowed {
				writeJSONError(w, http.StatusForbidden, "target denied by policy")
				return
			}
			id, _ := item["id"].(string)
			if id != "" {
				s.cfg.Proxy.TrackAITab(id)
				item["webSocketDebuggerUrl"] = fmt.Sprintf("ws://%s%s/devtools/page/%s", r.Host, tokenPrefix, id)
			}
			delete(item, "devtoolsFrontendUrl")
			s.cfg.Proxy.Audit().Record(audit.Entry{
				ClientID: "http-json-new",
				Method:   "Target.createTarget",
				TargetID: id,
				Host:     audit.ExtractHost(destURL),
				Decision: audit.DecisionAllow,
			})
			writeJSON(w, http.StatusOK, item)
			return
		}
		if errors.Is(err, errUpstreamMalformedJSON) {
			writeJSONError(w, http.StatusBadGateway, "upstream /json/new returned malformed response")
			return
		}
	}

	ti, err := s.cfg.Proxy.CreateAITabForGen(r.Context(), destURL, faGen)
	if err != nil {
		if errors.Is(err, proxy.ErrPolicyBlocked) {
			s.cfg.Proxy.Audit().Record(audit.Entry{
				ClientID: "http-json-new",
				Method:   "Target.createTarget",
				Host:     audit.ExtractHost(destURL),
				Decision: audit.DecisionDeny,
				Reason:   err.Error(),
			})
			writeJSONError(w, http.StatusForbidden, "blocked by active policy")
			return
		}
		writeJSONError(w, http.StatusBadGateway, "failed to create new browser tab")
		return
	}
	s.cfg.Proxy.Audit().Record(audit.Entry{
		ClientID: "http-json-new",
		Method:   "Target.createTarget",
		TargetID: ti.TargetID,
		Host:     audit.ExtractHost(destURL),
		Decision: audit.DecisionAllow,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                   ti.TargetID,
		"type":                 ti.Type,
		"title":                ti.Title,
		"url":                  ti.URL,
		"webSocketDebuggerUrl": fmt.Sprintf("ws://%s%s/devtools/page/%s", r.Host, tokenPrefix, ti.TargetID),
	})
}

func (s *Server) fetchUpstreamJSONNew(ctx context.Context, method, endpoint string) (map[string]any, error) {
	doReq := func(m string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, m, endpoint, nil)
		if err != nil {
			return nil, err
		}
		return s.httpClient.Do(req)
	}
	resp, err := doReq(method)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusMethodNotAllowed && method == http.MethodGet {
		_ = resp.Body.Close()
		resp, err = doReq(http.MethodPut)
		if err != nil {
			return nil, err
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", errUpstreamMalformedJSON, err)
	}
	return m, nil
}

func (s *Server) handleBrowserWS(w http.ResponseWriter, r *http.Request) {
	isSelfTest := s.isAuthenticatedSelfTest(r)
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	s.cfg.Proxy.HandleBrowserWSWithOptions(r.Context(), conn, isSelfTest)
}

func (s *Server) handlePageWS(w http.ResponseWriter, r *http.Request, targetID string) {
	if !s.isAuthenticatedSelfTest(r) {
		s.cfg.Proxy.RecordExternalAIRequest()
	}
	ti, res := s.cfg.Proxy.CheckTargetAccess(r.Context(), targetID)
	if !res.Allowed {
		s.cfg.Proxy.Audit().Record(audit.Entry{
			ClientID: "page-ws",
			Method:   "Target.attachToTarget",
			TargetID: targetID,
			Host:     audit.ExtractHost(ti.URL),
			Decision: audit.DecisionDeny,
			Reason:   res.Reason,
		})
		writeJSONError(w, http.StatusForbidden, res.Reason)
		return
	}
	if mres := s.cfg.Proxy.CheckMethodAllowed("Target.attachToTarget", ti.URL, ""); !mres.Allowed {
		s.cfg.Proxy.Audit().Record(audit.Entry{
			ClientID: "page-ws",
			Method:   "Target.attachToTarget",
			TargetID: targetID,
			Host:     audit.ExtractHost(ti.URL),
			Decision: audit.DecisionDeny,
			Reason:   mres.Reason,
		})
		writeJSONError(w, http.StatusForbidden, mres.Reason)
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	s.cfg.Proxy.HandlePageWS(r.Context(), conn, targetID)
}

func (s *Server) fetchUpstreamJSONMap(ctx context.Context, endpoint string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", errUpstreamMalformedJSON, err)
	}
	return m, nil
}

func (s *Server) fetchUpstreamJSONList(ctx context.Context, endpoint string) ([]map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	var list []map[string]any
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("%w: %v", errUpstreamMalformedJSON, err)
	}
	return list, nil
}

func extractBearerToken(header string) (string, bool) {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(parts[1])
	return tok, tok != ""
}

func secureCompare(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// parseStrictReadOnlyJSON parses a single JSON object containing exactly one boolean
// "readonly" field, rejecting duplicate keys, unknown fields, non-boolean values, and trailing tokens.
func parseStrictReadOnlyJSON(raw []byte) (bool, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return false, errors.New("expected JSON object")
	}

	var seen bool
	var value bool
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return false, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return false, errors.New("expected string key")
		}
		if key != "readonly" {
			return false, fmt.Errorf("unknown field %q", key)
		}
		if seen {
			return false, errors.New("duplicate field \"readonly\"")
		}
		valTok, err := dec.Token()
		if err != nil {
			return false, err
		}
		b, ok := valTok.(bool)
		if !ok {
			return false, errors.New("readonly must be a boolean")
		}
		seen = true
		value = b
	}

	endTok, err := dec.Token()
	if err != nil {
		return false, err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return false, errors.New("expected closing brace")
	}
	if !seen {
		return false, errors.New("missing readonly field")
	}
	if _, err := dec.Token(); err != io.EOF {
		return false, errors.New("unexpected trailing token")
	}
	return value, nil
}

const maxControlBodyBytes = 4096

func readBoundedControlBody(body io.Reader) ([]byte, int, string) {
	rawBody, err := io.ReadAll(io.LimitReader(body, maxControlBodyBytes+1))
	if err != nil {
		return nil, http.StatusBadRequest, "failed to read request body"
	}
	if len(rawBody) > maxControlBodyBytes {
		return nil, http.StatusRequestEntityTooLarge, "request body exceeds 4096 byte limit"
	}
	return rawBody, 0, ""
}

// parseStrictSingleStringJSON parses a single JSON object containing exactly one string field
// named expectedKey (rejecting duplicate keys, unknown fields, non-string/null values, and trailing tokens).
func parseStrictSingleStringJSON(raw []byte, expectedKey string, allowEmptyObject bool) (string, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if allowEmptyObject {
			return "", false, nil
		}
		return "", false, errors.New("empty JSON body")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return "", false, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return "", false, errors.New("expected JSON object")
	}

	var seen bool
	var value string
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return "", false, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return "", false, errors.New("expected string key")
		}
		if key != expectedKey {
			return "", false, fmt.Errorf("unknown field %q", key)
		}
		if seen {
			return "", false, fmt.Errorf("duplicate field %q", expectedKey)
		}
		valTok, err := dec.Token()
		if err != nil {
			return "", false, err
		}
		str, ok := valTok.(string)
		if !ok {
			return "", false, fmt.Errorf("%s must be a string", expectedKey)
		}
		seen = true
		value = str
	}

	endTok, err := dec.Token()
	if err != nil {
		return "", false, err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return "", false, errors.New("expected closing brace")
	}
	if !seen && !allowEmptyObject {
		return "", false, fmt.Errorf("missing %s field", expectedKey)
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", false, errors.New("unexpected trailing token")
	}
	return value, seen, nil
}

func parseStrictModeJSON(raw []byte) (policy.Mode, error) {
	val, _, err := parseStrictSingleStringJSON(raw, "mode", false)
	if err != nil {
		return "", err
	}
	return policy.ParseMode(val)
}

func parseStrictDecisionJSON(raw []byte) (proxy.ApprovalDecision, string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", "", errors.New("empty JSON body")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return "", "", err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return "", "", errors.New("expected JSON object")
	}
	var (
		seenDecision bool
		seenInstance bool
		decisionVal  string
		instanceVal  string
	)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return "", "", err
		}
		key, ok := keyTok.(string)
		if !ok {
			return "", "", errors.New("expected string key")
		}
		valTok, err := dec.Token()
		if err != nil {
			return "", "", err
		}
		str, ok := valTok.(string)
		if !ok {
			return "", "", fmt.Errorf("%s must be a string", key)
		}
		switch key {
		case "decision":
			if seenDecision {
				return "", "", errors.New("duplicate field decision")
			}
			seenDecision = true
			decisionVal = str
		case "instance_id":
			if seenInstance {
				return "", "", errors.New("duplicate field instance_id")
			}
			seenInstance = true
			instanceVal = strings.TrimSpace(str)
		default:
			return "", "", fmt.Errorf("unknown field %q", key)
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return "", "", err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return "", "", errors.New("expected closing brace")
	}
	if !seenDecision {
		return "", "", errors.New("missing decision field")
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", "", errors.New("unexpected trailing token")
	}
	parsed, err := proxy.ParseApprovalDecision(decisionVal)
	if err != nil {
		return "", "", err
	}
	return parsed, instanceVal, nil
}

func parseStrictClearGrantsJSON(raw []byte) (string, error) {
	val, _, err := parseStrictSingleStringJSON(raw, "domain", true)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(val), nil
}

func parseStrictEmptyObjectOrBlankJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errors.New("expected JSON object")
	}
	if dec.More() {
		return errors.New("unexpected field in request body")
	}
	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return errors.New("expected closing brace")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing token")
	}
	return nil
}
