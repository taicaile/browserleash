package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
)

// ShieldSelfTestResult reports the outcome of a real two-probe loopback self-test
// (Target.getTargets allow + Storage.getCookies deny) executed through BrowserLeash's own proxy.
type ShieldSelfTestResult struct {
	InstanceID         string         `json:"instance_id,omitempty"`
	Mode               string         `json:"mode"`
	AllowedCheck       bool           `json:"allowed_check"`
	BlockedCheck       bool           `json:"blocked_check"`
	VisibleTargetCount int            `json:"visible_target_count"`
	BlockedMethod      string         `json:"blocked_method"`
	DenyReason         string         `json:"deny_reason,omitempty"`
	DurationMS         int64          `json:"duration_ms"`
	Message            string         `json:"message"`
	Snapshot           StatusSnapshot `json:"snapshot"`
}

// TestGuardResult summarizes a safe 1-click loopback verification through BrowserLeash.
type TestGuardResult struct {
	InstanceID   string         `json:"instance_id,omitempty"`
	Mode         string         `json:"mode"`
	AllowedCheck bool           `json:"allowed_check"`
	BlockedCheck bool           `json:"blocked_check"`
	ApprovalID   string         `json:"approval_id,omitempty"`
	Message      string         `json:"message"`
	Snapshot     StatusSnapshot `json:"snapshot"`
}

type cdpTestReply struct {
	ID     int64           `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// TestGuard executes a strictly local, zero-side-effect check through the live BrowserLeash proxy.
// Step 1 verifies the loopback WebSocket listener responds cleanly to a strictly read-only
// Target.getTargets call (never risky in any mode). Step 2 executes the mode-sensitive guard check
// atomically inside the proxy (or via authenticated POST /control/test-guard for external CLI)
// bound to the issuing instance_id so concurrent mode transitions or reconnects can NEVER forward
// a synthetic mutating command or mislabel another instance's approval.
func (c *Controller) TestGuard(ctx context.Context) (TestGuardResult, error) {
	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	ctrlMode := c.mode
	extState := c.extState
	extAddr := c.extListenAddr
	extStatus := c.extStatus
	c.mu.Unlock()

	var (
		listenAddr         string
		clientToken        string
		controlToken       string
		expectedInstanceID string
	)
	if srv != nil && prx != nil {
		ps := prx.Status()
		if ps.Locked {
			return TestGuardResult{Snapshot: c.snapshotOwned(srv, prx)}, errors.New("Resume Guard first before running a test.")
		}
		if !ps.UpstreamConnected {
			return TestGuardResult{Snapshot: c.snapshotOwned(srv, prx)}, errors.New("Connect Chrome first before testing the guard.")
		}
		if ps.FullAccess.Active {
			return TestGuardResult{
				Mode:         string(prx.Policy().Mode()),
				AllowedCheck: true,
				BlockedCheck: false,
				Message:      "Temporary Full Access is active (guard paused for web tabs).",
				Snapshot:     c.snapshotOwned(srv, prx),
			}, errors.New("Temporary Full Access is active (guard paused for web tabs). End it first to test protection.")
		}
		listenAddr = srv.Addr()
		clientToken = srv.ClientToken()
		controlToken = srv.ControlToken()
		expectedInstanceID = strings.TrimSpace(srv.InstanceID())
	} else if ctrlMode == ModeExternalCLI {
		if extStatus.Locked {
			return TestGuardResult{Snapshot: c.snapshotNonOwned()}, errors.New("Resume Guard first before running a test.")
		}
		if !extStatus.UpstreamConnected {
			return TestGuardResult{Snapshot: c.snapshotNonOwned()}, errors.New("Connect Chrome first before testing the guard.")
		}
		if extStatus.FullAccess.Active {
			return TestGuardResult{
				Mode:         extStatus.Mode,
				AllowedCheck: true,
				BlockedCheck: false,
				Message:      "Temporary Full Access is active (guard paused for web tabs).",
				Snapshot:     c.snapshotNonOwned(),
			}, errors.New("Temporary Full Access is active (guard paused for web tabs). End it first to test protection.")
		}
		// P2.1: Fail closed BEFORE invoking /control/test-guard on a legacy external CLI that lacks
		// decision_instance_binding so we never enqueue an un-decidable dry-run approval.
		if !extStatus.DecisionInstanceBinding {
			return TestGuardResult{Snapshot: c.snapshotNonOwned()}, ErrExternalDecisionInstanceBindingUnsupported
		}
		listenAddr = extAddr
		clientToken = extState.ClientToken
		controlToken = extState.ControlToken
		expectedInstanceID = strings.TrimSpace(extStatus.InstanceID)
		if expectedInstanceID == "" {
			expectedInstanceID = strings.TrimSpace(extState.InstanceID)
		}
	} else {
		return TestGuardResult{Snapshot: c.snapshotNonOwned()}, errors.New("Connect Chrome first before testing the guard.")
	}

	authority, err := ValidateLoopbackAddr(listenAddr)
	if err != nil {
		return TestGuardResult{Snapshot: c.Status(ctx)}, errors.New("Local proxy address is unavailable.")
	}

	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	// Step 1: Strictly read-only loopback WebSocket probe (Target.getTargets) proves the proxy WS
	// listener is live and returns a real non-null targetInfos JSON array. Because Target.getTargets
	// is read-only in ALL modes, it can never trigger an approval or mutate Chrome even across a mode race.
	conn, closeTransport, err := dialLocalProxyWS(probeCtx, authority, clientToken, controlToken)
	if err != nil {
		return TestGuardResult{Snapshot: c.Status(ctx)}, errors.New("Could not reach the local BrowserLeash proxy.")
	}
	reply1, err := sendCDPTestCall(probeCtx, conn, 1, "Target.getTargets", nil)
	_ = conn.Close(websocket.StatusNormalClosure, "test done")
	closeTransport()
	if err != nil || reply1.Error != nil || !isValidGetTargetsResult(reply1.Result) {
		return TestGuardResult{Snapshot: c.Status(ctx)}, errors.New("Local read-only proxy check returned an unexpected response.")
	}

	// Step 2: Atomic server-side mode-aware self-test (zero client-side mutating WS commands!).
	var selfRes proxy.GuardSelfTestResult
	if prx != nil {
		selfRes, err = prx.RunSafeGuardSelfTest()
		if err != nil {
			snap := c.refreshAfterTest(ctx, prx)
			return TestGuardResult{
				Mode:         string(selfRes.Mode),
				AllowedCheck: true,
				Snapshot:     snap,
			}, err
		}
		selfRes.InstanceID = expectedInstanceID
	} else {
		selfRes, err = c.controlAPI.RunTestGuard(probeCtx, extState)
		if err != nil {
			return TestGuardResult{
				Mode:         string(selfRes.Mode),
				AllowedCheck: true,
				Snapshot:     c.Status(ctx),
			}, err
		}
		if expectedInstanceID != "" && strings.TrimSpace(selfRes.InstanceID) != "" && strings.TrimSpace(selfRes.InstanceID) != expectedInstanceID {
			return TestGuardResult{
				Mode:     string(selfRes.Mode),
				Snapshot: c.Status(ctx),
			}, errors.New("BrowserLeash reconnected during guard test — please try again.")
		}
	}

	// Strictly validate the returned self-test outcome, including typed denial category,
	// tested method, exact canonical policy reason, and issuing instance_id.
	if err := validateGuardSelfTestResult(selfRes); err != nil {
		snap := c.refreshAfterTest(ctx, prx)
		return TestGuardResult{
			Mode:         string(selfRes.Mode),
			AllowedCheck: true,
			BlockedCheck: false,
			Snapshot:     snap,
		}, err
	}

	issuingInstanceID := strings.TrimSpace(selfRes.InstanceID)
	approvalID := strings.TrimSpace(selfRes.ApprovalID)
	snap := c.refreshAfterTest(ctx, prx)

	// P1 #1: Verify the refreshed snapshot still belongs to the exact same issuing proxy instance,
	// and for Ask on Risky verify the dry-run approval_id is actually present in snap.PendingApprovals.
	if issuingInstanceID == "" || strings.TrimSpace(snap.InstanceID) != issuingInstanceID {
		return TestGuardResult{
			Mode:     string(selfRes.Mode),
			Snapshot: snap,
		}, errors.New("BrowserLeash reconnected during guard test — please try again.")
	}
	if selfRes.Mode == policy.ModeAskRisky {
		foundDryRun := false
		for _, p := range snap.PendingApprovals {
			if strings.TrimSpace(p.ID) == approvalID {
				if p.DryRun && !p.CanGrantSite {
					foundDryRun = true
				}
				break
			}
		}
		if !foundDryRun {
			return TestGuardResult{
				InstanceID: issuingInstanceID,
				Mode:       string(selfRes.Mode),
				Snapshot:   snap,
			}, errors.New("Guard test approval could not be verified as a dry-run self-test — please try again.")
		}
	}

	res := TestGuardResult{
		InstanceID:   issuingInstanceID,
		Mode:         string(selfRes.Mode),
		AllowedCheck: true,
		BlockedCheck: selfRes.BlockedCheck,
		ApprovalID:   approvalID,
		Message:      strings.TrimSpace(selfRes.Message),
		Snapshot:     snap,
	}
	if res.Message == "" {
		switch selfRes.Mode {
		case policy.ModeAskRisky:
			res.Message = "Approval check triggered — try Allow Once or Deny above."
		case policy.ModeSafeAssist:
			res.Message = "Guard verified: allowed tab check and blocked protected site."
		default:
			res.Message = "Guard verified: allowed read-only check and blocked risky script."
		}
	}
	return res, nil
}

func validateGuardSelfTestResult(r proxy.GuardSelfTestResult) error {
	if !r.AllowedCheck {
		return errors.New("Guard check failed: read-only check was not confirmed.")
	}
	if strings.TrimSpace(r.InstanceID) == "" {
		return errors.New("Guard check failed: missing BrowserLeash instance ID.")
	}
	switch r.Mode {
	case policy.ModeAskRisky:
		approvalID := strings.TrimSpace(r.ApprovalID)
		if approvalID == "" {
			return errors.New("Guard check failed: missing dry-run approval ID.")
		}
		if r.Approval == nil {
			return errors.New("Guard check failed: missing dry-run approval metadata.")
		}
		if strings.TrimSpace(r.Approval.ID) != approvalID {
			return errors.New("Guard check failed: conflicting approval IDs returned by proxy.")
		}
		if !r.Approval.DryRun || r.Approval.CanGrantSite {
			return errors.New("Guard check failed: returned approval is not marked as a safe dry-run test.")
		}
		return nil
	case policy.ModeLookOnly:
		if !r.BlockedCheck ||
			r.TestedMethod != "Runtime.evaluate" ||
			r.DenialCategory != proxy.GuardDenialReadOnlyMode ||
			!proxy.IsReadOnlyDenyReasonForMethod("Runtime.evaluate", r.DenyReason) {
			return errors.New("Guard check failed: risky script was not blocked in Look Only mode.")
		}
		return nil
	case policy.ModeSafeAssist:
		if !r.BlockedCheck ||
			r.TestedMethod != "Page.navigate" ||
			r.DenialCategory != proxy.GuardDenialDomainPolicy ||
			!proxy.IsProtectedSiteDenyReason(r.DenyReason) {
			return errors.New("Guard check failed: protected site navigation was not blocked by domain policy.")
		}
		return nil
	default:
		return errors.New("Guard check failed: unrecognized protection mode.")
	}
}

func (c *Controller) refreshAfterTest(ctx context.Context, prx *proxy.Proxy) StatusSnapshot {
	c.mu.Lock()
	ownedSrv := c.srv
	ownedPrx := c.prx
	c.mu.Unlock()
	if ownedSrv != nil && ownedPrx != nil && ownedPrx == prx {
		snap := c.snapshotOwned(ownedSrv, ownedPrx)
		c.notify(snap)
		return snap
	}
	return c.Status(ctx)
}

// RunShieldSelfTest executes two genuine, harmless CDP probes over a real loopback WebSocket
// connection through BrowserLeash's own live proxy:
//  1. Target.getTargets -> genuinely allowed (with private tabs filtered out);
//  2. Storage.getCookies -> genuinely denied by the active protection policy (zero cookies read).
//
// The connection is authenticated with the server's per-run control token via X-BrowserLeash-Self-Test
// so audit entries are tagged source="self_test", external_ai_requests is NOT incremented, and
// Storage.getCookies can never be forwarded upstream to Chrome even under a concurrent policy race.
func (c *Controller) RunShieldSelfTest(ctx context.Context) (ShieldSelfTestResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	srv := c.srv
	prx := c.prx
	ctrlMode := c.mode
	extState := c.extState
	extAddr := c.extListenAddr
	extStatus := c.extStatus
	c.mu.Unlock()

	var (
		listenAddr         string
		clientToken        string
		controlToken       string
		expectedInstanceID string
		activeMode         string
	)
	if srv != nil && prx != nil {
		ps := prx.Status()
		if ps.Locked {
			return ShieldSelfTestResult{Snapshot: c.snapshotOwned(srv, prx)}, errors.New("Resume Guard on Guard first before running a shield test.")
		}
		if !ps.UpstreamConnected {
			return ShieldSelfTestResult{Snapshot: c.snapshotOwned(srv, prx)}, errors.New("Connect Chrome on Guard first.")
		}
		if ps.FullAccess.Active {
			return ShieldSelfTestResult{
				Mode:         string(prx.Policy().Mode()),
				AllowedCheck: true,
				BlockedCheck: false,
				Message:      "Temporary Full Access is active (guard paused for web tabs).",
				Snapshot:     c.snapshotOwned(srv, prx),
			}, errors.New("Temporary Full Access is active. Click Lock now first to test the shield.")
		}
		if check := prx.Policy().CheckMethod("Storage.getCookies", "", ""); check.Allowed {
			return ShieldSelfTestResult{
				Mode:         string(prx.Policy().Mode()),
				AllowedCheck: true,
				BlockedCheck: false,
				Snapshot:     c.snapshotOwned(srv, prx),
			}, errors.New("Your custom policy currently allows Storage.getCookies. Re-enable Private Sites protection to verify blocking.")
		}
		listenAddr = srv.Addr()
		clientToken = srv.ClientToken()
		controlToken = srv.ControlToken()
		expectedInstanceID = strings.TrimSpace(srv.InstanceID())
		activeMode = string(ps.Mode)
	} else if ctrlMode == ModeExternalCLI {
		if extStatus.Locked {
			return ShieldSelfTestResult{Snapshot: c.snapshotNonOwned()}, errors.New("Resume Guard on Guard first before running a shield test.")
		}
		if !extStatus.UpstreamConnected {
			return ShieldSelfTestResult{Snapshot: c.snapshotNonOwned()}, errors.New("Connect Chrome on Guard first.")
		}
		if extStatus.FullAccess.Active {
			return ShieldSelfTestResult{
				Mode:         extStatus.Mode,
				AllowedCheck: true,
				BlockedCheck: false,
				Message:      "Temporary Full Access is active (guard paused for web tabs).",
				Snapshot:     c.snapshotNonOwned(),
			}, errors.New("Temporary Full Access is active. Click Lock now first to test the shield.")
		}
		listenAddr = extAddr
		clientToken = extState.ClientToken
		controlToken = extState.ControlToken
		expectedInstanceID = strings.TrimSpace(extStatus.InstanceID)
		if expectedInstanceID == "" {
			expectedInstanceID = strings.TrimSpace(extState.InstanceID)
		}
		activeMode = extStatus.Mode
	} else {
		return ShieldSelfTestResult{Snapshot: c.snapshotNonOwned()}, errors.New("Connect Chrome on Guard first.")
	}

	authority, err := ValidateLoopbackAddr(listenAddr)
	if err != nil {
		return ShieldSelfTestResult{Snapshot: c.Status(ctx)}, errors.New("Local proxy address is unavailable.")
	}

	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	start := time.Now()
	conn, closeTransport, err := dialLocalProxyWS(probeCtx, authority, clientToken, controlToken)
	if err != nil {
		return ShieldSelfTestResult{Snapshot: c.Status(ctx)}, errors.New("Could not reach the local BrowserLeash proxy.")
	}
	defer func() {
		_ = conn.Close(websocket.StatusNormalClosure, "self-test done")
		closeTransport()
	}()

	// Probe 1: Target.getTargets -> genuinely allowed with private tabs filtered out.
	reply1, err := sendCDPTestCall(probeCtx, conn, 1, "Target.getTargets", nil)
	visibleCount, validTargets := parseGetTargetsCount(reply1.Result)
	if err != nil || reply1.Error != nil || !validTargets {
		return ShieldSelfTestResult{
			Mode:     activeMode,
			Snapshot: c.refreshAfterTest(ctx, prx),
		}, errors.New("Safe tab read probe did not return a valid target list.")
	}

	// Probe 2: Storage.getCookies -> genuinely blocked by active protection policy (zero cookies read).
	reply2, err := sendCDPTestCall(probeCtx, conn, 2, "Storage.getCookies", nil)
	if err != nil {
		return ShieldSelfTestResult{
			Mode:               activeMode,
			AllowedCheck:       true,
			VisibleTargetCount: visibleCount,
			BlockedMethod:      "Storage.getCookies",
			Snapshot:           c.refreshAfterTest(ctx, prx),
		}, errors.New("Credential block probe did not complete.")
	}
	if reply2.Error == nil || reply2.Error.Code != proxy.ErrCodePolicyBlocked {
		return ShieldSelfTestResult{
			Mode:               activeMode,
			AllowedCheck:       true,
			BlockedCheck:       false,
			VisibleTargetCount: visibleCount,
			BlockedMethod:      "Storage.getCookies",
			Snapshot:           c.refreshAfterTest(ctx, prx),
		}, errors.New("Shield check failed: Storage.getCookies was not blocked by active policy.")
	}
	denyMsg := strings.TrimSpace(reply2.Error.Message)
	if strings.Contains(strings.ToLower(denyMsg), "self-test refused") {
		return ShieldSelfTestResult{
			Mode:               activeMode,
			AllowedCheck:       true,
			BlockedCheck:       false,
			VisibleTargetCount: visibleCount,
			BlockedMethod:      "Storage.getCookies",
			DenyReason:         denyMsg,
			Snapshot:           c.refreshAfterTest(ctx, prx),
		}, errors.New("Shield protection was temporarily disabled during the test — try again with Private Sites enabled.")
	}

	durationMS := time.Since(start).Milliseconds()
	if durationMS < 1 {
		durationMS = 1
	}

	snap := c.refreshAfterTest(ctx, prx)
	return ShieldSelfTestResult{
		InstanceID:         expectedInstanceID,
		Mode:               activeMode,
		AllowedCheck:       true,
		BlockedCheck:       true,
		VisibleTargetCount: visibleCount,
		BlockedMethod:      "Storage.getCookies",
		DenyReason:         denyMsg,
		DurationMS:         durationMS,
		Message:            fmt.Sprintf("Shield verified — safe reads allowed, credential theft blocked in %dms", durationMS),
		Snapshot:           snap,
	}, nil
}

// isValidGetTargetsResult requires result to be a JSON object whose "targetInfos" field is
// a real non-null JSON array (rejecting {"targetInfos":null} and non-array shapes).
func isValidGetTargetsResult(raw json.RawMessage) bool {
	_, ok := parseGetTargetsCount(raw)
	return ok
}

func parseGetTargetsCount(raw json.RawMessage) (int, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(raw, &payload); err != nil {
		return 0, false
	}
	infosRaw, ok := payload["targetInfos"]
	if !ok {
		return 0, false
	}
	trimmed := bytes.TrimSpace(infosRaw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return 0, false
	}
	var infos []json.RawMessage
	if err := json.Unmarshal(trimmed, &infos); err != nil || infos == nil {
		return 0, false
	}
	return len(infos), true
}

func dialLocalProxyWS(ctx context.Context, authority, clientToken, controlToken string) (*websocket.Conn, func(), error) {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout: 3 * time.Second,
		}).DialContext,
	}
	httpClient := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	hdr := http.Header{}
	if strings.TrimSpace(clientToken) != "" {
		hdr.Set("Authorization", "Bearer "+strings.TrimSpace(clientToken))
	}
	if strings.TrimSpace(controlToken) != "" {
		hdr.Set(server.SelfTestHeader, strings.TrimSpace(controlToken))
	}
	conn, _, err := websocket.Dial(ctx, "ws://"+authority+"/devtools/browser", &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: hdr,
	})
	if err != nil {
		transport.CloseIdleConnections()
		return nil, nil, err
	}
	conn.SetReadLimit(1024 * 1024)
	return conn, transport.CloseIdleConnections, nil
}

func sendCDPTestCall(ctx context.Context, conn *websocket.Conn, id int64, method string, params any) (cdpTestReply, error) {
	req := map[string]any{
		"id":     id,
		"method": method,
	}
	if params != nil {
		req["params"] = params
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return cdpTestReply{}, err
	}
	if err := conn.Write(ctx, websocket.MessageText, raw); err != nil {
		return cdpTestReply{}, err
	}
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return cdpTestReply{}, err
		}
		var reply cdpTestReply
		if err := json.Unmarshal(data, &reply); err != nil {
			continue
		}
		if reply.ID == id {
			return reply, nil
		}
	}
}
