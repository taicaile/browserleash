package proxy

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/policy"
)

func TestTriggerSafeApprovalTest_AllowDenyAndTimeoutWithoutUpstreamTraffic(t *testing.T) {
	pol, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pol.SetMode(policy.ModeAskRisky); err != nil {
		t.Fatal(err)
	}
	aud, err := audit.NewLogger("", 64)
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()

	prx, err := New(Options{
		UpstreamWSURL:   "ws://127.0.0.1:1/devtools/browser/fake",
		Policy:          pol,
		Audit:           aud,
		ApprovalTimeout: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Disconnected proxy must refuse cleanly.
	if _, err := prx.TriggerSafeApprovalTest(); err == nil {
		t.Fatal("expected error when proxy is disconnected")
	}

	// Mark upstream connected (without any real socket — proves zero upstream forwarding occurs).
	prx.mu.Lock()
	prx.upstreamConnected = true
	prx.mu.Unlock()

	// 1. Allow Once succeeds with zero upstream forwarding and zero site grants.
	info1, err := prx.TriggerSafeApprovalTest()
	if err != nil {
		t.Fatalf("TriggerSafeApprovalTest() failed: %v", err)
	}
	if info1.ID == "" || info1.CanGrantSite {
		t.Fatalf("expected non-empty ID and CanGrantSite=false, got %+v", info1)
	}
	pending, grants := prx.Approvals()
	if len(pending) != 1 || pending[0].ID != info1.ID || len(grants) != 0 {
		t.Fatalf("unexpected pending/grants after trigger: pending=%+v grants=%+v", pending, grants)
	}
	if err := prx.DecideApproval(info1.ID, ApprovalAllowOnce); err != nil {
		t.Fatalf("DecideApproval(allow_once) failed: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		entries := aud.Tail(10)
		if len(entries) >= 2 && entries[len(entries)-1].ApprovalID == info1.ID && entries[len(entries)-1].Decision == audit.DecisionAllow {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	entries := aud.Tail(10)
	if len(entries) < 2 || entries[len(entries)-1].Decision != audit.DecisionAllow || entries[len(entries)-1].Reason != "approved_once" {
		t.Fatalf("expected approved_once audit entry, got %+v", entries)
	}

	// 2. Deny records denied_by_user cleanly.
	info2, err := prx.TriggerSafeApprovalTest()
	if err != nil {
		t.Fatalf("second TriggerSafeApprovalTest() failed: %v", err)
	}
	if err := prx.DecideApproval(info2.ID, ApprovalDeny); err != nil {
		t.Fatalf("DecideApproval(deny) failed: %v", err)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		entries = aud.Tail(10)
		if len(entries) > 0 && entries[len(entries)-1].ApprovalID == info2.ID && entries[len(entries)-1].Decision == audit.DecisionDeny {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	entries = aud.Tail(10)
	if entries[len(entries)-1].Reason != "denied_by_user" {
		t.Fatalf("expected denied_by_user audit entry, got %+v", entries[len(entries)-1])
	}

	// 3. Unanswered approval times out fail-closed.
	info3, err := prx.TriggerSafeApprovalTest()
	if err != nil {
		t.Fatalf("third TriggerSafeApprovalTest() failed: %v", err)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		entries = aud.Tail(10)
		if len(entries) > 0 && entries[len(entries)-1].ApprovalID == info3.ID && entries[len(entries)-1].Reason == "timed_out" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	entries = aud.Tail(10)
	if entries[len(entries)-1].Reason != "timed_out" || entries[len(entries)-1].Decision != audit.DecisionDeny {
		t.Fatalf("expected timed_out audit entry, got %+v", entries[len(entries)-1])
	}

	// 4. Look Only mode must refuse approval self-test.
	_, _ = pol.SetMode(policy.ModeLookOnly)
	if _, err := prx.TriggerSafeApprovalTest(); err == nil {
		t.Fatal("expected error in look_only mode")
	}
}

func TestProxy_R3_P2_1_SafeApprovalTestRaceWithLockAndModeSwitchLeavesNoOrphans(t *testing.T) {
	pol, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pol.SetMode(policy.ModeAskRisky); err != nil {
		t.Fatal(err)
	}
	aud, err := audit.NewLogger("", 256)
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()

	prx, err := New(Options{
		UpstreamWSURL:   "ws://127.0.0.1:1/devtools/browser/fake",
		Policy:          pol,
		Audit:           aud,
		ApprovalTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	prx.mu.Lock()
	prx.upstreamConnected = true
	prx.mu.Unlock()

	// 1. Stress race between TriggerSafeApprovalTest() and Lock()/Unlock().
	for round := 0; round < 40; round++ {
		prx.Unlock()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 6; i++ {
				_, _ = prx.TriggerSafeApprovalTest()
			}
		}()
		go func() {
			defer wg.Done()
			prx.Lock("race_test_lock")
		}()
		wg.Wait()

		// Once Lock() has completed and concurrent triggers have returned, ZERO pending approvals may survive!
		pending, _ := prx.Approvals()
		if len(pending) != 0 {
			t.Fatalf("round %d: orphaned pending approval survived Lock(): %+v", round, pending)
		}
	}

	// 2. Stress race between TriggerSafeApprovalTest() and SetMode(look_only) + ReconcilePolicy().
	prx.Unlock()
	for round := 0; round < 40; round++ {
		_, _ = pol.SetMode(policy.ModeAskRisky)
		prx.ReconcilePolicy()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 6; i++ {
				_, _ = prx.TriggerSafeApprovalTest()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = pol.SetMode(policy.ModeLookOnly)
			prx.ReconcilePolicy()
		}()
		wg.Wait()

		pending, _ := prx.Approvals()
		if len(pending) != 0 {
			t.Fatalf("round %d: orphaned pending approval survived SetMode(look_only)+ReconcilePolicy(): %+v", round, pending)
		}
	}
}

func TestProxy_R3_P2_3_StrictDenyReasonMatchingRejectsNegatedAndUnrelatedMethods(t *testing.T) {
	if !IsReadOnlyDenyReasonForMethod("Runtime.evaluate", "method Runtime.evaluate not permitted in read-only mode") {
		t.Fatal("expected canonical Runtime.evaluate read-only denial to match")
	}
	if !IsReadOnlyDenyReasonForMethod("Runtime.evaluate", "method Runtime.evaluate blocked in read-only mode (Runtime.*)") {
		t.Fatal("expected canonical Runtime.evaluate pattern read-only denial to match")
	}
	if IsReadOnlyDenyReasonForMethod("Runtime.evaluate", "external Page.navigate blocked in read-only mode") {
		t.Fatal("must reject unrelated Page.navigate denial for Runtime.evaluate")
	}
	if IsReadOnlyDenyReasonForMethod("Runtime.evaluate", "not blocked by read-only mode") {
		t.Fatal("must reject negated read-only reason")
	}
	if !IsProtectedSiteDenyReason("blocked by domain policy (mail.google.com)") {
		t.Fatal("expected canonical domain policy denial to match")
	}
	if !IsProtectedSiteDenyReason("blocked sensitive internal URL (chrome)") {
		t.Fatal("expected canonical sensitive internal URL denial to match")
	}
	if IsProtectedSiteDenyReason("not blocked by domain policy") {
		t.Fatal("must reject negated domain policy reason")
	}
}

func TestProxy_SelfTestPausedUsesBrowserLeashBranding(t *testing.T) {
	pol, err := policy.NewEngine(policy.Config{Mode: policy.ModeSafeAssist}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.NewLogger("", 16)
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()
	prx, err := New(Options{
		UpstreamWSURL: "ws://127.0.0.1:1/devtools/browser",
		Policy:        pol,
		Audit:         aud,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer prx.Close()
	prx.Lock("test")

	if _, err := prx.RunSafeGuardSelfTest(); err == nil || !strings.Contains(err.Error(), "BrowserLeash is paused") {
		t.Fatalf("RunSafeGuardSelfTest() paused err = %v, want BrowserLeash is paused", err)
	}
	if _, err := prx.TriggerSafeApprovalTest(); err == nil || !strings.Contains(err.Error(), "BrowserLeash is paused") {
		t.Fatalf("TriggerSafeApprovalTest() paused err = %v, want BrowserLeash is paused", err)
	}
}
