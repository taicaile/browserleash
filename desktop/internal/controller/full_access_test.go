package controller

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/taicaile/browserleash/desktop/internal/platform"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/policy"
)

func TestController_TemporaryFullAccess_NeverPersistedAndImmediateStop(t *testing.T) {
	httpURL, wsURL, closeUp := startFakeUpstreamCDP(t)
	defer closeUp()

	stateDir := t.TempDir()
	policyPath := filepath.Join(stateDir, "policy.yaml")
	plat := &fakePlatform{
		cap: platform.Capability{OS: "darwin", AutoAllowSupported: false},
	}
	newCtrl := func() *Controller {
		return New(Options{
			StateDir:   stateDir,
			ListenAddr: "127.0.0.1:0",
			Platform:   plat,
			DiscoverFn: func(ctx context.Context, opts discovery.Options) (*discovery.Endpoint, error) {
				return &discovery.Endpoint{
					WSURL:       wsURL,
					HTTPBaseURL: httpURL,
					Browser:     "chrome",
					Source:      "test",
				}, nil
			},
		})
	}

	ctrl := newCtrl()
	ctx := context.Background()
	if _, err := ctrl.StartProxy(ctx); err != nil {
		t.Fatalf("StartProxy: %v", err)
	}

	// Reject invalid duration.
	if _, err := ctrl.EnableTemporaryFullAccess(ctx, 12); err == nil {
		t.Fatal("expected EnableTemporaryFullAccess(12) to fail")
	}

	// Enable for 15 minutes -> status reports active full access with countdown.
	snap, err := ctrl.EnableTemporaryFullAccess(ctx, 15)
	if err != nil {
		t.Fatalf("EnableTemporaryFullAccess(15): %v", err)
	}
	if !snap.FullAccess.Active || snap.FullAccess.DurationMinutes != 15 || snap.FullAccess.RemainingSeconds <= 0 {
		t.Fatalf("unexpected FullAccess snapshot: %+v", snap.FullAccess)
	}

	// Finding #7: TestGuard MUST NOT report "Guard verified" while Temporary Full Access is active!
	if tgRes, tgErr := ctrl.TestGuard(ctx); tgErr == nil || tgRes.BlockedCheck {
		t.Fatalf("expected TestGuard to fail during Temporary Full Access, got res=%+v err=%v", tgRes, tgErr)
	} else if !strings.Contains(tgErr.Error(), "Temporary Full Access") {
		t.Fatalf("expected Temporary Full Access notice from TestGuard, got: %v", tgErr)
	}

	// MUST NEVER write full_access to policy.yaml (policy.yaml should not even be created).
	if raw, err := os.ReadFile(policyPath); err == nil {
		if strings.Contains(strings.ToLower(string(raw)), "full_access") {
			t.Fatalf("Temporary Full Access MUST never persist to policy.yaml, got:\n%s", string(raw))
		}
	}

	// Switching protection mode immediately ends Temporary Full Access.
	snap, err = ctrl.SetProtectionMode(ctx, string(policy.ModeLookOnly))
	if err != nil {
		t.Fatalf("SetProtectionMode(look_only): %v", err)
	}
	if snap.FullAccess.Active {
		t.Fatalf("expected SetProtectionMode to end Temporary Full Access, got %+v", snap.FullAccess)
	}

	// Re-enable, then PauseAI -> immediately ends Temporary Full Access.
	if _, err := ctrl.EnableTemporaryFullAccess(ctx, 5); err != nil {
		t.Fatalf("EnableTemporaryFullAccess(5): %v", err)
	}
	snap, err = ctrl.PauseAI(ctx)
	if err != nil {
		t.Fatalf("PauseAI: %v", err)
	}
	if snap.FullAccess.Active {
		t.Fatalf("expected PauseAI to end Temporary Full Access, got %+v", snap.FullAccess)
	}
	if _, err := ctrl.ResumeAI(ctx); err != nil {
		t.Fatalf("ResumeAI: %v", err)
	}

	// Re-enable, then DisableTemporaryFullAccess ("End now").
	if _, err := ctrl.EnableTemporaryFullAccess(ctx, 30); err != nil {
		t.Fatalf("EnableTemporaryFullAccess(30): %v", err)
	}
	snap, err = ctrl.DisableTemporaryFullAccess(ctx)
	if err != nil {
		t.Fatalf("DisableTemporaryFullAccess: %v", err)
	}
	if snap.FullAccess.Active {
		t.Fatalf("expected DisableTemporaryFullAccess to end Temporary Full Access, got %+v", snap.FullAccess)
	}

	// Verify humanized activity entries exist for Temporary Full Access events.
	items := ctrl.RecentActivity(ctx, 50)
	var sawEnabled, sawEnded bool
	for _, it := range items {
		if it.Action == "Enabled temporary full access" {
			sawEnabled = true
		}
		if it.Action == "Ended temporary full access" {
			sawEnded = true
		}
	}
	if !sawEnabled || !sawEnded {
		t.Fatalf("expected humanized Temporary Full Access activity items, got %+v", items)
	}

	// Re-enable and restart controller -> after restart, Temporary Full Access MUST be OFF (never persisted).
	if _, err := ctrl.EnableTemporaryFullAccess(ctx, 15); err != nil {
		t.Fatalf("EnableTemporaryFullAccess(15) before restart: %v", err)
	}
	ctrl.Shutdown(ctx)

	ctrl2 := newCtrl()
	defer ctrl2.Shutdown(ctx)
	snap2, err := ctrl2.StartProxy(ctx)
	if err != nil {
		t.Fatalf("ctrl2.StartProxy: %v", err)
	}
	if snap2.FullAccess.Active {
		t.Fatalf("expected Temporary Full Access to be OFF after restart, got %+v", snap2.FullAccess)
	}
}
