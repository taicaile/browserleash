package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/server"
)

func TestCLI_ModePersistenceAcrossRestartAndFlags(t *testing.T) {
	stateDir := t.TempDir()

	// 1. Fresh stateDir without flags defaults to Auto (safe) (safe_assist).
	engFresh, err := ResolveUpPolicyEngine(stateDir, "", "", nil, false, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("ResolveUpPolicyEngine(fresh) failed: %v", err)
	}
	if engFresh.Mode() != policy.ModeSafeAssist {
		t.Fatalf("fresh CLI mode = %q, want safe_assist", engFresh.Mode())
	}

	// 2. Simulate running control server and invoking `browserleash mode look_only`.
	var currentMode policy.Mode = policy.ModeSafeAssist
	controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/control/mode" && r.Method == http.MethodPost {
			var body struct {
				Mode string `json:"mode"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if parsed, err := policy.ParseMode(body.Mode); err == nil {
				currentMode = parsed
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mode":     currentMode,
				"readonly": currentMode == policy.ModeLookOnly,
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer controlSrv.Close()

	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          os.Getpid(),
		InstanceID:   "cli-persist-test",
		ListenAddr:   strings.TrimPrefix(controlSrv.URL, "http://"),
		ControlToken: "test-token",
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if err := Run([]string{"mode", "look_only", "--state-dir", stateDir}, &out, &errBuf); err != nil {
		t.Fatalf("Run(mode look_only) failed: %v", err)
	}
	if !strings.Contains(out.String(), "look_only") {
		t.Fatalf("unexpected mode output: %q", out.String())
	}

	// 3. Restarting `up` without flags MUST honor persisted look_only (P2 #6).
	engRestored, err := ResolveUpPolicyEngine(stateDir, "", "", nil, false, &errBuf)
	if err != nil {
		t.Fatalf("ResolveUpPolicyEngine(restored) failed: %v", err)
	}
	if engRestored.Mode() != policy.ModeLookOnly || !engRestored.GlobalReadOnly() {
		t.Fatalf("P2 #6 FAILURE: restarted CLI mode = %q (ro=%v), want look_only", engRestored.Mode(), engRestored.GlobalReadOnly())
	}

	// 4. Switching to ask_risky persists and restores across restart.
	out.Reset()
	if err := Run([]string{"mode", "ask_risky", "--state-dir", stateDir}, &out, &errBuf); err != nil {
		t.Fatalf("Run(mode ask_risky) failed: %v", err)
	}
	engAsk, err := ResolveUpPolicyEngine(stateDir, "", "", nil, false, &errBuf)
	if err != nil {
		t.Fatalf("ResolveUpPolicyEngine(ask_risky) failed: %v", err)
	}
	if engAsk.Mode() != policy.ModeAskRisky {
		t.Fatalf("restarted CLI mode = %q, want ask_risky", engAsk.Mode())
	}

	// 5. Explicit --mode flag overrides persisted mode cleanly.
	safe := policy.ModeSafeAssist
	engOverride, err := ResolveUpPolicyEngine(stateDir, "", "", &safe, false, &errBuf)
	if err != nil {
		t.Fatalf("ResolveUpPolicyEngine(override) failed: %v", err)
	}
	if engOverride.Mode() != policy.ModeSafeAssist {
		t.Fatalf("CLI --mode override = %q, want safe_assist", engOverride.Mode())
	}

	// 6. Corrupt prefs file on disk fails closed to look_only with warning on stderr.
	if err := os.WriteFile(filepath.Join(stateDir, server.DesktopPrefsFileName), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	engCorrupt, err := ResolveUpPolicyEngine(stateDir, "", "", nil, false, &errBuf)
	if err != nil {
		t.Fatalf("ResolveUpPolicyEngine(corrupt) failed: %v", err)
	}
	if engCorrupt.Mode() != policy.ModeLookOnly {
		t.Fatalf("corrupt prefs fell open to %q, want look_only", engCorrupt.Mode())
	}
	if !strings.Contains(errBuf.String(), "look_only") {
		t.Fatalf("expected fail-closed warning on stderr, got %q", errBuf.String())
	}
}
