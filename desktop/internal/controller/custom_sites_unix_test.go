//go:build !windows

package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/desktop/internal/platform"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/server"
)

func TestControllerHeldSidecarLockHonorsDeadlineAndNeverStallsStopProxy(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"Browser":              "Chrome/136.0.0.0",
			"Protocol-Version":     "1.3",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/r2lock",
		})
	})
	mux.HandleFunc("/devtools/browser/r2lock", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		for {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			var msg struct {
				ID     int64  `json:"id"`
				Method string `json:"method"`
			}
			_ = json.Unmarshal(data, &msg)
			var result any = map[string]any{}
			if msg.Method == "Browser.getVersion" {
				result = map[string]any{"protocolVersion": "1.3", "product": "Chrome/136.0.0.0"}
			}
			resp, _ := json.Marshal(map[string]any{"id": msg.ID, "result": result})
			if err := conn.Write(r.Context(), websocket.MessageText, resp); err != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	stateDir := t.TempDir()
	policyPath := filepath.Join(stateDir, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte("deny_domains:\n  - x.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(_ context.Context, _ discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				HTTPBaseURL: srv.URL,
				WSURL:       "ws" + strings.TrimPrefix(srv.URL, "http") + "/devtools/browser/r2lock",
				Browser:     "chrome",
				Source:      discovery.SourceDevToolsActivePort,
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	if _, err := ctrl.StartProxyWithTarget(context.Background(), "chrome", 0); err != nil {
		t.Fatalf("StartProxyWithTarget: %v", err)
	}

	// Externally hold the sidecar lock file (.policy.yaml.lock) with flock.
	lockPath := filepath.Join(stateDir, ".policy.yaml.lock")
	lockF, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("open sidecar lock: %v", err)
	}
	if err := syscall.Flock(int(lockF.Fd()), syscall.LOCK_EX); err != nil {
		_ = lockF.Close()
		t.Fatalf("flock sidecar lock: %v", err)
	}
	lockHeld := true
	releaseLock := func() {
		if lockHeld {
			lockHeld = false
			_ = syscall.Flock(int(lockF.Fd()), syscall.LOCK_UN)
			_ = lockF.Close()
		}
	}
	defer releaseLock()

	// Start a removal with a tight 100ms deadline while the sidecar lock is held.
	rmCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	rmErrCh := make(chan error, 1)
	go func() {
		_, rmErr := ctrl.RemoveCustomBlockedSite(rmCtx, "x.com")
		rmErrCh <- rmErr
	}()

	// Let the removal enter its lock wait, then immediately call StopProxy while the lock is STILL held.
	time.Sleep(30 * time.Millisecond)
	stopStart := time.Now()
	ctrl.StopProxy(context.Background())
	stopElapsed := time.Since(stopStart)
	if stopElapsed > 350*time.Millisecond {
		t.Fatalf("StopProxy was stalled by held policy lock for %v", stopElapsed)
	}

	// The 100ms removal MUST fail cleanly with context.DeadlineExceeded.
	select {
	case rmErr := <-rmErrCh:
		if !errors.Is(rmErr, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded on held lock, got %v", rmErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("RemoveCustomBlockedSite did not respect 100ms context deadline")
	}

	// Release the sidecar lock and verify the expired removal NEVER committed post-cancel!
	releaseLock()
	time.Sleep(50 * time.Millisecond)
	cfgAfter, err := policy.LoadConfigFileSafe(policyPath)
	if err != nil {
		t.Fatalf("LoadConfigFileSafe after unlock: %v", err)
	}
	if !slices.Equal(cfgAfter.DenyDomains, []string{"x.com"}) {
		t.Fatalf("expired removal committed post-cancel! expected [x.com], got %v", cfgAfter.DenyDomains)
	}
}

func TestControllerExternalCLIPolicySwitchDuringLockWaitAbortsWriteAndReload(t *testing.T) {
	// R3 P1-2 regression: while AddCustomBlockedSite is waiting on .policy.yaml.lock, the external
	// CLI switches its active policy_path (or instance_id). Releasing the lock MUST revalidate
	// AFTER lock acquisition and abort with ZERO disk write and ZERO /control/reload calls!
	const ctrlToken = "ext-r3-lock-switch-token"
	extPID := os.Getpid() + 100005
	stateDir := t.TempDir()
	localPolicyPath := filepath.Join(stateDir, "policy.yaml")
	otherPolicyPath := filepath.Join(t.TempDir(), "other-policy.yaml")

	var (
		mu           sync.Mutex
		servedPolicy = localPolicyPath
		servedInstID = "ext-inst-A"
		reloadHits   atomic.Int32
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/control/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ctrlToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		polPath := servedPolicy
		instID := servedInstID
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":                 "0.2.0",
			"instance_id":             instID,
			"pid":                     extPID,
			"listen_addr":             r.Host,
			"upstream_ws_url":         "ws://127.0.0.1:9222/devtools/browser/ext",
			"upstream_http_url":       "http://127.0.0.1:9222",
			"browser":                 "Chrome",
			"upstream_connected":      true,
			"policy_path":             polPath,
			"blocked_domains":         policy.DefaultBlockedDomains(),
			"builtin_blocked_domains": policy.DefaultBlockedDomains(),
			"custom_blocked_domains":  []string{},
		})
	})
	mux.HandleFunc("/control/reload", func(w http.ResponseWriter, r *http.Request) {
		reloadHits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	extSrv := httptest.NewServer(mux)
	defer extSrv.Close()

	if err := server.WriteState(stateDir, server.RuntimeState{
		PID:          extPID,
		ListenAddr:   strings.TrimPrefix(extSrv.URL, "http://"),
		ControlToken: ctrlToken,
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	defer ctrl.Shutdown(context.Background())

	// Hold .policy.yaml.lock so AddCustomBlockedSite passes initial probe and waits on the file lock.
	lockPath := filepath.Join(stateDir, ".policy.yaml.lock")
	lockF, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lockF.Fd()), syscall.LOCK_EX); err != nil {
		_ = lockF.Close()
		t.Fatal(err)
	}
	unlock := func() {
		_ = syscall.Flock(int(lockF.Fd()), syscall.LOCK_UN)
		_ = lockF.Close()
	}

	errCh := make(chan error, 1)
	go func() {
		_, addErr := ctrl.AddCustomBlockedSite(context.Background(), "blocked-during-lock.example.com")
		errCh <- addErr
	}()

	// Wait until AddCustomBlockedSite is waiting on the lock, then switch external CLI policy_path & instance_id and release lock.
	time.Sleep(60 * time.Millisecond)
	mu.Lock()
	servedPolicy = otherPolicyPath
	servedInstID = "ext-inst-B"
	mu.Unlock()
	unlock()

	select {
	case addErr := <-errCh:
		if addErr == nil {
			t.Fatal("expected AddCustomBlockedSite to abort after external CLI switched policy_path during lock wait")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for AddCustomBlockedSite to return after lock release")
	}

	if reloadHits.Load() != 0 {
		t.Fatalf("expected ZERO /control/reload calls to unrelated CLI, got %d", reloadHits.Load())
	}
	if _, err := os.Stat(localPolicyPath); !os.IsNotExist(err) {
		t.Fatalf("expected ZERO write to local policy.yaml after post-lock revalidation failed, err=%v", err)
	}
}
