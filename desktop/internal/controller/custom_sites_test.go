package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/desktop/internal/platform"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/server"
)

func TestControllerAddRemoveCustomBlockedSiteLiveReloadAndTabCounts(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"Browser":              "Chrome/136.0.0.0",
			"Protocol-Version":     "1.3",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/pr25",
		})
	})
	mux.HandleFunc("/devtools/browser/pr25", func(w http.ResponseWriter, r *http.Request) {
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
			switch msg.Method {
			case "Browser.getVersion":
				result = map[string]any{"protocolVersion": "1.3", "product": "Chrome/136.0.0.0"}
			case "Target.getTargets":
				result = map[string]any{
					"targetInfos": []map[string]any{
						{"targetId": "p1", "type": "page", "title": "Docs", "url": "https://example.com/docs"},
						{"targetId": "p2", "type": "page", "title": "X", "url": "https://x.com/home"},
						{"targetId": "p3", "type": "page", "title": "Mail", "url": "https://mail.google.com/mail/u/0/"},
					},
				}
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
	if err := os.WriteFile(policyPath, []byte("readonly_domains:\n  - staging.example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctrl := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		DiscoverFn: func(_ context.Context, _ discovery.Options) (*discovery.Endpoint, error) {
			return &discovery.Endpoint{
				HTTPBaseURL: srv.URL,
				WSURL:       "ws" + strings.TrimPrefix(srv.URL, "http") + "/devtools/browser/pr25",
				Browser:     "chrome",
				Source:      discovery.SourceDevToolsActivePort,
			}, nil
		},
	})
	defer ctrl.Shutdown(context.Background())

	ctx := context.Background()
	snap, err := ctrl.StartProxyWithTarget(ctx, "chrome", 0)
	if err != nil {
		t.Fatalf("StartProxyWithTarget: %v", err)
	}
	wantBuiltIn := len(policy.DefaultDenyDomains)
	if !snap.BlockedSitesEditable || snap.BlockedSitesCount != wantBuiltIn || len(snap.BuiltInBlockedSites) != wantBuiltIn || len(snap.CustomBlockedSites) != 0 {
		t.Fatalf("initial counts mismatch: editable=%v total=%d builtin=%d custom=%d",
			snap.BlockedSitesEditable, snap.BlockedSitesCount, len(snap.BuiltInBlockedSites), len(snap.CustomBlockedSites))
	}
	if snap.VisibleTabs == nil || snap.HiddenTabs == nil || *snap.VisibleTabs != 2 || *snap.HiddenTabs != 1 {
		t.Fatalf("initial tab counts = (%v, %v), want (2, 1)", snap.VisibleTabs, snap.HiddenTabs)
	}

	// 1. Add x.com via UI binding -> writes policy.yaml (0600), immediately reloads live proxy,
	//    updates visible_tabs (2 -> 1), hidden_tabs (1 -> 2), and total count (29 -> 30).
	snapAdded, err := ctrl.AddCustomBlockedSite(ctx, "https://X.COM/")
	if err != nil {
		t.Fatalf("AddCustomBlockedSite(x.com): %v", err)
	}
	if snapAdded.BlockedSitesCount != wantBuiltIn+1 || !slices.Equal(snapAdded.CustomBlockedSites, []string{"x.com"}) {
		t.Fatalf("unexpected counts after add: total=%d custom=%v", snapAdded.BlockedSitesCount, snapAdded.CustomBlockedSites)
	}
	if snapAdded.VisibleTabs == nil || snapAdded.HiddenTabs == nil || *snapAdded.VisibleTabs != 1 || *snapAdded.HiddenTabs != 2 {
		t.Fatalf("expected live reload tab counts (1, 2), got (%v, %v)", snapAdded.VisibleTabs, snapAdded.HiddenTabs)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(policyPath)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 policy.yaml, err=%v mode=%v", err, fi.Mode().Perm())
		}
	}
	cfgOnDisk, err := policy.LoadConfigFileSafe(policyPath)
	if err != nil || len(cfgOnDisk.ReadOnlyDomains) != 1 || cfgOnDisk.ReadOnlyDomains[0] != "staging.example.org" {
		t.Fatalf("unrelated policy field clobbered: err=%v cfg=%+v", err, cfgOnDisk)
	}

	// 2. Duplicate & built-in & overbroad rejections.
	if _, err := ctrl.AddCustomBlockedSite(ctx, "x.com"); err == nil || !strings.Contains(err.Error(), "Already in your custom list") {
		t.Fatalf("expected duplicate custom error, got %v", err)
	}
	if _, err := ctrl.AddCustomBlockedSite(ctx, "mail.google.com"); err == nil || !strings.Contains(err.Error(), "built-in") {
		t.Fatalf("expected built-in duplicate error, got %v", err)
	}
	if _, err := ctrl.RemoveCustomBlockedSite(ctx, "mail.google.com"); err == nil || !strings.Contains(err.Error(), "cannot be removed") {
		t.Fatalf("expected built-in immutable error, got %v", err)
	}
	if _, err := ctrl.AddCustomBlockedSite(ctx, "*.com"); err == nil || !strings.Contains(err.Error(), "too broad") {
		t.Fatalf("expected overbroad wildcard error, got %v", err)
	}

	// 3. P2-10, R2 P2-6 & R3 P2: Concurrent edits + 1200+ status reads MUST ALWAYS observe ONE single policy
	//    revision across BOTH domain lists AND visible/hidden tab counts (0 mismatches, non-hanging select!).
	stopReads := make(chan struct{})
	readerDone := make(chan struct{})
	readTargetReached := make(chan struct{})
	readErrs := make(chan error, 1)
	var readCount atomic.Int64
	go func() {
		defer close(readerDone)
		signaledTarget := false
		for {
			select {
			case <-stopReads:
				return
			default:
				s := ctrl.Status(ctx)
				if readCount.Add(1) >= 1200 && !signaledTarget {
					signaledTarget = true
					close(readTargetReached)
				}
				if s.BlockedSitesCount != len(s.BuiltInBlockedSites)+len(s.CustomBlockedSites) ||
					len(s.BlockedSites) != s.BlockedSitesCount {
					select {
					case readErrs <- fmt.Errorf("inconsistent snapshot counts: total=%d len(blocked)=%d builtIn=%d custom=%d",
						s.BlockedSitesCount, len(s.BlockedSites), len(s.BuiltInBlockedSites), len(s.CustomBlockedSites)):
					default:
					}
					return
				}
				if s.VisibleTabs == nil || s.HiddenTabs == nil {
					select {
					case readErrs <- fmt.Errorf("missing tab counts in owned snapshot"):
					default:
					}
					return
				}
				xBlocked := slices.Contains(s.CustomBlockedSites, "x.com")
				wantVis, wantHid := 2, 1
				if xBlocked {
					wantVis, wantHid = 1, 2
				}
				if *s.VisibleTabs != wantVis || *s.HiddenTabs != wantHid {
					select {
					case readErrs <- fmt.Errorf("revision skew between blocked list (xBlocked=%v) and tab counts (vis=%d hid=%d, want %d/%d)",
						xBlocked, *s.VisibleTabs, *s.HiddenTabs, wantVis, wantHid):
					default:
					}
					return
				}
			}
		}
	}()
	for i := 0; i < 15; i++ {
		select {
		case err := <-readErrs:
			close(stopReads)
			<-readerDone
			t.Fatal(err)
		default:
		}
		if _, err := ctrl.RemoveCustomBlockedSite(ctx, "x.com"); err != nil {
			close(stopReads)
			<-readerDone
			t.Fatalf("RemoveCustomBlockedSite(x.com) iter %d: %v", i, err)
		}
		if _, err := ctrl.AddCustomBlockedSite(ctx, "x.com"); err != nil {
			close(stopReads)
			<-readerDone
			t.Fatalf("AddCustomBlockedSite(x.com) iter %d: %v", i, err)
		}
	}
	waitTimer := time.NewTimer(10 * time.Second)
	defer waitTimer.Stop()
	select {
	case err := <-readErrs:
		close(stopReads)
		<-readerDone
		t.Fatal(err)
	case <-readerDone:
		select {
		case err := <-readErrs:
			t.Fatal(err)
		default:
			t.Fatal("reader goroutine exited early without reaching 1200 reads")
		}
	case <-readTargetReached:
	case <-waitTimer.C:
		close(stopReads)
		<-readerDone
		t.Fatalf("timed out waiting for 1200 reads (completed %d)", readCount.Load())
	}
	close(stopReads)
	<-readerDone
	select {
	case err := <-readErrs:
		t.Fatal(err)
	default:
	}

	// 4. Remove x.com -> immediately restores tab counts (2, 1) and total 29.
	snapRemoved, err := ctrl.RemoveCustomBlockedSite(ctx, "x.com")
	if err != nil {
		t.Fatalf("RemoveCustomBlockedSite(x.com): %v", err)
	}
	if snapRemoved.BlockedSitesCount != wantBuiltIn || len(snapRemoved.CustomBlockedSites) != 0 {
		t.Fatalf("unexpected counts after remove: total=%d custom=%v", snapRemoved.BlockedSitesCount, snapRemoved.CustomBlockedSites)
	}
	if snapRemoved.VisibleTabs == nil || snapRemoved.HiddenTabs == nil || *snapRemoved.VisibleTabs != 2 || *snapRemoved.HiddenTabs != 1 {
		t.Fatalf("expected restored tab counts (2, 1), got (%v, %v)", snapRemoved.VisibleTabs, snapRemoved.HiddenTabs)
	}
}

func TestControllerCrossControllerConcurrentAddsAllSurvive(t *testing.T) {
	// P1-3 regression: 2 separate Controller instances sharing the same policy.yaml perform
	// 20 parallel AddCustomBlockedSite calls; advisory file lock ensures ALL 20 survive!
	stateDir := t.TempDir()
	ctrlA := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	defer ctrlA.Shutdown(context.Background())
	ctrlB := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	defer ctrlB.Shutdown(context.Background())

	const perController = 10
	var wg sync.WaitGroup
	errs := make(chan error, perController*2)
	for i := 0; i < perController; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			if _, err := ctrlA.AddCustomBlockedSite(context.Background(), fmt.Sprintf("ctrl-a-%02d.example.com", idx)); err != nil {
				errs <- err
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			if _, err := ctrlB.AddCustomBlockedSite(context.Background(), fmt.Sprintf("ctrl-b-%02d.example.com", idx)); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("cross-controller AddCustomBlockedSite failed: %v", err)
	}

	snap := ctrlA.Status(context.Background())
	if len(snap.CustomBlockedSites) != perController*2 {
		t.Fatalf("expected all %d concurrent cross-controller adds to survive, got %d (%v)",
			perController*2, len(snap.CustomBlockedSites), snap.CustomBlockedSites)
	}

	// External manual edit to policy.yaml is immediately reflected on Status() when idle.
	policyPath := filepath.Join(stateDir, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte("deny_domains:\n  - manual-edit.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snapManual := ctrlA.Status(context.Background())
	if !slices.Equal(snapManual.CustomBlockedSites, []string{"manual-edit.example.com"}) {
		t.Fatalf("expected manual external edit in idle Status, got %v", snapManual.CustomBlockedSites)
	}
}

func TestControllerExternalCLIPolicyGuardsReloadErrorsAndCaps(t *testing.T) {
	const ctrlToken = "ext-reload-token-pr25"
	extPID := os.Getpid() + 100001
	extStateDir := t.TempDir()
	localPolicyPath := filepath.Join(extStateDir, "policy.yaml")
	otherPolicyPath := filepath.Join(t.TempDir(), "other-policy.yaml")

	var (
		mu              sync.Mutex
		servedPolicy    string
		reloadStatus    = http.StatusOK
		customList      []string
		reloadHits      atomic.Int32
	)

	extMux := http.NewServeMux()
	extMux.HandleFunc("/control/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ctrlToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		polPath := servedPolicy
		curCustom := slices.Clone(customList)
		mu.Unlock()
		builtIn := policy.DefaultBlockedDomains()
		blocked := append(slices.Clone(builtIn), curCustom...)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":                 "0.2.0",
			"instance_id":             "ext-pr25",
			"pid":                     extPID,
			"listen_addr":             r.Host,
			"upstream_ws_url":         "ws://127.0.0.1:9222/devtools/browser/ext",
			"upstream_http_url":       "http://127.0.0.1:9222",
			"browser":                 "Chrome",
			"upstream_connected":      true,
			"locked":                  false,
			"mode":                    "ask_risky",
			"readonly":                false,
			"policy_path":             polPath,
			"blocked_domains":         blocked,
			"builtin_blocked_domains": builtIn,
			"custom_blocked_domains":  curCustom,
		})
	})
	extMux.HandleFunc("/control/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ctrlToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		reloadHits.Add(1)
		mu.Lock()
		st := reloadStatus
		mu.Unlock()
		if st != http.StatusOK {
			http.Error(w, "invalid policy", st)
			return
		}
		if cfg, err := policy.LoadConfigFileSafe(localPolicyPath); err == nil {
			mu.Lock()
			customList = slices.Clone(cfg.DenyDomains)
			mu.Unlock()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	extSrv := httptest.NewServer(extMux)
	defer extSrv.Close()

	if err := server.WriteState(extStateDir, server.RuntimeState{
		PID:          extPID,
		ListenAddr:   strings.TrimPrefix(extSrv.URL, "http://"),
		ControlToken: ctrlToken,
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	extCtrl := New(Options{
		StateDir:   extStateDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	defer extCtrl.Shutdown(context.Background())

	// 1. P1-4a: External CLI with EMPTY policy_path -> UI editing disabled and write rejected without creating policy.yaml.
	snapNoPolicy := extCtrl.Status(context.Background())
	if snapNoPolicy.Mode != ModeExternalCLI || snapNoPolicy.BlockedSitesEditable {
		t.Fatalf("expected external CLI without policy_path to have BlockedSitesEditable=false, got %+v", snapNoPolicy)
	}
	if _, err := extCtrl.AddCustomBlockedSite(context.Background(), "x.com"); err == nil {
		t.Fatal("expected AddCustomBlockedSite to fail when external CLI has no --policy")
	}
	if _, err := os.Stat(localPolicyPath); !os.IsNotExist(err) {
		t.Fatalf("expected local policy.yaml NOT to be written when external CLI has no --policy, err=%v", err)
	}

	// 2. P1-4b: External CLI with DIFFERENT policy_path -> UI editing disabled and write rejected without touching local file.
	mu.Lock()
	servedPolicy = otherPolicyPath
	mu.Unlock()
	snapOtherPolicy := extCtrl.Status(context.Background())
	if snapOtherPolicy.BlockedSitesEditable || !strings.Contains(snapOtherPolicy.BlockedSitesEditNote, "separate policy file") {
		t.Fatalf("expected separate policy_path to disable editing with clear note, got editable=%v note=%q",
			snapOtherPolicy.BlockedSitesEditable, snapOtherPolicy.BlockedSitesEditNote)
	}
	if _, err := extCtrl.AddCustomBlockedSite(context.Background(), "x.com"); err == nil {
		t.Fatal("expected AddCustomBlockedSite to fail when external CLI uses separate policy file")
	}

	// 3. P1-4c: Matching policy_path + HTTP 400 on /control/reload -> propagates explicit error distinguishing local save from failed reload!
	mu.Lock()
	servedPolicy = localPolicyPath
	reloadStatus = http.StatusBadRequest
	mu.Unlock()
	snapMatching := extCtrl.Status(context.Background())
	if !snapMatching.BlockedSitesEditable {
		t.Fatalf("expected matching policy_path to enable editing, got %+v", snapMatching)
	}
	_, errReloadFail := extCtrl.AddCustomBlockedSite(context.Background(), "ext-reload-fail.example.com")
	if errReloadFail == nil || !strings.Contains(errReloadFail.Error(), "Saved to your local policy file") || !strings.Contains(errReloadFail.Error(), "failed to reload") {
		t.Fatalf("expected explicit reload failure error distinguishing local save, got %v", errReloadFail)
	}

	// 4. Matching policy_path + HTTP 200 -> succeeds and refreshes live list cleanly!
	mu.Lock()
	reloadStatus = http.StatusOK
	mu.Unlock()
	afterOK, err := extCtrl.AddCustomBlockedSite(context.Background(), "ext-added.example.com")
	if err != nil {
		t.Fatalf("AddCustomBlockedSite with matching policy_path and 200 reload: %v", err)
	}
	if !slices.Contains(afterOK.CustomBlockedSites, "ext-added.example.com") {
		t.Fatalf("expected ext-added.example.com in refreshed custom list, got %v", afterOK.CustomBlockedSites)
	}

	// 5. P2-11: External CLI with 29 built-ins + 500 custom rules (including a 190-byte custom rule)
	//    MUST NOT truncate at 500 items OR truncate the 190-byte rule identity key to 160 bytes!
	longRule := strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + "." + strings.Repeat("c", 50) + ".example.com/team/settings/*"
	if len(longRule) <= 160 || len(longRule) > policy.MaxCustomBlockedSiteLength {
		t.Fatalf("unexpected test longRule length: %d", len(longRule))
	}
	manyCustom := make([]string, 0, policy.MaxCustomBlockedSitesCount)
	manyCustom = append(manyCustom, longRule)
	for i := 1; i < policy.MaxCustomBlockedSitesCount; i++ {
		manyCustom = append(manyCustom, fmt.Sprintf("bulk-%03d.example.com", i))
	}
	mu.Lock()
	customList = manyCustom
	mu.Unlock()
	snapMany := extCtrl.Status(context.Background())
	wantTotal := len(policy.DefaultDenyDomains) + policy.MaxCustomBlockedSitesCount
	if snapMany.BlockedSitesCount != wantTotal {
		t.Fatalf("expected external CLI BlockedSitesCount=%d (no 500 cap truncation), got %d", wantTotal, snapMany.BlockedSitesCount)
	}
	if !slices.Contains(snapMany.CustomBlockedSites, longRule) {
		t.Fatalf("expected full %d-byte custom rule preserved without 160-byte truncation", len(longRule))
	}

	// 6. R2 P1-2a: Fresh controller (NEVER called Status() yet) against an external CLI with empty policy_path
	//    MUST probe live before writing and reject cleanly without creating local policy.yaml!
	preStatusDir := t.TempDir()
	preStatusPolicy := filepath.Join(preStatusDir, "policy.yaml")
	mu.Lock()
	servedPolicy = ""
	customList = nil
	mu.Unlock()
	if err := server.WriteState(preStatusDir, server.RuntimeState{
		PID:          extPID,
		ListenAddr:   strings.TrimPrefix(extSrv.URL, "http://"),
		ControlToken: ctrlToken,
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	freshCtrl := New(Options{
		StateDir:   preStatusDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	defer freshCtrl.Shutdown(context.Background())
	if _, err := freshCtrl.AddCustomBlockedSite(context.Background(), "pre-status.example.com"); err == nil {
		t.Fatal("expected pre-Status AddCustomBlockedSite to reject when external CLI has no --policy")
	}
	if _, err := os.Stat(preStatusPolicy); !os.IsNotExist(err) {
		t.Fatalf("expected pre-Status AddCustomBlockedSite NOT to create policy.yaml, err=%v", err)
	}

	// 7. R2 P1-2b: External CLI initially matches local policy.yaml (Status says editable=true), then
	//    switches to a separate policy path BEFORE AddCustomBlockedSite -> fresh live probe MUST reject!
	mu.Lock()
	servedPolicy = preStatusPolicy
	mu.Unlock()
	sEditable := freshCtrl.Status(context.Background())
	if !sEditable.BlockedSitesEditable {
		t.Fatalf("expected editable=true when policy paths match, got %+v", sEditable)
	}
	mu.Lock()
	servedPolicy = otherPolicyPath
	mu.Unlock()
	if _, err := freshCtrl.AddCustomBlockedSite(context.Background(), "switched.example.com"); err == nil || !strings.Contains(err.Error(), "separate policy file") {
		t.Fatalf("expected AddCustomBlockedSite after mid-flight policy-path switch to reject, got %v", err)
	}
	if _, err := os.Stat(preStatusPolicy); !os.IsNotExist(err) {
		t.Fatalf("expected no local policy.yaml write after mid-flight policy-path switch, err=%v", err)
	}

	// 8. R2 P1-2c: External CLI returns HTTP 200 on /control/reload WITHOUT applying the updated rule ->
	//    post-reload verification MUST surface an explicit error!
	staleReloadMux := http.NewServeMux()
	staleReloadDir := t.TempDir()
	staleReloadPolicy := filepath.Join(staleReloadDir, "policy.yaml")
	staleReloadMux.HandleFunc("/control/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":                 "0.2.0",
			"instance_id":             "ext-stale-reload",
			"pid":                     extPID + 1,
			"listen_addr":             r.Host,
			"upstream_ws_url":         "ws://127.0.0.1:9222/devtools/browser/ext",
			"upstream_http_url":       "http://127.0.0.1:9222",
			"browser":                 "Chrome",
			"upstream_connected":      true,
			"policy_path":             staleReloadPolicy,
			"blocked_domains":         policy.DefaultBlockedDomains(),
			"builtin_blocked_domains": policy.DefaultBlockedDomains(),
			"custom_blocked_domains":  []string{},
		})
	})
	staleReloadMux.HandleFunc("/control/reload", func(w http.ResponseWriter, r *http.Request) {
		// Returns 200 OK without actually activating the rule in /control/status.
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	staleSrv := httptest.NewServer(staleReloadMux)
	defer staleSrv.Close()
	if err := server.WriteState(staleReloadDir, server.RuntimeState{
		PID:          extPID + 1,
		ListenAddr:   strings.TrimPrefix(staleSrv.URL, "http://"),
		ControlToken: ctrlToken,
		StartedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	staleCtrl := New(Options{
		StateDir:   staleReloadDir,
		ListenAddr: "127.0.0.1:0",
		Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
	})
	defer staleCtrl.Shutdown(context.Background())
	if _, err := staleCtrl.AddCustomBlockedSite(context.Background(), "unapplied.example.com"); err == nil || !strings.Contains(err.Error(), "did not activate") {
		t.Fatalf("expected post-reload verification error when external CLI ignores reload, got %v", err)
	}

	// 9. R4 P1-1: HTTP 503 on the 3rd (pre-reload) probe MUST fail closed with ZERO /control/reload requests
	//    (never falling back to cached editable status) across 3 consecutive runs!
	for run := 0; run < 3; run++ {
		dir503 := t.TempDir()
		pol503 := filepath.Join(dir503, "policy.yaml")
		var statusCalls atomic.Int32
		var reloadCalls atomic.Int32
		mux503 := http.NewServeMux()
		mux503.HandleFunc("/control/status", func(w http.ResponseWriter, r *http.Request) {
			n := statusCalls.Add(1)
			if n >= 3 {
				// Pre-reload probe fails with HTTP 503.
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":                 "0.2.0",
				"instance_id":             fmt.Sprintf("ext-503-%d", run),
				"pid":                     extPID + 10 + run,
				"listen_addr":             r.Host,
				"upstream_ws_url":         "ws://127.0.0.1:9222/devtools/browser/ext",
				"upstream_http_url":       "http://127.0.0.1:9222",
				"browser":                 "Chrome",
				"upstream_connected":      true,
				"policy_path":             pol503,
				"blocked_domains":         policy.DefaultBlockedDomains(),
				"builtin_blocked_domains": policy.DefaultBlockedDomains(),
				"custom_blocked_domains":  []string{},
			})
		})
		mux503.HandleFunc("/control/reload", func(w http.ResponseWriter, r *http.Request) {
			reloadCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		})
		srv503 := httptest.NewServer(mux503)
		if err := server.WriteState(dir503, server.RuntimeState{
			PID:          extPID + 10 + run,
			ListenAddr:   strings.TrimPrefix(srv503.URL, "http://"),
			ControlToken: ctrlToken,
			StartedAt:    time.Now().UTC(),
		}); err != nil {
			srv503.Close()
			t.Fatal(err)
		}
		ctrl503 := New(Options{
			StateDir:   dir503,
			ListenAddr: "127.0.0.1:0",
			Platform:   &fakePlatform{cap: platform.Capability{OS: "darwin"}},
		})
		_, err503 := ctrl503.AddCustomBlockedSite(context.Background(), fmt.Sprintf("fail503-%d.example.com", run))
		ctrl503.Shutdown(context.Background())
		srv503.Close()

		if err503 == nil || !strings.Contains(err503.Error(), "could not verify the running external CLI before reload") {
			t.Fatalf("run %d: expected fail-closed pre-reload verification error on HTTP 503, got %v", run, err503)
		}
		if reloadCalls.Load() != 0 {
			t.Fatalf("run %d: expected ZERO /control/reload requests when pre-reload probe returned HTTP 503, got %d", run, reloadCalls.Load())
		}
	}
}
