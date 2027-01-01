package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/policy"
)

type focusRaceUpstream struct {
	srv          *httptest.Server
	wsURL        string
	httpURL      string
	mu           sync.Mutex
	conn         *websocket.Conn
	targets      []TargetInfo
	activatedIDs []string
}

func newFocusRaceUpstream(t *testing.T, initial []TargetInfo) *focusRaceUpstream {
	t.Helper()
	u := &focusRaceUpstream{targets: append([]TargetInfo(nil), initial...)}
	mux := http.NewServeMux()
	mux.HandleFunc("/devtools/browser/race", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		u.mu.Lock()
		u.conn = conn
		u.mu.Unlock()
		for {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			var req Message
			if err := json.Unmarshal(data, &req); err != nil {
				continue
			}
			var result any = map[string]any{}
			switch req.Method {
			case "Target.getTargets":
				u.mu.Lock()
				infos := append([]TargetInfo(nil), u.targets...)
				u.mu.Unlock()
				result = map[string]any{"targetInfos": infos}
			case "Target.activateTarget":
				var params map[string]any
				_ = json.Unmarshal(req.Params, &params)
				tid, _ := params["targetId"].(string)
				u.mu.Lock()
				u.activatedIDs = append(u.activatedIDs, tid)
				u.mu.Unlock()
			}
			resBytes, _ := json.Marshal(result)
			respBytes, _ := json.Marshal(Message{ID: req.ID, Result: resBytes})
			if err := conn.Write(r.Context(), websocket.MessageText, respBytes); err != nil {
				return
			}
		}
	})
	u.srv = httptest.NewServer(mux)
	u.httpURL = u.srv.URL
	u.wsURL = "ws" + strings.TrimPrefix(u.srv.URL, "http") + "/devtools/browser/race"
	t.Cleanup(u.srv.Close)
	return u
}

func (u *focusRaceUpstream) sendTargetInfoChanged(t *testing.T, ti TargetInfo) {
	t.Helper()
	u.mu.Lock()
	conn := u.conn
	u.mu.Unlock()
	if conn == nil {
		t.Fatal("upstream conn not ready")
	}
	params, _ := json.Marshal(map[string]any{"targetInfo": ti})
	raw, _ := json.Marshal(Message{Method: "Target.targetInfoChanged", Params: params})
	if err := conn.Write(context.Background(), websocket.MessageText, raw); err != nil {
		t.Fatalf("write Target.targetInfoChanged: %v", err)
	}
}

func (u *focusRaceUpstream) activatedCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.activatedIDs)
}

func TestFocusVisibleTabRechecksPolicyNavigationAndGenAfterWriterLock(t *testing.T) {
	scenarios := []struct {
		name      string
		mutate    func(t *testing.T, prx *Proxy, up *focusRaceUpstream, eng *policy.Engine)
		wantErr   error
	}{
		{
			name: "policy reconciled to deny target while waiting for writer",
			mutate: func(t *testing.T, prx *Proxy, _ *focusRaceUpstream, eng *policy.Engine) {
				if err := eng.ApplyConfig(policy.Config{DenyDomains: []string{"docs.example.com"}}); err != nil {
					t.Fatalf("eng.ApplyConfig: %v", err)
				}
				prx.ReconcilePolicy()
			},
			wantErr: ErrNoVisibleTabs,
		},
		{
			name: "target navigated to protected bank while waiting for writer",
			mutate: func(t *testing.T, prx *Proxy, up *focusRaceUpstream, _ *policy.Engine) {
				up.sendTargetInfoChanged(t, TargetInfo{
					TargetID: "p-docs",
					Type:     "page",
					Title:    "Chase Bank",
					URL:      "https://secure.chase.com/dashboard",
				})
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					prx.mu.RLock()
					curURL := prx.targets["p-docs"].URL
					prx.mu.RUnlock()
					if curURL == "https://secure.chase.com/dashboard" {
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
				t.Fatal("timed out waiting for targetInfoChanged to update p-docs")
			},
			wantErr: ErrNoVisibleTabs,
		},
		{
			name: "upstream generation changed while waiting for writer",
			mutate: func(_ *testing.T, prx *Proxy, _ *focusRaceUpstream, _ *policy.Engine) {
				prx.mu.Lock()
				prx.upstreamGen++
				prx.mu.Unlock()
			},
			wantErr: ErrBrowserNotConnected,
		},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			up := newFocusRaceUpstream(t, []TargetInfo{
				{TargetID: "p-docs", Type: "page", Title: "Docs", URL: "https://docs.example.com/guide"},
			})
			eng, err := policy.NewEngine(policy.Config{}, false, "")
			if err != nil {
				t.Fatalf("policy.NewEngine: %v", err)
			}
			prx, err := New(Options{
				UpstreamWSURL:   up.wsURL,
				UpstreamHTTPURL: up.httpURL,
				BrowserName:     "chrome",
				NoFocus:         true,
				Policy:          eng,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if err := prx.Connect(context.Background()); err != nil {
				t.Fatalf("Connect: %v", err)
			}
			t.Cleanup(func() { _ = prx.Close() })

			reachedWriter := make(chan struct{})
			var reachedOnce sync.Once
			hook := func() {
				reachedOnce.Do(func() { close(reachedWriter) })
			}
			prx.testBeforeWriterLock.Store(&hook)
			prx.upstreamWriteMu.Lock()

			errCh := make(chan error, 1)
			go func() {
				_, ferr := prx.FocusVisibleTab(context.Background())
				errCh <- ferr
			}()

			select {
			case <-reachedWriter:
			case <-time.After(2 * time.Second):
				prx.upstreamWriteMu.Unlock()
				t.Fatal("timed out waiting for FocusVisibleTab to reach writer lock")
			}
			prx.testBeforeWriterLock.Store(nil)
			time.Sleep(15 * time.Millisecond)

			sc.mutate(t, prx, up, eng)
			prx.upstreamWriteMu.Unlock()

			select {
			case ferr := <-errCh:
				if !errors.Is(ferr, sc.wantErr) {
					t.Fatalf("FocusVisibleTab err = %v, want %v", ferr, sc.wantErr)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for FocusVisibleTab result")
			}
			if got := up.activatedCount(); got != 0 {
				t.Fatalf("Target.activateTarget leaked upstream during %q: count=%d, want 0", sc.name, got)
			}
		})
	}
}

func TestFocusVisibleTabHonorsContextDeadlineUnderWriterContention(t *testing.T) {
	up := newFocusRaceUpstream(t, []TargetInfo{
		{TargetID: "p-docs", Type: "page", Title: "Docs", URL: "https://docs.example.com/guide"},
	})
	eng, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	prx, err := New(Options{
		UpstreamWSURL:   up.wsURL,
		UpstreamHTTPURL: up.httpURL,
		BrowserName:     "chrome",
		NoFocus:         true,
		Policy:          eng,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := prx.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = prx.Close() })

	// Hold upstream writer for 250ms while calling FocusVisibleTab with a 60ms context deadline.
	prx.upstreamWriteMu.Lock()
	writerReleased := make(chan struct{})
	go func() {
		time.Sleep(250 * time.Millisecond)
		prx.upstreamWriteMu.Unlock()
		close(writerReleased)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, ferr := prx.FocusVisibleTab(ctx)
	elapsed := time.Since(start)

	if !errors.Is(ferr, context.DeadlineExceeded) {
		<-writerReleased
		t.Fatalf("FocusVisibleTab err = %v, want context.DeadlineExceeded", ferr)
	}
	if elapsed >= 180*time.Millisecond {
		<-writerReleased
		t.Fatalf("FocusVisibleTab waited %v for held writer instead of honoring 60ms deadline", elapsed)
	}

	<-writerReleased
	time.Sleep(20 * time.Millisecond)
	if got := up.activatedCount(); got != 0 {
		t.Fatalf("expired FocusVisibleTab still sent %d Target.activateTarget calls!", got)
	}
}

func TestFocusVisibleTabRescansWhenFirstThreeCandidatesDeniedDuringWriterWait(t *testing.T) {
	up := newFocusRaceUpstream(t, []TargetInfo{
		{TargetID: "p-a", Type: "page", Title: "A", URL: "https://a.test/page"},
		{TargetID: "p-b", Type: "page", Title: "B", URL: "https://b.test/page"},
		{TargetID: "p-c", Type: "page", Title: "C", URL: "https://c.test/page"},
		{TargetID: "p-d", Type: "page", Title: "D", URL: "https://d.test/page"},
	})
	eng, err := policy.NewEngine(policy.Config{}, false, "")
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	prx, err := New(Options{
		UpstreamWSURL:   up.wsURL,
		UpstreamHTTPURL: up.httpURL,
		BrowserName:     "chrome",
		NoFocus:         true,
		Policy:          eng,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := prx.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = prx.Close() })

	reachedWriter := make(chan struct{})
	var reachedOnce sync.Once
	hook := func() {
		reachedOnce.Do(func() { close(reachedWriter) })
	}
	prx.testBeforeWriterLock.Store(&hook)
	prx.upstreamWriteMu.Lock()

	type focusRes struct {
		summary VisibleTabSummary
		err     error
	}
	resCh := make(chan focusRes, 1)
	go func() {
		s, ferr := prx.FocusVisibleTab(context.Background())
		resCh <- focusRes{summary: s, err: ferr}
	}()

	select {
	case <-reachedWriter:
	case <-time.After(2 * time.Second):
		prx.upstreamWriteMu.Unlock()
		t.Fatal("timed out waiting for FocusVisibleTab to reach writer lock")
	}
	prx.testBeforeWriterLock.Store(nil)
	time.Sleep(15 * time.Millisecond)

	// Deny the first 3 candidates (a.test, b.test, c.test) while writer is held; d.test remains valid.
	if err := eng.ApplyConfig(policy.Config{
		DenyDomains: []string{"a.test", "b.test", "c.test"},
	}); err != nil {
		prx.upstreamWriteMu.Unlock()
		t.Fatalf("eng.ApplyConfig: %v", err)
	}
	prx.ReconcilePolicy()
	prx.upstreamWriteMu.Unlock()

	select {
	case got := <-resCh:
		if got.err != nil {
			t.Fatalf("FocusVisibleTab failed when d.test remained eligible: %v", got.err)
		}
		if got.summary.Host != "d.test" {
			t.Fatalf("FocusVisibleTab focused host %q, want %q", got.summary.Host, "d.test")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for FocusVisibleTab rescan result")
	}

	up.mu.Lock()
	ids := append([]string(nil), up.activatedIDs...)
	up.mu.Unlock()
	if len(ids) != 1 || ids[0] != "p-d" {
		t.Fatalf("Target.activateTarget calls = %v, want [p-d]", ids)
	}
}
