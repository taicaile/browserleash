//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type cdpMessage struct {
	ID        json.RawMessage `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *proxy.RPCError `json:"error,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Raw       string          `json:"-"`
}

type cdpClient struct {
	conn *websocket.Conn

	nextID atomic.Int64

	mu       sync.Mutex
	pending  map[int64]chan cdpMessage
	events   []cdpMessage
	recorded []string
	eventSig chan struct{}
	closedCh chan struct{}
	closeErr error
}

func dialCDP(t *testing.T, wsURL string) *cdpClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, resp, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("dial CDP %s (status=%d): %v", wsURL, status, err)
	}
	conn.SetReadLimit(proxy.MaxMessageSize)

	c := &cdpClient{
		conn:     conn,
		pending:  make(map[int64]chan cdpMessage),
		eventSig: make(chan struct{}, 1),
		closedCh: make(chan struct{}),
	}
	go c.readLoop()
	t.Cleanup(func() {
		_ = c.Close()
	})
	return c
}

func (c *cdpClient) readLoop() {
	defer close(c.closedCh)
	for {
		_, data, err := c.conn.Read(context.Background())
		if err != nil {
			c.mu.Lock()
			c.closeErr = err
			pending := c.pending
			c.pending = make(map[int64]chan cdpMessage)
			c.mu.Unlock()
			for _, ch := range pending {
				close(ch)
			}
			c.notifyEvents()
			return
		}

		rawStr := string(data)
		var msg cdpMessage
		if uErr := json.Unmarshal(data, &msg); uErr != nil {
			c.mu.Lock()
			c.recorded = append(c.recorded, rawStr)
			c.mu.Unlock()
			continue
		}
		msg.Raw = rawStr

		c.mu.Lock()
		c.recorded = append(c.recorded, rawStr)
		if len(msg.ID) > 0 && string(msg.ID) != "null" {
			var id int64
			if err := json.Unmarshal(msg.ID, &id); err == nil {
				if ch, ok := c.pending[id]; ok {
					delete(c.pending, id)
					c.mu.Unlock()
					ch <- msg
					continue
				}
			}
		}
		if msg.Method != "" {
			c.events = append(c.events, msg)
		}
		c.mu.Unlock()
		c.notifyEvents()
	}
}

func (c *cdpClient) notifyEvents() {
	select {
	case c.eventSig <- struct{}{}:
	default:
	}
}

func (c *cdpClient) Close() error {
	return c.conn.CloseNow()
}

func (c *cdpClient) Call(ctx context.Context, sessionID, method string, params any) (cdpMessage, error) {
	if params == nil {
		params = map[string]any{}
	}
	paramBytes, err := json.Marshal(params)
	if err != nil {
		return cdpMessage{}, err
	}

	id := c.nextID.Add(1)
	ch := make(chan cdpMessage, 1)

	c.mu.Lock()
	select {
	case <-c.closedCh:
		closeErr := c.closeErr
		c.mu.Unlock()
		if closeErr == nil {
			closeErr = errors.New("connection closed")
		}
		return cdpMessage{}, closeErr
	default:
		c.pending[id] = ch
	}
	c.mu.Unlock()

	payload, err := json.Marshal(struct {
		ID        int64           `json:"id"`
		Method    string          `json:"method"`
		Params    json.RawMessage `json:"params"`
		SessionID string          `json:"sessionId,omitempty"`
	}{
		ID:        id,
		Method:    method,
		Params:    paramBytes,
		SessionID: sessionID,
	})
	if err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return cdpMessage{}, err
	}

	if err := c.conn.Write(ctx, websocket.MessageText, payload); err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return cdpMessage{}, err
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			c.mu.Lock()
			closeErr := c.closeErr
			c.mu.Unlock()
			if closeErr == nil {
				closeErr = errors.New("connection closed while awaiting response")
			}
			return cdpMessage{}, closeErr
		}
		return resp, nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return cdpMessage{}, ctx.Err()
	}
}

func (c *cdpClient) MustCall(t *testing.T, sessionID, method string, params any) cdpMessage {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := c.Call(ctx, sessionID, method, params)
	if err != nil {
		t.Fatalf("CDP %s (session=%q) transport error: %v", method, sessionID, err)
	}
	if resp.Error != nil {
		t.Fatalf("CDP %s (session=%q) RPC error %d: %s", method, sessionID, resp.Error.Code, resp.Error.Message)
	}
	return resp
}

func (c *cdpClient) WaitEvent(ctx context.Context, match func(cdpMessage) bool) (cdpMessage, error) {
	checked := 0
	for {
		c.mu.Lock()
		for i := checked; i < len(c.events); i++ {
			ev := c.events[i]
			if match(ev) {
				c.mu.Unlock()
				return ev, nil
			}
		}
		checked = len(c.events)
		c.mu.Unlock()

		select {
		case <-c.eventSig:
		case <-c.closedCh:
			c.mu.Lock()
			for i := checked; i < len(c.events); i++ {
				ev := c.events[i]
				if match(ev) {
					c.mu.Unlock()
					return ev, nil
				}
			}
			closeErr := c.closeErr
			c.mu.Unlock()
			return cdpMessage{}, fmt.Errorf("connection closed before matching event: %v", closeErr)
		case <-ctx.Done():
			return cdpMessage{}, ctx.Err()
		}
	}
}

// WaitClosed waits until the WebSocket connection closes or ctx expires.
// It returns (closeErr, nil) when the socket actually closed, or (nil, ctx.Err())
// if ctx timed out or was cancelled while the socket remained open.
func (c *cdpClient) WaitClosed(ctx context.Context) (closeErr error, waitErr error) {
	select {
	case <-c.closedCh:
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.closeErr, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func mustWaitClosedWithStatus(t *testing.T, c *cdpClient, label string, timeout time.Duration, wantStatus websocket.StatusCode, wantReasonSubstr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	closeErr, waitErr := c.WaitClosed(ctx)
	cancel()
	if waitErr != nil {
		t.Fatalf("%s did not close before timeout/cancel: %v", label, waitErr)
	}
	if closeErr == nil {
		t.Fatalf("%s closed without WebSocket close error", label)
	}
	if errors.Is(closeErr, context.DeadlineExceeded) || errors.Is(closeErr, context.Canceled) {
		t.Fatalf("%s failed with context error instead of WebSocket close frame: %v", label, closeErr)
	}
	if got := websocket.CloseStatus(closeErr); got != wantStatus {
		t.Fatalf("%s close status = %v, want %v (err=%v)", label, got, wantStatus, closeErr)
	}
	if wantReasonSubstr != "" && !strings.Contains(closeErr.Error(), wantReasonSubstr) {
		t.Fatalf("%s close reason = %q, want substring %q", label, closeErr.Error(), wantReasonSubstr)
	}
}

func (c *cdpClient) EventsSnapshot() []cdpMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]cdpMessage, len(c.events))
	copy(out, c.events)
	return out
}

func (c *cdpClient) RecordedSnapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.recorded))
	copy(out, c.recorded)
	return out
}

type fixtureEnv struct {
	srvA               *httptest.Server
	srvB               *httptest.Server
	srvR               *httptest.Server
	originA            string
	originB            string
	originR            string
	hostPortA          string
	hostPortB          string
	hostPortR          string
	embeddedHits       atomic.Int64
	embeddedFollowHits atomic.Int64
	hopDeniedHits      atomic.Int64
	siblingHits        atomic.Int64
	pingHits           atomic.Int64
	pingSawPrivRoot    atomic.Bool
}

func startFixtures(t *testing.T) *fixtureEnv {
	t.Helper()
	env := &fixtureEnv{}

	// Denied origin B (no-doctype embedded iframe + HttpOnly Path=/ cookie).
	env.srvB = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		switch r.URL.Path {
		case "/embedded":
			env.embeddedHits.Add(1)
			if r.URL.Query().Get("follow") == "1" {
				env.embeddedFollowHits.Add(1)
			}
			http.SetCookie(w, &http.Cookie{
				Name:     "PRIVROOT",
				Value:    "synthRoot",
				Path:     "/",
				HttpOnly: true,
			})
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			// Intentionally omit <!DOCTYPE html> to trigger real Chromium QuirksMode Audits.issueAdded.
			_, _ = io.WriteString(w, `<html><head><title>Denied Embedded</title></head><body><h1>denied-iframe</h1><script>window.__denied = "leak123"; console.log("denied-iframe-leak123");</script></body></html>`)
		case "/secret":
			http.SetCookie(w, &http.Cookie{
				Name:     "PRIVROOT",
				Value:    "synthRoot",
				Path:     "/",
				HttpOnly: true,
			})
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!DOCTYPE html><html><head><title>Denied Secret</title></head><body><h1>denied-top-secret-leak123</h1></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(env.srvB.Close)

	// Read-only origin R.
	env.srvR = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case "/readonly":
			http.SetCookie(w, &http.Cookie{
				Name:  "RO_SESSION",
				Value: "readonly-secret",
				Path:  "/",
			})
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!DOCTYPE html><html><head><title>ReadOnly Origin</title></head><body><div id="ro">readonly-ok</div></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(env.srvR.Close)

	// Allowed origin A.
	env.srvA = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case "/parent":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprintf(w,
				`<!DOCTYPE html><html><head><title>Allowed Parent</title></head><body>`+
					`<div id="marker">parent-ok</div>`+
					`<iframe id="sib" src="%s/sibling"></iframe>`+
					`<iframe id="denied" src="%s/embedded?token=leak123"></iframe>`+
					`</body></html>`,
				env.srvA.URL, env.srvB.URL,
			)
		case "/sibling":
			env.siblingHits.Add(1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!DOCTYPE html><html><head><title>Allowed Sibling</title></head><body><div id="sib-marker">sibling-ok</div><script>window.__siblingLoaded = true;</script></body></html>`)
		case "/ping":
			env.pingHits.Add(1)
			if strings.Contains(r.Header.Get("Cookie"), "PRIVROOT=synthRoot") {
				env.pingSawPrivRoot.Store(true)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"ok":true,"query":%q}`, r.URL.RawQuery)
		case "/hop-denied":
			env.hopDeniedHits.Add(1)
			loc := env.srvB.URL + "/embedded?token=leak123"
			if step := r.URL.Query().Get("step"); step != "" {
				loc += "&step=" + url.QueryEscape(step)
			}
			if r.URL.Query().Get("follow") == "1" {
				loc += "&follow=1"
			}
			w.Header().Set("Location", loc)
			w.WriteHeader(http.StatusFound)
		case "/hop-ok":
			w.Header().Set("Location", env.srvA.URL+"/ping?ok=benign302")
			w.WriteHeader(http.StatusFound)
		case "/safe-nav":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!DOCTYPE html><html><head><title>Safe Nav Tab</title></head><body><div id="safe">safe-nav-ok</div></body></html>`)
		case "/bg-tab":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!DOCTYPE html><html><head><title>Background Tab</title></head><body><div id="bg">bg-ok</div></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(env.srvA.Close)

	env.originA = env.srvA.URL
	env.originB = env.srvB.URL
	env.originR = env.srvR.URL
	env.hostPortA = mustHostPort(t, env.originA)
	env.hostPortB = mustHostPort(t, env.originB)
	env.hostPortR = mustHostPort(t, env.originR)
	return env
}

func mustHostPort(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		t.Fatalf("parse fixture URL %q: %v", rawURL, err)
	}
	return u.Host
}

func resolveCDPProxyBin(t *testing.T) string {
	t.Helper()
	if envBin := strings.TrimSpace(os.Getenv("CDPPROXY_BIN")); envBin != "" {
		info, err := os.Stat(envBin)
		if err != nil {
			t.Fatalf("CDPPROXY_BIN=%q stat failed: %v", envBin, err)
		}
		if info.IsDir() {
			t.Fatalf("CDPPROXY_BIN=%q is a directory", envBin)
		}
		return envBin
	}

	root := findRepoRoot(t)
	binName := "cdpproxy"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	outPath := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-o", outPath, "./cmd/cdpproxy")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build ./cmd/cdpproxy failed: %v\n%s", err, string(out))
	}
	return outPath
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate go.mod from working directory")
		}
		dir = parent
	}
}

func findChromiumBinary(t *testing.T) string {
	t.Helper()
	if envChrome := strings.TrimSpace(os.Getenv("CDPPROXY_CHROME_BIN")); envChrome != "" {
		if _, err := os.Stat(envChrome); err != nil {
			t.Fatalf("CDPPROXY_CHROME_BIN=%q not found: %v", envChrome, err)
		}
		return envChrome
	}

	var pathLookups []string
	var fixedCandidates []string
	var globPatterns []string

	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "linux":
		pathLookups = []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"}
		fixedCandidates = []string{
			"/usr/bin/google-chrome",
			"/usr/bin/google-chrome-stable",
			"/usr/bin/chromium",
			"/usr/bin/chromium-browser",
		}
		if home != "" {
			globPatterns = []string{
				filepath.Join(home, ".cache", "ms-playwright", "chromium-*", "chrome-linux*", "chrome"),
				filepath.Join(home, ".cache", "ms-playwright", "chromium_headless_shell-*", "chrome-linux*", "headless_shell"),
			}
		}
	case "darwin":
		fixedCandidates = []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
		}
		if home != "" {
			globPatterns = []string{
				filepath.Join(home, "Library", "Caches", "ms-playwright", "chromium-*", "chrome-mac*", "Google Chrome for Testing.app", "Contents", "MacOS", "Google Chrome for Testing"),
				filepath.Join(home, "Library", "Caches", "ms-playwright", "chromium-*", "chrome-mac*", "Chromium.app", "Contents", "MacOS", "Chromium"),
				filepath.Join(home, "Library", "Caches", "ms-playwright", "chromium_headless_shell-*", "chrome-headless-shell-mac*", "chrome-headless-shell"),
			}
		}
	case "windows":
		pathLookups = []string{"chrome.exe", "msedge.exe"}
		for _, envKey := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
			if base := os.Getenv(envKey); base != "" {
				fixedCandidates = append(fixedCandidates,
					filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"),
					filepath.Join(base, "Chromium", "Application", "chrome.exe"),
				)
			}
		}
	}

	for _, name := range pathLookups {
		if p, err := exec.LookPath(name); err == nil && p != "" {
			return p
		}
	}
	for _, p := range fixedCandidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	for _, pattern := range globPatterns {
		matches, _ := filepath.Glob(pattern)
		sort.Sort(sort.Reverse(sort.StringSlice(matches)))
		for _, p := range matches {
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				return p
			}
		}
	}

	t.Fatalf("no Chrome/Chromium binary found for %s (install Chromium/Chrome or set CDPPROXY_CHROME_BIN)", runtime.GOOS)
	return ""
}

type runningChrome struct {
	cmd         *exec.Cmd
	waitCh      chan error
	httpBaseURL string
	wsURL       string
	stderr      *syncBuffer
}

func startHeadlessChromium(t *testing.T) *runningChrome {
	t.Helper()
	chromeBin := findChromiumBinary(t)
	userDataDir := t.TempDir()

	args := []string{
		"--headless=new",
		"--remote-debugging-port=0",
		"--user-data-dir=" + userDataDir,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-gpu",
		"--disable-dev-shm-usage",
	}
	if runtime.GOOS == "linux" {
		args = append(args, "--no-sandbox")
	}
	args = append(args, "about:blank")

	stderrBuf := &syncBuffer{}
	cmd := exec.Command(chromeBin, args...)
	configureProcessGroup(cmd)
	cmd.Stdout = stderrBuf
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("start headless chromium (%s): %v", chromeBin, err)
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	rc := &runningChrome{
		cmd:    cmd,
		waitCh: waitCh,
		stderr: stderrBuf,
	}

	t.Cleanup(func() {
		stopProcess(cmd, waitCh)
	})

	activePortPath := filepath.Join(userDataDir, "DevToolsActivePort")
	deadline := time.Now().Add(20 * time.Second)
	var port int
	var wsPath string
	for time.Now().Before(deadline) {
		select {
		case err := <-waitCh:
			t.Fatalf("headless chromium exited before writing DevToolsActivePort (%v)\nstderr:\n%s", err, stderrBuf.String())
		default:
		}
		if data, err := os.ReadFile(activePortPath); err == nil {
			if p, wp, pErr := discovery.ParseDevToolsActivePort(string(data)); pErr == nil {
				port = p
				wsPath = wp
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if port == 0 {
		t.Fatalf("timed out waiting for DevToolsActivePort in %s\nstderr:\n%s", userDataDir, stderrBuf.String())
	}

	rc.httpBaseURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	rc.wsURL = fmt.Sprintf("ws://127.0.0.1:%d%s", port, wsPath)

	// Wait until Chromium's /json/version endpoint responds cleanly.
	httpClient := &http.Client{Timeout: 2 * time.Second}
	ready := false
	for time.Now().Before(deadline) {
		select {
		case err := <-waitCh:
			t.Fatalf("headless chromium exited before /json/version became ready (%v)\nstderr:\n%s", err, stderrBuf.String())
		default:
		}
		resp, err := httpClient.Get(rc.httpBaseURL + "/json/version")
		if err == nil {
			var ver struct {
				WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
			}
			decErr := json.NewDecoder(resp.Body).Decode(&ver)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && decErr == nil {
				if strings.TrimSpace(ver.WebSocketDebuggerURL) != "" {
					rc.wsURL = strings.TrimSpace(ver.WebSocketDebuggerURL)
				}
				ready = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("timed out waiting for Chromium /json/version at %s\nstderr:\n%s", rc.httpBaseURL, stderrBuf.String())
	}

	return rc
}

type runningProxy struct {
	bin        string
	cmd        *exec.Cmd
	waitCh     chan error
	listenAddr string
	httpBase   string
	wsBase     string
	stateDir   string
	auditLog   string
	output     *syncBuffer
}

func startCDPProxy(t *testing.T, binPath, upstreamURL, policyPath string) *runningProxy {
	t.Helper()
	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	auditLog := filepath.Join(workDir, "audit.jsonl")

	outBuf := &syncBuffer{}
	cmd := exec.Command(binPath,
		"up",
		"--listen", "127.0.0.1:0",
		"--upstream", upstreamURL,
		"--policy", policyPath,
		"--audit-log", auditLog,
		"--state-dir", stateDir,
	)
	configureProcessGroup(cmd)
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("start cdpproxy up: %v", err)
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	t.Cleanup(func() {
		stopProcess(cmd, waitCh)
	})

	deadline := time.Now().Add(15 * time.Second)
	var st server.RuntimeState
	for time.Now().Before(deadline) {
		select {
		case err := <-waitCh:
			t.Fatalf("cdpproxy up exited early (%v)\noutput:\n%s", err, outBuf.String())
		default:
		}
		if readSt, err := server.ReadState(stateDir); err == nil && readSt.ListenAddr != "" {
			st = readSt
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st.ListenAddr == "" {
		t.Fatalf("timed out waiting for cdpproxy state.json in %s\noutput:\n%s", stateDir, outBuf.String())
	}

	httpBase := "http://" + st.ListenAddr
	httpClient := &http.Client{Timeout: 2 * time.Second}
	ready := false
	for time.Now().Before(deadline) {
		resp, err := httpClient.Get(httpBase + "/json/version")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("timed out waiting for cdpproxy /json/version at %s\noutput:\n%s", httpBase, outBuf.String())
	}

	return &runningProxy{
		bin:        binPath,
		cmd:        cmd,
		waitCh:     waitCh,
		listenAddr: st.ListenAddr,
		httpBase:   httpBase,
		wsBase:     "ws://" + st.ListenAddr,
		stateDir:   stateDir,
		auditLog:   auditLog,
		output:     outBuf,
	}
}

func (rp *runningProxy) runCLI(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, rp.bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cdpproxy %v failed: %v\noutput:\n%s\nproxy output:\n%s", args, err, string(out), rp.output.String())
	}
	return string(out)
}

type frameTreeNode struct {
	Frame struct {
		ID             string `json:"id"`
		ParentID       string `json:"parentId"`
		URL            string `json:"url"`
		SecurityOrigin string `json:"securityOrigin"`
	} `json:"frame"`
	ChildFrames []frameTreeNode `json:"childFrames"`
}

func collectFrameURLs(node frameTreeNode, out *[]string) {
	*out = append(*out, node.Frame.URL)
	for _, ch := range node.ChildFrames {
		collectFrameURLs(ch, out)
	}
}

func findFrameIDBySubstring(node frameTreeNode, substr string) string {
	if strings.Contains(node.Frame.URL, substr) {
		return node.Frame.ID
	}
	for _, ch := range node.ChildFrames {
		if id := findFrameIDBySubstring(ch, substr); id != "" {
			return id
		}
	}
	return ""
}

func extractJSONString(t *testing.T, raw json.RawMessage, key string) string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal object for key %q: %v (raw=%s)", key, err, string(raw))
	}
	v, ok := m[key]
	if !ok {
		t.Fatalf("missing key %q in %s", key, string(raw))
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		t.Fatalf("key %q is not string: %v (raw=%s)", key, err, string(raw))
	}
	return s
}

func evalString(t *testing.T, c *cdpClient, sessionID, expr string) string {
	t.Helper()
	resp := c.MustCall(t, sessionID, "Runtime.evaluate", map[string]any{
		"expression":    expr,
		"awaitPromise":  true,
		"returnByValue": true,
	})
	var parsed struct {
		Result struct {
			Type  string `json:"type"`
			Value any    `json:"value"`
		} `json:"result"`
		ExceptionDetails any `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(resp.Result, &parsed); err != nil {
		t.Fatalf("decode Runtime.evaluate result: %v (raw=%s)", err, string(resp.Result))
	}
	if parsed.ExceptionDetails != nil {
		t.Fatalf("Runtime.evaluate(%q) threw exception: %s", expr, string(resp.Result))
	}
	if parsed.Result.Value == nil {
		return ""
	}
	return fmt.Sprint(parsed.Result.Value)
}

func assertNoForbiddenSubstrings(t *testing.T, label string, haystack string, forbidden []string) {
	t.Helper()
	for _, secret := range forbidden {
		if secret == "" {
			continue
		}
		if strings.Contains(haystack, secret) {
			for _, line := range strings.Split(haystack, "\n") {
				if strings.Contains(line, secret) {
					t.Errorf("%s leaked forbidden substring %q in frame: %s", label, secret, line)
					break
				}
			}
		}
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

func httpGetJSON(t *testing.T, urlStr string, headers map[string]string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, urlStr, nil)
	if err != nil {
		t.Fatalf("new request %s: %v", urlStr, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", urlStr, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s: %v", urlStr, err)
	}
	return resp.StatusCode, body
}

func TestChromiumE2E(t *testing.T) {
	// 1. Start dynamic loopback HTTP fixtures (127.0.0.1:0).
	fx := startFixtures(t)

	// 2. Write policy YAML referencing dynamic fixture ports.
	policyYAML := fmt.Sprintf(`use_default_deny_domains: true
deny_domains:
  - "%s"
readonly_domains:
  - "%s"
`, fx.hostPortB, fx.hostPortR)
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(policyYAML), 0o600); err != nil {
		t.Fatalf("write policy.yaml: %v", err)
	}

	// 3. Build/locate cdpproxy binary and launch REAL Headless Chromium.
	binPath := resolveCDPProxyBin(t)
	chrome := startHeadlessChromium(t)

	// 4. Seed real browser tabs directly in Chromium before attaching CDPProxy:
	//    - Allowed parent tab (A/parent embedding A/sibling + no-doctype B/embedded)
	//    - Denied top-level tab (B/secret)
	//    - Read-only tab (R/readonly)
	rawChrome := dialCDP(t, chrome.wsURL)

	createTab := func(targetURL string) string {
		resp := rawChrome.MustCall(t, "", "Target.createTarget", map[string]any{"url": targetURL})
		return extractJSONString(t, resp.Result, "targetId")
	}

	parentTargetID := createTab(fx.originA + "/parent")
	deniedTargetID := createTab(fx.originB + "/secret")
	readonlyTargetID := createTab(fx.originR + "/readonly")

	// Wait until real Chromium has actually loaded both the allowed sibling iframe and
	// the denied no-doctype child iframe (setting HttpOnly Path=/ cookie PRIVROOT=synthRoot),
	// and discover the exact real denied child frameId from raw upstream Chrome.
	waitForCondition(t, 15*time.Second, "parent iframes loaded by Chromium", func() bool {
		return fx.siblingHits.Load() >= 1 && fx.embeddedHits.Load() >= 1
	})

	rawAttach := rawChrome.MustCall(t, "", "Target.attachToTarget", map[string]any{
		"targetId": parentTargetID,
		"flatten":  true,
	})
	rawParentSession := extractJSONString(t, rawAttach.Result, "sessionId")

	var deniedFrameID string
	var siblingFrameID string
	waitForCondition(t, 15*time.Second, "raw Chrome frameTree contains both sibling and denied iframes", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ftResp, err := rawChrome.Call(ctx, rawParentSession, "Page.getFrameTree", map[string]any{})
		if err != nil || ftResp.Error != nil {
			return false
		}
		var parsed struct {
			FrameTree frameTreeNode `json:"frameTree"`
		}
		if err := json.Unmarshal(ftResp.Result, &parsed); err != nil {
			return false
		}
		siblingFrameID = findFrameIDBySubstring(parsed.FrameTree, "/sibling")
		deniedFrameID = findFrameIDBySubstring(parsed.FrameTree, "/embedded")
		return siblingFrameID != "" && deniedFrameID != ""
	})

	// Also confirm via raw upstream Chrome that the no-doctype denied iframe actually
	// emits a real Audits.issueAdded event upstream (proving CDPProxy actively suppresses it).
	rawChrome.MustCall(t, rawParentSession, "Audits.enable", map[string]any{})
	auditCtx, auditCancel := context.WithTimeout(context.Background(), 10*time.Second)
	_, rawAuditErr := rawChrome.WaitEvent(auditCtx, func(ev cdpMessage) bool {
		return ev.SessionID == rawParentSession &&
			ev.Method == "Audits.issueAdded" &&
			(strings.Contains(ev.Raw, deniedFrameID) || strings.Contains(ev.Raw, "/embedded"))
	})
	auditCancel()
	if rawAuditErr != nil {
		t.Fatalf("expected raw Chromium to emit Audits.issueAdded for no-doctype denied iframe: %v", rawAuditErr)
	}
	rawChrome.MustCall(t, "", "Target.detachFromTarget", map[string]any{"sessionId": rawParentSession})

	// Confirm denied tab and read-only tab URLs have committed in Chromium before starting proxy.
	waitForCondition(t, 15*time.Second, "denied and readonly tabs committed", func() bool {
		status, body := httpGetJSON(t, chrome.httpBaseURL+"/json/list", nil)
		if status != http.StatusOK {
			return false
		}
		s := string(body)
		return strings.Contains(s, fx.originA+"/parent") &&
			strings.Contains(s, fx.originB+"/secret") &&
			strings.Contains(s, fx.originR+"/readonly")
	})

	// 5. Launch the REAL compiled cdpproxy binary connected to Headless Chromium.
	rp := startCDPProxy(t, binPath, chrome.httpBaseURL, policyPath)

	// -------------------------------------------------------------------------
	// 1. HTTP hardening & discovery
	// -------------------------------------------------------------------------
	t.Run("HTTP_Hardening_And_Discovery", func(t *testing.T) {
		expectedWS := rp.wsBase + "/devtools/browser"

		for _, path := range []string{"/json/version", "/json/version/"} {
			status, body := httpGetJSON(t, rp.httpBase+path, nil)
			if status != http.StatusOK {
				t.Fatalf("GET %s returned %d: %s", path, status, string(body))
			}
			var ver map[string]any
			if err := json.Unmarshal(body, &ver); err != nil {
				t.Fatalf("GET %s invalid JSON: %v", path, err)
			}
			if got := ver["webSocketDebuggerUrl"]; got != expectedWS {
				t.Fatalf("GET %s webSocketDebuggerUrl = %v, want %q", path, got, expectedWS)
			}
			if browserStr, _ := ver["Browser"].(string); !strings.Contains(strings.ToLower(browserStr), "chrom") {
				t.Fatalf("GET %s unexpected Browser header %q", path, browserStr)
			}
		}

		// GET /json/list must include allowed parent + read-only tab, and hide denied tab.
		status, body := httpGetJSON(t, rp.httpBase+"/json/list", nil)
		if status != http.StatusOK {
			t.Fatalf("GET /json/list returned %d: %s", status, string(body))
		}
		var list []map[string]any
		if err := json.Unmarshal(body, &list); err != nil {
			t.Fatalf("GET /json/list invalid JSON: %v", err)
		}
		var sawParent, sawReadonly bool
		for _, item := range list {
			id, _ := item["id"].(string)
			u, _ := item["url"].(string)
			ws, _ := item["webSocketDebuggerUrl"].(string)
			if id == deniedTargetID || strings.Contains(u, fx.hostPortB) {
				t.Fatalf("GET /json/list leaked denied target: %v", item)
			}
			if id == parentTargetID {
				sawParent = true
				wantPageWS := rp.wsBase + "/devtools/page/" + parentTargetID
				if ws != wantPageWS {
					t.Fatalf("GET /json/list parent webSocketDebuggerUrl = %q, want %q", ws, wantPageWS)
				}
			}
			if id == readonlyTargetID {
				sawReadonly = true
			}
		}
		if !sawParent {
			t.Fatalf("GET /json/list missing allowed parent target %s (body=%s)", parentTargetID, string(body))
		}
		if !sawReadonly {
			t.Fatalf("GET /json/list missing read-only target %s (body=%s)", readonlyTargetID, string(body))
		}

		// Cross-origin Origin header MUST be rejected with 403 Forbidden.
		status, _ = httpGetJSON(t, rp.httpBase+"/json/version", map[string]string{
			"Origin": "https://evil.example",
		})
		if status != http.StatusForbidden {
			t.Fatalf("GET /json/version with Origin returned %d, want 403", status)
		}
	})

	// -------------------------------------------------------------------------
	// 2. Multi-agent concurrent multiplexing on 1 upstream
	// -------------------------------------------------------------------------
	t.Run("MultiAgent_Concurrent_Multiplexing", func(t *testing.T) {
		client1 := dialCDP(t, rp.wsBase+"/devtools/browser")
		client2 := dialCDP(t, rp.wsBase+"/devtools/browser")

		// Client 1 uses browser-level Target.setAutoAttach (virtualized per client).
		client1.MustCall(t, "", "Target.setAutoAttach", map[string]any{
			"autoAttach":             true,
			"waitForDebuggerOnStart": false,
			"flatten":                true,
		})
		attachCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		ev1, err := client1.WaitEvent(attachCtx, func(ev cdpMessage) bool {
			if ev.Method != "Target.attachedToTarget" {
				return false
			}
			var p struct {
				SessionID  string           `json:"sessionId"`
				TargetInfo proxy.TargetInfo `json:"targetInfo"`
			}
			return json.Unmarshal(ev.Params, &p) == nil && p.TargetInfo.TargetID == parentTargetID && p.SessionID != ""
		})
		cancel()
		if err != nil {
			t.Fatalf("client1 did not receive Target.attachedToTarget for parent tab: %v", err)
		}
		session1 := extractJSONString(t, ev1.Params, "sessionId")

		// Ensure client1 never got auto-attached to the denied target.
		for _, ev := range client1.EventsSnapshot() {
			if strings.Contains(ev.Raw, deniedTargetID) || strings.Contains(ev.Raw, fx.hostPortB) {
				t.Fatalf("client1 auto-attach leaked denied target: %s", ev.Raw)
			}
		}

		// Client 2 explicitly attaches to the same allowed parent tab with flatten: true.
		attach2 := client2.MustCall(t, "", "Target.attachToTarget", map[string]any{
			"targetId": parentTargetID,
			"flatten":  true,
		})
		session2 := extractJSONString(t, attach2.Result, "sessionId")

		if session1 == "" || session2 == "" || session1 == session2 {
			t.Fatalf("expected distinct non-empty sessionIds, got session1=%q session2=%q", session1, session2)
		}

		// Confirm single-upstream multiplexing explicitly via status --json while both clients
		// hold active sessions on the shared upstream Chromium browser WebSocket.
		type muxStatus struct {
			UpstreamWSURL     string `json:"upstream_ws_url"`
			UpstreamConnected bool   `json:"upstream_connected"`
			ActiveClients     int    `json:"active_clients"`
			ActiveSessions    int    `json:"active_sessions"`
			StartedAt         string `json:"started_at"`
		}
		readMuxStatus := func() muxStatus {
			out := rp.runCLI(t, "status", "--state-dir", rp.stateDir, "--json")
			var st muxStatus
			if err := json.Unmarshal([]byte(out), &st); err != nil {
				t.Fatalf("decode status --json: %v\noutput:\n%s", err, out)
			}
			return st
		}
		stMuxBefore := readMuxStatus()
		if !stMuxBefore.UpstreamConnected {
			t.Fatalf("status during multiplexing: upstream_connected=false, want true")
		}
		if stMuxBefore.UpstreamWSURL != chrome.wsURL {
			t.Fatalf("status upstream_ws_url = %q, want single upstream %q", stMuxBefore.UpstreamWSURL, chrome.wsURL)
		}
		if stMuxBefore.ActiveClients < 2 || stMuxBefore.ActiveSessions < 2 {
			t.Fatalf("expected >=2 active clients & sessions over 1 upstream, got clients=%d sessions=%d", stMuxBefore.ActiveClients, stMuxBefore.ActiveSessions)
		}

		// Verify strict session isolation across clients sharing the single upstream connection:
		// client2 must NOT be able to invoke commands on client1's sessionId.
		isoCtx, cancelIso := context.WithTimeout(context.Background(), 5*time.Second)
		isoResp, err := client2.Call(isoCtx, session1, "Runtime.evaluate", map[string]any{
			"expression":    `1 + 1`,
			"returnByValue": true,
		})
		cancelIso()
		if err != nil {
			t.Fatalf("cross-session isolation check transport error: %v", err)
		}
		if isoResp.Error == nil || isoResp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("client2 using client1's sessionId returned %+v, want error code %d", isoResp.Error, proxy.ErrCodePolicyBlocked)
		}

		// Both clients concurrently read the allowed parent page over ONE shared upstream.
		var wg sync.WaitGroup
		results := make([]string, 2)
		errs := make([]error, 2)
		runConcurrentRead := func(idx int, c *cdpClient, sid string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			resp, err := c.Call(ctx, sid, "Runtime.evaluate", map[string]any{
				"expression":    `document.getElementById("marker").textContent`,
				"returnByValue": true,
			})
			if err != nil {
				errs[idx] = err
				return
			}
			if resp.Error != nil {
				errs[idx] = fmt.Errorf("RPC error %d: %s", resp.Error.Code, resp.Error.Message)
				return
			}
			var parsed struct {
				Result struct {
					Value string `json:"value"`
				} `json:"result"`
			}
			if err := json.Unmarshal(resp.Result, &parsed); err != nil {
				errs[idx] = err
				return
			}
			results[idx] = parsed.Result.Value
		}
		wg.Add(2)
		go runConcurrentRead(0, client1, session1)
		go runConcurrentRead(1, client2, session2)
		wg.Wait()
		for i := 0; i < 2; i++ {
			if errs[i] != nil {
				t.Fatalf("concurrent client %d read failed: %v", i+1, errs[i])
			}
			if results[i] != "parent-ok" {
				t.Fatalf("concurrent client %d marker = %q, want %q", i+1, results[i], "parent-ok")
			}
		}

		// Browser.close MUST be intercepted locally ({}) without closing real Chromium.
		closeResp := client1.MustCall(t, "", "Browser.close", map[string]any{})
		if strings.TrimSpace(string(closeResp.Result)) != "{}" {
			t.Fatalf("Browser.close result = %s, want {}", string(closeResp.Result))
		}
		// Verify real Chromium is still alive and client2 still works.
		status, _ := httpGetJSON(t, chrome.httpBaseURL+"/json/version", nil)
		if status != http.StatusOK {
			t.Fatalf("real Chromium died after Browser.close (status=%d)", status)
		}
		if got := evalString(t, client2, session2, `document.getElementById("marker").textContent`); got != "parent-ok" {
			t.Fatalf("client2 read after Browser.close = %q, want parent-ok", got)
		}
		stMuxAfter := readMuxStatus()
		if !stMuxAfter.UpstreamConnected || stMuxAfter.UpstreamWSURL != chrome.wsURL || stMuxAfter.StartedAt != stMuxBefore.StartedAt {
			t.Fatalf("upstream changed after concurrent reads + Browser.close: before=%+v after=%+v", stMuxBefore, stMuxAfter)
		}

		// --no-focus: activate parentTargetID directly in Chromium so it is the foreground tab,
		// then verify Target.createTarget creates a background tab without stealing focus and
		// Page.bringToFront is intercepted locally without activating the background tab.
		rawChrome.MustCall(t, "", "Target.activateTarget", map[string]any{"targetId": parentTargetID})
		waitForCondition(t, 5*time.Second, "parent tab becomes visible", func() bool {
			return evalString(t, client1, session1, `document.visibilityState`) == "visible"
		})

		bgCreate := client2.MustCall(t, "", "Target.createTarget", map[string]any{
			"url": fx.originA + "/bg-tab",
		})
		bgTargetID := extractJSONString(t, bgCreate.Result, "targetId")
		if bgTargetID == "" {
			t.Fatalf("Target.createTarget returned empty targetId")
		}
		waitForCondition(t, 10*time.Second, "bg-tab committed", func() bool {
			status, body := httpGetJSON(t, rp.httpBase+"/json/list", nil)
			return status == http.StatusOK && strings.Contains(string(body), bgTargetID) && strings.Contains(string(body), "/bg-tab")
		})
		bgAttach := client2.MustCall(t, "", "Target.attachToTarget", map[string]any{
			"targetId": bgTargetID,
			"flatten":  true,
		})
		bgSID := extractJSONString(t, bgAttach.Result, "sessionId")

		if got := evalString(t, client1, session1, `document.visibilityState`); got != "visible" {
			t.Fatalf("parent visibilityState after background Target.createTarget = %q, want visible", got)
		}
		if got := evalString(t, client2, bgSID, `document.visibilityState`); got != "hidden" {
			t.Fatalf("bg-tab visibilityState after Target.createTarget = %q, want hidden", got)
		}

		btfResp := client2.MustCall(t, bgSID, "Page.bringToFront", map[string]any{})
		if strings.TrimSpace(string(btfResp.Result)) != "{}" {
			t.Fatalf("Page.bringToFront result = %s, want {}", string(btfResp.Result))
		}
		if got := evalString(t, client2, bgSID, `document.visibilityState`); got != "hidden" {
			t.Fatalf("bg-tab visibilityState after intercepted Page.bringToFront = %q, want hidden", got)
		}
		// Clean up the temporary background tab so subsequent tests stay tidy.
		client2.MustCall(t, "", "Target.closeTarget", map[string]any{"targetId": bgTargetID})
	})

	// -------------------------------------------------------------------------
	// 3. Policy guardrails & PR #2 zero-leak security against real Chromium
	// -------------------------------------------------------------------------
	forbiddenLeaks := []string{
		fx.hostPortB,
		"/embedded",
		"leak123",
		"PRIVROOT",
		"synthRoot",
		deniedFrameID,
	}

	verifyParentSessionSecurity := func(t *testing.T, mode string) {
		t.Helper()
		var c *cdpClient
		var sid string

		switch mode {
		case "flattened":
			c = dialCDP(t, rp.wsBase+"/devtools/browser")
			attach := c.MustCall(t, "", "Target.attachToTarget", map[string]any{
				"targetId": parentTargetID,
				"flatten":  true,
			})
			sid = extractJSONString(t, attach.Result, "sessionId")
		case "pinned":
			c = dialCDP(t, rp.wsBase+"/devtools/page/"+parentTargetID)
			sid = ""
		default:
			t.Fatalf("unknown mode %q", mode)
		}

		// Enable Page, Runtime, Audits, and Network domains on the already-loaded parent page.
		c.MustCall(t, sid, "Page.enable", map[string]any{})
		c.MustCall(t, sid, "Runtime.enable", map[string]any{})
		c.MustCall(t, sid, "Audits.enable", map[string]any{})
		c.MustCall(t, sid, "Network.enable", map[string]any{})

		// 3a. Allowed parent stays alive & readable.
		if got := evalString(t, c, sid, `document.getElementById("marker").textContent`); got != "parent-ok" {
			t.Fatalf("[%s] parent marker = %q, want parent-ok", mode, got)
		}

		// 3b. Page.getFrameTree includes parent & allowed sibling, ZERO B / /embedded / leak123 / deniedFrameID.
		ftResp := c.MustCall(t, sid, "Page.getFrameTree", map[string]any{})
		assertNoForbiddenSubstrings(t, mode+" Page.getFrameTree", string(ftResp.Result), forbiddenLeaks)
		var ftParsed struct {
			FrameTree frameTreeNode `json:"frameTree"`
		}
		if err := json.Unmarshal(ftResp.Result, &ftParsed); err != nil {
			t.Fatalf("[%s] decode Page.getFrameTree: %v", mode, err)
		}
		var frameURLs []string
		collectFrameURLs(ftParsed.FrameTree, &frameURLs)
		var sawParentURL, sawSiblingURL bool
		for _, u := range frameURLs {
			if strings.Contains(u, "/parent") {
				sawParentURL = true
			}
			if strings.Contains(u, "/sibling") {
				sawSiblingURL = true
			}
		}
		if !sawParentURL || !sawSiblingURL {
			t.Fatalf("[%s] Page.getFrameTree missing expected allowed frames: %v", mode, frameURLs)
		}

		// 3c. Runtime.executionContextCreated includes allowed parent & sibling, ZERO denied child origin.
		waitCtx, cancelWait := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := c.WaitEvent(waitCtx, func(ev cdpMessage) bool {
			if ev.Method != "Runtime.executionContextCreated" {
				return false
			}
			var p struct {
				Context struct {
					Origin  string `json:"origin"`
					AuxData struct {
						FrameID string `json:"frameId"`
					} `json:"auxData"`
				} `json:"context"`
			}
			return json.Unmarshal(ev.Params, &p) == nil &&
				p.Context.Origin == fx.originA &&
				p.Context.AuxData.FrameID == siblingFrameID
		})
		cancelWait()
		if err != nil {
			t.Fatalf("[%s] missing Runtime.executionContextCreated for allowed sibling frame %s: %v", mode, siblingFrameID, err)
		}
		var sawParentCtx bool
		for _, ev := range c.EventsSnapshot() {
			if ev.Method != "Runtime.executionContextCreated" {
				continue
			}
			assertNoForbiddenSubstrings(t, mode+" Runtime.executionContextCreated", ev.Raw, forbiddenLeaks)
			if strings.Contains(ev.Raw, fx.originA) && strings.Contains(ev.Raw, ftParsed.FrameTree.Frame.ID) {
				sawParentCtx = true
			}
		}
		if !sawParentCtx {
			t.Fatalf("[%s] missing Runtime.executionContextCreated for allowed parent frame", mode)
		}

		// 3d. Audits.issueAdded contains ZERO denied child URL / frameId (from no-doctype iframe).
		for _, ev := range c.EventsSnapshot() {
			if ev.Method == "Audits.issueAdded" {
				assertNoForbiddenSubstrings(t, mode+" Audits.issueAdded", ev.Raw, forbiddenLeaks)
			}
		}

		// 3e. Subsequent fetch(A/ping) after denied port set Path=/; HttpOnly cookie:
		//     Chromium sends PRIVROOT=synthRoot to A/ping, AND CDPProxy MUST strip it from
		//     Network.requestWillBeSentExtraInfo (headers.Cookie / associatedCookies / headersText).
		fx.pingSawPrivRoot.Store(false)
		pingStep := fmt.Sprintf("cookie-%s", mode)
		_ = evalString(t, c, sid, fmt.Sprintf(`fetch("/ping?step=%s").then(r => r.text())`, pingStep))
		if !fx.pingSawPrivRoot.Load() {
			t.Fatalf("[%s] expected real Chromium to attach cross-port PRIVROOT=synthRoot cookie to A/ping", mode)
		}

		reqCtx, cancelReq := context.WithTimeout(context.Background(), 10*time.Second)
		pingReqEv, err := c.WaitEvent(reqCtx, func(ev cdpMessage) bool {
			return ev.Method == "Network.requestWillBeSent" && strings.Contains(ev.Raw, pingStep)
		})
		cancelReq()
		if err != nil {
			t.Fatalf("[%s] did not observe Network.requestWillBeSent for /ping?step=%s: %v", mode, pingStep, err)
		}
		pingReqID := extractJSONString(t, pingReqEv.Params, "requestId")

		extraCtx, cancelExtra := context.WithTimeout(context.Background(), 10*time.Second)
		pingExtraEv, err := c.WaitEvent(extraCtx, func(ev cdpMessage) bool {
			return ev.Method == "Network.requestWillBeSentExtraInfo" &&
				extractJSONString(t, ev.Params, "requestId") == pingReqID
		})
		cancelExtra()
		if err != nil {
			t.Fatalf("[%s] did not observe Network.requestWillBeSentExtraInfo for /ping requestId=%s: %v", mode, pingReqID, err)
		}
		assertNoForbiddenSubstrings(t, mode+" Network.requestWillBeSentExtraInfo", pingExtraEv.Raw, forbiddenLeaks)
		var extraParsed struct {
			Headers           map[string]any    `json:"headers"`
			HeadersText       string            `json:"headersText"`
			AssociatedCookies []json.RawMessage `json:"associatedCookies"`
		}
		if err := json.Unmarshal(pingExtraEv.Params, &extraParsed); err != nil {
			t.Fatalf("[%s] decode Network.requestWillBeSentExtraInfo: %v", mode, err)
		}
		for hk := range extraParsed.Headers {
			if strings.EqualFold(hk, "cookie") {
				t.Fatalf("[%s] Network.requestWillBeSentExtraInfo retained Cookie header: %v", mode, extraParsed.Headers)
			}
		}
		if extraParsed.HeadersText != "" {
			t.Fatalf("[%s] Network.requestWillBeSentExtraInfo retained headersText: %q", mode, extraParsed.HeadersText)
		}

		// 3f. 302 /hop-denied -> B/embedded?token=leak123 yields ZERO denied destination URL/leak123
		//     in Network.responseReceivedExtraInfo, while benign 302 /hop-ok -> A/ping?ok=benign302 is preserved.
		//     To prevent false passes (e.g. if /hop-denied were blocked or never executed), we first prove
		//     BOTH that the HTTP fixture counters incremented for /hop-denied and redirected /embedded AND
		//     that a raw direct-CDP inspector on Chromium observed the 302 Network.responseReceivedExtraInfo
		//     carrying the denied Location header correlated with the exact request.
		rawObsAttach := rawChrome.MustCall(t, "", "Target.attachToTarget", map[string]any{
			"targetId": parentTargetID,
			"flatten":  true,
		})
		rawObsSID := extractJSONString(t, rawObsAttach.Result, "sessionId")
		defer func() {
			rawChrome.MustCall(t, "", "Target.detachFromTarget", map[string]any{"sessionId": rawObsSID})
		}()
		rawChrome.MustCall(t, rawObsSID, "Network.enable", map[string]any{})

		hopDeniedBefore := fx.hopDeniedHits.Load()
		embeddedBefore := fx.embeddedHits.Load()
		embeddedFollowBefore := fx.embeddedFollowHits.Load()
		manualStep := fmt.Sprintf("hop-manual-%s", mode)
		followStep := fmt.Sprintf("hop-follow-%s", mode)

		_ = evalString(t, c, sid, fmt.Sprintf(`fetch("/hop-denied?step=%s", {redirect: "manual"}).then(() => "done").catch(() => "err")`, manualStep))
		_ = evalString(t, c, sid, fmt.Sprintf(`fetch("/hop-denied?step=%s&follow=1", {mode: "no-cors", redirect: "follow"}).then(() => "done").catch(() => "err")`, followStep))

		if got := fx.hopDeniedHits.Load(); got < hopDeniedBefore+2 {
			t.Fatalf("[%s] expected /hop-denied fixture hits to increment by >=2 (before=%d after=%d)", mode, hopDeniedBefore, got)
		}
		if got := fx.embeddedFollowHits.Load(); got < embeddedFollowBefore+1 {
			t.Fatalf("[%s] expected redirected /embedded follow hits to increment by >=1 (before=%d after=%d)", mode, embeddedFollowBefore, got)
		}
		if got := fx.embeddedHits.Load(); got < embeddedBefore+1 {
			t.Fatalf("[%s] expected /embedded total hits to increment by >=1 (before=%d after=%d)", mode, embeddedBefore, got)
		}

		// Correlate the raw direct-CDP 302 Network.responseReceivedExtraInfo carrying the denied Location header.
		verifyRawDenied302 := func(stepMarker string) {
			t.Helper()
			rawReqCtx, cancelRawReq := context.WithTimeout(context.Background(), 10*time.Second)
			rawReqEv, err := rawChrome.WaitEvent(rawReqCtx, func(ev cdpMessage) bool {
				return ev.SessionID == rawObsSID &&
					ev.Method == "Network.requestWillBeSent" &&
					strings.Contains(ev.Raw, "/hop-denied") &&
					strings.Contains(ev.Raw, stepMarker)
			})
			cancelRawReq()
			if err != nil {
				t.Fatalf("[%s] raw Chromium inspector did not observe Network.requestWillBeSent for /hop-denied (%s): %v", mode, stepMarker, err)
			}
			rawReqID := extractJSONString(t, rawReqEv.Params, "requestId")

			rawExtraCtx, cancelRawExtra := context.WithTimeout(context.Background(), 10*time.Second)
			_, err = rawChrome.WaitEvent(rawExtraCtx, func(ev cdpMessage) bool {
				if ev.SessionID != rawObsSID || ev.Method != "Network.responseReceivedExtraInfo" {
					return false
				}
				var p struct {
					RequestID  string         `json:"requestId"`
					StatusCode int            `json:"statusCode"`
					Headers    map[string]any `json:"headers"`
				}
				if uErr := json.Unmarshal(ev.Params, &p); uErr != nil {
					return false
				}
				if p.RequestID != rawReqID || p.StatusCode != http.StatusFound {
					return false
				}
				for hk, hv := range p.Headers {
					if strings.EqualFold(hk, "location") {
						locStr := fmt.Sprint(hv)
						if strings.Contains(locStr, fx.originB+"/embedded") &&
							strings.Contains(locStr, "leak123") &&
							strings.Contains(locStr, stepMarker) {
							return true
						}
					}
				}
				return false
			})
			cancelRawExtra()
			if err != nil {
				t.Fatalf("[%s] raw Chromium inspector did not observe 302 Network.responseReceivedExtraInfo with denied Location for %s (requestId=%s): %v", mode, stepMarker, rawReqID, err)
			}
		}
		verifyRawDenied302(manualStep)
		verifyRawDenied302(followStep)

		hopOKRespText := evalString(t, c, sid, `fetch("/hop-ok", {redirect: "follow"}).then(r => r.text())`)
		if !strings.Contains(hopOKRespText, "benign302") {
			t.Fatalf("[%s] /hop-ok fetch response = %q, want benign302", mode, hopOKRespText)
		}

		// Wait until benign 302 responseReceivedExtraInfo arrives (also flushes preceding events).
		hopCtx, cancelHop := context.WithTimeout(context.Background(), 10*time.Second)
		_, err = c.WaitEvent(hopCtx, func(ev cdpMessage) bool {
			return ev.Method == "Network.responseReceivedExtraInfo" && strings.Contains(ev.Raw, "benign302")
		})
		cancelHop()
		if err != nil {
			t.Fatalf("[%s] benign 302 /hop-ok responseReceivedExtraInfo was not preserved: %v", mode, err)
		}

		// Verify ZERO downstream Network.responseReceivedExtraInfo events leaked denied 302 Location/markers,
		// and run a zero-leak audit across EVERY raw CDP frame received so far (before intentional denied-origin RPC error).
		for _, ev := range c.EventsSnapshot() {
			if ev.Method == "Network.responseReceivedExtraInfo" {
				assertNoForbiddenSubstrings(t, mode+" Network.responseReceivedExtraInfo", ev.Raw, []string{
					fx.hostPortB,
					"/embedded",
					"leak123",
					manualStep,
					followStep,
				})
			}
		}
		assertNoForbiddenSubstrings(t, mode+" pre-RPC CDP stream", strings.Join(c.RecordedSnapshot(), "\n"), forbiddenLeaks)

		// 3g. Page.navigate to denied origin B returns -32003.
		navCtx, cancelNav := context.WithTimeout(context.Background(), 10*time.Second)
		navResp, err := c.Call(navCtx, sid, "Page.navigate", map[string]any{
			"url": fx.originB + "/secret?token=leak123",
		})
		cancelNav()
		if err != nil {
			t.Fatalf("[%s] Page.navigate transport error: %v", mode, err)
		}
		if navResp.Error == nil || navResp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("[%s] Page.navigate to denied origin returned %+v, want error code %d", mode, navResp.Error, proxy.ErrCodePolicyBlocked)
		}

		// 3h. Network.getCookies({urls: [R]}) returns -32003.
		ckCtx, cancelCk := context.WithTimeout(context.Background(), 10*time.Second)
		ckResp, err := c.Call(ckCtx, sid, "Network.getCookies", map[string]any{
			"urls": []string{fx.originR + "/readonly"},
		})
		cancelCk()
		if err != nil {
			t.Fatalf("[%s] Network.getCookies transport error: %v", mode, err)
		}
		if ckResp.Error == nil || ckResp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("[%s] Network.getCookies({urls:[R]}) returned %+v, want error code %d", mode, ckResp.Error, proxy.ErrCodePolicyBlocked)
		}

		// 3i. Final zero-leak audit across ALL CDP events (including denied origin) and ALL raw frames (no secret paths/cookies/frameIds).
		var allEvents strings.Builder
		for _, ev := range c.EventsSnapshot() {
			allEvents.WriteString(ev.Raw)
			allEvents.WriteByte('\n')
		}
		assertNoForbiddenSubstrings(t, mode+" CDP events", allEvents.String(), forbiddenLeaks)
		assertNoForbiddenSubstrings(t, mode+" full CDP stream", strings.Join(c.RecordedSnapshot(), "\n"), []string{
			"/embedded",
			"/secret",
			"leak123",
			"PRIVROOT",
			"synthRoot",
			deniedFrameID,
		})
	}

	t.Run("Security_Flattened_Session", func(t *testing.T) {
		verifyParentSessionSecurity(t, "flattened")
	})

	t.Run("Security_Pinned_Page_Socket", func(t *testing.T) {
		verifyParentSessionSecurity(t, "pinned")
	})

	t.Run("Security_TopLevel_Navigation_Revocation", func(t *testing.T) {
		safeTabID := createTab(fx.originA + "/safe-nav")
		waitForCondition(t, 15*time.Second, "safe-nav tab visible via proxy /json/list", func() bool {
			status, body := httpGetJSON(t, rp.httpBase+"/json/list", nil)
			return status == http.StatusOK && strings.Contains(string(body), safeTabID) && strings.Contains(string(body), "/safe-nav")
		})

		// Attach BOTH a flattened browser session AND a pinned /devtools/page/<id> socket.
		revFlat := dialCDP(t, rp.wsBase+"/devtools/browser")
		flatAttach := revFlat.MustCall(t, "", "Target.attachToTarget", map[string]any{
			"targetId": safeTabID,
			"flatten":  true,
		})
		flatSID := extractJSONString(t, flatAttach.Result, "sessionId")
		revFlat.MustCall(t, flatSID, "Page.enable", map[string]any{})
		revFlat.MustCall(t, flatSID, "Network.enable", map[string]any{})
		if got := evalString(t, revFlat, flatSID, `document.getElementById("safe").textContent`); got != "safe-nav-ok" {
			t.Fatalf("revFlat initial read = %q, want safe-nav-ok", got)
		}

		revPinned := dialCDP(t, rp.wsBase+"/devtools/page/"+safeTabID)
		revPinned.MustCall(t, "", "Page.enable", map[string]any{})
		revPinned.MustCall(t, "", "Network.enable", map[string]any{})
		if got := evalString(t, revPinned, "", `document.getElementById("safe").textContent`); got != "safe-nav-ok" {
			t.Fatalf("revPinned initial read = %q, want safe-nav-ok", got)
		}

		// Navigate safeTabID directly via raw upstream Chromium CDP to denied origin B.
		rawSafeAttach := rawChrome.MustCall(t, "", "Target.attachToTarget", map[string]any{
			"targetId": safeTabID,
			"flatten":  true,
		})
		rawSafeSID := extractJSONString(t, rawSafeAttach.Result, "sessionId")
		rawChrome.MustCall(t, rawSafeSID, "Page.navigate", map[string]any{
			"url": fx.originB + "/secret?token=leak123",
		})

		// 1. Flattened session MUST receive Target.detachedFromTarget immediately.
		detCtx, cancelDet := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := revFlat.WaitEvent(detCtx, func(ev cdpMessage) bool {
			return ev.Method == "Target.detachedFromTarget" &&
				extractJSONString(t, ev.Params, "sessionId") == flatSID
		})
		cancelDet()
		if err != nil {
			t.Fatalf("flattened session did not receive Target.detachedFromTarget on denied top-level nav: %v", err)
		}

		// 2. Pinned page socket MUST close immediately with 1008 "target denied by policy".
		mustWaitClosedWithStatus(t, revPinned, "pinned page socket on denied top-level nav", 10*time.Second, websocket.StatusPolicyViolation, "target denied by policy")

		// 3. ZERO leaked denied URL/path/Set-Cookie bytes on EITHER socket.
		topNavSecrets := []string{fx.hostPortB, "/secret", "leak123", "PRIVROOT", "synthRoot"}
		assertNoForbiddenSubstrings(t, "revFlat stream", strings.Join(revFlat.RecordedSnapshot(), "\n"), topNavSecrets)
		assertNoForbiddenSubstrings(t, "revPinned stream", strings.Join(revPinned.RecordedSnapshot(), "\n"), topNavSecrets)

		rawChrome.MustCall(t, "", "Target.detachFromTarget", map[string]any{"sessionId": rawSafeSID})
		rawChrome.MustCall(t, "", "Target.closeTarget", map[string]any{"targetId": safeTabID})
	})

	// -------------------------------------------------------------------------
	// 4. Instant Kill Switch (cdpproxy lock / unlock)
	// -------------------------------------------------------------------------
	t.Run("Instant_Kill_Switch", func(t *testing.T) {
		c1 := dialCDP(t, rp.wsBase+"/devtools/browser")
		c2 := dialCDP(t, rp.wsBase+"/devtools/browser")
		c1.MustCall(t, "", "Browser.getVersion", map[string]any{})
		c2.MustCall(t, "", "Browser.getVersion", map[string]any{})

		type statusPayload struct {
			Locked            bool `json:"locked"`
			ActiveClients     int  `json:"active_clients"`
			UpstreamConnected bool `json:"upstream_connected"`
		}
		readStatus := func() statusPayload {
			out := rp.runCLI(t, "status", "--state-dir", rp.stateDir, "--json")
			var st statusPayload
			if err := json.Unmarshal([]byte(out), &st); err != nil {
				t.Fatalf("parse status --json: %v\noutput:\n%s", err, out)
			}
			return st
		}

		stBefore := readStatus()
		if stBefore.Locked {
			t.Fatalf("status before lock: locked=true, want false")
		}
		if stBefore.ActiveClients < 2 {
			t.Fatalf("status before lock: active_clients=%d, want >= 2", stBefore.ActiveClients)
		}
		if !stBefore.UpstreamConnected {
			t.Fatalf("status before lock: upstream_connected=false, want true")
		}

		// Engage kill switch via real CLI binary.
		_ = rp.runCLI(t, "lock", "--state-dir", rp.stateDir)

		// Both active clients must disconnect immediately with WebSocket 1008 PolicyViolation
		// (explicitly failing on context.DeadlineExceeded / context.Canceled).
		for idx, c := range []*cdpClient{c1, c2} {
			mustWaitClosedWithStatus(
				t,
				c,
				fmt.Sprintf("kill-switch client %d", idx+1),
				5*time.Second,
				websocket.StatusPolicyViolation,
				"BrowserLeash locked",
			)
		}

		// GET /json/version must return 423 Locked.
		statusCode, _ := httpGetJSON(t, rp.httpBase+"/json/version", nil)
		if statusCode != http.StatusLocked {
			t.Fatalf("GET /json/version while locked = %d, want 423", statusCode)
		}

		stLocked := readStatus()
		if !stLocked.Locked {
			t.Fatalf("status while locked: locked=false, want true")
		}
		if stLocked.ActiveClients != 0 {
			t.Fatalf("status while locked: active_clients=%d, want 0", stLocked.ActiveClients)
		}
		if !stLocked.UpstreamConnected {
			t.Fatalf("status while locked: upstream_connected=false, want true")
		}

		// Release kill switch via real CLI binary.
		_ = rp.runCLI(t, "unlock", "--state-dir", rp.stateDir)

		statusCode, _ = httpGetJSON(t, rp.httpBase+"/json/version", nil)
		if statusCode != http.StatusOK {
			t.Fatalf("GET /json/version after unlock = %d, want 200", statusCode)
		}

		// Fresh client reconnects cleanly to real Chromium.
		fresh := dialCDP(t, rp.wsBase+"/devtools/browser")
		verResp := fresh.MustCall(t, "", "Browser.getVersion", map[string]any{})
		if !strings.Contains(strings.ToLower(string(verResp.Result)), "chrom") {
			t.Fatalf("fresh client Browser.getVersion after unlock unexpected: %s", string(verResp.Result))
		}

		// Verify Control.lock and Control.unlock were recorded in the audit stream.
		auditOut := rp.runCLI(t, "audit", "--state-dir", rp.stateDir, "--tail", "50", "--json")
		if !strings.Contains(auditOut, `"Control.lock"`) || !strings.Contains(auditOut, `"Control.unlock"`) {
			t.Fatalf("expected Control.lock and Control.unlock in audit output:\n%s", auditOut)
		}
	})

	// -------------------------------------------------------------------------
	// 5. Metadata-only JSONL Audit Log (self-contained so standalone -run works)
	// -------------------------------------------------------------------------
	t.Run("AuditLog", func(t *testing.T) {
		// Always generate at least one allowed, intercepted, and denied event inside this
		// subtest so `go test -tags=e2e -v -run TestChromiumE2E/AuditLog ./e2e` works standalone.
		ac := dialCDP(t, rp.wsBase+"/devtools/browser")
		ac.MustCall(t, "", "Browser.getVersion", map[string]any{})
		att := ac.MustCall(t, "", "Target.attachToTarget", map[string]any{
			"targetId": parentTargetID,
			"flatten":  true,
		})
		aSID := extractJSONString(t, att.Result, "sessionId")
		ac.MustCall(t, aSID, "Page.bringToFront", map[string]any{})
		ac.MustCall(t, "", "Browser.close", map[string]any{})

		navCtx, cancelNav := context.WithTimeout(context.Background(), 5*time.Second)
		navResp, err := ac.Call(navCtx, aSID, "Page.navigate", map[string]any{
			"url": fx.originB + "/secret?token=leak123",
		})
		cancelNav()
		if err != nil || navResp.Error == nil || navResp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("AuditLog Page.navigate expected -32003, got resp=%+v err=%v", navResp.Error, err)
		}

		ckCtx, cancelCk := context.WithTimeout(context.Background(), 5*time.Second)
		ckResp, err := ac.Call(ckCtx, aSID, "Network.getCookies", map[string]any{
			"urls": []string{fx.originR + "/readonly"},
		})
		cancelCk()
		if err != nil || ckResp.Error == nil || ckResp.Error.Code != proxy.ErrCodePolicyBlocked {
			t.Fatalf("AuditLog Network.getCookies expected -32003, got resp=%+v err=%v", ckResp.Error, err)
		}

		auditSecrets := []string{"PRIVROOT", "synthRoot", "leak123"}

		// Check CLI `cdpproxy audit --tail 50 --json`.
		cliOut := rp.runCLI(t, "audit", "--state-dir", rp.stateDir, "--tail", "50", "--json")
		assertNoForbiddenSubstrings(t, "CLI audit --json", cliOut, auditSecrets)

		var cliResp struct {
			Total   int64         `json:"total"`
			Entries []audit.Entry `json:"entries"`
		}
		if err := json.Unmarshal([]byte(cliOut), &cliResp); err != nil {
			t.Fatalf("decode CLI audit --json: %v\noutput:\n%s", err, cliOut)
		}
		if cliResp.Total == 0 || len(cliResp.Entries) == 0 {
			t.Fatalf("CLI audit returned empty log: total=%d entries=%d", cliResp.Total, len(cliResp.Entries))
		}
		var cliAllow, cliDeny, cliIntercept bool
		for _, e := range cliResp.Entries {
			switch e.Decision {
			case audit.DecisionAllow:
				cliAllow = true
			case audit.DecisionDeny:
				cliDeny = true
			case audit.DecisionIntercept:
				cliIntercept = true
			default:
				t.Fatalf("CLI audit unexpected decision %q on entry %+v", e.Decision, e)
			}
		}
		if !cliAllow || !cliDeny || !cliIntercept {
			t.Fatalf("CLI audit missing expected decisions: allow=%v deny=%v intercept=%v", cliAllow, cliDeny, cliIntercept)
		}

		// Check on-disk JSONL file directly and validate strict metadata-only schema fields.
		rawFile, err := os.ReadFile(rp.auditLog)
		if err != nil {
			t.Fatalf("read audit.jsonl: %v", err)
		}
		fileStr := string(rawFile)
		assertNoForbiddenSubstrings(t, "on-disk audit.jsonl", fileStr, []string{
			"PRIVROOT",
			"synthRoot",
			"leak123",
			"/embedded",
			"/secret",
		})

		var diskAllow, diskDeny, diskIntercept bool
		seenMethodDecision := make(map[string]bool)
		lineCount := 0
		for _, line := range strings.Split(fileStr, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			lineCount++

			// Validate raw JSONL object schema: required metadata fields present, no payload keys.
			var rawObj map[string]any
			if err := json.Unmarshal([]byte(trimmed), &rawObj); err != nil {
				t.Fatalf("invalid JSONL object on line %d: %v (line=%s)", lineCount, err, trimmed)
			}
			tsStr, ok := rawObj["ts"].(string)
			if !ok || tsStr == "" {
				t.Fatalf("line %d missing string ts field: %s", lineCount, trimmed)
			}
			if _, err := time.Parse(time.RFC3339Nano, tsStr); err != nil {
				t.Fatalf("line %d invalid RFC3339 ts %q: %v", lineCount, tsStr, err)
			}
			if mStr, ok := rawObj["method"].(string); !ok || mStr == "" {
				t.Fatalf("line %d missing string method field: %s", lineCount, trimmed)
			}
			dStr, ok := rawObj["decision"].(string)
			if !ok || (dStr != string(audit.DecisionAllow) && dStr != string(audit.DecisionDeny) && dStr != string(audit.DecisionIntercept)) {
				t.Fatalf("line %d invalid decision field %q: %s", lineCount, dStr, trimmed)
			}
			for _, forbiddenKey := range []string{"params", "result", "cookies", "password", "headers"} {
				if _, exists := rawObj[forbiddenKey]; exists {
					t.Fatalf("line %d leaked non-metadata key %q: %s", lineCount, forbiddenKey, trimmed)
				}
			}

			var entry audit.Entry
			if err := json.Unmarshal([]byte(trimmed), &entry); err != nil {
				t.Fatalf("invalid audit.Entry on line %d: %v (line=%s)", lineCount, err, trimmed)
			}
			if entry.TS.IsZero() || entry.Method == "" || entry.Decision == "" {
				t.Fatalf("incomplete audit entry on line %d: %+v", lineCount, entry)
			}
			switch entry.Decision {
			case audit.DecisionAllow:
				diskAllow = true
			case audit.DecisionDeny:
				diskDeny = true
			case audit.DecisionIntercept:
				diskIntercept = true
			}
			seenMethodDecision[entry.Method+":"+string(entry.Decision)] = true
		}
		if lineCount == 0 || !diskAllow || !diskDeny || !diskIntercept {
			t.Fatalf("on-disk audit.jsonl incomplete: lines=%d allow=%v deny=%v intercept=%v", lineCount, diskAllow, diskDeny, diskIntercept)
		}
		for _, want := range []string{
			"Browser.getVersion:allow",
			"Browser.close:intercept",
			"Page.bringToFront:intercept",
			"Page.navigate:deny",
			"Network.getCookies:deny",
		} {
			if !seenMethodDecision[want] {
				t.Fatalf("on-disk audit.jsonl missing expected %q entry", want)
			}
		}
	})
}
