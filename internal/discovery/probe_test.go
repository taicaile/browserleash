package discovery

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProbeChromeDebuggingReadyViaDevToolsActivePort(t *testing.T) {
	// Start a raw TCP listener (NOT HTTP or WebSocket) to prove the probe ONLY performs
	// a pure TCP connect & close and never sends HTTP/WS/CDP bytes.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()

	port := ln.Addr().(*net.TCPAddr).Port
	receivedBytes := make(chan int, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		receivedBytes <- n
	}()

	home := t.TempDir()
	chromeDir := filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
	if err := os.MkdirAll(chromeDir, 0o755); err != nil {
		t.Fatalf("mkdir chrome dir: %v", err)
	}
	content := fmt.Sprintf("%d\n/devtools/browser/test-uuid-1234\n", port)
	if err := os.WriteFile(filepath.Join(chromeDir, "DevToolsActivePort"), []byte(content), 0o600); err != nil {
		t.Fatalf("write DevToolsActivePort: %v", err)
	}

	detectCalled := false
	status := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:        "darwin",
		HomeDir:     home,
		DialTimeout: 250 * time.Millisecond,
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			detectCalled = true
			return true, "chrome"
		},
	})

	if status.State != ChromeDebugReady {
		t.Fatalf("expected state=%q, got %+v", ChromeDebugReady, status)
	}
	if status.Port != port {
		t.Fatalf("expected port=%d, got %d", port, status.Port)
	}
	if status.Browser != "chrome" {
		t.Fatalf("expected browser=chrome, got %q", status.Browser)
	}
	if status.Source != SourceDevToolsActivePort {
		t.Fatalf("expected source=%q, got %q", SourceDevToolsActivePort, status.Source)
	}
	if !detectCalled {
		t.Fatal("expected process check to corroborate a running Chromium browser before declaring ready")
	}

	select {
	case n := <-receivedBytes:
		if n != 0 {
			t.Fatalf("expected pure TCP connect & close with 0 bytes written, got %d bytes", n)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for TCP probe connection")
	}
}

func TestProbeChromeDebuggingStalePortReusedWithNoBrowserRunning(t *testing.T) {
	// An unrelated local service happens to bind the same port left in a stale DevToolsActivePort.
	// When no supported Chromium browser process is running, the probe MUST return chrome_not_running
	// (never falsely report ready).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	reusedPort := ln.Addr().(*net.TCPAddr).Port

	home := t.TempDir()
	chromeDir := filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
	if err := os.MkdirAll(chromeDir, 0o755); err != nil {
		t.Fatalf("mkdir chrome dir: %v", err)
	}
	content := fmt.Sprintf("%d\n/devtools/browser/stale-uuid\n", reusedPort)
	if err := os.WriteFile(filepath.Join(chromeDir, "DevToolsActivePort"), []byte(content), 0o600); err != nil {
		t.Fatalf("write stale DevToolsActivePort: %v", err)
	}

	dialCalled := false
	status := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:        "darwin",
		HomeDir:     home,
		DialTimeout: 150 * time.Millisecond,
		DialTCP: func(ctx context.Context, addr string, timeout time.Duration) bool {
			dialCalled = true
			return probeTCP(ctx, addr, timeout)
		},
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return false, ""
		},
	})
	if status.State != ChromeDebugNotRunning {
		t.Fatalf("expected %q when no Chromium browser is running even if stale port is open, got %+v", ChromeDebugNotRunning, status)
	}
	if status.Port != 0 {
		t.Fatalf("expected port=0 when no browser is running, got %d", status.Port)
	}
	if dialCalled {
		t.Fatal("expected TCP dial to be skipped when no Chromium browser process is running")
	}
}

func TestProbeChromeDebuggingStaleDevToolsActivePort(t *testing.T) {
	// Grab an unused closed port deterministically.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	home := t.TempDir()
	chromeDir := filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
	if err := os.MkdirAll(chromeDir, 0o755); err != nil {
		t.Fatalf("mkdir chrome dir: %v", err)
	}
	content := fmt.Sprintf("%d\n/devtools/browser/stale-uuid\n", closedPort)
	if err := os.WriteFile(filepath.Join(chromeDir, "DevToolsActivePort"), []byte(content), 0o600); err != nil {
		t.Fatalf("write stale DevToolsActivePort: %v", err)
	}

	// Case A: Stale file + Chrome running (debugging off) -> debugging_off.
	stOff := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		DialTimeout:  150 * time.Millisecond,
		FallbackPort: -1,
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "chrome"
		},
	})
	if stOff.State != ChromeDebugOff {
		t.Fatalf("expected stale DevToolsActivePort with Chrome running -> %q, got %+v", ChromeDebugOff, stOff)
	}
	if stOff.Port != 0 {
		t.Fatalf("expected port=0 when debugging off, got %d", stOff.Port)
	}

	// Case B: Stale file + Chrome NOT running -> chrome_not_running.
	stNotRunning := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		DialTimeout:  150 * time.Millisecond,
		FallbackPort: -1,
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return false, ""
		},
	})
	if stNotRunning.State != ChromeDebugNotRunning {
		t.Fatalf("expected stale DevToolsActivePort with Chrome closed -> %q, got %+v", ChromeDebugNotRunning, stNotRunning)
	}
}

func TestProbeChromeDebuggingRejectsOversizedActivePortFile(t *testing.T) {
	home := t.TempDir()
	chromeDir := filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
	if err := os.MkdirAll(chromeDir, 0o755); err != nil {
		t.Fatalf("mkdir chrome dir: %v", err)
	}
	// Oversized file (> 4096 bytes) starting with valid header must be rejected safely without unbounded reads.
	var buf bytes.Buffer
	buf.WriteString("9222\n/devtools/browser/oversized\n")
	buf.Write(bytes.Repeat([]byte("A"), 64*1024))
	if err := os.WriteFile(filepath.Join(chromeDir, "DevToolsActivePort"), buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write oversized DevToolsActivePort: %v", err)
	}

	dialCalled := false
	st := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		FallbackPort: -1,
		DialTCP: func(context.Context, string, time.Duration) bool {
			dialCalled = true
			return true
		},
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "chrome"
		},
	})
	if st.State != ChromeDebugOff {
		t.Fatalf("expected oversized DevToolsActivePort to be rejected -> %q, got %+v", ChromeDebugOff, st)
	}
	if dialCalled {
		t.Fatal("expected oversized DevToolsActivePort not to trigger TCP dial")
	}
}

func TestProbeChromeDebuggingStalledReadBoundsContextAndRecovers(t *testing.T) {
	home := t.TempDir()
	unblock := make(chan struct{})
	defer close(unblock)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()

	start := time.Now()
	stBlocked := ProbeChromeDebugging(ctx, ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		FallbackPort: -1,
		ReadFile: func(string) ([]byte, error) {
			<-unblock
			return nil, os.ErrNotExist
		},
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "chrome"
		},
	})
	elapsed := time.Since(start)
	if elapsed > 400*time.Millisecond {
		t.Fatalf("stalled probe exceeded context deadline: took %v", elapsed)
	}
	if stBlocked.State != ChromeDebugOff {
		t.Fatalf("expected stalled read under ctx deadline to degrade to %q, got %+v", ChromeDebugOff, stBlocked)
	}

	// Recovery: a subsequent probe with a healthy reader MUST succeed immediately.
	stRecovered := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		FallbackPort: -1,
		ReadFile: func(path string) ([]byte, error) {
			if filepath.Base(filepath.Dir(path)) == "Chrome" {
				return []byte("9222\n/devtools/browser/recovered\n"), nil
			}
			return nil, os.ErrNotExist
		},
		DialTCP: func(_ context.Context, addr string, _ time.Duration) bool {
			return addr == "127.0.0.1:9222"
		},
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "chrome"
		},
	})
	if stRecovered.State != ChromeDebugReady || stRecovered.Port != 9222 {
		t.Fatalf("expected subsequent probe to recover cleanly, got %+v", stRecovered)
	}
}

func TestProbeChromeDebuggingStatesWithoutActivePort(t *testing.T) {
	home := t.TempDir()

	// 1. No DevToolsActivePort + Chrome NOT running -> chrome_not_running.
	stNotRunning := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		FallbackPort: -1,
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return false, ""
		},
	})
	if stNotRunning.State != ChromeDebugNotRunning {
		t.Fatalf("expected %q, got %+v", ChromeDebugNotRunning, stNotRunning)
	}

	// 2. No DevToolsActivePort + Chrome running + fallback port closed -> debugging_off.
	stOff := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		FallbackPort: 9222,
		DialTCP: func(context.Context, string, time.Duration) bool {
			return false
		},
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "chrome"
		},
	})
	if stOff.State != ChromeDebugOff || stOff.Browser != "chrome" {
		t.Fatalf("expected %q for chrome, got %+v", ChromeDebugOff, stOff)
	}

	// 3. TCC-blocked DevToolsActivePort (EPERM) + Chrome running + loopback 9222 open -> ready.
	stTCCFallback := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		FallbackPort: 9222,
		ReadFile: func(string) ([]byte, error) {
			return nil, os.ErrPermission
		},
		DialTCP: func(_ context.Context, addr string, _ time.Duration) bool {
			return addr == "127.0.0.1:9222"
		},
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "chrome"
		},
	})
	if stTCCFallback.State != ChromeDebugReady || stTCCFallback.Port != 9222 {
		t.Fatalf("expected TCC fallback ready on 9222, got %+v", stTCCFallback)
	}
}

func TestProbeChromeDebuggingNonChromeBrowsersPreserveBrowserName(t *testing.T) {
	home := t.TempDir()
	braveDir := filepath.Join(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser")
	if err := os.MkdirAll(braveDir, 0o755); err != nil {
		t.Fatalf("mkdir brave dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(braveDir, "DevToolsActivePort"), []byte("12345\n/devtools/browser/brave\n"), 0o600); err != nil {
		t.Fatalf("write brave DevToolsActivePort: %v", err)
	}

	stBrave := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		FallbackPort: -1,
		DialTCP: func(_ context.Context, addr string, _ time.Duration) bool {
			return addr == "127.0.0.1:12345"
		},
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "brave"
		},
	})
	if stBrave.State != ChromeDebugReady || stBrave.Port != 12345 || stBrave.Browser != "brave" {
		t.Fatalf("expected brave ready on 12345, got %+v", stBrave)
	}

	stEdgeOff := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      t.TempDir(),
		FallbackPort: -1,
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "edge"
		},
	})
	if stEdgeOff.State != ChromeDebugOff || stEdgeOff.Browser != "edge" {
		t.Fatalf("expected edge debugging_off, got %+v", stEdgeOff)
	}
}

func TestProbeChromeDebuggingCrossPlatformPathsAndProcessMatching(t *testing.T) {
	// Verify Linux and Windows candidate directories are respected via ProbeOptions.
	xdg := t.TempDir()
	linuxDir := filepath.Join(xdg, "google-chrome")
	if err := os.MkdirAll(linuxDir, 0o755); err != nil {
		t.Fatalf("mkdir linux chrome dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(linuxDir, "DevToolsActivePort"), []byte("9229\n/devtools/browser/linux\n"), 0o600); err != nil {
		t.Fatalf("write linux DevToolsActivePort: %v", err)
	}
	stLinux := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:          "linux",
		XDGConfigHome: xdg,
		DialTCP: func(_ context.Context, addr string, _ time.Duration) bool {
			return addr == "127.0.0.1:9229"
		},
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "chrome"
		},
	})
	if stLinux.State != ChromeDebugReady || stLinux.Port != 9229 {
		t.Fatalf("expected linux ready on 9229, got %+v", stLinux)
	}

	// Verify Electron crashpad helpers never false-positive as Chrome, while real Chrome matches.
	if ok, _ := selectRunningBrowser([]string{
		"/Applications/Orca.app/Contents/Frameworks/Electron Framework.framework/Helpers/chrome_crashpad_handler",
		"/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer)",
	}, "darwin", BrowserAuto); ok {
		t.Fatal("expected crashpad and helper processes not to false-positive as main Chrome process")
	}

	if ok, b := selectRunningBrowser([]string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	}, "darwin", BrowserAuto); !ok || b != "chrome" {
		t.Fatalf("expected macOS Google Chrome to match, got ok=%v browser=%q", ok, b)
	}

	if ok, b := selectRunningBrowser([]string{
		"chrome.exe",
	}, "windows", BrowserAuto); !ok || b != "chrome" {
		t.Fatalf("expected Windows chrome.exe to match, got ok=%v browser=%q", ok, b)
	}
}

func TestProbeChromeDebuggingCustomPortStrictlyLoopbackZeroBytes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	openPort := ln.Addr().(*net.TCPAddr).Port

	receivedBytes := make(chan int, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 32)
		n, _ := conn.Read(buf)
		receivedBytes <- n
	}()

	var dialedAddrs []string
	stOpen := ProbeChromeDebugging(context.Background(), ProbeOptions{
		CustomPort:  openPort,
		DialTimeout: 200 * time.Millisecond,
		DialTCP: func(ctx context.Context, addr string, timeout time.Duration) bool {
			dialedAddrs = append(dialedAddrs, addr)
			return probeTCP(ctx, addr, timeout)
		},
	})
	if stOpen.State != ChromeDebugReady || stOpen.Port != openPort || stOpen.Source != "custom-port" {
		t.Fatalf("expected custom port ready on %d, got %+v", openPort, stOpen)
	}
	wantAddr := fmt.Sprintf("127.0.0.1:%d", openPort)
	if len(dialedAddrs) != 1 || dialedAddrs[0] != wantAddr {
		t.Fatalf("expected strictly loopback dial %q, got %v", wantAddr, dialedAddrs)
	}
	select {
	case n := <-receivedBytes:
		if n != 0 {
			t.Fatalf("expected 0 bytes written on custom port probe, got %d", n)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for custom port TCP probe")
	}

	// Closed loopback port -> debugging_off with port & custom-port source.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed tcp: %v", err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()
	stClosed := ProbeChromeDebugging(context.Background(), ProbeOptions{
		CustomPort:  closedPort,
		DialTimeout: 150 * time.Millisecond,
	})
	if stClosed.State != ChromeDebugOff || stClosed.Port != closedPort || stClosed.Source != "custom-port" {
		t.Fatalf("expected custom closed port debugging_off, got %+v", stClosed)
	}

	// Invalid ports (< 0 or > 65535) must NEVER dial.
	for _, invalidPort := range []int{-1, 65536, 99999} {
		dialed := false
		stBad := ProbeChromeDebugging(context.Background(), ProbeOptions{
			CustomPort: invalidPort,
			DialTCP: func(context.Context, string, time.Duration) bool {
				dialed = true
				return true
			},
		})
		if dialed || stBad.State != ChromeDebugOff || stBad.Port != 0 {
			t.Fatalf("invalid CustomPort=%d must not dial and must return debugging_off, got dialed=%v status=%+v", invalidPort, dialed, stBad)
		}
	}
}

func TestProbeChromeDebuggingExplicitBrowserNotRunningAndChromiumDir(t *testing.T) {
	// Explicit Brave target when Brave is not running preserves browser="brave".
	stBraveClosed := ProbeChromeDebugging(context.Background(), ProbeOptions{
		Browser: BrowserBrave,
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return false, ""
		},
	})
	if stBraveClosed.State != ChromeDebugNotRunning || stBraveClosed.Browser != "brave" {
		t.Fatalf("expected chrome_not_running with browser=brave, got %+v", stBraveClosed)
	}

	// Chromium profile directory reports browser="chromium" rather than mislabeling as "chrome".
	home := t.TempDir()
	chromiumDir := filepath.Join(home, "Library", "Application Support", "Chromium")
	if err := os.MkdirAll(chromiumDir, 0o755); err != nil {
		t.Fatalf("mkdir chromium dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(chromiumDir, "DevToolsActivePort"), []byte("9339\n/devtools/browser/chromium\n"), 0o600); err != nil {
		t.Fatalf("write chromium DevToolsActivePort: %v", err)
	}
	stChromium := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		FallbackPort: -1,
		DialTCP: func(_ context.Context, addr string, _ time.Duration) bool {
			return addr == "127.0.0.1:9339"
		},
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "chrome"
		},
	})
	if stChromium.State != ChromeDebugReady || stChromium.Browser != "chromium" || stChromium.Port != 9339 {
		t.Fatalf("expected chromium ready on 9339, got %+v", stChromium)
	}
}

func TestProbeChromeDebuggingDoesNotAttributeSharedFallbackToExplicitTarget(t *testing.T) {
	// Even when 127.0.0.1:9222 is open (e.g. owned by another browser) and Brave is running
	// without its own DevToolsActivePort, explicit BrowserBrave MUST NOT claim Brave is ready on 9222.
	dialed := false
	stBrave := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      t.TempDir(),
		Browser:      BrowserBrave,
		FallbackPort: 9222,
		DialTCP: func(_ context.Context, addr string, _ time.Duration) bool {
			dialed = true
			return addr == "127.0.0.1:9222"
		},
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "brave"
		},
	})
	if stBrave.State != ChromeDebugOff || stBrave.Browser != "brave" || stBrave.Port != 0 {
		t.Fatalf("expected explicit BrowserBrave without DevToolsActivePort -> debugging_off, got %+v", stBrave)
	}
	if dialed {
		t.Fatal("expected explicit named browser not to attribute shared fallback port 9222 via zero-byte TCP alone")
	}
}

func TestProbeChromeDebuggingRejectsAmbiguousActivePortForExplicitTarget(t *testing.T) {
	home := t.TempDir()
	for _, rel := range [][]string{
		{"Library", "Application Support", "Microsoft Edge"},
		{"Library", "Application Support", "BraveSoftware", "Brave-Browser"},
	} {
		dir := filepath.Join(append([]string{home}, rel...)...)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "DevToolsActivePort"), []byte("58499\n/devtools/browser\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	stBrave := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		Browser:      BrowserBrave,
		FallbackPort: -1,
		DialTCP: func(_ context.Context, addr string, _ time.Duration) bool {
			return addr == "127.0.0.1:58499"
		},
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "brave"
		},
	})
	if stBrave.State != ChromeDebugOff || stBrave.Port != 0 {
		t.Fatalf("expected ambiguous port 58499 not to mark explicit Brave ready, got %+v", stBrave)
	}

	stAuto := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		Browser:      BrowserAuto,
		FallbackPort: -1,
		DialTCP: func(_ context.Context, addr string, _ time.Duration) bool {
			return addr == "127.0.0.1:58499"
		},
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "edge"
		},
	})
	if stAuto.State != ChromeDebugReady || stAuto.Port != 58499 || stAuto.Browser != "browser" {
		t.Fatalf("expected ambiguous Auto probe to report neutral browser ready on 58499, got %+v", stAuto)
	}
}
