//go:build !windows

package discovery

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestProbeChromeDebuggingRejectsFIFOAndSymlinkToFIFO(t *testing.T) {
	home := t.TempDir()
	chromeDir := filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
	if err := os.MkdirAll(chromeDir, 0o755); err != nil {
		t.Fatalf("mkdir chrome dir: %v", err)
	}

	// 1. Direct FIFO with no writer at DevToolsActivePort must NEVER block.
	fifoPath := filepath.Join(chromeDir, "DevToolsActivePort")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	start := time.Now()
	st := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		FallbackPort: -1,
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "chrome"
		},
	})
	elapsed := time.Since(start)
	if elapsed > 300*time.Millisecond {
		t.Fatalf("FIFO at DevToolsActivePort blocked probe for %v", elapsed)
	}
	if st.State != ChromeDebugOff {
		t.Fatalf("expected FIFO to be rejected -> %q, got %+v", ChromeDebugOff, st)
	}

	// 2. Symlink pointing to a FIFO must also be rejected immediately without blocking.
	if err := os.Remove(fifoPath); err != nil {
		t.Fatalf("remove direct fifo: %v", err)
	}
	realFifo := filepath.Join(t.TempDir(), "named_pipe")
	if err := syscall.Mkfifo(realFifo, 0o600); err != nil {
		t.Fatalf("mkfifo target: %v", err)
	}
	if err := os.Symlink(realFifo, fifoPath); err != nil {
		t.Fatalf("symlink fifo: %v", err)
	}

	start2 := time.Now()
	st2 := ProbeChromeDebugging(context.Background(), ProbeOptions{
		GOOS:         "darwin",
		HomeDir:      home,
		FallbackPort: -1,
		DetectBrowser: func(context.Context, Browser) (bool, string) {
			return true, "chrome"
		},
	})
	elapsed2 := time.Since(start2)
	if elapsed2 > 300*time.Millisecond {
		t.Fatalf("symlinked FIFO at DevToolsActivePort blocked probe for %v", elapsed2)
	}
	if st2.State != ChromeDebugOff {
		t.Fatalf("expected symlinked FIFO to be rejected -> %q, got %+v", ChromeDebugOff, st2)
	}
}

func TestDiscoverSkipsUnrelatedProfileFIFOWithoutBlocking(t *testing.T) {
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv404.Close()
	port := srv404.Listener.Addr().(*net.TCPAddr).Port

	home := t.TempDir()
	chromeDir := filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
	edgeDir := filepath.Join(home, "Library", "Application Support", "Microsoft Edge")
	if err := os.MkdirAll(chromeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(edgeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(chromeDir, "DevToolsActivePort"),
		[]byte(fmt.Sprintf("%d\n/devtools/browser\n", port)),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	// Plant an unrelated FIFO with no writer at Microsoft Edge/DevToolsActivePort.
	if err := syscall.Mkfifo(filepath.Join(edgeDir, "DevToolsActivePort"), 0o600); err != nil {
		t.Fatalf("mkfifo edge DevToolsActivePort: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	ep, err := Discover(ctx, Options{
		GOOS:        "darwin",
		HomeDir:     home,
		Browser:     BrowserChrome,
		FallbackURL: "http://127.0.0.1:1",
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Discover(chrome) failed with unrelated Edge FIFO present (took %v): %v", elapsed, err)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("Discover(chrome) was delayed by unrelated Edge FIFO: took %v", elapsed)
	}
	if ep.Browser != "chrome" || ep.UserDataDir != chromeDir {
		t.Fatalf("unexpected Chrome endpoint: %+v", ep)
	}
}

func TestReadProfileDisplayNameRejectsFIFOAndSymlinkToFIFO(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "Local State")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo Local State: %v", err)
	}

	start := time.Now()
	got := ReadProfileDisplayName(context.Background(), dir, nil)
	elapsed := time.Since(start)
	if elapsed > 200*time.Millisecond {
		t.Fatalf("FIFO at Local State blocked ReadProfileDisplayName for %v", elapsed)
	}
	if got != "" {
		t.Fatalf("expected empty profile name for FIFO Local State, got %q", got)
	}

	if err := os.Remove(fifoPath); err != nil {
		t.Fatalf("remove direct fifo: %v", err)
	}
	realFifo := filepath.Join(t.TempDir(), "local_state_pipe")
	if err := syscall.Mkfifo(realFifo, 0o600); err != nil {
		t.Fatalf("mkfifo symlink target: %v", err)
	}
	if err := os.Symlink(realFifo, fifoPath); err != nil {
		t.Fatalf("symlink Local State fifo: %v", err)
	}

	start2 := time.Now()
	got2 := ReadProfileDisplayName(context.Background(), dir, nil)
	elapsed2 := time.Since(start2)
	if elapsed2 > 200*time.Millisecond {
		t.Fatalf("symlinked FIFO at Local State blocked ReadProfileDisplayName for %v", elapsed2)
	}
	if got2 != "" {
		t.Fatalf("expected empty profile name for symlinked FIFO Local State, got %q", got2)
	}
}
