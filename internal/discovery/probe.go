package discovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ChromeDebuggingState identifies the prompt-free local remote debugging readiness state.
type ChromeDebuggingState string

const (
	// ChromeDebugReady indicates browser remote debugging is active and accepting loopback TCP connections.
	ChromeDebugReady ChromeDebuggingState = "ready"
	// ChromeDebugOff indicates a supported Chromium browser is running without remote debugging enabled.
	ChromeDebugOff ChromeDebuggingState = "debugging_off"
	// ChromeDebugNotRunning indicates no supported Chromium browser process was detected.
	ChromeDebugNotRunning ChromeDebuggingState = "chrome_not_running"
)

// DefaultProbeDialTimeout bounds each pure-TCP loopback check so readiness polling stays instant.
const DefaultProbeDialTimeout = 200 * time.Millisecond

// DefaultProbeFallbackPort is the conventional local Chrome debugging port checked when a
// Chromium browser is running without a readable DevToolsActivePort file (e.g., custom profile
// or macOS TCC EPERM).
const DefaultProbeFallbackPort = 9222

// maxActivePortBytes strictly bounds DevToolsActivePort reads so oversized files cannot consume
// unbounded memory or CPU. Real DevToolsActivePort files are ~50 bytes (port + WS path).
const maxActivePortBytes = 4096

var (
	errActivePortNotRegular = errors.New("DevToolsActivePort must be a regular file")
	errActivePortTooLarge   = errors.New("DevToolsActivePort exceeds 4096 byte limit")
)

// probeReadSem caps concurrent bounded file-read workers so stalled filesystem access
// (e.g. hung network mounts or hostile special files) can NEVER accumulate leaked goroutines.
var probeReadSem = make(chan struct{}, 2)

// ChromeDebuggingStatus reports the lightweight, prompt-free debugging readiness check result.
type ChromeDebuggingStatus struct {
	State       ChromeDebuggingState `json:"state"`
	Port        int                  `json:"port,omitempty"`
	Browser     string               `json:"browser,omitempty"`
	ProfileName string               `json:"profile_name,omitempty"`
	Source      string               `json:"source,omitempty"`
}

// ProbeOptions configures prompt-free Chrome remote debugging readiness detection.
type ProbeOptions struct {
	Browser       Browser
	// CustomPort, when non-zero, probes strictly 127.0.0.1:<CustomPort> via zero-byte TCP
	// connect & close (validated strictly 1..65535, never allowing remote hosts or HTTP/CDP bytes).
	CustomPort    int
	GOOS          string
	HomeDir       string
	LocalAppData  string
	XDGConfigHome string
	DialTimeout   time.Duration
	// FallbackPort is probed via pure TCP only when a Chromium process is running and no live
	// DevToolsActivePort was readable. 0 defaults to DefaultProbeFallbackPort (9222); < 0 disables it.
	FallbackPort int

	// Optional hooks for deterministic unit testing.
	ReadFile       func(string) ([]byte, error)
	ReadLocalState func(string) ([]byte, error)
	DialTCP        func(ctx context.Context, addr string, timeout time.Duration) bool
	DetectBrowser  func(ctx context.Context, browser Browser) (running bool, detectedBrowser string)
}

// ProbeChromeDebugging checks whether browser remote debugging is ready without EVER upgrading
// to WebSocket or sending HTTP/CDP commands (so Chrome never pops a permission dialog).
func ProbeChromeDebugging(ctx context.Context, opts ProbeOptions) ChromeDebuggingStatus {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		if opts.CustomPort != 0 {
			st := ChromeDebuggingStatus{
				State:   ChromeDebugOff,
				Browser: "custom",
				Source:  "custom-port",
			}
			if opts.CustomPort >= 1 && opts.CustomPort <= 65535 {
				st.Port = opts.CustomPort
			}
			return st
		}
		notRunningBrowser := ""
		if opts.Browser != "" && opts.Browser != BrowserAuto {
			notRunningBrowser = string(opts.Browser)
		}
		return ChromeDebuggingStatus{
			State:   ChromeDebugNotRunning,
			Browser: notRunningBrowser,
		}
	}
	if opts.Browser == "" {
		opts.Browser = BrowserAuto
	}
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = DefaultProbeDialTimeout
	}
	fallbackPort := opts.FallbackPort
	if fallbackPort == 0 {
		fallbackPort = DefaultProbeFallbackPort
	}

	readFileFn := opts.ReadFile
	if readFileFn == nil {
		readFileFn = readBoundedActivePortFile
	}
	dialTCPFn := opts.DialTCP
	if dialTCPFn == nil {
		dialTCPFn = probeTCP
	}

	// 0. Explicit loopback custom port mode: strictly validate 1..65535 and perform ONLY a
	// zero-byte 127.0.0.1:<port> TCP connect & immediate close (never remote hosts, never HTTP/CDP).
	if opts.CustomPort != 0 {
		if opts.CustomPort < 1 || opts.CustomPort > 65535 {
			return ChromeDebuggingStatus{
				State:   ChromeDebugOff,
				Browser: "custom",
				Source:  "custom-port",
			}
		}
		if dialTCPFn(ctx, fmt.Sprintf("127.0.0.1:%d", opts.CustomPort), opts.DialTimeout) {
			return ChromeDebuggingStatus{
				State:   ChromeDebugReady,
				Port:    opts.CustomPort,
				Browser: "custom",
				Source:  "custom-port",
			}
		}
		return ChromeDebuggingStatus{
			State:   ChromeDebugOff,
			Port:    opts.CustomPort,
			Browser: "custom",
			Source:  "custom-port",
		}
	}

	// 1. Verify a supported Chromium browser process is actually running BEFORE checking
	// DevToolsActivePort or loopback ports so stale files whose ports were reused by unrelated
	// local services can never falsely report debugging readiness.
	var (
		running         bool
		detectedBrowser string
		runningSet      map[Browser]bool
	)
	if opts.DetectBrowser != nil {
		running, detectedBrowser = opts.DetectBrowser(ctx, opts.Browser)
	} else {
		running, detectedBrowser, runningSet = detectRunningChromiumBrowsers(ctx, opts.Browser)
	}
	if ctx.Err() != nil || !running {
		notRunningBrowser := ""
		if opts.Browser != "" && opts.Browser != BrowserAuto {
			notRunningBrowser = string(opts.Browser)
		}
		return ChromeDebuggingStatus{
			State:   ChromeDebugNotRunning,
			Browser: notRunningBrowser,
		}
	}
	detectedBrowser = strings.TrimSpace(detectedBrowser)
	if detectedBrowser == "" {
		if opts.Browser != "" && opts.Browser != BrowserAuto {
			detectedBrowser = string(opts.Browser)
		} else {
			detectedBrowser = string(BrowserChrome)
		}
	}

	// 2. Check DevToolsActivePort across platform browser profile directories (strictly bounded
	// regular-file reads under ctx deadline) and verify with a pure zero-byte loopback TCP
	// connect & immediate close so stale files from exited browsers are ignored.
	// Also scan all browser families' DevToolsActivePort records (bounded, zero network) so
	// shared/ambiguous ports claimed by multiple browser families are never falsely attributed
	// to an explicit named target.
	allCandidates := candidateDirs(Options{
		Browser:       BrowserAuto,
		GOOS:          opts.GOOS,
		HomeDir:       opts.HomeDir,
		LocalAppData:  opts.LocalAppData,
		XDGConfigHome: opts.XDGConfigHome,
	})
	portOwners := make(map[int]map[Browser]bool)
	parsedPorts := make(map[string]int, len(allCandidates))
	for _, c := range allCandidates {
		if ctx.Err() != nil {
			return ChromeDebuggingStatus{State: ChromeDebugOff, Browser: detectedBrowser}
		}
		data, err := readFileWithContext(ctx, readFileFn, filepath.Join(c.path, "DevToolsActivePort"))
		if err != nil {
			if ctx.Err() != nil {
				return ChromeDebuggingStatus{State: ChromeDebugOff, Browser: detectedBrowser}
			}
			continue
		}
		if len(data) > maxActivePortBytes {
			continue
		}
		port, _, err := ParseDevToolsActivePort(string(data))
		if err != nil {
			continue
		}
		parsedPorts[c.path] = port
		if portOwners[port] == nil {
			portOwners[port] = make(map[Browser]bool)
		}
		portOwners[port][c.browser] = true
	}

	candidates := candidateDirs(Options{
		Browser:       opts.Browser,
		GOOS:          opts.GOOS,
		HomeDir:       opts.HomeDir,
		LocalAppData:  opts.LocalAppData,
		XDGConfigHome: opts.XDGConfigHome,
	})
	for _, c := range candidates {
		if ctx.Err() != nil {
			return ChromeDebuggingStatus{State: ChromeDebugOff, Browser: detectedBrowser}
		}
		if runningSet != nil && !runningSet[c.browser] {
			continue
		}
		port, ok := parsedPorts[c.path]
		if !ok {
			continue
		}
		ambiguousPort := len(portOwners[port]) > 1
		if ambiguousPort && opts.Browser != BrowserAuto {
			continue
		}
		if dialTCPFn(ctx, fmt.Sprintf("127.0.0.1:%d", port), opts.DialTimeout) ||
			dialTCPFn(ctx, fmt.Sprintf("[::1]:%d", port), opts.DialTimeout) {
			readyBrowser := inferCandidateBrowser(c)
			profileName := ""
			if ambiguousPort {
				readyBrowser = "browser"
			} else {
				profileName = ReadProfileDisplayName(ctx, c.path, opts.ReadLocalState)
			}
			return ChromeDebuggingStatus{
				State:       ChromeDebugReady,
				Port:        port,
				Browser:     readyBrowser,
				ProfileName: profileName,
				Source:      SourceDevToolsActivePort,
			}
		}
	}

	if ctx.Err() != nil {
		return ChromeDebuggingStatus{State: ChromeDebugOff, Browser: detectedBrowser}
	}

	// 3. When in Auto-detect mode and a Chromium browser is running without a readable
	// DevToolsActivePort (e.g. macOS TCC EPERM), verify the standard loopback debugging port
	// via pure zero-byte TCP connect & close. Never attribute a shared default listener to an
	// explicit named target (e.g. Brave, Edge, Arc, Chrome) without its own DevToolsActivePort,
	// and use neutral "browser" when multiple browser families are running simultaneously.
	if opts.Browser == BrowserAuto && fallbackPort > 0 && fallbackPort <= 65535 {
		if dialTCPFn(ctx, fmt.Sprintf("127.0.0.1:%d", fallbackPort), opts.DialTimeout) ||
			dialTCPFn(ctx, fmt.Sprintf("[::1]:%d", fallbackPort), opts.DialTimeout) {
			fallbackBrowser := detectedBrowser
			if len(runningSet) > 1 {
				fallbackBrowser = "browser"
			}
			return ChromeDebuggingStatus{
				State:   ChromeDebugReady,
				Port:    fallbackPort,
				Browser: fallbackBrowser,
				Source:  "loopback-port",
			}
		}
	}

	return ChromeDebuggingStatus{
		State:   ChromeDebugOff,
		Browser: detectedBrowser,
	}
}

type readFileResult struct {
	data []byte
	err  error
}

// readFileWithContext executes a bounded file read under ctx without accumulating unbounded
// goroutines if filesystem access stalls.
func readFileWithContext(ctx context.Context, fn func(string) ([]byte, error), path string) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	select {
	case probeReadSem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	ch := make(chan readFileResult, 1)
	go func() {
		defer func() { <-probeReadSem }()
		data, err := fn(path)
		ch <- readFileResult{data: data, err: err}
	}()

	select {
	case res := <-ch:
		return res.data, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// matchBrowserProcessName maps an OS process executable name/path to its Browser family.
// Matches only main browser binaries (never crashpad/renderer helpers) to avoid false positives
// from unrelated Electron apps.
func matchBrowserProcessName(raw string, goos string) (Browser, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	// Normalize both POSIX and Windows path separators regardless of host OS for cross-OS testing.
	base := trimmed
	if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
		base = base[idx+1:]
	}
	lower := strings.ToLower(strings.TrimSpace(base))
	if lower == "" {
		return "", false
	}

	switch goos {
	case "darwin":
		switch lower {
		case "google chrome", "google chrome beta", "google chrome dev", "google chrome canary", "chromium":
			return BrowserChrome, true
		case "brave browser", "brave browser beta", "brave browser nightly":
			return BrowserBrave, true
		case "microsoft edge", "microsoft edge beta", "microsoft edge dev", "microsoft edge canary":
			return BrowserEdge, true
		case "arc":
			return BrowserArc, true
		default:
			return "", false
		}
	case "windows":
		switch lower {
		case "chrome.exe", "chromium.exe":
			return BrowserChrome, true
		case "brave.exe":
			return BrowserBrave, true
		case "msedge.exe":
			return BrowserEdge, true
		case "arc.exe":
			return BrowserArc, true
		default:
			return "", false
		}
	default: // linux and other unix-like platforms
		switch lower {
		case "chrome", "google-chrome", "google-chrome-stable", "google-chrome-beta", "google-chrome-unstable", "chromium", "chromium-browser":
			return BrowserChrome, true
		case "brave", "brave-browser", "brave-browser-beta", "brave-browser-nightly":
			return BrowserBrave, true
		case "microsoft-edge", "microsoft-edge-beta", "microsoft-edge-dev", "msedge":
			return BrowserEdge, true
		default:
			return "", false
		}
	}
}

func selectRunningBrowser(processLines []string, goos string, filter Browser) (bool, string) {
	ok, primary, _ := selectRunningBrowsers(processLines, goos, filter)
	return ok, primary
}

func selectRunningBrowsers(processLines []string, goos string, filter Browser) (bool, string, map[Browser]bool) {
	if filter == "" {
		filter = BrowserAuto
	}
	var (
		primary Browser
		set     map[Browser]bool
	)
	for _, line := range processLines {
		b, ok := matchBrowserProcessName(line, goos)
		if !ok {
			continue
		}
		if filter != BrowserAuto && b != filter {
			continue
		}
		if set == nil {
			set = make(map[Browser]bool)
		}
		set[b] = true
		if b == BrowserChrome {
			primary = BrowserChrome
		} else if primary == "" {
			primary = b
		}
	}
	if primary != "" {
		return true, string(primary), set
	}
	return false, "", nil
}

func checkRegularTarget(path string) error {
	linfo, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errActivePortNotRegular
		}
		return nil
	}
	if !linfo.Mode().IsRegular() {
		return errActivePortNotRegular
	}
	return nil
}
