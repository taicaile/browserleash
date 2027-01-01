package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/taicaile/browserleash/internal/audit"
	"github.com/taicaile/browserleash/internal/discovery"
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/proxy"
	"github.com/taicaile/browserleash/internal/server"
	"github.com/taicaile/browserleash/internal/updater"
	"github.com/taicaile/browserleash/internal/version"
)

// NewUpdateChecker is overridden in unit tests to point at an httptest.Server.
var NewUpdateChecker = updater.NewChecker

// Main runs the BrowserLeash CLI and exits non-zero on error.
func Main() {
	if err := Run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// Run executes a BrowserLeash CLI invocation with explicit output streams.
func Run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stdout)
		return nil
	}

	switch args[0] {
	case "up":
		return cmdUp(args[1:], stdout, stderr)
	case "lock":
		return cmdLock(args[1:], stdout)
	case "unlock":
		return cmdUnlock(args[1:], stdout)
	case "readonly":
		return cmdReadOnly(args[1:], stdout, stderr)
	case "mode":
		return cmdMode(args[1:], stdout, stderr)
	case "close-tabs":
		return cmdCloseTabs(args[1:], stdout)
	case "status":
		return cmdStatus(args[1:], stdout)
	case "audit":
		return cmdAudit(args[1:], stdout)
	case "reload":
		return cmdReload(args[1:], stdout)
	case "mcp-config":
		return cmdMCPConfig(args[1:], stdout)
	case "check-update":
		return cmdCheckUpdate(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		return cmdVersion(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `BrowserLeash v%s — Permission Firewall for AI in Chrome

Usage:
  browserleash <command> [flags]

Commands:
  up          Start the persistent local browser firewall and safety guardrails
  lock        Engage instant kill switch (disconnect all agents, reject new ones)
  unlock      Release kill switch and allow agent connections again
  readonly      Toggle global read-only mode live (readonly <on|off>)
  mode          Switch guard mode live (mode <look_only|ask_risky|safe_assist>)
  close-tabs    Close tabs created by AI agents (never touches your pre-existing tabs)
  status        Show live firewall, mode, approvals, grants, and AI tabs status
  audit       Show recent metadata-only audit log entries
  reload      Live-reload the policy file (and reconnect upstream if needed)
  mcp-config    Print copy-pasteable MCP config snippets for AI tools
  check-update  Manually check GitHub Releases for a newer stable version
  version       Print BrowserLeash version, commit, and build date

Run "browserleash <command> --help" for command flags.
`, version.Canonical())
}

func defaultStateDirOrEmpty() string {
	dir, err := server.DefaultStateDir()
	if err != nil {
		return ""
	}
	return dir
}

func cmdUp(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(stderr)

	listen := fs.String("listen", "127.0.0.1:9333", "Local address to bind (loopback only by default)")
	allowNonLoopback := fs.Bool("allow-non-loopback", false, "Explicitly allow binding a non-loopback address")
	upstream := fs.String("upstream", "", "Explicit upstream browser debugging endpoint (http://... or ws://...)")
	chromeWS := fs.String("chrome-ws", "", "Explicit upstream Chrome WebSocket URL (ws://127.0.0.1:9222/devtools/browser/<uuid>)")
	chromeURL := fs.String("chrome-url", "", "Explicit upstream Chrome HTTP URL (http://127.0.0.1:9222)")
	connectTimeout := fs.Duration("connect-timeout", 45*time.Second, "Timeout for browser discovery and initial remote-debugging approval")
	browserFlag := fs.String("browser", "auto", "Browser to discover (auto|chrome|brave|edge|arc)")
	policyPath := fs.String("policy", "", "Path to YAML/JSON policy config file")
	modeFlag := fs.String("mode", "", "Guard mode override (look_only|ask_risky|safe_assist)")
	readonly := fs.Bool("readonly", false, "Enable global read-only mode (maps to look_only)")
	noFocus := fs.Bool("no-focus", true, "Prevent agents from stealing browser window/tab focus")
	auditLogPath := fs.String("audit-log", "", "Path to write metadata-only JSONL audit log")
	stateDir := fs.String("state-dir", defaultStateDirOrEmpty(), "Directory for runtime control state (0600 state.json)")
	requireToken := fs.Bool("require-token", false, "Require client token on local proxy endpoints")
	token := fs.String("token", "", "Explicit proxy client token (implies --require-token)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if *connectTimeout <= 0 {
		return errors.New("--connect-timeout must be greater than zero")
	}

	browser, err := discovery.ParseBrowser(*browserFlag)
	if err != nil {
		return err
	}
	if err := server.ValidateListenAddr(*listen, *allowNonLoopback); err != nil {
		return err
	}

	var cliMode *policy.Mode
	modeFlagSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "mode" {
			modeFlagSet = true
		}
	})
	if modeFlagSet {
		parsedMode, err := policy.ParseMode(strings.ToLower(strings.TrimSpace(*modeFlag)))
		if err != nil {
			return err
		}
		cliMode = &parsedMode
	}

	legacyDir := server.LegacyStateDirFor(*stateDir, "")
	if strings.TrimSpace(*policyPath) == "" && legacyDir != "" {
		server.MigrateLegacyStateIfNeeded(*stateDir, legacyDir)
	}

	polEngine, err := ResolveUpPolicyEngine(*stateDir, legacyDir, *policyPath, cliMode, *readonly, stderr)
	if err != nil {
		return err
	}

	auditLogger, err := audit.NewLogger(*auditLogPath, audit.DefaultRingCapacity)
	if err != nil {
		return fmt.Errorf("init audit logger: %w", err)
	}
	defer auditLogger.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	connectCtx, connectCancel := context.WithTimeout(ctx, *connectTimeout)
	ep, err := discovery.Discover(connectCtx, discovery.Options{
		Upstream:  *upstream,
		ChromeWS:  *chromeWS,
		ChromeURL: *chromeURL,
		Browser:   browser,
	})
	if err != nil {
		connectCancel()
		return err
	}

	prx, err := proxy.New(proxy.Options{
		UpstreamWSURL:   ep.WSURL,
		UpstreamHTTPURL: ep.HTTPBaseURL,
		BrowserName:     ep.Browser,
		NoFocus:         *noFocus,
		Policy:          polEngine,
		Audit:           auditLogger,
	})
	if err != nil {
		connectCancel()
		return err
	}
	defer prx.Close()

	if ep.RequiresApproval {
		fmt.Fprintf(stdout, "Connecting to upstream %s (%s via %s)... Check %s and click Allow if prompted.\n", ep.Browser, proxy.SanitizeURLForDisplay(ep.WSURL), ep.Source, ep.Browser)
	} else {
		fmt.Fprintf(stdout, "Connecting to upstream %s (%s via %s)...\n", ep.Browser, proxy.SanitizeURLForDisplay(ep.WSURL), ep.Source)
	}
	if err := prx.Connect(connectCtx); err != nil {
		connectCancel()
		return err
	}
	connectCancel()

	srv, err := server.New(server.Config{
		ListenAddr:       *listen,
		AllowNonLoopback: *allowNonLoopback,
		RequireToken:     *requireToken || *token != "",
		ClientToken:      *token,
		StateDir:         *stateDir,
		Proxy:            prx,
	})
	if err != nil {
		return err
	}
	if err := srv.Listen(); err != nil {
		return err
	}

	browserURL := fmt.Sprintf("http://%s", srv.Addr())
	if srv.ClientToken() != "" {
		browserURL = fmt.Sprintf("http://%s/t/<REDACTED>", srv.Addr())
	}

	fmt.Fprintf(stdout, "\nBrowserLeash %s is running\n", version.Short())
	fmt.Fprintf(stdout, "  Proxy URL:    %s\n", browserURL)
	if srv.ClientToken() != "" {
		fmt.Fprintf(stdout, "  Client Auth:  required (stored in 0600 state.json; run `browserleash mcp-config --show-token` to print)\n")
	}
	fmt.Fprintf(stdout, "  Upstream:     %s (%s)\n", proxy.SanitizeURLForDisplay(ep.WSURL), ep.Browser)
	fmt.Fprintf(stdout, "  Mode:         %s\n", polEngine.Mode())
	fmt.Fprintf(stdout, "  Read-Only:    %v\n", polEngine.GlobalReadOnly())
	fmt.Fprintf(stdout, "  No-Focus:     %v\n", *noFocus)
	if *policyPath != "" {
		fmt.Fprintf(stdout, "  Policy File:  %s\n", *policyPath)
	}
	if *auditLogPath != "" {
		fmt.Fprintf(stdout, "  Audit Log:    %s (metadata only)\n", *auditLogPath)
	}
	if *stateDir != "" {
		fmt.Fprintf(stdout, "  State File:   %s (0600)\n", server.StateFilePath(*stateDir))
	}
	fmt.Fprintf(stdout, "\nRun `browserleash lock` from another terminal to engage the instant kill switch.\n")

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve()
	}()

	select {
	case <-ctx.Done():
		fmt.Fprintf(stdout, "\nShutting down BrowserLeash...\n")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = prx.Close()
		return nil
	case err := <-errCh:
		return err
	}
}

func cmdLock(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDirOrEmpty(), "Directory containing runtime state.json")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	var resp struct {
		Locked              bool `json:"locked"`
		DisconnectedClients int  `json:"disconnected_clients"`
	}
	if err := controlRequest(*stateDir, http.MethodPost, "/control/lock", &resp); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "BrowserLeash LOCKED (disconnected %d active client(s)). New connections will receive 423 Locked.\n", resp.DisconnectedClients)
	return nil
}

func cmdUnlock(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDirOrEmpty(), "Directory containing runtime state.json")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	var resp struct {
		Locked bool `json:"locked"`
	}
	if err := controlRequest(*stateDir, http.MethodPost, "/control/unlock", &resp); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "BrowserLeash UNLOCKED. Agents may connect again.\n")
	return nil
}

func cmdReadOnly(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("readonly", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDirOrEmpty(), "Directory containing runtime state.json")

	// Support both `cdpproxy readonly on --state-dir <dir>` and
	// `cdpproxy readonly --state-dir <dir> on`.
	var modeArg string
	flagArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		modeArg = args[0]
		flagArgs = args[1:]
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	remaining := fs.Args()
	if modeArg == "" {
		if len(remaining) != 1 {
			return errors.New("usage: browserleash readonly <on|off> [--state-dir <dir>]")
		}
		modeArg = remaining[0]
	} else if len(remaining) > 0 {
		return errors.New("usage: browserleash readonly <on|off> [--state-dir <dir>]")
	}

	var enabled bool
	switch strings.ToLower(strings.TrimSpace(modeArg)) {
	case "on":
		enabled = true
	case "off":
		enabled = false
	default:
		return fmt.Errorf("invalid readonly mode %q (expected \"on\" or \"off\")", modeArg)
	}

	var resp struct {
		ReadOnly bool `json:"readonly"`
	}
	payload := map[string]bool{"readonly": enabled}
	if err := controlRequestWithBody(*stateDir, http.MethodPost, "/control/readonly", payload, &resp); err != nil {
		return err
	}
	persistedMode := policy.ModeSafeAssist
	if resp.ReadOnly {
		persistedMode = policy.ModeLookOnly
	}
	if err := server.SaveProtectionMode(*stateDir, persistedMode); err != nil && stderr != nil {
		fmt.Fprintf(stderr, "warning: could not save mode preference for next restart: %v\n", err)
	}
	if resp.ReadOnly {
		fmt.Fprintf(stdout, "BrowserLeash global read-only mode: ON.\n")
	} else {
		fmt.Fprintf(stdout, "BrowserLeash global read-only mode: OFF.\n")
	}
	return nil
}

func cmdMode(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("mode", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDirOrEmpty(), "Directory containing runtime state.json")

	var modeArg string
	flagArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		modeArg = args[0]
		flagArgs = args[1:]
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	remaining := fs.Args()
	if modeArg == "" {
		if len(remaining) != 1 {
			return errors.New("usage: browserleash mode <look_only|ask_risky|safe_assist> [--state-dir <dir>]")
		}
		modeArg = remaining[0]
	} else if len(remaining) > 0 {
		return errors.New("usage: browserleash mode <look_only|ask_risky|safe_assist> [--state-dir <dir>]")
	}

	parsedMode, err := policy.ParseMode(strings.ToLower(strings.TrimSpace(modeArg)))
	if err != nil {
		return err
	}

	var resp struct {
		Mode     policy.Mode `json:"mode"`
		ReadOnly bool        `json:"readonly"`
	}
	payload := map[string]string{"mode": string(parsedMode)}
	if err := controlRequestWithBody(*stateDir, http.MethodPost, "/control/mode", payload, &resp); err != nil {
		return err
	}
	effectiveMode := resp.Mode
	if effectiveMode == "" {
		effectiveMode = parsedMode
	}
	if err := server.SaveProtectionMode(*stateDir, effectiveMode); err != nil && stderr != nil {
		fmt.Fprintf(stderr, "warning: could not save mode preference for next restart: %v\n", err)
	}
	fmt.Fprintf(stdout, "BrowserLeash guard mode: %s.\n", effectiveMode)
	return nil
}

// ResolveUpPolicyEngine builds the initial policy.Engine for `browserleash up`.
// Precedence:
//  1. Explicit CLI flags (--mode / --readonly)
//  2. Persisted mode in <stateDir>/desktop_prefs.json (or legacy ~/.cdpproxy fallback when eligible);
//     corrupt/symlinked preference files strictly fail closed to look_only.
//  3. Policy file mode/readonly (when --policy is supplied)
//  4. Fresh first-run default: Auto (safe) (safe_assist)
func ResolveUpPolicyEngine(
	stateDir, legacyDir, policyPath string,
	cliMode *policy.Mode,
	readonly bool,
	stderr io.Writer,
) (*policy.Engine, error) {
	var (
		polCfg policy.Config
		err    error
	)
	if strings.TrimSpace(policyPath) != "" {
		polCfg, err = policy.LoadConfigFile(policyPath)
		if err != nil {
			return nil, err
		}
	}

	effectiveOverride := cliMode
	if effectiveOverride == nil && !readonly && strings.TrimSpace(stateDir) != "" {
		savedMode, found, prefsErr := server.LoadProtectionModeWithLegacyFallback(stateDir, legacyDir)
		if prefsErr != nil {
			failClosed := policy.ModeLookOnly
			effectiveOverride = &failClosed
			if stderr != nil {
				fmt.Fprintf(stderr, "warning: saved mode preference is invalid (%v); failing closed to look_only\n", prefsErr)
			}
		} else if found {
			m := savedMode
			effectiveOverride = &m
		}
	}

	return policy.NewEngineWithMode(polCfg, effectiveOverride, readonly, server.DefaultProtectionMode, policyPath)
}

func cmdCloseTabs(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("close-tabs", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDirOrEmpty(), "Directory containing runtime state.json")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	var resp struct {
		Closed    int `json:"closed"`
		Remaining int `json:"remaining"`
	}
	if err := controlRequest(*stateDir, http.MethodPost, "/control/ai-tabs/close", &resp); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)
	}
	fmt.Fprintf(stdout, "Closed %d AI-created tab(s) (%d remaining).\n", resp.Closed, resp.Remaining)
	return nil
}

func cmdReload(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("reload", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDirOrEmpty(), "Directory containing runtime state.json")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	var resp struct {
		Reloaded    bool `json:"reloaded"`
		Reconnected bool `json:"reconnected"`
		ReadOnly    bool `json:"readonly"`
	}
	if err := controlRequest(*stateDir, http.MethodPost, "/control/reload", &resp); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Policy reloaded (readonly=%v, upstream_reconnected=%v).\n", resp.ReadOnly, resp.Reconnected)
	return nil
}

func cmdStatus(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDirOrEmpty(), "Directory containing runtime state.json")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	var status map[string]any
	if err := controlRequest(*stateDir, http.MethodGet, "/control/status", &status); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(status)
	}

	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "Version:\t%v\n", status["version"])
	fmt.Fprintf(tw, "Listen:\t%v\n", status["listen_addr"])
	fmt.Fprintf(tw, "Browser:\t%v\n", status["browser"])
	fmt.Fprintf(tw, "Upstream:\t%v (connected=%v)\n", status["upstream_ws_url"], status["upstream_connected"])
	fmt.Fprintf(tw, "Locked:\t%v\n", status["locked"])
	if modeVal, ok := status["mode"]; ok && modeVal != "" {
		fmt.Fprintf(tw, "Mode:\t%v\n", modeVal)
	}
	fmt.Fprintf(tw, "Read-Only:\t%v\n", status["readonly"])
	fmt.Fprintf(tw, "No-Focus:\t%v\n", status["no_focus"])
	fmt.Fprintf(tw, "Clients:\t%v\n", status["active_clients"])
	fmt.Fprintf(tw, "Sessions:\t%v\n", status["active_sessions"])
	fmt.Fprintf(tw, "Targets:\t%v\n", status["known_targets"])
	if aiTabs, ok := status["ai_tabs_count"]; ok {
		fmt.Fprintf(tw, "AI Tabs:\t%v\n", aiTabs)
	}
	pendingCount := 0
	if pendingSlice, ok := status["pending_approvals"].([]any); ok {
		pendingCount = len(pendingSlice)
	}
	grantsCount := 0
	if grantsSlice, ok := status["site_grants"].([]any); ok {
		grantsCount = len(grantsSlice)
	}
	fmt.Fprintf(tw, "Pending Approvals:\t%d\n", pendingCount)
	fmt.Fprintf(tw, "Active Grants:\t%d\n", grantsCount)
	fmt.Fprintf(tw, "Audit Events:\t%v\n", status["audit_count"])
	if errStr, ok := status["last_upstream_error"].(string); ok && errStr != "" {
		fmt.Fprintf(tw, "Last Error:\t%s\n", errStr)
	}
	return tw.Flush()
}

func cmdAudit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDirOrEmpty(), "Directory containing runtime state.json")
	tail := fs.Int("tail", 50, "Number of recent audit entries to display")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	var resp struct {
		Total   int64         `json:"total"`
		Entries []audit.Entry `json:"entries"`
	}
	path := fmt.Sprintf("/control/audit?tail=%d", *tail)
	if err := controlRequest(*stateDir, http.MethodGet, path, &resp); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)
	}
	if len(resp.Entries) == 0 {
		fmt.Fprintf(stdout, "No audit events recorded yet.\n")
		return nil
	}

	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "TIMESTAMP\tCLIENT\tDECISION\tMETHOD\tHOST\tREASON\n")
	for _, e := range resp.Entries {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			e.TS.Format(time.RFC3339),
			e.ClientID,
			e.Decision,
			e.Method,
			e.Host,
			e.Reason,
		)
	}
	return tw.Flush()
}

func cmdMCPConfig(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("mcp-config", flag.ContinueOnError)
	client := fs.String("client", "all", "Target MCP client (all|claude|codex|gemini|cursor)")
	browserURL := fs.String("url", "", "BrowserLeash local HTTP URL (defaults to active state or http://127.0.0.1:9333)")
	stateDir := fs.String("state-dir", defaultStateDirOrEmpty(), "Directory containing runtime state.json")
	showToken := fs.Bool("show-token", false, "Include the active client token from 0600 state.json when token auth is enabled")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	urlStr := strings.TrimSpace(*browserURL)
	if urlStr == "" {
		if st, err := server.ReadState(*stateDir); err == nil && st.ListenAddr != "" {
			urlStr = "http://" + st.ListenAddr
			if st.RequireToken {
				if *showToken && st.ClientToken != "" {
					urlStr += "/t/" + st.ClientToken
				} else {
					urlStr += "/t/<YOUR_TOKEN>"
				}
			}
		} else {
			urlStr = "http://127.0.0.1:9333"
		}
	}

	target := strings.ToLower(strings.TrimSpace(*client))
	switch target {
	case "all", "claude", "codex", "gemini", "cursor":
	default:
		return fmt.Errorf("unsupported --client %q (expected all|claude|codex|gemini|cursor)", *client)
	}

	mcpJSON := fmt.Sprintf(`{
  "mcpServers": {
    "chrome-devtools": {
      "command": "npx",
      "args": [
        "-y",
        "chrome-devtools-mcp@latest",
        "--browserUrl",
        %q
      ]
    }
  }
}`, urlStr)

	if target == "all" || target == "claude" {
		fmt.Fprintf(stdout, "# Claude Code (CLI)\n")
		fmt.Fprintf(stdout, "claude mcp add chrome-devtools -- npx -y chrome-devtools-mcp@latest --browserUrl %s\n\n", urlStr)
		fmt.Fprintf(stdout, "# Claude Desktop (claude_desktop_config.json)\n%s\n\n", mcpJSON)
	}
	if target == "all" || target == "codex" {
		fmt.Fprintf(stdout, "# Codex (~/.codex/config.toml)\n")
		fmt.Fprintf(stdout, "[mcp_servers.chrome-devtools]\ncommand = \"npx\"\nargs = [\"-y\", \"chrome-devtools-mcp@latest\", \"--browserUrl\", %q]\n\n", urlStr)
	}
	if target == "all" || target == "gemini" {
		fmt.Fprintf(stdout, "# Gemini CLI (~/.gemini/settings.json)\n%s\n\n", mcpJSON)
	}
	if target == "all" || target == "cursor" {
		fmt.Fprintf(stdout, "# Cursor (.cursor/mcp.json)\n%s\n", mcpJSON)
	}
	return nil
}

func cmdVersion(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	short := fs.Bool("short", false, "Print concise version only (e.g. v0.2.0)")
	asJSON := fs.Bool("json", false, "Output version metadata as JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(version.Current())
	}
	if *short {
		fmt.Fprintf(stdout, "%s\n", version.Short())
		return nil
	}
	fmt.Fprintf(stdout, "browserleash %s\n", version.Full())
	return nil
}

func cmdCheckUpdate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("check-update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Output update check result as JSON")
	timeout := fs.Duration("timeout", 5*time.Second, "Request timeout for GitHub Releases check")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *timeout <= 0 {
		return errors.New("--timeout must be greater than zero")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	checker := NewUpdateChecker()
	checker.Timeout = *timeout
	res := checker.Check(ctx)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
		if res.Status == updater.StatusError {
			return errors.New(res.Message)
		}
		return nil
	}

	switch res.Status {
	case updater.StatusUpdateAvailable:
		fmt.Fprintf(stdout, "Update available: v%s -> v%s\n", res.CurrentVersion, res.LatestVersion)
		if res.ReleaseURL != "" {
			fmt.Fprintf(stdout, "  Release:  %s\n", res.ReleaseURL)
		}
		fmt.Fprintf(stdout, "  Homebrew: brew upgrade browserleash\n")
		fmt.Fprintf(stdout, "  Desktop:  brew upgrade --cask browserleash\n")
		return nil
	case updater.StatusUpToDate:
		fmt.Fprintf(stdout, "BrowserLeash is up to date (v%s).\n", res.CurrentVersion)
		return nil
	case updater.StatusNoReleases:
		fmt.Fprintf(stdout, "No public releases published yet (current: v%s).\n", res.CurrentVersion)
		return nil
	default:
		return errors.New(res.Message)
	}
}

func controlRequest(stateDir, method, path string, out any) error {
	return controlRequestWithBody(stateDir, method, path, nil, out)
}

func controlRequestWithBody(stateDir, method, path string, reqBody any, out any) error {
	st, err := server.ReadState(stateDir)
	if err != nil {
		return fmt.Errorf("could not read BrowserLeash runtime state (%s): %w (is `browserleash up` running?)", server.StateFilePath(stateDir), err)
	}
	var bodyReader io.Reader
	if reqBody != nil {
		data, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}
	reqURL := fmt.Sprintf("http://%s%s", st.ListenAddr, path)
	req, err := http.NewRequest(method, reqURL, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+st.ControlToken)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("connect to BrowserLeash at %s: %w", st.ListenAddr, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("control API %s returned HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}
