# BrowserLeash Desktop — Permanent QA Test Case Library

Use these cases to verify the desktop app on macOS, Windows 11 and Linux. Run the Go race tests and the frontend tests alongside the platform checks.

## Test categories

| Tag | What to check |
| --- | --- |
| `[Happy path]` | Typical workflow with valid inputs |
| `[Recovery]` | Disconnects, refusals and recovery from errors |
| `[Boundary]` | Extreme input, window sizes, timing or malformed data |
| `[Adversarial]` | Privacy, injection, symlink and concurrency risks |
| `[AUTO-GO]` | Covered by `go test -race -count=1 ./...` (root and/or `desktop/`) |
| `[AUTO-UI]` | Covered by `desktop/frontend` Vitest + headless Chromium (`approval-layout.test.ts`, `format.test.ts`, `theme.test.ts`) |
| `[SANDBOX-MAC]` | Executed in clean macOS Tart GUI VM with real signed Google Chrome |
| `[SANDBOX-WIN]` | Executed in Windows Sandbox / Win11 GUI with built `BrowserLeash.exe` |
| `[SANDBOX-LINUX]` | Executed on Linux (`xvfb-run` + Chromium/Chrome) |

### Coverage by category
- `[Happy path]`  `QA-01`, `QA-02`, `QA-03`, `QA-05`, `QA-06`, `QA-07`, `QA-08`, `QA-09`, `QA-10`, `QA-11`, `QA-12`, `QA-13`, `QA-24`, `QA-26`, `QA-27`, `QA-28`, `QA-29`, `QA-30`
- `[Recovery]`  `QA-04`, `QA-19`, `QA-20`, `QA-21`, `QA-22`, `RG-03`, `RG-05`
- `[Boundary]`  `QA-14`, `QA-16`, `QA-18`, `QA-23`, `QA-25`, `RG-02`, `RG-04`, `RG-07`
- `[Adversarial]`  `QA-15`, `QA-17`, `QA-31`, `QA-32`, `QA-33`, `QA-34`, `QA-35`, `QA-36`, `RG-01`, `RG-06`, `RG-08`

---

## Dimension 1 — First-Launch & Disconnected Onboarding (`QA-01` – `QA-05`)

### QA-01: Cold Launch Default State & Honest Disconnected Signals `[AUTO-UI]` `[SANDBOX-MAC]` `[SANDBOX-WIN]`
- **Preconditions**: Fresh user profile (no `localStorage`, no Chrome remote debugging active, no proxy running).
- **Steps**:
  1. Launch BrowserLeash Desktop even when OS appearance is set to Dark mode.
  2. Inspect the `Guard` tab Hero Card and switch to the `Activity` tab.
- **Expected Result**:
  - Window opens in Light theme (`#f6f8fa` background) with the `Guard` tab selected.
  - Hero Card displays neutral gray dot, `Chrome not connected`, `Not connected` pill, and the 2-step onboarding box.
  - **Zero** green `All clear` badge appears anywhere while disconnected.
  - `Activity` tab shows muted `0` badge, neutral gray `Waiting for Chrome` pill, plain-English waiting explanation, `○ Waiting for Chrome` status footer, and zero `Simulate blocked attempt` button.

### QA-02: One-Click `chrome://inspect/#remote-debugging` Copy `[AUTO-UI]` `[SANDBOX-MAC]` `[SANDBOX-WIN]`
- **Preconditions**: App is in disconnected state on `Guard` tab.
- **Steps**:
  1. Click `Copy chrome://inspect/#remote-debugging` inside Step 1 of the Hero Card.
  2. Paste clipboard contents into Chrome's address bar.
- **Expected Result**:
  - Clipboard receives exact string `chrome://inspect/#remote-debugging` with zero leading/trailing whitespace.
  - Button temporarily confirms `Copied chrome://inspect/#remote-debugging` and toast notifies copy success.

### QA-03: Prompt-Free Chrome Debugging Readiness Probe `[AUTO-GO]` `[AUTO-UI]` `[SANDBOX-MAC]`
- **Preconditions**: Chrome running with Remote Debugging turned OFF, then turned ON at `chrome://inspect/#remote-debugging`.
- **Steps**:
  1. Observe the status chip in Step 1 before toggling Remote Debugging in Chrome.
  2. Toggle Remote Debugging ON in Chrome and wait up to 3 seconds without clicking `Connect Chrome`.
- **Expected Result**:
  - Before toggle: chip shows `Chrome debugging is off` (amber) without triggering Chrome's "Allow remote debugging?" dialog.
  - After toggle: chip updates automatically to `Chrome debugging ready · port 9222` (green) with zero intrusive Chrome popups until the user clicks `Connect Chrome`.

### QA-04: Browser Target Selector & Custom Loopback Port Validation `[AUTO-GO]` `[AUTO-UI]`
- **Preconditions**: App is disconnected on `Guard` tab.
- **Steps**:
  1. Switch target dropdown to `Custom port…`, enter `0`, `70000`, and `abc`, clicking `Connect Chrome` after each.
  2. Enter valid loopback port `9229`, select `Brave`, then reload the view.
- **Expected Result**:
  - Invalid ports are rejected inline (`Enter a valid port number between 1 and 65535.`) with zero network calls.
  - Valid loopback target selection persists in `localStorage` and only ever dials `127.0.0.1:<port>` (never non-loopback hosts).

### QA-05: Initial Chrome "Allow" Handshake & Protected Transition `[SANDBOX-MAC]` `[SANDBOX-WIN]`
- **Preconditions**: Chrome open with 2 normal tabs (`github.com`, `docs.python.org`) and 2 private tabs (`mail.google.com`, `accounts.google.com`), Remote Debugging enabled.
- **Steps**:
  1. Click `Connect Chrome`.
  2. Click `Allow` in Chrome's native remote debugging confirmation dialog.
- **Expected Result**:
  - Hero transitions cleanly to green status dot, `Chrome is protected`, `Protected` pill, `Pause` button, `2 tabs visible · 2 private hidden ▾`, and `Show window`.
  - No unsolicited Chrome focus stealing occurs after the handshake completes.

---

## Dimension 2 — Core User Workflows (`QA-06` – `QA-13`)

### QA-06: Pause / Resume Kill Switch & Disconnect Lifecycle `[AUTO-GO]` `[SANDBOX-MAC]`
- **Preconditions**: Chrome connected and guarded; an AI MCP client attached.
- **Steps**:
  1. Click `Pause` on the Hero Card.
  2. Send a CDP request from the AI tool; observe result.
  3. Click `Resume`, then click `Disconnect`.
- **Expected Result**:
  - `Pause` immediately disconnects/blocks active AI tool sessions, turns Hero dot/pill amber (`Guard paused` / `Paused`), and shows `Resume`.
  - `Resume` restores normal guard enforcement cleanly.
  - `Disconnect` shuts down the local listener cleanly and returns Hero to the 2-step disconnected state.

### QA-07: Three-Level AI Permission Switching (`Read only` | `Ask first` | `Auto (safe)`) `[AUTO-GO]` `[AUTO-UI]` `[SANDBOX-MAC]`
- **Preconditions**: Chrome connected and guarded.
- **Steps**:
  1. Switch sequentially across `Read only`, `Ask first`, and `Auto (safe)` using mouse click and Left/Right arrow keys.
  2. Verify active pill, plain-English description, and backend policy mode.
- **Expected Result**:
  - Wire modes map strictly to `look_only`, `ask_risky`, and `safe_assist`.
  - `Read only` blocks all clicks/typing/JS writes; `Ask first` gates risky writes behind HITL approval; `Auto (safe)` (fresh first-run default) allows interactions on normal tabs while keeping all 88 built-in + custom private sites strictly isolated and blocking silent downloads, local file uploads, permission grants, and browser crashes.

### QA-08: Real OS Auto-Detection & 3-State AI Tool Card `[AUTO-GO]` `[AUTO-UI]` `[SANDBOX-MAC]` `[SANDBOX-WIN]`
- **Preconditions**: Host has Gemini CLI configured, Claude Code installed (on `PATH` or `~/.claude`), Codex CLI and Cursor not installed.
- **Steps**:
  1. Open `Guard` tab and inspect `AI Tools on This Computer`.
  2. Click `✓ Connected` on Gemini CLI, then click `Copy prompt`.
  3. Click `Connect` on Claude Code.
  4. Expand `Other AI tool or manual setup (Expert)`.
- **Expected Result**:
  - Detection is strictly read-only (zero files created/modified during discovery; zero macOS TCC permission prompts).
  - Gemini CLI shows `✓ Connected` and expands `"What tabs do I have open?"` + `Copy prompt`.
  - Claude Code shows `Connect`, writes/merges `~/.claude.json` atomically with backup on click, transitions to `✓ Connected`, and auto-expands its verify prompt.
  - Undetected tools (`Codex CLI`, `Cursor`) and `Other MCP client / Antigravity` + `--browserUrl` flag stay cleanly tucked inside the collapsed Expert disclosure.
  - Zero `1-click setup` pill appears anywhere in the UI.

### QA-09: `Tabs Visible to AI` Popover & `Show window` Action `[AUTO-GO]` `[AUTO-UI]` `[SANDBOX-MAC]`
- **Preconditions**: Connected Chrome with 2 normal tabs + 2 private tabs.
- **Steps**:
  1. Click `2 tabs visible · 2 private hidden ▾`.
  2. Inspect the modal list and hidden summary bar.
  3. Click `Show window`, then close the modal with `Esc` or `Done`.
- **Expected Result**:
  - Modal lists ONLY the 2 non-sensitive hosts/titles (`github.com`, `docs.python.org`) and displays `2 sensitive tabs hidden by Blocked sites`.
  - **Zero** private tab URLs, domains, titles, or query strings ever appear in the modal or API response.
  - Clicking `Show window` brings the connected Chrome window to the front and reports status feedback.

### QA-10: HITL Risky Action Approval Banner (`Allow once` / `Allow 15m` / `Block`) `[AUTO-GO]` `[AUTO-UI]` `[SANDBOX-MAC]`
- **Preconditions**: Connected in `Ask first` mode.
- **Steps**:
  1. Trigger a risky AI action (e.g. `Runtime.evaluate` or click) on `example.com`.
  2. Observe the amber `Approval Needed` contextual banner on the `Guard` tab and badge increment on `Activity`.
  3. Click `Allow example.com (15m)` -> verify `15m access:` grant pill appears; click `×` on the pill to revoke.
  4. Trigger another risky action and click `Block`.
- **Expected Result**:
  - Countdown timer ticks smoothly every 1s.
  - `Allow 15m` grants temporary origin-scoped approval and shows a revocable pill; revoking immediately requires approval again.
  - `Block` denies the CDP call and records a human-readable `Blocked` entry in `Activity`.

### QA-11: Live Guard Log — Pure Real-Time Audit Stream & Human-Readable Actions `[AUTO-GO]` `[AUTO-UI]` `[SANDBOX-MAC]`
- **Preconditions**: Connected in `Read only` or `Ask first` mode with active AI CDP commands (`Target.getTargets`, `Browser.getVersion`, `Page.navigate` on `github.com`, blocked access to `mail.google.com`).
- **Steps**:
  1. Switch to `Activity` tab.
  2. Inspect the header pill, footer status line, and activity rows.
- **Expected Result**:
  - `Activity` tab contains NO `Simulate blocked attempt` button — it is a calm, pure real-time audit stream (`● Real-time audit stream` when connected, `○ Waiting for Chrome` when disconnected).
  - Real CDP methods display in plain English (`Checked open tabs`, `Verified browser connection`, `Opened page`, `Inspected page`, `Clicked or typed`, `Took screenshot`, `Inspected network`, `Updated site rules`) with safe target hostname subtitles (`github.com`) and zero raw CDP jargon or sensitive URL paths/queries/titles.

### QA-12: Rules Tab — Custom Private Site Add / Remove, Categorized 78 Built-Ins & Instant Reload `[AUTO-GO]` `[AUTO-UI]` `[SANDBOX-MAC]`
- **Preconditions**: Chrome connected with an open tab at `admin.internal.test`.
- **Steps**:
  1. Open `Rules` tab; inspect `Private Sites Always Hidden` pill (`78 built-in + 0 custom`).
  2. Enter `admin.internal.test` and click `Add`.
  3. Query `http://127.0.0.1:9333/json/list`.
  4. Click `×` on the `admin.internal.test` chip to remove it.
  5. Expand `View built-in protected sites (78)` and inspect all 5 categories.
- **Expected Result**:
  - Custom rule saves atomically (`0600` file permissions) and applies immediately: `admin.internal.test` disappears from `/json/list` within 1 second and pill reads `78 built-in + 1 custom`.
  - Removing the chip restores visibility immediately and updates pill back to `78 built-in + 0 custom`.
  - Built-in 78 private sites are organized into 5 collapsible categories (`Email & Messaging`, `Passwords & Identity`, `Banking, Brokers & Payments`, `Cloud, DevOps & Registrars`, `Personal Cloud & Photos`) with per-category counts.

### QA-13: Rules Tab — Temporarily Allow Private Sites 2-Step Confirmation, Countdown & `Lock now` `[AUTO-GO]` `[AUTO-UI]` `[SANDBOX-MAC]`
- **Preconditions**: Chrome connected in `Ask first` mode with a private web tab (`mail.google.com`) and an internal tab (`chrome://settings`).
- **Steps**:
  1. On `Rules` tab under `Advanced & Expert`, inspect `Temporarily Allow Private Sites` and click `Allow temporarily…`.
  2. Verify the confirmation dialog focuses `Cancel` by default and explains `chrome://` & extensions always remain hidden; choose `5 min`, then click `Allow for 5 min`.
  3. Observe the amber `Temporarily Allowing Private Sites` countdown banner and check `/json/list`.
  4. Click `Lock now` on the banner (or on `Rules` tab).
- **Expected Result**:
  - During the timed window: normal and protected web tabs are temporarily accessible, while `chrome://`, `chrome-extension://`, and `browser_ui` internal targets remain **unconditionally hidden**.
  - Override is strictly in-memory (never persisted to `desktop_prefs.json` or `policy.yaml` across app restarts).
  - Clicking `Lock now` immediately restores `Ask first` mode, hides private tabs again, removes the amber banner, and logs `Temporary full access ended` in `Activity`.

---

## Dimension 3 — Edge Cases, Dirty Data & Boundary Inputs (`QA-14` – `QA-18`)

### QA-14: Long Domains (152+ Bytes), Unicode IDNs & Expanded IPv6 Origins `[AUTO-GO]` `[AUTO-UI]`
- **Preconditions**: Pending HITL approval and/or custom blocked site with a 152-byte hostname, non-default port (`:8443`), Unicode origin, or expanded IPv6 literal.
- **Steps**:
  1. Render approval card and 15m grant pill with 152-byte domain on `:443` vs `:8443`.
  2. Add a long custom domain in `Rules` tab.
- **Expected Result**:
  - `.approval-headline` and `.approval-domain` wrap cleanly (`overflow-wrap: anywhere`) with zero horizontal overflow at `460px` and `440px` widths.
  - Distinct ports `:443` vs `:8443` keep distinct grant/revoke keys; exact backend Unicode/IPv6 origin spelling is preserved verbatim on revoke.

### QA-15: Malicious / Dirty Tab Titles & Profile Names (XSS, Bidi, Control Chars) `[AUTO-GO]` `[AUTO-UI]`
- **Preconditions**: Browser tab title contains `<img src=x onerror=alert(1)>`, RTL override (`U+202E`), C0/C1 controls (`U+009B`), or query secrets (`?token=secret`).
- **Steps**:
  1. Inspect Hero subtitle, `Tabs Visible to AI` modal, and `Activity` log.
  2. Audit `main.ts` for DOM sinks.
- **Expected Result**:
  - Zero `innerHTML`, `outerHTML`, or `insertAdjacentHTML` usage in `main.ts` (strict `textContent` rendering only).
  - Control/bidi/path/email-like profile names fail closed; visible tabs never expose paths, query strings, or credentials.

### QA-16: Zero Tabs vs 30+ Open Tabs & Multi-Profile Chrome `[AUTO-GO]` `[SANDBOX-MAC]`
- **Preconditions**: (a) All open Chrome tabs are private (0 visible tabs); (b) 35+ normal tabs open across multiple Chrome profiles.
- **Steps**:
  1. Open `Tabs Visible to AI` in case (a), then in case (b).
- **Expected Result**:
  - Case (a): Modal cleanly reports `No open tabs are currently visible to AI. Every open tab is protected by Blocked sites.` and disables `Show window` with clear tooltip.
  - Case (b): List scrolls smoothly inside `.tabs-dialog-body` (`max-height: 210px`) without expanding or overflowing the dialog.

### QA-17: Corrupt / Invalid AI Tool Config Files (Malformed JSON / TOML / Symlink / FIFO) `[AUTO-GO]`
- **Preconditions**: `~/.gemini/settings.json` contains malformed JSON; `~/.claude.json` is a symlink or FIFO named pipe.
- **Steps**:
  1. Call `GetToolStatuses()` and attempt `AutoConnectTool`.
- **Expected Result**:
  - Read-only detection handles malformed JSON cleanly (`state: invalid_config`) without crashing or hanging on FIFOs.
  - Auto-connect refuses to overwrite corrupt files without user intervention and never follows unsafe symlinks/FIFOs.

### QA-18: Consecutive Mode-Switch Noise Collapsing in Activity Feed `[AUTO-UI]`
- **Preconditions**: User clicks `Read only` -> `Ask first` -> `Auto (safe)` -> `Read only` 4 times consecutively between real blocked/allowed events.
- **Steps**:
  1. Switch to `Activity` tab.
- **Expected Result**:
  - Consecutive mode-switch audit entries collapse cleanly into a single latest mode-change row while preserving every real AI `Blocked` / `Allowed` event above, between, and below.

---

## Dimension 4 — Permissions, Disconnects & Error Recovery (`QA-19` – `QA-22`)

### QA-19: Mid-Session Chrome Crash / Quit & Auto-Reconnect Banner `[AUTO-GO]` `[SANDBOX-MAC]`
- **Preconditions**: Chrome connected and guarded.
- **Steps**:
  1. Force-quit Chrome while BrowserLeash remains open.
  2. Observe Hero Card and `Activity` tab.
  3. Relaunch Chrome with Remote Debugging enabled.
- **Expected Result**:
  - Hero immediately switches from green `Chrome is protected` to amber `Reconnecting to Chrome…` (never stays falsely green).
  - `Show window`, `Simulate blocked attempt`, and `Temporary Full Access` disable safely until upstream reconnects.

### QA-20: Chrome "Allow" Prompt Denied or Timed Out `[AUTO-GO]` `[SANDBOX-MAC]`
- **Preconditions**: Disconnected state; user clicks `Connect Chrome` and clicks `Cancel`/`Deny` on Chrome's permission prompt (or ignores it).
- **Steps**:
  1. Click `Connect Chrome` and decline Chrome's dialog.
- **Expected Result**:
  - Connect button leaves `Connecting…` state cleanly (never permanently stuck).
  - Inline hint explains the issue in plain English and allows immediate retry.

### QA-21: External CLI Takeover & Read-Only Fallback `[AUTO-GO]` `[AUTO-UI]`
- **Preconditions**: Standalone `browserleash` CLI already listening on `127.0.0.1:9333`.
- **Steps**:
  1. Launch BrowserLeash Desktop.
  2. Inspect titlebar/tab-bar badge, Hero Card, and `Rules` tab.
- **Expected Result**:
  - Displays `External` badge (`#cli-badge` on macOS, `#top-cli-badge` on Windows/Linux).
  - Hides `Disconnect`, disables desktop-only `Show window`, and marks CLI-managed policy read-only (`Active (CLI policy)`) with clear explanation.

### QA-22: Offline / Failed Update Check & Local Proxy Copy `[AUTO-UI]`
- **Preconditions**: Network blocked or GitHub API unreachable.
- **Steps**:
  1. Open `Rules` tab -> `Advanced & Expert`.
  2. Click `Copy` next to `Local Proxy Endpoint` and click `Check for Updates…`.
- **Expected Result**:
  - `Copy` copies live proxy URL (e.g. `http://127.0.0.1:9333`) and shows toast confirmation.
  - `Check for Updates…` handles network failure gracefully, displays concise error text without raw stack traces, and re-enables the button.

---

## Dimension 5 — Dynamic UI, 0px Layout Stability & Theme Fidelity (`QA-23` – `QA-26`)

### QA-23: Strict `0px` Height Jump Across 3 Permission Modes (Light & Dark) `[AUTO-UI]` `[SANDBOX-MAC]`
- **Preconditions**: Connected on `Guard` tab at `460×596`.
- **Steps**:
  1. Measure `#mode-card` height and `#tools-card` top Y-coordinate while clicking `Read only` -> `Ask first` -> `Auto (safe)` in Light theme.
  2. Toggle Dark theme and repeat measurements.
- **Expected Result**:
  - Height spread and downstream card Y-offset spread are strictly `<= 0.5px` (`0px` visual jump) in BOTH Light and Dark themes.

### QA-24: Light & Dark Theme Toggle, Persistence & WCAG Contrast `[AUTO-UI]`
- **Preconditions**: App running in Light theme.
- **Steps**:
  1. Click the theme toggle button; reload the page; inspect CSS variables and native window theme sync.
  2. Tab through all interactive controls with the keyboard.
- **Expected Result**:
  - Theme switches smoothly between Light (`#f6f8fa` / `#ffffff`) and Dark (`#11151b` / `#181e27`), persists in `browserleash_theme` (with legacy `cdpproxy_theme` fallback), updates `<meta name="color-scheme">`, and invokes `SetWindowTheme`.
  - All `:focus-visible` outlines use `var(--focus-ring)` meeting WCAG 2.1 `>= 3.0:1` non-text contrast; Dark setup text meets WCAG AA `>= 4.5:1`.

### QA-25: Compact Window Sizing (`460×596` Default, `440×540` Min) & Zero Clipping `[AUTO-UI]` `[SANDBOX-MAC]` `[SANDBOX-WIN]`
- **Preconditions**: App running at default size (`460×596` macOS/Linux; `460×628` Windows outer frame) and resized down to min size (`440×540` client).
- **Steps**:
  1. Visit `Guard` (disconnected & connected), `Activity`, and `Rules` tabs at both sizes.
  2. Check `document.documentElement.scrollWidth <= window.innerWidth` and inspect all buttons/chips.
- **Expected Result**:
  - Zero horizontal overflow (`scrollWidth <= innerWidth`) and zero clipped buttons or truncated primary actions on any of the 3 tabs.

### QA-26: Keyboard Navigation & `prefers-reduced-motion` Support `[AUTO-UI]`
- **Preconditions**: App focused via keyboard only.
- **Steps**:
  1. Use `ArrowLeft` / `ArrowRight` on the 3-tab bar and 3-mode radiogroup.
  2. Open `Tabs Visible to AI` and press `Escape`.
  3. Enable `prefers-reduced-motion: reduce`.
- **Expected Result**:
  - Arrow keys move focus and selection cleanly; `Escape` closes modals; reduced-motion suppresses transitions/animations cleanly.

---

## Dimension 6 — Cross-Platform OS Parity (`QA-27` – `QA-30`)

### QA-27: macOS Inset Titlebar Clearance, Ad-Hoc Signing & Single LaunchServices Entry `[AUTO-UI]` `[SANDBOX-MAC]`
- **Preconditions**: `BrowserLeash.app` built from clean worktree and installed to `/Applications/BrowserLeash.app`.
- **Steps**:
  1. Verify `.titlebar` left padding (`>= 88px`) on macOS Tahoe/Sequoia so traffic lights (`maxX = 79px`) never overlap the Leash Hound icon.
  2. Run `codesign --verify --deep --strict /Applications/BrowserLeash.app` and check LaunchServices registration.
- **Expected Result**:
  - Brand Leash Hound icon renders cleanly at `left >= 88px`; single LaunchServices entry; strict ad-hoc signature valid; zero stray background processes after quit.

### QA-28: Windows Multi-Size Leash Hound `.ico` in Taskbar & Window Corner `[AUTO-GO]` `[SANDBOX-WIN]`
- **Preconditions**: `desktop/build/windows/icon.ico` tracked in git (not gitignored) and `BrowserLeash.exe` built via Wails on Windows.
- **Steps**:
  1. Run `go test -race -run TestWindowsLeashHoundICOEmbedded ./...` inside `desktop/`.
  2. Launch `BrowserLeash.exe` on Windows 11 / Windows Sandbox and capture taskbar + window corner screenshot.
- **Expected Result**:
  - ICO embeds all 7 PNG frames (`16, 24, 32, 48, 64, 128, 256`) with crisp Leash Hound + emerald collar pixels.
  - Both the Windows taskbar button and the top-left Win32 window titlebar corner display the Leash Hound icon (never the blank default Windows executable icon).

### QA-29: Windows Strictly Single Native Title Bar & Zero Bottom Clipping `[AUTO-GO]` `[AUTO-UI]` `[SANDBOX-WIN]`
- **Preconditions**: `BrowserLeash.exe` launched on Windows (`data-platform="windows"`).
- **Steps**:
  1. Verify `#app-titlebar` computed `display` is `none` and `.top-tabs-bar` sits at `y = 0` directly beneath the native Win32 titlebar.
  2. Verify compact theme toggle (`#top-theme-toggle-btn`) is visible on the right edge of `.top-tabs-bar`.
  3. Switch through `Guard`, `Activity`, and `Rules` tabs on Windows and inspect window bottom margin (`height = 596 + 32 = 628`).
- **Expected Result**:
  - Strictly **ONE** `BrowserLeash` titlebar (native Win32 with embedded Leash Hound icon) — zero duplicate double titlebar.
  - Zero clipped cards or cut-off bottom controls across all 3 tabs.

### QA-30: Linux GTK3 / WebKit2GTK-4.1 Single Titlebar & `xvfb-run` Parity `[SANDBOX-LINUX]`
- **Preconditions**: Linux build running under `xvfb-run` with Chromium/Chrome.
- **Steps**:
  1. Run root & desktop `go vet ./...` and `go test -race -count=1 ./...` on Linux.
  2. Launch desktop binary under `xvfb-run` and verify `data-platform="linux"` hides duplicate HTML titlebar and renders all 3 tabs cleanly.
- **Expected Result**:
  - All Linux Go `-race` tests pass 100%; UI renders crisply with single native GTK titlebar and zero clipping.

---

## Dimension 7 — Security, Privacy & Concurrency Regression Locks (`QA-31` – `QA-36`)

### QA-31: Unconditional Isolation of `chrome://`, `chrome-extension://` & `browser_ui` Targets `[AUTO-GO]` `[SANDBOX-MAC]`
- **Preconditions**: Chrome open with `chrome://settings`, a `chrome-extension://` background/options page, a `browser_ui` internal target, and a normal web tab.
- **Steps**:
  1. Query `/json/list` in normal mode AND while **Temporary Full Access** is active.
  2. Attempt direct `/devtools/page/<id>` WebSocket attach to any internal target.
- **Expected Result**:
  - Internal targets (`chrome://`, `chrome-extension://`, `devtools://`, `browser_ui`) are **100% hidden and denied** both in normal mode AND during Temporary Full Access.

### QA-32: Generation-Fenced Temporary Full Access Expiry Under `-race -cpu=1` `[AUTO-GO]`
- **Preconditions**: Simulated clock advancing 1ms past Full Access deadline under `go test -race -cpu=1 -count=10`.
- **Steps**:
  1. Enqueue/dispatch `Runtime.consoleAPICalled` and `Network.loadingFailed` on a directly protected subframe 1ms after Full Access expiry.
- **Expected Result**:
  - Synchronous deadline & generation verification drops/blocks 10/10 events with **0 leaks** and zero data races.

### QA-33: Full Subtree & Deeply Nested (65+ Level) Subframe De-Escalation `[AUTO-GO]`
- **Preconditions**: Protected parent iframe with ordinary grandchild/65+-level descendant frames; same-document SPA navigation (`Page.navigatedWithinDocument`) from allowed path into protected path during Full Access.
- **Steps**:
  1. Trigger `frameDetached`, repeated `/control/reload` policy recomputations, and Full Access expiry.
  2. Dispatch `consoleAPICalled`, `loadingFailed`, and `responseReceived` from grandchild and SPA-navigated subframes.
- **Expected Result**:
  - Full denied subtree is computed via cycle-safe visited traversal (no 64-level cap) BEFORE revoking execution contexts and request grants.
  - Same-document SPA URLs are tracked even during Full Access so expiry/recomputation blocks 100% of restricted subframe events across repeated reloads.

### QA-34: `Audits.issueAdded` Zero RLock Deadlock & `/json/new` Pre-Write Morph Guard `[AUTO-GO]`
- **Preconditions**: Concurrent `Audits.issueAdded` events alongside policy reload/lock writes; `/json/new` creation and `/devtools/page` morph attempts to blocked URLs.
- **Steps**:
  1. Execute proxy `-race` suite covering `Audits.issueAdded` lock ordering and `/json/new` + `/devtools/page` pre-write target filtering.
- **Expected Result**:
  - Zero RLock-to-Lock deadlocks; blocked URLs passed to `/json/new` or morphed mid-session are rejected before writing upstream or leaking frames.

### QA-35: Approval Click-Jacking & Stale Out-of-Order RPC Protection `[AUTO-UI]`
- **Preconditions**: Queue of 2 pending approvals (`ap_1`, `ap_2`); in-flight `GetStatus()` RPC racing with live `browserleash:status` event.
- **Steps**:
  1. Press pointer down on `Allow once` for `ap_1`; shift queue head to `ap_2` before `click` fires.
  2. Deliver a newer `snapshot_seq` unlocked event before a delayed locked `GetStatus()` reply arrives.
- **Expected Result**:
  - Stale pointer click on shifted head is silently rejected (cannot approve `ap_2`).
  - Stale RPC response is discarded by `StatusSyncGuard` so UI never reverts to outdated state.

### QA-36: Atomic `0600` Policy Persistence & Case-Sensitive Path Rules `[AUTO-GO]`
- **Preconditions**: Custom policy adding case-sensitive path rule (e.g. `example.com/Admin`) and domain rule (`internal.example.com`).
- **Steps**:
  1. Save custom blocked site via Desktop API; inspect file permissions and atomic rename behavior.
  2. Verify path matching preserves case sensitivity while host matching is case-insensitive.
- **Expected Result**:
  - Policy file is written atomically via temp file + rename with `0600` permissions; no symlink/FIFO clobbering; path rules enforce exact case rules.

---

## Regression tests (`RG-01` – `RG-08`)

Run these tests before merging changes to permissions, tool detection or packaging.

### RG-01: Self-Test (`Test guard`) Never Hijacks a Queued Real Approval `[Adversarial]` `[AUTO-UI]`

- **Assertion**:
  1. When a real pending approval (`dry_run !== true`) exists, `Simulate blocked attempt` (`#test-guard-btn`) is disabled and `handleTestGuard()` refuses to invoke `TestGuard`.
  2. If a real approval (`real-1`) races in ahead of a dry-run self-test (`test-1`) in FIFO order, `#approval-kind-label` displays `Real AI request`, `#notice-banner` surfaces the explicit warning (`Warning: The card below is a REAL AI request — your dry-run test is queued behind it`), and approval buttons bind strictly by `request_id` + `ApprovalActionGuard` so a dry-run interaction can NEVER approve `real-1`.

### RG-02: Standalone Windows `go build` & `wails build -s -nopackage` Both Embed `.rsrc` Leash Hound + `RT_VERSION` `.syso` `[Boundary]` `[AUTO-GO]` `[SANDBOX-WIN]`

- **Assertion**:
  - Both `rsrc_windows_amd64.syso` (`Machine=0x8664`) and `rsrc_windows_arm64.syso` (`Machine=0xAA64`) embed `RT_ICON` IDs `1..7` matching `desktop/build/windows/icon.ico` (16..256 PNG-in-ICO Leash Hound + emerald collar), `RT_GROUP_ICON` ID `3` (`winc.AppIconID`), `RT_VERSION` ID `1` (`VS_VERSIONINFO` matching `desktop/build/windows/info.json` `ProductVersion`), and `RT_MANIFEST` ID `1` (`permonitorv2`).
  - Both `GOOS=windows go build -tags production` AND `wails build -s -nopackage` link cleanly with zero `too many .rsrc sections` errors and embed Leash Hound icon + PE `ProductVersion` in `BrowserLeash.exe`.

### RG-03: Activity Tab Never Shows Green `All clear` or `Test guard` When Chrome Upstream Is Disconnected `[Recovery]` `[AUTO-UI]`

- **Assertion**:
  - When `status.running === true` and `status.upstream_connected === false`, Activity tab displays neutral gray `Waiting for Chrome` pill (NEVER green `All clear`), sets Activity tab badge to muted `0`, and hides `#activity-footer` / `#test-guard-btn`.

### RG-04: 90+ Char Long-Domain Approval Origin & Action Buttons Never Overflow 460px Card `[Boundary]` `[AUTO-UI]`

- **Assertion**:
  - Rendering a 90+ character approval origin (`sub-alpha-...example.com:8443`) in headless Chromium at `460×596` keeps `document.documentElement.scrollWidth <= window.innerWidth`, `#approval-domain-badge` strictly within `#approval-card` bounds, and every button inside `#approval-actions` strictly within `[cardRect.left, cardRect.right]`.

### RG-05: Claude Desktop Directory Alone Never Falsely Detects `Claude Code` or Writes `~/.claude.json` `[Recovery]` `[AUTO-GO]` `[AUTO-UI]`

- **Assertion**:
  - Having only `~/Library/Application Support/Claude` (or `/Applications/Claude.app`) without `claude` CLI on `PATH`, `~/.claude`, or `~/.claude.json` reports `claude.Installed == false` (`DetectedCount == 0`).
  - When `claude_desktop_config.json` already exists as a regular file, both Go (`label: "Claude Desktop"`) and frontend label it `Claude Desktop` rather than `Claude Code`.

### RG-06: TCC-Safe Read-Only `PATH` Lookup Skips macOS Protected Folders & Symlinks `[Adversarial]` `[AUTO-GO]`

- **Assertion**:
  - `safeLookPathForHome` skips `~/Documents`, `~/Desktop`, `~/Downloads`, `~/Pictures`, `~/Movies`, `~/Music`, and `~/Library/Mobile Documents`, and uses `os.Lstat` + `os.Readlink` so symlinks targeting TCC-protected folders are never dereferenced.

### RG-07: Focused / Dirty Custom Port Input Preserved Across 3s Debug Probe Polls `[Boundary]` `[AUTO-UI]`

- **Assertion**:
  - Focusing `#custom-port-input` and typing `9229` preserves `9229` across subsequent `renderHeroCard()` / 3s `ProbeChromeDebugging` polls until committed or cleared.

### RG-08: Subframe Subtree & 1ms Post-Expiry Full Access De-Escalation Under `-race -cpu=1` `[Adversarial]` `[AUTO-GO]`

- **Assertion**:
  - Full denied subtree (cycle-safe, no 64-level cap), same-document SPA URL tracking during Full Access, and synchronous deadline/generation checks drop 10/10 protected subframe events 1ms past deadline under `-race -cpu=1`.

---

## Dimension 8 — Interface behavior with large or invalid inputs (`QA-37` – `QA-46`)

### QA-37: Protection Mode Persistence Across App Restarts & Fail-Closed Security `[Happy path]` `[Adversarial]` `[AUTO-GO]`
- **Preconditions**: Fresh state directory with hand-crafted comments inside `policy.yaml`.
- **Steps**:
  1. Launch app (fresh first-run defaults to `Auto (safe)`), switch to `Read only` or `Ask first`, restart app, and connect Chrome.
  2. Corrupt `desktop_prefs.json` (invalid JSON / `full_access` / symlink) and restart app.
  3. Enable `Temporarily Allow Private Sites` (15 min), disconnect/restart app.
- **Expected Result**:
  - Explicit mode (`look_only`, `ask_risky`, `safe_assist`) persists atomically to `desktop_prefs.json` (`0600`, symlink-safe) WITHOUT modifying `policy.yaml` comments, restores on startup, and applies on connect.
  - Corrupt, unknown, or symlinked preferences fail closed to `Read only` (`look_only`).
  - `Temporary Full Access` is NEVER persisted to disk and ALWAYS resets on disconnect/restart.

### QA-38: Disconnected Guard Tab — 3-Tool Zero Half-Clipping & 5-Tool Heavy Dirty-Fixture Scroll `[Boundary]` `[AUTO-UI]` `[SANDBOX-MAC]` `[SANDBOX-WIN]`
- **Preconditions**: Disconnected state at `460×596` (macOS, Windows, Linux) with (a) 3 detected AI tools (`Gemini CLI`, `Cursor`, `Codex CLI`), and (b) **5-Tool Heavy Dirty-Fixture**: 5 detected AI tools (`Gemini CLI`, `Claude Code`, `Claude Desktop`, `Cursor`, `Codex CLI`), 15+ mixed tabs once connected, custom rules + per-site allow exception + Import/Export + restart mode persistence.
- **Steps**:
  1. Inspect Guard tab disconnected with 3 detected AI tools.
  2. Inspect Guard tab disconnected with 5 detected AI tools and scroll `.main-scroll` to bottom.
  3. Toggle `Read only` -> `Ask first` -> `Auto (safe)` in both Light and Dark themes.
- **Expected Result**:
  - With 3 detected AI tools: ALL 3 tool rows AND `▸ Other AI tool or manual setup (Expert)` fit inside `460×596` with **0px clipping**.
  - With 5 detected AI tools: `.main-scroll` scrolls smoothly to the 5th tool and Expert disclosure with `>= 20px` bottom padding and `0px` horizontal overflow.
  - Protection Mode toggle maintains strict `<= 0.5px` (`0px` visual) vertical height shift in Light and Dark themes.

### QA-39: Pure Real-Time Activity Stream (Zero `Simulate blocked attempt` Button) `[Happy path]` `[AUTO-UI]`
- **Preconditions**: Disconnected and connected states across Light & Dark themes.
- **Steps**:
  1. Inspect `Activity` tab DOM and visible text in both states.
- **Expected Result**:
  - `#test-guard-btn` and `Simulate blocked attempt` do not exist anywhere in user-facing UI.
  - Footer cleanly displays `○ Waiting for Chrome` when disconnected and `● Live activity` when connected; real HITL approval UI (`Ask first`) remains 100% intact, and dry-run prompts render `Safe Test Request`.

### QA-40: 88 Curated Built-In Protected Sites Across 5 Categories — No Public Docs Over-Blocking `[Happy path]` `[Boundary]` `[AUTO-GO]`
- **Preconditions**: Default policy engine (`Config{}`).
- **Steps**:
  1. Evaluate all 88 built-in rules against their real sensitive URLs (including Outlook, Proton, Fastmail, Slack, Discord `/channels/*`, `/login/*`, `/app`, bounded password managers, banks including bounded `*.hsbc.com/.co.uk/.com.hk`, `wise.com`, `www.paypal.com`/`paypal.com`, regional AWS `*.console.aws.amazon.com`, GitHub `github.com/login/*`, iCloud `*.icloud.com`, Dropbox `/home/*`, `/scl/*`, `/account/*`, `/login/*`).
  2. Evaluate 35+ public docs/homepages/repos including explicit negative controls: `discord.com/developers/docs/intro`, `www.dropbox.com/developers/documentation`, `docs.wise.com/api-docs`, `developer.paypal.com/docs/api/overview/`, `portal.hsbc.example.org/login`, `evil.1password.example.org/`, `vault.bitwarden.example.org/`.
- **Expected Result**:
  - 88/88 sensitive URLs (plus regional AWS `us-east-1.console.aws.amazon.com/console/home` and `github.com/login/oauth/authorize`) are strictly blocked; 100% of public docs/homepages remain allowed; 0 duplicate or internally overlapping rules across the 5 categories.

### QA-41: Rules Batch Import / Export & Anti-Weakening Security Invariant `[Happy path]` `[Adversarial]` `[AUTO-GO]` `[AUTO-UI]`
- **Preconditions**: `Rules` tab open with existing custom rules and comments in `policy.yaml`.
- **Steps**:
  1. Open `Export`, toggle `YAML` vs `Plain text`, click `Copy shareable rules` and `Save .yaml…`.
  2. Open `Import…`, paste a YAML payload containing `deny_domains:` plus malicious `allow_domains: [mail.google.com]`, `use_default_deny_domains: false`, duplicates, and invalid wildcard `*.com`.
  3. Attempt importing a > 1 MiB file or writing to a symlinked `policy.yaml`.
- **Expected Result**:
  - Valid custom domains import atomically (`0600`), hot-reload live proxy immediately, preserve existing comments, and report exact `Added / Skipped / Invalid` counts.
  - `allow_domains`, `use_default_deny_domains: false`, `mode`, and `readonly` are strictly IGNORED during hidden-sites import; > 1 MiB payloads and symlinks fail closed.

### QA-42: Plain-English `Temporarily Allow Private Sites` & Separated `Local Proxy Endpoint` `[Happy path]` `[AUTO-UI]`
- **Preconditions**: `Rules` tab -> `Advanced & Expert`.
- **Steps**:
  1. Inspect row titles, subtitles, and `Local Proxy Endpoint` URL + status badge CSS `user-select`.
  2. Click `Copy` next to `Local Proxy Endpoint`.
- **Expected Result**:
  - Displays `Temporarily Allow Private Sites` / `Allow temporarily…` / `Lock now`.
  - `http://127.0.0.1:9333` (`user-select: all`) is cleanly separated from non-selectable `● Listening` / `○ Stopped` (`user-select: none`); `Copy` copies ONLY `http://127.0.0.1:9333` and confirms `Copied ✓`.

### QA-43: 1-Click `Hide` Inside `Visible Tabs` Popover `[Happy path]` `[Boundary]` `[AUTO-UI]` `[SANDBOX-MAC]`
- **Preconditions**: Connected Chrome with `github.com`, `demo.example.org`, and `about:blank` visible.
- **Steps**:
  1. Open `N tabs visible ▾` dialog.
  2. Verify `about:blank` has `Hide` disabled with clear tooltip.
  3. Click `Hide` on `demo.example.org`.
- **Expected Result**:
  - `demo.example.org` is added to `deny_domains` atomically, hot-reloads proxy in `< 100ms`, disappears immediately from the visible list, updates counts (`Visible -1`, `Hidden +1`), and shows toast `Hidden demo.example.org from AI · Manage in Rules`.

### QA-44: Rich Human-Readable `Activity` Log With Target Domain & Privacy Invariant `[Happy path]` `[Adversarial]` `[AUTO-GO]` `[AUTO-UI]`
- **Preconditions**: Mixed allowed (`Target.getTargets`, `Browser.getVersion`, `Page.navigate` on `github.com`), control (`control_allow_site`), and blocked (`Target.attachToTarget` on `mail.google.com/mail/u/0/#inbox?secret=TOPSECRET`) audit entries.
- **Steps**:
  1. Inspect formatted `ActivityItem` structs and rendered `Activity` tab rows.
- **Expected Result**:
  - Displays crisp plain-English action titles (`Checked open tabs`, `Verified browser connection`, `Opened page`, `Updated site rules`, `Blocked access to hidden site`) with clean hostname subtitles (`github.com`, `mail.google.com · Protected site`).
  - Zero URL paths, query strings, credentials, or page titles ever appear in audit entries or UI rows.

### QA-45: Per-Site `Allow` / `Protect again` Exception Toggle for Built-In Protected Sites `[Happy path]` `[Adversarial]` `[AUTO-GO]` `[AUTO-UI]`
- **Preconditions**: Connected Chrome with `dash.cloudflare.com`, `mail.google.com`, `secure.chase.com`, and `chrome://settings` open.
- **Steps**:
  1. Expand `Rules` -> `View built-in protected sites` -> `Cloud, DevOps & Registrars`.
  2. Click `Allow` on `dash.cloudflare.com`.
  3. Verify header badge, `/json/list`, and attempt `AllowBuiltInSite` with non-built-in/wildcard inputs (`*`, `example.com`).
  4. Click `Protect again` on `dash.cloudflare.com`.
- **Expected Result**:
  - Header badge immediately highlights `77 built-in · 1 allowed + 0 custom` in amber so exceptions are never silent.
  - ONLY `dash.cloudflare.com` becomes visible to AI; `mail.google.com`, `*.chase.com`, `chrome://`, and extensions remain 100% hidden.
  - Non-built-in inputs are strictly rejected (`ErrNotBuiltInSite`); clicking `Protect again` immediately re-hides `dash.cloudflare.com`.

### QA-46: 5-Tool Heavy Dirty-Fixture End-to-End Persistence & Multi-Tab Sanity `[Boundary]` `[AUTO-GO]` `[AUTO-UI]`
- **Preconditions**: 5 detected AI tools, 15+ mixed normal/private/internal tabs, saved `Auto (safe)` mode, custom rules imported via batch paste, and 1 per-site built-in `Allow` exception.
- **Steps**:
  1. Restart controller/app, reconnect browser, inspect Guard, Activity, Rules, and Visible Tabs popover across Light & Dark themes.
- **Expected Result**:
  - Saved `Auto (safe)` mode restores cleanly; 15+ tabs scroll smoothly inside Visible Tabs dialog with working 1-click `Hide`; all 5 tools scroll cleanly in Guard tab; custom + allowed exception counts stay 100% consistent.

### RG-09: `desktop_prefs.json` Never Stores Temporary Full Access & Rejects Symlinks `[Adversarial]` `[AUTO-GO]`

- **Assertion**:
  - `SaveDesktopProtectionMode` rejects `"full_access"` and symlinks; `LoadDesktopProtectionMode` fails closed to `look_only` on corrupt JSON, unknown mode, or symlink.

### RG-10: Rules Import Strictly Ignores Security-Weakening YAML Keys `[Adversarial]` `[AUTO-GO]`

- **Assertion**:
  - Pasting YAML with `allow_domains`, `use_default_deny_domains: false`, `mode`, or `readonly` into hidden-sites import NEVER writes those keys to `policy.yaml`.

### RG-11: Built-In Per-Site `Allow` Toggle Rejects Arbitrary / Non-Built-In Patterns `[Adversarial]` `[AUTO-GO]`

- **Assertion**:
  - `AllowBuiltInSiteInFile` accepts ONLY exact canonical entries from `DefaultDenyDomains`, rejecting `*`, `*.com`, or arbitrary domains with `ErrNotBuiltInSite`.

### RG-12: Disconnected 3-Tool Guard Tab Has Zero Bottom Clipping at `460×596` `[Boundary]` `[AUTO-UI]`

- **Assertion**:
  - In headless Chromium at `460×596`, 3 detected AI tools and the `Other AI tool or manual setup (Expert)` disclosure fit within `window.innerHeight` (`bottom <= 596`), and 5 tools scroll smoothly with `padding-bottom >= 20px`.

### RG-13: Strict Mode Prefs Pin Invalid JSON to `look_only` & Surface Unwritable Save Failure `[Adversarial]` `[AUTO-GO]`

- **Assertion**:
  - Malformed JSON, duplicate `protection_mode` keys, or whitespace-padded values pin `StartProxy`, connect, and policy reload strictly to `look_only` even when `policy.yaml` sets `readonly: false`.
  - Unwritable state dir keeps stricter live mode (`look_only`), returns explicit restart warning + `ModeSaveWarning`, and clears warning upon successful retry.

### RG-14: Built-In Exception Scoping, Broad-Allow Conflict Detection & `use_default_deny_domains: false` `[Adversarial]` `[AUTO-GO]` `[AUTO-UI]`

- **Assertion**:
  - Custom deny `dash.cloudflare.com/private/*` stays blocked even after allowing built-in `dash.cloudflare.com`; hiding `github.com` blocks `github.com/settings/tokens` and prunes superseded built-in `github.com/settings/*` allow.
  - `ProtectBuiltInSite` with remaining broader `*.cloudflare.com` removes exact entry, reloads proxy, and returns `ErrBuiltInSiteStillShadowedByBroadAllow` instead of a false protection toast.
  - `use_default_deny_domains: false` marks built-in rows `disabled` (no `Allow` button) and allows importing/adding built-in domains into custom `deny_domains`.
  - External CLI stale 200 reload is rejected for Import/Allow/Protect; external `look_only` / `readonly: true` CLI disables policy editing and `Hide`.

### RG-15: Generic Domain Denial Reason, Malformed Audit Host Rejection & YAML Comment Preservation `[Adversarial]` `[AUTO-GO]`

- **Assertion**:
  - Denied domain URLs return exact `"blocked by domain policy"` (never leaking secret rule paths on wire or `audit.jsonl`); `audit.SanitizeHost("user:TOPSECRET@mail.google.com/path")` fails closed to `""` while preserving Unicode IDNs.
  - Flow-style and block-style inline YAML comments on `deny_domains` survive batch import and single-site edits.

### RG-16: Native Save Dialog Cancel/Error Isolation & Bounded Symlink-Safe Import Reader `[Adversarial]` `[AUTO-GO]` `[AUTO-UI]`

- **Assertion**:
  - When native `SaveExportedRulesFile` binding is present, Cancel (`""`) stops silently with 0 browser downloads and native write errors display an error toast with 0 browser downloads.
  - `OpenImportRulesFile` / `readRegularImportFile` rejects symlinks, directories, and files > 1 MiB via `os.Lstat` + `os.SameFile`.

### RG-17: Expanded 5-Category Wheel-Scroll Reachability & Honest Full Access / Guard Exception Disclosure `[Boundary]` `[AUTO-UI]`

- **Assertion**:
  - With 1 or all 5 built-in categories expanded (88 rules) at `460×596`, `.builtin-cat-group` (`flex: none`) never shrinks headings (`>= 24px`), and real mouseWheel events scroll to make the final `Allow` button visible and clickable.
  - Active Temporary Full Access discloses all-tab writes & local `file://` exposure in dialog, banner, and mode card, and disables `Hide` until `Lock now`.
  - Allowing any built-in site renders the amber exception strip on `Guard` and updates `Auto (safe)` copy so it never falsely claims email stays invisible.

### RG-18: Accurate Activity/Tool Labels, Confirmed Clipboard Writes & WCAG AA Button Contrast `[Happy path]` `[Boundary]` `[AUTO-UI]`

- **Assertion**:
  - Activity uses decision-aware plain-English labels (`Ran a script` / `Blocked script`, `Read browser startup options` / `Blocked startup options`, `Live activity`, `Safe Test Request`).
  - Disconnected configured tools display `N/M set up` and `✓ Set up` (reserving `Connected` for `active_clients > 0`).
  - Rejected clipboard writes never show `Copied ✓` / `Copied shareable rules`, falling back to text selection + error toast.
  - `.btn-primary` computed contrast is `>= 4.5:1` (`#ffffff` on `#15803d`) in both Light and Dark themes.
