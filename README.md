# BrowserLeash

[BrowserLeash](https://browserleash.taicaile.com) is a local permission firewall for AI tools in Chrome.

Share one Chrome session safely across Orca, Claude Code, Codex, Gemini CLI, Cursor, and other tools. BrowserLeash keeps your browser connection open as AI tools come and go, listens locally on `127.0.0.1:9333`, hides banking/email/password-manager/login tabs by default, and enforces your permission level on every action.

You approve Chrome’s remote debugging prompt yourself. Out of the box, BrowserLeash starts in **Auto (safe)** mode: AI tools can browse, click, type, and inspect normal open tabs without friction, while private tabs (88 built-in protected banking, email, password manager, cloud console, and login rules plus your custom hidden sites), local `file://` pages, browser extensions, cross-origin cookies, silent downloads, and local file uploads stay blocked. Switch to **Ask first** for 1-click approvals (with optional 15-minute per-site grants) or **Read only** for strict inspection-only mode anytime.

## Install

### Homebrew

Install the **CLI** on macOS or Linux (Arm64 or x86-64).

```sh
brew install taicaile/tap/browserleash
browserleash version
```

For the **desktop app** on an Apple silicon Mac running macOS Monterey or later, install the cask.

```sh
brew install --cask taicaile/tap/browserleash
```

### Manual download

Download the [notarized v0.1.3 DMG](https://github.com/taicaile/browserleash/releases/download/v0.1.3/BrowserLeash-0.1.3-arm64.dmg) and [SHA256SUMS.txt](https://github.com/taicaile/browserleash/releases/download/v0.1.3/SHA256SUMS.txt) into the same folder. To verify just the disk image, run this command there.

```sh
grep -F '  BrowserLeash-0.1.3-arm64.dmg' SHA256SUMS.txt | shasum -a 256 -c -
```

After the check prints `OK`, open the disk image and drag BrowserLeash into Applications.

For this build, use [GitHub Releases](https://github.com/taicaile/browserleash/releases) to check for updates and [Issues](https://github.com/taicaile/browserleash/issues) for feedback. The signed app predates the public repository and its built-in links may be unavailable.

### Install the CLI from source (Go 1.26 or later)

```sh
go install github.com/taicaile/browserleash/cmd/browserleash@latest
```

## Connect an AI tool

1. Enable remote debugging in Chrome at `chrome://inspect/#remote-debugging`. For a dedicated profile, launch Chrome with `--remote-debugging-port=9222 --user-data-dir=<profile-dir>`.
2. Open **BrowserLeash**, click **Connect Chrome**, and approve Chrome’s prompt once.
3. Click **Connect** next to your detected AI tool (Claude Code, Claude Desktop, Codex CLI, Gemini CLI, Cursor or Windsurf) or point any compatible browser tool at `http://127.0.0.1:9333`. For example, register the browser MCP server with Claude Code using Node.js and `npx`:

```sh
claude mcp add chrome-devtools -- npx -y chrome-devtools-mcp@latest --browserUrl http://127.0.0.1:9333
```

For **Orca**, click **Setup → Copy Prompt for Orca** and paste into a local chat. For manual setup, paste the command from step 2 in [Orca Settings → MCP servers (or Skills & MCP) → Add a server → Custom server](https://orca.dev/docs/agents/mcp-servers). Choose **Add**, then ask the agent to call `list_pages` on the next turn. `orca mcp list --environment local --json` checks registration only. BrowserLeash confirms fresh protected traffic across clients and cannot identify the sending app.

Antigravity, Cline, OpenCode, and Zed also have inline guides. The Gemini CLI preset is separate from [Antigravity](https://antigravity.google/docs/mcp/?tab=ide), which uses `~/.gemini/config/mcp_config.json`. Changes you make manually remain yours to undo. For other clients use **Using another AI tool?** or [request a tool or contribute a registry entry](registry/README.md).

For a terminal-only session, start with `browserleash up`. Run `browserleash mcp-config --client codex` in another terminal for a ready-to-paste config. The desktop app can also manage a running CLI instance and show its approval requests.

## Choose a permission level

| Mode | Policy value | Behavior |
| --- | --- | --- |
| Read only | `look_only` | Inspect pages, DOM, screenshots, and console only. Blocks clicks, typing, scripts, and cookie reads. |
| Ask first | `ask_risky` | Reading is automatic; asks for 1-click approval before clicking, typing, running scripts, changing downloads, or uploading files. Unanswered requests expire after 60 seconds. |
| Auto (safe) | `safe_assist` | **Default on fresh install.** AI works freely on normal open tabs while banking, mail, password managers, cloud consoles, login pages, local files, browser extensions, cross-origin cookies, silent downloads, and local file uploads stay blocked. |

Both the Desktop App and CLI default to **Auto (safe)** (`safe_assist`) on a fresh install, and your explicit choice (**Read only** or **Ask first**) persists across restarts. **Pause** (`browserleash lock`) disconnects all AI tools immediately and revokes temporary grants. **Close AI Tabs** closes only tabs created through BrowserLeash.

Keep the upstream Chrome debugging port private. Clients that connect directly to Chrome bypass BrowserLeash. Use `--require-token` to require client authentication on the local proxy.

## Site exceptions and temporary access

In **Rules → Allowed Exceptions**, enter an exact domain such as `mail.google.com` or a single host covered by a wildcard. This saves `allowed_exceptions` in your policy and exempts that host from built-in rules across all paths. Other hosts, custom hidden rules, your permission level and browser-wide credential restrictions still apply. Use × to remove an exception. JSON exports include exact exceptions and custom hidden sites. Review and confirm exceptions on import. Plain text, YAML and older JSON without exceptions only add hidden sites.

**Temporary Full Access** permits actions without prompts across private sites and local files. Choose 5, 15 or 30 minutes, or **Until quit** for a desktop-owned connection. The app keeps this grant in memory. Use **Lock now** in the amber banner to end it immediately. Quitting BrowserLeash, pausing, switching modes or losing the browser connection also ends it. Closing the window on macOS leaves the app running. Chrome settings and browser extensions stay hidden.

## Local data and policy

BrowserLeash stores runtime state, `policy.yaml`, `desktop_prefs.json`, and `audit.jsonl` in `~/.browserleash/`. Existing users upgrading from earlier builds keep their saved permission level and custom `policy.yaml` rules automatically via backwards-compatible migration from `~/.cdpproxy/` (old tokens and lock files are never copied). BrowserLeash installs zero login items, zero LaunchAgents, and zero startup services.

Use `BROWSERLEASH_STATE_DIR` (or legacy `CDPPROXY_STATE_DIR`) for the desktop app, or `--state-dir` for CLI commands. Supply `--policy` and `--audit-log` explicitly for CLI file paths. See the [example policy](examples/policy.yaml), [MCP, CLI and Control API reference](docs/REFERENCE.md), and [release policy](docs/RELEASE_POLICY.md).

## Development

From a checkout with Go, Node.js 22+, Wails v2, and Chrome or Chromium installed:

```sh
go build -o browserleash ./cmd/browserleash
go test -race ./...
go test -tags=e2e -v ./e2e
(cd desktop/frontend && npm ci && npm test && npm run build)
(cd desktop && go test -race ./...)
./scripts/build-macos-app.sh       # macOS BrowserLeash.app with full 10-frame icon
```

Linux desktop builds require GTK 3 and WebKitGTK 4.1 development libraries and the `-tags webkit2_41` build flag. The browser tests use temporary profiles. Set `CDPPROXY_CHROME_BIN` for the Go end-to-end suite or `CHROME_BIN` for the frontend layout tests to select a browser.

## Sponsorship

BrowserLeash is [MIT licensed](LICENSE). Support development through [GitHub Sponsors](https://github.com/sponsors/taicaile).
