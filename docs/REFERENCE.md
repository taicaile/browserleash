# BrowserLeash Reference

## MCP Configuration

Generate ready-to-paste browser MCP configs (or use 1-click **Connect** under **AI Tools on This Computer** in BrowserLeash Desktop):

```bash
browserleash mcp-config
```

**Claude Code:**
```bash
claude mcp add chrome-devtools -- npx -y chrome-devtools-mcp@latest --browserUrl http://127.0.0.1:9333
```

**Claude Desktop (`claude_desktop_config.json`) / Gemini CLI (`~/.gemini/settings.json`) / Cursor (`.cursor/mcp.json`) / Antigravity (`~/.gemini/config/mcp_config.json`):**
```json
{
  "mcpServers": {
    "chrome-devtools": {
      "command": "npx",
      "args": [
        "-y",
        "chrome-devtools-mcp@latest",
        "--browserUrl",
        "http://127.0.0.1:9333"
      ]
    }
  }
}
```

> **Gemini CLI vs. Antigravity & Orca Bot Tools**: The **Gemini CLI** 1-click **Connect** button in BrowserLeash Desktop targets `~/.gemini/settings.json`. For **Antigravity**, expand **Other AI tool or manual setup (Expert)** and click **Copy JSON**, then paste into `~/.gemini/config/mcp_config.json` (or Antigravity's **Manage MCP Servers → View raw config**). For **Orca Bot Tools**, configure a command server running `npx -y chrome-devtools-mcp@latest --browserUrl http://127.0.0.1:9333`.

**Codex (`~/.codex/config.toml`):**
```toml
[mcp_servers.chrome-devtools]
command = "npx"
args = ["-y", "chrome-devtools-mcp@latest", "--browserUrl", "http://127.0.0.1:9333"]
```

---

## CLI Commands

| Command | Description |
| --- | --- |
| `browserleash up [flags]` | Start the local browser firewall (`--listen`, `--upstream`, `--browser`, `--policy`, `--mode`, `--readonly`, `--no-focus`, `--audit-log`, `--state-dir`, `--require-token`, `--token`) |
| `browserleash mode <look_only\|ask_risky\|safe_assist>` | Switch permission level live without restarting |
| `browserleash readonly <on\|off>` | Toggle global read-only mode live (`on` -> `look_only`, `off` -> `safe_assist`) |
| `browserleash close-tabs [--json]` | Close only AI-created tabs (never touches pre-existing user tabs) |
| `browserleash lock` | Engage kill switch immediately (drop active clients, deny pending approvals, revoke 15m grants, return `423 Locked`) |
| `browserleash unlock` | Release kill switch |
| `browserleash status [--json]` | Display live firewall, mode, pending approvals, active grants, AI tabs, and session status |
| `browserleash audit [--tail N] [--json]` | Inspect recent metadata-only audit events |
| `browserleash reload` | Hot-reload the YAML/JSON policy file without restarting |
| `browserleash mcp-config [--client all\|claude\|codex\|gemini\|cursor]` | Print browser MCP config snippets |
| `browserleash check-update [--json]` | Manually check GitHub Releases for a newer stable version (zero telemetry) |
| `browserleash version [--short\|--json]` | Print BrowserLeash version, commit, and build date |

---

## Policy YAML Reference

Pass `--policy ./policy.yaml` to `browserleash up`, and hot-reload changes anytime with `browserleash reload` (or `POST /control/reload`). See [`examples/policy.yaml`](../examples/policy.yaml).

```yaml
# Enable built-in sensitive domain defaults (default: true)
use_default_deny_domains: true

# Extra domains or host/path globs to hide completely
deny_domains:
  - "*.internal.example.com"
  - "admin.example.org/*"

# Exact protected hosts only. Custom hidden rules still take priority.
allowed_exceptions: []

# Override deny_domains / built-in defaults for specific trusted hosts
allow_domains:
  - "mail.example.com"

# Guard mode: "look_only" | "ask_risky" | "safe_assist"
# (Legacy readonly: true maps to look_only; invalid/null mode values fail closed.)
mode: safe_assist

# Enforce strict read-only mode on specific domains only
readonly_domains:
  - "prod.example.com"
  - "*.billing.example.com"

# Block custom browser protocol methods globally (supports '*' wildcards)
deny_methods:
  - "Page.addScriptToEvaluateOnNewDocument"

# Optional explicit allowlist additions in look_only / safe_assist mode
allow_methods: []
```

---

## Security Model & Control API

BrowserLeash hardens local browser automation exposure by default:

1. **Loopback-Only Binding**: Refuses to bind non-loopback addresses unless `--allow-non-loopback` is explicitly passed.
2. **Anti-DNS-Rebinding**: Rejects HTTP and WebSocket requests whose `Host` header is not a valid loopback host (`127.0.0.1`, `localhost`, `::1`).
3. **Anti-Cross-Site Localhost Hijacking**: Rejects **any** HTTP or WebSocket request carrying a non-empty `Origin` header (`403 Forbidden`), blocking web pages from probing or attaching to your local browser firewall.
4. **Optional Client Token**: Pass `--require-token` (auto-generates a 256-bit token) or `--token <secret>`. Clients authenticate via `Authorization: Bearer <token>` or URL prefix `http://127.0.0.1:9333/t/<token>` (automatically preserved in rewritten WebSocket debugger URLs).
5. **Authenticated Control API**: All `/control/*` endpoints require a per-run 256-bit random bearer token stored in `<state-dir>/state.json` (default `~/.browserleash/state.json`) with `0600` permissions and enforce request validation.
   - `GET /control/status` — live state, `mode`, `readonly`, `pending_approvals`, `site_grants`, `ai_tabs_count`, `blocked_domains`
   - `POST /control/mode` — `{"mode": "look_only" | "ask_risky" | "safe_assist"}`
   - `POST /control/readonly` — `{"readonly": true | false}` (backward-compatible)
   - `GET /control/approvals` — `{"pending": [...], "site_grants": [...]}`
   - `POST /control/approvals/{id}/decide` — `{"decision": "allow_once" | "allow_site_15m" | "deny"}`
   - `POST /control/approvals/grants/clear` — `{}` or `{"domain": "example.com"}`
   - `POST /control/ai-tabs/close` — closes only tracked AI-created tabs (`{"closed": N, "remaining": M}`)
   - `POST /control/lock` / `POST /control/unlock` / `POST /control/reload` / `GET /control/audit`
6. **Audit Logs**: Audit logs record only structured metadata (`host`, `method`, `decision`, `approval_id`, `event`, `reason` — never paths, queries, typed text, or payloads).
