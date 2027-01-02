import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createServer } from 'vite';
import { describe, expect, it } from 'vitest';

function findChromeBinary(): string | null {
  const candidates = [
    process.env.CHROME_BIN,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    'google-chrome',
    'google-chrome-stable',
    'chromium',
    'chromium-browser',
  ].filter((v): v is string => Boolean(v));

  for (const bin of candidates) {
    if (bin.startsWith('/')) {
      if (existsSync(bin)) return bin;
      continue;
    }
    const probe = spawnSync('which', [bin], { encoding: 'utf8' });
    if (probe.status === 0 && probe.stdout.trim()) {
      return probe.stdout.trim();
    }
  }
  return null;
}

interface CDPClient {
  send<T = Record<string, unknown>>(method: string, params?: Record<string, unknown>): Promise<T>;
  close(): void;
}

async function openCDP(wsURL: string): Promise<CDPClient> {
  const ws = new WebSocket(wsURL);
  await new Promise<void>((resolveOpen, rejectOpen) => {
    ws.addEventListener('open', () => resolveOpen(), { once: true });
    ws.addEventListener('error', (err) => rejectOpen(err), { once: true });
  });

  let nextId = 0;
  return {
    send<T = Record<string, unknown>>(method: string, params: Record<string, unknown> = {}): Promise<T> {
      return new Promise<T>((resolveMsg, rejectMsg) => {
        const reqId = ++nextId;
        const onMessage = (ev: MessageEvent) => {
          const msg = JSON.parse(String(ev.data)) as {
            id?: number;
            result?: T;
            error?: { message?: string };
          };
          if (msg.id !== reqId) return;
          ws.removeEventListener('message', onMessage);
          if (msg.error) {
            rejectMsg(new Error(msg.error.message ?? JSON.stringify(msg.error)));
          } else {
            resolveMsg((msg.result ?? {}) as T);
          }
        };
        ws.addEventListener('message', onMessage);
        ws.send(JSON.stringify({ id: reqId, method, params }));
      });
    },
    close() {
      ws.close();
    },
  };
}

async function waitForDevToolsPort(userDataDir: string, timeoutMs = 15000): Promise<number> {
  const portFile = join(userDataDir, 'DevToolsActivePort');
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (existsSync(portFile)) {
      const lines = readFileSync(portFile, 'utf8').trim().split(/\r?\n/);
      const port = Number(lines[0]);
      if (Number.isInteger(port) && port > 0) {
        return port;
      }
    }
    await new Promise((r) => setTimeout(r, 75));
  }
  throw new Error('Timed out waiting for headless Chrome DevToolsActivePort');
}

async function maybeCapture(cdp: CDPClient, dir: string, name: string): Promise<void> {
  if (!dir) return;
  mkdirSync(dir, { recursive: true });
  const shot = await cdp.send<{ data: string }>('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(dir, name), Buffer.from(shot.data, 'base64'));
}

async function waitForCondition(cdp: CDPClient, predicateExpr: string, timeoutMs = 6000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await cdp.send<{ result: { value: boolean } }>('Runtime.evaluate', {
      returnByValue: true,
      awaitPromise: true,
      expression: `new Promise((resolve) => requestAnimationFrame(() => {
        try { resolve(Boolean(${predicateExpr})); } catch (_) { resolve(false); }
      }))`,
    });
    if (res.result?.value) {
      return;
    }
    await new Promise((r) => setTimeout(r, 40));
  }
  const errs = await cdp.send<{ result: { value: string } }>('Runtime.evaluate', {
    returnByValue: true,
    expression: `JSON.stringify({ errors: window.__pageErrors || [], hasGo: Boolean(window.go), bodyLen: document.body?.innerHTML?.length || 0, rows: document.querySelectorAll('#detected-tools-list .tool-row-wrap').length, toolsHTML: (document.getElementById('detected-tools-list')?.innerHTML || '').slice(0, 120), chipHidden: document.getElementById('chrome-debug-chip')?.hidden })`,
  }).catch(() => ({ result: { value: 'unavailable' } }));
  throw new Error(`Timed out waiting for condition: ${predicateExpr} | diag=${errs.result?.value}`);
}

const chromeBin = findChromeBinary();

describe('Rendered PR #29 Big-Tech Polish 460x596 3-Tab Utility (3-Tool & 5-Tool, Light & Dark, Windows Parity)', () => {
  it.skipIf(!chromeBin)(
    'verifies 3-tool zero clipping, 5-tool smooth scroll, 0px mode shift, pure Activity log, 1-click Hide, categorized built-ins + Allow toggle, Import/Export, plain-English Full Access, separated Proxy URL, HITL long domain, and Windows single titlebar',
    async () => {
      const rootDir = resolve(process.cwd());
      const screenshotDir = process.env.CDPPROXY_PR29_SHOTS_DIR ?? '';
      const server = await createServer({
        root: rootDir,
        logLevel: 'silent',
        server: { host: '127.0.0.1', port: 0, strictPort: false },
      });
      await server.listen();
      const addr = server.httpServer?.address();
      if (!addr || typeof addr === 'string') {
        await server.close();
        throw new Error('Failed to bind local Vite dev server');
      }
      const pageURL = `http://127.0.0.1:${addr.port}/`;
      const userDataDir = mkdtempSync(join(tmpdir(), 'cdpproxy-pr29-test-'));

      const chrome = spawn(
        chromeBin!,
        [
          '--headless=new',
          '--no-sandbox',
          '--disable-gpu',
          '--disable-dev-shm-usage',
          '--disable-backgrounding-occluded-windows',
          '--no-first-run',
          '--no-default-browser-check',
          `--user-data-dir=${userDataDir}`,
          '--remote-debugging-port=0',
          '--window-size=460,596',
          'about:blank',
        ],
        { stdio: 'ignore' }
      );
      const chromeClosed = new Promise<void>((resolve) => chrome.once('close', () => resolve()));

      let cdp: CDPClient | null = null;
      try {
        const wsPort = await waitForDevToolsPort(userDataDir);
        const targetsResp = await fetch(`http://127.0.0.1:${wsPort}/json`);
        const targets = (await targetsResp.json()) as Array<{ type: string; webSocketDebuggerUrl: string }>;
        const page = targets.find((t) => t.type === 'page');
        if (!page) {
          throw new Error('No Chromium page target available');
        }
        cdp = await openCDP(page.webSocketDebuggerUrl);

        await cdp.send('Page.enable');
        await cdp.send('Runtime.enable');
        await cdp.send('Emulation.setDeviceMetricsOverride', {
          width: 460,
          height: 596,
          deviceScaleFactor: 2,
          mobile: false,
        });
        await cdp.send('Emulation.setEmulatedMedia', {
          features: [{ name: 'prefers-color-scheme', value: 'dark' }],
        });
        await cdp.send('Emulation.setFocusEmulationEnabled', { enabled: true });

        await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
          source: `
            window.__pageErrors = [];
            window.addEventListener('error', (e) => window.__pageErrors.push(String(e.message || e.error || e)));
            window.addEventListener('unhandledrejection', (e) => window.__pageErrors.push(String(e.reason || e)));
            const statusHandlers = [];
            const restoreFailedHandlers = [];
            window.__pushStatus = (snap) => {
              for (const cb of statusHandlers) cb(snap);
            };
            window.__pushRestoreFailed = (res) => {
              for (const cb of restoreFailedHandlers) cb(res);
            };
            window.__decideApprovalCalls = [];
            window.__autoConnectCalls = [];
            window.__disconnectToolCalls = [];
            window.__restoreAllQuitCalls = 0;
            window.__verifyPromptCopyCalls = 0;
            window.__debugUrlCopyCalls = 0;
            window.__proxyUrlCopyCalls = 0;
            window.__copiedText = [];
            window.__focusBrowserCalls = 0;
            window.__modeSwitchCalls = [];
            window.__fullAccessEnableCalls = [];
            window.__fullAccessDisableCalls = 0;
            window.__allowBuiltInCalls = [];
            window.__protectBuiltInCalls = [];
            window.__importCalls = [];
            window.__customSites = ['staging.internal.example'];
            window.__allowedSites = [];
            window.__allowedExceptions = [];
            window.__visibleTabs = [
              { host: 'github.com', title: 'taicaile/browserleash' },
              { host: 'demo.example.org', title: 'Example Workspace' },
              { host: 'about:blank', title: 'New Tab' },
            ];
            window.__seq = 10;

            const makeToolStatuses = (count) => {
              const all = [
                {
                  tool: 'gemini',
                  label: 'Gemini CLI',
                  state: 'configured',
                  managed_by_browserleash: true,
                  installed: true,
                  install_source: 'path',
                  auto_connect_supported: true,
                  config_path: '~/.gemini/settings.json',
                  restart_hint: 'Restart Gemini CLI if open, then try asking:',
                },
                {
                  tool: 'cursor',
                  label: 'Cursor',
                  state: 'configured',
                  managed_by_browserleash: true,
                  installed: true,
                  install_source: 'config_dir',
                  auto_connect_supported: true,
                  config_path: '~/.cursor/mcp.json',
                  restart_hint: 'Reload Cursor to activate.',
                },
                {
                  tool: 'codex',
                  label: 'Codex CLI',
                  state: 'not_configured',
                  installed: count >= 3,
                  install_source: count >= 3 ? 'path' : '',
                  auto_connect_supported: true,
                  config_path: '~/.codex/config.toml',
                  restart_hint: 'Restart Codex to activate.',
                },
                {
                  tool: 'claude',
                  label: 'Claude Code',
                  state: 'not_configured',
                  installed: count >= 4,
                  install_source: count >= 4 ? 'path' : '',
                  auto_connect_supported: true,
                  config_path: '~/.claude.json',
                  restart_hint: 'Restart Claude Code to activate.',
                },
                {
                  tool: 'claude_desktop',
                  label: 'Claude Desktop',
                  state: 'not_configured',
                  installed: count >= 5,
                  install_source: count >= 5 ? 'config_file' : '',
                  auto_connect_supported: true,
                  config_path: '~/Library/Application Support/Claude/claude_desktop_config.json',
                  restart_hint: 'Restart Claude Desktop to activate.',
                },
              ];
              return {
                listen_addr: '127.0.0.1:9333',
                proxy_url: 'http://127.0.0.1:9333',
                require_token: false,
                active_clients: 0,
                configured_count: all.filter((t) => t.state === 'configured').length,
                detected_count: all.filter((t) => t.installed).length,
                tools: all,
              };
            };

            window.__toolStatuses = makeToolStatuses(3);
            window.__setDetectedToolCount = (n) => {
              window.__toolStatuses = makeToolStatuses(n);
            };

            const builtinCategories = [
              {
                id: 'email_messaging',
                label: 'Email & Messaging',
                domains: [
                  'mail.google.com', 'outlook.live.com', 'outlook.office.com', 'outlook.office365.com',
                  'mail.proton.me', 'mail.yahoo.com', '*.fastmail.com', 'mail.qq.com', 'mail.163.com',
                  'web.whatsapp.com', 'web.telegram.org', 'app.slack.com', 'discord.com/channels/*',
                  'discord.com/login/*', 'discord.com/app',
                ],
              },
              {
                id: 'passwords_identity',
                label: 'Passwords & Identity',
                domains: [
                  'accounts.google.com', 'myaccount.google.com', 'id.apple.com', 'login.microsoftonline.com',
                  'login.live.com', '*.okta.com', '*.auth0.com', '*.1password.com', '*.1password.eu',
                  '*.1password.ca', 'vault.bitwarden.com', 'vault.bitwarden.eu', '*.lastpass.com',
                  '*.dashlane.com', 'pass.proton.me', '*.nordpass.com', '*.keepersecurity.com',
                  '*.roboform.com', 'github.com/login/*', 'github.com/sessions/*', 'github.com/settings/*',
                ],
              },
              {
                id: 'banking_payments',
                label: 'Banking, Brokers & Payments',
                domains: [
                  '*.chase.com', '*.bankofamerica.com', '*.wellsfargo.com', '*.citi.com', '*.capitalone.com',
                  '*.americanexpress.com', '*.hsbc.com', '*.hsbc.co.uk', '*.hsbc.com.hk', 'wise.com',
                  '*.revolut.com', '*.mercury.com', '*.brex.com', '*.schwab.com', '*.fidelity.com',
                  '*.robinhood.com', '*.interactivebrokers.com', 'dashboard.stripe.com', 'www.paypal.com',
                  'paypal.com', '*.coinbase.com', '*.binance.com', 'vendors.paddle.com', 'app.lemonsqueezy.com',
                  'app.gumroad.com', 'polar.sh/dashboard/*', '*.alipay.com', 'appstoreconnect.apple.com',
                  'play.google.com/console/*',
                ],
              },
              {
                id: 'cloud_devops',
                label: 'Cloud, DevOps & Registrars',
                domains: [
                  '*.console.aws.amazon.com', 'signin.aws.amazon.com', 'dash.cloudflare.com', 'portal.azure.com',
                  'console.cloud.google.com', 'supabase.com/dashboard/*', 'app.netlify.com', 'fly.io/dashboard/*',
                  'dashboard.render.com', 'railway.app', '*.namecheap.com', 'porkbun.com/account/*',
                  '*.godaddy.com', 'www.npmjs.com/settings/*', 'pypi.org/manage/*',
                ],
              },
              {
                id: 'personal_cloud',
                label: 'Personal Cloud & Photos',
                domains: [
                  '*.icloud.com', 'drive.google.com', 'photos.google.com', 'onedrive.live.com',
                  'www.dropbox.com/home/*', 'www.dropbox.com/scl/*', 'www.dropbox.com/account/*',
                  'www.dropbox.com/login/*',
                ],
              },
            ];
            const allBuiltIn = builtinCategories.flatMap((c) => c.domains);
            window.__saveMode = 'ok';
            window.__failCopy = false;
            window.__downloadClicks = 0;
            const origAnchorClick = HTMLAnchorElement.prototype.click;
            HTMLAnchorElement.prototype.click = function () {
              if (this.hasAttribute('download')) {
                window.__downloadClicks += 1;
                return;
              }
              return origAnchorClick.call(this);
            };

            const activeBuiltIn = () => allBuiltIn.filter((d) => !window.__allowedSites.includes(d));

            const makeBaseSnap = (overrides = {}) => {
              const bi = activeBuiltIn();
              return {
                instance_id: 'inst_pr29',
                version: '0.1.3',
                mode: 'stopped',
                status_label: 'Ready to Start',
                managed_by_cli: false,
                running: false,
                upstream_connected: false,
                browser: '',
                connected_browser: '',
                connected_port: 0,
                listen_addr: '127.0.0.1:9333',
                proxy_url: 'http://127.0.0.1:9333',
                require_token: false,
                blocked_sites_editable: true,
                blocked_event_count: 0,
                locked: false,
                lock_generation: 0,
                quit_behavior: window.__quitBehavior,
                protection_mode: 'ask_risky',
                readonly: false,
                active_clients: 0,
                active_sessions: 0,
                known_targets: 0,
                visible_tabs: 0,
                hidden_tabs: 0,
                visible_tabs_available: true,
                visible_tabs_list: [],
                ai_tabs_count: 0,
                pending_approvals: [],
                site_grants: [],
                audit_count: 0,
                full_access: { active: false, remaining_seconds: 0 },
                ...overrides,
                snapshot_seq: typeof overrides.snapshot_seq === 'number' ? overrides.snapshot_seq : ++window.__seq,
                has_custom_policy: window.__customSites.length > 0 || window.__allowedSites.length > 0,
                blocked_sites: [...bi, ...window.__customSites],
                builtin_blocked_sites: overrides.builtin_defaults_disabled ? [] : bi,
                builtin_defaults_disabled: Boolean(overrides.builtin_defaults_disabled),
                builtin_rule_categories: builtinCategories,
                custom_blocked_sites: [...window.__customSites],
                allowed_sites: [...window.__allowedSites],
                allowed_exceptions: [...window.__allowedExceptions],
                blocked_sites_count: (overrides.builtin_defaults_disabled ? 0 : bi.length) + window.__customSites.length,
              };
            };

            window.__makeBaseSnap = makeBaseSnap;
            window.__currentSnap = makeBaseSnap();
            window.__activityItems = [];

            window.runtime = {
              EventsOn(name, cb) {
                if (name === 'browserleash:status') statusHandlers.push(cb);
                if (name === 'browserleash:restore-failed') restoreFailedHandlers.push(cb);
                return () => {};
              },
            };

            window.go = {
              main: {
                App: {
                  GetStatus: async () => window.__currentSnap,
                  GetRecentActivity: async (limit) => window.__activityItems.slice(0, limit || 30),
                  GetBlockedActivity: async (limit) => {
                    const src = Array.isArray(window.__blockedActivityItems)
                      ? window.__blockedActivityItems
                      : window.__activityItems.filter((it) => it && it.badge_kind === 'blocked');
                    return src.slice(0, limit || 100);
                  },
                  GetVersion: async () => '0.1.3',
                  SetWindowTheme: async () => {},
                  GetToolStatuses: async () => window.__toolStatuses,
                  GetToolConfig: async (tool) => ({
                    tool,
                    label: tool,
                    config: JSON.stringify({ mcpServers: { 'chrome-devtools': { command: 'npx', args: ['-y', 'chrome-devtools-mcp@latest', '--browserUrl', 'http://127.0.0.1:9333'] } } }, null, 2),
                    paste_hint: 'Paste in MCP client config',
                    config_path: '~/.mcp.json',
                    next_step: 'Restart your AI tool.',
                  }),
                  CopyToolConfig: async (tool) => ({
                    tool,
                    label: tool,
                    config: '{"mcpServers":{"chrome-devtools":{"command":"npx","args":["-y","chrome-devtools-mcp@latest","--browserUrl","http://127.0.0.1:9333"]}}}',
                    paste_hint: 'Copied',
                    config_path: '~/.mcp.json',
                    next_step: 'Restart.',
                  }),
                  CopyBrowserSetupURL: async () => {
                    window.__debugUrlCopyCalls += 1;
                    if (window.__copyDelayMs) {
                      await new Promise((r) => setTimeout(r, window.__copyDelayMs));
                    }
                    if (window.__failCopy) throw new Error('clipboard denied');
                    return 'chrome://inspect/#remote-debugging';
                  },
                  CopyVerifyPrompt: async () => {
                    window.__verifyPromptCopyCalls += 1;
                    return 'What tabs do I have open?';
                  },
                  CopyProxyURL: async () => {
                    window.__proxyUrlCopyCalls += 1;
                    if (window.__failCopy) throw new Error('clipboard denied');
                    return 'http://127.0.0.1:9333';
                  },
                  CopyText: async (text) => {
                    if (typeof window.__copyTextOverride === 'function') {
                      return window.__copyTextOverride(text);
                    }
                    if (window.__copyDelayMs) {
                      await new Promise((r) => setTimeout(r, window.__copyDelayMs));
                    }
                    if (window.__failCopy) throw new Error('clipboard denied');
                    window.__copiedText.push(text);
                  },
                  SaveExportedRulesFile: async () => {
                    if (window.__saveMode === 'cancel') return '';
                    if (window.__saveMode === 'error') throw new Error('permission denied writing export');
                    return '/tmp/browserleash-rules.yaml';
                  },
                  OpenImportRulesFile: async () => 'loaded-from-native.example.com\\n',
                  CheckChromeDebuggingStatus: async () => ({
                    state: 'debugging_off',
                    port: 9222,
                    browser: 'chrome',
                    source: 'probe',
                  }),
                  ProbeChromeDebugging: async (browser, customPort) => {
                    if (typeof window.__probeOverride === 'function') {
                      return window.__probeOverride(browser, customPort);
                    }
                    if (browser === 'custom') {
                      return {
                        state: 'ready',
                        port: customPort || 9222,
                        browser: 'custom',
                        source: 'custom-port',
                      };
                    }
                    if (browser === 'brave' || browser === 'edge' || browser === 'arc') {
                      return {
                        state: 'debugging_off',
                        port: 9222,
                        browser,
                        source: 'probe',
                      };
                    }
                    return {
                      state: 'debugging_off',
                      port: 9222,
                      browser: 'chrome',
                      source: 'probe',
                    };
                  },
                  SetBrowserTarget: async (browser, customPort) => ({ browser, custom_port: customPort }),
                  DisconnectBrowser: async () => {
                    window.__currentSnap = makeBaseSnap({
                      mode: 'stopped',
                      running: false,
                      upstream_connected: false,
                    });
                    return window.__currentSnap;
                  },
                  AutoConnectTool: async (tool) => {
                    window.__autoConnectCalls.push(tool);
                    const t = window.__toolStatuses.tools.find((x) => x.tool === tool);
                    if (t) {
                      t.state = 'configured';
                      t.managed_by_browserleash = true;
                      t.installed = true;
                    }
                    window.__toolStatuses.configured_count = window.__toolStatuses.tools.filter((x) => x.state === 'configured').length;
                    return {
                      tool,
                      label: t ? t.label : tool,
                      config_path: t ? t.config_path : '',
                      backup_created: true,
                      message: 'Connected',
                      statuses: window.__toolStatuses,
                    };
                  },
                  DisconnectTool: async (tool) => {
                    window.__disconnectToolCalls.push(tool);
                    const t = window.__toolStatuses.tools.find((x) => x.tool === tool);
                    if (t) {
                      t.state = 'not_configured';
                      t.managed_by_browserleash = false;
                      t.installed = true;
                    }
                    window.__toolStatuses.configured_count = window.__toolStatuses.tools.filter((x) => x.state === 'configured').length;
                    return {
                      tool,
                      label: t ? t.label : tool,
                      config_path: t ? t.config_path : '',
                      removed_entry: true,
                      message: 'Disconnected',
                      statuses: window.__toolStatuses,
                    };
                  },
                  RestoreAllToolsAndQuit: async () => {
                    window.__restoreAllQuitCalls += 1;
                    await new Promise(resolve => { window.__finishRestore = resolve; });
                    const restored = [];
                    for (const t of window.__toolStatuses.tools) {
                      if (t.managed_by_browserleash) {
                        t.managed_by_browserleash = false;
                        t.state = 'not_configured';
                        restored.push(t.label);
                      }
                    }
                    window.__toolStatuses.configured_count = 0;
                    return {
                      restored,
                      message: 'Restored ' + restored.length + ' AI tool(s).',
                      statuses: window.__toolStatuses,
                    };
                  },
                  ConnectWithTarget: async (browser, customPort) => {
                    if (typeof window.__connectHandler === 'function') {
                      return window.__connectHandler(browser, customPort);
                    }
                    window.__activityItems = [
                      {
                        timestamp: new Date(Date.now() - 12000).toISOString(),
                        badge: 'Blocked',
                        badge_kind: 'blocked',
                        action: 'Blocked access to hidden site',
                        domain: 'mail.google.com',
                        detail: 'Protected site',
                      },
                      {
                        timestamp: new Date(Date.now() - 6000).toISOString(),
                        badge: 'Allowed',
                        badge_kind: 'allowed',
                        action: 'Opened page',
                        domain: 'github.com',
                      },
                      {
                        timestamp: new Date(Date.now() - 2000).toISOString(),
                        badge: 'Allowed',
                        badge_kind: 'allowed',
                        action: 'Checked open tabs',
                      },
                    ];
                    window.__currentSnap = makeBaseSnap({
                      mode: 'running',
                      running: true,
                      upstream_connected: true,
                      browser: 'Chrome',
                      connected_browser: 'Chrome',
                      connected_port: 9222,
                      visible_tabs: window.__visibleTabs.length,
                      hidden_tabs: 2,
                      visible_tabs_list: [...window.__visibleTabs],
                      blocked_event_count: 1,
                      audit_count: 3,
                    });
                    return window.__currentSnap;
                  },
                  SetQuitBehavior: async behavior => {
                    window.__quitBehavior = behavior;
                    window.__currentSnap = makeBaseSnap();
                    return window.__currentSnap;
                  },
                  SetProtectionMode: async (mode) => {
                    window.__modeSwitchCalls.push(mode);
                    window.__currentSnap = makeBaseSnap({
                      ...window.__currentSnap,
                      protection_mode: mode,
                      readonly: mode === 'look_only',
                    });
                    return window.__currentSnap;
                  },
                  FocusConnectedBrowser: async () => {
                    window.__focusBrowserCalls += 1;
                    return {
                      focused: true,
                      host: 'github.com',
                      title: 'taicaile/browserleash',
                      message: 'Brought Chrome window to the front (github.com).',
                    };
                  },
                  AddCustomBlockedSite: async (pattern) => {
                    const norm = String(pattern || '').trim().toLowerCase().replace(/^https?:[/][/]/, '').replace(/[/]+$/, '');
                    if (allBuiltIn.includes(norm) && window.__allowedExceptions.includes(norm)) {
                      window.__allowedExceptions = window.__allowedExceptions.filter((x) => x !== norm);
                      window.__allowedSites = window.__allowedSites.filter((x) => x !== norm);
                    } else if (!window.__customSites.includes(pattern)) {
                      window.__customSites.push(pattern);
                    }
                    const beforeLen = window.__visibleTabs.length;
                    window.__visibleTabs = window.__visibleTabs.filter((t) => t.host !== pattern && t.host !== norm);
                    const removedFromVisible = beforeLen - window.__visibleTabs.length;
                    window.__currentSnap = makeBaseSnap({
                      ...window.__currentSnap,
                      snapshot_seq: undefined,
                      visible_tabs: window.__currentSnap.running ? window.__visibleTabs.length : 0,
                      hidden_tabs: window.__currentSnap.running ? (window.__currentSnap.hidden_tabs || 0) + removedFromVisible : 0,
                      visible_tabs_list: window.__currentSnap.running ? [...window.__visibleTabs] : [],
                    });
                    return window.__currentSnap;
                  },
                  RemoveCustomBlockedSite: async (pattern) => {
                    window.__customSites = window.__customSites.filter((x) => x !== pattern);
                    window.__currentSnap = makeBaseSnap({
                      ...window.__currentSnap,
                    });
                    return window.__currentSnap;
                  },
                  AllowBuiltInSite: async (pattern) => {
                    window.__allowBuiltInCalls.push(pattern);
                    if (!window.__allowedSites.includes(pattern)) {
                      window.__allowedSites.push(pattern);
                    }
                    window.__currentSnap = makeBaseSnap({
                      ...window.__currentSnap,
                    });
                    return window.__currentSnap;
                  },
                  ProtectBuiltInSite: async (pattern) => {
                    window.__protectBuiltInCalls.push(pattern);
                    window.__allowedSites = window.__allowedSites.filter((x) => x !== pattern);
                    window.__currentSnap = makeBaseSnap({
                      ...window.__currentSnap,
                    });
                    return window.__currentSnap;
                  },
                  ImportConfirmedRules: async (hidden, hosts) => {
                    window.__confirmedImport = { hidden, hosts };
                    return { added: [], allowed_exceptions: hosts, skipped: [], invalid: [], snapshot: window.__currentSnap };
                  },
                  ImportCustomBlockedSites: async (rawPayload) => {
                    window.__importCalls.push(rawPayload);
                    const added = ['ops.company.example', 'billing.company.example'];
                    for (const d of added) {
                      if (!window.__customSites.includes(d)) {
                        window.__customSites.push(d);
                      }
                    }
                    window.__currentSnap = makeBaseSnap({
                      ...window.__currentSnap,
                    });
                    return {
                      added,
                      skipped: ['mail.google.com'],
                      invalid: [{ line: 4, raw: '*.com', reason: 'Pattern is too broad' }],
                      snapshot: window.__currentSnap,
                    };
                  },
                  ChangeAllowedException: async (host, allow) => {
                    const norm = String(host || '').trim().toLowerCase().replace(/[.]$/, '');
                    if (allow) {
                      if (!window.__allowedExceptions.includes(norm)) window.__allowedExceptions.push(norm);
                      if (!window.__allowedSites.includes(norm)) window.__allowedSites.push(norm);
                    } else {
                      window.__allowedExceptions = window.__allowedExceptions.filter((x) => x !== norm);
                      window.__allowedSites = window.__allowedSites.filter((x) => x !== norm);
                    }
                    window.__currentSnap = makeBaseSnap({ ...window.__currentSnap, snapshot_seq: undefined });
                    return window.__currentSnap;
                  },
                  EnableFullAccessUntilQuit: async () => {
                    window.__currentSnap = makeBaseSnap({ ...window.__currentSnap,
                      full_access: { active: true, until_quit: true, remaining_seconds: 0 } });
                    return window.__currentSnap;
                  },
                  EnableTemporaryFullAccess: async (minutes) => {
                    window.__fullAccessEnableCalls.push(minutes);
                    const expiresAt = new Date(Date.now() + minutes * 60 * 1000).toISOString();
                    window.__currentSnap = makeBaseSnap({
                      ...window.__currentSnap,
                      visible_tabs: 5,
                      hidden_tabs: 0,
                      full_access: {
                        active: true,
                        expires_at: expiresAt,
                        remaining_seconds: minutes * 60,
                        duration_minutes: minutes,
                        previous_mode: window.__currentSnap.protection_mode,
                      },
                    });
                    return window.__currentSnap;
                  },
                  DisableTemporaryFullAccess: async () => {
                    window.__fullAccessDisableCalls += 1;
                    window.__currentSnap = makeBaseSnap({
                      ...window.__currentSnap,
                      visible_tabs: window.__visibleTabs.length,
                      hidden_tabs: 2,
                      full_access: { active: false, remaining_seconds: 0 },
                    });
                    return window.__currentSnap;
                  },
                  DecideApproval: async (id, decision, instanceId) => {
                    window.__decideApprovalCalls.push({ id, decision, instanceId });
                    window.__currentSnap = makeBaseSnap({
                      ...window.__currentSnap,
                      pending_approvals: (window.__currentSnap.pending_approvals || []).filter((p) => p.id !== id),
                    });
                    return window.__currentSnap;
                  },
                  CheckForUpdates: async () => ({
                    current_version: '0.1.3',
                    latest_version: '0.1.3',
                    status: 'up_to_date',
                    message: 'You are up to date (v0.1.3).',
                  }),
                  RunShieldSelfTest: async () => {
                    const now = new Date().toISOString();
                    window.__activityItems = [
                      {
                        timestamp: now,
                        badge: 'Blocked',
                        badge_kind: 'blocked',
                        action: 'Blocked cookie read',
                        detail: 'Protected site',
                        source: 'self_test',
                        is_self_test: true,
                      },
                      {
                        timestamp: now,
                        badge: 'Allowed',
                        badge_kind: 'allowed',
                        action: 'Checked open tabs',
                        source: 'self_test',
                        is_self_test: true,
                      },
                      ...(window.__activityItems || []),
                    ];
                    const { snapshot_seq: _oldSeq, ...restSnap } = window.__currentSnap || {};
                    window.__currentSnap = makeBaseSnap({
                      ...restSnap,
                      blocked_event_count: (window.__currentSnap?.blocked_event_count || 0) + 1,
                      audit_count: (window.__currentSnap?.audit_count || 0) + 2,
                      // Self-test NEVER increments external_ai_requests!
                      external_ai_requests: window.__currentSnap?.external_ai_requests || 0,
                    });
                    return {
                      instance_id: window.__currentSnap.instance_id,
                      mode: window.__currentSnap.protection_mode || 'safe_assist',
                      allowed_check: true,
                      blocked_check: true,
                      visible_target_count: 2,
                      blocked_method: 'Storage.getCookies',
                      deny_reason: 'unscoped credential method Storage.getCookies blocked while domain protections are active (Storage.getCookies)',
                      duration_ms: 4,
                      message: 'Shield verified — safe reads allowed, credential theft blocked in 4ms',
                      snapshot: window.__currentSnap,
                    };
                  },
                },
              },
            };
          `,
        });

        await cdp.send('Page.navigate', { url: pageURL });
        await cdp.send('Page.bringToFront');
        await waitForCondition(
          cdp,
          `document.querySelectorAll('#detected-tools-list .tool-row-wrap').length === 3 && !document.getElementById('chrome-debug-chip').hidden`
        );

        // 1. Disconnected Guard Tab with 3 detected AI tools fits inside 460x596 with ZERO half-clipping!
        const threeToolEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            document.documentElement.dataset.platform = 'mac';
            const mainScroll = document.querySelector('.main-scroll');
            const scrollRect = mainScroll.getBoundingClientRect();
            const rows = Array.from(document.querySelectorAll('#detected-tools-list .tool-row-wrap'));
            const thirdRowRect = rows[2].getBoundingClientRect();
            const expertSummaryRect = document.querySelector('#tool-expert-details summary').getBoundingClientRect();
            const toolsCardRect = document.getElementById('tools-card').getBoundingClientRect();
            return {
              theme: document.documentElement.dataset.theme,
              rowCount: rows.length,
              viewportBottom: window.innerHeight,
              scrollRectBottom: scrollRect.bottom,
              thirdRowBottom: thirdRowRect.bottom,
              expertSummaryBottom: expertSummaryRect.bottom,
              toolsCardBottom: toolsCardRect.bottom,
              horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
              hasSimulateBtn: Boolean(document.getElementById('test-guard-btn')),
            };
          })()`,
        });

        expect(threeToolEval.result.value.theme).toBe('light');
        expect(threeToolEval.result.value.rowCount).toBe(3);
        expect(threeToolEval.result.value.horizontalOverflow).toBe(false);
        expect(threeToolEval.result.value.hasSimulateBtn).toBe(false);
        // ALL 3 detected tools AND the Expert disclosure summary fit strictly inside 596px with ZERO clipping!
        expect(Number(threeToolEval.result.value.thirdRowBottom)).toBeLessThanOrEqual(
          Number(threeToolEval.result.value.viewportBottom)
        );
        expect(Number(threeToolEval.result.value.expertSummaryBottom)).toBeLessThanOrEqual(
          Number(threeToolEval.result.value.viewportBottom)
        );
        // Keep the entire card visible with some headroom for font differences.
        expect(Number(threeToolEval.result.value.toolsCardBottom)).toBeLessThanOrEqual(
          Number(threeToolEval.result.value.viewportBottom) - 8
        );
        await maybeCapture(cdp, screenshotDir, '01-guard-disconnected-3tools-light.png');

        // 1a. Option B Unified Single-Row 48px Toolbar Geometry, Traffic-Light Zero-Overlap, Keyboard A11y & Browser Picker
        const polishLightEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          awaitPromise: true,
          expression: `(async () => {
            const parseRgb = (s) => (s.match(/\\d+/g) || []).slice(0, 3).map(Number);
            const lum = ([r, g, b]) => {
              const c = [r, g, b].map((v) => {
                const x = v / 255;
                return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
              });
              return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
            };
            const bar = document.getElementById('app-titlebar');
            const tabsGroup = document.querySelector('.top-tabs-group');
            const guardTab = document.getElementById('tab-guard');
            const activityTab = document.getElementById('tab-activity');
            const rulesTab = document.getElementById('tab-rules');
            const badge = document.getElementById('activity-tab-badge');
            const themeBtn = document.getElementById('theme-toggle-btn');
            const mainScroll = document.querySelector('.main-scroll');

            const barRect = bar.getBoundingClientRect();
            const tabsRect = tabsGroup.getBoundingClientRect();
            const themeRect = themeBtn.getBoundingClientRect();
            const mainRect = mainScroll.getBoundingClientRect();
            const barCs = getComputedStyle(bar);
            const tabsCs = getComputedStyle(tabsGroup);
            const activeTabCs = getComputedStyle(guardTab);
            const inactiveTabCs = getComputedStyle(rulesTab);
            const mutedBadgeCs = getComputedStyle(badge);
            const themeCs = getComputedStyle(themeBtn);
            const activeTextLum = lum(parseRgb(activeTabCs.color));
            const activeBgLum = lum(parseRgb(activeTabCs.backgroundColor));
            const activeTabContrastLight =
              (Math.max(activeTextLum, activeBgLum) + 0.05) / (Math.min(activeTextLum, activeBgLum) + 0.05);
            const inactiveTextLum = lum(parseRgb(inactiveTabCs.color));
            const trackBgLum = lum(parseRgb(tabsCs.backgroundColor));
            const inactiveTabContrastLight =
              (Math.max(inactiveTextLum, trackBgLum) + 0.05) / (Math.min(inactiveTextLum, trackBgLum) + 0.05);
            const badgeTextLum = lum(parseRgb(mutedBadgeCs.color));
            const badgeBgLum = lum(parseRgb(mutedBadgeCs.backgroundColor));
            const mutedBadgeContrastLight =
              (Math.max(badgeTextLum, badgeBgLum) + 0.05) / (Math.min(badgeTextLum, badgeBgLum) + 0.05);

            // Measure Activity badge at "0" and stress-test "99+" for zero overflow/clipping inside its segment
            const origBadgeText = badge.textContent;
            const actTabRect0 = activityTab.getBoundingClientRect();
            const badgeRect0 = badge.getBoundingClientRect();
            badge.textContent = '99+';
            const badgeRect99 = badge.getBoundingClientRect();
            const activity99Fits =
              badgeRect99.right <= actTabRect0.right + 0.5 &&
              badgeRect99.left >= actTabRect0.left - 0.5 &&
              activityTab.scrollWidth <= activityTab.clientWidth + 1;
            badge.textContent = origBadgeText;

            // Verify keyboard navigation (ArrowRight, ArrowLeft, Home, End) on the segmented tablist
            guardTab.focus();
            guardTab.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }));
            const afterRight = document.activeElement?.id || '';
            const activitySelected = activityTab.getAttribute('aria-selected') === 'true' && !document.getElementById('panel-activity').hidden;
            activityTab.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true, cancelable: true }));
            const afterEnd = document.activeElement?.id || '';
            const rulesSelected = rulesTab.getAttribute('aria-selected') === 'true' && !document.getElementById('panel-rules').hidden;
            rulesTab.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true, cancelable: true }));
            const afterHome = document.activeElement?.id || '';
            const guardRestored = guardTab.getAttribute('aria-selected') === 'true' && !document.getElementById('panel-guard').hidden;

            const select = document.getElementById('browser-target-select');
            const autoOpt = document.getElementById('browser-target-auto-option');
            const label = document.querySelector('label[for="browser-target-select"]');
            const connectRect = document.getElementById('connect-btn').getBoundingClientRect();
            const selectRect = select.getBoundingClientRect();

            const initial = {
              labelText: label?.textContent?.trim() || '',
              labelVisible: Boolean(label && getComputedStyle(label).position !== 'absolute'),
              autoOptText: autoOpt?.textContent?.trim() || '',
              title: document.getElementById('disconnected-title')?.textContent?.trim() || '',
              step1Strong: document.getElementById('step1-lead-strong')?.textContent?.trim() || '',
              copyLabel: document.getElementById('hero-copy-debug-url-label')?.textContent?.trim() || '',
              connectLabel: document.getElementById('connect-btn')?.textContent?.trim() || '',
              sameRow: Math.abs(selectRect.top - connectRect.top) <= 4,
            };

            // Switch to Edge and verify full dynamic agreement + edge:// inspect URL copy
            select.value = 'edge';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 80));
            const edgeState = {
              autoOptText: autoOpt?.textContent?.trim() || '',
              title: document.getElementById('disconnected-title')?.textContent?.trim() || '',
              step1Strong: document.getElementById('step1-lead-strong')?.textContent?.trim() || '',
              copyLabel: document.getElementById('hero-copy-debug-url-label')?.textContent?.trim() || '',
              connectLabel: document.getElementById('connect-btn')?.textContent?.trim() || '',
              chipLabel: document.getElementById('chrome-debug-chip-text')?.textContent?.trim() || '',
            };
            const copiedBefore = window.__copiedText.length;
            document.getElementById('hero-copy-debug-url-btn').click();
            await new Promise((r) => setTimeout(r, 40));
            const edgeCopiedURL = window.__copiedText[copiedBefore] || '';

            // Switch to Custom port and verify agreement
            select.value = 'custom';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 80));
            const customState = {
              title: document.getElementById('disconnected-title')?.textContent?.trim() || '',
              connectLabel: document.getElementById('connect-btn')?.textContent?.trim() || '',
              portVisible: !document.getElementById('custom-port-wrap').hidden,
              chipLabel: document.getElementById('chrome-debug-chip-text')?.textContent?.trim() || '',
            };

            // Restore Auto-detect cleanly for subsequent assertions
            select.value = 'auto';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 80));
            const restoredAutoOpt = autoOpt?.textContent?.trim() || '';

            return {
              hasBrandMark: Boolean(document.querySelector('.brand-mark')),
              hasBrandName: Boolean(document.querySelector('.brand-name')),
              hasOldTopTabsBar: Boolean(document.querySelector('.top-tabs-bar')),
              barTop: Math.round(barRect.top),
              barHeight: Math.round(barRect.height),
              mainStartsBelowBar: mainRect.top >= barRect.bottom - 0.5,
              tabsWidth: Math.round(tabsRect.width),
              tabsLeft: Math.round(tabsRect.left),
              tabsRight: Math.round(tabsRect.right),
              tabsCenterDelta: Math.abs((tabsRect.left + tabsRect.width / 2) - window.innerWidth / 2),
              tabsVertCenterDelta: Math.abs((tabsRect.top + tabsRect.height / 2) - (barRect.top + barRect.height / 2)),
              themeVertCenterDelta: Math.abs((themeRect.top + themeRect.height / 2) - (barRect.top + barRect.height / 2)),
              themeGapFromTabs: Math.round(themeRect.left - tabsRect.right),
              themeRightMargin: Math.round(window.innerWidth - themeRect.right),
              themeBgColor: themeCs.backgroundColor,
              themeBorderColor: themeCs.borderTopColor,
              barDrag: barCs.getPropertyValue('--wails-draggable').trim(),
              tabsDrag: tabsCs.getPropertyValue('--wails-draggable').trim(),
              tabBtnDrag: activeTabCs.getPropertyValue('--wails-draggable').trim(),
              themeBtnDrag: themeCs.getPropertyValue('--wails-draggable').trim(),
              activeBgDiffersFromTrack: activeTabCs.backgroundColor !== tabsCs.backgroundColor,
              activeTabContrastLight,
              inactiveTabContrastLight,
              mutedBadgeContrastLight,
              badge0WithinTab: badgeRect0.right <= actTabRect0.right + 0.5 && badgeRect0.left >= actTabRect0.left - 0.5,
              activity99Fits,
              keyboardNavOk:
                afterRight === 'tab-activity' &&
                activitySelected &&
                afterEnd === 'tab-rules' &&
                rulesSelected &&
                afterHome === 'tab-guard' &&
                guardRestored,
              initial,
              edgeState,
              edgeCopiedURL,
              customState,
              restoredAutoOpt,
            };
          })()`,
        });

        expect(polishLightEval.result.value.hasBrandMark).toBe(false);
        expect(polishLightEval.result.value.hasBrandName).toBe(false);
        expect(polishLightEval.result.value.hasOldTopTabsBar).toBe(false);
        expect(polishLightEval.result.value.barTop).toBe(0);
        expect(polishLightEval.result.value.barHeight).toBe(48);
        expect(polishLightEval.result.value.mainStartsBelowBar).toBe(true);
        expect(Number(polishLightEval.result.value.tabsWidth)).toBeGreaterThanOrEqual(256);
        expect(Number(polishLightEval.result.value.tabsWidth)).toBeLessThanOrEqual(272);
        // Traffic lights reach maxX=79px on macOS Sequoia/Tahoe; centered capsule at 460px starts >= 94px (zero overlap!).
        expect(Number(polishLightEval.result.value.tabsLeft)).toBeGreaterThanOrEqual(88);
        expect(Number(polishLightEval.result.value.tabsCenterDelta)).toBeLessThanOrEqual(1.0);
        expect(Number(polishLightEval.result.value.tabsVertCenterDelta)).toBeLessThanOrEqual(1.0);
        expect(Number(polishLightEval.result.value.themeVertCenterDelta)).toBeLessThanOrEqual(1.0);
        expect(Number(polishLightEval.result.value.themeGapFromTabs)).toBeGreaterThanOrEqual(32);
        expect(Number(polishLightEval.result.value.themeRightMargin)).toBeGreaterThanOrEqual(10);
        expect(polishLightEval.result.value.themeBgColor).toBe('rgba(0, 0, 0, 0)');
        expect(polishLightEval.result.value.themeBorderColor).toBe('rgba(0, 0, 0, 0)');
        expect(polishLightEval.result.value.barDrag).toBe('drag');
        expect(polishLightEval.result.value.tabsDrag).toBe('no-drag');
        expect(polishLightEval.result.value.tabBtnDrag).toBe('no-drag');
        expect(polishLightEval.result.value.themeBtnDrag).toBe('no-drag');
        expect(polishLightEval.result.value.activeBgDiffersFromTrack).toBe(true);
        expect(Number(polishLightEval.result.value.activeTabContrastLight)).toBeGreaterThanOrEqual(7.0);
        expect(Number(polishLightEval.result.value.inactiveTabContrastLight)).toBeGreaterThanOrEqual(4.5);
        expect(Number(polishLightEval.result.value.mutedBadgeContrastLight)).toBeGreaterThanOrEqual(4.5);
        expect(polishLightEval.result.value.badge0WithinTab).toBe(true);
        expect(polishLightEval.result.value.activity99Fits).toBe(true);
        expect(polishLightEval.result.value.keyboardNavOk).toBe(true);

        // Verify zero overlap and clickable Rules right edge when managed_by_cli=true (External badge visible)
        // at BOTH 460px and minWindowWidth=440px while preserving macOS traffic-light clearance!
        await cdp.send('Runtime.evaluate', {
          expression: `
            window.__pushStatus(window.__makeBaseSnap({
              mode: 'external_cli',
              running: true,
              upstream_connected: true,
              managed_by_cli: true,
            }));
          `,
        });
        await waitForCondition(cdp, `!document.getElementById('cli-badge').hidden`);
        for (const width of [460, 440]) {
          await cdp.send('Emulation.setDeviceMetricsOverride', {
            width,
            height: 596,
            deviceScaleFactor: 2,
            mobile: false,
          });
          await cdp.send('Runtime.evaluate', {
            expression: `document.getElementById('tab-guard').click()`,
          });
          await waitForCondition(cdp, `document.getElementById('tab-guard').getAttribute('aria-selected') === 'true'`);
          const extEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
            returnByValue: true,
            expression: `(() => {
              const tabsGroup = document.querySelector('.top-tabs-group');
              const activityTab = document.getElementById('tab-activity');
              const rulesTab = document.getElementById('tab-rules');
              const badge = document.getElementById('activity-tab-badge');
              const cliBadge = document.getElementById('cli-badge');
              const themeBtn = document.getElementById('theme-toggle-btn');
              const tabsRect = tabsGroup.getBoundingClientRect();
              const rulesRect = rulesTab.getBoundingClientRect();
              const cliRect = cliBadge.getBoundingClientRect();
              const themeRect = themeBtn.getBoundingClientRect();
              const edgeX = rulesRect.right - 3;
              const edgeY = rulesRect.top + rulesRect.height / 2;
              const hitEl = document.elementFromPoint(edgeX, edgeY);
              const origBadge = badge.textContent;
              badge.textContent = '99+';
              const activity99FitsWithCLI = activityTab.scrollWidth <= activityTab.clientWidth + 1;
              badge.textContent = origBadge;
              return {
                width: window.innerWidth,
                cliHidden: cliBadge.hidden,
                cliWidth: Math.round(cliRect.width),
                tabsLeft: Math.round(tabsRect.left),
                tabsRight: Math.round(tabsRect.right),
                cliLeft: Math.round(cliRect.left),
                cliRight: Math.round(cliRect.right),
                themeLeft: Math.round(themeRect.left),
                themeRight: Math.round(themeRect.right),
                edgeX,
                edgeY,
                hitTargetIsRules: Boolean(hitEl && (hitEl === rulesTab || rulesTab.contains(hitEl))),
                activity99FitsWithCLI,
                horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
              };
            })()`,
          });
          expect(extEval.result.value.cliHidden).toBe(false);
          expect(Number(extEval.result.value.cliWidth)).toBeGreaterThan(20);
          expect(Number(extEval.result.value.tabsLeft)).toBeGreaterThanOrEqual(84);
          expect(Number(extEval.result.value.tabsRight)).toBeLessThanOrEqual(Number(extEval.result.value.cliLeft) - 4);
          expect(Number(extEval.result.value.cliRight)).toBeLessThanOrEqual(Number(extEval.result.value.themeLeft) - 2);
          expect(Number(extEval.result.value.themeRight)).toBeLessThanOrEqual(width - 10);
          expect(extEval.result.value.hitTargetIsRules).toBe(true);
          expect(extEval.result.value.activity99FitsWithCLI).toBe(true);
          expect(extEval.result.value.horizontalOverflow).toBe(false);

          // Real pointer click on the right edge of Rules must activate Rules (never intercepted by External badge).
          const clickX = Number(extEval.result.value.edgeX);
          const clickY = Number(extEval.result.value.edgeY);
          for (const type of ['mousePressed', 'mouseReleased']) {
            await cdp.send('Input.dispatchMouseEvent', { type, x: clickX, y: clickY, button: 'left', clickCount: 1 });
          }
          await waitForCondition(
            cdp,
            `document.getElementById('tab-rules').getAttribute('aria-selected') === 'true' && !document.getElementById('panel-rules').hidden`
          );
        }
        // Restore disconnected non-CLI state and Guard tab cleanly before checking non-CLI 440px symmetry.
        await cdp.send('Runtime.evaluate', {
          expression: `
            document.getElementById('tab-guard').click();
            window.__pushStatus(window.__makeBaseSnap({
              mode: 'stopped',
              running: false,
              upstream_connected: false,
              managed_by_cli: false,
            }));
          `,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('cli-badge').hidden && document.getElementById('tab-guard').getAttribute('aria-selected') === 'true'`
        );

        // Also verify zero traffic-light overlap & exact centering at minWindowWidth=440px in standard mode!
        await cdp.send('Emulation.setDeviceMetricsOverride', {
          width: 440,
          height: 596,
          deviceScaleFactor: 2,
          mobile: false,
        });
        const minWidthToolbarEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const tabsRect = document.querySelector('.top-tabs-group').getBoundingClientRect();
            const themeRect = document.getElementById('theme-toggle-btn').getBoundingClientRect();
            return {
              tabsLeft: Math.round(tabsRect.left),
              tabsRight: Math.round(tabsRect.right),
              tabsCenterDelta: Math.abs((tabsRect.left + tabsRect.width / 2) - window.innerWidth / 2),
              themeGapFromTabs: Math.round(themeRect.left - tabsRect.right),
              horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
            };
          })()`,
        });
        expect(Number(minWidthToolbarEval.result.value.tabsLeft)).toBeGreaterThanOrEqual(84);
        expect(Number(minWidthToolbarEval.result.value.tabsCenterDelta)).toBeLessThanOrEqual(1.0);
        expect(Number(minWidthToolbarEval.result.value.themeGapFromTabs)).toBeGreaterThanOrEqual(24);
        expect(minWidthToolbarEval.result.value.horizontalOverflow).toBe(false);
        await cdp.send('Emulation.setDeviceMetricsOverride', {
          width: 460,
          height: 596,
          deviceScaleFactor: 2,
          mobile: false,
        });
        expect(polishLightEval.result.value.initial).toEqual({
          labelText: 'Browser',
          labelVisible: true,
          autoOptText: 'Chrome (Auto-detect)',
          title: 'Chrome not connected',
          step1Strong: 'Open in Chrome',
          copyLabel: 'Copy chrome://inspect/#remote-debugging',
          connectLabel: 'Connect Chrome',
          sameRow: true,
        });
        expect(polishLightEval.result.value.edgeState).toEqual({
          autoOptText: 'Auto-detect',
          title: 'Edge not connected',
          step1Strong: 'Open in Edge',
          copyLabel: 'Copy edge://inspect/#remote-debugging',
          connectLabel: 'Connect Edge',
          chipLabel: 'Edge debugging is off',
        });
        expect(polishLightEval.result.value.edgeCopiedURL).toBe('edge://inspect/#remote-debugging');
        expect(polishLightEval.result.value.customState).toEqual({
          title: 'Port 9222 not connected',
          connectLabel: 'Connect port 9222',
          portVisible: true,
          chipLabel: 'Port 9222 debugging ready',
        });
        expect(polishLightEval.result.value.restoredAutoOpt).toBe('Chrome (Auto-detect)');

        // 1a-ii. Regression tests for Codex blind review findings (P1 #1-#2, P2 #3-#8) at 460x596
        const reviewRegressions = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          awaitPromise: true,
          expression: `(async () => {
            const select = document.getElementById('browser-target-select');
            const portInput = document.getElementById('custom-port-input');
            const connectBtn = document.getElementById('connect-btn');
            const hintEl = document.getElementById('connect-hint');
            const chipEl = document.getElementById('chrome-debug-chip');
            const chipTextEl = document.getElementById('chrome-debug-chip-text');
            const toastEl = document.getElementById('toast');
            const copyBtn = document.getElementById('hero-copy-debug-url-btn');
            const copyLabel = document.getElementById('hero-copy-debug-url-label');
            const discSub = document.getElementById('disconnected-sub');

            // P1 #1: Stopped discovery failure returned without throwing MUST NOT toast "connected and protected"
            select.value = 'edge';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 40));
            window.__connectHandler = async () => {
              window.__currentSnap = window.__makeBaseSnap({
                mode: 'stopped',
                running: false,
                upstream_connected: false,
                needs_browser_setup: true,
                user_message: 'Click Try Again below and click Allow once in Edge.',
              });
              return window.__currentSnap;
            };
            toastEl.textContent = '';
            connectBtn.click();
            await new Promise((r) => setTimeout(r, 60));
            const p1Stopped = {
              toast: toastEl.textContent.trim(),
              hintHidden: hintEl.hidden,
              hintText: hintEl.textContent.trim(),
              stillDisconnected: !document.getElementById('hero-disconnected').hidden,
            };

            // P1 #2: Switching browser mid-connect disables controls during connect AND invalidates stale Edge errors under Brave
            let rejectInFlight;
            window.__connectHandler = () => new Promise((_, rej) => { rejectInFlight = rej; });
            connectBtn.click();
            await new Promise((r) => setTimeout(r, 20));
            const disabledDuringConnect = select.disabled && connectBtn.disabled;
            select.disabled = false;
            select.value = 'brave';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            rejectInFlight(new Error('Edge connection timed out'));
            await new Promise((r) => setTimeout(r, 60));
            const p1SwitchMidConnect = {
              disabledDuringConnect,
              title: document.getElementById('disconnected-title').textContent.trim(),
              hintHidden: hintEl.hidden,
              hintText: hintEl.textContent.trim(),
              selectDisabledAfter: select.disabled,
            };
            window.__connectHandler = null;

            // P2 #3 & P2 #8 (subtitle): Custom port 9223 clears stale 9222 ready chip; invalid port clears stale port;
            // custom port 65535 subtitle fits without overflow (scrollWidth <= clientWidth).
            select.value = 'custom';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 60));
            const chipOn9222 = chipTextEl.textContent.trim();
            portInput.value = '9223';
            portInput.dispatchEvent(new Event('input', { bubbles: true }));
            const custom9223Immediate = {
              cta: connectBtn.textContent.trim(),
              chipHiddenImmediately: chipEl.hidden,
            };
            portInput.value = '99999';
            portInput.dispatchEvent(new Event('input', { bubbles: true }));
            const customInvalidImmediate = {
              title: document.getElementById('disconnected-title').textContent.trim(),
              cta: connectBtn.textContent.trim(),
              chipHidden: chipEl.hidden,
            };
            portInput.value = '65535';
            portInput.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 60));
            const customSubOverflow = {
              text: discSub.textContent.trim(),
              scrollWidth: discSub.scrollWidth,
              clientWidth: discSub.clientWidth,
              noOverflow: discSub.scrollWidth <= discSub.clientWidth + 0.5,
            };
            portInput.value = '9222';
            portInput.dispatchEvent(new Event('change', { bubbles: true }));

            // P2 #4: Failed clipboard copy does NOT claim success; delayed copy invalidated by browser switch
            select.value = 'edge';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 50));
            const origClipboard = navigator.clipboard;
            Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
            window.__failCopy = true;
            copyBtn.click();
            await new Promise((r) => setTimeout(r, 40));
            const p2CopyFail = {
              label: copyLabel.textContent.trim(),
              toast: toastEl.textContent.trim(),
            };
            window.__failCopy = false;
            window.__copyDelayMs = 80;
            copyBtn.click();
            await new Promise((r) => setTimeout(r, 15));
            select.value = 'chrome';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 120));
            window.__copyDelayMs = 0;
            Object.defineProperty(navigator, 'clipboard', { configurable: true, value: origClipboard });
            const p2DelayedCopy = {
              label: copyLabel.textContent.trim(),
              toast: toastEl.textContent.trim(),
            };

            // P2 #7: Explicit Chrome selection harmonizes Chromium readiness probe -> "Chrome debugging ready · port 9222"
            window.__probeOverride = async () => ({
              state: 'ready',
              port: 9222,
              browser: 'chromium',
              source: 'devtools-active-port',
            });
            select.value = 'chrome';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 60));
            const p2ChromeChromiumChip = chipTextEl.textContent.trim();

            // P2 #8 (32-char profile chip): Auto-detect with 32-char profile wraps cleanly inside 460px with zero overflow!
            const profile32 = 'EngineeringWorkspaceProfileAlpha';
            window.__probeOverride = async () => ({
              state: 'ready',
              port: 65535,
              browser: 'chromium',
              profile_name: profile32,
              source: 'devtools-active-port',
            });
            select.value = 'auto';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 60));
            const p2Profile32Chip = {
              label: chipTextEl.textContent.trim(),
              chipFits: chipEl.scrollWidth <= chipEl.clientWidth + 0.5,
              chipWithinViewport: chipEl.getBoundingClientRect().right <= window.innerWidth + 0.5,
              noDocOverflow: document.documentElement.scrollWidth <= window.innerWidth,
            };

            // P2 #5 & P2 #6: Reconnecting Edge shows "Waiting for Edge" in Activity (never Chrome) AND disconnect clears stale readiness chip
            window.__probeOverride = async () => ({
              state: 'chrome_not_running',
              browser: '',
            });
            window.__pushStatus(window.__makeBaseSnap({
              mode: 'running',
              running: true,
              upstream_connected: false,
              browser: 'Edge',
              connected_browser: 'Edge',
              connected_port: 9222,
              connected_profile: profile32,
            }));
            await new Promise((r) => setTimeout(r, 30));
            const statusSub = document.getElementById('status-subtitle');
            const p2ConnectedSubOverflow = {
              text: statusSub.textContent.trim(),
              fits: statusSub.scrollWidth <= statusSub.clientWidth + 0.5,
              noDocOverflow: document.documentElement.scrollWidth <= window.innerWidth,
            };
            const p2ReconnectingEdgeActivity = {
              pill: document.getElementById('activity-summary-pill').textContent.trim(),
              footer: document.getElementById('activity-live-text').textContent.trim(),
              body: document.querySelector('#activity-list .empty-state-text')?.textContent?.trim() || '',
            };
            // Disconnect via status event -> stale 32-char ready chip MUST NOT persist, refreshes to chrome_not_running!
            window.__pushStatus(window.__makeBaseSnap({
              mode: 'stopped',
              running: false,
              upstream_connected: false,
            }));
            await new Promise((r) => setTimeout(r, 70));
            const p2AfterDisconnect = {
              chipLabel: chipTextEl.textContent.trim(),
              autoOpt: document.getElementById('browser-target-auto-option').textContent.trim(),
            };

            // R2 P1 #1: Out-of-order running(seq 12) -> stopped(seq 13) -> connectResponse(seq 12)
            // MUST NOT announce "Edge connected and protected" over "Edge not connected"!
            select.value = 'edge';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 40));
            let resolveOutOfOrderConnect;
            window.__connectHandler = () => new Promise((res) => { resolveOutOfOrderConnect = res; });
            toastEl.textContent = '';
            connectBtn.click();
            await new Promise((r) => setTimeout(r, 20));
            const snapRunning12 = window.__makeBaseSnap({
              snapshot_seq: 1200,
              mode: 'running',
              running: true,
              upstream_connected: true,
              browser: 'Edge',
              connected_browser: 'Edge',
              connected_port: 9222,
            });
            const snapStopped13 = window.__makeBaseSnap({
              snapshot_seq: 1201,
              mode: 'stopped',
              running: false,
              upstream_connected: false,
            });
            window.__pushStatus(snapRunning12);
            window.__pushStatus(snapStopped13);
            resolveOutOfOrderConnect(snapRunning12);
            await new Promise((r) => setTimeout(r, 50));
            window.__connectHandler = null;
            const r2P1OutOfOrder = {
              toast: toastEl.textContent.trim(),
              title: document.getElementById('disconnected-title').textContent.trim(),
              stillDisconnected: !document.getElementById('hero-disconnected').hidden,
            };

            // R2 P2 #2: Real delayed in-flight probe resolving to Edge AFTER Auto-detect Connect Brave begins
            // MUST NOT switch Auto-detect target to Edge while awaiting Brave approval!
            const waitUntil = async (fn, ms = 4500) => {
              const dl = Date.now() + ms;
              while (Date.now() < dl) {
                if (fn()) return true;
                await new Promise((r) => setTimeout(r, 25));
              }
              return false;
            };
            let resolveDelayedEdgeProbe = null;
            let probeCount = 0;
            window.__probeOverride = () => {
              probeCount += 1;
              if (probeCount === 1) {
                return Promise.resolve({
                  state: 'ready',
                  port: 9222,
                  browser: 'brave',
                  source: 'devtools-active-port',
                });
              }
              return new Promise((res) => {
                resolveDelayedEdgeProbe = res;
              });
            };
            select.value = 'auto';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await waitUntil(() => document.getElementById('browser-target-auto-option').textContent.trim() === 'Brave (Auto-detect)', 1000);
            // Wait for the real 3s debugProbeTimer to launch a genuine 2nd in-flight probe!
            const probeWasInFlight = await waitUntil(() => typeof resolveDelayedEdgeProbe === 'function', 4200);
            let resolveBraveConnect;
            window.__connectHandler = () => new Promise((res) => { resolveBraveConnect = res; });
            connectBtn.click();
            await new Promise((r) => setTimeout(r, 20));
            if (resolveDelayedEdgeProbe) {
              resolveDelayedEdgeProbe({ state: 'ready', port: 9222, browser: 'edge', source: 'devtools-active-port' });
            }
            await new Promise((r) => setTimeout(r, 40));
            const r2P2AutoLockedDuringConnect = {
              probeWasInFlight,
              title: document.getElementById('disconnected-title').textContent.trim(),
              autoOpt: document.getElementById('browser-target-auto-option').textContent.trim(),
            };
            resolveBraveConnect(window.__makeBaseSnap({
              snapshot_seq: 1202,
              mode: 'stopped',
              running: false,
              upstream_connected: false,
              user_message: 'Canceled test',
            }));
            await new Promise((r) => setTimeout(r, 40));
            window.__connectHandler = null;

            // R2 P2 #3 & R3 P2 #1/#2:
            // (a) Real Auto probe switches Brave -> Edge while Brave copy is in flight and then native copy rejects:
            //     stale Brave fallback MUST NOT call navigator.clipboard.writeText or overwrite Edge's button label!
            // (b) Failed clipboard retry clears "Copied" immediately AND interrupted retry while running never leaves
            //     "Copied" stuck after disconnecting!
            let autoCopyProbePhase = 'brave';
            window.__probeOverride = async () => ({
              state: 'ready',
              port: 9222,
              browser: autoCopyProbePhase,
              source: 'devtools-active-port',
            });
            select.value = 'auto';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await waitUntil(() => copyLabel.textContent.trim() === 'Copy brave://inspect/#remote-debugging', 1000);

            const origClip2 = navigator.clipboard;
            const fallbackClipboardWrites = [];
            Object.defineProperty(navigator, 'clipboard', {
              configurable: true,
              value: {
                writeText: async (txt) => {
                  fallbackClipboardWrites.push(txt);
                },
              },
            });

            let rejectStaleBraveCopy = null;
            window.__copyTextOverride = () => new Promise((_, rej) => {
              rejectStaleBraveCopy = rej;
            });
            copyBtn.click();
            await waitUntil(() => typeof rejectStaleBraveCopy === 'function', 500);
            // Let the real 3s Auto probe transition Brave -> Edge while Brave copy is still pending!
            autoCopyProbePhase = 'edge';
            const switchedToEdgeByAutoProbe = await waitUntil(
              () => copyLabel.textContent.trim() === 'Copy edge://inspect/#remote-debugging',
              4200
            );
            rejectStaleBraveCopy(new Error('stale native copy failed'));
            await new Promise((r) => setTimeout(r, 40));
            window.__copyTextOverride = null;
            const r3AutoCopyFallbackGuard = {
              switchedToEdgeByAutoProbe,
              fallbackWrites: [...fallbackClipboardWrites],
              copyLabelAfterStaleReject: copyLabel.textContent.trim(),
            };

            // (b) Successful copy -> failed retry clears "Copied" immediately, AND retry interrupted by running->stopped
            //     does not leave "Copied" stuck after disconnect.
            autoCopyProbePhase = 'brave';
            select.value = 'auto';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await waitUntil(() => copyLabel.textContent.trim() === 'Copy brave://inspect/#remote-debugging', 1000);
            Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
            window.__failCopy = false;
            copyBtn.click();
            await new Promise((r) => setTimeout(r, 30));
            const copiedFirstLabel = copyLabel.textContent.trim();
            window.__failCopy = true;
            copyBtn.click();
            await new Promise((r) => setTimeout(r, 40));
            const afterFailedRetryLabel = copyLabel.textContent.trim();

            // Copy succeeds again, then a retry starts and is interrupted by running(1203) -> stopped(1204)
            window.__failCopy = false;
            copyBtn.click();
            await new Promise((r) => setTimeout(r, 30));
            let rejectWhileRunning = null;
            window.__copyTextOverride = () => new Promise((_, rej) => {
              rejectWhileRunning = rej;
            });
            copyBtn.click();
            await waitUntil(() => typeof rejectWhileRunning === 'function', 500);
            window.__pushStatus(window.__makeBaseSnap({
              snapshot_seq: 1203,
              mode: 'running',
              running: true,
              upstream_connected: true,
              browser: 'Brave',
              connected_browser: 'Brave',
              connected_port: 9222,
            }));
            rejectWhileRunning(new Error('failed while running'));
            await new Promise((r) => setTimeout(r, 30));
            window.__copyTextOverride = null;
            window.__pushStatus(window.__makeBaseSnap({
              snapshot_seq: 1204,
              mode: 'stopped',
              running: false,
              upstream_connected: false,
            }));
            await waitUntil(() => document.getElementById('browser-target-auto-option').textContent.trim() === 'Brave (Auto-detect)', 1000);
            const afterRunningRetryDisconnectLabel = copyLabel.textContent.trim();

            window.__failCopy = false;
            Object.defineProperty(navigator, 'clipboard', { configurable: true, value: origClip2 });

            // R2 P2 #4: Explicit Brave target receiving unnamed chrome_not_running shows "Open Brave first"
            window.__probeOverride = async () => ({
              state: 'chrome_not_running',
            });
            select.value = 'brave';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 50));
            const r2P2BraveUnnamedTimeoutChip = chipTextEl.textContent.trim();

            // Restore default Chrome probe cleanly for remaining test steps
            window.__seq = Math.max(window.__seq, 1210);
            window.__probeOverride = null;
            select.value = 'auto';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 60));

            return {
              p1Stopped,
              p1SwitchMidConnect,
              chipOn9222,
              custom9223Immediate,
              customInvalidImmediate,
              customSubOverflow,
              p2CopyFail,
              p2DelayedCopy,
              p2ChromeChromiumChip,
              p2Profile32Chip,
              p2ConnectedSubOverflow,
              p2ReconnectingEdgeActivity,
              p2AfterDisconnect,
              r2P1OutOfOrder,
              r2P2AutoLockedDuringConnect,
              r3AutoCopyFallbackGuard,
              copiedFirstLabel,
              afterFailedRetryLabel,
              afterRunningRetryDisconnectLabel,
              r2P2BraveUnnamedTimeoutChip,
            };
          })()`,
        });

        expect(reviewRegressions.result.value.p1Stopped).toEqual({
          toast: '',
          hintHidden: false,
          hintText: 'Click Try Again below and click Allow once in Edge.',
          stillDisconnected: true,
        });
        expect(reviewRegressions.result.value.p1SwitchMidConnect).toEqual({
          disabledDuringConnect: true,
          title: 'Brave not connected',
          hintHidden: true,
          hintText: '',
          selectDisabledAfter: false,
        });
        expect(reviewRegressions.result.value.chipOn9222).toBe('Port 9222 debugging ready');
        expect(reviewRegressions.result.value.custom9223Immediate).toEqual({
          cta: 'Connect port 9223',
          chipHiddenImmediately: true,
        });
        expect(reviewRegressions.result.value.customInvalidImmediate).toEqual({
          title: 'Custom port not connected',
          cta: 'Connect custom port',
          chipHidden: true,
        });
        expect((reviewRegressions.result.value.customSubOverflow as { noOverflow: boolean }).noOverflow).toBe(true);
        expect(reviewRegressions.result.value.p2CopyFail).toEqual({
          label: 'Copy edge://inspect/#remote-debugging',
          toast: 'Could not copy edge://inspect/#remote-debugging automatically',
        });
        expect((reviewRegressions.result.value.p2DelayedCopy as { label: string }).label).toBe(
          'Copy chrome://inspect/#remote-debugging'
        );
        expect((reviewRegressions.result.value.p2DelayedCopy as { toast: string }).toast).not.toContain(
          'Copied edge://'
        );
        expect(reviewRegressions.result.value.p2ChromeChromiumChip).toBe('Chrome debugging ready · port 9222');
        expect(reviewRegressions.result.value.p2Profile32Chip).toEqual({
          label: 'Chromium ready · EngineeringWorkspaceProfileAlpha · port 65535',
          chipFits: true,
          chipWithinViewport: true,
          noDocOverflow: true,
        });
        expect((reviewRegressions.result.value.p2ConnectedSubOverflow as { fits: boolean; noDocOverflow: boolean })).toMatchObject({
          fits: true,
          noDocOverflow: true,
        });
        expect(reviewRegressions.result.value.p2ReconnectingEdgeActivity).toEqual({
          pill: 'Waiting for Edge',
          footer: 'Waiting for Edge',
          body: 'Waiting for Edge to reconnect. Live guard activity will resume automatically.',
        });
        expect(reviewRegressions.result.value.p2AfterDisconnect).toEqual({
          chipLabel: 'Open a browser first',
          autoOpt: 'Auto-detect',
        });
        expect(reviewRegressions.result.value.r2P1OutOfOrder).toEqual({
          toast: '',
          title: 'Edge not connected',
          stillDisconnected: true,
        });
        expect(reviewRegressions.result.value.r2P2AutoLockedDuringConnect).toEqual({
          probeWasInFlight: true,
          title: 'Brave not connected',
          autoOpt: 'Brave (Auto-detect)',
        });
        expect(reviewRegressions.result.value.r3AutoCopyFallbackGuard).toEqual({
          switchedToEdgeByAutoProbe: true,
          fallbackWrites: [],
          copyLabelAfterStaleReject: 'Copy edge://inspect/#remote-debugging',
        });
        expect(reviewRegressions.result.value.copiedFirstLabel).toBe('Copied brave://inspect/#remote-debugging');
        expect(reviewRegressions.result.value.afterFailedRetryLabel).toBe('Copy brave://inspect/#remote-debugging');
        expect(reviewRegressions.result.value.afterRunningRetryDisconnectLabel).toBe(
          'Copy brave://inspect/#remote-debugging'
        );
        expect(reviewRegressions.result.value.r2P2BraveUnnamedTimeoutChip).toBe('Open Brave first');

        // 1b. (5-Tool Heavy Dirty Fixture): 5 detected AI tools scroll smoothly with 20px bottom breathing room!
        await cdp.send('Runtime.evaluate', { expression: 'window.__beforeReload = true' });
        await cdp.send('Page.reload');
        await waitForCondition(
          cdp,
          `!window.__beforeReload && document.querySelectorAll('#detected-tools-list .tool-row-wrap').length >= 3`
        );
        // Reload re-detects the host OS. Restore the 48px macOS fixture for the
        // banner and dark toolbar checks before testing native title bars below.
        await cdp.send('Runtime.evaluate', {
          expression: `
            document.documentElement.dataset.platform = 'mac';
            window.__setDetectedToolCount(5);
            document.querySelector('#detected-tools-list .tool-row-wrap[data-tool-id="codex"] .btn')?.click();
          `,
        });
        await waitForCondition(cdp, `document.querySelectorAll('#detected-tools-list .tool-row-wrap').length === 5`);
        const fiveToolEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const mainScroll = document.querySelector('.main-scroll');
            mainScroll.scrollTop = mainScroll.scrollHeight;
            const rows = Array.from(document.querySelectorAll('#detected-tools-list .tool-row-wrap'));
            const fifthRect = rows[4].getBoundingClientRect();
            const expertRect = document.querySelector('#tool-expert-details summary').getBoundingClientRect();
            const cs = getComputedStyle(mainScroll);
            return {
              rowCount: rows.length,
              overflowY: cs.overflowY,
              paddingBottom: parseFloat(cs.paddingBottom),
              fifthBottomAfterScroll: fifthRect.bottom,
              expertBottomAfterScroll: expertRect.bottom,
              viewportBottom: window.innerHeight,
              horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
            };
          })()`,
        });
        expect(fiveToolEval.result.value.rowCount).toBe(5);
        expect(fiveToolEval.result.value.overflowY).toBe('auto');
        expect(Number(fiveToolEval.result.value.paddingBottom)).toBeGreaterThanOrEqual(20);
        expect(Number(fiveToolEval.result.value.fifthBottomAfterScroll)).toBeLessThanOrEqual(
          Number(fiveToolEval.result.value.viewportBottom)
        );
        expect(Number(fiveToolEval.result.value.expertBottomAfterScroll)).toBeLessThanOrEqual(
          Number(fiveToolEval.result.value.viewportBottom)
        );
        expect(fiveToolEval.result.value.horizontalOverflow).toBe(false);
        await maybeCapture(cdp, screenshotDir, '02-guard-disconnected-5tools-scrolled.png');

        // 2. Activity Tab while disconnected has NO Simulate button and shows gray Waiting for Chrome
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('tab-activity').click()`,
        });
        await new Promise((r) => setTimeout(r, 80));
        const discActEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => ({
            pillText: document.getElementById('activity-summary-pill').textContent.trim(),
            pillClass: document.getElementById('activity-summary-pill').className,
            footerText: document.getElementById('activity-live-text').textContent.trim(),
            hasSimulateBtn: Boolean(document.getElementById('test-guard-btn')),
            hasSimulateText: /simulate blocked attempt/i.test(document.body.innerText || ''),
          }))()`,
        });
        expect(discActEval.result.value.pillText).toBe('Waiting for Chrome');
        expect(String(discActEval.result.value.pillClass)).toContain('pill-gray');
        expect(discActEval.result.value.footerText).toBe('Waiting for Chrome');
        expect(discActEval.result.value.hasSimulateBtn).toBe(false);
        expect(discActEval.result.value.hasSimulateText).toBe(false);

        // 3. Connect Chrome -> verify 0px mode shift (Light & Dark), 1-click Hide inside Visible Tabs, rich Activity log
        await cdp.send('Runtime.evaluate', {
          expression: `
            document.getElementById('tab-guard').click();
            document.querySelector('.main-scroll').scrollTop = 0;
            document.getElementById('connect-btn').click();
          `,
        });
        await waitForCondition(cdp, `!document.getElementById('hero-connected').hidden`);

        const measureModes = async () => {
          const heights: number[] = [];
          const toolsTops: number[] = [];
          for (const mode of ['look_only', 'ask_risky', 'safe_assist']) {
            await cdp!.send('Runtime.evaluate', {
              expression: `document.querySelector('#mode-radiogroup .seg-btn[data-mode="${mode}"]').click()`,
            });
            await new Promise((r) => setTimeout(r, 80));
            const m = await cdp!.send<{ result: { value: { h: number; t: number } } }>('Runtime.evaluate', {
              returnByValue: true,
              expression: `(() => ({
                h: document.getElementById('mode-card').getBoundingClientRect().height,
                t: document.getElementById('tools-card').getBoundingClientRect().top,
              }))()`,
            });
            heights.push(m.result.value.h);
            toolsTops.push(m.result.value.t);
          }
          return {
            heightSpread: Math.max(...heights) - Math.min(...heights),
            topSpread: Math.max(...toolsTops) - Math.min(...toolsTops),
          };
        };

        const lightShift = await measureModes();
        expect(lightShift.heightSpread).toBeLessThanOrEqual(0.5);
        expect(lightShift.topSpread).toBeLessThanOrEqual(0.5);

        // 4. Visible Tabs popover -> 1-click Hide on demo.example.org & disabled Hide on about:blank
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('visible-tabs-trigger').click()`,
        });
        await waitForCondition(cdp, `document.getElementById('visible-tabs-dialog').open`);
        const beforeHideEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const rows = Array.from(document.querySelectorAll('#visible-tabs-list .visible-tab-item')).map((li) => ({
              host: li.querySelector('.visible-tab-host').textContent.trim(),
              hideDisabled: li.querySelector('.visible-tab-hide-btn').disabled,
              hideDomain: li.querySelector('.visible-tab-hide-btn').dataset.hideDomain || '',
            }));
            return { rows };
          })()`,
        });
        expect(beforeHideEval.result.value.rows).toEqual([
          { host: 'github.com', hideDisabled: false, hideDomain: 'github.com' },
          { host: 'demo.example.org', hideDisabled: false, hideDomain: 'demo.example.org' },
          { host: 'about:blank', hideDisabled: true, hideDomain: '' },
        ]);
        await maybeCapture(cdp, screenshotDir, '03-visible-tabs-hide-btn.png');

        await cdp.send('Runtime.evaluate', {
          expression: `document.querySelector('#visible-tabs-list button[data-hide-domain="demo.example.org"]').click()`,
        });
        await waitForCondition(
          cdp,
          `document.querySelectorAll('#visible-tabs-list .visible-tab-item').length === 2`
        );
        const afterHideEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => ({
            hosts: Array.from(document.querySelectorAll('#visible-tabs-list .visible-tab-host')).map((el) => el.textContent.trim()),
            triggerText: document.getElementById('visible-tabs-trigger-text').textContent.trim(),
            toastText: document.getElementById('toast').textContent.trim(),
          }))()`,
        });
        expect(afterHideEval.result.value.hosts).toEqual(['github.com', 'about:blank']);
        expect(afterHideEval.result.value.triggerText).toBe('2 tabs visible · 3 private hidden ▾');
        expect(afterHideEval.result.value.toastText).toBe('Hidden demo.example.org from AI · Manage in Rules');

        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('visible-tabs-dialog').close()`,
        });

        // 5. Connected Activity Tab -> pure real-time audit stream + rich domain subtitles
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('tab-activity').click()`,
        });
        await new Promise((r) => setTimeout(r, 100));
        const connActEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => ({
            liveText: document.getElementById('activity-live-text').textContent.trim(),
            hasSimulateBtn: Boolean(document.getElementById('test-guard-btn')),
            rows: Array.from(document.querySelectorAll('#activity-list .log-item')).map((row) => ({
              action: row.querySelector('.log-site')?.textContent?.trim() || '',
              domain: row.querySelector('.log-domain')?.textContent?.trim() || '',
              detail: row.querySelector('.log-detail')?.textContent?.trim() || '',
            })),
          }))()`,
        });
        expect(connActEval.result.value.liveText).toBe('Live activity');
        expect(connActEval.result.value.hasSimulateBtn).toBe(false);
        expect(connActEval.result.value.rows).toEqual([
          { action: 'Blocked access to hidden site', domain: 'mail.google.com', detail: 'mail.google.com·Protected site' },
          { action: 'Opened page', domain: 'github.com', detail: 'github.com' },
          { action: 'Checked open tabs', domain: '', detail: '' },
        ]);
        await maybeCapture(cdp, screenshotDir, '04-activity-rich-log.png');

        // 6. Items 4, 5, 6, 7, 10: Rules Tab verification
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('tab-rules').click()`,
        });
        await new Promise((r) => setTimeout(r, 100));

        // 6a. Expand Built-in Categories -> verify U1 non-shrinking flex + real wheel scroll to last button across all 5 expanded groups!
        await cdp.send('Runtime.evaluate', {
          expression: `
            document.getElementById('builtin-sites-details').open = true;
            document.querySelector('.builtin-cat-group[data-category-id="cloud_devops"]').open = true;
          `,
        });
        await new Promise((r) => setTimeout(r, 80));
        const cloudOnlyU1 = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const box = document.getElementById('builtin-categories-container');
            const summaries = Array.from(box.querySelectorAll('.builtin-cat-summary')).map((s) => s.getBoundingClientRect().height);
            return {
              scrollHeight: box.scrollHeight,
              clientHeight: box.clientHeight,
              minSummaryHeight: Math.min(...summaries),
            };
          })()`,
        });
        expect(Number(cloudOnlyU1.result.value.scrollHeight)).toBeGreaterThan(Number(cloudOnlyU1.result.value.clientHeight));
        expect(Number(cloudOnlyU1.result.value.minSummaryHeight)).toBeGreaterThanOrEqual(24);

        // Expand ALL 5 categories and wheel scroll all the way down to the final button in Personal Cloud!
        await cdp.send('Runtime.evaluate', {
          expression: `
            for (const g of document.querySelectorAll('#builtin-categories-container .builtin-cat-group')) {
              g.open = true;
            }
          `,
        });
        await new Promise((r) => setTimeout(r, 80));
        const boxCenter = await cdp.send<{ result: { value: { x: number; y: number } } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const box = document.getElementById('builtin-categories-container');
            box.scrollIntoView({ block: 'center' });
            const r = box.getBoundingClientRect();
            return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
          })()`,
        });
        for (let step = 0; step < 18; step++) {
          await cdp.send('Input.dispatchMouseEvent', {
            type: 'mouseWheel',
            x: boxCenter.result.value.x,
            y: boxCenter.result.value.y,
            deltaX: 0,
            deltaY: 400,
          });
        }
        await new Promise((r) => setTimeout(r, 120));
        const allFiveWheelEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const box = document.getElementById('builtin-categories-container');
            const boxRect = box.getBoundingClientRect();
            const summaries = Array.from(box.querySelectorAll('.builtin-cat-summary')).map((s) => s.getBoundingClientRect().height);
            const allBtns = Array.from(box.querySelectorAll('.builtin-site-toggle-btn'));
            const lastBtn = allBtns[allBtns.length - 1];
            const lastRect = lastBtn.getBoundingClientRect();
            return {
              totalBtns: allBtns.length,
              scrollTop: box.scrollTop,
              scrollHeight: box.scrollHeight,
              clientHeight: box.clientHeight,
              minSummaryHeight: Math.min(...summaries),
              lastBtnVisible: lastRect.top >= boxRect.top - 1 && lastRect.bottom <= boxRect.bottom + 1,
              lastBtnHeight: lastRect.height,
            };
          })()`,
        });
        expect(Number(allFiveWheelEval.result.value.totalBtns)).toBe(88);
        expect(Number(allFiveWheelEval.result.value.scrollTop)).toBeGreaterThan(1000);
        expect(Number(allFiveWheelEval.result.value.minSummaryHeight)).toBeGreaterThanOrEqual(24);
        expect(allFiveWheelEval.result.value.lastBtnVisible).toBe(true);
        expect(Number(allFiveWheelEval.result.value.lastBtnHeight)).toBeGreaterThanOrEqual(18);

        // Toggle Allow on dash.cloudflare.com -> verify pill, U3 dynamic Guard exception strip & Protect again
        await cdp.send('Runtime.evaluate', {
          expression: `
            document.querySelector('.builtin-site-row[data-builtin-site="dash.cloudflare.com"] .builtin-site-toggle-btn').click();
          `,
        });
        await waitForCondition(
          cdp,
          `document.querySelector('.builtin-site-row[data-builtin-site="dash.cloudflare.com"]')?.dataset?.builtinAllowed === 'true'`
        );
        const allowBuiltInEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const row = document.querySelector('.builtin-site-row[data-builtin-site="dash.cloudflare.com"]');
            const urlEl = document.getElementById('rules-proxy-url');
            const stateEl = document.getElementById('rules-proxy-state');
            return {
              cardTitle: document.querySelector('#rules-sites-card .card-title').textContent.trim(),
              categoryCount: document.querySelectorAll('#builtin-categories-container .builtin-cat-group').length,
              pillText: document.getElementById('rules-sites-pill').textContent.trim(),
              pillClass: document.getElementById('rules-sites-pill').className,
              rowBtnText: row.querySelector('.builtin-site-toggle-btn').textContent.trim(),
              allowCalls: window.__allowBuiltInCalls,
              faTitle: document.querySelector('#rules-advanced-card .adv-name').textContent.trim(),
              faBtnText: document.getElementById('full-access-open-btn').textContent.trim(),
              proxyUrlText: urlEl.textContent.trim(),
              proxyUrlSelect: getComputedStyle(urlEl).userSelect,
              proxyStateText: stateEl.textContent.trim(),
              proxyStateSelect: getComputedStyle(stateEl).userSelect,
              horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
            };
          })()`,
        });
        expect(allowBuiltInEval.result.value.cardTitle).toBe('Private Sites');
        expect(allowBuiltInEval.result.value.categoryCount).toBe(5);
        expect(allowBuiltInEval.result.value.pillText).toBe('87 hidden · 1 allowed + 2 custom');
        expect(String(allowBuiltInEval.result.value.pillClass)).toContain('pill-amber');
        expect(allowBuiltInEval.result.value.rowBtnText).toBe('Protect again');
        expect(allowBuiltInEval.result.value.allowCalls).toEqual(['dash.cloudflare.com']);
        expect(allowBuiltInEval.result.value.faTitle).toBe('Temporarily Allow Private Sites');
        expect(allowBuiltInEval.result.value.faBtnText).toBe('Allow temporarily…');
        expect(allowBuiltInEval.result.value.proxyUrlText).toBe('http://127.0.0.1:9333');
        expect(allowBuiltInEval.result.value.proxyUrlSelect).toBe('all');
        expect(allowBuiltInEval.result.value.proxyStateText).toBe('Listening');
        expect(allowBuiltInEval.result.value.proxyStateSelect).toBe('none');
        expect(allowBuiltInEval.result.value.horizontalOverflow).toBe(false);
        await maybeCapture(cdp, screenshotDir, '05-rules-categories-and-allow.png');

        // U3: Check Guard tab shows active exception strip and updated Auto (safe) copy!
        const guardExEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => ({
            stripHidden: document.getElementById('mode-exceptions-strip').hidden,
            stripText: document.getElementById('mode-exceptions-text').textContent.trim(),
            modeDesc: document.getElementById('mode-description').textContent.trim(),
          }))()`,
        });
        expect(guardExEval.result.value.stripHidden).toBe(false);
        expect(String(guardExEval.result.value.stripText)).toContain('dash.cloudflare.com');
        expect(String(guardExEval.result.value.modeDesc)).not.toContain('email, password managers');

        // Re-protect dash.cloudflare.com
        await cdp.send('Runtime.evaluate', {
          expression: `document.querySelector('.builtin-site-row[data-builtin-site="dash.cloudflare.com"] .builtin-site-toggle-btn').click()`,
        });
        await waitForCondition(
          cdp,
          `document.querySelector('.builtin-site-row[data-builtin-site="dash.cloudflare.com"]')?.dataset?.builtinAllowed === 'false'`
        );

        // 6b. Import modal, Export modal, Native Save Cancel & Error, Clipboard failure fallback
        await cdp.send('Runtime.evaluate', {
          expression: `
            document.getElementById('rules-import-open-btn').click();
            document.getElementById('import-rules-textarea').value = 'ops.company.example\\nbilling.company.example\\nmail.google.com\\n*.com';
            document.getElementById('import-rules-submit-btn').click();
          `,
        });
        await waitForCondition(cdp, `!document.getElementById('import-rules-result').hidden`);
        const importEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          awaitPromise: true,
          expression: `(async () => {
            const resText = document.getElementById('import-rules-result').textContent.trim();
            document.getElementById('import-rules-cancel-btn').click();
            document.getElementById('rules-export-open-btn').click();
            const yamlPreview = document.getElementById('export-rules-code').textContent.trim();
            document.getElementById('export-rules-copy-btn').click();
            await new Promise((r) => setTimeout(r, 40));

            // C8: Native Save Cancel MUST NOT emit browser download!
            window.__downloadClicks = 0;
            window.__saveMode = 'cancel';
            document.getElementById('export-rules-save-btn').click();
            await new Promise((r) => setTimeout(r, 40));
            const downloadsAfterCancel = window.__downloadClicks;

            // C8: Native Save Error MUST show error and NOT emit browser download!
            window.__saveMode = 'error';
            document.getElementById('export-rules-save-btn').click();
            await new Promise((r) => setTimeout(r, 40));
            const downloadsAfterError = window.__downloadClicks;
            const errorToast = document.getElementById('toast').textContent.trim();
            window.__saveMode = 'ok';

            // U6: Rejected CopyText MUST NOT show "Copied shareable rules"!
            window.__failCopy = true;
            document.getElementById('export-rules-copy-btn').click();
            await new Promise((r) => setTimeout(r, 40));
            const failedCopyToast = document.getElementById('toast').textContent.trim();
            window.__failCopy = false;

            document.querySelector('#export-format-group button[data-format="text"]').click();
            const textPreview = document.getElementById('export-rules-code').textContent.trim();
            document.getElementById('export-rules-close-btn').click();
            return {
              resText,
              yamlPreview,
              textPreview,
              copiedCount: window.__copiedText.length,
              downloadsAfterCancel,
              downloadsAfterError,
              errorToast,
              failedCopyToast,
            };
          })()`,
        });
        expect(String(importEval.result.value.resText)).toContain('Imported 2 sites · 1 skipped · 1 invalid');
        expect(String(importEval.result.value.yamlPreview)).toContain('deny_domains:');
        expect(String(importEval.result.value.yamlPreview)).toContain('ops.company.example');
        expect(String(importEval.result.value.textPreview)).toContain('ops.company.example');
        expect(Number(importEval.result.value.copiedCount)).toBeGreaterThanOrEqual(1);
        expect(importEval.result.value.downloadsAfterCancel).toBe(0);
        expect(importEval.result.value.downloadsAfterError).toBe(0);
        expect(String(importEval.result.value.errorToast)).toContain('permission denied');
        expect(String(importEval.result.value.failedCopyToast)).not.toContain('Copied shareable rules');
        expect(String(importEval.result.value.failedCopyToast)).toContain('selected');

        // 6c. Copy Proxy URL rejects honestly on error, confirms ✓ only on success
        const copyProxyFailEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          awaitPromise: true,
          expression: `(async () => {
            window.__failCopy = true;
            document.getElementById('copy-proxy-url-btn').click();
            await new Promise((r) => setTimeout(r, 40));
            const failBtn = document.getElementById('copy-proxy-url-btn').textContent.trim();
            const failToast = document.getElementById('toast').textContent.trim();
            window.__failCopy = false;
            document.getElementById('copy-proxy-url-btn').click();
            await new Promise((r) => setTimeout(r, 60));
            const okBtn = document.getElementById('copy-proxy-url-btn').textContent.trim();
            return { failBtn, failToast, okBtn, calls: window.__proxyUrlCopyCalls };
          })()`,
        });
        expect(copyProxyFailEval.result.value.failBtn).toBe('Copy');
        expect(String(copyProxyFailEval.result.value.failToast)).toContain('selected');
        expect(copyProxyFailEval.result.value.okBtn).toBe('Copied ✓');
        expect(copyProxyFailEval.result.value.calls).toBe(2);

        // 6d. Honest Temporary Full Access disclosure, mode copy replacement, and Hide disabled during Full Access
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('full-access-open-btn').click()`,
        });
        await new Promise((r) => setTimeout(r, 60));
        const faDialogEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => ({
            title: document.getElementById('full-access-title').textContent.trim(),
            warningText: document.querySelector('#full-access-dialog .full-access-warning').textContent.trim(),
            activeElId: document.activeElement?.id || '',
            confirmText: document.getElementById('full-access-confirm-btn').textContent.trim(),
          }))()`,
        });
        expect(faDialogEval.result.value.title).toBe('Allow Temporary Full Access?');
        expect(String(faDialogEval.result.value.warningText)).toContain('file://');
        expect(String(faDialogEval.result.value.warningText)).toContain('click, type, and run scripts');
        expect(faDialogEval.result.value.activeElId).toBe('full-access-cancel-btn');
        expect(faDialogEval.result.value.confirmText).toBe('Allow for 15 min');

        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('full-access-confirm-btn').click()`,
        });
        await waitForCondition(cdp, `!document.getElementById('full-access-banner').hidden`);
        const faBannerEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            document.getElementById('visible-tabs-trigger').click();
            const hideBtns = Array.from(document.querySelectorAll('#visible-tabs-list .visible-tab-hide-btn')).map((b) => b.disabled);
            const note = document.getElementById('visible-tabs-dialog-note').textContent.trim();
            document.getElementById('visible-tabs-dialog').close();
            return {
              countdown: document.getElementById('full-access-countdown').textContent.trim(),
              endBtnText: document.getElementById('full-access-end-btn').textContent.trim(),
              modeDescDuringFA: document.getElementById('mode-description').textContent.trim(),
              hideBtnsAllDisabled: hideBtns.length > 0 && hideBtns.every(Boolean),
              visibleTabsNote: note,
            };
          })()`,
        });
        expect(String(faBannerEval.result.value.countdown)).toMatch(/^Full Access active \(\d{2}:\d{2}\)$/);
        expect(faBannerEval.result.value.endBtnText).toBe('Lock now');
        expect(String(faBannerEval.result.value.modeDescDuringFA)).toContain('Temporary full access is active');
        expect(String(faBannerEval.result.value.modeDescDuringFA)).not.toContain('are blocked');
        expect(faBannerEval.result.value.hideBtnsAllDisabled).toBe(true);
        expect(String(faBannerEval.result.value.visibleTabsNote)).toContain('local files');

        // U2 R2: Adding a custom rule in Rules tab during active Full Access MUST toast deferred (NOT "Hidden ... from AI")!
        await cdp.send('Runtime.evaluate', {
          expression: `
            document.getElementById('custom-site-input').value = 'ordinary.example';
            document.getElementById('custom-site-form').dispatchEvent(new SubmitEvent('submit', { cancelable: true, bubbles: true }));
          `,
        });
        await waitForCondition(cdp, `document.getElementById('toast').textContent.includes('ordinary.example')`);
        const faDeferredToast = await cdp.send<{ result: { value: string } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `document.getElementById('toast').textContent.trim()`,
        });
        expect(faDeferredToast.result.value).toContain('takes effect when you click Lock now');
        expect(faDeferredToast.result.value).not.toContain('Hidden ordinary.example from AI');

        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('full-access-end-btn').click()`,
        });
        await waitForCondition(cdp, `document.getElementById('full-access-banner').hidden`);

        const consent = await cdp.send<{ result: { value: boolean } }>('Runtime.evaluate', {
          returnByValue: true, awaitPromise: true,
          expression: `(async () => {
            const el = id => document.getElementById(id);
            el('rules-import-open-btn').click();
            const field = el('import-rules-textarea');
            field.value = JSON.stringify({ allowed_exceptions: ['mail.google.com'], allow_domains: ['*'] });
            field.dispatchEvent(new Event('input'));
            el('import-rules-submit-btn').click();
            if (window.__confirmedImport || el('import-confirm').hidden || el('import-allow').checked) return false;
            el('import-allow').click();
            field.value = JSON.stringify({ allowed_exceptions: ['dash.cloudflare.com'] });
            field.dispatchEvent(new Event('input'));
            el('import-rules-submit-btn').click();
            if (window.__confirmedImport || el('import-allow').checked) return false;
            el('import-allow').click();
            el('import-rules-submit-btn').click();
            await new Promise(resolve => setTimeout(resolve, 40));
            el('import-rules-cancel-btn').click();
            return window.__confirmedImport.hidden === '' && window.__confirmedImport.hosts.join() === 'dash.cloudflare.com'
              && el('import-rules-result').textContent.startsWith('Allowed 1 exact site');
          })()`,
        });
        expect(consent.result.value).toBe(true);

        // Exercise both themes at minimum and default width, including scrolling on each tab.
        for (const width of [440, 460]) {
          await cdp.send('Emulation.setDeviceMetricsOverride', { width, height: 596, deviceScaleFactor: 1, mobile: false });
          for (const theme of ['dark', 'light']) {
            const layout = await cdp.send<{ result: { value: boolean | string } }>('Runtime.evaluate', {
              returnByValue: true, awaitPromise: true,
              expression: `(async () => {
                const el = id => document.getElementById(id);
                const tick = () => new Promise(resolve => setTimeout(resolve, 30));
                if (document.documentElement.dataset.theme !== '${theme}') el('theme-toggle-btn').click();
                el('tab-rules').click();
                el('exception-input').value = 'mail.google.com';
                el('exception-form').requestSubmit();
                await tick();
                const fits = e => e.scrollWidth <= e.clientWidth + 1;
                const sizes = (...elements) => elements.map(e =>
                  (e.id || e.className) + ' ' + e.scrollWidth + '/' + e.clientWidth
                ).join(', ');
                const exSec = el('allowed-exceptions-section');
                if (!fits(el('rules-sites-card')) || !fits(exSec) || !exSec.classList.contains('has-exceptions') ||
                  !el('exceptions-scope-pill').classList.contains('pill-amber') ||
                  !el('exception-chips').textContent.includes('mail.google.com') ||
                  !document.querySelector('.rules-hidden-section #builtin-sites-details')) return 'add exception: ' + sizes(el('rules-sites-card'), exSec);
                const removeAndCheck = async expected => {
                  el('exception-chips').querySelector('button').click();
                  await tick();
                  return el('exception-chips').hidden && !exSec.classList.contains('has-exceptions') &&
                    el('exceptions-scope-pill').classList.contains('pill-gray') && el('toast').textContent === expected;
                };
                if (!await removeAndCheck('Exception removed')) return 'remove exception: ' + el('toast').textContent;
                // Auto-remove built-in exception via single-site Hide box
                el('exception-input').value = 'mail.google.com';
                el('exception-form').requestSubmit();
                await tick();
                const customCountBeforeHide = window.__customSites.length;
                el('custom-site-input').value = 'mail.google.com';
                el('custom-site-form').requestSubmit();
                await tick();
                if (!el('exception-chips').hidden || window.__customSites.length !== customCountBeforeHide ||
                  el('toast').textContent !== 'mail.google.com is hidden again' ||
                  !el('rules-sites-pill').textContent.includes('hidden') ||
                  !el('rules-sites-sub').textContent.includes('by default')) return 'hide built-in: ' + el('toast').textContent;
                el('exception-input').value = 'mail.google.com';
                el('exception-form').requestSubmit();
                await tick();
                el('full-access-open-btn').click();
                const group = el('full-access-duration-group');
                const pills = Array.from(group.children);
                pills[3].click();
                const top = pills[0].getBoundingClientRect().top;
                if (!el('full-access-dialog').open || pills.length !== 4 || !fits(group.parentElement) ||
                  !pills.every(p => fits(p) && p.getBoundingClientRect().top === top) ||
                  el('full-access-confirm-btn').textContent !== 'Allow until quit' ||
                  !el('duration-note').textContent.includes('Never saved to disk')) return 'duration: ' + sizes(group.parentElement, ...pills);
                el('full-access-confirm-btn').click();
                await tick();
                if (!await removeAndCheck('Exception removed · takes effect when you click Lock now')) return 'remove during full access: ' + el('toast').textContent;
                // Also verify Hide auto-remove toast AND honest paused Private Sites copy during Full Access
                el('exception-input').value = 'mail.google.com';
                el('exception-form').requestSubmit();
                await tick();
                el('custom-site-input').value = 'mail.google.com';
                el('custom-site-form').requestSubmit();
                await tick();
                const pausedPill = el('rules-sites-pill').textContent.trim();
                const pausedSub = el('rules-sites-sub').textContent.trim();
                if (!el('exception-chips').hidden ||
                  el('toast').textContent !== 'Saved mail.google.com · takes effect when you click Lock now' ||
                  !pausedPill.includes('saved') || !pausedPill.includes('(paused)') || pausedPill.includes('hidden') ||
                  !el('rules-sites-pill').classList.contains('pill-amber') ||
                  !pausedSub.includes('Paused during Full Access') || !pausedSub.includes('Lock now') ||
                  pausedSub.includes('stay invisible to AI') ||
                  !fits(el('rules-sites-card'))) return 'paused: ' + sizes(el('rules-sites-card')) + ' ' + el('toast').textContent;
                const scroller = document.querySelector('.main-scroll');
                for (const tab of ['guard', 'activity', 'rules']) {
                  el('tab-' + tab).click();
                  scroller.scrollTop = scroller.scrollHeight;
                  const banner = el('full-access-banner').getBoundingClientRect();
                  const button = el('full-access-end-btn').getBoundingClientRect();
                  if (banner.top !== 48 || banner.bottom > scroller.getBoundingClientRect().top ||
                    !fits(scroller) || !fits(el('full-access-banner')) ||
                    el('full-access-countdown').textContent !== 'Full Access active (until quit)' ||
                    document.elementFromPoint(button.x + 8, button.y + 8) !== el('full-access-end-btn')) return tab + ' banner: ' + sizes(scroller, el('full-access-banner')) + ' at ' + banner.top + ' to ' + banner.bottom + ' hit ' + document.elementFromPoint(button.x + 8, button.y + 8)?.id;
                }
                el('full-access-end-btn').click();
                await tick();
                const restoredPill = el('rules-sites-pill').textContent.trim();
                const restoredSub = el('rules-sites-sub').textContent.trim();
                return el('full-access-banner').hidden &&
                  restoredPill.includes('hidden') && !restoredPill.includes('paused') &&
                  restoredSub.includes('by default') && !restoredSub.includes('Paused during Full Access') &&
                  document.documentElement.dataset.theme === '${theme}';
              })()`,
            });
            expect(layout.result.value, `${width}px ${theme}: ${JSON.stringify(layout)}`).toBe(true);
          }
        }

        // U5 R2: Push active_clients=1 -> header shows "1 active · X/Y connected" while configured rows stay
        // "Routed via BrowserLeash · Protected" (never "Live"), then push active_clients=0 -> drops "1 active"!
        const u5Eval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            window.__pushStatus(window.__makeBaseSnap({
              mode: 'running',
              running: true,
              upstream_connected: true,
              active_clients: 1,
            }));
            const pillWhen1 = document.getElementById('tool-status-pill').textContent.trim();
            const subsWhen1 = Array.from(document.querySelectorAll('#detected-tools-list .tool-sub')).map((e) => e.textContent.trim());
            window.__pushStatus(window.__makeBaseSnap({
              mode: 'running',
              running: true,
              upstream_connected: true,
              active_clients: 0,
            }));
            const pillWhen0 = document.getElementById('tool-status-pill').textContent.trim();
            return { pillWhen1, subsWhen1, pillWhen0 };
          })()`,
        });
        expect(String(u5Eval.result.value.pillWhen1)).toContain('1 active');
        expect(String(u5Eval.result.value.pillWhen1)).toContain('connected');
        expect((u5Eval.result.value.subsWhen1 as string[]).some((s) => /\bLive\b/.test(s))).toBe(false);
        expect(String(u5Eval.result.value.pillWhen0)).not.toContain('active');
        expect(String(u5Eval.result.value.pillWhen0)).toContain('connected');
        expect(String(u5Eval.result.value.pillWhen0)).not.toContain('set up');

        // P2-1 R3: Verify Activity badges accurately render Still allowed (amber), Partial (amber),
        // and Saved (neutral/gray) for unresolved conflicts & Full Access deferred saves — NEVER "Protected"!
        await cdp.send('Runtime.evaluate', {
          expression: `
            window.__activityItems = [
              {
                timestamp: new Date(Date.now() - 1000).toISOString(),
                badge: 'Still allowed',
                badge_kind: 'warning',
                action: 'Updated site rules',
                domain: 'dash.cloudflare.com',
                detail: 'Removed exception · still allowed by broader rule',
              },
              {
                timestamp: new Date(Date.now() - 2000).toISOString(),
                badge: 'Partial',
                badge_kind: 'warning',
                action: 'Updated site rules',
                domain: 'dash.cloudflare.com',
                detail: 'Partially protected · overlapping allow rule remains',
              },
              {
                timestamp: new Date(Date.now() - 3000).toISOString(),
                badge: 'Saved',
                badge_kind: 'neutral',
                action: 'Updated site rules',
                domain: 'ordinary.example',
                detail: 'Saved hidden site (takes effect after Lock now)',
              },
            ];
            document.getElementById('tab-activity').click();
          `,
        });
        await waitForCondition(
          cdp,
          `Array.from(document.querySelectorAll('#activity-list .log-item .pill')).some((p) => p.textContent.trim() === 'Still allowed')`
        );
        const p21Eval = await cdp.send<{ result: { value: Array<{ text: string; cls: string }> } }>(
          'Runtime.evaluate',
          {
            returnByValue: true,
            expression: `Array.from(document.querySelectorAll('#activity-list .log-item .pill')).map((p) => ({
              text: p.textContent.trim(),
              cls: p.className,
            }))`,
          }
        );
        expect(p21Eval.result.value).toEqual([
          { text: 'Still allowed', cls: 'pill pill-amber' },
          { text: 'Partial', cls: 'pill pill-amber' },
          { text: 'Saved', cls: 'pill pill-gray' },
        ]);

        // 7. U7 WCAG AA contrast check (>= 4.5:1) in BOTH Light & Dark themes + Dark mode 0px shift + Real HITL 90-char long domain
        const contrastExpr = `(() => {
          const parseRgb = (s) => (s.match(/\\d+/g) || []).slice(0, 3).map(Number);
          const lum = ([r, g, b]) => {
            const c = [r, g, b].map((v) => {
              const x = v / 255;
              return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
            });
            return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
          };
          const btn = document.getElementById('connect-btn');
          const cs = getComputedStyle(btn);
          const l1 = lum(parseRgb(cs.color));
          const l2 = lum(parseRgb(cs.backgroundColor));
          const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
          return { theme: document.documentElement.dataset.theme, ratio };
        })()`;
        const lightContrast = await cdp.send<{ result: { value: { ratio: number } } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: contrastExpr,
        });
        expect(lightContrast.result.value.ratio).toBeGreaterThanOrEqual(4.5);

        await cdp.send('Runtime.evaluate', {
          expression: `
            document.getElementById('tab-guard').click();
            document.getElementById('theme-toggle-btn').click();
          `,
        });
        await new Promise((r) => setTimeout(r, 100));
        const darkContrast = await cdp.send<{ result: { value: { ratio: number } } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: contrastExpr,
        });
        expect(darkContrast.result.value.ratio).toBeGreaterThanOrEqual(4.5);

        const darkToolbarEval = await cdp.send<{ result: { value: { ratio: number; inactiveRatio: number; badgeRatio: number; barHeight: number; tabsLeft: number; activeBgDiffersFromTrack: boolean; hasBrandMark: boolean; hasBrandName: boolean; hasShield: boolean; themeContrast: number } } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const parseRgb = (s) => (s.match(/\\d+/g) || []).slice(0, 3).map(Number);
            const lum = ([r, g, b]) => {
              const c = [r, g, b].map((v) => {
                const x = v / 255;
                return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
              });
              return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
            };
            const bar = document.getElementById('app-titlebar');
            const tabsGroup = document.querySelector('.top-tabs-group');
            const activeTab = document.querySelector('.tab-btn.is-active');
            const inactiveTab = document.getElementById('tab-rules');
            const badge = document.getElementById('activity-tab-badge');
            const themeBtn = document.getElementById('theme-toggle-btn');
            const barCs = getComputedStyle(bar);
            const tabsCs = getComputedStyle(tabsGroup);
            const activeCs = getComputedStyle(activeTab);
            const inactiveCs = getComputedStyle(inactiveTab);
            const badgeCs = getComputedStyle(badge);
            const themeCs = getComputedStyle(themeBtn);
            const lText = lum(parseRgb(activeCs.color));
            const lPill = lum(parseRgb(activeCs.backgroundColor));
            const lInactive = lum(parseRgb(inactiveCs.color));
            const lTrack = lum(parseRgb(tabsCs.backgroundColor));
            const lBadgeText = lum(parseRgb(badgeCs.color));
            const lBadgeBg = lum(parseRgb(badgeCs.backgroundColor));
            const lIcon = lum(parseRgb(themeCs.color));
            const lBar = lum(parseRgb(barCs.backgroundColor));
            return {
              ratio: (Math.max(lText, lPill) + 0.05) / (Math.min(lText, lPill) + 0.05),
              inactiveRatio: (Math.max(lInactive, lTrack) + 0.05) / (Math.min(lInactive, lTrack) + 0.05),
              badgeRatio: (Math.max(lBadgeText, lBadgeBg) + 0.05) / (Math.min(lBadgeText, lBadgeBg) + 0.05),
              themeContrast: (Math.max(lIcon, lBar) + 0.05) / (Math.min(lIcon, lBar) + 0.05),
              barHeight: Math.round(bar.getBoundingClientRect().height),
              tabsLeft: Math.round(tabsGroup.getBoundingClientRect().left),
              activeBgDiffersFromTrack: activeCs.backgroundColor !== tabsCs.backgroundColor,
              hasBrandMark: Boolean(document.querySelector('.brand-mark')),
              hasBrandName: Boolean(document.querySelector('.brand-name')),
              hasShield: Boolean(document.querySelector('.brand-shield-svg')),
            };
          })()`,
        });
        expect(darkToolbarEval.result.value.ratio).toBeGreaterThanOrEqual(7.0);
        expect(darkToolbarEval.result.value.inactiveRatio).toBeGreaterThanOrEqual(4.5);
        expect(darkToolbarEval.result.value.badgeRatio).toBeGreaterThanOrEqual(4.5);
        expect(darkToolbarEval.result.value.themeContrast).toBeGreaterThanOrEqual(3.0);
        expect(darkToolbarEval.result.value.barHeight).toBe(48);
        expect(darkToolbarEval.result.value.tabsLeft).toBeGreaterThanOrEqual(88);
        expect(darkToolbarEval.result.value.activeBgDiffersFromTrack).toBe(true);
        expect(darkToolbarEval.result.value.hasBrandMark).toBe(false);
        expect(darkToolbarEval.result.value.hasBrandName).toBe(false);
        expect(darkToolbarEval.result.value.hasShield).toBe(false);

        const darkShift = await measureModes();
        expect(darkShift.heightSpread).toBeLessThanOrEqual(0.5);
        expect(darkShift.topSpread).toBeLessThanOrEqual(0.5);

        await cdp.send('Runtime.evaluate', {
          expression: `
            const now = Date.now();
            window.__pushStatus(window.__makeBaseSnap({
              mode: 'running',
              running: true,
              upstream_connected: true,
              protection_mode: 'ask_risky',
              blocked_event_count: 1,
              pending_approvals: [
                {
                  id: 'real-1',
                  action_summary: 'Click or type on page',
                  origin: 'https://sub-alpha-beta-gamma-delta-epsilon-zeta-eta-theta-iota-kappa-lambda-mu.internal-portal.example.com:8443',
                  domain: 'sub-alpha-beta-gamma-delta-epsilon-zeta-eta-theta-iota-kappa-lambda-mu.internal-portal.example.com:8443',
                  can_grant_site: true,
                  dry_run: false,
                  created_at: new Date(now).toISOString(),
                  expires_at: new Date(now + 60000).toISOString(),
                },
              ],
            }));
          `,
        });
        await waitForCondition(cdp, `!document.getElementById('approval-card').hidden`);
        const hitlEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const card = document.getElementById('approval-card');
            const bar = document.getElementById('app-titlebar');
            const barRect = bar.getBoundingClientRect();
            const cardRect = card.getBoundingClientRect();
            const badgeRect = document.getElementById('approval-domain-badge').getBoundingClientRect();
            const btns = Array.from(document.querySelectorAll('#approval-actions button')).map((b) => {
              const r = b.getBoundingClientRect();
              return { withinCard: r.left >= cardRect.left - 0.5 && r.right <= cardRect.right + 0.5 };
            });
            return {
              theme: document.documentElement.dataset.theme,
              horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
              cardBelowToolbar: cardRect.top >= barRect.bottom - 0.5,
              badgeWithinCard: badgeRect.left >= cardRect.left - 0.5 && badgeRect.right <= cardRect.right + 0.5,
              allBtnsWithinCard: btns.length === 3 && btns.every((b) => b.withinCard),
            };
          })()`,
        });
        expect(hitlEval.result.value.theme).toBe('dark');
        expect(hitlEval.result.value.horizontalOverflow).toBe(false);
        expect(hitlEval.result.value.cardBelowToolbar).toBe(true);
        expect(hitlEval.result.value.badgeWithinCard).toBe(true);
        expect(hitlEval.result.value.allBtnsWithinCard).toBe(true);
        await maybeCapture(cdp, screenshotDir, '06-guard-hitl-dark.png');

        // 8. Windows and Linux use a native title bar and a compact, non-draggable toolbar.
        for (const platform of ['windows', 'linux']) {
          const nativeToolbar = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
            returnByValue: true,
            expression: `(() => {
              document.documentElement.dataset.platform = '${platform}';
              const bar = document.getElementById('app-titlebar');
              const barRect = bar.getBoundingClientRect();
              const barCs = getComputedStyle(bar);
              return {
                barTop: Math.round(barRect.top),
                barHeight: Math.round(barRect.height),
                barDrag: barCs.getPropertyValue('--wails-draggable').trim(),
                hasBrandName: Boolean(document.querySelector('.brand-name')),
                horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
              };
            })()`,
          });
          expect(Number(nativeToolbar.result.value.barTop)).toBeLessThanOrEqual(1);
          expect(nativeToolbar.result.value.barHeight).toBe(44);
          expect(nativeToolbar.result.value.barDrag).toBe('no-drag');
          expect(nativeToolbar.result.value.hasBrandName).toBe(false);
          expect(nativeToolbar.result.value.horizontalOverflow).toBe(false);
        }

        // 9. Pre-launch Trust & UX Polish: 1/3 connected, ✓ Connected + Disconnect button, helper copy,
        //    Restore all & Quit dialog, and zero clipping at 460x596 in BOTH Light and Dark modes!
        const prelaunchShotsDir = process.env.CDPPROXY_PRELAUNCH_SHOTS_DIR ?? screenshotDir;
        await cdp.send('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            document.documentElement.dataset.platform = 'mac';
            document.getElementById('tab-guard').click();
            window.__setDetectedToolCount(3);
            // Make exactly 1 of 3 connected (Gemini CLI connected, Cursor & Codex CLI installed)
            for (const t of window.__toolStatuses.tools) {
              t.managed_by_browserleash = t.tool === 'gemini';
              t.state = t.tool === 'gemini' ? 'configured' : 'not_configured';
            }
            window.__toolStatuses.configured_count = 1;
            window.__pushStatus(window.__makeBaseSnap({
              mode: 'stopped',
              running: false,
              upstream_connected: false,
              pending_approvals: [],
            }));
            // Switch to Light theme cleanly via toggle if currently dark
            if (document.documentElement.dataset.theme !== 'light') {
              document.getElementById('theme-toggle-btn').click();
            }
            // Trigger fresh tool status refresh via Disconnect+Connect? Better: click Connect on cursor then Disconnect on cursor, or trigger focus.
          })()`,
        });
        // Trigger a real tool status refresh by clicking Disconnect on Cursor, then clear transient toast before capturing clean screenshots.
        await waitForCondition(cdp, `document.documentElement.dataset.theme === 'light'`);
        await cdp.send('Runtime.evaluate', {
          expression: `document.querySelector('[data-disconnect-tool="cursor"]')?.click()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('tool-status-pill').textContent.trim() === '1/3 connected'`
        );
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('toast').classList.remove('is-visible')`,
        });

        await waitForCondition(cdp, `getComputedStyle(document.getElementById('toast')).opacity === '0'`);
        const inspectOneOfThree = async () => {
          const res = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
            returnByValue: true,
            expression: `(() => {
              const card = document.getElementById('tools-card');
              const cardRect = card.getBoundingClientRect();
              const rows = Array.from(document.querySelectorAll('#detected-tools-list .tool-row-wrap'));
              const connRow = rows[0];
              const connBtn = connRow.querySelector('.tool-connected-btn');
              const discBtn = connRow.querySelector('.tool-disconnect-btn');
              const connSub = connRow.querySelector('.tool-sub');
              const secondSub = rows[1]?.querySelector('.tool-sub');
              const helperEl = document.getElementById('tools-helper-note');
              const helperText = document.getElementById('tools-helper-text').textContent.trim();
              const restoreLink = document.getElementById('tools-restore-quit-btn');
              const expertSummary = document.querySelector('#tool-expert-details summary');
              const connBtnRect = connBtn.getBoundingClientRect();
              const discBtnRect = discBtn.getBoundingClientRect();
              const restoreRect = restoreLink.getBoundingClientRect();
              const expertRect = expertSummary.getBoundingClientRect();
              return {
                theme: document.documentElement.dataset.theme,
                pillText: document.getElementById('tool-status-pill').textContent.trim(),
                rowCount: rows.length,
                connBtnText: connBtn.textContent.trim(),
                discBtnText: discBtn.textContent.trim(),
                connSubText: connSub.textContent.trim(),
                connSubTruncated: connSub.scrollWidth > connSub.clientWidth + 1,
                secondSubText: secondSub ? secondSub.textContent.trim() : '',
                helperText,
                restoreLinkVisible: !restoreLink.hidden,
                restoreWithinCard: restoreRect.right <= cardRect.right + 0.5 && restoreRect.bottom <= window.innerHeight,
                horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
                buttonsWithinCard: connBtnRect.right <= discBtnRect.left + 1 && discBtnRect.right <= cardRect.right + 0.5,
                thirdRowBottom: rows[2].getBoundingClientRect().bottom,
                helperBottom: helperEl.getBoundingClientRect().bottom,
                expertSummaryBottom: expertRect.bottom,
                viewportBottom: window.innerHeight,
              };
            })()`,
          });
          return res.result.value;
        };

        const lightOneOfThree = await inspectOneOfThree();
        expect(lightOneOfThree.theme).toBe('light');
        expect(lightOneOfThree.pillText).toBe('1/3 connected');
        expect(lightOneOfThree.connBtnText).toBe('✓ Connected');
        expect(lightOneOfThree.discBtnText).toBe('Disconnect');
        expect(lightOneOfThree.connSubText).toBe('Browser access paused · Proxy stopped');
        expect(lightOneOfThree.connSubTruncated).toBe(false);
        expect(lightOneOfThree.secondSubText).toBe('Installed on this computer');
        expect(lightOneOfThree.helperText).toBe('Quitting BrowserLeash restores configs saved with Connect.');
        expect(lightOneOfThree.restoreLinkVisible).toBe(false);
        expect(lightOneOfThree.restoreWithinCard).toBe(true);
        expect(lightOneOfThree.horizontalOverflow).toBe(false);
        expect(lightOneOfThree.buttonsWithinCard).toBe(true);
        expect(Number(lightOneOfThree.thirdRowBottom)).toBeLessThanOrEqual(Number(lightOneOfThree.viewportBottom));
        expect(Number(lightOneOfThree.helperBottom)).toBeLessThanOrEqual(Number(lightOneOfThree.viewportBottom));
        expect(Number(lightOneOfThree.expertSummaryBottom)).toBeLessThanOrEqual(Number(lightOneOfThree.viewportBottom));
        await maybeCapture(cdp, prelaunchShotsDir, 'prelaunch-1of3-connected-light-460x596.png');

        // Switch to Dark mode and verify identical zero-clipping & capture Dark screenshot
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('theme-toggle-btn').click()`,
        });
        await waitForCondition(cdp, `document.documentElement.dataset.theme === 'dark'`);
        await waitForCondition(cdp, `!document.getAnimations().some(a => a instanceof CSSTransition && a.playState === 'running')`);
        const darkOneOfThree = await inspectOneOfThree();
        expect(darkOneOfThree.theme).toBe('dark');
        expect(darkOneOfThree.pillText).toBe('1/3 connected');
        expect(darkOneOfThree.connBtnText).toBe('✓ Connected');
        expect(darkOneOfThree.discBtnText).toBe('Disconnect');
        expect(darkOneOfThree.connSubTruncated).toBe(false);
        expect(darkOneOfThree.restoreWithinCard).toBe(true);
        expect(darkOneOfThree.horizontalOverflow).toBe(false);
        expect(darkOneOfThree.buttonsWithinCard).toBe(true);
        expect(Number(darkOneOfThree.expertSummaryBottom)).toBeLessThanOrEqual(Number(darkOneOfThree.viewportBottom));
        await maybeCapture(cdp, prelaunchShotsDir, 'prelaunch-1of3-connected-dark-460x596.png');

        // Exercise Change, both directions of the preference and both color schemes.
        await cdp.send('Runtime.evaluate', {expression: "document.getElementById('builtin-sites-details').open = false"});
        const quitShots = process.env.BROWSERLEASH_QUIT_SHOTS_DIR ?? '';
        for (const theme of ['light', 'dark']) {
          const click = async (selector: string) => {
            await cdp.send('Runtime.evaluate', {expression: `(() => {
              const button = document.querySelector('${selector}');
              button.focus({preventScroll: true});
              button.click();
            })()`});
          };
          const captureQuit = async (name: string) => {
            await waitForCondition(cdp, `!document.getAnimations().some(a => a instanceof CSSTransition && a.playState === 'running')`);
            await maybeCapture(cdp, quitShots, `${name}-${theme}.png`);
            await waitForCondition(cdp, `(() => {
              const panel = document.querySelector('.tab-panel:not([hidden])');
              const card = panel.querySelector('#quit-card, #tools-card');
              const rect = card.getBoundingClientRect();
              const helper = card.querySelector('#tools-helper-text');
              const change = card.querySelector('#change-quit');
              return window.innerWidth === 460 && window.innerHeight === 596 &&
                rect.top >= 0 && rect.bottom <= innerHeight && rect.right <= innerWidth &&
                card.scrollWidth <= card.clientWidth && panel.scrollWidth <= panel.clientWidth &&
                (!helper || (helper.getBoundingClientRect().height <= 15 &&
                  change.getBoundingClientRect().right <= rect.right &&
                  helper.getBoundingClientRect().right < change.getBoundingClientRect().left));
            })()`);
          };
          await click('#theme-toggle-btn');
          await waitForCondition(cdp, `document.documentElement.dataset.theme === '${theme}'`);
          if (theme === 'dark') {
            await click('#change-quit');
            await click('[data-quit="restore_on_quit"]');
            await waitForCondition(cdp, `window.__quitBehavior === 'restore_on_quit' && document.getElementById('tools-restore-quit-btn').hidden`);
            await click('#tab-guard');
          }
          await captureQuit('guard');
          await click('#change-quit');
          await waitForCondition(cdp, `document.activeElement?.dataset.quit === 'restore_on_quit' && !document.getElementById('panel-rules').hidden`);
          await captureQuit('rules');
          await click('[data-quit="keep_protected"]');
          await waitForCondition(cdp, `window.__quitBehavior === 'keep_protected'
            && document.querySelector('[data-quit="keep_protected"]').getAttribute('aria-checked') === 'true'
            && document.getElementById('quit-description').textContent.includes('Strict fail-closed')`);
          await captureQuit('rules-strict');
          await click('#tab-guard');
          await waitForCondition(cdp, `document.getElementById('tools-helper-text').textContent.includes('BrowserLeash (:9333) quits.')
            && !document.getElementById('tools-restore-quit-btn').hidden`);
          await captureQuit('guard-strict');
        }

        // A live status event replaces the tool rows while keyboard focus is on Disconnect.
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            document.querySelector('[data-disconnect-tool="gemini"]').focus();
            window.__pushStatus(window.__makeBaseSnap({ running: true, upstream_connected: true, active_clients: 2 }));
          })()`,
        });
        await waitForCondition(cdp, `document.activeElement?.dataset.disconnectTool === 'gemini'
          && document.querySelector('[data-tool-id="gemini"] .tool-sub').textContent.includes('Protected')
          && document.getElementById('tool-status-pill').textContent.includes('2 active')`);

        await cdp.send('Runtime.evaluate', {
          expression: `window.__pushStatus(window.__makeBaseSnap({ running: false, upstream_connected: false }))`,
        });
        // Click Disconnect on Gemini CLI -> transitions cleanly to 0/3 connected and hides Restore all & Quit link
        await cdp.send('Runtime.evaluate', {
          expression: `document.querySelector('[data-disconnect-tool="gemini"]').click()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('tool-status-pill').textContent.trim() === '0/3 connected'`
        );
        const afterDisconnectEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => ({
            disconnectCalls: window.__disconnectToolCalls,
            pillText: document.getElementById('tool-status-pill').textContent.trim(),
            restoreLinkHidden: document.getElementById('tools-restore-quit-btn').hidden,
            geminiBtnText: document.querySelector('[data-tool-id="gemini"] button')?.textContent?.trim() || '',
            geminiSubText: document.querySelector('[data-tool-id="gemini"] .tool-sub')?.textContent?.trim() || '',
          }))()`,
        });
        expect(afterDisconnectEval.result.value.disconnectCalls).toContain('gemini');
        expect(afterDisconnectEval.result.value.pillText).toBe('0/3 connected');
        expect(afterDisconnectEval.result.value.restoreLinkHidden).toBe(true);
        expect(afterDisconnectEval.result.value.geminiBtnText).toBe('Connect');
        expect(afterDisconnectEval.result.value.geminiSubText).toBe('Installed on this computer');

        // Delay the 9444 response until the newer 9555 snapshot has rendered.
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            const app = window.go.main.App;
            window.__delayToolRead = () => {
              const snapshot = structuredClone(window.__toolStatuses);
              app.GetToolStatuses = () => new Promise(resolve => {
                window.__releaseToolRead = () => resolve(snapshot);
                app.GetToolStatuses = async () => structuredClone(window.__toolStatuses);
              });
            };
            window.__toolStatuses = structuredClone(window.__toolStatuses);
            window.__toolStatuses.listen_addr = '127.0.0.1:9444';
            const manualCodex = window.__toolStatuses.tools.find(t => t.tool === 'codex');
            Object.assign(manualCodex, {state: 'configured', managed_by_browserleash: false});
            const oldCursor = window.__toolStatuses.tools.find(t => t.tool === 'cursor');
            Object.assign(oldCursor, {state: 'configured', managed_by_browserleash: true});
            window.__delayToolRead();
            window.__pushStatus(window.__makeBaseSnap({listen_addr: '127.0.0.1:9444'}));
            window.__toolStatuses.listen_addr = '127.0.0.1:9555';
            const cursor = window.__toolStatuses.tools.find(t => t.tool === 'cursor');
            Object.assign(cursor, {state: 'needs_update', managed_by_browserleash: true});
            window.__pushStatus(window.__makeBaseSnap({listen_addr: '127.0.0.1:9555'}));
          })()`,
        });
        await waitForCondition(cdp, `document.getElementById('tools-helper-text').textContent.includes(':9555')`);
        await cdp.send('Runtime.evaluate', {expression: 'window.__releaseToolRead()'});
        const latestPort = await cdp.send<{result: {value: string}}>('Runtime.evaluate', {
          expression: `document.getElementById('tools-helper-text').textContent`,
        });
        expect(latestPort.result.value).toContain(':9555');

        // Only Cursor is managed. Both restore entry points must work.
        await waitForCondition(cdp, `document.querySelector('[data-tool-id="cursor"] button')?.textContent === 'Update'
          && document.querySelector('[data-disconnect-tool="cursor"]')
          && !document.getElementById('tools-restore-quit-btn').hidden
          && !document.getElementById('rules-restore-quit-btn').disabled`);
        await cdp.send('Runtime.evaluate', {expression: `document.getElementById('rules-restore-quit-btn').click()`});
        await waitForCondition(cdp, `document.getElementById('restore-quit-dialog').open
          && document.getElementById('restore-quit-summary').textContent.includes('Cursor')
          && !document.getElementById('restore-quit-summary').textContent.includes('Codex')
          && !document.querySelector('[data-disconnect-tool="codex"]')
          && document.querySelector('[data-tool-id="codex"] .tool-sub').textContent.includes('Manual config')`);
        await cdp.send('Runtime.evaluate', {expression: `document.getElementById('restore-quit-cancel-btn').click()`});
        await waitForCondition(cdp, `!document.getElementById('restore-quit-dialog').open`);

        // A failed native quit retains its original scope on retry. Both
        // Cancel and Escape must dismiss the pending native deadline.
        await cdp.send('Runtime.evaluate', {expression: `(() => {
          window.__failure = { failed: { cursor: 'user edits' }, native_quit_pending: true, message: 'Cannot restore' };
          window.__cancelCalls = window.__retryCalls = 0;
          window.go.main.App.CancelQuit = async () => { window.__cancelCalls++; };
          window.go.main.App.RetryQuit = async () => { window.__retryCalls++; return window.__failure; };
          window.__pushRestoreFailed(window.__failure);
        })()`});
        await waitForCondition(cdp, `document.getElementById('restore-quit-summary').textContent.includes('5 seconds')`);
        await cdp.send('Runtime.evaluate', {expression: `document.getElementById('restore-quit-confirm-btn').click()`});
        await waitForCondition(cdp, `window.__retryCalls === 1 && window.__restoreAllQuitCalls === 0
          && !document.getElementById('restore-quit-cancel-btn').disabled`);
        await cdp.send('Runtime.evaluate', {expression: `document.getElementById('restore-quit-cancel-btn').click()`});
        await waitForCondition(cdp, `window.__cancelCalls === 1 && !document.getElementById('restore-quit-dialog').open`);
        await cdp.send('Runtime.evaluate', {expression: `window.__pushRestoreFailed(window.__failure);
          document.getElementById('restore-quit-dialog').requestClose()`});
        await waitForCondition(cdp, `window.__cancelCalls === 2 && !document.getElementById('restore-quit-dialog').open`);

        // Re-connect Gemini CLI -> open Restore all & Quit modal -> confirm -> triggers RestoreAllToolsAndQuit!
        // A pre-Connect read must not undo the mutation's returned snapshot.
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            window.__toolStatuses.listen_addr = '127.0.0.1:80';
            window.__toolStatuses.proxy_url = 'http://127.0.0.1:80';
            window.__delayToolRead();
            window.__pushStatus(window.__makeBaseSnap({listen_addr: '127.0.0.1:80'}));
          })()`,
        });
        await cdp.send('Runtime.evaluate', {
          expression: `document.querySelector('[data-tool-id="gemini"] button').click()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('tool-status-pill').textContent.trim() === '2/3 connected' && !document.getElementById('tools-restore-quit-btn').hidden`
        );
        await cdp.send('Runtime.evaluate', {expression: 'window.__releaseToolRead()'});
        const afterLateRead = await cdp.send<{result: {value: boolean}}>('Runtime.evaluate', {
          expression: `Boolean(document.querySelector('[data-disconnect-tool="gemini"]'))
            && document.getElementById('tools-helper-text').textContent.includes('(:80)')
            && document.querySelector('[data-tool-id="cursor"] .tool-sub').textContent.includes('Update to 80')`,
        });
        expect(afterLateRead.result.value).toBe(true);
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('tools-restore-quit-btn').click()`,
        });
        await waitForCondition(cdp, `document.getElementById('restore-quit-dialog').open`);
        const modalEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => ({
            summary: document.getElementById('restore-quit-summary').textContent.trim(),
          }))()`,
        });
        expect(String(modalEval.result.value.summary)).toContain('Gemini CLI');
        expect(String(modalEval.result.value.summary)).toContain('Cursor');
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('restore-quit-confirm-btn').click()`,
        });
        // A delayed IPC cannot be dismissed with Cancel, backdrop, or Escape.
        await waitForCondition(cdp, `typeof window.__finishRestore === 'function'
          && document.getElementById('restore-quit-cancel-btn').disabled
          && document.getElementById('restore-quit-confirm-btn').textContent === 'Restoring & quitting…'`);
        await cdp.send('Runtime.evaluate', {expression: `document.getElementById('restore-quit-cancel-btn').click()`});
        for (const type of ['mousePressed', 'mouseReleased']) {
          await cdp.send('Input.dispatchMouseEvent', {type, x: 4, y: 4, button: 'left', clickCount: 1});
        }
        for (const type of ['keyDown', 'keyUp']) {
          await cdp.send('Input.dispatchKeyEvent', {type, key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27});
        }
        await waitForCondition(cdp, `document.getElementById('restore-quit-dialog').open`);
        await cdp.send('Runtime.evaluate', {expression: 'window.__finishRestore()'});
        await waitForCondition(cdp, `window.__restoreAllQuitCalls === 1 && !document.getElementById('restore-quit-dialog').open`);
        const afterRestoreAllEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const detectedConnectBtns = Array.from(document.querySelectorAll('#detected-tools-list .tool-row-wrap button'));
            const undetectedConnectBtns = Array.from(document.querySelectorAll('#undetected-tools-list .undetected-row button')).filter((b) => b.textContent.trim() === 'Connect');
            const callsBefore = window.__autoConnectCalls.length;
            if (detectedConnectBtns[0]) detectedConnectBtns[0].click();
            return {
              calls: window.__restoreAllQuitCalls,
              pillText: document.getElementById('tool-status-pill').textContent.trim(),
              allDetectedConnectDisabled: detectedConnectBtns.length > 0 && detectedConnectBtns.every((b) => b.disabled),
              allUndetectedConnectDisabled: undetectedConnectBtns.length > 0 && undetectedConnectBtns.every((b) => b.disabled),
              autoConnectCallsAfterClick: window.__autoConnectCalls.length - callsBefore,
            };
          })()`,
        });
        expect(afterRestoreAllEval.result.value.calls).toBe(1);
        expect(afterRestoreAllEval.result.value.pillText).toBe('0/3 connected');
        // P2 #9: Connect buttons stay permanently disabled once Restore all & Quit commits!
        expect(afterRestoreAllEval.result.value.allDetectedConnectDisabled).toBe(true);
        expect(afterRestoreAllEval.result.value.allUndetectedConnectDisabled).toBe(true);
        expect(afterRestoreAllEval.result.value.autoConnectCallsAfterClick).toBe(0);

        // P1 #5: Native tray/menu restore-failed event opens the dialog with exact error details!
        await cdp.send('Runtime.evaluate', {
          expression: `window.__pushRestoreFailed({
            restored: ['Gemini CLI'],
            failed: { codex: '~/.codex/config.toml has invalid TOML syntax.' },
            message: 'Restored 1 tool(s); 1 tool(s) could not be updated automatically.',
            statuses: window.__toolStatuses,
          })`,
        });
        await waitForCondition(cdp, `document.getElementById('restore-quit-dialog').open && !document.getElementById('restore-quit-error').hidden`);
        const nativeFailEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => ({
            errText: document.getElementById('restore-quit-error').textContent.trim(),
            summaryText: document.getElementById('restore-quit-summary').textContent.trim(),
          }))()`,
        });
        expect(String(nativeFailEval.result.value.summaryText)).toContain('Quit was cancelled');
        expect(String(nativeFailEval.result.value.errText)).toContain('invalid TOML syntax');
        await waitForCondition(cdp, `!document.getElementById('force-quit-btn').hidden
          && document.getElementById('restore-quit-confirm-btn').textContent === 'Retry Restore & Quit'
          && document.getElementById('restore-quit-dialog').scrollWidth <= document.getElementById('restore-quit-dialog').clientWidth`);

        // 10. Unified Private Sites + inline hints + 0.1.3 layout & contrast verification at 440px & 460px (Light & Dark)
        const uxShotsDir = process.env.BROWSERLEASH_V021_UX_SHOTS_DIR ?? '';
        // Reload cleanly so quittingAfterRestore from step 9 is reset and Rules renders in a pristine state.
        await cdp.send('Page.navigate', { url: pageURL });
        await waitForCondition(
          cdp,
          `document.querySelectorAll('#detected-tools-list .tool-row-wrap').length === 3`
        );
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            document.documentElement.dataset.platform = 'mac';
            window.__customSites = [];
            window.__allowedSites = [];
            window.__allowedExceptions = [];
            window.__quitBehavior = 'restore_on_quit';
            document.getElementById('builtin-sites-details').open = false;
            window.__currentSnap = window.__makeBaseSnap({
              mode: 'stopped',
              running: false,
              upstream_connected: false,
              pending_approvals: [],
              full_access: { active: false, remaining_seconds: 0 },
            });
            window.__pushStatus(window.__currentSnap);
            document.getElementById('tab-rules').click();
            document.querySelector('.main-scroll').scrollTop = 0;
            document.getElementById('toast').classList.remove('is-visible');
          })()`,
        });

        for (const width of [440, 460]) {
          await cdp.send('Emulation.setDeviceMetricsOverride', {
            width,
            height: 920,
            deviceScaleFactor: 2,
            mobile: false,
          });
          for (const theme of ['dark', 'light'] as const) {
            await cdp.send('Runtime.evaluate', {
              expression: `if (document.documentElement.dataset.theme !== '${theme}') document.getElementById('theme-toggle-btn').click()`,
            });
            await waitForCondition(
              cdp,
              `document.documentElement.dataset.theme === '${theme}' && !document.getAnimations().some(a => a instanceof CSSTransition && a.playState === 'running')`
            );
            const uxEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
              returnByValue: true,
              expression: `(() => {
                const parseRgb = (s) => (s.match(/\\d+/g) || []).slice(0, 3).map(Number);
                const lum = ([r, g, b]) => {
                  const c = [r, g, b].map((v) => {
                    const x = v / 255;
                    return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
                  });
                  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
                };
                const contrast = (fgEl, bgEl) => {
                  const l1 = lum(parseRgb(getComputedStyle(fgEl).color));
                  const l2 = lum(parseRgb(getComputedStyle(bgEl).backgroundColor));
                  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
                };
                const card = document.getElementById('rules-sites-card');
                const advCard = document.getElementById('rules-advanced-card');
                const exSec = document.getElementById('allowed-exceptions-section');
                const faBtn = document.getElementById('full-access-open-btn');
                const faHint = document.getElementById('rules-full-access-hint');
                const siteHint = document.getElementById('custom-site-hint');
                const exNote = document.getElementById('exception-note');
                const faHintRect = faHint.getBoundingClientRect();
                const advRect = advCard.getBoundingClientRect();
                return {
                  versionText: document.getElementById('app-version').textContent.trim(),
                  cardTitle: card.querySelector('.card-title').textContent.trim(),
                  pillText: document.getElementById('rules-sites-pill').textContent.trim(),
                  hideBtnText: document.getElementById('custom-site-add-btn').textContent.trim(),
                  allowBtnText: document.getElementById('exception-add').textContent.trim(),
                  siteHintText: siteHint.textContent.trim(),
                  builtinInHidden: Boolean(document.querySelector('.rules-hidden-section #builtin-sites-details')),
                  hasExceptionsClass: exSec.classList.contains('has-exceptions'),
                  scopePillClass: document.getElementById('exceptions-scope-pill').className,
                  faBtnDisabled: faBtn.disabled,
                  faBtnHasTitle: faBtn.hasAttribute('title'),
                  faHintHidden: faHint.hidden,
                  faHintText: faHint.textContent.trim(),
                  faHintWithinCard: faHintRect.left >= advRect.left - 0.5 && faHintRect.right <= advRect.right + 0.5,
                  horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
                  cardOverflow: card.scrollWidth > card.clientWidth + 1 || advCard.scrollWidth > advCard.clientWidth + 1,
                  siteHintContrast: contrast(siteHint, card),
                  faHintContrast: contrast(faHint, advCard),
                  exNoteContrast: contrast(exNote, card),
                };
              })()`,
            });
            expect(uxEval.result.value.versionText).toBe('BrowserLeash 0.1.3');
            expect(uxEval.result.value.cardTitle).toBe('Private Sites');
            expect(uxEval.result.value.pillText).toBe('88 hidden');
            expect(uxEval.result.value.hideBtnText).toBe('Hide');
            expect(uxEval.result.value.allowBtnText).toBe('Allow');
            expect(uxEval.result.value.siteHintText).toBe('Supports exact domains, *.domain.com, domain.com/path/*, and host:port');
            expect(uxEval.result.value.builtinInHidden).toBe(true);
            expect(uxEval.result.value.hasExceptionsClass).toBe(false);
            expect(uxEval.result.value.scopePillClass).toBe('pill pill-gray');
            expect(uxEval.result.value.faBtnDisabled).toBe(true);
            expect(uxEval.result.value.faBtnHasTitle).toBe(false);
            expect(uxEval.result.value.faHintHidden).toBe(false);
            expect(uxEval.result.value.faHintText).toBe('Connect Chrome on Guard first');
            expect(uxEval.result.value.faHintWithinCard).toBe(true);
            expect(uxEval.result.value.horizontalOverflow).toBe(false);
            expect(uxEval.result.value.cardOverflow).toBe(false);
            expect(Number(uxEval.result.value.siteHintContrast)).toBeGreaterThanOrEqual(4.5);
            expect(Number(uxEval.result.value.faHintContrast)).toBeGreaterThanOrEqual(4.5);
            expect(Number(uxEval.result.value.exNoteContrast)).toBeGreaterThanOrEqual(4.5);
            if (width === 440) {
              await maybeCapture(cdp, uxShotsDir, `rules-empty-${theme}.png`);
            }
          }
        }

        // Capture rules-with-exception-light.png at 440px with mail.google.com allowed
        await cdp.send('Emulation.setDeviceMetricsOverride', {
          width: 440,
          height: 920,
          deviceScaleFactor: 2,
          mobile: false,
        });
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            document.getElementById('exception-input').value = 'mail.google.com';
            document.getElementById('exception-form').requestSubmit();
          })()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('allowed-exceptions-section').classList.contains('has-exceptions') && document.getElementById('rules-sites-pill').textContent.trim() === '87 hidden · 1 allowed'`
        );
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('toast').classList.remove('is-visible')`,
        });
        await waitForCondition(cdp, `getComputedStyle(document.getElementById('toast')).opacity === '0'`);
        await maybeCapture(cdp, uxShotsDir, 'rules-with-exception-light.png');

        // 11. v0.1.3 Honest Connection State + Dual-Track Setup Prompt Handshake + Activity Shield Self-Test (460x596 Dark & Light)
        const v011ShotsDir = process.env.BROWSERLEASH_V011_SHOTS_DIR ?? '';
        await cdp.send('Emulation.setDeviceMetricsOverride', {
          width: 460,
          height: 596,
          deviceScaleFactor: 2,
          mobile: false,
        });
        await cdp.send('Runtime.evaluate', {
          awaitPromise: true,
          expression: `(async () => {
            // Configure 3 detected tools with 0 connected/configured so Guard enters Waiting for AI.
            window.__toolStatuses = {
              listen_addr: '127.0.0.1:9333',
              proxy_url: 'http://127.0.0.1:9333',
              require_token: false,
              active_clients: 0,
              configured_count: 0,
              detected_count: 3,
              tools: [
                {
                  tool: 'cursor',
                  label: 'Cursor',
                  state: 'not_configured',
                  installed: true,
                  auto_connect_supported: true,
                  config_path: '~/.cursor/mcp.json',
                },
                {
                  tool: 'codex',
                  label: 'Codex CLI',
                  state: 'not_configured',
                  installed: true,
                  auto_connect_supported: true,
                  config_path: '~/.codex/config.toml',
                },
                {
                  tool: 'claude',
                  label: 'Claude Code',
                  state: 'not_configured',
                  installed: true,
                  auto_connect_supported: true,
                  config_path: '~/.claude.json',
                },
              ],
            };
            window.__activityItems = [];
            window.__allowedSites = [];
            window.__allowedExceptions = [];
            window.__currentSnap = window.__makeBaseSnap({
              instance_id: 'inst-v012-test',
              mode: 'running',
              running: true,
              upstream_connected: true,
              protection_mode: 'safe_assist',
              browser: 'Chrome',
              connected_browser: 'Chrome',
              connected_port: 9222,
              visible_tabs: 3,
              hidden_tabs: 2,
              blocked_event_count: 0,
              audit_count: 0,
              active_clients: 0,
              external_ai_requests: 0,
            });
            // Switch to Guard tab, refresh tool statuses by triggering listen_addr refresh via status push
            document.getElementById('tab-guard').click();
            window.__pushStatus({ ...window.__currentSnap, listen_addr: '127.0.0.1:9334', snapshot_seq: ++window.__seq });
            await new Promise((r) => setTimeout(r, 30));
            window.__pushStatus({ ...window.__currentSnap, listen_addr: '127.0.0.1:9333', snapshot_seq: ++window.__seq });
            await new Promise((r) => setTimeout(r, 50));
            document.querySelector('.main-scroll').scrollTop = 0;
            if (document.documentElement.dataset.theme !== 'light') {
              document.getElementById('theme-toggle-btn').click();
              await new Promise((r) => setTimeout(r, 30));
            }
            document.getElementById('toast').classList.remove('is-visible');
          })()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('status-title').textContent.trim() === 'Chrome ready' && document.getElementById('connected-status-pill').textContent.trim() === 'Waiting for AI'`
        );

        const inspectWaitingGuard = async () => {
          const r = await cdp!.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
            returnByValue: true,
            expression: `(() => {
              const title = document.getElementById('status-title').textContent.trim();
              const pill = document.getElementById('connected-status-pill');
              const guidance = document.getElementById('hero-waiting-guidance');
              const liveBadge = document.getElementById('hero-live-traffic-badge');
              const promptRow = document.getElementById('other-ai-prompt-row');
              const promptBtn = document.getElementById('copy-setup-prompt-btn');
              const cardRect = document.getElementById('tools-card').getBoundingClientRect();
              const btnRect = promptBtn.getBoundingClientRect();
              return {
                theme: document.documentElement.dataset.theme,
                title,
                pillText: pill.textContent.trim(),
                pillClass: pill.className,
                guidanceHidden: guidance.hidden,
                guidanceText: guidance.textContent.trim(),
                liveBadgeHidden: liveBadge.hidden,
                promptRowVisible: promptRow.getBoundingClientRect().height > 0,
                promptBtnText: promptBtn.textContent.trim(),
                promptBtnWithinCard: btnRect.right <= cardRect.right + 0.5,
                horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
              };
            })()`,
          });
          return r.result.value;
        };

        const waitingLight = await inspectWaitingGuard();
        expect(waitingLight.theme).toBe('light');
        expect(waitingLight.title).toBe('Chrome ready');
        expect(waitingLight.pillText).toBe('Waiting for AI');
        expect(waitingLight.pillClass).toBe('pill pill-blue');
        expect(waitingLight.guidanceHidden).toBe(false);
        expect(waitingLight.liveBadgeHidden).toBe(true);
        expect(waitingLight.promptRowVisible).toBe(true);
        expect(waitingLight.promptBtnText).toBe('Copy Setup Prompt');
        expect(waitingLight.promptBtnWithinCard).toBe(true);
        expect(waitingLight.horizontalOverflow).toBe(false);
        await maybeCapture(cdp, v011ShotsDir, 'guard-waiting-light.png');

        // Switch to dark theme and capture guard-waiting-dark.png
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('theme-toggle-btn').click()`,
        });
        await waitForCondition(cdp, `document.documentElement.dataset.theme === 'dark'`);
        const waitingDark = await inspectWaitingGuard();
        expect(waitingDark.theme).toBe('dark');
        expect(waitingDark.horizontalOverflow).toBe(false);
        await maybeCapture(cdp, v011ShotsDir, 'guard-waiting-dark.png');

        // Open empty Activity tab in dark mode -> capture activity-empty-dark.png
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('tab-activity').click()`,
        });
        await waitForCondition(cdp, `Boolean(document.getElementById('run-shield-test-btn'))`);
        const emptyActivityEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const btn = document.getElementById('run-shield-test-btn');
            return {
              headline: document.querySelector('#activity-list .empty-state-title')?.textContent?.trim() || '',
              desc: document.querySelector('#activity-list .empty-state-text')?.textContent?.trim() || '',
              btnLabel: btn?.textContent?.trim() || '',
              btnDisabled: Boolean(btn?.disabled),
              horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
            };
          })()`,
        });
        expect(emptyActivityEval.result.value.headline).toBe('No AI activity yet');
        expect(String(emptyActivityEval.result.value.desc)).toContain('port 9333');
        expect(emptyActivityEval.result.value.btnLabel).toBe('Run Live Shield Test');
        expect(emptyActivityEval.result.value.btnDisabled).toBe(false);
        expect(emptyActivityEval.result.value.horizontalOverflow).toBe(false);
        await maybeCapture(cdp, v011ShotsDir, 'activity-empty-dark.png');

        // Click Run Live Shield Test -> verify confirmation banner + Self-test pills + Guard STILL Waiting for AI!
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('run-shield-test-btn').click()`,
        });
        await waitForCondition(
          cdp,
          `!document.getElementById('shield-test-banner').hidden && document.querySelectorAll('#activity-list .log-item').length >= 2`
        );
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('toast').classList.remove('is-visible')`,
        });
        await waitForCondition(cdp, `getComputedStyle(document.getElementById('toast')).opacity === '0'`);
        const afterSelfTestEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const rows = Array.from(document.querySelectorAll('#activity-list .log-item')).map((row) => ({
              badge: row.querySelector('.pill')?.textContent?.trim() || '',
              action: row.querySelector('.log-site')?.textContent?.trim() || '',
              selfTestPill: row.querySelector('.log-selftest-pill')?.textContent?.trim() || '',
            }));
            return {
              banner: document.getElementById('shield-test-banner').textContent.trim(),
              summaryPill: document.getElementById('activity-summary-pill').textContent.trim(),
              tabBadge: document.getElementById('activity-tab-badge').textContent.trim(),
              rows,
              guardTitle: document.getElementById('status-title').textContent.trim(),
              guardPill: document.getElementById('connected-status-pill').textContent.trim(),
              horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
            };
          })()`,
        });
        expect(String(afterSelfTestEval.result.value.banner)).toContain(
          'Shield verified — safe reads allowed, credential theft blocked in 4ms'
        );
        expect(afterSelfTestEval.result.value.summaryPill).toBe('1 blocked');
        expect(afterSelfTestEval.result.value.tabBadge).toBe('1');
        expect(afterSelfTestEval.result.value.rows).toEqual([
          { badge: 'Blocked', action: 'Blocked cookie read', selfTestPill: 'Self-test' },
          { badge: 'Allowed', action: 'Checked open tabs', selfTestPill: 'Self-test' },
        ]);
        // Crucial honesty check: self-test MUST NOT flip Guard from Waiting for AI to Protected!
        expect(afterSelfTestEval.result.value.guardTitle).toBe('Chrome ready');
        expect(afterSelfTestEval.result.value.guardPill).toBe('Waiting for AI');
        expect(afterSelfTestEval.result.value.horizontalOverflow).toBe(false);
        await maybeCapture(cdp, v011ShotsDir, 'activity-after-selftest-dark.png');

        // Regression test (#11): 11 blocked events buried behind 60 newer Allowed events on docs.google.com
        // must remain inspectable via both the Blocked filter and clicking the "11 blocked" pill.
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            const nowIso = new Date().toISOString();
            window.__activityItems = Array.from({ length: 60 }, (_, idx) => ({
              timestamp: nowIso,
              badge: 'Allowed',
              badge_kind: 'allowed',
              action: idx % 2 === 0 ? 'Inspected page' : 'Connected to browser tabs',
              domain: 'docs.google.com',
            }));
            window.__blockedActivityItems = Array.from({ length: 11 }, (_, idx) => ({
              timestamp: nowIso,
              badge: 'Blocked',
              badge_kind: 'blocked',
              action: idx === 0 ? 'Blocked access to hidden site' : 'Blocked page script',
              domain: idx === 0 ? 'mail.google.com' : 'docs.google.com',
              detail: idx === 0 ? 'Protected site' : 'Tab session revoked',
            }));
            window.__currentSnap = {
              ...window.__currentSnap,
              blocked_event_count: 11,
              audit_count: 71,
              snapshot_seq: ++window.__seq,
            };
            window.__pushStatus(window.__currentSnap);
          })()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('activity-summary-pill').textContent.trim() === '11 blocked' && !document.getElementById('activity-blocked-callout').hidden`
        );
        const buriedAllEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => ({
            summaryPillText: document.getElementById('activity-summary-pill').textContent.trim(),
            summaryPillDisabled: Boolean(document.getElementById('activity-summary-pill').disabled),
            filterBarHidden: document.getElementById('activity-filter-bar').hidden,
            blockedCountBadge: document.getElementById('activity-filter-blocked-count').textContent.trim(),
            calloutHidden: document.getElementById('activity-blocked-callout').hidden,
            calloutText: document.getElementById('activity-blocked-callout-text').textContent.trim(),
            horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
          }))()`,
        });
        expect(buriedAllEval.result.value.summaryPillText).toBe('11 blocked');
        expect(buriedAllEval.result.value.summaryPillDisabled).toBe(false);
        expect(buriedAllEval.result.value.filterBarHidden).toBe(false);
        expect(buriedAllEval.result.value.blockedCountBadge).toBe('11');
        expect(buriedAllEval.result.value.calloutHidden).toBe(false);
        expect(buriedAllEval.result.value.calloutText).toBe('11 blocked events occurred earlier');
        expect(buriedAllEval.result.value.horizontalOverflow).toBe(false);

        // Clicking the red "11 blocked" pill switches straight to the Blocked view showing all 11 specific entries.
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('activity-summary-pill').click()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('activity-filter-blocked').getAttribute('aria-pressed') === 'true' && document.querySelectorAll('#activity-list .log-item').length === 11`
        );
        const blockedOnlyEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => {
            const rows = Array.from(document.querySelectorAll('#activity-list .log-item')).map((row) => ({
              badge: row.querySelector('.pill')?.textContent?.trim() || '',
              action: row.querySelector('.log-site')?.textContent?.trim() || '',
              detail: row.querySelector('.log-detail')?.textContent?.trim() || '',
              isBlockedClass: row.classList.contains('is-blocked'),
            }));
            return {
              calloutHidden: document.getElementById('activity-blocked-callout').hidden,
              pillPressed: document.getElementById('activity-summary-pill').getAttribute('aria-pressed'),
              rowCount: rows.length,
              firstRow: rows[0],
              secondRow: rows[1],
              allBlocked: rows.every((r) => r.badge === 'Blocked' && r.isBlockedClass),
              horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
            };
          })()`,
        });
        expect(blockedOnlyEval.result.value.calloutHidden).toBe(true);
        expect(blockedOnlyEval.result.value.pillPressed).toBe('true');
        expect(blockedOnlyEval.result.value.rowCount).toBe(11);
        expect(blockedOnlyEval.result.value.allBlocked).toBe(true);
        expect(blockedOnlyEval.result.value.firstRow).toEqual({
          badge: 'Blocked',
          action: 'Blocked access to hidden site',
          detail: 'mail.google.com·Protected site',
          isBlockedClass: true,
        });
        expect(blockedOnlyEval.result.value.secondRow).toEqual({
          badge: 'Blocked',
          action: 'Blocked page script',
          detail: 'docs.google.com·Tab session revoked',
          isBlockedClass: true,
        });
        expect(blockedOnlyEval.result.value.horizontalOverflow).toBe(false);

        // Reset filter back to All and clear synthetic blocked mock so subsequent assertions stay clean.
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            document.getElementById('activity-filter-all').click();
            window.__blockedActivityItems = null;
          })()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('activity-filter-all').getAttribute('aria-pressed') === 'true'`
        );

        // Back to Guard -> click Copy Setup Prompt -> verify waiting banner -> push external AI traffic -> green Protected + Live AI traffic verified!
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            document.getElementById('tab-guard').click();
            window.__copiedText = [];
            document.getElementById('copy-setup-prompt-btn').click();
          })()`,
        });
        await waitForCondition(
          cdp,
          `!document.getElementById('setup-prompt-handshake').hidden && document.getElementById('setup-prompt-handshake').classList.contains('is-waiting')`
        );
        const copiedPromptCheck = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => ({
            copied: window.__copiedText[window.__copiedText.length - 1] || '',
            handshakeText: document.getElementById('setup-prompt-handshake-text').textContent.trim(),
            btnText: document.getElementById('copy-setup-prompt-btn').textContent.trim(),
          }))()`,
        });
        expect(String(copiedPromptCheck.result.value.copied)).toContain('--browserUrl http://127.0.0.1:9333');
        expect(String(copiedPromptCheck.result.value.copied)).toContain('Target.getTargets');
        expect(copiedPromptCheck.result.value.btnText).toBe('✓ Copied');
        expect(copiedPromptCheck.result.value.handshakeText).toBe(
          'Paste into your AI chat — BrowserLeash will confirm here as soon as it connects.'
        );

        // Simulate idle client socket with 0 external requests -> Guard MUST remain Waiting for AI (no Live AI traffic verified!)
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            window.__currentSnap = { ...window.__currentSnap, active_clients: 1, external_ai_requests: 0, snapshot_seq: ++window.__seq };
            window.__pushStatus(window.__currentSnap);
          })()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('status-title').textContent.trim() === 'Chrome ready' && document.getElementById('hero-live-traffic-badge').hidden && document.getElementById('setup-prompt-handshake').classList.contains('is-waiting')`
        );

        // Simulate real external AI request arriving at 127.0.0.1:9333 -> instant green confirmation!
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            window.__currentSnap = { ...window.__currentSnap, active_clients: 1, external_ai_requests: 1, snapshot_seq: ++window.__seq };
            window.__pushStatus(window.__currentSnap);
          })()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('status-title').textContent.trim() === 'Chrome is protected' && document.getElementById('setup-prompt-handshake').classList.contains('is-verified')`
        );
        const liveProtectedEval = await cdp.send<{ result: { value: Record<string, unknown> } }>('Runtime.evaluate', {
          returnByValue: true,
          expression: `(() => ({
            title: document.getElementById('status-title').textContent.trim(),
            pillText: document.getElementById('connected-status-pill').textContent.trim(),
            pillClass: document.getElementById('connected-status-pill').className,
            liveBadgeHidden: document.getElementById('hero-live-traffic-badge').hidden,
            liveBadgeText: document.getElementById('hero-live-traffic-badge').textContent.trim(),
            guidanceHidden: document.getElementById('hero-waiting-guidance').hidden,
            handshakeText: document.getElementById('setup-prompt-handshake-text').textContent.trim(),
            toastText: document.getElementById('toast').textContent.trim(),
            horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
          }))()`,
        });
        expect(liveProtectedEval.result.value.title).toBe('Chrome is protected');
        expect(liveProtectedEval.result.value.pillText).toBe('Protected');
        expect(liveProtectedEval.result.value.pillClass).toBe('pill pill-green');
        expect(liveProtectedEval.result.value.liveBadgeHidden).toBe(false);
        expect(liveProtectedEval.result.value.liveBadgeText).toBe('Live AI traffic verified');
        expect(liveProtectedEval.result.value.guidanceHidden).toBe(true);
        expect(liveProtectedEval.result.value.handshakeText).toBe('AI tool connected — traffic is now protected');
        expect(liveProtectedEval.result.value.toastText).toBe('AI tool connected — traffic is now protected');
        expect(liveProtectedEval.result.value.horizontalOverflow).toBe(false);
        await cdp.send('Runtime.evaluate', {
          expression: `document.getElementById('toast').classList.remove('is-visible')`,
        });
        await waitForCondition(cdp, `getComputedStyle(document.getElementById('toast')).opacity === '0'`);
        await maybeCapture(cdp, v011ShotsDir, 'guard-protected-live-dark.png');

        // R2 P2 #2 + R1 P1 check: Entering Full Access while the green confirmation toast is visible immediately dismisses BOTH the banner AND the toast, and ending Full Access does NOT retain confirmation!
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            const toast = document.getElementById('toast');
            toast.textContent = 'AI tool connected — traffic is now protected';
            toast.classList.add('is-visible');
            window.__currentSnap = {
              ...window.__currentSnap,
              full_access: { active: true, remaining_seconds: 600 },
              snapshot_seq: ++window.__seq,
            };
            window.__pushStatus(window.__currentSnap);
          })()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('setup-prompt-handshake').hidden && !document.getElementById('toast').classList.contains('is-visible') && document.getElementById('toast').textContent === ''`
        );
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            window.__currentSnap = {
              ...window.__currentSnap,
              full_access: { active: false, remaining_seconds: 0 },
              snapshot_seq: ++window.__seq,
            };
            window.__pushStatus(window.__currentSnap);
          })()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('status-title').textContent.trim() === 'Chrome is protected' && document.getElementById('setup-prompt-handshake').hidden`
        );

        // R1 P2 #3 check: Manual MCP config (e.g. ~/.gemini/settings.json) added & removed on the SAME port refreshes on window focus!
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            window.__currentSnap = {
              ...window.__currentSnap,
              active_clients: 0,
              external_ai_requests: 0,
              snapshot_seq: ++window.__seq,
            };
            window.__pushStatus(window.__currentSnap);
            window.__toolStatuses.tools.push({
              tool: 'gemini',
              label: 'Gemini CLI',
              state: 'configured',
              managed_by_browserleash: false,
              installed: true,
              auto_connect_supported: true,
              config_path: '~/.gemini/settings.json',
            });
            window.__toolStatuses.configured_count = 1;
            window.dispatchEvent(new Event('focus'));
          })()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('status-title').textContent.trim() === 'Chrome is protected' && document.getElementById('connected-status-pill').textContent.trim() === 'Protected'`
        );
        await cdp.send('Runtime.evaluate', {
          expression: `(() => {
            const gemini = window.__toolStatuses.tools.find((t) => t.tool === 'gemini');
            if (gemini) {
              gemini.state = 'not_configured';
              gemini.managed_by_browserleash = false;
            }
            window.__toolStatuses.configured_count = 0;
            window.dispatchEvent(new Event('focus'));
          })()`,
        });
        await waitForCondition(
          cdp,
          `document.getElementById('status-title').textContent.trim() === 'Chrome ready' && document.getElementById('connected-status-pill').textContent.trim() === 'Waiting for AI'`
        );
      } finally {
        // Ask Chromium to shut down its helpers and flush the profile. The
        // connection can close before the CDP reply, so wait on the process.
        if (cdp) {
          void cdp.send('Browser.close').catch(() => chrome.kill('SIGTERM'));
        } else {
          chrome.kill('SIGTERM');
        }
        const forceKill = setTimeout(() => chrome.kill('SIGKILL'), 3000);
        await chromeClosed;
        clearTimeout(forceKill);
        cdp?.close();
        await server.close();
        try {
          await rm(userDataDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
        } catch (error) {
          // A late cache write can outlive the browser on Linux. Preserve the
          // actual assertion result and report any leftover temporary profile.
          if ((error as NodeJS.ErrnoException).code !== 'ENOTEMPTY') throw error;
          console.warn('Chromium profile still busy after cleanup retries:', userDataDir);
        }
      }
    },
    30000
  );
});
