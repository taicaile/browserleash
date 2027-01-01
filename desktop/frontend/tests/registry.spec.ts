import { test, expect } from '@playwright/test';
import { preview, type PreviewServer } from 'vite';

test.use({ launchOptions: { executablePath: process.env.CHROME_BIN || undefined } });

let server: PreviewServer;
test.beforeAll(async () => {
  server = await preview({ preview: { host: '127.0.0.1', port: 0 } });
});
test.afterAll(async () => { await server.close(); });

test('reduced motion applies the Guard layout without an intermediate frame', async ({ page }) => {
  await page.setViewportSize({ width: 460, height: 596 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto(server.resolvedUrls!.local[0]);
  const geometry = await page.evaluate(() => {
    const root = document.documentElement;
    const bar = document.getElementById('app-titlebar')!;
    // Reapply the stylesheet over the browser's default body margin, as on
    // startup. Read layout in the same frame so short transitions cannot finish.
    const sheets = Array.from(document.styleSheets);
    for (const sheet of sheets) sheet.disabled = true;
    root.dataset.platform = 'mac';
    void document.body.offsetWidth;
    for (const sheet of sheets) sheet.disabled = false;
    const macHeight = bar.getBoundingClientRect().height;
    const shellLeft = document.getElementById('app')!.getBoundingClientRect().left;
    const documentWidth = root.scrollWidth;
    root.dataset.platform = 'windows';
    const nativeHeight = bar.getBoundingClientRect().height;
    return { macHeight, nativeHeight, shellLeft, documentWidth };
  });
  expect(geometry).toEqual({ macHeight: 48, nativeHeight: 44, shellLeft: 0, documentWidth: 460 });
});

test('local app icons, broken images and terminal badges in both themes', async ({ page }) => {
  await page.addInitScript(() => {
    // Generate a solid test square at runtime, without embedding any app artwork.
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = 48;
    canvas.getContext('2d')!.fillRect(0, 0, 48, 48);
    const png = canvas.toDataURL().split(',')[1];
    (window as any).go = { main: { App: {
      GetToolStatuses: async () => ({
        tools: ['orca', 'antigravity', 'gemini', 'codex', 'claude', 'zed'].map(tool => ({
          tool, installed: true, state: 'not_configured',
          icon_png: tool === 'zed' ? undefined : tool === 'antigravity' ? 'invalid' : png,
        })),
      }),
    } } };
  });
  await page.goto(server.resolvedUrls!.local[0]);
  const badge = (id: string) => page.locator(`[data-tool-id="${id}"] .tool-avatar`);
  for (const theme of ['light', 'dark']) {
    if (theme === 'dark') await page.locator('#theme-toggle-btn').click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
    const icon = badge('orca').locator('img');
    await expect(icon).toBeVisible();
    await expect(icon).toHaveJSProperty('naturalWidth', 48);
    await expect(icon).toHaveCSS('width', '24px');
    await expect(icon).toHaveCSS('height', '24px');
    await expect(icon).toHaveCSS('object-fit', 'contain');
    await expect(badge('antigravity')).toHaveText('A');
    await expect(badge('zed')).toHaveText('Z');
    for (const id of ['gemini', 'codex', 'claude']) {
      await expect(badge(id).locator('svg')).toBeVisible();
      await expect(badge(id).locator('img')).toHaveCount(0);
    }
  }
});

for (const [width, height] of [[440, 540], [460, 596]]) {
  test(`Orca setup and live confirmation at ${width}×${height}`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    await page.addInitScript(() => {
      const w = window as any;
      const snapshot = {
        instance_id: 'qa', snapshot_seq: 1, mode: 'running', running: true, upstream_connected: true,
        browser: 'Chrome', connected_browser: 'Chrome', external_ai_requests: 3, active_clients: 0,
        listen_addr: '127.0.0.1:49123', proxy_url: 'http://127.0.0.1:49123', require_token: false,
        locked: false, protection_mode: 'safe_assist', quit_behavior: 'restore_on_quit',
        blocked_sites: [], builtin_blocked_sites: [], builtin_rule_categories: [], custom_blocked_sites: [],
        allowed_sites: [], allowed_exceptions: [], pending_approvals: [], site_grants: [], visible_tabs_list: [],
      };
      w.runtime = {
        BrowserOpenURL(url: string) { w.opened = url; },
        EventsOn(event: string, handler: (data: object) => void) {
          if (event === 'browserleash:status') {
            w.statusUpdate = (patch: object) => handler({ ...snapshot, snapshot_seq: ++snapshot.snapshot_seq, ...patch });
          }
          return () => {};
        },
      };
      w.go = { main: { App: {
        GetVersion: async () => '0.1.3',
        GetStatus: async () => snapshot,
        GetRecentActivity: async () => [],
        GetToolStatuses: async () => ({
          ...snapshot,
          tools: ['orca', 'antigravity', 'cline', 'opencode', 'zed'].map(tool => ({
            tool, installed: true, state: 'manual_only', auto_connect_supported: false,
          })),
        }),
        CopyText: async (text: string) => { w.copied = text; },
      } } };
    });
    const errors: string[] = [];
    page.on('pageerror', err => errors.push(err.message));
    await page.goto(server.resolvedUrls!.local[0]);
    const row = page.locator('#detected-tools-list [data-tool-id="orca"]');
    await expect(row).toContainText('Installed on this computer · Harness');
    const setup = row.getByRole('button', { name: 'Setup' });
    await setup.scrollIntoViewIfNeeded();
    const box = (await setup.boundingBox())!;
    await page.mouse.move(box.x + 10, box.y + 10);
    await page.mouse.down();
    await page.evaluate(() => (window as any).statusUpdate({ active_clients: 1 }));
    await page.mouse.up();
    const guide = row.locator('#active-guide');
    await expect(guide.locator('section')).toHaveCount(2);
    await expect(guide).toBeInViewport({ ratio: 1 });
    expect((await guide.boundingBox())!.y).toBeGreaterThan(48);
    expect(await guide.evaluate(el => [el, ...el.querySelectorAll('*')].every(e => e.scrollWidth <= e.clientWidth + 1))).toBeTruthy();
    await guide.getByRole('button', { name: 'Copy Prompt for Orca' }).click();
    expect(await page.evaluate(() => (window as any).copied)).toContain('http://127.0.0.1:49123');
    const status = guide.getByRole('status');
    await expect(status).toHaveClass(/is-waiting/);
    await guide.getByRole('button', { name: 'Copy', exact: true }).click();
    expect(await page.evaluate(() => (window as any).copied)).toBe(await guide.locator('code').textContent());
    await page.evaluate(() => (window as any).statusUpdate({ active_clients: 1 }));
    await expect(status).toHaveClass(/is-waiting/);
    await expect(page.locator('#tool-status-pill')).not.toHaveClass(/pill-green/);
    await page.evaluate(() => (window as any).statusUpdate({ external_ai_requests: 4 }));
    await expect(status).toHaveClass(/is-verified/);
    await expect(status).toContainText('Connected');
    await page.evaluate(() => (window as any).statusUpdate({ running: false, upstream_connected: false }));
    await expect(guide.locator('button').first()).toBeDisabled();
    await expect(page.locator('#setup-prompt-handshake')).toBeHidden();
    await row.getByRole('button', { name: 'Close' }).click();
    await expect(page.locator('#active-guide')).toHaveCount(0);
    await page.locator('#tool-request').click();
    expect(await page.evaluate(() => (window as any).opened)).toBe('https://github.com/taicaile/browserleash/issues/new?template=add-ai-tool.yml');
    expect(errors).toEqual([]);
  });
}
