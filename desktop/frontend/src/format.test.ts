import catalog from '../../../registry/tools.json';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  AI_TOOL_PRESETS,
  advanceSetupPromptHandshake,
  buildAISetupPrompt,
  buildExportedRulesText,
  buildVisibleActivityFeed,
  parseRulesImport,
  collapseActivityItems,
  isBlockedActivityItem,
  createApprovalActionGuard,
  createSetupPromptHandshakeTracker,
  createStatusSyncGuard,
  createTestGuardRunController,
  DEFAULT_TOOL_HINT,
  DEFAULT_VERIFY_PROMPT,
  evaluateTestApprovalFIFO,
  extractHideableDomainFromVisibleTab,
  extractProxyPortNumber,
  formatActivityEmptyShieldTestView,
  formatActivityFooterView,
  formatActivityItem,
  formatActivitySummary,
  formatActivityTabBadge,
  formatApprovalCardView,
  formatBlockedSitesDialogView,
  formatBlockedSitesLabel,
  formatBrowserInspectURL,
  formatChromeDebugStatusView,
  formatCloseAITabsLabel,
  formatConnectedTargetBadge,
  formatDetectedBrowserName,
  formatDisconnectedHeroView,
  formatFocusWindowControl,
  formatFullAccessCountdown,
  formatFullAccessInlineHint,
  formatFullAccessView,
  formatOriginDisplayLabel,
  formatProtectionModeView,
  formatRelativeTime,
  formatRulesSitesPill,
  formatSetupPromptHandshakeView,
  formatSiteGrantPills,
  formatStatusView,
  formatToolCopyFeedback,
  formatToolDrawerActionView,
  formatToolHeaderSummary,
  formatToolSetupDrawerView,
  formatUpdateView,
  formatVisibleTabsDialogView,
  getGuardTestSessionKey,
  isGrantStillActive,
  isNormalActiveProtection,
  isProtectionModeSwitchActivity,
  makeApprovalCompositeKey,
  markSetupPromptCopied,
  normalizeBrowserTarget,
  parseCustomPortInput,
  parseStoredBrowserTarget,
  resolveBuiltInCategoryViews,
  resolveConnectOutcomeFeedback,
  resolveConnectedBrowserLabel,
  resolveGuardHeroState,
  partitionAITools,
  resolveProtectionMode,
  resolveToolDisplayLabel,
  sanitizeDisplayAuthority,
  sanitizeHintProxyURL,
  sanitizeProfileDisplayName,
  sanitizeVisibleTabDisplay,
  SCHEME_A_MODE_COPY,
} from './format';
import type { StatusSnapshot } from './types';

const FORBIDDEN_JARGON = [
  'start proxy',
  'stop proxy',
  'reload policy',
  'copy mcp config',
  'planned for a future release',
  'browser approval',
  'manual only',
  '127.0.0.1:9333',
  'state.json',
  '~/.cdpproxy',
  '`',
  '0 gate checks',
  'dial tcp',
  'econnrefused',
];

function assertNoJargon(text: string) {
  for (const term of FORBIDDEN_JARGON) {
    expect(text.toLowerCase()).not.toContain(term.toLowerCase());
  }
}

it('round trips JSON with a separate confirmation list and reads legacy hidden rules', () => {
  const hidden = ['internal.example'];
  const hosts = ['mail.google.com'];
  const exported = buildExportedRulesText(hidden, hosts, 'json');
  expect(JSON.parse(exported)).toEqual({ deny_domains: hidden, allowed_exceptions: hosts });
  expect(parseRulesImport(exported)).toEqual({ hidden: JSON.stringify({ deny_domains: hidden }), hosts });
  expect(parseRulesImport('{"deny_domains":["internal.example"],"allow_domains":["*.com"]}').hosts).toEqual([]);
  expect(parseRulesImport('allowed_exceptions: [mail.google.com]').hosts).toEqual([]);
  for (const bad of ['', '*', '*.okta.com', 'chrome://settings', 'chrome-extension://abc']) {
    expect(() => parseRulesImport(JSON.stringify({ allowed_exceptions: [bad] }))).toThrow();
  }
});

it('keeps until quit visible without an expiry or a countdown', () => {
  const snap = makeSnapshot({ running: true, upstream_connected: true, locked: false,
    full_access: { active: true, until_quit: true, remaining_seconds: 0 } });
  expect(formatFullAccessView(snap)).toMatchObject({ active: true, bannerLabel: 'Full Access active (until quit)' });
  expect(formatFullAccessView({ ...snap, locked: true }).active).toBe(false);
});

function makeSnapshot(overrides: Partial<StatusSnapshot> = {}): StatusSnapshot {
  return {
    version: '0.2.0',
    mode: 'stopped',
    status_label: 'Ready to Start',
    managed_by_cli: false,
    running: false,
    upstream_connected: false,
    browser: '',
    listen_addr: '127.0.0.1:9333',
    proxy_url: 'http://127.0.0.1:9333',
    require_token: false,
    has_custom_policy: false,
    blocked_sites: ['mail.google.com', 'accounts.google.com'],
    blocked_sites_count: 29,
    blocked_event_count: 0,
    locked: false,
    lock_generation: 0,
    readonly: true,
    active_clients: 0,
    active_sessions: 0,
    known_targets: 0,
    audit_count: 0,
    needs_browser_setup: false,
    auto_allow: {
      supported: false,
      active: false,
      mode: 'manual_only',
      remaining_seconds: 0,
      accessibility_granted: false,
    },
    ...overrides,
  };
}

describe('Guard shield states & formatStatusView', () => {
  it('renders idle, guarding, external, paused, and connecting states with zero jargon', () => {
    const idle = formatStatusView(makeSnapshot({ mode: 'stopped' }));
    expect(idle.guardState).toBe('idle');
    expect(idle.cardTone).toBe('idle');
    expect(idle.title).toBe('Ready to guard Chrome');
    expect(idle.showConnectBtn).toBe(true);
    expect(idle.connectBtnLabel).toBe('Connect Browser');
    expect(idle.showPauseBtn).toBe(false);
    expect(idle.showDisconnectBtn).toBe(false);

    const guardingZero = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        browser: 'Chrome',
        active_clients: 0,
      })
    );
    expect(guardingZero.guardState).toBe('guarding');
    expect(guardingZero.cardTone).toBe('guarding');
    expect(guardingZero.title).toBe('Guarding Chrome · Ready for AI tools');
    expect(guardingZero.showPauseBtn).toBe(true);
    expect(guardingZero.showDisconnectBtn).toBe(true);

    const guardingTwo = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        browser: 'Chrome',
        active_clients: 2,
      })
    );
    expect(guardingTwo.guardState).toBe('guarding');
    expect(guardingTwo.title).toBe('Guarding Chrome · 2 AI tools');

    const external = formatStatusView(
      makeSnapshot({
        mode: 'external_cli',
        running: true,
        upstream_connected: true,
        managed_by_cli: true,
        browser: 'Brave',
      })
    );
    expect(external.guardState).toBe('guarding');
    expect(external.title).toBe('Guarding Brave (External)');
    expect(external.showExternalBadge).toBe(true);
    // Disconnect must be hidden for external CLI so UI never implies stopping external CLI.
    expect(external.showDisconnectBtn).toBe(false);

    const paused = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        locked: true,
        browser: 'Chrome',
      })
    );
    expect(paused.guardState).toBe('paused');
    expect(paused.cardTone).toBe('paused');
    expect(paused.title).toBe('All AI Paused');
    expect(paused.subtitle).toContain('BrowserLeash disconnected all AI tools.');
    expect(paused.showResumeBtn).toBe(true);
    expect(paused.showPauseBtn).toBe(false);
    expect(paused.showDisconnectBtn).toBe(true);

    for (const v of [idle, guardingZero, guardingTwo, external, paused]) {
      assertNoJargon(v.title);
      assertNoJargon(v.subtitle);
      assertNoJargon(v.connectBtnLabel);
    }
  });

  it('shows amber Browser Disconnected / reconnecting state instead of green Guarding when upstream drops', () => {
    const ownedDrop = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: false,
        locked: false,
        browser: 'Chrome',
      })
    );
    expect(ownedDrop.guardState).toBe('reconnecting');
    expect(ownedDrop.cardTone).toBe('warn');
    expect(ownedDrop.title).toBe('Browser Disconnected');
    expect(ownedDrop.subtitle).toContain('Reconnecting to Chrome');
    assertNoJargon(ownedDrop.title);
    assertNoJargon(ownedDrop.subtitle);

    const extDrop = formatStatusView(
      makeSnapshot({
        mode: 'external_cli',
        running: true,
        upstream_connected: false,
        managed_by_cli: true,
        locked: false,
        browser: 'Brave',
      })
    );
    expect(extDrop.guardState).toBe('reconnecting');
    expect(extDrop.cardTone).toBe('warn');
    expect(extDrop.showExternalBadge).toBe(true);
    expect(extDrop.showDisconnectBtn).toBe(false);

    const extUnconfirmed = formatStatusView(
      makeSnapshot({
        mode: 'external_cli',
        running: true,
        upstream_connected: false,
        managed_by_cli: true,
        locked: false,
        browser: 'Chrome',
        user_message:
          'Guard resumed, but external CLI status could not be confirmed yet. Retrying automatically.',
      })
    );
    expect(extUnconfirmed.guardState).toBe('reconnecting');
    expect(extUnconfirmed.cardTone).toBe('warn');
    expect(extUnconfirmed.title).toBe('Reconnecting to External CLI…');
    expect(extUnconfirmed.subtitle).toContain('external CLI status could not be confirmed yet');
    expect(extUnconfirmed.showResumeBtn).toBe(false);
    expect(extUnconfirmed.showPauseBtn).toBe(true);
    assertNoJargon(extUnconfirmed.title);
    assertNoJargon(extUnconfirmed.subtitle);
  });
});

describe('Protection Mode (Look Only vs Auto (Safe))', () => {
  it('formats plain-English Look Only and Auto (Safe) copy cleanly while preserving safe_assist wire key', () => {
    const lookOnly = formatProtectionModeView(true);
    expect(lookOnly.mode).toBe('look_only');
    expect(lookOnly.label).toBe('Look Only');
    expect(lookOnly.description).toContain('cannot click, type, or read cookies');
    assertNoJargon(lookOnly.label);
    assertNoJargon(lookOnly.description);

    const autoSafe = formatProtectionModeView(false);
    expect(autoSafe.mode).toBe('safe_assist');
    expect(autoSafe.label).toBe('Auto (Safe)');
    expect(autoSafe.description).toBe(
      'Clicks and types on normal pages without prompts; banking, mail, and login sites stay hidden.'
    );
    assertNoJargon(autoSafe.label);
    assertNoJargon(autoSafe.description);

    // Honest copy when blocked_sites_count === 0 or external CLI rules are unknown.
    const autoSafeZero = formatProtectionModeView(false, { blockedSitesCount: 0 });
    expect(autoSafeZero.description).not.toContain('banking, mail, and login sites stay hidden');
    expect(autoSafeZero.description).toContain('current protection rules');
    assertNoJargon(autoSafeZero.description);

    const autoSafeUnknown = formatProtectionModeView(false, { blockedSitesUnknown: true });
    expect(autoSafeUnknown.description).not.toContain('banking, mail, and login sites stay hidden');
    expect(autoSafeUnknown.description).toContain('external CLI');
    assertNoJargon(autoSafeUnknown.description);

    // P2 regression: external CLI or custom policy in Auto (Safe) must not promise built-in banking/mail/login defaults.
    const autoSafeExternal = formatProtectionModeView(false, {
      blockedSitesCount: 29,
      managedByCLI: true,
    });
    expect(autoSafeExternal.description).not.toContain('banking, mail, and login sites stay hidden');
    expect(autoSafeExternal.description).toContain('external CLI rules');
    assertNoJargon(autoSafeExternal.description);

    const autoSafeCustom = formatProtectionModeView(false, {
      blockedSitesCount: 3,
      hasCustomPolicy: true,
    });
    expect(autoSafeCustom.description).not.toContain('banking, mail, and login sites stay hidden');
    expect(autoSafeCustom.description).toContain('custom rules');
    assertNoJargon(autoSafeCustom.description);

    // P2 #3 regression: allow_domains overrides in default-path policy.yaml must not promise built-in defaults.
    const autoSafeAllowedOverride = formatProtectionModeView(false, {
      blockedSitesCount: 29,
      allowedSitesCount: 1,
    });
    expect(autoSafeAllowedOverride.description).not.toContain(
      'banking, mail, and login sites stay hidden'
    );
    expect(autoSafeAllowedOverride.description).toContain('custom rules');
    assertNoJargon(autoSafeAllowedOverride.description);

    // P2 #5 regression: malformed non-string browser field must not throw or fabricate Chrome.
    const malformedBrowserObj = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        browser: { invalid: true } as unknown as string,
      })
    );
    expect(malformedBrowserObj.title).toContain('Guarding Browser');
    const malformedBrowserNum = formatStatusView(
      makeSnapshot({
        mode: 'external_cli',
        running: true,
        upstream_connected: true,
        managed_by_cli: true,
        browser: 123 as unknown as string,
      })
    );
    expect(malformedBrowserNum.title).toBe('Guarding Browser (External)');

    const heroCustom = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        browser: 'Chrome',
        has_custom_policy: true,
        blocked_sites: ['custom.example.com'],
        blocked_sites_count: 1,
      })
    );
    expect(heroCustom.subtitle).not.toContain('Banking, mail, and login tabs stay hidden');
    expect(heroCustom.subtitle).toContain('custom rules');
    assertNoJargon(heroCustom.subtitle);

    // Defensive null-slice tolerance (e.g. if an older backend sends null arrays in JSON).
    const nullSliceSnap = makeSnapshot({
      mode: 'external_cli',
      running: true,
      upstream_connected: true,
      managed_by_cli: true,
      blocked_sites: null as unknown as string[],
      allowed_sites: null as unknown as string[],
      blocked_sites_count: 0,
      blocked_sites_unknown: true,
    });
    expect(() => formatStatusView(nullSliceSnap)).not.toThrow();
    expect(formatBlockedSitesDialogView(nullSliceSnap).sites).toEqual([]);
    expect(formatBlockedSitesDialogView(nullSliceSnap).allowedSites).toEqual([]);

    const heroZero = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        browser: 'Chrome',
        blocked_sites: [],
        blocked_sites_count: 0,
      })
    );
    expect(heroZero.subtitle).not.toContain('Banking, mail, and login tabs stay hidden');
    expect(heroZero.subtitle).toContain('No sites are currently blocked');
    assertNoJargon(heroZero.subtitle);

    const heroExtUnknown = formatStatusView(
      makeSnapshot({
        mode: 'external_cli',
        running: true,
        upstream_connected: true,
        managed_by_cli: true,
        browser: 'Chrome',
        blocked_sites: [],
        blocked_sites_count: 0,
        blocked_sites_unknown: true,
      })
    );
    expect(heroExtUnknown.subtitle).not.toContain('Banking, mail, and login tabs stay hidden');
    expect(heroExtUnknown.subtitle).toContain('managed by your external CLI');
    assertNoJargon(heroExtUnknown.subtitle);
  });
});

describe('1-Click AI Tool Presets', () => {
  it('provides Claude, Codex, Gemini CLI, Cursor, and Other presets with copy confirmation and paste hints', () => {
    expect(AI_TOOL_PRESETS.map(p => p.label)).toEqual([...catalog.tools.filter(t => t.config).map(t => t.name), 'Other']);
    assertNoJargon(DEFAULT_TOOL_HINT);

    for (const preset of AI_TOOL_PRESETS) {
      const fb = formatToolCopyFeedback({
        tool: preset.id,
        label: preset.label,
        paste_hint: preset.defaultPasteHint,
      });
      expect(fb.pillText).toBe(`Copied for ${preset.label} ✓`);
      expect(fb.hintText).toBe(preset.defaultPasteHint);
      assertNoJargon(fb.pillText);
      assertNoJargon(fb.hintText);
    }

    const gemini = AI_TOOL_PRESETS.find((p) => p.id === 'gemini');
    expect(gemini?.defaultPasteHint).toBe('Paste in Gemini CLI config (~/.gemini/settings.json)');
    expect(gemini?.defaultConfigPath).toBe('~/.gemini/settings.json');

    for (const preset of AI_TOOL_PRESETS) {
      const drawer = formatToolSetupDrawerView({
        tool: preset.id,
        label: preset.label,
        config: '{"mcpServers":{}}',
        config_path: preset.defaultConfigPath,
        next_step: preset.defaultNextStep,
      });
      expect(drawer.badgeText).toBe(`✓ Copied for ${preset.label}`);
      expect(drawer.configPath).toBe(preset.defaultConfigPath);
      expect(drawer.nextStep).toBe(preset.defaultNextStep);
      expect(drawer.codeSnippet).toBe('{"mcpServers":{}}');
      assertNoJargon(drawer.badgeText);
      assertNoJargon(drawer.nextStep);
    }

    const geminiDrawer = formatToolSetupDrawerView({
      tool: 'gemini',
      label: 'Gemini',
      config: '{"mcpServers":{"chrome-devtools":{}}}',
    });
    expect(geminiDrawer.configPath).toBe('~/.gemini/settings.json');
    expect(geminiDrawer.nextStep).toContain('~/.gemini/settings.json');
    expect(geminiDrawer.nextStep).toContain('Restart Gemini CLI');
    expect(geminiDrawer.nextStep).not.toContain('Paste into mcpServers');
    expect(geminiDrawer.nextStep).toContain('chrome-devtools');

    for (const jsonTool of ['claude', 'gemini', 'cursor', 'other'] as const) {
      const d = formatToolSetupDrawerView({ tool: jsonTool, label: '', config: '{"mcpServers":{}}' });
      expect(d.nextStep).not.toContain('Paste into mcpServers');
      expect(d.nextStep).toContain('chrome-devtools');
    }
  });
});

describe('Protected Activity & Blocked Summary', () => {
  it('formats All clear vs N blocked badges and Blocked sites footer & modal states (including external CLI unknown/custom)', () => {
    expect(formatActivitySummary(0)).toEqual({ badgeText: 'All clear', badgeTone: 'clear' });
    expect(formatActivitySummary(3)).toEqual({ badgeText: '3 blocked', badgeTone: 'blocked' });
    expect(formatBlockedSitesLabel(29)).toBe('Blocked sites (29)');
    expect(formatBlockedSitesLabel(0, true)).toBe('Protected sites (External)');

    const extUnknown = formatBlockedSitesDialogView(
      makeSnapshot({
        managed_by_cli: true,
        blocked_sites: [],
        blocked_sites_count: 0,
        blocked_sites_unknown: true,
      })
    );
    expect(extUnknown.isUnknown).toBe(true);
    expect(extUnknown.sites).toEqual([]);
    expect(extUnknown.note).toContain('managed by your external CLI');
    expect(extUnknown.note).not.toContain('automatically within a second');
    assertNoJargon(extUnknown.note);

    const extCustom = formatBlockedSitesDialogView(
      makeSnapshot({
        managed_by_cli: true,
        blocked_sites: ['custom.example.com'],
        blocked_sites_count: 1,
        blocked_sites_unknown: false,
        allowed_sites: ['*.google.com'],
      })
    );
    expect(extCustom.isUnknown).toBe(false);
    expect(extCustom.sites).toEqual(['custom.example.com']);
    expect(extCustom.allowedSites).toEqual(['*.google.com']);
    expect(extCustom.emptyNote).toBe('');
    expect(extCustom.note).toContain('managed by your running external CLI');
    expect(extCustom.note).not.toContain('automatically within a second');
    assertNoJargon(extCustom.note);
  });

  it('translates activity items into human-readable lines with zero raw CDP method names', () => {
    const now = Date.parse('2026-06-01T12:05:00Z');
    expect(formatRelativeTime('2026-06-01T12:04:55Z', now)).toBe('Just now');
    expect(formatRelativeTime('2026-06-01T12:03:00Z', now)).toBe('2m ago');
    expect(formatRelativeTime('2026-06-01T10:05:00Z', now)).toBe('2h ago');

    const blockedCookie = formatActivityItem(
      {
        timestamp: '2026-06-01T12:03:00Z',
        badge: 'Blocked',
        badge_kind: 'blocked',
        action: 'Blocked cookie read',
        domain: 'mail.google.com',
        detail: 'Protected site',
      },
      now
    );
    expect(blockedCookie.iconKind).toBe('blocked');
    expect(blockedCookie.tone).toBe('blocked');
    expect(blockedCookie.headline).toBe('Blocked cookie read · mail.google.com');
    expect(blockedCookie.relativeTime).toBe('2m ago');
    assertNoJargon(blockedCookie.headline);

    const rawFallback = formatActivityItem(
      {
        timestamp: '2026-06-01T12:04:00Z',
        badge: 'Blocked',
        badge_kind: 'blocked',
        action: 'Input.dispatchMouseEvent',
        domain: 'example.com',
        detail: 'method Input.dispatchMouseEvent blocked',
      },
      now
    );
    expect(rawFallback.headline).toBe('Blocked click / typing · example.com');
    expect(rawFallback.headline).not.toContain('Input.');
    expect(rawFallback.detail).not.toContain('Input.');

    const allowedShot = formatActivityItem(
      {
        timestamp: '2026-06-01T12:04:55Z',
        badge: 'Allowed',
        badge_kind: 'allowed',
        action: 'Page.captureScreenshot',
        domain: 'github.com',
      },
      now
    );
    expect(allowedShot.iconKind).toBe('allowed');
    expect(allowedShot.action).toBe('Took screenshot');
    expect(allowedShot.domain).toBe('github.com');
    expect(allowedShot.headline).toBe('Took screenshot · github.com');

    const paused = formatActivityItem(
      {
        timestamp: '2026-06-01T12:04:55Z',
        badge: 'Protected',
        badge_kind: 'protected',
        action: 'Paused all AI tools',
      },
      now
    );
    expect(paused.iconKind).toBe('paused');
    expect(paused.headline).toBe('Paused all AI tools');
  });

  it('distinguishes Look Only mode, All AI paused, and Protected site subtitles from exact backend reasons', () => {
    const now = Date.parse('2026-06-01T12:05:00Z');

    // 1. Read-only / Look Only mode reasons must NEVER false-match "locked" inside "blocked".
    const readOnlyReasons = [
      'method Input.dispatchMouseEvent blocked in read-only mode (Input.*)',
      'method Input.insertText blocked in read-only mode (Input.*)',
      'external Page.navigate blocked in read-only mode',
      'external Target.createTarget blocked in read-only mode',
      'method Runtime.evaluate not permitted in read-only mode',
      'blocked in readonly mode',
      'action blocked in read only mode',
      'Blocked in Look Only mode',
      'Look Only mode',
    ];
    for (const reason of readOnlyReasons) {
      const row = formatActivityItem(
        {
          timestamp: '2026-06-01T12:04:50Z',
          badge: 'Blocked',
          badge_kind: 'blocked',
          action: 'Input.dispatchMouseEvent',
          domain: 'example.com',
          detail: reason,
        },
        now
      );
      expect(row.headline).toBe('Blocked click / typing · example.com');
      expect(row.detail).toBe('Look Only mode');
      assertNoJargon(row.headline);
      assertNoJargon(row.detail);
    }

    // 2. Locked / kill-switch / paused reasons -> "All AI paused".
    const lockedReasons = [
      'desktop_kill_switch',
      'control_api_lock',
      'CDPProxy is locked',
      'action blocked while kill switch is active',
      'All AI paused',
      'paused by user',
    ];
    for (const reason of lockedReasons) {
      const row = formatActivityItem(
        {
          timestamp: '2026-06-01T12:04:50Z',
          badge: 'Blocked',
          badge_kind: 'blocked',
          action: 'Blocked browser action',
          domain: 'example.com',
          detail: reason,
        },
        now
      );
      expect(row.detail).toBe('All AI paused');
      assertNoJargon(row.detail);
    }

    // 3. Denied / sensitive domain & policy reasons -> "Protected site".
    const domainReasons = [
      'blocked by domain policy (mail.google.com)',
      'blocked by domain policy (readonly.bank.com)',
      'blocked by domain policy (unlock.bank.com)',
      'blocked sensitive internal URL (chrome)',
      'malformed or ambiguous URL denied (fail-closed)',
      'method Network.getCookies blocked by deny_methods (Network.*)',
      'unscoped credential method Network.getAllCookies blocked while domain protections are active (Network.getAllCookies)',
      'Network.getCookies requires explicit allowed urls while domain protections are active',
      'Protected site',
    ];
    for (const reason of domainReasons) {
      const row = formatActivityItem(
        {
          timestamp: '2026-06-01T12:04:50Z',
          badge: 'Blocked',
          badge_kind: 'blocked',
          action: 'Blocked cookie read',
          domain: 'mail.google.com',
          detail: reason,
        },
        now
      );
      expect(row.detail).toBe('Protected site');
      assertNoJargon(row.detail);
    }

    // 4. Non-blocking lifecycle subtitles stay intact.
    expect(
      formatActivityItem(
        {
          timestamp: '2026-06-01T12:04:55Z',
          badge: 'Protected',
          badge_kind: 'protected',
          action: 'Switched protection mode',
          detail: 'Look Only mode on',
        },
        now
      ).detail
    ).toBe('Look Only mode on');
    expect(
      formatActivityItem(
        {
          timestamp: '2026-06-01T12:04:55Z',
          badge: 'Protected',
          badge_kind: 'protected',
          action: 'Resumed AI guard',
          detail: 'kill_switch_released',
        },
        now
      ).detail
    ).toBe('Guard resumed');
  });
});

describe('formatUpdateView', () => {
  it('formats up-to-date, no-releases, update-available, and error states cleanly', () => {
    const upToDate = formatUpdateView({
      status: 'up_to_date',
      current_version: '0.2.0',
      message: "You're up to date (v0.2.0)",
    });
    expect(upToDate.showOpenReleases).toBe(false);

    const newer = formatUpdateView({
      status: 'update_available',
      current_version: '0.2.0',
      latest_version: '0.3.0',
      release_url: 'https://github.com/taicaile/browserleash/releases/tag/v0.3.0',
      message: 'Update available: v0.3.0',
    });
    expect(newer.showOpenReleases).toBe(true);
    expect(newer.tone).toBe('accent');

    const failed = formatUpdateView({
      status: 'error',
      current_version: '0.2.0',
      message: 'Could not reach GitHub Releases.',
    });
    expect(failed.showOpenReleases).toBe(false);
    expect(failed.tone).toBe('error');
  });
});

describe('Scheme A markup, CSS invariants, and zero-XSS guardrails', () => {
  const styleCss = readFileSync(resolve(process.cwd(), 'src/style.css'), 'utf8');
  const indexHtml = readFileSync(resolve(process.cwd(), 'index.html'), 'utf8');
  const mainTs = readFileSync(resolve(process.cwd(), 'src/main.ts'), 'utf8');

  it('contains zero engineer jargon and enforces Scheme A 3-Tab markup in index.html', () => {
    assertNoJargon(indexHtml);
    expect(indexHtml).toContain('role="tablist"');
    expect(indexHtml).toContain('id="tab-guard"');
    expect(indexHtml).toContain('id="tab-activity"');
    expect(indexHtml).toContain('id="tab-rules"');
    expect(indexHtml).toContain('id="panel-guard"');
    expect(indexHtml).toContain('id="panel-activity"');
    expect(indexHtml).toContain('id="panel-rules"');
    expect(indexHtml).toContain('Connect Chrome');
    expect(indexHtml).toContain('Copy chrome://inspect/#remote-debugging');
    expect(indexHtml).toContain('Read only');
    expect(indexHtml).toContain('Ask first');
    expect(indexHtml).toContain('Auto (safe)');
    expect(indexHtml).not.toContain('Safe Assist');
    expect(indexHtml).not.toContain('1-click setup');
    expect(indexHtml).toContain('AI Tools on This Computer');
    expect(indexHtml).toContain('id="tool-expert-details"');
    expect(indexHtml).toContain('Live Guard Log');
    expect(indexHtml).not.toContain('Simulate blocked attempt');
    expect(indexHtml).not.toContain('id="test-guard-btn"');
    expect(indexHtml).toContain('Private Sites');
    expect(indexHtml).toContain('Hidden from AI');
    expect(indexHtml).toContain('Exceptions · Let AI see');
    expect(indexHtml).toContain('Supports exact domains, *.domain.com, domain.com/path/*, and host:port');
    expect(indexHtml).toContain('id="allowed-exceptions-section"');
    expect(indexHtml).not.toContain('id="allowed-exceptions-card"');
    expect(indexHtml).not.toContain('Sites hidden by default');
    expect(indexHtml).toContain('Temporarily Allow Private Sites');
    expect(indexHtml).toContain('Allow temporarily…');
    expect(indexHtml).toContain('id="rules-full-access-hint"');
    expect(indexHtml).not.toMatch(/id="full-access-open-btn"[^>]*\btitle=/);
    expect(indexHtml).toContain('id="rules-import-open-btn"');
    expect(indexHtml).toContain('id="rules-export-open-btn"');
    expect(indexHtml).toContain('id="builtin-categories-container"');
    expect(indexHtml).toContain('Check for Updates…');
    expect(indexHtml).not.toContain('class="brand-hound-svg"');
    expect(indexHtml).not.toContain('class="brand-mark"');
    expect(indexHtml).not.toContain('class="brand-name"');
    expect(indexHtml).not.toContain('class="top-tabs-bar"');
    expect(indexHtml).not.toContain('id="top-theme-toggle-btn"');
    expect(indexHtml).not.toContain('id="top-cli-badge"');
    expect(indexHtml).toContain('rel="icon"');
    expect(indexHtml).toContain('<title>BrowserLeash</title>');
    expect(indexHtml).not.toContain('CDPProxy');
    expect(indexHtml).not.toContain('brand-shield-svg');
    expect(indexHtml).not.toMatch(/[👀🛡✨✋🟢]/u);
    expect(indexHtml).toContain('role="radiogroup"');
    expect(indexHtml).toContain('data-mode="look_only"');
    expect(indexHtml).toContain('data-mode="ask_risky"');
    expect(indexHtml).toContain('data-mode="safe_assist"');
    expect(indexHtml).not.toMatch(/shiba|puppy|pup-stage/i);
    expect(styleCss).not.toMatch(/shiba|puppy|pup-stage/i);
    expect(mainTs).not.toMatch(/shiba|puppy|pup-stage/i);
    for (const id of [
      'cli-badge',
      'full-access-banner',
      'approval-card',
      'grants-strip',
      'notice-banner',
      'hero-connected',
      'resume-btn',
      'close-ai-tabs-btn',
      'panel-activity',
      'panel-rules',
      'open-release-btn',
      'allowed-sites-section',
    ]) {
      expect(indexHtml).toMatch(new RegExp(`id="${id}"[^>]*\\bhidden\\b`));
    }
    expect(indexHtml).toContain('id="theme-toggle-btn"');
    expect(indexHtml).toContain('<meta name="color-scheme" content="light" />');
    expect(indexHtml).toContain('browserleash_theme');
    expect(indexHtml).toContain('cdpproxy_theme');
    expect(indexHtml).toMatch(/id="visible-tabs-dialog"[^>]*closedby="any"/);
    expect(indexHtml).toMatch(/id="full-access-dialog"[^>]*closedby="closerequest"/);
  });

  it('enforces [hidden], Scheme A 3-Tab single-column layout, macOS clearance, Windows single titlebar, 0px mode lock, WCAG focus contrast, and reduced-motion in CSS', () => {
    expect(styleCss).toMatch(/\[hidden\]\s*\{\s*display:\s*none\s*!important;\s*\}/);
    expect(styleCss).toContain('color-scheme: light;');
    expect(styleCss).toContain(":root[data-theme='dark']");
    expect(styleCss).toContain('color-scheme: dark;');
    expect(styleCss).not.toContain('@media (prefers-color-scheme: dark)');
    expect(styleCss).toContain('--bg: #f6f8fa;');
    expect(styleCss).toContain('--surface: #ffffff;');
    expect(styleCss).toContain('--bg: #11151b;');
    expect(styleCss).toContain('--surface: #181e27;');
    expect(styleCss).toContain('@media (prefers-reduced-motion: reduce)');

    // Option B unified 48px single-row macOS toolbar: 12px padding + 72px safe-left = 84px clearance
    // (macOS Sequoia/Tahoe traffic lights reach maxX=79px) and Wails native drag/no-drag contract.
    const titlebarBlock = styleCss.match(/\.titlebar\s*\{([^}]*)\}/)?.[1] ?? '';
    expect(titlebarBlock).toContain('display: grid;');
    expect(titlebarBlock).toContain('height: 48px;');
    expect(titlebarBlock).toContain('--wails-draggable: drag;');
    expect(titlebarBlock).toContain('-webkit-app-region: drag;');
    const titlebarColsMatch = titlebarBlock.match(/grid-template-columns:\s*(\d+)px\s+minmax\(0,\s*1fr\)\s+(\d+)px;/);
    const titlebarPadMatch = titlebarBlock.match(/padding:\s*0\s+(\d+)px;/);
    expect(titlebarColsMatch).not.toBeNull();
    expect(titlebarPadMatch).not.toBeNull();
    expect(Number(titlebarColsMatch![1])).toBe(Number(titlebarColsMatch![2]));
    const totalLeftSafeZone = Number(titlebarColsMatch![1]) + Number(titlebarPadMatch![1]);
    expect(totalLeftSafeZone).toBeGreaterThanOrEqual(80);
    expect(totalLeftSafeZone).toBeLessThanOrEqual(88);

    // Windows & Linux keep strictly ONE compact non-drag tab toolbar (no duplicate brand title bar).
    expect(styleCss).toMatch(/html\[data-platform='windows'\]\s+\.titlebar[\s\S]*?--wails-draggable:\s*no-drag;/);
    expect(styleCss).toMatch(/html\[data-platform='linux'\]\s+\.titlebar[\s\S]*?-webkit-app-region:\s*no-drag;/);

    // Mode description locks vertical height to guarantee 0px layout shift across all 3 modes.
    expect(styleCss).toMatch(/\.mode-desc\s*\{[^}]*min-height:\s*36px;/);

    // WCAG 2.1 non-text focus indicator contrast (>= 3.0:1) across Light and Dark surfaces.
    const relLuminance = (hex: string): number => {
      const rgb = [1, 3, 5]
        .map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
        .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
      return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
    };
    const contrastRatio = (a: string, b: string): number => {
      const l1 = relLuminance(a);
      const l2 = relLuminance(b);
      return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    };
    const focusVisibleBlocks = [...styleCss.matchAll(/:focus-visible\s*\{([^}]*)\}/g)];
    expect(focusVisibleBlocks.length).toBeGreaterThanOrEqual(5);
    for (const block of focusVisibleBlocks) {
      expect(block[1]).toContain('var(--focus-ring)');
    }
    const lightRootBlock = styleCss.match(/:root\s*\{([^}]*)\}/)?.[1] ?? '';
    const darkRootBlock = styleCss.match(/:root\[data-theme='dark'\]\s*\{([^}]*)\}/)?.[1] ?? '';
    const lightFocusHex = lightRootBlock.match(/--focus-ring:\s*(#[0-9a-fA-F]{6});/)?.[1] ?? '';
    const darkFocusHex = darkRootBlock.match(/--focus-ring:\s*(#[0-9a-fA-F]{6});/)?.[1] ?? '';
    expect(lightFocusHex).toMatch(/^#[0-9a-fA-F]{6}$/);
    expect(darkFocusHex).toMatch(/^#[0-9a-fA-F]{6}$/);
    for (const surface of ['#f6f8fa', '#ffffff', '#f1f5f9', '#dcfce7', '#fef3c7']) {
      expect(contrastRatio(lightFocusHex, surface)).toBeGreaterThanOrEqual(3.0);
    }
    for (const surface of ['#11151b', '#181e27', '#1f2933']) {
      expect(contrastRatio(darkFocusHex, surface)).toBeGreaterThanOrEqual(3.0);
    }

    // HITL approval headline & domain wrap cleanly without ellipsis clipping.
    const approvalHeadlineBlock = styleCss.match(/\.approval-headline\s*\{([^}]*)\}/)?.[1] ?? '';
    expect(approvalHeadlineBlock).toContain('overflow-wrap: anywhere;');
    expect(approvalHeadlineBlock).not.toContain('text-overflow: ellipsis');
    expect(approvalHeadlineBlock).not.toContain('white-space: nowrap');

    const approvalDomainBlock = styleCss.match(/\.approval-domain\s*\{([^}]*)\}/)?.[1] ?? '';
    expect(approvalDomainBlock).toContain('overflow-wrap: anywhere;');
    expect(approvalDomainBlock).not.toContain('text-overflow: ellipsis');
  });

  it('never uses innerHTML in main.ts (zero XSS surface)', () => {
    expect(mainTs).not.toContain('innerHTML');
    expect(mainTs).not.toContain('outerHTML');
    expect(mainTs).not.toContain('insertAdjacentHTML');
  });

  it('reads application version dynamically from Go backend with no hardcoded version drift', () => {
    expect(indexHtml).toContain('id="app-version"');
    expect(indexHtml).not.toMatch(/id="app-version"[^>]*>v?\d+\.\d+\.\d+/);
    expect(mainTs).not.toContain("'0.2.0'");
    expect(mainTs).not.toContain('"0.2.0"');
  });
});

describe('createStatusSyncGuard (PR #9 P1 #2 stale RPC protection)', () => {
  it('discards delayed GetStatus locked=true reply after newer unlocked event (with snapshot_seq)', () => {
    const guard = createStatusSyncGuard();
    const reqEpoch = guard.beginRequest();

    // Newer live event arrives while GetStatus RPC is in flight.
    expect(guard.shouldApplyEvent({ snapshot_seq: 2 })).toBe(true);

    // Delayed older GetStatus RPC returns snapshot_seq 1 -> MUST be discarded!
    expect(guard.shouldApplyRpc({ snapshot_seq: 1 }, reqEpoch)).toBe(false);

    // Duplicate same-seq RPC after an event already applied -> discarded.
    expect(guard.shouldApplyRpc({ snapshot_seq: 2 }, reqEpoch)).toBe(false);

    // Newer RPC response (seq 3) is accepted.
    expect(guard.shouldApplyRpc({ snapshot_seq: 3 }, reqEpoch)).toBe(true);

    // Out-of-order older event (seq 2) after seq 3 -> MUST be discarded!
    expect(guard.shouldApplyEvent({ snapshot_seq: 2 })).toBe(false);
  });

  it('discards delayed GetStatus reply after newer live event even when snapshot_seq is omitted', () => {
    const guard = createStatusSyncGuard();
    const reqEpoch = guard.beginRequest();

    // Newer live event arrives without snapshot_seq (e.g. mock / older backend).
    expect(guard.shouldApplyEvent({})).toBe(true);

    // Delayed GetStatus reply started before that event -> MUST be discarded!
    expect(guard.shouldApplyRpc({}, reqEpoch)).toBe(false);

    // Fresh GetStatus request started AFTER the event with no intervening event -> accepted!
    const freshEpoch = guard.beginRequest();
    expect(guard.shouldApplyRpc({}, freshEpoch)).toBe(true);
  });
});

describe('PR #12: Ask on Risky, 1-Second Approval Card, Site Grants & Close AI Tabs', () => {
  it('resolves and formats all 3 guard modes with honest, jargon-free copy', () => {
    expect(resolveProtectionMode(makeSnapshot({ protection_mode: 'ask_risky', readonly: false }))).toBe('ask_risky');
    expect(resolveProtectionMode(makeSnapshot({ readonly: true }))).toBe('look_only');
    expect(resolveProtectionMode(makeSnapshot({ readonly: false }))).toBe('safe_assist');

    const askDefault = formatProtectionModeView('ask_risky');
    expect(askDefault.mode).toBe('ask_risky');
    expect(askDefault.label).toBe('Ask on Risky');
    expect(askDefault.pillText).toBe('1-sec approval');
    expect(askDefault.description).toContain('banking, mail, and login tabs stay hidden');
    assertNoJargon(askDefault.description);

    const askCustom = formatProtectionModeView('ask_risky', { hasCustomPolicy: true, blockedSitesCount: 5 });
    expect(askCustom.description).not.toContain('banking, mail, and login tabs stay hidden');
    expect(askCustom.description).toContain('custom rules');
    assertNoJargon(askCustom.description);

    const askExternal = formatProtectionModeView('ask_risky', { managedByCLI: true, blockedSitesCount: 29 });
    expect(askExternal.description).toContain('external CLI rules');
    assertNoJargon(askExternal.description);
  });

  it('formats 1-second approval card cleanly for 1 item, queued items, and empty domain', () => {
    const now = Date.parse('2026-06-01T12:00:00.000Z');
    expect(formatApprovalCardView([], now)).toBeNull();

    const single = formatApprovalCardView(
      [
        {
          id: 'apr_1',
          domain: 'example.com',
          action_summary: 'Run JavaScript on page',
          method: 'Runtime.evaluate',
          category: 'script',
          created_at: '2026-06-01T11:59:54.000Z',
          expires_at: '2026-06-01T12:00:54.000Z',
          can_grant_site: true,
        },
      ],
      now
    );
    expect(single).not.toBeNull();
    expect(single!.headline).toBe('AI wants to run JavaScript');
    expect(single!.domain).toBe('example.com');
    expect(single!.countdownText).toBe('54s left');
    expect(single!.queueBadgeText).toBe('');
    expect(single!.canGrantSite).toBe(true);
    expect(single!.allowSiteLabel).toBe('Allow example.com (15m)');
    assertNoJargon(single!.headline);

    const queued = formatApprovalCardView(
      [
        {
          id: 'apr_2',
          domain: '',
          action_summary: 'Change download settings',
          method: 'Browser.setDownloadBehavior',
          category: 'downloads',
          created_at: '2026-06-01T11:59:50.000Z',
          expires_at: '2026-06-01T12:00:42.000Z',
          can_grant_site: false,
        },
        {
          id: 'apr_3',
          domain: 'docs.example.com',
          action_summary: 'Click or type on page',
          method: 'Input.dispatchMouseEvent',
          category: 'input',
          created_at: '2026-06-01T11:59:51.000Z',
          expires_at: '2026-06-01T12:00:51.000Z',
          can_grant_site: true,
        },
        {
          id: 'apr_4',
          domain: 'docs.example.com',
          action_summary: 'Upload local file',
          method: 'DOM.setFileInputFiles',
          category: 'file_access',
          created_at: '2026-06-01T11:59:52.000Z',
          expires_at: '2026-06-01T12:00:52.000Z',
          can_grant_site: true,
        },
      ],
      now
    );
    expect(queued!.headline).toBe('AI wants to change download settings');
    expect(queued!.queueBadgeText).toBe('+2 waiting');
    expect(queued!.canGrantSite).toBe(false);
    expect(queued!.allowSiteLabel).toBe('');
  });

  it('formats 15-minute site grant pills, Close AI Tabs label, and approval activity subtitles', () => {
    const now = Date.parse('2026-06-01T12:00:00.000Z');
    const pills = formatSiteGrantPills(
      [
        {
          domain: 'example.com',
          granted_at: '2026-06-01T11:59:00.000Z',
          expires_at: '2026-06-01T12:14:00.000Z',
        },
      ],
      now
    );
    expect(pills).toHaveLength(1);
    expect(pills[0].label).toBe('example.com (14m)');

    expect(formatCloseAITabsLabel(2)).toBe('Close AI Tabs (2)');

    const timedOutRow = formatActivityItem(
      {
        timestamp: '2026-06-01T12:00:00.000Z',
        badge: 'Blocked',
        badge_kind: 'blocked',
        action: 'Blocked page script',
        domain: 'example.com',
        detail: 'timed_out',
      },
      now
    );
    expect(timedOutRow.detail).toBe('Timed out (blocked safely)');

    const approvedTTLRow = formatActivityItem(
      {
        timestamp: '2026-06-01T12:00:00.000Z',
        badge: 'Allowed',
        badge_kind: 'allowed',
        action: 'Ran page script',
        domain: 'example.com',
        detail: 'approved_site_ttl',
      },
      now
    );
    expect(approvedTTLRow.detail).toBe('Approved for 15 minutes');
  });

  it('prevents approval click-jacking when head approval shifts between pointerdown and click (P1 #7)', () => {
    const guard = createApprovalActionGuard();

    // User begins pressing Allow Once on apr_11...
    guard.onPointerDown('apr_11');
    // ...before click finishes, queue shifts to apr_12.
    guard.onHeadChanged('apr_12');

    // Neither stale apr_11 button nor newly rendered apr_12 button may execute on that shifted click!
    expect(guard.canDecide('apr_11', 'apr_12')).toBe(false);
    expect(guard.canDecide('apr_12', 'apr_12')).toBe(false);

    // Fresh deliberate press on apr_12 succeeds cleanly.
    guard.onPointerDown('apr_12');
    expect(guard.canDecide('apr_12', 'apr_12')).toBe(true);

    // Keyboard activation (no pointerdown) on matching head ID still works, mismatched ID is blocked.
    expect(guard.canDecide('apr_12', 'apr_12')).toBe(true);
    expect(guard.canDecide('apr_11', 'apr_12')).toBe(false);
  });

  it('preserves distinct non-https scheme and non-default port labels on approval cards and grant pills', () => {
    const now = Date.parse('2026-06-01T12:00:00.000Z');
    const exp = '2026-06-01T12:00:50.000Z';

    expect(formatOriginDisplayLabel('http://example.test:8080', 'example.test')).toBe('http://example.test:8080');
    expect(formatOriginDisplayLabel('http://example.test:80', 'example.test')).toBe('http://example.test');
    expect(formatOriginDisplayLabel('http://example.test', 'example.test')).toBe('http://example.test');
    expect(formatOriginDisplayLabel('https://example.test:443', 'example.test')).toBe('example.test');
    expect(formatOriginDisplayLabel('https://example.test', 'example.test')).toBe('example.test');
    expect(formatOriginDisplayLabel('https://example.test:8443', 'example.test')).toBe('example.test:8443');
    expect(formatOriginDisplayLabel('javascript:alert(1)', 'example.test')).toBe('');

    const http8080 = formatApprovalCardView(
      [
        {
          id: 'apr_http_8080',
          origin: 'http://example.test:8080',
          domain: 'example.test',
          action_summary: 'Run JavaScript on page',
          method: 'Runtime.evaluate',
          category: 'script',
          created_at: '2026-06-01T11:59:50.000Z',
          expires_at: exp,
          can_grant_site: true,
        },
      ],
      now
    );
    const httpDefault = formatApprovalCardView(
      [
        {
          id: 'apr_http_80',
          origin: 'http://example.test:80',
          domain: 'example.test',
          action_summary: 'Run JavaScript on page',
          method: 'Runtime.evaluate',
          category: 'script',
          created_at: '2026-06-01T11:59:50.000Z',
          expires_at: exp,
          can_grant_site: true,
        },
      ],
      now
    );
    const httpsDefault = formatApprovalCardView(
      [
        {
          id: 'apr_https_443',
          origin: 'https://example.test:443',
          domain: 'example.test',
          action_summary: 'Run JavaScript on page',
          method: 'Runtime.evaluate',
          category: 'script',
          created_at: '2026-06-01T11:59:50.000Z',
          expires_at: exp,
          can_grant_site: true,
        },
      ],
      now
    );

    expect(http8080!.domain).toBe('http://example.test:8080');
    expect(http8080!.allowSiteLabel).toBe('Allow http://example.test:8080 (15m)');
    expect(httpDefault!.domain).toBe('http://example.test');
    expect(httpDefault!.allowSiteLabel).toBe('Allow http://example.test (15m)');
    expect(httpsDefault!.domain).toBe('example.test');
    expect(httpsDefault!.allowSiteLabel).toBe('Allow example.test (15m)');
    expect(new Set([http8080!.domain, httpDefault!.domain, httpsDefault!.domain]).size).toBe(3);

    const pills = formatSiteGrantPills(
      [
        {
          origin: 'http://example.test:8080',
          domain: 'example.test',
          granted_at: '2026-06-01T11:59:00.000Z',
          expires_at: '2026-06-01T12:14:00.000Z',
        },
        {
          origin: 'http://example.test:80',
          domain: 'example.test',
          granted_at: '2026-06-01T11:59:00.000Z',
          expires_at: '2026-06-01T12:14:00.000Z',
        },
        {
          origin: 'https://example.test:443',
          domain: 'example.test',
          granted_at: '2026-06-01T11:59:00.000Z',
          expires_at: '2026-06-01T12:14:00.000Z',
        },
      ],
      now
    );
    expect(pills.map((p) => p.label)).toEqual([
      'http://example.test:8080 (14m)',
      'http://example.test (14m)',
      'example.test (14m)',
    ]);
  });

  it('keeps valid 152-byte hostnames on HTTPS :443 vs :8443 distinct for approval labels and revoke keys', () => {
    const longHost = `${'a'.repeat(48)}.${'b'.repeat(48)}.${'c'.repeat(48)}.local`;
    expect(longHost.length).toBe(152);
    const orig443 = `https://${longHost}:443`;
    const orig8443 = `https://${longHost}:8443`;
    const now = Date.parse('2026-06-01T12:00:00.000Z');
    const exp = '2026-06-01T12:00:50.000Z';

    const card443 = formatApprovalCardView(
      [
        {
          id: 'apr_long_443',
          origin: orig443,
          domain: longHost,
          action_summary: 'Run JavaScript on page',
          method: 'Runtime.evaluate',
          category: 'script',
          created_at: '2026-06-01T11:59:50.000Z',
          expires_at: exp,
          can_grant_site: true,
        },
      ],
      now
    );
    const card8443 = formatApprovalCardView(
      [
        {
          id: 'apr_long_8443',
          origin: orig8443,
          domain: `${longHost}:8443`,
          action_summary: 'Run JavaScript on page',
          method: 'Runtime.evaluate',
          category: 'script',
          created_at: '2026-06-01T11:59:50.000Z',
          expires_at: exp,
          can_grant_site: true,
        },
      ],
      now
    );

    expect(card443!.canGrantSite).toBe(true);
    expect(card8443!.canGrantSite).toBe(true);
    expect(card443!.domain).toBe(longHost);
    expect(card8443!.domain).toBe(`${longHost}:8443`);
    expect(card443!.allowSiteLabel).toBe(`Allow ${longHost} (15m)`);
    expect(card8443!.allowSiteLabel).toBe(`Allow ${longHost}:8443 (15m)`);
    expect(card443!.allowSiteLabel).not.toBe(card8443!.allowSiteLabel);

    const pills = formatSiteGrantPills(
      [
        {
          origin: orig443,
          domain: longHost,
          granted_at: '2026-06-01T11:59:00.000Z',
          expires_at: '2026-06-01T12:14:00.000Z',
        },
        {
          origin: orig8443,
          domain: `${longHost}:8443`,
          granted_at: '2026-06-01T11:59:00.000Z',
          expires_at: '2026-06-01T12:14:00.000Z',
        },
      ],
      now
    );
    expect(pills).toHaveLength(2);
    expect(pills[0].domain).toBe(longHost);
    expect(pills[0].revokeKey).toBe(orig443);
    expect(pills[1].domain).toBe(`${longHost}:8443`);
    expect(pills[1].revokeKey).toBe(orig8443);
    expect(pills[0].revokeKey).not.toBe(pills[1].revokeKey);

    // Invalid/truncated origin disables scoped site grant fail-closed.
    const invalidCard = formatApprovalCardView(
      [
        {
          id: 'apr_bad',
          origin: `https://${longHost}:notaport`,
          domain: `${longHost}:8443`,
          action_summary: 'Run JavaScript on page',
          method: 'Runtime.evaluate',
          category: 'script',
          created_at: '2026-06-01T11:59:50.000Z',
          expires_at: exp,
          can_grant_site: true,
        },
      ],
      now
    );
    expect(invalidCard!.canGrantSite).toBe(false);
    expect(invalidCard!.allowSiteLabel).toBe('');
  });

  it('preserves exact Unicode and expanded IPv6 backend origins verbatim as revoke keys without Punycode or IPv6 rewrite', () => {
    const now = Date.parse('2026-06-01T12:00:00.000Z');
    const grantedAt = '2026-06-01T11:59:00.000Z';
    const expiresAt = '2026-06-01T12:14:00.000Z';

    const unicode8443 = 'https://bücher.test:8443';
    const unicode443 = 'https://bücher.test:443';
    const ipv6Expanded8443 = 'https://[2001:0db8:0000:0000:0000:0000:0000:0001]:8443';
    const ipv6Expanded443 = 'https://[2001:0db8:0000:0000:0000:0000:0000:0001]:443';

    const grants = [
      { origin: unicode8443, domain: 'bücher.test:8443', granted_at: grantedAt, expires_at: expiresAt },
      { origin: unicode443, domain: 'bücher.test', granted_at: grantedAt, expires_at: expiresAt },
      {
        origin: ipv6Expanded8443,
        domain: '[2001:0db8:0000:0000:0000:0000:0000:0001]:8443',
        granted_at: grantedAt,
        expires_at: expiresAt,
      },
      {
        origin: ipv6Expanded443,
        domain: '[2001:0db8:0000:0000:0000:0000:0000:0001]',
        granted_at: grantedAt,
        expires_at: expiresAt,
      },
    ];

    const pills = formatSiteGrantPills(grants, now);
    expect(pills).toHaveLength(4);

    // Revoke keys MUST preserve the exact validated backend origin strings verbatim.
    expect(pills[0].revokeKey).toBe(unicode8443);
    expect(pills[1].revokeKey).toBe(unicode443);
    expect(pills[2].revokeKey).toBe(ipv6Expanded8443);
    expect(pills[3].revokeKey).toBe(ipv6Expanded443);

    // Display labels derived from parsed URL remain distinct across ports.
    expect(pills[0].domain).not.toBe(pills[1].domain);
    expect(pills[0].domain).toContain(':8443');
    expect(pills[2].domain).toBe('[2001:db8::1]:8443');
    expect(pills[3].domain).toBe('[2001:db8::1]');

    // isGrantStillActive detects when a target grant was not actually removed.
    expect(isGrantStillActive(grants, unicode8443)).toBe(true);
    expect(isGrantStillActive(grants, ipv6Expanded8443)).toBe(true);
    expect(isGrantStillActive(grants.slice(1), unicode8443)).toBe(false);
    expect(isGrantStillActive(grants, '')).toBe(true);
    expect(isGrantStillActive([], '')).toBe(false);
  });
});

describe('PR #17: 1-Click Auto-Connect, Honest Tool Status, Activity Footer & Test Guard', () => {
  it('formats honest tool header summaries and next-step emphasis across states', () => {
    const idleEmpty = formatToolHeaderSummary(
      {
        listen_addr: '127.0.0.1:9333',
        proxy_url: 'http://127.0.0.1:9333',
        require_token: false,
        active_clients: 0,
        configured_count: 0,
        tools: [],
      },
      makeSnapshot({ running: false })
    );
    expect(idleEmpty.pillText).toBe('1-click setup');
    expect(idleEmpty.pillTone).toBe('neutral');
    expect(idleEmpty.emphasizeStep).toBe(false);

    const connectedZero = formatToolHeaderSummary(
      {
        listen_addr: '127.0.0.1:9333',
        proxy_url: 'http://127.0.0.1:9333',
        require_token: false,
        active_clients: 0,
        configured_count: 0,
        tools: [],
      },
      makeSnapshot({ running: true, upstream_connected: true, locked: false })
    );
    expect(connectedZero.pillText).toBe('Next step');
    expect(connectedZero.pillTone).toBe('next');
    expect(connectedZero.emphasizeStep).toBe(true);
    expect(connectedZero.hintText).toContain('1-click setup');

    const oneLiveTwoConfigured = formatToolHeaderSummary(
      {
        listen_addr: '127.0.0.1:9333',
        proxy_url: 'http://127.0.0.1:9333',
        require_token: false,
        active_clients: 1,
        configured_count: 2,
        tools: [
          {
            tool: 'gemini',
            label: 'Gemini',
            state: 'configured',
            auto_connect_supported: true,
            config_path: '~/.gemini/settings.json',
          },
          {
            tool: 'cursor',
            label: 'Cursor',
            state: 'configured',
            auto_connect_supported: true,
            config_path: '~/.cursor/mcp.json',
          },
        ],
      },
      makeSnapshot({ running: true, upstream_connected: true, active_clients: 1 })
    );
    expect(oneLiveTwoConfigured.pillText).toBe('1 live · 2 configured');
    expect(oneLiveTwoConfigured.pillTone).toBe('ok');
    expect(oneLiveTwoConfigured.emphasizeStep).toBe(false);
  });

  it('formats 1-click Auto-Connect drawer actions safely for configured, not_configured, invalid, and manual tools', () => {
    const geminiDrawer = formatToolSetupDrawerView({
      tool: 'gemini',
      label: 'Gemini',
      config: '{"mcpServers":{}}',
      config_path: '~/.gemini/settings.json',
    });

    const notCfg = formatToolDrawerActionView(geminiDrawer, {
      tool: 'gemini',
      label: 'Gemini',
      state: 'not_configured',
      auto_connect_supported: true,
      config_path: '~/.gemini/settings.json',
      restart_hint: 'Restart Gemini CLI to activate.',
    });
    expect(notCfg.showAutoConnect).toBe(true);
    expect(notCfg.autoConnectPrimary).toBe(true);
    expect(notCfg.autoConnectDisabled).toBe(false);
    expect(notCfg.autoConnectLabel).toBe('Auto-Connect Gemini CLI');
    expect(notCfg.expandSnippetByDefault).toBe(false);

    const invalid = formatToolDrawerActionView(geminiDrawer, {
      tool: 'gemini',
      label: 'Gemini',
      state: 'invalid_config',
      auto_connect_supported: true,
      config_path: '~/.gemini/settings.json',
      detail: '~/.gemini/settings.json has invalid JSON syntax.',
    });
    expect(invalid.autoConnectDisabled).toBe(true);
    expect(invalid.stateTone).toBe('error');
    expect(invalid.expandSnippetByDefault).toBe(true);

    const otherDrawer = formatToolSetupDrawerView({
      tool: 'other',
      label: 'Other',
      config: '{"mcpServers":{}}',
    });
    const manual = formatToolDrawerActionView(otherDrawer, null);
    expect(manual.showAutoConnect).toBe(false);
    expect(manual.expandSnippetByDefault).toBe(true);
  });

  it('formats Protected Activity live footer and enables Test guard only when connected & guarding', () => {
    const idleFooter = formatActivityFooterView(makeSnapshot({ running: false }));
    expect(idleFooter.dotTone).toBe('idle');
    expect(idleFooter.canTestGuard).toBe(false);

    const pausedFooter = formatActivityFooterView(makeSnapshot({ running: true, locked: true, upstream_connected: true }));
    expect(pausedFooter.dotTone).toBe('paused');
    expect(pausedFooter.canTestGuard).toBe(false);

    const liveFooter = formatActivityFooterView(
      makeSnapshot({ running: true, locked: false, upstream_connected: true, listen_addr: '127.0.0.1:9333', active_clients: 2 })
    );
    expect(liveFooter.dotTone).toBe('live');
    expect(liveFooter.canTestGuard).toBe(true);
    expect(liveFooter.statusText).toBe('127.0.0.1:9333 · 2 AI live');

    // R5 P2.1: Legacy external CLI without decision_instance_binding disables Test guard with upgrade tooltip!
    const legacyFooter = formatActivityFooterView(
      makeSnapshot({
        running: true,
        locked: false,
        upstream_connected: true,
        managed_by_cli: true,
        decision_instance_binding: false,
        listen_addr: '127.0.0.1:9333',
      })
    );
    expect(legacyFooter.canTestGuard).toBe(false);
    expect(legacyFooter.testButtonTooltip).toContain('Upgrade or restart');
  });

  it('sanitizes detected URLs so credentials, paths, and query tokens never render in the UI (P2 #4)', () => {
    expect(sanitizeDisplayAuthority('http://127.0.0.1:9222')).toBe('http://127.0.0.1:9222');
    expect(sanitizeDisplayAuthority('http://alice:pass@127.0.0.1:9222/t/DUMMY?token=abc')).toBe('');
    expect(sanitizeDisplayAuthority('http://127.0.0.1:9333/t/SECRET')).toBe('');

    const geminiDrawer = formatToolSetupDrawerView({
      tool: 'gemini',
      label: 'Gemini',
      config: '{"mcpServers":{}}',
      config_path: '~/.gemini/settings.json',
    });
    const view = formatToolDrawerActionView(geminiDrawer, {
      tool: 'gemini',
      label: 'Gemini',
      state: 'needs_update',
      auto_connect_supported: true,
      config_path: '~/.gemini/settings.json',
      detected_url: 'http://user:SECRET@127.0.0.1:9222/t/DUMMY?k=v',
    });
    expect(view.guidanceText).not.toContain('SECRET');
    expect(view.guidanceText).not.toContain('DUMMY');
    expect(view.guidanceText).toContain('different endpoint');
  });

  it('distinguishes real AI approval at FIFO head from a queued dry-run test approval (R2 P1 #2)', () => {
    const realReq = {
      id: 'apr_real_1',
      origin: 'https://github.com',
      domain: 'github.com',
      action_summary: 'Run JavaScript on page',
      method: 'Runtime.evaluate',
      category: 'script',
      created_at: '2026-06-01T11:59:50.000Z',
      expires_at: '2026-06-01T12:00:50.000Z',
      can_grant_site: true,
    };
    const testReq = {
      id: 'apr_test_2',
      origin: '',
      domain: 'guard-test.local',
      action_summary: 'Test risky action (safe dry-run)',
      method: 'Runtime.evaluate',
      category: 'script',
      created_at: '2026-06-01T11:59:55.000Z',
      expires_at: '2026-06-01T12:00:55.000Z',
      can_grant_site: false,
      dry_run: true,
    };

    const ahead = evaluateTestApprovalFIFO(
      [realReq, testReq],
      { instanceId: 'inst_A', approvalId: 'apr_test_2' },
      'inst_A'
    );
    expect(ahead.stillPending).toBe(true);
    expect(ahead.kind).toBe('real_ahead_of_test');
    expect(ahead.cardBadgeLabel).toBe('Real AI request');
    expect(ahead.noticeTone).toBe('warn');
    expect(ahead.noticeText).toContain('REAL AI request');
    expect(ahead.noticeText).toContain('queued behind it');
    expect(ahead.testQueuePosition).toBe(2);

    const atHead = evaluateTestApprovalFIFO(
      [testReq],
      { instanceId: 'inst_A', approvalId: 'apr_test_2' },
      'inst_A'
    );
    expect(atHead.stillPending).toBe(true);
    expect(atHead.kind).toBe('head_is_test');
    expect(atHead.cardBadgeLabel).toBe('Dry-run test');
    expect(atHead.noticeTone).toBe('info');
    expect(atHead.testQueuePosition).toBe(1);

    const otherInst = evaluateTestApprovalFIFO(
      [testReq],
      { instanceId: 'inst_A', approvalId: 'apr_test_2' },
      'inst_B'
    );
    expect(otherInst.stillPending).toBe(false);
    expect(otherInst.kind).toBe('none');
    expect(otherInst.cardBadgeLabel).toBe('Approval Needed');

    // R3 P2 #2: Clicking Test guard twice tracks BOTH dry-run IDs so the first pending test stays 'Dry-run test'!
    const testReq1 = { ...testReq, id: 'apr_test_1' };
    const doubleTest = evaluateTestApprovalFIFO(
      [testReq1, testReq],
      { instanceId: 'inst_A', approvalIds: new Set(['apr_test_1', 'apr_test_2']) },
      'inst_A'
    );
    expect(doubleTest.stillPending).toBe(true);
    expect(doubleTest.kind).toBe('head_is_test');
    expect(doubleTest.cardBadgeLabel).toBe('Dry-run test');
    expect(doubleTest.remainingIds).toEqual(['apr_test_1', 'apr_test_2']);

    // R3 P1 #2: Composite instance:approval key cancels in-progress pointer gesture across instance swap!
    const guard = createApprovalActionGuard();
    const keyInst1 = makeApprovalCompositeKey('inst_1', 'apr_1');
    const keyInst2 = makeApprovalCompositeKey('inst_2', 'apr_1');
    expect(keyInst1).not.toBe(keyInst2);
    guard.onPointerDown(keyInst1);
    guard.onHeadChanged(keyInst2);
    expect(guard.canDecide(keyInst1, keyInst2)).toBe(false);
    expect(guard.canDecide(keyInst2, keyInst2)).toBe(false);

    // R4 P1.1: Non-dry-run approval MUST NEVER be labeled 'Dry-run test' even if its ID matches a tracked ID!
    const spoofedReal = { ...testReq, dry_run: false };
    const spoofRes = evaluateTestApprovalFIFO(
      [spoofedReal],
      { instanceId: 'inst_A', approvalIds: new Set(['apr_test_2']) },
      'inst_A'
    );
    expect(spoofRes.stillPending).toBe(false);
    expect(spoofRes.kind).toBe('none');
    expect(spoofRes.cardBadgeLabel).toBe('Approval Needed');

    // R5 P2.2: Approval composite key includes dry_run so a dry_run flip cancels in-progress clicks!
    const keyDry = makeApprovalCompositeKey('inst_1', 'apr_1', true);
    const keyReal = makeApprovalCompositeKey('inst_1', 'apr_1', false);
    expect(keyDry).not.toBe(keyReal);
    const dryFlipGuard = createApprovalActionGuard();
    dryFlipGuard.onPointerDown(keyDry);
    dryFlipGuard.onHeadChanged(keyReal);
    expect(dryFlipGuard.canDecide(keyDry, keyReal)).toBe(false);
    expect(dryFlipGuard.canDecide(keyReal, keyReal)).toBe(false);

    // R6 P2.1: Deliberate keyboard activation (Tab + Enter) on the newly rendered button fires on FIRST press!
    const kbGuard = createApprovalActionGuard();
    kbGuard.onPointerDown(keyDry);
    kbGuard.onHeadChanged(keyReal);
    kbGuard.onKeyboardActivate(keyReal);
    expect(kbGuard.canDecide(keyReal, keyReal)).toBe(true);
  });
});

describe('PR #18: Mode-Switch Activity Collapsing & Gemini CLI / Antigravity Clarity', () => {
  it('collapses consecutive mode-switch rows while preserving real AI activity above, between, and below', () => {
    const modeSwitch = (detail: string, ts: string) => ({
      timestamp: ts,
      badge: 'Protected',
      badge_kind: 'protected',
      action: 'Switched protection mode',
      detail,
    });
    const blocked = (action: string, domain: string, ts: string) => ({
      timestamp: ts,
      badge: 'Blocked',
      badge_kind: 'blocked',
      action,
      domain,
      detail: 'Look Only mode',
    });
    const allowed = (action: string, ts: string) => ({
      timestamp: ts,
      badge: 'Allowed',
      badge_kind: 'allowed',
      action,
    });

    // 1. Four consecutive mode switches collapse to ONE concise row (the newest active mode).
    const fourSwitches = [
      modeSwitch('Ask on Risky mode on', '2026-06-01T12:00:04Z'),
      modeSwitch('Auto (Safe) mode on', '2026-06-01T12:00:03Z'),
      modeSwitch('Look Only mode on', '2026-06-01T12:00:02Z'),
      modeSwitch('Ask on Risky mode on', '2026-06-01T12:00:01Z'),
    ];
    const collapsedOnlySwitches = collapseActivityItems(fourSwitches);
    expect(collapsedOnlySwitches).toHaveLength(1);
    expect(collapsedOnlySwitches[0].detail).toBe('Ask on Risky mode on');
    expect(collapsedOnlySwitches[0].timestamp).toBe('2026-06-01T12:00:04Z');

    // 2. Real AI blocks/checks above and below mode-switch bursts stay visible and chronological.
    const mixed = [
      blocked('Blocked click / typing', 'example.com', '2026-06-01T12:00:10Z'),
      allowed('Checked open tabs', '2026-06-01T12:00:09Z'),
      modeSwitch('Look Only mode on', '2026-06-01T12:00:08Z'),
      modeSwitch('Auto (Safe) mode on', '2026-06-01T12:00:07Z'),
      modeSwitch('Ask on Risky mode on', '2026-06-01T12:00:06Z'),
      blocked('Blocked page script', 'example.com', '2026-06-01T12:00:05Z'),
      {
        timestamp: '2026-06-01T12:00:04Z',
        badge: 'Protected',
        badge_kind: 'protected',
        action: 'Paused all AI tools',
        detail: 'All AI paused',
      },
      modeSwitch('Auto (Safe) mode on', '2026-06-01T12:00:03Z'),
      modeSwitch('Look Only mode on', '2026-06-01T12:00:02Z'),
    ];
    const collapsedMixed = collapseActivityItems(mixed);
    expect(collapsedMixed.map((i) => `${i.action}:${i.detail ?? ''}`)).toEqual([
      'Blocked click / typing:Look Only mode',
      'Checked open tabs:',
      'Switched protection mode:Look Only mode on',
      'Blocked page script:Look Only mode',
      'Paused all AI tools:All AI paused',
      'Switched protection mode:Auto (Safe) mode on',
    ]);

    // Backward-compatibility: legacy "Safe Assist mode on" and "mode=safe_assist" humanize to "Auto (Safe) mode on".
    expect(
      formatActivityItem({
        timestamp: '2026-06-01T12:00:05Z',
        badge: 'Protected',
        badge_kind: 'protected',
        action: 'Switched protection mode',
        detail: 'mode=safe_assist',
      }).detail
    ).toBe('Auto (Safe) mode on');
    expect(
      formatActivityItem({
        timestamp: '2026-06-01T12:00:05Z',
        badge: 'Protected',
        badge_kind: 'protected',
        action: 'Switched protection mode',
        detail: 'Safe Assist mode on',
      }).detail
    ).toBe('Auto (Safe) mode on');

    // 3-state Chrome & non-Chrome remote debugging chip formatting
    expect(formatDetectedBrowserName('brave')).toBe('Brave');
    expect(formatDetectedBrowserName('edge')).toBe('Edge');
    expect(formatDetectedBrowserName('arc')).toBe('Arc');
    expect(formatDetectedBrowserName('chromium')).toBe('Chromium');
    expect(formatDetectedBrowserName('')).toBe('Chrome');
    expect(formatChromeDebugStatusView({ state: 'ready', port: 9222, browser: 'chrome' })).toEqual({
      tone: 'ready',
      label: 'Chrome debugging ready · port 9222',
      showCopyButton: false,
    });
    expect(formatChromeDebugStatusView({ state: 'ready', port: 12345, browser: 'brave' })).toEqual({
      tone: 'ready',
      label: 'Brave debugging ready · port 12345',
      showCopyButton: false,
    });
    expect(formatChromeDebugStatusView({ state: 'ready', port: 9222, browser: 'edge' })).toEqual({
      tone: 'ready',
      label: 'Edge debugging ready · port 9222',
      showCopyButton: false,
    });
    expect(formatChromeDebugStatusView({ state: 'debugging_off', browser: 'brave' })).toEqual({
      tone: 'warn',
      label: 'Brave debugging is off',
      showCopyButton: true,
    });
    expect(formatChromeDebugStatusView({ state: 'debugging_off' })).toEqual({
      tone: 'warn',
      label: 'Chrome debugging is off',
      showCopyButton: true,
    });
    expect(formatChromeDebugStatusView({ state: 'chrome_not_running' })).toEqual({
      tone: 'neutral',
      label: 'Open Chrome first',
      showCopyButton: false,
    });
    expect(
      formatChromeDebugStatusView(
        { state: 'debugging_off' },
        { running: true, locked: false, upstream_connected: true }
      )
    ).toEqual({
      tone: 'ready',
      label: 'Connected & guarding',
      showCopyButton: false,
    });

    // 3. Long burst of 30 consecutive mode switches before real AI activity never pushes real events past the 25-row cap.
    const longBurst = [
      ...Array.from({ length: 30 }, (_, idx) =>
        modeSwitch(idx % 2 === 0 ? 'Ask on Risky mode on' : 'Look Only mode on', `2026-06-01T12:01:${String(59 - idx).padStart(2, '0')}Z`)
      ),
      blocked('Blocked cookie read', 'mail.google.com', '2026-06-01T12:00:10Z'),
      allowed('Checked open tabs', '2026-06-01T12:00:09Z'),
    ];
    const collapsedBurst = collapseActivityItems(longBurst, 25);
    expect(collapsedBurst).toHaveLength(3);
    expect(collapsedBurst[0].action).toBe('Switched protection mode');
    expect(collapsedBurst[1].action).toBe('Blocked cookie read');
    expect(collapsedBurst[2].action).toBe('Checked open tabs');

    // 4. Raw control_mode / control_readonly fallback names are both recognized for collapsing and humanized cleanly.
    const rawControl = {
      timestamp: '2026-06-01T12:00:05Z',
      badge: 'Protected',
      badge_kind: 'protected',
      action: 'control_mode',
      detail: 'mode=ask_risky',
    };
    expect(isProtectionModeSwitchActivity(rawControl)).toBe(true);
    expect(
      isProtectionModeSwitchActivity({
        timestamp: '2026-06-01T12:00:05Z',
        badge: 'Blocked',
        badge_kind: 'blocked',
        action: 'Switched protection mode',
      })
    ).toBe(false);
    expect(formatActivityItem(rawControl).headline).toBe('Switched protection mode');
    expect(formatActivityItem(rawControl).detail).toBe('Ask on Risky mode on');
  });

  it('clearly distinguishes Gemini CLI auto-connect from guided harness setup and preserves valid custom loopback listeners', () => {
    expect(resolveToolDisplayLabel('gemini', 'Gemini')).toBe('Gemini CLI');
    expect(resolveToolDisplayLabel('gemini', '')).toBe('Gemini CLI');
    expect(resolveToolDisplayLabel('claude', 'Claude')).toBe('Claude');

    const geminiDrawer = formatToolSetupDrawerView({
      tool: 'gemini',
      label: 'Gemini',
      config: '{"mcpServers":{"chrome-devtools":{}}}',
      config_path: '~/.gemini/settings.json',
    });
    expect(geminiDrawer.label).toBe('Gemini CLI');
    expect(geminiDrawer.badgeText).toBe('✓ Copied for Gemini CLI');

    const geminiAction = formatToolDrawerActionView(
      geminiDrawer,
      {
        tool: 'gemini',
        label: 'Gemini',
        state: 'not_configured',
        auto_connect_supported: true,
        config_path: '~/.gemini/settings.json',
        restart_hint: 'Restart Gemini CLI to activate.',
      },
      false,
      null,
      'http://127.0.0.1:9333'
    );
    expect(geminiAction.autoConnectLabel).toBe('Auto-Connect Gemini CLI');
    expect(geminiAction.noviceHeadline).toBe('Connect Gemini CLI in 1 click');
    expect(geminiAction.expandExpertByDefault).toBe(false);
    expect(geminiAction.showVerifyPrompt).toBe(false);
    expect(geminiAction.guidanceText).toContain('Gemini CLI');
    expect(geminiAction.guidanceText).not.toContain('~/.gemini/settings.json');
    expect(geminiAction.secondaryNote).toContain('Setup in AI Tools');
    expect(geminiAction.secondaryNote).not.toContain('Orca Bot Tools');
    expect(geminiAction.secondaryNote).toContain('--browserUrl http://127.0.0.1:9333');

    const geminiConfigured = formatToolDrawerActionView(
      geminiDrawer,
      {
        tool: 'gemini',
        label: 'Gemini',
        state: 'configured',
        auto_connect_supported: true,
        config_path: '~/.gemini/settings.json',
        restart_hint: 'Restart Gemini CLI to activate.',
      },
      false,
      null,
      'http://127.0.0.2:9444/t/<YOUR_TOKEN>'
    );
    expect(geminiConfigured.autoConnectLabel).toBe('Reconnect Gemini CLI');
    expect(geminiConfigured.noviceHeadline).toBe('✓ Gemini CLI is ready');
    expect(geminiConfigured.showVerifyPrompt).toBe(true);
    expect(geminiConfigured.verifyPrompt).toBe(DEFAULT_VERIFY_PROMPT);
    expect(geminiConfigured.expandExpertByDefault).toBe(false);
    expect(geminiConfigured.guidanceText).toContain('Gemini CLI');
    expect(geminiConfigured.secondaryNote).toContain('--browserUrl http://127.0.0.2:9444/t/<YOUR_TOKEN>');

    // Uncertain / untrusted proxyURL omits concrete endpoint instead of fabricating 127.0.0.1:9333!
    const geminiUncertain = formatToolDrawerActionView(
      geminiDrawer,
      {
        tool: 'gemini',
        label: 'Gemini',
        state: 'not_configured',
        auto_connect_supported: true,
        config_path: '~/.gemini/settings.json',
      },
      false,
      null,
      'http://evil.example.com:9333'
    );
    expect(geminiUncertain.secondaryNote).toContain('Setup in AI Tools');
    expect(geminiUncertain.secondaryNote).toContain('copied --browserUrl');
    expect(geminiUncertain.secondaryNote).not.toContain('127.0.0.1:9333');

    const otherDrawer = formatToolSetupDrawerView({
      tool: 'other',
      label: 'Other',
      config: '{"mcpServers":{"chrome-devtools":{}}}',
    });
    const otherAction = formatToolDrawerActionView(otherDrawer, null, false, null, 'http://127.0.0.1:80');
    expect(otherAction.showAutoConnect).toBe(false);
    expect(otherAction.guidanceText).toContain('your MCP client');
    expect(otherAction.guidanceText).toContain('--browserUrl http://127.0.0.1:80');
    expect(otherAction.secondaryNote).toBe('');

    const otherUncertain = formatToolDrawerActionView(otherDrawer, null, false, null, '');
    expect(otherUncertain.guidanceText).toContain('copied --browserUrl');
    expect(otherUncertain.guidanceText).not.toContain('127.0.0.1:9333');

    // Hint URL sanitizer preserves all Go-accepted loopback listeners (127.0.0.0/8, localhost, [::1], port 80)
    // and returns "" (never fabricating a default listener) on invalid or untrusted inputs.
    expect(sanitizeHintProxyURL('http://127.0.0.1:9444')).toBe('http://127.0.0.1:9444');
    expect(sanitizeHintProxyURL('http://127.0.0.2:9444/t/<YOUR_TOKEN>')).toBe(
      'http://127.0.0.2:9444/t/<YOUR_TOKEN>'
    );
    expect(sanitizeHintProxyURL('http://127.0.0.1:80')).toBe('http://127.0.0.1:80');
    expect(sanitizeHintProxyURL('http://localhost:80/t/<YOUR_TOKEN>')).toBe(
      'http://localhost:80/t/<YOUR_TOKEN>'
    );
    expect(sanitizeHintProxyURL('http://[::1]:9444')).toBe('http://[::1]:9444');
    expect(sanitizeHintProxyURL('http://[::1]:80')).toBe('http://[::1]:80');
    expect(sanitizeHintProxyURL('http://127.0.0.1:9333/t/<YOUR_TOKEN>')).toBe(
      'http://127.0.0.1:9333/t/<YOUR_TOKEN>'
    );

    expect(sanitizeHintProxyURL('')).toBe('');
    expect(sanitizeHintProxyURL('http://127.0.0.1')).toBe('');
    expect(sanitizeHintProxyURL('http://127.1:9333')).toBe('');
    expect(sanitizeHintProxyURL('http://[::ffff:127.0.0.1]:9333')).toBe('');
    expect(sanitizeHintProxyURL('http://127.0.0.1:9333/t/REAL_SECRET_TOKEN')).toBe('');
    expect(sanitizeHintProxyURL('http://evil.example.com:9333')).toBe('');
    expect(sanitizeHintProxyURL('http://user:pass@127.0.0.1:9333')).toBe('');
    expect(sanitizeHintProxyURL('https://127.0.0.1:9333?token=abc')).toBe('');

    // README uses the live Antigravity config path and distinguishes JSON paste vs Orca Settings.
    const readme = readFileSync(resolve(process.cwd(), '../../README.md'), 'utf8');
    expect(readme).toContain('~/.gemini/config/mcp_config.json');
    expect(readme).not.toContain('~/.gemini/antigravity/mcp_config.json');
    expect(readme).toContain('Orca Settings');

    // Header summary displays "Gemini CLI" when configured.
    const headerSummary = formatToolHeaderSummary(
      {
        listen_addr: '127.0.0.1:9333',
        proxy_url: 'http://127.0.0.1:9333',
        require_token: false,
        active_clients: 0,
        configured_count: 1,
        tools: [
          {
            tool: 'gemini',
            label: 'Gemini',
            state: 'configured',
            auto_connect_supported: true,
            config_path: '~/.gemini/settings.json',
          },
        ],
      },
      makeSnapshot({ running: true, upstream_connected: true })
    );
    expect(headerSummary.hintText).toContain('Gemini CLI');
  });

  it('expires hung Test guard runs and invalidates in-flight runs across disconnect/reconnect without clobbering newer runs', () => {
    let scheduledFn: (() => void) | null = null;
    let clearedCount = 0;
    const ctrl = createTestGuardRunController(5000, {
      setTimeout: (fn) => {
        scheduledFn = fn;
        return 1;
      },
      clearTimeout: () => {
        clearedCount += 1;
        scheduledFn = null;
      },
    });

    const keyA = getGuardTestSessionKey(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        locked: false,
        instance_id: 'inst_A',
        listen_addr: '127.0.0.1:9333',
      })
    );
    const keyB = getGuardTestSessionKey(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        locked: false,
        instance_id: 'inst_B',
        listen_addr: '127.0.0.1:9333',
      })
    );
    expect(keyA).not.toBe('');
    expect(keyB).not.toBe('');
    expect(keyA).not.toBe(keyB);
    expect(getGuardTestSessionKey(makeSnapshot({ running: false }))).toBe('');
    expect(getGuardTestSessionKey(makeSnapshot({ running: true, locked: true, upstream_connected: true }))).toBe('');

    // 1. Timeout expires hung run and invalidates late settlement.
    let timedOutGen = 0;
    const run1 = ctrl.start(keyA, (g) => {
      timedOutGen = g;
    });
    expect(run1).not.toBeNull();
    expect(ctrl.isBusy()).toBe(true);
    expect(ctrl.start(keyA, () => {})).toBeNull();
    expect(scheduledFn).not.toBeNull();
    scheduledFn!();
    expect(timedOutGen).toBe(run1!.gen);
    expect(ctrl.isBusy()).toBe(false);
    expect(ctrl.isActive(run1!.gen, keyA)).toBe(false);

    // 2. Reconnect to B invalidates A's pending run; starting run on B cannot be clobbered by A's late finish().
    const runA = ctrl.start(keyA, () => {});
    expect(runA).not.toBeNull();
    expect(ctrl.syncSession(keyA)).toBe(false);
    expect(ctrl.syncSession(keyB)).toBe(true);
    expect(ctrl.isBusy()).toBe(false);
    expect(ctrl.isActive(runA!.gen, keyB)).toBe(false);
    expect(clearedCount).toBeGreaterThanOrEqual(1);

    const runB = ctrl.start(keyB, () => {});
    expect(runB).not.toBeNull();
    expect(ctrl.isBusy()).toBe(true);
    // Late cleanup from runA must be a no-op and leave runB active!
    expect(ctrl.finish(runA!.gen)).toBe(false);
    expect(ctrl.isBusy()).toBe(true);
    expect(ctrl.isActive(runB!.gen, keyB)).toBe(true);
    expect(ctrl.finish(runB!.gen)).toBe(true);
    expect(ctrl.isBusy()).toBe(false);
  });

  it('validates loopback browser targets, formats connected target badges, and formats custom-port readiness chips', () => {
    // 1. Custom port input validation (strictly 1..65535 integers; reject remote hosts/strings/out-of-range).
    expect(parseCustomPortInput('9222')).toBe(9222);
    expect(parseCustomPortInput('1')).toBe(1);
    expect(parseCustomPortInput('65535')).toBe(65535);
    expect(parseCustomPortInput('0')).toBeNull();
    expect(parseCustomPortInput('09222')).toBeNull();
    expect(parseCustomPortInput('65536')).toBeNull();
    expect(parseCustomPortInput('123456')).toBeNull();
    expect(parseCustomPortInput('-1')).toBeNull();
    expect(parseCustomPortInput('1e3')).toBeNull();
    expect(parseCustomPortInput('127.0.0.1:4444')).toBeNull();
    expect(parseCustomPortInput('127.0.0.1:9222')).toBeNull();
    expect(parseCustomPortInput('evil.example.com')).toBeNull();
    expect(parseCustomPortInput('')).toBeNull();
    const indexHtmlSrc = readFileSync(resolve(process.cwd(), 'index.html'), 'utf8');
    expect(indexHtmlSrc).not.toMatch(/id="custom-port-input"[^>]*maxlength=/i);

    // 2. Stored target persistence parsing with safe fallbacks.
    expect(parseStoredBrowserTarget(null)).toEqual({ browser: 'auto', customPort: 9222 });
    expect(parseStoredBrowserTarget('not-json')).toEqual({ browser: 'auto', customPort: 9222 });
    expect(parseStoredBrowserTarget('{"browser":"brave","customPort":9223}')).toEqual({
      browser: 'brave',
      customPort: 9223,
    });
    expect(parseStoredBrowserTarget('{"browser":"custom","customPort":9229}')).toEqual({
      browser: 'custom',
      customPort: 9229,
    });
    expect(parseStoredBrowserTarget('{"browser":"firefox","customPort":99999}')).toEqual({
      browser: 'auto',
      customPort: 9222,
    });
    expect(normalizeBrowserTarget({ browser: 'EDGE', custom_port: '9224' })).toEqual({
      browser: 'edge',
      customPort: 9224,
    });

    // 3. Connected target badge formatting (omits Default/empty/email profile, shows clean profile before port with structured segments).
    expect(
      formatConnectedTargetBadge(
        makeSnapshot({
          running: true,
          upstream_connected: true,
          connected_browser: 'Brave',
          connected_port: 9223,
          connected_profile: 'Work',
        })
      )
    ).toEqual({
      tone: 'ready',
      label: 'Brave · Work · port 9223',
      segments: { prefix: 'Brave', profile: 'Work', suffix: 'port 9223' },
    });
    expect(
      formatConnectedTargetBadge(
        makeSnapshot({
          running: true,
          upstream_connected: true,
          connected_browser: 'Chrome',
          connected_port: 9222,
          connected_profile: 'Default',
        })
      )
    ).toEqual({ tone: 'ready', label: 'Chrome · port 9222' });
    expect(
      formatConnectedTargetBadge(
        makeSnapshot({
          running: true,
          upstream_connected: true,
          locked: true,
          connected_browser: 'Edge',
          connected_port: 9224,
        })
      )
    ).toEqual({ tone: 'paused', label: 'Edge · port 9224' });
    expect(formatConnectedTargetBadge(makeSnapshot({ running: false }))).toBeNull();

    // 4. Dynamic hero titles for connected browser and disconnected target selector.
    expect(
      formatStatusView(
        makeSnapshot({
          mode: 'running',
          running: true,
          upstream_connected: true,
          browser: 'Chrome',
          connected_browser: 'Brave',
          active_clients: 0,
        })
      ).title
    ).toBe('Guarding Brave · Ready for AI tools');
    expect(formatStatusView(makeSnapshot({ running: false }), { browser: 'brave', customPort: 9222 }).title).toBe(
      'Ready to guard Brave'
    );
    expect(formatStatusView(makeSnapshot({ running: false }), { browser: 'custom', customPort: 9223 }).title).toBe(
      'Ready to guard port 9223'
    );
    // P2 R2 regression: Auto-detect with ready Edge / Brave / neutral probe never contradicts chip with "Ready to guard Chrome".
    expect(
      formatStatusView(
        makeSnapshot({ running: false }),
        { browser: 'auto', customPort: 9222 },
        { state: 'ready', port: 9555, browser: 'edge' }
      ).title
    ).toBe('Ready to guard Edge');
    expect(
      formatStatusView(
        makeSnapshot({ running: false }),
        { browser: 'auto', customPort: 9222 },
        { state: 'ready', port: 9222, browser: 'browser' }
      ).title
    ).toBe('Ready to guard your browser');
    expect(
      formatStatusView(
        makeSnapshot({ mode: 'starting', running: false, browser: '' }),
        { browser: 'brave', customPort: 9222 }
      ).title
    ).toBe('Connecting to Brave…');
    expect(
      formatStatusView(
        makeSnapshot({ mode: 'starting', running: false, browser: '' }),
        { browser: 'auto', customPort: 9222 }
      ).title
    ).toBe('Connecting to your browser…');
    expect(
      formatToolHeaderSummary(
        {
          listen_addr: '127.0.0.1:9333',
          proxy_url: 'http://127.0.0.1:9333',
          require_token: false,
          active_clients: 0,
          configured_count: 0,
          tools: [],
        },
        { running: true, locked: false, upstream_connected: true, active_clients: 0, connected_browser: 'Brave' }
      ).hintText
    ).toBe('Brave is guarded — pick your AI tool above for 1-click setup.');
    expect(formatActivityFooterView(makeSnapshot({ running: false })).statusText).toBe(
      'Connect your browser to start guard'
    );

    // 5. Custom port & explicit browser probe status chips.
    expect(
      formatChromeDebugStatusView({ state: 'ready', port: 9223, browser: 'custom', source: 'custom-port' })
    ).toEqual({
      tone: 'ready',
      label: 'Port 9223 debugging ready',
      showCopyButton: false,
    });
    expect(
      formatChromeDebugStatusView({ state: 'debugging_off', port: 9223, browser: 'custom', source: 'custom-port' })
    ).toEqual({
      tone: 'warn',
      label: 'Port 9223 not listening',
      showCopyButton: false,
    });
    expect(formatChromeDebugStatusView({ state: 'chrome_not_running', browser: 'brave' })).toEqual({
      tone: 'neutral',
      label: 'Open Brave first',
      showCopyButton: false,
    });
  });

  it('PR #24: formats privacy-safe profile names, live visible/hidden tab counts, and AA dark setup hint contrast', () => {
    // 1. Privacy-safe profile display name sanitization (rejects @, compatibility @, C0/C1 controls, bidi format chars, separators before trim, paths, generic names, caps at 32 chars).
    expect(sanitizeProfileDisplayName('Taylor')).toBe('Taylor');
    expect(sanitizeProfileDisplayName('  Work  ')).toBe('Work');
    expect(sanitizeProfileDisplayName('user@example.invalid')).toBe('');
    expect(sanitizeProfileDisplayName('user\uff20example.invalid')).toBe('');
    expect(sanitizeProfileDisplayName('user\ufe6bexample.invalid')).toBe('');
    expect(sanitizeProfileDisplayName('Rob\u009bert')).toBe('');
    expect(sanitizeProfileDisplayName('\u009bTaylor')).toBe('');
    expect(sanitizeProfileDisplayName('Taylor\u202e2229')).toBe('');
    expect(sanitizeProfileDisplayName('\u2066Taylor\u2069')).toBe('');
    expect(sanitizeProfileDisplayName('Rob\u200dert')).toBe('');
    expect(sanitizeProfileDisplayName('Rob\u2028ert')).toBe('');
    expect(sanitizeProfileDisplayName('Rob\u2029ert')).toBe('');
    expect(sanitizeProfileDisplayName('\nTaylor')).toBe('');
    expect(sanitizeProfileDisplayName('Taylor\t')).toBe('');
    expect(sanitizeProfileDisplayName('Person 1')).toBe('');
    expect(sanitizeProfileDisplayName('Default')).toBe('');
    expect(sanitizeProfileDisplayName('Guest')).toBe('');
    expect(sanitizeProfileDisplayName('System Profile')).toBe('');
    expect(sanitizeProfileDisplayName('/home/alice/Chrome')).toBe('');
    expect(sanitizeProfileDisplayName('Bad\nName')).toBe('');
    expect(sanitizeProfileDisplayName('A'.repeat(45))).toHaveLength(32);

    // 2. Hero badge & ready chip formatting with structured segments vs email/generic fallback.
    expect(
      formatConnectedTargetBadge(
        makeSnapshot({
          running: true,
          upstream_connected: true,
          connected_browser: 'Chrome',
          connected_port: 9222,
          connected_profile: 'Taylor',
        })
      )
    ).toEqual({
      tone: 'ready',
      label: 'Chrome · Taylor · port 9222',
      segments: { prefix: 'Chrome', profile: 'Taylor', suffix: 'port 9222' },
    });
    expect(
      formatConnectedTargetBadge(
        makeSnapshot({
          running: true,
          upstream_connected: true,
          connected_browser: 'Chrome',
          connected_port: 9222,
          connected_profile: 'person@example.invalid',
        })
      )
    ).toEqual({ tone: 'ready', label: 'Chrome · port 9222' });
    expect(
      formatChromeDebugStatusView({
        state: 'ready',
        port: 9222,
        browser: 'chrome',
        profile_name: 'Taylor',
      })
    ).toEqual({
      tone: 'ready',
      label: 'Chrome ready · Taylor · port 9222',
      showCopyButton: false,
      segments: { prefix: 'Chrome ready', profile: 'Taylor', suffix: 'port 9222' },
    });
    expect(
      formatChromeDebugStatusView({
        state: 'ready',
        port: 9222,
        browser: 'chrome',
        profile_name: 'person@example.invalid',
      })
    ).toEqual({
      tone: 'ready',
      label: 'Chrome debugging ready · port 9222',
      showCopyButton: false,
    });

    // 3. Connected Hero card live visible & hidden sensitive tab counts (including absent vs explicit 0/0).
    const absentExternal = formatStatusView(
      makeSnapshot({
        mode: 'external_cli',
        managed_by_cli: true,
        running: true,
        upstream_connected: true,
        browser: 'Chrome',
        connected_browser: 'Chrome',
        visible_tabs: undefined,
        hidden_tabs: undefined,
      })
    );
    expect(absentExternal.subtitle).toBe('Ready for AI tools · Protected sites stay hidden under your external CLI rules.');
    expect(absentExternal.subtitle).not.toContain('0 tabs visible');

    const nullTabCounts = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        browser: 'Chrome',
        connected_browser: 'Chrome',
        visible_tabs: null,
        hidden_tabs: null,
      })
    );
    expect(nullTabCounts.subtitle).toBe('One approved session · Banking, mail, and login tabs stay hidden.');

    const explicitZeroZero = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        browser: 'Chrome',
        connected_browser: 'Chrome',
        visible_tabs: 0,
        hidden_tabs: 0,
      })
    );
    expect(explicitZeroZero.subtitle).toBe('0 tabs visible · Banking, mail, and login tabs stay hidden.');
    const withHidden = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        browser: 'Chrome',
        connected_browser: 'Chrome',
        visible_tabs: 12,
        hidden_tabs: 2,
      })
    );
    expect(withHidden.subtitle).toBe('12 tabs visible · 2 sensitive tabs hidden');
    expect(withHidden.subtitleEmphasis).toEqual({
      prefix: '12 tabs visible · ',
      highlight: '2 sensitive tabs hidden',
    });

    const singular = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        browser: 'Chrome',
        connected_browser: 'Chrome',
        visible_tabs: 1,
        hidden_tabs: 1,
      })
    );
    expect(singular.subtitle).toBe('1 tab visible · 1 sensitive tab hidden');
    expect(singular.subtitleEmphasis).toEqual({
      prefix: '1 tab visible · ',
      highlight: '1 sensitive tab hidden',
    });

    const zeroHidden = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        browser: 'Chrome',
        connected_browser: 'Chrome',
        visible_tabs: 12,
        hidden_tabs: 0,
      })
    );
    expect(zeroHidden.subtitle).toBe('12 tabs visible · Banking, mail, and login tabs stay hidden.');
    expect(zeroHidden.subtitleEmphasis).toBeUndefined();

    // 4. Dark-mode setup hint contrast token meets WCAG AA (>= 4.5:1) against dark card surface #181e27.
    const css = readFileSync(resolve(__dirname, 'style.css'), 'utf8');
    const darkBlockMatch = css.match(/:root\[data-theme='dark'\]\s*\{([\s\S]*?)\n\}/);
    expect(darkBlockMatch).not.toBeNull();
    const darkBlock = darkBlockMatch?.[1] ?? '';
    const surfaceHex = darkBlock.match(/--surface:\s*(#[0-9a-fA-F]{6})/)?.[1] ?? '';
    const hintHex = darkBlock.match(/--setup-hint-text:\s*(#[0-9a-fA-F]{6})/)?.[1] ?? '';
    expect(surfaceHex).toBe('#181e27');
    expect(hintHex).toMatch(/^#[0-9a-fA-F]{6}$/);
    const parseLum = (hex: string) => {
      const channels = [hex.slice(1, 3), hex.slice(3, 5), hex.slice(5, 7)].map((c) => {
        const s = parseInt(c, 16) / 255;
        return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
      });
      return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
    };
    const l1 = Math.max(parseLum(hintHex), parseLum(surfaceHex));
    const l2 = Math.min(parseLum(hintHex), parseLum(surfaceHex));
    const contrastRatio = (l1 + 0.05) / (l2 + 0.05);
    expect(contrastRatio).toBeGreaterThanOrEqual(4.5);
  });

  it('PR #25: separates built-in vs custom blocked sites and formats policy edit copy cleanly', () => {
    const splitView = formatBlockedSitesDialogView(
      makeSnapshot({
        blocked_sites: ['accounts.google.com', 'mail.google.com', 'x.com', '*.internal.company.com'],
        builtin_blocked_sites: ['accounts.google.com', 'mail.google.com'],
        custom_blocked_sites: ['*.internal.company.com', 'x.com'],
        blocked_sites_count: 4,
      })
    );
    expect(splitView.canEdit).toBe(true);
    expect(splitView.isUnknown).toBe(false);
    expect(splitView.builtInSites).toEqual(['accounts.google.com', 'mail.google.com']);
    expect(splitView.customSites).toEqual(['*.internal.company.com', 'x.com']);
    expect(splitView.emptyNote).toBe('');
    expect(splitView.note).toContain('Changes save to your local policy and apply immediately.');
    assertNoJargon(splitView.note);

    const extUnknown = formatBlockedSitesDialogView(
      makeSnapshot({
        managed_by_cli: true,
        blocked_sites: [],
        blocked_sites_count: 0,
        blocked_sites_unknown: true,
      })
    );
    expect(extUnknown.canEdit).toBe(false);
    expect(extUnknown.builtInSites).toEqual([]);
    expect(extUnknown.customSites).toEqual([]);

    const extSeparatePolicy = formatBlockedSitesDialogView(
      makeSnapshot({
        managed_by_cli: true,
        blocked_sites: ['mail.google.com'],
        builtin_blocked_sites: ['mail.google.com'],
        custom_blocked_sites: [],
        blocked_sites_count: 1,
        blocked_sites_editable: false,
        blocked_sites_edit_note: 'Your running external CLI uses a separate policy file.',
      })
    );
    expect(extSeparatePolicy.canEdit).toBe(false);
    expect(extSeparatePolicy.note).toContain('separate policy file');

    const addedAct = formatActivityItem({
      timestamp: '2026-06-01T12:04:55Z',
      badge: 'Protected',
      badge_kind: 'protected',
      action: 'Updated protection rules',
      domain: 'x.com',
      detail: 'added custom blocked site',
    });
    expect(addedAct.detail).toBe('Hidden site from AI');
    const removedAct = formatActivityItem({
      timestamp: '2026-06-01T12:04:56Z',
      badge: 'Protected',
      badge_kind: 'protected',
      action: 'Updated protection rules',
      domain: 'x.com',
      detail: 'removed custom blocked site',
    });
    expect(removedAct.detail).toBe('Removed custom hidden site');
  });

  it('PR #26: formats clickable visible tabs trigger, sanitizes bidi/control chars, and gates Show window cleanly', () => {
    expect(sanitizeVisibleTabDisplay('PR #26 \u202eSpoof\u2066\x00\x1b\u2028Line2')).toBe('PR #26 Spoof Line2');
    expect(sanitizeVisibleTabDisplay('a'.repeat(140), 20)).toBe(`${'a'.repeat(19)}…`);

    const status = formatStatusView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        browser: 'Chrome',
        connected_browser: 'Chrome',
        visible_tabs: 7,
        hidden_tabs: 2,
      })
    );
    expect(status.visibleTabsTrigger).toEqual({
      label: '7 tabs visible',
      count: 7,
      separator: ' · ',
      tailHighlight: '2 sensitive tabs hidden',
    });

    const dialogView = formatVisibleTabsDialogView(
      makeSnapshot({
        mode: 'running',
        running: true,
        upstream_connected: true,
        browser: 'Chrome',
        connected_browser: 'Chrome',
        visible_tabs: 52,
        hidden_tabs: 3,
        visible_tabs_available: true,
        visible_tabs_list: [
          { host: 'github.com', title: 'PR #26 \u202eSafe Title\x00' },
          { host: 'about:blank', title: '' },
        ],
      })
    );
    expect(dialogView.countPillText).toBe('52 visible');
    expect(dialogView.items).toEqual([
      { host: 'github.com', title: 'PR #26 Safe Title' },
      { host: 'about:blank', title: 'Untitled tab' },
    ]);
    expect(dialogView.truncatedNote).toBe('Showing 2 of 52 visible tabs.');
    expect(dialogView.hiddenSummaryText).toBe('3 sensitive tabs hidden by Blocked sites');
    expect(dialogView.hiddenTone).toBe('protected');
    expect(dialogView.focusControl.visible).toBe(true);
    expect(dialogView.focusControl.enabled).toBe(true);

    // Show window is disabled when 0 visible tabs, when external CLI, or when disconnected.
    const zeroTabsFocus = formatFocusWindowControl(
      makeSnapshot({ running: true, upstream_connected: true, visible_tabs: 0, hidden_tabs: 2 })
    );
    expect(zeroTabsFocus.visible).toBe(true);
    expect(zeroTabsFocus.enabled).toBe(false);

    const extFocus = formatFocusWindowControl(
      makeSnapshot({ running: true, upstream_connected: true, managed_by_cli: true, visible_tabs: 4, hidden_tabs: 1 })
    );
    expect(extFocus.visible).toBe(true);
    expect(extFocus.enabled).toBe(false);
    expect(extFocus.tooltip).toContain('BrowserLeash Desktop');

    const stoppedFocus = formatFocusWindowControl(makeSnapshot({ running: false }));
    expect(stoppedFocus.visible).toBe(false);
    expect(stoppedFocus.enabled).toBe(false);
  });

  it('PR #27: formats temporary full access countdown, hero warning tone, activity rows, and Novice/Expert drawer states cleanly', () => {
    expect(formatFullAccessCountdown(892)).toBe('14:52');
    expect(formatFullAccessCountdown(9)).toBe('00:09');
    expect(formatFullAccessCountdown(-5)).toBe('00:00');

    const nowMs = Date.parse('2026-06-01T12:00:00.000Z');
    const activeSnap = makeSnapshot({
      mode: 'running',
      running: true,
      upstream_connected: true,
      browser: 'Chrome',
      visible_tabs: 4,
      hidden_tabs: 0,
      full_access: {
        active: true,
        expires_at: '2026-06-01T12:14:52.000Z',
        remaining_seconds: 892,
        duration_minutes: 15,
        previous_mode: 'ask_risky',
      },
    });
    const faView = formatFullAccessView(activeSnap, nowMs, true);
    expect(faView.active).toBe(true);
    expect(faView.remainingSeconds).toBe(892);
    expect(faView.countdownText).toBe('14:52');
    expect(faView.bannerLabel).toBe('Full Access · 14:52 left');
    expect(faView.canEnable).toBe(true);
    assertNoJargon(faView.bannerLabel);

    // Expired timestamp fails closed to inactive even if active=true on a stale snapshot.
    const expiredView = formatFullAccessView(activeSnap, Date.parse('2026-06-01T12:15:05.000Z'), true);
    expect(expiredView.active).toBe(false);
    expect(expiredView.remainingSeconds).toBe(0);

    // Locked / paused snapshot disables full access view cleanly.
    const pausedView = formatFullAccessView({ ...activeSnap, locked: true }, nowMs, true);
    expect(pausedView.active).toBe(false);
    expect(pausedView.canEnable).toBe(false);

    // Hero switches to amber warning tone during active temporary full access.
    const faHero = formatStatusView({
      ...activeSnap,
      full_access: {
        active: true,
        expires_at: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
        remaining_seconds: 600,
      },
    });
    expect(faHero.cardTone).toBe('warn');
    expect(faHero.title).toContain('Full Access');
    expect(faHero.subtitle).toContain('Temporary full access active');
    assertNoJargon(faHero.title);
    assertNoJargon(faHero.subtitle);

    // Finding #7: Activity footer disables Test guard with honest explanation while Temporary Full Access is active.
    const faFooter = formatActivityFooterView({
      ...activeSnap,
      full_access: {
        active: true,
        expires_at: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
        remaining_seconds: 600,
      },
    });
    expect(faFooter.canTestGuard).toBe(false);
    expect(faFooter.testButtonTooltip).toContain('Temporary Full Access is active');
    expect(faFooter.statusText).toContain('Full Access active');

    // Activity humanization for Temporary Full Access events.
    const enableRow = formatActivityItem(
      {
        timestamp: '2026-06-01T12:00:00.000Z',
        badge: 'Protected',
        badge_kind: 'protected',
        action: 'control_full_access_enable',
        detail: 'Temporary full access active',
      },
      nowMs
    );
    expect(enableRow.headline).toBe('Temporary full access enabled');
    expect(enableRow.detail).toBe('Temporary full access active');

    const expiredRow = formatActivityItem(
      {
        timestamp: '2026-06-01T12:00:00.000Z',
        badge: 'Protected',
        badge_kind: 'protected',
        action: 'control_full_access_expired',
        detail: 'full_access_expired',
      },
      nowMs
    );
    expect(expiredRow.headline).toBe('Temporary full access expired');
    expect(expiredRow.detail).toBe('Restored safe mode automatically');

    const endedRow = formatActivityItem(
      {
        timestamp: '2026-06-01T12:00:00.000Z',
        badge: 'Protected',
        badge_kind: 'protected',
        action: 'control_full_access_disable',
        detail: 'full_access_ended',
      },
      nowMs
    );
    expect(endedRow.headline).toBe('Temporary full access ended');
    expect(endedRow.detail).toBe('Ended manually');
    expect(DEFAULT_VERIFY_PROMPT).toBe('What tabs do I have open?');
  });
});

describe('PR #28: Scheme A Calm 3-Tab Utility helpers', () => {
  it('computes honest Activity tab badge (muted 0 when disconnected, urgent count when blocked or pending)', () => {
    expect(formatActivityTabBadge(null)).toEqual({ count: 0, urgent: false, label: '0' });
    expect(
      formatActivityTabBadge(
        makeSnapshot({ running: false, blocked_event_count: 5 })
      )
    ).toEqual({ count: 0, urgent: false, label: '0' });
    // P1-3: running local proxy with disconnected Chrome upstream MUST still report muted 0.
    expect(
      formatActivityTabBadge(
        makeSnapshot({ running: true, upstream_connected: false, blocked_event_count: 3 })
      )
    ).toEqual({ count: 0, urgent: false, label: '0' });
    expect(
      formatActivityTabBadge(
        makeSnapshot({ running: true, upstream_connected: true, blocked_event_count: 0, pending_approvals: [] })
      )
    ).toEqual({ count: 0, urgent: false, label: '0' });
    expect(
      formatActivityTabBadge(
        makeSnapshot({
          running: true,
          upstream_connected: true,
          blocked_event_count: 2,
          pending_approvals: [
            {
              id: 'ap_1',
              action_summary: 'Click or type on page',
              domain: 'example.com',
              created_at: '2026-06-01T12:00:00Z',
              expires_at: '2026-06-01T12:01:00Z',
            },
          ],
        })
      )
    ).toEqual({ count: 3, urgent: true, label: '3' });
    expect(
      formatActivityTabBadge(
        makeSnapshot({ running: true, upstream_connected: true, blocked_event_count: 140 })
      )
    ).toEqual({ count: 140, urgent: true, label: '99+' });
  });

  it('partitions AI tools into Connected, Detected (Connect button), and Undetected (Expert disclosure)', () => {
    const view = partitionAITools({
      listen_addr: '127.0.0.1:9333',
      proxy_url: 'http://127.0.0.1:9333',
      require_token: false,
      active_clients: 0,
      configured_count: 1,
      detected_count: 3,
      tools: [
        {
          tool: 'gemini',
          label: 'Gemini CLI',
          state: 'configured',
          managed_by_browserleash: true,
          installed: true,
          install_source: 'path',
          auto_connect_supported: true,
          config_path: '~/.gemini/settings.json',
          restart_hint: 'Restart Gemini CLI to activate.',
        },
        {
          tool: 'claude',
          label: 'Claude Code',
          state: 'not_configured',
          installed: true,
          install_source: 'config_dir',
          auto_connect_supported: true,
          config_path: '~/.claude.json',
          restart_hint: 'Restart Claude Code to activate.',
        },
        {
          tool: 'cursor',
          label: 'Cursor',
          state: 'needs_update',
          installed: true,
          install_source: 'app_bundle',
          auto_connect_supported: true,
          config_path: '~/.cursor/mcp.json',
          restart_hint: 'Reload Cursor to activate.',
        },
        {
          tool: 'codex',
          label: 'Codex CLI',
          state: 'not_configured',
          installed: false,
          auto_connect_supported: true,
          config_path: '~/.codex/config.toml',
          restart_hint: 'Restart Codex to activate.',
        },
        {
          tool: 'other',
          label: 'Other',
          state: 'manual_only',
          installed: false,
          auto_connect_supported: false,
          config_path: 'Your MCP client config',
          restart_hint: 'Restart your AI app to activate.',
        },
      ],
    });

    expect(view.headerBadgeText).toBe('1/3 connected');
    expect(view.headerBadgeTone).toBe('green');
    expect(view.visibleTools[0].subtitle).toBe('Routed via BrowserLeash · Protected');
    expect(view.visibleTools[1].subtitle).toBe('Installed on this computer');
    expect(view.helperText).toBe(
      'Quitting BrowserLeash restores configs saved with Connect.'
    );
    expect(view.visibleTools.map((t) => `${t.tool}:${t.tier}`)).toEqual([
      'gemini:connected',
      'claude:detected',
      'cursor:detected',
    ]);
    expect(view.undetectedTools.map((t) => t.tool)).toEqual(catalog.tools.map(t => t.id).filter(id => !['gemini', 'claude', 'cursor'].includes(id)));
    expect(view.proxyURL).toBe('http://127.0.0.1:9333');

    // U5: Observed active session -> header shows active count alongside connected count!
    const liveView = partitionAITools({
      listen_addr: '127.0.0.1:9444',
      proxy_url: 'http://127.0.0.1:9444',
      require_token: false,
      active_clients: 1,
      configured_count: 1,
      detected_count: 3,
      tools: [
        {
          tool: 'gemini',
          label: 'Gemini CLI',
          state: 'configured',
          managed_by_browserleash: true,
          installed: true,
          install_source: 'path',
          auto_connect_supported: true,
          config_path: '~/.gemini/settings.json',
          restart_hint: 'Restart Gemini CLI to activate.',
        },
        {
          tool: 'claude',
          label: 'Claude Code',
          state: 'not_configured',
          installed: true,
          install_source: 'config_dir',
          auto_connect_supported: true,
          config_path: '~/.claude.json',
          restart_hint: 'Restart Claude Code to activate.',
        },
        {
          tool: 'cursor',
          label: 'Cursor',
          state: 'needs_update',
          installed: true,
          install_source: 'app_bundle',
          auto_connect_supported: true,
          config_path: '~/.cursor/mcp.json',
          restart_hint: 'Reload Cursor to activate.',
        },
      ],
    }, undefined, true, 'keep_protected');
    expect(liveView.headerBadgeText).toBe('1 active · 1/3 connected');
    expect(liveView.visibleTools[0].subtitle).toBe('Routed via BrowserLeash · Protected');
    expect(liveView.visibleTools[2].subtitle).toBe('Configured for another port · Update to 9444');
    expect(liveView.helperText).toContain('BrowserLeash (:9444)');
    // U5 R2: Passing liveActiveClients=0 overrides stale ToolStatusesSnapshot.active_clients immediately!
    const droppedView = partitionAITools(
      {
        listen_addr: '127.0.0.1:9333',
        proxy_url: 'http://127.0.0.1:9333',
        require_token: false,
        active_clients: 1,
        configured_count: 1,
        detected_count: 3,
        tools: [
          {
            tool: 'gemini',
            label: 'Gemini CLI',
            state: 'configured',
            managed_by_browserleash: true,
            installed: true,
            install_source: 'path',
            auto_connect_supported: true,
            config_path: '~/.gemini/settings.json',
            restart_hint: 'Restart Gemini CLI to activate.',
          },
        ],
      },
      0
    );
    expect(droppedView.headerBadgeText).toBe('1/1 connected');
    expect(droppedView.activeClients).toBe(0);

    const noneDetected = partitionAITools({
      listen_addr: '127.0.0.1:9333',
      proxy_url: 'http://127.0.0.1:9333',
      require_token: false,
      active_clients: 0,
      configured_count: 0,
      detected_count: 0,
      tools: [
        {
          tool: 'gemini',
          label: 'Gemini CLI',
          state: 'not_configured',
          installed: false,
          auto_connect_supported: true,
          config_path: '~/.gemini/settings.json',
          restart_hint: 'Restart Gemini CLI.',
        },
      ],
    });
    expect(noneDetected.visibleTools).toEqual([]);
    expect(noneDetected.undetectedTools.map((t) => t.tool)).toEqual(catalog.tools.map(t => t.id));
    expect(noneDetected.headerBadgeText).toBe('0 detected');
    expect(noneDetected.headerBadgeTone).toBe('gray');

    // P2-1 (R3): Claude Desktop renders cleanly as its own row for Desktop-only empty JSON,
    // Desktop configured, and CLI + Desktop coexisting.
    const desktopOnlyDetected = partitionAITools({
      listen_addr: '127.0.0.1:9333',
      proxy_url: 'http://127.0.0.1:9333',
      require_token: false,
      active_clients: 0,
      configured_count: 0,
      detected_count: 1,
      tools: [
        {
          tool: 'claude',
          label: 'Claude Code',
          state: 'not_configured',
          installed: false,
          auto_connect_supported: true,
          config_path: '~/.claude.json',
          restart_hint: 'Restart Claude Code to activate.',
        },
        {
          tool: 'claude_desktop',
          label: 'Claude Desktop',
          state: 'not_configured',
          installed: true,
          install_source: 'config_file',
          auto_connect_supported: true,
          config_path: '~/Library/Application Support/Claude/claude_desktop_config.json',
          restart_hint: 'Restart Claude Desktop to activate.',
        },
      ],
    });
    expect(desktopOnlyDetected.visibleTools.map((t) => `${t.tool}:${t.name}:${t.tier}`)).toEqual([
      'claude_desktop:Claude Desktop:detected',
    ]);
    expect(desktopOnlyDetected.undetectedTools.some((t) => t.tool === 'claude')).toBe(true);

    const cliPlusDesktop = partitionAITools({
      listen_addr: '127.0.0.1:9333',
      proxy_url: 'http://127.0.0.1:9333',
      require_token: false,
      active_clients: 0,
      configured_count: 1,
      detected_count: 2,
      tools: [
        {
          tool: 'claude',
          label: 'Claude Code',
          state: 'not_configured',
          installed: true,
          install_source: 'path',
          auto_connect_supported: true,
          config_path: '~/.claude.json',
          restart_hint: 'Restart Claude Code to activate.',
        },
        {
          tool: 'claude_desktop',
          label: 'Claude Desktop',
          state: 'configured',
          managed_by_browserleash: true,
          installed: true,
          install_source: 'config_file',
          auto_connect_supported: true,
          config_path: '~/Library/Application Support/Claude/claude_desktop_config.json',
          restart_hint: 'Restart Claude Desktop to activate.',
        },
      ],
    });
    expect(cliPlusDesktop.visibleTools.map((t) => `${t.tool}:${t.name}:${t.tier}`)).toEqual([
      'claude_desktop:Claude Desktop:connected',
      'claude:Claude Code:detected',
    ]);
  });

  it('formats Rules tab unified Private Sites pill, Full Access inline hints, and plain-English mode copy cleanly', () => {
    expect(formatRulesSitesPill(88, 0, false)).toBe('88 hidden');
    expect(formatRulesSitesPill(88, 2, false)).toBe('88 hidden + 2 custom');
    expect(formatRulesSitesPill(87, 0, false, 1)).toBe('87 hidden · 1 allowed');
    expect(formatRulesSitesPill(87, 2, false, 1)).toBe('87 hidden · 1 allowed + 2 custom');
    expect(formatRulesSitesPill(0, 0, true)).toBe('Active (CLI policy)');
    expect(formatRulesSitesPill(88, 0, false, 0, true)).toBe('88 saved (paused)');
    expect(formatRulesSitesPill(88, 2, false, 0, true)).toBe('88 saved + 2 custom (paused)');
    expect(formatRulesSitesPill(87, 0, false, 1, true)).toBe('87 saved · 1 allowed (paused)');
    expect(formatRulesSitesPill(87, 2, false, 1, true)).toBe('87 saved · 1 allowed + 2 custom (paused)');
    expect(formatRulesSitesPill(0, 0, true, 0, true)).toBe('Paused (CLI policy)');

    expect(formatFullAccessInlineHint(makeSnapshot({ running: false }))).toBe(
      'Connect Chrome on Guard first'
    );
    expect(formatFullAccessInlineHint(makeSnapshot({ running: false }), false)).toBe(
      'Only available for desktop-managed Chrome connections'
    );
    expect(
      formatFullAccessInlineHint(makeSnapshot({ running: true, upstream_connected: true, locked: true }))
    ).toBe('Resume guard on Guard first');
    expect(
      formatFullAccessInlineHint(makeSnapshot({ running: true, upstream_connected: false, locked: false }))
    ).toBe('Waiting for browser connection to resume');
    expect(
      formatFullAccessInlineHint(
        makeSnapshot({ running: true, upstream_connected: true, locked: false, managed_by_cli: true })
      )
    ).toBe('Timed only (5–30 min) · Until quit requires desktop-managed Chrome');
    expect(
      formatFullAccessInlineHint(makeSnapshot({ running: true, upstream_connected: true, locked: false }))
    ).toBe('');
    expect(
      formatFullAccessInlineHint(
        makeSnapshot({
          running: true,
          upstream_connected: true,
          locked: false,
          full_access: { active: true, remaining_seconds: 300 },
        })
      )
    ).toBe('');

    for (const mode of ['look_only', 'ask_risky', 'safe_assist'] as const) {
      assertNoJargon(SCHEME_A_MODE_COPY[mode].label);
      assertNoJargon(SCHEME_A_MODE_COPY[mode].description);
    }
  });

  it('PR #29: resolves categorized built-in rules, 1-click hideable visible tab hosts, export formatting, and rich activity actions', () => {
    // 1. Categorized built-in sites + per-site allowed exception state
    const cats = resolveBuiltInCategoryViews({
      builtin_rule_categories: [
        { id: 'email_messaging', label: 'Email & Messaging', domains: ['mail.google.com', 'outlook.live.com'] },
        { id: 'cloud_devops', label: 'Cloud, DevOps & Registrars', domains: ['dash.cloudflare.com', 'portal.azure.com'] },
      ],
      builtin_blocked_sites: ['mail.google.com', 'outlook.live.com', 'portal.azure.com'],
      allowed_sites: ['dash.cloudflare.com'],
      blocked_sites: ['mail.google.com', 'outlook.live.com', 'portal.azure.com'],
    });
    expect(cats).toHaveLength(2);
    expect(cats[0].protectedCount).toBe(2);
    expect(cats[0].allowedCount).toBe(0);
    expect(cats[1].protectedCount).toBe(1);
    expect(cats[1].allowedCount).toBe(1);
    expect(cats[1].entries).toEqual([
      { pattern: 'dash.cloudflare.com', allowed: true, status: 'allowed' },
      { pattern: 'portal.azure.com', allowed: false, status: 'protected' },
    ]);

    // C5: use_default_deny_domains: false -> all built-in entries resolve as 'disabled' (never 'protected')!
    const disabledCats = resolveBuiltInCategoryViews({
      builtin_defaults_disabled: true,
      builtin_rule_categories: [
        { id: 'email_messaging', label: 'Email & Messaging', domains: ['mail.google.com', 'outlook.live.com'] },
      ],
      builtin_blocked_sites: [],
      allowed_sites: [],
      blocked_sites: [],
    });
    expect(disabledCats[0].protectedCount).toBe(0);
    expect(disabledCats[0].allowedCount).toBe(0);
    expect(disabledCats[0].disabledCount).toBe(2);
    expect(disabledCats[0].entries.every((e) => e.status === 'disabled')).toBe(true);

    // 2. Visible tab 1-click Hide domain extraction (strictly rejects non-domain/internal schemes)
    expect(extractHideableDomainFromVisibleTab('demo.example.org')).toBe('demo.example.org');
    expect(extractHideableDomainFromVisibleTab('github.com:8443')).toBe('github.com');
    expect(extractHideableDomainFromVisibleTab('localhost:3000')).toBe('localhost');
    expect(extractHideableDomainFromVisibleTab('127.0.0.1:8080')).toBe('127.0.0.1');
    expect(extractHideableDomainFromVisibleTab('about:blank')).toBe('');
    expect(extractHideableDomainFromVisibleTab('file://')).toBe('');
    expect(extractHideableDomainFromVisibleTab('chrome://settings')).toBe('');
    expect(extractHideableDomainFromVisibleTab('data:')).toBe('');
    expect(extractHideableDomainFromVisibleTab('blob:')).toBe('');
    expect(extractHideableDomainFromVisibleTab('chrome-extension://')).toBe('');

    // 3. Shareable YAML and plain-text export
    const yamlOut = buildExportedRulesText(['admin.myapp.com', '*.internal.corp.net'], ['dash.cloudflare.com'], 'yaml');
    expect(yamlOut).toContain('deny_domains:\n  - admin.myapp.com\n  - "*.internal.corp.net"');
    expect(yamlOut).toContain('allow_domains:\n  - dash.cloudflare.com');
    const txtOut = buildExportedRulesText(['admin.myapp.com'], ['dash.cloudflare.com'], 'text');
    expect(txtOut).toContain('admin.myapp.com');
    expect(txtOut).toContain('# allow: dash.cloudflare.com');

    // 4. Rich activity action & domain subtitle mapping
    const now = Date.parse('2026-06-01T12:05:00Z');
    const nav = formatActivityItem(
      { timestamp: '2026-06-01T12:04:00Z', badge: 'Allowed', badge_kind: 'allowed', action: 'Page.navigate', domain: 'github.com' },
      now
    );
    expect(nav.action).toBe('Opened page');
    expect(nav.domain).toBe('github.com');
    expect(nav.subtitle).toBe('github.com');

    const getTargets = formatActivityItem(
      { timestamp: '2026-06-01T12:04:00Z', badge: 'Allowed', badge_kind: 'allowed', action: 'Target.getTargets' },
      now
    );
    expect(getTargets.action).toBe('Checked open tabs');

    const getVer = formatActivityItem(
      { timestamp: '2026-06-01T12:04:00Z', badge: 'Allowed', badge_kind: 'allowed', action: 'Browser.getVersion' },
      now
    );
    expect(getVer.action).toBe('Verified browser connection');

    // U4: decision-aware labels for scripts, startup options, and workspace
    expect(
      formatActivityItem(
        { timestamp: '2026-06-01T12:04:00Z', badge: 'Allowed', badge_kind: 'allowed', action: 'Runtime.runScript' },
        now
      ).action
    ).toBe('Ran a script');
    expect(
      formatActivityItem(
        { timestamp: '2026-06-01T12:04:00Z', badge: 'Blocked', badge_kind: 'blocked', action: 'Runtime.runScript' },
        now
      ).action
    ).toBe('Blocked script');
    expect(
      formatActivityItem(
        { timestamp: '2026-06-01T12:04:00Z', badge: 'Allowed', badge_kind: 'allowed', action: 'Runtime.compileScript' },
        now
      ).action
    ).toBe('Prepared a script');
    expect(
      formatActivityItem(
        { timestamp: '2026-06-01T12:04:00Z', badge: 'Blocked', badge_kind: 'blocked', action: 'Runtime.compileScript' },
        now
      ).action
    ).toBe('Blocked preparing script');
    expect(
      formatActivityItem(
        { timestamp: '2026-06-01T12:04:00Z', badge: 'Blocked', badge_kind: 'blocked', action: 'Target.detachFromTarget' },
        now
      ).action
    ).toBe('Blocked disconnecting from tab');
    expect(
      formatActivityItem(
        { timestamp: '2026-06-01T12:04:00Z', badge: 'Allowed', badge_kind: 'allowed', action: 'Target.detachFromTarget' },
        now
      ).action
    ).toBe('Disconnected from tab');
    const deferredAdd = formatActivityItem(
      {
        timestamp: '2026-06-01T12:04:00Z',
        badge: 'Protected',
        badge_kind: 'protected',
        action: 'control_policy',
        domain: 'ordinary.example',
        detail: 'added_custom_blocked_site_deferred',
      },
      now
    );
    expect(deferredAdd.detail).toBe('Saved hidden site (takes effect after Lock now)');
    expect(deferredAdd.badge).toBe('Saved');
    expect(deferredAdd.tone).toBe('neutral');
    expect(deferredAdd.iconKind).toBe('neutral');

    for (const detail of ['full_access_enabled=until_quit', 'Active until quit']) {
      expect(formatActivityItem({
        timestamp: '2026-06-01T12:04:00Z', badge: 'Full access', badge_kind: 'warning',
        action: 'control_full_access_enable', detail,
      }, now).detail).toBe('Active until quit');
    }
    const removed = 'Removed exact site exception (takes effect after Lock now)';
    for (const detail of ['removed_exact_site_exception_deferred', removed]) {
      expect(formatActivityItem({
        timestamp: '2026-06-01T12:04:00Z', badge: 'Protected', badge_kind: 'protected',
        action: 'control_hide_site', detail,
      }, now)).toMatchObject({ badge: 'Saved', tone: 'neutral', detail: removed });
    }

    const deferredImport = formatActivityItem(
      {
        timestamp: '2026-06-01T12:04:00Z',
        badge: 'Saved',
        badge_kind: 'neutral',
        action: 'Updated site rules',
        detail: 'Saved imported sites (takes effect after Lock now)',
      },
      now
    );
    expect(deferredImport.badge).toBe('Saved');
    expect(deferredImport.tone).toBe('neutral');
    expect(deferredImport.iconKind).toBe('neutral');

    const stillAllowed = formatActivityItem(
      {
        timestamp: '2026-06-01T12:04:00Z',
        badge: 'Protected',
        badge_kind: 'protected',
        action: 'control_hide_site',
        domain: 'dash.cloudflare.com',
        detail: 'protected_built_in_still_allowed',
      },
      now
    );
    expect(stillAllowed.detail).toBe('Removed exception · still allowed by broader rule');
    expect(stillAllowed.badge).toBe('Still allowed');
    expect(stillAllowed.tone).toBe('warning');
    expect(stillAllowed.iconKind).toBe('warning');

    const partialOverlap = formatActivityItem(
      {
        timestamp: '2026-06-01T12:04:00Z',
        badge: 'Protected',
        badge_kind: 'protected',
        action: 'control_hide_site',
        domain: 'dash.cloudflare.com',
        detail: 'protected_built_in_partial_overlap',
      },
      now
    );
    expect(partialOverlap.detail).toBe('Partially protected · overlapping allow rule remains');
    expect(partialOverlap.badge).toBe('Partial');
    expect(partialOverlap.tone).toBe('warning');
    expect(partialOverlap.iconKind).toBe('warning');
    expect(
      formatActivityItem(
        { timestamp: '2026-06-01T12:04:00Z', badge: 'Allowed', badge_kind: 'allowed', action: 'Browser.getBrowserCommandLine' },
        now
      ).action
    ).toBe('Read browser startup options');
    expect(
      formatActivityItem(
        { timestamp: '2026-06-01T12:04:00Z', badge: 'Blocked', badge_kind: 'blocked', action: 'Browser.getBrowserCommandLine' },
        now
      ).action
    ).toBe('Blocked startup options');
    expect(
      formatActivityItem(
        { timestamp: '2026-06-01T12:04:00Z', badge: 'Allowed', badge_kind: 'allowed', action: 'Target.createBrowserContext' },
        now
      ).action
    ).toBe('Managed browser workspace');

    const allowRule = formatActivityItem(
      {
        timestamp: '2026-06-01T12:04:00Z',
        badge: 'Protected',
        badge_kind: 'protected',
        action: 'control_allow_site',
        domain: 'dash.cloudflare.com',
        detail: 'allowed built-in site',
      },
      now
    );
    expect(allowRule.action).toBe('Updated site rules');
    expect(allowRule.subtitle).toBe('dash.cloudflare.com · Allowed built-in site');
  });

  it('enforces Option B unified single-row 48px toolbar, centered segmented capsule, ghost theme toggle, drag/no-drag contract, and preserved favicon', () => {
    const indexHtml = readFileSync(resolve(process.cwd(), 'index.html'), 'utf8');
    const styleCss = readFileSync(resolve(process.cwd(), 'src/style.css'), 'utf8');

    // Unified single-row header directly contains the centered 3-tab segmented control and right ghost theme button.
    const headerMatch = indexHtml.match(/<header\s+id="app-titlebar"[^>]*>([\s\S]*?)<\/header>/);
    expect(headerMatch).not.toBeNull();
    const headerHtml = headerMatch![1];
    expect(indexHtml).toMatch(/<header\s+id="app-titlebar"\s+class="titlebar"\s+data-wails-drag>/);
    expect(headerHtml).toContain('class="titlebar-safe-left"');
    expect(headerHtml).toContain('role="tablist"');
    expect(headerHtml).toContain('id="tab-guard"');
    expect(headerHtml).toContain('id="tab-activity"');
    expect(headerHtml).toContain('id="activity-tab-badge"');
    expect(headerHtml).toContain('id="tab-rules"');
    expect(headerHtml).toContain('id="theme-toggle-btn"');
    expect(headerHtml).toContain('id="cli-badge"');
    expect(headerHtml).toContain('data-wails-no-drag');

    // Brand tile, titlebar brand text, and old second tab row are completely removed; favicon <link rel="icon"> stays intact.
    expect(indexHtml).not.toContain('brand-mark');
    expect(indexHtml).not.toContain('brand-hound-svg');
    expect(indexHtml).not.toContain('brand-name');
    expect(indexHtml).not.toContain('brand-shield-svg');
    expect(indexHtml).not.toContain('top-tabs-bar');
    expect(indexHtml).toContain('rel="icon"');
    expect(indexHtml).toContain('%2310b981');

    // Segmented capsule sizing (256..272px) and strict no-drag on all interactive controls.
    const tabsGroupBlock = styleCss.match(/\.top-tabs-group\s*\{([^}]*)\}/)?.[1] ?? '';
    const maxWidthMatch = tabsGroupBlock.match(/max-width:\s*(\d+)px;/);
    expect(maxWidthMatch).not.toBeNull();
    expect(Number(maxWidthMatch![1])).toBeGreaterThanOrEqual(256);
    expect(Number(maxWidthMatch![1])).toBeLessThanOrEqual(272);
    expect(tabsGroupBlock).toContain('--wails-draggable: no-drag;');
    expect(tabsGroupBlock).toContain('-webkit-app-region: no-drag;');

    const tabBtnBlock = styleCss.match(/\.tab-btn\s*\{([^}]*)\}/)?.[1] ?? '';
    expect(tabBtnBlock).toContain('--wails-draggable: no-drag;');
    expect(tabBtnBlock).toContain('-webkit-app-region: no-drag;');

    const iconBtnBlock = styleCss.match(/\.icon-btn\s*\{([^}]*)\}/)?.[1] ?? '';
    expect(iconBtnBlock).toContain('border: 1px solid transparent;');
    expect(iconBtnBlock).toContain('background: transparent;');
    expect(iconBtnBlock).toContain('--wails-draggable: no-drag;');
    expect(iconBtnBlock).toContain('-webkit-app-region: no-drag;');

    // Active segmented pill tokens & contrast in Light and Dark themes.
    const relLuminance = (hex: string): number => {
      const rgb = [1, 3, 5]
        .map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
        .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
      return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
    };
    const contrastRatio = (a: string, b: string): number => {
      const l1 = relLuminance(a);
      const l2 = relLuminance(b);
      return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    };
    const lightRoot = styleCss.match(/:root\s*\{([^}]*)\}/)?.[1] ?? '';
    const darkRoot = styleCss.match(/:root\[data-theme='dark'\]\s*\{([^}]*)\}/)?.[1] ?? '';
    const lightPillActive = lightRoot.match(/--toolbar-pill-active:\s*(#[0-9a-fA-F]{6});/)?.[1] ?? '';
    const lightPillBg = lightRoot.match(/--toolbar-pill-bg:\s*(#[0-9a-fA-F]{6});/)?.[1] ?? '';
    const lightTabText = lightRoot.match(/--toolbar-tab-text:\s*(#[0-9a-fA-F]{6});/)?.[1] ?? '';
    const lightBadgeMutedBg = lightRoot.match(/--toolbar-badge-muted-bg:\s*(#[0-9a-fA-F]{6});/)?.[1] ?? '';
    const lightBadgeMutedText = lightRoot.match(/--toolbar-badge-muted-text:\s*(#[0-9a-fA-F]{6});/)?.[1] ?? '';
    const darkPillActive = darkRoot.match(/--toolbar-pill-active:\s*(#[0-9a-fA-F]{6});/)?.[1] ?? '';
    const darkPillBg = darkRoot.match(/--toolbar-pill-bg:\s*(#[0-9a-fA-F]{6});/)?.[1] ?? '';
    const darkTabText = darkRoot.match(/--toolbar-tab-text:\s*(#[0-9a-fA-F]{6});/)?.[1] ?? '';
    const darkBadgeMutedBg = darkRoot.match(/--toolbar-badge-muted-bg:\s*(#[0-9a-fA-F]{6});/)?.[1] ?? '';
    const darkBadgeMutedText = darkRoot.match(/--toolbar-badge-muted-text:\s*(#[0-9a-fA-F]{6});/)?.[1] ?? '';
    expect(lightPillActive).not.toBe(lightPillBg);
    expect(darkPillActive).not.toBe(darkPillBg);
    expect(contrastRatio('#0f172a', lightPillActive)).toBeGreaterThanOrEqual(12.0);
    expect(contrastRatio('#f1f5f9', darkPillActive)).toBeGreaterThanOrEqual(10.0);
    // Inactive tabs and muted zero count badge comfortably pass WCAG AA >= 4.5:1 in BOTH Light and Dark themes.
    expect(contrastRatio(lightTabText, lightPillBg)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(lightBadgeMutedText, lightBadgeMutedBg)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(darkTabText, darkPillBg)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(darkBadgeMutedText, darkBadgeMutedBg)).toBeGreaterThanOrEqual(4.5);
    // External CLI badge switches right column to auto + gap so it never overflows onto the segmented tab strip.
    expect(styleCss).toMatch(/\.titlebar\.has-cli-badge[\s\S]*?grid-template-columns:\s*72px\s+minmax\(0,\s*1fr\)\s+auto;/);

    // Visible accessible <label for="browser-target-select">Browser</label> with no conflicting aria-label.
    expect(indexHtml).toContain('<label for="browser-target-select" class="target-label">Browser</label>');
    expect(indexHtml).not.toMatch(/id="browser-target-select"[^>]*aria-label=/);
  });

  it('harmonizes Step 1, Step 2 Auto-detect picker, inspect URL, and CTA button across all browsers', () => {
    expect(formatBrowserInspectURL('chrome')).toBe('chrome://inspect/#remote-debugging');
    expect(formatBrowserInspectURL('chromium')).toBe('chrome://inspect/#remote-debugging');
    expect(formatBrowserInspectURL('brave')).toBe('brave://inspect/#remote-debugging');
    expect(formatBrowserInspectURL('edge')).toBe('edge://inspect/#remote-debugging');
    expect(formatBrowserInspectURL('arc')).toBe('chrome://inspect/#remote-debugging');
    expect(formatBrowserInspectURL('')).toBe('chrome://inspect/#remote-debugging');

    // 1. Auto-detect resolved to Chrome (ready on port 9222): every surface agrees on Chrome.
    const autoChromeReady = formatDisconnectedHeroView(
      { browser: 'auto', customPort: 9222 },
      { state: 'ready', port: 9222, browser: 'chrome', source: 'devtools-active-port' }
    );
    expect(autoChromeReady.title).toBe('Chrome not connected');
    expect(autoChromeReady.step1LeadStrong).toBe('Open in Chrome');
    expect(autoChromeReady.inspectURL).toBe('chrome://inspect/#remote-debugging');
    expect(autoChromeReady.copyBtnLabel).toBe('Copy chrome://inspect/#remote-debugging');
    expect(autoChromeReady.autoOptionLabel).toBe('Chrome (Auto-detect)');
    expect(autoChromeReady.connectBtnLabel).toBe('Connect Chrome');
    expect(autoChromeReady.debugChip?.label).toBe('Chrome debugging ready · port 9222');

    // 2. Auto-detect resolved to Brave (ready) or Edge (debugging off).
    const autoBrave = formatDisconnectedHeroView(
      { browser: 'auto', customPort: 9222 },
      { state: 'ready', port: 9222, browser: 'brave' }
    );
    expect(autoBrave.title).toBe('Brave not connected');
    expect(autoBrave.step1LeadStrong).toBe('Open in Brave');
    expect(autoBrave.inspectURL).toBe('brave://inspect/#remote-debugging');
    expect(autoBrave.copyBtnLabel).toBe('Copy brave://inspect/#remote-debugging');
    expect(autoBrave.autoOptionLabel).toBe('Brave (Auto-detect)');
    expect(autoBrave.connectBtnLabel).toBe('Connect Brave');

    const autoEdge = formatDisconnectedHeroView(
      { browser: 'auto', customPort: 9222 },
      { state: 'debugging_off', browser: 'edge' }
    );
    expect(autoEdge.title).toBe('Edge not connected');
    expect(autoEdge.step1LeadStrong).toBe('Open in Edge');
    expect(autoEdge.inspectURL).toBe('edge://inspect/#remote-debugging');
    expect(autoEdge.copyBtnLabel).toBe('Copy edge://inspect/#remote-debugging');
    expect(autoEdge.autoOptionLabel).toBe('Edge (Auto-detect)');
    expect(autoEdge.connectBtnLabel).toBe('Connect Edge');

    // 3. Auto-detect with Arc.
    const autoArc = formatDisconnectedHeroView(
      { browser: 'auto', customPort: 9222 },
      { state: 'ready', port: 9222, browser: 'arc' }
    );
    expect(autoArc.title).toBe('Arc not connected');
    expect(autoArc.step1LeadStrong).toBe('Open in Arc');
    expect(autoArc.inspectURL).toBe('chrome://inspect/#remote-debugging');
    expect(autoArc.autoOptionLabel).toBe('Arc (Auto-detect)');
    expect(autoArc.connectBtnLabel).toBe('Connect Arc');

    // 4. Auto-detect when multiple browsers share port ('browser') or none running: neutral and consistent.
    const autoAmbiguous = formatDisconnectedHeroView(
      { browser: 'auto', customPort: 9222 },
      { state: 'ready', port: 9222, browser: 'browser' }
    );
    expect(autoAmbiguous.title).toBe('Browser not connected');
    expect(autoAmbiguous.step1LeadStrong).toBe('Open in your browser');
    expect(autoAmbiguous.autoOptionLabel).toBe('Auto-detect');
    expect(autoAmbiguous.connectBtnLabel).toBe('Connect Browser');

    const autoNoneRunning = formatDisconnectedHeroView(
      { browser: 'auto', customPort: 9222 },
      { state: 'chrome_not_running' }
    );
    expect(autoNoneRunning.title).toBe('Browser not connected');
    expect(autoNoneRunning.step1LeadStrong).toBe('Open in your browser');
    expect(autoNoneRunning.autoOptionLabel).toBe('Auto-detect');
    expect(autoNoneRunning.connectBtnLabel).toBe('Connect Browser');
    expect(autoNoneRunning.debugChip?.label).toBe('Open a browser first');

    // 5. Explicit browser selection keeps <option value="auto"> honest ("Auto-detect") and updates all surrounding copy.
    const explicitEdge = formatDisconnectedHeroView(
      { browser: 'edge', customPort: 9222 },
      { state: 'chrome_not_running', browser: 'edge' }
    );
    expect(explicitEdge.title).toBe('Edge not connected');
    expect(explicitEdge.step1LeadStrong).toBe('Open in Edge');
    expect(explicitEdge.inspectURL).toBe('edge://inspect/#remote-debugging');
    expect(explicitEdge.autoOptionLabel).toBe('Auto-detect');
    expect(explicitEdge.connectBtnLabel).toBe('Connect Edge');
    expect(explicitEdge.debugChip?.label).toBe('Open Edge first');

    // 6. Custom port mode, stale-port rejection, invalid port state & busy state.
    const customPort = formatDisconnectedHeroView(
      { browser: 'custom', customPort: 9223 },
      { state: 'ready', port: 9223, browser: 'custom', source: 'custom-port' }
    );
    expect(customPort.title).toBe('Port 9223 not connected');
    expect(customPort.subtitle).toBe('Enable remote debugging on port 9223.');
    expect(customPort.step1LeadStrong).toBe('Enable');
    expect(customPort.step1LeadTail).toBe(' on port 9223:');
    expect(customPort.autoOptionLabel).toBe('Auto-detect');
    expect(customPort.connectBtnLabel).toBe('Connect port 9223');
    expect(customPort.debugChip?.label).toBe('Port 9223 debugging ready');

    // P2-3: Stale port 9222 readiness chip NEVER renders alongside port 9223 CTA, and invalid port hides chip.
    const customStaleChip = formatDisconnectedHeroView(
      { browser: 'custom', customPort: 9223 },
      { state: 'ready', port: 9222, browser: 'custom', source: 'custom-port' }
    );
    expect(customStaleChip.connectBtnLabel).toBe('Connect port 9223');
    expect(customStaleChip.debugChip).toBeNull();

    const customInvalidPort = formatDisconnectedHeroView(
      { browser: 'custom', customPort: 0 },
      { state: 'ready', port: 9222, browser: 'custom', source: 'custom-port' }
    );
    expect(customInvalidPort.title).toBe('Custom port not connected');
    expect(customInvalidPort.subtitle).toBe('Enter a local debugging port (1–65535).');
    expect(customInvalidPort.connectBtnLabel).toBe('Connect custom port');
    expect(customInvalidPort.debugChip).toBeNull();

    const busyCustom = formatDisconnectedHeroView({ browser: 'custom', customPort: 9223 }, null, true);
    expect(busyCustom.connectBtnLabel).toBe('Connecting…');

    // P2-7: Explicit Chrome selection harmonizes Chromium readiness probe so chip says Chrome, not Chromium;
    // mismatched probes from another browser or custom-port are dropped cleanly.
    const explicitChromeWithChromiumProbe = formatDisconnectedHeroView(
      { browser: 'chrome', customPort: 9222 },
      { state: 'ready', port: 9222, browser: 'chromium', source: 'devtools-active-port' }
    );
    expect(explicitChromeWithChromiumProbe.title).toBe('Chrome not connected');
    expect(explicitChromeWithChromiumProbe.connectBtnLabel).toBe('Connect Chrome');
    expect(explicitChromeWithChromiumProbe.debugChip?.label).toBe('Chrome debugging ready · port 9222');

    const explicitChromeWithChromiumProfile = formatDisconnectedHeroView(
      { browser: 'chrome', customPort: 9222 },
      { state: 'ready', port: 9222, browser: 'chromium', profile_name: 'Work', source: 'devtools-active-port' }
    );
    expect(explicitChromeWithChromiumProfile.debugChip?.label).toBe('Chrome ready · Work · port 9222');

    const explicitBraveWithStaleEdgeProbe = formatDisconnectedHeroView(
      { browser: 'brave', customPort: 9222 },
      { state: 'ready', port: 9222, browser: 'edge' }
    );
    expect(explicitBraveWithStaleEdgeProbe.debugChip).toBeNull();

    // R2 P2-4: Unnamed timeout fallback ({ state: 'chrome_not_running' }) under explicit Brave/Edge
    // target displays "Open Brave first" / "Open Edge first", NEVER "Open Chrome first".
    const explicitBraveUnnamedTimeout = formatDisconnectedHeroView(
      { browser: 'brave', customPort: 9222 },
      { state: 'chrome_not_running' }
    );
    expect(explicitBraveUnnamedTimeout.debugChip?.label).toBe('Open Brave first');

    const explicitEdgeUnnamedTimeout = formatDisconnectedHeroView(
      { browser: 'edge', customPort: 9222 },
      { state: 'chrome_not_running', browser: '' }
    );
    expect(explicitEdgeUnnamedTimeout.debugChip?.label).toBe('Open Edge first');

    // 7. Connected browser title label helper.
    expect(resolveConnectedBrowserLabel({ connected_browser: 'Chrome', browser: '' })).toBe('Chrome');
    expect(resolveConnectedBrowserLabel({ connected_browser: 'brave', browser: '' })).toBe('Brave');
    expect(resolveConnectedBrowserLabel({ connected_browser: '', browser: 'edge' })).toBe('Edge');
    expect(resolveConnectedBrowserLabel({ connected_browser: '', browser: 'browser' })).toBe('Browser');
    expect(resolveConnectedBrowserLabel(null)).toBe('Browser');
  });

  it('R2 P1-1: never announces connected/protected when stale Connect RPC resolves after running(12) -> stopped(13)', () => {
    const sync = createStatusSyncGuard();
    let accepted: StatusSnapshot | null = makeSnapshot({ snapshot_seq: 10, mode: 'stopped', running: false });
    expect(sync.shouldApplyEvent(accepted)).toBe(true);

    // Connect request starts before events 12 and 13 arrive.
    const reqEpoch = sync.beginRequest();
    const evRunning12 = makeSnapshot({
      snapshot_seq: 12,
      mode: 'running',
      running: true,
      upstream_connected: true,
      connected_browser: 'Edge',
    });
    expect(sync.shouldApplyEvent(evRunning12)).toBe(true);
    accepted = evRunning12;

    const evStopped13 = makeSnapshot({
      snapshot_seq: 13,
      mode: 'stopped',
      running: false,
      upstream_connected: false,
    });
    expect(sync.shouldApplyEvent(evStopped13)).toBe(true);
    accepted = evStopped13;

    // Now the stale Connect RPC response for seq 12 resolves out-of-order.
    const applied12 = sync.shouldApplyRpc(evRunning12, reqEpoch);
    expect(applied12).toBe(false);
    const superseded = resolveConnectOutcomeFeedback(
      evRunning12,
      accepted,
      applied12,
      'Could not connect to Edge. Make sure Remote Debugging is on.'
    );
    expect(superseded).toEqual({
      kind: 'stale_superseded',
      toast: '',
      errorText: '',
      shouldRefreshConnectedData: false,
      shouldRefreshProbe: false,
    });

    // Control case: normal Wails ordering where event running(20) arrives right before RPC running(20).
    const reqEpoch2 = sync.beginRequest();
    const evRunning20 = makeSnapshot({
      snapshot_seq: 20,
      mode: 'running',
      running: true,
      upstream_connected: true,
      connected_browser: 'Edge',
    });
    expect(sync.shouldApplyEvent(evRunning20)).toBe(true);
    accepted = evRunning20;
    const applied20 = sync.shouldApplyRpc(evRunning20, reqEpoch2);
    expect(applied20).toBe(false);
    const matched = resolveConnectOutcomeFeedback(evRunning20, accepted, applied20, 'Fallback');
    expect(matched.kind).toBe('connected');
    expect(matched.toast).toBe('Edge connected and protected');

    // Control case: newer locked event (21) supersedes unlocked connect RPC (20) -> never announces protected.
    const evLocked21 = makeSnapshot({
      snapshot_seq: 21,
      mode: 'running',
      running: true,
      upstream_connected: true,
      locked: true,
      connected_browser: 'Edge',
    });
    expect(sync.shouldApplyEvent(evLocked21)).toBe(true);
    accepted = evLocked21;
    const lockedSuperseded = resolveConnectOutcomeFeedback(evRunning20, accepted, false, 'Fallback');
    expect(lockedSuperseded.kind).toBe('stale_superseded');
    expect(lockedSuperseded.toast).toBe('');
  });
});

it('keeps default HTTP and HTTPS ports in tool setup and update hints', () => {
  expect(extractProxyPortNumber('http://127.0.0.1:80')).toBe('80');
  expect(extractProxyPortNumber('https://[::1]:443')).toBe('443');
  const view = partitionAITools({
    listen_addr: '127.0.0.1:80',
    proxy_url: 'http://127.0.0.1:80',
    active_clients: 0,
    require_token: false,
    configured_count: 0,
    tools: [{tool: 'cursor', label: 'Cursor', state: 'needs_update', managed_by_browserleash: true,
      auto_connect_supported: true, config_path: '~/.cursor/mcp.json'}],
  }, undefined, true, 'keep_protected');
  expect(view.helperText).toContain('(:80)');
  expect(view.visibleTools[0].subtitle).toContain('Update to 80');
});

it('defaults the quit note to restore and identifies the strict proxy port', () => {
  expect(partitionAITools(null).helperText).toBe('Quitting BrowserLeash restores configs saved with Connect.');
  expect(partitionAITools(null, 0, true, 'keep_protected').helperText).toBe(
    'Strict mode: browser access stays blocked when BrowserLeash (:9333) quits.'
  );
});

it('excludes manual same-port tools from restore choices', () => {
  const view = partitionAITools({
    listen_addr: '127.0.0.1:9333',
    proxy_url: 'http://127.0.0.1:9333',
    active_clients: 0,
    require_token: false,
    configured_count: 1,
    tools: [{tool: 'codex', label: 'Codex CLI', state: 'configured', managed_by_browserleash: false,
      auto_connect_supported: true, config_path: '~/.codex/config.toml'}],
  });
  expect(view.connectedCount).toBe(0);
  expect(view.visibleTools[0].tier).toBe('detected');
  expect(view.visibleTools[0].subtitle).toContain('Manual config');
});

describe('v0.1.1 Honest Guard State, AI Setup Prompt Handshake & Shield Self-Test', () => {
  it('transitions Guard honestly from Waiting for AI to Protected via tool config or real external traffic, and ignores self-tests', () => {
    const connectedZeroToolsSnap = makeSnapshot({
      mode: 'running',
      running: true,
      upstream_connected: true,
      connected_browser: 'Chrome',
      connected_port: 9222,
      active_clients: 0,
      external_ai_requests: 0,
      audit_count: 0,
      blocked_event_count: 0,
    });
    const zeroTools: ToolStatusesSnapshot = {
      listen_addr: '127.0.0.1:9333',
      proxy_url: 'http://127.0.0.1:9333',
      require_token: false,
      active_clients: 0,
      configured_count: 0,
      detected_count: 2,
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
          state: 'needs_update',
          installed: true,
          auto_connect_supported: true,
          config_path: '~/.codex/config.toml',
        },
      ],
    };

    // 1. Connected Chrome + 0 configured tools + 0 external requests -> calm soft-blue "Chrome ready / Waiting for AI"
    const waiting = resolveGuardHeroState(connectedZeroToolsSnap, zeroTools);
    expect(waiting.kind).toBe('waiting_for_ai');
    expect(waiting.title).toBe('Chrome ready');
    expect(waiting.pillText).toBe('Waiting for AI');
    expect(waiting.pillClass).toBe('pill pill-blue');
    expect(waiting.dotClass).toBe('status-dot dot-ready');
    expect(waiting.guidanceText).toContain('Connect an AI tool below or copy the setup prompt');
    expect(waiting.liveTrafficBadgeText).toBe('');
    expect(waiting.hasConnectedAI).toBe(false);

    // 2. After self-test ran (audit_count=2, blocked_event_count=1, external_ai_requests=0) -> STILL Waiting for AI!
    const afterSelfTestSnap = makeSnapshot({
      ...connectedZeroToolsSnap,
      audit_count: 2,
      blocked_event_count: 1,
      external_ai_requests: 0,
    });
    const afterSelfTest = resolveGuardHeroState(afterSelfTestSnap, zeroTools);
    expect(afterSelfTest.kind).toBe('waiting_for_ai');
    expect(afterSelfTest.pillText).toBe('Waiting for AI');

    // 2b. Idle client socket with 0 real external requests MUST NOT falsely flip to Protected / Live AI traffic verified!
    const idleSocketSnap = makeSnapshot({
      ...connectedZeroToolsSnap,
      active_clients: 2,
      external_ai_requests: 0,
    });
    const idleSocket = resolveGuardHeroState(idleSocketSnap, zeroTools);
    expect(idleSocket.kind).toBe('waiting_for_ai');
    expect(idleSocket.title).toBe('Chrome ready');
    expect(idleSocket.pillText).toBe('Waiting for AI');
    expect(idleSocket.liveTrafficBadgeText).toBe('');
    expect(idleSocket.hasLiveExternalTraffic).toBe(false);
    expect(idleSocket.hasConnectedAI).toBe(false);

    // 3. Manually configured tool (e.g. Gemini CLI configured to 9333) -> green Protected!
    const withManualTool: ToolStatusesSnapshot = {
      ...zeroTools,
      configured_count: 1,
      tools: [
        ...zeroTools.tools,
        {
          tool: 'gemini',
          label: 'Gemini CLI',
          state: 'configured',
          managed_by_browserleash: false,
          installed: true,
          auto_connect_supported: true,
          config_path: '~/.gemini/settings.json',
        },
      ],
    };
    const protectedByTool = resolveGuardHeroState(connectedZeroToolsSnap, withManualTool);
    expect(protectedByTool.kind).toBe('protected');
    expect(protectedByTool.title).toBe('Chrome is protected');
    expect(protectedByTool.pillText).toBe('Protected');
    expect(protectedByTool.pillClass).toBe('pill pill-green');
    expect(protectedByTool.dotClass).toBe('status-dot dot-on');
    expect(protectedByTool.guidanceText).toBe('');
    expect(protectedByTool.liveTrafficBadgeText).toBe('');

    // 4. Real external AI request arrives while 0 preset tools are configured -> green Protected + Live AI traffic verified!
    const withExternalTraffic = makeSnapshot({
      ...connectedZeroToolsSnap,
      external_ai_requests: 1,
    });
    const protectedByLiveTraffic = resolveGuardHeroState(withExternalTraffic, zeroTools);
    expect(protectedByLiveTraffic.kind).toBe('protected');
    expect(protectedByLiveTraffic.title).toBe('Chrome is protected');
    expect(protectedByLiveTraffic.pillText).toBe('Protected');
    expect(protectedByLiveTraffic.pillClass).toBe('pill pill-green');
    expect(protectedByLiveTraffic.liveTrafficBadgeText).toBe('Live AI traffic verified');

    // 5. Paused, Full Access, and Reconnecting warning states remain untouched.
    expect(resolveGuardHeroState({ ...connectedZeroToolsSnap, locked: true }, zeroTools).kind).toBe('paused');
    expect(
      resolveGuardHeroState(
        {
          ...connectedZeroToolsSnap,
          full_access: { active: true, remaining_seconds: 600 },
        },
        zeroTools
      ).kind
    ).toBe('full_access');
    expect(
      resolveGuardHeroState({ ...connectedZeroToolsSnap, upstream_connected: false }, zeroTools).kind
    ).toBe('reconnecting');
  });

  it('builds a safe, self-verifying AI setup prompt and formats handshake states cleanly', () => {
    const prompt = buildAISetupPrompt('http://127.0.0.1:9333');
    expect(prompt).toContain('chrome-devtools-mcp');
    expect(prompt).toContain('--browserUrl http://127.0.0.1:9333');
    expect(prompt).toContain('--autoConnect');
    expect(prompt).toContain('9222');
    expect(prompt).toContain('Target.getTargets');

    // Rejects non-loopback / unsafe URLs fail-closed to default loopback proxy.
    expect(buildAISetupPrompt('https://evil.example.com:9333')).toContain('--browserUrl http://127.0.0.1:9333');
    expect(buildAISetupPrompt('http://127.0.0.1:9444')).toContain('--browserUrl http://127.0.0.1:9444');

    // Token-required mode: NEVER instruct probing literal <YOUR_TOKEN> or falsely claim Expert exposes raw tokens.
    for (const tokenPrompt of [
      buildAISetupPrompt('http://127.0.0.1:9333/t/<YOUR_TOKEN>'),
      buildAISetupPrompt('http://127.0.0.1:9333', true),
    ]) {
      expect(tokenPrompt).toContain('local BrowserLeash auth token');
      expect(tokenPrompt).toContain('does not display raw tokens in the UI');
      expect(tokenPrompt).toContain('replace `<YOUR_TOKEN>`');
      expect(tokenPrompt).toContain('do not send requests with the literal `<YOUR_TOKEN>` placeholder');
      expect(tokenPrompt).not.toContain('Manual endpoint & JSON (Expert)');
      expect(tokenPrompt).not.toContain('Immediately verify the connection');
      expect(tokenPrompt).not.toContain('through `http://127.0.0.1:9333/t/<YOUR_TOKEN>`');
      expect(tokenPrompt).toContain('Target.getTargets');
    }

    const idle = formatSetupPromptHandshakeView('idle', null);
    expect(idle.visible).toBe(false);

    const waitingConnected = formatSetupPromptHandshakeView('waiting', { running: true, upstream_connected: true });
    expect(waitingConnected.visible).toBe(true);
    expect(waitingConnected.tone).toBe('waiting');
    expect(waitingConnected.text).toBe(
      'Paste into your AI chat — BrowserLeash will confirm here as soon as it connects.'
    );

    const verified = formatSetupPromptHandshakeView('verified', { running: true, upstream_connected: true });
    expect(verified.visible).toBe(true);
    expect(verified.tone).toBe('verified');
    expect(verified.text).toBe('AI tool connected — traffic is now protected');

    // Verified banner MUST NOT render when paused, in Full Access, reconnecting, or disconnected.
    expect(formatSetupPromptHandshakeView('verified', { running: true, upstream_connected: true, locked: true }).visible).toBe(false);
    expect(
      formatSetupPromptHandshakeView('verified', {
        running: true,
        upstream_connected: true,
        full_access: { active: true, remaining_seconds: 300 },
      }).visible
    ).toBe(false);
    expect(formatSetupPromptHandshakeView('verified', { running: true, upstream_connected: false }).visible).toBe(false);
    expect(formatSetupPromptHandshakeView('verified', { running: false, upstream_connected: false }).visible).toBe(false);
    expect(formatSetupPromptHandshakeView('verified', null).visible).toBe(false);
  });

  it('gates prompt-handshake confirmation strictly on normal active protection and clears it across Pause, Full Access, Disconnect, and Reconnect', () => {
    const activeSnap = makeSnapshot({
      mode: 'running',
      running: true,
      upstream_connected: true,
      locked: false,
      instance_id: 'inst_1',
      external_ai_requests: 0,
    });
    expect(isNormalActiveProtection(activeSnap)).toBe(true);
    expect(isNormalActiveProtection({ ...activeSnap, locked: true })).toBe(false);
    expect(
      isNormalActiveProtection({ ...activeSnap, full_access: { active: true, remaining_seconds: 300 } })
    ).toBe(false);
    expect(isNormalActiveProtection({ ...activeSnap, upstream_connected: false })).toBe(false);
    expect(isNormalActiveProtection({ ...activeSnap, running: false })).toBe(false);

    // 1. Copy prompt during Full Access -> requests increment during Full Access -> leaving Full Access rebaselines!
    const fullAccess0 = makeSnapshot({
      ...activeSnap,
      full_access: { active: true, remaining_seconds: 600 },
      external_ai_requests: 0,
    });
    let tracker = markSetupPromptCopied(createSetupPromptHandshakeTracker(), fullAccess0);
    expect(tracker.baselineExternalReqs).toBeNull();
    const fullAccess1 = makeSnapshot({ ...fullAccess0, external_ai_requests: 1 });
    let step = advanceSetupPromptHandshake(tracker, fullAccess0, fullAccess1, 0);
    tracker = step.tracker;
    expect(tracker.state).toBe('waiting');
    expect(tracker.baselineExternalReqs).toBeNull();
    expect(step.toastMessage).toBe('');
    expect(step.dismissConfirmationToast).toBe(true);

    // Leaving Full Access with an already-incremented count (even higher than fullAccess1!) rebaselines instead of verifying!
    const normalAfterFA = makeSnapshot({ ...activeSnap, external_ai_requests: 3 });
    step = advanceSetupPromptHandshake(tracker, fullAccess1, normalAfterFA, 0);
    tracker = step.tracker;
    expect(tracker.state).toBe('waiting');
    expect(tracker.baselineExternalReqs).toBe(3);
    expect(step.toastMessage).toBe('');

    // A subsequent NEW request arriving under normal active protection (3 -> 4) DOES confirm!
    const normalReq4 = makeSnapshot({ ...activeSnap, external_ai_requests: 4 });
    step = advanceSetupPromptHandshake(tracker, normalAfterFA, normalReq4, 0);
    tracker = step.tracker;
    expect(tracker.state).toBe('verified');
    expect(step.toastMessage).toBe('AI tool connected — traffic is now protected');
    expect(step.dismissConfirmationToast).toBe(false);

    // 1b. Copy at external_ai_requests = 8 -> stop -> reattach same CLI with external_ai_requests = 8 MUST NOT falsely verify!
    const running8 = makeSnapshot({ ...activeSnap, instance_id: 'cli_shared', external_ai_requests: 8 });
    let reattachTracker = markSetupPromptCopied(createSetupPromptHandshakeTracker(), running8);
    expect(reattachTracker.baselineExternalReqs).toBe(8);
    const stoppedSnap = makeSnapshot({ ...running8, running: false, upstream_connected: false });
    let reattachStep = advanceSetupPromptHandshake(reattachTracker, running8, stoppedSnap, 0);
    reattachTracker = reattachStep.tracker;
    expect(reattachTracker.state).toBe('waiting');
    expect(reattachTracker.baselineExternalReqs).toBeNull();
    expect(reattachStep.dismissConfirmationToast).toBe(true);

    // Reattaching same CLI with external_ai_requests = 8 rebaselines to 8 and stays waiting.
    reattachStep = advanceSetupPromptHandshake(reattachTracker, stoppedSnap, running8, 0);
    reattachTracker = reattachStep.tracker;
    expect(reattachTracker.state).toBe('waiting');
    expect(reattachTracker.baselineExternalReqs).toBe(8);
    expect(reattachStep.toastMessage).toBe('');

    // Next real request (8 -> 9) confirms!
    const running9 = makeSnapshot({ ...running8, external_ai_requests: 9 });
    reattachStep = advanceSetupPromptHandshake(reattachTracker, running8, running9, 0);
    expect(reattachStep.tracker.state).toBe('verified');
    expect(reattachStep.toastMessage).toBe('AI tool connected — traffic is now protected');

    // 1c. Copy during normal protection -> enter Full Access -> leave Full Access with higher count -> rebaselines without false verify!
    const normal2 = makeSnapshot({ ...activeSnap, external_ai_requests: 2 });
    let faTracker = markSetupPromptCopied(createSetupPromptHandshakeTracker(), normal2);
    const fa5 = makeSnapshot({
      ...normal2,
      full_access: { active: true, remaining_seconds: 600 },
      external_ai_requests: 5,
    });
    faTracker = advanceSetupPromptHandshake(faTracker, normal2, fa5, 0).tracker;
    expect(faTracker.state).toBe('waiting');
    expect(faTracker.baselineExternalReqs).toBeNull();
    const afterFa6 = makeSnapshot({ ...activeSnap, external_ai_requests: 6 });
    const afterFaStep = advanceSetupPromptHandshake(faTracker, fa5, afterFa6, 0);
    expect(afterFaStep.tracker.state).toBe('waiting');
    expect(afterFaStep.tracker.baselineExternalReqs).toBe(6);
    expect(afterFaStep.toastMessage).toBe('');
    const afterFa7 = makeSnapshot({ ...activeSnap, external_ai_requests: 7 });
    const confirmed7 = advanceSetupPromptHandshake(afterFaStep.tracker, afterFa6, afterFa7, 0);
    expect(confirmed7.tracker.state).toBe('verified');
    expect(confirmed7.toastMessage).toBe('AI tool connected — traffic is now protected');

    // 2. Retaining across Pause / Full Access / Reconnect / Disconnect is forbidden: each clears verified & dismisses confirmation toast!
    for (const disrupted of [
      makeSnapshot({ ...normalReq4, locked: true }),
      makeSnapshot({ ...normalReq4, full_access: { active: true, remaining_seconds: 300 } }),
      makeSnapshot({ ...normalReq4, upstream_connected: false }),
      makeSnapshot({ ...normalReq4, running: false, upstream_connected: false }),
    ]) {
      const verifiedTracker = { ...tracker, state: 'verified' as const };
      const afterDisrupt = advanceSetupPromptHandshake(verifiedTracker, normalReq4, disrupted, 0);
      expect(afterDisrupt.tracker.state).toBe('idle');
      expect(afterDisrupt.toastMessage).toBe('');
      expect(afterDisrupt.dismissConfirmationToast).toBe(true);

      // Returning to normal active protection with the same request count MUST NOT re-show verified or toast!
      const afterRecover = advanceSetupPromptHandshake(afterDisrupt.tracker, disrupted, normalReq4, 0);
      expect(afterRecover.tracker.state).toBe('idle');
      expect(afterRecover.toastMessage).toBe('');
    }

    // 3. Idle passive toast MUST NOT fire if 0 -> 1 external request happened while Paused or in Full Access.
    const idleTracker = createSetupPromptHandshakeTracker();
    const paused0 = makeSnapshot({ ...activeSnap, locked: true, external_ai_requests: 0 });
    const paused1 = makeSnapshot({ ...activeSnap, locked: true, external_ai_requests: 1 });
    const duringPause = advanceSetupPromptHandshake(idleTracker, paused0, paused1, 0);
    expect(duringPause.toastMessage).toBe('');
    const afterResume = advanceSetupPromptHandshake(
      duringPause.tracker,
      paused1,
      makeSnapshot({ ...activeSnap, locked: false, external_ai_requests: 1 }),
      0
    );
    expect(afterResume.toastMessage).toBe('');
  });

  it('formats empty Activity shield self-test card states and tags self-test activity items', () => {
    const disconnected = formatActivityEmptyShieldTestView(null, 'Chrome');
    expect(disconnected.headline).toBe('No AI activity yet');
    expect(disconnected.description).toContain('port 9333');
    expect(disconnected.buttonLabel).toBe('Run Live Shield Test');
    expect(disconnected.buttonDisabled).toBe(true);
    expect(disconnected.inlineHint).toBe('Connect Chrome on Guard first');

    const connected = formatActivityEmptyShieldTestView(
      {
        running: true,
        upstream_connected: true,
        locked: false,
        listen_addr: '127.0.0.1:9333',
        proxy_url: 'http://127.0.0.1:9333',
      },
      'Chrome'
    );
    expect(connected.buttonDisabled).toBe(false);
    expect(connected.inlineHint).toBe('');

    const paused = formatActivityEmptyShieldTestView(
      {
        running: true,
        upstream_connected: true,
        locked: true,
        listen_addr: '127.0.0.1:9333',
        proxy_url: 'http://127.0.0.1:9333',
      },
      'Chrome'
    );
    expect(paused.buttonDisabled).toBe(true);
    expect(paused.inlineHint).toBe('Resume Guard on Guard first');

    const fullAccess = formatActivityEmptyShieldTestView(
      {
        running: true,
        upstream_connected: true,
        locked: false,
        listen_addr: '127.0.0.1:9333',
        proxy_url: 'http://127.0.0.1:9333',
        full_access: { active: true, remaining_seconds: 300 },
      },
      'Chrome'
    );
    expect(fullAccess.buttonDisabled).toBe(true);
    expect(fullAccess.inlineHint).toBe('Click Lock now to end Full Access first');

    const selfTestBlocked = formatActivityItem({
      timestamp: new Date().toISOString(),
      badge: 'Blocked',
      badge_kind: 'blocked',
      action: 'Blocked cookie read',
      detail: 'Protected site',
      source: 'self_test',
      is_self_test: true,
    });
    expect(selfTestBlocked.isSelfTest).toBe(true);
    expect(selfTestBlocked.badge).toBe('Blocked');

    const externalAllowed = formatActivityItem({
      timestamp: new Date().toISOString(),
      badge: 'Allowed',
      badge_kind: 'allowed',
      action: 'Checked open tabs',
    });
    expect(externalAllowed.isSelfTest).toBe(false);
  });

  it('keeps specific blocked items inspectable when high-frequency Allowed chatter fills All view', () => {
    const now = new Date().toISOString();
    const allowedChatter = Array.from({ length: 60 }, (_, idx) => ({
      timestamp: now,
      badge: 'Allowed',
      badge_kind: 'allowed',
      action: idx % 2 === 0 ? 'Inspected page' : 'Connected to browser tabs',
      domain: 'docs.google.com',
    }));
    const blockedHistory = Array.from({ length: 11 }, (_, idx) => ({
      timestamp: now,
      badge: 'Blocked',
      badge_kind: 'blocked',
      action: idx === 0 ? 'Blocked access to hidden site' : 'Blocked page script',
      domain: idx === 0 ? 'mail.google.com' : 'docs.google.com',
      detail: idx === 0 ? 'Protected site' : 'session_revoked',
    }));

    const allView = buildVisibleActivityFeed(allowedChatter, blockedHistory, 'all', 11);
    expect(allView.items).toHaveLength(50);
    expect(allView.visibleBlockedCount).toBe(0);
    expect(allView.retainedBlockedCount).toBe(11);
    expect(allView.hasOlderBlockedOutsideAll).toBe(true);

    const blockedView = buildVisibleActivityFeed(allowedChatter, blockedHistory, 'blocked', 11);
    expect(blockedView.items).toHaveLength(11);
    expect(blockedView.visibleBlockedCount).toBe(11);
    expect(blockedView.hasOlderBlockedOutsideAll).toBe(false);
    expect(blockedView.truncatedBlockedCount).toBe(0);
    expect(blockedView.items.every((item) => isBlockedActivityItem(item))).toBe(true);

    // Fallback when GetBlockedActivity is unavailable (null) filters from allItems.
    const fallbackBlocked = buildVisibleActivityFeed(
      [blockedHistory[0], ...allowedChatter.slice(0, 5)],
      null,
      'blocked',
      1
    );
    expect(fallbackBlocked.items).toHaveLength(1);
    expect(fallbackBlocked.items[0].domain).toBe('mail.google.com');

    // Truncation count is reported when total blocked count exceeds displayed blocked rows.
    const truncated = buildVisibleActivityFeed(allowedChatter, blockedHistory, 'blocked', 250, {
      maxBlockedItems: 10,
    });
    expect(truncated.items).toHaveLength(10);
    expect(truncated.truncatedBlockedCount).toBe(240);

    // Concrete deny reasons humanize cleanly on the frontend as well.
    expect(formatActivityItem(blockedHistory[1]).detail).toBe('Tab session revoked');
    expect(
      formatActivityItem({
        timestamp: now,
        badge: 'Blocked',
        badge_kind: 'blocked',
        action: 'Blocked click / typing',
        domain: 'docs.google.com',
        detail: 'target_origin_changed',
      }).detail
    ).toBe('Page navigated to a different site');
  });
});
