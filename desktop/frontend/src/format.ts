import catalog from '../../../registry/tools.json';
import type {
  ActivityFilter,
  ActivityItem,
  AIToolId,
  BrowserTargetId,
  BrowserTargetSelection,
  BuiltInRuleCategory,
  ChromeDebuggingStatus,
  PendingApproval,
  ProtectionMode,
  QuitBehavior,
  SiteGrant,
  StatusSnapshot,
  ToolConfigPreset,
  ToolConfigState,
  ToolStatus,
  ToolStatusesSnapshot,
  UpdateCheckResult,
  VisibleTabSummary,
} from './types';

export const BROWSER_TARGET_STORAGE_KEY = 'browserleash_browser_target';
export const LEGACY_BROWSER_TARGET_STORAGE_KEY = 'cdpproxy_browser_target';
export const DEFAULT_CUSTOM_DEBUG_PORT = 9222;
export const DEFAULT_VERIFY_PROMPT = 'What tabs do I have open?';
export const FULL_ACCESS_DURATION_OPTIONS = [5, 15, 30, 'until_quit'] as const;
export type FullAccessDuration = (typeof FULL_ACCESS_DURATION_OPTIONS)[number];
export const DEFAULT_FULL_ACCESS_MINUTES: FullAccessDuration = 15;

const VALID_BROWSER_TARGETS: ReadonlySet<BrowserTargetId> = new Set([
  'auto',
  'chrome',
  'brave',
  'edge',
  'arc',
  'custom',
]);

export function parseCustomPortInput(raw: string | number | null | undefined): number | null {
  if (typeof raw === 'number') {
    if (!Number.isInteger(raw) || raw < 1 || raw > 65535) {
      return null;
    }
    return raw;
  }
  const trimmed = safeTrim(raw);
  if (!/^[1-9][0-9]{0,4}$/.test(trimmed)) {
    return null;
  }
  const n = Number(trimmed);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    return null;
  }
  return n;
}

export function normalizeBrowserTarget(raw: unknown): BrowserTargetSelection {
  const fallback: BrowserTargetSelection = {
    browser: 'auto',
    customPort: DEFAULT_CUSTOM_DEBUG_PORT,
  };
  if (!raw || typeof raw !== 'object') {
    return fallback;
  }
  const obj = raw as { browser?: unknown; customPort?: unknown; custom_port?: unknown };
  const rawBrowser = typeof obj.browser === 'string' ? obj.browser.trim().toLowerCase() : '';
  const browser: BrowserTargetId = VALID_BROWSER_TARGETS.has(rawBrowser as BrowserTargetId)
    ? (rawBrowser as BrowserTargetId)
    : 'auto';
  const parsedPort = parseCustomPortInput(
    (obj.customPort ?? obj.custom_port) as string | number | null | undefined
  );
  return {
    browser,
    customPort: parsedPort ?? DEFAULT_CUSTOM_DEBUG_PORT,
  };
}

export function parseStoredBrowserTarget(raw: string | null | undefined): BrowserTargetSelection {
  const trimmed = safeTrim(raw);
  if (!trimmed) {
    return { browser: 'auto', customPort: DEFAULT_CUSTOM_DEBUG_PORT };
  }
  try {
    return normalizeBrowserTarget(JSON.parse(trimmed));
  } catch {
    return { browser: 'auto', customPort: DEFAULT_CUSTOM_DEBUG_PORT };
  }
}

export interface ChipBadgeSegments {
  prefix: string;
  profile: string;
  suffix?: string;
}

export interface ConnectedTargetBadgeView {
  tone: 'ready' | 'paused' | 'warn';
  label: string;
  segments?: ChipBadgeSegments;
}

const GENERIC_PROFILE_DISPLAY_NAMES: ReadonlySet<string> = new Set([
  'default',
  'person 1',
  'guest',
  'system profile',
  'your chrome',
]);

// Matches Unicode controls (Cc incl. C0/C1 like U+009B), format/bidi chars (Cf incl. RLO U+202E,
// isolates, ZWJ/ZWNJ), line/paragraph separators (Zl/Zp), ASCII/compatibility '@' forms, and slashes.
const DISALLOWED_PROFILE_CHAR_RE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}@\uFF20\uFE6B/\\\uFF0F\uFF3C]/u;

export function sanitizeProfileDisplayName(raw: string | null | undefined): string {
  if (typeof raw !== 'string' || raw.length === 0) {
    return '';
  }
  // Check BEFORE trimming so leading/trailing C0/C1 controls, bidi format characters,
  // or line/paragraph separators are rejected rather than silently stripped.
  if (DISALLOWED_PROFILE_CHAR_RE.test(raw)) {
    return '';
  }
  const nfkc = raw.normalize('NFKC');
  if (nfkc.includes('@') || nfkc.includes('/') || nfkc.includes('\\')) {
    return '';
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return '';
  }
  const normalized = trimmed.replace(/[<>]/g, '').replace(/\s+/g, ' ').trim();
  if (!normalized || GENERIC_PROFILE_DISPLAY_NAMES.has(normalized.toLowerCase())) {
    return '';
  }
  const chars = Array.from(normalized);
  if (chars.length > 32) {
    return chars.slice(0, 32).join('').trim();
  }
  return normalized;
}

export function formatConnectedTargetBadge(
  snap: Pick<
    StatusSnapshot,
    'running' | 'locked' | 'upstream_connected' | 'browser' | 'connected_browser' | 'connected_port' | 'connected_profile'
  > | null | undefined
): ConnectedTargetBadgeView | null {
  if (!snap || !snap.running) {
    return null;
  }
  const rawBrowser = safeTrim(snap.connected_browser) || safeTrim(snap.browser);
  const browserLabel = rawBrowser && rawBrowser.toLowerCase() !== 'browser'
    ? formatDetectedBrowserName(rawBrowser)
    : rawBrowser || '';
  const port =
    typeof snap.connected_port === 'number' &&
    Number.isInteger(snap.connected_port) &&
    snap.connected_port >= 1 &&
    snap.connected_port <= 65535
      ? snap.connected_port
      : 0;
  const profileLabel = sanitizeProfileDisplayName(snap.connected_profile);
  const portLabel = port > 0 ? `port ${port}` : '';

  const parts: string[] = [];
  if (browserLabel) {
    parts.push(browserLabel);
  }
  if (profileLabel) {
    parts.push(profileLabel);
  }
  if (portLabel) {
    parts.push(portLabel);
  }
  if (parts.length === 0) {
    return null;
  }

  let tone: 'ready' | 'paused' | 'warn' = 'ready';
  if (snap.locked) {
    tone = 'paused';
  } else if (!snap.upstream_connected) {
    tone = 'warn';
  }
  const view: ConnectedTargetBadgeView = {
    tone,
    label: parts.join(' · '),
  };
  if (profileLabel) {
    view.segments = {
      prefix: browserLabel,
      profile: profileLabel,
      ...(portLabel ? { suffix: portLabel } : {}),
    };
  }
  return view;
}

export type GuardIconState = 'idle' | 'guarding' | 'paused' | 'reconnecting';

export interface VisibleTabsTriggerView {
  label: string;
  count: number;
  separator: string;
  tailHighlight?: string;
  tailText?: string;
}

export interface StatusView {
  guardState: GuardIconState;
  cardTone: 'idle' | 'guarding' | 'paused' | 'warn';
  title: string;
  subtitle: string;
  subtitleEmphasis?: {
    prefix: string;
    highlight: string;
  };
  visibleTabsTrigger?: VisibleTabsTriggerView;
  showConnectBtn: boolean;
  connectBtnLabel: string;
  connectBtnDisabled: boolean;
  showPauseBtn: boolean;
  showResumeBtn: boolean;
  showDisconnectBtn: boolean;
  showExternalBadge: boolean;
}

export interface ProtectionModeView {
  mode: ProtectionMode;
  label: string;
  pillText: string;
  description: string;
}

export interface FullAccessView {
  active: boolean;
  remainingSeconds: number;
  countdownText: string;
  bannerLabel: string;
  canEnable: boolean;
  triggerTooltip: string;
}

export interface ApprovalCardView {
  id: string;
  headline: string;
  domain: string;
  countdownText: string;
  remainingSeconds: number;
  progressPercent: number;
  isUrgent: boolean;
  queueBadgeText: string;
  allowSiteLabel: string;
  canGrantSite: boolean;
}

export interface SiteGrantPillView {
  domain: string;
  revokeKey: string;
  remainingText: string;
  label: string;
}

export function makeApprovalCompositeKey(
  instanceId?: string,
  approvalId?: string,
  dryRun?: boolean
): string {
  const aid = safeTrim(approvalId);
  if (!aid) {
    return '';
  }
  return `${safeTrim(instanceId)}:${aid}:${dryRun === true ? 'dry' : 'real'}`;
}

export interface ApprovalActionGuard {
  onPointerDown(approvalId: string): void;
  onKeyboardActivate(approvalId: string): void;
  onHeadChanged(nextHeadApprovalId: string): void;
  clearStalePointer(): void;
  canDecide(buttonApprovalId: string, currentHeadApprovalId: string): boolean;
  reset(): void;
}

/**
 * Prevents click-jacking when the pending approval queue shifts between pointerdown
 * and click/mouseup: if the head approval identity changes mid-press, that stale pointer
 * press is invalidated so a click intended for the previous request can NEVER decide the
 * next one, while deliberate fresh keyboard activation (Tab + Enter/Space) on the newly
 * rendered button still fires on the very first press.
 */
export function createApprovalActionGuard(): ApprovalActionGuard {
  let armedApprovalId = '';
  let invalidated = false;

  return {
    onPointerDown(approvalId: string) {
      armedApprovalId = safeTrim(approvalId);
      invalidated = false;
    },
    onKeyboardActivate(approvalId: string) {
      armedApprovalId = safeTrim(approvalId);
      invalidated = false;
    },
    onHeadChanged(nextHeadApprovalId: string) {
      const next = safeTrim(nextHeadApprovalId);
      if (armedApprovalId && armedApprovalId !== next) {
        invalidated = true;
      }
    },
    clearStalePointer() {
      if (invalidated) {
        armedApprovalId = '';
        invalidated = false;
      }
    },
    canDecide(buttonApprovalId: string, currentHeadApprovalId: string): boolean {
      const btnId = safeTrim(buttonApprovalId);
      const headId = safeTrim(currentHeadApprovalId);
      if (!btnId || !headId || btnId !== headId) {
        return false;
      }

      const wasInvalidated = invalidated;
      const armed = armedApprovalId;
      armedApprovalId = '';
      invalidated = false;

      if (wasInvalidated) {
        return false;
      }
      if (armed && armed !== btnId) {
        return false;
      }
      return true;
    },
    reset() {
      armedApprovalId = '';
      invalidated = false;
    },
  };
}

export interface TestGuardRunToken {
  gen: number;
  sessionKey: string;
}

export interface TestGuardRunController {
  isBusy(): boolean;
  start(sessionKey: string, onTimeout: (gen: number) => void): TestGuardRunToken | null;
  isActive(gen: number, currentSessionKey: string): boolean;
  finish(gen: number): boolean;
  syncSession(currentSessionKey: string): boolean;
  dispose(): void;
}

export function getGuardTestSessionKey(
  snap: Pick<StatusSnapshot, 'running' | 'locked' | 'upstream_connected' | 'instance_id' | 'listen_addr' | 'mode'> | null | undefined
): string {
  if (!snap || !snap.running || snap.locked || !snap.upstream_connected) {
    return '';
  }
  const inst = safeTrim(snap.instance_id);
  const addr = safeTrim(snap.listen_addr);
  const mode = safeTrim(snap.mode);
  return `${inst}|${addr}|${mode}`;
}

/**
 * Tracks a single in-flight Test Guard run with monotonic generation IDs, session-boundary
 * invalidation (disconnect / lock / reconnect to a different instance), and a UI-side
 * deadline so abandoned or hung bridge calls can never leave buttons stuck on "Testing…"
 * or surface late results onto a newer session.
 */
export function createTestGuardRunController(
  timeoutMs = 8000,
  timers: {
    setTimeout: (fn: () => void, ms: number) => unknown;
    clearTimeout: (id: unknown) => void;
  } = {
    setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
    clearTimeout: (id) => globalThis.clearTimeout(id as ReturnType<typeof setTimeout>),
  }
): TestGuardRunController {
  let nextGen = 0;
  let active: { gen: number; sessionKey: string; timerId: unknown | null } | null = null;

  const clearTimer = () => {
    if (active && active.timerId !== null) {
      timers.clearTimeout(active.timerId);
      active.timerId = null;
    }
  };

  return {
    isBusy(): boolean {
      return active !== null;
    },
    start(sessionKey: string, onTimeout: (gen: number) => void): TestGuardRunToken | null {
      const key = safeTrim(sessionKey);
      if (active !== null || !key) {
        return null;
      }
      const gen = ++nextGen;
      const run: { gen: number; sessionKey: string; timerId: unknown | null } = {
        gen,
        sessionKey: key,
        timerId: null,
      };
      active = run;
      if (timeoutMs > 0 && Number.isFinite(timeoutMs)) {
        run.timerId = timers.setTimeout(() => {
          if (active !== run) {
            return;
          }
          run.timerId = null;
          active = null;
          nextGen += 1;
          onTimeout(gen);
        }, timeoutMs);
      }
      return { gen, sessionKey: key };
    },
    isActive(gen: number, currentSessionKey: string): boolean {
      if (!active || active.gen !== gen) {
        return false;
      }
      const cur = safeTrim(currentSessionKey);
      return Boolean(cur) && active.sessionKey === cur;
    },
    finish(gen: number): boolean {
      if (!active || active.gen !== gen) {
        return false;
      }
      clearTimer();
      active = null;
      return true;
    },
    syncSession(currentSessionKey: string): boolean {
      if (!active) {
        return false;
      }
      const cur = safeTrim(currentSessionKey);
      if (cur && active.sessionKey === cur) {
        return false;
      }
      clearTimer();
      active = null;
      nextGen += 1;
      return true;
    },
    dispose(): void {
      clearTimer();
      active = null;
      nextGen += 1;
    },
  };
}

export interface ToolPresetMeta {
  id: AIToolId;
  label: string;
  defaultPasteHint: string;
  defaultConfigPath: string;
  defaultNextStep: string;
}

export interface ToolCopyFeedback {
  pillText: string;
  hintText: string;
}

export interface ToolSetupDrawerView {
  tool: AIToolId;
  label: string;
  badgeText: string;
  configPath: string;
  codeSnippet: string;
  nextStep: string;
}

export interface ToolHeaderSummaryView {
  pillText: string;
  pillTone: 'neutral' | 'ok' | 'next';
  hintText: string;
  emphasizeStep: boolean;
}

export interface ToolDrawerActionView {
  state: ToolConfigState;
  stateLabel: string;
  stateTone: 'neutral' | 'ok' | 'warn' | 'error';
  noviceHeadline: string;
  noviceSubtext: string;
  showVerifyPrompt: boolean;
  verifyPrompt: string;
  expandExpertByDefault: boolean;
  showAutoConnect: boolean;
  autoConnectLabel: string;
  autoConnectPrimary: boolean;
  autoConnectDisabled: boolean;
  guidanceText: string;
  guidanceTone: 'neutral' | 'ok' | 'error';
  secondaryNote: string;
  expandSnippetByDefault: boolean;
}

export interface ActivityFooterView {
  dotTone: 'idle' | 'live' | 'paused';
  statusText: string;
  canTestGuard: boolean;
  testButtonTooltip: string;
}

export interface ActivitySummaryView {
  badgeText: string;
  badgeTone: 'clear' | 'blocked';
}

export interface BlockedSitesDialogView {
  note: string;
  sites: string[];
  builtInSites: string[];
  customSites: string[];
  allowedSites: string[];
  canEdit: boolean;
  isUnknown: boolean;
  emptyNote: string;
}

export interface UpdateView {
  message: string;
  tone: 'neutral' | 'accent' | 'error';
  releaseURL: string;
  showOpenReleases: boolean;
}

export type ActivityIconKind = 'allowed' | 'blocked' | 'shield' | 'paused' | 'warning' | 'neutral';

export type ActivityTone = 'allowed' | 'blocked' | 'protected' | 'warning' | 'neutral';

export interface FormattedActivity {
  iconKind: ActivityIconKind;
  tone: ActivityTone;
  badge: string;
  action: string;
  domain: string;
  headline: string;
  detail: string;
  subtitle: string;
  relativeTime: string;
  isSelfTest: boolean;
}

export interface ChromeDebugChipView {
  tone: 'ready' | 'warn' | 'neutral';
  label: string;
  showCopyButton: boolean;
  segments?: ChipBadgeSegments;
}

export function formatDetectedBrowserName(raw?: string): string {
  const cleaned = safeTrim(raw);
  if (!cleaned) {
    return 'Chrome';
  }
  switch (cleaned.toLowerCase()) {
    case 'auto':
    case 'chrome':
    case 'google chrome':
    case 'google-chrome':
      return 'Chrome';
    case 'chromium':
      return 'Chromium';
    case 'brave':
    case 'brave browser':
    case 'brave-browser':
      return 'Brave';
    case 'edge':
    case 'msedge':
    case 'microsoft edge':
    case 'microsoft-edge':
      return 'Edge';
    case 'arc':
      return 'Arc';
    default:
      return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
  }
}

export function formatBrowserInspectURL(browser?: string): string {
  switch (safeTrim(browser).toLowerCase()) {
    case 'brave':
    case 'brave browser':
    case 'brave-browser':
      return 'brave://inspect/#remote-debugging';
    case 'edge':
    case 'msedge':
    case 'microsoft edge':
    case 'microsoft-edge':
      return 'edge://inspect/#remote-debugging';
    default:
      return 'chrome://inspect/#remote-debugging';
  }
}

export interface DisconnectedHeroView {
  resolvedBrowserName: string;
  title: string;
  subtitle: string;
  step1LeadStrong: string;
  step1LeadMid: string;
  step1LeadTail: string;
  inspectURL: string;
  copyBtnLabel: string;
  autoOptionLabel: string;
  connectBtnLabel: string;
  connectErrorFallback: string;
  debugChip: ChromeDebugChipView | null;
}

/**
 * Formats the disconnected Hero Card (header, Step 1 copy + inspect URL, Step 2 Auto-detect
 * option text, debug status chip, and primary CTA button) from one unified browser resolution
 * so Step 1, Step 2, and the CTA button never contradict each other.
 */
export function formatDisconnectedHeroView(
  target: BrowserTargetSelection,
  probeStatus?: ChromeDebuggingStatus | null,
  busy = false
): DisconnectedHeroView {
  if (target.browser === 'custom') {
    const port = parseCustomPortInput(target.customPort);
    const hasPort = port !== null;
    const portTitle = hasPort ? `Port ${port}` : 'Custom port';
    const portPhrase = hasPort ? `port ${port}` : 'your custom port';
    const inspectURL = 'chrome://inspect/#remote-debugging';
    const matchesCustomProbe =
      hasPort &&
      probeStatus?.source === 'custom-port' &&
      typeof probeStatus.port === 'number' &&
      probeStatus.port === port;
    return {
      resolvedBrowserName: '',
      title: `${portTitle} not connected`,
      subtitle: hasPort
        ? `Enable remote debugging on port ${port}.`
        : 'Enter a local debugging port (1–65535).',
      step1LeadStrong: 'Enable',
      step1LeadMid: ' ',
      step1LeadTail: ` on ${portPhrase}:`,
      inspectURL,
      copyBtnLabel: `Copy ${inspectURL}`,
      autoOptionLabel: 'Auto-detect',
      connectBtnLabel: busy ? 'Connecting…' : hasPort ? `Connect port ${port}` : 'Connect custom port',
      connectErrorFallback: `Could not connect on ${portPhrase}. Make sure Remote Debugging is on.`,
      debugChip: matchesCustomProbe ? formatChromeDebugStatusView(probeStatus, null) : null,
    };
  }

  let resolvedBrowserName = '';
  let autoOptionLabel = 'Auto-detect';
  let effectiveProbe: ChromeDebuggingStatus | null | undefined = probeStatus;
  let debugChip: ChromeDebugChipView | null = null;

  if (target.browser !== 'auto') {
    resolvedBrowserName = formatDetectedBrowserName(target.browser);
    if (effectiveProbe) {
      if (effectiveProbe.source === 'custom-port') {
        effectiveProbe = null;
      } else {
        const rawProbeBrowser = safeTrim(effectiveProbe.browser).toLowerCase();
        if (!rawProbeBrowser || rawProbeBrowser === 'auto') {
          // Bind unnamed probe fallbacks (e.g. semaphore timeout) to the selected browser
          // so Brave/Edge/Arc users are never told to "Open Chrome first".
          effectiveProbe = { ...effectiveProbe, browser: target.browser };
        } else if (target.browser === 'chrome' && rawProbeBrowser === 'chromium') {
          // Harmonize Chromium readiness probe under the explicit Chrome picker option.
          effectiveProbe = { ...effectiveProbe, browser: 'chrome' };
        } else if (
          rawProbeBrowser !== 'browser' &&
          formatDetectedBrowserName(rawProbeBrowser).toLowerCase() !== resolvedBrowserName.toLowerCase()
        ) {
          effectiveProbe = null;
        }
      }
    }
    debugChip = formatChromeDebugStatusView(effectiveProbe, null);
  } else {
    if (effectiveProbe?.source === 'custom-port') {
      effectiveProbe = null;
    }
    debugChip = formatChromeDebugStatusView(effectiveProbe, null);
    if (effectiveProbe && (effectiveProbe.state === 'ready' || effectiveProbe.state === 'debugging_off')) {
      const rawProbeBrowser = safeTrim(effectiveProbe.browser).toLowerCase();
      if (rawProbeBrowser !== 'browser') {
        resolvedBrowserName = formatDetectedBrowserName(effectiveProbe.browser);
        autoOptionLabel = `${resolvedBrowserName} (Auto-detect)`;
      }
    } else if (
      effectiveProbe &&
      effectiveProbe.state === 'chrome_not_running' &&
      !safeTrim(effectiveProbe.browser) &&
      debugChip
    ) {
      debugChip = {
        ...debugChip,
        label: 'Open a browser first',
      };
    }
  }

  const isNamed = Boolean(resolvedBrowserName) && resolvedBrowserName.toLowerCase() !== 'browser';
  const inspectURL = formatBrowserInspectURL(isNamed ? resolvedBrowserName : 'chrome');
  const displayTarget = isNamed ? resolvedBrowserName : 'Browser';
  const openInPhrase = isNamed ? `Open in ${resolvedBrowserName}` : 'Open in your browser';

  return {
    resolvedBrowserName: isNamed ? resolvedBrowserName : '',
    title: `${displayTarget} not connected`,
    subtitle: 'Turn on remote debugging once.',
    step1LeadStrong: openInPhrase,
    step1LeadMid: ' and turn on ',
    step1LeadTail: ':',
    inspectURL,
    copyBtnLabel: `Copy ${inspectURL}`,
    autoOptionLabel,
    connectBtnLabel: busy ? 'Connecting…' : `Connect ${displayTarget}`,
    connectErrorFallback: `Could not connect to ${isNamed ? resolvedBrowserName : 'your browser'}. Make sure Remote Debugging is on.`,
    debugChip,
  };
}

export function resolveConnectedBrowserLabel(
  snap?: Pick<StatusSnapshot, 'connected_browser' | 'browser'> | null
): string {
  const raw = safeTrim(snap?.connected_browser) || safeTrim(snap?.browser);
  if (!raw || raw.toLowerCase() === 'browser' || raw.toLowerCase() === 'custom') {
    return 'Browser';
  }
  return formatDetectedBrowserName(raw);
}

export interface ConnectOutcomeFeedback {
  kind: 'stale_superseded' | 'connected' | 'failed';
  toast: string;
  errorText: string;
  shouldRefreshConnectedData: boolean;
  shouldRefreshProbe: boolean;
}

/**
 * Resolves user-facing connect feedback strictly against the latest accepted status snapshot
 * so an out-of-order stale Connect RPC response (e.g. event running(12) -> event stopped(13)
 * -> connectResponse(12)) can NEVER announce "connected and protected" over a stopped state.
 */
export function resolveConnectOutcomeFeedback(
  rpcSnap: StatusSnapshot | null | undefined,
  currentAcceptedSnap: StatusSnapshot | null | undefined,
  rpcApplied: boolean,
  fallbackError: string,
  hasConnectedAI = true
): ConnectOutcomeFeedback {
  const readyToast = (browserName: string) =>
    hasConnectedAI ? `${browserName} connected and protected` : `${browserName} ready — connect an AI tool`;
  if (!rpcApplied) {
    const rpcSeq = normalizeSeq(rpcSnap?.snapshot_seq);
    const curSeq = normalizeSeq(currentAcceptedSnap?.snapshot_seq);
    const supersededByNewerSeq = rpcSeq > 0 && curSeq > rpcSeq;

    if (!rpcSnap?.running || !currentAcceptedSnap?.running || supersededByNewerSeq) {
      return {
        kind: 'stale_superseded',
        toast: '',
        errorText: '',
        shouldRefreshConnectedData: false,
        shouldRefreshProbe: false,
      };
    }

    const connectedName = resolveConnectedBrowserLabel(currentAcceptedSnap);
    const toast = currentAcceptedSnap.locked
      ? 'Guard paused'
      : currentAcceptedSnap.upstream_connected
        ? readyToast(connectedName)
        : safeTrim(currentAcceptedSnap.user_message) || `Connecting to ${connectedName}…`;
    return {
      kind: 'connected',
      toast,
      errorText: '',
      shouldRefreshConnectedData: true,
      shouldRefreshProbe: false,
    };
  }

  if (rpcSnap?.running) {
    const connectedName = resolveConnectedBrowserLabel(rpcSnap);
    const toast = rpcSnap.locked
      ? 'Guard paused'
      : rpcSnap.upstream_connected
        ? readyToast(connectedName)
        : safeTrim(rpcSnap.user_message) || `Connecting to ${connectedName}…`;
    return {
      kind: 'connected',
      toast,
      errorText: '',
      shouldRefreshConnectedData: true,
      shouldRefreshProbe: false,
    };
  }

  return {
    kind: 'failed',
    toast: '',
    errorText: safeTrim(rpcSnap?.user_message) ? '' : fallbackError,
    shouldRefreshConnectedData: false,
    shouldRefreshProbe: true,
  };
}

export function formatChromeDebugStatusView(
  status: ChromeDebuggingStatus | null | undefined,
  snap?: Pick<StatusSnapshot, 'running' | 'locked' | 'upstream_connected'> | null
): ChromeDebugChipView | null {
  if (snap?.running && snap.upstream_connected && !snap.locked) {
    return {
      tone: 'ready',
      label: 'Connected & guarding',
      showCopyButton: false,
    };
  }
  if (!status || typeof status !== 'object') {
    return null;
  }
  const browserLabel = formatDetectedBrowserName(status.browser);
  const port =
    typeof status.port === 'number' && Number.isFinite(status.port) && status.port > 0
      ? Math.floor(status.port)
      : 0;

  if (status.source === 'custom-port') {
    if (status.state === 'ready') {
      return {
        tone: 'ready',
        label: port > 0 ? `Port ${port} debugging ready` : 'Custom port debugging ready',
        showCopyButton: false,
      };
    }
    return {
      tone: 'warn',
      label: port > 0 ? `Port ${port} not listening` : 'Custom port not listening',
      showCopyButton: false,
    };
  }

  switch (status.state) {
    case 'ready': {
      const profileLabel = sanitizeProfileDisplayName(status.profile_name);
      if (profileLabel) {
        const prefix = `${browserLabel} ready`;
        const suffix = port > 0 ? `port ${port}` : '';
        return {
          tone: 'ready',
          label: suffix ? `${prefix} · ${profileLabel} · ${suffix}` : `${prefix} · ${profileLabel}`,
          showCopyButton: false,
          segments: {
            prefix,
            profile: profileLabel,
            ...(suffix ? { suffix } : {}),
          },
        };
      }
      return {
        tone: 'ready',
        label:
          port > 0
            ? `${browserLabel} debugging ready · port ${port}`
            : `${browserLabel} debugging ready`,
        showCopyButton: false,
      };
    }
    case 'debugging_off':
      return {
        tone: 'warn',
        label: `${browserLabel} debugging is off`,
        showCopyButton: true,
      };
    case 'chrome_not_running': {
      const explicitBrowser = safeTrim(status.browser).toLowerCase();
      const targetName =
        explicitBrowser && explicitBrowser !== 'auto' && explicitBrowser !== 'chrome'
          ? browserLabel
          : 'Chrome';
      return {
        tone: 'neutral',
        label: `Open ${targetName} first`,
        showCopyButton: false,
      };
    }
    default:
      return null;
  }
}

export const AI_TOOL_PRESETS: readonly ToolPresetMeta[] = [
  ...catalog.tools.flatMap(({ id, name, config }) => {
    if (!config) return [];
    const path = `~/${config.path}`;
    return [{
      id, label: name,
      defaultPasteHint: `Paste in ${name} config (${path})`,
      defaultConfigPath: path,
      defaultNextStep: `Merge the chrome-devtools entry into ${path}. ${config.restart}`,
    }];
  }),
  {
    id: 'other', label: 'Other',
    defaultPasteHint: 'Paste in any MCP-compatible AI tool',
    defaultConfigPath: 'Your MCP client config',
    defaultNextStep: 'Merge the chrome-devtools entry into mcpServers and restart your app.',
  },
];

export const DEFAULT_TOOL_HINT = 'Pick your AI tool for 1-click setup — no manual JSON editing.';

function safeTrim(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function normalizeSeq(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0
    ? Math.floor(value)
    : 0;
}

export interface StatusSyncGuard {
  beginRequest(): number;
  shouldApplyEvent(snap: Pick<StatusSnapshot, 'snapshot_seq'> | null | undefined): boolean;
  shouldApplyRpc(
    snap: Pick<StatusSnapshot, 'snapshot_seq'> | null | undefined,
    requestEpoch: number
  ): boolean;
}

/**
 * Guards UI state against stale out-of-order GetStatus / RPC responses overwriting
 * newer live status events. Combines backend monotonic `snapshot_seq` (when present)
 * with a local monotonic epoch counter (for mocks or older backends omitting `snapshot_seq`).
 */
export function createStatusSyncGuard(): StatusSyncGuard {
  let epoch = 0;
  let lastAppliedSeq = 0;

  return {
    beginRequest(): number {
      return epoch;
    },
    shouldApplyEvent(snap): boolean {
      if (!snap || typeof snap !== 'object') {
        return false;
      }
      const seq = normalizeSeq(snap.snapshot_seq);
      if (seq > 0) {
        if (seq < lastAppliedSeq) {
          return false;
        }
        lastAppliedSeq = seq;
      }
      epoch += 1;
      return true;
    },
    shouldApplyRpc(snap, requestEpoch): boolean {
      if (!snap || typeof snap !== 'object') {
        return false;
      }
      const seq = normalizeSeq(snap.snapshot_seq);
      if (seq > 0) {
        if (seq < lastAppliedSeq) {
          return false;
        }
        if (seq === lastAppliedSeq && epoch > requestEpoch) {
          return false;
        }
        lastAppliedSeq = seq;
        epoch += 1;
        return true;
      }
      if (epoch > requestEpoch) {
        return false;
      }
      epoch += 1;
      return true;
    },
  };
}

export function formatClientsCount(count: number): string {
  const safe = typeof count === 'number' && Number.isFinite(count) ? count : 0;
  const n = Math.max(0, Math.floor(safe));
  if (n === 0) return 'Ready for AI tools';
  if (n === 1) return '1 AI tool';
  return `${n} AI tools`;
}

function formatGuardingProtectionClause(snap: StatusSnapshot): string {
  if (snap.blocked_sites_unknown) {
    return 'Protection rules are managed by your external CLI.';
  }
  const blockedCount =
    typeof snap.blocked_sites_count === 'number' && Number.isFinite(snap.blocked_sites_count)
      ? snap.blocked_sites_count
      : Array.isArray(snap.blocked_sites)
        ? snap.blocked_sites.length
        : 0;
  if (blockedCount === 0) {
    return 'No sites are currently blocked by your active policy.';
  }
  if (snap.managed_by_cli) {
    return 'Protected sites stay hidden under your external CLI rules.';
  }
  const hasAllowedOverrides = Array.isArray(snap.allowed_sites) && snap.allowed_sites.length > 0;
  if (snap.has_custom_policy || hasAllowedOverrides) {
    return 'Protected sites stay hidden under your custom rules.';
  }
  return 'Banking, mail, and login tabs stay hidden.';
}

export function formatStatusView(
  snap: StatusSnapshot,
  target?: BrowserTargetSelection | null,
  probeStatus?: ChromeDebuggingStatus | null
): StatusView {
  const rawConnectedBrowser = safeTrim(snap.connected_browser) || safeTrim(snap.browser);
  const browser = rawConnectedBrowser || 'Browser';
  const clientsLabel = formatClientsCount(snap.active_clients);

  if (snap.mode === 'starting') {
    const startMsg = safeTrim(snap.user_message);
    let startingLabel = rawConnectedBrowser && rawConnectedBrowser.toLowerCase() !== 'browser'
      ? rawConnectedBrowser
      : '';
    if (!startingLabel && target) {
      if (target.browser === 'custom') {
        startingLabel =
          target.customPort >= 1 && target.customPort <= 65535
            ? `port ${target.customPort}`
            : 'custom port';
      } else if (target.browser !== 'auto') {
        startingLabel = formatDetectedBrowserName(target.browser);
      }
    }
    const connectNoun = startingLabel || 'your browser';
    return {
      guardState: 'reconnecting',
      cardTone: 'warn',
      title: `Connecting to ${connectNoun}…`,
      subtitle: startMsg || `Check ${connectNoun} and click Allow to finish connecting.`,
      showConnectBtn: true,
      connectBtnLabel: 'Connecting…',
      connectBtnDisabled: true,
      showPauseBtn: false,
      showResumeBtn: false,
      showDisconnectBtn: false,
      showExternalBadge: false,
    };
  }

  if (!snap.running) {
    let idleTitle = 'Ready to guard Chrome';
    if (target?.browser === 'custom') {
      idleTitle =
        target.customPort >= 1 && target.customPort <= 65535
          ? `Ready to guard port ${target.customPort}`
          : 'Ready to guard custom port';
    } else if (target && target.browser !== 'auto') {
      idleTitle = `Ready to guard ${formatDetectedBrowserName(target.browser)}`;
    } else if (
      probeStatus &&
      (probeStatus.state === 'ready' || probeStatus.state === 'debugging_off') &&
      safeTrim(probeStatus.browser)
    ) {
      const detected = formatDetectedBrowserName(probeStatus.browser);
      idleTitle =
        detected.toLowerCase() === 'browser'
          ? 'Ready to guard your browser'
          : `Ready to guard ${detected}`;
    }
    return {
      guardState: 'idle',
      cardTone: 'idle',
      title: idleTitle,
      subtitle: 'Connect your browser once so AI tools can browse safely.',
      showConnectBtn: true,
      connectBtnLabel: 'Connect Browser',
      connectBtnDisabled: false,
      showPauseBtn: false,
      showResumeBtn: false,
      showDisconnectBtn: false,
      showExternalBadge: false,
    };
  }

  if (snap.locked) {
    return {
      guardState: 'paused',
      cardTone: 'paused',
      title: 'All AI Paused',
      subtitle: 'BrowserLeash disconnected all AI tools.',
      showConnectBtn: false,
      connectBtnLabel: 'Connect Browser',
      connectBtnDisabled: false,
      showPauseBtn: false,
      showResumeBtn: true,
      showDisconnectBtn: !snap.managed_by_cli,
      showExternalBadge: snap.managed_by_cli,
    };
  }

  if (!snap.upstream_connected) {
    const statusMsg = safeTrim(snap.user_message);
    const isUnconfirmedExternal = snap.managed_by_cli && Boolean(statusMsg);
    return {
      guardState: 'reconnecting',
      cardTone: 'warn',
      title: isUnconfirmedExternal ? 'Reconnecting to External CLI…' : 'Browser Disconnected',
      subtitle: isUnconfirmedExternal ? statusMsg : `Reconnecting to ${browser}…`,
      showConnectBtn: false,
      connectBtnLabel: 'Connect Browser',
      connectBtnDisabled: false,
      showPauseBtn: true,
      showResumeBtn: false,
      showDisconnectBtn: !snap.managed_by_cli,
      showExternalBadge: snap.managed_by_cli,
    };
  }

  const fullAccessActive = Boolean(
    snap.running &&
      !snap.locked &&
      snap.upstream_connected &&
      snap.full_access?.active &&
      (snap.full_access.until_quit || computeFullAccessRemainingSeconds(snap.full_access) > 0)
  );
  const protectionClause = fullAccessActive
    ? 'Temporary full access is active across open web tabs.'
    : formatGuardingProtectionClause(snap);
  const hasTabCounts =
    typeof snap.visible_tabs === 'number' &&
    Number.isFinite(snap.visible_tabs) &&
    typeof snap.hidden_tabs === 'number' &&
    Number.isFinite(snap.hidden_tabs);

  let guardingSubtitle: string;
  let guardingSubtitleEmphasis: StatusView['subtitleEmphasis'];
  let guardingVisibleTabsTrigger: VisibleTabsTriggerView | undefined;
  if (hasTabCounts) {
    const visibleTabs = Math.max(0, Math.floor(snap.visible_tabs as number));
    const hiddenTabs = Math.max(0, Math.floor(snap.hidden_tabs as number));
    const visibleLabel = visibleTabs === 1 ? '1 tab visible' : `${visibleTabs} tabs visible`;
    if (fullAccessActive) {
      const warnTail = 'Temporary full access active';
      guardingSubtitle = `${visibleLabel} · ${warnTail}`;
      guardingSubtitleEmphasis = {
        prefix: `${visibleLabel} · `,
        highlight: warnTail,
      };
      guardingVisibleTabsTrigger = {
        label: visibleLabel,
        count: visibleTabs,
        separator: ' · ',
        tailHighlight: warnTail,
      };
    } else if (hiddenTabs > 0) {
      const hiddenLabel =
        hiddenTabs === 1 ? '1 sensitive tab hidden' : `${hiddenTabs} sensitive tabs hidden`;
      guardingSubtitle = `${visibleLabel} · ${hiddenLabel}`;
      guardingSubtitleEmphasis = {
        prefix: `${visibleLabel} · `,
        highlight: hiddenLabel,
      };
      guardingVisibleTabsTrigger = {
        label: visibleLabel,
        count: visibleTabs,
        separator: ' · ',
        tailHighlight: hiddenLabel,
      };
    } else {
      guardingSubtitle = `${visibleLabel} · ${protectionClause}`;
      guardingVisibleTabsTrigger = {
        label: visibleLabel,
        count: visibleTabs,
        separator: ' · ',
        tailText: protectionClause,
      };
    }
  } else {
    guardingSubtitle = snap.managed_by_cli
      ? `${clientsLabel} · ${protectionClause}`
      : `One approved session · ${protectionClause}`;
  }

  if (snap.managed_by_cli) {
    return {
      guardState: fullAccessActive ? 'reconnecting' : 'guarding',
      cardTone: fullAccessActive ? 'warn' : 'guarding',
      title: fullAccessActive
        ? `Full Access · ${browser} (External)`
        : `Guarding ${browser} (External)`,
      subtitle: guardingSubtitle,
      subtitleEmphasis: guardingSubtitleEmphasis,
      visibleTabsTrigger: guardingVisibleTabsTrigger,
      showConnectBtn: false,
      connectBtnLabel: 'Connect Browser',
      connectBtnDisabled: false,
      showPauseBtn: true,
      showResumeBtn: false,
      showDisconnectBtn: false,
      showExternalBadge: true,
    };
  }

  return {
    guardState: fullAccessActive ? 'reconnecting' : 'guarding',
    cardTone: fullAccessActive ? 'warn' : 'guarding',
    title: fullAccessActive
      ? `Full Access · ${browser}`
      : `Guarding ${browser} · ${clientsLabel}`,
    subtitle: guardingSubtitle,
    subtitleEmphasis: guardingSubtitleEmphasis,
    visibleTabsTrigger: guardingVisibleTabsTrigger,
    showConnectBtn: false,
    connectBtnLabel: 'Connect Browser',
    connectBtnDisabled: false,
    showPauseBtn: true,
    showResumeBtn: false,
    showDisconnectBtn: true,
    showExternalBadge: false,
  };
}

export function computeFullAccessRemainingSeconds(
  fa: StatusSnapshot['full_access'] | null | undefined,
  nowMs: number = Date.now()
): number {
  if (!fa || !fa.active || fa.until_quit) {
    return 0;
  }
  const expISO = safeTrim(fa.expires_at);
  if (expISO) {
    const expMs = Date.parse(expISO);
    if (!Number.isNaN(expMs)) {
      return Math.max(0, Math.ceil((expMs - nowMs) / 1000));
    }
  }
  if (typeof fa.remaining_seconds === 'number' && Number.isFinite(fa.remaining_seconds)) {
    return Math.max(0, Math.floor(fa.remaining_seconds));
  }
  return 0;
}

export function formatFullAccessCountdown(remainingSeconds: number): string {
  const safe =
    typeof remainingSeconds === 'number' && Number.isFinite(remainingSeconds)
      ? Math.max(0, Math.floor(remainingSeconds))
      : 0;
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function formatFullAccessView(
  snap: StatusSnapshot | null | undefined,
  nowMs: number = Date.now(),
  runtimeSupported = true
): FullAccessView {
  const remainingSeconds =
    snap?.running && !snap.locked
      ? computeFullAccessRemainingSeconds(snap.full_access, nowMs)
      : 0;
  const active = Boolean(snap?.running && !snap.locked && snap.full_access?.active && (snap.full_access.until_quit || remainingSeconds > 0));
  const countdownText = snap?.full_access?.until_quit ? 'until quit' : formatFullAccessCountdown(remainingSeconds);
  const canEnable = Boolean(
    runtimeSupported && snap?.running && !snap.locked && snap.upstream_connected
  );
  let triggerTooltip = 'Temporarily allow AI full access across open web tabs';
  if (!runtimeSupported) {
    triggerTooltip = 'Temporary full access is unavailable in this runtime.';
  } else if (!snap?.running) {
    triggerTooltip = 'Connect your browser first to use temporary full access.';
  } else if (snap.locked) {
    triggerTooltip = 'Resume Guard first to use temporary full access.';
  } else if (!snap.upstream_connected) {
    triggerTooltip = 'Waiting for browser connection to resume.';
  }
  return {
    active,
    remainingSeconds,
    countdownText,
    bannerLabel: active ? (snap?.full_access?.until_quit ? 'Full Access active (until quit)' : `Full Access · ${countdownText} left`) : '',
    canEnable,
    triggerTooltip,
  };
}

export interface ProtectionModeContext {
  blockedSitesCount?: number;
  blockedSitesUnknown?: boolean;
  managedByCLI?: boolean;
  hasCustomPolicy?: boolean;
  allowedSitesCount?: number;
}

export function resolveProtectionMode(
  snap: Pick<StatusSnapshot, 'protection_mode' | 'readonly'> | null | undefined
): ProtectionMode {
  const raw = safeTrim(snap?.protection_mode).toLowerCase();
  if (raw === 'look_only' || raw === 'ask_risky' || raw === 'safe_assist') {
    return raw;
  }
  return snap?.readonly ? 'look_only' : 'safe_assist';
}

export function formatProtectionModeView(
  modeOrReadOnly: ProtectionMode | boolean,
  ctx?: ProtectionModeContext
): ProtectionModeView {
  const mode: ProtectionMode =
    typeof modeOrReadOnly === 'boolean'
      ? modeOrReadOnly
        ? 'look_only'
        : 'safe_assist'
      : modeOrReadOnly;

  if (mode === 'look_only') {
    return {
      mode: 'look_only',
      label: 'Look Only',
      pillText: 'Safe default',
      description: 'View only — AI reads pages and screenshots, but cannot click, type, or read cookies.',
    };
  }

  if (mode === 'ask_risky') {
    if (ctx?.blockedSitesUnknown) {
      return {
        mode: 'ask_risky',
        label: 'Ask on Risky',
        pillText: '1-sec approval',
        description:
          'Reads freely and asks you before clicking, typing, or running scripts under your external CLI rules.',
      };
    }
    if (typeof ctx?.blockedSitesCount === 'number' && ctx.blockedSitesCount === 0) {
      return {
        mode: 'ask_risky',
        label: 'Ask on Risky',
        pillText: '1-sec approval',
        description:
          'Reads freely and asks you before clicking, typing, scripts, cookies, or file uploads under your current protection rules.',
      };
    }
    if (ctx?.managedByCLI) {
      return {
        mode: 'ask_risky',
        label: 'Ask on Risky',
        pillText: '1-sec approval',
        description:
          'Reads freely and asks you before clicking, typing, or scripts; protected sites follow your external CLI rules.',
      };
    }
    if (ctx?.hasCustomPolicy || (typeof ctx?.allowedSitesCount === 'number' && ctx.allowedSitesCount > 0)) {
      return {
        mode: 'ask_risky',
        label: 'Ask on Risky',
        pillText: '1-sec approval',
        description:
          'Reads freely and asks you before clicking, typing, or scripts; protected sites follow your custom rules.',
      };
    }
    return {
      mode: 'ask_risky',
      label: 'Ask on Risky',
      pillText: '1-sec approval',
      description:
        'Reads freely and asks you before clicking, typing, or scripts; banking, mail, and login tabs stay hidden.',
    };
  }

  if (ctx?.blockedSitesUnknown) {
    return {
      mode: 'safe_assist',
      label: 'Auto (Safe)',
      pillText: 'Auto on normal',
      description:
        'Clicks and types on pages without prompts according to the protection rules managed by your external CLI.',
    };
  }
  if (typeof ctx?.blockedSitesCount === 'number' && ctx.blockedSitesCount === 0) {
    return {
      mode: 'safe_assist',
      label: 'Auto (Safe)',
      pillText: 'Auto on normal',
      description: 'Clicks and types on pages without prompts according to your current protection rules.',
    };
  }
  if (ctx?.managedByCLI) {
    return {
      mode: 'safe_assist',
      label: 'Auto (Safe)',
      pillText: 'Auto on normal',
      description:
        'Clicks and types on pages without prompts while protected sites stay hidden under your external CLI rules.',
    };
  }
  if (ctx?.hasCustomPolicy || (typeof ctx?.allowedSitesCount === 'number' && ctx.allowedSitesCount > 0)) {
    return {
      mode: 'safe_assist',
      label: 'Auto (Safe)',
      pillText: 'Auto on normal',
      description:
        'Clicks and types on pages without prompts while protected sites stay hidden under your custom rules.',
    };
  }
  return {
    mode: 'safe_assist',
    label: 'Auto (Safe)',
    pillText: 'Auto on normal',
    description:
      'Clicks and types on normal pages without prompts; banking, mail, and login sites stay hidden.',
  };
}

export function formatApprovalHeadline(actionSummary: string): string {
  const summary = safeTrim(actionSummary);
  switch (summary.toLowerCase()) {
    case 'run javascript on page':
      return 'AI wants to run JavaScript';
    case 'click or type on page':
      return 'AI wants to click or type';
    case 'upload local file':
      return 'AI wants to upload a local file';
    case 'change download settings':
      return 'AI wants to change download settings';
    case 'grant browser permission':
      return 'AI wants to grant a browser permission';
    case 'modify browser cookies':
      return 'AI wants to modify cookies';
    case 'override location':
      return 'AI wants to override your location';
    case 'inject startup script':
      return 'AI wants to inject a page script';
    default:
      if (!summary) {
        return 'AI wants to perform a risky action';
      }
      if (summary.toLowerCase().startsWith('ai wants')) {
        return summary;
      }
      return `AI wants to ${summary.charAt(0).toLowerCase()}${summary.slice(1)}`;
  }
}

export function formatApprovalCountdown(expiresAtISO: string, nowMs: number = Date.now()): string {
  const exp = Date.parse(expiresAtISO);
  if (Number.isNaN(exp)) {
    return '60s left';
  }
  const remSec = Math.max(0, Math.ceil((exp - nowMs) / 1000));
  return `${remSec}s left`;
}

interface ParsedCanonicalOrigin {
  originKey: string;
  label: string;
}

function parseCanonicalOrigin(raw: string): ParsedCanonicalOrigin | null {
  const trimmed = safeTrim(raw);
  if (!trimmed) {
    return null;
  }
  try {
    const u = new URL(trimmed);
    const scheme = u.protocol.replace(/:$/, '').toLowerCase();
    if (scheme !== 'http' && scheme !== 'https' && scheme !== 'ws' && scheme !== 'wss') {
      return null;
    }
    if (!u.hostname || u.username || u.password || u.hostname.includes('*')) {
      return null;
    }
    const host = u.hostname.toLowerCase().replace(/\.+$/, '');
    if (!host) {
      return null;
    }
    const defaultPort = scheme === 'https' || scheme === 'wss' ? '443' : '80';
    const effectivePort = u.port || defaultPort;
    let label: string;
    if (scheme === 'https' && effectivePort === '443') {
      label = host;
    } else if (scheme === 'https') {
      label = `${host}:${effectivePort}`;
    } else if (scheme === 'http' && effectivePort === '80') {
      label = `http://${host}`;
    } else {
      label = `${scheme}://${host}:${effectivePort}`;
    }
    // Preserve the exact validated backend origin spelling verbatim as the action/revoke key
    // (never rewrite Unicode to Punycode or compress expanded IPv6 addresses).
    return { originKey: trimmed, label };
  } catch {
    return null;
  }
}

export function formatOriginDisplayLabel(origin?: string, fallbackDomain?: string): string {
  const rawOrigin = safeTrim(origin);
  if (rawOrigin) {
    const parsed = parseCanonicalOrigin(rawOrigin);
    if (parsed) {
      return parsed.label;
    }
    // Non-empty invalid origin must fail closed rather than display an unverified domain.
    return '';
  }
  const rawDomain = safeTrim(fallbackDomain);
  if (!rawDomain) {
    return '';
  }
  if (rawDomain.includes('://')) {
    return parseCanonicalOrigin(rawDomain)?.label ?? '';
  }
  return rawDomain;
}

export interface TrackedTestApproval {
  instanceId: string;
  approvalId?: string;
  approvalIds?: ReadonlySet<string> | readonly string[];
}

export interface TestApprovalFIFOStatus {
  stillPending: boolean;
  remainingIds: string[];
  kind: 'none' | 'head_is_test' | 'real_ahead_of_test';
  cardBadgeLabel: string;
  noticeText: string;
  noticeTone: 'info' | 'warn';
  testQueuePosition: number;
}

export function evaluateTestApprovalFIFO(
  pending: readonly PendingApproval[],
  tracked: TrackedTestApproval | null,
  currentInstanceId?: string
): TestApprovalFIFOStatus {
  const none: TestApprovalFIFOStatus = {
    stillPending: false,
    remainingIds: [],
    kind: 'none',
    cardBadgeLabel: 'Approval Needed',
    noticeText: '',
    noticeTone: 'info',
    testQueuePosition: 0,
  };
  if (!tracked || !Array.isArray(pending) || pending.length === 0) {
    return none;
  }
  const trackedInst = safeTrim(tracked.instanceId);
  const curInst = safeTrim(currentInstanceId);
  if (!trackedInst || !curInst || trackedInst !== curInst) {
    return none;
  }

  const idSet = new Set<string>();
  if (tracked.approvalId) {
    const single = safeTrim(tracked.approvalId);
    if (single) {
      idSet.add(single);
    }
  }
  if (tracked.approvalIds) {
    for (const raw of tracked.approvalIds) {
      const clean = safeTrim(raw);
      if (clean) {
        idSet.add(clean);
      }
    }
  }
  if (idSet.size === 0) {
    return none;
  }

  const remainingIds: string[] = [];
  let firstTestIdx = -1;
  for (let i = 0; i < pending.length; i++) {
    const p = pending[i];
    const pid = safeTrim(p.id);
    // P1.1: Only treat an approval as a dry-run self-test when BOTH its ID is tracked AND
    // the backend explicitly marked dry_run === true (never true for real CDP requests).
    if (pid && p.dry_run === true && idSet.has(pid)) {
      remainingIds.push(pid);
      if (firstTestIdx < 0) {
        firstTestIdx = i;
      }
    }
  }
  if (firstTestIdx < 0) {
    return none;
  }
  if (firstTestIdx === 0) {
    return {
      stillPending: true,
      remainingIds,
      kind: 'head_is_test',
      cardBadgeLabel: 'Dry-run test',
      noticeText: 'Dry-run test card is ready below — click Allow Once or Deny to try it safely.',
      noticeTone: 'info',
      testQueuePosition: 1,
    };
  }
  return {
    stillPending: true,
    remainingIds,
    kind: 'real_ahead_of_test',
    cardBadgeLabel: 'Real AI request',
    noticeText:
      'Warning: The card below is a REAL AI request — your dry-run test is queued behind it. Review before clicking Allow.',
    noticeTone: 'warn',
    testQueuePosition: firstTestIdx + 1,
  };
}

export function formatApprovalCardView(
  pending: readonly PendingApproval[],
  nowMs: number = Date.now()
): ApprovalCardView | null {
  if (!Array.isArray(pending) || pending.length === 0) {
    return null;
  }
  const head = pending[0];
  const rawOrigin = safeTrim(head.origin);
  const parsedOrigin = rawOrigin ? parseCanonicalOrigin(rawOrigin) : null;
  const domain = rawOrigin ? (parsedOrigin?.label ?? '') : formatOriginDisplayLabel('', head.domain);
  const canGrantSite = Boolean(domain) && (!rawOrigin || parsedOrigin !== null) && head.can_grant_site !== false;
  const extraCount = Math.max(0, pending.length - 1);
  const expMs = Date.parse(head.expires_at);
  const createdMs = Date.parse(head.created_at);
  const totalSec =
    !Number.isNaN(expMs) && !Number.isNaN(createdMs) && expMs > createdMs
      ? Math.max(1, (expMs - createdMs) / 1000)
      : 60;
  const remainingSeconds = Number.isNaN(expMs) ? 60 : Math.max(0, Math.ceil((expMs - nowMs) / 1000));
  const progressPercent = Math.max(0, Math.min(100, Math.round((remainingSeconds / totalSec) * 100)));
  return {
    id: safeTrim(head.id),
    headline: formatApprovalHeadline(head.action_summary),
    domain,
    countdownText: formatApprovalCountdown(head.expires_at, nowMs),
    remainingSeconds,
    progressPercent,
    isUrgent: remainingSeconds <= 15,
    queueBadgeText: extraCount > 0 ? `+${extraCount} waiting` : '',
    allowSiteLabel: canGrantSite ? `Allow ${domain} (15m)` : '',
    canGrantSite,
  };
}

export function formatSiteGrantPills(
  grants: readonly SiteGrant[],
  nowMs: number = Date.now()
): SiteGrantPillView[] {
  if (!Array.isArray(grants) || grants.length === 0) {
    return [];
  }
  const out: SiteGrantPillView[] = [];
  for (const g of grants) {
    const rawOrigin = safeTrim(g.origin);
    let domain = '';
    let revokeKey = '';
    if (rawOrigin) {
      const parsed = parseCanonicalOrigin(rawOrigin);
      if (!parsed) continue;
      domain = parsed.label;
      revokeKey = parsed.originKey;
    } else {
      const rawDomain = safeTrim(g.domain);
      if (!rawDomain) continue;
      if (rawDomain.includes('://')) {
        const parsed = parseCanonicalOrigin(rawDomain);
        if (!parsed) continue;
        domain = parsed.label;
        revokeKey = parsed.originKey;
      } else {
        domain = rawDomain;
        revokeKey = rawDomain;
      }
    }
    const exp = Date.parse(g.expires_at);
    let remainingText = '15m';
    if (!Number.isNaN(exp)) {
      const remSec = Math.max(0, Math.ceil((exp - nowMs) / 1000));
      if (remSec < 60) {
        remainingText = `${remSec}s`;
      } else {
        remainingText = `${Math.max(1, Math.ceil(remSec / 60))}m`;
      }
    }
    out.push({
      domain,
      revokeKey,
      remainingText,
      label: `${domain} (${remainingText})`,
    });
  }
  return out;
}

export function isGrantStillActive(grants: readonly SiteGrant[] | undefined, revokeKey: string): boolean {
  if (!Array.isArray(grants) || grants.length === 0) {
    return false;
  }
  const key = safeTrim(revokeKey);
  if (!key) {
    return grants.length > 0;
  }
  return grants.some((g) => safeTrim(g.origin) === key || safeTrim(g.domain) === key);
}

export function formatCloseAITabsLabel(count: number): string {
  const safe = typeof count === 'number' && Number.isFinite(count) ? count : 0;
  const n = Math.max(0, Math.floor(safe));
  return `Close AI Tabs (${n})`;
}

export function resolveToolDisplayLabel(tool: AIToolId, rawLabel?: string): string {
  const fallback = AI_TOOL_PRESETS.find((t) => t.id === tool) ?? AI_TOOL_PRESETS[AI_TOOL_PRESETS.length - 1];
  const cleaned = safeTrim(rawLabel);
  if (tool === 'gemini' && (!cleaned || cleaned.toLowerCase() === 'gemini')) {
    return 'Gemini CLI';
  }
  return cleaned || fallback.label;
}

function isStrictIPv4Loopback(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) {
    return false;
  }
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d*)$/.test(part)) {
      return false;
    }
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      return false;
    }
    octets.push(n);
  }
  return octets[0] === 127;
}

/**
 * Validates a loopback BrowserLeash proxy URL for inline hints, mirroring Go's
 * ValidateLoopbackAddr (localhost, 127.0.0.0/8, or [::1], explicit port 1..65535
 * including :80, and optional literal /t/<YOUR_TOKEN> placeholder).
 * Returns "" when empty or uncertain so setup instructions NEVER fabricate a wrong listener.
 */
export function sanitizeHintProxyURL(raw: unknown): string {
  const trimmed = safeTrim(raw);
  if (!trimmed) {
    return '';
  }
  const match = /^http:\/\/(\[[^\]]+\]|[^/?#@\\\s:]+):([0-9]+)(\/.*)?$/i.exec(trimmed);
  if (!match) {
    return '';
  }
  const rawHost = match[1];
  const rawPort = match[2];
  if (rawPort.length > 1 && rawPort.startsWith('0')) {
    return '';
  }
  const portNum = Number(rawPort);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    return '';
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return '';
  }
  if (parsed.protocol !== 'http:' || parsed.username || parsed.password || parsed.search || parsed.hash) {
    return '';
  }

  let normalizedHost = '';
  const lowerRawHost = rawHost.toLowerCase();
  if (lowerRawHost === 'localhost') {
    normalizedHost = 'localhost';
  } else if (rawHost.startsWith('[') && rawHost.endsWith(']')) {
    // Reject IPv4-mapped IPv6 and zone IDs, matching Go netip.Addr.IsLoopback() && !Is4In6() && Zone() == "".
    if (rawHost.includes('%') || rawHost.includes('.') || parsed.hostname !== '[::1]') {
      return '';
    }
    normalizedHost = '[::1]';
  } else if (isStrictIPv4Loopback(rawHost)) {
    normalizedHost = rawHost;
  } else {
    return '';
  }

  const cleanPath = parsed.pathname === '/' ? '' : parsed.pathname;
  if (cleanPath === '') {
    return `http://${normalizedHost}:${portNum}`;
  }
  if (cleanPath === '/t/<YOUR_TOKEN>' || cleanPath === '/t/%3CYOUR_TOKEN%3E') {
    return `http://${normalizedHost}:${portNum}/t/<YOUR_TOKEN>`;
  }
  return '';
}

export function formatToolCopyFeedback(preset: Pick<ToolConfigPreset, 'tool' | 'label' | 'paste_hint'>): ToolCopyFeedback {
  const fallback = AI_TOOL_PRESETS.find((t) => t.id === preset.tool) ?? AI_TOOL_PRESETS[AI_TOOL_PRESETS.length - 1];
  const label = resolveToolDisplayLabel(fallback.id, preset.label);
  const hint = safeTrim(preset.paste_hint) || fallback.defaultPasteHint;
  return {
    pillText: `Copied for ${label} ✓`,
    hintText: hint,
  };
}

export function formatToolSetupDrawerView(
  preset: Pick<ToolConfigPreset, 'tool' | 'label' | 'config' | 'config_path' | 'next_step'>
): ToolSetupDrawerView {
  const fallback = AI_TOOL_PRESETS.find((t) => t.id === preset.tool) ?? AI_TOOL_PRESETS[AI_TOOL_PRESETS.length - 1];
  const label = resolveToolDisplayLabel(fallback.id, preset.label);
  const configPath = safeTrim(preset.config_path) || fallback.defaultConfigPath;
  const nextStep = safeTrim(preset.next_step) || fallback.defaultNextStep;
  const codeSnippet = typeof preset.config === 'string' ? preset.config.trim() : '';
  return {
    tool: fallback.id,
    label,
    badgeText: `✓ Copied for ${label}`,
    configPath,
    codeSnippet,
    nextStep,
  };
}

export function formatToolHeaderSummary(
  statuses: ToolStatusesSnapshot | null,
  snap:
    | (Pick<StatusSnapshot, 'running' | 'locked' | 'upstream_connected' | 'active_clients'> &
        Partial<Pick<StatusSnapshot, 'browser' | 'connected_browser'>>)
    | null
): ToolHeaderSummaryView {
  const liveClients = Math.max(
    0,
    Math.floor(
      typeof snap?.active_clients === 'number' && Number.isFinite(snap.active_clients)
        ? snap.active_clients
        : statuses?.active_clients ?? 0
    )
  );
  const configuredTools = Array.isArray(statuses?.tools)
    ? statuses!.tools.filter((t) => t.state === 'configured')
    : [];
  const configuredCount =
    typeof statuses?.configured_count === 'number' && Number.isFinite(statuses.configured_count)
      ? Math.max(0, Math.floor(statuses.configured_count))
      : configuredTools.length;
  const chromeConnected = Boolean(snap?.running && !snap?.locked && snap?.upstream_connected);

  let pillText = '1-click setup';
  let pillTone: 'neutral' | 'ok' | 'next' = 'neutral';
  if (liveClients > 0 && configuredCount > 0) {
    pillText = `${liveClients} live · ${configuredCount} configured`;
    pillTone = 'ok';
  } else if (liveClients > 0) {
    pillText = `${liveClients} live`;
    pillTone = 'ok';
  } else if (configuredCount > 0) {
    pillText = `${configuredCount} configured`;
    pillTone = 'ok';
  } else if (chromeConnected) {
    pillText = 'Next step';
    pillTone = 'next';
  }

  let hintText = DEFAULT_TOOL_HINT;
  const emphasizeStep = chromeConnected && configuredCount === 0 && liveClients === 0;
  if (liveClients > 0) {
    const noun = liveClients === 1 ? '1 AI tool connected live' : `${liveClients} AI tools connected live`;
    hintText = `${noun} · Click any tool to inspect or update setup.`;
  } else if (configuredCount > 0) {
    const names = configuredTools
      .map((t) => resolveToolDisplayLabel(t.tool, t.label))
      .slice(0, 3)
      .join(', ');
    hintText = names
      ? `Configured for ${names}. Click any tool to update or copy.`
      : `${configuredCount} AI tool configured. Click any tool to update or copy.`;
  } else if (emphasizeStep) {
    const guardedBrowser = safeTrim(snap?.connected_browser) || safeTrim(snap?.browser);
    const subject =
      guardedBrowser && guardedBrowser.toLowerCase() !== 'browser' ? guardedBrowser : 'Your browser';
    hintText = `${subject} is guarded — pick your AI tool above for 1-click setup.`;
  }

  return {
    pillText,
    pillTone,
    hintText,
    emphasizeStep,
  };
}

export function formatToolDrawerActionView(
  drawerView: ToolSetupDrawerView,
  status: ToolStatus | null,
  requireToken = false,
  overrideMessage?: { text: string; tone: 'neutral' | 'ok' | 'error' } | null,
  proxyURL?: string
): ToolDrawerActionView {
  const isManual = drawerView.tool === 'other' || status?.state === 'manual_only' || status?.auto_connect_supported === false;
  const state: ToolConfigState = isManual ? 'manual_only' : (status?.state ?? 'not_configured');
  const displayLabel = resolveToolDisplayLabel(drawerView.tool, drawerView.label);
  const configPath = safeTrim(status?.config_path) || drawerView.configPath;
  const hintURL = sanitizeHintProxyURL(proxyURL);
  const reload = catalog.tools.find(t => t.id === drawerView.tool)?.config?.restart.startsWith('Reload');
  const restart = reload ? 'Reload' : 'Restart';
  const restartHint = safeTrim(status?.restart_hint) || `${restart} ${displayLabel} once.`;
  const restartAction = `${restart} ${displayLabel} if open`;
  const endpointHint = hintURL ? `--browserUrl ${hintURL}` : 'the copied --browserUrl';
  const secondaryNote = `For other tools, use Setup in AI Tools or pass ${endpointHint} to your MCP client.`;

  if (isManual) {
    return {
      state: 'manual_only',
      stateLabel: 'Manual copy',
      stateTone: 'neutral',
      noviceHeadline: `Manual setup for ${displayLabel}`,
      noviceSubtext: 'Copy the config or URL below into your MCP client.',
      showVerifyPrompt: false,
      verifyPrompt: DEFAULT_VERIFY_PROMPT,
      expandExpertByDefault: true,
      showAutoConnect: false,
      autoConnectLabel: '',
      autoConnectPrimary: false,
      autoConnectDisabled: true,
      guidanceText:
        overrideMessage?.text ||
        `Merge the JSON in your MCP client or pass ${endpointHint} to chrome-devtools-mcp.`,
      guidanceTone: overrideMessage?.tone || 'neutral',
      secondaryNote: '',
      expandSnippetByDefault: true,
    };
  }

  if (requireToken) {
    return {
      state,
      stateLabel: 'Token required',
      stateTone: 'warn',
      noviceHeadline: `${displayLabel} needs a client token`,
      noviceSubtext: 'Open Manual / Expert setup below to copy config and add your token.',
      showVerifyPrompt: false,
      verifyPrompt: DEFAULT_VERIFY_PROMPT,
      expandExpertByDefault: true,
      showAutoConnect: true,
      autoConnectLabel: `Auto-Connect ${displayLabel}`,
      autoConnectPrimary: false,
      autoConnectDisabled: true,
      guidanceText:
        overrideMessage?.text ||
        'External CLI requires a client token. Use Copy config and insert your token manually.',
      guidanceTone: overrideMessage?.tone || 'neutral',
      secondaryNote,
      expandSnippetByDefault: true,
    };
  }

  if (state === 'invalid_config') {
    return {
      state,
      stateLabel: 'Invalid file',
      stateTone: 'error',
      noviceHeadline: `${displayLabel} config needs a fix`,
      noviceSubtext: 'Open Manual / Expert setup below to fix or copy config.',
      showVerifyPrompt: false,
      verifyPrompt: DEFAULT_VERIFY_PROMPT,
      expandExpertByDefault: true,
      showAutoConnect: true,
      autoConnectLabel: `Auto-Connect ${displayLabel}`,
      autoConnectPrimary: false,
      autoConnectDisabled: true,
      guidanceText:
        overrideMessage?.text ||
        safeTrim(status?.detail) ||
        `${configPath} has invalid syntax. Fix it first or use Copy config.`,
      guidanceTone: overrideMessage?.tone || 'error',
      secondaryNote,
      expandSnippetByDefault: true,
    };
  }

  if (state === 'configured') {
    return {
      state,
      stateLabel: '✓ Configured',
      stateTone: 'ok',
      noviceHeadline: `✓ ${displayLabel} is ready`,
      noviceSubtext: `${restartAction}, then try asking:`,
      showVerifyPrompt: true,
      verifyPrompt: DEFAULT_VERIFY_PROMPT,
      expandExpertByDefault: false,
      showAutoConnect: true,
      autoConnectLabel: `Reconnect ${displayLabel}`,
      autoConnectPrimary: false,
      autoConnectDisabled: false,
      guidanceText:
        overrideMessage?.text || `${restartAction}, then try asking the test prompt below.`,
      guidanceTone: overrideMessage?.tone || 'ok',
      secondaryNote,
      expandSnippetByDefault: false,
    };
  }

  if (state === 'needs_update') {
    const detected = sanitizeDisplayAuthority(status?.detected_url);
    return {
      state,
      stateLabel: 'Needs update',
      stateTone: 'warn',
      noviceHeadline: `Update ${displayLabel} in 1 click`,
      noviceSubtext: 'Saves safely with an automatic backup.',
      showVerifyPrompt: false,
      verifyPrompt: DEFAULT_VERIFY_PROMPT,
      expandExpertByDefault: false,
      showAutoConnect: true,
      autoConnectLabel: `Update ${displayLabel}`,
      autoConnectPrimary: true,
      autoConnectDisabled: false,
      guidanceText:
        overrideMessage?.text ||
        (detected
          ? `${displayLabel} points to ${detected}. Updates safely with an automatic backup.`
          : `${displayLabel} points to a different endpoint. Updates safely with an automatic backup.`),
      guidanceTone: overrideMessage?.tone || 'neutral',
      secondaryNote,
      expandSnippetByDefault: false,
    };
  }

  return {
    state: 'not_configured',
    stateLabel: 'Not set up',
    stateTone: 'neutral',
    noviceHeadline: `Connect ${displayLabel} in 1 click`,
    noviceSubtext: `Saves safely with an automatic backup. ${restartHint}`,
    showVerifyPrompt: false,
    verifyPrompt: DEFAULT_VERIFY_PROMPT,
    expandExpertByDefault: false,
    showAutoConnect: true,
    autoConnectLabel: `Auto-Connect ${displayLabel}`,
    autoConnectPrimary: true,
    autoConnectDisabled: false,
    guidanceText:
      overrideMessage?.text ||
      `Sets up ${displayLabel} safely with an automatic backup. ${restartHint}`,
    guidanceTone: overrideMessage?.tone || 'neutral',
    secondaryNote,
    expandSnippetByDefault: false,
  };
}

export function sanitizeDisplayAuthority(raw: unknown): string {
  const trimmed = safeTrim(raw);
  if (!trimmed) {
    return '';
  }
  try {
    const u = new URL(trimmed);
    const scheme = u.protocol.replace(/:$/, '').toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') {
      return '';
    }
    if (u.username || u.password || u.search || u.hash) {
      return '';
    }
    if (u.pathname && u.pathname !== '/') {
      return '';
    }
    return u.host ? `${scheme}://${u.host}` : '';
  } catch {
    return '';
  }
}

export function formatActivityFooterView(
  snap:
    | (Pick<
        StatusSnapshot,
        | 'running'
        | 'locked'
        | 'upstream_connected'
        | 'listen_addr'
        | 'active_clients'
        | 'managed_by_cli'
        | 'decision_instance_binding'
      > &
        Partial<Pick<StatusSnapshot, 'browser' | 'connected_browser' | 'full_access'>>)
    | null
): ActivityFooterView {
  const addr = safeTrim(snap?.listen_addr);
  const clients = Math.max(
    0,
    Math.floor(typeof snap?.active_clients === 'number' && Number.isFinite(snap.active_clients) ? snap.active_clients : 0)
  );
  const rawBrowser = safeTrim(snap?.connected_browser) || safeTrim(snap?.browser);
  const browserLabel = rawBrowser && rawBrowser.toLowerCase() !== 'browser' ? rawBrowser : 'your browser';

  if (!snap || !snap.running) {
    return {
      dotTone: 'idle',
      statusText: 'Connect your browser to start guard',
      canTestGuard: false,
      testButtonTooltip: 'Connect your browser first to test the guard',
    };
  }
  if (snap.locked) {
    return {
      dotTone: 'paused',
      statusText: addr ? `Paused · ${addr}` : 'Paused',
      canTestGuard: false,
      testButtonTooltip: 'Resume Guard first to run a check',
    };
  }
  if (!snap.upstream_connected) {
    return {
      dotTone: 'idle',
      statusText: addr ? `Reconnecting · ${addr}` : `Reconnecting to ${browserLabel}…`,
      canTestGuard: false,
      testButtonTooltip: `Waiting for ${browserLabel} connection`,
    };
  }
  const clientClause = clients === 0 ? 'Listening' : clients === 1 ? '1 AI live' : `${clients} AI live`;
  if (snap.full_access?.active && (snap.full_access.until_quit || computeFullAccessRemainingSeconds(snap.full_access) > 0)) {
    return {
      dotTone: 'paused',
      statusText: addr ? `Full Access active · ${addr}` : 'Full Access active',
      canTestGuard: false,
      testButtonTooltip:
        'Temporary Full Access is active (guard paused for web tabs). End it first to test protection.',
    };
  }
  if (snap.managed_by_cli && snap.decision_instance_binding === false) {
    return {
      dotTone: 'live',
      statusText: addr ? `${addr} · ${clientClause}` : clientClause,
      canTestGuard: false,
      testButtonTooltip: 'Upgrade or restart BrowserLeash CLI to run guard tests',
    };
  }
  return {
    dotTone: 'live',
    statusText: addr ? `${addr} · ${clientClause}` : clientClause,
    canTestGuard: true,
    testButtonTooltip: 'Run a safe local check through BrowserLeash',
  };
}

export function formatActivitySummary(blockedEventCount: number): ActivitySummaryView {
  const safe =
    typeof blockedEventCount === 'number' && Number.isFinite(blockedEventCount)
      ? blockedEventCount
      : 0;
  const count = Math.max(0, Math.floor(safe));
  if (count === 0) {
    return { badgeText: 'All clear', badgeTone: 'clear' };
  }
  return { badgeText: `${count} blocked`, badgeTone: 'blocked' };
}

export function formatBlockedSitesLabel(count: number, unknown = false): string {
  if (unknown) {
    return 'Protected sites (External)';
  }
  const safe = typeof count === 'number' && Number.isFinite(count) ? count : 0;
  const n = Math.max(0, Math.floor(safe));
  return `Blocked sites (${n})`;
}

export function formatBlockedSitesDialogView(
  snap: Pick<
    StatusSnapshot,
    | 'blocked_sites'
    | 'builtin_blocked_sites'
    | 'custom_blocked_sites'
    | 'blocked_sites_unknown'
    | 'blocked_sites_editable'
    | 'blocked_sites_edit_note'
    | 'allowed_sites'
    | 'managed_by_cli'
  > | null,
  freshSites?: string[]
): BlockedSitesDialogView {
  if (snap?.blocked_sites_unknown) {
    return {
      note: 'Protected sites are managed by your external CLI. Check your running CLI policy to view or update its protected domains.',
      sites: [],
      builtInSites: [],
      customSites: [],
      allowedSites: [],
      canEdit: false,
      isUnknown: true,
      emptyNote: '',
    };
  }
  const sites = Array.isArray(freshSites)
    ? freshSites
    : Array.isArray(snap?.blocked_sites)
      ? snap.blocked_sites
      : [];
  const hasExplicitSplit =
    Array.isArray(snap?.builtin_blocked_sites) || Array.isArray(snap?.custom_blocked_sites);
  const builtInSites = hasExplicitSplit
    ? Array.isArray(snap?.builtin_blocked_sites)
      ? snap.builtin_blocked_sites
      : []
    : sites;
  const customSites = hasExplicitSplit
    ? Array.isArray(snap?.custom_blocked_sites)
      ? snap.custom_blocked_sites
      : []
    : [];
  const allowedSites = Array.isArray(snap?.allowed_sites) ? snap.allowed_sites : [];
  const canEdit = snap?.blocked_sites_editable !== false;
  const explicitEditNote = safeTrim(snap?.blocked_sites_edit_note);
  const note = !canEdit && explicitEditNote
    ? explicitEditNote
    : snap?.managed_by_cli
      ? 'AI tools cannot see, open, or read cookies from these sensitive sites. Protection rules are managed by your running external CLI; edits here save to your local policy.'
      : 'AI tools cannot see, open, or read cookies from these sensitive sites. Changes save to your local policy and apply immediately.';
  return {
    note,
    sites,
    builtInSites,
    customSites,
    allowedSites,
    canEdit,
    isUnknown: false,
    emptyNote:
      builtInSites.length === 0 && customSites.length === 0
        ? 'No sites are currently blocked by your active policy.'
        : '',
  };
}

export function formatUpdateView(result: UpdateCheckResult): UpdateView {
  switch (result.status) {
    case 'update_available':
      return {
        message: result.message || `Update available: v${result.latest_version ?? ''}`,
        tone: 'accent',
        releaseURL: result.release_url ?? '',
        showOpenReleases: Boolean(result.release_url),
      };
    case 'up_to_date':
      return {
        message: result.message || `You're up to date (v${result.current_version})`,
        tone: 'neutral',
        releaseURL: '',
        showOpenReleases: false,
      };
    case 'no_releases':
      return {
        message: result.message || 'No public releases yet',
        tone: 'neutral',
        releaseURL: '',
        showOpenReleases: false,
      };
    default:
      return {
        message: result.message || 'Could not check for updates.',
        tone: 'error',
        releaseURL: '',
        showOpenReleases: false,
      };
  }
}

export function formatRelativeTime(isoTimestamp: string, nowMs: number = Date.now()): string {
  const ts = Date.parse(isoTimestamp);
  if (Number.isNaN(ts)) {
    return '';
  }
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSec < 10) return 'Just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDays = Math.floor(diffHr / 24);
  return `${diffDays}d ago`;
}

function humanizeActionFallback(rawAction: unknown, tone: ActivityTone): string {
  const trimmed = safeTrim(rawAction);
  if (!trimmed) {
    return tone === 'blocked' ? 'Blocked browser action' : 'Browser action';
  }
  const lower = trimmed.toLowerCase();
  if (lower === 'control_mode' || lower === 'control_readonly') {
    return 'Switched protection mode';
  }
  if (lower === 'control_allow_site' || lower === 'control_hide_site' || lower === 'control_policy') {
    return 'Updated site rules';
  }
  if (lower === 'control_full_access_enable') {
    return 'Temporary full access enabled';
  }
  if (lower === 'control_full_access_disable') {
    return 'Temporary full access ended';
  }
  if (lower === 'control_full_access_expired') {
    return 'Temporary full access expired';
  }
  // Never surface raw CDP Method.name patterns even if an older external CLI sends one.
  if (/^[A-Za-z]+\.[A-Za-z0-9_]+$/.test(trimmed)) {
    if (trimmed === 'Target.detachFromTarget') {
      return tone === 'blocked' ? 'Blocked disconnecting from tab' : 'Disconnected from tab';
    }
    if (trimmed === 'Target.getTargets') {
      return tone === 'blocked' ? 'Blocked tab list check' : 'Checked open tabs';
    }
    if (trimmed === 'Target.getTargetInfo') {
      return tone === 'blocked' ? 'Blocked tab info check' : 'Checked tab info';
    }
    if (trimmed === 'Target.setDiscoverTargets') {
      return tone === 'blocked' ? 'Blocked tab watch' : 'Watched open tabs';
    }
    if (trimmed === 'Target.setAutoAttach') {
      return tone === 'blocked' ? 'Blocked tab connection' : 'Connected to browser tabs';
    }
    if (
      trimmed === 'Target.getBrowserContexts' ||
      trimmed === 'Target.createBrowserContext' ||
      trimmed === 'Target.disposeBrowserContext'
    ) {
      return tone === 'blocked' ? 'Blocked workspace change' : 'Managed browser workspace';
    }
    if (trimmed === 'Browser.getVersion') {
      return tone === 'blocked' ? 'Blocked browser version check' : 'Verified browser connection';
    }
    if (trimmed === 'Browser.getBrowserCommandLine') {
      return tone === 'blocked' ? 'Blocked startup options' : 'Read browser startup options';
    }
    if (trimmed.startsWith('Browser.get')) {
      return tone === 'blocked' ? 'Blocked browser info check' : 'Checked browser info';
    }
    if (trimmed === 'Page.navigate') {
      return tone === 'blocked' ? 'Blocked page navigation' : 'Opened page';
    }
    if (trimmed.startsWith('Network.') && trimmed.toLowerCase().includes('cookie')) {
      return tone === 'blocked' ? 'Blocked cookie read' : 'Read browser cookies';
    }
    if (trimmed.startsWith('Network.')) {
      return tone === 'blocked' ? 'Blocked network action' : 'Inspected network';
    }
    if (trimmed.startsWith('Input.')) {
      return tone === 'blocked' ? 'Blocked click / typing' : 'Clicked or typed';
    }
    if (trimmed === 'Page.captureScreenshot') {
      return tone === 'blocked' ? 'Blocked screenshot' : 'Took screenshot';
    }
    if (trimmed === 'Runtime.runScript') {
      return tone === 'blocked' ? 'Blocked script' : 'Ran a script';
    }
    if (trimmed === 'Runtime.compileScript') {
      return tone === 'blocked' ? 'Blocked preparing script' : 'Prepared a script';
    }
    if (trimmed === 'Runtime.evaluate' || trimmed === 'Runtime.callFunctionOn') {
      return tone === 'blocked' ? 'Blocked page script' : 'Ran a page script';
    }
    if (trimmed.startsWith('DOM.') || trimmed.startsWith('Accessibility.') || trimmed.startsWith('DOMSnapshot.') || trimmed.startsWith('CSS.')) {
      return tone === 'blocked' ? 'Blocked page edit' : 'Inspected page';
    }
    if (trimmed.startsWith('Runtime.')) {
      return tone === 'blocked' ? 'Blocked page script' : 'Ran a page script';
    }
    return tone === 'blocked' ? 'Blocked browser action' : 'Inspected page';
  }
  return trimmed;
}

const RAW_CDP_METHOD_RE = /[A-Za-z]+\.[A-Za-z0-9_]+/;
const EXPLICIT_DOMAIN_BLOCK_RE =
  /blocked\s+by\s+domain\s+policy|blocked\s+sensitive\s+internal\s+url|protected\s+site/i;
const READ_ONLY_REASON_RE =
  /(?:^|[^a-z])(?:read[\s-]?only|readonly)(?:$|[^a-z])|look\s+only\s+mode/i;
const UNLOCK_REASON_RE =
  /kill[\s_-]?switch[\s_-]?released|(?:^|[^a-z])unlock(?:ed)?(?:$|[^a-z])/i;
const LOCK_REASON_RE =
  /(?:^|[^a-z])(?:lock(?:ed)?|paused)(?:$|[^a-z])|kill[\s_-]?switch/i;
const DOMAIN_DENY_REASON_RE =
  /(?:^|[^a-z])(?:domain|deny|denied|sensitive|policy)(?:$|[^a-z])|deny_methods|protected\s+site/i;

function humanizeActivityDetail(
  rawDetail: unknown,
  tone: ActivityTone
): string {
  const detail = safeTrim(rawDetail);
  if (!detail) {
    return '';
  }
  const lower = detail.toLowerCase();

  // Preserve non-blocking lifecycle and approval subtitles cleanly.
  if (lower === 'look only mode on' || lower === 'readonly=true' || lower === 'mode=look_only') {
    return 'Look Only mode on';
  }
  if (lower === 'ask on risky mode on' || lower === 'mode=ask_risky') {
    return 'Ask on Risky mode on';
  }
  if (
    lower === 'auto (safe) mode on' ||
    lower === 'safe assist mode on' ||
    lower === 'readonly=false' ||
    lower === 'mode=safe_assist'
  ) {
    return 'Auto (Safe) mode on';
  }
  if (lower === 'approval_requested' || lower === 'waiting for your approval') {
    return 'Waiting for your approval';
  }
  if (lower === 'approved_once' || lower === 'approved once') {
    return 'Approved once';
  }
  if (lower === 'approved_site_ttl' || lower === 'approved for 15 minutes') {
    return 'Approved for 15 minutes';
  }
  if (lower === 'timed_out' || lower === 'timed out (blocked safely)') {
    return 'Timed out (blocked safely)';
  }
  if (lower === 'denied_by_user' || lower === 'denied by you') {
    return 'Denied by you';
  }
  if (lower === 'approval_queue_full' || lower === 'too many pending requests') {
    return 'Too many pending requests';
  }
  if (lower === 'client_disconnected' || lower === 'ai disconnected before approval') {
    return 'AI disconnected before approval';
  }
  if (
    lower === 'session_revoked' ||
    lower === 'tab session revoked' ||
    lower.includes('session not owned by client') ||
    lower.includes('cannot detach session not owned')
  ) {
    return 'Tab session revoked';
  }
  if (lower === 'target_origin_changed' || lower === 'page navigated to a different site') {
    return 'Page navigated to a different site';
  }
  if (lower === 'target_unavailable' || lower === 'tab closed or hidden') {
    return 'Tab closed or hidden';
  }
  if (lower === 'denied_after_state_change' || lower === 'guard state changed') {
    return 'Guard state changed';
  }
  if (lower === 'context_canceled' || lower === 'request canceled') {
    return 'Request canceled';
  }
  if (lower.includes('cannot dispose browser context') || lower === 'protected browser workspace') {
    return 'Protected browser workspace';
  }
  if (lower.includes('safe_assist mode') || lower === 'blocked in auto (safe) mode') {
    return 'Blocked in Auto (safe) mode';
  }
  if (lower.startsWith('ai_tabs_closed') || lower === 'closed ai-opened tabs') {
    return 'Closed AI-opened tabs';
  }
  if (lower === 'site_grants_cleared' || lower === 'site_grant_revoked' || lower === '15-minute access revoked') {
    return '15-minute access revoked';
  }
  if (lower.includes('auto-reloaded') || lower === 'custom rules auto-applied') {
    return 'Custom rules auto-applied';
  }
  if (lower === 'added custom blocked site' || lower === 'hidden site from ai') {
    return 'Hidden site from AI';
  }
  if (
    lower === 'added_custom_blocked_site_deferred' ||
    lower === 'saved hidden site (takes effect after lock now)'
  ) {
    return 'Saved hidden site (takes effect after Lock now)';
  }
  if (lower === 'removed custom blocked site' || lower === 'removed custom hidden site') {
    return 'Removed custom hidden site';
  }
  if (lower === 'imported custom blocked sites' || lower === 'imported custom hidden sites') {
    return 'Imported custom hidden sites';
  }
  if (
    lower === 'imported_custom_blocked_sites_deferred' ||
    lower === 'saved imported sites (takes effect after lock now)'
  ) {
    return 'Saved imported sites (takes effect after Lock now)';
  }
  if (lower === 'allowed built-in site') {
    return 'Allowed built-in site';
  }
  if (
    lower === 'removed_exact_site_exception_deferred' ||
    lower === 'removed exact site exception (takes effect after lock now)'
  ) {
    return 'Removed exact site exception (takes effect after Lock now)';
  }
  if (lower === 'protected built-in site' || lower === 'protected site again') {
    return 'Protected site again';
  }
  if (
    lower === 'protected_built_in_site_deferred' ||
    lower === 'saved protection (takes effect after lock now)'
  ) {
    return 'Saved protection (takes effect after Lock now)';
  }
  if (
    lower === 'protected_built_in_still_allowed' ||
    lower === 'removed exception · still allowed by broader rule'
  ) {
    return 'Removed exception · still allowed by broader rule';
  }
  if (
    lower === 'protected_built_in_partial_overlap' ||
    lower === 'partially protected · overlapping allow rule remains'
  ) {
    return 'Partially protected · overlapping allow rule remains';
  }
  if (
    lower === 'protected_built_in_partial_overlap_deferred' ||
    lower === 'saved partial protection · overlapping allow rule remains (takes effect after lock now)'
  ) {
    return 'Saved partial protection · overlapping allow rule remains (takes effect after Lock now)';
  }
  if (lower === 'virtualized_target_discovery' || lower === 'watching open tabs') {
    return 'Watching open tabs';
  }
  if (lower === 'virtualized_auto_attach' || lower === 'connected to browser tabs') {
    return 'Connected to browser tabs';
  }
  if (lower.includes('reverted to built-in') || lower === 'built-in protection restored') {
    return 'Built-in protection restored';
  }
  if (lower === 'restored safe mode automatically' || lower === 'full_access_expired') {
    return 'Restored safe mode automatically';
  }
  if (lower === 'ended manually' || lower === 'full_access_ended') {
    return 'Ended manually';
  }
  if (lower === 'full_access_enabled=until_quit') {
    return 'Active until quit';
  }
  if (lower === 'temporary full access active' || lower === 'full_access_enabled') {
    return 'Temporary full access active';
  }

  // Match explicit domain/internal-URL blocks before keyword checks so a blocked hostname
  // containing "readonly", "lock", or "unlock" never misclassifies the subtitle.
  if (EXPLICIT_DOMAIN_BLOCK_RE.test(lower)) {
    return 'Protected site';
  }
  if (UNLOCK_REASON_RE.test(lower) || lower === 'guard resumed') {
    return 'Guard resumed';
  }

  // Distinguish the 3 blocking causes cleanly (check read-only before lock/domain,
  // and match standalone lock/locked so "blocked" never false-matches "locked").
  if (READ_ONLY_REASON_RE.test(lower)) {
    return 'Look Only mode';
  }
  if (LOCK_REASON_RE.test(lower)) {
    return 'All AI paused';
  }
  if (DOMAIN_DENY_REASON_RE.test(lower)) {
    return 'Protected site';
  }

  if (RAW_CDP_METHOD_RE.test(detail)) {
    return tone === 'blocked' ? 'Protected by BrowserLeash' : '';
  }
  return detail;
}

export function isProtectionModeSwitchActivity(item: ActivityItem | null | undefined): boolean {
  if (!item || typeof item !== 'object') {
    return false;
  }
  if (safeTrim(item.domain)) {
    return false;
  }
  const kind = safeTrim(item.badge_kind).toLowerCase();
  if (kind && kind !== 'protected') {
    return false;
  }
  const action = safeTrim(item.action).toLowerCase();
  return (
    action === 'switched protection mode' ||
    action === 'control_mode' ||
    action === 'control_readonly'
  );
}

/**
 * Collapses consecutive `Switched protection mode` rows in newest-first activity display
 * so rapid mode toggling shows at most ONE concise row per uninterrupted run while keeping
 * real AI blocks, allows, checks, and lifecycle events visible and the backend audit log intact.
 */
export function collapseActivityItems(
  items: readonly ActivityItem[] | null | undefined,
  maxItems = 25
): ActivityItem[] {
  if (!Array.isArray(items) || items.length === 0 || maxItems <= 0) {
    return [];
  }
  const limit = Math.floor(maxItems);
  const out: ActivityItem[] = [];
  let prevWasModeSwitch = false;
  for (const item of items) {
    if (!item || typeof item !== 'object') {
      continue;
    }
    const isModeSwitch = isProtectionModeSwitchActivity(item);
    if (isModeSwitch && prevWasModeSwitch) {
      continue;
    }
    out.push(item);
    prevWasModeSwitch = isModeSwitch;
    if (out.length >= limit) {
      break;
    }
  }
  return out;
}

export function isBlockedActivityItem(item: ActivityItem | null | undefined): boolean {
  if (!item || typeof item !== 'object') {
    return false;
  }
  const kind = safeTrim(item.badge_kind).toLowerCase();
  if (kind === 'blocked') {
    return true;
  }
  if (!kind && safeTrim(item.badge).toLowerCase() === 'blocked') {
    return true;
  }
  return false;
}

export interface VisibleActivityFeed {
  items: ActivityItem[];
  visibleBlockedCount: number;
  retainedBlockedCount: number;
  hasOlderBlockedOutsideAll: boolean;
  truncatedBlockedCount: number;
}

/**
 * Selects the activity rows to display for the active filter (`all` or `blocked`) while
 * keeping dedicated blocked-event history accessible even when high-frequency Allowed
 * chatter pushes older blocks past the top of the chronological `all` feed.
 */
export function buildVisibleActivityFeed(
  allItems: readonly ActivityItem[] | null | undefined,
  blockedItems: readonly ActivityItem[] | null | undefined,
  filter: ActivityFilter,
  blockedEventCount = 0,
  options?: { maxAllItems?: number; maxBlockedItems?: number }
): VisibleActivityFeed {
  const maxAllItems = Math.max(1, Math.floor(options?.maxAllItems ?? 50));
  const maxBlockedItems = Math.max(1, Math.floor(options?.maxBlockedItems ?? 100));
  const safeBlockedTotal =
    typeof blockedEventCount === 'number' && Number.isFinite(blockedEventCount)
      ? Math.max(0, Math.floor(blockedEventCount))
      : 0;

  const allBlockedFallback = Array.isArray(allItems)
    ? allItems.filter((item) => isBlockedActivityItem(item))
    : [];
  const dedicatedBlocked = Array.isArray(blockedItems)
    ? blockedItems.filter((item) => isBlockedActivityItem(item))
    : null;
  const retainedBlocked =
    dedicatedBlocked !== null && (dedicatedBlocked.length > 0 || allBlockedFallback.length === 0)
      ? dedicatedBlocked
      : allBlockedFallback;

  const effectiveBlockedTotal = Math.max(safeBlockedTotal, retainedBlocked.length);

  if (filter === 'blocked') {
    const items = retainedBlocked.slice(0, maxBlockedItems);
    return {
      items,
      visibleBlockedCount: items.length,
      retainedBlockedCount: retainedBlocked.length,
      hasOlderBlockedOutsideAll: false,
      truncatedBlockedCount: Math.max(0, effectiveBlockedTotal - items.length),
    };
  }

  const collapsed = collapseActivityItems(allItems, maxAllItems);
  const visibleBlockedCount = collapsed.reduce(
    (count, item) => count + (isBlockedActivityItem(item) ? 1 : 0),
    0
  );
  return {
    items: collapsed,
    visibleBlockedCount,
    retainedBlockedCount: retainedBlocked.length,
    hasOlderBlockedOutsideAll: effectiveBlockedTotal > 0 && visibleBlockedCount === 0,
    truncatedBlockedCount: 0,
  };
}

export function formatActivityItem(item: ActivityItem, nowMs: number = Date.now()): FormattedActivity {
  const rawKind = safeTrim(item.badge_kind).toLowerCase();
  const rawBadge = safeTrim(item.badge);
  const rawDetailLower = safeTrim(item.detail).toLowerCase();

  let tone: ActivityTone = 'allowed';
  let badge = rawBadge || 'Allowed';
  if (
    rawDetailLower === 'protected_built_in_still_allowed' ||
    rawDetailLower === 'removed exception · still allowed by broader rule'
  ) {
    tone = 'warning';
    badge = 'Still allowed';
  } else if (
    rawDetailLower === 'protected_built_in_partial_overlap' ||
    rawDetailLower === 'partially protected · overlapping allow rule remains' ||
    rawDetailLower === 'protected_built_in_partial_overlap_deferred' ||
    rawDetailLower === 'saved partial protection · overlapping allow rule remains (takes effect after lock now)'
  ) {
    tone = 'warning';
    badge = 'Partial';
  } else if (
    rawDetailLower === 'added_custom_blocked_site_deferred' ||
    rawDetailLower === 'saved hidden site (takes effect after lock now)' ||
    rawDetailLower === 'imported_custom_blocked_sites_deferred' ||
    rawDetailLower === 'saved imported sites (takes effect after lock now)' ||
    rawDetailLower === 'removed_exact_site_exception_deferred' ||
    rawDetailLower === 'removed exact site exception (takes effect after lock now)' ||
    rawDetailLower === 'protected_built_in_site_deferred' ||
    rawDetailLower === 'saved protection (takes effect after lock now)'
  ) {
    tone = 'neutral';
    badge = 'Saved';
  } else if (rawKind === 'blocked') {
    tone = 'blocked';
    badge = rawBadge || 'Blocked';
  } else if (rawKind === 'warning') {
    tone = 'warning';
    badge = rawBadge || 'Notice';
  } else if (rawKind === 'neutral') {
    tone = 'neutral';
    badge = rawBadge || 'Saved';
  } else if (rawKind === 'protected') {
    tone = 'protected';
    badge = rawBadge || 'Protected';
  }

  const action = humanizeActionFallback(item.action ?? '', tone);
  const domain = safeTrim(item.domain);
  const headline = domain ? `${action} · ${domain}` : action;

  let iconKind: ActivityIconKind = 'allowed';
  if (tone === 'blocked') {
    iconKind = 'blocked';
  } else if (tone === 'warning') {
    iconKind = 'warning';
  } else if (tone === 'neutral') {
    iconKind = 'neutral';
  } else if (tone === 'protected') {
    iconKind = action.toLowerCase().includes('paused') ? 'paused' : 'shield';
  }

  const detail = humanizeActivityDetail(item.detail, tone);
  const subtitleParts: string[] = [];
  if (domain) {
    subtitleParts.push(domain);
  }
  if (detail && detail.toLowerCase() !== domain.toLowerCase()) {
    subtitleParts.push(detail);
  }

  const isSelfTest =
    item.is_self_test === true || safeTrim(item.source).toLowerCase() === 'self_test';

  return {
    iconKind,
    tone,
    badge,
    action,
    domain,
    headline,
    detail,
    subtitle: subtitleParts.join(' · '),
    relativeTime: formatRelativeTime(typeof item.timestamp === 'string' ? item.timestamp : '', nowMs),
    isSelfTest,
  };
}

// Strips Unicode controls (C0/DEL/C1) and format/bidi characters (Cf incl. RLO/LRO/isolates/ZWJ/BOM)
// and collapses line/paragraph separators (Zl/Zp) and whitespace to single ASCII spaces.
const VISIBLE_TAB_STRIP_RE = /[\p{Cc}\p{Cf}\uFFFD]/gu;
const VISIBLE_TAB_SPACE_RE = /[\p{Zl}\p{Zp}\s]+/gu;

export function sanitizeVisibleTabDisplay(raw: string | null | undefined, maxLen = 120): string {
  if (typeof raw !== 'string' || raw.length === 0) {
    return '';
  }
  const cleaned = raw
    .replace(VISIBLE_TAB_SPACE_RE, ' ')
    .replace(VISIBLE_TAB_STRIP_RE, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned || maxLen <= 0) {
    return cleaned;
  }
  const chars = Array.from(cleaned);
  if (chars.length <= maxLen) {
    return cleaned;
  }
  if (maxLen >= 4) {
    return `${chars.slice(0, maxLen - 1).join('').trim()}…`;
  }
  return chars.slice(0, maxLen).join('');
}

export interface FocusWindowControlView {
  visible: boolean;
  enabled: boolean;
  tooltip: string;
}

export function formatFocusWindowControl(
  snap: Pick<
    StatusSnapshot,
    'running' | 'upstream_connected' | 'managed_by_cli' | 'visible_tabs' | 'connected_browser' | 'browser'
  > | null | undefined,
  runtimeSupported = true
): FocusWindowControlView {
  if (!snap || !snap.running) {
    return {
      visible: false,
      enabled: false,
      tooltip: 'Connect your browser first to locate its window.',
    };
  }
  if (!snap.upstream_connected) {
    return {
      visible: true,
      enabled: false,
      tooltip: 'Waiting for the browser connection to resume.',
    };
  }
  if (snap.managed_by_cli) {
    return {
      visible: true,
      enabled: false,
      tooltip: 'Show window is only available when connected directly from BrowserLeash Desktop.',
    };
  }
  if (!runtimeSupported) {
    return {
      visible: true,
      enabled: false,
      tooltip: 'Show window is unavailable in this runtime.',
    };
  }
  const visibleTabs =
    typeof snap.visible_tabs === 'number' && Number.isFinite(snap.visible_tabs)
      ? Math.max(0, Math.floor(snap.visible_tabs))
      : 0;
  if (visibleTabs < 1) {
    return {
      visible: true,
      enabled: false,
      tooltip: 'Open at least one non-blocked tab to bring this browser window to the front.',
    };
  }
  const rawBrowser = safeTrim(snap.connected_browser) || safeTrim(snap.browser);
  const browserName =
    rawBrowser && rawBrowser.toLowerCase() !== 'browser'
      ? formatDetectedBrowserName(rawBrowser)
      : 'connected browser';
  return {
    visible: true,
    enabled: true,
    tooltip: `Bring the ${browserName} window to the front`,
  };
}

export interface VisibleTabsDialogView {
  visibleCount: number;
  hiddenCount: number;
  hasTabCounts: boolean;
  listAvailable: boolean;
  countPillText: string;
  items: VisibleTabSummary[];
  emptyMessage: string;
  truncatedNote: string;
  hiddenSummaryText: string;
  hiddenTone: 'protected' | 'neutral';
  focusControl: FocusWindowControlView;
}

export function formatVisibleTabsDialogView(
  snap: StatusSnapshot | null | undefined,
  runtimeFocusSupported = true
): VisibleTabsDialogView {
  const focusControl = formatFocusWindowControl(snap, runtimeFocusSupported);
  const hasTabCounts = Boolean(
    snap &&
      typeof snap.visible_tabs === 'number' &&
      Number.isFinite(snap.visible_tabs) &&
      typeof snap.hidden_tabs === 'number' &&
      Number.isFinite(snap.hidden_tabs)
  );
  const visibleCount = hasTabCounts ? Math.max(0, Math.floor(snap!.visible_tabs as number)) : 0;
  const hiddenCount = hasTabCounts ? Math.max(0, Math.floor(snap!.hidden_tabs as number)) : 0;

  const rawList = Array.isArray(snap?.visible_tabs_list) ? snap!.visible_tabs_list : [];
  const listAvailable = Boolean(
    snap?.visible_tabs_available || Array.isArray(snap?.visible_tabs_list) || (snap?.running && !snap?.managed_by_cli)
  );

  const items: VisibleTabSummary[] = [];
  for (const entry of rawList) {
    if (!entry || typeof entry !== 'object') {
      continue;
    }
    const host = sanitizeVisibleTabDisplay(entry.host, 128);
    const title = sanitizeVisibleTabDisplay(entry.title, 120);
    if (!host && !title) {
      continue;
    }
    items.push({
      host: host || 'about:blank',
      title: title || 'Untitled tab',
    });
    if (items.length >= 50) {
      break;
    }
  }

  let emptyMessage = '';
  if (!snap?.running) {
    emptyMessage = 'Connect your browser to inspect tabs visible to AI.';
  } else if (!snap.upstream_connected) {
    emptyMessage = 'Waiting for the browser connection to resume…';
  } else if (!listAvailable && visibleCount > 0) {
    emptyMessage = 'Tab preview requires a newer external CLI version. Upgrade or connect directly from BrowserLeash Desktop.';
  } else if (items.length === 0) {
    emptyMessage =
      hiddenCount > 0
        ? 'No open tabs are currently visible to AI. Every open tab is protected by Blocked sites.'
        : 'No open browser tabs are visible to AI right now.';
  }

  const truncatedNote =
    visibleCount > items.length && items.length > 0
      ? `Showing ${items.length} of ${visibleCount} visible tabs.`
      : '';

  let hiddenSummaryText: string;
  let hiddenTone: 'protected' | 'neutral';
  if (hiddenCount > 0) {
    hiddenSummaryText =
      hiddenCount === 1
        ? '1 sensitive tab hidden by Blocked sites'
        : `${hiddenCount} sensitive tabs hidden by Blocked sites`;
    hiddenTone = 'protected';
  } else {
    hiddenSummaryText = '0 sensitive tabs hidden · Banking, mail, and login tabs stay protected by Blocked sites.';
    hiddenTone = 'neutral';
  }

  return {
    visibleCount,
    hiddenCount,
    hasTabCounts,
    listAvailable,
    countPillText: visibleCount === 1 ? '1 visible' : `${visibleCount} visible`,
    items,
    emptyMessage,
    truncatedNote,
    hiddenSummaryText,
    hiddenTone,
    focusControl,
  };
}

// --- PR #28 Scheme A: Apple HIG Calm Utility 3-Tab Helpers ---

export type SchemeATabId = 'guard' | 'activity' | 'rules';

export interface ActivityTabBadgeView {
  count: number;
  urgent: boolean;
  label: string;
}

export function formatActivityTabBadge(snap: StatusSnapshot | null | undefined): ActivityTabBadgeView {
  if (!snap || !snap.running || !snap.upstream_connected) {
    return { count: 0, urgent: false, label: '0' };
  }
  const blocked =
    typeof snap.blocked_event_count === 'number' && Number.isFinite(snap.blocked_event_count)
      ? Math.max(0, Math.floor(snap.blocked_event_count))
      : 0;
  const pending = Array.isArray(snap.pending_approvals) ? snap.pending_approvals.length : 0;
  const total = blocked + pending;
  return {
    count: total,
    urgent: total > 0,
    label: total > 99 ? '99+' : String(total),
  };
}

export const SCHEME_A_MODE_COPY: Record<ProtectionMode, { label: string; badge: string; description: string }> = {
  look_only: {
    label: 'Read only',
    badge: 'Read only',
    description: 'AI can inspect pages & console only. Clicking, typing, and form submits are blocked.',
  },
  ask_risky: {
    label: 'Ask first',
    badge: '1-click approval',
    description: 'Reading pages is automatic. Clicking, typing, or submitting asks you to approve in 1 click.',
  },
  safe_assist: {
    label: 'Auto (safe)',
    badge: 'Auto on normal',
    description: 'AI works freely on normal tabs. Banks, email, password managers, and custom private sites stay hidden.',
  },
};

export function formatModeCardDescription(
  mode: ProtectionMode,
  snap: Pick<StatusSnapshot, 'full_access' | 'allowed_sites' | 'builtin_defaults_disabled'> | null | undefined
): string {
  if (snap?.full_access?.active) {
    return 'Temporary full access is active: AI can see hidden sites & local files and click/type across tabs until Lock now.';
  }
  if (mode === 'safe_assist') {
    if (snap?.builtin_defaults_disabled) {
      return 'AI works freely on normal tabs. Built-in site defaults are disabled in policy.yaml.';
    }
    const allowedCount = Array.isArray(snap?.allowed_sites) ? snap.allowed_sites.length : 0;
    if (allowedCount > 0) {
      return `AI works freely on normal tabs and ${allowedCount} allowed exception${allowedCount === 1 ? '' : 's'}. Other hidden sites stay invisible.`;
    }
  }
  return SCHEME_A_MODE_COPY[mode].description;
}

export type DetectedToolTier = 'connected' | 'detected' | 'undetected';

export interface DetectedToolRowView {
  tool: AIToolId;
  name: string;
  avatar: string;
  isCLI: boolean;
  iconPNG?: string;
  tier: DetectedToolTier;
  state: ToolConfigState;
  subtitle: string;
  configPath: string;
  restartHint: string;
  verifyPrompt: string;
  guide?: ToolGuide;
  canAutoConnect: boolean;
  detail: string;
}

export interface PartitionedToolsView {
  visibleTools: DetectedToolRowView[];
  undetectedTools: DetectedToolRowView[];
  connectedCount: number;
  detectedCount: number;
  activeClients: number;
  headerBadgeText: string;
  headerBadgeTone: 'green' | 'blue' | 'gray';
  proxyURL: string;
  proxyPort: string;
  helperText: string;
  requireToken: boolean;
}

export function extractProxyPortNumber(proxyURL?: string, listenAddr?: string): string {
  const tryParse = (raw?: string): string => {
    const trimmed = safeTrim(raw);
    if (!trimmed) return '';
    try {
      const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
      const u = new URL(normalized);
      // URL normalizes explicit default ports away.
      if (!u.port) return u.protocol === 'https:' ? '443' : '80';
      if (/^[1-9][0-9]{0,4}$/.test(u.port)) {
        return u.port;
      }
    } catch {
      // Ignore malformed URL and fall back to default port.
    }
    return '';
  };
  return tryParse(listenAddr) || tryParse(proxyURL) || '9333';
}

export function formatQuitHelper(behavior: QuitBehavior, proxyURL?: string, listenAddr?: string): string {
  if (behavior === 'restore_on_quit') {
    return 'Quitting BrowserLeash restores configs saved with Connect.';
  }
  const port = extractProxyPortNumber(proxyURL, listenAddr);
  return `Strict mode: browser access stays blocked when BrowserLeash (:${port}) quits.`;
}

export type ToolGuide = NonNullable<(typeof catalog.tools)[number]['guide']>;

const CATEGORY_NAMES: Record<string, string> = {
  cli: 'CLI', desktop: 'Desktop', harness: 'Harness', ide: 'IDE',
};

export function buildGuidedSetup(name: string, guide: ToolGuide, proxyURL: string, requireToken: boolean) {
  const validated = sanitizeHintProxyURL(proxyURL);
  if (!validated) return null;
  const needsToken = requireToken || validated.includes('/t/<YOUR_TOKEN>');
  const url = needsToken && !validated.includes('/t/') ? `${validated}/t/<YOUR_TOKEN>` : validated;
  const args = ['-y', 'chrome-devtools-mcp@latest', '--browserUrl', url];
  const server = { command: 'npx', args };
  const id = 'chrome-devtools';
  const snippet = guide.snippet === 'command'
    ? ['npx', ...args].join(' ')
    : JSON.stringify(guide.snippet === 'opencode'
      ? { mcp: { [id]: { type: 'local', command: ['npx', ...args] } } }
      : { [guide.snippet === 'zed' ? 'context_servers' : 'mcpServers']: { [id]: server } });
  const prompt = [
    `Configure Chrome DevTools MCP for ${name} on this computer through BrowserLeash at ${url}. This is a CDP endpoint. Use the local stdio server below, never direct Chrome or --autoConnect.`,
    needsToken ? 'First replace <YOUR_TOKEN> locally with the BrowserLeash client token. Never print it, send it in chat or run a command with the placeholder.' : '',
    guide.instructions,
    `Preserve other settings and back up any file before editing. ${guide.where}`,
    snippet,
    'Once registered, run this live check through that server: {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_pages","arguments":{}}}. This must reach the protected browser (CDP Target.getTargets). Report success or the exact blocker without listing pages or private data. Do not claim success from registration alone.',
  ].filter(Boolean).join('\n');
  return { snippet, prompt, needsToken };
}

export function partitionAITools(
  statuses: ToolStatusesSnapshot | null | undefined,
  liveActiveClients?: number,
  proxyRunning = true,
  quitBehavior: QuitBehavior = 'restore_on_quit'
): PartitionedToolsView {
  const byId = new Map<AIToolId, ToolStatus>();
  for (const item of statuses?.tools ?? []) {
    byId.set(item.tool, item);
  }
  const proxyURL = sanitizeHintProxyURL(statuses?.proxy_url || 'http://127.0.0.1:9333');
  const proxyPort = extractProxyPortNumber(proxyURL, statuses?.listen_addr);
  const helperText = formatQuitHelper(quitBehavior, proxyURL, statuses?.listen_addr);
  const requireToken = Boolean(statuses?.require_token);
  const activeClients =
    typeof liveActiveClients === 'number' && Number.isFinite(liveActiveClients)
      ? Math.max(0, Math.floor(liveActiveClients))
      : typeof statuses?.active_clients === 'number' && Number.isFinite(statuses.active_clients)
        ? Math.max(0, Math.floor(statuses.active_clients))
        : 0;

  const connected: DetectedToolRowView[] = [];
  const detected: DetectedToolRowView[] = [];
  const undetected: DetectedToolRowView[] = [];

  for (const meta of catalog.tools) {
    const { id, guide } = meta;
    const st = byId.get(id);
    const state: ToolConfigState = guide ? 'manual_only' : st?.state ?? 'not_configured';
    const isConnected = (state === 'configured' || state === 'needs_update') && st?.managed_by_browserleash === true;
    const isInstalled =
      Boolean(st?.installed) || state === 'configured' || state === 'needs_update' || state === 'invalid_config';
    const tier: DetectedToolTier = isConnected ? 'connected' : isInstalled ? 'detected' : 'undetected';

    // Keep per-tool status copy symmetric with Connect / Disconnect and clear about protection.
    let subtitle = 'Not detected on this computer';
    if (state === 'configured' && !isConnected) {
      subtitle = 'Manual config · Not managed by BrowserLeash';
    } else if (state === 'configured') {
      subtitle = proxyRunning ? 'Routed via BrowserLeash · Protected' : 'Browser access paused · Proxy stopped';
    } else if (state === 'needs_update') {
      subtitle = isConnected ? `Old port · Update to ${proxyPort}` : `Configured for another port · Update to ${proxyPort}`;
    } else if (state === 'invalid_config') {
      subtitle = 'Config syntax issue · Review or copy manually';
    } else if (isInstalled) {
      subtitle = guide ? `Installed on this computer · ${CATEGORY_NAMES[meta.category]}` : 'Installed on this computer';
    }

    const row: DetectedToolRowView = {
      tool: id,
      name: meta.name,
      avatar: meta.avatar ?? meta.name[0],
      isCLI: meta.category === 'cli',
      iconPNG: isInstalled && meta.category !== 'cli' ? st?.icon_png : undefined,
      guide,
      tier,
      state,
      subtitle,
      configPath: safeTrim(st?.config_path) || (meta.config ? `~/${meta.config.path}` : ''),
      restartHint: safeTrim(st?.restart_hint) || meta.config?.restart || '',
      verifyPrompt: DEFAULT_VERIFY_PROMPT,
      canAutoConnect: meta.strategy === 'auto_file' && !requireToken && (st?.auto_connect_supported ?? true) && state !== 'invalid_config',
      detail: safeTrim(st?.detail),
    };

    if (tier === 'connected') {
      connected.push(row);
    } else if (tier === 'detected') {
      detected.push(row);
    } else {
      undetected.push(row);
    }
  }

  const visibleTools = [...connected, ...detected];
  const connectedCount = connected.length;
  const detectedCount = visibleTools.length;

  let headerBadgeText = '0 detected';
  let headerBadgeTone: 'green' | 'blue' | 'gray' = 'gray';
  if (visibleTools.some(row => row.guide)) {
    // A client count cannot identify the app that connected.
    headerBadgeText = activeClients > 0 ? `${activeClients} active` : `${detectedCount} detected`;
    headerBadgeTone = 'blue';
  } else if (detectedCount > 0) {
    if (activeClients > 0) {
      headerBadgeText = `${activeClients} active · ${connectedCount}/${detectedCount} connected`;
      headerBadgeTone = 'green';
    } else {
      headerBadgeText = `${connectedCount}/${detectedCount} connected`;
      headerBadgeTone = connectedCount > 0 ? 'green' : 'blue';
    }
  } else if (activeClients > 0) {
    headerBadgeText = `${activeClients} active`;
    headerBadgeTone = 'green';
  }

  return {
    visibleTools,
    undetectedTools: undetected,
    connectedCount,
    detectedCount,
    activeClients,
    headerBadgeText,
    headerBadgeTone,
    proxyURL,
    proxyPort,
    helperText,
    requireToken,
  };
}

export function formatFullAccessInlineHint(
  snap: Pick<
    StatusSnapshot,
    'running' | 'upstream_connected' | 'locked' | 'managed_by_cli' | 'full_access'
  > | null | undefined,
  runtimeSupported = true
): string {
  if (snap?.running && !snap.locked && snap.full_access?.active) {
    return '';
  }
  if (!runtimeSupported) {
    return 'Only available for desktop-managed Chrome connections';
  }
  if (!snap?.running) {
    return 'Connect Chrome on Guard first';
  }
  if (snap.locked) {
    return 'Resume guard on Guard first';
  }
  if (!snap.upstream_connected) {
    return 'Waiting for browser connection to resume';
  }
  if (snap.managed_by_cli) {
    return 'Timed only (5–30 min) · Until quit requires desktop-managed Chrome';
  }
  return '';
}

export type GuardHeroStateKind =
  | 'paused'
  | 'full_access'
  | 'reconnecting'
  | 'waiting_for_ai'
  | 'protected';

export interface GuardHeroStateView {
  kind: GuardHeroStateKind;
  dotClass: string;
  title: string;
  pillClass: string;
  pillText: string;
  guidanceText: string;
  liveTrafficBadgeText: string;
  hasConnectedAI: boolean;
  hasLiveExternalTraffic: boolean;
  configuredToolCount: number;
}

export function countConfiguredAITools(
  statuses: ToolStatusesSnapshot | null | undefined
): number {
  if (!statuses) {
    return 0;
  }
  if (Array.isArray(statuses.tools) && statuses.tools.length > 0) {
    return statuses.tools.filter((t) => t.state === 'configured').length;
  }
  if (typeof statuses.configured_count === 'number' && Number.isFinite(statuses.configured_count)) {
    return Math.max(0, Math.floor(statuses.configured_count));
  }
  return 0;
}

/**
 * Resolves the honest connected Hero Card state on Guard:
 * - Paused, Temporary Full Access, and Reconnecting preserve their explicit warning states.
 * - Active Chrome with 0 configured AI tools AND 0 real external AI requests renders calm
 *   soft-blue "Chrome ready" / "Waiting for AI" instead of a false-green "Protected" card.
 * - Flips to green "Chrome is protected" / "Protected" once >= 1 AI tool is configured OR
 *   >= 1 real external AI request (never a self-test probe) arrives on 127.0.0.1:9333.
 */
export function resolveGuardHeroState(
  snap: Pick<
    StatusSnapshot,
    | 'running'
    | 'locked'
    | 'upstream_connected'
    | 'managed_by_cli'
    | 'browser'
    | 'connected_browser'
    | 'full_access'
    | 'active_clients'
    | 'external_ai_requests'
  > | null | undefined,
  toolStatuses: ToolStatusesSnapshot | null | undefined
): GuardHeroStateView {
  const isCLI = Boolean(snap?.managed_by_cli);
  const connectedBrowser = resolveConnectedBrowserLabel(snap);
  const configuredToolCount = countConfiguredAITools(toolStatuses);
  const externalReqs =
    typeof snap?.external_ai_requests === 'number' && Number.isFinite(snap.external_ai_requests)
      ? Math.max(0, Math.floor(snap.external_ai_requests))
      : 0;
  const hasLiveExternalTraffic = externalReqs > 0;
  const hasConnectedAI = configuredToolCount > 0 || hasLiveExternalTraffic;

  if (snap?.locked) {
    return {
      kind: 'paused',
      dotClass: 'status-dot dot-warn',
      title: 'Guard paused',
      pillClass: 'pill pill-amber',
      pillText: 'Paused',
      guidanceText: '',
      liveTrafficBadgeText: '',
      hasConnectedAI,
      hasLiveExternalTraffic,
      configuredToolCount,
    };
  }
  if (snap?.full_access?.active) {
    return {
      kind: 'full_access',
      dotClass: 'status-dot dot-warn',
      title: isCLI ? `Full Access · ${connectedBrowser} (External)` : `Full Access · ${connectedBrowser}`,
      pillClass: 'pill pill-amber',
      pillText: 'Full access',
      guidanceText: '',
      liveTrafficBadgeText: '',
      hasConnectedAI,
      hasLiveExternalTraffic,
      configuredToolCount,
    };
  }
  if (!snap?.upstream_connected) {
    return {
      kind: 'reconnecting',
      dotClass: 'status-dot dot-warn',
      title: `Reconnecting to ${connectedBrowser}…`,
      pillClass: 'pill pill-amber',
      pillText: 'Reconnecting',
      guidanceText: '',
      liveTrafficBadgeText: '',
      hasConnectedAI,
      hasLiveExternalTraffic,
      configuredToolCount,
    };
  }
  if (!hasConnectedAI) {
    return {
      kind: 'waiting_for_ai',
      dotClass: 'status-dot dot-ready',
      title: isCLI ? `${connectedBrowser} ready (External)` : `${connectedBrowser} ready`,
      pillClass: 'pill pill-blue',
      pillText: 'Waiting for AI',
      guidanceText: 'Connect an AI tool below or copy the setup prompt to route traffic through BrowserLeash.',
      liveTrafficBadgeText: '',
      hasConnectedAI: false,
      hasLiveExternalTraffic: false,
      configuredToolCount: 0,
    };
  }
  return {
    kind: 'protected',
    dotClass: 'status-dot dot-on',
    title: isCLI ? `${connectedBrowser} is protected (External)` : `${connectedBrowser} is protected`,
    pillClass: 'pill pill-green',
    pillText: 'Protected',
    guidanceText: '',
    liveTrafficBadgeText: hasLiveExternalTraffic && configuredToolCount === 0 ? 'Live AI traffic verified' : '',
    hasConnectedAI: true,
    hasLiveExternalTraffic,
    configuredToolCount,
  };
}

export const AI_CONNECTED_TOAST_TEXT = 'AI tool connected — traffic is now protected';

/**
 * Builds the short, safe, self-verifying setup prompt users can paste into any AI client
 * (Orca, Windsurf, Cline, Antigravity, or any MCP/CDP agent) to route browser traffic through
 * BrowserLeash and immediately confirm live protection.
 * When token-required mode is active, instructs substituting the real local BrowserLeash auth
 * token (from local token config or CLI startup flag — never exposed in the UI) before running
 * the verification probe so the AI never probes a literal `<YOUR_TOKEN>` placeholder.
 */
export function buildAISetupPrompt(proxyURL?: string, requireToken?: boolean): string {
  const url = sanitizeHintProxyURL(proxyURL) || 'http://127.0.0.1:9333';
  const needsToken = Boolean(requireToken) || url.includes('/t/<YOUR_TOKEN>');
  if (needsToken) {
    const tokenURL = url.includes('/t/<YOUR_TOKEN>') ? url : `${url}/t/<YOUR_TOKEN>`;
    return [
      'Route my browser automation through BrowserLeash so private tabs and credentials stay protected:',
      `1. First replace \`<YOUR_TOKEN>\` in \`${tokenURL}\` with your local BrowserLeash auth token (from your local BrowserLeash token configuration or CLI startup flag — BrowserLeash does not display raw tokens in the UI, and do not send requests with the literal \`<YOUR_TOKEN>\` placeholder).`,
      `2. Update your browser / Chrome DevTools MCP configuration (for example \`chrome-devtools-mcp\`) to pass \`--browserUrl ${tokenURL}\` (using that real token) instead of \`--autoConnect\` or direct port \`9222\`. Note the original setting so it can be reverted anytime.`,
      '3. After substituting the real token, verify the connection by making one harmless `Target.getTargets` check through the tokenized URL so BrowserLeash confirms live protection.',
    ].join('\n');
  }
  return [
    'Route my browser automation through BrowserLeash so private tabs and credentials stay protected:',
    `1. Update your browser / Chrome DevTools MCP configuration (for example \`chrome-devtools-mcp\`) to pass \`--browserUrl ${url}\` instead of \`--autoConnect\` or direct port \`9222\`. Note the original setting so it can be reverted anytime.`,
    `2. Immediately verify the connection by making one harmless \`Target.getTargets\` check through \`${url}\` so BrowserLeash confirms live protection.`,
  ].join('\n');
}

export type SetupPromptHandshakeState = 'idle' | 'waiting' | 'verified';

export interface SetupPromptHandshakeView {
  visible: boolean;
  tone: 'waiting' | 'verified';
  text: string;
}

export interface SetupPromptHandshakeTracker {
  state: SetupPromptHandshakeState;
  /**
   * External AI request count observed when waiting began under normal active protection, or
   * `null` to rebaseline on the next normal active snapshot (e.g. after stop/reattach, Pause,
   * Full Access, or upstream reconnect) so pre-existing or non-protected requests never verify.
   */
  baselineExternalReqs: number | null;
  instanceId: string;
  announcedLiveTrafficInstanceId: string;
}

export interface SetupPromptHandshakeAdvanceResult {
  tracker: SetupPromptHandshakeTracker;
  toastMessage: string;
  dismissConfirmationToast: boolean;
  clearSelfTestState: boolean;
}

export function createSetupPromptHandshakeTracker(): SetupPromptHandshakeTracker {
  return {
    state: 'idle',
    baselineExternalReqs: null,
    instanceId: '',
    announcedLiveTrafficInstanceId: '',
  };
}

export function isNormalActiveProtection(
  snap: Pick<StatusSnapshot, 'running' | 'upstream_connected' | 'locked' | 'full_access'> | null | undefined
): boolean {
  return Boolean(
    snap?.running &&
      snap?.upstream_connected &&
      !snap?.locked &&
      !snap?.full_access?.active
  );
}

export function markSetupPromptCopied(
  tracker: SetupPromptHandshakeTracker,
  snap: Pick<
    StatusSnapshot,
    'running' | 'upstream_connected' | 'locked' | 'full_access' | 'instance_id' | 'external_ai_requests'
  > | null | undefined
): SetupPromptHandshakeTracker {
  const normalActive = isNormalActiveProtection(snap);
  return {
    ...tracker,
    state: 'waiting',
    baselineExternalReqs: normalActive
      ? Math.max(0, Math.floor(snap?.external_ai_requests ?? 0))
      : null,
    instanceId: normalActive ? (snap?.instance_id ?? '').trim() : '',
  };
}

export function advanceSetupPromptHandshake(
  tracker: SetupPromptHandshakeTracker,
  prev: Pick<
    StatusSnapshot,
    'running' | 'instance_id' | 'external_ai_requests' | 'upstream_connected' | 'locked' | 'full_access'
  > | null,
  next: Pick<
    StatusSnapshot,
    'running' | 'instance_id' | 'external_ai_requests' | 'upstream_connected' | 'locked' | 'full_access'
  >,
  configuredToolCount: number
): SetupPromptHandshakeAdvanceResult {
  const nextTracker: SetupPromptHandshakeTracker = { ...tracker };
  let clearSelfTestState = false;
  let dismissConfirmationToast = false;

  const wasRunning = Boolean(prev?.running);
  if (wasRunning && !next.running) {
    clearSelfTestState = true;
    dismissConfirmationToast = true;
    nextTracker.announcedLiveTrafficInstanceId = '';
    if (nextTracker.state === 'verified') {
      nextTracker.state = 'idle';
      nextTracker.baselineExternalReqs = null;
      nextTracker.instanceId = '';
    } else if (nextTracker.state === 'waiting') {
      nextTracker.baselineExternalReqs = null;
      nextTracker.instanceId = '';
    }
    return { tracker: nextTracker, toastMessage: '', dismissConfirmationToast, clearSelfTestState };
  }

  if (!next.running) {
    dismissConfirmationToast = true;
    if (nextTracker.state === 'verified') {
      nextTracker.state = 'idle';
      nextTracker.baselineExternalReqs = null;
      nextTracker.instanceId = '';
    } else if (nextTracker.state === 'waiting') {
      nextTracker.baselineExternalReqs = null;
      nextTracker.instanceId = '';
    }
    return { tracker: nextTracker, toastMessage: '', dismissConfirmationToast, clearSelfTestState };
  }

  const nextInst = (next.instance_id ?? '').trim();
  const prevInst = (prev?.instance_id ?? '').trim();
  const nextExternalReqs = Math.max(0, Math.floor(next.external_ai_requests ?? 0));

  if (nextInst && prevInst && nextInst !== prevInst) {
    clearSelfTestState = true;
    dismissConfirmationToast = true;
    nextTracker.announcedLiveTrafficInstanceId = '';
    if (nextTracker.state === 'waiting') {
      nextTracker.baselineExternalReqs = null;
      nextTracker.instanceId = nextInst;
    } else if (nextTracker.state === 'verified') {
      nextTracker.state = 'idle';
      nextTracker.baselineExternalReqs = null;
      nextTracker.instanceId = '';
    }
  }

  // Gate green confirmation strictly on normal active protection (running && upstream_connected && !locked && !full_access).
  if (!isNormalActiveProtection(next)) {
    dismissConfirmationToast = true;
    if (nextTracker.state === 'verified') {
      nextTracker.state = 'idle';
      nextTracker.baselineExternalReqs = null;
      nextTracker.instanceId = '';
    } else if (nextTracker.state === 'waiting') {
      // Force rebaseline on the next normal active snapshot so traffic during Pause/Full Access/Reconnect never verifies.
      nextTracker.baselineExternalReqs = null;
      nextTracker.instanceId = nextInst;
    }
    return { tracker: nextTracker, toastMessage: '', dismissConfirmationToast, clearSelfTestState };
  }

  const sameNormalRunningSession = Boolean(
    isNormalActiveProtection(prev) && (!prevInst || !nextInst || prevInst === nextInst)
  );
  const prevExternalReqs = sameNormalRunningSession ? Math.max(0, Math.floor(prev?.external_ai_requests ?? 0)) : 0;
  const sessionKey = nextInst || '__live__';

  if (nextTracker.state === 'waiting') {
    const instanceSwitched = Boolean(nextInst && nextTracker.instanceId && nextInst !== nextTracker.instanceId);
    if (nextTracker.baselineExternalReqs === null || instanceSwitched) {
      nextTracker.baselineExternalReqs = nextExternalReqs;
      nextTracker.instanceId = nextInst;
      return { tracker: nextTracker, toastMessage: '', dismissConfirmationToast, clearSelfTestState };
    }
    if (!nextTracker.instanceId && nextInst) {
      nextTracker.instanceId = nextInst;
    }
    if (nextExternalReqs > nextTracker.baselineExternalReqs) {
      nextTracker.state = 'verified';
      nextTracker.announcedLiveTrafficInstanceId = sessionKey;
      return {
        tracker: nextTracker,
        toastMessage: AI_CONNECTED_TOAST_TEXT,
        dismissConfirmationToast: false,
        clearSelfTestState,
      };
    }
  }

  // Also confirm once per session if external AI traffic arrives while Guard is actively protecting with 0 configured tools.
  if (
    sameNormalRunningSession &&
    prevExternalReqs === 0 &&
    nextExternalReqs > 0 &&
    nextTracker.announcedLiveTrafficInstanceId !== sessionKey &&
    configuredToolCount === 0
  ) {
    nextTracker.announcedLiveTrafficInstanceId = sessionKey;
    return {
      tracker: nextTracker,
      toastMessage: AI_CONNECTED_TOAST_TEXT,
      dismissConfirmationToast: false,
      clearSelfTestState,
    };
  }

  return { tracker: nextTracker, toastMessage: '', dismissConfirmationToast, clearSelfTestState };
}

export function formatSetupPromptHandshakeView(
  state: SetupPromptHandshakeState,
  snap: Pick<StatusSnapshot, 'running' | 'upstream_connected' | 'locked' | 'full_access'> | null | undefined
): SetupPromptHandshakeView {
  if (state === 'verified') {
    if (!isNormalActiveProtection(snap)) {
      return {
        visible: false,
        tone: 'waiting',
        text: '',
      };
    }
    return {
      visible: true,
      tone: 'verified',
      text: AI_CONNECTED_TOAST_TEXT,
    };
  }
  if (state === 'waiting') {
    let text =
      'Paste into your AI chat, then connect Chrome above — BrowserLeash will confirm here as soon as it connects.';
    if (isNormalActiveProtection(snap)) {
      text = 'Paste into your AI chat — BrowserLeash will confirm here as soon as it connects.';
    } else if (snap?.running && snap?.locked) {
      text = 'Paste into your AI chat, then resume Guard above — BrowserLeash will confirm here as soon as it connects.';
    } else if (snap?.running && snap?.full_access?.active) {
      text = 'Paste into your AI chat, then end Full Access above — BrowserLeash will confirm here as soon as it connects.';
    } else if (snap?.running && !snap?.upstream_connected) {
      text = 'Paste into your AI chat — BrowserLeash will confirm here once browser reconnects and receives traffic.';
    }
    return {
      visible: true,
      tone: 'waiting',
      text,
    };
  }
  return {
    visible: false,
    tone: 'waiting',
    text: '',
  };
}

export interface ActivityEmptyShieldTestView {
  headline: string;
  description: string;
  buttonLabel: string;
  buttonDisabled: boolean;
  inlineHint: string;
}

export function formatActivityEmptyShieldTestView(
  snap: Pick<
    StatusSnapshot,
    'running' | 'upstream_connected' | 'locked' | 'full_access' | 'listen_addr' | 'proxy_url'
  > | null | undefined,
  activeTargetLabel: string,
  busy = false,
  runtimeSupported = true
): ActivityEmptyShieldTestView {
  const port = extractProxyPortNumber(snap?.proxy_url, snap?.listen_addr);
  const isReconnecting = Boolean(snap?.running && !snap?.upstream_connected);
  const description = isReconnecting
    ? `Waiting for ${activeTargetLabel} to reconnect. Live guard activity will resume automatically.`
    : `BrowserLeash logs every command AI sends through port ${port}. Connect an AI tool on Guard, or run a safe self-test below to verify the shield.`;

  let inlineHint = '';
  let canRun = true;
  if (!runtimeSupported) {
    canRun = false;
    inlineHint = 'Shield self-test is unavailable in this runtime';
  } else if (!snap?.running) {
    canRun = false;
    inlineHint = 'Connect Chrome on Guard first';
  } else if (!snap.upstream_connected) {
    canRun = false;
    inlineHint = `Waiting for ${activeTargetLabel} to reconnect`;
  } else if (snap.locked) {
    canRun = false;
    inlineHint = 'Resume Guard on Guard first';
  } else if (snap.full_access?.active) {
    canRun = false;
    inlineHint = 'Click Lock now to end Full Access first';
  }

  return {
    headline: 'No AI activity yet',
    description,
    buttonLabel: busy ? 'Running shield test…' : 'Run Live Shield Test',
    buttonDisabled: busy || !canRun,
    inlineHint,
  };
}

export function formatRulesSitesPill(
  builtinCount: number,
  customCount: number,
  unknown = false,
  allowedCount = 0,
  paused = false
): string {
  if (unknown) {
    return paused ? 'Paused (CLI policy)' : 'Active (CLI policy)';
  }
  const b = Math.max(0, Math.floor(builtinCount));
  const c = Math.max(0, Math.floor(customCount));
  const a = Math.max(0, Math.floor(allowedCount));
  if (paused) {
    const base = a > 0 ? `${b} saved · ${a} allowed` : `${b} saved`;
    const withCustom = c > 0 ? `${base} + ${c} custom` : base;
    return `${withCustom} (paused)`;
  }
  const base = a > 0 ? `${b} hidden · ${a} allowed` : `${b} hidden`;
  return c > 0 ? `${base} + ${c} custom` : base;
}

export type BuiltInRuleEffectiveStatus = 'protected' | 'allowed' | 'disabled';

export interface BuiltInCategoryEntryView {
  pattern: string;
  allowed: boolean;
  status: BuiltInRuleEffectiveStatus;
}

export interface BuiltInCategoryView {
  id: string;
  label: string;
  entries: BuiltInCategoryEntryView[];
  protectedCount: number;
  allowedCount: number;
  disabledCount: number;
}

function canonicalRuleKeyJS(raw: string): string {
  let trimmed = safeTrim(raw);
  if (!trimmed) return '';
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('https://')) {
    trimmed = trimmed.slice('https://'.length);
  } else if (lower.startsWith('http://')) {
    trimmed = trimmed.slice('http://'.length);
  }
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx >= 0) {
    const host = trimmed.slice(0, slashIdx).toLowerCase().replace(/\.+$/, '');
    const p = trimmed.slice(slashIdx);
    return p === '/' ? host : `${host}${p}`;
  }
  return trimmed.toLowerCase().replace(/\.+$/, '');
}

/**
 * Resolves categorized built-in protected sites with per-site allowed exception status.
 * Falls back cleanly when connected to an older external CLI that omits categories.
 */
export function resolveBuiltInCategoryViews(
  snap: Pick<
    StatusSnapshot,
    | 'builtin_rule_categories'
    | 'builtin_blocked_sites'
    | 'builtin_defaults_disabled'
    | 'blocked_sites'
    | 'allowed_sites'
    | 'blocked_sites_unknown'
  > | null | undefined
): BuiltInCategoryView[] {
  if (!snap || snap.blocked_sites_unknown) {
    return [];
  }
  const allowedKeys = new Set<string>();
  for (const a of snap.allowed_sites ?? []) {
    const k = canonicalRuleKeyJS(a);
    if (k) allowedKeys.add(k);
  }
  const activeBuiltInKeys = new Set<string>();
  const hasExplicitBuiltInList = Array.isArray(snap.builtin_blocked_sites);
  for (const b of snap.builtin_blocked_sites ?? []) {
    const k = canonicalRuleKeyJS(b);
    if (k) activeBuiltInKeys.add(k);
  }
  const defaultsDisabled =
    Boolean(snap.builtin_defaults_disabled) ||
    (hasExplicitBuiltInList && activeBuiltInKeys.size === 0 && allowedKeys.size === 0);

  const rawCategories: BuiltInRuleCategory[] =
    Array.isArray(snap.builtin_rule_categories) && snap.builtin_rule_categories.length > 0
      ? snap.builtin_rule_categories
      : [
          {
            id: 'builtin',
            label: 'Built-in protected sites',
            domains: Array.isArray(snap.builtin_blocked_sites)
              ? snap.builtin_blocked_sites
              : Array.isArray(snap.blocked_sites)
                ? snap.blocked_sites
                : [],
          },
        ];

  const views: BuiltInCategoryView[] = [];
  for (const cat of rawCategories) {
    const entries: BuiltInCategoryEntryView[] = [];
    let protectedCount = 0;
    let allowedCount = 0;
    let disabledCount = 0;
    for (const domain of cat.domains ?? []) {
      const pattern = safeTrim(domain);
      if (!pattern) continue;
      const key = canonicalRuleKeyJS(pattern);
      let status: BuiltInRuleEffectiveStatus;
      if (defaultsDisabled) {
        status = 'disabled';
      } else if (allowedKeys.has(key)) {
        status = 'allowed';
      } else if (hasExplicitBuiltInList) {
        if (activeBuiltInKeys.has(key)) {
          status = 'protected';
        } else if (allowedKeys.size > 0) {
          status = 'allowed';
        } else {
          status = 'disabled';
        }
      } else {
        status = 'protected';
      }
      if (status === 'allowed') {
        allowedCount += 1;
      } else if (status === 'disabled') {
        disabledCount += 1;
      } else {
        protectedCount += 1;
      }
      entries.push({ pattern, allowed: status === 'allowed', status });
    }
    if (entries.length > 0) {
      views.push({
        id: safeTrim(cat.id) || 'builtin',
        label: safeTrim(cat.label) || 'Protected sites',
        entries,
        protectedCount,
        allowedCount,
        disabledCount,
      });
    }
  }
  return views;
}

/**
 * Extracts a clean hideable domain from a VisibleTabSummary.host string for 1-click Hide.
 * Returns "" for non-domain/internal URLs (about:blank, file://, chrome://, data:, blob:, etc.).
 */
export function extractHideableDomainFromVisibleTab(rawHost: string | null | undefined): string {
  const trimmed = safeTrim(rawHost).toLowerCase();
  if (!trimmed) {
    return '';
  }
  if (
    trimmed.includes('://') ||
    trimmed.startsWith('about:') ||
    trimmed.startsWith('data:') ||
    trimmed.startsWith('blob:') ||
    trimmed.startsWith('javascript:') ||
    trimmed.startsWith('view-source:') ||
    trimmed.startsWith('filesystem:') ||
    trimmed.startsWith('file:') ||
    trimmed.startsWith('chrome:') ||
    trimmed.startsWith('edge:') ||
    trimmed.startsWith('brave:') ||
    trimmed.startsWith('arc:') ||
    trimmed.startsWith('devtools:')
  ) {
    return '';
  }
  if (/[\s/?#@\\]/.test(trimmed)) {
    return '';
  }
  // Bracketed IPv6 literal (with optional :port)
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    if (end <= 1) return '';
    return trimmed.slice(0, end + 1);
  }
  // Strip optional :port from standard hostnames/IPv4 so hiding protects the domain across ports.
  let host = trimmed;
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx > 0) {
    const portPart = trimmed.slice(colonIdx + 1);
    if (!/^[0-9]+$/.test(portPart)) {
      return '';
    }
    host = trimmed.slice(0, colonIdx);
  }
  host = host.replace(/\.+$/, '');
  if (!host) {
    return '';
  }
  if (host === 'localhost') {
    return 'localhost';
  }
  if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(host)) {
    return host;
  }
  if (!host.includes('.')) {
    return '';
  }
  const labels = host.split('.');
  const tld = labels[labels.length - 1];
  if (!tld || tld.length < 2) {
    return '';
  }
  for (const lbl of labels) {
    if (!lbl || lbl.startsWith('-') || lbl.endsWith('-') || !/^[a-z0-9-]+$/.test(lbl)) {
      return '';
    }
  }
  return host;
}

// Only pass the displayed, explicitly confirmed array to the exception API.
// All other fields, including legacy allow_domains, are ignored.
export function parseRulesImport(payload: string): { hidden: string; hosts: string[] } {
  if (!payload.trimStart().startsWith('{')) return { hidden: payload, hosts: [] };
  if (new TextEncoder().encode(payload).length > 1024 * 1024) throw new Error('Rules exceed the 1 MiB limit.');
  let doc;
  try {
    doc = JSON.parse(payload);
  } catch {
    // Flow-style YAML is still eligible for hidden-only import.
    return { hidden: payload, hosts: [] };
  }
  const hosts = doc.allowed_exceptions === undefined ? [] : doc.allowed_exceptions;
  if (!Array.isArray(hosts) || hosts.length > 500 ||
      hosts.some(h => typeof h !== 'string' || !/^[a-zA-Z0-9.-]+$/.test(h))) {
    throw new Error('Expected a list of exact domains in allowed_exceptions.');
  }
  const deny = doc.deny_domains ?? doc.custom_blocked_sites ?? [];
  if (!Array.isArray(deny) || deny.some(d => typeof d !== 'string')) throw new Error('Expected a list of hidden domains.');
  return { hidden: deny.length ? JSON.stringify({ deny_domains: deny }) : '', hosts };
}

export function buildExportedRulesText(
  customSites: readonly string[],
  allowedSites: readonly string[],
  format: 'yaml' | 'text' | 'json'
): string {
  const cleanCustom = customSites.map((s) => safeTrim(s)).filter(Boolean);
  const cleanAllowed = allowedSites.map((s) => safeTrim(s)).filter(Boolean);

  if (format === 'json') {
    const exact = cleanAllowed.filter(h => /^[a-zA-Z0-9.-]+$/.test(h));
    return JSON.stringify({ deny_domains: cleanCustom, allowed_exceptions: exact }, null, 2) + '\n';
  }

  if (format === 'text') {
    const lines: string[] = ['# BrowserLeash custom hidden sites'];
    if (cleanCustom.length === 0) {
      lines.push('# (No custom hidden sites configured yet)');
    } else {
      lines.push(...cleanCustom);
    }
    if (cleanAllowed.length > 0) {
      lines.push('', '# Explicit allowed built-in exceptions (reference only — not auto-imported)');
      for (const a of cleanAllowed) {
        lines.push(`# allow: ${a}`);
      }
    }
    return `${lines.join('\n')}\n`;
  }

  const lines: string[] = ['# BrowserLeash shareable rules (policy.yaml snippet)'];
  if (cleanCustom.length === 0) {
    lines.push('deny_domains: []');
  } else {
    lines.push('deny_domains:');
    for (const site of cleanCustom) {
      const needsQuote = site.startsWith('*') || site.includes(':') || site.includes('#');
      lines.push(needsQuote ? `  - "${site}"` : `  - ${site}`);
    }
  }
  if (cleanAllowed.length > 0) {
    lines.push('', '# Explicit allowed built-in exceptions (ignored by hidden-sites import for safety)');
    lines.push('allow_domains:');
    for (const site of cleanAllowed) {
      const needsQuote = site.startsWith('*') || site.includes(':') || site.includes('#');
      lines.push(needsQuote ? `  - "${site}"` : `  - ${site}`);
    }
  }
  return `${lines.join('\n')}\n`;
}
