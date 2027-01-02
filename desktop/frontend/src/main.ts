import './style.css';
import { bridge } from './bridge';
import {
  AI_CONNECTED_TOAST_TEXT,
  BROWSER_TARGET_STORAGE_KEY,
  LEGACY_BROWSER_TARGET_STORAGE_KEY,
  DEFAULT_CUSTOM_DEBUG_PORT,
  DEFAULT_FULL_ACCESS_MINUTES,
  DEFAULT_VERIFY_PROMPT,
  SCHEME_A_MODE_COPY,
  advanceSetupPromptHandshake,
  buildAISetupPrompt,
  buildGuidedSetup,
  type DetectedToolRowView,
  buildExportedRulesText,
  buildVisibleActivityFeed,
  parseRulesImport,
  countConfiguredAITools,
  createApprovalActionGuard,
  createSetupPromptHandshakeTracker,
  createStatusSyncGuard,
  extractHideableDomainFromVisibleTab,
  formatActivityEmptyShieldTestView,
  formatActivityItem,
  formatActivityTabBadge,
  formatApprovalCardView,
  formatApprovalCountdown,
  formatCloseAITabsLabel,
  formatConnectedTargetBadge,
  formatDisconnectedHeroView,
  formatFullAccessInlineHint,
  formatFullAccessView,
  formatModeCardDescription,
  formatRulesSitesPill,
  formatSetupPromptHandshakeView,
  formatSiteGrantPills,
  formatUpdateView,
  formatVisibleTabsDialogView,
  makeApprovalCompositeKey,
  markSetupPromptCopied,
  parseCustomPortInput,
  parseStoredBrowserTarget,
  partitionAITools,
  resolveBuiltInCategoryViews,
  resolveConnectOutcomeFeedback,
  resolveConnectedBrowserLabel,
  resolveGuardHeroState,
  resolveProtectionMode,
  type FullAccessDuration,
  type SchemeATabId,
  type SetupPromptHandshakeTracker,
} from './format';
import { createThemeController, type ThemeMode } from './theme';
import type {
  ActivityFilter,
  ActivityItem,
  AIToolId,
  ApprovalDecision,
  BrowserTargetId,
  ChromeDebuggingStatus,
  ProtectionMode,
  QuitBehavior,
  RestoreAllToolsResult,
  StatusSnapshot,
  ToolStatusesSnapshot,
} from './types';

function mustGet<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`Missing required element #${id}`);
  }
  return el as T;
}

// DOM References
const appTitlebar = mustGet<HTMLElement>('app-titlebar');
const cliBadge = mustGet<HTMLSpanElement>('cli-badge');
const themeToggleBtn = mustGet<HTMLButtonElement>('theme-toggle-btn');

const tabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('.tab-btn[data-tab]'));
const activityTabBadge = mustGet<HTMLSpanElement>('activity-tab-badge');
const panelGuard = mustGet<HTMLElement>('panel-guard');
const panelActivity = mustGet<HTMLElement>('panel-activity');
const panelRules = mustGet<HTMLElement>('panel-rules');

// Contextual Banners
const fullAccessBanner = mustGet<HTMLElement>('full-access-banner');
const fullAccessCountdownEl = mustGet<HTMLDivElement>('full-access-countdown');
const fullAccessEndBtn = mustGet<HTMLButtonElement>('full-access-end-btn');

const approvalCard = mustGet<HTMLElement>('approval-card');
const approvalTimerFill = mustGet<HTMLDivElement>('approval-timer-fill');
const approvalKindLabel = mustGet<HTMLSpanElement>('approval-kind-label');
const approvalDomainBadge = mustGet<HTMLSpanElement>('approval-domain-badge');
const approvalQueuePill = mustGet<HTMLSpanElement>('approval-queue-pill');
const approvalCountdownEl = mustGet<HTMLSpanElement>('approval-countdown');
const approvalHeadline = mustGet<HTMLParagraphElement>('approval-headline');
const approvalActions = mustGet<HTMLDivElement>('approval-actions');

const grantsStrip = mustGet<HTMLDivElement>('grants-strip');
const grantsPills = mustGet<HTMLDivElement>('grants-pills');
const grantsRevokeAllBtn = mustGet<HTMLButtonElement>('grants-revoke-all-btn');
const noticeBanner = mustGet<HTMLDivElement>('notice-banner');

// Guard Tab — Hero Card
const heroDisconnected = mustGet<HTMLDivElement>('hero-disconnected');
const heroConnected = mustGet<HTMLDivElement>('hero-connected');
const disconnectedTitle = mustGet<HTMLHeadingElement>('disconnected-title');
const disconnectedSub = mustGet<HTMLParagraphElement>('disconnected-sub');
const step1LeadStrong = mustGet<HTMLElement>('step1-lead-strong');
const step1LeadMid = mustGet<HTMLSpanElement>('step1-lead-mid');
const step1LeadTail = mustGet<HTMLSpanElement>('step1-lead-tail');
const heroCopyDebugUrlBtn = mustGet<HTMLButtonElement>('hero-copy-debug-url-btn');
const heroCopyDebugUrlLabel = mustGet<HTMLSpanElement>('hero-copy-debug-url-label');
const chromeDebugChip = mustGet<HTMLSpanElement>('chrome-debug-chip');
const chromeDebugChipText = mustGet<HTMLSpanElement>('chrome-debug-chip-text');
const browserTargetSelect = mustGet<HTMLSelectElement>('browser-target-select');
const browserTargetAutoOption = mustGet<HTMLOptionElement>('browser-target-auto-option');
const customPortWrap = mustGet<HTMLDivElement>('custom-port-wrap');
const customPortInput = mustGet<HTMLInputElement>('custom-port-input');
const connectBtn = mustGet<HTMLButtonElement>('connect-btn');
const connectHint = mustGet<HTMLDivElement>('connect-hint');

const connectedStatusDot = mustGet<HTMLSpanElement>('connected-status-dot');
const statusTitle = mustGet<HTMLHeadingElement>('status-title');
const statusSubtitle = mustGet<HTMLParagraphElement>('status-subtitle');
const heroLiveTrafficBadge = mustGet<HTMLSpanElement>('hero-live-traffic-badge');
const heroWaitingGuidance = mustGet<HTMLParagraphElement>('hero-waiting-guidance');
const connectedStatusPill = mustGet<HTMLSpanElement>('connected-status-pill');
const pauseBtn = mustGet<HTMLButtonElement>('pause-btn');
const resumeBtn = mustGet<HTMLButtonElement>('resume-btn');
const visibleTabsTrigger = mustGet<HTMLButtonElement>('visible-tabs-trigger');
const visibleTabsTriggerText = mustGet<HTMLSpanElement>('visible-tabs-trigger-text');
const heroFocusBrowserBtn = mustGet<HTMLButtonElement>('hero-focus-browser-btn');
const heroFocusBrowserLabel = mustGet<HTMLSpanElement>('hero-focus-browser-label');
const closeAITabsBtn = mustGet<HTMLButtonElement>('close-ai-tabs-btn');
const disconnectBtn = mustGet<HTMLButtonElement>('disconnect-btn');

// Guard Tab — Permission Mode Card
const modeActivePill = mustGet<HTMLSpanElement>('mode-active-pill');
const modeButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('#mode-radiogroup .seg-btn'));
const modeDescription = mustGet<HTMLParagraphElement>('mode-description');
const modeExceptionsStrip = mustGet<HTMLDivElement>('mode-exceptions-strip');
const modeExceptionsText = mustGet<HTMLSpanElement>('mode-exceptions-text');
const modeExceptionsManageBtn = mustGet<HTMLButtonElement>('mode-exceptions-manage-btn');

// Guard Tab — AI Tools Card
const toolStatusPill = mustGet<HTMLSpanElement>('tool-status-pill');
const detectedToolsList = mustGet<HTMLDivElement>('detected-tools-list');
const terminalSymbol = mustGet<HTMLTemplateElement>('terminal-symbol');
const copySetupPromptBtn = mustGet<HTMLButtonElement>('copy-setup-prompt-btn');
const setupPromptHandshake = mustGet<HTMLDivElement>('setup-prompt-handshake');
const setupPromptHandshakeText = mustGet<HTMLSpanElement>('setup-prompt-handshake-text');
const toolsHelperText = mustGet<HTMLSpanElement>('tools-helper-text');
const quitOptions = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-quit]'));
const quitDescription = mustGet<HTMLParagraphElement>('quit-description');
const changeQuit = mustGet<HTMLButtonElement>('change-quit');
const forceQuitBtn = mustGet<HTMLButtonElement>('force-quit-btn');
let savingQuit = false;
const toolsRestoreQuitBtn = mustGet<HTMLButtonElement>('tools-restore-quit-btn');
const expertBrowserUrlFlag = mustGet<HTMLElement>('expert-browser-url-flag');
const copyExpertFlagBtn = mustGet<HTMLButtonElement>('copy-expert-flag-btn');
const undetectedToolsList = mustGet<HTMLDivElement>('undetected-tools-list');
const copyOtherSnippetBtn = mustGet<HTMLButtonElement>('copy-other-snippet-btn');
const expertSnippetPreview = mustGet<HTMLPreElement>('expert-snippet-preview');
const expertSnippetCode = mustGet<HTMLElement>('expert-snippet-code');

// Activity Tab
const activitySummaryPill = mustGet<HTMLButtonElement>('activity-summary-pill');
const activityFilterBar = mustGet<HTMLDivElement>('activity-filter-bar');
const activityFilterAllBtn = mustGet<HTMLButtonElement>('activity-filter-all');
const activityFilterBlockedBtn = mustGet<HTMLButtonElement>('activity-filter-blocked');
const activityFilterBlockedCount = mustGet<HTMLSpanElement>('activity-filter-blocked-count');
const shieldTestBanner = mustGet<HTMLDivElement>('shield-test-banner');
const activityBlockedCallout = mustGet<HTMLDivElement>('activity-blocked-callout');
const activityBlockedCalloutText = mustGet<HTMLSpanElement>('activity-blocked-callout-text');
const activityBlockedCalloutBtn = mustGet<HTMLButtonElement>('activity-blocked-callout-btn');
const activityList = mustGet<HTMLDivElement>('activity-list');
const activityLiveDot = mustGet<HTMLSpanElement>('activity-live-dot');
const activityLiveText = mustGet<HTMLSpanElement>('activity-live-text');

// Rules Tab
const rulesSitesPill = mustGet<HTMLSpanElement>('rules-sites-pill');
const rulesSitesSub = mustGet<HTMLParagraphElement>('rules-sites-sub');
const allowedExceptionsSection = mustGet<HTMLDivElement>('allowed-exceptions-section');
const exceptionsScopePill = mustGet<HTMLSpanElement>('exceptions-scope-pill');
const exceptionNote = mustGet<HTMLParagraphElement>('exception-note');
const exceptionInput = mustGet<HTMLInputElement>('exception-input');
const exceptionAdd = mustGet<HTMLButtonElement>('exception-add');
const exceptionError = mustGet<HTMLElement>('exception-error');
const exceptionChips = mustGet<HTMLElement>('exception-chips');
const importConfirm = mustGet<HTMLElement>('import-confirm');
const importAllow = mustGet<HTMLInputElement>('import-allow');
const importHosts = mustGet<HTMLElement>('import-hosts');
const rulesImportOpenBtn = mustGet<HTMLButtonElement>('rules-import-open-btn');
const rulesExportOpenBtn = mustGet<HTMLButtonElement>('rules-export-open-btn');
const rulesCustomChips = mustGet<HTMLDivElement>('rules-custom-chips');
const customSiteForm = mustGet<HTMLFormElement>('custom-site-form');
const customSiteInput = mustGet<HTMLInputElement>('custom-site-input');
const customSiteAddBtn = mustGet<HTMLButtonElement>('custom-site-add-btn');
const customSiteError = mustGet<HTMLParagraphElement>('custom-site-error');
const builtinSitesCount = mustGet<HTMLSpanElement>('builtin-sites-count');
const builtinDefaultsDisabledNote = mustGet<HTMLParagraphElement>('builtin-defaults-disabled-note');
const builtinCategoriesContainer = mustGet<HTMLDivElement>('builtin-categories-container');
const allowedSitesSection = mustGet<HTMLDivElement>('allowed-sites-section');
const allowedSitesList = mustGet<HTMLUListElement>('allowed-sites-list');

const rulesFullAccessSub = mustGet<HTMLDivElement>('rules-full-access-sub');
const rulesFullAccessHint = mustGet<HTMLParagraphElement>('rules-full-access-hint');
const fullAccessOpenBtn = mustGet<HTMLButtonElement>('full-access-open-btn');
const rulesFullAccessEndBtn = mustGet<HTMLButtonElement>('rules-full-access-end-btn');
const rulesProxyUrlEl = mustGet<HTMLElement>('rules-proxy-url');
const rulesProxyStateEl = mustGet<HTMLSpanElement>('rules-proxy-state');
const rulesProxyStateTextEl = mustGet<HTMLSpanElement>('rules-proxy-state-text');
const copyProxyUrlBtn = mustGet<HTMLButtonElement>('copy-proxy-url-btn');
const rulesRestoreQuitSub = mustGet<HTMLDivElement>('rules-restore-quit-sub');
const rulesRestoreQuitBtn = mustGet<HTMLButtonElement>('rules-restore-quit-btn');
const appVersionEl = mustGet<HTMLSpanElement>('app-version');
const updateMessageEl = mustGet<HTMLDivElement>('update-message');
const openReleaseBtn = mustGet<HTMLButtonElement>('open-release-btn');
const checkUpdatesBtn = mustGet<HTMLButtonElement>('check-updates-btn');

// Modals & Toast
const visibleTabsDialog = mustGet<HTMLDialogElement>('visible-tabs-dialog');
const visibleTabsDialogNote = mustGet<HTMLParagraphElement>('visible-tabs-dialog-note');
const visibleTabsCountPill = mustGet<HTMLSpanElement>('visible-tabs-count-pill');
const visibleTabsEmpty = mustGet<HTMLParagraphElement>('visible-tabs-empty');
const visibleTabsListEl = mustGet<HTMLUListElement>('visible-tabs-list');
const visibleTabsTruncatedNote = mustGet<HTMLParagraphElement>('visible-tabs-truncated-note');
const visibleTabsHiddenText = mustGet<HTMLSpanElement>('visible-tabs-hidden-text');
const visibleTabsFocusFeedback = mustGet<HTMLParagraphElement>('visible-tabs-focus-feedback');
const visibleTabsFocusBtn = mustGet<HTMLButtonElement>('visible-tabs-focus-btn');
const visibleTabsFocusLabel = mustGet<HTMLSpanElement>('visible-tabs-focus-label');

const fullAccessDialog = mustGet<HTMLDialogElement>('full-access-dialog');
const fullAccessDurationButtons = Array.from(
  document.querySelectorAll<HTMLButtonElement>('#full-access-duration-group .duration-pill')
);
const fullAccessCancelBtn = mustGet<HTMLButtonElement>('full-access-cancel-btn');
const fullAccessConfirmBtn = mustGet<HTMLButtonElement>('full-access-confirm-btn');

const importRulesDialog = mustGet<HTMLDialogElement>('import-rules-dialog');
const importRulesFileBtn = mustGet<HTMLButtonElement>('import-rules-file-btn');
const importRulesFileInput = mustGet<HTMLInputElement>('import-rules-file-input');
const importRulesTextarea = mustGet<HTMLTextAreaElement>('import-rules-textarea');
const importRulesResult = mustGet<HTMLDivElement>('import-rules-result');
const importRulesCancelBtn = mustGet<HTMLButtonElement>('import-rules-cancel-btn');
const importRulesSubmitBtn = mustGet<HTMLButtonElement>('import-rules-submit-btn');

const exportRulesDialog = mustGet<HTMLDialogElement>('export-rules-dialog');
const exportFormatButtons = Array.from(
  document.querySelectorAll<HTMLButtonElement>('#export-format-group .duration-pill')
);
const exportRulesCode = mustGet<HTMLElement>('export-rules-code');
const exportRulesSaveBtn = mustGet<HTMLButtonElement>('export-rules-save-btn');
const exportRulesCopyBtn = mustGet<HTMLButtonElement>('export-rules-copy-btn');
const exportRulesCloseBtn = mustGet<HTMLButtonElement>('export-rules-close-btn');

const restoreQuitDialog = mustGet<HTMLDialogElement>('restore-quit-dialog');
const restoreQuitSummary = mustGet<HTMLParagraphElement>('restore-quit-summary');
const restoreQuitError = mustGet<HTMLParagraphElement>('restore-quit-error');
const restoreQuitCancelBtn = mustGet<HTMLButtonElement>('restore-quit-cancel-btn');
const restoreQuitConfirmBtn = mustGet<HTMLButtonElement>('restore-quit-confirm-btn');

const toastEl = mustGet<HTMLDivElement>('toast');

// State
let activeTab: SchemeATabId = 'guard';
let currentStatus: StatusSnapshot | null = null;
let currentActivity: ActivityItem[] = [];
let currentBlockedActivity: ActivityItem[] | null = null;
let activityFilter: ActivityFilter = 'all';
let activityFetchSeq = 0;
let currentToolStatuses: ToolStatusesSnapshot | null = null;
let toolStatusSeq = 0;
let toolStatusInFlightCount = 0;
let toolStatusPollTimer: number | null = null;
let currentDebugStatus: ChromeDebuggingStatus | null = null;
let guidedCopy: { tool: string; manual: boolean } | null = null;
let expandedVerifyTool: AIToolId | null = null;
let connectingToolId: AIToolId | null = null;
let disconnectingToolId: AIToolId | null = null;
let restoreQuitBusy = false;
let quittingAfterRestore = false;
let busy = false;
let focusBusy = false;
let customSiteBusy = false;
let hidingTabDomain = '';
let togglingBuiltInSite = '';
let importBusy = false;
let exportFormat: 'yaml' | 'text' | 'json' = 'yaml';
let fullAccessBusy = false;
let selectedFullAccessDuration: FullAccessDuration = DEFAULT_FULL_ACCESS_MINUTES;
let releasePageURL = '';
let toastTimer: number | null = null;
let copyProxyTimer: number | null = null;
let copySetupPromptTimer: number | null = null;
let setupPromptTracker: SetupPromptHandshakeTracker = createSetupPromptHandshakeTracker();
let shieldTestBusy = false;
let shieldTestError = '';
let lastShieldTestBanner: { message: string; instanceId: string } | null = null;
let copyDebugUrlTimer: number | null = null;
let copyDebugUrlSeq = 0;
let copiedDebugUrl = '';
let debugProbeTimer: number | null = null;
let debugProbeSeq = 0;
let customPortProbeTimer: number | null = null;
let targetSelectionSeq = 0;
let connectRequestSeq = 0;
let connectErrorText = '';
let connectErrorTargetSeq = 0;
const openBuiltInCategories = new Set<string>();

const storedTarget = (() => {
  try {
    const raw =
      window.localStorage?.getItem(BROWSER_TARGET_STORAGE_KEY) ??
      window.localStorage?.getItem(LEGACY_BROWSER_TARGET_STORAGE_KEY);
    return parseStoredBrowserTarget(raw);
  } catch {
    return { browser: 'auto' as BrowserTargetId, customPort: DEFAULT_CUSTOM_DEBUG_PORT };
  }
})();
let selectedBrowser: BrowserTargetId = storedTarget.browser;
let selectedCustomPort: number = storedTarget.customPort;
let customPortDirty = false;

function hasRealPendingApproval(snap: StatusSnapshot | null | undefined): boolean {
  const list = snap?.pending_approvals;
  if (!snap?.running || !Array.isArray(list) || list.length === 0) {
    return false;
  }
  return list.some((item) => item.dry_run !== true);
}

const statusSync = createStatusSyncGuard();
const approvalGuard = createApprovalActionGuard();
let activeApprovalKey = '';
let decidingApprovalKey = '';
const themeController = createThemeController({
  onThemeChange: (next) => {
    syncThemeToggleUI(next);
    void bridge.setWindowTheme(next);
  },
});

function showToast(msg: string): void {
  toastEl.textContent = msg;
  toastEl.classList.add('is-visible');
  if (toastTimer !== null) {
    window.clearTimeout(toastTimer);
  }
  toastTimer = window.setTimeout(() => {
    toastEl.classList.remove('is-visible');
    toastEl.textContent = '';
    toastTimer = null;
  }, 2400);
}

function dismissToastIfShowing(msg: string): void {
  if (toastEl.textContent !== msg) {
    return;
  }
  if (toastTimer !== null) {
    window.clearTimeout(toastTimer);
    toastTimer = null;
  }
  toastEl.classList.remove('is-visible');
  toastEl.textContent = '';
}

function errorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message.trim()) {
    return err.message.trim();
  }
  if (typeof err === 'string' && err.trim()) {
    return err.trim();
  }
  return fallback;
}

function syncThemeToggleUI(theme: ThemeMode): void {
  const nextLabel = theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme';
  themeToggleBtn.dataset.themeState = theme;
  themeToggleBtn.setAttribute('aria-label', nextLabel);
  themeToggleBtn.setAttribute('title', nextLabel);
}

function setActiveTab(tab: SchemeATabId): void {
  activeTab = tab;
  for (const btn of tabButtons) {
    const isSel = btn.dataset.tab === tab;
    btn.classList.toggle('is-active', isSel);
    btn.setAttribute('aria-selected', String(isSel));
    btn.tabIndex = isSel ? 0 : -1;
  }
  panelGuard.hidden = tab !== 'guard';
  panelActivity.hidden = tab !== 'activity';
  panelRules.hidden = tab !== 'rules';
}

function saveBrowserTarget(): void {
  try {
    window.localStorage?.setItem(
      BROWSER_TARGET_STORAGE_KEY,
      JSON.stringify({ browser: selectedBrowser, customPort: selectedCustomPort })
    );
  } catch {
    // Ignore storage errors in sandboxed WebViews.
  }
}

function renderContextualBanners(): void {
  const snap = currentStatus;
  const faView = formatFullAccessView(snap);

  // 1. Temporary Full Access amber banner
  fullAccessBanner.hidden = !faView.active;
  if (faView.active) {
    fullAccessCountdownEl.textContent = `Full Access active (${faView.countdownText})`;
    fullAccessEndBtn.disabled = fullAccessBusy;
  }

  // 2. Pending HITL approval card
  const pending = snap?.pending_approvals ?? [];
  const head = pending[0];

  const cardView = snap?.running && head ? formatApprovalCardView(pending) : null;
  const nextHeadKey = snap?.running && head
    ? makeApprovalCompositeKey(snap.instance_id, head.id, head.dry_run)
    : '';
  if (nextHeadKey !== activeApprovalKey) {
    activeApprovalKey = nextHeadKey;
    approvalGuard.onHeadChanged(nextHeadKey);
  }
  if (snap?.running && head && cardView) {
    approvalCard.hidden = false;
    approvalCard.dataset.approvalId = head.id;
    approvalCard.dataset.approvalKind = head.dry_run === true ? 'dry_run' : 'real';
    approvalKindLabel.textContent = head.dry_run === true ? 'Safe Test Request' : 'Approval Needed';
    approvalDomainBadge.textContent = cardView.domain;
    approvalDomainBadge.hidden = !cardView.domain;
    approvalQueuePill.textContent = cardView.queueBadgeText;
    approvalQueuePill.hidden = !cardView.queueBadgeText;
    approvalHeadline.textContent = cardView.headline;
    approvalCountdownEl.textContent = formatApprovalCountdown(head.expires_at);
    approvalTimerFill.style.width = `${cardView.progressPercent}%`;

    const boundApprovalId = head.id;
    const boundInstanceId = snap.instance_id ?? '';
    const boundHeadKey = nextHeadKey;
    const actionsKey = `${boundHeadKey}|${cardView.canGrantSite}|${cardView.allowSiteLabel}`;
    if (approvalActions.dataset.renderKey !== actionsKey) {
      approvalActions.dataset.renderKey = actionsKey;
      approvalActions.textContent = '';

      const makeBtn = (label: string, decision: ApprovalDecision, cls: string) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = `btn btn-sm ${cls}`;
        b.dataset.approvalId = boundApprovalId;
        b.dataset.decision = decision;
        b.textContent = label;
        b.addEventListener('pointerdown', () => {
          approvalGuard.onPointerDown(boundHeadKey);
        });
        b.addEventListener('keydown', (ev) => {
          if (ev.key === 'Enter' || ev.key === ' ') {
            approvalGuard.onKeyboardActivate(boundHeadKey);
          }
        });
        b.addEventListener('click', () => {
          void handleApprovalDecision(boundApprovalId, decision, boundInstanceId, boundHeadKey);
        });
        return b;
      };

      approvalActions.appendChild(makeBtn('Allow once', 'allow_once', 'btn-primary'));
      if (cardView.canGrantSite) {
        approvalActions.appendChild(
          makeBtn(cardView.allowSiteLabel || 'Allow 15m', 'allow_site_15m', 'approval-site-btn')
        );
      }
      approvalActions.appendChild(makeBtn('Block', 'deny', ''));
    }
  } else {
    approvalCard.hidden = true;
    approvalCard.dataset.approvalId = '';
    approvalCard.dataset.approvalKind = '';
    approvalActions.dataset.renderKey = '';
  }

  // 3. Active 15m Site Grants Strip
  const grantPills = formatSiteGrantPills(snap?.site_grants ?? []);
  if (snap?.running && grantPills.length > 0) {
    grantsStrip.hidden = false;
    grantsPills.textContent = '';
    for (const gp of grantPills) {
      const chip = document.createElement('span');
      chip.className = 'grant-pill';
      const label = document.createElement('span');
      label.textContent = `${gp.label} (${gp.remainingText})`;
      const rm = document.createElement('button');
      rm.type = 'button';
      rm.className = 'grant-pill-remove';
      rm.textContent = '×';
      rm.title = `Revoke ${gp.label}`;
      rm.addEventListener('click', () => {
        void handleRevokeGrant(gp.revokeKey);
      });
      chip.append(label, rm);
      grantsPills.appendChild(chip);
    }
  } else {
    grantsStrip.hidden = true;
  }

  // 4. Policy / mode preference warning notice
  const policyWarn = (snap?.policy_warning ?? '').trim();
  const modeSaveWarn = (snap?.mode_save_warning ?? '').trim();
  if (modeSaveWarn || policyWarn) {
    noticeBanner.textContent = '';
    const row = document.createElement('div');
    row.className = 'notice-banner-row';
    const txt = document.createElement('span');
    txt.className = 'notice-banner-text';
    txt.textContent = modeSaveWarn || policyWarn;
    row.appendChild(txt);
    if (modeSaveWarn) {
      const retryBtn = document.createElement('button');
      retryBtn.type = 'button';
      retryBtn.className = 'btn btn-xs';
      retryBtn.textContent = 'Retry save';
      retryBtn.disabled = busy;
      retryBtn.addEventListener('click', () => {
        void handleSetMode(resolveProtectionMode(currentStatus));
      });
      row.appendChild(retryBtn);
    }
    noticeBanner.appendChild(row);
    noticeBanner.hidden = false;
  } else {
    noticeBanner.hidden = true;
  }
}

function resetCopyDebugUrlState(): void {
  copyDebugUrlSeq += 1;
  if (copyDebugUrlTimer !== null) {
    window.clearTimeout(copyDebugUrlTimer);
    copyDebugUrlTimer = null;
  }
  copiedDebugUrl = '';
}

function clearCustomPortProbeTimer(): void {
  if (customPortProbeTimer !== null) {
    window.clearTimeout(customPortProbeTimer);
    customPortProbeTimer = null;
  }
}

function getActiveCustomPort(): number {
  if (selectedBrowser === 'custom' && customPortDirty) {
    return parseCustomPortInput(customPortInput.value) ?? 0;
  }
  return selectedCustomPort;
}

function invalidateTargetAsyncState(): void {
  targetSelectionSeq += 1;
  debugProbeSeq += 1;
  clearCustomPortProbeTimer();
  resetCopyDebugUrlState();
  currentDebugStatus = null;
  connectErrorText = '';
  connectErrorTargetSeq = 0;
  if (currentStatus && !currentStatus.running && currentStatus.user_message) {
    currentStatus = { ...currentStatus, user_message: '' };
  }
}

function renderHeroCard(): void {
  const snap = currentStatus;
  const connected = Boolean(snap?.running);
  heroDisconnected.hidden = connected;
  heroConnected.hidden = !connected;

  const isCLI = Boolean(snap?.managed_by_cli);
  cliBadge.hidden = !isCLI;
  appTitlebar.classList.toggle('has-cli-badge', isCLI);

  if (!connected) {
    const isConnecting = busy || snap?.mode === 'starting';
    const activePort = getActiveCustomPort();
    const heroView = formatDisconnectedHeroView(
      { browser: selectedBrowser, customPort: activePort },
      currentDebugStatus,
      isConnecting
    );

    disconnectedTitle.textContent = heroView.title;
    disconnectedSub.textContent = heroView.subtitle;
    step1LeadStrong.textContent = heroView.step1LeadStrong;
    step1LeadMid.textContent = heroView.step1LeadMid;
    step1LeadTail.textContent = heroView.step1LeadTail;
    heroCopyDebugUrlLabel.textContent =
      copiedDebugUrl === heroView.inspectURL ? `Copied ${heroView.inspectURL}` : heroView.copyBtnLabel;

    browserTargetAutoOption.textContent = heroView.autoOptionLabel;
    browserTargetSelect.value = selectedBrowser;
    browserTargetSelect.disabled = isConnecting;
    customPortWrap.hidden = selectedBrowser !== 'custom';
    customPortInput.disabled = isConnecting;
    // Preserve in-progress user edits while focused or dirty across 3s debug probe polls (P2-2).
    if (document.activeElement !== customPortInput && !customPortDirty) {
      customPortInput.value = String(selectedCustomPort);
    }

    const dbgView = heroView.debugChip;
    if (dbgView) {
      chromeDebugChip.hidden = false;
      chromeDebugChipText.textContent = dbgView.label;
      chromeDebugChip.className = `pill ${
        dbgView.tone === 'ready' ? 'pill-green' : dbgView.tone === 'warn' ? 'pill-amber' : 'pill-gray'
      }`;
    } else {
      chromeDebugChip.hidden = true;
    }

    connectBtn.disabled = isConnecting;
    connectBtn.textContent = heroView.connectBtnLabel;

    const localErr = connectErrorTargetSeq === targetSelectionSeq ? connectErrorText : '';
    const msg = localErr || (snap?.user_message ?? '').trim();
    if (msg) {
      connectHint.textContent = msg;
      connectHint.hidden = false;
    } else {
      connectHint.textContent = '';
      connectHint.hidden = true;
    }
    return;
  }

  const isPaused = Boolean(snap?.locked);
  const isFullAccess = Boolean(snap?.full_access?.active);
  const upstreamOk = Boolean(snap?.upstream_connected);
  const connectedBrowser = resolveConnectedBrowserLabel(snap);
  const heroState = resolveGuardHeroState(snap, currentToolStatuses);

  connectedStatusDot.className = heroState.dotClass;
  statusTitle.textContent = heroState.title;
  connectedStatusPill.className = heroState.pillClass;
  connectedStatusPill.textContent = heroState.pillText;

  if (heroState.liveTrafficBadgeText) {
    heroLiveTrafficBadge.textContent = heroState.liveTrafficBadgeText;
    heroLiveTrafficBadge.hidden = false;
  } else {
    heroLiveTrafficBadge.hidden = true;
  }

  if (heroState.guidanceText) {
    heroWaitingGuidance.textContent = heroState.guidanceText;
    heroWaitingGuidance.hidden = false;
  } else {
    heroWaitingGuidance.hidden = true;
  }

  const badge = formatConnectedTargetBadge(snap);
  statusSubtitle.textContent = badge?.label || `${connectedBrowser} · Guard active`;

  pauseBtn.hidden = isPaused;
  resumeBtn.hidden = !isPaused;
  pauseBtn.disabled = busy;
  resumeBtn.disabled = busy;
  disconnectBtn.hidden = isCLI;
  disconnectBtn.disabled = busy;

  const aiTabsCount = snap?.ai_tabs_count ?? 0;
  closeAITabsBtn.hidden = aiTabsCount <= 0;
  closeAITabsBtn.textContent = formatCloseAITabsLabel(aiTabsCount);
  closeAITabsBtn.disabled = busy;

  const visCount = typeof snap?.visible_tabs === 'number' ? Math.max(0, snap.visible_tabs) : 0;
  const hidCount = typeof snap?.hidden_tabs === 'number' ? Math.max(0, snap.hidden_tabs) : 0;
  const visWord = visCount === 1 ? 'tab' : 'tabs';
  visibleTabsTriggerText.textContent = isFullAccess
    ? `${visCount} ${visWord} visible · Full access ▾`
    : `${visCount} ${visWord} visible · ${hidCount} private hidden ▾`;

  const canFocus = bridge.supportsFocusConnectedBrowser() && upstreamOk && !isCLI;
  heroFocusBrowserBtn.disabled = focusBusy || !canFocus;
  heroFocusBrowserLabel.textContent = focusBusy ? 'Focusing…' : 'Show window';
}

function renderModeCard(): void {
  const snap = currentStatus;
  const mode = resolveProtectionMode(snap);
  const isFullAccess = Boolean(snap?.full_access?.active);
  const copy = SCHEME_A_MODE_COPY[mode];

  for (const btn of modeButtons) {
    const active = btn.dataset.mode === mode;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-checked', String(active));
    btn.tabIndex = active ? 0 : -1;
    btn.disabled = busy;
  }

  if (isFullAccess) {
    modeActivePill.className = 'pill pill-amber';
    modeActivePill.textContent = 'Full access';
  } else if (mode === 'look_only') {
    modeActivePill.className = 'pill pill-green';
    modeActivePill.textContent = copy.badge;
  } else if (mode === 'ask_risky') {
    modeActivePill.className = 'pill pill-amber';
    modeActivePill.textContent = copy.badge;
  } else {
    modeActivePill.className = 'pill pill-blue';
    modeActivePill.textContent = copy.badge;
  }

  modeDescription.textContent = formatModeCardDescription(mode, snap);

  const allowedSites = Array.isArray(snap?.allowed_sites) ? snap.allowed_sites : [];
  const defaultsDisabled = Boolean(snap?.builtin_defaults_disabled);
  if (defaultsDisabled) {
    modeExceptionsText.textContent = 'Built-in site defaults are disabled in policy.yaml.';
    modeExceptionsStrip.hidden = false;
  } else if (allowedSites.length > 0) {
    const preview = allowedSites.slice(0, 2).join(', ');
    const more = allowedSites.length > 2 ? ` +${allowedSites.length - 2} more` : '';
    modeExceptionsText.textContent = `${allowedSites.length} allowed exception${allowedSites.length === 1 ? '' : 's'}: ${preview}${more}`;
    modeExceptionsStrip.hidden = false;
  } else {
    modeExceptionsStrip.hidden = true;
  }
}

function guideSetupButton(row: DetectedToolRowView): HTMLButtonElement {
  const button = document.createElement('button');
  button.type = 'button';
  button.dataset.toolAction = `${row.tool}-setup`;
  button.className = 'btn btn-sm guide-toggle';
  button.textContent = expandedVerifyTool === row.tool ? 'Close' : 'Setup';
  button.setAttribute('aria-expanded', String(expandedVerifyTool === row.tool));
  button.addEventListener('click', () => {
    expandedVerifyTool = expandedVerifyTool === row.tool ? null : row.tool;
    renderToolsCard();
    if (expandedVerifyTool) {
      document.getElementById('active-guide')?.parentElement?.scrollIntoView({ block: 'center' });
    }
  });
  return button;
}

function renderGuide(row: DetectedToolRowView): HTMLElement {
  const panel = document.createElement('div');
  panel.className = 'tool-guide';
  panel.id = 'active-guide';
  const guide = row.guide!;
  const setup = buildGuidedSetup(row.name, guide, currentStatus?.proxy_url ?? '',
    Boolean(currentStatus?.require_token));
  const ready = Boolean(currentStatus?.running && setup);
  const step = (title: string, text: string, label: string, manual: boolean) => {
    const section = document.createElement('section');
    const heading = document.createElement('strong');
    heading.textContent = title;
    const hint = document.createElement('p');
    hint.textContent = text;
    const copy = document.createElement('button');
    copy.type = 'button';
    copy.className = manual ? 'btn btn-xs' : 'btn btn-sm btn-primary';
    copy.textContent = label;
    copy.dataset.toolAction = `${row.tool}-${manual ? 'snippet' : 'prompt'}`;
    copy.disabled = !ready;
    copy.addEventListener('click', () => {
      if (setup) void copySetup(manual ? setup.snippet : setup.prompt, { tool: row.tool, manual });
    });
    section.append(heading, copy, hint);
    panel.appendChild(section);
    return section;
  };
  step(
    '1. Ask your agent',
    `Paste into any ${row.name} chat — your ${row.name} agent will configure BrowserLeash and run a live connection test for you.`,
    `Copy Prompt for ${row.name}`,
    false
  );
  const manual = step('2. Or set up manually', guide.where, 'Copy', true);
  const code = document.createElement('code');
  code.textContent = ready && setup ? setup.snippet : 'Connect your browser above to get the live command.';
  manual.appendChild(code);
  if (setup?.needsToken) {
    const note = document.createElement('p');
    note.textContent = 'Replace <YOUR_TOKEN> locally before use. Keep the token out of chat.';
    manual.appendChild(note);
  }
  if (guidedCopy?.tool === row.tool && !setupPromptHandshake.hidden) {
    setupPromptHandshakeText.textContent = setupPromptTracker.state === 'verified'
      ? 'Connected · BrowserLeash received protected AI traffic.'
      : guidedCopy.manual ? 'After saving, ask your agent to run list_pages. Waiting for protected traffic…'
      : setupPromptHandshakeText.textContent;
    panel.appendChild(setupPromptHandshake);
  }
  return panel;
}

function toolAvatar(row: DetectedToolRowView): HTMLElement {
  const badge = document.createElement('div');
  badge.className = 'tool-avatar';
  badge.setAttribute('aria-hidden', 'true');
  if (row.isCLI) {
    badge.append(terminalSymbol.content.cloneNode(true));
  } else {
    badge.textContent = row.avatar;
    if (row.iconPNG) {
      // Only replace the fallback once the local image has decoded.
      const icon = new Image();
      icon.alt = '';
      icon.draggable = false;
      icon.onload = () => {
        badge.classList.add('has-icon');
        badge.replaceChildren(icon);
      };
      icon.src = `data:image/png;base64,${row.iconPNG}`;
    }
  }
  return badge;
}

let renderedToolRows = '';

function renderToolsCard(): void {
  const liveClients = currentStatus
    ? currentStatus.running
      ? currentStatus.active_clients
      : 0
    : undefined;
  const view = partitionAITools(currentToolStatuses, liveClients, Boolean(currentStatus?.running), currentStatus?.quit_behavior);
  toolStatusPill.textContent = view.headerBadgeText;
  toolStatusPill.className = `pill ${
    view.headerBadgeTone === 'green'
      ? 'pill-green'
      : view.headerBadgeTone === 'blue'
        ? 'pill-blue'
        : 'pill-gray'
  }`;

  expertBrowserUrlFlag.textContent = `--browserUrl ${view.proxyURL}`;
  toolsHelperText.textContent = view.helperText;

  const handshakeView = formatSetupPromptHandshakeView(setupPromptTracker.state, currentStatus);
  // A routine status tick between pointerdown and click must not remove the
  // pressed button. Only rebuild the list when its content or actions change.
  const nextRows = JSON.stringify([
    view.visibleTools, view.undetectedTools, currentStatus?.running, currentStatus?.proxy_url,
    currentStatus?.require_token, currentStatus?.quit_behavior, handshakeView, guidedCopy,
    expandedVerifyTool, connectingToolId, disconnectingToolId, restoreQuitBusy, quittingAfterRestore,
    bridge.supportsDisconnectTool(), bridge.supportsRestoreAllToolsAndQuit(),
  ]);
  if (renderedToolRows === nextRows) return;
  renderedToolRows = nextRows;

  // Keep the live status near the copied prompt, or in the fallback when the guide closes.
  if (setupPromptHandshake.parentElement?.id === 'active-guide') {
    document.getElementById('other-ai-prompt-row')?.after(setupPromptHandshake);
  }
  setupPromptHandshake.hidden = !handshakeView.visible;
  setupPromptHandshake.classList.toggle('is-verified', handshakeView.tone === 'verified');
  setupPromptHandshake.classList.toggle('is-waiting', handshakeView.tone === 'waiting');
  if (handshakeView.visible) {
    setupPromptHandshakeText.textContent = handshakeView.text;
  } else {
    setupPromptHandshakeText.textContent = '';
  }
  const anyToolMutationBusy =
    Boolean(connectingToolId) || Boolean(disconnectingToolId) || restoreQuitBusy || quittingAfterRestore;
  const canRestoreAllQuit = view.connectedCount > 0 && bridge.supportsRestoreAllToolsAndQuit();
  toolsRestoreQuitBtn.hidden = currentStatus?.quit_behavior !== 'keep_protected' || !canRestoreAllQuit;
  toolsRestoreQuitBtn.disabled = anyToolMutationBusy;

  const focusedAction = document.activeElement instanceof HTMLButtonElement
    ? document.activeElement.dataset.toolAction
    : undefined;
  detectedToolsList.textContent = '';
  if (view.visibleTools.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'tools-empty-note';
    empty.textContent = 'No supported AI tools detected automatically yet. Expand Expert setup below to connect manually.';
    detectedToolsList.appendChild(empty);
  } else {
    for (const row of view.visibleTools) {
      const wrap = document.createElement('div');
      wrap.className = 'tool-row-wrap';
      wrap.dataset.toolId = row.tool;
      wrap.dataset.toolTier = row.tier;

      const line = document.createElement('div');
      line.className = 'tool-row';

      const left = document.createElement('div');
      left.className = 'tool-left';

      const meta = document.createElement('div');
      meta.className = 'tool-meta';
      const nameEl = document.createElement('div');
      nameEl.className = 'tool-name';
      nameEl.textContent = row.name;
      const subEl = document.createElement('div');
      subEl.className = 'tool-sub';
      subEl.textContent = row.subtitle;
      meta.append(nameEl, subEl);
      left.append(toolAvatar(row), meta);

      const actionsWrap = document.createElement('div');
      actionsWrap.className = 'tool-row-actions';
      if (row.guide) {
        actionsWrap.appendChild(guideSetupButton(row));
      } else if (row.state === 'configured') {
        const statusBtn = document.createElement('button');
        statusBtn.type = 'button';
        statusBtn.disabled = restoreQuitBusy || quittingAfterRestore;
        statusBtn.dataset.toolAction = `${row.tool}-verify`;
        statusBtn.className = 'btn btn-xs btn-connected tool-connected-btn';
        statusBtn.textContent = row.tier === 'connected' ? '✓ Connected' : 'Configured';
        statusBtn.setAttribute('aria-expanded', String(expandedVerifyTool === row.tool));
        statusBtn.title = `Show quick test prompt for ${row.name}`;
        statusBtn.addEventListener('click', () => {
          expandedVerifyTool = expandedVerifyTool === row.tool ? null : row.tool;
          renderToolsCard();
        });
        actionsWrap.appendChild(statusBtn);
      } else {
        const actionBtn = document.createElement('button');
        actionBtn.type = 'button';
        actionBtn.dataset.toolAction = `${row.tool}-setup`;
        if (row.canAutoConnect) {
          const isWorking = connectingToolId === row.tool;
          actionBtn.className = 'btn btn-primary btn-sm';
          actionBtn.textContent = isWorking ? 'Connecting…' : row.state === 'needs_update' ? 'Update' : 'Connect';
          actionBtn.disabled = anyToolMutationBusy;
          actionBtn.addEventListener('click', () => {
            void handleAutoConnectTool(row.tool, row.name);
          });
        } else {
          actionBtn.className = 'btn btn-sm';
          actionBtn.textContent = 'Copy config';
          actionBtn.addEventListener('click', () => {
            void handleCopyToolConfig(row.tool, row.name);
          });
        }
        actionsWrap.appendChild(actionBtn);
      }

      if (row.tier === 'connected' && bridge.supportsDisconnectTool()) {
        const isDisconnecting = disconnectingToolId === row.tool;
        const discBtn = document.createElement('button');
        discBtn.type = 'button';
        discBtn.dataset.toolAction = `${row.tool}-disconnect`;
        discBtn.className = 'btn btn-xs btn-ghost tool-disconnect-btn';
        discBtn.dataset.disconnectTool = row.tool;
        discBtn.textContent = isDisconnecting ? 'Restoring…' : 'Disconnect';
        discBtn.title = `Disconnect ${row.name} and restore its original MCP config`;
        discBtn.disabled = anyToolMutationBusy;
        discBtn.addEventListener('click', () => {
          void handleDisconnectTool(row.tool, row.name);
        });
        actionsWrap.appendChild(discBtn);
      }
      line.append(left, actionsWrap);
      wrap.appendChild(line);

      if (row.guide && expandedVerifyTool === row.tool) {
        wrap.appendChild(renderGuide(row));
      } else if (row.state === 'configured' && expandedVerifyTool === row.tool) {
        const drawer = document.createElement('div');
        drawer.className = 'tool-verify-drawer';

        const hint = document.createElement('div');
        hint.className = 'tool-verify-hint';
        hint.textContent = `${row.restartHint} Then ask ${row.name}:`;

        const promptRow = document.createElement('div');
        promptRow.className = 'tool-verify-prompt-row';

        const code = document.createElement('code');
        code.className = 'tool-verify-code';
        code.textContent = `"${row.verifyPrompt}"`;

        const copyBtn = document.createElement('button');
        copyBtn.type = 'button';
        copyBtn.dataset.toolAction = `${row.tool}-prompt`;
        copyBtn.className = 'btn btn-xs';
        copyBtn.textContent = 'Copy prompt';
        copyBtn.addEventListener('click', () => {
          void handleCopyVerifyPrompt(code);
        });

        promptRow.append(code, copyBtn);
        drawer.append(hint, promptRow);
        wrap.appendChild(drawer);
      }

      detectedToolsList.appendChild(wrap);
    }
  }

  // Undetected tools tucked cleanly inside the Expert disclosure
  undetectedToolsList.textContent = '';
  for (const row of view.undetectedTools) {
    const item = document.createElement('div');
    item.className = 'undetected-row';
    item.dataset.undetectedTool = row.tool;

    const lbl = document.createElement('span');
    lbl.className = 'undetected-label';
    lbl.textContent = `${row.name} (not detected)`;

    const acts = document.createElement('div');
    acts.className = 'undetected-actions';

    if (row.guide) {
      const group = document.createElement('div');
      item.append(lbl, guideSetupButton(row));
      group.appendChild(item);
      if (expandedVerifyTool === row.tool) group.appendChild(renderGuide(row));
      undetectedToolsList.appendChild(group);
      continue;
    }
    if (row.canAutoConnect) {
      const conn = document.createElement('button');
      conn.type = 'button';
      conn.dataset.toolAction = `${row.tool}-connect`;
      conn.className = 'btn btn-xs';
      conn.textContent = connectingToolId === row.tool ? 'Connecting…' : 'Connect';
      conn.disabled = anyToolMutationBusy;
      conn.addEventListener('click', () => {
        void handleAutoConnectTool(row.tool, row.name);
      });
      acts.appendChild(conn);
    }

    const cp = document.createElement('button');
    cp.type = 'button';
    cp.dataset.toolAction = `${row.tool}-snippet`;
    cp.className = 'btn btn-xs';
    cp.textContent = 'Copy snippet';
    cp.addEventListener('click', () => {
      void handleCopyToolConfig(row.tool, row.name);
    });
    acts.appendChild(cp);

    item.append(lbl, acts);
    undetectedToolsList.appendChild(item);
  }
  if (focusedAction) {
    document.querySelector<HTMLButtonElement>(`[data-tool-action="${CSS.escape(focusedAction)}"]`)?.focus({ preventScroll: true });
  }
}

function renderShieldTestEmptyState(
  snap: StatusSnapshot | null,
  activeTargetLabel: string
): void {
  const emptyView = formatActivityEmptyShieldTestView(
    snap,
    activeTargetLabel,
    shieldTestBusy,
    bridge.supportsRunShieldSelfTest()
  );

  const box = document.createElement('div');
  box.className = 'empty-state-box activity-empty-card';

  const iconWrap = document.createElement('div');
  iconWrap.className = 'empty-state-icon';
  iconWrap.setAttribute('aria-hidden', 'true');
  const svgNS = 'http://www.w3.org/2000/svg';
  const shieldSvg = document.createElementNS(svgNS, 'svg');
  shieldSvg.setAttribute('viewBox', '0 0 24 24');
  shieldSvg.setAttribute('width', '18');
  shieldSvg.setAttribute('height', '18');
  shieldSvg.setAttribute('fill', 'none');
  const shieldPath = document.createElementNS(svgNS, 'path');
  shieldPath.setAttribute('d', 'M12 3 5 6v5.5c0 4.6 3 8.8 7 9.9 4-1.1 7-5.3 7-9.9V6l-7-3Z');
  shieldPath.setAttribute('stroke', 'currentColor');
  shieldPath.setAttribute('stroke-width', '1.8');
  shieldPath.setAttribute('stroke-linejoin', 'round');
  const checkPath = document.createElementNS(svgNS, 'path');
  checkPath.setAttribute('d', 'm9.2 12.2 1.9 1.9 3.8-4.1');
  checkPath.setAttribute('stroke', 'currentColor');
  checkPath.setAttribute('stroke-width', '1.8');
  checkPath.setAttribute('stroke-linecap', 'round');
  checkPath.setAttribute('stroke-linejoin', 'round');
  shieldSvg.append(shieldPath, checkPath);
  iconWrap.appendChild(shieldSvg);

  const heading = document.createElement('h3');
  heading.className = 'empty-state-title';
  heading.textContent = emptyView.headline;

  const p = document.createElement('p');
  p.className = 'empty-state-text';
  p.textContent = emptyView.description;

  const actions = document.createElement('div');
  actions.className = 'empty-state-actions';

  const testBtn = document.createElement('button');
  testBtn.id = 'run-shield-test-btn';
  testBtn.type = 'button';
  testBtn.className = 'btn btn-primary btn-sm';
  testBtn.textContent = emptyView.buttonLabel;
  testBtn.disabled = emptyView.buttonDisabled;
  if (emptyView.inlineHint) {
    testBtn.setAttribute('aria-describedby', 'shield-test-inline-hint');
  }
  testBtn.addEventListener('click', () => {
    void handleRunShieldSelfTest();
  });
  actions.appendChild(testBtn);

  if (emptyView.inlineHint) {
    const hint = document.createElement('p');
    hint.id = 'shield-test-inline-hint';
    hint.className = 'empty-state-hint';
    hint.textContent = emptyView.inlineHint;
    actions.appendChild(hint);
  }

  if (shieldTestError) {
    const errEl = document.createElement('p');
    errEl.id = 'shield-test-error';
    errEl.className = 'empty-state-error';
    errEl.setAttribute('role', 'alert');
    errEl.textContent = shieldTestError;
    actions.appendChild(errEl);
  }

  box.append(iconWrap, heading, p, actions);
  activityList.appendChild(box);
}

function renderActivityTab(): void {
  const snap = currentStatus;
  // Require BOTH proxy running AND Chrome upstream connected before showing live stream.
  const browserConnected = Boolean(snap?.running && snap?.upstream_connected);
  const badge = formatActivityTabBadge(snap);

  activityTabBadge.textContent = badge.label;
  activityTabBadge.classList.toggle('is-muted', !badge.urgent);
  activityTabBadge.classList.toggle('is-urgent', badge.urgent);

  const showShieldBanner =
    browserConnected &&
    Boolean(lastShieldTestBanner?.message) &&
    (!lastShieldTestBanner?.instanceId ||
      !snap?.instance_id ||
      lastShieldTestBanner.instanceId === snap.instance_id);
  if (showShieldBanner && lastShieldTestBanner) {
    shieldTestBanner.textContent = '';
    const icon = document.createElement('span');
    icon.className = 'shield-test-banner-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.textContent = '✓';
    const text = document.createElement('span');
    text.textContent = lastShieldTestBanner.message;
    shieldTestBanner.append(icon, text);
    shieldTestBanner.hidden = false;
  } else {
    shieldTestBanner.hidden = true;
    shieldTestBanner.textContent = '';
  }

  if (!browserConnected) {
    // Disconnected or upstream dropped: NEVER show green "All clear"
    const isReconnecting = Boolean(snap?.running);
    const activeTargetLabel = isReconnecting
      ? resolveConnectedBrowserLabel(snap)
      : formatDisconnectedHeroView(
          { browser: selectedBrowser, customPort: getActiveCustomPort() },
          currentDebugStatus,
          busy
        ).resolvedBrowserName || 'browser';
    const waitingLabel = `Waiting for ${activeTargetLabel}`;

    activitySummaryPill.className = 'pill pill-gray activity-summary-btn';
    activitySummaryPill.textContent = waitingLabel;
    activitySummaryPill.disabled = true;
    activitySummaryPill.removeAttribute('aria-pressed');
    activitySummaryPill.removeAttribute('aria-label');
    activitySummaryPill.removeAttribute('title');
    activityFilterBar.hidden = true;
    activityBlockedCallout.hidden = true;
    activityLiveDot.className = 'live-dot dot-idle';
    activityLiveText.textContent = waitingLabel;
    activityList.textContent = '';
    renderShieldTestEmptyState(snap, activeTargetLabel);
    return;
  }

  const blockedCount = snap?.blocked_event_count ?? 0;
  const hasBlocked = blockedCount > 0 || (currentBlockedActivity?.length ?? 0) > 0;
  if (!hasBlocked && activityFilter === 'blocked') {
    activityFilter = 'all';
  }

  if (blockedCount > 0) {
    const showingBlockedOnly = activityFilter === 'blocked';
    activitySummaryPill.className = `pill pill-red activity-summary-btn is-interactive${showingBlockedOnly ? ' is-active' : ''}`;
    activitySummaryPill.textContent = `${blockedCount} blocked`;
    activitySummaryPill.disabled = false;
    activitySummaryPill.setAttribute('aria-pressed', String(showingBlockedOnly));
    activitySummaryPill.setAttribute(
      'aria-label',
      showingBlockedOnly
        ? `${blockedCount} blocked. Showing blocked events only. Activate to show all activity`
        : `${blockedCount} blocked. Activate to show blocked events only`
    );
    activitySummaryPill.title = showingBlockedOnly
      ? 'Showing blocked events only (click to show all)'
      : 'Click to filter to blocked events';
  } else {
    activitySummaryPill.className = 'pill pill-green activity-summary-btn';
    activitySummaryPill.textContent = 'All clear';
    activitySummaryPill.disabled = true;
    activitySummaryPill.removeAttribute('aria-pressed');
    activitySummaryPill.removeAttribute('aria-label');
    activitySummaryPill.removeAttribute('title');
  }

  const showFilterBar = currentActivity.length > 0 || hasBlocked;
  activityFilterBar.hidden = !showFilterBar;
  if (showFilterBar) {
    const isAll = activityFilter === 'all';
    activityFilterAllBtn.classList.toggle('is-active', isAll);
    activityFilterAllBtn.setAttribute('aria-pressed', String(isAll));
    activityFilterBlockedBtn.classList.toggle('is-active', !isAll);
    activityFilterBlockedBtn.setAttribute('aria-pressed', String(!isAll));
    const displayBlockedCount = Math.max(blockedCount, currentBlockedActivity?.length ?? 0);
    if (displayBlockedCount > 0) {
      activityFilterBlockedCount.textContent =
        displayBlockedCount > 999 ? '999+' : String(displayBlockedCount);
      activityFilterBlockedCount.hidden = false;
    } else {
      activityFilterBlockedCount.hidden = true;
    }
  }

  const isFullAccess = Boolean(snap?.full_access?.active);
  const isPaused = Boolean(snap?.locked);
  const realApprovalPending = hasRealPendingApproval(snap);
  activityLiveDot.className = `live-dot ${isFullAccess || isPaused || realApprovalPending ? 'dot-warn' : ''}`;
  activityLiveText.textContent = isFullAccess
    ? 'Temporary full access active'
    : isPaused
      ? 'Guard paused'
      : realApprovalPending
        ? 'Pending AI approval'
        : 'Live activity';

  const feed = buildVisibleActivityFeed(
    currentActivity,
    currentBlockedActivity,
    activityFilter,
    blockedCount
  );

  if (feed.hasOlderBlockedOutsideAll) {
    const effectiveBlocked = Math.max(blockedCount, feed.retainedBlockedCount);
    activityBlockedCalloutText.textContent =
      effectiveBlocked === 1
        ? '1 blocked event occurred earlier'
        : `${effectiveBlocked} blocked events occurred earlier`;
    activityBlockedCallout.hidden = false;
  } else {
    activityBlockedCallout.hidden = true;
  }

  activityList.textContent = '';
  if (feed.items.length === 0) {
    if (activityFilter === 'blocked') {
      const box = document.createElement('div');
      box.className = 'empty-state-box activity-empty-card';
      const titleEl = document.createElement('p');
      titleEl.className = 'empty-state-title';
      titleEl.textContent = blockedCount > 0 ? 'Loading blocked events…' : 'No blocked events yet';
      const textEl = document.createElement('p');
      textEl.className = 'empty-state-text';
      textEl.textContent =
        blockedCount > 0
          ? 'Fetching details for blocked activity.'
          : 'Blocked private sites and risky AI actions will appear here.';
      const backBtn = document.createElement('button');
      backBtn.type = 'button';
      backBtn.className = 'btn btn-sm';
      backBtn.textContent = 'Show all activity';
      backBtn.addEventListener('click', () => {
        setActivityFilter('all');
      });
      box.append(titleEl, textEl, backBtn);
      activityList.appendChild(box);
      return;
    }
    renderShieldTestEmptyState(snap, resolveConnectedBrowserLabel(snap));
    return;
  }

  for (const rawItem of feed.items) {
    const fmt = formatActivityItem(rawItem);
    const row = document.createElement('div');
    row.className = fmt.tone === 'blocked' ? 'log-item is-blocked' : 'log-item';
    if (fmt.isSelfTest) {
      row.dataset.selfTest = 'true';
    }

    const body = document.createElement('div');
    body.className = 'log-body';

    const line = document.createElement('div');
    line.className = 'log-line';

    const pill = document.createElement('span');
    const pillTone =
      fmt.iconKind === 'blocked'
        ? 'pill-red'
        : fmt.iconKind === 'paused' || fmt.iconKind === 'warning'
          ? 'pill-amber'
          : fmt.iconKind === 'neutral'
            ? 'pill-gray'
            : fmt.iconKind === 'shield'
              ? 'pill-blue'
              : 'pill-green';
    pill.className = `pill ${pillTone}`;
    pill.textContent = fmt.badge;
    line.appendChild(pill);

    const titleSpan = document.createElement('span');
    titleSpan.className = 'log-site';
    titleSpan.textContent = fmt.action;
    line.appendChild(titleSpan);

    if (fmt.isSelfTest) {
      const selfPill = document.createElement('span');
      selfPill.className = 'pill pill-gray log-selftest-pill';
      selfPill.textContent = 'Self-test';
      line.appendChild(selfPill);
    }

    body.appendChild(line);
    if (fmt.domain || fmt.detail) {
      const det = document.createElement('div');
      det.className = 'log-detail';
      if (fmt.domain) {
        const dom = document.createElement('span');
        dom.className = 'log-domain';
        dom.textContent = fmt.domain;
        det.appendChild(dom);
      }
      if (fmt.detail && fmt.detail.toLowerCase() !== fmt.domain.toLowerCase()) {
        if (fmt.domain) {
          const sep = document.createElement('span');
          sep.className = 'log-detail-sep';
          sep.textContent = '·';
          det.appendChild(sep);
        }
        const detText = document.createElement('span');
        detText.textContent = fmt.detail;
        det.appendChild(detText);
      }
      body.appendChild(det);
    }

    const timeEl = document.createElement('span');
    timeEl.className = 'log-time tabular';
    timeEl.textContent = fmt.relativeTime;
    if (rawItem.timestamp) {
      const parsed = Date.parse(rawItem.timestamp);
      if (!Number.isNaN(parsed)) {
        timeEl.title = new Date(parsed).toLocaleTimeString();
      }
    }

    row.append(body, timeEl);
    activityList.appendChild(row);
  }

  if (activityFilter === 'blocked' && feed.truncatedBlockedCount > 0) {
    const note = document.createElement('p');
    note.className = 'activity-truncated-note';
    note.textContent = `Showing latest ${feed.items.length} of ${Math.max(blockedCount, feed.items.length)} blocked events.`;
    activityList.appendChild(note);
  }
}

function setActivityFilter(next: ActivityFilter): void {
  if (activityFilter === next) {
    return;
  }
  activityFilter = next;
  renderActivityTab();
  if (next === 'blocked') {
    void refreshActivity();
  }
}

async function setQuitBehavior(behavior: QuitBehavior): Promise<void> {
  if (savingQuit || quittingAfterRestore || behavior === currentStatus?.quit_behavior) return;
  savingQuit = true;
  const epoch = statusSync.beginRequest();
  try {
    applyStatusRpc(await bridge.setQuitBehavior(behavior), epoch);
  } catch (err) {
    showToast(errorMessage(err, 'Could not save quit behavior'));
  } finally {
    savingQuit = false;
    renderAll();
  }
}

function exactSites(snap: StatusSnapshot | null): string[] {
  // Include legacy exact built-in toggles, never manual/glob/path allow rules.
  const patterns = new Set(snap?.builtin_rule_categories?.flatMap(c => c.domains) ?? []);
  return [...new Set([...(snap?.allowed_exceptions ?? []),
    ...(snap?.allowed_sites ?? []).filter(h => patterns.has(h) && !/[*\/]/.test(h))])];
}

function renderRulesTab(): void {
  const behavior = currentStatus?.quit_behavior ?? 'restore_on_quit';
  for (const option of quitOptions) {
    const active = option.dataset.quit === behavior;
    option.classList.toggle('is-active', active);
    option.setAttribute('aria-checked', String(active));
    option.tabIndex = active ? 0 : -1;
  }
  const description = behavior === 'keep_protected'
    ? 'Strict fail-closed: leaves AI browser access blocked until you relaunch or disconnect.'
    : 'Automatically restores your original MCP configs when BrowserLeash quits.';
  if (quitDescription.textContent !== description) quitDescription.textContent = description;
  const snap = currentStatus;
  const builtin = snap?.builtin_blocked_sites ?? snap?.blocked_sites ?? [];
  const custom = snap?.custom_blocked_sites ?? [];
  const allowed = snap?.allowed_sites ?? [];
  const unknown = Boolean(snap?.blocked_sites_unknown);
  const editable = snap?.blocked_sites_editable !== false && bridge.supportsBlockedSiteEditing();
  const canToggleBuiltIn = editable && bridge.supportsBuiltInSiteToggle();
  const canImport = editable && bridge.supportsImportCustomSites();

  const defaultsDisabled = Boolean(snap?.builtin_defaults_disabled);
  const categories = resolveBuiltInCategoryViews(snap);
  let totalBuiltInCatalog = 0;
  let allowedBuiltInCount = 0;
  const builtInPatternKeys = new Set<string>();
  for (const cat of categories) {
    totalBuiltInCatalog += cat.entries.length;
    allowedBuiltInCount += cat.allowedCount;
    for (const entry of cat.entries) {
      builtInPatternKeys.add(entry.pattern.toLowerCase());
    }
  }
  const effectiveAllowedExceptions = defaultsDisabled
    ? 0
    : Math.max(allowedBuiltInCount, allowed.length);

  const faView = formatFullAccessView(snap);
  rulesSitesPill.textContent = formatRulesSitesPill(
    builtin.length,
    custom.length,
    unknown,
    effectiveAllowedExceptions,
    faView.active
  );
  rulesSitesPill.className = `pill ${
    (faView.active || effectiveAllowedExceptions > 0 || defaultsDisabled) && !unknown
      ? 'pill-amber'
      : 'pill-gray'
  }`;
  if (faView.active) {
    rulesSitesSub.textContent =
      defaultsDisabled && !unknown
        ? 'Paused during Full Access — your custom rules hide again when you click Lock now.'
        : 'Paused during Full Access — banks, email, password managers, and sites you add hide again when you click Lock now.';
  } else if (defaultsDisabled && !unknown) {
    rulesSitesSub.textContent =
      'Built-in defaults are disabled in policy.yaml. Only your custom rules below are hidden from AI.';
  } else {
    rulesSitesSub.textContent =
      'Banks, email, password managers, and sites you add stay invisible to AI by default.';
  }
  builtinDefaultsDisabledNote.hidden = !defaultsDisabled || unknown;
  builtinSitesCount.textContent = String(totalBuiltInCatalog > 0 ? totalBuiltInCatalog : builtin.length);

  rulesImportOpenBtn.disabled = !canImport || customSiteBusy || importBusy;
  rulesImportOpenBtn.title = canImport
    ? 'Import hidden domains or JSON rules'
    : 'Protected sites are read-only in this mode.';
  rulesExportOpenBtn.disabled = unknown;

  rulesCustomChips.textContent = '';
  rulesCustomChips.hidden = custom.length === 0;
  for (const domain of custom) {
    const chip = document.createElement('span');
    chip.className = 'rule-chip';
    const txt = document.createElement('span');
    txt.className = 'rule-chip-text';
    txt.textContent = domain;
    chip.appendChild(txt);
    if (editable) {
      const rm = document.createElement('button');
      rm.type = 'button';
      rm.className = 'rule-chip-remove';
      rm.textContent = '×';
      rm.title = `Remove ${domain}`;
      rm.setAttribute('aria-label', `Remove ${domain}`);
      rm.disabled = customSiteBusy;
      rm.addEventListener('click', () => {
        void handleRemoveCustomSite(domain);
      });
      chip.appendChild(rm);
    }
    rulesCustomChips.appendChild(chip);
  }

  customSiteInput.disabled = customSiteBusy || !editable;
  customSiteAddBtn.disabled = customSiteBusy || !editable;
  if (!editable && snap?.blocked_sites_edit_note) {
    customSiteError.textContent = snap.blocked_sites_edit_note;
    customSiteError.hidden = false;
  }

  const exact = exactSites(snap);
  const hasActiveExceptions = exact.length > 0;
  const allowDisabled = !editable || unknown || customSiteBusy || !!togglingBuiltInSite;
  allowedExceptionsSection.classList.toggle('has-exceptions', hasActiveExceptions);
  exceptionsScopePill.className = `pill ${hasActiveExceptions ? 'pill-amber' : 'pill-gray'}`;
  exceptionInput.disabled = exceptionAdd.disabled = allowDisabled || defaultsDisabled;
  exceptionNote.textContent = defaultsDisabled || unknown
    ? 'Built-in protection is disabled or unavailable. Check your policy before adding exceptions.'
    : snap?.full_access?.active
      ? 'Full Access is active. These exceptions apply again after Lock now.'
      : allowed.length > exact.length
        ? 'Let AI see one specific built-in site (exact domain only, e.g. mail.google.com). Check other allow rules in built-in sites above; chrome:// stays hidden.'
        : 'Let AI see one specific built-in site (exact domain only, e.g. mail.google.com). Other private sites and chrome:// stay hidden.';
  exceptionChips.replaceChildren();
  exceptionChips.hidden = !hasActiveExceptions;
  for (const host of exact) {
    const chip = document.createElement('span');
    chip.className = 'rule-chip';
    const name = document.createElement('span');
    name.className = 'rule-chip-text';
    name.textContent = host;
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'rule-chip-remove';
    remove.textContent = '×';
    remove.disabled = allowDisabled;
    remove.setAttribute('aria-label', 'Remove exception for ' + host);
    remove.addEventListener('click', () => void removeException(host));
    chip.append(name, remove);
    exceptionChips.append(chip);
  }

  // Categorized Built-In Protected Sites with Per-Site Allow / Protect again Toggle
  builtinCategoriesContainer.textContent = '';
  for (const cat of categories) {
    const group = document.createElement('details');
    group.className = 'builtin-cat-group';
    group.dataset.categoryId = cat.id;
    group.open = openBuiltInCategories.has(cat.id);
    group.addEventListener('toggle', () => {
      if (group.open) {
        openBuiltInCategories.add(cat.id);
      } else {
        openBuiltInCategories.delete(cat.id);
      }
    });

    const summary = document.createElement('summary');
    summary.className = 'builtin-cat-summary';

    const left = document.createElement('span');
    left.className = 'builtin-cat-summary-left';
    const chev = document.createElement('span');
    chev.className = 'builtin-cat-chevron';
    chev.setAttribute('aria-hidden', 'true');
    chev.textContent = '▸';
    const lbl = document.createElement('span');
    lbl.textContent = cat.label;
    left.append(chev, lbl);

    const countPill = document.createElement('span');
    countPill.className = `pill tabular ${cat.allowedCount > 0 ? 'pill-amber' : 'pill-gray'}`;
    if (cat.disabledCount === cat.entries.length) {
      countPill.textContent = `${cat.entries.length} off`;
    } else if (cat.allowedCount > 0) {
      countPill.textContent = `${cat.protectedCount} · ${cat.allowedCount} allowed`;
    } else {
      countPill.textContent = String(cat.protectedCount);
    }

    summary.append(left, countPill);
    group.appendChild(summary);

    const list = document.createElement('ul');
    list.className = 'builtin-cat-list';
    for (const entry of cat.entries) {
      const li = document.createElement('li');
      const isDisabled = entry.status === 'disabled';
      const isAllowed = entry.status === 'allowed';
      li.className = `builtin-site-row${isAllowed ? ' is-allowed' : ''}${isDisabled ? ' is-disabled' : ''}`;
      li.dataset.builtinSite = entry.pattern;
      li.dataset.builtinStatus = entry.status;
      li.dataset.builtinAllowed = String(isAllowed);

      const rowLeft = document.createElement('div');
      rowLeft.className = 'builtin-site-left';
      const patEl = document.createElement('span');
      patEl.className = 'builtin-site-pattern';
      patEl.textContent = entry.pattern;
      rowLeft.appendChild(patEl);

      if (isAllowed) {
        const badge = document.createElement('span');
        badge.className = 'pill pill-amber';
        badge.textContent = 'Allowed';
        rowLeft.appendChild(badge);
      } else if (isDisabled) {
        const badge = document.createElement('span');
        badge.className = 'pill pill-gray';
        badge.textContent = 'Disabled';
        rowLeft.appendChild(badge);
      }

      li.appendChild(rowLeft);

      if (canToggleBuiltIn && !isDisabled) {
        const toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = 'btn btn-xs builtin-site-toggle-btn';
        const isWorking = togglingBuiltInSite === entry.pattern;
        toggleBtn.disabled = Boolean(togglingBuiltInSite) || customSiteBusy;
        if (isAllowed) {
          toggleBtn.textContent = isWorking ? 'Protecting…' : 'Protect again';
          toggleBtn.title = `Hide ${entry.pattern} from AI again`;
          toggleBtn.addEventListener('click', () => {
            const host = entry.pattern.split('/')[0];
            if (snap?.allowed_exceptions?.includes(host)) void removeException(host);
            else void handleToggleBuiltInSite(entry.pattern, false);
          });
        } else if (entry.pattern.includes('*') && !entry.pattern.includes('/')) {
          toggleBtn.textContent = 'Choose site';
          toggleBtn.title = 'Enter one exact domain to allow';
          toggleBtn.addEventListener('click', () => exceptionInput.focus());
        } else {
          toggleBtn.textContent = isWorking ? 'Allowing…' : 'Allow';
          toggleBtn.title = `Allow AI to access ${entry.pattern} without turning off other protections`;
          toggleBtn.addEventListener('click', () => {
            void handleToggleBuiltInSite(entry.pattern, true);
          });
        }
        li.appendChild(toggleBtn);
      }

      list.appendChild(li);
    }

    group.appendChild(list);
    builtinCategoriesContainer.appendChild(group);
  }

  // Show any non-built-in manual allow_domains exceptions from policy.yaml
  const extraAllowed = allowed.filter((s) => !exact.includes(s) && !builtInPatternKeys.has(s.toLowerCase()));
  allowedSitesSection.hidden = extraAllowed.length === 0;
  allowedSitesList.textContent = '';
  for (const site of extraAllowed) {
    const li = document.createElement('li');
    li.textContent = site;
    allowedSitesList.appendChild(li);
  }

  // Advanced & Expert — Temporarily Allow Private Sites row
  const faRuntimeSupported = bridge.supportsTemporaryFullAccess();
  const canOpenFA =
    faRuntimeSupported &&
    Boolean(snap?.running) &&
    Boolean(snap?.upstream_connected) &&
    !snap?.locked &&
    !faView.active;

  fullAccessOpenBtn.hidden = faView.active;
  fullAccessOpenBtn.disabled = !canOpenFA || fullAccessBusy;
  fullAccessOpenBtn.removeAttribute('title');

  const faHint = formatFullAccessInlineHint(snap, faRuntimeSupported);
  rulesFullAccessHint.textContent = faHint;
  rulesFullAccessHint.hidden = !faHint;
  if (faHint) {
    fullAccessOpenBtn.setAttribute('aria-describedby', 'rules-full-access-hint');
  } else {
    fullAccessOpenBtn.removeAttribute('aria-describedby');
  }

  rulesFullAccessEndBtn.hidden = !faView.active;
  rulesFullAccessEndBtn.disabled = fullAccessBusy;
  if (faView.active) {
    rulesFullAccessSub.textContent = `Active · ${faView.countdownText} · all tabs, local files & actions allowed until Lock now`;
  } else {
    rulesFullAccessSub.textContent = 'Let AI see hidden sites and local files and act freely across tabs for 5–30 min or until you quit.';
  }

  // Local Proxy Endpoint (strictly separated selectable URL + non-selectable status badge)
  const proxyURL = (snap?.proxy_url || 'http://127.0.0.1:9333').trim();
  rulesProxyUrlEl.textContent = proxyURL;
  const isListening = Boolean(snap?.running);
  rulesProxyStateEl.className = `proxy-status-badge ${isListening ? 'is-listening' : 'is-stopped'}`;
  rulesProxyStateTextEl.textContent = isListening ? 'Listening' : 'Stopped';

  const toolsView = partitionAITools(currentToolStatuses);
  const canRestoreAllQuit = toolsView.connectedCount > 0 && bridge.supportsRestoreAllToolsAndQuit();
  rulesRestoreQuitBtn.disabled =
    !canRestoreAllQuit ||
    restoreQuitBusy ||
    quittingAfterRestore ||
    Boolean(connectingToolId) ||
    Boolean(disconnectingToolId);
  rulesRestoreQuitBtn.textContent = quittingAfterRestore
    ? 'Quitting…'
    : restoreQuitBusy
      ? 'Restoring…'
      : 'Restore all & Quit';
  if (toolsView.connectedCount > 0) {
    const toolWord = toolsView.connectedCount === 1 ? 'connected tool' : 'connected tools';
    rulesRestoreQuitSub.textContent = `Restore original MCP config for ${toolsView.connectedCount} ${toolWord}, stop the proxy, and quit.`;
  } else {
    rulesRestoreQuitSub.textContent = 'No AI tools are currently connected to BrowserLeash.';
  }

  if (snap?.version) {
    appVersionEl.textContent = `BrowserLeash ${snap.version}`;
  }
}

function renderVisibleTabsDialog(): void {
  if (!visibleTabsDialog.open) {
    return;
  }
  const snap = currentStatus;
  const view = formatVisibleTabsDialogView(snap, bridge.supportsFocusConnectedBrowser());
  const isFullAccess = Boolean(snap?.full_access?.active);
  const editable = snap?.blocked_sites_editable !== false && bridge.supportsBlockedSiteEditing();

  visibleTabsDialogNote.textContent = isFullAccess
    ? 'Temporary full access is active: hidden sites and local files are temporarily visible until Lock now. Chrome settings and extensions remain hidden.'
    : 'Only these open tabs are visible to connected AI tools. URLs, query parameters, and private sites are never shown.';

  visibleTabsCountPill.textContent = view.countPillText;
  visibleTabsEmpty.textContent = view.emptyMessage;
  visibleTabsEmpty.hidden = !view.emptyMessage;

  visibleTabsListEl.textContent = '';
  for (const item of view.items) {
    const li = document.createElement('li');
    li.className = 'visible-tab-item';

    const info = document.createElement('div');
    info.className = 'visible-tab-info';
    const host = document.createElement('span');
    host.className = 'visible-tab-host';
    host.textContent = item.host;
    const title = document.createElement('span');
    title.className = 'visible-tab-title';
    title.textContent = item.title || item.host;
    info.append(host, title);

    const hideDomain = extractHideableDomainFromVisibleTab(item.host);
    const hideBtn = document.createElement('button');
    hideBtn.type = 'button';
    hideBtn.className = 'btn btn-xs visible-tab-hide-btn';
    const isHidingThis = Boolean(hideDomain) && hidingTabDomain === hideDomain;
    hideBtn.textContent = isHidingThis ? 'Hiding…' : 'Hide';
    if (hideDomain) {
      hideBtn.dataset.hideDomain = hideDomain;
    }

    if (isFullAccess) {
      hideBtn.disabled = true;
      hideBtn.title = 'Temporary full access is active. Click Lock now before hiding tabs.';
    } else if (!hideDomain) {
      hideBtn.disabled = true;
      hideBtn.title = 'Only website domains can be added to hidden sites.';
    } else if (!editable) {
      hideBtn.disabled = true;
      hideBtn.title = snap?.blocked_sites_edit_note || 'Protected sites are managed by your external CLI.';
    } else {
      hideBtn.disabled = Boolean(hidingTabDomain) || customSiteBusy;
      hideBtn.title = `Hide ${hideDomain} from AI`;
      hideBtn.addEventListener('click', () => {
        void handleHideVisibleTab(hideDomain);
      });
    }

    li.append(info, hideBtn);
    visibleTabsListEl.appendChild(li);
  }

  visibleTabsTruncatedNote.textContent = view.truncatedNote;
  visibleTabsTruncatedNote.hidden = !view.truncatedNote;
  visibleTabsHiddenText.textContent = isFullAccess
    ? 'Temporary full access is active · Hidden site rules resume when you click Lock now.'
    : view.hiddenSummaryText;

  visibleTabsFocusBtn.disabled = focusBusy || !view.focusControl.enabled;
  visibleTabsFocusBtn.title = view.focusControl.tooltip;
  visibleTabsFocusLabel.textContent = focusBusy ? 'Focusing…' : 'Show window';
}

function renderAll(): void {
  renderContextualBanners();
  renderHeroCard();
  renderModeCard();
  renderToolsCard();
  renderActivityTab();
  renderRulesTab();
  renderVisibleTabsDialog();
}

function syncSessionHandshakeAndSelfTest(prev: StatusSnapshot | null, next: StatusSnapshot): void {
  const res = advanceSetupPromptHandshake(
    setupPromptTracker,
    prev,
    next,
    countConfiguredAITools(currentToolStatuses)
  );
  setupPromptTracker = res.tracker;
  if (res.clearSelfTestState) {
    shieldTestError = '';
    lastShieldTestBanner = null;
    activityFilter = 'all';
    currentActivity = [];
    currentBlockedActivity = null;
    activityFetchSeq += 1;
  }
  if (res.dismissConfirmationToast) {
    dismissToastIfShowing(AI_CONNECTED_TOAST_TEXT);
  }
  if (res.toastMessage) {
    showToast(res.toastMessage);
  }
}

function shouldRefreshToolsForStatusChange(prev: StatusSnapshot | null, next: StatusSnapshot): boolean {
  if (!prev) {
    return false;
  }
  return (
    prev.listen_addr !== next.listen_addr ||
    prev.proxy_url !== next.proxy_url ||
    prev.running !== next.running
  );
}

function applyStatusEvent(snap: StatusSnapshot): void {
  if (!statusSync.shouldApplyEvent(snap)) {
    return;
  }
  const prevStatus = currentStatus;
  const wasRunning = Boolean(prevStatus?.running);
  if (snap.running || (wasRunning && !snap.running)) {
    resetCopyDebugUrlState();
  }
  if (wasRunning && !snap.running) {
    currentDebugStatus = null;
    debugProbeSeq += 1;
  }
  if (shouldRefreshToolsForStatusChange(prevStatus, snap)) void refreshToolStatuses();
  currentStatus = snap;
  syncSessionHandshakeAndSelfTest(prevStatus, snap);
  renderAll();
  if (wasRunning && !snap.running) {
    void refreshDebugProbe();
  }
}

function applyStatusRpc(snap: StatusSnapshot, reqEpoch: number): boolean {
  if (!statusSync.shouldApplyRpc(snap, reqEpoch)) {
    return false;
  }
  const prevStatus = currentStatus;
  const wasRunning = Boolean(prevStatus?.running);
  if (snap.running || (wasRunning && !snap.running)) {
    resetCopyDebugUrlState();
  }
  if (wasRunning && !snap.running) {
    currentDebugStatus = null;
    debugProbeSeq += 1;
  }
  if (shouldRefreshToolsForStatusChange(prevStatus, snap)) void refreshToolStatuses();
  currentStatus = snap;
  syncSessionHandshakeAndSelfTest(prevStatus, snap);
  renderAll();
  if (wasRunning && !snap.running) {
    void refreshDebugProbe();
  }
  return true;
}

async function refreshActivity(): Promise<void> {
  const reqSeq = ++activityFetchSeq;
  try {
    const [items, blockedItems] = await Promise.all([
      bridge.getRecentActivity(100),
      bridge.getBlockedActivity(100).catch(() => null),
    ]);
    if (reqSeq !== activityFetchSeq) {
      return;
    }
    if (Array.isArray(items)) {
      currentActivity = items;
    }
    if (blockedItems === null || Array.isArray(blockedItems)) {
      currentBlockedActivity = blockedItems;
    }
    renderActivityTab();
  } catch {
    // Keep existing feed on transient error.
  }
}

// A completed mutation supersedes all reads started before its snapshot.
function applyToolMutationStatuses(statuses: ToolStatusesSnapshot): void {
  ++toolStatusSeq;
  currentToolStatuses = statuses;
}

function isToolMutationInProgress(): boolean {
  return Boolean(connectingToolId || disconnectingToolId || restoreQuitBusy || quittingAfterRestore);
}

async function refreshToolStatuses(options?: { periodic?: boolean }): Promise<void> {
  if (options?.periodic && (toolStatusInFlightCount > 0 || isToolMutationInProgress())) {
    return;
  }
  const request = ++toolStatusSeq;
  toolStatusInFlightCount += 1;
  try {
    const st = await bridge.getToolStatuses();
    if (st && request === toolStatusSeq) {
      currentToolStatuses = st;
      renderHeroCard();
      renderToolsCard();
      renderRulesTab();
    }
  } catch {
    // Keep prior tool statuses.
  } finally {
    toolStatusInFlightCount = Math.max(0, toolStatusInFlightCount - 1);
  }
}

function isConnectOrApprovalPending(): boolean {
  return (
    busy ||
    currentStatus?.mode === 'starting' ||
    (currentStatus?.pending_approvals?.length ?? 0) > 0
  );
}

async function refreshDebugProbe(): Promise<void> {
  if (currentStatus?.running || isConnectOrApprovalPending()) {
    return;
  }
  const targetBrowser = selectedBrowser;
  const targetPort = getActiveCustomPort();
  if (targetBrowser === 'custom' && targetPort === 0) {
    currentDebugStatus = null;
    renderHeroCard();
    renderActivityTab();
    return;
  }
  const seq = ++debugProbeSeq;
  const probeTargetSeq = targetSelectionSeq;
  try {
    const st = await bridge.probeChromeDebugging(targetBrowser, targetPort);
    if (
      seq !== debugProbeSeq ||
      probeTargetSeq !== targetSelectionSeq ||
      currentStatus?.running ||
      isConnectOrApprovalPending()
    ) {
      return;
    }
    if (st) {
      currentDebugStatus = st;
      if (copiedDebugUrl) {
        const nextView = formatDisconnectedHeroView(
          { browser: selectedBrowser, customPort: getActiveCustomPort() },
          currentDebugStatus,
          false
        );
        if (nextView.inspectURL !== copiedDebugUrl) {
          resetCopyDebugUrlState();
        }
      }
      renderHeroCard();
      renderActivityTab();
    }
  } catch {
    // Ignore transient probe errors.
  }
}

// ==================== ACTION HANDLERS ====================

async function handleConnect(): Promise<void> {
  if (busy) return;
  if (selectedBrowser === 'custom') {
    const parsed = parseCustomPortInput(customPortInput.value);
    if (parsed === null) {
      connectErrorText = 'Enter a valid port number between 1 and 65535.';
      connectErrorTargetSeq = targetSelectionSeq;
      currentDebugStatus = null;
      renderHeroCard();
      return;
    }
    selectedCustomPort = parsed;
    customPortDirty = false;
    saveBrowserTarget();
  }
  const myTargetSeq = targetSelectionSeq;
  const myConnectSeq = ++connectRequestSeq;
  const requestedBrowser = selectedBrowser;
  const requestedPort = selectedCustomPort;
  let shouldRefreshProbeAfter = false;
  debugProbeSeq += 1;
  clearCustomPortProbeTimer();
  connectErrorText = '';
  connectErrorTargetSeq = 0;
  busy = true;
  renderHeroCard();
  const reqEpoch = statusSync.beginRequest();
  try {
    const snap = await bridge.connectWithTarget(requestedBrowser, requestedPort);
    const isStale = myConnectSeq !== connectRequestSeq || myTargetSeq !== targetSelectionSeq;
    if (isStale) {
      // Ignore stale non-running errors/messages from a superseded browser target, but
      // keep UI truthful if the backend actually transitioned into a running proxy.
      if (snap?.running) {
        const appliedStale = applyStatusRpc(snap, reqEpoch);
        if (appliedStale) {
          void refreshActivity();
          void refreshToolStatuses();
        }
      }
      return;
    }
    const applied = applyStatusRpc(snap, reqEpoch);
    const heroView = formatDisconnectedHeroView(
      { browser: requestedBrowser, customPort: requestedPort },
      currentDebugStatus,
      false
    );
    const hasConnectedAI = resolveGuardHeroState(currentStatus ?? snap, currentToolStatuses).hasConnectedAI;
    const outcome = resolveConnectOutcomeFeedback(
      snap,
      currentStatus,
      applied,
      heroView.connectErrorFallback,
      hasConnectedAI
    );
    if (outcome.kind === 'connected') {
      connectErrorText = '';
      connectErrorTargetSeq = 0;
      if (outcome.shouldRefreshConnectedData) {
        void refreshActivity();
        void refreshToolStatuses();
      }
      if (outcome.toast) {
        showToast(outcome.toast);
      }
    } else if (outcome.kind === 'failed') {
      if (outcome.errorText) {
        connectErrorText = outcome.errorText;
        connectErrorTargetSeq = myTargetSeq;
      }
      if (outcome.shouldRefreshProbe) {
        shouldRefreshProbeAfter = true;
      }
    }
  } catch (err) {
    if (myConnectSeq !== connectRequestSeq || myTargetSeq !== targetSelectionSeq) {
      return;
    }
    const heroView = formatDisconnectedHeroView(
      { browser: requestedBrowser, customPort: requestedPort },
      currentDebugStatus,
      false
    );
    connectErrorText = errorMessage(err, heroView.connectErrorFallback);
    connectErrorTargetSeq = myTargetSeq;
  } finally {
    if (myConnectSeq === connectRequestSeq) {
      busy = false;
    }
    renderAll();
    if (shouldRefreshProbeAfter && myConnectSeq === connectRequestSeq && myTargetSeq === targetSelectionSeq) {
      void refreshDebugProbe();
    }
  }
}

async function handleDisconnect(): Promise<void> {
  if (busy) return;
  const prevBrowser = resolveConnectedBrowserLabel(currentStatus);
  busy = true;
  currentDebugStatus = null;
  debugProbeSeq += 1;
  renderHeroCard();
  const reqEpoch = statusSync.beginRequest();
  try {
    const snap = await bridge.disconnectBrowser();
    currentDebugStatus = null;
    debugProbeSeq += 1;
    const applied = applyStatusRpc(snap, reqEpoch);
    if (!applied) {
      void refreshDebugProbe();
    }
    showToast(`Disconnected from ${prevBrowser}`);
  } finally {
    busy = false;
    renderAll();
  }
}

async function handlePauseToggle(pause: boolean): Promise<void> {
  if (busy) return;
  busy = true;
  renderHeroCard();
  const reqEpoch = statusSync.beginRequest();
  try {
    const snap = pause ? await bridge.pauseAllAI() : await bridge.resumeGuard();
    applyStatusRpc(snap, reqEpoch);
    void refreshActivity();
    showToast(pause ? 'AI access paused' : 'Guard resumed');
  } catch (err) {
    showToast(errorMessage(err, 'Could not update guard state'));
  } finally {
    busy = false;
    renderAll();
  }
}

async function handleSetMode(mode: ProtectionMode): Promise<void> {
  if (busy) return;
  busy = true;
  renderModeCard();
  const reqEpoch = statusSync.beginRequest();
  try {
    const snap = await bridge.setProtectionMode(mode);
    applyStatusRpc(snap, reqEpoch);
    void refreshActivity();
  } catch (err) {
    try {
      const fresh = await bridge.getStatus();
      applyStatusRpc(fresh, reqEpoch);
      void refreshActivity();
    } catch {
      // ignore refresh error
    }
    showToast(errorMessage(err, 'Could not change permission level'));
  } finally {
    busy = false;
    renderAll();
  }
}

async function handleApprovalDecision(
  id: string,
  decision: ApprovalDecision,
  instanceId: string,
  buttonKey: string
): Promise<void> {
  if (!approvalGuard.canDecide(buttonKey, activeApprovalKey)) {
    return;
  }
  if (decidingApprovalKey === buttonKey) {
    return;
  }
  decidingApprovalKey = buttonKey;
  const reqEpoch = statusSync.beginRequest();
  try {
    const snap = await bridge.decideApproval(id, decision, instanceId);
    applyStatusRpc(snap, reqEpoch);
    void refreshActivity();
    showToast(decision === 'deny' ? 'Blocked AI action' : 'Approved AI action');
  } catch (err) {
    showToast(errorMessage(err, 'Approval already expired'));
  } finally {
    if (decidingApprovalKey === buttonKey) {
      decidingApprovalKey = '';
    }
    renderAll();
  }
}

async function handleRevokeGrant(domain: string): Promise<void> {
  const reqEpoch = statusSync.beginRequest();
  try {
    const snap = await bridge.clearSiteGrants(domain);
    applyStatusRpc(snap, reqEpoch);
    void refreshActivity();
    showToast(domain ? `Revoked 15m access for ${domain}` : 'Revoked all temporary site grants');
  } catch (err) {
    showToast(errorMessage(err, 'Could not revoke access'));
  }
}

async function handleFocusBrowser(): Promise<void> {
  if (focusBusy) return;
  focusBusy = true;
  visibleTabsFocusFeedback.hidden = true;
  renderHeroCard();
  renderVisibleTabsDialog();
  try {
    const res = await bridge.focusConnectedBrowser();
    if (visibleTabsDialog.open && res.message) {
      visibleTabsFocusFeedback.textContent = res.message;
      visibleTabsFocusFeedback.hidden = false;
    }
    const browserLabel = resolveConnectedBrowserLabel(currentStatus);
    showToast(res.focused ? `Brought ${browserLabel} window to front` : res.message || 'Could not focus browser');
  } catch (err) {
    const msg = errorMessage(err, 'Could not bring browser window to front');
    if (visibleTabsDialog.open) {
      visibleTabsFocusFeedback.textContent = msg;
      visibleTabsFocusFeedback.hidden = false;
    }
    showToast(msg);
  } finally {
    focusBusy = false;
    renderHeroCard();
    renderVisibleTabsDialog();
  }
}

async function handleAutoConnectTool(tool: AIToolId, name: string): Promise<void> {
  if (connectingToolId || disconnectingToolId || restoreQuitBusy || quittingAfterRestore) return;
  connectingToolId = tool;
  renderToolsCard();
  renderRulesTab();
  try {
    const res = await bridge.autoConnectTool(tool);
    if (res.statuses) {
      applyToolMutationStatuses(res.statuses);
    }
    expandedVerifyTool = tool;
    showToast(`Connected ${name}`);
  } catch (err) {
    showToast(errorMessage(err, `Could not auto-connect ${name}`));
  } finally {
    connectingToolId = null;
    renderHeroCard();
    renderToolsCard();
    renderRulesTab();
  }
}

async function handleDisconnectTool(tool: AIToolId, name: string): Promise<void> {
  if (connectingToolId || disconnectingToolId || restoreQuitBusy || quittingAfterRestore) return;
  disconnectingToolId = tool;
  renderToolsCard();
  renderRulesTab();
  try {
    const res = await bridge.disconnectTool(tool);
    if (res.statuses) {
      applyToolMutationStatuses(res.statuses);
    }
    if (expandedVerifyTool === tool) {
      expandedVerifyTool = null;
    }
    showToast(
      res.restored_previous
        ? `Disconnected ${name} · restored original config`
        : `Disconnected ${name}`
    );
  } catch (err) {
    showToast(errorMessage(err, `Could not disconnect ${name}`));
  } finally {
    disconnectingToolId = null;
    renderHeroCard();
    renderToolsCard();
    renderRulesTab();
  }
}

function showRestoreFailureDialog(res: RestoreAllToolsResult): void {
  if (res.statuses) {
    applyToolMutationStatuses(res.statuses);
  }
  const failedEntries = Object.entries(res.failed ?? {});
  const details = failedEntries.map(([id, msg]) => `${id}: ${msg}`).join('\n');
  restoreQuitSummary.textContent = res.native_quit_pending
    ? 'Could not restore all tools. BrowserLeash will quit within 5 seconds and leave remaining configs unchanged. Choose Cancel to stay open.'
    : 'Quit was cancelled because one or more AI tool configs could not be restored automatically. Fix the file and retry. Force Quit leaves the remaining configs unchanged.';
  restoreQuitError.textContent = details ? `${res.message}\n${details}` : res.message;
  restoreQuitError.hidden = false;
  restoreQuitConfirmBtn.disabled = false;
  forceQuitBtn.hidden = false;
  restoreQuitConfirmBtn.textContent = 'Retry Restore & Quit';
  if (!restoreQuitDialog.open) {
    restoreQuitDialog.showModal();
  }
  renderToolsCard();
  renderRulesTab();
  showToast(res.message || 'Quit cancelled — some tools could not be restored');
}

function openRestoreQuitDialog(): void {
  if (quittingAfterRestore) return;
  const view = partitionAITools(currentToolStatuses);
  const connectedNames = view.visibleTools
    .filter((t) => t.tier === 'connected')
    .map((t) => t.name);
  if (connectedNames.length === 0) {
    showToast('No AI tools are currently connected');
    return;
  }
  const joined = connectedNames.join(', ');
  restoreQuitSummary.textContent = `BrowserLeash will restore the original MCP config for ${joined} without touching your other MCP servers or settings, stop the local proxy, and quit.`;
  forceQuitBtn.hidden = true;
  restoreQuitError.textContent = '';
  restoreQuitError.hidden = true;
  restoreQuitConfirmBtn.disabled = false;
  restoreQuitConfirmBtn.textContent = 'Restore all & Quit';
  if (!restoreQuitDialog.open) {
    restoreQuitDialog.showModal();
  }
}

async function handleConfirmRestoreAllAndQuit(): Promise<void> {
  if (restoreQuitBusy || quittingAfterRestore) return;
  restoreQuitBusy = true;
  forceQuitBtn.disabled = true;
  restoreQuitError.hidden = true;
  restoreQuitConfirmBtn.disabled = true;
  restoreQuitCancelBtn.disabled = true;
  restoreQuitDialog.setAttribute('closedby', 'none');
  restoreQuitConfirmBtn.textContent = 'Restoring & quitting…';
  renderToolsCard();
  renderRulesTab();
  try {
    const res = forceQuitBtn.hidden ? await bridge.restoreAllToolsAndQuit() : await bridge.retryQuit();
    if (res.statuses) {
      applyToolMutationStatuses(res.statuses);
    }
    const failedEntries = Object.entries(res.failed ?? {});
    if (failedEntries.length > 0) {
      showRestoreFailureDialog(res);
      return;
    }
    // Lock all tool mutations permanently for the remainder of the quit sequence so
    // no tool can be reconnected during the brief quit handoff window.
    quittingAfterRestore = true;
    if (restoreQuitDialog.open) {
      restoreQuitDialog.close();
    }
    showToast(res.message || 'Restored all connected tools · quitting…');
  } catch (err) {
    const msg = errorMessage(err, 'Could not restore connected tools');
    restoreQuitError.textContent = msg;
    restoreQuitError.hidden = false;
    showToast(msg);
  } finally {
    restoreQuitBusy = false;
    forceQuitBtn.disabled = false;
    restoreQuitCancelBtn.disabled = false;
    restoreQuitDialog.setAttribute('closedby', 'closerequest');
    if (!quittingAfterRestore) {
      restoreQuitConfirmBtn.disabled = false;
      restoreQuitConfirmBtn.textContent = forceQuitBtn.hidden ? 'Restore all & Quit' : 'Retry Restore & Quit';
    }
    renderToolsCard();
    renderRulesTab();
  }
}

async function handleCopyToolConfig(tool: AIToolId, name: string): Promise<void> {
  try {
    const preset = await bridge.copyToolConfig(tool);
    if (preset.config) {
      expertSnippetCode.textContent = preset.config;
      expertSnippetPreview.hidden = false;
    }
    showToast(`Copied ${name} config`);
  } catch (err) {
    showToast(errorMessage(err, `Could not copy ${name} config`));
  }
}

function selectElementText(el: HTMLElement | null): void {
  if (!el || typeof window === 'undefined' || typeof document === 'undefined') {
    return;
  }
  try {
    const range = document.createRange();
    range.selectNodeContents(el);
    const sel = window.getSelection();
    if (sel) {
      sel.removeAllRanges();
      sel.addRange(range);
    }
  } catch {
    // ignore selection fallback errors
  }
}

async function handleCopyVerifyPrompt(codeEl?: HTMLElement | null): Promise<void> {
  try {
    await bridge.copyVerifyPrompt();
    showToast('Copied verify prompt');
    return;
  } catch {
    // Try standard browser clipboard if native binding is unavailable.
  }
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(DEFAULT_VERIFY_PROMPT);
      showToast('Copied verify prompt');
      return;
    }
  } catch {
    // fall through to manual selection fallback
  }
  if (codeEl) {
    selectElementText(codeEl);
  }
  showToast('Could not copy automatically — prompt selected, press Cmd/Ctrl+C');
}

async function handleCopySetupPrompt(): Promise<void> {
  const proxyURL = currentStatus?.proxy_url || currentToolStatuses?.proxy_url || 'http://127.0.0.1:9333';
  const requireToken = Boolean(currentStatus?.require_token ?? currentToolStatuses?.require_token);
  return copySetup(buildAISetupPrompt(proxyURL, requireToken), null);
}

async function copySetup(promptText: string, source: typeof guidedCopy): Promise<void> {
  let copied = false;
  try {
    await bridge.copyText(promptText);
    copied = true;
  } catch {
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(promptText);
        copied = true;
      }
    } catch {
      copied = false;
    }
  }
  if (!copied) {
    showToast(source?.manual ? 'Could not copy setup snippet' : 'Could not copy setup prompt automatically');
    return;
  }

  if (copySetupPromptTimer !== null) {
    window.clearTimeout(copySetupPromptTimer);
    copySetupPromptTimer = null;
  }
  guidedCopy = source;
  copySetupPromptBtn.removeAttribute('data-copied');
  copySetupPromptBtn.textContent = 'Copy Setup Prompt';
  if (!source) {
    copySetupPromptBtn.setAttribute('data-copied', '');
    copySetupPromptBtn.textContent = '✓ Copied';
    copySetupPromptTimer = window.setTimeout(() => {
      copySetupPromptBtn.removeAttribute('data-copied');
      copySetupPromptBtn.textContent = 'Copy Setup Prompt';
      copySetupPromptTimer = null;
    }, 2000);
  }

  setupPromptTracker = markSetupPromptCopied(setupPromptTracker, currentStatus);
  renderToolsCard();
  if (source) document.getElementById('active-guide')?.parentElement?.scrollIntoView({ block: 'center' });
  showToast(source?.manual ? 'Copied setup snippet' : 'Copied setup prompt');
}

async function handleRunShieldSelfTest(): Promise<void> {
  if (shieldTestBusy) return;
  shieldTestBusy = true;
  shieldTestError = '';
  renderActivityTab();
  const reqEpoch = statusSync.beginRequest();
  try {
    const res = await bridge.runShieldSelfTest();
    lastShieldTestBanner = {
      message: res.message || `Shield verified — safe reads allowed, credential theft blocked in ${Math.max(1, res.duration_ms || 1)}ms`,
      instanceId: (res.instance_id || res.snapshot?.instance_id || currentStatus?.instance_id || '').trim(),
    };
    if (res.snapshot) {
      applyStatusRpc(res.snapshot, reqEpoch);
    }
    await refreshActivity();
    showToast('Shield verified');
  } catch (err) {
    shieldTestError = errorMessage(err, 'Could not complete shield self-test');
    showToast(shieldTestError);
  } finally {
    shieldTestBusy = false;
    renderAll();
  }
}

async function handleAddCustomSite(ev: SubmitEvent): Promise<void> {
  ev.preventDefault();
  if (customSiteBusy) return;
  const pattern = customSiteInput.value.trim();
  if (!pattern) {
    customSiteError.textContent = 'Enter a domain such as admin.myapp.com';
    customSiteError.hidden = false;
    return;
  }
  const prevExceptions = [...(currentStatus?.allowed_exceptions ?? [])];
  const prevCustom = [...(currentStatus?.custom_blocked_sites ?? [])];
  customSiteBusy = true;
  customSiteError.hidden = true;
  exceptionError.hidden = true;
  renderRulesTab();
  const reqEpoch = statusSync.beginRequest();
  try {
    const snap = await bridge.addCustomBlockedSite(pattern);
    customSiteInput.value = '';
    applyStatusRpc(snap, reqEpoch);
    void refreshActivity();
    const nextExceptions = snap?.allowed_exceptions ?? [];
    const nextCustom = snap?.custom_blocked_sites ?? [];
    const restoredException = prevExceptions.find((h) => !nextExceptions.includes(h));
    const addedToCustom = nextCustom.length > prevCustom.length;
    const deferred = Boolean(snap?.full_access?.active);
    if (restoredException && !addedToCustom) {
      showToast(
        deferred
          ? `Saved ${restoredException} · takes effect when you click Lock now`
          : `${restoredException} is hidden again`
      );
    } else {
      showToast(
        deferred
          ? `Saved ${pattern} · takes effect when you click Lock now`
          : `Hidden ${pattern} from AI`
      );
    }
  } catch (err) {
    customSiteError.textContent = errorMessage(err, 'Could not add custom domain');
    customSiteError.hidden = false;
  } finally {
    customSiteBusy = false;
    renderRulesTab();
  }
}

async function handleRemoveCustomSite(pattern: string): Promise<void> {
  if (customSiteBusy) return;
  customSiteBusy = true;
  customSiteError.hidden = true;
  renderRulesTab();
  const reqEpoch = statusSync.beginRequest();
  try {
    const snap = await bridge.removeCustomBlockedSite(pattern);
    applyStatusRpc(snap, reqEpoch);
    void refreshActivity();
    showToast(`Removed ${pattern}`);
  } catch (err) {
    customSiteError.textContent = errorMessage(err, 'Could not remove custom domain');
    customSiteError.hidden = false;
  } finally {
    customSiteBusy = false;
    renderRulesTab();
  }
}

function updateFullAccessDialogSelection(minutes: FullAccessDuration): void {
  selectedFullAccessDuration = minutes;
  for (const btn of fullAccessDurationButtons) {
    const sel = btn.dataset.minutes === String(minutes);
    btn.disabled = btn.dataset.minutes === 'until_quit' && !!currentStatus?.managed_by_cli;
    btn.classList.toggle('is-selected', sel);
    btn.setAttribute('aria-checked', String(sel));
  }
  const untilQuit = minutes === 'until_quit';
  mustGet<HTMLElement>('duration-note').textContent = currentStatus?.managed_by_cli
    ? 'Until quit requires a desktop-owned connection.'
    : untilQuit ? 'Never saved to disk · locks when you quit' : 'Never saved to disk · locks when the timer ends';
  fullAccessConfirmBtn.textContent = untilQuit ? 'Allow until quit' : `Allow for ${minutes} min`;
}

async function handleHideVisibleTab(domain: string): Promise<void> {
  if (hidingTabDomain || customSiteBusy) return;
  const prevExceptions = [...(currentStatus?.allowed_exceptions ?? [])];
  const prevCustom = [...(currentStatus?.custom_blocked_sites ?? [])];
  hidingTabDomain = domain;
  renderVisibleTabsDialog();
  const reqEpoch = statusSync.beginRequest();
  try {
    const snap = await bridge.addCustomBlockedSite(domain);
    applyStatusRpc(snap, reqEpoch);
    void refreshActivity();
    const nextExceptions = snap?.allowed_exceptions ?? [];
    const nextCustom = snap?.custom_blocked_sites ?? [];
    const restoredException = prevExceptions.find((h) => !nextExceptions.includes(h));
    const addedToCustom = nextCustom.length > prevCustom.length;
    const deferred = Boolean(snap?.full_access?.active);
    if (restoredException && !addedToCustom) {
      showToast(
        deferred
          ? `Saved ${restoredException} · takes effect when you click Lock now`
          : `${restoredException} is hidden again`
      );
    } else {
      showToast(
        deferred
          ? `Saved ${domain} · takes effect when you click Lock now`
          : `Hidden ${domain} from AI · Manage in Rules`
      );
    }
  } catch (err) {
    showToast(errorMessage(err, `Could not hide ${domain}`));
  } finally {
    hidingTabDomain = '';
    renderAll();
  }
}

async function handleToggleBuiltInSite(pattern: string, allow: boolean): Promise<void> {
  if (togglingBuiltInSite || customSiteBusy) return;
  togglingBuiltInSite = pattern;
  customSiteError.hidden = true;
  renderRulesTab();
  const reqEpoch = statusSync.beginRequest();
  try {
    const snap = allow
      ? await bridge.allowBuiltInSite(pattern)
      : await bridge.protectBuiltInSite(pattern);
    applyStatusRpc(snap, reqEpoch);
    void refreshActivity();
    const deferred = !allow && Boolean(snap?.full_access?.active);
    showToast(
      allow
        ? `Allowed ${pattern} for AI`
        : deferred
          ? `Saved protection for ${pattern} · takes effect when you click Lock now`
          : `Protected ${pattern} again`
    );
  } catch (err) {
    try {
      const fresh = await bridge.getStatus();
      applyStatusRpc(fresh, reqEpoch);
      void refreshActivity();
    } catch {
      // ignore refresh error
    }
    customSiteError.textContent = errorMessage(
      err,
      allow ? `Could not allow ${pattern}` : `Could not protect ${pattern}`
    );
    customSiteError.hidden = false;
  } finally {
    togglingBuiltInSite = '';
    renderRulesTab();
  }
}

function removeException(host: string) {
  return currentStatus?.allowed_exceptions?.includes(host)
    ? changeException(host, false) : handleToggleBuiltInSite(host, false);
}

async function changeException(host: string, allow: boolean) {
  if (customSiteBusy || togglingBuiltInSite) return;
  customSiteBusy = true;
  exceptionError.hidden = true;
  customSiteError.hidden = true;
  renderRulesTab();
  const epoch = statusSync.beginRequest();
  try {
    const snap = await bridge.changeAllowedException(host, allow);
    applyStatusRpc(snap, epoch);
    if (allow) exceptionInput.value = '';
    void refreshActivity();
    showToast(allow ? 'Exact site allowed' : snap?.full_access?.active
      ? 'Exception removed · takes effect when you click Lock now'
      : 'Exception removed');
  } catch (error) {
    exceptionError.textContent = errorMessage(error, 'Could not change exception');
    exceptionError.hidden = false;
  } finally {
    customSiteBusy = false;
    renderRulesTab();
  }
}

function renderExportDialogPreview(): void {
  const custom = currentStatus?.custom_blocked_sites ?? [];
  // Never convert a scoped exception to a higher-priority YAML allow_domains rule.
  const allowed = exportFormat === 'json'
    ? exactSites(currentStatus)
    : (currentStatus?.allowed_sites ?? []).filter(h => !currentStatus?.allowed_exceptions?.includes(h));
  exportRulesCode.textContent = buildExportedRulesText(custom, allowed, exportFormat);
  exportRulesSaveBtn.textContent = `Save .${exportFormat === 'text' ? 'txt' : exportFormat}…`;
  for (const btn of exportFormatButtons) {
    const sel = btn.dataset.format === exportFormat;
    btn.classList.toggle('is-selected', sel);
    btn.setAttribute('aria-checked', String(sel));
  }
}

function resetImportConsent() {
  importConfirm.hidden = true;
  importAllow.checked = false;
  importHosts.textContent = '';
  importRulesSubmitBtn.textContent = 'Import hidden sites';
}

async function handleImportRulesSubmit(): Promise<void> {
  if (importBusy) return;
  const payload = importRulesTextarea.value;
  if (!payload.trim()) {
    importRulesResult.textContent = 'Paste domains, YAML or BrowserLeash JSON first.';
    importRulesResult.classList.add('is-error');
    importRulesResult.hidden = false;
    return;
  }
  importBusy = true;
  importRulesSubmitBtn.disabled = true;
  importRulesSubmitBtn.textContent = 'Importing…';
  importRulesResult.classList.remove('is-error');
  const reqEpoch = statusSync.beginRequest();
  try {
    const { hidden, hosts } = parseRulesImport(payload);
    if (!hosts.length && !hidden) {
      importRulesResult.textContent = 'No rules to import.';
      importRulesResult.hidden = false;
      return;
    }
    if (hosts.length && (importConfirm.hidden || !importAllow.checked || importHosts.textContent !== hosts.join(', '))) {
      importHosts.textContent = hosts.join(', ');
      importAllow.checked = false;
      importConfirm.hidden = false;
      importRulesResult.textContent = 'Review and confirm these exceptions before importing.';
      importRulesResult.hidden = false;
      return;
    }
    const res = hosts.length ? await bridge.importConfirmedRules(hidden, hosts)
      : await bridge.importCustomBlockedSites(hidden);
    resetImportConsent();
    if (res.snapshot) {
      applyStatusRpc(res.snapshot, reqEpoch);
    }
    const addedCount = res.added?.length ?? 0;
    const skippedCount = res.skipped?.length ?? 0;
    const invalidList = res.invalid ?? [];
    const deferred = Boolean((res.snapshot ?? currentStatus)?.full_access?.active);
    const lines = [
      deferred && addedCount > 0
        ? `Saved ${addedCount} site${addedCount === 1 ? '' : 's'} (takes effect after Lock now) · ${skippedCount} skipped · ${invalidList.length} invalid`
        : `Imported ${addedCount} site${addedCount === 1 ? '' : 's'} · ${skippedCount} skipped · ${invalidList.length} invalid`,
    ];
    if (res.allowed_exceptions?.length) {
      const count = res.allowed_exceptions.length;
      const hiddenSummary = addedCount ? ` · ${addedCount} hidden` : '';
      lines[0] = `Allowed ${count} exact site${count === 1 ? '' : 's'}${hiddenSummary} · ${skippedCount} skipped`;
      if (deferred) lines.push('Rules take effect after Lock now.');
    }
    for (const inv of invalidList.slice(0, 5)) {
      const prefix = inv.line ? `Line ${inv.line}` : 'Entry';
      lines.push(`${prefix} (${inv.raw}): ${inv.reason}`);
    }
    if (invalidList.length > 5) {
      lines.push(`…and ${invalidList.length - 5} more invalid entries.`);
    }
    importRulesResult.textContent = lines.join('\n');
    importRulesResult.classList.toggle('is-error', addedCount === 0 && invalidList.length > 0);
    importRulesResult.hidden = false;
    if (res.allowed_exceptions?.length) {
      void refreshActivity();
      importRulesTextarea.value = '';
    } else if (addedCount > 0) {
      void refreshActivity();
      showToast(
        deferred
          ? `Saved ${addedCount} hidden site${addedCount === 1 ? '' : 's'} · takes effect when you click Lock now`
          : `Imported ${addedCount} hidden site${addedCount === 1 ? '' : 's'}`
      );
      if (invalidList.length === 0) {
        importRulesTextarea.value = '';
      }
    }
  } catch (err) {
    importRulesResult.textContent = errorMessage(err, 'Could not import rules');
    importRulesResult.classList.add('is-error');
    importRulesResult.hidden = false;
  } finally {
    importBusy = false;
    importRulesSubmitBtn.disabled = false;
    importRulesSubmitBtn.textContent = importConfirm.hidden ? 'Import hidden sites' : 'Confirm import';
    renderRulesTab();
  }
}

async function handleConfirmFullAccess(): Promise<void> {
  if (fullAccessBusy) return;
  fullAccessBusy = true;
  fullAccessConfirmBtn.disabled = true;
  const reqEpoch = statusSync.beginRequest();
  try {
    const snap = selectedFullAccessDuration === 'until_quit'
      ? await bridge.enableFullAccessUntilQuit()
      : await bridge.enableTemporaryFullAccess(selectedFullAccessDuration);
    if (fullAccessDialog.open) {
      fullAccessDialog.close();
    }
    applyStatusRpc(snap, reqEpoch);
    void refreshActivity();
    showToast(selectedFullAccessDuration === 'until_quit' ? 'Full Access active until quit' : `Private sites allowed temporarily for ${selectedFullAccessDuration} min`);
  } catch (err) {
    showToast(errorMessage(err, 'Could not allow private sites temporarily'));
  } finally {
    fullAccessBusy = false;
    fullAccessConfirmBtn.disabled = false;
    renderAll();
  }
}

async function handleDisableFullAccess(): Promise<void> {
  if (fullAccessBusy) return;
  fullAccessBusy = true;
  renderAll();
  const reqEpoch = statusSync.beginRequest();
  try {
    const snap = await bridge.disableTemporaryFullAccess();
    applyStatusRpc(snap, reqEpoch);
    void refreshActivity();
    showToast('Full Access ended · normal rules restored');
  } catch (err) {
    showToast(errorMessage(err, 'Could not lock private sites'));
  } finally {
    fullAccessBusy = false;
    renderAll();
  }
}

async function handleCheckUpdates(): Promise<void> {
  checkUpdatesBtn.disabled = true;
  checkUpdatesBtn.textContent = 'Checking…';
  try {
    const res = await bridge.checkForUpdates();
    const view = formatUpdateView(res);
    updateMessageEl.textContent = view.message;
    releasePageURL = view.releaseURL || '';
    openReleaseBtn.hidden = !releasePageURL;
  } catch (err) {
    updateMessageEl.textContent = errorMessage(err, 'Update check failed');
  } finally {
    checkUpdatesBtn.disabled = false;
    checkUpdatesBtn.textContent = 'Check for Updates…';
  }
}

// ==================== WIRE EVENTS ====================

function wireEvents(): void {
  const handleThemeToggle = () => {
    themeController.toggle();
  };
  themeToggleBtn.addEventListener('click', handleThemeToggle);

  const activateTab = (tab: SchemeATabId) => {
    setActiveTab(tab);
    if (tab === 'activity') {
      void refreshActivity();
    } else if (tab === 'guard' && !isToolMutationInProgress()) {
      void refreshToolStatuses();
    }
  };

  for (const btn of tabButtons) {
    btn.addEventListener('click', () => {
      activateTab(btn.dataset.tab as SchemeATabId);
    });
    btn.addEventListener('keydown', (ev) => {
      const idx = tabButtons.indexOf(btn);
      let target: HTMLButtonElement | null = null;
      if (ev.key === 'ArrowRight') {
        target = tabButtons[(idx + 1) % tabButtons.length];
      } else if (ev.key === 'ArrowLeft') {
        target = tabButtons[(idx - 1 + tabButtons.length) % tabButtons.length];
      } else if (ev.key === 'Home') {
        target = tabButtons[0];
      } else if (ev.key === 'End') {
        target = tabButtons[tabButtons.length - 1];
      }
      if (target) {
        ev.preventDefault();
        activateTab(target.dataset.tab as SchemeATabId);
        target.focus();
      }
    });
  }

  activitySummaryPill.addEventListener('click', () => {
    if (activitySummaryPill.disabled) {
      return;
    }
    setActivityFilter(activityFilter === 'blocked' ? 'all' : 'blocked');
  });

  activityFilterAllBtn.addEventListener('click', () => {
    setActivityFilter('all');
  });

  activityFilterBlockedBtn.addEventListener('click', () => {
    setActivityFilter('blocked');
  });

  activityBlockedCalloutBtn.addEventListener('click', () => {
    setActivityFilter('blocked');
  });

  heroCopyDebugUrlBtn.addEventListener('click', async () => {
    const myTargetSeq = targetSelectionSeq;
    const heroView = formatDisconnectedHeroView(
      { browser: selectedBrowser, customPort: getActiveCustomPort() },
      currentDebugStatus,
      isConnectOrApprovalPending()
    );
    const urlToCopy = heroView.inspectURL;
    // Clear any prior Copied state and timer immediately before starting a retry so a
    // failed or interrupted retry can never leave "Copied" stuck after reconnect/disconnect.
    resetCopyDebugUrlState();
    const myCopySeq = copyDebugUrlSeq;
    const isCopyAttemptStillCurrent = (): boolean => {
      const latestHeroView = formatDisconnectedHeroView(
        { browser: selectedBrowser, customPort: getActiveCustomPort() },
        currentDebugStatus,
        isConnectOrApprovalPending()
      );
      return (
        myCopySeq === copyDebugUrlSeq &&
        myTargetSeq === targetSelectionSeq &&
        !currentStatus?.running &&
        latestHeroView.inspectURL === urlToCopy
      );
    };
    let copied = false;
    try {
      if (urlToCopy === 'chrome://inspect/#remote-debugging') {
        await bridge.copyBrowserSetupURL();
      } else {
        await bridge.copyText(urlToCopy);
      }
      copied = true;
    } catch {
      if (!isCopyAttemptStillCurrent()) {
        return;
      }
      try {
        if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText(urlToCopy);
          copied = true;
        }
      } catch {
        copied = false;
      }
    }
    if (!isCopyAttemptStillCurrent()) {
      return;
    }
    if (!copied) {
      resetCopyDebugUrlState();
      renderHeroCard();
      showToast(`Could not copy ${urlToCopy} automatically`);
      return;
    }
    if (copyDebugUrlTimer !== null) {
      window.clearTimeout(copyDebugUrlTimer);
      copyDebugUrlTimer = null;
    }
    copiedDebugUrl = urlToCopy;
    heroCopyDebugUrlLabel.textContent = `Copied ${urlToCopy}`;
    showToast(`Copied ${urlToCopy}`);
    copyDebugUrlTimer = window.setTimeout(() => {
      if (myCopySeq !== copyDebugUrlSeq || myTargetSeq !== targetSelectionSeq) {
        return;
      }
      copiedDebugUrl = '';
      copyDebugUrlTimer = null;
      renderHeroCard();
    }, 2000);
  });

  browserTargetSelect.addEventListener('change', () => {
    selectedBrowser = browserTargetSelect.value as BrowserTargetId;
    customPortWrap.hidden = selectedBrowser !== 'custom';
    customPortDirty = false;
    connectRequestSeq += 1;
    busy = false;
    invalidateTargetAsyncState();
    saveBrowserTarget();
    renderHeroCard();
    renderActivityTab();
    void bridge.setBrowserTarget(selectedBrowser, selectedCustomPort);
    void refreshDebugProbe();
  });

  customPortInput.addEventListener('input', () => {
    customPortDirty = true;
    invalidateTargetAsyncState();
    const parsed = parseCustomPortInput(customPortInput.value);
    if (parsed !== null) {
      selectedCustomPort = parsed;
      renderHeroCard();
      renderActivityTab();
      const expectedTargetSeq = targetSelectionSeq;
      customPortProbeTimer = window.setTimeout(() => {
        customPortProbeTimer = null;
        if (expectedTargetSeq !== targetSelectionSeq || selectedBrowser !== 'custom') {
          return;
        }
        void refreshDebugProbe();
      }, 220);
    } else {
      renderHeroCard();
      renderActivityTab();
    }
  });

  customPortInput.addEventListener('change', () => {
    clearCustomPortProbeTimer();
    const parsed = parseCustomPortInput(customPortInput.value);
    if (parsed !== null) {
      selectedCustomPort = parsed;
      customPortDirty = false;
      invalidateTargetAsyncState();
      saveBrowserTarget();
      renderHeroCard();
      renderActivityTab();
      void bridge.setBrowserTarget(selectedBrowser, selectedCustomPort);
      void refreshDebugProbe();
    } else {
      customPortDirty = true;
      invalidateTargetAsyncState();
      connectErrorText = 'Enter a valid port number between 1 and 65535.';
      connectErrorTargetSeq = targetSelectionSeq;
      renderHeroCard();
      renderActivityTab();
    }
  });

  connectBtn.addEventListener('click', () => void handleConnect());
  disconnectBtn.addEventListener('click', () => void handleDisconnect());
  pauseBtn.addEventListener('click', () => void handlePauseToggle(true));
  resumeBtn.addEventListener('click', () => void handlePauseToggle(false));
  closeAITabsBtn.addEventListener('click', async () => {
    if (busy) return;
    busy = true;
    const reqEpoch = statusSync.beginRequest();
    try {
      const res = await bridge.closeAITabs();
      applyStatusRpc(res.snapshot, reqEpoch);
      showToast(`Closed ${res.closed} AI-created tab${res.closed === 1 ? '' : 's'}`);
    } catch (err) {
      showToast(errorMessage(err, 'Could not close AI tabs'));
    } finally {
      busy = false;
      renderAll();
    }
  });

  visibleTabsTrigger.addEventListener('click', () => {
    visibleTabsFocusFeedback.hidden = true;
    if (!visibleTabsDialog.open) {
      visibleTabsDialog.showModal();
    }
    renderVisibleTabsDialog();
  });

  heroFocusBrowserBtn.addEventListener('click', () => void handleFocusBrowser());
  visibleTabsFocusBtn.addEventListener('click', () => void handleFocusBrowser());

  for (const btn of modeButtons) {
    btn.addEventListener('click', () => {
      const m = btn.dataset.mode as ProtectionMode;
      void handleSetMode(m);
    });
    btn.addEventListener('keydown', (ev) => {
      const idx = modeButtons.indexOf(btn);
      if (ev.key === 'ArrowRight') {
        ev.preventDefault();
        const next = modeButtons[(idx + 1) % modeButtons.length];
        next.focus();
        void handleSetMode(next.dataset.mode as ProtectionMode);
      } else if (ev.key === 'ArrowLeft') {
        ev.preventDefault();
        const prev = modeButtons[(idx - 1 + modeButtons.length) % modeButtons.length];
        prev.focus();
        void handleSetMode(prev.dataset.mode as ProtectionMode);
      }
    });
  }

  modeExceptionsManageBtn.addEventListener('click', () => {
    setActiveTab('rules');
  });

  const toolRequest = mustGet<HTMLAnchorElement>('tool-request');
  toolRequest.addEventListener('click', event => {
    if (window.runtime?.BrowserOpenURL) {
      event.preventDefault();
      window.runtime.BrowserOpenURL(toolRequest.href);
    }
  });
  copySetupPromptBtn.addEventListener('click', () => void handleCopySetupPrompt());

  copyExpertFlagBtn.addEventListener('click', async () => {
    const flag = expertBrowserUrlFlag.textContent || '--browserUrl http://127.0.0.1:9333';
    try {
      await bridge.copyText(flag);
      showToast('Copied browserUrl flag');
    } catch {
      selectElementText(expertBrowserUrlFlag);
      showToast('Could not copy automatically — flag selected, press Cmd/Ctrl+C');
    }
  });

  copyOtherSnippetBtn.addEventListener('click', () => void handleCopyToolConfig('other', 'MCP'));

  changeQuit.addEventListener('click', () => {
    setActiveTab('rules');
    document.getElementById('quit-card')?.scrollIntoView({ block: 'start' });
    quitOptions.find(option => option.tabIndex === 0)?.focus({ preventScroll: true });
  });
  for (const option of quitOptions) {
    option.addEventListener('click', () => void setQuitBehavior(option.dataset.quit as QuitBehavior));
    option.addEventListener('keydown', (event) => {
      if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(event.key)) return;
      event.preventDefault();
      const next = quitOptions.find(other => other !== option);
      next?.focus();
      next?.click();
    });
  }
  forceQuitBtn.addEventListener('click', async () => {
    if (restoreQuitBusy || quittingAfterRestore) return;
    forceQuitBtn.disabled = true;
    quittingAfterRestore = true;
    try {
      await bridge.forceQuit();
    } catch (err) {
      forceQuitBtn.disabled = false;
      quittingAfterRestore = false;
      restoreQuitError.textContent = errorMessage(err, 'Could not quit');
    }
  });
  toolsRestoreQuitBtn.addEventListener('click', () => openRestoreQuitDialog());
  rulesRestoreQuitBtn.addEventListener('click', () => openRestoreQuitDialog());
  const cancelQuit = async () => {
    if (restoreQuitBusy || quittingAfterRestore) return;
    try {
      if (!forceQuitBtn.hidden) await bridge.cancelQuit();
      restoreQuitDialog.close();
    } catch (err) {
      restoreQuitError.textContent = errorMessage(err, 'Could not cancel quit');
    }
  };
  restoreQuitDialog.addEventListener('cancel', event => {
    event.preventDefault();
    void cancelQuit();
  });
  restoreQuitCancelBtn.addEventListener('click', () => void cancelQuit());
  restoreQuitConfirmBtn.addEventListener('click', () => void handleConfirmRestoreAllAndQuit());

  grantsRevokeAllBtn.addEventListener('click', () => void handleRevokeGrant(''));
  customSiteForm.addEventListener('submit', (ev) => void handleAddCustomSite(ev));

  mustGet<HTMLFormElement>('exception-form').addEventListener('submit', ev => {
    ev.preventDefault();
    void changeException(exceptionInput.value, true);
  });
  importRulesTextarea.addEventListener('input', resetImportConsent);
  rulesImportOpenBtn.addEventListener('click', () => {
    resetImportConsent();
    importRulesResult.hidden = true;
    importRulesResult.classList.remove('is-error');
    if (!importRulesDialog.open) {
      importRulesDialog.showModal();
    }
    importRulesTextarea.focus();
  });
  importRulesCancelBtn.addEventListener('click', () => {
    if (importRulesDialog.open) importRulesDialog.close();
  });
  importRulesSubmitBtn.addEventListener('click', () => void handleImportRulesSubmit());
  importRulesFileBtn.addEventListener('click', async () => {
    resetImportConsent();
    if (bridge.hasNativeOpenImportFile()) {
      try {
        const content = await bridge.openImportRulesFile();
        if (content) {
          importRulesTextarea.value = content;
          importRulesResult.hidden = true;
          importRulesResult.classList.remove('is-error');
        }
      } catch (err) {
        importRulesResult.textContent = errorMessage(err, 'Could not read the selected file.');
        importRulesResult.classList.add('is-error');
        importRulesResult.hidden = false;
      }
      return;
    }
    importRulesFileInput.value = '';
    importRulesFileInput.click();
  });
  importRulesFileInput.addEventListener('change', async () => {
    const file = importRulesFileInput.files?.[0];
    if (!file) return;
    if (file.size > 1024 * 1024) {
      importRulesResult.textContent = 'Selected file exceeds the 1 MiB safety limit.';
      importRulesResult.classList.add('is-error');
      importRulesResult.hidden = false;
      return;
    }
    try {
      importRulesTextarea.value = await file.text();
      importRulesResult.hidden = true;
    } catch {
      importRulesResult.textContent = 'Could not read the selected file.';
      importRulesResult.classList.add('is-error');
      importRulesResult.hidden = false;
    }
  });

  rulesExportOpenBtn.addEventListener('click', () => {
    renderExportDialogPreview();
    if (!exportRulesDialog.open) {
      exportRulesDialog.showModal();
    }
  });
  for (const btn of exportFormatButtons) {
    btn.addEventListener('click', () => {
      exportFormat = btn.dataset.format === 'json' ? 'json' : btn.dataset.format === 'text' ? 'text' : 'yaml';
      renderExportDialogPreview();
    });
  }
  exportRulesCloseBtn.addEventListener('click', () => {
    if (exportRulesDialog.open) exportRulesDialog.close();
  });
  exportRulesCopyBtn.addEventListener('click', async () => {
    const text = exportRulesCode.textContent || '';
    try {
      await bridge.copyText(text);
      showToast('Copied shareable rules');
    } catch {
      selectElementText(exportRulesCode);
      showToast('Could not copy automatically — rules selected, press Cmd/Ctrl+C');
    }
  });
  exportRulesSaveBtn.addEventListener('click', async () => {
    const text = exportRulesCode.textContent || '';
    if (bridge.hasNativeSaveFile()) {
      try {
        const savedPath = await bridge.saveExportedRulesFile(text, exportFormat);
        if (savedPath) {
          showToast('Saved rules file');
        }
      } catch (err) {
        showToast(errorMessage(err, 'Could not save rules file'));
      }
      return;
    }
    try {
      const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
      const blobURL = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = blobURL;
      a.download = `browserleash-rules.${exportFormat === 'text' ? 'txt' : exportFormat}`;
      a.click();
      URL.revokeObjectURL(blobURL);
      showToast(`Downloaded ${a.download}`);
    } catch {
      showToast('Could not save rules file');
    }
  });

  fullAccessOpenBtn.addEventListener('click', () => {
    updateFullAccessDialogSelection(DEFAULT_FULL_ACCESS_MINUTES);
    if (!fullAccessDialog.open) {
      fullAccessDialog.showModal();
    }
  });
  for (const btn of fullAccessDurationButtons) {
    btn.addEventListener('click', () => {
      if (!fullAccessBusy) updateFullAccessDialogSelection(btn.dataset.minutes === 'until_quit' ? 'until_quit' : Number(btn.dataset.minutes) as FullAccessDuration);
    });
  }
  fullAccessCancelBtn.addEventListener('click', () => {
    if (fullAccessDialog.open) fullAccessDialog.close();
  });
  fullAccessConfirmBtn.addEventListener('click', () => void handleConfirmFullAccess());
  fullAccessEndBtn.addEventListener('click', () => void handleDisableFullAccess());
  rulesFullAccessEndBtn.addEventListener('click', () => void handleDisableFullAccess());

  copyProxyUrlBtn.addEventListener('click', async () => {
    const url = (rulesProxyUrlEl.textContent || 'http://127.0.0.1:9333').trim();
    try {
      await bridge.copyProxyURL(url);
      copyProxyUrlBtn.textContent = 'Copied ✓';
      if (copyProxyTimer !== null) {
        window.clearTimeout(copyProxyTimer);
      }
      copyProxyTimer = window.setTimeout(() => {
        copyProxyUrlBtn.textContent = 'Copy';
        copyProxyTimer = null;
      }, 1800);
      showToast(`Copied ${url}`);
    } catch {
      selectElementText(rulesProxyUrlEl);
      showToast('Could not copy automatically — URL selected, press Cmd/Ctrl+C');
    }
  });

  checkUpdatesBtn.addEventListener('click', () => void handleCheckUpdates());
  openReleaseBtn.addEventListener('click', () => {
    if (releasePageURL) {
      void bridge.openReleasesPage(releasePageURL);
    }
  });

  // Refresh manual MCP config detection (e.g. ~/.gemini/settings.json edited externally) on focus/visibility.
  window.addEventListener('focus', () => {
    if (!isToolMutationInProgress()) {
      void refreshToolStatuses();
    }
  });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && !isToolMutationInProgress()) {
      void refreshToolStatuses();
    }
  });
}

async function bootstrap(): Promise<void> {
  const initialTheme = themeController.getTheme();
  syncThemeToggleUI(initialTheme);
  void bridge.setWindowTheme(initialTheme);

  wireEvents();
  renderAll();

  bridge.onStatus((snap) => {
    applyStatusEvent(snap);
    void refreshActivity();
  });

  bridge.onRestoreFailed((res) => {
    showRestoreFailureDialog(res);
  });

  const initEpoch = statusSync.beginRequest();
  try {
    const [status, ver] = await Promise.all([
      bridge.getStatus(),
      bridge.getVersion().catch(() => ''),
    ]);
    if (ver) {
      appVersionEl.textContent = `BrowserLeash ${ver}`;
    }
    applyStatusRpc(status, initEpoch);
  } catch {
    // Allow frontend to render cleanly in standalone Vite preview/tests before runtime mounts.
  }

  void refreshToolStatuses();
  void refreshActivity();
  void refreshDebugProbe();

  // Keep live countdown ticks smooth every 1s (approval & Temporary Full Access)
  window.setInterval(() => {
    if (currentStatus?.full_access?.active || (currentStatus?.pending_approvals?.length ?? 0) > 0) {
      renderContextualBanners();
      if (activeTab === 'rules' && currentStatus?.full_access?.active) {
        renderRulesTab();
      }
    }
  }, 1000);

  // Prompt-free Chrome debug probe every 3s while idle/disconnected (never while connecting or awaiting approval)
  debugProbeTimer = window.setInterval(() => {
    if (!currentStatus?.running && !isConnectOrApprovalPending()) {
      void refreshDebugProbe();
    }
  }, 3000);
  void debugProbeTimer;

  // Lightweight periodic refresh of local MCP tool configs while window is visible so external edits
  // (e.g. removing BrowserLeash from ~/.gemini/settings.json on the same port) sync Guard state promptly.
  toolStatusPollTimer = window.setInterval(() => {
    if (document.visibilityState !== 'hidden') {
      void refreshToolStatuses({ periodic: true });
    }
  }, 5000);
  void toolStatusPollTimer;
}

void bootstrap();
