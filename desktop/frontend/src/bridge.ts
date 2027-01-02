import type {
  ActivityItem,
  AIToolId,
  ApprovalDecision,
  AutoConnectResult,
  BrowserTargetId,
  ChromeDebuggingStatus,
  CloseAITabsResult,
  DisconnectToolResult,
  FocusBrowserResult,
  ImportBlockedSitesResult,
  ProtectionMode,
  QuitBehavior,
  RestoreAllToolsResult,
  ShieldSelfTestResult,
  StatusSnapshot,
  TestGuardResult,
  ToolConfigPreset,
  ToolStatusesSnapshot,
  UpdateCheckResult,
} from './types';

interface WailsAppBindings {
  GetStatus(): Promise<StatusSnapshot>;
  ConnectBrowser(): Promise<StatusSnapshot>;
  ConnectWithTarget?(browser: BrowserTargetId, customPort: number): Promise<StatusSnapshot>;
  SetBrowserTarget?(browser: BrowserTargetId, customPort: number): Promise<{ browser: string; custom_port?: number }>;
  GetBrowserTarget?(): Promise<{ browser: string; custom_port?: number }>;
  DisconnectBrowser(): Promise<StatusSnapshot>;
  PauseAllAI(): Promise<StatusSnapshot>;
  ResumeGuard(): Promise<StatusSnapshot>;
  CancelQuit(): Promise<void>;
  RetryQuit(): Promise<RestoreAllToolsResult>;
  ForceQuit(): Promise<void>;
  SetQuitBehavior(behavior: QuitBehavior): Promise<StatusSnapshot>;
  SetProtectionMode(mode: ProtectionMode): Promise<StatusSnapshot>;
  EnableFullAccessUntilQuit(): Promise<StatusSnapshot>;
  ChangeAllowedException(host: string, allow: boolean): Promise<StatusSnapshot>;
  ImportConfirmedRules(hidden: string, hosts: string[]): Promise<ImportBlockedSitesResult>;
  EnableTemporaryFullAccess?(minutes: number): Promise<StatusSnapshot>;
  DisableTemporaryFullAccess?(): Promise<StatusSnapshot>;
  DecideApproval(id: string, decision: ApprovalDecision, expectedInstanceId?: string): Promise<StatusSnapshot>;
  ClearSiteGrants(domain: string): Promise<StatusSnapshot>;
  CloseAITabs(): Promise<CloseAITabsResult>;
  FocusConnectedBrowser?(): Promise<FocusBrowserResult>;
  GetToolConfig(tool: AIToolId): Promise<ToolConfigPreset>;
  CopyToolConfig(tool: AIToolId): Promise<ToolConfigPreset>;
  GetToolStatuses?(): Promise<ToolStatusesSnapshot>;
  AutoConnectTool?(tool: AIToolId): Promise<AutoConnectResult>;
  DisconnectTool?(tool: AIToolId): Promise<DisconnectToolResult>;
  RestoreAllTools?(): Promise<RestoreAllToolsResult>;
  RestoreAllToolsAndQuit?(): Promise<RestoreAllToolsResult>;
  TestGuard?(): Promise<TestGuardResult>;
  RunShieldSelfTest?(): Promise<ShieldSelfTestResult>;
  GetBlockedSites(): Promise<string[]>;
  AddCustomBlockedSite?(pattern: string): Promise<StatusSnapshot>;
  RemoveCustomBlockedSite?(pattern: string): Promise<StatusSnapshot>;
  AllowBuiltInSite?(pattern: string): Promise<StatusSnapshot>;
  ProtectBuiltInSite?(pattern: string): Promise<StatusSnapshot>;
  ImportCustomBlockedSites?(rawPayload: string): Promise<ImportBlockedSitesResult>;
  OpenImportRulesFile?(): Promise<string>;
  CopyText?(text: string): Promise<void>;
  SaveExportedRulesFile?(content: string, format: 'yaml' | 'text' | 'json'): Promise<string>;
  GetRecentActivity(limit: number): Promise<ActivityItem[]>;
  GetBlockedActivity?(limit: number): Promise<ActivityItem[]>;
  CopyBrowserSetupURL(): Promise<string>;
  CopyVerifyPrompt?(): Promise<string>;
  CopyProxyURL?(): Promise<string>;
  CheckChromeDebuggingStatus?(): Promise<ChromeDebuggingStatus>;
  ProbeChromeDebugging?(browser: BrowserTargetId, customPort: number): Promise<ChromeDebuggingStatus>;
  GetVersion(): Promise<string>;
  CheckForUpdates(): Promise<UpdateCheckResult>;
  OpenReleasesPage(url: string): Promise<boolean>;
  SetWindowTheme?(theme: 'light' | 'dark'): Promise<void>;
}

interface WailsRuntime {
  BrowserOpenURL?(url: string): void;
  EventsOn(eventName: string, callback: (...data: unknown[]) => void): () => void;
}

declare global {
  interface Window {
    go?: {
      main?: {
        App?: WailsAppBindings;
      };
    };
    runtime?: WailsRuntime;
  }
}

function getApp(): WailsAppBindings {
  const app = window.go?.main?.App;
  if (!app) {
    throw new Error('BrowserLeash desktop runtime is not ready.');
  }
  return app;
}

export const bridge = {
  getStatus: () => getApp().GetStatus(),
  supportsTargetSelection: (): boolean => {
    const app = window.go?.main?.App;
    if (!app) {
      return true;
    }
    return (
      typeof app.ConnectWithTarget === 'function' &&
      typeof app.ProbeChromeDebugging === 'function'
    );
  },
  connectBrowser: () => getApp().ConnectBrowser(),
  connectWithTarget: (browser: BrowserTargetId, customPort = 0): Promise<StatusSnapshot> => {
    const app = getApp();
    if (typeof app.ConnectWithTarget === 'function') {
      return app.ConnectWithTarget(browser, customPort);
    }
    if (browser === 'auto') {
      return app.ConnectBrowser();
    }
    return Promise.reject(
      new Error('Explicit browser or custom port selection is unavailable in this runtime. Switch Target to Auto-detect.')
    );
  },
  setBrowserTarget: (browser: BrowserTargetId, customPort = 0): Promise<void> => {
    const app = window.go?.main?.App;
    if (app && typeof app.SetBrowserTarget === 'function') {
      return app.SetBrowserTarget(browser, customPort).then(() => {});
    }
    return Promise.resolve();
  },
  disconnectBrowser: () => getApp().DisconnectBrowser(),
  pauseAllAI: () => getApp().PauseAllAI(),
  resumeGuard: () => getApp().ResumeGuard(),
  cancelQuit: () => getApp().CancelQuit(),
  retryQuit: () => getApp().RetryQuit(),
  forceQuit: () => getApp().ForceQuit(),
  setQuitBehavior: (behavior: QuitBehavior) => getApp().SetQuitBehavior(behavior),
  setProtectionMode: (mode: ProtectionMode) => getApp().SetProtectionMode(mode),
  supportsTemporaryFullAccess: (): boolean => {
    const app = window.go?.main?.App;
    if (!app) {
      return true;
    }
    return (
      typeof app.EnableTemporaryFullAccess === 'function' &&
      typeof app.DisableTemporaryFullAccess === 'function'
    );
  },
  changeAllowedException: (host: string, allow: boolean) => getApp().ChangeAllowedException(host, allow),
  importConfirmedRules: (hidden: string, hosts: string[]) => getApp().ImportConfirmedRules(hidden, hosts),
  enableFullAccessUntilQuit: () => getApp().EnableFullAccessUntilQuit(),
  enableTemporaryFullAccess: (minutes: number): Promise<StatusSnapshot> => {
    const app = getApp();
    if (typeof app.EnableTemporaryFullAccess !== 'function') {
      return Promise.reject(new Error('Temporary full access is unavailable in this runtime.'));
    }
    return app.EnableTemporaryFullAccess(minutes);
  },
  disableTemporaryFullAccess: (): Promise<StatusSnapshot> => {
    const app = getApp();
    if (typeof app.DisableTemporaryFullAccess !== 'function') {
      return Promise.reject(new Error('Temporary full access is unavailable in this runtime.'));
    }
    return app.DisableTemporaryFullAccess();
  },
  decideApproval: (id: string, decision: ApprovalDecision, expectedInstanceId = '') =>
    getApp().DecideApproval(id, decision, expectedInstanceId),
  clearSiteGrants: (domain = '') => getApp().ClearSiteGrants(domain),
  closeAITabs: () => getApp().CloseAITabs(),
  supportsFocusConnectedBrowser: (): boolean => {
    const app = window.go?.main?.App;
    if (!app) {
      return true;
    }
    return typeof app.FocusConnectedBrowser === 'function';
  },
  focusConnectedBrowser: (): Promise<FocusBrowserResult> => {
    const app = getApp();
    if (typeof app.FocusConnectedBrowser !== 'function') {
      return Promise.reject(new Error('Show window is unavailable in this runtime.'));
    }
    return app.FocusConnectedBrowser();
  },
  getToolConfig: (tool: AIToolId) => getApp().GetToolConfig(tool),
  copyToolConfig: (tool: AIToolId) => getApp().CopyToolConfig(tool),
  getToolStatuses: (): Promise<ToolStatusesSnapshot | null> => {
    const app = getApp();
    return typeof app.GetToolStatuses === 'function' ? app.GetToolStatuses() : Promise.resolve(null);
  },
  autoConnectTool: (tool: AIToolId): Promise<AutoConnectResult> => {
    const app = getApp();
    if (typeof app.AutoConnectTool !== 'function') {
      return Promise.reject(new Error('1-click auto-connect is unavailable in this runtime.'));
    }
    return app.AutoConnectTool(tool);
  },
  supportsDisconnectTool: (): boolean => {
    const app = window.go?.main?.App;
    if (!app) {
      return true;
    }
    return typeof app.DisconnectTool === 'function';
  },
  disconnectTool: (tool: AIToolId): Promise<DisconnectToolResult> => {
    const app = getApp();
    if (typeof app.DisconnectTool !== 'function') {
      return Promise.reject(new Error('1-click disconnect is unavailable in this runtime.'));
    }
    return app.DisconnectTool(tool);
  },
  supportsRestoreAllToolsAndQuit: (): boolean => {
    const app = window.go?.main?.App;
    if (!app) {
      return true;
    }
    return typeof app.RestoreAllToolsAndQuit === 'function';
  },
  restoreAllTools: (): Promise<RestoreAllToolsResult> => {
    const app = getApp();
    if (typeof app.RestoreAllTools !== 'function') {
      return Promise.reject(new Error('Restore all tools is unavailable in this runtime.'));
    }
    return app.RestoreAllTools();
  },
  restoreAllToolsAndQuit: (): Promise<RestoreAllToolsResult> => {
    const app = getApp();
    if (typeof app.RestoreAllToolsAndQuit !== 'function') {
      return Promise.reject(new Error('Restore all tools and quit is unavailable in this runtime.'));
    }
    return app.RestoreAllToolsAndQuit();
  },
  testGuard: (): Promise<TestGuardResult> => {
    const app = getApp();
    if (typeof app.TestGuard !== 'function') {
      return Promise.reject(new Error('Guard self-test is unavailable in this runtime.'));
    }
    return app.TestGuard();
  },
  supportsRunShieldSelfTest: (): boolean => {
    const app = window.go?.main?.App;
    if (!app) {
      return true;
    }
    return typeof app.RunShieldSelfTest === 'function';
  },
  runShieldSelfTest: (): Promise<ShieldSelfTestResult> => {
    const app = getApp();
    if (typeof app.RunShieldSelfTest !== 'function') {
      return Promise.reject(new Error('Shield self-test is unavailable in this runtime.'));
    }
    return app.RunShieldSelfTest();
  },
  getBlockedSites: () => getApp().GetBlockedSites(),
  supportsBlockedSiteEditing: (): boolean => {
    const app = window.go?.main?.App;
    if (!app) {
      return true;
    }
    return (
      typeof app.AddCustomBlockedSite === 'function' &&
      typeof app.RemoveCustomBlockedSite === 'function'
    );
  },
  addCustomBlockedSite: (pattern: string): Promise<StatusSnapshot> => {
    const app = getApp();
    if (typeof app.AddCustomBlockedSite !== 'function') {
      return Promise.reject(new Error('Editing blocked sites is unavailable in this runtime.'));
    }
    return app.AddCustomBlockedSite(pattern);
  },
  removeCustomBlockedSite: (pattern: string): Promise<StatusSnapshot> => {
    const app = getApp();
    if (typeof app.RemoveCustomBlockedSite !== 'function') {
      return Promise.reject(new Error('Editing blocked sites is unavailable in this runtime.'));
    }
    return app.RemoveCustomBlockedSite(pattern);
  },
  supportsBuiltInSiteToggle: (): boolean => {
    const app = window.go?.main?.App;
    if (!app) {
      return true;
    }
    return (
      typeof app.AllowBuiltInSite === 'function' &&
      typeof app.ProtectBuiltInSite === 'function'
    );
  },
  allowBuiltInSite: (pattern: string): Promise<StatusSnapshot> => {
    const app = getApp();
    if (typeof app.AllowBuiltInSite !== 'function') {
      return Promise.reject(new Error('Allowing built-in sites is unavailable in this runtime.'));
    }
    return app.AllowBuiltInSite(pattern);
  },
  protectBuiltInSite: (pattern: string): Promise<StatusSnapshot> => {
    const app = getApp();
    if (typeof app.ProtectBuiltInSite !== 'function') {
      return Promise.reject(new Error('Re-protecting built-in sites is unavailable in this runtime.'));
    }
    return app.ProtectBuiltInSite(pattern);
  },
  supportsImportCustomSites: (): boolean => {
    const app = window.go?.main?.App;
    if (!app) {
      return true;
    }
    return typeof app.ImportCustomBlockedSites === 'function';
  },
  importCustomBlockedSites: (rawPayload: string): Promise<ImportBlockedSitesResult> => {
    const app = getApp();
    if (typeof app.ImportCustomBlockedSites !== 'function') {
      return Promise.reject(new Error('Importing custom rules is unavailable in this runtime.'));
    }
    return app.ImportCustomBlockedSites(rawPayload);
  },
  hasNativeOpenImportFile: (): boolean => {
    const app = window.go?.main?.App;
    return Boolean(app && typeof app.OpenImportRulesFile === 'function');
  },
  openImportRulesFile: (): Promise<string> => {
    const app = getApp();
    if (typeof app.OpenImportRulesFile !== 'function') {
      return Promise.reject(new Error('Native file import dialog is unavailable in this runtime.'));
    }
    return app.OpenImportRulesFile();
  },
  copyText: async (text: string): Promise<void> => {
    const app = window.go?.main?.App;
    if (app && typeof app.CopyText === 'function') {
      await app.CopyText(text);
      return;
    }
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
    throw new Error('Clipboard is unavailable in this environment.');
  },
  hasNativeSaveFile: (): boolean => {
    const app = window.go?.main?.App;
    return Boolean(app && typeof app.SaveExportedRulesFile === 'function');
  },
  saveExportedRulesFile: (content: string, format: 'yaml' | 'text' | 'json'): Promise<string> => {
    const app = window.go?.main?.App;
    if (app && typeof app.SaveExportedRulesFile === 'function') {
      return app.SaveExportedRulesFile(content, format);
    }
    return Promise.reject(new Error('Native save dialog is unavailable in this runtime.'));
  },
  getRecentActivity: (limit = 25) => getApp().GetRecentActivity(limit),
  getBlockedActivity: (limit = 100): Promise<ActivityItem[] | null> => {
    const app = getApp();
    if (typeof app.GetBlockedActivity === 'function') {
      return app.GetBlockedActivity(limit);
    }
    return Promise.resolve(null);
  },
  copyBrowserSetupURL: () => getApp().CopyBrowserSetupURL(),
  copyVerifyPrompt: (): Promise<string> => {
    const app = window.go?.main?.App;
    if (app && typeof app.CopyVerifyPrompt === 'function') {
      return app.CopyVerifyPrompt();
    }
    return Promise.reject(new Error('Copy verify prompt is unavailable in this runtime.'));
  },
  copyProxyURL: (fallbackURL = 'http://127.0.0.1:9333'): Promise<string> => {
    const app = window.go?.main?.App;
    if (app && typeof app.CopyProxyURL === 'function') {
      return app.CopyProxyURL();
    }
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      return navigator.clipboard.writeText(fallbackURL).then(() => fallbackURL);
    }
    return Promise.reject(new Error('Clipboard is unavailable in this environment.'));
  },
  checkChromeDebuggingStatus: (): Promise<ChromeDebuggingStatus | null> => {
    const app = window.go?.main?.App;
    if (app && typeof app.CheckChromeDebuggingStatus === 'function') {
      return app.CheckChromeDebuggingStatus();
    }
    return Promise.resolve(null);
  },
  probeChromeDebugging: (
    browser: BrowserTargetId,
    customPort = 0
  ): Promise<ChromeDebuggingStatus | null> => {
    const app = window.go?.main?.App;
    if (app && typeof app.ProbeChromeDebugging === 'function') {
      return app.ProbeChromeDebugging(browser, customPort);
    }
    if (browser === 'auto' && app && typeof app.CheckChromeDebuggingStatus === 'function') {
      return app.CheckChromeDebuggingStatus();
    }
    return Promise.resolve(null);
  },
  getVersion: () => {
    const app = getApp();
    return typeof app.GetVersion === 'function' ? app.GetVersion() : Promise.resolve('');
  },
  checkForUpdates: () => getApp().CheckForUpdates(),
  openReleasesPage: (url: string) => getApp().OpenReleasesPage(url),
  setWindowTheme: (theme: 'light' | 'dark') => {
    const app = window.go?.main?.App;
    if (app && typeof app.SetWindowTheme === 'function') {
      return app.SetWindowTheme(theme);
    }
    return Promise.resolve();
  },
  onStatus: (handler: (snap: StatusSnapshot) => void): (() => void) => {
    if (!window.runtime?.EventsOn) {
      return () => {};
    }
    return window.runtime.EventsOn('browserleash:status', (payload) => {
      if (payload && typeof payload === 'object') {
        handler(payload as StatusSnapshot);
      }
    });
  },
  onRestoreFailed: (handler: (res: RestoreAllToolsResult) => void): (() => void) => {
    if (!window.runtime?.EventsOn) {
      return () => {};
    }
    return window.runtime.EventsOn('browserleash:restore-failed', (payload) => {
      if (payload && typeof payload === 'object') {
        handler(payload as RestoreAllToolsResult);
      }
    });
  },
};
