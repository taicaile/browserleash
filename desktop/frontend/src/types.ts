export type ControllerMode = 'stopped' | 'starting' | 'running' | 'external_cli';

export type BrowserTargetId = 'auto' | 'chrome' | 'brave' | 'edge' | 'arc' | 'custom';

export interface BrowserTargetSelection {
  browser: BrowserTargetId;
  customPort: number;
}

export type QuitBehavior = 'restore_on_quit' | 'keep_protected';
export type ProtectionMode = 'look_only' | 'ask_risky' | 'safe_assist';

export type ApprovalDecision = 'allow_once' | 'allow_site_15m' | 'deny';

export interface PendingApproval {
  id: string;
  origin?: string;
  domain: string;
  action_summary: string;
  method: string;
  category: string;
  created_at: string;
  expires_at: string;
  can_grant_site: boolean;
  dry_run?: boolean;
}

export interface SiteGrant {
  origin?: string;
  domain: string;
  granted_at: string;
  expires_at: string;
}

export interface CloseAITabsResult {
  closed: number;
  remaining: number;
  snapshot: StatusSnapshot;
}

export interface VisibleTabSummary {
  host: string;
  title: string;
}

export interface FocusBrowserResult {
  focused: boolean;
  host?: string;
  title?: string;
  message: string;
}

// Tool IDs are defined by the embedded catalog. Only auto_file IDs can write configs.
export type AIToolId = string;

export interface AutoAllowState {
  supported: boolean;
  active: boolean;
  mode: 'manual_only' | 'timed_active';
  preset?: string;
  remaining_seconds: number;
  countdown?: string;
  last_stop_reason?: string;
  accessibility_granted: boolean;
  platform_note?: string;
}

export interface FullAccessState {
  until_quit?: boolean;
  active: boolean;
  expires_at?: string;
  remaining_seconds: number;
  duration_minutes?: number;
  previous_mode?: ProtectionMode | string;
}

export interface BuiltInRuleCategory {
  id: string;
  label: string;
  domains: string[];
}

export interface ImportInvalidItem {
  line?: number;
  raw: string;
  reason: string;
}

export interface ImportBlockedSitesResult {
  allowed_exceptions?: string[];
  added: string[];
  skipped: string[];
  invalid: ImportInvalidItem[];
  snapshot: StatusSnapshot;
}

export interface StatusSnapshot {
  snapshot_seq?: number;
  instance_id?: string;
  decision_instance_binding?: boolean;
  version: string;
  mode: ControllerMode;
  status_label: string;
  managed_by_cli: boolean;
  running: boolean;
  upstream_connected: boolean;
  browser: string;
  connected_browser?: string;
  connected_port?: number;
  connected_profile?: string;
  listen_addr: string;
  proxy_url: string;
  require_token: boolean;
  has_custom_policy: boolean;
  policy_warning?: string;
  mode_save_warning?: string;
  blocked_sites: string[];
  builtin_blocked_sites?: string[];
  builtin_defaults_disabled?: boolean;
  builtin_rule_categories?: BuiltInRuleCategory[];
  custom_blocked_sites?: string[];
  blocked_sites_count: number;
  blocked_sites_unknown?: boolean;
  blocked_sites_editable?: boolean;
  blocked_sites_edit_note?: string;
  allowed_sites?: string[];
  allowed_exceptions?: string[];
  blocked_event_count: number;
  locked: boolean;
  lock_generation: number;
  quit_behavior?: QuitBehavior;
  protection_mode?: ProtectionMode;
  readonly: boolean;
  active_clients: number;
  external_ai_requests?: number;
  active_sessions: number;
  known_targets: number;
  visible_tabs?: number | null;
  hidden_tabs?: number | null;
  visible_tabs_list?: VisibleTabSummary[];
  visible_tabs_available?: boolean;
  ai_tabs_count?: number;
  pending_approvals?: PendingApproval[];
  site_grants?: SiteGrant[];
  audit_count: number;
  needs_browser_setup: boolean;
  user_message?: string;
  auto_allow: AutoAllowState;
  full_access?: FullAccessState;
}

export type ActivityFilter = 'all' | 'blocked';

export interface ActivityItem {
  timestamp: string;
  badge: 'Allowed' | 'Blocked' | 'Protected' | 'Still allowed' | 'Partial' | 'Saved' | string;
  badge_kind: 'allowed' | 'blocked' | 'protected' | 'warning' | 'neutral' | string;
  action: string;
  domain?: string;
  detail?: string;
  source?: string;
  is_self_test?: boolean;
}

export interface ToolConfigPreset {
  tool: AIToolId;
  label: string;
  config: string;
  paste_hint: string;
  config_path?: string;
  next_step?: string;
}

export type ToolConfigState =
  | 'configured'
  | 'needs_update'
  | 'not_configured'
  | 'invalid_config'
  | 'manual_only';

export interface ToolStatus {
  managed_by_browserleash?: boolean;
  tool: AIToolId;
  label: string;
  state: ToolConfigState;
  installed?: boolean;
  install_source?: string;
  icon_png?: string;
  auto_connect_supported: boolean;
  config_path: string;
  detected_url?: string;
  detail?: string;
  restart_hint?: string;
}

export interface ToolStatusesSnapshot {
  listen_addr: string;
  proxy_url: string;
  require_token: boolean;
  active_clients: number;
  configured_count: number;
  detected_count?: number;
  tools: ToolStatus[];
}

export interface AutoConnectResult {
  tool: AIToolId;
  label: string;
  config_path: string;
  backup_created: boolean;
  backup_path?: string;
  message: string;
  statuses: ToolStatusesSnapshot;
}

export interface DisconnectToolResult {
  tool: AIToolId;
  label: string;
  config_path: string;
  already_disconnected?: boolean;
  restored_previous?: boolean;
  removed_entry?: boolean;
  message: string;
  statuses: ToolStatusesSnapshot;
}

export interface RestoreAllToolsResult {
  native_quit_pending?: boolean;
  restored: string[];
  skipped?: string[];
  failed?: Record<string, string>;
  message: string;
  statuses: ToolStatusesSnapshot;
}

export interface TestGuardResult {
  instance_id?: string;
  mode: ProtectionMode | string;
  allowed_check: boolean;
  blocked_check: boolean;
  approval_id?: string;
  message: string;
  snapshot: StatusSnapshot;
}

export interface ShieldSelfTestResult {
  instance_id?: string;
  mode: ProtectionMode | string;
  allowed_check: boolean;
  blocked_check: boolean;
  visible_target_count: number;
  blocked_method: string;
  deny_reason?: string;
  duration_ms: number;
  message: string;
  snapshot: StatusSnapshot;
}

export interface MCPConfigSnippet {
  browser_url: string;
  json: string;
  claude_cli_command: string;
}

export type UpdateStatus = 'up_to_date' | 'update_available' | 'no_releases' | 'error';

export type ChromeDebuggingState = 'ready' | 'debugging_off' | 'chrome_not_running';

export interface ChromeDebuggingStatus {
  state: ChromeDebuggingState;
  port?: number;
  browser?: string;
  profile_name?: string;
  source?: string;
}

export interface UpdateCheckResult {
  status: UpdateStatus;
  current_version: string;
  latest_version?: string;
  release_url?: string;
  message: string;
}
