export type SecurityMode = 'rule_based' | 'auto_approve'
export type RuleAction = 'allow' | 'ask' | 'deny'
export type CommandMatchMode = 'exact_argv' | 'prefix_argv'
export type ApprovalDecision = 'reject' | 'allow_once' | 'allow_session' | 'allow_permanent'

export const ALL_SCOPES = [
  'tools:read',
  'tools:write',
  'tools:exec',
  'tools:network',
  'memory:read',
  'memory:write',
] as const

export interface AppConfig {
  listen_host: string
  listen_port: number
  public_base_url: string | null
  trust_forwarded_host: boolean
  allowed_paths: string[]
  default_working_dir: string | null
  security_mode: SecurityMode
  kill_switch_active: boolean
  passphrase_channel_enabled: boolean
  passphrase_hash: string | null
  approval_timeout_secs: number
  max_background_processes: number
}

export interface PassphraseGuardStatus {
  failed_attempts: number
  locked: boolean
  next_retry_at: string | null
}

export interface AppSnapshot {
  config: AppConfig
  rules_count: number
  data_dir: string
  mcp_running: boolean
  integrity_warning: string | null
  passphrase_guard: PassphraseGuardStatus
  pending_oauth_count: number
  pending_tool_count: number
  running_process_count: number
}

export interface PermissionRule {
  id: string
  description: string
  tool: string
  path_glob: string | null
  command_pattern: string[] | null
  command_match_mode: CommandMatchMode | null
  action: RuleAction
  enabled: boolean
}

export interface RulesConfig {
  sensitive_path_blacklist: string[]
  sensitive_path_exceptions: string[]
  protected_write_paths: string[]
  dangerous_command_patterns: string[]
  rules: PermissionRule[]
}

export interface BearerTokenRecord {
  id: string
  name: string
  token_prefix: string
  scopes: string[]
  created_at: string
  last_used_at: string | null
  revoked: boolean
}

export interface CreatedBearerToken {
  record: BearerTokenRecord
  raw_token: string
}

export interface OAuthClientRecord {
  client_id: string
  client_name: string
  redirect_uris: string[]
  created_at: string
  last_used_at: string | null
}

export interface PendingOAuthApproval {
  approval_id: string
  client_id: string
  client_name: string
  redirect_uri: string
  redirect_host: string
  is_known_host: boolean
  requested_scopes: string[]
  resource: string
  created_at: string
  expires_at: string
}

export interface PendingToolApproval {
  approval_id: string
  tool_name: string
  actor_type: string
  actor_id: string
  session_id: string | null
  summary: string
  sanitized_args: string
  reason: string
  allow_session_grant: boolean
  allow_permanent_grant: boolean
  created_at: string
  expires_at: string
}

export interface BackgroundProcessInfo {
  process_id: string
  label: string
  command: string
  cwd: string
  running: boolean
  exit_code: number | null
  started_at: string
  pid: number | null
}

export interface ProcessLogLine {
  seq: number
  stream: 'stdout' | 'stderr' | string
  text: string
}

export interface ProcessLogsResult {
  info: BackgroundProcessInfo
  lines: ProcessLogLine[]
  last_seq: number
}

export interface MemoryMeta {
  name: string
  title: string
  tags: string[]
  source: 'user' | 'agent' | string
  updated_at: string
  preview: string
}

export interface MemoryDocument {
  meta: MemoryMeta
  content: string
}

export interface AuditLogEntry {
  id: number
  timestamp: string
  actor_type: string
  actor_id: string
  session_id: string | null
  tool_name: string
  sanitized_args: string
  decision: string
  status: string
  duration_ms: number | null
}
