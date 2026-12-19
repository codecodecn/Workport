import { onMounted, onUnmounted, ref } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import type {
  AppSnapshot,
  ApprovalDecision,
  AuditLogEntry,
  BackgroundProcessInfo,
  BearerTokenRecord,
  CreatedBearerToken,
  MemoryDocument,
  MemoryMeta,
  OAuthClientRecord,
  PendingOAuthApproval,
  PendingToolApproval,
  ProcessLogsResult,
  RulesConfig,
  SecurityMode,
} from '../types/workport'

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

const FALLBACK_SNAPSHOT: AppSnapshot = {
  config: {
    listen_host: '127.0.0.1',
    listen_port: 18765,
    public_base_url: null,
    trust_forwarded_host: false,
    allowed_paths: [],
    default_working_dir: null,
    security_mode: 'rule_based',
    kill_switch_active: false,
    oauth_pairing_enabled: true,
    auto_start_server: false,
    approval_timeout_secs: 60,
    max_background_processes: 10,
  },
  rules_count: 5,
  data_dir: '~/.workport',
  mcp_running: false,
  autostart_enabled: false,
  integrity_warning: null,
  pending_oauth_count: 0,
  pending_tool_count: 0,
  running_process_count: 0,
}

const FALLBACK_RULES: RulesConfig = {
  sensitive_path_blacklist: ['**/.env', '**/.env.*', '~/.ssh/**'],
  sensitive_path_exceptions: ['**/*.example', '**/*.sample', '**/*.template'],
  protected_write_paths: ['**/.git/**', '~/.zshrc', '**/package.json'],
  dangerous_command_patterns: ['rm -rf /', 'sudo', 'mkfs', 'dd if='],
  rules: [],
}

export function useWorkport() {
  const snapshot = ref<AppSnapshot>(structuredClone(FALLBACK_SNAPSHOT))
  const rulesConfig = ref<RulesConfig>(structuredClone(FALLBACK_RULES))
  const bearerTokens = ref<BearerTokenRecord[]>([])
  const oauthClients = ref<OAuthClientRecord[]>([])
  const pendingOAuthApprovals = ref<PendingOAuthApproval[]>([])
  const pendingToolApprovals = ref<PendingToolApproval[]>([])
  const bgProcesses = ref<BackgroundProcessInfo[]>([])
  const memories = ref<MemoryMeta[]>([])
  const auditLogs = ref<AuditLogEntry[]>([])
  const auditHasMore = ref(false)
  const AUDIT_PAGE_SIZE = 50
  const loading = ref(true)
  const errorMessage = ref<string | null>(null)
  const inTauri = isTauriRuntime()

  let unlistenState: UnlistenFn | null = null
  let unlistenOAuth: UnlistenFn | null = null
  let unlistenOAuthResolved: UnlistenFn | null = null
  let unlistenTool: UnlistenFn | null = null

  async function refreshAll() {
    if (!inTauri) {
      loading.value = false
      return
    }
    try {
      const [snap, rules, tokens, clients, pOAuth, pTools, procs, mems, logs] = await Promise.all([
        invoke<AppSnapshot>('get_app_snapshot'),
        invoke<RulesConfig>('get_rules_config'),
        invoke<BearerTokenRecord[]>('list_bearer_tokens'),
        invoke<OAuthClientRecord[]>('list_oauth_clients'),
        invoke<PendingOAuthApproval[]>('list_pending_oauth_approvals'),
        invoke<PendingToolApproval[]>('list_pending_tool_approvals'),
        invoke<BackgroundProcessInfo[]>('list_bg_processes'),
        invoke<MemoryMeta[]>('list_memories'),
        invoke<AuditLogEntry[]>('list_recent_audit_logs', { limit: AUDIT_PAGE_SIZE }),
      ])
      snapshot.value = snap
      rulesConfig.value = rules
      bearerTokens.value = tokens
      oauthClients.value = clients
      pendingOAuthApprovals.value = pOAuth
      pendingToolApprovals.value = pTools
      bgProcesses.value = procs
      memories.value = mems
      auditLogs.value = logs
      auditHasMore.value = logs.length >= AUDIT_PAGE_SIZE
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    } finally {
      loading.value = false
    }
  }

  async function toggleMcpServer(start: boolean) {
    if (!inTauri) {
      snapshot.value.mcp_running = start
      return
    }
    try {
      snapshot.value = await invoke<AppSnapshot>(start ? 'start_mcp_server' : 'stop_mcp_server')
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function setSecurityMode(mode: SecurityMode) {
    if (!inTauri) {
      snapshot.value.config.security_mode = mode
      return
    }
    try {
      snapshot.value = await invoke<AppSnapshot>('update_security_mode', { mode })
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function setKillSwitch(active: boolean) {
    if (!inTauri) {
      snapshot.value.config.kill_switch_active = active
      return
    }
    try {
      snapshot.value = await invoke<AppSnapshot>('toggle_kill_switch', { active })
      if (active) {
        pendingToolApprovals.value = []
      }
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function saveAllowedPaths(paths: string[]) {
    if (!inTauri) {
      snapshot.value.config.allowed_paths = paths
      return
    }
    try {
      snapshot.value = await invoke<AppSnapshot>('update_allowed_paths', { paths })
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function saveNetworkSettings(
    listenHost: string,
    listenPort: number,
    publicBaseUrl: string | null,
    trustForwardedHost: boolean,
  ) {
    if (!inTauri) {
      snapshot.value.config.listen_host = listenHost
      snapshot.value.config.listen_port = listenPort
      snapshot.value.config.public_base_url = publicBaseUrl
      snapshot.value.config.trust_forwarded_host = trustForwardedHost
      return
    }
    try {
      snapshot.value = await invoke<AppSnapshot>('update_network_settings', {
        listenHost,
        listenPort,
        publicBaseUrl,
        trustForwardedHost,
      })
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function saveRulesConfig(nextRules: RulesConfig) {
    if (!inTauri) {
      rulesConfig.value = nextRules
      return
    }
    try {
      snapshot.value = await invoke<AppSnapshot>('save_rules_config', { rules: nextRules })
      rulesConfig.value = nextRules
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function createToken(name: string, scopes: string[]): Promise<CreatedBearerToken | null> {
    if (!inTauri) return null
    try {
      const created = await invoke<CreatedBearerToken>('create_bearer_token', { name, scopes })
      bearerTokens.value = await invoke<BearerTokenRecord[]>('list_bearer_tokens')
      errorMessage.value = null
      return created
    } catch (err) {
      errorMessage.value = String(err)
      return null
    }
  }

  async function revokeToken(id: string) {
    if (!inTauri) return
    try {
      await invoke<boolean>('revoke_bearer_token', { id })
      bearerTokens.value = await invoke<BearerTokenRecord[]>('list_bearer_tokens')
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function revokeOAuthClient(clientId: string) {
    if (!inTauri) return
    try {
      await invoke<boolean>('revoke_oauth_client', { clientId })
      oauthClients.value = await invoke<OAuthClientRecord[]>('list_oauth_clients')
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function rejectOAuth(approvalId: string) {
    if (!inTauri) return
    try {
      snapshot.value = await invoke<AppSnapshot>('reject_oauth_request', { approvalId })
      pendingOAuthApprovals.value = await invoke<PendingOAuthApproval[]>(
        'list_pending_oauth_approvals',
      )
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function setOAuthPairingEnabled(enabled: boolean) {
    if (!inTauri) {
      snapshot.value.config.oauth_pairing_enabled = enabled
      return
    }
    try {
      snapshot.value = await invoke<AppSnapshot>('update_oauth_pairing_enabled', { enabled })
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function setAutostartEnabled(enabled: boolean) {
    if (!inTauri) {
      snapshot.value.autostart_enabled = enabled
      return
    }
    try {
      snapshot.value = await invoke<AppSnapshot>('set_autostart_enabled', { enabled })
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function resolveToolApproval(approvalId: string, decision: ApprovalDecision) {
    if (!inTauri) return
    try {
      snapshot.value = await invoke<AppSnapshot>('resolve_tool_approval', {
        approvalId,
        decision,
      })
      pendingToolApprovals.value = await invoke<PendingToolApproval[]>(
        'list_pending_tool_approvals',
      )
      const latestLogs = await invoke<AuditLogEntry[]>('list_recent_audit_logs', {
        limit: AUDIT_PAGE_SIZE,
      })
      if (auditLogs.value.length === 0) {
        auditLogs.value = latestLogs
        auditHasMore.value = latestLogs.length >= AUDIT_PAGE_SIZE
      } else {
        const existingIds = new Set(auditLogs.value.map((l) => l.id))
        const newlyAdded = latestLogs.filter((l) => !existingIds.has(l.id))
        if (newlyAdded.length > 0) {
          auditLogs.value = [...newlyAdded, ...auditLogs.value]
        }
      }
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function fetchAuditLogs(
    limit = AUDIT_PAGE_SIZE,
    beforeId?: number,
  ): Promise<AuditLogEntry[] | null> {
    if (!inTauri) return null
    try {
      return await invoke<AuditLogEntry[]>('list_recent_audit_logs', {
        limit,
        ...(beforeId !== undefined ? { beforeId } : {}),
      })
    } catch (err) {
      errorMessage.value = String(err)
      return null
    }
  }

  async function refreshProcesses() {
    if (!inTauri) return
    bgProcesses.value = await invoke<BackgroundProcessInfo[]>('list_bg_processes')
  }

  async function readProcessLogs(
    processId: string,
    tailLines = 200,
  ): Promise<ProcessLogsResult | null> {
    if (!inTauri) return null
    try {
      return await invoke<ProcessLogsResult>('read_bg_process_logs', { processId, tailLines })
    } catch (err) {
      errorMessage.value = String(err)
      return null
    }
  }

  async function stopProcess(processId: string) {
    if (!inTauri) return
    try {
      await invoke<BackgroundProcessInfo>('stop_bg_process', { processId })
      await refreshProcesses()
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function stopAllProcesses() {
    if (!inTauri) return
    try {
      await invoke<number>('stop_all_bg_processes')
      await refreshProcesses()
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  async function refreshMemories() {
    if (!inTauri) return
    memories.value = await invoke<MemoryMeta[]>('list_memories')
  }

  async function readMemoryDoc(name: string): Promise<MemoryDocument | null> {
    if (!inTauri) return null
    try {
      return await invoke<MemoryDocument>('read_memory', { name })
    } catch (err) {
      errorMessage.value = String(err)
      return null
    }
  }

  async function saveMemoryDoc(
    name: string,
    title: string,
    content: string,
    tags: string[],
  ): Promise<MemoryDocument | null> {
    if (!inTauri) return null
    try {
      const doc = await invoke<MemoryDocument>('write_memory', { name, title, content, tags })
      await refreshMemories()
      errorMessage.value = null
      return doc
    } catch (err) {
      errorMessage.value = String(err)
      return null
    }
  }

  async function deleteMemoryDoc(name: string) {
    if (!inTauri) return
    try {
      await invoke<void>('delete_memory', { name })
      await refreshMemories()
      errorMessage.value = null
    } catch (err) {
      errorMessage.value = String(err)
    }
  }

  onMounted(async () => {
    if (inTauri) {
      unlistenState = await listen<AppSnapshot>('workport://state-changed', (event) => {
        snapshot.value = event.payload
      })
      unlistenOAuth = await listen<PendingOAuthApproval>('workport://oauth-pending', (event) => {
        if (!pendingOAuthApprovals.value.some((p) => p.approval_id === event.payload.approval_id)) {
          pendingOAuthApprovals.value = [event.payload, ...pendingOAuthApprovals.value]
        }
      })
      unlistenOAuthResolved = await listen<string>('workport://oauth-resolved', async (event) => {
        pendingOAuthApprovals.value = pendingOAuthApprovals.value.filter(
          (p) => p.approval_id !== event.payload,
        )
        try {
          oauthClients.value = await invoke<OAuthClientRecord[]>('list_oauth_clients')
        } catch {
          // ignore refresh errors
        }
      })
      unlistenTool = await listen<PendingToolApproval>(
        'workport://tool-approval-pending',
        (event) => {
          if (
            !pendingToolApprovals.value.some((p) => p.approval_id === event.payload.approval_id)
          ) {
            pendingToolApprovals.value = [event.payload, ...pendingToolApprovals.value]
          }
        },
      )
    }
    await refreshAll()
  })

  onUnmounted(() => {
    if (unlistenState) unlistenState()
    if (unlistenOAuth) unlistenOAuth()
    if (unlistenOAuthResolved) unlistenOAuthResolved()
    if (unlistenTool) unlistenTool()
  })

  return {
    snapshot,
    rulesConfig,
    bearerTokens,
    oauthClients,
    pendingOAuthApprovals,
    pendingToolApprovals,
    bgProcesses,
    memories,
    auditLogs,
    auditHasMore,
    loading,
    errorMessage,
    inTauri,
    refreshAll,
    toggleMcpServer,
    setSecurityMode,
    setKillSwitch,
    saveAllowedPaths,
    saveNetworkSettings,
    saveRulesConfig,
    createToken,
    revokeToken,
    revokeOAuthClient,
    rejectOAuth,
    setOAuthPairingEnabled,
    setAutostartEnabled,
    resolveToolApproval,
    fetchAuditLogs,
    refreshProcesses,
    readProcessLogs,
    stopProcess,
    stopAllProcesses,
    refreshMemories,
    readMemoryDoc,
    saveMemoryDoc,
    deleteMemoryDoc,
  }
}
