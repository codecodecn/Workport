<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import { open } from '@tauri-apps/plugin-dialog'
import { useWorkport } from './composables/useWorkport'
import { useToast } from './composables/useToast'
import {
  ALL_SCOPES,
  type ApprovalDecision,
  type AuditLogEntry,
  type CreatedBearerToken,
} from './types/workport'
import { buildSkillMarkdown } from './utils/clientPromptTemplates'
import OAuthApprovalModal from './components/OAuthApprovalModal.vue'
import ToolApprovalModal from './components/ToolApprovalModal.vue'
import AutoModeConfirmModal from './components/AutoModeConfirmModal.vue'
import RulesEditorCard from './components/RulesEditorCard.vue'
import ProcessesPanel from './components/ProcessesPanel.vue'
import MemoryPanel from './components/MemoryPanel.vue'
import HintTooltip from './components/HintTooltip.vue'

type NavTab =
  | 'network'
  | 'auth'
  | 'templates'
  | 'paths'
  | 'rules'
  | 'audit'
  | 'processes'
  | 'memory'

const activeTab = ref<NavTab>('network')
const { toasts, showToast } = useToast()

const {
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
} = useWorkport()

// Network settings form
const listenHostInput = ref(snapshot.value.config.listen_host)
const listenPortInput = ref(snapshot.value.config.listen_port)
const publicBaseUrlInput = ref(snapshot.value.config.public_base_url ?? '')
const trustForwardedHostInput = ref(snapshot.value.config.trust_forwarded_host)
const manualPathInput = ref('')
const showAddPathModal = ref(false)

// Bearer Token creation form
const showCreateTokenForm = ref(false)
const newTokenName = ref('')
const newTokenScopes = ref<string[]>(['tools:read', 'memory:read'])
const justCreatedToken = ref<CreatedBearerToken | null>(null)

// OAuth pairing switch
const oauthPairingEnabledInput = ref(snapshot.value.config.oauth_pairing_enabled)
const autostartBusy = ref(false)

// Audit log filters & auto-refresh
const auditToolFilter = ref('')
const auditStatusFilter = ref<'all' | 'success' | 'failed'>('all')
const auditAutoRefresh = ref(false)
const auditTransitionActive = ref(false)
const auditLoadingMore = ref(false)
const freshAuditLogIds = ref<Set<number>>(new Set())
const mainScrollRef = ref<HTMLElement | null>(null)
const auditLoadMoreSentinelRef = ref<HTMLElement | null>(null)

const AUDIT_POLL_INTERVAL_MS = 2000
const AUDIT_INSERT_INTERVAL_MS = 140
const AUDIT_PAGE_SIZE = 50
const auditWindowSize = ref(AUDIT_PAGE_SIZE)

let auditPollTimer: number | null = null
let auditDrainTimer: number | null = null
let auditTransitionResetTimer: number | null = null
let auditLoadMoreObserver: IntersectionObserver | null = null
let auditPollInFlight = false
let auditPollSession = 0
let incomingAuditQueue: AuditLogEntry[] = []
const freshHighlightTimers = new Map<number, number>()

// Modals and banners state
const showAutoModeModal = ref(false)
const integrityWarningDismissed = ref(false)

watch(
  () => snapshot.value.config,
  (cfg) => {
    listenHostInput.value = cfg.listen_host
    listenPortInput.value = cfg.listen_port
    publicBaseUrlInput.value = cfg.public_base_url ?? ''
    trustForwardedHostInput.value = cfg.trust_forwarded_host
    oauthPairingEnabledInput.value = cfg.oauth_pairing_enabled
  },
  { deep: true },
)

watch(
  () => snapshot.value.integrity_warning,
  () => {
    integrityWarningDismissed.value = false
  },
)

const isServiceActive = computed(
  () => snapshot.value.mcp_running && !snapshot.value.config.kill_switch_active,
)

const localEndpoint = computed(() => {
  const host = listenHostInput.value.trim() || '127.0.0.1'
  const port = listenPortInput.value || snapshot.value.config.listen_port
  return `http://${host}:${port}/mcp`
})

const publicEndpoint = computed(() => {
  const base = publicBaseUrlInput.value.trim().replace(/\/+$/, '')
  return base ? `${base}/mcp` : 'Not configured'
})

const generatedClientPrompt = buildSkillMarkdown()

function isBroadPath(p: string): boolean {
  const trimmed = p.trim()
  return (
    trimmed === '/' ||
    trimmed === '~' ||
    trimmed === '~/' ||
    /^\/Users\/[^/]+\/?$/.test(trimmed)
  )
}

const hasBroadPathWarning = computed(() =>
  snapshot.value.config.allowed_paths.some((p) => isBroadPath(p)),
)

const totalPendingCount = computed(
  () => pendingOAuthApprovals.value.length + pendingToolApprovals.value.length,
)

const activeOAuthApproval = computed(() => pendingOAuthApprovals.value[0] ?? null)
const activeToolApproval = computed(() =>
  activeOAuthApproval.value ? null : (pendingToolApprovals.value[0] ?? null),
)

const runningProcessCount = computed(() =>
  bgProcesses.value.length > 0
    ? bgProcesses.value.filter((p) => p.running).length
    : snapshot.value.running_process_count,
)

const filteredAuditLogs = computed(() => {
  const kw = auditToolFilter.value.trim().toLowerCase()
  return auditLogs.value.filter((log) => {
    const isOk = log.status === 'ok' || log.status === 'success'
    if (auditStatusFilter.value === 'success' && !isOk) return false
    if (auditStatusFilter.value === 'failed' && isOk) return false
    if (
      kw &&
      !log.tool_name.toLowerCase().includes(kw) &&
      !log.sanitized_args.toLowerCase().includes(kw) &&
      !log.actor_id.toLowerCase().includes(kw) &&
      !log.actor_type.toLowerCase().includes(kw)
    ) {
      return false
    }
    return true
  })
})

function shortenAuditPath(rawPath: string): string {
  const trimmed = rawPath.trim()
  if (!trimmed) return ''
  for (const root of snapshot.value.config.allowed_paths) {
    const cleanRoot = root.replace(/\/+$/, '')
    if (cleanRoot && trimmed.startsWith(`${cleanRoot}/`)) {
      return trimmed.slice(cleanRoot.length + 1)
    }
    if (cleanRoot && trimmed === cleanRoot) {
      return cleanRoot.split('/').filter(Boolean).pop() || cleanRoot
    }
  }
  return trimmed.replace(/^\/(?:Users|home)\/[^/]+\//, '~/')
}

function formatAuditSummary(log: AuditLogEntry): string {
  let args: Record<string, unknown> | null = null
  try {
    const parsed = JSON.parse(log.sanitized_args)
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      args = parsed as Record<string, unknown>
    }
  } catch {
    // Fallback to truncated raw string for non-JSON arguments
  }

  if (!args) {
    const raw = log.sanitized_args.trim()
    return raw && raw !== '{}' ? raw : 'No arguments'
  }

  const str = (key: string): string => {
    const val = args?.[key]
    return typeof val === 'string' ? val.trim() : ''
  }
  const num = (key: string): number | null => {
    const val = args?.[key]
    return typeof val === 'number' ? val : null
  }

  switch (log.tool_name) {
    case 'read_file': {
      const path = shortenAuditPath(str('path'))
      const start = num('start_line')
      const end = num('end_line')
      const range =
        start !== null || end !== null ? `:${start ?? 1}-${end ?? ''}` : ''
      return path ? `${path}${range}` : 'Read file'
    }
    case 'edit_file': {
      const path = shortenAuditPath(str('path'))
      const edits = Array.isArray(args.edits) ? args.edits.length : 0
      const suffix = edits > 0 ? ` (${edits} ${edits === 1 ? 'edit' : 'edits'})` : ''
      return path ? `${path}${suffix}` : 'Edit file'
    }
    case 'write_file': {
      const path = shortenAuditPath(str('path'))
      const suffix = args.overwrite === true ? ' (overwrite)' : ''
      return path ? `${path}${suffix}` : 'Write file'
    }
    case 'manage_file': {
      const action = str('action')
      const src = shortenAuditPath(str('source_path'))
      const dst = shortenAuditPath(str('destination_path'))
      if (dst) return `${action} ${src} → ${dst}`.trim()
      return `${action} ${src}`.trim() || 'Manage file'
    }
    case 'list_directory': {
      const path = shortenAuditPath(str('path'))
      const depth = num('max_depth')
      return path ? `${path}${depth !== null ? ` (depth ${depth})` : ''}` : 'List directory'
    }
    case 'search_code': {
      const query = str('query')
      const path = shortenAuditPath(str('path'))
      if (query && path) return `"${query}" · ${path}`
      return query ? `"${query}"` : path || 'Search code'
    }
    case 'find_files': {
      const pattern = str('pattern')
      const path = shortenAuditPath(str('path'))
      if (pattern && path) return `${pattern} · ${path}`
      return pattern || path || 'Find files'
    }
    case 'run_command': {
      const cmd = str('command')
      const cwd = shortenAuditPath(str('cwd'))
      if (cmd && cwd) return `${cmd} (${cwd})`
      return cmd || 'Run command'
    }
    case 'start_background_process': {
      const label = str('label')
      const cmd = str('command')
      const cwd = shortenAuditPath(str('cwd'))
      const head = label ? `[${label}] ${cmd}` : cmd
      if (head && cwd) return `${head} (${cwd})`
      return head || 'Start background process'
    }
    case 'read_process_logs':
    case 'stop_process': {
      const pid = str('process_id')
      return pid ? `process ${pid}` : log.tool_name
    }
    case 'list_processes':
      return 'List background processes'
    case 'http_request': {
      const method = (str('method') || 'GET').toUpperCase()
      const url = str('url')
      return url ? `${method} ${url}` : method
    }
    case 'get_environment_info': {
      const cwd = shortenAuditPath(str('cwd'))
      return cwd || 'Get local environment info'
    }
    case 'memory_list': {
      const tag = str('tag')
      return tag ? `tag: ${tag}` : 'List memory index'
    }
    case 'memory_read':
    case 'memory_delete':
      return str('name') || log.tool_name
    case 'memory_write': {
      const name = str('name')
      const title = str('title')
      if (name && title) return `${name} · ${title}`
      return name || title || 'Write memory'
    }
    default: {
      for (const key of ['path', 'command', 'url', 'query', 'name', 'cwd']) {
        const val = str(key)
        if (val) return key === 'path' || key === 'cwd' ? shortenAuditPath(val) : val
      }
      const entries = Object.entries(args)
        .filter(([, v]) => v !== null && v !== undefined && v !== '')
        .slice(0, 2)
        .map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`)
      return entries.length > 0 ? entries.join(', ') : 'No arguments'
    }
  }
}

function formatAuditTime(ts: string): string {
  const date = new Date(ts)
  if (!Number.isNaN(date.getTime())) {
    return date.toTimeString().slice(0, 8)
  }
  return ts
}

function formatAuditParams(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2)
  } catch {
    return raw
  }
}

async function copyText(text: string, successMsg = 'Copied to clipboard') {
  try {
    await navigator.clipboard.writeText(text)
    showToast(successMsg, 'success')
  } catch {
    showToast('Copy failed — please select and copy manually', 'error')
  }
}

async function handleToggleService() {
  if (snapshot.value.config.kill_switch_active) {
    showToast('Exit Lockdown before starting the server', 'error')
    return
  }
  const next = !snapshot.value.mcp_running
  await toggleMcpServer(next)
  if (!errorMessage.value) {
    showToast(next ? 'MCP server started' : 'MCP server stopped', next ? 'success' : 'warning')
  }
}

async function requestSecurityMode(mode: 'rule_based' | 'auto_approve') {
  if (mode === snapshot.value.config.security_mode) return
  if (mode === 'auto_approve') {
    showAutoModeModal.value = true
  } else {
    await setSecurityMode('rule_based')
    if (!errorMessage.value) {
      showToast('Switched to Rule mode', 'info')
    }
  }
}

async function confirmAutoMode() {
  showAutoModeModal.value = false
  await setSecurityMode('auto_approve')
  if (!errorMessage.value) {
    showToast('Switched to Auto mode (protected paths still require approval)', 'warning')
  }
}

async function handleToggleKillSwitch() {
  const next = !snapshot.value.config.kill_switch_active
  await setKillSwitch(next)
  if (!errorMessage.value) {
    if (next) {
      showToast('Lockdown enabled — all remote access blocked', 'error')
    } else {
      showToast('Lockdown lifted — server resumed', 'success')
    }
  }
}

function handleOpenPendingApprovals() {
  if (totalPendingCount.value === 0) {
    showToast('No pending approval requests', 'info')
    return
  }
  if (inTauri) {
    void invoke('open_approval_window')
  }
}

async function handleSaveNetwork() {
  const port = Number(listenPortInput.value)
  if (Number.isNaN(port) || port < 1024 || port > 65535) {
    showToast('Port must be between 1024 and 65535', 'error')
    return
  }
  await saveNetworkSettings(
    listenHostInput.value.trim() || '127.0.0.1',
    port,
    publicBaseUrlInput.value.trim() || null,
    trustForwardedHostInput.value,
  )
  if (!errorMessage.value) {
    showToast('Network settings saved', 'success')
  }
}

function toggleNewTokenScope(scope: string) {
  if (newTokenScopes.value.includes(scope)) {
    newTokenScopes.value = newTokenScopes.value.filter((s) => s !== scope)
  } else {
    newTokenScopes.value = [...newTokenScopes.value, scope]
  }
}

async function handleCreateToken() {
  if (!newTokenName.value.trim()) {
    showToast('Please enter a token name', 'error')
    return
  }
  if (newTokenScopes.value.length === 0) {
    showToast('Please select at least one scope', 'error')
    return
  }
  const created = await createToken(newTokenName.value.trim(), [...newTokenScopes.value])
  if (created) {
    justCreatedToken.value = created
    newTokenName.value = ''
    showCreateTokenForm.value = false
    showToast('Static Bearer Token created', 'success')
  }
}

async function handleRevokeToken(id: string, name: string) {
  await revokeToken(id)
  if (!errorMessage.value) {
    showToast(`Revoked token "${name}"`, 'warning')
  }
}

async function handleRevokeOAuthClient(clientId: string, clientName: string) {
  await revokeOAuthClient(clientId)
  if (!errorMessage.value) {
    showToast(`Revoked and removed OAuth client "${clientName}"`, 'warning')
  }
}

async function handlePickDirectory() {
  if (!inTauri) {
    showToast('System directory picker is only available in the desktop app', 'info')
    return
  }
  const selected = await open({
    directory: true,
    multiple: false,
    title: 'Select a directory to allow for remote agents',
  })
  if (typeof selected === 'string' && selected.length > 0) {
    const existing = snapshot.value.config.allowed_paths
    if (existing.includes(selected)) {
      showToast('This path is already in the whitelist', 'info')
      return
    }
    await saveAllowedPaths([...existing, selected])
    if (!errorMessage.value) {
      showToast(`Added allowed directory: ${selected}`, 'success')
    }
  }
}

async function handleAddManualPath() {
  const value = manualPathInput.value.trim()
  if (!value) {
    showToast('Please enter a valid absolute path', 'error')
    return
  }
  const existing = snapshot.value.config.allowed_paths
  if (existing.includes(value)) {
    showToast('This path is already in the whitelist', 'info')
    return
  }
  await saveAllowedPaths([...existing, value])
  manualPathInput.value = ''
  showAddPathModal.value = false
  if (!errorMessage.value) {
    showToast(`Added allowed directory: ${value}`, 'success')
  }
}

function onAppKeydown(e: KeyboardEvent) {
  if (e.key !== 'Escape') return
  if (showCreateTokenForm.value) {
    showCreateTokenForm.value = false
  } else if (showAddPathModal.value) {
    showAddPathModal.value = false
  }
}

onMounted(() => {
  window.addEventListener('keydown', onAppKeydown)
})

function clearAuditFreshHighlights() {
  for (const timer of freshHighlightTimers.values()) {
    window.clearTimeout(timer)
  }
  freshHighlightTimers.clear()
  if (freshAuditLogIds.value.size > 0) {
    freshAuditLogIds.value = new Set()
  }
}

function markAuditLogFresh(id: number) {
  const existing = freshHighlightTimers.get(id)
  if (existing !== undefined) {
    window.clearTimeout(existing)
  }
  const next = new Set(freshAuditLogIds.value)
  next.add(id)
  freshAuditLogIds.value = next

  const timer = window.setTimeout(() => {
    freshHighlightTimers.delete(id)
    if (!freshAuditLogIds.value.has(id)) return
    const updated = new Set(freshAuditLogIds.value)
    updated.delete(id)
    freshAuditLogIds.value = updated
  }, 1200)
  freshHighlightTimers.set(id, timer)
}

function scheduleAuditTransitionReset() {
  if (auditTransitionResetTimer !== null) {
    window.clearTimeout(auditTransitionResetTimer)
  }
  auditTransitionResetTimer = window.setTimeout(() => {
    auditTransitionResetTimer = null
    if (incomingAuditQueue.length === 0) {
      auditTransitionActive.value = false
    }
  }, 420)
}

function stopAuditAutoRefreshLoop() {
  auditPollSession += 1
  if (auditPollTimer !== null) {
    window.clearInterval(auditPollTimer)
    auditPollTimer = null
  }
  if (auditDrainTimer !== null) {
    window.clearTimeout(auditDrainTimer)
    auditDrainTimer = null
  }
  if (auditTransitionResetTimer !== null) {
    window.clearTimeout(auditTransitionResetTimer)
    auditTransitionResetTimer = null
  }
  incomingAuditQueue = []
  auditTransitionActive.value = false
  auditPollInFlight = false
}

function drainIncomingAuditQueue(session: number) {
  if (session !== auditPollSession) return
  if (incomingAuditQueue.length === 0) {
    auditDrainTimer = null
    scheduleAuditTransitionReset()
    return
  }

  const nextLog = incomingAuditQueue.shift()!
  auditTransitionActive.value = true

  if (!auditLogs.value.some((item) => item.id === nextLog.id)) {
    const nextList = [nextLog, ...auditLogs.value]
    if (nextList.length > auditWindowSize.value) {
      auditLogs.value = nextList.slice(0, auditWindowSize.value)
      auditHasMore.value = true
    } else {
      auditLogs.value = nextList
    }
    markAuditLogFresh(nextLog.id)
  }

  if (incomingAuditQueue.length > 0) {
    auditDrainTimer = window.setTimeout(() => {
      drainIncomingAuditQueue(session)
    }, AUDIT_INSERT_INTERVAL_MS)
  } else {
    auditDrainTimer = null
    scheduleAuditTransitionReset()
  }
}

async function pollIncomingAuditLogs(session: number) {
  if (auditPollInFlight || session !== auditPollSession) return
  auditPollInFlight = true
  try {
    const latest = await fetchAuditLogs(AUDIT_PAGE_SIZE)
    if (!latest || session !== auditPollSession) return

    const knownIds = new Set<number>()
    let maxKnownId = -Infinity
    for (const item of auditLogs.value) {
      knownIds.add(item.id)
      if (item.id > maxKnownId) maxKnownId = item.id
    }
    for (const item of incomingAuditQueue) {
      knownIds.add(item.id)
      if (item.id > maxKnownId) maxKnownId = item.id
    }

    const newEntries = latest
      .filter((entry) => !knownIds.has(entry.id) && (maxKnownId === -Infinity || entry.id > maxKnownId))
      .sort((a, b) => a.id - b.id)

    if (newEntries.length === 0) return

    incomingAuditQueue.push(...newEntries)
    if (auditDrainTimer === null) {
      drainIncomingAuditQueue(session)
    }
  } finally {
    auditPollInFlight = false
  }
}

async function loadMoreAuditLogs() {
  if (auditLoadingMore.value || !auditHasMore.value || auditLogs.value.length === 0) return
  let oldestId = Infinity
  for (const item of auditLogs.value) {
    if (item.id < oldestId) oldestId = item.id
  }
  if (!Number.isFinite(oldestId)) return

  auditLoadingMore.value = true
  try {
    const older = await fetchAuditLogs(AUDIT_PAGE_SIZE, oldestId)
    if (!older) return
    auditTransitionActive.value = false
    if (older.length < AUDIT_PAGE_SIZE) {
      auditHasMore.value = false
    }
    if (older.length > 0) {
      const existingIds = new Set(auditLogs.value.map((item) => item.id))
      const uniqueOlder = older.filter((item) => !existingIds.has(item.id))
      if (uniqueOlder.length > 0) {
        const nextList = [...auditLogs.value, ...uniqueOlder]
        auditWindowSize.value = Math.max(
          auditWindowSize.value + AUDIT_PAGE_SIZE,
          nextList.length,
        )
        auditLogs.value = nextList
      }
    }
  } finally {
    auditLoadingMore.value = false
  }
}

async function startAuditAutoRefreshLoop() {
  stopAuditAutoRefreshLoop()
  const session = auditPollSession

  // 开关刚打开时先一次性刷新全部，不触发逐条入场动画
  auditTransitionActive.value = false
  clearAuditFreshHighlights()

  const latest = await fetchAuditLogs(AUDIT_PAGE_SIZE)
  if (session !== auditPollSession) return
  if (latest) {
    if (auditLogs.value.length === 0) {
      auditWindowSize.value = AUDIT_PAGE_SIZE
      auditLogs.value = latest
      auditHasMore.value = latest.length >= AUDIT_PAGE_SIZE
    } else {
      let currentMaxId = -Infinity
      for (const item of auditLogs.value) {
        if (item.id > currentMaxId) currentMaxId = item.id
      }
      const oldestInLatest = latest.length > 0 ? latest[latest.length - 1].id : -Infinity
      // 若新日志与当前列表有衔接，按当前翻页窗口容量合并并隐藏超出窗口的旧日志；否则重置为最新一页
      if (latest.length < AUDIT_PAGE_SIZE || oldestInLatest <= currentMaxId) {
        const existingIds = new Set(auditLogs.value.map((item) => item.id))
        const newlyAdded = latest.filter((item) => !existingIds.has(item.id))
        if (newlyAdded.length > 0) {
          const merged = [...newlyAdded, ...auditLogs.value]
          if (merged.length > auditWindowSize.value) {
            auditLogs.value = merged.slice(0, auditWindowSize.value)
            auditHasMore.value = true
          } else {
            auditLogs.value = merged
          }
        }
      } else {
        auditWindowSize.value = AUDIT_PAGE_SIZE
        auditLogs.value = latest
        auditHasMore.value = true
      }
    }
  }

  auditPollTimer = window.setInterval(() => {
    void pollIncomingAuditLogs(session)
  }, AUDIT_POLL_INTERVAL_MS)
}

function handleToggleAuditAutoRefresh() {
  auditAutoRefresh.value = !auditAutoRefresh.value
  showToast(
    auditAutoRefresh.value ? 'Auto refresh enabled' : 'Auto refresh paused',
    'info',
  )
}

watch(
  [auditAutoRefresh, activeTab],
  ([enabled, tab]) => {
    if (enabled && tab === 'audit') {
      void startAuditAutoRefreshLoop()
    } else {
      stopAuditAutoRefreshLoop()
    }
  },
)

watch([auditToolFilter, auditStatusFilter], () => {
  auditTransitionActive.value = false
})

function teardownAuditLoadMoreObserver() {
  if (auditLoadMoreObserver) {
    auditLoadMoreObserver.disconnect()
    auditLoadMoreObserver = null
  }
}

watch(
  [auditLoadMoreSentinelRef, mainScrollRef, activeTab, auditHasMore],
  ([sentinel, root, tab, hasMore]) => {
    teardownAuditLoadMoreObserver()
    if (!sentinel || tab !== 'audit' || !hasMore) return
    auditLoadMoreObserver = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          void loadMoreAuditLogs()
        }
      },
      {
        root: root ?? null,
        rootMargin: '160px 0px',
      },
    )
    auditLoadMoreObserver.observe(sentinel)
  },
)

onUnmounted(() => {
  window.removeEventListener('keydown', onAppKeydown)
  stopAuditAutoRefreshLoop()
  clearAuditFreshHighlights()
  teardownAuditLoadMoreObserver()
})

async function handleRemovePath(target: string) {
  await saveAllowedPaths(snapshot.value.config.allowed_paths.filter((p) => p !== target))
  if (!errorMessage.value) {
    showToast(`Removed path: ${target}`, 'warning')
  }
}

async function handleToggleOAuthPairing() {
  await setOAuthPairingEnabled(oauthPairingEnabledInput.value)
  if (!errorMessage.value) {
    showToast(
      oauthPairingEnabledInput.value
        ? 'Accepting new OAuth pairing requests'
        : 'New OAuth pairing requests paused',
      'info',
    )
  }
}

async function handleToggleAutostart() {
  if (autostartBusy.value) return
  autostartBusy.value = true
  const next = !snapshot.value.autostart_enabled
  try {
    await setAutostartEnabled(next)
    if (!errorMessage.value) {
      showToast(
        next ? 'Launch at login enabled (starts silently in tray)' : 'Launch at login disabled',
        'info',
      )
    }
  } finally {
    autostartBusy.value = false
  }
}

async function handleRejectOAuth(approvalId: string) {
  await rejectOAuth(approvalId)
  showToast('OAuth pairing request rejected', 'warning')
}

async function handleResolveTool(payload: { approvalId: string; decision: ApprovalDecision }) {
  await resolveToolApproval(payload.approvalId, payload.decision)
  const msgMap: Record<ApprovalDecision, string> = {
    reject: 'Tool call rejected',
    allow_once: 'Tool call allowed once',
    allow_session: 'Allowed for current session',
    allow_permanent: 'Saved as permanent Allow rule',
  }
  showToast(msgMap[payload.decision], payload.decision === 'reject' ? 'warning' : 'success')
}

function toastStyleClass(type: string): string {
  switch (type) {
    case 'success':
      return 'bg-zinc-900 border-zinc-800 text-white'
    case 'error':
      return 'bg-red-700 border-red-800 text-white'
    case 'warning':
      return 'bg-amber-900 border-amber-950 text-amber-50'
    default:
      return 'bg-white border-zinc-300 text-zinc-900'
  }
}
</script>

<template>
  <div class="h-screen w-screen bg-paper-50 flex flex-col overflow-hidden text-ink-900 select-none">
    <!-- ================================================================= -->
    <!-- GLOBAL TOP BAR: Service Status + Pending + Mode + Kill Switch     -->
    <!-- ================================================================= -->
    <header
      class="bg-white border-b border-zinc-200/90 px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 shrink-0"
    >
      <!-- Left: MCP Service Status & Data Dir -->
      <div class="flex items-center gap-3 sm:gap-4 flex-wrap">
        <div class="flex items-center gap-2.5 bg-paper-100 border border-paper-300/90 rounded-xl px-3 py-1.5">
          <span
            class="w-2.5 h-2.5 rounded-full shrink-0"
            :class="
              snapshot.config.kill_switch_active
                ? 'bg-red-600 kill-switch-pulse'
                : isServiceActive
                  ? 'bg-port-600'
                  : 'bg-zinc-400'
            "
          />
          <div class="flex flex-col">
            <div class="flex items-center gap-2">
              <span
                class="text-xs font-semibold"
                :class="
                  snapshot.config.kill_switch_active
                    ? 'text-red-700'
                    : isServiceActive
                      ? 'text-zinc-900'
                      : 'text-zinc-500'
                "
              >
                {{
                  snapshot.config.kill_switch_active
                    ? 'Lockdown'
                    : isServiceActive
                      ? 'Running'
                      : 'Stopped'
                }}
              </span>
              <span class="text-[11px] font-mono text-zinc-500 hidden sm:inline">
                {{ snapshot.config.listen_host }}:{{ snapshot.config.listen_port }}
              </span>
            </div>
            <span
              class="text-[10px] font-mono text-zinc-500 truncate max-w-[260px]"
              :title="snapshot.data_dir"
            >
              Data: {{ snapshot.data_dir }}
            </span>
          </div>
          <button
            type="button"
            class="ml-1 px-2.5 py-1 rounded-lg text-xs font-medium bg-white hover:bg-zinc-100 text-zinc-700 border border-zinc-200 shadow-[0_1px_1px_rgba(0,0,0,0.03)] transition cursor-pointer"
            @click="handleToggleService"
          >
            {{
              snapshot.config.kill_switch_active
                ? 'Locked'
                : isServiceActive
                  ? 'Stop'
                  : 'Start'
            }}
          </button>
        </div>

        <span
          v-if="!inTauri"
          class="text-[11px] px-2 py-0.5 rounded-md bg-amber-50 text-amber-800 border border-amber-200 font-medium"
        >
          Preview Mode
        </span>
      </div>

      <!-- Right: Pending Counters + Global Security Mode + Kill Switch -->
      <div class="flex items-center gap-2 sm:gap-2.5 flex-wrap">
        <!-- Pending Indicators -->
        <button
          type="button"
          class="flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-white border border-zinc-200 hover:border-zinc-400 transition text-xs cursor-pointer"
          title="View pending approval requests"
          @click="handleOpenPendingApprovals"
        >
          <svg
            class="w-3.5 h-3.5 text-amber-600"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            viewBox="0 0 24 24"
          >
            <path
              stroke-linecap="round"
              stroke-linejoin="round"
              d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"
            />
          </svg>
          <span class="text-zinc-600 hidden sm:inline font-medium">Pending</span>
          <span
            class="px-1.5 py-0.5 rounded-md font-mono font-semibold"
            :class="
              totalPendingCount > 0
                ? 'bg-amber-100 text-amber-800 border border-amber-200'
                : 'bg-zinc-100 text-zinc-500'
            "
          >
            {{ totalPendingCount }}
          </span>
        </button>

        <button
          type="button"
          class="flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-white border border-zinc-200 hover:border-zinc-400 transition text-xs cursor-pointer"
          title="View running background processes"
          @click="activeTab = 'processes'"
        >
          <svg
            class="w-3.5 h-3.5 text-port-600"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            viewBox="0 0 24 24"
          >
            <path
              stroke-linecap="round"
              stroke-linejoin="round"
              d="M8 9l3 3-3 3m5 0h3M5 20h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z"
            />
          </svg>
          <span class="text-zinc-600 hidden sm:inline font-medium">Processes</span>
          <span
            class="px-1.5 py-0.5 rounded-md font-mono font-semibold bg-port-50 text-port-700 border border-port-200/80"
          >
            {{ runningProcessCount }}
          </span>
        </button>

        <!-- Global Security Mode Segmented Switch -->
        <div
          class="flex items-center bg-paper-200/80 p-1 rounded-xl border border-zinc-200/80 text-xs"
        >
          <button
            type="button"
            class="px-2.5 py-1 rounded-lg font-medium transition cursor-pointer"
            :class="
              snapshot.config.security_mode === 'rule_based'
                ? 'bg-white text-zinc-900 shadow-sm'
                : 'text-zinc-500 hover:text-zinc-900'
            "
            @click="requestSecurityMode('rule_based')"
          >
            Rule
          </button>
          <button
            type="button"
            class="px-2.5 py-1 rounded-lg transition cursor-pointer"
            :class="
              snapshot.config.security_mode === 'auto_approve'
                ? 'font-semibold bg-amber-700 text-white shadow-sm'
                : 'font-medium text-zinc-500 hover:text-zinc-900'
            "
            @click="requestSecurityMode('auto_approve')"
          >
            Auto
          </button>
        </div>
      </div>
    </header>

    <!-- ================================================================= -->
    <!-- GLOBAL BANNERS: LOCKDOWN ACTIVE & SYSTEM INTEGRITY ALERTS         -->
    <!-- ================================================================= -->
    <div
      v-if="snapshot.config.kill_switch_active"
      class="bg-red-700 text-white px-5 py-3 flex flex-wrap items-center justify-between gap-3 shrink-0 border-b border-red-800"
    >
      <div class="flex items-center gap-3">
        <div class="w-8 h-8 rounded-full bg-white/15 flex items-center justify-center shrink-0">
          <svg
            class="w-4 h-4"
            fill="none"
            stroke="currentColor"
            stroke-width="2.5"
            viewBox="0 0 24 24"
          >
            <path
              stroke-linecap="round"
              stroke-linejoin="round"
              d="M18.364 5.636a9 9 0 11-12.728 0M12 3v9"
            />
          </svg>
        </div>
        <div>
          <div class="font-bold text-sm tracking-wide">
            Lockdown Active — All remote access blocked
          </div>
          <div class="text-xs text-red-100">
            Queued approvals were rejected and background processes stopped.
          </div>
        </div>
      </div>
      <button
        type="button"
        class="px-4 py-1.5 rounded-lg bg-white text-red-800 hover:bg-red-50 font-semibold text-xs transition shadow-sm cursor-pointer"
        @click="handleToggleKillSwitch"
      >
        Unlock
      </button>
    </div>

    <div
      v-if="snapshot.integrity_warning && !integrityWarningDismissed"
      class="bg-amber-50 border-b border-amber-200 px-5 py-2.5 flex flex-wrap items-center justify-between gap-3 shrink-0"
    >
      <div class="flex items-center gap-2.5 text-amber-950 text-xs">
        <svg
          class="w-4 h-4 text-amber-600 shrink-0"
          fill="none"
          stroke="currentColor"
          stroke-width="2"
          viewBox="0 0 24 24"
        >
          <path
            stroke-linecap="round"
            stroke-linejoin="round"
            d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"
          />
        </svg>
        <span>
          <strong class="font-semibold text-amber-900">Config Integrity Warning:</strong>
          {{ snapshot.integrity_warning }}
        </span>
      </div>
      <div class="flex items-center gap-2">
        <button
          type="button"
          class="px-2.5 py-1 rounded-lg bg-white hover:bg-amber-100 text-amber-900 text-xs font-medium border border-amber-300 transition cursor-pointer"
          @click="refreshAll()"
        >
          Reload
        </button>
        <button
          type="button"
          class="text-amber-700 hover:text-amber-950 p-1 cursor-pointer"
          title="Dismiss"
          @click="integrityWarningDismissed = true"
        >
          ✕
        </button>
      </div>
    </div>

    <div
      v-if="errorMessage"
      class="bg-red-50 border-b border-red-200 px-5 py-2 flex items-center justify-between gap-3 shrink-0 text-xs text-red-800"
    >
      <span>{{ errorMessage }}</span>
      <button
        type="button"
        class="text-red-600 hover:text-red-900 p-1 cursor-pointer"
        @click="errorMessage = null"
      >
        ✕
      </button>
    </div>

    <!-- ================================================================= -->
    <!-- BODY: SIDEBAR NAVIGATION + MODULE CONTENT AREA                    -->
    <!-- ================================================================= -->
    <div class="flex-1 flex flex-col md:flex-row overflow-hidden">
      <!-- Sidebar Navigation -->
      <aside
        class="w-full md:w-60 bg-paper-100 border-b md:border-b-0 md:border-r border-zinc-200/90 p-3 flex md:flex-col justify-between shrink-0 overflow-x-auto md:overflow-visible"
      >
        <nav class="flex md:flex-col gap-1 min-w-max md:min-w-0">
          <div
            class="hidden md:block px-3 pt-1 pb-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-400"
          >
            Connect
          </div>

          <button
            type="button"
            class="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[13px] transition text-left cursor-pointer"
            :class="
              activeTab === 'network'
                ? 'font-semibold bg-white text-zinc-900 border border-zinc-200/90 shadow-[0_1px_2px_rgba(0,0,0,0.04)]'
                : 'font-medium text-zinc-600 hover:text-zinc-900 hover:bg-zinc-200/50 border border-transparent'
            "
            @click="activeTab = 'network'"
          >
            <svg
              class="w-4 h-4 shrink-0"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              viewBox="0 0 24 24"
            >
              <path
                stroke-linecap="round"
                stroke-linejoin="round"
                d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1"
              />
            </svg>
            <span>Network</span>
          </button>

          <button
            type="button"
            class="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[13px] transition text-left cursor-pointer"
            :class="
              activeTab === 'auth'
                ? 'font-semibold bg-white text-zinc-900 border border-zinc-200/90 shadow-[0_1px_2px_rgba(0,0,0,0.04)]'
                : 'font-medium text-zinc-600 hover:text-zinc-900 hover:bg-zinc-200/50 border border-transparent'
            "
            @click="activeTab = 'auth'"
          >
            <svg
              class="w-4 h-4 shrink-0"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              viewBox="0 0 24 24"
            >
              <path
                stroke-linecap="round"
                stroke-linejoin="round"
                d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z"
              />
            </svg>
            <span>Credentials</span>
          </button>

          <button
            type="button"
            class="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[13px] transition text-left cursor-pointer"
            :class="
              activeTab === 'templates'
                ? 'font-semibold bg-white text-zinc-900 border border-zinc-200/90 shadow-[0_1px_2px_rgba(0,0,0,0.04)]'
                : 'font-medium text-zinc-600 hover:text-zinc-900 hover:bg-zinc-200/50 border border-transparent'
            "
            @click="activeTab = 'templates'"
          >
            <svg
              class="w-4 h-4 shrink-0"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              viewBox="0 0 24 24"
            >
              <path
                stroke-linecap="round"
                stroke-linejoin="round"
                d="M8 10h.01M12 10h.01M16 10h.01M9 16H5a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v8a2 2 0 01-2 2h-5l-5 5v-5z"
              />
            </svg>
            <span>Skill</span>
          </button>

          <div
            class="hidden md:block px-3 pt-3 pb-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-400"
          >
            Security
          </div>

          <button
            type="button"
            class="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[13px] transition text-left cursor-pointer"
            :class="
              activeTab === 'paths'
                ? 'font-semibold bg-white text-zinc-900 border border-zinc-200/90 shadow-[0_1px_2px_rgba(0,0,0,0.04)]'
                : 'font-medium text-zinc-600 hover:text-zinc-900 hover:bg-zinc-200/50 border border-transparent'
            "
            @click="activeTab = 'paths'"
          >
            <svg
              class="w-4 h-4 shrink-0"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              viewBox="0 0 24 24"
            >
              <path
                stroke-linecap="round"
                stroke-linejoin="round"
                d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"
              />
            </svg>
            <span>Paths</span>
          </button>

          <button
            type="button"
            class="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[13px] transition text-left cursor-pointer"
            :class="
              activeTab === 'rules'
                ? 'font-semibold bg-white text-zinc-900 border border-zinc-200/90 shadow-[0_1px_2px_rgba(0,0,0,0.04)]'
                : 'font-medium text-zinc-600 hover:text-zinc-900 hover:bg-zinc-200/50 border border-transparent'
            "
            @click="activeTab = 'rules'"
          >
            <svg
              class="w-4 h-4 shrink-0"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              viewBox="0 0 24 24"
            >
              <path
                stroke-linecap="round"
                stroke-linejoin="round"
                d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"
              />
            </svg>
            <span>Rules</span>
          </button>

          <div
            class="hidden md:block px-3 pt-3 pb-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-400"
          >
            Runtime
          </div>

          <button
            type="button"
            class="flex items-center justify-between gap-2.5 px-3 py-2 rounded-xl text-[13px] transition text-left cursor-pointer"
            :class="
              activeTab === 'audit'
                ? 'font-semibold bg-white text-zinc-900 border border-zinc-200/90 shadow-[0_1px_2px_rgba(0,0,0,0.04)]'
                : 'font-medium text-zinc-600 hover:text-zinc-900 hover:bg-zinc-200/50 border border-transparent'
            "
            @click="activeTab = 'audit'"
          >
            <span class="flex items-center gap-2.5">
              <svg
                class="w-4 h-4 shrink-0"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                viewBox="0 0 24 24"
              >
                <path
                  stroke-linecap="round"
                  stroke-linejoin="round"
                  d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2m-3 7h3m-3 4h3m-6-4h.01M9 16h.01"
                />
              </svg>
              <span>Audit</span>
            </span>
            <span
              v-if="totalPendingCount > 0"
              class="px-1.5 py-0.5 rounded-full text-[10px] font-mono bg-amber-100 text-amber-800 border border-amber-200"
            >
              {{ totalPendingCount }}
            </span>
          </button>

          <button
            type="button"
            class="flex items-center justify-between gap-2.5 px-3 py-2 rounded-xl text-[13px] transition text-left cursor-pointer"
            :class="
              activeTab === 'processes'
                ? 'font-semibold bg-white text-zinc-900 border border-zinc-200/90 shadow-[0_1px_2px_rgba(0,0,0,0.04)]'
                : 'font-medium text-zinc-600 hover:text-zinc-900 hover:bg-zinc-200/50 border border-transparent'
            "
            @click="activeTab = 'processes'"
          >
            <span class="flex items-center gap-2.5">
              <svg
                class="w-4 h-4 shrink-0"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                viewBox="0 0 24 24"
              >
                <path
                  stroke-linecap="round"
                  stroke-linejoin="round"
                  d="M8 9l3 3-3 3m5 0h3M5 20h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z"
                />
              </svg>
              <span>Processes</span>
            </span>
            <span
              class="px-1.5 py-0.5 rounded-full text-[10px] font-mono bg-emerald-50 text-emerald-700 border border-emerald-200/80"
            >
              {{ runningProcessCount }}
            </span>
          </button>

          <button
            type="button"
            class="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[13px] transition text-left cursor-pointer"
            :class="
              activeTab === 'memory'
                ? 'font-semibold bg-white text-zinc-900 border border-zinc-200/90 shadow-[0_1px_2px_rgba(0,0,0,0.04)]'
                : 'font-medium text-zinc-600 hover:text-zinc-900 hover:bg-zinc-200/50 border border-transparent'
            "
            @click="activeTab = 'memory'"
          >
            <svg
              class="w-4 h-4 shrink-0"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              viewBox="0 0 24 24"
            >
              <path
                stroke-linecap="round"
                stroke-linejoin="round"
                d="M12 6.253v13m0-13C10.832 5.477 9.246 5 7.5 5S4.168 5.477 3 6.253v13C4.168 18.477 5.754 18 7.5 18s3.332.477 4.5 1.253m0-13C13.168 5.477 14.754 5 16.5 5c1.747 0 3.332.477 4.5 1.253v13C19.832 18.477 18.247 18 16.5 18c-1.746 0-3.332.477-4.5 1.253"
              />
            </svg>
            <span>Memory</span>
          </button>
        </nav>

        <!-- Sidebar Footer: Protocol Info -->
        <div class="hidden md:block mt-4 pt-3 border-t border-zinc-200/80">
          <div class="p-3 rounded-xl bg-white border border-zinc-200/80 text-xs space-y-1.5">
            <div class="flex items-center justify-between text-zinc-500">
              <span>Protocol</span>
              <span class="font-mono text-zinc-800 font-medium">2025-03-26</span>
            </div>
            <div class="flex items-center justify-between text-zinc-500">
              <span>Mode</span>
              <span
                class="font-semibold"
                :class="
                  snapshot.config.security_mode === 'auto_approve'
                    ? 'text-amber-700'
                    : 'text-zinc-900'
                "
              >
                {{ snapshot.config.security_mode === 'auto_approve' ? 'Auto' : 'Rule' }}
              </span>
            </div>
            <div class="flex items-center justify-between text-zinc-500">
              <span>Version</span>
              <span class="font-mono text-zinc-600">v0.1.0</span>
            </div>
          </div>
        </div>
      </aside>

      <!-- Main Scrollable Content Area -->
      <section ref="mainScrollRef" class="flex-1 overflow-y-auto p-4 sm:p-6 bg-paper-50">
        <div v-if="loading" class="text-xs text-zinc-500 py-8 text-center">
          Loading local configuration...
        </div>

        <!-- ============================================================= -->
        <!-- MODULE 1: Network                                             -->
        <!-- ============================================================= -->
        <div v-else-if="activeTab === 'network'" class="space-y-5">
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 class="text-lg font-bold text-zinc-900 tracking-tight">Network</h1>
              <p class="text-xs text-zinc-500 mt-0.5">
                Configure the local listener, public tunnel URL, and MCP endpoints.
              </p>
            </div>
            <button
              type="button"
              class="px-3.5 py-1.5 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-medium transition shadow-sm cursor-pointer"
              @click="handleSaveNetwork"
            >
              Save
            </button>
          </div>

          <div class="card-surface rounded-2xl p-5 space-y-5">

            <div class="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <!-- Local Bind Address -->
              <div class="space-y-2">
                <div class="flex items-center justify-between">
                  <div class="flex items-center gap-1.5">
                    <label class="text-xs font-medium text-zinc-700">Listen Host</label>
                    <HintTooltip
                      v-if="listenHostInput.trim() === '0.0.0.0'"
                      variant="warning"
                      aria-label="LAN exposure risk notice"
                    >
                      Binding to <code class="font-mono font-semibold">0.0.0.0</code> exposes the MCP port to other devices on your LAN. Use only on trusted networks or behind a firewall.
                    </HintTooltip>
                  </div>
                  <div class="flex items-center gap-1">
                    <button
                      type="button"
                      class="px-2 py-0.5 rounded-md text-[11px] font-mono bg-paper-100 hover:bg-paper-200 text-zinc-700 border border-zinc-200 transition cursor-pointer"
                      @click="listenHostInput = '127.0.0.1'"
                    >
                      127.0.0.1
                    </button>
                    <button
                      type="button"
                      class="px-2 py-0.5 rounded-md text-[11px] font-mono bg-amber-50 hover:bg-amber-100 text-amber-800 border border-amber-200 transition cursor-pointer"
                      @click="listenHostInput = '0.0.0.0'"
                    >
                      0.0.0.0
                    </button>
                  </div>
                </div>
                <input
                  v-model="listenHostInput"
                  type="text"
                  class="w-full px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 focus:border-zinc-900 focus:bg-white focus:outline-none text-sm font-mono text-zinc-900 transition"
                  placeholder="127.0.0.1 or LAN / Tailscale IP"
                />
              </div>

              <!-- Local Port -->
              <div class="space-y-2">
                <div class="flex items-center gap-1.5">
                  <label class="text-xs font-medium text-zinc-700">Listen Port (1024–65535)</label>
                  <HintTooltip variant="info" aria-label="Port configuration info">
                    Use a non-privileged port. Saving changes gracefully restarts the local server.
                  </HintTooltip>
                </div>
                <input
                  v-model.number="listenPortInput"
                  type="number"
                  min="1024"
                  max="65535"
                  class="w-full px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 focus:border-zinc-900 focus:bg-white focus:outline-none text-sm font-mono text-zinc-900 transition"
                />
              </div>

              <!-- Public Base URL -->
              <div class="space-y-2 lg:col-span-2">
                <div class="flex items-center gap-1.5">
                  <label class="text-xs font-medium text-zinc-700">
                    Public Base URL
                  </label>
                  <HintTooltip variant="warning" aria-label="Public URL change notice">
                    Changing the public URL invalidates existing OAuth 2.1 tokens; remote clients will need to re-authorize.
                  </HintTooltip>
                </div>
                <input
                  v-model="publicBaseUrlInput"
                  type="url"
                  class="w-full px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 focus:border-zinc-900 focus:bg-white focus:outline-none text-sm font-mono text-zinc-900 transition"
                  placeholder="https://your-domain.example.com"
                />
                <div class="flex items-center pt-0.5">
                  <label
                    class="inline-flex items-center gap-2 cursor-pointer text-xs text-zinc-700 select-none"
                  >
                    <input
                      v-model="trustForwardedHostInput"
                      type="checkbox"
                      class="w-4 h-4 rounded border-zinc-300 text-zinc-900 accent-zinc-900"
                    />
                    <span>
                      Trust
                      <code class="font-mono text-zinc-900 bg-paper-100 px-1 rounded">
                        X-Forwarded-Host
                      </code>
                      header
                    </span>
                  </label>
                </div>
              </div>
            </div>

            <!-- Generated Endpoints Display -->
            <div class="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
              <div
                class="p-3 rounded-xl bg-paper-100 border border-zinc-200/80 flex items-center justify-between gap-2"
              >
                <div class="min-w-0">
                  <div class="text-[11px] text-zinc-500 mb-0.5">Local Endpoint</div>
                  <div class="text-xs font-mono font-medium text-emerald-800 truncate select-text">
                    {{ localEndpoint }}
                  </div>
                </div>
                <button
                  type="button"
                  class="px-2.5 py-1.5 rounded-lg bg-white hover:bg-zinc-50 text-zinc-700 border border-zinc-200 text-xs font-medium shrink-0 transition cursor-pointer"
                  @click="copyText(localEndpoint, 'Copied local MCP endpoint')"
                >
                  Copy
                </button>
              </div>
              <div
                class="p-3 rounded-xl bg-paper-100 border border-zinc-200/80 flex items-center justify-between gap-2"
              >
                <div class="min-w-0">
                  <div class="text-[11px] text-zinc-500 mb-0.5">Public Endpoint</div>
                  <div class="text-xs font-mono font-medium text-blue-800 truncate select-text">
                    {{ publicEndpoint }}
                  </div>
                </div>
                <button
                  type="button"
                  class="px-2.5 py-1.5 rounded-lg bg-white hover:bg-zinc-50 text-zinc-700 border border-zinc-200 text-xs font-medium shrink-0 transition cursor-pointer"
                  @click="copyText(publicEndpoint, 'Copied public MCP endpoint')"
                >
                  Copy
                </button>
              </div>
            </div>
          </div>

          <!-- Startup Settings Card -->
          <div class="card-surface rounded-2xl p-5">
            <div class="flex flex-wrap items-center justify-between gap-4">
              <div class="space-y-0.5">
                <h2 class="text-sm font-semibold text-zinc-900">Launch at Login</h2>
                <p class="text-xs text-zinc-500">
                  Start Workport silently in the background (tray only, no window) when you sign in.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                :aria-checked="snapshot.autostart_enabled"
                aria-label="Launch at Login"
                :disabled="autostartBusy"
                class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed"
                :class="
                  snapshot.autostart_enabled
                    ? 'bg-zinc-900 border-zinc-900'
                    : 'bg-paper-200 border-zinc-300'
                "
                @click="handleToggleAutostart"
              >
                <span
                  class="inline-block h-4 w-4 rounded-full bg-white shadow-sm transition-transform"
                  :class="snapshot.autostart_enabled ? 'translate-x-5.5' : 'translate-x-1'"
                />
              </button>
            </div>
          </div>
        </div>

        <!-- ============================================================= -->
        <!-- MODULE 2: Skill                                               -->
        <!-- ============================================================= -->
        <div v-else-if="activeTab === 'templates'" class="space-y-5">
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 class="text-lg font-bold text-zinc-900 tracking-tight">Skill</h1>
              <p class="text-xs text-zinc-500 mt-0.5">
                Copy this SKILL.md into any Skills-compatible AI client or system prompt.
              </p>
            </div>
            <button
              type="button"
              class="px-3.5 py-1.5 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-medium transition shadow-sm cursor-pointer"
              @click="copyText(generatedClientPrompt, 'Copied SKILL.md')"
            >
              Copy
            </button>
          </div>

          <div class="card-surface rounded-2xl p-5">
            <pre
              class="p-4 rounded-xl bg-paper-100 border border-zinc-200/80 text-xs leading-relaxed font-mono text-zinc-800 whitespace-pre-wrap select-text"
            >{{ generatedClientPrompt }}</pre>
          </div>
        </div>

        <!-- ============================================================= -->
        <!-- MODULE 3: Credentials                                         -->
        <!-- ============================================================= -->
        <div v-else-if="activeTab === 'auth'" class="space-y-5">
          <div>
            <h1 class="text-lg font-bold text-zinc-900 tracking-tight">Credentials</h1>
            <p class="text-xs text-zinc-500 mt-0.5">
              Manage Bearer tokens, OAuth 2.1 clients, and the passphrase fallback.
            </p>
          </div>

          <!-- Static Bearer Token Management -->
          <div class="card-surface rounded-2xl p-5 space-y-4">
            <div
              class="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-100 pb-3"
            >
              <div>
                <h2 class="text-sm font-semibold text-zinc-900 flex items-center gap-2">
                  <span class="w-1.5 h-4 rounded-full bg-zinc-900" />
                  Bearer Tokens
                </h2>
                <p class="text-xs text-zinc-500 mt-0.5">
                  For scripts and CLI clients without OAuth 2.1 support.
                </p>
              </div>
              <button
                type="button"
                class="px-3 py-1.5 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-medium transition shadow-sm cursor-pointer"
                @click="showCreateTokenForm = true"
              >
                + New Token
              </button>
            </div>

            <!-- One-time Plaintext Token Reveal Box -->
            <div
              v-if="justCreatedToken"
              class="p-4 rounded-xl bg-emerald-50 border border-emerald-200 space-y-2"
            >
              <div class="flex items-center justify-between">
                <span class="text-xs font-semibold text-emerald-900">
                  Token created — copy it now; it won't be shown again
                </span>
                <button
                  type="button"
                  class="text-emerald-700 hover:text-emerald-950 text-xs cursor-pointer"
                  @click="justCreatedToken = null"
                >
                  Dismiss
                </button>
              </div>
              <div class="flex items-center gap-2">
                <code
                  class="flex-1 p-2.5 rounded-lg bg-white font-mono text-xs text-emerald-900 break-all border border-emerald-200 select-text"
                >
                  {{ justCreatedToken.raw_token }}
                </code>
                <button
                  type="button"
                  class="px-3 py-2 rounded-lg bg-emerald-700 hover:bg-emerald-800 text-white text-xs font-medium shrink-0 transition cursor-pointer"
                  @click="copyText(justCreatedToken.raw_token, 'Copied token')"
                >
                  Copy
                </button>
              </div>
            </div>

            <!-- Token List -->
            <div v-if="bearerTokens.length === 0" class="py-6 text-center text-xs text-zinc-400">
              No Bearer tokens yet
            </div>
            <div v-else class="divide-y divide-zinc-100">
              <div
                v-for="t in bearerTokens"
                :key="t.id"
                class="py-3 flex flex-wrap items-center justify-between gap-3"
              >
                <div class="space-y-1.5">
                  <div class="flex items-center gap-2">
                    <span class="text-xs font-semibold text-zinc-900">{{ t.name }}</span>
                    <code
                      class="text-[11px] font-mono text-zinc-600 bg-paper-100 border border-zinc-200 px-1.5 py-0.5 rounded"
                    >
                      {{ t.token_prefix }}
                    </code>
                    <span
                      v-if="!t.revoked"
                      class="px-1.5 py-0.5 rounded text-[10px] font-medium bg-emerald-50 text-emerald-700 border border-emerald-200"
                    >
                      Active
                    </span>
                    <span
                      v-else
                      class="px-1.5 py-0.5 rounded text-[10px] bg-zinc-100 text-zinc-500 border border-zinc-200 line-through"
                    >
                      Revoked
                    </span>
                  </div>
                  <div class="flex flex-wrap gap-1.5">
                    <span
                      v-for="s in t.scopes"
                      :key="s"
                      class="px-1.5 py-0.5 rounded bg-paper-100 text-zinc-600 border border-zinc-200/70 font-mono text-[10px]"
                    >
                      {{ s }}
                    </span>
                  </div>
                </div>
                <div>
                  <button
                    v-if="!t.revoked"
                    type="button"
                    class="px-3 py-1 rounded-lg bg-white hover:bg-red-50 text-red-700 border border-zinc-200 hover:border-red-200 text-xs font-medium transition cursor-pointer"
                    @click="handleRevokeToken(t.id, t.name)"
                  >
                    Revoke
                  </button>
                  <span v-else class="text-[11px] text-zinc-400">—</span>
                </div>
              </div>
            </div>
          </div>

          <!-- Section 1.3: Authorized OAuth 2.1 Clients -->
          <div class="card-surface rounded-2xl p-5 space-y-4">
            <div
              class="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-100 pb-3"
            >
              <div>
                <h2 class="text-sm font-semibold text-zinc-900 flex items-center gap-2">
                  <span class="w-1.5 h-4 rounded-full bg-zinc-900" />
                  OAuth 2.1 Clients
                </h2>
                <p class="text-xs text-zinc-500 mt-0.5">
                  Remote clients authorized via 6-digit desktop pairing code.
                </p>
              </div>
              <label class="inline-flex items-center gap-2.5 cursor-pointer select-none">
                <span
                  class="text-xs"
                  :class="
                    oauthPairingEnabledInput ? 'text-emerald-700 font-semibold' : 'text-zinc-500'
                  "
                >
                  {{ oauthPairingEnabledInput ? 'Accepting Pairing' : 'Pairing Paused' }}
                </span>
                <input
                  v-model="oauthPairingEnabledInput"
                  type="checkbox"
                  class="w-4 h-4 rounded border-zinc-300 accent-zinc-900"
                  @change="handleToggleOAuthPairing"
                />
              </label>
            </div>

            <div
              v-if="!oauthPairingEnabledInput"
              class="p-3 rounded-xl bg-amber-50 border border-amber-200 text-amber-900 text-xs"
            >
              New OAuth pairing requests are currently rejected. Existing paired clients continue to work normally.
            </div>

            <div
              v-if="oauthClients.length === 0"
              class="p-6 rounded-xl bg-paper-50 border border-dashed border-zinc-300 text-center space-y-1.5"
            >
              <div class="text-xs font-semibold text-zinc-700">
                No OAuth clients yet
              </div>
              <p class="text-[11px] text-zinc-500">
                Connect from ChatGPT, Claude.ai, or Gemini using your public endpoint to pair.
              </p>
            </div>

            <div v-else class="space-y-3">
              <div
                v-for="c in oauthClients"
                :key="c.client_id"
                class="p-3.5 rounded-xl bg-paper-50 border border-zinc-200/80 flex flex-wrap items-center justify-between gap-3"
              >
                <div class="space-y-1 min-w-0 flex-1">
                  <div class="text-xs font-semibold text-zinc-900 flex items-center gap-2">
                    <span>{{ c.client_name }}</span>
                    <span
                      class="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 text-[10px] font-medium"
                    >
                      OAuth 2.1
                    </span>
                  </div>
                  <div class="text-[11px] font-mono text-zinc-500 truncate select-text">
                    Redirect URIs: {{ c.redirect_uris.join(', ') }}
                  </div>
                </div>
                <button
                  type="button"
                  class="px-3 py-1.5 rounded-lg bg-white hover:bg-red-50 text-red-700 border border-zinc-200 hover:border-red-200 text-xs font-medium shrink-0 transition cursor-pointer"
                  @click="handleRevokeOAuthClient(c.client_id, c.client_name)"
                >
                  Revoke
                </button>
              </div>
            </div>
          </div>
        </div>

        <!-- ============================================================= -->
        <!-- MODULE 4: Allowed Paths                                       -->
        <!-- ============================================================= -->
        <div v-else-if="activeTab === 'paths'" class="space-y-5">
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div class="flex items-center gap-1.5">
                <h1 class="text-lg font-bold text-zinc-900 tracking-tight">Allowed Paths</h1>
                <HintTooltip
                  v-if="hasBroadPathWarning"
                  variant="danger"
                  aria-label="Broad path risk notice"
                >
                  Includes root (<code class="font-mono font-semibold">/</code>) or home (<code class="font-mono font-semibold">~</code>). Prefer authorizing specific project folders.
                </HintTooltip>
              </div>
              <p class="text-xs text-zinc-500 mt-0.5">
                Remote agents can only access files and run commands inside these directories.
              </p>
            </div>
            <div class="flex items-center gap-2">
              <button
                type="button"
                class="px-3 py-1.5 rounded-xl bg-white hover:bg-zinc-50 text-zinc-800 border border-zinc-300 text-xs font-medium flex items-center gap-1.5 transition shadow-[0_1px_1px_rgba(0,0,0,0.03)] cursor-pointer disabled:opacity-50"
                @click="handlePickDirectory"
              >
                <svg
                  class="w-3.5 h-3.5 text-zinc-600"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2"
                  viewBox="0 0 24 24"
                >
                  <path
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"
                  />
                </svg>
                Choose Folder
              </button>
              <button
                type="button"
                class="px-3 py-1.5 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-medium transition shadow-sm cursor-pointer"
                @click="showAddPathModal = true"
              >
                + Add Path
              </button>
            </div>
          </div>

          <div class="card-surface rounded-2xl p-5 space-y-4">
            <!-- Whitelist Items -->
            <div
              v-if="snapshot.config.allowed_paths.length === 0"
              class="p-5 rounded-xl bg-paper-50 border border-dashed border-zinc-300 text-center space-y-1"
            >
              <div class="text-xs font-semibold text-amber-800">
                No paths allowed — disk access is blocked by default
              </div>
              <p class="text-[11px] text-zinc-500">
                Add a project folder to grant remote agent access.
              </p>
            </div>

            <div v-else class="space-y-2">
              <div
                v-for="p in snapshot.config.allowed_paths"
                :key="p"
                class="p-2.5 rounded-xl border flex items-center justify-between gap-2"
                :class="
                  isBroadPath(p)
                    ? 'bg-red-50/60 border-red-200'
                    : 'bg-paper-50 border-zinc-200/80'
                "
              >
                <div class="flex items-center gap-2 min-w-0">
                  <svg
                    class="w-4 h-4 shrink-0"
                    :class="isBroadPath(p) ? 'text-red-500' : 'text-zinc-400'"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                    viewBox="0 0 24 24"
                  >
                    <path
                      stroke-linecap="round"
                      stroke-linejoin="round"
                      d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"
                    />
                  </svg>
                  <code
                    class="text-xs font-mono truncate select-text"
                    :class="isBroadPath(p) ? 'text-red-800 font-semibold' : 'text-zinc-800'"
                  >
                    {{ p }}
                  </code>
                  <span
                    v-if="isBroadPath(p)"
                    class="px-1.5 py-0.5 rounded bg-red-100 text-red-800 text-[10px] font-medium shrink-0"
                  >
                    Broad Scope
                  </span>
                </div>
                <button
                  type="button"
                  class="px-2.5 py-1 rounded-lg hover:bg-red-50 text-zinc-500 hover:text-red-700 text-xs transition shrink-0 cursor-pointer"
                  @click="handleRemovePath(p)"
                >
                  Remove
                </button>
              </div>
            </div>
          </div>
        </div>

        <!-- ============================================================= -->
        <!-- MODULE 5: Policy Rules                                        -->
        <!-- ============================================================= -->
        <div v-else-if="activeTab === 'rules'" class="space-y-5">
          <div>
            <h1 class="text-lg font-bold text-zinc-900 tracking-tight">Rules</h1>
            <p class="text-xs text-zinc-500 mt-0.5">
              Manage tool policies, blocked paths, and protected write paths.
            </p>
          </div>

          <RulesEditorCard :rules-config="rulesConfig" @save="saveRulesConfig" />
        </div>

        <!-- ============================================================= -->
        <!-- MODULE 6: Audit Logs                                          -->
        <!-- ============================================================= -->
        <div v-else-if="activeTab === 'audit'" class="space-y-5">
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 class="text-lg font-bold text-zinc-900 tracking-tight">Audit Logs</h1>
              <p class="text-xs text-zinc-500 mt-0.5">
                Review tool calls, policy decisions, and sanitized arguments.
              </p>
            </div>
            <div class="flex items-center gap-2">
              <button
                type="button"
                class="px-3 py-1.5 rounded-xl bg-amber-50 hover:bg-amber-100 text-amber-900 border border-amber-200 text-xs font-medium transition cursor-pointer"
                @click="handleOpenPendingApprovals"
              >
                Pending ({{ totalPendingCount }})
              </button>
              <button
                type="button"
                role="switch"
                :aria-checked="auditAutoRefresh"
                class="px-3 py-1.5 rounded-xl border text-xs font-medium flex items-center gap-2 transition cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-zinc-900"
                :class="
                  auditAutoRefresh
                    ? 'bg-port-50/80 border-port-200 text-port-800 hover:bg-port-50'
                    : 'bg-white hover:bg-zinc-50 text-zinc-700 border-zinc-200'
                "
                @click="handleToggleAuditAutoRefresh"
              >
                <span
                  class="w-1.5 h-1.5 rounded-full transition-colors"
                  :class="auditAutoRefresh ? 'bg-port-600 animate-pulse' : 'bg-zinc-300'"
                />
                <span>Auto Refresh</span>
                <span
                  aria-hidden="true"
                  class="relative inline-flex h-4 w-7 shrink-0 items-center rounded-full transition-colors duration-200"
                  :class="auditAutoRefresh ? 'bg-port-600' : 'bg-zinc-200'"
                >
                  <span
                    class="inline-block h-3 w-3 rounded-full bg-white shadow-sm transition-transform duration-200"
                    :class="auditAutoRefresh ? 'translate-x-3.5' : 'translate-x-0.5'"
                  />
                </span>
              </button>
            </div>
          </div>

          <!-- Filter Bar -->
          <div class="card-surface rounded-2xl p-3 flex flex-wrap items-center gap-3">
            <div class="relative flex-1 min-w-[200px]">
              <svg
                class="w-4 h-4 text-zinc-400 absolute left-3 top-2.5"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                viewBox="0 0 24 24"
              >
                <path
                  stroke-linecap="round"
                  stroke-linejoin="round"
                  d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"
                />
              </svg>
              <input
                v-model="auditToolFilter"
                type="text"
                placeholder="Search by tool, path, or command (e.g., edit_file, App.vue, pnpm)..."
                class="w-full pl-9 pr-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 focus:border-zinc-900 focus:bg-white focus:outline-none text-xs text-zinc-900"
              />
            </div>
            <div
              class="flex items-center bg-paper-100 p-1 rounded-xl border border-zinc-200/80 text-xs"
            >
              <button
                type="button"
                class="px-3 py-1 rounded-lg transition cursor-pointer"
                :class="
                  auditStatusFilter === 'all'
                    ? 'bg-white text-zinc-900 font-medium shadow-sm'
                    : 'text-zinc-500 hover:text-zinc-900'
                "
                @click="auditStatusFilter = 'all'"
              >
                All
              </button>
              <button
                type="button"
                class="px-3 py-1 rounded-lg transition cursor-pointer"
                :class="
                  auditStatusFilter === 'success'
                    ? 'bg-white text-zinc-900 font-medium shadow-sm'
                    : 'text-zinc-500 hover:text-zinc-900'
                "
                @click="auditStatusFilter = 'success'"
              >
                Success
              </button>
              <button
                type="button"
                class="px-3 py-1 rounded-lg transition cursor-pointer"
                :class="
                  auditStatusFilter === 'failed'
                    ? 'bg-white text-zinc-900 font-medium shadow-sm'
                    : 'text-zinc-500 hover:text-zinc-900'
                "
                @click="auditStatusFilter = 'failed'"
              >
                Failed
              </button>
            </div>
          </div>

          <!-- Audit Log List -->
          <div
            v-if="filteredAuditLogs.length === 0"
            class="p-10 rounded-2xl bg-white border border-dashed border-zinc-300 text-center text-xs text-zinc-400"
          >
            No matching logs
          </div>

          <TransitionGroup
            v-else
            tag="div"
            :name="auditTransitionActive ? 'audit-log' : ''"
            :css="auditTransitionActive"
            class="space-y-2.5"
          >
            <details
              v-for="log in filteredAuditLogs"
              :key="log.id"
              class="group card-surface rounded-2xl overflow-hidden audit-log-card"
              :class="{ 'audit-log-fresh': freshAuditLogIds.has(log.id) }"
            >
              <summary
                class="px-4 py-3 flex items-center justify-between gap-3 cursor-pointer hover:bg-paper-50 list-none"
              >
                <div class="flex items-center gap-2.5 min-w-0 flex-1">
                  <span class="font-mono text-[11px] text-zinc-400 shrink-0">
                    {{ formatAuditTime(log.timestamp) }}
                  </span>
                  <code
                    class="px-2 py-0.5 rounded-md bg-paper-100 text-zinc-900 border border-zinc-200 font-mono text-xs font-semibold shrink-0"
                  >
                    {{ log.tool_name }}
                  </code>
                  <span
                    class="text-xs font-mono text-zinc-600 truncate"
                    :title="formatAuditSummary(log)"
                  >
                    {{ formatAuditSummary(log) }}
                  </span>
                </div>
                <div class="flex items-center gap-2.5 text-xs shrink-0">
                  <span class="px-2 py-0.5 rounded-md bg-paper-100 text-zinc-700 text-[11px]">
                    {{ log.decision }}
                  </span>
                  <span
                    v-if="log.status === 'ok' || log.status === 'success'"
                    class="px-2 py-0.5 rounded-md bg-emerald-50 text-emerald-700 border border-emerald-200 text-[11px] font-medium"
                  >
                    OK
                  </span>
                  <span
                    v-else
                    class="px-2 py-0.5 rounded-md bg-red-50 text-red-700 border border-red-200 text-[11px] font-medium"
                  >
                    Failed
                  </span>
                  <span class="font-mono text-[11px] text-zinc-400 w-14 text-right">
                    {{ log.duration_ms !== null ? `${log.duration_ms} ms` : '-' }}
                  </span>
                </div>
              </summary>
              <div class="px-4 pb-3.5 pt-2.5 border-t border-zinc-100 bg-paper-50 space-y-2">
                <div class="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-500">
                  <span>Arguments</span>
                  <span class="font-mono text-zinc-400 select-text">
                    Actor: {{ log.actor_type }} · {{ log.actor_id }}
                  </span>
                </div>
                <pre
                  class="p-3 rounded-xl bg-white border border-zinc-200 font-mono text-[11px] text-zinc-800 overflow-x-auto select-text"
                >{{ formatAuditParams(log.sanitized_args) }}</pre>
              </div>
            </details>
          </TransitionGroup>

          <!-- Audit Log Infinite Scroll Footer -->
          <div
            v-if="auditLogs.length > 0"
            ref="auditLoadMoreSentinelRef"
            class="py-3 flex items-center justify-center text-xs text-zinc-400"
          >
            <span v-if="auditLoadingMore" class="flex items-center gap-2 text-zinc-500">
              <span class="w-1.5 h-1.5 rounded-full bg-port-600 animate-pulse" />
              Loading older logs...
            </span>
            <button
              v-else-if="auditHasMore"
              type="button"
              class="px-3 py-1 rounded-lg text-zinc-500 hover:text-zinc-800 hover:bg-paper-100 transition cursor-pointer"
              @click="loadMoreAuditLogs"
            >
              Load more
            </button>
            <span v-else class="text-[11px] text-zinc-400">
              All {{ auditLogs.length }} logs loaded
            </span>
          </div>
        </div>

        <!-- ============================================================= -->
        <!-- MODULE 7: Background Processes                                -->
        <!-- ============================================================= -->
        <ProcessesPanel
          v-else-if="activeTab === 'processes'"
          :processes="bgProcesses"
          :read-logs="readProcessLogs"
          @refresh="refreshProcesses"
          @stop="stopProcess"
          @stop-all="stopAllProcesses"
        />

        <!-- ============================================================= -->
        <!-- MODULE 8: Development Memory                                  -->
        <!-- ============================================================= -->
        <MemoryPanel
          v-else-if="activeTab === 'memory'"
          :memories="memories"
          :read-memory="readMemoryDoc"
          :save-memory="saveMemoryDoc"
          @refresh="refreshMemories"
          @delete="deleteMemoryDoc"
        />
      </section>
    </div>

    <!-- Global OAuth Pairing Verification Modal (Browser Preview Fallback; Tauri uses standalone approval window) -->
    <OAuthApprovalModal
      v-if="!inTauri && activeOAuthApproval"
      :approval="activeOAuthApproval"
      :queue-total="totalPendingCount"
      @reject="handleRejectOAuth"
    />

    <!-- Global Live Tool Approval Modal (Browser Preview Fallback) -->
    <ToolApprovalModal
      v-else-if="!inTauri && activeToolApproval"
      :approval="activeToolApproval"
      :queue-total="totalPendingCount"
      @resolve="handleResolveTool"
    />

    <!-- Auto-Approve Mode Confirmation Modal -->
    <AutoModeConfirmModal
      v-if="showAutoModeModal"
      @cancel="showAutoModeModal = false"
      @confirm="confirmAutoMode"
    />

    <!-- Create Static Bearer Token Modal -->
    <Teleport to="body">
      <div
        v-if="showCreateTokenForm"
        role="dialog"
        aria-modal="true"
        aria-labelledby="create-token-modal-title"
        class="fixed inset-0 z-50 bg-paper-50/75 backdrop-blur-md flex items-center justify-center p-4"
        @click.self="showCreateTokenForm = false"
      >
        <div class="w-full max-w-lg bg-white border border-zinc-200 rounded-2xl shadow-2xl p-6 space-y-5">
          <div class="flex items-center justify-between border-b border-zinc-100 pb-3">
            <h3 id="create-token-modal-title" class="text-sm font-bold text-zinc-900">
              New Bearer Token
            </h3>
            <button
              type="button"
              class="text-zinc-400 hover:text-zinc-700 p-1 rounded-lg transition cursor-pointer"
              aria-label="Close"
              @click="showCreateTokenForm = false"
            >
              ✕
            </button>
          </div>

          <div class="space-y-4">
            <div class="space-y-1.5">
              <label class="text-xs font-medium text-zinc-700">Token Name</label>
              <input
                v-model="newTokenName"
                type="text"
                placeholder="e.g., Local CI Script / Cursor Bridge"
                class="w-full px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 focus:border-zinc-900 focus:bg-white focus:outline-none text-xs text-zinc-900"
                @keyup.enter="handleCreateToken"
              />
            </div>
            <div class="space-y-2">
              <label class="text-xs font-medium text-zinc-700">Scopes</label>
              <div class="grid grid-cols-2 sm:grid-cols-3 gap-2 text-xs">
                <label
                  v-for="scope in ALL_SCOPES"
                  :key="scope"
                  class="flex items-center gap-2 p-2 rounded-lg bg-paper-50 border border-zinc-200 cursor-pointer hover:border-zinc-400"
                >
                  <input
                    type="checkbox"
                    :checked="newTokenScopes.includes(scope)"
                    class="rounded accent-zinc-900"
                    @change="toggleNewTokenScope(scope)"
                  />
                  <span class="font-mono text-zinc-800">{{ scope }}</span>
                </label>
              </div>
            </div>
          </div>

          <div class="flex justify-end gap-2 pt-1">
            <button
              type="button"
              class="px-4 py-2 rounded-xl bg-white hover:bg-zinc-50 text-zinc-700 border border-zinc-200 text-xs font-medium transition cursor-pointer"
              @click="showCreateTokenForm = false"
            >
              Cancel
            </button>
            <button
              type="button"
              class="px-4 py-2 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-semibold transition cursor-pointer"
              @click="handleCreateToken"
            >
              Create Token
            </button>
          </div>
        </div>
      </div>
    </Teleport>

    <!-- Manually Add Allowed Path Modal -->
    <Teleport to="body">
      <div
        v-if="showAddPathModal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="add-path-modal-title"
        class="fixed inset-0 z-50 bg-paper-50/75 backdrop-blur-md flex items-center justify-center p-4"
        @click.self="showAddPathModal = false"
      >
        <div class="w-full max-w-md bg-white border border-zinc-200 rounded-2xl shadow-2xl p-6 space-y-5">
          <div class="flex items-center justify-between border-b border-zinc-100 pb-3">
            <h3 id="add-path-modal-title" class="text-sm font-bold text-zinc-900">
              Add Allowed Path
            </h3>
            <button
              type="button"
              class="text-zinc-400 hover:text-zinc-700 p-1 rounded-lg transition cursor-pointer"
              aria-label="Close"
              @click="showAddPathModal = false"
            >
              ✕
            </button>
          </div>

          <div class="space-y-1.5">
            <label class="text-xs font-medium text-zinc-700">Absolute Path</label>
            <input
              v-model="manualPathInput"
              type="text"
              placeholder="e.g., /Users/alex/workspace/my-app"
              class="w-full px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 focus:border-zinc-900 focus:bg-white focus:outline-none text-xs font-mono text-zinc-900"
              @keyup.enter="handleAddManualPath"
            />
          </div>

          <div class="flex justify-end gap-2 pt-1">
            <button
              type="button"
              class="px-4 py-2 rounded-xl bg-white hover:bg-zinc-50 text-zinc-700 border border-zinc-200 text-xs font-medium transition cursor-pointer"
              @click="showAddPathModal = false"
            >
              Cancel
            </button>
            <button
              type="button"
              class="px-4 py-2 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-semibold transition cursor-pointer"
              @click="handleAddManualPath"
            >
              Add Path
            </button>
          </div>
        </div>
      </div>
    </Teleport>

    <!-- Toast Notifications Container -->
    <div class="fixed bottom-5 right-5 z-[60] flex flex-col gap-2 pointer-events-none">
      <div
        v-for="t in toasts"
        :key="t.id"
        class="pointer-events-auto px-4 py-2.5 rounded-xl border text-xs font-medium shadow-lg transition-all duration-300"
        :class="toastStyleClass(t.type)"
      >
        {{ t.message }}
      </div>
    </div>
  </div>
</template>
