<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import type {
  CommandMatchMode,
  PermissionRule,
  RuleAction,
  RulesConfig,
} from '../types/workport'
import { useToast } from '../composables/useToast'
import HintTooltip from './HintTooltip.vue'

const props = defineProps<{
  rulesConfig: RulesConfig
}>()

const emit = defineEmits<{
  save: [next: RulesConfig]
}>()

const { showToast } = useToast()

// Rule modal (shared for create / edit)
const showRuleModal = ref(false)
const editingRuleId = ref<string | null>(null)
const toolInput = ref('run_command')
const actionInput = ref<RuleAction>('allow')
const descInput = ref('')
const pathGlobInput = ref('')
const cmdPatternInput = ref('')
const cmdMatchMode = ref<CommandMatchMode>('exact_argv')

function formatActionLabel(action: RuleAction): string {
  if (action === 'deny') return 'Deny'
  if (action === 'ask') return 'Ask'
  return 'Allow'
}

function actionBadgeClass(action: RuleAction): string {
  if (action === 'deny') return 'bg-red-50 text-red-700 border-red-200'
  if (action === 'ask') return 'bg-amber-50 text-amber-800 border-amber-200'
  return 'bg-emerald-50 text-emerald-800 border-emerald-200'
}

function openCreateRuleModal() {
  editingRuleId.value = null
  toolInput.value = 'run_command'
  actionInput.value = 'allow'
  descInput.value = ''
  pathGlobInput.value = ''
  cmdPatternInput.value = ''
  cmdMatchMode.value = 'exact_argv'
  showRuleModal.value = true
}

function openEditRuleModal(rule: PermissionRule) {
  editingRuleId.value = rule.id
  toolInput.value = rule.tool
  actionInput.value = rule.action
  descInput.value = rule.description
  pathGlobInput.value = rule.path_glob ?? ''
  cmdPatternInput.value = rule.command_pattern ? rule.command_pattern.join(' ') : ''
  cmdMatchMode.value = rule.command_match_mode ?? 'exact_argv'
  showRuleModal.value = true
}

function closeRuleModal() {
  showRuleModal.value = false
  editingRuleId.value = null
}

function handleSaveRule() {
  const tool = toolInput.value.trim()
  if (!tool) return

  const cmdParts = cmdPatternInput.value
    .trim()
    .split(/\s+/)
    .filter((s) => s.length > 0)

  if (editingRuleId.value) {
    const targetId = editingRuleId.value
    const nextRules = props.rulesConfig.rules.map((r) =>
      r.id === targetId
        ? {
            ...r,
            description: descInput.value.trim() || `${formatActionLabel(actionInput.value)} ${tool}`,
            tool,
            path_glob: pathGlobInput.value.trim() || null,
            command_pattern: cmdParts.length > 0 ? cmdParts : null,
            command_match_mode: cmdParts.length > 0 ? cmdMatchMode.value : null,
            action: actionInput.value,
          }
        : r,
    )
    emit('save', {
      ...props.rulesConfig,
      rules: nextRules,
    })
    closeRuleModal()
    showToast('Permission rule updated', 'success')
    return
  }

  const newRule: PermissionRule = {
    id: `rule-${Date.now()}`,
    description: descInput.value.trim() || `${formatActionLabel(actionInput.value)} ${tool}`,
    tool,
    path_glob: pathGlobInput.value.trim() || null,
    command_pattern: cmdParts.length > 0 ? cmdParts : null,
    command_match_mode: cmdParts.length > 0 ? cmdMatchMode.value : null,
    action: actionInput.value,
    enabled: true,
  }

  emit('save', {
    ...props.rulesConfig,
    rules: [newRule, ...props.rulesConfig.rules],
  })

  closeRuleModal()
  showToast('Permission rule added', 'success')
}

function handleToggleRule(id: string) {
  emit('save', {
    ...props.rulesConfig,
    rules: props.rulesConfig.rules.map((r) =>
      r.id === id ? { ...r, enabled: !r.enabled } : r,
    ),
  })
}

function handleDeleteRule(id: string) {
  emit('save', {
    ...props.rulesConfig,
    rules: props.rulesConfig.rules.filter((r) => r.id !== id),
  })
  showToast('Permission rule deleted', 'info')
}

// Blacklist & protected path modal (shared for create / edit)
type PathModalTarget = 'blacklist' | 'protected'
const showPathModal = ref(false)
const pathModalTarget = ref<PathModalTarget>('blacklist')
const pathModalIndex = ref<number | null>(null)
const pathModalValue = ref('')

function isHardLockedPattern(pattern: string): boolean {
  const norm = pattern.trim().replace(/\/+$/, '')
  return norm === '~/.workport/**' || norm === '~/.workport'
}

function openPathModal(target: PathModalTarget, index: number | null = null) {
  pathModalTarget.value = target
  pathModalIndex.value = index
  if (index === null) {
    pathModalValue.value = ''
  } else {
    const list =
      target === 'blacklist'
        ? props.rulesConfig.sensitive_path_blacklist
        : props.rulesConfig.protected_write_paths
    pathModalValue.value = list[index] ?? ''
  }
  showPathModal.value = true
}

function closePathModal() {
  showPathModal.value = false
  pathModalIndex.value = null
  pathModalValue.value = ''
}

function handleSavePathModal() {
  const value = pathModalValue.value.trim()
  if (!value) {
    showToast('Path pattern cannot be empty', 'warning')
    return
  }

  if (pathModalTarget.value === 'blacklist') {
    if (isHardLockedPattern(value)) {
      showToast('~/.workport/** is already hard-locked by the system', 'info')
      return
    }
    const list = props.rulesConfig.sensitive_path_blacklist
    const idx = pathModalIndex.value
    const exists = list.some((item, i) => i !== idx && item === value)
    if (exists) {
      showToast('This path pattern is already in the blacklist', 'warning')
      return
    }
    const nextList =
      idx === null ? [value, ...list] : list.map((item, i) => (i === idx ? value : item))
    emit('save', {
      ...props.rulesConfig,
      sensitive_path_blacklist: nextList,
    })
    closePathModal()
    showToast(idx === null ? 'Blacklist pattern added' : 'Blacklist pattern updated', 'success')
    return
  }

  const list = props.rulesConfig.protected_write_paths
  const idx = pathModalIndex.value
  const exists = list.some((item, i) => i !== idx && item === value)
  if (exists) {
    showToast('This path pattern is already in the protected list', 'warning')
    return
  }
  const nextList =
    idx === null ? [value, ...list] : list.map((item, i) => (i === idx ? value : item))
  emit('save', {
    ...props.rulesConfig,
    protected_write_paths: nextList,
  })
  closePathModal()
  showToast(idx === null ? 'Protected path added' : 'Protected path updated', 'success')
}

function handleDeleteBlacklist(index: number) {
  emit('save', {
    ...props.rulesConfig,
    sensitive_path_blacklist: props.rulesConfig.sensitive_path_blacklist.filter(
      (_, idx) => idx !== index,
    ),
  })
  showToast('Blacklist pattern removed', 'info')
}

function handleDeleteProtected(index: number) {
  emit('save', {
    ...props.rulesConfig,
    protected_write_paths: props.rulesConfig.protected_write_paths.filter(
      (_, idx) => idx !== index,
    ),
  })
  showToast('Protected path removed', 'info')
}

function onKeydown(e: KeyboardEvent) {
  if (e.key !== 'Escape') return
  if (showPathModal.value) {
    closePathModal()
  } else if (showRuleModal.value) {
    closeRuleModal()
  }
}

onMounted(() => {
  window.addEventListener('keydown', onKeydown)
})

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown)
})
</script>

<template>
  <!-- Section 2.2: Fine-grained Permission Rules Engine -->
  <div class="card-surface rounded-2xl p-5 space-y-4">
    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-100 pb-3">
      <div>
        <h2 class="text-sm font-semibold text-zinc-900">Policy Rules</h2>
        <div class="flex items-center gap-1.5 mt-1 text-[11px]">
          <span class="text-zinc-500">Priority:</span>
          <span
            class="px-1.5 py-0.5 rounded bg-red-50 text-red-700 border border-red-200 font-mono font-medium"
          >
            Deny
          </span>
          <span class="text-zinc-400">&gt;</span>
          <span
            class="px-1.5 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-200 font-mono font-medium"
          >
            Ask
          </span>
          <span class="text-zinc-400">&gt;</span>
          <span
            class="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-800 border border-emerald-200 font-mono font-medium"
          >
            Allow
          </span>
        </div>
      </div>
      <button
        type="button"
        class="px-3 py-1.5 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-medium transition cursor-pointer"
        @click="openCreateRuleModal"
      >
        + Add Rule
      </button>
    </div>

    <!-- Rules List -->
    <div v-if="rulesConfig.rules.length === 0" class="py-6 text-center text-xs text-zinc-400">
      No custom rules yet.
    </div>
    <div v-else class="space-y-2.5">
      <div
        v-for="r in rulesConfig.rules"
        :key="r.id"
        class="p-3.5 rounded-xl bg-paper-50 border border-zinc-200/80 flex flex-wrap items-center justify-between gap-3"
        :class="{ 'opacity-50': !r.enabled }"
      >
        <div class="space-y-1.5 min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-2">
            <span
              class="px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold border"
              :class="actionBadgeClass(r.action)"
            >
              {{ formatActionLabel(r.action) }}
            </span>
            <code
              class="text-xs font-mono text-zinc-800 bg-white border border-zinc-200 px-2 py-0.5 rounded-md"
            >
              {{ r.tool }}
            </code>
            <span class="text-xs text-zinc-800 font-medium">{{ r.description }}</span>
          </div>
          <div
            v-if="r.path_glob || (r.command_pattern && r.command_pattern.length > 0)"
            class="flex flex-wrap items-center gap-2 text-[11px] font-mono text-zinc-500"
          >
            <span
              v-if="r.path_glob"
              class="bg-white border border-zinc-200/80 px-2 py-0.5 rounded"
            >
              Path: {{ r.path_glob }}
            </span>
            <span
              v-if="r.command_pattern && r.command_pattern.length > 0"
              class="bg-white border border-zinc-200/80 px-2 py-0.5 rounded"
            >
              Cmd({{ r.command_match_mode === 'prefix_argv' ? 'prefix' : 'exact' }}):
              {{ r.command_pattern.join(' ') }}
            </span>
          </div>
        </div>
        <div class="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            class="px-2.5 py-1 rounded-lg text-xs font-medium border transition cursor-pointer"
            :class="
              r.enabled
                ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                : 'bg-white border-zinc-200 text-zinc-500'
            "
            @click="handleToggleRule(r.id)"
          >
            {{ r.enabled ? 'Enabled' : 'Disabled' }}
          </button>
          <button
            type="button"
            class="px-2.5 py-1 rounded-lg hover:bg-zinc-200/70 text-zinc-500 hover:text-zinc-900 text-xs transition cursor-pointer"
            @click="openEditRuleModal(r)"
          >
            Edit
          </button>
          <button
            type="button"
            class="px-2.5 py-1 rounded-lg hover:bg-red-50 text-zinc-500 hover:text-red-700 text-xs transition cursor-pointer"
            @click="handleDeleteRule(r.id)"
          >
            Delete
          </button>
        </div>
      </div>
    </div>
  </div>

  <!-- Section 2.3: Editable Protection Lists -->
  <div class="grid grid-cols-1 lg:grid-cols-2 gap-5">
    <!-- Sensitive Path Blacklist -->
    <div class="card-surface rounded-2xl p-5 space-y-3.5">
      <div class="flex items-center justify-between gap-2 border-b border-zinc-100 pb-3">
        <div class="flex items-center gap-1.5">
          <h3 class="text-sm font-semibold text-zinc-900">Blocked Paths</h3>
          <HintTooltip variant="info" aria-label="Blocked paths info">
            Matching paths are completely hidden from remote agents and cannot be read, written, or listed.
          </HintTooltip>
          <span
            class="px-1.5 py-0.5 rounded-md bg-paper-100 text-zinc-500 border border-zinc-200 text-[10px] font-mono"
          >
            {{ rulesConfig.sensitive_path_blacklist.length + 1 }}
          </span>
        </div>
        <button
          type="button"
          class="px-2.5 py-1 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-medium shrink-0 transition cursor-pointer"
          @click="openPathModal('blacklist')"
        >
          + Add
        </button>
      </div>

      <div class="space-y-1.5 font-mono text-xs max-h-80 overflow-y-auto pr-0.5">
        <!-- Fixed Hard-locked Entry -->
        <div
          class="px-3 py-2 rounded-xl bg-red-50 border border-red-200 flex items-center justify-between gap-2"
        >
          <span class="text-red-800 font-semibold truncate">~/.workport/**</span>
          <span
            class="px-1.5 py-0.5 rounded bg-red-100 text-red-800 text-[10px] font-sans font-semibold shrink-0"
          >
            Locked
          </span>
        </div>

        <!-- Editable Blacklist Entries -->
        <div
          v-for="(pattern, idx) in rulesConfig.sensitive_path_blacklist"
          :key="`blk-${idx}-${pattern}`"
          class="px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200/80 text-zinc-800 flex items-center justify-between gap-2"
        >
          <span class="truncate select-text" :title="pattern">{{ pattern }}</span>
          <div class="flex items-center gap-1 shrink-0 font-sans">
            <button
              type="button"
              class="px-2 py-0.5 rounded-md hover:bg-zinc-200/70 text-zinc-500 hover:text-zinc-900 text-[11px] transition cursor-pointer"
              @click="openPathModal('blacklist', idx)"
            >
              Edit
            </button>
            <button
              type="button"
              class="px-2 py-0.5 rounded-md hover:bg-red-50 text-zinc-400 hover:text-red-700 text-[11px] transition cursor-pointer"
              @click="handleDeleteBlacklist(idx)"
            >
              Delete
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- Protected Write Paths -->
    <div class="card-surface rounded-2xl p-5 space-y-3.5">
      <div class="flex items-center justify-between gap-2 border-b border-zinc-100 pb-3">
        <div class="flex items-center gap-1.5 min-w-0">
          <h3 class="text-sm font-semibold text-zinc-900 truncate">Protected Paths</h3>
          <HintTooltip variant="warning" aria-label="Protected paths info">
            Writes to these paths always require one-time approval, even in Auto mode or with Allow rules.
          </HintTooltip>
          <span
            class="px-1.5 py-0.5 rounded-md bg-amber-50 text-amber-800 border border-amber-200 text-[10px] font-mono shrink-0"
          >
            {{ rulesConfig.protected_write_paths.length }}
          </span>
        </div>
        <button
          type="button"
          class="px-2.5 py-1 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-medium shrink-0 transition cursor-pointer"
          @click="openPathModal('protected')"
        >
          + Add
        </button>
      </div>

      <div
        v-if="rulesConfig.protected_write_paths.length === 0"
        class="p-5 rounded-xl bg-paper-50 border border-dashed border-zinc-300 text-center text-xs text-zinc-400"
      >
        No protected paths
      </div>

      <div v-else class="space-y-1.5 font-mono text-xs max-h-80 overflow-y-auto pr-0.5">
        <div
          v-for="(pattern, idx) in rulesConfig.protected_write_paths"
          :key="`prot-${idx}-${pattern}`"
          class="px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200/80 text-amber-950 flex items-center justify-between gap-2"
        >
          <span class="truncate select-text" :title="pattern">{{ pattern }}</span>
          <div class="flex items-center gap-1 shrink-0 font-sans">
            <button
              type="button"
              class="px-2 py-0.5 rounded-md hover:bg-zinc-200/70 text-zinc-500 hover:text-zinc-900 text-[11px] transition cursor-pointer"
              @click="openPathModal('protected', idx)"
            >
              Edit
            </button>
            <button
              type="button"
              class="px-2 py-0.5 rounded-md hover:bg-red-50 text-zinc-400 hover:text-red-700 text-[11px] transition cursor-pointer"
              @click="handleDeleteProtected(idx)"
            >
              Delete
            </button>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- Modal 1: Add / Edit Permission Rule -->
  <Teleport to="body">
    <div
      v-if="showRuleModal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="rule-modal-title"
      class="fixed inset-0 z-50 bg-zinc-900/45 backdrop-blur-[2px] flex items-center justify-center p-4"
      @click.self="closeRuleModal"
    >
      <div class="w-full max-w-xl bg-white border border-zinc-200 rounded-2xl shadow-2xl p-6 space-y-5">
        <div class="flex items-center justify-between border-b border-zinc-100 pb-3">
          <h3 id="rule-modal-title" class="text-sm font-bold text-zinc-900">
            {{ editingRuleId ? 'Edit Rule' : 'New Rule' }}
          </h3>
          <button
            type="button"
            class="text-zinc-400 hover:text-zinc-700 p-1 rounded-lg transition cursor-pointer"
            aria-label="Close"
            @click="closeRuleModal"
          >
            ✕
          </button>
        </div>

        <div class="space-y-4">
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div class="space-y-1.5">
              <label class="text-xs font-medium text-zinc-700">Tool or Group</label>
              <select
                v-model="toolInput"
                class="w-full px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 text-xs font-mono text-zinc-900 focus:border-zinc-900 focus:bg-white focus:outline-none"
              >
                <option value="run_command">run_command (Run shell command)</option>
                <option value="edit_file">edit_file (Edit file snippet)</option>
                <option value="write_file">write_file (Create/overwrite file)</option>
                <option value="manage_file">manage_file (Move/rename/delete)</option>
                <option value="http_request">http_request (HTTP request)</option>
                <option value="group:read_only">group:read_only (Read-only tools)</option>
                <option value="group:file_write">group:file_write (File write tools)</option>
                <option value="group:exec">group:exec (Execution tools)</option>
                <option value="group:memory_write">group:memory_write (Memory write tools)</option>
              </select>
            </div>
            <div class="space-y-1.5">
              <label class="text-xs font-medium text-zinc-700">Action</label>
              <select
                v-model="actionInput"
                class="w-full px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 text-xs font-mono text-zinc-900 focus:border-zinc-900 focus:bg-white focus:outline-none"
              >
                <option value="allow">Allow — Run automatically</option>
                <option value="ask">Ask — Prompt for approval</option>
                <option value="deny">Deny — Always block</option>
              </select>
            </div>
          </div>

          <div class="space-y-1.5">
            <label class="text-xs font-medium text-zinc-700">Description</label>
            <input
              v-model="descInput"
              type="text"
              placeholder="e.g., Allow running unit tests in frontend workspace"
              class="w-full px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 text-xs text-zinc-900 focus:border-zinc-900 focus:bg-white focus:outline-none"
            />
          </div>

          <div class="space-y-1.5">
            <label class="text-xs font-medium text-zinc-700">Path Glob (optional)</label>
            <input
              v-model="pathGlobInput"
              type="text"
              placeholder="e.g., /Users/alex/projects/web/**"
              class="w-full px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 text-xs font-mono text-zinc-900 focus:border-zinc-900 focus:bg-white focus:outline-none"
            />
          </div>

          <div class="space-y-1.5">
            <div class="flex items-center gap-1.5">
              <label class="text-xs font-medium text-zinc-700">Command Pattern (optional)</label>
              <HintTooltip
                v-if="cmdMatchMode === 'prefix_argv'"
                variant="warning"
                aria-label="Prefix match risk notice"
              >
                Prefix match allows any trailing arguments. Use carefully with Allow rules.
              </HintTooltip>
            </div>
            <div class="flex gap-2">
              <input
                v-model="cmdPatternInput"
                type="text"
                placeholder="e.g., npm test or git status"
                class="flex-1 px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 text-xs font-mono text-zinc-900 focus:border-zinc-900 focus:bg-white focus:outline-none"
              />
              <select
                v-model="cmdMatchMode"
                class="px-2.5 py-2 rounded-xl bg-paper-50 border border-zinc-200 text-xs text-zinc-800 focus:border-zinc-900 focus:bg-white focus:outline-none"
              >
                <option value="exact_argv">Exact match</option>
                <option value="prefix_argv">Prefix match</option>
              </select>
            </div>
          </div>
        </div>

        <div class="flex justify-end gap-2 pt-1">
          <button
            type="button"
            class="px-4 py-2 rounded-xl bg-white hover:bg-zinc-50 text-zinc-700 border border-zinc-200 text-xs font-medium transition cursor-pointer"
            @click="closeRuleModal"
          >
            Cancel
          </button>
          <button
            type="button"
            class="px-4 py-2 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-semibold transition cursor-pointer"
            @click="handleSaveRule"
          >
            {{ editingRuleId ? 'Save' : 'Add Rule' }}
          </button>
        </div>
      </div>
    </div>
  </Teleport>

  <!-- Modal 2: Add / Edit Blacklist or Protected Path Pattern -->
  <Teleport to="body">
    <div
      v-if="showPathModal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="path-modal-title"
      class="fixed inset-0 z-50 bg-zinc-900/45 backdrop-blur-[2px] flex items-center justify-center p-4"
      @click.self="closePathModal"
    >
      <div class="w-full max-w-md bg-white border border-zinc-200 rounded-2xl shadow-2xl p-6 space-y-5">
        <div class="flex items-center justify-between border-b border-zinc-100 pb-3">
          <h3 id="path-modal-title" class="text-sm font-bold text-zinc-900">
            {{
              pathModalTarget === 'blacklist'
                ? pathModalIndex === null
                  ? 'Add Blocked Path'
                  : 'Edit Blocked Path'
                : pathModalIndex === null
                  ? 'Add Protected Path'
                  : 'Edit Protected Path'
            }}
          </h3>
          <button
            type="button"
            class="text-zinc-400 hover:text-zinc-700 p-1 rounded-lg transition cursor-pointer"
            aria-label="Close"
            @click="closePathModal"
          >
            ✕
          </button>
        </div>

        <div class="space-y-1.5">
          <label class="text-xs font-medium text-zinc-700">Glob Pattern</label>
          <input
            v-model="pathModalValue"
            type="text"
            :placeholder="
              pathModalTarget === 'blacklist'
                ? 'e.g., **/.env or ~/.ssh/**'
                : 'e.g., **/.git/** or **/package.json'
            "
            class="w-full px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 focus:border-zinc-900 focus:bg-white focus:outline-none text-xs font-mono text-zinc-900"
            @keyup.enter="handleSavePathModal"
          />
        </div>

        <div class="flex justify-end gap-2 pt-1">
          <button
            type="button"
            class="px-4 py-2 rounded-xl bg-white hover:bg-zinc-50 text-zinc-700 border border-zinc-200 text-xs font-medium transition cursor-pointer"
            @click="closePathModal"
          >
            Cancel
          </button>
          <button
            type="button"
            class="px-4 py-2 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-semibold transition cursor-pointer"
            @click="handleSavePathModal"
          >
            {{ pathModalIndex === null ? 'Add' : 'Save' }}
          </button>
        </div>
      </div>
    </div>
  </Teleport>
</template>
