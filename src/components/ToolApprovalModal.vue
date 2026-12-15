<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import type { ApprovalDecision, PendingToolApproval } from '../types/workport'

const props = withDefaults(
  defineProps<{
    approval: PendingToolApproval
    queueTotal?: number
    standalone?: boolean
  }>(),
  {
    queueTotal: 1,
    standalone: false,
  },
)

const emit = defineEmits<{
  resolve: [payload: { approvalId: string; decision: ApprovalDecision }]
  expired: [approvalId: string]
}>()

const remainingSecs = ref(60)
const showDetails = ref(false)
const copied = ref(false)
let timer: number | null = null
let expiredEmitted = false

const parsedArgs = computed<Record<string, unknown> | null>(() => {
  try {
    const val = JSON.parse(props.approval.sanitized_args)
    return val && typeof val === 'object' && !Array.isArray(val)
      ? (val as Record<string, unknown>)
      : null
  } catch {
    return null
  }
})

const formattedArgs = computed(() => {
  try {
    return JSON.stringify(JSON.parse(props.approval.sanitized_args), null, 2)
  } catch {
    return props.approval.sanitized_args
  }
})

// Extract primary human-readable target (e.g. command + cwd, or file path, or summary)
const commandText = computed(() => {
  const cmd = parsedArgs.value?.command
  return typeof cmd === 'string' && cmd.trim() ? cmd.trim() : null
})

const contextPath = computed(() => {
  const args = parsedArgs.value
  if (!args) return null
  for (const key of ['cwd', 'path', 'source_path', 'url']) {
    const v = args[key]
    if (typeof v === 'string' && v.trim()) return v.trim()
  }
  return null
})

function updateCountdown() {
  const expiresMs = new Date(props.approval.expires_at).getTime()
  const diff = Math.max(0, Math.ceil((expiresMs - Date.now()) / 1000))
  remainingSecs.value = diff
  if (diff === 0 && !expiredEmitted) {
    expiredEmitted = true
    emit('expired', props.approval.approval_id)
  }
}

watch(
  () => props.approval.approval_id,
  () => {
    showDetails.value = false
    copied.value = false
    expiredEmitted = false
    updateCountdown()
  },
)

onMounted(() => {
  updateCountdown()
  timer = window.setInterval(updateCountdown, 500)
})

onUnmounted(() => {
  if (timer !== null) {
    window.clearInterval(timer)
    timer = null
  }
})

function choose(decision: ApprovalDecision) {
  emit('resolve', { approvalId: props.approval.approval_id, decision })
}

async function copyParams() {
  try {
    await navigator.clipboard.writeText(commandText.value ?? formattedArgs.value)
    copied.value = true
    window.setTimeout(() => {
      copied.value = false
    }, 1500)
  } catch {
    copied.value = false
  }
}
</script>

<template>
  <div
    role="dialog"
    aria-modal="true"
    aria-labelledby="tool-approval-title"
    :class="
      standalone
        ? 'h-screen w-screen bg-white flex flex-col overflow-hidden select-none'
        : 'fixed inset-0 z-50 bg-paper-50/75 backdrop-blur-md flex items-center justify-center p-4'
    "
  >
    <div
      :class="
        standalone
          ? 'flex-1 flex flex-col overflow-hidden'
          : 'w-full max-w-lg bg-white border border-paper-300 rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[88vh]'
      "
    >
      <!-- Header -->
      <div
        class="px-5 py-3 border-b border-paper-200 flex items-center justify-between bg-paper-50 gap-3 shrink-0"
      >
        <div class="flex items-center gap-2 min-w-0">
          <span class="w-2 h-2 rounded-full bg-amber-500 shrink-0" />
          <h3
            id="tool-approval-title"
            class="text-sm font-mono font-semibold text-ink-900 truncate"
          >
            {{ approval.tool_name }}
          </h3>
          <span
            v-if="queueTotal > 1"
            class="px-1.5 py-0.5 rounded-md bg-paper-200 text-[11px] font-mono text-ink-700 shrink-0"
          >
            1/{{ queueTotal }}
          </span>
        </div>

        <span
          class="px-2 py-0.5 rounded-md font-mono text-xs font-semibold shrink-0"
          :class="
            remainingSecs <= 15
              ? 'bg-red-600 text-white urgent-blink'
              : 'bg-paper-200/80 text-ink-700'
          "
        >
          {{ remainingSecs }}s
        </span>
      </div>

      <!-- Body -->
      <div class="flex-1 px-5 py-4 overflow-y-auto space-y-3">
        <!-- Context Path (if available) -->
        <div
          v-if="contextPath"
          class="text-[11px] font-mono text-ink-500 truncate select-text"
          :title="contextPath"
        >
          {{ contextPath }}
        </div>

        <!-- Primary Action Preview -->
        <div class="relative group">
          <pre
            class="p-3.5 rounded-xl bg-paper-100 border border-paper-300/90 font-mono text-xs text-ink-900 max-h-36 overflow-auto whitespace-pre-wrap break-all select-text leading-relaxed"
          >{{ commandText ?? approval.summary }}</pre>
          <button
            type="button"
            class="absolute top-2 right-2 px-2 py-0.5 rounded-md bg-white/90 hover:bg-white border border-paper-300 text-[11px] text-ink-700 opacity-0 group-hover:opacity-100 transition cursor-pointer"
            @click="copyParams"
          >
            {{ copied ? 'Copied' : 'Copy' }}
          </button>
        </div>

        <!-- Concise Reason -->
        <div v-if="approval.reason" class="text-xs text-amber-800/90 leading-snug">
          {{ approval.reason }}
        </div>

        <!-- Collapsible Raw Details -->
        <div>
          <button
            type="button"
            class="inline-flex items-center gap-1 text-[11px] font-medium text-ink-500 hover:text-ink-900 transition cursor-pointer"
            @click="showDetails = !showDetails"
          >
            <span>{{ showDetails ? '▾' : '▸' }}</span>
            <span>{{ showDetails ? 'Hide details' : 'Details' }}</span>
          </button>

          <div v-if="showDetails" class="mt-2 space-y-2">
            <div class="text-[11px] font-mono text-ink-500 truncate select-text">
              Caller: {{ approval.actor_type }} · {{ approval.actor_id }}
            </div>
            <pre
              class="p-3 rounded-xl bg-[#18181B] font-mono text-[11px] text-zinc-200 max-h-36 overflow-auto whitespace-pre-wrap break-all select-text"
            >{{ formattedArgs }}</pre>
          </div>
        </div>
      </div>

      <!-- Footer Actions (only show currently allowed actions) -->
      <div
        class="px-5 py-3 bg-paper-50 border-t border-paper-200 flex items-center justify-end gap-2 shrink-0"
      >
        <button
          type="button"
          class="px-3.5 py-1.5 rounded-lg bg-white hover:bg-red-50 text-red-700 border border-zinc-200 hover:border-red-200 text-xs font-medium transition cursor-pointer"
          @click="choose('reject')"
        >
          Reject
        </button>
        <button
          v-if="approval.allow_session_grant"
          type="button"
          class="px-3.5 py-1.5 rounded-lg bg-white hover:bg-paper-200/70 text-ink-900 border border-paper-300 text-xs font-medium transition cursor-pointer"
          @click="choose('allow_session')"
        >
          Allow Session
        </button>
        <button
          v-if="approval.allow_permanent_grant"
          type="button"
          class="px-3.5 py-1.5 rounded-lg bg-port-600 hover:bg-port-700 text-white text-xs font-medium transition cursor-pointer"
          @click="choose('allow_permanent')"
        >
          Always Allow
        </button>
        <button
          type="button"
          class="px-4 py-1.5 rounded-lg bg-ink-900 hover:bg-zinc-800 text-white text-xs font-semibold transition cursor-pointer"
          @click="choose('allow_once')"
        >
          Allow Once
        </button>
      </div>
    </div>
  </div>
</template>
