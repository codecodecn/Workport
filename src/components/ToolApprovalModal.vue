<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import type { ApprovalDecision, PendingToolApproval } from '../types/workport'
import { useToast } from '../composables/useToast'

const props = withDefaults(
  defineProps<{
    approval: PendingToolApproval
    queueTotal?: number
  }>(),
  {
    queueTotal: 1,
  },
)

const emit = defineEmits<{
  resolve: [payload: { approvalId: string; decision: ApprovalDecision }]
}>()

const { showToast } = useToast()

const remainingSecs = ref(60)
let timer: number | null = null

const isRestricted = computed(
  () => !props.approval.allow_session_grant || !props.approval.allow_permanent_grant,
)

const formattedArgs = computed(() => {
  try {
    return JSON.stringify(JSON.parse(props.approval.sanitized_args), null, 2)
  } catch {
    return props.approval.sanitized_args
  }
})

function updateCountdown() {
  const expiresMs = new Date(props.approval.expires_at).getTime()
  const diff = Math.max(0, Math.ceil((expiresMs - Date.now()) / 1000))
  remainingSecs.value = diff
}

watch(
  () => props.approval.approval_id,
  () => {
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
    await navigator.clipboard.writeText(formattedArgs.value)
    showToast('Arguments copied to clipboard', 'success')
  } catch {
    showToast('Copy failed — please select and copy manually', 'error')
  }
}
</script>

<template>
  <div
    role="dialog"
    aria-modal="true"
    aria-labelledby="tool-approval-title"
    class="fixed inset-0 z-50 bg-zinc-900/45 backdrop-blur-[2px] flex items-center justify-center p-4"
  >
    <div
      class="w-full max-w-xl bg-white border border-zinc-200 rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]"
    >
      <!-- Modal Top Header -->
      <div
        class="px-5 py-3.5 border-b border-zinc-100 flex items-center justify-between bg-paper-50 gap-2"
      >
        <div class="flex items-center gap-2.5 min-w-0">
          <span
            class="px-2 py-0.5 rounded-md text-[10px] font-bold uppercase tracking-wider bg-amber-100 text-amber-900 border border-amber-200 shrink-0"
          >
            Tool Approval
          </span>
          <h3 id="tool-approval-title" class="text-sm font-bold text-zinc-900 truncate">
            {{ approval.tool_name }}
          </h3>
        </div>
        <div class="flex items-center gap-2 shrink-0">
          <span class="text-xs font-mono text-zinc-500">Queue 1 / {{ queueTotal }}</span>
          <span
            class="px-2.5 py-1 rounded-lg font-mono text-xs font-bold border"
            :class="
              remainingSecs <= 15
                ? 'bg-red-600 text-white border-red-700 urgent-blink'
                : 'bg-amber-50 text-amber-800 border-amber-200'
            "
          >
            {{ remainingSecs }}s left
          </span>
        </div>
      </div>

      <!-- Modal Dynamic Body -->
      <div class="p-5 overflow-y-auto space-y-4">
        <div class="p-3.5 rounded-xl bg-paper-50 border border-zinc-200 space-y-2 text-xs">
          <div class="flex items-center justify-between gap-2">
            <span class="text-zinc-500 shrink-0">Caller</span>
            <span class="font-mono text-zinc-800 font-medium truncate">
              {{ approval.actor_type }} · {{ approval.actor_id }}
            </span>
          </div>
          <div>
            <div class="text-zinc-500 mb-0.5">Summary</div>
            <div class="text-zinc-900 font-semibold">{{ approval.summary }}</div>
          </div>
          <div>
            <div class="text-zinc-500 mb-0.5">Reason</div>
            <div class="text-amber-800 font-medium">{{ approval.reason }}</div>
          </div>
        </div>

        <div
          v-if="isRestricted"
          class="p-3 rounded-xl bg-red-50 border border-red-200 text-red-900 text-xs flex items-start gap-2"
        >
          <svg
            class="w-4 h-4 text-red-600 shrink-0 mt-0.5"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            viewBox="0 0 24 24"
          >
            <path
              stroke-linecap="round"
              stroke-linejoin="round"
              d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"
            />
          </svg>
          <span>
            One-time approval only: triggered by a protected path, shell metacharacters, PATH risk, or a restricted policy.
          </span>
        </div>

        <div class="space-y-1.5">
          <div class="flex items-center justify-between">
            <span class="text-xs font-medium text-zinc-700">Arguments</span>
            <button
              type="button"
              class="text-[11px] text-zinc-600 hover:text-zinc-900 underline cursor-pointer"
              @click="copyParams"
            >
              Copy
            </button>
          </div>
          <pre
            class="p-3 rounded-xl bg-[#18181B] border border-zinc-800 font-mono text-[11px] text-zinc-200 max-h-40 overflow-auto whitespace-pre-wrap break-all select-text"
          >{{ formattedArgs }}</pre>
        </div>
      </div>

      <!-- Modal Dynamic Footer -->
      <div
        class="px-5 py-3.5 bg-paper-50 border-t border-zinc-100 flex flex-wrap items-center justify-end gap-2"
      >
        <button
          type="button"
          class="px-3.5 py-2 rounded-xl bg-white hover:bg-red-50 text-red-700 border border-zinc-200 hover:border-red-200 text-xs font-medium transition cursor-pointer"
          @click="choose('reject')"
        >
          Reject
        </button>
        <button
          type="button"
          class="px-3.5 py-2 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-semibold transition cursor-pointer"
          @click="choose('allow_once')"
        >
          Allow Once
        </button>
        <button
          type="button"
          :disabled="!approval.allow_session_grant"
          :title="!approval.allow_session_grant ? 'Disabled by restricted policy' : undefined"
          class="px-3.5 py-2 rounded-xl text-xs font-medium border transition"
          :class="
            !approval.allow_session_grant
              ? 'bg-zinc-100 text-zinc-400 border-zinc-200 cursor-not-allowed'
              : 'bg-white hover:bg-zinc-100 text-zinc-800 border-zinc-300 cursor-pointer'
          "
          @click="choose('allow_session')"
        >
          Allow Session
        </button>
        <button
          type="button"
          :disabled="!approval.allow_permanent_grant"
          :title="!approval.allow_permanent_grant ? 'Disabled by restricted policy' : undefined"
          class="px-3.5 py-2 rounded-xl text-xs font-medium border transition"
          :class="
            !approval.allow_permanent_grant
              ? 'bg-zinc-100 text-zinc-400 border-zinc-200 cursor-not-allowed'
              : 'bg-emerald-700 hover:bg-emerald-800 text-white border-emerald-700 cursor-pointer'
          "
          @click="choose('allow_permanent')"
        >
          Always Allow
        </button>
      </div>
    </div>
  </div>
</template>
