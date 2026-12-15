<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ALL_SCOPES, type PendingOAuthApproval } from '../types/workport'

const props = withDefaults(
  defineProps<{
    approval: PendingOAuthApproval
    queueTotal?: number
    standalone?: boolean
  }>(),
  {
    queueTotal: 1,
    standalone: false,
  },
)

const emit = defineEmits<{
  reject: [approvalId: string]
}>()

const requestedScopes = computed(() =>
  props.approval.requested_scopes.length > 0
    ? props.approval.requested_scopes
    : [...ALL_SCOPES],
)

const copied = ref(false)
let copyTimer: number | null = null

watch(
  () => props.approval.approval_id,
  () => {
    copied.value = false
  },
)

async function copyPairingCode() {
  try {
    await navigator.clipboard.writeText(props.approval.pairing_code)
    copied.value = true
    if (copyTimer !== null) {
      window.clearTimeout(copyTimer)
    }
    copyTimer = window.setTimeout(() => {
      copied.value = false
    }, 1800)
  } catch {
    copied.value = false
  }
}
</script>

<template>
  <div
    role="dialog"
    aria-modal="true"
    aria-labelledby="oauth-approval-title"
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
          : 'w-full max-w-lg bg-white border border-zinc-200/90 ring-1 ring-zinc-900/5 rounded-2xl shadow-[0_24px_60px_-12px_rgba(24,24,27,0.22)] overflow-hidden flex flex-col max-h-[90vh]'
      "
    >
      <!-- Modal Top Header -->
      <div
        class="px-5 py-3 border-b border-paper-200 flex items-center justify-between bg-paper-50 gap-3 shrink-0"
      >
        <div class="flex items-center gap-2 min-w-0">
          <span class="w-2 h-2 rounded-full bg-port-600 shrink-0" />
          <h3 id="oauth-approval-title" class="text-sm font-semibold text-ink-900 truncate">
            OAuth Pairing Code
          </h3>
          <span
            v-if="queueTotal > 1"
            class="px-1.5 py-0.5 rounded-md bg-paper-200 text-[11px] font-mono text-ink-700 shrink-0"
          >
            1/{{ queueTotal }}
          </span>
        </div>
        <span class="text-xs font-medium text-ink-500 truncate max-w-[180px]">
          {{ approval.client_name }}
        </span>
      </div>

      <!-- Modal Dynamic Body -->
      <div class="flex-1 px-5 py-4 overflow-y-auto space-y-3">
        <!-- Prominent 6-Digit Pairing Code Card -->
        <div
          class="px-4 py-4 rounded-xl bg-paper-100 border border-paper-300/90 flex items-center justify-between gap-3"
        >
          <div
            class="text-2xl font-bold font-mono tracking-[0.3em] text-ink-900 select-text pl-[0.15em]"
          >
            {{ approval.pairing_code }}
          </div>
          <button
            type="button"
            class="px-3 py-1.5 rounded-lg bg-white hover:bg-paper-200/70 border border-paper-300 text-xs font-medium text-ink-700 transition cursor-pointer shrink-0"
            @click="copyPairingCode"
          >
            {{ copied ? 'Copied' : 'Copy' }}
          </button>
        </div>

        <!-- Compact Request Details -->
        <div class="space-y-1.5 text-xs">
          <div class="flex items-center justify-between gap-3">
            <span class="text-ink-500 shrink-0">Redirect</span>
            <code
              class="font-mono text-ink-900 truncate select-text"
              :title="approval.redirect_uri"
            >
              {{ approval.redirect_host }}
            </code>
          </div>
          <div class="flex items-center justify-between gap-3">
            <span class="text-ink-500 shrink-0">Resource</span>
            <code
              class="font-mono text-ink-700 truncate select-text"
              :title="approval.resource"
            >
              {{ approval.resource }}
            </code>
          </div>
        </div>

        <!-- Requested Scopes -->
        <div class="flex flex-wrap gap-1.5">
          <span
            v-for="s in requestedScopes"
            :key="s"
            class="px-2 py-0.5 rounded-md bg-paper-100 border border-paper-300/80 text-[11px] font-mono text-ink-700"
          >
            {{ s }}
          </span>
        </div>
      </div>

      <!-- Modal Dynamic Footer -->
      <div
        class="px-5 py-3 bg-paper-50 border-t border-paper-200 flex items-center justify-end shrink-0"
      >
        <button
          type="button"
          class="px-3.5 py-1.5 rounded-lg bg-white hover:bg-red-50 text-red-700 border border-zinc-200 hover:border-red-200 text-xs font-medium transition cursor-pointer"
          @click="emit('reject', approval.approval_id)"
        >
          Reject
        </button>
      </div>
    </div>
  </div>
</template>
