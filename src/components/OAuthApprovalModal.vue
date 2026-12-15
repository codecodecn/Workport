<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ALL_SCOPES, type PendingOAuthApproval } from '../types/workport'

const props = withDefaults(
  defineProps<{
    approval: PendingOAuthApproval
    queueTotal?: number
  }>(),
  {
    queueTotal: 1,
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
    class="fixed inset-0 z-50 bg-paper-50/75 backdrop-blur-md flex items-center justify-center p-4"
  >
    <div
      class="w-full max-w-lg bg-white border border-zinc-200/90 ring-1 ring-zinc-900/5 rounded-2xl shadow-[0_24px_60px_-12px_rgba(24,24,27,0.22)] overflow-hidden flex flex-col max-h-[90vh]"
    >
      <!-- Modal Top Header -->
      <div
        class="px-5 py-3.5 border-b border-zinc-100 flex items-center justify-between bg-paper-50"
      >
        <div class="flex items-center gap-2.5">
          <span
            class="px-2 py-0.5 rounded-md text-[10px] font-bold uppercase tracking-wider bg-zinc-900 text-white"
          >
            OAuth 2.1
          </span>
          <h3 id="oauth-approval-title" class="text-sm font-bold text-zinc-900">
            Pairing Verification Code
          </h3>
        </div>
        <div class="flex items-center gap-2">
          <span class="text-xs font-mono text-zinc-500">Queue 1 / {{ queueTotal }}</span>
        </div>
      </div>

      <!-- Modal Dynamic Body -->
      <div class="p-5 overflow-y-auto space-y-4">
        <!-- Prominent 6-Digit Pairing Code Card -->
        <div class="p-5 rounded-2xl bg-paper-50 border border-zinc-200 text-center space-y-2.5">
          <div class="text-xs font-medium text-zinc-600">
            Enter this 6-digit verification code on the browser authorization page to confirm
          </div>
          <div class="flex items-center justify-center gap-3">
            <div
              class="text-3xl font-bold font-mono tracking-[0.35em] text-zinc-900 select-text pl-[0.35em]"
            >
              {{ approval.pairing_code }}
            </div>
            <button
              type="button"
              class="px-2.5 py-1.5 rounded-lg bg-white hover:bg-zinc-100 border border-zinc-200 text-xs font-medium text-zinc-700 transition cursor-pointer shrink-0"
              @click="copyPairingCode"
            >
              {{ copied ? 'Copied' : 'Copy' }}
            </button>
          </div>
          <p class="text-[11px] text-zinc-500">
            This popup closes automatically once you confirm or deny in your browser.
          </p>
        </div>

        <!-- Request Details -->
        <div class="p-3.5 rounded-xl bg-paper-50 border border-zinc-200/90 space-y-2.5 text-xs">
          <div class="flex justify-between gap-2">
            <span class="text-zinc-500 shrink-0">Client</span>
            <span class="font-semibold text-zinc-900 text-right">{{ approval.client_name }}</span>
          </div>
          <div class="flex justify-between gap-2">
            <span class="text-zinc-500 shrink-0">Resource</span>
            <code class="font-mono text-zinc-700 truncate select-text">{{ approval.resource }}</code>
          </div>
          <div class="flex justify-between gap-2 pt-1.5 border-t border-zinc-200/70">
            <span class="text-zinc-500 shrink-0">Redirect Host</span>
            <code class="font-mono text-zinc-800 font-medium text-right">{{ approval.redirect_host }}</code>
          </div>
          <div class="text-[11px] font-mono text-zinc-500 break-all select-text">
            {{ approval.redirect_uri }}
          </div>
        </div>

        <!-- Requested Scopes -->
        <div class="space-y-2">
          <div class="text-xs font-medium text-zinc-700">Requested Scopes</div>
          <div class="flex flex-wrap gap-1.5">
            <span
              v-for="s in requestedScopes"
              :key="s"
              class="px-2 py-1 rounded-lg bg-paper-50 border border-zinc-200 text-[11px] font-mono text-zinc-700"
            >
              {{ s }}
            </span>
          </div>
        </div>
      </div>

      <!-- Modal Dynamic Footer -->
      <div
        class="px-5 py-3.5 bg-paper-50 border-t border-zinc-100 flex flex-wrap items-center justify-between gap-2"
      >
        <span class="text-[11px] text-zinc-500">
          Not your request? Reject to invalidate this code immediately.
        </span>
        <button
          type="button"
          class="px-4 py-2 rounded-xl bg-white hover:bg-red-50 text-red-700 border border-zinc-200 hover:border-red-200 text-xs font-medium transition cursor-pointer"
          @click="emit('reject', approval.approval_id)"
        >
          Reject
        </button>
      </div>
    </div>
  </div>
</template>
