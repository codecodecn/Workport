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
  approve: [payload: { approvalId: string; pairingCode: string; grantedScopes: string[] }]
  reject: [approvalId: string]
}>()

const availableScopes = computed(() =>
  props.approval.requested_scopes.length > 0
    ? props.approval.requested_scopes
    : [...ALL_SCOPES],
)

const pairingCode = ref('')
const selectedScopes = ref<string[]>([...availableScopes.value])
const submitError = ref<string | null>(null)

watch(
  () => props.approval.approval_id,
  () => {
    pairingCode.value = ''
    selectedScopes.value = [...availableScopes.value]
    submitError.value = null
  },
)

function toggleScope(scope: string) {
  if (selectedScopes.value.includes(scope)) {
    selectedScopes.value = selectedScopes.value.filter((s) => s !== scope)
  } else {
    selectedScopes.value = [...selectedScopes.value, scope]
  }
}

function handleApprove() {
  if (selectedScopes.value.length === 0) {
    submitError.value = 'Please select at least one scope'
    return
  }
  if (pairingCode.value.trim().length !== 6) {
    submitError.value = 'Invalid pairing code — please verify the 6-digit code in your browser'
    return
  }
  submitError.value = null
  emit('approve', {
    approvalId: props.approval.approval_id,
    pairingCode: pairingCode.value.trim(),
    grantedScopes: [...selectedScopes.value],
  })
}

defineExpose({
  setError(msg: string) {
    submitError.value = msg
  },
})
</script>

<template>
  <div
    role="dialog"
    aria-modal="true"
    aria-labelledby="oauth-approval-title"
    class="fixed inset-0 z-50 bg-zinc-900/45 backdrop-blur-[2px] flex items-center justify-center p-4"
  >
    <div
      class="w-full max-w-xl bg-white border border-zinc-200 rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]"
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
            Authorize Client
          </h3>
        </div>
        <div class="flex items-center gap-2">
          <span class="text-xs font-mono text-zinc-500">Queue 1 / {{ queueTotal }}</span>
        </div>
      </div>

      <!-- Modal Dynamic Body -->
      <div class="p-5 overflow-y-auto space-y-4">
        <div class="p-3.5 rounded-xl bg-paper-50 border border-zinc-200 space-y-2.5 text-xs">
          <div class="flex justify-between gap-2">
            <span class="text-zinc-500 shrink-0">Client</span>
            <span class="font-semibold text-zinc-900 text-right">{{ approval.client_name }}</span>
          </div>
          <div class="flex justify-between gap-2">
            <span class="text-zinc-500 shrink-0">Resource</span>
            <code class="font-mono text-zinc-700 truncate select-text">{{ approval.resource }}</code>
          </div>
          <div class="flex items-center justify-between gap-2 pt-1.5 border-t border-zinc-200/70">
            <span class="text-zinc-500 shrink-0">Redirect</span>
            <span
              v-if="approval.is_known_host"
              class="px-2 py-0.5 rounded-md bg-emerald-50 text-emerald-800 font-mono font-semibold border border-emerald-200"
            >
              {{ approval.redirect_host }} ✓ Verified
            </span>
            <span
              v-else
              class="px-2 py-0.5 rounded-md bg-red-50 text-red-700 font-mono font-semibold border border-red-200"
            >
              {{ approval.redirect_host }} ⚠ Unverified
            </span>
          </div>
          <div class="text-[11px] font-mono text-zinc-500 break-all select-text">
            {{ approval.redirect_uri }}
          </div>
        </div>

        <div
          v-if="!approval.is_known_host"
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
              d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"
            />
          </svg>
          <span>
            <strong>Unverified host:</strong> Only approve if you initiated this connection. Unknown redirect hosts may be phishing attempts.
          </span>
        </div>

        <div class="space-y-2">
          <label class="text-xs font-medium text-zinc-700">
            Scopes
          </label>
          <div class="grid grid-cols-2 gap-2 text-xs">
            <label
              v-for="s in availableScopes"
              :key="s"
              class="flex items-center gap-2 p-2 rounded-lg bg-paper-50 border border-zinc-200 cursor-pointer hover:border-zinc-400"
            >
              <input
                type="checkbox"
                :checked="selectedScopes.includes(s)"
                class="rounded accent-zinc-900"
                @change="toggleScope(s)"
              />
              <span class="font-mono text-zinc-800">{{ s }}</span>
            </label>
          </div>
        </div>

        <div class="space-y-1.5 pt-1">
          <div class="flex items-center justify-between">
            <label class="text-xs font-medium text-zinc-700">
              6-Digit Pairing Code
            </label>
          </div>
          <input
            v-model="pairingCode"
            type="text"
            maxlength="6"
            placeholder="000000"
            class="w-full px-4 py-2.5 rounded-xl bg-white border border-zinc-300 focus:border-zinc-900 focus:outline-none text-center text-lg font-mono tracking-[0.4em] text-zinc-900"
            @keyup.enter="handleApprove"
          />
          <p v-if="submitError" class="text-xs text-red-600 font-medium text-center">
            {{ submitError }}
          </p>
        </div>
      </div>

      <!-- Modal Dynamic Footer -->
      <div
        class="px-5 py-3.5 bg-paper-50 border-t border-zinc-100 flex flex-wrap items-center justify-end gap-2"
      >
        <button
          type="button"
          class="px-4 py-2 rounded-xl bg-white hover:bg-red-50 text-red-700 border border-zinc-200 hover:border-red-200 text-xs font-medium transition cursor-pointer"
          @click="emit('reject', approval.approval_id)"
        >
          Reject
        </button>
        <button
          type="button"
          class="px-5 py-2 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-semibold transition cursor-pointer"
          @click="handleApprove"
        >
          Approve
        </button>
      </div>
    </div>
  </div>
</template>
