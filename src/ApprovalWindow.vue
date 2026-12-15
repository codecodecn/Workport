<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import type {
  ApprovalDecision,
  PendingOAuthApproval,
  PendingToolApproval,
} from './types/workport'
import OAuthApprovalModal from './components/OAuthApprovalModal.vue'
import ToolApprovalModal from './components/ToolApprovalModal.vue'

const pendingOAuthApprovals = ref<PendingOAuthApproval[]>([])
const pendingToolApprovals = ref<PendingToolApproval[]>([])

const totalPendingCount = computed(
  () => pendingOAuthApprovals.value.length + pendingToolApprovals.value.length,
)
const activeOAuthApproval = computed(() => pendingOAuthApprovals.value[0] ?? null)
const activeToolApproval = computed(() =>
  activeOAuthApproval.value ? null : (pendingToolApprovals.value[0] ?? null),
)

let unlistenOAuth: UnlistenFn | null = null
let unlistenOAuthResolved: UnlistenFn | null = null
let unlistenTool: UnlistenFn | null = null
let unlistenState: UnlistenFn | null = null

async function syncPending(hideWhenEmpty = false) {
  try {
    const [pOAuth, pTools] = await Promise.all([
      invoke<PendingOAuthApproval[]>('list_pending_oauth_approvals'),
      invoke<PendingToolApproval[]>('list_pending_tool_approvals'),
    ])
    pendingOAuthApprovals.value = pOAuth
    pendingToolApprovals.value = pTools
    if (hideWhenEmpty && pOAuth.length === 0 && pTools.length === 0) {
      await invoke('close_approval_window')
    }
  } catch {
    // ignore transient IPC errors
  }
}

async function handleResolveTool(payload: { approvalId: string; decision: ApprovalDecision }) {
  try {
    await invoke('resolve_tool_approval', {
      approvalId: payload.approvalId,
      decision: payload.decision,
    })
  } finally {
    await syncPending(true)
  }
}

async function handleRejectOAuth(approvalId: string) {
  try {
    await invoke('reject_oauth_request', { approvalId })
  } finally {
    await syncPending(true)
  }
}

async function handleExpired() {
  await syncPending(true)
}

onMounted(async () => {
  await syncPending(true)

  unlistenOAuth = await listen<PendingOAuthApproval>('workport://oauth-pending', (event) => {
    if (!pendingOAuthApprovals.value.some((a) => a.approval_id === event.payload.approval_id)) {
      pendingOAuthApprovals.value = [event.payload, ...pendingOAuthApprovals.value]
    }
  })

  unlistenOAuthResolved = await listen<string>('workport://oauth-resolved', (event) => {
    pendingOAuthApprovals.value = pendingOAuthApprovals.value.filter(
      (a) => a.approval_id !== event.payload,
    )
    if (totalPendingCount.value === 0) {
      void invoke('close_approval_window')
    }
  })

  unlistenTool = await listen<PendingToolApproval>('workport://tool-approval-pending', (event) => {
    if (!pendingToolApprovals.value.some((a) => a.approval_id === event.payload.approval_id)) {
      pendingToolApprovals.value = [...pendingToolApprovals.value, event.payload]
    }
  })

  unlistenState = await listen('workport://state-changed', () => {
    void syncPending(true)
  })
})

onUnmounted(() => {
  unlistenOAuth?.()
  unlistenOAuthResolved?.()
  unlistenTool?.()
  unlistenState?.()
})
</script>

<template>
  <OAuthApprovalModal
    v-if="activeOAuthApproval"
    :approval="activeOAuthApproval"
    :queue-total="totalPendingCount"
    :standalone="true"
    @reject="handleRejectOAuth"
  />
  <ToolApprovalModal
    v-else-if="activeToolApproval"
    :approval="activeToolApproval"
    :queue-total="totalPendingCount"
    :standalone="true"
    @resolve="handleResolveTool"
    @expired="handleExpired"
  />
  <div v-else class="h-screen w-screen bg-paper-50" />
</template>
