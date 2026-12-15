<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import type { BackgroundProcessInfo, ProcessLogsResult } from '../types/workport'
import { useToast } from '../composables/useToast'

const props = defineProps<{
  processes: BackgroundProcessInfo[]
  readLogs: (processId: string, tailLines?: number) => Promise<ProcessLogsResult | null>
}>()

const emit = defineEmits<{
  refresh: []
  stop: [processId: string]
  stopAll: []
}>()

const { showToast } = useToast()

const selectedId = ref<string | null>(null)
const currentLogs = ref<ProcessLogsResult | null>(null)
const logContainerRef = ref<HTMLElement | null>(null)
let pollTimer: number | null = null

const activeProc = computed(
  () => props.processes.find((p) => p.process_id === selectedId.value) ?? null,
)

async function loadSelectedLogs() {
  if (!selectedId.value) {
    currentLogs.value = null
    return
  }
  currentLogs.value = await props.readLogs(selectedId.value, 200)
  await nextTick()
  if (logContainerRef.value) {
    logContainerRef.value.scrollTop = logContainerRef.value.scrollHeight
  }
}

watch(
  () => props.processes,
  (list) => {
    if (!selectedId.value && list.length > 0) {
      selectedId.value = list[0].process_id
    } else if (selectedId.value && !list.some((p) => p.process_id === selectedId.value)) {
      selectedId.value = list[0]?.process_id ?? null
    }
  },
  { immediate: true },
)

watch(selectedId, () => {
  void loadSelectedLogs()
})

function handleManualRefresh() {
  emit('refresh')
  if (selectedId.value) {
    void loadSelectedLogs()
  }
  showToast('Background processes refreshed', 'info')
}

async function handleCopyLogs() {
  if (!currentLogs.value || currentLogs.value.lines.length === 0) {
    showToast('No logs available to copy', 'warning')
    return
  }
  const text = currentLogs.value.lines
    .map((l) => `[${l.seq}] [${l.stream}] ${l.text}`)
    .join('\n')
  try {
    await navigator.clipboard.writeText(text)
    showToast(`Copied logs for ${activeProc.value?.label ?? 'process'}`, 'success')
  } catch {
    showToast('Copy failed — please select and copy manually', 'error')
  }
}

onMounted(() => {
  pollTimer = window.setInterval(() => {
    emit('refresh')
    if (selectedId.value) {
      void loadSelectedLogs()
    }
  }, 3000)
})

onUnmounted(() => {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer)
    pollTimer = null
  }
})
</script>

<template>
  <div class="space-y-5 h-full flex flex-col">
    <div class="flex flex-wrap items-center justify-between gap-3 shrink-0">
      <div>
        <h1 class="text-lg font-bold text-zinc-900 tracking-tight">Processes</h1>
        <p class="text-xs text-zinc-500 mt-0.5">
          Monitor background processes started by remote agents and stream their output.
        </p>
      </div>
      <div class="flex items-center gap-2">
        <span class="text-[11px] text-zinc-500 flex items-center gap-1.5 mr-1">
          <span class="w-1.5 h-1.5 rounded-full bg-emerald-600 animate-pulse" />
          Live (3s)
        </span>
        <button
          type="button"
          class="px-3 py-1.5 rounded-xl bg-white hover:bg-zinc-50 text-zinc-700 border border-zinc-200 text-xs font-medium transition cursor-pointer"
          @click="handleManualRefresh"
        >
          Refresh
        </button>
        <button
          type="button"
          class="px-3 py-1.5 rounded-xl bg-red-50 hover:bg-red-600 text-red-700 hover:text-white border border-red-200 text-xs font-medium transition cursor-pointer"
          @click="emit('stopAll')"
        >
          Stop All
        </button>
      </div>
    </div>

    <!-- Split Pane: Process List + Embedded Dark Graphite Terminal -->
    <div class="grid grid-cols-1 lg:grid-cols-12 gap-4 flex-1 min-h-[480px]">
      <!-- Left: Process List -->
      <div class="lg:col-span-5 card-surface rounded-2xl p-4 flex flex-col overflow-hidden">
        <h2 class="text-xs font-semibold uppercase tracking-wider text-zinc-400 mb-3">Processes</h2>
        <div
          v-if="processes.length === 0"
          class="py-10 text-center text-xs text-zinc-400 flex-1 flex items-center justify-center"
        >
          No background processes
        </div>
        <div v-else class="space-y-2.5 overflow-y-auto flex-1 pr-1">
          <div
            v-for="p in processes"
            :key="p.process_id"
            class="p-3 rounded-xl border cursor-pointer transition space-y-1.5"
            :class="
              p.process_id === selectedId
                ? 'bg-paper-100 border-zinc-900 shadow-sm'
                : 'bg-white border-zinc-200/80 hover:border-zinc-400'
            "
            @click="selectedId = p.process_id"
          >
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-semibold text-zinc-900 truncate">{{ p.label }}</span>
              <span
                v-if="p.running"
                class="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-800 border border-emerald-200 font-mono text-[10px] shrink-0"
              >
                Running · PID {{ p.pid ?? '-' }}
              </span>
              <span
                v-else
                class="px-1.5 py-0.5 rounded bg-zinc-100 text-zinc-600 border border-zinc-200 font-mono text-[10px] shrink-0"
              >
                Exited · Code {{ p.exit_code ?? '-' }}
              </span>
            </div>
            <div class="text-[11px] font-mono text-zinc-700 truncate">{{ p.command }}</div>
            <div class="flex items-center justify-between gap-2 pt-0.5">
              <span class="text-[10px] font-mono text-zinc-400 truncate">{{ p.cwd }}</span>
              <button
                v-if="p.running"
                type="button"
                class="px-2 py-0.5 rounded bg-white hover:bg-red-600 text-red-700 hover:text-white border border-red-200 text-[10px] font-medium shrink-0 transition cursor-pointer"
                @click.stop="emit('stop', p.process_id)"
              >
                Stop
              </button>
            </div>
          </div>
        </div>
      </div>

      <!-- Right: Embedded Graphite Terminal Log Viewer -->
      <div
        class="lg:col-span-7 bg-[#18181B] border border-zinc-800 rounded-2xl flex flex-col overflow-hidden shadow-inner"
      >
        <div
          class="px-4 py-2.5 bg-[#202024] border-b border-zinc-800 flex items-center justify-between gap-2"
        >
          <div class="flex items-center gap-2 min-w-0">
            <span class="text-xs font-semibold text-zinc-100 truncate">
              {{ activeProc ? `${activeProc.label} — Output` : 'Output' }}
            </span>
            <span
              v-if="activeProc && activeProc.pid !== null"
              class="px-1.5 py-0.5 rounded bg-zinc-800 font-mono text-[10px] text-zinc-400 shrink-0"
            >
              PID: {{ activeProc.pid }}
            </span>
          </div>
          <div class="flex items-center gap-2 shrink-0">
            <button
              type="button"
              class="px-2.5 py-1 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-zinc-200 text-xs transition cursor-pointer"
              @click="handleCopyLogs"
            >
              Copy Logs
            </button>
          </div>
        </div>

        <div
          ref="logContainerRef"
          class="flex-1 p-4 font-mono text-xs overflow-y-auto space-y-1 select-text"
        >
          <div
            v-if="!activeProc"
            class="h-full flex items-center justify-center text-zinc-500"
          >
            {{ processes.length === 0 ? 'No process selected' : 'Select a process to view output' }}
          </div>
          <div
            v-else-if="!currentLogs || currentLogs.lines.length === 0"
            class="h-full flex items-center justify-center text-zinc-500"
          >
            No output yet
          </div>
          <template v-else>
            <div
              v-for="l in currentLogs.lines"
              :key="l.seq"
              class="flex items-start gap-3 px-2 py-0.5 rounded"
              :class="
                l.stream === 'stderr'
                  ? 'bg-red-500/15 text-red-300'
                  : 'text-zinc-200 hover:bg-white/[0.04]'
              "
            >
              <span class="text-zinc-600 select-none w-6 text-right shrink-0">{{ l.seq }}</span>
              <span
                class="text-[10px] uppercase px-1 rounded shrink-0 mt-0.5"
                :class="
                  l.stream === 'stderr'
                    ? 'bg-red-500/25 text-red-300'
                    : 'bg-zinc-800 text-zinc-400'
                "
              >
                {{ l.stream }}
              </span>
              <span class="break-all whitespace-pre-wrap">{{ l.text }}</span>
            </div>
          </template>
        </div>
      </div>
    </div>
  </div>
</template>
