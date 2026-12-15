<script setup lang="ts">
import { onMounted, onUnmounted } from 'vue'

const emit = defineEmits<{
  cancel: []
  confirm: []
}>()

function onKeydown(e: KeyboardEvent) {
  if (e.key === 'Escape') {
    emit('cancel')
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
  <div
    role="dialog"
    aria-modal="true"
    aria-labelledby="auto-mode-modal-title"
    class="fixed inset-0 z-50 bg-zinc-900/45 backdrop-blur-[2px] flex items-center justify-center p-4"
    @click.self="emit('cancel')"
  >
    <div class="w-full max-w-md bg-white border border-zinc-200 rounded-2xl shadow-2xl p-6 space-y-4">
      <div class="flex items-center gap-3">
        <div
          class="w-10 h-10 rounded-xl bg-amber-50 border border-amber-200 flex items-center justify-center text-amber-700 shrink-0"
        >
          <svg
            class="w-5 h-5"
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
        </div>
        <div>
          <h3 id="auto-mode-modal-title" class="text-base font-bold text-zinc-900">
            Switch to Auto Mode?
          </h3>
          <p class="text-xs text-amber-800">Routine operations will run without approval prompts.</p>
        </div>
      </div>

      <div
        class="text-xs text-zinc-600 space-y-2 bg-paper-100 p-3.5 rounded-xl border border-zinc-200/70 leading-relaxed"
      >
        <p>Standard file edits, shell commands, and HTTP requests will be approved automatically.</p>
        <p class="text-emerald-800">
          <strong>Still enforced:</strong> Allowed paths, blocked paths, explicit Deny rules, and protected paths (e.g. <code class="font-mono">.git/**</code> and shell profiles) remain active.
        </p>
      </div>

      <div class="flex justify-end gap-2 pt-1">
        <button
          type="button"
          class="px-4 py-2 rounded-xl bg-white hover:bg-zinc-50 text-zinc-700 border border-zinc-200 text-xs font-medium transition cursor-pointer"
          @click="emit('cancel')"
        >
          Cancel
        </button>
        <button
          type="button"
          class="px-4 py-2 rounded-xl bg-amber-700 hover:bg-amber-800 text-white text-xs font-semibold transition cursor-pointer"
          @click="emit('confirm')"
        >
          Enable Auto Mode
        </button>
      </div>
    </div>
  </div>
</template>
