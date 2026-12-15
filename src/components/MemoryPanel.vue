<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { MemoryDocument, MemoryMeta } from '../types/workport'
import { useToast } from '../composables/useToast'
import HintTooltip from './HintTooltip.vue'

const props = defineProps<{
  memories: MemoryMeta[]
  readMemory: (name: string) => Promise<MemoryDocument | null>
  saveMemory: (
    name: string,
    title: string,
    content: string,
    tags: string[],
  ) => Promise<MemoryDocument | null>
}>()

const emit = defineEmits<{
  refresh: []
  delete: [name: string]
}>()

const { showToast } = useToast()

const searchQuery = ref('')
const editingName = ref('')
const editingTitle = ref('')
const editingTags = ref('')
const editingContent = ref('')
const editingSource = ref<string>('user')
const isCreatingNew = ref(true)
const saveHintVisible = ref(false)
const filenameInputRef = ref<HTMLInputElement | null>(null)

const filteredMemories = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  if (!q) return props.memories
  return props.memories.filter(
    (m) =>
      m.name.toLowerCase().includes(q) ||
      m.title.toLowerCase().includes(q) ||
      m.tags.some((t) => t.toLowerCase().includes(q)) ||
      m.preview.toLowerCase().includes(q),
  )
})

watch(
  () => props.memories,
  (list) => {
    if (isCreatingNew.value && !editingName.value && !editingTitle.value && list.length > 0) {
      void selectMemory(list[0])
    }
  },
  { immediate: true },
)

function startNew() {
  isCreatingNew.value = true
  editingName.value = ''
  editingTitle.value = ''
  editingTags.value = ''
  editingContent.value = ''
  editingSource.value = 'user'
  saveHintVisible.value = false
  window.setTimeout(() => {
    filenameInputRef.value?.focus()
  }, 0)
}

async function selectMemory(meta: MemoryMeta) {
  const doc = await props.readMemory(meta.name)
  if (!doc) {
    // Fallback to metadata in browser preview mode or on read failure
    isCreatingNew.value = false
    editingName.value = meta.name
    editingTitle.value = meta.title
    editingTags.value = meta.tags.join(', ')
    editingContent.value = meta.preview
    editingSource.value = meta.source
    saveHintVisible.value = false
    return
  }
  isCreatingNew.value = false
  editingName.value = doc.meta.name
  editingTitle.value = doc.meta.title
  editingTags.value = doc.meta.tags.join(', ')
  editingContent.value = doc.content
  editingSource.value = doc.meta.source
  saveHintVisible.value = false
}

async function handleSave() {
  const name = editingName.value.trim()
  if (isCreatingNew.value) {
    if (!/^[a-zA-Z0-9_-]+$/.test(name)) {
      showToast('Filename may only contain letters, digits, underscores, and hyphens', 'error')
      return
    }
    if (props.memories.some((m) => m.name === name)) {
      showToast('A memory file with this name already exists', 'error')
      return
    }
    if (!editingTitle.value.trim()) {
      showToast('Please enter a memory title', 'error')
      return
    }
  } else if (!name) {
    return
  }

  const tags = editingTags.value
    .split(',')
    .map((t) => t.trim())
    .filter((t) => t.length > 0)

  const doc = await props.saveMemory(
    name,
    editingTitle.value.trim() || name,
    editingContent.value,
    tags,
  )
  if (doc) {
    isCreatingNew.value = false
    editingSource.value = doc.meta.source
    saveHintVisible.value = true
    window.setTimeout(() => {
      saveHintVisible.value = false
    }, 2500)
    showToast('Memory saved', 'success')
  }
}

function handleDelete(name: string) {
  emit('delete', name)
  if (editingName.value === name) {
    const remaining = props.memories.filter((m) => m.name !== name)
    if (remaining.length > 0) {
      void selectMemory(remaining[0])
    } else {
      startNew()
    }
  }
  showToast('Memory deleted', 'warning')
}

function handleRefresh() {
  emit('refresh')
  showToast('Memory list refreshed', 'info')
}
</script>

<template>
  <div class="space-y-5 h-full flex flex-col">
    <div class="flex flex-wrap items-center justify-between gap-3 shrink-0">
      <div>
        <h1 class="text-lg font-bold text-zinc-900 tracking-tight">Memory</h1>
        <p class="text-xs text-zinc-500 mt-0.5">
          Markdown notes in
          <code class="font-mono text-zinc-700 bg-paper-200 px-1 rounded">~/.workport/memory/</code>
          shared with remote agents across sessions.
        </p>
      </div>
      <div class="flex items-center gap-2">
        <button
          type="button"
          class="px-3 py-1.5 rounded-xl bg-white hover:bg-zinc-50 text-zinc-700 border border-zinc-200 text-xs font-medium transition cursor-pointer"
          @click="handleRefresh"
        >
          Refresh
        </button>
        <button
          type="button"
          class="px-3.5 py-1.5 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-medium transition cursor-pointer"
          @click="startNew"
        >
          + New Memory
        </button>
      </div>
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-12 gap-4 flex-1 min-h-[500px]">
      <!-- Left: Search & Memory List -->
      <div class="lg:col-span-5 card-surface rounded-2xl p-4 flex flex-col gap-3 overflow-hidden">
        <div class="relative">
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
            v-model="searchQuery"
            type="text"
            placeholder="Search by filename, title, tag, or preview..."
            class="w-full pl-9 pr-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 focus:border-zinc-900 focus:bg-white focus:outline-none text-xs text-zinc-900"
          />
        </div>

        <div
          v-if="filteredMemories.length === 0"
          class="py-8 text-center text-xs text-zinc-400 flex-1 flex items-center justify-center"
        >
          No matching memories found
        </div>

        <div v-else class="space-y-2.5 overflow-y-auto flex-1 pr-1">
          <div
            v-for="m in filteredMemories"
            :key="m.name"
            class="p-3 rounded-xl border cursor-pointer transition space-y-1.5"
            :class="
              !isCreatingNew && editingName === m.name
                ? 'bg-paper-100 border-zinc-900 shadow-sm'
                : 'bg-white border-zinc-200/80 hover:border-zinc-400'
            "
            @click="selectMemory(m)"
          >
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-semibold text-zinc-900 truncate">{{ m.title }}</span>
              <span
                v-if="m.source === 'agent'"
                class="px-1.5 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-200 text-[10px] font-medium shrink-0"
              >
                Agent
              </span>
              <span
                v-else
                class="px-1.5 py-0.5 rounded bg-paper-200 text-zinc-700 text-[10px] font-medium shrink-0"
              >
                User
              </span>
            </div>
            <div class="flex items-center justify-between gap-2">
              <code class="text-[11px] font-mono text-zinc-500 truncate">{{ m.name }}.md</code>
              <button
                type="button"
                class="text-[11px] text-zinc-400 hover:text-red-600 transition shrink-0 cursor-pointer"
                @click.stop="handleDelete(m.name)"
              >
                Delete
              </button>
            </div>
            <p class="text-[11px] text-zinc-500 line-clamp-2">{{ m.preview }}</p>
          </div>
        </div>
      </div>

      <!-- Right: Memory Editor & Review -->
      <div class="lg:col-span-7 card-surface rounded-2xl p-5 flex flex-col gap-4 overflow-y-auto">
        <div class="flex items-center justify-between border-b border-zinc-100 pb-3">
          <h2 class="text-sm font-semibold text-zinc-900">
            {{ isCreatingNew ? 'New Memory' : 'Edit Memory' }}
          </h2>
          <div class="flex items-center gap-1.5">
            <span
              class="px-2 py-0.5 rounded-md text-[11px] font-medium border"
              :class="
                !isCreatingNew && editingSource === 'agent'
                  ? 'bg-amber-50 text-amber-800 border-amber-200'
                  : 'bg-paper-100 text-zinc-700 border-zinc-200'
              "
            >
              {{ !isCreatingNew && editingSource === 'agent' ? 'Source: Agent' : 'Source: User' }}
            </span>
            <HintTooltip
              v-if="!isCreatingNew && editingSource === 'agent'"
              variant="warning"
              align="right"
              aria-label="Agent-authored memory review notice"
            >
              Written by an agent. Review periodically for unintended instructions.
            </HintTooltip>
          </div>
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div class="space-y-1">
            <label class="text-xs font-medium text-zinc-700">
              Filename
            </label>
            <div class="flex items-center">
              <input
                ref="filenameInputRef"
                v-model="editingName"
                type="text"
                :disabled="!isCreatingNew"
                class="flex-1 px-3 py-2 rounded-l-xl bg-paper-50 border border-zinc-200 focus:border-zinc-900 focus:bg-white focus:outline-none text-xs font-mono text-zinc-900 disabled:bg-paper-100 disabled:text-zinc-500 disabled:cursor-not-allowed"
                placeholder="project-conventions"
              />
              <span
                class="px-2.5 py-2 rounded-r-xl bg-paper-200 border border-l-0 border-zinc-200 text-xs font-mono text-zinc-600"
              >
                .md
              </span>
            </div>
          </div>
          <div class="space-y-1">
            <label class="text-xs font-medium text-zinc-700">Tags</label>
            <input
              v-model="editingTags"
              type="text"
              class="w-full px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 focus:border-zinc-900 focus:bg-white focus:outline-none text-xs text-zinc-900"
              placeholder="backend, ports, docker"
            />
          </div>
        </div>

        <div class="space-y-1">
          <label class="text-xs font-medium text-zinc-700">Title</label>
          <input
            v-model="editingTitle"
            type="text"
            class="w-full px-3 py-2 rounded-xl bg-paper-50 border border-zinc-200 focus:border-zinc-900 focus:bg-white focus:outline-none text-xs text-zinc-900"
            placeholder="e.g., Local dev commands and ports"
          />
        </div>

        <div class="space-y-1 flex-1 flex flex-col">
          <label class="text-xs font-medium text-zinc-700">Content</label>
          <textarea
            v-model="editingContent"
            rows="10"
            class="flex-1 w-full p-3 rounded-xl bg-paper-50 border border-zinc-200 focus:border-zinc-900 focus:bg-white focus:outline-none text-xs font-mono text-zinc-800 leading-relaxed resize-none select-text"
            placeholder="# Project Context..."
          />
        </div>

        <div class="flex items-center justify-between pt-1">
          <span
            class="text-xs text-emerald-700 font-medium transition-opacity"
            :class="saveHintVisible ? 'opacity-100' : 'opacity-0'"
          >
            ✓ Saved
          </span>
          <button
            type="button"
            class="px-5 py-2 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-white text-xs font-medium transition shadow-sm cursor-pointer"
            @click="handleSave"
          >
            Save
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
