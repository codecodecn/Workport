<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    variant?: 'warning' | 'info' | 'danger'
    align?: 'left' | 'right' | 'center'
    widthClass?: string
    ariaLabel?: string
  }>(),
  {
    variant: 'warning',
    align: 'left',
    widthClass: 'w-64',
    ariaLabel: 'View hint',
  },
)

const positionClass = computed(() => {
  if (props.align === 'right') return 'right-0'
  if (props.align === 'center') return 'left-1/2 -translate-x-1/2'
  return 'left-0'
})

const iconClass = computed(() => {
  if (props.variant === 'danger') return 'text-red-500 hover:text-red-700'
  if (props.variant === 'warning') return 'text-amber-600 hover:text-amber-700'
  return 'text-zinc-400 hover:text-zinc-600'
})

const boxClass = computed(() => {
  if (props.variant === 'danger') return 'bg-white border-red-200 text-red-900'
  if (props.variant === 'warning') return 'bg-white border-amber-200 text-zinc-800'
  return 'bg-white border-zinc-200 text-zinc-700'
})
</script>

<template>
  <span class="relative inline-flex items-center group">
    <button
      type="button"
      :aria-label="ariaLabel"
      class="inline-flex items-center justify-center w-4 h-4 rounded-full transition-colors cursor-help focus:outline-none"
      :class="iconClass"
    >
      <svg
        v-if="variant === 'warning' || variant === 'danger'"
        viewBox="0 0 20 20"
        fill="currentColor"
        class="w-4 h-4"
        aria-hidden="true"
      >
        <path
          fill-rule="evenodd"
          d="M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495ZM10 6a.75.75 0 0 1 .75.75v3.5a.75.75 0 0 1-1.5 0v-3.5A.75.75 0 0 1 10 6Zm0 9a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z"
          clip-rule="evenodd"
        />
      </svg>
      <svg
        v-else
        viewBox="0 0 20 20"
        fill="currentColor"
        class="w-4 h-4"
        aria-hidden="true"
      >
        <path
          fill-rule="evenodd"
          d="M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Zm-7-4a1 1 0 1 1-2 0 1 1 0 0 1 2 0ZM9 9a.75.75 0 0 0 0 1.5h.253a.25.25 0 0 1 .244.304l-.459 2.066A1.75 1.75 0 0 0 10.747 15H11a.75.75 0 0 0 0-1.5h-.253a.25.25 0 0 1-.244-.304l.459-2.066A1.75 1.75 0 0 0 9.253 9H9Z"
          clip-rule="evenodd"
        />
      </svg>
    </button>

    <div
      role="tooltip"
      class="pointer-events-none absolute top-full mt-1.5 z-50 p-2.5 rounded-xl border shadow-lg text-xs leading-relaxed font-normal text-left whitespace-normal opacity-0 invisible group-hover:opacity-100 group-hover:visible group-focus-within:opacity-100 group-focus-within:visible transition-opacity duration-150"
      :class="[positionClass, widthClass, boxClass]"
    >
      <slot />
    </div>
  </span>
</template>
