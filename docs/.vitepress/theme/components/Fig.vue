<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { withBase } from 'vitepress'
const props = defineProps<{ name: string; alt?: string }>()
const html = ref('')
const failed = ref(false)
const wrap = ref<HTMLElement | null>(null)
const zoomed = ref(false)
let zoomHost: HTMLElement | null = null

function ensureHost() {
  if (zoomHost || typeof document === 'undefined') return
  zoomHost = document.createElement('div')
  zoomHost.className = 'fig-zoom-overlay'
  zoomHost.style.display = 'none'
  zoomHost.addEventListener('click', () => close())
  document.body.appendChild(zoomHost)
}
function open() {
  ensureHost()
  const svg = wrap.value?.querySelector('svg')
  if (!svg || !zoomHost) return
  zoomHost.innerHTML = ''
  zoomHost.appendChild(svg.cloneNode(true))
  const inner = zoomHost.querySelector('svg') as SVGSVGElement | null
  if (inner) { inner.style.maxWidth = '96vw'; inner.style.maxHeight = '92vh'; inner.style.width = 'auto'; inner.style.height = 'auto' }
  zoomHost.style.display = 'flex'
  document.body.style.overflow = 'hidden'
  zoomed.value = true
}
function close() {
  if (!zoomHost) return
  zoomHost.style.display = 'none'
  zoomHost.innerHTML = ''
  document.body.style.overflow = ''
  zoomed.value = false
}
function onKey(e: KeyboardEvent) { if (e.key === 'Escape' && zoomed.value) close() }

onMounted(async () => {
  window.addEventListener('keydown', onKey)
  try {
    const r = await fetch(withBase(`/figs/${props.name}.svg`))
    if (!r.ok) throw new Error(String(r.status))
    html.value = await r.text()
  } catch { failed.value = true }
  await new Promise((res) => requestAnimationFrame(() => requestAnimationFrame(res)))
  const svg = wrap.value?.querySelector('svg')
  if (!svg) return
  const natural = Number(svg.getAttribute('width')) || 0
  const avail = (wrap.value as HTMLElement).clientWidth
  if (natural > 0 && avail > 0 && natural > avail + 4) {
    svg.style.maxWidth = 'none'
    svg.style.minWidth = natural + 'px'
    ;(wrap.value as HTMLElement).classList.add('fig-wide')
  }
})
</script>
<template>
  <div ref="wrap" class="fig" role="img" :aria-label="alt || name" title="点击放大查看" @click="open">
    <div v-if="html" class="fig-svg" v-html="html" />
    <p v-else-if="failed" class="fig-missing">[图缺失: {{ name }}]</p>
  </div>
</template>
