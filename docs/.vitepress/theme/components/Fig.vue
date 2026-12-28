<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { withBase } from 'vitepress'
const props = defineProps<{ name: string; alt?: string }>()
const html = ref('')
const failed = ref(false)
const wrap = ref<HTMLElement | null>(null)
onMounted(async () => {
  try {
    const r = await fetch(withBase(`/figs/${props.name}.svg`))
    if (!r.ok) throw new Error(String(r.status))
    html.value = await r.text()
  } catch { failed.value = true }
  // 宽图保原始 100% 尺寸走卡内横向滚动，避免缩到版心宽后文字过小不可读
  await new Promise((res) => requestAnimationFrame(() => requestAnimationFrame(res)))
  const svg = wrap.value?.querySelector('svg')
  if (!svg) return
  const natural = Number(svg.getAttribute('width')) || 0
  const avail = (wrap.value as HTMLElement).clientWidth
  if (natural > 0 && avail > 0 && natural > avail + 4) {
    svg.style.maxWidth = 'none'
    svg.style.minWidth = natural + 'px'
    svg.style.margin = '0 auto'
    ;(wrap.value as HTMLElement).classList.add('fig-scrollable')
  }
})
</script>
<template>
  <div ref="wrap" class="fig" role="img" :aria-label="alt || name">
    <div v-if="html" class="fig-svg" v-html="html" />
    <p v-else-if="failed" class="fig-missing">[图缺失: {{ name }}]</p>
  </div>
</template>
