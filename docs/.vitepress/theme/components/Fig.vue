<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { withBase } from 'vitepress'
const props = defineProps<{ name: string; alt?: string }>()
const html = ref('')
const failed = ref(false)
onMounted(async () => {
  try {
    const r = await fetch(withBase(`/figs/${props.name}.svg`))
    if (!r.ok) throw new Error(String(r.status))
    html.value = await r.text()
  } catch { failed.value = true }
})
</script>
<template>
  <div class="fig" role="img" :aria-label="alt || name">
    <div v-if="html" class="fig-svg" v-html="html" />
    <p v-else-if="failed" class="fig-missing">[图缺失: {{ name }}]</p>
  </div>
</template>
