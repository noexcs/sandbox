import DefaultTheme from 'vitepress/theme'
import { onMounted, watch, nextTick } from 'vue'
import type { App } from 'vue'
import { useRoute } from 'vitepress'
import mediumZoom from 'medium-zoom'
import Fig from './components/Fig.vue'
import './custom.css'

export default {
  extends: DefaultTheme,
  enhanceApp({ app }: { app: App }) {
    app.component('Fig', Fig)
  },
  setup() {
    const route = useRoute()
    const initZoom = () => {
      mediumZoom(document.querySelectorAll<HTMLImageElement>('.vp-doc img.zoomable'), {
        background: 'var(--vp-c-bg)',
        margin: 32,
      })
    }
    onMounted(() => initZoom())
    watch(
      () => route.path,
      () => nextTick(() => initZoom())
    )
  },
}
