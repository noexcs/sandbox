import DefaultTheme from 'vitepress/theme'
import { onMounted, watch, nextTick } from 'vue'
import type { App } from 'vue'
import { useRoute, useRouter } from 'vitepress'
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
    const router = useRouter()
    // 首访按设备浏览器语言自动选中英文；用户一旦手动进过任一语言版本即永久尊重其选择
    const applyLangPref = () => {
      try {
        const path = route.path
        const saved = localStorage.getItem('book-lang')
        if (saved) return
        const nav = (navigator.languages && navigator.languages[0]) || navigator.language || ''
        if (nav.toLowerCase().split('-')[0] === 'en' && path === '/') router.go('/en/')
      } catch {
        /* localStorage 不可用（隐私模式等）时静默跳过 */
      }
    }
    const rememberLang = () => {
      try {
        const p = route.path
        localStorage.setItem('book-lang', p === '/en' || p.startsWith('/en/') ? 'en' : 'zh')
      } catch {
        /* ignore */
      }
    }
    const initZoom = () => {
      mediumZoom(document.querySelectorAll<HTMLImageElement>('.vp-doc img.zoomable'), {
        background: 'var(--vp-c-bg)',
        margin: 32,
      })
    }
    onMounted(() => {
      initZoom()
      applyLangPref()
    })
    watch(
      () => route.path,
      () =>
        nextTick(() => {
          initZoom()
          rememberLang()
        })
    )
  },
}
