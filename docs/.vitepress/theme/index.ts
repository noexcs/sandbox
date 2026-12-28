import DefaultTheme from 'vitepress/theme'
import Fig from './components/Fig.vue'
import './custom.css'

export default {
  extends: DefaultTheme,
  enhanceApp({ app }: { app: any }) {
    app.component('Fig', Fig)
  },
}
