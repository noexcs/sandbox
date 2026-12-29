import { defineConfig } from 'vitepress'
import anchorMap from './anchor-map.json'

// 中文标题 → 英文锚点：URL 全 ASCII（anchor-map.json 覆盖全书 464 个含中文标题）
const normHeading = (s: string) => s.replace(/`/g, '').replace(/\*\*/g, '').trim()
const anchorLookup = new Map<string, string>()
for (const [k, v] of Object.entries(anchorMap as Record<string, string>)) {
  anchorLookup.set(k, v)
  anchorLookup.set(normHeading(k), v)
}
function slugify(str: string): string {
  const key = normHeading(str)
  const hit = anchorLookup.get(str) ?? anchorLookup.get(key)
  if (hit) return hit
  const ascii = key
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[\u3000-\u303F\u4E00-\u9FFF\uFF00-\uFFEF]/g, ' ')
    .replace(/[.·–—]+/g, '-')
    .replace(/[^a-z0-9 _-]+/g, '')
    .replace(/[\s_]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
  return ascii || 'sec'
}


// 自动兼容环境变量，本地与 GitHub Actions 均可无痛切换
const BASE_PATH = process.env.DOCS_BASE || '/sandbox-systems-book/'

const zhSidebar = [
  {
    text: '序言',
    items: [{ text: '前言与阅读指南', link: '/preface' }],
  },
  {
    text: '第一篇：理论基石与安全模型',
    collapsed: false,
    items: [
      { text: '第 1 章 沙箱的本质', link: '/chapters/ch01-nature-of-sandbox' },
      { text: '第 2 章 威胁模型与攻击面建模', link: '/chapters/ch02-threat-modeling' },
    ],
  },
  {
    text: '第二篇：操作系统级沙箱原语',
    collapsed: false,
    items: [
      { text: '第 3 章 Namespaces 与 Cgroups', link: '/chapters/ch03-namespaces-cgroups-capabilities' },
      { text: '第 4 章 seccomp 与 Landlock', link: '/chapters/ch04-seccomp-landlock-lsm' },
      { text: '第 5 章 跨平台本地进程沙箱', link: '/chapters/ch05-cross-platform-local-sandbox' },
    ],
  },
  {
    text: '第三篇：容器与用户态内核沙箱',
    collapsed: false,
    items: [
      { text: '第 6 章 OCI 容器加固', link: '/chapters/ch06-oci-container-hardening' },
      { text: '第 7 章 gVisor 用户态内核', link: '/chapters/ch07-gvisor-userspace-kernel' },
    ],
  },
  {
    text: '第四篇：硬件虚拟化与 MicroVM',
    collapsed: false,
    items: [
      { text: '第 8 章 硬件虚拟化与精简 VMM', link: '/chapters/ch08-hardware-virtualization-kvm' },
      { text: '第 9 章 Firecracker 与 Kata', link: '/chapters/ch09-microvm-firecracker-kata' },
      { text: '第 10 章 机密计算 TEE', link: '/chapters/ch10-tee-confidential-computing' },
    ],
  },
  {
    text: '第五篇：语言运行时、浏览器与 Wasm',
    collapsed: false,
    items: [
      { text: '第 11 章 SFI 与浏览器多进程沙箱', link: '/chapters/ch11-sfi-chromium-sandbox' },
      { text: '第 12 章 V8 Isolates', link: '/chapters/ch12-v8-isolates-edge-sandbox' },
      { text: '第 13 章 Wasm 与 WASI', link: '/chapters/ch13-wasm-wasi-component-model' },
    ],
  },
  {
    text: '第六篇：沙箱核心子系统工程',
    collapsed: false,
    items: [
      { text: '第 14 章 文件系统、快照与持久化', link: '/chapters/ch14-filesystem-snapshots' },
      { text: '第 15 章 出站控制与零信任', link: '/chapters/ch15-network-egress-zero-trust' },
      { text: '第 16 章 密度调度与 K8s', link: '/chapters/ch16-density-scheduling-k8s' },
    ],
  },
  {
    text: '第七篇：AI Agent 沙箱架构与实战',
    collapsed: false,
    items: [
      { text: '第 17 章 Agent 沙箱选型', link: '/chapters/ch17-agent-sandbox-architecture' },
      { text: '第 18 章 审计取证与证明', link: '/chapters/ch18-observability-audit-proof' },
      { text: '第 19 章 手写 Mini-Sandbox', link: '/chapters/ch19-mini-sandbox' },
    ],
  },
  {
    text: '第八篇：攻防对抗与未来演进',
    collapsed: false,
    items: [
      { text: '第 20 章 攻防与逃逸复盘', link: '/chapters/ch20-offense-defense-escapes' },
      { text: '第 21 章 形式化与未来', link: '/chapters/ch21-future-directions' },
    ],
  },
  {
    text: '附录',
    collapsed: true,
    items: [
      { text: '附录 A 主流沙箱技术全景对比表', link: '/appendix/appendix-a-comparison' },
      { text: '附录 B 系统调用速查', link: '/appendix/appendix-b-syscall-reference' },
      { text: '附录 C 安全检查清单', link: '/appendix/appendix-c-production-checklist' },
      { text: '附录 D 论文与项目路线', link: '/appendix/appendix-d-reading-roadmap' },
    ],
  },
  {
    text: '后记',
    collapsed: false,
    items: [
      { text: '后记：制作与审校手记', link: '/appendix/appendix-e-writing-workflow' },
    ],
  },
]

const enSidebar = JSON.parse(
  JSON.stringify(zhSidebar)
    .replace(/"link":"\/(preface|chapters|appendix)/g, '"link":"/en/$1')
)
  .map((group: any, gi: number, arr: any[]) => {
    const enText = [
      'Preface',
      'Part I: Foundations & Security Models',
      'Part II: OS-Level Sandbox Primitives',
      'Part III: Containers & User-Space Kernels',
      'Part IV: Hardware Virtualization & MicroVM',
      'Part V: Language Runtimes, Browser & Wasm',
      'Part VI: Core Sandbox Subsystems',
      'Part VII: AI Agent Sandbox Architecture in Practice',
      'Part VIII: Offense, Defense & the Road Ahead',
      'Appendix',
      'Afterword',
    ][gi]
    const enItems = [
      ['Preface & Reader\u2019s Guide'],
      ['Ch 1 The Nature of Sandboxing', 'Ch 2 Threat Modeling'],
      ['Ch 3 Namespaces & Cgroups', 'Ch 4 seccomp & Landlock', 'Ch 5 Cross-Platform Sandboxes'],
      ['Ch 6 OCI Container Hardening', 'Ch 7 gVisor Deep Dive'],
      ['Ch 8 KVM & Minimal VMMs', 'Ch 9 Firecracker & Kata', 'Ch 10 Confidential Computing'],
      ['Ch 11 Chromium\u2019s Sandbox', 'Ch 12 V8 Isolates', 'Ch 13 Wasm & WASI'],
      ['Ch 14 Filesystems & Snapshots', 'Ch 15 Egress & Zero-Trust', 'Ch 16 Density & Kubernetes'],
      ['Ch 17 Agent Sandbox Selection', 'Ch 18 Forensics & Proofs', 'Ch 19 Build a Mini-Sandbox'],
      ['Ch 20 Attacks & Escapes', 'Ch 21 Formal Methods & Future'],
      [
        'Appendix A Comparison Matrix',
        'Appendix B Syscall Cheat Sheet',
        'Appendix C Security Checklist',
        'Appendix D Papers & Roadmap',
      ],
      ['Afterword: Production & Review Notes'],
    ]
    return { ...group, text: enText, items: group.items.map((it: any, ii: number) => ({ ...it, text: enItems[gi][ii] })) }
  })

export default defineConfig({
  base: BASE_PATH,
  lang: 'zh-CN',
  title: '沙箱系统设计与实现',
  description: '从操作系统原语到 AI Agent 安全执行环境',
  cleanUrls: true,
  lastUpdated: true,
  ignoreDeadLinks: false,

  // 书稿之外的写作过程文档不参与站点构建
  srcExclude: ['BOOK_OVERVIEW.md', 'GLOSSARY.md', 'WRITING_GUIDE.md'],

  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: `${BASE_PATH}favicon.svg` }],
    ['link', { rel: 'preconnect', href: 'https://fonts.googleapis.com' }],
    ['link', { rel: 'preconnect', href: 'https://fonts.gstatic.com', crossorigin: '' }],
    [
      'link',
      {
        rel: 'stylesheet',
        href: 'https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500&family=Noto+Sans+SC:wght@400;500;600;700&family=Noto+Serif+SC:wght@500;700&display=swap',
      },
    ],
  ],

  markdown: {
    anchor: { slugify },
    math: true,
    lineNumbers: false,
    theme: {
      light: 'github-light',
      dark: 'github-dark',
    },
  },

  // VitePress 本地搜索插件只从顶层 themeConfig.search 读取 provider：
  // 若只放在 locales.*.themeConfig，__VP_LOCAL_SEARCH__ 为 false，按钮不渲染且索引为空。
  // 这里作为默认（中文）配置；英文 locale 在 locales.en.themeConfig.search 覆盖文案。
  themeConfig: {
    search: {
      provider: 'local',
      options: {
        translations: {
          button: { buttonText: '搜索全书内容', buttonAriaLabel: '搜索全书内容' },
          modal: {
            noResultsText: '未找到相关章节或术语',
            resetButtonTitle: '清除查询',
            footer: { selectText: '跳转', navigateText: '切换', closeText: '关闭' },
          },
        },
      },
    },
  },

  locales: {
    root: {
      label: '简体中文',
      lang: 'zh-CN',
      themeConfig: {
        siteTitle: '沙箱系统设计与实现',
        nav: [
          { text: '开始阅读', link: '/preface' },
          { text: '全书目录', link: '/chapters/ch01-nature-of-sandbox' },
          { text: '附录速查', link: '/appendix/appendix-a-comparison' },
        ],
        outline: { level: [2, 3], label: '本页目录' },
        docFooter: { prev: '上一章', next: '下一章' },
        lastUpdated: { text: '最后更新' },
        returnToTopLabel: '回到顶部',
        sidebarMenuLabel: '全书目录',
        darkModeSwitchLabel: '切换主题',
        langMenuLabel: '切换语言',
        sidebar: zhSidebar,
      },
    },
    en: {
      label: 'English',
      lang: 'en-US',
      title: 'Sandbox Systems: Design & Implementation',
      titleTemplate: ':title | Sandbox Systems',
      description: 'From operating-system primitives to secure execution environments for AI agents',
      themeConfig: {
        siteTitle: 'Sandbox Systems',
        nav: [
          { text: 'Start reading', link: '/en/preface' },
          { text: 'Contents', link: '/en/chapters/ch01-nature-of-sandbox' },
          { text: 'Appendices', link: '/en/appendix/appendix-a-comparison' },
        ],
        search: {
          provider: 'local',
          options: {
            translations: {
              button: { buttonText: 'Search the book', buttonAriaLabel: 'Search the book' },
              modal: {
                noResultsText: 'No matching sections or terms',
                resetButtonTitle: 'Clear query',
                footer: { selectText: 'Select', navigateText: 'Navigate', closeText: 'Close' },
              },
            },
          },
        },
        outline: { level: [2, 3], label: 'On this page' },
        docFooter: { prev: 'Previous chapter', next: 'Next chapter' },
        lastUpdated: { text: 'Last updated' },
        returnToTopLabel: 'Back to top',
        sidebarMenuLabel: 'Contents',
        darkModeSwitchLabel: 'Theme',
        langMenuLabel: 'Change language',
        sidebar: enSidebar,
      },
    },
  },
})
