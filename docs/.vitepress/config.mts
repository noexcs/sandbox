import { defineConfig } from 'vitepress'
import { withMermaid } from 'vitepress-plugin-mermaid'

// 自动兼容环境变量，本地与 GitHub Actions 均可无痛切换
const BASE_PATH = process.env.DOCS_BASE || '/sandbox-systems-book/'

export default withMermaid(
  defineConfig({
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
      math: true,
      lineNumbers: false,
      theme: {
        light: 'github-light',
        dark: 'github-dark',
      },
    },

    mermaid: {
      theme: 'neutral',
      fontFamily: '"Noto Sans SC", -apple-system, BlinkMacSystemFont, sans-serif',
      flowchart: { curve: 'basis', padding: 14 },
    },

    themeConfig: {
      siteTitle: '沙箱系统设计与实现',

      nav: [
        { text: '开始阅读', link: '/preface' },
        { text: '全书目录', link: '/chapters/ch01-nature-of-sandbox' },
        { text: '附录速查', link: '/appendix/appendix-a-comparison' },
      ],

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

      outline: {
        level: [2, 3],
        label: '本页目录',
      },

      docFooter: {
        prev: '上一章',
        next: '下一章',
      },

      lastUpdated: {
        text: '最后更新',
      },

      returnToTopLabel: '回到顶部',
      sidebarMenuLabel: '全书目录',
      darkModeSwitchLabel: '切换主题',

      sidebar: [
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
            { text: '第 3 章 Namespaces、Cgroups 与 Capabilities', link: '/chapters/ch03-namespaces-cgroups-capabilities' },
            { text: '第 4 章 seccomp、Landlock 与 LSM', link: '/chapters/ch04-seccomp-landlock-lsm' },
            { text: '第 5 章 跨平台本地进程沙箱', link: '/chapters/ch05-cross-platform-local-sandbox' },
          ],
        },
        {
          text: '第三篇：容器与用户态内核沙箱',
          collapsed: false,
          items: [
            { text: '第 6 章 OCI 容器的隔离真相与加固', link: '/chapters/ch06-oci-container-hardening' },
            { text: '第 7 章 用户态内核 gVisor 深度剖析', link: '/chapters/ch07-gvisor-userspace-kernel' },
          ],
        },
        {
          text: '第四篇：硬件虚拟化与 MicroVM',
          collapsed: false,
          items: [
            { text: '第 8 章 硬件虚拟化与精简 VMM', link: '/chapters/ch08-hardware-virtualization-kvm' },
            { text: '第 9 章 Firecracker、Cloud Hypervisor 与 Kata', link: '/chapters/ch09-microvm-firecracker-kata' },
            { text: '第 10 章 机密计算与硬件级可信沙箱', link: '/chapters/ch10-tee-confidential-computing' },
          ],
        },
        {
          text: '第五篇：语言运行时、浏览器与 Wasm',
          collapsed: false,
          items: [
            { text: '第 11 章 SFI 与浏览器多进程沙箱', link: '/chapters/ch11-sfi-chromium-sandbox' },
            { text: '第 12 章 V8 Isolates 与边缘函数沙箱', link: '/chapters/ch12-v8-isolates-edge-sandbox' },
            { text: '第 13 章 WebAssembly、WASI 与组件模型', link: '/chapters/ch13-wasm-wasi-component-model' },
          ],
        },
        {
          text: '第六篇：沙箱核心子系统工程',
          collapsed: false,
          items: [
            { text: '第 14 章 文件系统、快照与持久化', link: '/chapters/ch14-filesystem-snapshots' },
            { text: '第 15 章 网络隔离、出站控制与零信任代理', link: '/chapters/ch15-network-egress-zero-trust' },
            { text: '第 16 章 性能、调度与 K8s 多租户编排', link: '/chapters/ch16-density-scheduling-k8s' },
          ],
        },
        {
          text: '第七篇：AI Agent 沙箱架构与实战',
          collapsed: false,
          items: [
            { text: '第 17 章 AI Agent 沙箱全景与选型框架', link: '/chapters/ch17-agent-sandbox-architecture' },
            { text: '第 18 章 可观测性、审计取证与行为证明', link: '/chapters/ch18-observability-audit-proof' },
            { text: '第 19 章 从零手写生产级 Mini-Sandbox', link: '/chapters/ch19-mini-sandbox' },
          ],
        },
        {
          text: '第八篇：攻防对抗与未来演进',
          collapsed: false,
          items: [
            { text: '第 20 章 沙箱攻防与经典逃逸案例复盘', link: '/chapters/ch20-offense-defense-escapes' },
            { text: '第 21 章 硬件演进、形式化验证与未来', link: '/chapters/ch21-future-directions' },
          ],
        },
        {
          text: '附录',
          collapsed: true,
          items: [
            { text: '附录 A 主流沙箱技术全景对比表', link: '/appendix/appendix-a-comparison' },
            { text: '附录 B Linux 沙箱核心系统调用速查', link: '/appendix/appendix-b-syscall-reference' },
            { text: '附录 C AI Agent 沙箱安全检查清单', link: '/appendix/appendix-c-production-checklist' },
            { text: '附录 D 经典论文与开源项目路线图', link: '/appendix/appendix-d-reading-roadmap' },
            { text: '附录 E 本书协作与校验规范', link: '/appendix/appendix-e-writing-workflow' },
          ],
        },
      ],
    },
  })
)
