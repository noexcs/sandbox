# AI Agent 出版级技术书籍网页版（GitHub Pages + D2 架构图）构建执行指南

> **使用方式**：将本文档与已写完的各章 Markdown 书稿一并交给具备终端执行能力的 AI Agent（如 Claude Code、Codex CLI、Cursor Agent 等），指令其严格按照本文档搭建 **VitePress** 静态书籍站点、升级为 **D2 亮/暗双主题矢量架构图流水线**、接入点击放大与视觉自检闭环，并通过 GitHub Actions 自动部署至 GitHub Pages。
>
> **目标产出**：将《沙箱系统设计与实现：从操作系统原语到 AI Agent 安全执行环境》打造为一部兼具 *Stripe Press* 书卷质感与现代开发者文档体验的在线技术专著（温润纸感亮/暗双模式、离线中文全文检索、零抖动双主题 D2 架构图、图片点击放大、数学公式、Shiki 代码高亮与移动端自适应）。

---

## 一、技术栈选型与美学设计原则

### 1. 核心架构：VitePress + D2 静态双主题 SVG

- **站点引擎（VitePress）**：内置三栏阅读骨架（左侧篇/章导航 + 中间黄金行宽正文 + 右侧本页目录），自带 Shiki 代码高亮、GitHub Alert 信息框、离线中文全文检索与 MathJax 数学公式。
- **架构图引擎（Terrastruct D2 替代 Mermaid）**：
  - 放弃客户端 Mermaid 渲染（复杂架构图易出现连线穿透、字号压扁、暗色模式对比度失效等问题）。
  - 改用专为软件架构设计的 **D2 + ELK 布局引擎**，在构建阶段预编译为**亮色（Theme 0）+ 暗色（Theme 200）两套静态矢量 SVG**，网页端零 JS 渲染抖动、任意缩放不糊，并随网站亮/暗主题瞬间无缝切换。
- **交互增强（`medium-zoom`）**：所有架构图支持点击丝滑放大至全屏预览细节。

### 2. “简约而精致”视觉规范（Editorial Minimalism）

Agent 定制主题时必须严格遵守以下设计约束，**严禁**堆砌花哨渐变、霓虹阴影或营销风弹窗：

| 设计维度 | 亮色模式（纸感书卷） | 暗色模式（深邃护眼） | 设计意图 |
| :--- | :--- | :--- | :--- |
| **页面主底色** | `#FCFCFA`（温润米白） | `#111214`（深曜石灰） | 消除纯白 `#FFF` 长时间阅读的刺眼感 |
| **侧边栏/次底色** | `#F5F4F0` | `#16181C` | 柔和区分导航区与正文区，不依赖厚重边框 |
| **正文主字色** | `#18181B` | `#E4E4E7` | 高对比度但不生硬，满足 WCAG AAA/AA 标准 |
| **唯一强调色** | `#1E40AF`（沉稳靛蓝） | `#60A5FA`（柔亮矢车菊蓝） | 全站克制使用单一品牌色，保持专业权威感 |
| **阅读版心与行距** | 最大宽度 `740px` / 字号 `16px` / 行高 `1.82` | 同左 | 符合中文长文黄金阅读行宽（约 38–42 字/行） |

---

## 二、AI Agent 架构图绘制铁律（5 条防丑红线）

Agent 在重写或新建全书所有架构图时，**必须逐条执行以下 5 条铁律**，否则一律视为验收不通过：

1. **严控信息密度**：单张图**不超过 7–9 个核心节点**、**不超过 3 层嵌套**。复杂系统拆分为“宏观分层图”和“局部数据流图”两张，严禁画塞满 15+ 节点的“蜘蛛网”。
2. **竖排优先，拒绝横向铺大饼**：网页正文版心为 `740px`，默认使用自上而下布局（`direction: down`）；横向并列最多不超过 3–4 列，避免文字被压缩到难以辨认。
3. **节点短标签原则**：节点框内只放**核心名词（4–10 字，最多两行）**，严禁把一整句解释塞进方框；详细解释放回正文或下方图注。
4. **克制的 3 色法则**：禁止五颜六色的彩虹配色，全书所有 D2 架构图仅允许使用以下 3 类语义色：
   - **常规组件**：默认中性灰/白（不手动乱填色，交给 D2 主题自动适配亮暗模式）；
   - **核心隔离层/安全边界**：靛蓝描边（`stroke: "#2563EB"`，虚线 `stroke-dash: 4`）；
   - **攻击面/高危风险路径**：警示红/琥珀色（`stroke: "#DC2626"`，仅用于标注逃逸路径或不可信输入）。
5. **标准语法与图注约定**：在原始 Markdown 章节中统一使用 ` ```d2 ` 代码块编写图表，首行用 `# caption: 图 X-Y 标题` 标注图注，由构建脚本自动编译为亮/暗双主题 SVG 并生成语义化 `<figure>` 卡片。

### D2 沙箱架构图标准示范源码（Agent 参照此风格编写全书配图）

```d2
# caption: 图 1-1 标准容器、gVisor 与 Firecracker 的隔离边界对比
direction: right

container: 标准容器（共享内核） {
  app1: Agent 进程
  kernel1: 宿主机 Linux 内核 {
    style.stroke: "#DC2626"
    style.stroke-dash: 4
  }
  app1 -> kernel1: 直接发起 300+ Syscall
}

gvisor: gVisor（用户态内核） {
  app2: Agent 进程
  sentry: Sentry 用户态内核 {
    style.stroke: "#2563EB"
    style.stroke-width: 2
  }
  kernel2: 宿主机内核（受限 Syscall）
  app2 -> sentry: Systrap 拦截
  sentry -> kernel2: 精简调用
}

microvm: Firecracker（MicroVM） {
  app3: Agent 进程
  gkernel: 独立 Guest 内核
  vmm: KVM / Firecracker VMM {
    style.stroke: "#2563EB"
    style.stroke-width: 2
  }
  app3 -> gkernel: 完整隔离
  gkernel -> vmm: 硬件虚拟化边界
}
```

---

## 三、标准仓库目录结构与环境准备

### 1. 安装 D2 CLI 与 Node 依赖

```bash
# macOS
brew install d2 node python3

# Linux (Ubuntu/Debian)
curl -fsSL https://d2lang.com/install.sh | sh -s --
```

### 2. 标准目录结构

```text
sandbox-systems-book/
├── .github/
│   └── workflows/
│       └── deploy.yml              # 自动安装 D2、编译双主题 SVG、构建并部署 GitHub Pages
├── chapters/                       # 原始书稿源目录（可包含 ```d2 代码块与 > [!CVE]）
├── docs/
│   ├── .vitepress/
│   │   ├── config.mts              # 站点配置、全书侧边栏、中文搜索与 MathJax 配置
│   │   └── theme/
│   │       ├── index.ts            # 主题入口 + medium-zoom 点击放大集成
│   │       └── custom.css          # 简约精致出版级视觉样式 + 亮暗 SVG 自动切换
│   ├── public/
│   │   ├── favicon.svg             # 极简几何矢量图标
│   │   └── diagrams/               # 脚本自动编译产出的 *.light.svg 与 *.dark.svg
│   ├── index.md                    # 书本极简封面首页
│   ├── preface.md                  # 前言与阅读指南
│   ├── chapters/                   # 清洗后的正文各章（01-*.md ~ 21-*.md）
│   └── appendix/                   # 清洗后的附录（appendix-a.md ~ appendix-e.md）
├── scripts/
│   ├── build_content.py            # 核心流水线：编译 D2 双主题 SVG + 清洗 Markdown 书稿
│   └── visual_qa.mjs               # Playwright 桌面/移动端 + 亮/暗模式自动截图验收脚本
├── package.json
└── .gitignore
```

---

## 四、核心配置文件与源码（直接落地使用）

### 4.1 `package.json`

```json
{
  "name": "sandbox-systems-book",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "scripts": {
    "content:build": "python3 scripts/build_content.py",
    "docs:dev": "vitepress dev docs",
    "docs:build": "python3 scripts/build_content.py && vitepress build docs",
    "docs:preview": "vitepress preview docs --port 4173",
    "qa:screenshots": "node scripts/visual_qa.mjs"
  },
  "dependencies": {
    "medium-zoom": "^1.1.0"
  },
  "devDependencies": {
    "markdown-it-mathjax3": "^4.3.2",
    "playwright": "^1.49.0",
    "vitepress": "^1.6.3"
  }
}
```

### 4.2 `docs/.vitepress/config.mts`

> **关键提醒**：部署到 `https://<username>.github.io/<repo-name>/` 时，`base` 必须设为 `'/<repo-name>/'`；若绑定自定义域名则设为 `'/'`。

```ts
import { defineConfig } from 'vitepress'

const BASE_PATH = process.env.DOCS_BASE || '/sandbox-systems-book/'

export default defineConfig({
  base: BASE_PATH,
  lang: 'zh-CN',
  title: '沙箱系统设计与实现',
  description: '从操作系统原语到 AI Agent 安全执行环境',
  cleanUrls: true,
  lastUpdated: true,
  ignoreDeadLinks: false,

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

  themeConfig: {
    siteTitle: '沙箱系统设计与实现',

    nav: [
      { text: '开始阅读', link: '/preface' },
      { text: '全书目录', link: '/chapters/01-essence-of-sandboxing' },
      { text: '附录速查', link: '/appendix/appendix-a' },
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
          { text: '第 1 章 沙箱的本质', link: '/chapters/01-essence-of-sandboxing' },
          { text: '第 2 章 威胁模型与攻击面建模', link: '/chapters/02-threat-models' },
        ],
      },
      {
        text: '第二篇：操作系统级沙箱原语',
        collapsed: false,
        items: [
          { text: '第 3 章 Namespaces、Cgroups 与 Capabilities', link: '/chapters/03-linux-namespaces-cgroups' },
          { text: '第 4 章 seccomp、Landlock 与 LSM', link: '/chapters/04-seccomp-landlock-lsm' },
          { text: '第 5 章 跨平台本地进程沙箱', link: '/chapters/05-cross-platform-local-sandboxes' },
        ],
      },
      {
        text: '第三篇：容器与用户态内核沙箱',
        collapsed: false,
        items: [
          { text: '第 6 章 OCI 容器的隔离真相与加固', link: '/chapters/06-oci-containers-hardening' },
          { text: '第 7 章 用户态内核 gVisor 深度剖析', link: '/chapters/07-gvisor-user-space-kernel' },
        ],
      },
      {
        text: '第四篇：硬件虚拟化与 MicroVM',
        collapsed: false,
        items: [
          { text: '第 8 章 硬件虚拟化与精简 VMM', link: '/chapters/08-kvm-virtio-rust-vmm' },
          { text: '第 9 章 Firecracker、Cloud Hypervisor 与 Kata', link: '/chapters/09-firecracker-cloud-hypervisor-kata' },
          { text: '第 10 章 机密计算与硬件级可信沙箱', link: '/chapters/10-confidential-computing-tee' },
        ],
      },
      {
        text: '第五篇：语言运行时、浏览器与 Wasm',
        collapsed: false,
        items: [
          { text: '第 11 章 SFI 与浏览器多进程沙箱', link: '/chapters/11-sfi-browser-sandbox' },
          { text: '第 12 章 V8 Isolates 与边缘函数沙箱', link: '/chapters/12-v8-isolates-edge-sandboxes' },
          { text: '第 13 章 WebAssembly、WASI 与组件模型', link: '/chapters/13-wasm-wasi-component-model' },
        ],
      },
      {
        text: '第六篇：沙箱核心子系统工程',
        collapsed: false,
        items: [
          { text: '第 14 章 文件系统、快照与持久化', link: '/chapters/14-filesystem-snapshots-storage' },
          { text: '第 15 章 网络隔离、出站控制与零信任代理', link: '/chapters/15-network-egress-secret-proxy' },
          { text: '第 16 章 性能、调度与 K8s 多租户编排', link: '/chapters/16-performance-scheduling-k8s' },
        ],
      },
      {
        text: '第七篇：AI Agent 沙箱架构与实战',
        collapsed: false,
        items: [
          { text: '第 17 章 AI Agent 沙箱全景与选型框架', link: '/chapters/17-agent-sandbox-architecture' },
          { text: '第 18 章 可观测性、审计取证与行为证明', link: '/chapters/18-observability-audit-proof' },
          { text: '第 19 章 从零手写生产级 Mini-Sandbox', link: '/chapters/19-build-mini-sandbox-project' },
        ],
      },
      {
        text: '第八篇：攻防对抗与未来演进',
        collapsed: false,
        items: [
          { text: '第 20 章 沙箱攻防与经典逃逸案例复盘', link: '/chapters/20-attacks-and-escapes' },
          { text: '第 21 章 硬件演进、形式化验证与未来', link: '/chapters/21-future-of-sandboxing' },
        ],
      },
      {
        text: '附录',
        collapsed: true,
        items: [
          { text: '附录 A 主流沙箱技术全景对比表', link: '/appendix/appendix-a' },
          { text: '附录 B Linux 沙箱核心系统调用速查', link: '/appendix/appendix-b' },
          { text: '附录 C AI Agent 沙箱安全检查清单', link: '/appendix/appendix-c' },
          { text: '附录 D 经典论文与开源项目路线图', link: '/appendix/appendix-d' },
          { text: '附录 E 本书协作与校验规范', link: '/appendix/appendix-e' },
        ],
      },
    ],
  },
})
```

### 4.3 主题入口（含 `medium-zoom` 点击放大）与定制样式

**`docs/.vitepress/theme/index.ts`**：

```ts
import DefaultTheme from 'vitepress/theme'
import { onMounted, watch, nextTick } from 'vue'
import { useRoute } from 'vitepress'
import mediumZoom from 'medium-zoom'
import './custom.css'

export default {
  extends: DefaultTheme,
  setup() {
    const route = useRoute()
    const initZoom = () => {
      mediumZoom('.vp-doc img.zoomable', {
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
```

**`docs/.vitepress/theme/custom.css`**：

```css
/* =========================================================
   简约而精致 · 出版级在线技术专著视觉系统
   ========================================================= */

:root {
  --vp-font-family-base: "Noto Sans SC", -apple-system, BlinkMacSystemFont, "PingFang SC", sans-serif;
  --vp-font-family-mono: "JetBrains Mono", "Maple Mono", ui-monospace, SFMono-Regular, Menlo, monospace;

  /* 亮色模式：温润纸白 + 沉稳靛蓝 */
  --vp-c-bg: #fcfcfa;
  --vp-c-bg-alt: #f5f4f0;
  --vp-c-bg-elv: #ffffff;
  --vp-c-bg-soft: #f2f1ec;

  --vp-c-text-1: #18181b;
  --vp-c-text-2: #52525b;
  --vp-c-text-3: #71717a;

  --vp-c-divider: #e7e5e0;
  --vp-c-gutter: #e7e5e0;

  --vp-c-brand-1: #1e40af;
  --vp-c-brand-2: #1d4ed8;
  --vp-c-brand-3: #1e3a8a;
  --vp-c-brand-soft: rgba(30, 64, 175, 0.08);

  --vp-code-block-bg: #f6f6f3;
  --vp-layout-max-width: 1380px;
}

.dark {
  --vp-c-bg: #111214;
  --vp-c-bg-alt: #16181c;
  --vp-c-bg-elv: #1c1f24;
  --vp-c-bg-soft: #1b1d22;

  --vp-c-text-1: #e4e4e7;
  --vp-c-text-2: #a1a1aa;
  --vp-c-text-3: #71717a;

  --vp-c-divider: #262930;
  --vp-c-gutter: #262930;

  --vp-c-brand-1: #60a5fa;
  --vp-c-brand-2: #93c5fd;
  --vp-c-brand-3: #3b82f6;
  --vp-c-brand-soft: rgba(96, 165, 250, 0.12);

  --vp-code-block-bg: #16191f;
}

/* 1. 出版级正文排版与黄金行宽 */
.vp-doc {
  font-size: 16px;
  line-height: 1.82;
  letter-spacing: 0.01em;
}

.VPDoc.has-aside .content-container {
  max-width: 740px !important;
}

.vp-doc h1 {
  font-family: "Noto Serif SC", var(--vp-font-family-base);
  font-size: 2rem;
  font-weight: 700;
  letter-spacing: -0.015em;
  line-height: 1.32;
  margin-bottom: 1.2rem;
  padding-bottom: 0.75rem;
  border-bottom: 1px solid var(--vp-c-divider);
}

.vp-doc h2 {
  font-size: 1.38rem;
  font-weight: 600;
  margin-top: 2.6rem;
  margin-bottom: 0.9rem;
  padding-top: 0;
  border-top: none;
}

.vp-doc h3 {
  font-size: 1.12rem;
  font-weight: 600;
  margin-top: 1.9rem;
}

.vp-doc p {
  margin: 1.05rem 0;
}

/* 2. 精致引用块 */
.vp-doc blockquote {
  border-left: 2.5px solid var(--vp-c-brand-1);
  background: var(--vp-c-bg-soft);
  padding: 0.75rem 1.1rem;
  border-radius: 0 6px 6px 0;
  color: var(--vp-c-text-2);
}

/* 3. 代码块细边框与精致间距 */
.vp-doc div[class*='language-'] {
  border: 1px solid var(--vp-c-divider);
  border-radius: 8px;
  margin: 1.35rem 0;
}

.vp-doc :not(pre) > code {
  font-size: 0.875em;
  padding: 2px 6px;
  border-radius: 4px;
  border: 1px solid var(--vp-c-divider);
}

/* 4. 学术/出版级三线表风格 */
.vp-doc table {
  display: table;
  width: 100%;
  border-collapse: collapse;
  margin: 1.5rem 0;
  font-size: 0.92rem;
  line-height: 1.65;
  border-top: 1.5px solid var(--vp-c-text-1);
  border-bottom: 1.5px solid var(--vp-c-text-1);
}

.vp-doc tr {
  border-top: 1px solid var(--vp-c-divider);
  background-color: transparent !important;
}

.vp-doc th {
  font-weight: 600;
  background-color: var(--vp-c-bg-soft);
  border: none;
  border-bottom: 1px solid var(--vp-c-text-2);
  padding: 10px 12px;
  text-align: left;
}

.vp-doc td {
  border: none;
  padding: 9px 12px;
  vertical-align: top;
}

/* 5. D2 架构图精致卡片容器 + 亮暗双主题自动切换 */
.vp-doc figure.diagram-card {
  margin: 1.75rem 0;
  padding: 1.25rem 1.25rem 0.9rem;
  background: var(--vp-c-bg-elv);
  border: 1px solid var(--vp-c-divider);
  border-radius: 10px;
  text-align: center;
}

.vp-doc figure.diagram-card img {
  display: block;
  margin: 0 auto;
  max-width: 100%;
  height: auto;
  cursor: zoom-in;
}

html:not(.dark) .vp-doc figure.diagram-card img.dark-only {
  display: none !important;
}

html.dark .vp-doc figure.diagram-card img.light-only {
  display: none !important;
}

.vp-doc figure.diagram-card figcaption {
  margin-top: 0.85rem;
  font-size: 0.86rem;
  color: var(--vp-c-text-3);
  line-height: 1.5;
}

.medium-zoom-overlay {
  z-index: 90 !important;
}

.medium-zoom-image--opened {
  z-index: 91 !important;
}

/* 6. 极简首页排版调优 */
.VPHome .VPHero .name {
  font-family: "Noto Serif SC", var(--vp-font-family-base);
  letter-spacing: -0.02em;
}

.VPHome .VPFeature {
  background: var(--vp-c-bg-elv);
  border: 1px solid var(--vp-c-divider);
  transition: border-color 0.2s ease, transform 0.2s ease;
}

.VPHome .VPFeature:hover {
  border-color: var(--vp-c-brand-1);
  transform: translateY(-2px);
}
```

### 4.4 极简书本首页 `docs/index.md`

```markdown
---
layout: home

hero:
  name: 沙箱系统设计与实现
  text: 从操作系统原语到 AI Agent 安全执行环境
  tagline: 一部系统拆解进程隔离、容器、用户态内核、MicroVM、WebAssembly 与 AI Agent 生产级安全架构的工程专著。
  actions:
    - theme: brand
      text: 开始阅读
      link: /preface
    - theme: alt
      text: 浏览第 1 章
      link: /chapters/01-essence-of-sandboxing

features:
  - title: 第一至二篇 · 理论与操作系统原语
    details: 深入莱斯定理、POLA、困惑的代理人问题，剖析 Linux Namespaces、Cgroups v2、seccomp、Landlock 与跨平台本地沙箱。
    link: /chapters/01-essence-of-sandboxing
  - title: 第三至四篇 · 容器、用户态内核与 MicroVM
    details: 拆解 OCI 容器边界真相、gVisor Sentry/Gofer 架构、KVM/VirtIO、Firecracker 快照极速恢复与机密计算 TEE。
    link: /chapters/06-oci-containers-hardening
  - title: 第五至六篇 · Wasm、浏览器与核心子系统
    details: 剖析 Chromium 沙箱、V8 Isolates、WASI Component Model，以及写时复制存储、出站零信任代理与凭证零暴露设计。
    link: /chapters/11-sfi-browser-sandbox
  - title: 第七至八篇 · AI Agent 实战与攻防复盘
    details: 构建可观测与可证明的 Agent 沙箱架构，从零手写 Mini-Sandbox，复盘真实逃逸链并展望 CHERI 与形式化验证。
    link: /chapters/17-agent-sandbox-architecture
---
```

---

## 五、D2 双主题编译与书稿清洗脚本 `scripts/build_content.py`

该脚本会扫描 `chapters/*.md`，自动提取所有 ` ```d2 ` 代码块，按内容哈希做增量缓存，调用 `d2` CLI 编译出亮色（Theme 0）和暗色（Theme 200）两套矢量 SVG 放入 `docs/public/diagrams/`，并生成支持 `medium-zoom` 点击放大与亮暗自动切换的 `<figure class="diagram-card">` HTML，同时将 `> [!CVE]` 转为 VitePress 原生容器。

```python
#!/usr/bin/env python3
"""
1. 提取 chapters/*.md 中的 ```d2 代码块，用 D2 + ELK 编译亮/暗双主题静态 SVG（增量缓存）
2. 替换为支持亮暗自动切换与点击放大的 <figure class="diagram-card">
3. 将 > [!CVE] 转为 VitePress 原生 ::: danger 漏洞复盘 容器
4. 同步所有章节与附录至 docs/
"""
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "chapters"
DST_CHAPTERS = ROOT / "docs" / "chapters"
DST_APPENDIX = ROOT / "docs" / "appendix"
DIAG_OUT_DIR = ROOT / "docs" / "public" / "diagrams"
TMP_D2_DIR = ROOT / ".cache" / "d2"

BASE_URL = os.environ.get("DOCS_BASE", "/sandbox-systems-book/").rstrip("/")

D2_RE = re.compile(r"```d2\s*\n(.*?)\n```", re.DOTALL)
CVE_RE = re.compile(
    r"(?:^|\n)> \[!CVE\](?:[ \t]+([^\n]+))?\n((?:>[^\n]*(?:\n|$))+)",
    re.MULTILINE,
)


def compile_d2_pair(code: str) -> tuple[str, str]:
    DIAG_OUT_DIR.mkdir(parents=True, exist_ok=True)
    TMP_D2_DIR.mkdir(parents=True, exist_ok=True)

    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()[:12]
    light_svg = DIAG_OUT_DIR / f"d2_{digest}.light.svg"
    dark_svg = DIAG_OUT_DIR / f"d2_{digest}.dark.svg"
    src_d2 = TMP_D2_DIR / f"d2_{digest}.d2"

    if not (light_svg.exists() and dark_svg.exists()):
        src_d2.write_text(code, encoding="utf-8")
        for theme_id, out_path in [("0", light_svg), ("200", dark_svg)]:
            cmd = [
                "d2",
                "--layout=elk",
                f"--theme={theme_id}",
                "--pad=24",
                str(src_d2),
                str(out_path),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                print(f"[ERROR] D2 compile failed for {digest}:\n{res.stderr}", file=sys.stderr)
                sys.exit(res.returncode)

    return f"{BASE_URL}/diagrams/{light_svg.name}", f"{BASE_URL}/diagrams/{dark_svg.name}"


def transform_markdown(text: str) -> str:
    # 1. 编译 ```d2 块为亮/暗双主题 SVG 卡片
    def _d2_repl(m):
        raw_code = m.group(1).strip()
        caption = ""
        lines = raw_code.splitlines()
        if lines:
            cap_m = re.match(r"^#\s*caption:\s*(.+)$", lines[0].strip())
            if cap_m:
                caption = cap_m.group(1).strip()
                raw_code = "\n".join(lines[1:]).strip()

        light_url, dark_url = compile_d2_pair(raw_code)
        alt = caption or "架构示意图"
        cap_html = f"\n  <figcaption>{caption}</figcaption>" if caption else ""
        return (
            f'\n<figure class="diagram-card">\n'
            f'  <img class="light-only zoomable" src="{light_url}" alt="{alt}" loading="lazy" />\n'
            f'  <img class="dark-only zoomable" src="{dark_url}" alt="{alt}" loading="lazy" />'
            f"{cap_html}\n"
            f"</figure>\n"
        )

    text = D2_RE.sub(_d2_repl, text)

    # 2. 转换 > [!CVE] 为 VitePress 自定义 danger 盒
    def _cve_repl(m):
        title = (m.group(1) or "安全漏洞复盘").strip()
        lines = [re.sub(r"^>\s?", "", line) for line in m.group(2).splitlines()]
        body = "\n".join(lines).strip()
        return f"\n::: danger {title}\n{body}\n:::\n"

    text = CVE_RE.sub(_cve_repl, text)
    return text


def main():
    if not SRC_DIR.exists():
        print(f"[WARN] Source directory not found: {SRC_DIR}")
        return

    DST_CHAPTERS.mkdir(parents=True, exist_ok=True)
    DST_APPENDIX.mkdir(parents=True, exist_ok=True)

    for md in sorted(SRC_DIR.glob("*.md")):
        content = transform_markdown(md.read_text(encoding="utf-8"))
        if md.name == "00-preface.md":
            target = ROOT / "docs" / "preface.md"
        elif md.name.startswith("appendix-"):
            target = DST_APPENDIX / md.name
        else:
            target = DST_CHAPTERS / md.name
        target.write_text(content, encoding="utf-8")
        print(f"[SYNC] {md.name} -> {target.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
```

---

## 六、Playwright 视觉自检闭环脚本 `scripts/visual_qa.mjs`

每次修改架构图或样式后，Agent 必须运行本脚本截取桌面端亮/暗模式与移动端视图，并**亲自打开 PNG 截图进行多模态视觉审查**，消灭盲写导致的文字截断、箭头穿字或暗色模式发灰问题：

```js
import { chromium } from 'playwright'
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'

const OUT_DIR = path.resolve('qa_screenshots')
const PAGES_TO_CHECK = [
  { name: 'home', path: '/' },
  { name: 'ch01', path: '/chapters/01-essence-of-sandboxing' },
  { name: 'ch07', path: '/chapters/07-gvisor-user-space-kernel' },
  { name: 'ch09', path: '/chapters/09-firecracker-cloud-hypervisor-kata' },
]

fs.mkdirSync(OUT_DIR, { recursive: true })

const server = spawn('npx', ['vitepress', 'preview', 'docs', '--port', '4173'], {
  stdio: 'ignore',
})

await new Promise((r) => setTimeout(r, 2500))

try {
  const browser = await chromium.launch()
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } })
  const page = await context.newPage()

  for (const item of PAGES_TO_CHECK) {
    const url = `http://localhost:4173${item.path}`

    // 1. 桌面端亮色模式
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto(url, { waitUntil: 'networkidle' })
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.screenshot({ path: path.join(OUT_DIR, `${item.name}-desktop-light.png`), fullPage: true })

    // 2. 桌面端暗色模式
    await page.evaluate(() => document.documentElement.classList.add('dark'))
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(OUT_DIR, `${item.name}-desktop-dark.png`), fullPage: true })

    // 3. 移动端亮色模式（390px）
    await page.setViewportSize({ width: 390, height: 844 })
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(OUT_DIR, `${item.name}-mobile-light.png`), fullPage: true })
  }

  await browser.close()
  console.log(`[OK] QA screenshots saved to: ${OUT_DIR}`)
} finally {
  server.kill()
}
```

### Agent 看图自检 4 项硬指标

Agent 查看 `qa_screenshots/*.png` 时，若发现以下任一缺陷，必须立即精简对应 `.d2` 源码并重新编译验收：

1. **字号可读性**：SVG 架构图内文字清晰可辨，不能明显小于正文 16px 的 75%。
2. **零重叠零裁切**：无节点文字溢出边框、无连线文字被方框遮挡、无 SVG 右侧被截断。
3. **双模式对比度**：暗色模式下架构图自动切换为深底亮字（无突兀白底大方块），连线与文字清晰。
4. **移动端不撑破**：390px 宽度下图表、宽表格与长代码块均保持在容器内部或平滑横向滚动，页面无整体左右晃动。

---

## 七、GitHub Actions 自动部署至 GitHub Pages

创建 `.github/workflows/deploy.yml`（内置 D2 CLI 自动安装与双主题 SVG 构建）：

```yaml
name: Deploy Book to GitHub Pages

on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read
  pages: write
  id-token: write

concurrency:
  group: pages
  cancel-in-progress: false

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Setup Node
        uses: actions/setup-node@v4
        with:
          node-version: 22
          cache: npm

      - name: Install D2 CLI
        run: curl -fsSL https://d2lang.com/install.sh | sh -s --

      - name: Setup Pages
        uses: actions/configure-pages@v5

      - name: Install dependencies
        run: npm ci

      - name: Build diagrams and VitePress book
        env:
          # 自动读取仓库名作为 base 路径；绑定自定义域名时请改为 "/"
          DOCS_BASE: /${{ github.event.repository.name }}/
        run: npm run docs:build

      - name: Upload Pages artifact
        uses: actions/upload-pages-artifact@v3
        with:
          path: docs/.vitepress/dist

  deploy:
    environment:
      name: github-pages
      url: ${{ steps.deployment.outputs.page_url }}
    needs: build
    runs-on: ubuntu-latest
    steps:
      - name: Deploy to GitHub Pages
        id: deployment
        uses: actions/deploy-pages@v4
```

### 首次上线 3 步操作

1. 在本地执行一次完整构建与截图验收：

   ```bash
   npm install
   npx playwright install chromium
   DOCS_BASE=/ npm run docs:build
   npm run qa:screenshots
   ```

2. 确认截图无误后推送代码至 GitHub `main` 分支。
3. 打开仓库 **Settings $\rightarrow$ Pages $\rightarrow$ Build and deployment $\rightarrow$ Source**，选择 **GitHub Actions**，等待工作流变绿即可通过 `https://<你的用户名>.github.io/<仓库名>/` 访问。
