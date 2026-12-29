# AI Agent 出版级技术书籍网页版（GitHub Pages）构建执行指南

> **使用方式**：将本文档与已写完的各章 Markdown 书稿一并交给具备终端执行能力的 AI Agent（如 Claude Code、Codex CLI、Cursor Agent 等），指令其严格按照本文档搭建 **VitePress** 静态书籍站点、套用简约精致的出版级主题样式，并通过 GitHub Actions 自动部署至 GitHub Pages。
>
> **目标产出**：将《沙箱系统设计与实现：从操作系统原语到 AI Agent 安全执行环境》打造为一部兼具 *Stripe Press* 书卷质感与现代开发者文档体验的在线技术专著（亮/暗双模式、离线中文全文检索、矢量 Mermaid 架构图、数学公式、Shiki 代码高亮与移动端自适应）。

---

## 一、技术栈选型与美学设计原则

### 1. 为什么采用 VitePress

- **极简且极易精致化**：基于 Vite 构建，内置现代化的三栏阅读骨架（左侧篇/章导航 + 中间正文版心 + 右侧本页目录），通过约百行 CSS 变量即可调校出极高水准的出版级审美。
- **开箱即用的技术书刚需**：原生支持 Shiki 语法高亮（带一键复制、代码行高亮）、GitHub 风格 Alert 信息框（`> [!NOTE]` / `> [!WARNING]`）、离线本地中文全文搜索、数学公式与 Mermaid 架构图。
- **零摩擦兼容已有 Markdown**：此前按书籍大纲写好的 Markdown 章节几乎无需重写，只需经由轻量脚本清洗即可直接构建。
- **GitHub Pages 原生友好**：官方提供标准 GitHub Actions 部署流，每次 `git push` 自动构建上线，数秒完成。

### 2. “简约而精致”视觉规范（Editorial Minimalism）

Agent 在定制主题时必须遵守以下设计约束，**严禁**堆砌花哨渐变、霓虹阴影或营销风弹窗：

| 设计维度 | 亮色模式（纸感书卷） | 暗色模式（深邃护眼） | 设计意图 |
| :--- | :--- | :--- | :--- |
| **页面主底色** | `#FCFCFA`（温润米白） | `#111214`（深曜石灰） | 消除纯白 `#FFF` 长时间阅读的刺眼感 |
| **侧边栏/次底色** | `#F5F4F0` | `#16181C` | 柔和区分导航区与正文区，不依赖厚重边框 |
| **正文主字色** | `#18181B` | `#E4E4E7` | 高对比度但不生硬，满足 WCAG AAA/AA 标准 |
| **唯一强调色** | `#1E40AF`（沉稳靛蓝） | `#60A5FA`（柔亮矢车菊蓝） | 全站克制使用单一品牌色，保持专业权威感 |
| **阅读版心与行距** | 最大宽度 `740px` / 字号 `16px` / 行高 `1.8` | 同左 | 符合中文长文黄金阅读行宽（约 38–42 字/行） |

---

## 二、标准仓库目录结构

Agent 需在 Git 仓库根目录建立如下目录结构：

```text
sandbox-systems-book/
├── .github/
│   └── workflows/
│       └── deploy.yml              # GitHub Actions 自动构建并部署 GitHub Pages
├── docs/
│   ├── .vitepress/
│   │   ├── config.mts              # 站点核心配置、全书侧边栏、中文搜索与 Mermaid 配置
│   │   └── theme/
│   │       ├── index.ts            # 主题入口
│   │       └── custom.css          # 简约精致出版级视觉样式表
│   ├── public/
│   │   └── favicon.svg             # 极简几何矢量图标
│   ├── index.md                    # 书本极简封面首页
│   ├── preface.md                  # 前言与阅读指南
│   ├── chapters/                   # 正文各章（01-*.md ~ 21-*.md）
│   └── appendix/                   # 附录（appendix-a.md ~ appendix-e.md）
├── scripts/
│   └── migrate_chapters.py         # 书稿清洗与迁移脚本（兼容之前为 PDF 写的 Markdown）
├── package.json
└── .gitignore
```

---

## 三、核心配置文件与源码（直接落地使用）

### 3.1 `package.json`

```json
{
  "name": "sandbox-systems-book",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "scripts": {
    "docs:dev": "vitepress dev docs",
    "docs:build": "vitepress build docs",
    "docs:preview": "vitepress preview docs --port 4173"
  },
  "devDependencies": {
    "markdown-it-mathjax3": "^4.3.2",
    "mermaid": "^11.4.0",
    "vitepress": "^1.6.3",
    "vitepress-plugin-mermaid": "^2.0.17"
  }
}
```

### 3.2 `docs/.vitepress/config.mts`

> **关键提醒**：部署到 `https://<username>.github.io/<repo-name>/` 时，`base` **必须**设为 `'/<repo-name>/'`（例如 `'/sandbox-systems-book/'`）；若绑定了自定义域名（如 `book.example.com`），则设为 `'/'`。

```ts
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
)
```

### 3.3 简约精致出版级主题样式

**`docs/.vitepress/theme/index.ts`**：

```ts
import DefaultTheme from 'vitepress/theme'
import './custom.css'

export default DefaultTheme
```

**`docs/.vitepress/theme/custom.css`**：

```css
/* =========================================================
   简约而精致 · 出版级在线技术专著视觉系统
   ========================================================= */

:root {
  /* 字体系统 */
  --vp-font-family-base: "Noto Sans SC", -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", sans-serif;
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

  /* 代码块精致底纹 */
  --vp-code-block-bg: #f6f6f3;
  --vp-code-tab-bg: #efefe9;
  --vp-code-copy-code-bg: #ffffff;

  /* 适度收窄布局，提升阅读专注度 */
  --vp-layout-max-width: 1380px;
}

.dark {
  /* 暗色模式：深曜石灰 + 柔亮蓝 */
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

/* 5. Mermaid 架构图卡片容器与图注 */
.vp-doc .mermaid {
  display: flex;
  justify-content: center;
  padding: 1.25rem;
  margin: 1.5rem 0 0.5rem;
  background: var(--vp-c-bg-elv);
  border: 1px solid var(--vp-c-divider);
  border-radius: 8px;
  overflow-x: auto;
}

.vp-doc .diagram-caption {
  text-align: center;
  font-size: 0.86rem;
  color: var(--vp-c-text-3);
  margin-top: 0.4rem;
  margin-bottom: 1.6rem;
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

### 3.4 极简书本首页 `docs/index.md`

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

## 四、已有 Markdown 书稿自动化清洗脚本

由于 Agent 此前生成的 Markdown 可能包含面向 PDF 的特殊语法（如 `> [!CVE]` 或 Mermaid 首行 `%% caption:`），Agent 需先运行 `scripts/migrate_chapters.py` 完成无损清洗并同步至 `docs/` 目录：

```python
#!/usr/bin/env python3
"""
将原始 chapters/*.md 清洗并迁移至 VitePress 的 docs/ 目录：
1. 将 > [!CVE] 转为 VitePress 原生 ::: danger 漏洞复盘 容器
2. 将 Mermaid 块首行的 %% caption: 提取为下方精致图注 <p class="diagram-caption">
3. 清理仅适用于 PDF 的原始 Typst 块
"""
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "chapters"
DST_CHAPTERS = ROOT / "docs" / "chapters"
DST_APPENDIX = ROOT / "docs" / "appendix"

CVE_RE = re.compile(
    r"(?:^|\n)> \[!CVE\](?:[ \t]+([^\n]+))?\n((?:>[^\n]*(?:\n|$))+)",
    re.MULTILINE,
)
MERMAID_CAP_RE = re.compile(
    r"```mermaid\s*\n%%\s*caption:\s*([^\n]+)\n(.*?)\n```",
    re.DOTALL,
)


def transform_markdown(text: str) -> str:
    # 1. 转换 > [!CVE] 为 VitePress 自定义 danger 盒
    def _cve_repl(m):
        title = (m.group(1) or "安全漏洞复盘").strip()
        lines = [re.sub(r"^>\s?", "", line) for line in m.group(2).splitlines()]
        body = "\n".join(lines).strip()
        return f"\n::: danger {title}\n{body}\n:::\n"

    text = CVE_RE.sub(_cve_repl, text)

    # 2. 提取 Mermaid 图注为下方居中 caption
    def _mmd_repl(m):
        caption = m.group(1).strip()
        diagram = m.group(2).strip()
        return f'```mermaid\n{diagram}\n```\n\n<p class="diagram-caption">{caption}</p>'

    text = MERMAID_CAP_RE.sub(_mmd_repl, text)
    return text


def main():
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

## 五、GitHub Actions 自动部署至 GitHub Pages

创建 `.github/workflows/deploy.yml`，实现每次推送至 `main` 分支后自动构建并发布到 GitHub Pages（无需维护脏乱的 `gh-pages` 分支）：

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

      - name: Setup Pages
        uses: actions/configure-pages@v5

      - name: Install dependencies
        run: npm ci

      - name: Build VitePress book
        env:
          # 自动读取当前仓库名作为 base 路径；若使用自定义域名请改为 "/"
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

### 仓库首次启用步骤（仅需操作一次）

1. 将代码推送到 GitHub 仓库（如 `https://github.com/<你的用户名>/sandbox-systems-book`）。
2. 打开仓库页面 **Settings $\rightarrow$ Pages $\rightarrow$ Build and deployment $\rightarrow$ Source**，将下拉框切换为 **GitHub Actions**。
3. 等待 Actions 运行变绿，即可通过 `https://<你的用户名>.github.io/sandbox-systems-book/` 访问整本书。
4. 如需绑定自定义域名，在 `docs/public/CNAME` 写入域名，并将 `deploy.yml` 中的 `DOCS_BASE` 改为 `/`。

---

## 六、Agent 本地构建与视觉验收清单（Definition of Done）

在推送代码前，Agent 必须按以下顺序执行本地验证并确认全部通过：

```bash
# 1. 安装依赖并同步书稿
npm install
python3 scripts/migrate_chapters.py

# 2. 生产构建（自动校验死链、Markdown 与数学公式语法）
DOCS_BASE=/ npm run docs:build

# 3. 本地预览抽查
npm run docs:preview
```

### 终审 8 项验收标准

| 序号 | 检查项 | 验收标准 |
| :---: | :--- | :--- |
| 1 | **零死链构建** | `npm run docs:build` 退出码为 `0`，无死链或未解析组件报错 |
| 2 | **资源路径正确** | 部署后 CSS、图标、跨章跳转均正常加载（无因 `base` 配错导致的 404 裸样式页） |
| 3 | **中文字体与版心** | 桌面端正文阅读宽度适中（约 740px），行距舒朗，亮/暗模式均无刺眼对比 |
| 4 | **Mermaid 架构图** | 抽查含架构图章节，确认流程图/时序图正常渲染，暗色模式下文字清晰可读 |
| 5 | **数学公式渲染** | 行内 `$...$` 与行间 `$$...$$` 均渲染为矢量数学排版，无原始 LaTeX 源码残留 |
| 6 | **离线中文搜索** | 点击顶部搜索框输入“Firecracker”“Landlock”“困惑的代理人”，能精准命中对应小节 |
| 7 | **表格与代码块** | 宽对比表与长代码块在桌面端和手机端（390px 宽度）均支持平滑横向滚动，不撑破整页布局 |
| 8 | **章节顺序完整** | 左侧边栏完整涵盖序言、8 篇 21 章与 5 个附录，文末“上一章 / 下一章”连续贯通 |
