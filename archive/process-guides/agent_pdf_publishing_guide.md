# AI Agent 出版级中文技术图书 PDF 制作完整执行指南

> **使用方式**：将本文档与已写完的各章 Markdown 文件一并交给具备终端执行能力的 AI Agent（如 Claude Code、Codex CLI、Cursor Agent 等），指令其严格按照本文档搭建构建工程、渲染矢量图表、编译 Typst 模板并完成 PDF 视觉验收。
>
> **目标产出**：将《沙箱系统设计与实现：从操作系统原语到 AI Agent 安全执行环境》的 Markdown 书稿，自动化编译为达到专业出版社 16 开双面印刷水准的出版级 PDF（矢量图表、精准中英文混排、代码高亮防溢出、动态奇偶页眉、完整 PDF 书签目录）。

---

## 一、核心技术路线与架构

本流水线采用 **Markdown $\rightarrow$ Mermaid CLI（矢量 SVG）$\rightarrow$ Pandoc $\rightarrow$ Typst $\rightarrow$ PDF** 架构：

- **为什么选择 Typst 而非传统 LaTeX / 浏览器打印**：
  1. **毫秒级编译**：全书 400–600 页可在数秒内完成增量编译，极适合 Agent 反复调版与排错。
  2. **原生 UTF-8 与现代字体**：无需复杂的 `xeCJK` 宏包配置，直接调用思源宋体/思源黑体/JetBrains Mono，杜绝宏包冲突。
  3. **真正的印刷级排版**：原生支持双面装订边距、奇数页起章、运行页眉页脚、自动表头跨页重复、防孤寡行控制与精确数学公式。
  4. **矢量图表保真**：Mermaid 架构图预先编译为矢量 SVG 嵌入，任意放大绝不模糊。

---

## 二、标准工程目录结构

Agent 首先需要在项目根目录建立如下标准工程结构（假设书稿已按章节存放在 `chapters/` 下）：

```text
sandbox-book/
├── book.yaml                       # 全书元数据与篇/章装配清单
├── chapters/                       # 已写完的各章 Markdown 源文件
│   ├── 00-preface.md
│   ├── 01-essence-of-sandboxing.md
│   ├── ...
│   ├── 21-future-of-sandboxing.md
│   └── appendix-a.md ... appendix-e.md
├── templates/
│   ├── book-template.typ           # 出版级 Typst 书籍排版模板
│   ├── mermaid-config.json         # Mermaid 统一出版级配色与字体配置
│   └── puppeteer-config.json       # 无头 Linux 环境下 mmdc 所需的 Chromium 参数
├── scripts/
│   ├── build_book.py               # 一键预处理、渲染 SVG、调用 Pandoc 与 Typst 编译
│   └── verify_pdf.py               # PDF 元数据检查与抽样转图视觉自检脚本
├── assets/
│   └── diagrams/                   # 自动生成的矢量 SVG 图表缓存目录
├── build/                          # 编译中间产物（.typ 文件，可加入 .gitignore）
├── fonts/                          # 可选：项目自带本地字体文件（.otf / .ttf）
└── dist/
    └── sandbox-systems-book.pdf    # 最终出版级 PDF 成品
```

---

## 三、运行环境与字体准备

Agent 需先检查并安装以下依赖工具。所有工具均支持 macOS 与 Linux 命令行无头运行。

### 1. 工具安装

**macOS (Homebrew)**：

```bash
brew install typst pandoc poppler node python3
npm install -g @mermaid-js/mermaid-cli
```

**Ubuntu / Debian Linux**：

```bash
# 1. 基础工具与 PDF 质检工具
sudo apt-get update && sudo apt-get install -y pandoc poppler-utils python3 python3-yaml curl fontconfig

# 2. 安装 Typst（官方预编译二进制或 cargo）
curl -fsSL https://typst.community/typst-install/install.sh | sh

# 3. 安装 Mermaid CLI（需 Node.js >= 18）
npm install -g @mermaid-js/mermaid-cli
```

### 2. 出版级字体清单与校验

出版级中文技术书严禁使用系统默认杂乱字体，必须统一以下四类字体（可将字体文件放入项目 `fonts/` 目录，通过 `typst compile --font-path ./fonts` 强制加载，确保跨机器零差异）：

| 排版角色 | 推荐开源免费商用字体 | 备选字体 |
| :--- | :--- | :--- |
| **中文正文** | 思源宋体（`Source Han Serif SC` / `Noto Serif CJK SC`） | 方正书宋 |
| **各级标题与图注** | 思源黑体（`Source Han Sans SC` / `Noto Sans CJK SC`） | 苹方 / 微软雅黑 |
| **引用与中文强调** | 霞鹜文楷（`LXGW WenKai`） | 楷体（`Kaiti SC` / `FZKai`） |
| **代码与命令行** | `JetBrains Mono` | `Maple Mono` / `Fira Code` |

安装完成后执行校验命令，确认 Typst 已识别上述字体：

```bash
typst fonts --font-path ./fonts | grep -iE "Source Han|Noto Serif CJK|Noto Sans CJK|LXGW|JetBrains"
```

---

## 四、Markdown 书稿前置规范（编译前清洗规则）

在进入构建流程前，Agent 需对 `chapters/*.md` 执行一次静态扫描与规范化清洗，确保满足以下约定：

1. **标题层级严格对齐**：
   - 每个章节文件的首个一级标题 `# 第 N 章：章标题` 作为本章标题；
   - 节标题使用 `## N.1 节标题`，小节使用 `### N.1.1 小节标题`；禁止跳过层级或使用五级及以上标题。
2. **自定义 Callout 信息框语法**：
   - 统一使用 GitHub 风格 Alert 语法，构建脚本会自动将其转为 Typst 出版级侧边色条信息框：
     - `> [!NOTE]`：核心概念 / 底层原理提示
     - `> [!TIP]`：工程最佳实践 / 架构建议
     - `> [!WARNING]`：安全警示 / 常见陷阱
     - `> [!CVE]`：真实漏洞 / 安全事故复盘
3. **Mermaid 图表规范**：
   - 优先使用 `flowchart TD`（自上而下）或紧凑型 `sequenceDiagram`，避免超宽的横向流程图导致缩放后字号过小；
   - 节点标签中若包含括号、冒号、引号，务必用双引号包裹（如 `A["Sentry (用户态内核)"]`）；
   - 如需给架构图添加图注，在 Mermaid 代码块首行写入注释：`%% caption: 图 7-1 gVisor 系统调用拦截与 Gofer 文件代理架构`。
4. **代码块长度控制**：
   - 为避免在 16 开版心中频繁折行，每行代码尽量不超过 **74 个字符**；超长命令使用 `\` 合理断行。
   - 所有代码块必须显式标明语言标识（如 `rust`、`go`、`c`、`bash`、`yaml`、`json`）。
5. **中英文与数字排版**：
   - 禁止使用 `**粗体**` 嵌套在中文标点内部导致解析异常；
   - 数学公式统一使用 `$...$`（行内）与 `$$...$$`（行间），美元货币符号写为 `\$` 避免误触发公式模式。

---

## 五、核心配置文件与模板源码（直接落地使用）

Agent 需按以下内容直接创建对应文件，无需自行臆造核心排版规则。

### 5.1 全书装配清单 `book.yaml`

```yaml
title: "沙箱系统设计与实现"
subtitle: "从操作系统原语到 AI Agent 安全执行环境"
author: "本书作者 / AI 协作编著"
edition: "第 1 版 · 2026"
output_pdf: "dist/sandbox-systems-book.pdf"

frontmatter:
  - file: "chapters/00-preface.md"

parts:
  - title: "第一篇：理论基石与安全模型"
    subtitle: "Foundations & Threat Models"
    chapters:
      - "chapters/01-essence-of-sandboxing.md"
      - "chapters/02-threat-models.md"
  - title: "第二篇：操作系统级沙箱原语"
    subtitle: "OS-Level Sandboxing Primitives"
    chapters:
      - "chapters/03-linux-namespaces-cgroups.md"
      - "chapters/04-seccomp-landlock-lsm.md"
      - "chapters/05-cross-platform-local-sandboxes.md"
  - title: "第三篇：容器与用户态内核沙箱"
    subtitle: "Containers & User-Space Kernels"
    chapters:
      - "chapters/06-oci-containers-hardening.md"
      - "chapters/07-gvisor-user-space-kernel.md"
  - title: "第四篇：硬件虚拟化与 MicroVM 沙箱"
    subtitle: "Hardware Virtualization & MicroVMs"
    chapters:
      - "chapters/08-kvm-virtio-rust-vmm.md"
      - "chapters/09-firecracker-cloud-hypervisor-kata.md"
      - "chapters/10-confidential-computing-tee.md"
  - title: "第五篇：语言运行时、浏览器与 WebAssembly 沙箱"
    subtitle: "Language Runtimes, Browsers & Wasm"
    chapters:
      - "chapters/11-sfi-browser-sandbox.md"
      - "chapters/12-v8-isolates-edge-sandboxes.md"
      - "chapters/13-wasm-wasi-component-model.md"
  - title: "第六篇：沙箱核心子系统工程设计"
    subtitle: "Core Subsystem Engineering"
    chapters:
      - "chapters/14-filesystem-snapshots-storage.md"
      - "chapters/15-network-egress-secret-proxy.md"
      - "chapters/16-performance-scheduling-k8s.md"
  - title: "第七篇：AI Agent 时代的沙箱架构与实战"
    subtitle: "Sandboxing for AI Agents"
    chapters:
      - "chapters/17-agent-sandbox-architecture.md"
      - "chapters/18-observability-audit-proof.md"
      - "chapters/19-build-mini-sandbox-project.md"
  - title: "第八篇：攻防对抗、经典逃逸复盘与未来演进"
    subtitle: "Attacks, Escapes & Future"
    chapters:
      - "chapters/20-attacks-and-escapes.md"
      - "chapters/21-future-of-sandboxing.md"

appendices:
  - "chapters/appendix-a.md"
  - "chapters/appendix-b.md"
  - "chapters/appendix-c.md"
  - "chapters/appendix-d.md"
  - "chapters/appendix-e.md"
```

### 5.2 Mermaid 出版级配色与无头配置

**`templates/mermaid-config.json`**：

```json
{
  "theme": "base",
  "fontFamily": "Source Han Sans SC, Noto Sans CJK SC, PingFang SC, sans-serif",
  "themeVariables": {
    "primaryColor": "#EEF2F7",
    "primaryTextColor": "#1A2433",
    "primaryBorderColor": "#2C4A70",
    "lineColor": "#4A5D75",
    "secondaryColor": "#F7F9FC",
    "tertiaryColor": "#E3EBF5",
    "fontSize": "14px",
    "edgeLabelBackground": "#FFFFFF",
    "clusterBkg": "#F8FAFC",
    "clusterBorder": "#94A3B8"
  },
  "flowchart": {
    "curve": "basis",
    "padding": 14,
    "nodeSpacing": 42,
    "rankSpacing": 46,
    "htmlLabels": false
  },
  "sequence": {
    "actorMargin": 40,
    "messageMargin": 32,
    "mirrorActors": false
  }
}
```

> **关键说明**：`htmlLabels: false` 非常重要，它强制 Mermaid 生成纯 SVG `<text>` 元素而非 `<foreignObject>`，否则 Typst 嵌入 SVG 时文字可能丢失！

**`templates/puppeteer-config.json`**（防止在 Linux 容器或无头服务器上启动 Chromium 失败）：

```json
{
  "args": ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"]
}
```

### 5.3 出版级 Typst 书籍模板 `templates/book-template.typ`

```typst
// 出版级中文技术书籍 Typst 模板（16 开双面印刷标准：185mm x 260mm）

#let brand-navy = rgb("#1B365D")
#let brand-slate = rgb("#4A5568")
#let brand-muted = rgb("#718096")
#let surface-code = rgb("#F6F8FA")
#let border-light = rgb("#CBD5E1")

#let serif-font = ("Source Han Serif SC", "Noto Serif CJK SC", "Songti SC", "SimSun")
#let sans-font = ("Source Han Sans SC", "Noto Sans CJK SC", "PingFang SC", "SimHei")
#let kai-font = ("LXGW WenKai", "Kaiti SC", "KaiTi", "Noto Serif CJK SC")
#let mono-font = ("JetBrains Mono", "Maple Mono", "Fira Code", "Noto Sans Mono CJK SC")

// 自定义出版级 Callout 组件
#let callout(kind: "note", title: none, body) = {
  let palette = (
    note: (bg: rgb("#F0F4F8"), accent: rgb("#2B6CB0"), label: "核心原理"),
    tip: (bg: rgb("#F0FDF4"), accent: rgb("#15803D"), label: "工程实践"),
    warning: (bg: rgb("#FFFBEB"), accent: rgb("#B45309"), label: "安全警示"),
    cve: (bg: rgb("#FEF2F2"), accent: rgb("#B91C1C"), label: "漏洞复盘"),
  )
  let style = palette.at(kind, default: palette.note)
  let header-text = if title != none and title != "" { title } else { style.label }

  v(0.6em)
  block(
    width: 100%,
    fill: style.bg,
    stroke: (left: 3pt + style.accent, rest: 0.5pt + border-light),
    radius: (right: 3pt),
    inset: (x: 11pt, y: 9pt),
    breakable: true,
  )[
    #text(font: sans-font, weight: "bold", size: 9.5pt, fill: style.accent)[#header-text]
    #v(0.35em)
    #set text(font: serif-font, size: 9.5pt)
    #set par(leading: 0.8em, first-line-indent: 0pt)
    #body
  ]
  v(0.6em)
}

// 篇扉页组件（独立占页，从奇数页开始）
#let part-page(title, subtitle: "") = {
  pagebreak(to: "odd", weak: true)
  page(header: none, footer: none)[
    #v(1fr)
    #align(left)[
      #line(length: 48pt, stroke: 2.5pt + brand-navy)
      #v(14pt)
      #text(font: sans-font, size: 22pt, weight: "bold", fill: brand-navy)[#title]
      #if subtitle != "" [
        #v(8pt)
        #text(font: sans-font, size: 12pt, fill: brand-muted)[#subtitle]
      ]
    ]
    #v(2fr)
  ]
}

// 整书主模板函数
#let tech-book(
  title: "",
  subtitle: "",
  author: "",
  edition: "",
  frontmatter: [],
  body,
) = {
  set document(title: title, author: author)

  // 16 开标准印刷尺寸 + 双面内外装订边距
  set page(
    width: 185mm,
    height: 260mm,
    margin: (inside: 24mm, outside: 19mm, top: 23mm, bottom: 23mm),
  )

  // 正文基础排版
  set text(
    font: serif-font,
    size: 10pt,
    lang: "zh",
    region: "cn",
    fill: rgb("#1A202C"),
  )
  set par(
    justify: true,
    leading: 0.85em,
    spacing: 1.05em,
    first-line-indent: 0pt,
  )

  // 标题层级样式
  show heading.where(level: 1): it => {
    pagebreak(to: "odd", weak: true)
    v(18pt)
    block(below: 16pt)[
      #text(font: sans-font, size: 18pt, weight: "bold", fill: brand-navy)[#it.body]
      #v(6pt)
      #line(length: 100%, stroke: 0.75pt + brand-navy)
    ]
  }
  show heading.where(level: 2): it => {
    v(12pt)
    block(sticky: true, below: 6pt)[
      #text(font: sans-font, size: 13pt, weight: "bold", fill: rgb("#1E293B"))[#it.body]
    ]
  }
  show heading.where(level: 3): it => {
    v(9pt)
    block(sticky: true, below: 4pt)[
      #text(font: sans-font, size: 11pt, weight: "bold", fill: rgb("#334155"))[#it.body]
    ]
  }

  // 禁止中文机械斜体，改用楷体呈现强调与引用
  show emph: set text(font: kai-font, style: "normal")
  show quote: it => {
    v(0.5em)
    block(
      inset: (left: 12pt, y: 4pt),
      stroke: (left: 2pt + border-light),
    )[
      #set text(font: kai-font, size: 9.8pt, fill: brand-slate)
      #it.body
    ]
    v(0.5em)
  }

  // 行内代码与代码块样式
  show raw.where(block: false): box.with(
    fill: surface-code,
    inset: (x: 3pt, y: 0pt),
    outset: (y: 2.5pt),
    radius: 2pt,
  )
  show raw: set text(font: mono-font, size: 8.6pt)
  show raw.where(block: true): it => {
    v(0.5em)
    block(
      width: 100%,
      fill: surface-code,
      stroke: (left: 2.5pt + brand-navy, rest: 0.5pt + border-light),
      radius: 3pt,
      inset: (x: 10pt, y: 8pt),
      breakable: true,
    )[
      #set par(leading: 0.65em)
      #it
    ]
    v(0.5em)
  }

  // 出版级表格样式（三线表风格 + 表头浅底色 + 禁止单行撕裂）
  set table(
    stroke: (x, y) => (
      top: if y == 0 { 1.2pt + brand-navy } else if y == 1 { 0.8pt + brand-navy } else { 0.4pt + border-light },
      bottom: 0.6pt + border-light,
      left: none,
      right: none,
    ),
    fill: (_, y) => if y == 0 { rgb("#EEF2F7") } else if calc.odd(y) { white } else { rgb("#FAFBFC") },
    inset: (x: 7pt, y: 6pt),
    align: left + horizon,
  )
  show table.cell.where(y: 0): set text(font: sans-font, weight: "bold", size: 9pt, fill: brand-navy)
  show table: set text(size: 8.8pt)

  // 图表与图注绑定防分离
  show figure: set block(breakable: false)
  show figure.caption: set text(font: sans-font, size: 8.8pt, fill: brand-slate)

  // ========== 1. 封面页 ==========
  page(header: none, footer: none, margin: 24mm)[
    #v(22mm)
    #line(length: 60pt, stroke: 3pt + brand-navy)
    #v(14pt)
    #text(font: sans-font, size: 28pt, weight: "bold", fill: brand-navy)[#title]
    #v(10pt)
    #text(font: sans-font, size: 13pt, fill: brand-slate)[#subtitle]
    #v(1fr)
    #line(length: 100%, stroke: 0.5pt + border-light)
    #v(10pt)
    #text(font: sans-font, size: 11pt, weight: "medium", fill: rgb("#1A202C"))[#author]
    #h(1fr)
    #text(font: sans-font, size: 10pt, fill: brand-muted)[#edition]
    #v(10mm)
  ]

  // ========== 2. 版权页 ==========
  page(header: none, footer: none)[
    #v(1fr)
    #set text(font: sans-font, size: 8.5pt, fill: brand-muted)
    #set par(leading: 0.9em)
    *#title* \
    #subtitle \ \
    作者：#author \
    版本：#edition \
    排版引擎：Typst + Pandoc + Mermaid CLI（矢量出版流水线）
    #v(12mm)
  ]

  // ========== 3. 前言与目录（罗马数字页码） ==========
  counter(page).update(1)
  set page(
    numbering: "i",
    footer: context align(center, text(font: sans-font, size: 8.5pt, fill: brand-muted)[#counter(page).display("i")]),
  )

  frontmatter

  pagebreak(to: "odd", weak: true)
  outline(
    title: text(font: sans-font, size: 18pt, weight: "bold", fill: brand-navy)[目 录],
    depth: 2,
    indent: 1.5em,
  )

  // ========== 4. 正文（阿拉伯数字页码 + 奇偶页动态页眉） ==========
  pagebreak(to: "odd", weak: true)
  counter(page).update(1)
  set page(
    numbering: "1",
    header: context {
      let cur = here().page()
      // 若当前页恰好有新的一级章标题，隐藏页眉保持章首页整洁
      let headings-on-page = query(heading.where(level: 1)).filter(h => h.location().page() == cur)
      if headings-on-page.len() > 0 { return none }

      let prev-h1 = query(selector(heading.where(level: 1)).before(here()))
      let chapter-title = if prev-h1.len() > 0 { prev-h1.last().body } else { title }

      set text(font: sans-font, size: 8pt, fill: brand-muted)
      if calc.even(cur) {
        [#title #h(1fr) #counter(page).display("1")]
      } else {
        [#counter(page).display("1") #h(1fr) #chapter-title]
      }
      v(-6pt)
      line(length: 100%, stroke: 0.4pt + border-light)
    },
    footer: context {
      let cur = here().page()
      let headings-on-page = query(heading.where(level: 1)).filter(h => h.location().page() == cur)
      if headings-on-page.len() > 0 {
        align(center, text(font: sans-font, size: 8.5pt, fill: brand-muted)[#counter(page).display("1")])
      }
    },
  )

  body
}
```

### 5.4 一键构建脚本 `scripts/build_book.py`

```python
#!/usr/bin/env python3
"""
出版级技术书籍自动化构建脚本：
Markdown -> Mermaid SVG 增量渲染 -> Callout 预处理 -> Pandoc 转 Typst -> Typst 编译整书 PDF
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "build"
DIAG_DIR = ROOT / "assets" / "diagrams"
MERMAID_CFG = ROOT / "templates" / "mermaid-config.json"
PUPPETEER_CFG = ROOT / "templates" / "puppeteer-config.json"

MERMAID_RE = re.compile(r"```mermaid\s*\n(.*?)\n```", re.DOTALL)
CALLOUT_RE = re.compile(
    r"(?:^|\n)> \[!(NOTE|TIP|WARNING|CVE)\](?:[ \t]+([^\n]+))?\n((?:>[^\n]*(?:\n|$))+)",
    re.MULTILINE,
)


def run_cmd(cmd, cwd=ROOT):
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[ERROR] Command failed: {' '.join(cmd)}", file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout


def render_mermaid_svg(code: str) -> Path:
    DIAG_DIR.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()[:12]
    svg_path = DIAG_DIR / f"diag_{digest}.svg"
    if svg_path.exists():
        return svg_path

    mmd_tmp = BUILD_DIR / f"diag_{digest}.mmd"
    mmd_tmp.write_text(code, encoding="utf-8")

    cmd = [
        "mmdc",
        "-i", str(mmd_tmp),
        "-o", str(svg_path),
        "-c", str(MERMAID_CFG),
        "-p", str(PUPPETEER_CFG),
        "-b", "transparent",
    ]
    run_cmd(cmd)
    return svg_path


def preprocess_markdown(md_path: Path) -> Path:
    text = md_path.read_text(encoding="utf-8")

    # 1. 将 Mermaid 代码块替换为矢量 SVG figure
    def _replace_mermaid(match):
        code = match.group(1).strip()
        caption = ""
        first_line = code.splitlines()[0] if code else ""
        cap_m = re.match(r"^%%\s*caption:\s*(.+)$", first_line.strip())
        if cap_m:
            caption = cap_m.group(1).strip()
        svg_path = render_mermaid_svg(code)
        rel_svg = os.path.relpath(svg_path, BUILD_DIR).replace("\\", "/")
        if caption:
            return (
                f"\n```{{=typst}}\n"
                f"#figure(image(\"/{rel_svg.lstrip('./')}\", width: 92%), caption: [{caption}])\n"
                f"```\n"
            )
        return (
            f"\n```{{=typst}}\n"
            f"#align(center, image(\"/{rel_svg.lstrip('./')}\", width: 92%))\n"
            f"```\n"
        )

    text = MERMAID_RE.sub(_replace_mermaid, text)

    # 2. 将 > [!NOTE|TIP|WARNING|CVE] 转为 Typst callout 组件
    def _replace_callout(match):
        kind = match.group(1).lower()
        custom_title = (match.group(2) or "").strip()
        raw_lines = match.group(3).splitlines()
        body_md = "\n".join(re.sub(r"^>\s?", "", line) for line in raw_lines).strip()
        # 用 pandoc 将 callout 内部正文转为 typst 片段
        proc = subprocess.run(
            ["pandoc", "--from=markdown+tex_math_dollars", "--to=typst"],
            input=body_md,
            text=True,
            capture_output=True,
            check=True,
        )
        body_typ = proc.stdout.strip()
        title_arg = f', title: "{custom_title}"' if custom_title else ""
        return f"\n```{{=typst}}\n#callout(kind: \"{kind}\"{title_arg})[\n{body_typ}\n]\n```\n"

    text = CALLOUT_RE.sub(_replace_callout, text)

    out_md = BUILD_DIR / "preprocessed" / md_path.name
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(text, encoding="utf-8")
    return out_md


def convert_to_typst(md_path: Path) -> Path:
    pre_md = preprocess_markdown(md_path)
    out_typ = BUILD_DIR / "chapters" / (md_path.stem + ".typ")
    out_typ.parent.mkdir(parents=True, exist_ok=True)
    run_cmd([
        "pandoc",
        str(pre_md),
        "--from=markdown+tex_math_dollars+pipe_tables+fenced_code_attributes+raw_attribute",
        "--to=typst",
        "--wrap=none",
        "-o", str(out_typ),
    ])
    return out_typ


def main():
    cfg = yaml.safe_load((ROOT / "book.yaml").read_text(encoding="utf-8"))
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    (ROOT / "dist").mkdir(parents=True, exist_ok=True)

    # 转换前言
    front_includes = []
    for item in cfg.get("frontmatter", []):
        p = ROOT / item["file"]
        if p.exists():
            typ_p = convert_to_typst(p)
            front_includes.append(f'#include "/{typ_p.relative_to(ROOT).as_posix()}"')

    # 转换各篇与各章
    body_lines = []
    for part in cfg.get("parts", []):
        existing = [ROOT / c for c in part["chapters"] if (ROOT / c).exists()]
        if not existing:
            continue
        body_lines.append(f'#part-page("{part["title"]}", subtitle: "{part.get("subtitle", "")}")')
        for ch in existing:
            typ_p = convert_to_typst(ch)
            body_lines.append(f'#include "/{typ_p.relative_to(ROOT).as_posix()}"')

    # 转换附录
    app_existing = [ROOT / a for a in cfg.get("appendices", []) if (ROOT / a).exists()]
    if app_existing:
        body_lines.append('#part-page("附 录", subtitle: "Appendices")')
        for app in app_existing:
            typ_p = convert_to_typst(app)
            body_lines.append(f'#include "/{typ_p.relative_to(ROOT).as_posix()}"')

    main_typ = BUILD_DIR / "main.typ"
    front_block = "\n  ".join(front_includes)
    body_block = "\n".join(body_lines)

    main_typ.write_text(f'''#import "/templates/book-template.typ": tech-book, part-page, callout

#show: tech-book.with(
  title: "{cfg["title"]}",
  subtitle: "{cfg["subtitle"]}",
  author: "{cfg["author"]}",
  edition: "{cfg["edition"]}",
  frontmatter: [
    {front_block}
  ],
)

{body_block}
''', encoding="utf-8")

    out_pdf = ROOT / cfg["output_pdf"]
    cmd = ["typst", "compile", "--root", str(ROOT)]
    if (ROOT / "fonts").exists():
        cmd += ["--font-path", str(ROOT / "fonts")]
    cmd += [str(main_typ), str(out_pdf)]

    print(f"[INFO] Compiling {out_pdf} ...")
    run_cmd(cmd)
    print(f"[OK] Publication PDF ready: {out_pdf}")


if __name__ == "__main__":
    main()
```

---

## 六、自动化视觉质检与终审闭环

PDF 编译成功**不等于**达到出版级质量。Agent 必须运行以下验证脚本，对关键页面进行渲染抽查与字体审计，消灭一切排版瑕疵。

### 6.1 质检脚本 `scripts/verify_pdf.py`

```python
#!/usr/bin/env python3
"""验证 PDF 字体嵌入、总页数，并抽样渲染高风险页面供视觉验收。"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PDF_PATH = ROOT / "dist" / "sandbox-systems-book.pdf"
PREVIEW_DIR = ROOT / "build" / "qa_previews"


def main():
    if not PDF_PATH.exists():
        print(f"[ERROR] PDF not found: {PDF_PATH}", file=sys.stderr)
        sys.exit(1)

    print("=== 1. PDF 基本信息 ===")
    print(subprocess.check_output(["pdfinfo", str(PDF_PATH)], text=True))

    print("=== 2. 字体嵌入检查（确认无缺失中文字体） ===")
    print(subprocess.check_output(["pdffonts", str(PDF_PATH)], text=True))

    PREVIEW_DIR.mkdir(parents=True, exist_ok=True)
    # 渲染前 10 页（封面、版权、前言、目录、第一篇与第 1 章起页）用于快速核查
    subprocess.run(
        ["pdftoppm", "-png", "-r", "140", "-f", "1", "-l", "10", str(PDF_PATH), str(PREVIEW_DIR / "page")],
        check=True,
    )
    print(f"[OK] Preview PNGs saved to: {PREVIEW_DIR}")


if __name__ == "__main__":
    main()
```

### 6.2 出版级终审 10 项验收清单（Definition of Done）

Agent 交付最终 PDF 前，必须逐项确认以下 10 条全部通过：

| 序号 | 检查项 | 验收标准 | 常见修复手段 |
| :---: | :--- | :--- | :--- |
| 1 | **字体全量嵌入** | `pdffonts` 显示所有中文字体与等宽字体 `emb = yes`，无豆腐块（□） | 将 `.otf/.ttf` 放入 `fonts/` 并确认 `--font-path` 生效 |
| 2 | **开本与双面边距** | `pdfinfo` 显示页面尺寸为 `185 × 260 mm`（约 `524 × 737 pts`），奇偶页装订侧留白正确 | 核对 `set page(margin: (inside: ..., outside: ...))` |
| 3 | **章首页与页眉** | 每章均从奇数页起页；章首页不显示页眉；正文偶数页显示书名、奇数页显示章名 | 检查 `pagebreak(to: "odd")` 与页眉过滤逻辑 |
| 4 | **PDF 书签大纲** | PDF 阅读器左侧大纲栏完整呈现所有篇/章/节书签且点击跳转精准 | Typst 默认根据 `heading` 自动生成书签，确保未用纯粗体冒充标题 |
| 5 | **矢量架构图清晰度** | 所有 Mermaid 图表放大至 400% 无锯齿，文字完整未截断 | 确认 `mermaid-config.json` 中 `htmlLabels: false` |
| 6 | **代码块零溢出** | 长代码行未冲出右侧页边距，高亮与缩进清晰 | 缩短超过 74 字符的单行代码，或在代码块中启用折行 |
| 7 | **跨页表格完整性** | 长表格跨页时自动重复表头，无单元格文字挤压成竖排单字 | 为宽表调整列宽比例（`columns: (1.2fr, 2fr, ...)`）或精简表头文案 |
| 8 | **图注防分离** | 无“图片在页底、图注掉到下一页顶部”现象 | 确保所有图片均通过 `#figure(..., caption: [...])` 包装 |
| 9 | **数学公式渲染** | 无源码级 `$...$` 或 `\rightarrow` 裸露在正文中 | 检查 Markdown 美元符号转义与 Pandoc `+tex_math_dollars` 参数 |
| 10 | **引用与链接校验** | 正文无 `??` 缺失引用，URL 超长时不撑破段落 | 对超长 URL 使用 Markdown 链接文字而非裸贴整串地址 |

---

## 七、常见故障速查（给执行 Agent 的排错提示）

1. **`mmdc` 在 Linux/Docker 中报错 `Failed to launch the browser process`**：确认 `templates/puppeteer-config.json` 已传入 `-p` 参数，且系统已安装 Chromium 依赖库（`libnss3`、`libatk1.0-0`、`libgbm1` 等）。
2. **Typst 报 SVG 解析错误或文字空白**：99% 是 Mermaid 默认启用了 HTML `<foreignObject>` 标签导致；确认 `mermaid-config.json` 中 `"htmlLabels": false` 并清空 `assets/diagrams/` 重新生成。
3. **Pandoc 转换后的宽表格在 16 开页面中过挤**：对于 5 列以上的宽对比表（如附录 A），在对应 `.typ` 或 Raw Typst 块中手动指定列宽（如 `columns: (14%, 16%, 22%, 12%, 12%, 24%)`）并将字号微调至 `8.2pt`。
4. **若需送传统印刷厂（CMYK 分色 / 专业书后名词索引 Index）**：保留 `chapters/*.md` 与矢量图不变，将下游渲染层替换为 **Quarto + XeLaTeX + `ctexbook` + `makeindex`** 即可平滑迁移，无需重写任何正文内容。
