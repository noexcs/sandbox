// 出版级中文技术书籍 Typst 模板（16 开双面印刷标准：185mm x 260mm）

#let brand-navy = rgb("#1B365D")
#let brand-slate = rgb("#4A5568")
#let brand-muted = rgb("#718096")
#let surface-code = rgb("#F6F8FA")
#let border-light = rgb("#CBD5E1")

#let serif-font = ("Source Han Serif SC", "Noto Serif CJK SC", "Songti SC", "SimSun")
#let sans-font = ("Source Han Sans SC", "Noto Sans CJK SC", "PingFang SC")
#let kai-font = ("霞鶩文楷", "霞鹜文楷", "LXGW WenKai", "Kaiti SC", "KaiTi", "Noto Serif CJK SC")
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
  // 中文出版范式：首行缩进 2 字符（标题/间隔后首段不缩进），段距由缩进+行距承担
  set par(
    justify: true,
    leading: 1.05em,
    spacing: 0.8em,
    first-line-indent: 2em,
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
  // 列表/引用/代码/表格内不做首行缩进（缩进仅用于正文散文段落）
  show list: set par(first-line-indent: 0pt)
  show enum: set par(first-line-indent: 0pt)
  show quote: set par(first-line-indent: 0pt)
  show table: set par(first-line-indent: 0pt)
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
      #set par(leading: 0.65em, justify: false, first-line-indent: 0pt)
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

  // 表格 figure 允许跨页（table.header 自动重复表头）；图像 figure 整图不切——
  // 高度门禁 check_diagram_heights.py 保证所有图 ≤540pt，装不下时整体移到下页
  show figure: set block(breakable: true)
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
