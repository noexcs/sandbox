#!/usr/bin/env python3
"""
出版级技术书籍自动化构建脚本（按 agent_pdf_publishing_guide.md 落地并适配本仓库）：
Markdown -> Mermaid SVG 增量渲染 -> Callout 预处理 -> Pandoc 转 Typst -> Typst 编译整书 PDF
适配点：
  - book.yaml 使用本仓库真实章节文件名
  - 每个生成的章节 .typ 顶部注入模板组件 import，保证 raw typst 块中的 #callout/#figure 可解析
  - pandoc 输出的 auto 列宽替换为等分 1fr，防止宽表溢出 16 开版心
  - mermaid 渲染失败立即报错并定位源文件
"""
import hashlib
import os
import re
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
AUTO_COLS_RE = re.compile(r"columns:\s*\((?:\s*auto\s*,)+\s*auto\s*\)")


def run_cmd(cmd, cwd=ROOT, ctx=None):
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[ERROR] Command failed: {' '.join(str(c) for c in cmd)}", file=sys.stderr)
        if ctx:
            print(f"[CONTEXT] {ctx}", file=sys.stderr)
        print(res.stdout[-4000:], file=sys.stderr)
        print(res.stderr[-4000:], file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout


def render_mermaid_svg(code: str, ctx: str) -> Path:
    DIAG_DIR.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()[:12]
    svg_path = DIAG_DIR / f"diag_{digest}.svg"
    if svg_path.exists() and svg_path.stat().st_size > 500:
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
    run_cmd(cmd, ctx=f"mermaid render failed for {ctx}")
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
            code = "\n".join(code.splitlines()[1:]).strip()
        svg_path = render_mermaid_svg(code, str(md_path.name))
        rel = "/assets/diagrams/" + svg_path.name
        if caption:
            return f'\n```{{=typst}}\n#figure(image("{rel}", width: 92%), caption: [{caption}])\n```\n'
        return f'\n```{{=typst}}\n#align(center, image("{rel}", width: 92%))\n```\n'

    text = MERMAID_RE.sub(_replace_mermaid, text)

    # 2. 将 > [!NOTE|TIP|WARNING|CVE] 转为 Typst callout 组件
    def _replace_callout(match):
        kind = match.group(1).lower()
        custom_title = (match.group(2) or "").strip()
        raw_lines = match.group(3).splitlines()
        body_md = "\n".join(re.sub(r"^>\s?", "", line) for line in raw_lines).strip()
        proc = subprocess.run(
            ["pandoc", "--from=markdown+tex_math_dollars", "--to=typst"],
            input=body_md, text=True, capture_output=True, check=True,
        )
        body_typ = proc.stdout.strip()
        title_arg = f', title: "{custom_title}"' if custom_title else ""
        return f'\n```{{=typst}}\n#callout(kind: "{kind}"{title_arg})[\n{body_typ}\n]\n```\n'

    text = CALLOUT_RE.sub(_replace_callout, text)

    # 3. 裸美元符号防误触发公式：非成对 `$` 转义
    def _escape_lone_dollar(m):
        return "\\$"
    # 先保护合法公式段（$...$ / $$...$$），再处理剩余 $
    placeholders = []
    def _protect(m):
        placeholders.append(m.group(0))
        return f"\x00MATH{len(placeholders)-1}\x00"
    protected = re.sub(r"\$\$.+?\$\$|\$[^$\n]+?\$", _protect, text, flags=re.DOTALL)
    protected = re.sub(r"\$(?![0-9])", _escape_lone_dollar, protected)
    for i, ph in enumerate(placeholders):
        protected = protected.replace(f"\x00MATH{i}\x00", ph)
    text = protected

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
        "--from=markdown+tex_math_dollars+pipe_tables+fenced_code_attributes+raw_attribute+task_lists",
        "--to=typst",
        "--wrap=none",
        "-o", str(out_typ),
    ], ctx=f"pandoc failed for {md_path.name}")

    typ = out_typ.read_text(encoding="utf-8")
    # 宽表列宽：auto 序列 → 等分 1fr，保证不溢出 16 开版心
    def _fit_cols(m):
        n = m.group(0).count("auto")
        return "columns: (" + ", ".join(["1fr"] * n) + ")"
    typ = AUTO_COLS_RE.sub(_fit_cols, typ)
    header = '#import "/templates/book-template.typ": callout, part-page, tech-book\n'
    out_typ.write_text(header + typ, encoding="utf-8")
    return out_typ


def esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def main():
    cfg = yaml.safe_load((ROOT / "book.yaml").read_text(encoding="utf-8"))
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    (ROOT / "dist").mkdir(parents=True, exist_ok=True)

    missing = []
    for item in cfg.get("frontmatter", []):
        if not (ROOT / item["file"]).exists():
            missing.append(item["file"])
    for part in cfg.get("parts", []):
        for c in part["chapters"]:
            if not (ROOT / c).exists():
                missing.append(c)
    for a in cfg.get("appendices", []):
        if not (ROOT / a).exists():
            missing.append(a)
    if missing:
        if "--allow-missing" in sys.argv:
            print(f"[WARN] --allow-missing：跳过缺失文件 {len(missing)} 个: {missing}", file=sys.stderr)
            cfg["parts"] = [
                {**p, "chapters": [c for c in p["chapters"] if (ROOT / c).exists()]}
                for p in cfg.get("parts", [])
            ]
            cfg["parts"] = [p for p in cfg["parts"] if p["chapters"]]
            cfg["appendices"] = [a for a in cfg.get("appendices", []) if (ROOT / a).exists()]
            cfg["frontmatter"] = [f for f in cfg.get("frontmatter", []) if (ROOT / f["file"]).exists()]
        else:
            print("[ERROR] 缺少以下章节文件：", file=sys.stderr)
            for m in missing:
                print(f"  - {m}", file=sys.stderr)
            sys.exit(2)

    front_includes = []
    for item in cfg.get("frontmatter", []):
        typ_p = convert_to_typst(ROOT / item["file"])
        front_includes.append(f'#include "/{typ_p.relative_to(ROOT).as_posix()}"')

    body_lines = []
    n_ch = 0
    for part in cfg.get("parts", []):
        body_lines.append(f'#part-page("{esc(part["title"])}", subtitle: "{esc(part.get("subtitle", ""))}")')
        for ch in part["chapters"]:
            typ_p = convert_to_typst(ROOT / ch)
            body_lines.append(f'#include "/{typ_p.relative_to(ROOT).as_posix()}"')
            n_ch += 1

    if cfg.get("appendices"):
        body_lines.append('#part-page("附 录", subtitle: "Appendices")')
        for a in cfg["appendices"]:
            typ_p = convert_to_typst(ROOT / a)
            body_lines.append(f'#include "/{typ_p.relative_to(ROOT).as_posix()}"')
            n_ch += 1

    main_typ = BUILD_DIR / "main.typ"
    main_typ.write_text(f'''#import "/templates/book-template.typ": tech-book, part-page, callout

#show: tech-book.with(
  title: "{esc(cfg["title"])}",
  subtitle: "{esc(cfg["subtitle"])}",
  author: "{esc(cfg["author"])}",
  edition: "{esc(cfg["edition"])}",
  frontmatter: [
    {"  ".join(front_includes)}
  ],
)

{chr(10).join(body_lines)}
''', encoding="utf-8")

    out_pdf = ROOT / cfg["output_pdf"]
    cmd = ["typst", "compile", "--root", str(ROOT)]
    if (ROOT / "fonts").exists():
        cmd += ["--font-path", str(ROOT / "fonts")]
    cmd += [str(main_typ), str(out_pdf)]

    print(f"[INFO] Compiling {out_pdf} ({n_ch} chapters) ...")
    run_cmd(cmd, ctx="typst compile")
    print(f"[OK] Publication PDF ready: {out_pdf}")


if __name__ == "__main__":
    main()
