#!/usr/bin/env python3
"""校验所有 mermaid 图在 16 开页面上的有效字号。

印刷正文宽 ~350pt（142mm - 图内边距）。SVG 原始 viewBox 宽 W px 缩放到 350pt 后，
14px 字号变成 14 * 0.75 * (350 / W) pt。< MIN_PT 即判不可读。

用法:
  python3 scripts/check_diagram_sizes.py          # 检查已渲染 SVG
  python3 scripts/check_diagram_sizes.py --render # 先重渲全部再检查
退出码: 0=全过, 1=有图过宽
"""
import glob
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIAG_DIR = ROOT / "assets" / "diagrams"
BUILD_DIR = ROOT / "build"
MERMAID_CFG = ROOT / "templates" / "mermaid-config.json"
PUPPETEER_CFG = ROOT / "templates" / "puppeteer-config.json"
PAGE_PT = 350.0
MIN_PT = 5.2
FONT_PX = 14


def collect_diagrams():
    """(hash, chapter, source) 全书 mermaid 块。"""
    out = []
    for ch in sorted((ROOT / "chapters").glob("*.md")):
        for m in re.finditer(r"```mermaid\n(.*?)```", ch.read_text(encoding="utf-8"), re.DOTALL):
            src = m.group(1)
            h = hashlib.sha256(src.encode("utf-8")).hexdigest()[:12]
            out.append((h, ch.name, src))
    return out


def render(h: str, src: str) -> Path:
    svg = DIAG_DIR / f"diag_{h}.svg"
    if svg.exists() and svg.stat().st_size > 200:
        return svg
    mmd = BUILD_DIR / f"diag_{h}.mmd"
    BUILD_DIR.mkdir(exist_ok=True)
    mmd.write_text(src, encoding="utf-8")
    subprocess.run(
        ["mmdc", "-i", str(mmd), "-o", str(svg),
         "-c", str(MERMAID_CFG), "-p", str(PUPPETEER_CFG), "-b", "transparent"],
        check=True, capture_output=True, timeout=120,
        cwd=str(BUILD_DIR / (".mmdc" if False else ".")),
    )
    return svg


def svg_size(path: Path):
    t = path.read_text(encoding="utf-8")[:4000]
    m = re.search(r'viewBox="[\d.]+ [\d.]+ ([\d.]+) ([\d.]+)"', t)
    if m:
        return float(m.group(1)), float(m.group(2))
    mw = re.search(r'width="([\d.]+)"', t)
    mh = re.search(r'height="([\d.]+)"', t)
    if mw and mh:
        return float(mw.group(1)), float(mh.group(1))
    return None


def main():
    if "--render" in sys.argv:
        DIAG_DIR.mkdir(exist_ok=True)
        for h, chn, src in collect_diagrams():
            render(h, src)
    fails = []
    total = 0
    for ch, src in [(c, s) for _, c, s in collect_diagrams()]:
        pass  # 章节维度去重合并
    seen = {}
    for h, chn, src in collect_diagrams():
        seen[h] = (chn, src)
    for h, (chn, src) in sorted(seen.items()):
        svg = DIAG_DIR / f"diag_{h}.svg"
        total += 1
        if not svg.exists():
            fails.append((0.0, chn, h, "缺 SVG"))
            continue
        size = svg_size(svg)
        if not size:
            fails.append((0.0, chn, h, "无尺寸"))
            continue
        w, _ = size
        eff = FONT_PX * 0.75 * min(1.0, PAGE_PT / w)
        if eff < MIN_PT:
            typ = src.split("\n")[0].strip()
            fails.append((eff, chn, h, f"{w:.0f}px {typ}"))
    print(f"图总数 {total} | 有效字号 < {MIN_PT}pt: {len(fails)}")
    for eff, chn, h, note in fails:
        print(f"  {eff:.1f}pt  {chn}  diag_{h}  {note}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
