#!/usr/bin/env python3
"""
v2 指南流水线：编译 diagrams/d2/*.d2 为亮(Theme 0)/暗(Theme 200)双主题静态 SVG。
命名与 docs/public/figs 同源：<stem>-<idx>-<hash12>.{light,dark}.svg
增量缓存：源文件 mtime 新于两产物才重编译。
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "diagrams" / "d2"
OUT_DIR = ROOT / "docs" / "public" / "diagrams"

THEMES = [("0", "light"), ("200", "dark")]


def compile_text(code: str, out_dir: Path, name: str) -> bool:
    """编译一段 D2 源码为 <out_dir>/<name>.{light,dark}.svg，返回成败。"""
    out_dir.mkdir(parents=True, exist_ok=True)
    outs = [out_dir / f"{name}.{kind}.svg" for _, kind in THEMES]
    # 全局排版注入：图内字号 13px，与 16px 正文成书卷比例（源文件保持干净）
    with tempfile.NamedTemporaryFile("w", suffix=".d2", delete=False, encoding="utf-8") as tf:
        tf.write("**.style.font-size: 13\n")
        tf.write(code)
        tmp = Path(tf.name)
    ok = True
    try:
        for theme_id, out in zip([t for t, _ in THEMES], outs):
            res = subprocess.run(
                ["d2", "--layout=elk", f"--theme={theme_id}", "--pad=24", str(tmp), str(out)],
                capture_output=True, text=True,
            )
            if res.returncode != 0:
                print(f"[ERROR] {src.name} theme={theme_id}:\n{res.stderr}", file=sys.stderr)
                ok = False
            else:
                transparentize_background(out)
    finally:
        tmp.unlink(missing_ok=True)
    return ok


def compile_one(src: Path) -> bool:
    outs = [OUT_DIR / f"{src.stem}.{kind}.svg" for _, kind in THEMES]
    if all(o.exists() and o.stat().st_mtime >= src.stat().st_mtime for o in outs):
        return True
    return compile_text(src.read_text(encoding="utf-8"), OUT_DIR, src.stem)


def svg_dims(svg: Path) -> tuple[float, float]:
    text = svg.read_text(encoding="utf-8")
    vb = re.search(r'viewBox="[-\d. ]*? ([\d.]+) ([\d.]+)"', text)
    return (float(vb.group(1)), float(vb.group(2))) if vb else (0, 0)


def transparentize_background(svg: Path) -> None:
    """D2 背景 rect 转透明：亮/暗模式统一由卡片底色承载，消除套框色差。"""
    text = svg.read_text(encoding="utf-8")
    text = re.sub(r'(<rect[^>]*?)fill="#[0-9A-Fa-f]{6}"( class=" fill-N7")', r'\1fill="transparent"\2', text, count=1)
    svg.write_text(text, encoding="utf-8")


def main() -> int:
    files = sorted(SRC_DIR.glob("*.d2")) if SRC_DIR.exists() else []
    if not files:
        print("[WARN] diagrams/d2 为空")
        return 0
    failed = [f.name for f in files if not compile_one(f)]
    print(f"[D2] 编译 {len(files)} 图，失败 {len(failed)}")
    if failed:
        print("\n".join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
