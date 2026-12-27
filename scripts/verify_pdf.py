#!/usr/bin/env python3
"""验证 PDF 字体嵌入、开本尺寸、页数与残留源符，并抽样渲染高风险页面供视觉验收。"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PDF_PATH = ROOT / "dist" / "sandbox-systems-book.pdf"
PREVIEW_DIR = ROOT / "build" / "qa_previews"

EXPECTED_W, EXPECTED_H = 524, 737  # 185x260mm in pt (approx)


def main():
    if not PDF_PATH.exists():
        print(f"[ERROR] PDF not found: {PDF_PATH}", file=sys.stderr)
        sys.exit(1)

    rc_all = 0

    print("=== 1. PDF 基本信息 ===")
    info = subprocess.check_output(["pdfinfo", str(PDF_PATH)], text=True)
    print(info)
    m = re.search(r"Page size:\s+([\d.]+)\s+x\s+([\d.]+)", info)
    if m:
        w, h = float(m.group(1)), float(m.group(2))
        ok = abs(w - EXPECTED_W) < 3 and abs(h - EXPECTED_H) < 3
        print(f"[{'OK' if ok else 'FAIL'}] 开本 185x260mm: {w}x{h} pts")
        rc_all |= (0 if ok else 1)

    print("=== 2. 字体嵌入检查（确认无缺失中文字体） ===")
    fonts = subprocess.check_output(["pdffonts", str(PDF_PATH)], text=True)
    print(fonts)
    lines = [l for l in fonts.splitlines()[2:] if l.strip()]
    non_emb = [l for l in lines if len(l) > 60 and l.strip().endswith("no")]
    if non_emb:
        print(f"[FAIL] 存在未嵌入字体 {len(non_emb)} 个")
        for l in non_emb[:10]:
            print("   ", l)
        rc_all |= 1
    else:
        print(f"[OK] 全部 {len(lines)} 个字体已嵌入")

    print("=== 3. 残留源符检查（$..$ / \\command / ??） ===")
    text = subprocess.check_output(["pdftotext", str(PDF_PATH), "-"], text=True)
    leftovers = []
    for pat, label in [
        (r"(?<![\w`\"'(])\$(?![\w({\"'])[^$\n]{1,60}?\$(?![\w)\n])", "未渲染的 $...$ 行内公式"),
        (r"\\(rightarrow|leftarrow|times|approx|leq|geq)", "未渲染的 LaTeX 命令"),
        (r"\?\?", "缺失交叉引用 ??"),
        (r"```", "未渲染的代码围栏"),
    ]:
        hits = re.findall(pat, text)
        if hits:
            leftovers.append((label, len(hits), hits[0][:60]))
    for label, n, sample in leftovers:
        print(f"[WARN] {label}: {n} 处，如: {sample}")
    if not leftovers:
        print("[OK] 无残留源符")

    print("=== 4. PDF 书签大纲 ===")
    try:
        toc = subprocess.check_output(["pdftotext", str(PDF_PATH), "-"], text=True)  # 粗略占位
        out = subprocess.run(["python3", "-c", f"""
import subprocess,sys
try:
    from pypdf import PdfReader
except ImportError:
    sys.exit(3)
r=PdfReader(r"{PDF_PATH}")
def walk(o,d=0):
    n=0
    for it in o:
        if isinstance(it,list): n+=walk(it,d+1)
        else: n+=1
    return n
print('bookmarks:', walk(r.outline))
"""], capture_output=True, text=True)
        print(out.stdout.strip() or out.stderr.strip())
        if out.returncode == 3:
            print("[INFO] pypdf 不可用，跳过书签计数（可用阅读器目测或 pip install pypdf）")
    except Exception as e:  # noqa: BLE001
        print(f"[INFO] 书签检查跳过: {e}")

    PREVIEW_DIR.mkdir(parents=True, exist_ok=True)
    total = int(re.search(r"Pages:\s+(\d+)", info).group(1))
    print(f"=== 5. 抽样渲染（共 {total} 页，渲染前 12 页 + 随机 6 页） ===")
    subprocess.run(["pdftoppm", "-png", "-r", "140", "-f", "1", "-l", "12",
                    str(PDF_PATH), str(PREVIEW_DIR / "front")], check=True)
    import random
    random.seed(42)
    for p in sorted(random.sample(range(13, max(14, total)), min(6, max(1, total - 13)))):
        subprocess.run(["pdftoppm", "-png", "-r", "140", "-f", str(p), "-l", str(p),
                        str(PDF_PATH), str(PREVIEW_DIR / f"p{p:04d}")], check=True)
    print(f"[OK] Preview PNGs saved to: {PREVIEW_DIR}")

    sys.exit(rc_all)


if __name__ == "__main__":
    main()
