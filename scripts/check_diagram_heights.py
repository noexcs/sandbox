#!/usr/bin/env python3
"""mermaid 图排版高度检测：排版高 >540pt（留题注余量）的图必须拆分。输出行=违规图。"""
import re, hashlib
from pathlib import Path
TEXT_H, TEXT_W = 540, 456
bad = []
for ch in sorted(Path("chapters").glob("*.md")):
    for i, m in enumerate(re.finditer(r"```mermaid\n(.*?)```", ch.read_text(), re.DOTALL)):
        src = m.group(1)
        h = hashlib.sha256(src.encode()).hexdigest()[:12]
        svg = Path(f"assets/diagrams/diag_{h}.svg")
        if not svg.exists():
            print(f"{ch.name}#{i}\t{h}\t缺SVG(先跑 check_diagram_sizes.py --render)")
            bad.append(1)
            continue
        mm = re.search(r'viewBox="[\d.\-]+ [\d.\-]+ ([\d.]+) ([\d.]+)"', svg.read_text()[:3000])
        if not mm:
            continue
        W, H = float(mm.group(1)), float(mm.group(2))
        disp = H * min(1.0, TEXT_W / W)
        if disp > TEXT_H:
            print(f"{ch.name}#{i}\t{h}\t{W:.0f}x{H:.0f}\t排版高{disp:.0f}pt")
            bad.append(1)
raise SystemExit(1 if bad else 0)
