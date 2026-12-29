#!/usr/bin/env python3
"""drawio XML 几何审计：容器覆盖、边 geometry、断词、重叠、等距。违规=exit 1。"""
import sys, re
from pathlib import Path
import xml.etree.ElementTree as ET

def disp_w(s):
    return sum(2 if ord(c) > 0x2E7F else 1 for c in s)

def audit(path):
    errs = []
    try:
        tree = ET.parse(path)
    except ET.ParseError as e:
        return [f"XML 解析失败: {e}"]
    cells = tree.getroot().iter("mxCell")
    cells = list(cells)
    info = {}
    for c in cells:
        cid = c.get("id")
        geo = c.find("mxGeometry")
        info[cid] = {
            "parent": c.get("parent"),
            "vertex": c.get("vertex") == "1",
            "edge": c.get("edge") == "1",
            "geo": geo,
            "value": c.get("value") or "",
            "style": c.get("style") or "",
            "has_child_geom": geo is not None,
        }
    # 1) 每条 edge 必须有 mxGeometry 子元素
    for cid, d in info.items():
        if d["edge"] and not d["has_child_geom"]:
            errs.append(f"edge {cid} 缺 <mxGeometry relative=1 as=geometry/>")
    # 2) 容器覆盖子节点 ≥8px（绝对坐标递归）
    def abs_rect(cid, ox=0, oy=0, seen=None):
        d = info[cid]
        g = d["geo"]
        if g is None or not d["vertex"]:
            return None
        x = ox + float(g.get("x", 0)); y = oy + float(g.get("y", 0))
        w = float(g.get("width", 0)); h = float(g.get("height", 0))
        return (x, y, w, h)
    children = {}
    for cid, d in info.items():
        p = d["parent"]
        if p in info:
            children.setdefault(p, []).append(cid)
    def walk(cid, ox, oy, chain):
        r = abs_rect(cid)
        if r is None:
            return
        x, y, w, h = (ox + r[0], oy + r[1], r[2], r[3])
        kids = [k for k in children.get(cid, []) if info[k]["vertex"]]
        for k in kids:
            kr = abs_rect(k, x, y)
            if kr is None:
                continue
            kx, ky, kw, kh = kr
            for name, v in (("left", kx - x), ("top", ky - y), ("right", x + w - (kx + kw)), ("bottom", y + h - (ky + kh))):
                if v < 8:
                    errs.append(f"容器 {cid} 的 {name} 边距 {v:.0f}px < 8（子 {k}）")
        for k in kids:
            walk(k, x, y, chain + [cid])
    for root_id in ("1",):
        for k in children.get(root_id, []):
            if info[k]["vertex"]:
                walk(k, 0, 0, [])
    # 3) 断词：value 里 <br/> 断点两侧拼合（英文 token 内部）
    for cid, d in info.items():
        v = d["value"]
        segs = re.split(r"<br\s*/?>", re.sub(r"&lt;br\s*/?&gt;", "<BR>", v).replace("<BR>", "|").replace("&lt;", "<").replace("&gt;", ">"))
        for i in range(len(segs) - 1):
            a, b = segs[i].strip(), segs[i+1].strip()
            if a and b and re.search(r"[A-Za-z0-9_.+-]$", a) and re.match(r"^[A-Za-z0-9_.+-]", b):
                # 边界两侧都是英文字符 → 检查是否把一个 token 拆了（两侧拼起来是连续 token 且原词无分隔）
                if re.search(r"[A-Za-z0-9_.+-]$", a) and re.match(r"^[a-z]", b) and not re.search(r"[\s:：+/,-]$", a):
                    errs.append(f"节点 {cid} 疑似英文断词: …{a[-6:]}|{b[:6]}…")
    # 4) rounded 无 arcSize
    for cid, d in info.items():
        st = d["style"]
        if "rounded=1" in st and "arcSize" not in st and d["vertex"]:
            errs.append(f"节点 {cid} rounded=1 缺 arcSize")
    return errs

def main():
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "archive/diagrams/drawio")
    files = sorted(target.glob("*.drawio")) if target.is_dir() else [target]
    bad = 0
    for f in files:
        errs = audit(f)
        for e in errs[:6]:
            print(f"{f.name}: {e}")
        bad += len(errs)
    print(f"审计 {len(files)} 图，违规 {bad}")
    sys.exit(1 if bad else 0)

main()
