#!/usr/bin/env python3
"""
英文版流水线：chapters-en/*.md -> docs/en/**
  - 章节内嵌 ```d2 围栏（英文标签）编译为双主题 SVG（docs/public/diagrams/en/），
    替换为 <figure class="diagram-card">，与中文管线共用 compile_text/svg_dims。
  - 00-preface.md -> docs/en/preface.md；appendix-* -> docs/en/appendix/；其余 -> docs/en/chapters/
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_d2 import compile_text, svg_dims

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "chapters-en"
DST_DIR = ROOT / "docs" / "en"
DIAG_OUT_DIR = ROOT / "docs" / "public" / "diagrams" / "en"

D2_RE = re.compile(r"^```d2[ \t]*\n(.*?)\n```[ \t]*$", re.MULTILINE | re.DOTALL)
CAPTION_RE = re.compile(r"^#\s*caption:\s*(.+?)\s*$", re.MULTILINE)


def build_file(md: Path, rel: Path) -> bool:
    stem = md.stem
    counter = {"i": 0}
    text = md.read_text(encoding="utf-8")
    ok = True

    def _repl(m: re.Match) -> str:
        nonlocal ok
        raw = m.group(1).strip()
        caption = ""
        cm = CAPTION_RE.match(raw.splitlines()[0].strip()) if raw else None
        if cm:
            caption = cm.group(1).strip()
            raw = "\n".join(raw.splitlines()[1:]).strip()
        idx = counter["i"]
        counter["i"] += 1
        name = f"{stem}-{idx:02d}"
        if not compile_text(raw, DIAG_OUT_DIR, name):
            ok = False
            return m.group(0)
        w, h = svg_dims(DIAG_OUT_DIR / f"{name}.light.svg")
        alt = caption or "diagram"
        cap = f"\n  <figcaption>{caption}</figcaption>" if caption else ""
        return (
            f'\n<figure class="diagram-card">\n'
            f'  <img class="light-only zoomable" src="/diagrams/en/{name}.light.svg" alt="{alt}" width="{w:g}" height="{h:g}" />\n'
            f'  <img class="dark-only zoomable" src="/diagrams/en/{name}.dark.svg" alt="{alt}" width="{w:g}" height="{h:g}" />'
            f"{cap}\n"
            f"</figure>\n"
        )

    text = D2_RE.sub(_repl, text)
    target = DST_DIR / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    print(f"[EN] {md.name} -> docs/en/{rel}")
    return ok


def main() -> int:
    if not SRC_DIR.exists():
        print("[WARN] chapters-en 不存在，跳过英文版")
        return 0
    files = sorted(SRC_DIR.glob("*.md"))
    failed = []
    for md in files:
        if md.name == "00-preface.md":
            rel = Path("preface.md")
        elif md.name.startswith("appendix-"):
            rel = Path("appendix") / md.name
        else:
            rel = Path("chapters") / md.name
        if not build_file(md, rel):
            failed.append(md.name)
    print(f"[EN] 同步 {len(files)} 篇，图编译失败 {len(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
