#!/usr/bin/env python3
"""
将原始 chapters/*.md 清洗并迁移至 VitePress 的 docs/ 目录：
1. 将 > [!CVE] 转为 VitePress 原生 ::: danger 漏洞复盘 容器
2. 将 Mermaid 块首行的 %% caption: 提取为下方精致图注 <p class="diagram-caption">
3. 清理仅适用于 PDF 的原始 Typst 块
4. 将 Shiki 未收录的 fence 语言标记降级为最接近的可用语法（代码内容原样保留）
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
FENCE_RE = re.compile(r"^(```+)([A-Za-z][\w-]*)")

# 书稿用到但 Shiki（VitePress 内置）未收录的语言 → 最接近的可用语法兜底；
# 无相近语法者按纯文本渲染，避免构建期 "not loaded" 回退警告
LANG_FALLBACK = {
    "nasm": "asm",
    "commonlisp": "common-lisp",
    "nft": "text",
    "wit": "text",
    "mojom": "text",
    "pseudocode": "text",
}


def transform_markdown(text: str, stem: str = "") -> str:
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

    # 3. 降级 Shiki 不认识的 fence 语言标记（只改围栏首行的语言名，代码内容不动）
    out, inside_fence = [], False
    for line in text.splitlines(keepends=True):
        m = FENCE_RE.match(line)
        is_fence = line.startswith("```")
        if m and not inside_fence and m.group(2) in LANG_FALLBACK:
            line = f"{m.group(1)}{LANG_FALLBACK[m.group(2)]}{line[m.end():]}"
            inside_fence = True
        elif is_fence:
            inside_fence = not inside_fence
        out.append(line)
    text = "".join(out)

    # 4. mermaid 围栏 → D2 双主题卡片（diagrams/d2 已绘制者），否则回退旧 <Fig>
    import hashlib
    counter = {"i": 0}

    def _name_for(src: str) -> str:
        h = hashlib.sha256(src.encode()).hexdigest()[:12]
        name = f"{stem}-{counter['i']:02d}-{h}"
        counter["i"] += 1
        return name

    def _svg_dims(name: str) -> tuple[str, str]:
        """读生成 SVG 的固有宽高，写进 <img> 防止主题切换/加载时布局跳动。"""
        import re as _re
        try:
            head = (ROOT / "docs" / "public" / "diagrams" / f"{name}.light.svg").read_text(encoding="utf-8")[:2000]
            m = _re.search(r'<svg class="d2-[^"]*"[^>]*width="([\d.]+)" height="([\d.]+)"', head)
            if m:
                return m.group(1), m.group(2)
        except OSError:
            pass
        return "660", "440"

    def _emit(name: str, caption: str) -> str:
        if (ROOT / "diagrams" / "d2" / f"{name}.d2").exists():
            alt = caption or "架构示意图"
            cap = f"\n  <figcaption>{caption}</figcaption>" if caption else ""
            w, h = _svg_dims(name)
            dims = f'width="{w}" height="{h}"'
            return (
                f'\n<figure class="diagram-card">\n'
                f'  <img class="light-only zoomable" src="/diagrams/{name}.light.svg" alt="{alt}" {dims} />\n'
                f'  <img class="dark-only zoomable" src="/diagrams/{name}.dark.svg" alt="{alt}" {dims} />'
                f"{cap}\n"
                f"</figure>\n"
            )
        cap = f'\n\n<p class="diagram-caption">{caption}</p>' if caption else ""
        return f'<Fig name="{name}" />{cap}'

    def _card_repl(m):
        return _emit(_name_for(m.group(1).strip()), m.group(2).strip())

    text = re.sub(
        r"```mermaid\n(.*?)```\n\n<p class=\"diagram-caption\">(.*?)</p>",
        _card_repl,
        text,
        flags=re.DOTALL,
    )

    text = re.sub(
        r"```mermaid\n(.*?)```",
        lambda m: _emit(_name_for(m.group(1).strip()), ""),
        text,
        flags=re.DOTALL,
    )
    return text


def main():
    DST_CHAPTERS.mkdir(parents=True, exist_ok=True)
    DST_APPENDIX.mkdir(parents=True, exist_ok=True)

    for md in sorted(SRC_DIR.glob("*.md")):
        content = transform_markdown(md.read_text(encoding="utf-8"), stem=md.stem)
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
