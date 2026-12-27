#!/usr/bin/env python3
"""逐块渲染全书 mermaid，报告 file:block:错误，供快速定位修复。"""
import hashlib
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CFG = ROOT / "templates" / "mermaid-config.json"
PPTR = ROOT / "templates" / "puppeteer-config.json"
TMP = ROOT / "build" / "mmd_check"
MERMAID_RE = re.compile(r"```mermaid\s*\n(.*?)\n```", re.DOTALL)

def check(args):
    path, idx, code = args
    TMP.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(code.encode()).hexdigest()[:10]
    mmd = TMP / f"{digest}.mmd"
    svg = TMP / f"{digest}.svg"
    mmd.write_text(code, encoding="utf-8")
    r = subprocess.run(["mmdc", "-i", str(mmd), "-o", str(svg), "-c", str(CFG), "-p", str(PPTR), "-b", "transparent"],
                       capture_output=True, text=True)
    if r.returncode != 0 or not svg.exists():
        err = (r.stderr or r.stdout)
        first = ""
        for ln in err.splitlines():
            if "Parse error" in ln or "ERROR" in ln or "error" in ln.lower():
                first = ln.strip()
                break
        # find offending source line from error text if present
        return f"{path.name} block#{idx}: {first[:160]}\n{code[:0]}"
    svg.unlink(missing_ok=True)
    mmd.unlink(missing_ok=True)
    return None

jobs = []
for p in sorted((ROOT / "chapters").glob("*.md")):
    for i, m in enumerate(MERMAID_RE.finditer(p.read_text(encoding="utf-8"))):
        jobs.append((p, i, m.group(1)))

with ThreadPoolExecutor(max_workers=6) as ex:
    results = list(ex.map(check, jobs))

fails = [r for r in results if r]
print(f"total blocks: {len(jobs)}, failures: {len(fails)}")
for f in fails:
    print("-" * 70)
    print(f)
sys.exit(1 if fails else 0)
