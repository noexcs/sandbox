#!/usr/bin/env python3
"""Static check of fenced code blocks in the files touched by review group g9."""
import re, subprocess, sys, tempfile, os, shutil

FILES = [
    "chapters/ch19-mini-sandbox.md",
    "chapters/ch20-offense-defense-escapes.md",
    "chapters/appendix-a-comparison.md",
    "chapters/appendix-b-syscall-reference.md",
    "chapters/appendix-c-production-checklist.md",
    "chapters/appendix-d-reading-roadmap.md",
]
FENCE = re.compile(r"^```([a-zA-Z0-9_+-]*)\s*$")
# syntax-level rust diagnostics (as opposed to name/type resolution, which fragments cannot satisfy)
SYNTAX_HINT = ("expected", "unexpected", "unclosed", "mismatched closing", "unterminated",
               "unknown start of token", "character `", "must be a single argument")

def blocks(text):
    out, cur, lang, start = [], [], None, 0
    for n, line in enumerate(text.splitlines(), 1):
        m = FENCE.match(line)
        if m and lang is None:
            lang, cur, start, inside = m.group(1), [], n, True
        elif lang is not None and line.startswith("```"):
            out.append((lang, start, "\n".join(cur)))
            lang = None
        elif lang is not None:
            cur.append(line)
    return out

def check_bash(path, code):
    r = subprocess.run(["bash", "-n", path], capture_output=True, text=True)
    return [] if r.returncode == 0 else r.stderr.strip().splitlines()

def check_yaml(path, code):
    import yaml
    try:
        list(yaml.safe_load_all(code))
    except yaml.YAMLError as e:
        return [str(e).replace("\n", " | ")[:300]]
    return []

def check_rust(path, code):
    lines = code.splitlines()
    r = subprocess.run(["rustc", "--edition", "2021", "--crate-type", "lib", "--emit=metadata",
                        "--error-format", "short", "-o", "/dev/null", path],
                       capture_output=True, text=True)
    bad = []
    for ln in (r.stdout + r.stderr).splitlines():
        if not ln.startswith(path) or ": error: " not in ln:
            continue
        if re.search(r"error\[E\d{4}\]", ln):
            continue                      # type/name resolution: fragments lack aliases & imports
        if not any(h in ln for h in SYNTAX_HINT):
            continue
        m = re.match(r".*?:(\d+):\d+:", ln)
        src = lines[int(m.group(1)) - 1] if m else ""
        if "…" in src or ".." in src:
            continue                      # book elision markers, pre-existing
        bad.append(ln)
    return bad

LINUX_ONLY = ("F_GETPIPE_SZ", "splice", "F_SETPIPE_SZ", "SECCOMP", "LANDLOCK", "clone3", "kvm")

def check_c(path, code):
    r = subprocess.run(["cc", "-fsyntax-only", path], capture_output=True, text=True)
    if r.returncode == 0:
        return []
    errs = r.stderr.strip().splitlines()
    # host is macOS: Linux-only headers/syscalls cannot resolve here, that is not a book bug
    if all(("undeclared identifier" not in e and "implicit function declaration" not in e
            or any(k in e for k in LINUX_ONLY)) for e in errs if "error:" in e):
        return [e for e in errs if "error:" in e and not any(k in e for k in LINUX_ONLY)]
    return [e for e in errs if "error:" in e]

CHECKS = {"bash": check_bash, "sh": check_bash, "yaml": check_yaml,
          "rust": check_rust, "c": check_c, "console": lambda p, c: []}
failed = total = 0
for f in FILES:
    text = open(f, encoding="utf-8").read()
    for lang, start, code in blocks(text):
        fn = CHECKS.get(lang)
        if fn is None:
            continue
        total += 1
        ext = {"bash": ".sh", "sh": ".sh", "yaml": ".yaml", "rust": ".rs", "c": ".c", "console": ".txt"}[lang]
        tmp = tempfile.mkdtemp()
        p = os.path.join(tmp, f"blk{start}{ext}")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(code + "\n")
        errs = fn(p, code)
        shutil.rmtree(tmp, ignore_errors=True)
        if errs:
            failed += 1
            print(f"FAIL {f}:{start} [{lang}]")
            for e in errs[:6]:
                print(f"     {e}")
print(f"\nchecked {total} runnable blocks, {failed} failing")
sys.exit(1 if failed else 0)
