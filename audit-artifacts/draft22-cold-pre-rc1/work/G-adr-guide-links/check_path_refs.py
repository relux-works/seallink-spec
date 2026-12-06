#!/usr/bin/env python3
"""Slice G: backticked repository *path references* (not Markdown links) in every git-tracked Markdown file that name a
file or directory absent from the tree (SealLink v1.0.0-draft.22). Informational complement to check_links.py.

A token counts as a path reference when it sits inside an inline code span, has no spaces, and matches
`<top-level-dir>/...` for a top-level directory that exists in the repo (spec/, schemas/, registry/, profiles/,
vectors/, conformance/, decisions/, guides/, tools/, archive/, .github/) or is a root-level `*.md`/known root file.
Glob-like tokens (`*`, `{`, `<`, `..`) are expanded loosely (brace sets) or skipped.
Run from repo root. Ends with one RESULT line. Exit 0 if at least one dangling path reference exists, 1 if none.
"""
import glob
import os
import re
import subprocess
import sys

TOP = {d for d in os.listdir(".") if os.path.isdir(d) and not d.startswith(".git") and d != "audit-artifacts"} | {".github"}
ROOT_FILES = {f for f in os.listdir(".") if os.path.isfile(f)}
MD = [p.decode() for p in subprocess.run(["git", "ls-files", "-z", "*.md"], capture_output=True, check=True).stdout.split(b"\0") if p]
TRACKED = set(p.decode() for p in subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True).stdout.split(b"\0") if p)
TRACKED_DIRS = set()
for p in TRACKED:
    d = os.path.dirname(p)
    while d:
        TRACKED_DIRS.add(d)
        d = os.path.dirname(d)


def expand(tok):
    m = re.search(r"\{([^{}]+)\}", tok)
    if not m:
        return [tok]
    out = []
    for alt in m.group(1).split(","):
        out += expand(tok[:m.start()] + alt + tok[m.end():])
    return out


def exists(p):
    p = p.rstrip("/")
    if "*" in p:
        return bool([x for x in TRACKED if glob.fnmatch.fnmatch(x, p)])
    return p in TRACKED or p in TRACKED_DIRS


def main():
    dangling = []
    n = 0
    for src in MD:
        fence = False
        for i, l in enumerate(open(src, encoding="utf-8").read().split("\n"), 1):
            if re.match(r"^ {0,3}(```|~~~)", l):
                fence = not fence
                continue
            if fence:
                continue
            for span in re.findall(r"`([^`\s]+)`", l):
                tok = span.strip().split("#")[0].split(":")[0] if not span.startswith("http") else ""
                if not tok or "<" in tok or ".." in tok or tok.startswith("/"):
                    continue
                head = tok.split("/")[0]
                if "/" in tok and head in TOP:
                    pass
                elif tok in ROOT_FILES or re.fullmatch(r"[A-Z][A-Z0-9_-]+\.md", tok):
                    pass
                else:
                    continue
                if not re.search(r"\.[a-z]{2,5}$|/$", tok) and tok.count("/") < 1:
                    continue
                for t in expand(tok):
                    n += 1
                    if not exists(t):
                        dangling.append((src, i, span, t))
    seen = set()
    print(f"== Slice G check_path_refs: {n} backticked path references in {len(MD)} tracked Markdown files ==")
    for src, i, span, t in dangling:
        key = (src, t)
        if key in seen:
            continue
        seen.add(key)
        print(f"   {src}:{i}: `{span}` -> `{t}` not in tree")
    if dangling:
        print(f"RESULT: CONFIRMED {len(seen)} distinct dangling backticked path reference(s) (not links)")
        return 0
    print("RESULT: NOT-CONFIRMED 0 dangling backticked path references")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
