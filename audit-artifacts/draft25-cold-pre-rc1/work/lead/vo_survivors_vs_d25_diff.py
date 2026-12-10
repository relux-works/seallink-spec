#!/usr/bin/env python3
"""Lead analysis: how much of the draft.25 verifier/ref hardening (adapted by session 1fd89b: diff draft.24 58ab5b5 -> draft.25 93eb597) is pinned by the PORTABLE vectors?

Input: one or more `tools/mutation_audit.py --vectors-only --json-out` reports (CI artifacts or a local
run), plus the git repo. For every mutation site, classify its line as
  D24  = line added or modified by `git diff 945e99c 58ab5b5 -- <target file>` (new-side line numbers), or
  OLD  = line unchanged since draft.23,
and report portable kill rates per class, per mode and per function, and list the D24 functions with the
most surviving (vector-unpinned) mutants.

Usage: python vo_survivors_vs_d24_diff.py <repo> <report.json> [<report.json> ...]
"""
from __future__ import annotations

import collections
import json
import re
import subprocess
import sys
from pathlib import Path

repo = Path(sys.argv[1]).resolve()
reports = [json.loads(Path(p).read_text()) for p in sys.argv[2:]]


def changed_lines(rel: str) -> set[int]:
    out = subprocess.run(["git", "-C", str(repo), "diff", "-U0", "58ab5b5", "93eb597", "--", rel],
                         capture_output=True, text=True, check=True).stdout
    lines: set[int] = set()
    for m in re.finditer(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", out, re.M):
        start, n = int(m.group(1)), int(m.group(2) or "1")
        lines.update(range(start, start + n))
    return lines


cache: dict[str, set[int]] = {}
tot = collections.Counter()
by_mode = collections.defaultdict(collections.Counter)
by_fn = collections.defaultdict(collections.Counter)
surv_d24 = []
for rep in reports:
    for r in rep["results"]:
        f = r["file"]
        if f not in cache:
            cache[f] = changed_lines(f)
        # a site is D24 if any line of its statement span was added/modified in draft.24
        lo, hi = r.get("stmt_lo", r["line"]), r.get("stmt_hi", r["line"])
        cls = "D24" if any(l in cache[f] for l in range(lo, hi + 1)) else "OLD"
        k = "killed" if r["killed"] else "survived"
        tot[(r["target"], cls, k)] += 1
        by_mode[(r["target"], r["op"], cls)][k] += 1
        if cls == "D24":
            by_fn[(r["target"], r["function"])][k] += 1
            if not r["killed"]:
                surv_d24.append(r)

print("# Portable (--vectors-only) kill rate: draft.24-touched lines (D24) vs unchanged lines (OLD)")
for tgt in sorted({t for t, _, _ in tot}):
    for cls in ("D24", "OLD"):
        k, s = tot[(tgt, cls, "killed")], tot[(tgt, cls, "survived")]
        n = k + s
        print(f"{tgt:9s} {cls}: {k}/{n} killed = {100.0 * k / n if n else 0:.1f}%  (survived {s})")
print()
print("# per mode")
for (tgt, op, cls), c in sorted(by_mode.items()):
    n = c["killed"] + c["survived"]
    print(f"{tgt:9s} {op:15s} {cls}: {c['killed']}/{n} = {100.0 * c['killed'] / n if n else 0:.1f}%")
print()
print("# D24-touched functions with the most vector-unpinned mutants (survived/total in D24 lines)")
rows = sorted(by_fn.items(), key=lambda kv: -kv[1]["survived"])
for (tgt, fn), c in rows[:45]:
    n = c["killed"] + c["survived"]
    print(f"{tgt:9s} {fn:55s} survived {c['survived']:4d} / {n:4d}")
Path(__file__).with_suffix(".survivors_d24.json").write_text(json.dumps(
    [{k: r[k] for k in ("target", "op", "function", "line", "code", "text")} for r in surv_d24], indent=1) + "\n")
print(f"\nD24-line survivors written: {len(surv_d24)}")
