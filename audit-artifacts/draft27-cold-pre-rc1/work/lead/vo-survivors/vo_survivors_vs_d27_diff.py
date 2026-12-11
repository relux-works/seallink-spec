#!/usr/bin/env python3
"""Intersect CI --vectors-only mutation survivors with lines changed draft.26 -> draft.27.
Usage: vo_survivors_vs_d27_diff.py <repo> <artifact_dir>"""
import json, glob, re, subprocess, sys, collections
repo, art = sys.argv[1], sys.argv[2]
diff = subprocess.run(["git", "-C", repo, "diff", "-U0", "v1.0.0-draft.26", "v1.0.0-draft.27", "--", "tools/seallink_verifier.py"],
                      capture_output=True, text=True, check=True).stdout
changed = set()
for m in re.finditer(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", diff, re.M):
    start = int(m.group(1)); n = int(m.group(2)) if m.group(2) is not None else 1
    changed.update(range(start, start + n))
print("changed/added lines in seallink_verifier.py (new numbering):", len(changed))
tot = collections.Counter(); surv = collections.Counter(); rows = []
for f in sorted(glob.glob(art + "/*/vo-verifier-*.json")):
    d = json.load(open(f))
    for r in d["results"]:
        lo, hi = r.get("stmt_lo", r["line"]), r.get("stmt_hi", r["line"])
        on_changed = any(l in changed for l in range(lo, hi + 1))
        key = ("changed" if on_changed else "unchanged", r["op"])
        tot[key] += 1
        if not r["killed"]:
            surv[key] += 1
            if on_changed:
                rows.append((r["op"], r["line"], r["function"], r.get("code", ""), (r.get("text") or "")[:110]))
for k in sorted(tot):
    print(f"{k[0]:9s} {k[1]:15s} total={tot[k]:5d} survived={surv[k]:4d} kill%={100*(tot[k]-surv[k])/tot[k]:6.2f}")
for c in ("changed", "unchanged"):
    T = sum(v for k, v in tot.items() if k[0] == c); S = sum(v for k, v in surv.items() if k[0] == c)
    print(f"ALL {c}: total={T} survived={S} kill%={100*(T-S)/T:.2f}")
print("\nSurvivors on draft.27-changed lines:")
for r in sorted(rows, key=lambda x: x[1]):
    print(f"  L{r[1]:6d} {r[0]:14s} {r[2]:42s} {r[3]:30s} | {r[4]}")
