#!/usr/bin/env python3
"""Site-by-site comparison: local unified `--mode all --vectors-only` (function-filtered to draft.27-changed
functions) vs CI split per-mode vectors-only reports (PR CI run 48725533231 @ bff3788).
Usage: compare_unified_vs_split_d27.py <unified.json> <ci_artifacts_dir>"""
import json, glob, sys, collections
uni = json.load(open(sys.argv[1]))
def key(r): return (r["op"], r["line"], r.get("c0"), r.get("c1"), r.get("code"), r.get("mut_kind"), r.get("new"))
U = {key(r): r for r in uni["results"]}
funcs = {r["function"] for r in uni["results"]}
S = {}
for f in glob.glob(sys.argv[2] + "/*/vo-verifier-*.json"):
    for r in json.load(open(f))["results"]:
        if r["function"] in funcs: S[key(r)] = r
print("unified sites:", len(U), "split sites in same functions:", len(S), "same key set:", set(U) == set(S))
diff = [(k, U[k]["outcome"], S[k]["outcome"]) for k in U if k in S and U[k]["killed"] != S[k]["killed"]]
oc = collections.Counter((U[k]["outcome"]) for k in U)
print("unified outcomes:", dict(oc))
print("unified killed:", sum(r["killed"] for r in U.values()), "split killed:", sum(r["killed"] for r in S.values()))
print("kill-status disagreements:", len(diff))
for d in diff[:20]: print("  ", d)
print("RESULT:", "PARITY" if not diff and set(U) == set(S) else "DIVERGENCE")
