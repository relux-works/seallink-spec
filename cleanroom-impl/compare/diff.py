#!/usr/bin/env python3
"""Compare two per-case JSONL outcome dumps (one object per executed case/check, with at least
suite, id, verdict, refusal for runner-dispatched suites). Prints agreement stats and every
disagreement. Usage: diff.py <a.jsonl> <b.jsonl> [--suite security-conformance.json] [--sites sites.json]
"""
import json, sys, collections
def load(p, suite):
    out = {}
    for line in open(p):
        r = json.loads(line)
        if suite and r.get("suite", "").split("/")[-1] != suite:
            continue
        out[(r.get("suite","").split("/")[-1], r["id"])] = r
    return out
args = sys.argv[1:]
suite = None; sites = {}
if "--suite" in args: i = args.index("--suite"); suite = args[i+1]; del args[i:i+2]
if "--sites" in args: i = args.index("--sites"); sites = json.load(open(args[i+1])); del args[i:i+2]
a, b = load(args[0], suite), load(args[1], suite)
keys = sorted(set(a) | set(b))
same = diff = missing = 0
rows = []
for k in keys:
    ra, rb = a.get(k), b.get(k)
    if ra is None or rb is None:
        missing += 1; rows.append(("MISSING", k, ra, rb)); continue
    oa = (ra.get("verdict"), ra.get("refusal") or "")
    ob = (rb.get("verdict"), rb.get("refusal") or "")
    if oa == ob: same += 1
    else:
        diff += 1; rows.append(("DIFF", k, oa, ob))
print(f"compared={len(keys)} agree={same} disagree={diff} missing={missing}")
by = collections.Counter()
for kind, k, x, y in rows:
    if kind == "DIFF":
        by[(a[k].get("group"), x[0] != y[0])] += 1
for (g, vdiff), n in sorted(by.items(), key=lambda t: -t[1]):
    print(f"  {g:28s} {'VERDICT' if vdiff else 'code-only'} {n}")
for kind, k, x, y in rows:
    print(kind, k[1], "A=", x, "B=", y, "site=", sites.get(k[1]))
