#!/usr/bin/env python3
"""Survey v2: stricter ChainView detection (>=5 ChainViewSnapshot required keys OR blocks+txs/names dicts),
plus any key whose name contains 'chain' holding a dict/list anywhere in vectors."""
import json, sys, re, collections, pathlib
ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
REQ = {"network","genesis","tip_height","tip_hash","tip_header_time","tip_first_sight","now","clock_watermark",
       "best_header_height","in_ibd","txindex","node_reachable","observation_bracket","comparison_peers","blocks","txs","names"}
def is_cv(d):
    if not isinstance(d, dict): return False
    if len(REQ & d.keys()) >= 5: return True
    return isinstance(d.get("blocks"), dict) and (isinstance(d.get("txs"), dict) or isinstance(d.get("names"), dict))
pat = collections.Counter(); chainkeys = collections.Counter(); reqmiss = collections.Counter()
def norm(p): return re.sub(r"\[\d+\]", "[]", p)
def walk(node, path, suite):
    if isinstance(node, dict):
        if is_cv(node):
            pat[(suite, norm(path))] += 1
            miss = tuple(sorted(REQ - node.keys()))
            if miss: reqmiss[(suite, norm(path), miss)] += 1
        for k, v in node.items():
            if "chain" in k.lower() and isinstance(v, (dict, list)):
                chainkeys[(suite, norm(f"{path}.{k}"), type(v).__name__)] += 1
            walk(v, f"{path}.{k}", suite)
    elif isinstance(node, list):
        for i, v in enumerate(node): walk(v, f"{path}[{i}]", suite)
for p in sorted((ROOT / "vectors").glob("*.json")):
    d = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(d.get("cases"), list):
        for c in d["cases"]: walk(c, "case[*]", p.name)
        walk({k: v for k, v in d.items() if k != "cases"}, "$", p.name)
    else:
        walk(d, "$", p.name)
print("== strict ChainView instances by path pattern ==")
for (s, p), n in sorted(pat.items()): print(f"{n:6d}  {s}  {p}")
print("== ChainView instances missing ChainViewSnapshot-required keys ==")
for (s, p, m), n in sorted(reqmiss.items()): print(f"{n:6d}  {s}  {p}  missing={m}")
print("== keys containing 'chain' with dict/list values ==")
for (s, p, t), n in sorted(chainkeys.items()): print(f"{n:6d}  {s}  {p}  ({t})")
