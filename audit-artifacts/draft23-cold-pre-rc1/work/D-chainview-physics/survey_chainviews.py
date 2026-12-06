#!/usr/bin/env python3
"""Survey (clean-room): locate every ChainView-shaped object and every *_patch object across all 9 vector suites.
Run from repo root. Read-only over vectors/. Parses security-conformance.json once."""
import json, sys, re, collections, pathlib
ROOT = pathlib.Path(".")
REQ = {"network","genesis","tip_height","tip_hash","tip_header_time","tip_first_sight","now","clock_watermark",
       "best_header_height","in_ibd","txindex","node_reachable","observation_bracket","comparison_peers","blocks","txs","names"}
def is_cv(d):
    if not isinstance(d, dict): return False
    if len(REQ & d.keys()) >= 4: return True
    return isinstance(d.get("blocks"), dict) and (isinstance(d.get("txs"), dict) or isinstance(d.get("names"), dict))
pat = collections.Counter(); patches = collections.Counter(); partial = collections.Counter(); reqmiss = collections.Counter()
def norm(p): return re.sub(r"\[\d+\]", "[]", p)
def walk(node, path, suite):
    if isinstance(node, dict):
        if is_cv(node):
            pat[(suite, norm(path))] += 1
            miss = tuple(sorted(REQ - node.keys()))
            if miss: reqmiss[(suite, norm(path), miss)] += 1
        for k, v in node.items():
            kp = f"{path}.{k}"
            if isinstance(v, dict) and (k.endswith("_patch") or k == "chain_patch"):
                patches[(suite, norm(kp))] += 1
            elif isinstance(v, dict) and not is_cv(v) and ({"txs","names","blocks","observation_bracket"} & v.keys()) and k not in ("chain_patch",):
                partial[(suite, norm(kp), tuple(sorted(v.keys()))[:6])] += 1
            walk(v, kp, suite)
    elif isinstance(node, list):
        for i, v in enumerate(node): walk(v, f"{path}[{i}]", suite)
for p in sorted((ROOT / "vectors").glob("*.json")):
    d = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(d.get("cases"), list):
        for c in d["cases"]: walk(c, "case[*]", p.name)
        walk({k: v for k, v in d.items() if k != "cases"}, "$", p.name)
    else:
        walk(d, "$", p.name)
print("== ChainView-shaped instances by path pattern ==")
for (s, p), n in sorted(pat.items()): print(f"{n:6d}  {s}  {p}")
print("== ChainView-shaped instances missing ChainViewSnapshot-required keys ==")
for (s, p, m), n in sorted(reqmiss.items()): print(f"{n:6d}  {s}  {p}  missing={m}")
print("== *_patch objects ==")
for (s, p), n in sorted(patches.items()): print(f"{n:6d}  {s}  {p}")
print("== partial chain-like dicts ==")
for (s, p, k), n in sorted(partial.items()): print(f"{n:6d}  {s}  {p} keys={k}")
