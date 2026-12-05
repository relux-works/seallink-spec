#!/usr/bin/env python3
"""Survey: locate every ChainView-shaped object (and chain_patch objects) across all 9 vector suites.
Writes a compact path-pattern histogram. Read-only over vectors/."""
import json, sys, re, collections, pathlib
ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
CV_KEYS = {"tip_height", "tip_hash", "blocks"}
def is_cv(d):
    return isinstance(d, dict) and len(CV_KEYS & d.keys()) >= 2
pat_hist = collections.Counter()
patch_hist = collections.Counter()
partial_hist = collections.Counter()
def norm(p):
    return re.sub(r"\[\d+\]", "[]", p)
def walk(node, path, suite, sink):
    if isinstance(node, dict):
        if is_cv(node):
            sink.append((suite, path))
            pat_hist[(suite, norm(path))] += 1
            # don't descend into chain (but check for nested chain-shaped e.g. recovery branches)
        for k, v in node.items():
            kp = f"{path}.{k}"
            if k in ("chain_patch", "confirm_use_tx_patch") or (k.endswith("_patch") and isinstance(v, dict)):
                patch_hist[(suite, norm(kp))] += 1
            if isinstance(v, dict) and not is_cv(v) and ({"txs", "names"} & v.keys()) and k not in ("chain_patch",):
                partial_hist[(suite, norm(kp))] += 1
            walk(v, kp, suite, sink)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f"{path}[{i}]", suite, sink)
sink = []
for p in sorted((ROOT / "vectors").glob("*.json")):
    d = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(d.get("cases"), list):
        for c in d["cases"]:
            cid = c.get("id") or c.get("code")
            walk(c, f"case[{cid}]", p.name, sink)
        rest = {k: v for k, v in d.items() if k != "cases"}
        walk(rest, "$", p.name, sink)
    else:
        walk(d, "$", p.name, sink)
print("== ChainView-shaped object path patterns (case ids collapsed) ==")
agg = collections.Counter()
for (s, p), n in pat_hist.items():
    agg[(s, re.sub(r"^case\[[^\]]*\]", "case[*]", p))] += n
for (s, p), n in sorted(agg.items()):
    print(f"{n:6d}  {s}  {p}")
print("== *_patch path patterns ==")
agg2 = collections.Counter()
for (s, p), n in patch_hist.items():
    agg2[(s, re.sub(r"^case\[[^\]]*\]", "case[*]", p))] += n
for (s, p), n in sorted(agg2.items()):
    print(f"{n:6d}  {s}  {p}")
print("== partial chain-like dicts (have txs/names but not tip/blocks) ==")
agg3 = collections.Counter()
for (s, p), n in partial_hist.items():
    agg3[(s, re.sub(r"^case\[[^\]]*\]", "case[*]", p))] += n
for (s, p), n in sorted(agg3.items()):
    print(f"{n:6d}  {s}  {p}")
print("total chainview instances:", len(sink))
