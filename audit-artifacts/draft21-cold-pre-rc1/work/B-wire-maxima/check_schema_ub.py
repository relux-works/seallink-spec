#!/usr/bin/env python3
"""Verified-clean triage (slice B, V9): generic over-approximating Restricted-JCS upper bound per registered type
(schema_ub.py) vs registry max_bytes. Types with UB <= max_bytes can never exceed their cap."""
import json, math, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from schema_ub import UB, load_schemas
from wirelib import REPO, OBJECT_TYPES, write_json, WORKDIR
S = load_schemas(REPO)
rows = []
for t, e in OBJECT_TYPES.items():
    fn, _, frag = e["schema"].partition("#")
    fn = os.path.basename(fn)
    u = UB(S)
    node, f = (u.resolve("#" + frag, fn) if frag else (S[fn], fn))
    v = u.ub(node, f)
    rows.append({"type": t, "max_bytes": e["max_bytes"], "ub": None if v == math.inf else v,
                 "safe_by_construction": v != math.inf and v <= e["max_bytes"]})
    print(f"{t:36s} max={e['max_bytes']:8d} UB={'inf' if v == math.inf else v:>12}  safe={v != math.inf and v <= e['max_bytes']}")
write_json(os.path.join(WORKDIR, "measurements_schema_ub.json"), rows)
safe = [r["type"] for r in rows if r["safe_by_construction"]]
print("RESULT: NOT-CONFIRMED -- safe by construction: " + ", ".join(safe))
raise SystemExit(1)
