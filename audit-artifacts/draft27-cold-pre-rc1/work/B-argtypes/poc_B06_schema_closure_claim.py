#!/usr/bin/env python3
"""PoC B-06 (LOW): "17 closed Draft 2020-12 schemas" (SPEC-00 §5.1) / runner-contract self-description
"fully typed per-runner input subschemas (zero empty {} stubs, additionalProperties: false)" vs reality.

Counts bare `{"type":"object"}` (optionally `["object","null"]`) subschemas -- objects that accept ANY members --
per schema file at v1.0.0-draft.26 and v1.0.0-draft.27 (git show, worktree untouched), and lists the open
wire-schema object positions (by-design ones annotated).  Runs schema_closure_audit.py for metaschema/$ref totals.
RESULT: CONFIRMED when runner-contract.schema.json still carries bare object stubs.
"""
from __future__ import annotations

import collections
import glob
import json
import os
import subprocess
import sys

WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-b")
HERE = os.path.dirname(os.path.abspath(__file__))
MAP_KW = ("properties", "patternProperties", "$defs", "dependentSchemas")
ARR_KW = ("allOf", "anyOf", "oneOf", "prefixItems")
ONE_KW = ("items", "additionalProperties", "unevaluatedProperties", "propertyNames", "contains", "not", "if", "then", "else")


def walk(n, p):
    if not isinstance(n, dict):
        return
    yield p, n
    for kw in MAP_KW:
        if isinstance(n.get(kw), dict):
            for k, s in n[kw].items():
                yield from walk(s, f"{p}/{kw}/{k}")
    for kw in ARR_KW:
        if isinstance(n.get(kw), list):
            for i, s in enumerate(n[kw]):
                yield from walk(s, f"{p}/{kw}/{i}")
    for kw in ONE_KW:
        if isinstance(n.get(kw), dict):
            yield from walk(n[kw], f"{p}/{kw}")


files = [os.path.relpath(f, WT) for f in sorted(glob.glob(os.path.join(WT, "schemas/*.schema.json")))
         + sorted(glob.glob(os.path.join(WT, "conformance/schemas/*.schema.json")))]
stubs = {}
examples = []
for tag in ("v1.0.0-draft.26", "v1.0.0-draft.27"):
    cnt = collections.Counter()
    for f in files:
        d = json.loads(subprocess.check_output(["git", "-C", WT, "show", f"{tag}:{f}"]))
        for p, n in walk(d, ""):
            if n.get("type") in ("object", ["object", "null"]) and set(n) - {"description", "$comment", "title"} == {"type"}:
                cnt[f] += 1
                if tag.endswith("27") and len(examples) < 400:
                    examples.append(f"{f}#{p}")
    stubs[tag] = dict(cnt)
    print(f"{tag}: bare object stubs per file: {json.dumps(dict(cnt))}")
d27 = [e for e in examples if "ActionProfileOverride" in e or "journal_cas_fence" in e or "append_body" in e]
print("D27-touched positions that are bare stubs:", [e for e in examples if e.endswith(("/append_body", "/args_schema/oneOf/1", "/result_schema/oneOf/1"))][:6])
rc = json.load(open(os.path.join(WT, "schemas/runner-contract.schema.json")))
print("runner-contract description:", rc["description"][:160])
nv = json.load(open(os.path.join(WT, "schemas/name-value.schema.json")))
print("name-value root additionalProperties:", nv.get("additionalProperties"), "(documented SL-IDEN-002 forward-compat, by design)")
out = subprocess.run([sys.executable, "-I", "-B", os.path.join(HERE, "schema_closure_audit.py")], capture_output=True, text=True)
print("\n".join(out.stdout.splitlines()[:2]))
n27 = stubs["v1.0.0-draft.27"].get("schemas/runner-contract.schema.json", 0)
print("RESULT: CONFIRMED" if n27 > 0 else "RESULT: REFUTED")
