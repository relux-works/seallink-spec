#!/usr/bin/env python3
"""PoC B-05 (MEDIUM, coverage): the D27-FORK-2 fail-closed branch for unknown/unregistered argument types
(SPEC-01 §6.2: "MUST fail closed ... on unknown/unregistered argument types") is not pinned by any vector.

Mutant M1: `narrows_predicate` treats an unknown arg type (None) as "string" (= seallink_ref's own API default,
see B-04).  We show:
  (1) every one of the 49 constraints rows and both d27-sbug001 S3 rows still reproduce under M1;
  (2) corpus scan: across ALL 11 vectors/*.json the only capability pairs mixing prefix/suffix with eq/in on the
      same (action, key) are the two d27-sbug001 S3 rows, both with DECLARED types -> no row reaches the branch;
  (3) the branch is observable: rebuilt S3 variants (override without arg_types / key absent from arg_types)
      flip from REFUSE GRANT_CHILD_WIDER (reference) to ADMIT under M1.
RESULT: CONFIRMED when (1) all pass, (2) finds no unknown-type pair and (3) shows a flip.
"""
from __future__ import annotations

import collections
import copy
import glob
import json
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sbug001_variants as V  # noqa: E402

sl = V.sl
WT = V.WT
orig = sl.narrows_predicate


def mutant(child, parent, *, arg_type="string"):
    return orig(child, parent, arg_type="string" if arg_type is None else arg_type)


# (1) all constraints rows + S3 rows under the mutant
vec = json.load(open(os.path.join(WT, "vectors/constraints-and-schemas.json")))
sl.narrows_predicate = mutant
fail_rows = [r["id"] for r in vec["predicate_narrowing"] if sl.narrows_predicate(r["child"], r["parent"], arg_type=r.get("arg_type", "string")) is not r["expected"]]
fail_rows += [r["id"] for r in vec["predicate_matches"] if sl.match_predicate(r["pred"], r["arg"]) is not r["expected"]]
S3 = json.load(open(os.path.join(WT, "vectors/security-conformance-03-grants-sessions-modules.json")))["cases"]
for c in [c for c in S3 if c["id"].startswith("d27-sbug001-")]:
    got = V.run(c)
    if tuple(got) != (c["expected_verdict"], c["expected_refusal"]):
        fail_rows.append(c["id"])
sl.narrows_predicate = orig
print("(1) rows failing under fail-open mutant M1:", fail_rows)


def mutant2(child, parent, *, arg_type="string"):
    """M2 (over-strict): also refuse prefix<=prefix / suffix<=suffix on non-string args (false REFUSE)."""
    pop = next(iter(parent)) if isinstance(parent, dict) and len(parent) == 1 else None
    if pop in ("prefix", "suffix") and arg_type != "string":
        return False
    return orig(child, parent, arg_type=arg_type)


sl.narrows_predicate = mutant2
fail_rows2 = [r["id"] for r in vec["predicate_narrowing"] if sl.narrows_predicate(r["child"], r["parent"], arg_type=r.get("arg_type", "string")) is not r["expected"]]
for c in [c for c in S3 if c["id"].startswith("d27-sbug001-")]:
    if tuple(V.run(c)) != (c["expected_verdict"], c["expected_refusal"]):
        fail_rows2.append(c["id"])
sl.narrows_predicate = orig
print("(1b) rows failing under over-strict mutant M2 (prefix<=prefix refused on uint53):", fail_rows2,
      "| reference prefix('10')<=prefix('1') on uint53:", orig({"prefix": "10"}, {"prefix": "1"}, arg_type="uint53"))

# (2) corpus scan
REG = {a["action"]: a for a in json.load(open(os.path.join(WT, "registry/actions.json")))["actions"]}


def caps_in(o, acc):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "capabilities" and isinstance(v, list):
                acc.extend(c for c in v if isinstance(c, dict) and isinstance(c.get("where"), dict))
            caps_in(v, acc)
    elif isinstance(o, list):
        for v in o:
            caps_in(v, acc)


mixed = []
for f in sorted(glob.glob(os.path.join(WT, "vectors/*.json"))):
    d = json.load(open(f))
    cases = d["cases"] if isinstance(d.get("cases"), list) else [{"id": os.path.basename(f), "inputs": d}]
    for c in cases:
        acc = []
        caps_in(c.get("inputs", c), acc)
        ops = collections.defaultdict(set)
        for cap in acc:
            for k, pred in cap["where"].items():
                if isinstance(pred, dict) and len(pred) == 1:
                    ops[(cap.get("action"), k)].add(next(iter(pred)))
        for (act, k), s in ops.items():
            if s & {"prefix", "suffix"} and s & {"eq", "in"}:
                local = (((c.get("inputs") or {}).get("executor_cfg") or {}).get("action_profiles") or {}).get(act, {})
                decl = (REG.get(act) or {}).get("arg_types", {}).get(k) or (local.get("arg_types") or {}).get(k)
                mixed.append((os.path.basename(f), c.get("id"), act, k, decl))
print("(2) prefix/suffix+eq/in pairs in corpus:", mixed)
unknown_pairs = [m for m in mixed if m[4] is None]

# (3) branch observable
flips = []
for name, ovr in [("override-without-arg_types", {k: v for k, v in V.BASE_OVERRIDE.items() if k != "arg_types"}),
                  ("folder-absent-from-arg_types", {**V.BASE_OVERRIDE, "arg_types": {"page": "uint53"}})]:
    case = V.build_case("b05-" + name, {"folder": {"prefix": "Inv"}}, {"folder": {"eq": "Invoices"}}, {"folder": "Invoices", "page": 10}, override=copy.deepcopy(ovr))
    ref = V.run(case)
    sl.narrows_predicate = mutant
    mut = V.run(case)
    sl.narrows_predicate = orig
    print(f"(3) {name:32s} reference={ref} mutant M1={mut}")
    if ref != mut:
        flips.append(name)
print("RESULT: CONFIRMED" if (not fail_rows and not fail_rows2 and not unknown_pairs and flips) else "RESULT: REFUTED")
