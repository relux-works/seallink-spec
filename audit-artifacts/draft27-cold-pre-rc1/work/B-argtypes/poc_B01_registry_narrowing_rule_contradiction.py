#!/usr/bin/env python3
"""PoC B-01: registry/constraints.json `prefix`/`suffix` `narrowing_rule` was NOT updated for
D27-FORK-2 / SBUG-001 and contradicts SPEC-01 §6.2 + the pinned D27 vector rows.

Method (no tools/ code is used for the verdict -- only normative files):
  * Evaluate the machine-readable `narrowing_rule` / `match_rule` expressions of
    registry/constraints.json literally (they are Python-syntax expressions; the only
    rewrite is the pseudo-notation `2^53-1` -> `(2**53-1)` and `2^64-1`).
  * Compare with every `predicate_narrowing[]` / `predicate_matches[]` row of
    vectors/constraints-and-schemas.json.
  * Also show the registry rule has NO input through which `arg_type` (the D27 row
    field) could influence the outcome.

Prints RESULT: CONFIRMED when the registry rule yields a verdict different from the
pinned `expected` for at least one row (expected: exactly the two d27-sbug001 rows).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys

WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-b")
REG = json.load(open(os.path.join(WT, "registry/constraints.json")))
VEC = json.load(open(os.path.join(WT, "vectors/constraints-and-schemas.json")))

UINT64_RE = re.compile(r"^(0|[1-9][0-9]*)$")


def is_canonical_uint64_str(x):
    return isinstance(x, str) and bool(UINT64_RE.match(x)) and int(x) <= 2**64 - 1


def SHA256(b):
    # registry pseudo-code calls `.hex()` on the result -> digest bytes
    return hashlib.sha256(b).digest()


class P:  # predicate view used by the registry expressions
    def __init__(self, pred):
        (self.op, self.operand), = pred.items()
        if self.op == "range" and isinstance(self.operand, list) and len(self.operand) == 2:
            self.min, self.max = self.operand


def _expr(s: str) -> str:
    return s.replace("2^53-1", "(2**53-1)").replace("2^64-1", "(2**64-1)")


RULES = {p["op"]: p for p in REG["predicates"]}

mismatch = []
print("== predicate_narrowing (registry narrowing_rule evaluated literally) ==")
for row in VEC["predicate_narrowing"]:
    parent, child = P(row["parent"]), P(row["child"])
    rule = _expr(RULES[parent.op]["narrowing_rule"])
    try:
        # single globals dict so generator expressions inside the rule can see child/parent
        got = bool(eval(rule, {"is_canonical_uint64_str": is_canonical_uint64_str, "int": int, "set": set, "all": all,
                               "isinstance": isinstance, "str": str, "type": type, "child": child, "parent": parent}))
    except Exception as e:  # noqa: BLE001
        got = f"EXC:{type(e).__name__}"
    flag = "" if got is row["expected"] else "   <-- MISMATCH"
    print(f"  {row['id']:45s} arg_type={row.get('arg_type', '(default string)'):18s} expected={row['expected']!s:5s} registry={got!s:5s}{flag}")
    if got is not row["expected"]:
        mismatch.append(("predicate_narrowing", row["id"], row["expected"], got))

print("== predicate_matches (registry match_rule evaluated literally) ==")
for row in VEC["predicate_matches"]:
    (op, operand), = row["pred"].items()
    rule = _expr(RULES[op]["match_rule"])
    env = {"is_canonical_uint64_str": is_canonical_uint64_str, "isinstance": isinstance, "str": str, "bool": bool,
           "int": int, "type": type, "any": any, "SHA256": SHA256}
    env.update({"arg": row["arg"], "operand": operand})
    if op == "range":
        env["min"], env["max"] = operand
    try:
        got = bool(eval(rule, env))
    except Exception as e:  # noqa: BLE001
        got = f"EXC:{type(e).__name__}"
    flag = "" if got is row["expected"] else "   <-- MISMATCH"
    print(f"  {row['id']:45s} expected={row['expected']!s:5s} registry={got!s:5s}{flag}")
    if got is not row["expected"]:
        mismatch.append(("predicate_matches", row["id"], row["expected"], got))

# The registry narrowing rule literally has no arg_type input:
for op in ("prefix", "suffix"):
    r = RULES[op]["narrowing_rule"]
    print(f"registry {op}.narrowing_rule mentions arg_type/schema type? {'arg_type' in r or 'uint53' in r or 'schema' in r}")
    print(f"   {r}")

spec = open(os.path.join(WT, "spec/SPEC-01-wire-and-crypto.md"), encoding="utf-8").read()
print("SPEC-01 §6.2 requires refusal on uint53:", "MUST fail closed (`false` / **`GRANT_CHILD_WIDER`**) on `\"uint53\"` arguments" in spec)
print("mismatches:", json.dumps(mismatch))
want = {("predicate_narrowing", "d27-sbug001-uint53-eq-prefix-refuse"), ("predicate_narrowing", "d27-sbug001-uint53-in-suffix-refuse")}
got_ids = {(m[0], m[1]) for m in mismatch}

# Part B: consequence on the pinned S3 rows.  Run the two pinned d27-sbug001 security rows through the
# real reference harness twice: (1) unmodified, (2) with seallink_ref.narrows_predicate replaced by the
# registry/constraints.json narrowing_rule evaluated literally (what a blind implementer transcribing
# the machine-readable registry would build).
import copy  # noqa: E402

sys.path.insert(0, os.path.join(WT, "tools"))
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

_orig = sl.narrows_predicate


def _registry_narrows(child, parent, *, arg_type="string"):
    if not (sl.validate_predicate(child) and sl.validate_predicate(parent)):
        return False  # operand-form validation first (SPEC-01 §6.2 preamble)
    c, p = P(child), P(parent)
    return bool(eval(_expr(RULES[p.op]["narrowing_rule"]), {"child": c, "parent": p, "is_canonical_uint64_str": is_canonical_uint64_str,
                                                            "int": int, "set": set, "all": all, "isinstance": isinstance, "str": str, "type": type}))


S3 = json.load(open(os.path.join(WT, "vectors/security-conformance-03-grants-sessions-modules.json")))["cases"]
s3_flip = []
for case in [c for c in S3 if c["id"].startswith("d27-sbug001-")]:
    sl.narrows_predicate = _orig
    ref_res = bss.execute_security_case(copy.deepcopy(case))
    sl.narrows_predicate = _registry_narrows
    reg_res = bss.execute_security_case(copy.deepcopy(case))
    sl.narrows_predicate = _orig
    pinned = (case["expected_verdict"], case["expected_refusal"])
    print(f"S3 {case['id']:48s} pinned={pinned} reference={ref_res} registry-rule={reg_res}")
    if tuple(reg_res) != pinned:
        s3_flip.append(case["id"])
print("S3 rows whose pinned outcome is NOT reproduced under the registry rule:", s3_flip)
print("RESULT: CONFIRMED" if (want <= got_ids and s3_flip == ["d27-sbug001-uint53-eq-prefix-narrowing-refuse"]) else "RESULT: REFUTED")
