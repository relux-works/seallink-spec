#!/usr/bin/env python3
"""Blind clean-room Constraint Algebra written ONLY from SPEC-01 §6.2 prose + RUNNERS.md §5.3
(no tools/ import), evaluated against every predicate_matches / predicate_narrowing row.

Interpretation choices (each one is forced by the text quoted in the comment):
  * Operand-form validation BEFORE evaluation (SPEC-01 §6.2 preamble, D25-FIX-14/M11).
  * `in`/`not_in` operands: nonempty, <=256, strings, strictly ascending UTF-16 code-unit order.
  * prefix/suffix operand: nonempty string (table) of <= 512 code points (registry operand_types, which the
    §6.2 preamble incorporates by reference) ; hash_eq: hex64 ; range: canonical uint64_str pair, min<=max.
  * Match: "schema-typed non-negative uint53 integer" -- for standalone predicate_matches rows there is no
    schema, so a JSON integer arg is taken as uint53-typed (the only reading that is not vacuous).
  * Narrowing: table column 4 + the D27-FORK-2 note; row `arg_type` default "string" (RUNNERS.md §5.3).
Prints per-row disagreement and RESULT: CONFIRMED if every row is derivable (0 disagreements).
"""
from __future__ import annotations

import hashlib
import json
import os
import re

WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-b")
VEC = json.load(open(os.path.join(WT, "vectors/constraints-and-schemas.json")))
U64 = re.compile(r"^(0|[1-9][0-9]{0,19})$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MAX53 = 2**53 - 1


def canon_u64(x):
    return isinstance(x, str) and bool(U64.match(x)) and int(x) <= 2**64 - 1


def u16(s):
    return s.encode("utf-16-be")


def operand_ok(pred):
    if not isinstance(pred, dict) or len(pred) != 1:
        return False
    (op, v), = pred.items()
    if op == "eq":
        return isinstance(v, (str, bool))
    if op in ("in", "not_in"):
        return (isinstance(v, list) and 1 <= len(v) <= 256 and all(isinstance(x, str) for x in v)
                and all(u16(v[i]) < u16(v[i + 1]) for i in range(len(v) - 1)))
    if op in ("prefix", "suffix"):
        # table: "nonempty string"; preamble defers to registry/constraints.json operand_types "string (nonempty, max 512)"
        return isinstance(v, str) and 1 <= len(v) <= 512
    if op == "range":
        return (isinstance(v, list) and len(v) == 2 and all(canon_u64(x) for x in v) and int(v[0]) <= int(v[1]))
    if op == "hash_eq":
        return isinstance(v, str) and bool(HEX64.match(v))
    return False


def is_u53(a):
    return isinstance(a, int) and not isinstance(a, bool) and 0 <= a <= MAX53


def match(pred, v):
    if not operand_ok(pred):
        return False
    (op, o), = pred.items()
    if op == "eq":
        return (type(v) is type(o) and v == o) or (is_u53(v) and canon_u64(o) and v == int(o))
    if op == "in":
        return (isinstance(v, str) and v in o) or (is_u53(v) and any(canon_u64(x) and v == int(x) for x in o))
    if op == "not_in":
        return (isinstance(v, str) and v not in o) or (is_u53(v) and not any(canon_u64(x) and v == int(x) for x in o))
    if op == "prefix":
        return isinstance(v, str) and v.startswith(o)
    if op == "suffix":
        return isinstance(v, str) and v.endswith(o)
    if op == "range":
        n = int(v) if canon_u64(v) else (v if is_u53(v) else None)
        return n is not None and int(o[0]) <= n <= int(o[1])
    if op == "hash_eq":
        return isinstance(v, str) and hashlib.sha256(v.encode("utf-8")).hexdigest() == o
    return False


def narrows(child, parent, arg_type="string"):
    if not (operand_ok(child) and operand_ok(parent)):
        return False
    (cop, c), = child.items()
    (pop, p), = parent.items()
    if pop == "eq":
        return cop == "eq" and type(c) is type(p) and c == p
    if pop == "in":
        return (cop == "in" and set(c) <= set(p)) or (cop == "eq" and isinstance(c, str) and c in p)
    if pop == "not_in":
        return ((cop == "not_in" and set(p) <= set(c)) or (cop == "in" and not (set(c) & set(p)))
                or (cop == "eq" and isinstance(c, str) and c not in p))
    if pop in ("prefix", "suffix"):
        f = str.startswith if pop == "prefix" else str.endswith
        if cop == pop:
            return f(c, p)
        if arg_type != "string":  # D27-FORK-2: never on uint53 / unknown
            return False
        if cop == "eq":
            return isinstance(c, str) and f(c, p)
        if cop == "in":
            return all(isinstance(x, str) and f(x, p) for x in c)
        return False
    if pop == "range":
        lo, hi = int(p[0]), int(p[1])
        if cop == "range":
            return lo <= int(c[0]) <= int(c[1]) <= hi
        if cop == "eq":
            return canon_u64(c) and lo <= int(c) <= hi
        if cop == "in":
            return all(canon_u64(x) and lo <= int(x) <= hi for x in c)
        return False
    if pop == "hash_eq":
        return cop == "hash_eq" and c == p
    return False


dis = []
for r in VEC["predicate_matches"]:
    g = match(r["pred"], r["arg"])
    if g is not r["expected"]:
        dis.append(("predicate_matches", r["id"], r["expected"], g))
for r in VEC["predicate_narrowing"]:
    g = narrows(r["child"], r["parent"], r.get("arg_type", "string"))
    if g is not r["expected"]:
        dis.append(("predicate_narrowing", r["id"], r["expected"], g))
n = len(VEC["predicate_matches"]) + len(VEC["predicate_narrowing"])
print(f"rows evaluated: {n} (matches {len(VEC['predicate_matches'])}, narrowing {len(VEC['predicate_narrowing'])}); disagreements: {len(dis)}")
for d in dis:
    print("  DIS", d)
print("RESULT: CONFIRMED" if not dis else "RESULT: REFUTED")
