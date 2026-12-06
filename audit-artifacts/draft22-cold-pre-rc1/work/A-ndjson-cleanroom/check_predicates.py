#!/usr/bin/env python3
"""Derivability of predicate_matches[] (PASS / FAIL) and predicate_narrowing[] (PASS / REFUSE GRANT_CHILD_WIDER) rows
from registry/constraints.json match_rule / narrowing_rule (transcribed by hand; the registry text is pseudo-code, e.g.
'2^53-1').  Usage (repo root): PY check_predicates.py
"""
import hashlib
import json
import re


def is_u64s(x):
    return isinstance(x, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", x) is not None and int(x) <= 2 ** 64 - 1


def match(pred, arg):
    (op, operand), = pred.items()
    if op == "eq":
        return type(arg) == type(operand) and arg == operand
    if op == "in":
        return isinstance(arg, str) and arg in operand
    if op == "not_in":
        return isinstance(arg, str) and arg not in operand
    if op == "prefix":
        return isinstance(arg, str) and arg.startswith(operand)
    if op == "suffix":
        return isinstance(arg, str) and arg.endswith(operand)
    if op == "range":
        lo, hi = operand
        ok = (isinstance(arg, int) and not isinstance(arg, bool) and 0 <= arg <= 2 ** 53 - 1) or is_u64s(arg)
        return ok and int(lo) <= int(arg) <= int(hi)
    if op == "hash_eq":
        return isinstance(arg, str) and hashlib.sha256(arg.encode("utf-8")).hexdigest() == operand
    raise ValueError(op)


def narrows(parent, child):
    (pop, po), = parent.items()
    (cop, co), = child.items()
    if pop == "eq":
        return cop == "eq" and type(co) == type(po) and co == po
    if pop == "in":
        return (cop == "in" and set(co) <= set(po)) or (cop == "eq" and isinstance(co, str) and co in set(po))
    if pop == "not_in":
        return ((cop == "not_in" and set(po) <= set(co)) or (cop == "in" and set(co).isdisjoint(set(po)))
                or (cop == "eq" and isinstance(co, str) and co not in set(po)))
    if pop == "prefix":
        return ((cop == "prefix" and co.startswith(po)) or (cop == "eq" and isinstance(co, str) and co.startswith(po))
                or (cop == "in" and all(v.startswith(po) for v in co)))
    if pop == "suffix":
        return ((cop == "suffix" and co.endswith(po)) or (cop == "eq" and isinstance(co, str) and co.endswith(po))
                or (cop == "in" and all(v.endswith(po) for v in co)))
    if pop == "range":
        lo, hi = int(po[0]), int(po[1])
        return ((cop == "range" and lo <= int(co[0]) <= int(co[1]) <= hi) or (cop == "eq" and is_u64s(co) and lo <= int(co) <= hi)
                or (cop == "in" and all(is_u64s(v) and lo <= int(v) <= hi for v in co)))
    if pop == "hash_eq":
        return cop == "hash_eq" and co == po
    raise ValueError(pop)


def main():
    reg = json.load(open("registry/constraints.json", encoding="utf-8"))
    assert sorted(p["op"] for p in reg["predicates"]) == sorted(["eq", "in", "not_in", "prefix", "suffix", "range", "hash_eq"])
    d = json.load(open("vectors/constraints-and-schemas.json", encoding="utf-8"))
    bad_m = [it["id"] for it in d["predicate_matches"] if match(it["pred"], it["arg"]) != it["expected"]]
    bad_n = [it["id"] for it in d["predicate_narrowing"] if narrows(it["parent"], it["child"]) != it["expected"]]
    ops_m = sorted({next(iter(it["pred"])) for it in d["predicate_matches"]})
    ops_n = sorted({next(iter(it["parent"])) for it in d["predicate_narrowing"]})
    print("predicate_matches   : %d/%d reproduced from registry match_rule (ops %s)%s" % (
        len(d["predicate_matches"]) - len(bad_m), len(d["predicate_matches"]), ops_m, "" if not bad_m else " MISMATCH %s" % bad_m))
    print("predicate_narrowing : %d/%d reproduced from registry narrowing_rule (parent ops %s)%s" % (
        len(d["predicate_narrowing"]) - len(bad_n), len(d["predicate_narrowing"]), ops_n, "" if not bad_n else " MISMATCH %s" % bad_n))
    odd = [(it["id"], it["child"]) for it in d["predicate_narrowing"] if next(iter(it["child"].values())) is not None
           and isinstance(next(iter(it["child"].values())), int) and not isinstance(next(iter(it["child"].values())), bool)]
    print("narrowing fixtures with an operand type outside registry eq operand_types [string, uint64_str, boolean]: %s" % odd)


if __name__ == "__main__":
    main()
