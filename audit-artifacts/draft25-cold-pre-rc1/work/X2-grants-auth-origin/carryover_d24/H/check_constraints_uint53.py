#!/usr/bin/env python3
"""Verified-clean: draft.24 uint53 coercion for eq/in/not_in/range (registry/constraints.json, SPEC-01 §6.2 table) —
reference match_predicate == literal table semantics (incl. operand-form validity) == vector on every predicate_matches row."""
import json, re, sys
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/tools")
import seallink_ref as sl
ROOT = (__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat")
d = json.load(open(ROOT + "/vectors/constraints-and-schemas.json"))
CANON = re.compile(r"^(0|[1-9][0-9]{0,19})$")
canon = lambda s: isinstance(s, str) and bool(CANON.match(s)) and int(s) <= 2**64 - 1
def text_match(pred, v):
    (op, operand), = pred.items()
    if not sl.validate_predicate(pred):          # operand form per the table (eq: string|bool, in/not_in: sorted unique strings, range: [uint64_str, uint64_str])
        return False
    u53 = isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 2**53 - 1
    if op == "eq":
        return (type(v) == type(operand) and v == operand) or (u53 and canon(operand) and v == int(operand))
    if op == "in":
        return (isinstance(v, str) and v in operand) or (u53 and any(canon(x) and v == int(x) for x in operand))
    if op == "not_in":
        return (isinstance(v, str) and v not in operand) or (u53 and not any(canon(x) and v == int(x) for x in operand))
    lo, hi = int(operand[0]), int(operand[1])
    return (canon(v) and lo <= int(v) <= hi) or (u53 and lo <= v <= hi)
n = bad = 0
for it in d["predicate_matches"]:
    (op,), = [tuple(it["pred"].keys())]
    if op not in ("eq", "in", "not_in", "range"):
        continue
    n += 1
    ref, txt = sl.match_predicate(it["pred"], it["arg"]), text_match(it["pred"], it["arg"])
    if not (ref == txt == it["expected"]):
        bad += 1; print("DIFF", it["id"], it["pred"], repr(it["arg"]), ref, txt, it["expected"])
print(f"{n} eq/in/not_in/range rows; reference == text == vector on {n - bad}")
print("CLEAN" if bad == 0 else "DIFF")
