#!/usr/bin/env python3
"""PoC W-03: predicate_matches#eq-uint53-int-pred-invalid-fail expects FAIL, but both normative statements of the
`eq` match rule (SPEC-01 §6.2 "Invocation Match" column and registry/constraints.json predicates[eq].match_rule)
evaluate {"eq": 100} on argument 100 to TRUE.  Only an unstated "operand outside the Operand Form never matches"
pre-check gives FAIL; RUNNERS §5.3 does not say predicates are validated before evaluation or what an invalid one yields.

Clean-room: SPEC-01, registry/constraints.json, schemas/common.schema.json, RUNNERS.md, constraints vector file.
Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wcl_wire as W  # noqa: E402

U53 = 2 ** 53 - 1


def is_canonical_uint64_str(x):
    return isinstance(x, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", x) is not None and int(x) <= 2 ** 64 - 1


def registry_eq(arg, operand, rule_text):
    """registry match_rule for eq, transcribed token-for-token ('2^53-1' read as 2**53-1)."""
    d24_rule = ("(type(arg) == type(operand) and arg == operand) or (isinstance(arg, int) and not isinstance(arg, "
                "bool) and 0 <= arg <= 2^53-1 and is_canonical_uint64_str(operand) and arg == int(operand))")
    # X2 d25 adapter: draft.25 (D25-FIX-14 / M11) prefixes the rule with an operand-type guard; evaluate it literally too
    if rule_text == "isinstance(operand, (str, bool)) and (" + d24_rule + ")":
        if not isinstance(operand, (str, bool)):
            return False
    else:
        assert rule_text == d24_rule, rule_text
    return (type(arg) == type(operand) and arg == operand) or (
        isinstance(arg, int) and not isinstance(arg, bool) and 0 <= arg <= U53
        and is_canonical_uint64_str(operand) and arg == int(operand))


def spec_eq(v, op):
    """SPEC-01 §6.2 eq row, 'Invocation Match' column, literally (X2 d25: the column now starts 'op satisfies Operand Form')."""
    _row = next(l for l in open("spec/SPEC-01-wire-and-crypto.md", encoding="utf-8") if l.startswith("| `eq` | `string \\| bool` |"))
    if "`op` satisfies Operand Form" in _row and not isinstance(op, (str, bool)):
        return False
    return (type(v) is type(op) and v == op) or (
        isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= U53 and is_canonical_uint64_str(op) and v == int(op))


def main():
    c = json.load(open("vectors/constraints-and-schemas.json", encoding="utf-8"))
    it = next(x for x in c["predicate_matches"] if x["id"] == "eq-uint53-int-pred-invalid-fail")
    arg, op = it["arg"], it["pred"]["eq"]
    reg = json.load(open("registry/constraints.json", encoding="utf-8"))
    eqd = next(p for p in reg["predicates"] if p["op"] == "eq")
    r_lit = registry_eq(arg, op, eqd["match_rule"])
    s_lit = spec_eq(arg, op)
    spec = open("spec/SPEC-01-wire-and-crypto.md", encoding="utf-8").read().split("\n")
    sline = next(i for i, l in enumerate(spec, 1) if l.startswith("| `eq` | `string \\| bool` |"))
    rl = next(i for i, l in enumerate(open("registry/constraints.json", encoding="utf-8"), 1) if "\"match_rule\": \"" in l and "(type(arg) == type(operand)" in l)  # X2 d25 adapter
    schema_ok = W.validator_for("schemas/common.schema.json#/$defs/ConstraintPredicate").is_valid(it["pred"])
    runners = open("vectors/RUNNERS.md", encoding="utf-8").read().split("\n")
    pm = next((i, l) for i, l in enumerate(runners, 1) if l.startswith("- `predicate_matches[]`"))
    validate_stated = bool(re.search(r"(schema|ConstraintPredicate|operand form|invalid)", pm[1], re.I))
    print("vector %s: arg=%r pred=%r expected=%r" % (it["id"], arg, it["pred"], it["expected"]))
    print("registry/constraints.json:%d eq.match_rule literally -> %r; operand_types=%s" % (rl, r_lit, eqd["operand_types"]))
    print("SPEC-01:%d 'Invocation Match' column literally -> %r; 'Operand Form' column = string | bool" % (sline, s_lit))
    print("common.schema.json ConstraintPredicate accepts the predicate: %r (eq operand is string|boolean)" % schema_ok)
    print("RUNNERS.md:%d predicate_matches bullet mentions operand validation / invalid predicates: %r" % (pm[0], validate_stated))
    # the sibling narrowing row is derivable from its own rule (no contradiction there)
    nr = next(x for x in c["predicate_narrowing"] if x["id"] == "range-to-eq-int-invalid-fail")
    narrow = is_canonical_uint64_str(nr["child"]["eq"])
    print("sibling predicate_narrowing#range-to-eq-int-invalid-fail: registry narrowing needs is_canonical_uint64_str(100) "
          "-> %r, so expected=%r is derivable" % (narrow, nr["expected"]))
    if it["expected"] is False and r_lit is True and s_lit is True and not schema_ok and not validate_stated:
        print("RESULT: CONFIRMED registry match_rule (:%d) and SPEC-01:%d both evaluate {eq:100} on arg 100 to TRUE; the "
              "vector expects FAIL, reachable only via an unstated operand pre-validation (RUNNERS.md:%d)" % (rl, sline, pm[0]))
        return 0
    print("RESULT: NOT-CONFIRMED (registry=%r spec=%r schema_ok=%r stated=%r)" % (r_lit, s_lit, schema_ok, validate_stated))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (e,))
        sys.exit(2)
