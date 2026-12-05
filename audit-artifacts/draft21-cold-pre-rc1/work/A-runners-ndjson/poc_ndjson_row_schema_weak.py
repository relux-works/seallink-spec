#!/usr/bin/env python3
"""PoC A-07: RUNNERS.md §7.1 (lines 363, 367-370) says the closed verdict enum and the refusal_code
invariant ("strictly a non-empty registered refusal code from registry/refusal-codes.json iff
verdict == REFUSE"; per-suite-class verdicts; suite from floor.json) are "enforced BOTH by
CanonicalNdjsonRow Draft 2020-12 JSON Schema AND speclint.py". The schema only enforces a code
*pattern*, a global verdict enum and a free-form suite string. This PoC validates rows that violate
§7.1 against #/$defs/CanonicalNdjsonRow.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import json
import os
import sys

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


def main():
    try:
        res = []
        for f in sorted(os.listdir("schemas")):
            if f.endswith(".schema.json"):
                s = json.load(open(os.path.join("schemas", f), encoding="utf-8"))
                res.append((s["$id"], Resource.from_contents(s)))
        cv = json.load(open("conformance/schemas/chainview.schema.json", encoding="utf-8"))
        res.append((cv["$id"], Resource.from_contents(cv)))
        reg = Registry().with_resources(res)
        rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))
        V = Draft202012Validator({"$ref": rc["$id"] + "#/$defs/CanonicalNdjsonRow"}, registry=reg)
        codes = {c["code"] for c in json.load(open("registry/refusal-codes.json"))["codes"]}
        md = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
    except Exception as ex:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (ex,))
        return 2
    print("RUNNERS.md:363: %s" % md[362].strip()[:200])
    print("RUNNERS.md:369: %s" % md[368].strip()[:200])
    bad = {
        "REFUSE + unregistered code NOT_A_REAL_CODE": {"id": "x", "ok": True, "refusal_code": "NOT_A_REAL_CODE", "suite": "security-conformance.json", "verdict": "REFUSE"},
        "runner suite row with direct-suite verdict PASS": {"id": "x", "ok": True, "refusal_code": "", "suite": "security-conformance.json", "verdict": "PASS"},
        "direct suite row with runner verdict ADMIT_WARD": {"id": "x#0", "ok": True, "refusal_code": "", "suite": "wire-jcs-and-hashes.json", "verdict": "ADMIT_WARD"},
        "suite not in floor.json": {"id": "x", "ok": True, "refusal_code": "", "suite": "bogus.json", "verdict": "ADMIT"},
        "FAIL outside predicate_matches": {"id": "jcs_positive#x", "ok": True, "refusal_code": "", "suite": "wire-jcs-and-hashes.json", "verdict": "FAIL"},
    }
    accepted = 0
    for name, row in bad.items():
        ok = V.is_valid(row)
        accepted += ok
        print("[%s] %s" % ("ACCEPTED" if ok else "rejected", name))
    assert "NOT_A_REAL_CODE" not in codes
    # sanity: the two invariants the schema does enforce
    good_rej = (not V.is_valid({"id": "x", "ok": True, "refusal_code": "", "suite": "s", "verdict": "REFUSE"}) and
                not V.is_valid({"id": "x", "ok": True, "refusal_code": "WIRE_SIZE", "suite": "s", "verdict": "ADMIT"}))
    print("schema does enforce: empty code on REFUSE rejected and code on ADMIT rejected: %s" % good_rej)
    if accepted == len(bad):
        print("RESULT: CONFIRMED CanonicalNdjsonRow accepts %d/%d rows that violate RUNNERS §7.1 (registered code, per-class verdict, suite set)" % (accepted, len(bad)))
        return 0
    print("RESULT: NOT-CONFIRMED schema enforces the §7.1 constraints")
    return 1


if __name__ == "__main__":
    sys.exit(main())
