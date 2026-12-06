#!/usr/bin/env python3
"""PoC A-06b: RUNNERS §5.3 describes negative_guardian_consistency_fixtures[] only as 'SL-ORIG-016 guardian policy
structural checks'.  Fixture orig-disposer-rotation-forbids-retain-active is instead an SL-ORIG-015 roster-transition
check: it carries an undocumented `prev_roster` input and its `guardian_policy` member is a roster payload fragment
(next_roster_policy, revision 2) that is NOT valid against the origin guardian_policy schema.  Read as documented
(validate origin.guardian_policy, then SL-ORIG-016), Step 8 refuses WIRE_MEMBER; the canonical row expects
CHAIN_SCRIPT_UNSUPPORTED (SPEC-04:160, SL-ORIG-015 'no retain_active ... when disposer_pk ... changes').

Runs from the repo root, offline, deterministic.  Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import glob
import gzip
import json
import os
import sys

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    res = []
    for p in sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("conformance/schemas/*.schema.json")):
        s = json.load(open(p, encoding="utf-8"))
        res.append((s["$id"], Resource.from_contents(s)))
    reg = Registry().with_resources(res)
    o = json.load(open("schemas/origin.schema.json", encoding="utf-8"))
    v = Draft202012Validator({"$ref": o["$id"] + "#/properties/payload/properties/guardian_policy"}, registry=reg)
    L = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
    ln = next(i + 1 for i, l in enumerate(L) if l.startswith("- `negative_guardian_consistency_fixtures[]`"))
    print("RUNNERS.md:%d %s" % (ln, L[ln - 1].strip()))
    print("RUNNERS.md mentions prev_roster: %s; SL-ORIG-015: %s" % (any("prev_roster" in l for l in L), any("SL-ORIG-015" in l for l in L)))
    d = json.load(open("vectors/constraints-and-schemas.json", encoding="utf-8"))
    rows = {json.loads(l)["id"]: json.loads(l) for l in gzip.open(os.path.join(HERE, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz")).read().decode().splitlines()}
    odd = []
    for it in d["negative_guardian_consistency_fixtures"]:
        errs = list(v.iter_errors(it["guardian_policy"]))
        extra = sorted(set(it) - {"expected_refusal", "guardian_policy", "id", "rule"})
        print("%-46s rule=%-11s expected=%-24s origin-guardian_policy schema-valid=%-5s extra inputs=%s%s" % (
            it["id"], it["rule"], it["expected_refusal"], not errs, extra, "" if not errs else "  (%s)" % errs[0].message[:90]))
        if errs or extra or it["rule"] != "SL-ORIG-016":
            odd.append(it["id"])
    s4 = [i + 1 for i, l in enumerate(open("spec/SPEC-04-origin-and-guardianship.md", encoding="utf-8")) if "no `retain_active` / `retain_vacant` when `disposer_pk` or `arbiter_pk` changes -> `CHAIN_SCRIPT_UNSUPPORTED`" in l]
    print("SPEC-04-origin-and-guardianship.md:%s carries the SL-ORIG-015 rule the fixture exercises" % s4)
    tgt = "negative_guardian_consistency_fixtures#orig-disposer-rotation-forbids-retain-active"
    print("canonical row: %s" % json.dumps(rows[tgt], sort_keys=True))
    if odd and not any("prev_roster" in l for l in L) and rows[tgt]["refusal_code"] == "CHAIN_SCRIPT_UNSUPPORTED":
        print("RESULT: CONFIRMED %s is an SL-ORIG-015 roster-transition fixture with undocumented input prev_roster whose guardian_policy "
              "fails the origin guardian_policy schema; RUNNERS.md:%d documents only SL-ORIG-016 guardian-policy checks" % (odd, ln))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
