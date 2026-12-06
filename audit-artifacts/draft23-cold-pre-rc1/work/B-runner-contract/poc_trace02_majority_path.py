#!/usr/bin/env python3
"""PoC B-02: RUNNERS §6.2 maps `opened_majority_unix = majority_disclosure.majority_unix`, but trace-02 nests the
value at `majority_disclosure.majority_obj.majority_unix`. The trace-02 origin carries claims.majority_commitment, so
SPEC-04 §1 requires the opening before admitting any guardian action (withheld -> ORIGIN_STATUS_INCOMPLETE).
A runner following RUNNERS literally raises on the missing key, or (lenient getter) presents no opening.
Lead cross-check #1. Run from repo root with the venv python. Exit 0 = CONFIRMED.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402


def main():
    try:
        L = B.runners_lines()
        ln = B.find_line("`opened_majority_unix = majority_disclosure.majority_unix`", L)
        t = B.load("vectors/trace-02-guardian-succession-assent.json")
        s4 = open("spec/SPEC-04-origin-and-guardianship.md", encoding="utf-8").read().split("\n")
        q = "withheld disclosure refuses **`ORIGIN_STATUS_INCOMPLETE`**"
        s4ln = next(i for i, x in enumerate(s4, 1) if q in x)
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    md = t["majority_disclosure"]
    origin = t["origin"]["object"]["payload"]
    print("RUNNERS.md:%d  ...`opened_majority_unix = majority_disclosure.majority_unix`, `majority_salt_hex = majority_disclosure.salt_hex`..." % ln)
    print("SPEC-04:%d  ...%s..." % (s4ln, q))
    print("trace-02 majority_disclosure members: %s; majority_obj members: %s" % (sorted(md), sorted(md.get("majority_obj", {}))))
    print("origin.claims.majority_commitment present: %s (== majority_disclosure.commitment_hex: %s); origin_class=%s, guardian_policy present: %s"
          % ("majority_commitment" in origin.get("claims", {}), origin["claims"].get("majority_commitment") == md.get("commitment_hex"),
             origin.get("origin_class"), "guardian_policy" in origin))
    literal = md.get("majority_unix", None)
    try:
        md["majority_unix"]
        strict = "ok"
    except KeyError:
        strict = "KeyError('majority_unix')"
    print("literal path majority_disclosure.majority_unix -> strict: %s; lenient: %r" % (strict, literal))
    rows = [("trace-02#step-3", "ADMIT (active successor guardian approval)"), ("trace-02#step-5", "ADMIT_WARD"), ("trace-02#step-7", "ADMIT_WARD")]
    print("canonical rows that admit a guardian action and therefore need the opening: %s" % rows)
    if strict != "ok" and literal is None and "majority_unix" in md.get("majority_obj", {}) and "majority_commitment" in origin.get("claims", {}):
        print("RESULT: CONFIRMED RUNNERS §6.2 path majority_disclosure.majority_unix does not exist (data: majority_obj.majority_unix); "
              "literal runner fails trace-02 or withholds the opening -> ORIGIN_STATUS_INCOMPLETE on >= 3 admit rows")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
