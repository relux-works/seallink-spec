#!/usr/bin/env python3
"""PoC A-06: trace-02 steps 5 and 7 have no vector-pinned expected verdict.
RUNNERS.md §6.2 (lines 332, 334) says "verdict `ADMIT_WARD` / `ADMIT_AUTONOMOUS`" and the two branch
objects in vectors/trace-02-guardian-succession-assent.json carry no `expected_verdict`; the canonical
NDJSON emits ADMIT_WARD. The verdict is derivable only by executing SPEC-04 status logic
(SPEC-04:51 `ward` iff `guardian_policy` present; majority_unix > now), so the expected-NDJSON rows are
not derivable from documented expected fields and a runner returning ADMIT_AUTONOMOUS passes every
assertion RUNNERS §6.2 lists (ok:true) while changing the canonical bytes.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.path.join(HERE, "reference_full.ndjson")


def main():
    try:
        md = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
        l332, l334 = md[331], md[333]
        assert "`ADMIT_WARD` / `ADMIT_AUTONOMOUS`" in l332 and "`ADMIT_WARD` / `ADMIT_AUTONOMOUS`" in l334
        t = json.load(open("vectors/trace-02-guardian-succession-assent.json", encoding="utf-8"))
        nr = t["name_recovery_positive_traces"]
        ba, bb = nr["branch_a_timely_0x10_cancel_restores_b1"], nr["branch_b_post_delay_recovery_promotes_b3"]
        raw = open(REF, "rb").read()
        rows = {json.loads(l)["id"]: json.loads(l) for l in raw.decode().splitlines()
                if json.loads(l)["suite"] == "trace-02-guardian-succession-assent.json"}
        s04 = open("spec/SPEC-04-origin-and-guardianship.md", encoding="utf-8").read().splitlines()[50]
        origin = t["origin"]["object"]["payload"]
    except Exception as ex:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (ex,))
        return 2
    print("RUNNERS.md:332: ...%s" % l332.strip()[-170:])
    print("RUNNERS.md:334: ...%s" % l334.strip()[-170:])
    print("branch_a keys: %s" % sorted(ba))
    print("branch_b keys: %s" % sorted(bb))
    print("reference trace-02#step-5 = %s ; trace-02#step-7 = %s" % (rows["trace-02#step-5"]["verdict"], rows["trace-02#step-7"]["verdict"]))
    print("SPEC-04:51: %s" % s04.strip()[:160])
    print("origin_class=%s guardian_policy present=%s majority_unix=%s branch now=%s/%s"
          % (origin.get("origin_class"), "guardian_policy" in origin, t["majority_disclosure"]["majority_obj"]["majority_unix"],
             ba["chain_state"]["now"], bb["chain_state"]["now"]))
    # alternative byte stream that satisfies every §6.2-listed assertion for steps 5/7
    alt = raw.replace(b'{"id":"trace-02#step-5","ok":true,"refusal_code":"","suite":"trace-02-guardian-succession-assent.json","verdict":"ADMIT_WARD"}',
                      b'{"id":"trace-02#step-5","ok":true,"refusal_code":"","suite":"trace-02-guardian-succession-assent.json","verdict":"ADMIT_AUTONOMOUS"}')
    print("alternative NDJSON (step-5 ADMIT_AUTONOMOUS, all §6.2 assertions unchanged): sha256 %s vs reference %s"
          % (hashlib.sha256(alt).hexdigest()[:16], hashlib.sha256(raw).hexdigest()[:16]))
    unpinned = "expected_verdict" not in ba and "expected_verdict" not in bb
    if unpinned and rows["trace-02#step-5"]["verdict"] == "ADMIT_WARD" and alt != raw:
        print("RESULT: CONFIRMED trace-02 steps 5/7 verdict is not pinned by the vector (RUNNERS allows ADMIT_WARD or ADMIT_AUTONOMOUS); canonical rows need full SPEC-04 evaluation")
        return 0
    print("RESULT: NOT-CONFIRMED verdict is pinned")
    return 1


if __name__ == "__main__":
    sys.exit(main())
