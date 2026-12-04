#!/usr/bin/env python3
"""LOGS-05 PoC — the Mode 2/3 "conclusive signature failure" set is 7 codes in the prose but 9 in the reference, and a
published ADMIT vector (a log closure!) depends on one of the two reference-only members.

SPEC-05 §6 item 4 (D20-FIX-31 (iii)) enumerates the codes for which `rec_b`'s signature/policy "fails conclusively"
(=> the fraud proof is ADMITted and the log is closed `LOG_COMPROMISED`), and separately the transient codes that MUST
refuse the proof with zero closure. `CHAIN_SCRIPT_UNSUPPORTED` is in neither list. The reference
(`Tier1Verifier._CONCLUSIVE_FRAUD_SIG_ERRS`) adds it (and `WIRE_DUPLICATE`), and vector
`d19-mc5-fraud-sigwin-unsupported-script-admit` (expected ADMIT = log closed) only passes because of that addition.
A clean-room verifier that implements the prose list refuses the proof instead: split on whether the log is closed.
"""
from __future__ import annotations

import os
import re
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import loglab  # noqa: E402
from loglab import finish  # noqa: E402

CASE = "d19-mc5-fraud-sigwin-unsupported-script-admit"


def main() -> None:
    repo = loglab.parse_repo_arg()
    sl, sv = loglab.load_ref(repo)
    import build_security_suite as bss  # type: ignore  # pure executor; never writes

    lines = open(os.path.join(repo, "spec", "SPEC-05-contracts-and-credentials.md"), encoding="utf-8").read().split("\n")
    ln = next(i for i, l in enumerate(lines, 1) if "fails **conclusively** (`WIRE_SIGNATURE`" in l)
    m = re.search(r"fails \*\*conclusively\*\* \(([^)]*)\)", lines[ln - 1])
    prose_set = set(re.findall(r"`([A-Z_]+)`", m.group(1)))
    t = re.search(r"any transient/incomplete error \(([^)]*)\)", lines[ln - 1])
    transient = set(re.findall(r"`([A-Z_]+)`", t.group(1)))
    ref_set = set(sv.Tier1Verifier._CONCLUSIVE_FRAUD_SIG_ERRS)
    print(f"SPEC-05:{ln} conclusive set ({len(prose_set)}): {sorted(prose_set)}")
    print(f"SPEC-05:{ln} transient set  ({len(transient)}): {sorted(transient)}")
    print(f"reference _CONCLUSIVE_FRAUD_SIG_ERRS ({len(ref_set)}): {sorted(ref_set)}")
    extra = ref_set - prose_set
    print(f"reference-only conclusive codes: {sorted(extra)} ; CHAIN_SCRIPT_UNSUPPORTED mentioned anywhere on that line: "
          f"{'CHAIN_SCRIPT_UNSUPPORTED' in lines[ln - 1]}")

    case = loglab.vector_case(repo, CASE)
    print(f"vector {CASE}: expected {case['expected_verdict']} {case.get('expected_refusal')}")
    print(f"  title: {case.get('note')}")
    as_ref = bss.execute_security_case(case)
    print(f"  reference as shipped                          -> {as_ref}")
    saved = sv.Tier1Verifier._CONCLUSIVE_FRAUD_SIG_ERRS
    try:
        sv.Tier1Verifier._CONCLUSIVE_FRAUD_SIG_ERRS = frozenset(prose_set)
        as_prose = bss.execute_security_case(loglab.vector_case(repo, CASE))
    finally:
        sv.Tier1Verifier._CONCLUSIVE_FRAUD_SIG_ERRS = saved
    print(f"  same reference with the PROSE conclusive set  -> {as_prose}")

    ok = (
        "CHAIN_SCRIPT_UNSUPPORTED" in extra
        and "CHAIN_SCRIPT_UNSUPPORTED" not in transient
        and as_ref == (case["expected_verdict"], case.get("expected_refusal"))
        and as_prose[0] != case["expected_verdict"]
    )
    finish(
        ok,
        f"the prose's 7-code conclusive set omits CHAIN_SCRIPT_UNSUPPORTED (and WIRE_DUPLICATE), yet vector {CASE} (log closure, ADMIT) "
        f"passes only with the reference's 9-code set; with the prose set the same input yields {as_prose}.",
    )


if __name__ == "__main__":
    main()
