"""PC-14 -- RUNNERS.md:190 cites "SPEC-05:189 same-seq equivocation"; SPEC-05:189 is the handover vout layout.

ID(s):     PC-14 (same finding as the S4 section's C8)
Class:     II  (editorial: stale line-number cross-reference inside the normative corpus)
Severity:  LOW (no behavioral impact; the reference implements the rule that actually lives at SPEC-05:204)

Claim.  The normative runner contract (vectors/RUNNERS.md:190, part of the 41-file corpus per
CONFORMANCE.md §4.1) describes verify_log_fraud's `_auth_cp` step as "`SPEC-05:189` same-seq equivocation
against persisted log-head (LOG_COMPROMISED, zero premature mutation)".  SPEC-05 line 189 is the
terminal-with-handover vout-layout paragraph; the same-seq equivocation rule (including its applicability
inside verify_log_fraud `_auth_cp`) is SPEC-05:204.  The reference carries the same stale anchor in a code
comment (tools/seallink_verifier.py:15175) but implements the :204 rule (:15175-15179).

Spec anchors:  vectors/RUNNERS.md:190; spec/SPEC-05-contracts-and-credentials.md:189, :204.
Code anchors:  tools/seallink_verifier.py:15175-15179.
Minimal fix:   Replace line-number citations with stable section/rule anchors (e.g. "SPEC-05 §6 item 2,
               stateful incremental, same-seq equivocation") or update to SPEC-05:204.
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402

ID = "PC-14"


def main() -> int:
    runners = (ROOT / "vectors/RUNNERS.md").read_text().splitlines()
    spec05 = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()
    r190, s189, s204 = runners[189], spec05[188], spec05[203]
    cites = "`SPEC-05:189` same-seq equivocation" in r190
    s189_is_layout = "handover_next_vout" in s189 and "genesis_seal_outpoint == (T_L1_handover, 1)" in s189 and "equivocation" not in s189
    s204_has_rule = "same-seq equivocation" in s204 and "verify_log_fraud` `_auth_cp`" in s204
    print(f"RUNNERS.md:190 cites 'SPEC-05:189 same-seq equivocation': {cites}")
    print(f"SPEC-05:189 is the handover vout layout (no equivocation rule): {s189_is_layout}")
    print(f"(control) SPEC-05:204 contains the same-seq equivocation rule incl. verify_log_fraud _auth_cp: {s204_has_rule}")

    # Behavioral control: the rule the citation means is implemented (same-seq equivocation in _auth_cp).
    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    case = copy.deepcopy(next(c for c in doc["cases"] if c["id"] == "d25m-f-fraud-exhead-same-seq-equivocation-refuse"))
    got = bss.execute_security_case(case)
    print(f"(control) d25m-f-fraud-exhead-same-seq-equivocation-refuse via public runner: {got}")
    ok = cites and s189_is_layout and s204_has_rule and got == ("REFUSE", "LOG_COMPROMISED")
    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
