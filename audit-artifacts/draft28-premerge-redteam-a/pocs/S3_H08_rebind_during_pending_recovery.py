#!/usr/bin/env python3
"""S3-H08: a consented `0x13` proposed while a `0x0c` is pending is silently dropped by the reference;
SPEC-04 never says so, and no vector pins it.

Class: II (specification gap -> clean-room divergence on the active binding)
Severity: MEDIUM (two conforming implementations disagree on which registration is the origin's
          active binding; triggered by the subject's own proposal during a recovery window, e.g. as
          an attempted escape from a hostile recovery that then aborts)

Claim
-----
SPEC-04:243-249 enumerate every condition that makes a 0x13 inert; none of them is "a 0x0c recovery
is pending" (only `awaiting_activation`, the 16-cap, delay, consent, target checks).  SPEC-04:260
only excludes "overlapping 0x13 while pending_reb is open" from scheduling, and SPEC-04:265 only
orders a SAME-BLOCK 0x0c before 0x13.  The reference requires `pending_rec is None` both to schedule
a 0x13 height and in Phase-4 `precond_ok`; a 0x13 whose height falls inside [h_rec, h_rec + D) is
never revisited after the recovery resolves (no "rejected" event, no cap charge).
PoC (base: pinned vector d11-0x13-0x0c-same-block-phase4-wins-no-burn; recovery T_rec at 749600
[D = 144, matures 749744], consented 0x13 B_1 -> id/alice-v2 with D = 144, T_offer at 749500).
The 0x13 is moved to 749650 (inside the recovery window, maturing at 749794 AFTER the recovery
resolved).  `assert_binding_id = id(B_1)` is a public oracle for "B_1 was superseded".
  [defect ] recovery target invalid (aborts at 749744): reference keeps B_1, no rebind event at all
  [defect ] recovery valid (promotes at 749744): reference promotes the recovery, 0x13 dropped
  [control] the same 0x13 confirmed at 749750 (after the recovery aborted): B_2 promoted (B_1 superseded;
            live verdict ORIGIN_BINDING_INVALID only because B_2 still awaits its Step-3 update)
Auditor note (needs a code mutation, so not executed here): dropping the two `pending_rec is None`
conditions (a "concurrent proposals" reading) changed zero verdicts over all 258 corpus cases that
carry 0x13 frames, while it promotes B_2 at 749794 on the defect input.

Spec anchors
  spec/SPEC-04-origin-and-guardianship.md:243-249 (exhaustive inertness list), :260 (scheduler exclusions),
  :265 (Phase 4: same-block 0x0c before 0x13), :218 (RECOVERY_FORBIDDEN during the window)
Code anchors
  tools/seallink_verifier.py:9367-9373  (0x13 scheduling requires pending_rec is None)
  tools/seallink_verifier.py:9759-9768  (Phase-4 precond_ok requires pending_rec is None)
  tools/seallink_verifier.py:8408-8413  (_collect_0x13_events only from cur_h onward: no later revisit)

Proposed minimal fix
  State normatively in SPEC-04:243 that a 0x13 confirmed while pending_rec is open is inert (and
  whether it counts toward the 16-cap), or define concurrent semantics; pin the 749650 case above.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S3-H08"
CASE_ID = "d11-0x13-0x0c-same-block-phase4-wins-no-burn"
B1, B2, REC = "id/alice-v1", "id/alice-v2", "id/alice-rec"


def build(base: dict, h13: int, abort_recovery: bool, **extra) -> dict:
    c = copy.deepcopy(base)
    inp = c["inputs"]
    ch = inp["chain"]
    u13 = ch["names"][B1]["updates"][-1]
    assert u13["confirmed_height"] == 749600
    bh = sl.sha256(f"audit-s3-h08:blk{h13}".encode()).hex()
    ch["blocks"][bh] = h13
    for o in (u13, ch["txs"][u13["txid"]]):
        o["confirmed_height"] = h13
        o["block_hash"] = bh
    if abort_recovery:   # registrar-funded target FIRSTUPDATE -> aborted_rec_invalid at maturity
        ch["names"][REC]["updates"][0]["firstupdate_self_funded"] = False
    for k in ("expect_active_name", "expect_rebind_outcome", "expect_recovery_burned"):
        inp.pop(k, None)
    inp.update(extra)
    return c


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    b1_id = sl.object_id(base["inputs"]["origin_bundle"]["name_binding"])
    ok = True

    def run(tag: str, h13: int, abort: bool, want: tuple, want_superseded: bool, **extra) -> None:
        nonlocal ok
        r = bss.execute_security_case(build(base, h13, abort, **extra))
        sup = bss.execute_security_case(build(base, h13, abort, assert_binding_id=b1_id)) == ("REFUSE", "ORIGIN_BINDING_INVALID")
        print(f"{tag}: verdict={r}  B_1 superseded={sup}")
        ok &= r == want and sup == want_superseded

    run("[defect ] 0x13 at 749650 inside the window, recovery aborts ", 749650, True,
        ("ADMIT_AUTONOMOUS", None), False, expect_active_name=B1, expect_recovery_outcome="aborted_rec_invalid")
    r = bss.execute_security_case(build(base, 749650, True, expect_rebind_outcome="rejected"))
    print(f"          no rebind event recorded at all (expect 'rejected' -> {r})")
    ok &= r == ("REFUSE", "REBIND_OUTCOME_MISMATCH:None")
    run("[defect ] 0x13 at 749650 inside the window, recovery promotes", 749650, False,
        ("ADMIT_AUTONOMOUS", None), True, expect_active_name=REC, expect_recovery_outcome="promoted")
    run("[control] same 0x13 at 749750, after the recovery aborted     ", 749750, True,
        ("REFUSE", "ORIGIN_BINDING_INVALID"), True)
    print("          (B_2 matured at 749894 and awaits Step 3, hence ORIGIN_BINDING_INVALID; B_1 is superseded)")

    if ok:
        print("A consented proposal inside a recovery window is dropped without any normative rule saying so.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
