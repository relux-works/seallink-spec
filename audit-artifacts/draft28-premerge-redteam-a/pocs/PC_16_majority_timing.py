#!/usr/bin/env python3
"""PC-16 (= S3-H03): calendar-majority Path-2 timing -- `block_times[h_promo] >= T` (SPEC-04 §4)
versus `block_times[h_rec] >= T` (SPEC-04 §5.1, D28-FORK-4).

Class: II (two normative texts contradict; the reference follows §5.1 and is safe)
Severity: HIGH as a clean-room divergence (a §4-literal implementation hands adult
          autonomy to a childhood recovery target, and no conformance vector pins the
          boundary); LOW for the reference itself.

Claim
-----
SPEC-04:179 (§4, "Adult privacy after sticky State 4"): "For calendar-majority `T`
emancipation via `0x0c` without `capacity/1`, verifiers check `block_times[h_promo] >= T`
once against historical block `MTP` at `h_promo`".
SPEC-04:195 (§5.1, State 4, Path 2, D28-FORK-4): "... OR BIP-113 `block_times[h_rec] >= T`
(... a childhood `0x0c` confirmed before the trigger, even if it matures at or after the
trigger, MUST NEVER auto-emancipate when `T` arrives and MUST remain
`GUARDIAN_TRANSFER_PENDING`)".

Input that separates the texts: MTP(h_rec) < T <= MTP(h_promo).  The PoC takes the pinned
vector `d10-h5-post-majority-0x0c-handover-admits-autonomous` (h_rec = 749600 with
MTP == T, h_promo = 749744, subject self-update at 749602) and moves MTP(h_rec) to T - 1.
  * §4 predicate  (block_times[h_promo] >= T): TRUE  -> literal reading emancipates
  * §5.1 predicate (block_times[h_rec]  >= T): FALSE -> GUARDIAN_TRANSFER_PENDING
  * reference verdict: REFUSE GUARDIAN_TRANSFER_PENDING (follows §5.1)
Control: MTP(h_rec) == T -> both predicates TRUE -> reference ADMIT_AUTONOMOUS with
emancipated_by_majority == True (same automaton path, only one timestamp differs).

Auditor note (not executed here because it needs a code mutation): a scratch copy of the
verifier whose `rec_bt` used `block_times[h_promo]` whenever it is >= T produced zero
verdict differences over all 602 shard-01 `origin_status` cases, the 192 majority-bearing
cases of shards 02/03 and the 10 matrix cases, i.e. a §4-literal implementation passes
the whole corpus while granting autonomy to a custodian-chosen childhood recovery target.

Spec anchors
  spec/SPEC-04-origin-and-guardianship.md:179  (§4: block_times[h_promo] >= T)
  spec/SPEC-04-origin-and-guardianship.md:195  (§5.1: block_times[h_rec] >= T, D28-FORK-4)
Code anchors
  tools/seallink_verifier.py:8692-8696  (_promote_pending_rec: rec_bt = _block_time_at(h_r); post_trigger)
  tools/seallink_verifier.py:8715-8716  (last_recovery_confirmed_time = rec_bt)
  tools/seallink_verifier.py:7108-7114  (_check_emancipation_handover: maj_ok uses last_recovery_confirmed_time)

Proposed minimal fix
  Replace the SPEC-04:179 sentence by the §5.1 rule ("check `block_times[h_rec] >= T`;
  h_promo only delays the effect") and add a pinned vector with MTP(h_rec) = T - 1 and
  MTP(h_promo) >= T expecting GUARDIAN_TRANSFER_PENDING.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402

ID = "PC-16"
CASE_ID = "d10-h5-post-majority-0x0c-handover-admits-autonomous"
H_REC = 749600
H_PROMO = 749744


def set_rec_time(case: dict, t: int) -> None:
    ch = case["inputs"]["chain"]
    ch["block_times"][str(H_REC)] = t
    for tx in ch["txs"].values():
        if tx.get("confirmed_height") == H_REC:
            tx["block_time"] = t
    for rec in ch["names"].values():
        for u in rec["updates"]:
            if u.get("confirmed_height") == H_REC:
                u["block_time"] = t


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    T = base["inputs"]["origin_bundle"]["opened_majority_unix"]
    ok = True

    # Sanity: recovery spends the recovery seal at H_REC and matures at H_PROMO (delay 144).
    op = base["inputs"]["origin_bundle"]["origin"]["payload"]
    assert op["name_recovery"]["delay_blocks"] == H_PROMO - H_REC

    def run(rec_time: int) -> tuple:
        c = copy.deepcopy(base)
        set_rec_time(c, rec_time)
        c["inputs"]["expect_emancipated_by_majority"] = True
        bt = c["inputs"]["chain"]["block_times"]
        sec4 = bt[str(H_PROMO)] >= T
        sec51 = bt[str(H_REC)] >= T
        return bss.execute_security_case(c), sec4, sec51

    # Defect input: MTP(h_rec) = T - 1 < T <= MTP(h_promo)
    (v1, sec4_1, sec51_1) = run(T - 1)
    print(f"[defect ] MTP(h_rec)=T-1: SPEC-04:179 predicate={sec4_1}  SPEC-04:195 predicate={sec51_1}  reference={v1}")
    ok &= sec4_1 is True and sec51_1 is False
    ok &= v1 == ("REFUSE", "GUARDIAN_TRANSFER_PENDING")

    # Control: MTP(h_rec) = T (both texts agree)
    (v0, sec4_0, sec51_0) = run(T)
    print(f"[control] MTP(h_rec)=T  : SPEC-04:179 predicate={sec4_0}  SPEC-04:195 predicate={sec51_0}  reference={v0}")
    ok &= sec4_0 is True and sec51_0 is True
    ok &= v0 == ("ADMIT_AUTONOMOUS", None)

    if ok:
        print("The two normative texts disagree on the defect input; the reference applies the h_rec rule.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
