#!/usr/bin/env python3
"""S3-H09: a caller-supplied `(anchor_height, anchor_time)` / `(at_height, at_time)` pair that no
on-chain anchor or block time supports moves the guardianship evaluation horizon.

Class: II (normative text says the pair is verified; the reference and pinned vectors trust it)
Severity: MEDIUM (needs an integrator that forwards presenter-supplied anchor data to the standalone
          `verify_assent` / `verify_contract_assents` / origin-status APIs; then a durable guardian
          halt is erased and calendar majority can be moved in either direction.  The reference's
          composite paths -- invocation, framework, contract_anchor_txid -- derive the pair from
          verified anchors and are not affected.)

Claim
-----
SPEC-05:58: "For assent freshness also require a block time matching any supplied height/time pair."
SPEC-05 §2.2 (:45) defines h_anchor as the confirmed height of a 0x07 (or grant 0x01/0x02) anchor;
SPEC-04:180 evaluates majority for historical anchored contracts "against their verified historical
`anchor_time`".  The reference only checks the pair against a chain block when `contract_anchor_txid`
is supplied (seallink_verifier.py:11249-11258); otherwise it trusts both numbers and merely requires
the assent's own 0x01/0x02 anchor at <= anchor_height.  Pinned vectors require this (e.g.
d26m-s5-wa-hist-before-exp-admit passes anchor_time 1999989999, later than the tip MTP 1999989490,
with no block_times entry, and expects ADMIT).
PoC 1 (base: shard-02 vector d27-sbug013-hist-guardian-slot-closure-le-hanchor-refuse; no 0x07 anchor
exists; the approving guardian's slot carries a durable SEAL_SPENT closure observed at 750050; the
guardian's assent anchor is moved to 750040):
  [defect ] anchor_height=750049 with an arbitrary anchor_time (later than the tip MTP) -> ADMIT
  [control] live evaluation (no pair)                                                -> GUARDIAN_INACTIVE
  [control] contract_anchor_txid path with a mismatching anchor_time (pinned
            d28-assent-evidence-wrong-time)                                          -> CHAIN_FRAME_INVALID
PoC 2 (base: shard-01 vector d25-fix10-m03b-historical-at-height-derives-at-time-admit-ward with the
chain's MTP at 749200 set to T + 5, i.e. majority reached on chain):
  [control] at_height=749200, at_time omitted (derived from block_times)            -> GUARDIAN_TRANSFER_PENDING
  [defect ] same, caller at_time = T - 1                                             -> ADMIT_WARD (guardians revived)

Spec anchors
  spec/SPEC-05-contracts-and-credentials.md:45 (h_anchor = confirmed 0x07/0x01 height), :58 (block time
  must match any supplied pair), :59 (anchored contracts)
  spec/SPEC-04-origin-and-guardianship.md:180 ("verified historical anchor_time [at_time]")
Code anchors
  tools/seallink_verifier.py:11249-11258 (pair checked against a block only inside the contract_anchor_txid branch)
  tools/seallink_verifier.py:11275-11303 (_check_anchored_assent: only the assent's own 0x01/0x02 at <= anchor_height)
  tools/seallink_verifier.py:7580-7589   (verify_origin_and_status: explicit at_time overrides block_times[at_height]); same at :10881-10889 in verify_ward_approvals

Proposed minimal fix
  Without contract_anchor_txid, require `anchor_time == block_times[anchor_height]` (BIP-113 MTP of a
  confirmed active-chain block <= tip) and bind anchor_height to a presented confirmed anchor (0x07, or
  the maximum assent 0x01/0x02 height); in verify_origin_and_status refuse an explicit at_time that
  differs from block_times[at_height] when that entry exists.  Update the vectors that pass
  unanchored pairs.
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

ID = "S3-H09"
ASSENT_CASE = "d27-sbug013-hist-guardian-slot-closure-le-hanchor-refuse"
WRONG_TIME_CASE = "d28-assent-evidence-wrong-time"
ORIGIN_CASE = "d25-fix10-m03b-historical-at-height-derives-at-time-admit-ward"


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    d2 = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text(encoding="utf-8"))
    c2 = {c["id"]: c for c in d2["cases"] if c["id"] in (ASSENT_CASE, WRONG_TIME_CASE)}
    d1 = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    oc = next(c for c in d1["cases"] if c["id"] == ORIGIN_CASE)
    ok = True

    # ---- PoC 1: guardian halt erased by a caller-chosen anchor height ----
    base = copy.deepcopy(c2[ASSENT_CASE])
    inp = base["inputs"]
    ch = inp["chain"]
    assert inp.get("contract_anchor_txid") is None and inp["anchor_height"] == 750050
    closure = inp["journal"]["initial_entries"][0]["body"]
    assert closure["cause"] == "SEAL_SPENT" and closure["subject"]["subject_kind"] == "guardian_slot"
    assert closure["observed_height"] == 750050
    anc = ch["txs"][inp["assent_anchor_txid"]]
    bh = sl.sha256(b"audit-s3-h09:assent-anchor-750040").hex()
    ch["blocks"][bh] = 750040
    anc["confirmed_height"], anc["block_hash"] = 750040, bh

    live = copy.deepcopy(base)
    live["inputs"].pop("anchor_height")
    live["inputs"].pop("anchor_time")
    r = bss.execute_security_case(live)
    print(f"[control] unanchored contract, live evaluation: {r}")
    ok &= r == ("REFUSE", "GUARDIAN_INACTIVE")

    forged = copy.deepcopy(base)
    forged["inputs"]["anchor_height"] = 750049
    forged["inputs"]["anchor_time"] = ch["tip_median_time_past"] + 3005
    r = bss.execute_security_case(forged)
    print(f"[defect ] caller pair (750049, tip MTP + 3005 s), no anchor tx, no block time: {r}")
    ok &= r == ("ADMIT", None)

    wt = c2[WRONG_TIME_CASE]
    r = bss.execute_security_case(copy.deepcopy(wt))
    print(f"[control] contract_anchor_txid path with a mismatching anchor_time ({WRONG_TIME_CASE}): {r}")
    ok &= r == ("REFUSE", "CHAIN_FRAME_INVALID")

    # ---- PoC 2: calendar majority moved by a caller at_time ----
    T = oc["inputs"]["origin_bundle"]["opened_majority_unix"]
    o_base = copy.deepcopy(oc)
    o_base["inputs"]["chain"]["block_times"]["749200"] = T + 5
    derived = copy.deepcopy(o_base)
    derived["inputs"].pop("at_time", None)
    r = bss.execute_security_case(derived)
    print(f"[control] at_height=749200 with MTP(749200)=T+5, at_time derived: {r}")
    ok &= r == ("REFUSE", "GUARDIAN_TRANSFER_PENDING")
    moved = copy.deepcopy(o_base)
    moved["inputs"]["at_time"] = T - 1
    r = bss.execute_security_case(moved)
    print(f"[defect ] same chain, caller at_time=T-1: {r}")
    ok &= r == ("ADMIT_WARD", None)

    if ok:
        print("Without an anchor transaction the evaluation horizon and clock are whatever the caller passes.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
