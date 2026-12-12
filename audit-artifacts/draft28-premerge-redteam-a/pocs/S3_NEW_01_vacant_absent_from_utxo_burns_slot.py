#!/usr/bin/env python3
"""S3-NEW-01 (white-box, not in Phase 1): a vacant / initial_vacant slot whose UTXO is reported
`absent_from_utxo` (spent by an unknown transaction) is silently marked `contested_burned`, while the
same fact expressed as `spent_by_txid` of a missing transaction fails closed ORIGIN_STATUS_INCOMPLETE.

Class: II (reference deviates from SPEC-04:130/:132 "never silenced as contested_burned"; unpinned)
Severity: LOW (refusal/verdict determinism: the deviation is more permissive than the spec -- the
          ward keeps operating on its other slots -- but never grants authority to the affected slot;
          observers with different spend indexes (e.g. the cold observer's bounded scan) disagree on
          whether a legitimately appointed successor exists)

Claim
-----
SPEC-04:130: "An unconfirmed, missing, or missing-`blocks[block_hash]` `vacant_utxo` (on
`initial_vacant` or `vacant` slots) -- as well as any spending transaction missing from `chain.txs`
... -- MUST fail closed **`ORIGIN_STATUS_INCOMPLETE`** (never silenced as `contested_burned`,
`D20-FIX-32`, `D21-FIX-22`)".  SPEC-02:68 lets an observer emit `absent_from_utxo` when it cannot
identify the spender.  The reference treats the two representations of "spent by an unknown
transaction" differently (tools/seallink_verifier.py:10148-10156; same at :10389-10392 for
`pending_delay`).
PoC (base: pinned vector d7-6a-branch-key-spec-native-p2wsh-2of3-admit, slot 1 active, slot 2
initial_vacant):
  [defect ] slot 2 vacant_utxo `absent_from_utxo: true`               -> slot 2 contested_burned, ADMIT_WARD
  [control] slot 2 vacant_utxo `spent_by_txid` = tx absent from chain -> ORIGIN_STATUS_INCOMPLETE (as specified)
  [control] unmodified vector                                          -> slot 2 initial_vacant, ADMIT_WARD

Spec anchors
  spec/SPEC-04-origin-and-guardianship.md:130, :132 ("never contested_burned"), table :142/:144/:147
  ("confirmed on-chain structural spend" -> contested_burned)
  spec/SPEC-02-ledger-and-names.md:68 (absent_from_utxo emitted on scan misses)
Code anchors
  tools/seallink_verifier.py:10148-10156 (vacant/initial_vacant: absent_from_utxo -> contested_burned;
  spent_by_txid of a missing tx -> _incomplete)
  tools/seallink_verifier.py:10389-10392 (pending_delay: absent_from_utxo -> contested_burned)

Proposed minimal fix
  Map `absent_from_utxo` on initial_vacant / vacant / pending_delay outpoints to `_incomplete`
  (ORIGIN_STATUS_INCOMPLETE) like a missing spending transaction, or amend SPEC-04:130 to allow the
  slot-local outcome; pin one vector either way.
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

ID = "S3-NEW-01"
CASE_ID = "d7-6a-branch-key-spec-native-p2wsh-2of3-admit"


def run(case: dict, **expect) -> tuple:
    c = copy.deepcopy(case)
    c["inputs"].pop("expect_slot_states", None)
    c["inputs"].update(expect)
    return bss.execute_security_case(c)


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    gp = base["inputs"]["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac = next(s for s in gp["slots"] if s["slot"] == 2)["vacant_utxo"]
    ok = True

    r = run(base, expect_slot_states={"1": "active", "2": "initial_vacant"})
    print(f"[control] unmodified vector: {r}")
    ok &= r == ("ADMIT_WARD", None)

    absent = copy.deepcopy(base)
    absent["inputs"]["chain"]["txs"][vac["txid"]]["outputs"][str(vac["vout"])]["absent_from_utxo"] = True
    r = run(absent, expect_slot_states={"1": "active", "2": "contested_burned"})
    print(f"[defect ] slot 2 vacant_utxo absent_from_utxo (spender unknown): {r}  -> slot 2 contested_burned")
    ok &= r == ("ADMIT_WARD", None)

    missing = copy.deepcopy(base)
    missing["inputs"]["chain"]["txs"][vac["txid"]]["outputs"][str(vac["vout"])]["spent_by_txid"] = \
        sl.sha256(b"audit-s3-new01:unknown-spender").hex()
    r = run(missing)
    print(f"[control] slot 2 vacant_utxo spent by a tx missing from chain.txs: {r}")
    ok &= r == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")

    if ok:
        print("Two encodings of 'spent by an unknown transaction' give ADMIT_WARD vs ORIGIN_STATUS_INCOMPLETE.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
