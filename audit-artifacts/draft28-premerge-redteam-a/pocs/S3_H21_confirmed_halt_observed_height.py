#!/usr/bin/env python3
"""S3-H21: SPEC-04 defines `observed_height` only for a mempool halt; for a confirmed halt the
reference records the observer's tip, and that unspecified choice decides historical verdicts after
the halt is reorged out.

Class: II (specification gap; implementation-defined value changes historical admission)
Severity: LOW (needs a reorg that removes a confirmed guardian halt plus a historical evaluation at a
          height between the halt's confirmation and the observer's tip)

Claim
-----
SPEC-04:130: "Record a mempool halt at `observed_height = tip_height + 1`.  A historical cutoff
includes a durable halt with `observed_height <= limit_h` ..."; the same paragraph requires a durable
closure "strictly BEFORE advancing `cur` to `vacant` on confirmed ... spends" but never says which
observed_height a *confirmed* halt gets.  SPEC-04 §3.3 (:106) / SPEC-05:45 then scope historical evaluation
to closures with `observed_height <= h_anchor`.  The reference writes `chain.tip_height` (the
observation tip), not the confirmation height.
PoC (base: shard-01 vector d28-shallow-resignation-vacant, guardian slot 1 resigned by a clean halt
confirmed at 750095, tip 750100; operator_min_depth = 1 so the halt is final):
  [fact   ] live evaluation persists the slot closure with observed_height = 750100 (tip), not 750095
  after a reorg that drops the halt (slot outpoint unspent again), historical at_height = 750097:
  [defect ] journal as written by the reference (750100)        -> slot 1 `active`  (guardian usable)
  [defect ] same journal with the confirmation-height convention -> slot 1 `halted` (guardian refused)
  [control] live evaluation after the reorg, either journal      -> slot 1 `halted`

Spec anchors
  spec/SPEC-04-origin-and-guardianship.md:130 (observed_height defined for mempool halts only),
  :106 (historical cutoff uses observed_height <= limit_h)
  spec/SPEC-05-contracts-and-credentials.md:45 (closures scoped to observed_height <= h_anchor)
Code anchors
  tools/seallink_verifier.py:10500-10508 (confirmed clean halt -> observed_height = tip_height + int(h is None))
  tools/seallink_verifier.py:10464-10467 (historical cutoff applies a closure only when observed_height <= limit_h)

Proposed minimal fix
  Specify observed_height for confirmed halts (the confirmation height of the spend is the natural
  choice and is reorg-stable for the same chain), implement it, and pin a vector.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402,F401
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402

ID = "S3-H21"
CASE_ID = "d28-shallow-resignation-vacant"
H_HALT = 750095


def verifier(inp: dict) -> sv.Tier1Verifier:
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=inp["chain"]["genesis"], operator_min_depth=1,
                            trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"],
                            enforce_schemas=True, require_jsonschema=True)


def slot1(inp: dict, journal_dict: dict, at_height: int | None = None):
    v = verifier(inp)
    j = sv.FencedJournal.from_dict(journal_dict, default_chain_scope=(v.pinned_network, v.pinned_genesis),
                                   enabled_modules=v.enabled_modules)
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]), journal=j, at_height=at_height)
    return (("REFUSE:" + err) if err else st["slots"][1]["state"]), j


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    inp = copy.deepcopy(base["inputs"])
    ch = inp["chain"]
    tip = ch["tip_height"]
    ok = True

    # 1. live evaluation: confirmed final halt -> vacant, closure persisted
    state, j = slot1(inp, {"journal_id": "11" * 32, "closures": {}})
    items = [(k, c) for k, c in j.closures.items() if k.startswith("guardian_slot:")]
    assert len(items) == 1
    key, cl = items[0]
    act_txid, act_vout = key.split(":")[2], int(key.split(":")[3])
    halt_txid = ch["txs"][act_txid]["outputs"][str(act_vout)]["spent_by_txid"]
    assert ch["txs"][halt_txid]["confirmed_height"] == H_HALT
    print(f"[fact   ] live: slot1={state}; closure observed_height={cl.get('observed_height')} (halt confirmed at {H_HALT}, tip {tip})")
    ok &= state == "vacant" and cl.get("observed_height") == tip and tip != H_HALT

    # 2. reorg drops the halt
    reorg = copy.deepcopy(inp)
    reorg["chain"]["txs"].pop(halt_txid)
    reorg["chain"]["txs"][act_txid]["outputs"][str(act_vout)].pop("spent_by_txid")
    ref_journal = {"journal_id": "22" * 32, "closures": {key: copy.deepcopy(cl)}}
    alt_cl = copy.deepcopy(cl)
    alt_cl["observed_height"] = H_HALT
    alt_journal = {"journal_id": "33" * 32, "closures": {key: alt_cl}}

    h_q = H_HALT + 2
    s_ref, _ = slot1(reorg, ref_journal, at_height=h_q)
    s_alt, _ = slot1(reorg, alt_journal, at_height=h_q)
    print(f"[defect ] after reorg, at_height={h_q}: reference journal (obs={tip}) -> slot1={s_ref}; "
          f"confirmation-height journal (obs={H_HALT}) -> slot1={s_alt}")
    ok &= s_ref == "active" and s_alt == "halted"

    l_ref, _ = slot1(reorg, ref_journal)
    l_alt, _ = slot1(reorg, alt_journal)
    print(f"[control] after reorg, live: reference journal -> slot1={l_ref}; confirmation-height journal -> slot1={l_alt}")
    ok &= l_ref == l_alt == "halted"

    if ok:
        print("The historical guardian state between the halt and the observer's tip depends on an unspecified observed_height.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
