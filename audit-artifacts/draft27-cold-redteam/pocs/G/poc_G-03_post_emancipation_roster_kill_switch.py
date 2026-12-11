#!/usr/bin/env python3
"""G-03 PoC (Class II, with a narrow reachable reference residual) — former guardianship institutions
(disposer+arbiter, who keep the roster_seal key for life) spend roster_seal AFTER the subject reached
sticky State 4, committing a 0x0f to a seallink-guardian-roster/1 record they never publish.

* reference, main path: verify_origin_and_status returns the autonomous state BEFORE walking roster/slot
  spines (tools/seallink_verifier.py:9617-9618), so the adult is unaffected (Path-1 and Path-2 adults).
* spec-literal clean-room: SPEC-04:186 "A verifier evaluating ANY action for an origin-certified actor walks
  origin/1, status_seal, roster_seal, binding_seal, and active slot seals"; SPEC-04:161 "a spent roster_seal
  ... with no roster/1 presented" -> ORIGIN_STATUS_INCOMPLETE; nothing exempts State 4 (SPEC-04:193 only says
  "guardianship slots permanently closed").  The reference's own roster walker, reached for an autonomous
  origin through collect_historical_guardians=True, shows exactly that outcome -> permanent
  ORIGIN_STATUS_INCOMPLETE for the adult, which no 0x0c / 0x13 can repair (origin-level spine).
* residual in the reference: that same full walk is what contract neutrality runs
  (_check_neutral_policy_disjoint_from_parties -> verify_origin_and_status(..., at_height=h_formation,
  collect_historical_guardians=True), :17737), so arbiter/moderated contracts naming the adult by
  ward_origin_id with h_formation >= the kill spend (e.g. unanchored contracts, h_formation = tip,
  :17616-17621) are refused ORIGIN_STATUS_INCOMPLETE by the reference itself.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl, sv, rm = U.sl, U.sv, U.rm
H = U.H


def roster_kill(c: dict, h: int, tag: str, *, with_frame: bool = True) -> dict:
    """disposer+arbiter co-spend roster_seal; optional 0x0f frame to a roster record that is never released."""
    ch = c["inputs"]["chain"]
    gp = c["inputs"]["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    rs = gp["roster_seal"]
    pol = rs["script_policy"]
    txid = U.h32(f"G03-{tag}-roster-kill")
    ch["txs"][rs["txid"]]["outputs"][str(rs["vout"])]["spent_by_txid"] = txid
    outs = {"0": {"script_pubkey_hex": U.spk_hex(pol), "value_sat": 5000}}
    if with_frame:
        outs["1"] = {"script_pubkey_hex": sl.encode_opreturn(0x0F, U.h32(f"G03-{tag}-withheld-roster")).hex(), "value_sat": 0}
    ch["txs"][txid] = {"confirmed_height": h, "inputs": [rm.make_policy_input(rs["txid"], rs["vout"], pol)], "outputs": outs}
    return U.renorm(c)


def full_walk(c: dict, at_height=None):
    """Reference roster/slot walker for the same origin (the path a SPEC-04:186-literal verifier always takes)."""
    inp = c["inputs"]
    v = U.make_verifier(inp)
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]), at_height=at_height,
                                         collect_historical_guardians=True)
    return err, (st or {}).get("capacity")


def neutrality(c: dict, h_formation: int):
    """Exact reference neutrality call for a contract naming the emancipated adult by ward_origin_id."""
    inp = c["inputs"]
    v = U.make_verifier(inp)
    oid = U.origin_id(c)
    contract = {"parties": [{"party_id": "adult", "ward_origin_id": oid, "signing_policy": {"m": 1, "pks": [U.kp("G03-adult-sig")["xonly"]]}}]}
    mod = {"m": 1, "pks": [U.kp("G03-moderator")["xonly"]]}
    return v._check_neutral_policy_disjoint_from_parties(contract, mod, sv.ChainView(inp["chain"]),
                                                       origin_bundle=inp["origin_bundle"], anchor_height=h_formation)


def main() -> None:
    r = H.Result("G-03")
    for cid, label in [("d10-h5-post-majority-0x0c-handover-admits-autonomous", "Path-2 adult"),
                       ("emancipation-handover-completed-admits-autonomous", "Path-1 adult")]:
        base = U.case(cid)
        tip = base["inputs"]["chain"]["tip_height"]
        h_kill = tip - 10
        r.check(f"{label}: baseline", U.run(base), ("ADMIT_AUTONOMOUS", None))
        r.check(f"{label}: control full walk WITHOUT kill spend", full_walk(base), (None, "autonomous"))
        for wf in (True, False):
            ck = roster_kill(copy.deepcopy(base), h_kill, f"{label}-{wf}", with_frame=wf)
            r.check(f"{label}: roster_seal killed post-emancipation (0x0f frame={wf}) -> reference main path", U.run(ck), ("ADMIT_AUTONOMOUS", None))
            r.check(f"{label}: SPEC-04:186/161-literal walk of the same chain (reference walker)", full_walk(ck), ("ORIGIN_STATUS_INCOMPLETE", None))
        ck = roster_kill(copy.deepcopy(base), h_kill, f"{label}-neutral")
        r.check(f"{label}: residual reference path - neutrality at h_formation=tip (after kill)", neutrality(ck, tip), "ORIGIN_STATUS_INCOMPLETE")
        r.check(f"{label}: neutrality control at h_formation < kill height", neutrality(ck, h_kill - 1), None)
    r.finish("CLASS II MEDIUM CONFIRMED")


if __name__ == "__main__":
    main()
