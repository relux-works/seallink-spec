#!/usr/bin/env python3
"""G-09 PoC — between a voluntary 0x13's maturity (h_13 + D) and the owner's Step-3 activation there is no
0x10 veto: a 0x0c opened while awaiting_activation == true "permanently bars 0x10 cancellation"
(SPEC-04:257, D26-FIX-10 / H-S3-05) and Step-3 activation itself is gated on pending_rec is None.  A colluding
recovery pair (disposer+arbiter — the very collusion SPEC-04:217/276 relies on the live-owner veto to stop)
only has to get T_rec into a block before the owner's activation (one block race / one censored block) to
seize an autonomous adult's identity.

Chain (autonomous origin, dual_party_delayed, D_rec = D_13 = 144): T_rebind B_1 -> alice-v2 @749600 matures
@749744; court T_rec -> its own self-funded registration @749744 (owner's activation not in that block);
owner activates @749745 and confirms 0x10(H_rec) on alice-v2 @749760; recovery matures @749888.
Code: tools/seallink_verifier.py:7871 (opened_while_awaiting_activation), :8782-8783 (0x10 denied while
awaiting), :9159/:9281 (Step-3 gated on pending_rec is None).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl, rm = U.sl, U.rm
H = U.H


def build(*, act_h: int, trec_h: int, owner_cancel: bool = True) -> dict:
    c = U.case("d11-0x13-phase3-0x10-cancel-assert-b2-refuse")
    inp = c["inputs"]
    inp.pop("assert_binding_id", None)
    ch = inp["chain"]
    ob = inp["origin_bundle"]
    oid = U.origin_id(c)
    upd2 = ch["names"]["id/alice-v2"]["updates"]  # drop the fixture's 0x10 so the rebind matures normally
    for u in [u for u in upd2 if u["confirmed_height"] == 749650]:
        ch["txs"].pop(u["txid"], None)
    ch["names"]["id/alice-v2"]["updates"] = [u for u in upd2 if u["confirmed_height"] != 749650]
    ch["txs"]["574b74c967217223ce81d102ccde88cdc6dc5a6497890f005ade2f0ad783b45c"]["outputs"]["0"].pop("spent_by_txid", None)
    b2 = ob["voluntary_rebind_bindings"][0]
    b2_id = sl.object_id(b2)
    k2 = b2["owner_policy"]
    rm.sync_chain_tip(ch, 749950)
    v2 = ch["names"]["id/alice-v2"]["updates"]
    v2.append(U.mk_upd("id/alice-v2", k2, U.value_origin(oid), txid=U.h32("G09-step3"), height=act_h, prev=v2[-1]))
    kc = U.key_pol("G09-court-key")
    nmc = "id/court-seize"
    fuc = U.mk_fu(nmc, kc, U.value_origin(oid), txid=U.h32("G09-court-fu"), height=749700)
    U.add_name(ch, nmc, [fuc])
    regc = {"txid": fuc["txid"], "vout": 0}
    b3 = U.rec_binding(c, name=nmc, reg=regc, owner_pol=kc, seq=3, supersedes=b2_id, next_vout=0)
    ob["recovery_bindings"] = [b3]
    rs = ob["origin"]["payload"]["name_recovery"]["recovery_seal"]
    U.add_trec(ch, spend={"txid": rs["txid"], "vout": rs["vout"]}, seal_pol=rs["script_policy"], txid=U.h32("G09-court-trec"),
               height=trec_h, cid=sl.object_id(b3), target_reg=regc)
    if owner_cancel:
        v2.append(U.mk_upd("id/alice-v2", k2, U.value_origin(oid), txid=U.h32("G09-adult-0x10"), height=749760, prev=v2[-1],
                           opreturn_hex=U.frame_0x10(sl.object_id(b3))))
    return U.renorm(c)


def main() -> None:
    r = H.Result("G-09")
    c = build(act_h=749745, trec_h=749744)
    st, err = U.origin_state(c)
    r.check("rogue T_rec at maturity block, owner activates 1 block later and vetoes -> verdict", U.run(c), ("ADMIT_AUTONOMOUS", None))
    r.check("identity seized by the recovery pair despite the adult's 0x10", (err, st and st["binding"]["name"]), (None, "id/court-seize"))
    r.check("recovery outcome", st and st["recovery_events"][-1]["outcome"], "promoted")
    c2 = build(act_h=749746, trec_h=749745)
    st2, err2 = U.origin_state(c2)
    r.check("gap need not be the maturity block (T_rec @h+1, activation @h+2)", (err2, st2 and st2["binding"]["name"]), (None, "id/court-seize"))
    n1 = build(act_h=749744, trec_h=749744)
    stn, errn = U.origin_state(n1)
    r.check("control: activation in the maturity block (Phase 2b before Phase 4) -> adult's 0x10 cancels",
            (errn, stn and stn["binding"]["name"], stn and stn["recovery_events"][-1]["outcome"]), (None, "id/alice-v2", "cancelled_restored"))
    n2 = build(act_h=749744, trec_h=749744, owner_cancel=False)
    st3, err3 = U.origin_state(n2)
    r.check("control: no 0x10 -> court target promoted (the veto is the only defence)", (err3, st3 and st3["binding"]["name"]), (None, "id/court-seize"))
    r.finish("CLASS I MEDIUM CONFIRMED")


if __name__ == "__main__":
    main()
