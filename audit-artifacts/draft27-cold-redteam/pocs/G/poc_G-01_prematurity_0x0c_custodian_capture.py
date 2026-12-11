#!/usr/bin/env python3
"""G-01 PoC — a custodian-change 0x0c opened BEFORE the emancipation trigger and maturing
after it hands sticky State 4 (adult autonomy) to the custodians' own key.

Attacker: the ward's custodians C (holders of B_1's owner keys / guardians).  They
(1) register a fresh, self-funded name B_c under a NEW key K_c (link.origin = origin_id),
(2) ask the court (disposer+arbiter, acting honestly) for an ordinary pre-majority
    custodian change (childhood 0x0c) to B_c, timed so the delay window straddles the
    trigger (calendar majority T, or the capacity/1 anchor height),
(3) self-update B_c once under K_c (u_self "MAY occur before h_promo").
Nothing else is needed.  The court's T_rec is confirmed while the subject is still a
minor (MTP(h_rec) < T), yet the reference treats its maturity as Path-2 emancipation.
State 4 is sticky, and K_c now holds the adult's 0x10 veto, so the court's corrective
0x0c to the real subject's registration is cancelled by C.

Spec anchors: SPEC-04:193 (Path 2 timing is ONLY "h_rec + delay_blocks >= h_capacity_anchor"
OR "block_times[h_rec + delay_blocks] >= T"; u_self MAY precede h_promo), SPEC-04:195
(State 4 is meant to stop custodians impersonating the adult), SPEC-04:217/262 (a State-4
adult may 0x10-cancel later 0x0c's).  Code: tools/seallink_verifier.py:8325-8330 (maturity
block time alone sets maj_reached), :8330-8351 (pre-trigger key capture only for childhood
promotions), :6742-6789 (Path-2 accepts any target FIRSTUPDATE key disjoint from B_1/intended
keys), :8102 (lockout skipped once h_emancipated < h_cancel).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl = U.sl
H = U.H
T = 2000000000  # opened majority_unix of the published fixture origin


def _rebuild_target(base_id: str, old_target: str, *, kc_pol: dict, h_promo_bt: int | None,
                    drop_b1_handover: bool = True) -> tuple[dict, dict]:
    """Take a published Path-2 fixture and make its 0x0c target a custodian-created registration B_c under K_c."""
    c = U.case(base_id)
    inp = c["inputs"]
    ch = inp["chain"]
    ob = inp["origin_bundle"]
    oid = U.origin_id(c)
    b1_id = ob["recovery_bindings"][0]["supersedes_binding_id"]
    for u in ch["names"][old_target]["updates"]:
        ch["txs"].pop(u["txid"], None)
    del ch["names"][old_target]
    if drop_b1_handover:  # custodians obviously do not hand B_1 to anybody
        b1 = ch["names"]["id/child-leo"]["updates"]
        for u in [u for u in b1 if u["confirmed_height"] == 749744]:
            ch["txs"].pop(u["txid"], None)
        ch["names"]["id/child-leo"]["updates"] = [u for u in b1 if u["confirmed_height"] != 749744]
    nm = "id/child-leo-custody"
    fu = U.mk_fu(nm, kc_pol, U.value_origin(oid), txid=U.h32(f"G01-{base_id}-Bc-fu"), height=749590, block_time=T - 90000)
    us = U.mk_upd(nm, kc_pol, U.value_origin(oid), txid=U.h32(f"G01-{base_id}-Bc-uself"), height=749595, prev=fu, block_time=T - 89000)
    U.add_name(ch, nm, [fu, us])
    reg = {"txid": fu["txid"], "vout": 0}
    b2 = U.rec_binding(c, name=nm, reg=reg, owner_pol=kc_pol, seq=2, supersedes=b1_id, next_vout=0)
    cid = sl.object_id(b2)
    ob["recovery_bindings"] = [b2]
    trec = [t for t in U.find_tx_with_frame(ch, "0c") if ch["txs"][t]["confirmed_height"] == 749600][0]
    for o in ch["txs"][trec]["outputs"].values():
        if o["script_pubkey_hex"].startswith("6a"):
            o["script_pubkey_hex"] = U.frame_0x0c(cid, reg)
            o["value_sat"] = 0
    ch["txs"][trec]["block_time"] = T - 86000  # court acts ~1 day BEFORE majority (MTP(h_rec) < T)
    bts = {"749600": T - 86000}
    if h_promo_bt is not None:
        bts["749744"] = h_promo_bt
    ch["block_times"] = bts
    return c, {"nm": nm, "reg": reg, "cid": cid, "b2": b2, "trec": trec, "oid": oid, "b2_id": cid}


def _add_corrective_recovery(c: dict, ctx: dict, *, with_custodian_veto: bool) -> dict:
    """Court notices the capture and re-binds origin_id to the REAL adult's fresh registration (post-T)."""
    ch = c["inputs"]["chain"]
    oid = ctx["oid"]
    k_subj = U.key_pol("G01-real-adult-subject-key")
    nm_s = "id/leo-adult"
    fu_s = U.mk_fu(nm_s, k_subj, U.value_origin(oid), txid=U.h32("G01-subject-fu"), height=749790, block_time=T + 2000)
    us_s = U.mk_upd(nm_s, k_subj, U.value_origin(oid), txid=U.h32("G01-subject-uself"), height=749795, prev=fu_s, block_time=T + 2100)
    U.add_name(ch, nm_s, [fu_s, us_s])
    reg_s = {"txid": fu_s["txid"], "vout": 0}
    b3 = U.rec_binding(c, name=nm_s, reg=reg_s, owner_pol=k_subj, seq=3, supersedes=ctx["b2_id"], next_vout=0)
    cid3 = sl.object_id(b3)
    c["inputs"]["origin_bundle"]["recovery_bindings"].append(b3)
    U.add_trec(ch, spend={"txid": ctx["trec"], "vout": 0}, seal_pol=U.rec_seal_pol(c), txid=U.h32("G01-court-corrective-trec"),
               height=749800, cid=cid3, target_reg=reg_s, block_time=T + 2500)
    if with_custodian_veto:
        bc = ch["names"][ctx["nm"]]["updates"]
        veto = U.mk_upd(ctx["nm"], bc[-1]["owner_policy"], U.value_origin(oid), txid=U.h32("G01-custodian-0x10"),
                        height=749810, prev=bc[-1], block_time=T + 3000, opreturn_hex=U.frame_0x10(cid3))
        bc.append(veto)
    ctx.update(k_subj=k_subj, nm_s=nm_s, cid3=cid3)
    return c


def main() -> None:
    r = H.Result("G-01")
    k_c = U.key_pol("G01-custodians-fresh-Kc1")

    # ---- P1: majority variant (calendar T) -------------------------------------------------
    c1, ctx1 = _rebuild_target("d10-h5-post-majority-0x0c-handover-admits-autonomous", "id/child-leo-rec",
                               kc_pol=k_c, h_promo_bt=T + 300)
    U.renorm(c1)
    ch1 = c1["inputs"]["chain"]
    r.note(f"T_rec block_time={ch1['txs'][ctx1['trec']]['block_time']} (< T={T}); B_c FIRSTUPDATE bt="
           f"{ch1['names'][ctx1['nm']]['updates'][0]['block_time']}; maturity bt={ch1['block_times']['749744']}")
    r.check("P1 custodian-targeted pre-majority 0x0c -> verdict", U.run(c1), ("ADMIT_AUTONOMOUS", None))
    st1, err1 = U.origin_state(c1)
    r.check("P1 active binding is the custodians' B_c", (err1, st1 and st1["binding"]["name"]), (None, ctx1["nm"]))
    r.check("P1 effective adult owner_policy == custodians' K_c", st1 and st1["effective_binding"]["owner_policy"], k_c)
    r.check("P1 emancipated_by_majority", st1 and st1.get("emancipated_by_majority"), True)

    # ---- P2: the court tries to correct it; custodian key (now 'the adult') vetoes ------------
    c2, ctx2 = _rebuild_target("d10-h5-post-majority-0x0c-handover-admits-autonomous", "id/child-leo-rec",
                               kc_pol=k_c, h_promo_bt=T + 300)
    _add_corrective_recovery(c2, ctx2, with_custodian_veto=True)
    U.renorm(c2)
    st2, err2 = U.origin_state(c2)
    r.check("P2 corrective court 0x0c to the real adult's registration -> verdict", U.run(c2), ("ADMIT_AUTONOMOUS", None))
    r.check("P2 custodians keep the identity (active name)", (err2, st2 and st2["binding"]["name"]), (None, ctx2["nm"]))
    r.check("P2 last recovery outcome", st2 and st2["recovery_events"][-1]["outcome"], "cancelled_restored")

    # ---- N1 (negative control): same chain but maturity strictly before T => childhood => no State 4
    n1, _ = _rebuild_target("d10-h5-post-majority-0x0c-handover-admits-autonomous", "id/child-leo-rec",
                            kc_pol=k_c, h_promo_bt=T - 1)
    U.renorm(n1)
    r.check("N1 control: same 0x0c promoted at MTP T-1 (childhood) -> verdict", U.run(n1), ("REFUSE", "GUARDIAN_TRANSFER_PENDING"))

    # ---- N2 (negative control): without the custodians' 0x10, the court's correction would succeed
    n2, ctxn2 = _rebuild_target("d10-h5-post-majority-0x0c-handover-admits-autonomous", "id/child-leo-rec",
                                kc_pol=k_c, h_promo_bt=T + 300)
    _add_corrective_recovery(n2, ctxn2, with_custodian_veto=False)
    U.renorm(n2)
    stn2, errn2 = U.origin_state(n2)
    r.check("N2 control: no custodian 0x10 -> corrective 0x0c promotes the real adult",
            (errn2, stn2 and stn2["binding"]["name"]), (None, "id/leo-adult"))

    # ---- N3 (negative control): only defence is key re-use detection (custodian re-uses a B_1 key)
    b1_pk = c1["inputs"]["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]["pks"][2]
    n3, _ = _rebuild_target("d10-h5-post-majority-0x0c-handover-admits-autonomous", "id/child-leo-rec",
                            kc_pol={"kind": "key", "pk": b1_pk}, h_promo_bt=T + 300)
    U.renorm(n3)
    r.check("N3 control: custodian re-using a B_1 key is caught", U.run(n3), ("REFUSE", "GUARDIAN_TRANSFER_PENDING"))

    # ---- P3: capacity/1 variant: capacity authority names K_subj at h_cap, but a custodian-change
    #          0x0c opened BEFORE h_cap and maturing at h_cap emancipates the custodians' K_c instead
    c3, ctx3 = _rebuild_target("d9-m5-capacity-followed-by-0x0c-k1-to-k2-recovery-autonomous", "id/child-leo-recovered",
                               kc_pol=k_c, h_promo_bt=None, drop_b1_handover=False)
    # restore original (pre-T) block time regime of this fixture: majority never reached; only capacity/1 matters
    c3["inputs"]["chain"]["txs"][ctx3["trec"]]["block_time"] = 1795219495
    c3["inputs"]["chain"]["block_times"] = {}
    for u in c3["inputs"]["chain"]["names"][ctx3["nm"]]["updates"]:
        u["block_time"] = 1795219485 + (u["confirmed_height"] - 749590)
    U.renorm(c3)
    cap = c3["inputs"]["origin_bundle"]["capacity_record"]["payload"]
    st3, err3 = U.origin_state(c3)
    r.note(f"capacity/1 subject_new_owner_policy={cap['subject_new_owner_policy']['pk'][:16]}..; custodians K_c={k_c['pk'][:16]}..")
    r.check("P3 capacity variant -> verdict", U.run(c3), ("ADMIT_AUTONOMOUS", None))
    r.check("P3 adult owner is custodians' K_c, not capacity/1's subject key",
            st3 and st3["effective_binding"]["owner_policy"], k_c)
    # N4 control: published vector where h_promo < h_cap stays pending
    r.check("N4 control (published d9-m5-capacity-prior-0x0c-before-cap-height-stays-pending)",
            U.run(U.case("d9-m5-capacity-prior-0x0c-before-cap-height-stays-pending")), ("REFUSE", "GUARDIAN_TRANSFER_PENDING"))
    # The conformance suite pins this behaviour as correct (same timeline, neutral key labels):
    r.check("pinned vector d10-h5-post-majority-0x0c-handover-admits-autonomous (T_rec bt<T)",
            U.run(U.case("d10-h5-post-majority-0x0c-handover-admits-autonomous")), ("ADMIT_AUTONOMOUS", None))
    r.finish("CLASS I HIGH CONFIRMED")


if __name__ == "__main__":
    main()
