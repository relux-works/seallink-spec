#!/usr/bin/env python3
"""G-06 PoC (Class II) — SPEC-04:193 rule (3) exempts Path-2 (court 0x0c) emancipation from failing closed on
an unspent pre-trigger P2WSH ONLY "on superseded B_1".  After a childhood 0x0c moved the ward to B_c (new
custodians N), hostile N lock B_c into a never-spent burn P2WSH P_x before majority.  At majority the court
runs Path-2 (B_c -> subject's B_rec) + u_self.

* reference: the unknown-P2WSH latch is global and only gates Path 1 (allow_path1, :8131/:9143); Path-2 checks
  only compiled-SPK equality / revealed-key disjointness (:6742-6789) -> ADMIT_AUTONOMOUS for ANY lineage.
* spec-literal clean-room: rule (3) "Path-1 ... MUST remain strictly fail-closed ORIGIN_STATUS_INCOMPLETE on any
  unspent pre-trigger P2WSH ...; Path-2 ... is explicitly exempt ... on superseded B_1" and SPEC-04:213's
  anti-brick list names B_1 only -> a P2WSH on B_c is NOT exempt -> fail closed, permanently (Path 1 is also
  barred), i.e. hostile post-childhood custodians brick the subject's only route to autonomy.
No conformance vector covers a non-B_1 lineage (only d26-fix09-fork1-* with the burn P2WSH on B_1).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl = U.sl
H = U.H
T = 2000000000
PX = "0020" + U.h32("G06-Px-burn-p2wsh")


def build(lock_on: str | None, *, court: bool = True) -> dict:
    c = U.case("d10-h5-post-majority-0x0c-handover-admits-autonomous")
    inp = c["inputs"]
    ch = inp["chain"]
    ob = inp["origin_bundle"]
    oid = U.origin_id(c)
    b1_id = ob["recovery_bindings"][0]["supersedes_binding_id"]
    for u in ch["names"]["id/child-leo-rec"]["updates"]:
        ch["txs"].pop(u["txid"], None)
    del ch["names"]["id/child-leo-rec"]
    b1 = ch["names"]["id/child-leo"]["updates"]
    for u in [u for u in b1 if u["confirmed_height"] == 749744]:
        ch["txs"].pop(u["txid"], None)
    ch["names"]["id/child-leo"]["updates"] = [u for u in b1 if u["confirmed_height"] != 749744]
    # childhood 0x0c (court-ordered custodian change B_1 -> B_c), promoted strictly before T
    kn = U.key_pol("G06-new-custodians-KN")
    nmc = "id/child-leo-newcust"
    fuc = U.mk_fu(nmc, kn, U.value_origin(oid), txid=U.h32("G06-Bc-fu"), height=749590, block_time=T - 2100)
    upds = [fuc]
    if lock_on == "Bc":  # hostile new custodians N lock B_c into a burn P2WSH before majority
        upds.append(U.mk_upd_unknown_spk(nmc, PX, U.value_origin(oid), txid=U.h32("G06-Bc-to-Px"), height=749760, prev=fuc, block_time=T - 500))
    U.add_name(ch, nmc, upds)
    regc = {"txid": fuc["txid"], "vout": 0}
    if lock_on == "B1":  # deposed custodians lock the superseded B_1 (the case the spec exempts)
        b1u = ch["names"]["id/child-leo"]["updates"]
        b1u.append(U.mk_upd_unknown_spk("id/child-leo", PX, U.value_origin(oid), txid=U.h32("G06-B1-to-Px"), height=749760, prev=b1u[-1], block_time=T - 500))
    b2 = U.rec_binding(c, name=nmc, reg=regc, owner_pol=kn, seq=2, supersedes=b1_id, next_vout=0)
    cid2 = sl.object_id(b2)
    ob["recovery_bindings"] = [b2]
    trec = [t for t in U.find_tx_with_frame(ch, "0c") if ch["txs"][t]["confirmed_height"] == 749600][0]
    for o in ch["txs"][trec]["outputs"].values():
        if o["script_pubkey_hex"].startswith("6a"):
            o["script_pubkey_hex"] = U.frame_0x0c(cid2, regc)
            o["value_sat"] = 0
    ch["txs"][trec]["block_time"] = T - 2000
    ch["block_times"] = {"749600": T - 2000, "749744": T - 1000}
    if court:  # post-majority Path-2: court re-binds to the subject's own fresh registration
        ks = U.key_pol("G06-adult-subject")
        nms = "id/leo-adult"
        fus = U.mk_fu(nms, ks, U.value_origin(oid), txid=U.h32("G06-adult-fu"), height=749790, block_time=T + 100)
        uss = U.mk_upd(nms, ks, U.value_origin(oid), txid=U.h32("G06-adult-uself"), height=749795, prev=fus, block_time=T + 150)
        U.add_name(ch, nms, [fus, uss])
        regs = {"txid": fus["txid"], "vout": 0}
        b3 = U.rec_binding(c, name=nms, reg=regs, owner_pol=ks, seq=3, supersedes=cid2, next_vout=0)
        ob["recovery_bindings"].append(b3)
        U.add_trec(ch, spend={"txid": trec, "vout": 0}, seal_pol=U.rec_seal_pol(c), txid=U.h32("G06-court-trec2"),
                   height=749800, cid=sl.object_id(b3), target_reg=regs, block_time=T + 200)
        ch["block_times"]["749944"] = T + 500
    return U.renorm(c)


def spec_literal_path2_gate(c: dict) -> str | None:
    """Minimal model of SPEC-04:193 rule (3) as written: Path-2 is exempt from an unspent pre-trigger P2WSH only
    when it sits on the superseded initial binding B_1; any other pre-trigger lineage fails closed."""
    ch = c["inputs"]["chain"]
    b1_name = c["inputs"]["origin_bundle"]["origin"]["payload"]["claims"]["intended_name"]
    for name, rec in ch["names"].items():
        if name in ("id/leo-adult",):  # the post-trigger B_rec itself
            continue
        last = rec["updates"][-1]
        pol = last.get("owner_policy") or {}
        bt = last.get("block_time")
        if pol.get("kind") == "unknown_unspent_spk" and str(pol.get("spk_hex", "")).startswith("0020") and bt is not None and bt < T:
            if name != b1_name:
                return "ORIGIN_STATUS_INCOMPLETE"
    return None


def main() -> None:
    r = H.Result("G-06")
    c_bc = build("Bc")
    st, err = U.origin_state(c_bc)
    r.check("reference: burn P2WSH on childhood lineage B_c + court Path-2 -> verdict", U.run(c_bc), ("ADMIT_AUTONOMOUS", None))
    r.check("reference: identity is the subject's B_rec", (err, st and st["binding"]["name"]), (None, "id/leo-adult"))
    r.check("spec-literal model (exemption limited to superseded B_1) on the SAME chain", spec_literal_path2_gate(c_bc), "ORIGIN_STATUS_INCOMPLETE")
    c_b1 = build("B1")
    r.check("control: burn P2WSH on superseded B_1 -> reference", U.run(c_b1), ("ADMIT_AUTONOMOUS", None))
    r.check("control: burn P2WSH on superseded B_1 -> spec-literal model also exempt", spec_literal_path2_gate(c_b1), None)
    r.check("control: no lock -> reference", U.run(build(None)), ("ADMIT_AUTONOMOUS", None))
    r.check("control: lock on B_c and NO court Path-2 -> reference fails closed (the lock does brick Path 1)",
            U.run(build("Bc", court=False)), ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"))
    r.finish("CLASS II MEDIUM CONFIRMED")


if __name__ == "__main__":
    main()
