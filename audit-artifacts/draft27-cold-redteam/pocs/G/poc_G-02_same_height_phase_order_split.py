#!/usr/bin/env python3
"""G-02 PoC (Class II) — same-height "cancel previous + open new" is resolved by the reference's
Phase-3-before-Phase-4 order, but SPEC-04 also declares the overlap/burn predicates to be evaluated
"prior to automaton loop scheduling", which a clean-room verifier evaluates with the state at the START
of the block.  The two readings disagree on which registration *is* the identity.

Variant A (0x13): pending_reb_1 (B_1 -> alice-v2) open since 749600 (D=144).  Block 749650 carries an
owner-authored 0x10(cand_1) on b2_reg_1 AND a consented T_rebind(cand_2) on B_1 (B_1 -> alice-v3).
Different names => no mempool name-op conflict; both are ordinary owner transactions.
  * reference (phase order): Phase 3 cancels reb_1, Phase 4 opens reb_2, alice-v3 is promoted/activated.
  * spec-literal pre-scheduling reading (SPEC-04:258 "overlapping 0x13 while pending_reb is open ... skipped
    prior to automaton loop scheduling" / SPEC-04:241 "completely inert ... skipped prior to automaton loop
    scheduling"): T_rebind(cand_2) is overlapping at schedule time -> inert -> identity stays alice-v1.
Variant B (0x0c): pending_rec_2 open; block H carries the adult's 0x10(H_rec2) AND the court's T_rec3
spending the continuation seal.
  * reference: cancel (Phase 3) then open rec_3 (Phase 4) -> rec_3 matures -> court target becomes identity.
  * block-granular reading of SPEC-04:208(4)/230 ("second valid T_rec ... while a 0x0c recovery is already
    pending" -> recovery_burned): recovery burned, B_k kept, recovery forbidden forever.
The alternative readings are emulated by running the UNMODIFIED reference on the minimally transformed
chain that the alternative reading is equivalent to (inert frame / cancel effective after the block).
No conformance vector pins either same-height combination (searched all suites).
Code: tools/seallink_verifier.py:8989-8995 (0x13 scheduling only when pending_reb is None),
:9310-9344 (Phase 3), :9345-9419 (Phase 4 collects ALL 0x13 at H via _collect_0x13_events), :9348-9366.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl = U.sl
H = U.H
T = 2000000000


def build_variant_a(*, rebind2_delay: int = 144, include_cancel: bool = True) -> dict:
    c = U.case("d11-0x13-phase3-0x10-cancel-assert-b2-refuse")  # reb_1 @749600 + 0x10(cand_1) on b2_reg_1 @749650
    inp = c["inputs"]
    inp.pop("assert_binding_id", None)
    ch = inp["chain"]
    ob = inp["origin_bundle"]
    oid = U.origin_id(c)
    b1_name = "id/alice-v1"
    b1_pol = ch["names"][b1_name]["updates"][0]["owner_policy"]
    b1_id = ob["voluntary_rebind_bindings"][0]["supersedes_binding_id"]
    if not include_cancel:
        upd2 = ch["names"]["id/alice-v2"]["updates"]
        for u in [u for u in upd2 if u["confirmed_height"] == 749650]:
            ch["txs"].pop(u["txid"], None)
        ch["names"]["id/alice-v2"]["updates"] = [u for u in upd2 if u["confirmed_height"] != 749650]
        ch["txs"]["574b74c967217223ce81d102ccde88cdc6dc5a6497890f005ade2f0ad783b45c"]["outputs"]["0"].pop("spent_by_txid", None)
    k3 = U.key_pol("G02-alice-v3-key")
    nm3 = "id/alice-v3"
    fu3 = U.mk_fu(nm3, k3, {}, txid=U.h32("G02-v3-fu"), height=749410)
    U.add_name(ch, nm3, [fu3])
    reg3 = {"txid": fu3["txid"], "vout": 0}
    _, cons3 = U.add_offer(ch, nm3, k3, fu3, txid=U.h32("G02-v3-offer"), height=749620)
    b3 = U.vol_binding(c, name=nm3, reg=reg3, owner_pol=k3, seq=2, supersedes=b1_id, consent=cons3, delay=rebind2_delay)
    ob["voluntary_rebind_bindings"].append(b3)
    kfee = U.key_pol("G02-fee")
    fee = U.add_funding_tx(ch, U.h32("G02-fee-tx"), 748991, kfee)
    U.add_trebind(ch, b1_name, b1_pol, txid=U.h32("G02-trebind2"), height=749650, cid=sl.object_id(b3), b2_reg=reg3,
                  delay=rebind2_delay, consent=cons3, consent_pol=k3, fee=fee, fee_pol=kfee)
    prev = ch["names"][nm3]["updates"][-1]
    ch["names"][nm3]["updates"].append(U.mk_upd(nm3, k3, U.value_origin(oid), txid=U.h32("G02-v3-step3"), height=749795, prev=prev))
    return U.renorm(c)


def build_variant_b(*, cancel_height: int = 749810) -> dict:
    c = U.case("d10-h6-state4-adult-can-cancel-rogue-0x0c")  # adult cancels rec_2 (rogue) at 749810
    inp = c["inputs"]
    inp.pop("assert_binding_id", None)
    inp.pop("expect_recovery_outcome", None)
    ch = inp["chain"]
    ob = inp["origin_bundle"]
    oid = U.origin_id(c)
    b2_id = sl.object_id(ob["recovery_bindings"][0])
    trec2 = [t for t in U.find_tx_with_frame(ch, "0c") if ch["txs"][t]["confirmed_height"] == 749800][0]
    cont = [vk for vk, o in ch["txs"][trec2]["outputs"].items() if not o["script_pubkey_hex"].startswith("6a")][0]
    if cancel_height != 749810:  # emulate "cancel effective after block H"
        for u in ch["names"]["id/child-leo-rec"]["updates"]:
            if u["confirmed_height"] == 749810:
                u["confirmed_height"] = cancel_height
                u.pop("block_hash", None)
                ch["txs"][u["txid"]]["confirmed_height"] = cancel_height
                ch["txs"][u["txid"]].pop("block_hash", None)
    kt = U.key_pol("G02B-court-target")
    nmt = "id/court-target"
    fut = U.mk_fu(nmt, kt, U.value_origin(oid), txid=U.h32("G02B-target-fu"), height=749805, block_time=T + 2800)
    U.add_name(ch, nmt, [fut])
    regt = {"txid": fut["txid"], "vout": 0}
    b4 = U.rec_binding(c, name=nmt, reg=regt, owner_pol=kt, seq=3, supersedes=b2_id, next_vout=0)
    ob["recovery_bindings"].append(b4)
    U.add_trec(ch, spend={"txid": trec2, "vout": int(cont)}, seal_pol=U.rec_seal_pol(c), txid=U.h32("G02B-trec3"),
               height=749810, cid=sl.object_id(b4), target_reg=regt, block_time=T + 3000)
    return U.renorm(c)


def main() -> None:
    r = H.Result("G-02")
    # ---------------- Variant A
    ca = build_variant_a()
    sta, erra = U.origin_state(ca)
    r.check("A reference verdict", U.run(ca), ("ADMIT_AUTONOMOUS", None))
    r.check("A reference identity after same-height cancel+propose (phase order)", (erra, sta and sta["binding"]["name"]), (None, "id/alice-v3"))
    r.check("A reference rebind log", sta and [e["outcome"] for e in sta["voluntary_rebind_events"]], ["cancelled_restored", "promoted"])
    # spec-literal reading: overlapping 0x13 skipped prior to loop scheduling == inert frame (emulated: same tx, out-of-range delay)
    ca_lit = build_variant_a(rebind2_delay=1)
    stl, errl = U.origin_state(ca_lit)
    r.check("A spec-literal (overlap skipped before scheduling) identity", (errl, stl and stl["binding"]["name"]), (None, "id/alice-v1"))
    r.check("A SPLIT: verifiers disagree on the identity's registration",
            (sta and sta["binding"]["name"]) != (stl and stl["binding"]["name"]), True)
    # negative control: a genuinely overlapping 0x13 (reb_1 NOT cancelled) is inert in the reference too
    cn = build_variant_a(include_cancel=False)
    stn, errn = U.origin_state(cn)
    r.check("A control: without the same-height cancel the 0x13 is overlapping -> reference keeps reb_1 lineage (no alice-v3)",
            (stn or {}).get("binding", {}).get("name") != "id/alice-v3" and errn is not None, True)
    # ---------------- Variant B
    cb = build_variant_b()
    stb, errb = U.origin_state(cb)
    r.check("B reference identity (cancel rec_2, open rec_3 in same block, rec_3 matures)", (errb, stb and stb["binding"]["name"]), (None, "id/court-target"))
    r.check("B reference recovery_burned", stb and stb["recovery_burned"], False)
    cb_lit = build_variant_b(cancel_height=749811)
    stbl, errbl = U.origin_state(cb_lit)
    r.check("B block-granular reading (T_rec3 'while pending' -> burn)", (errbl, stbl and stbl["binding"]["name"], stbl and stbl["recovery_burned"]),
            (None, "id/child-leo-rec", True))
    r.note("Alternative readings emulated by running the unmodified reference on the equivalent transformed chain.")
    r.finish("CLASS II MEDIUM CONFIRMED")


if __name__ == "__main__":
    main()
