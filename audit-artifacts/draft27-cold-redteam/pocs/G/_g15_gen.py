"""G-15 chain generator: a temporary controller of the active binding burns the LIFETIME automaton budget.

Per cycle on active binding B_k: (ATTEMPTS) consented 0x13 proposals each cancelled by the controller's own
0x10 one block later (2 state-mutating steps each, staying below the per-binding 16-abort cap), then one
promoting 0x13 to a fresh controller-owned name with same-height Step-3 activation (resets the 16-cap).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl, rm = U.sl, U.rm
DELAY = 144


def base_alice() -> dict:
    c = U.case("d11-0x13-phase3-0x10-cancel-assert-b2-refuse")
    inp = c["inputs"]
    inp.pop("assert_binding_id", None)
    ch = inp["chain"]
    gone = set()
    for nm, h in [("id/alice-v1", 749600), ("id/alice-v2", 749650)]:
        upd = ch["names"][nm]["updates"]
        for u in [u for u in upd if u["confirmed_height"] == h]:
            ch["txs"].pop(u["txid"], None)
            gone.add(u["txid"])
        ch["names"][nm]["updates"] = [u for u in upd if u["confirmed_height"] != h]
    for t in ch["txs"].values():
        for o in (t.get("outputs") or {}).values():
            if o.get("spent_by_txid") in gone:
                o.pop("spent_by_txid")
    inp["origin_bundle"]["voluntary_rebind_bindings"] = []
    return c


def build(cycles: int, *, attempts: int = 15, start_h: int = 749100, court_rescue: bool = False, tip_pad: int = 20) -> tuple[dict, dict]:
    c = base_alice()
    inp = c["inputs"]
    ch = inp["chain"]
    ob = inp["origin_bundle"]
    oid = U.origin_id(c)
    nm_k = "id/alice-v1"
    pol_k = ch["names"][nm_k]["updates"][0]["owner_policy"]
    prev_id = sl.object_id(ob["name_binding"])
    seq = 1
    k_ctrl = U.key_pol("G15-controller-names")
    junk = "id/g15-junk"
    fuj = U.mk_fu(junk, k_ctrl, {}, txid=U.h32("G15-junk-fu"), height=start_h - 50)
    U.add_name(ch, junk, [fuj])
    reg_j = {"txid": fuj["txid"], "vout": 0}
    h = start_h
    n = 0
    info = {"cycle_end_heights": []}

    def fee() -> dict:
        nonlocal n
        n += 1
        return U.add_funding_tx(ch, U.h32(f"G15-fee-{n}"), start_h - 60, U.key_pol("G15-fee"))

    for cy in range(cycles):
        for a in range(attempts):
            _, cons = U.add_offer(ch, junk, k_ctrl, ch["names"][junk]["updates"][-1], txid=U.h32(f"G15-joff-{cy}-{a}"), height=h)
            cid = U.h32(f"G15-junk-cand-{cy}-{a}")
            U.add_trebind(ch, nm_k, pol_k, txid=U.h32(f"G15-jreb-{cy}-{a}"), height=h + 1, cid=cid, b2_reg=reg_j, delay=DELAY,
                          consent=cons, consent_pol=k_ctrl, fee=fee(), fee_pol=U.key_pol("G15-fee"))
            last = ch["names"][nm_k]["updates"][-1]
            ch["names"][nm_k]["updates"].append(U.mk_upd(nm_k, pol_k, {}, txid=U.h32(f"G15-jcan-{cy}-{a}"), height=h + 2, prev=last,
                                                        opreturn_hex=U.frame_0x10(cid)))
            h += 3
        nm_n = f"id/g15-b{cy}"
        fun = U.mk_fu(nm_n, k_ctrl, {}, txid=U.h32(f"G15-b{cy}-fu"), height=h - 5)
        U.add_name(ch, nm_n, [fun])
        reg_n = {"txid": fun["txid"], "vout": 0}
        _, cons_n = U.add_offer(ch, nm_n, k_ctrl, fun, txid=U.h32(f"G15-b{cy}-off"), height=h)
        bnd = U.vol_binding(c, name=nm_n, reg=reg_n, owner_pol=k_ctrl, seq=seq + 1, supersedes=prev_id, consent=cons_n, delay=DELAY)
        cid_n = sl.object_id(bnd)
        U.add_trebind(ch, nm_k, pol_k, txid=U.h32(f"G15-breb-{cy}"), height=h + 1, cid=cid_n, b2_reg=reg_n, delay=DELAY,
                      consent=cons_n, consent_pol=k_ctrl, fee=fee(), fee_pol=U.key_pol("G15-fee"))
        h_mat = h + 1 + DELAY
        last_n = ch["names"][nm_n]["updates"][-1]
        ch["names"][nm_n]["updates"].append(U.mk_upd(nm_n, k_ctrl, U.value_origin(oid), txid=U.h32(f"G15-b{cy}-act"), height=h_mat, prev=last_n))
        nm_k, pol_k, prev_id, seq = nm_n, k_ctrl, cid_n, seq + 1
        ob["voluntary_rebind_bindings"].append(bnd)
        h = h_mat + 2
        info["cycle_end_heights"].append(h_mat)
    info.update(active=nm_k, active_pol=pol_k, active_id=prev_id, seq=seq, next_h=h)
    if court_rescue:  # victim's court tries a dual_party_delayed 0x0c rescue onto a clean registration
        kv = U.key_pol("G15-victim-rescue")
        nmv = "id/g15-victim-rescue"
        fuv = U.mk_fu(nmv, kv, U.value_origin(oid), txid=U.h32("G15-rescue-fu"), height=h)
        U.add_name(ch, nmv, [fuv])
        regv = {"txid": fuv["txid"], "vout": 0}
        brec = U.rec_binding(c, name=nmv, reg=regv, owner_pol=kv, seq=seq + 1, supersedes=prev_id, next_vout=0)
        ob["recovery_bindings"] = [brec]
        rs = ob["origin"]["payload"]["name_recovery"]["recovery_seal"]
        U.add_trec(ch, spend={"txid": rs["txid"], "vout": rs["vout"]}, seal_pol=rs["script_policy"], txid=U.h32("G15-rescue-trec"),
                   height=h + 1, cid=sl.object_id(brec), target_reg=regv)
        h = h + 1 + 144 + 2
        info.update(rescue_name=nmv)
    rm.sync_chain_tip(ch, max(h + tip_pad, int(ch["tip_height"])))
    return U.renorm(c), info
