#!/usr/bin/env python3
"""G-11 PoC — the childhood-0x0c disjointness keys of SPEC-04:193 rule (2) ("Extract pre-trigger keys directly
from the childhood 0x0c NameBinding.owner_policy (already committed on chain)") are only on chain as a hash;
the JSON itself is an intermediate binding that SPEC-04:211/253 say is NEVER required.  When the childhood
target's FIRSTUPDATE is an unspent P2WSH (witnessScript never revealed), the reference can only recover the
custodians' keys if the presenter volunteers that JSON (tools/seallink_verifier.py:7643-7649, :8331-8351).

Same chain, two bundles: custodians' childhood binding B_c is 2-of-2(Ka,Kb) behind an unspent P2WSH; the
post-majority Path-2 target reuses Ka.
  * presenter includes B_c JSON  -> GUARDIAN_TRANSFER_PENDING (reuse detected)
  * presenter omits  B_c JSON    -> ADMIT_AUTONOMOUS          (reuse invisible)
The verdict is a function of what the subject/presenter chooses to disclose, not of chain data.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl = U.sl
H = U.H
T = 2000000000


def build(*, present_bc_json: bool, reuse: bool = True) -> dict:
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
    ka = U.kp("G11-custodian-Ka")["comp"]
    kb = U.kp("G11-custodian-Kb")["comp"]
    hidden = {"kind": "multisig", "m": 2, "pks": sorted([ka, kb])}
    nmc = "id/child-leo-hidden"
    fuc = U.mk_fu(nmc, hidden, U.value_origin(oid), txid=U.h32("G11-Bc-fu"), height=749590, block_time=T - 2100)
    fuc["owner_policy"] = {"kind": "unknown_unspent_spk", "spk_hex": U.spk_hex(hidden)}  # unspent P2WSH
    U.add_name(ch, nmc, [fuc])
    # NAME_NEW funded by an unrelated P2WPKH key: the FIRSTUPDATE witness never reveals the P2WSH witnessScript
    kf = U.key_pol("G11-name-new-funding")
    nn_txid = U.h32("G11-Bc-name-new")
    nn_spk = sl.encode_name_output("NAME_NEW", bytes.fromhex(U.spk_hex(kf)), hash20=bytes.fromhex(U.h32("G11-nn-hash")[:40])).hex()
    ch["txs"][nn_txid] = {"confirmed_height": 749570, "outputs": {"0": {"script_pubkey_hex": nn_spk, "value_sat": 1_100_000}}}
    nn_in = U.rm.make_policy_input(nn_txid, 0, kf)
    nn_in["prevout_script_pubkey_hex"] = nn_spk
    ch["txs"][fuc["txid"]] = {"confirmed_height": 749590, "inputs": [nn_in],
                              "outputs": {"0": {"script_pubkey_hex": fuc["output_script_hex"], "value_sat": 1_000_000}}}
    regc = {"txid": fuc["txid"], "vout": 0}
    b2 = U.rec_binding(c, name=nmc, reg=regc, owner_pol=hidden, seq=2, supersedes=b1_id, next_vout=0)
    cid2 = sl.object_id(b2)
    ob["recovery_bindings"] = [b2] if present_bc_json else []
    trec = [t for t in U.find_tx_with_frame(ch, "0c") if ch["txs"][t]["confirmed_height"] == 749600][0]
    for o in ch["txs"][trec]["outputs"].values():
        if o["script_pubkey_hex"].startswith("6a"):
            o["script_pubkey_hex"] = U.frame_0x0c(cid2, regc)
            o["value_sat"] = 0
    ch["txs"][trec]["block_time"] = T - 2000
    ch["block_times"] = {"749600": T - 2000, "749744": T - 1000, "749944": T + 500}
    ks = {"kind": "key", "pk": ka} if reuse else U.key_pol("G11-fresh")
    nms = "id/leo-adult"
    fus = U.mk_fu(nms, ks, U.value_origin(oid), txid=U.h32("G11-adult-fu"), height=749790, block_time=T + 100)
    uss = U.mk_upd(nms, ks, U.value_origin(oid), txid=U.h32("G11-adult-uself"), height=749795, prev=fus, block_time=T + 150)
    U.add_name(ch, nms, [fus, uss])
    regs = {"txid": fus["txid"], "vout": 0}
    b3 = U.rec_binding(c, name=nms, reg=regs, owner_pol=ks, seq=3, supersedes=cid2, next_vout=0)
    ob["recovery_bindings"].append(b3)
    U.add_trec(ch, spend={"txid": trec, "vout": 0}, seal_pol=U.rec_seal_pol(c), txid=U.h32("G11-court-trec2"),
               height=749800, cid=sl.object_id(b3), target_reg=regs, block_time=T + 200)
    return U.renorm(c)


def main() -> None:
    r = H.Result("G-11")
    with_json = build(present_bc_json=True)
    without = build(present_bc_json=False)
    r.check("same chain + intermediate B_c JSON presented -> reuse of custodian key detected", U.run(with_json), ("REFUSE", "GUARDIAN_TRANSFER_PENDING"))
    r.check("same chain, presenter omits the (never-required) B_c JSON -> admitted", U.run(without), ("ADMIT_AUTONOMOUS", None))
    r.check("chain data identical in both runs", with_json["inputs"]["chain"] == without["inputs"]["chain"], True)
    r.check("control: fresh adult key -> admitted with JSON present", U.run(build(present_bc_json=True, reuse=False)), ("ADMIT_AUTONOMOUS", None))
    r.finish("CLASS I LOW CONFIRMED")


if __name__ == "__main__":
    main()
