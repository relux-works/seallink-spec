#!/usr/bin/env python3
"""PoC for H-30 [MEDIUM-HIGH — Class I (Part 2 same-block 0x13/0x10 ordering) + Class II (Part 1 same-block T_rec1->T_rec2 spec omission)]:
1. Class I (Part 2a): Same-block B_1 sequence `u_1 = 0x13(A), u_2 = 0x10(A), u_3 = 0x13(B)`
   at height H: Phase 4 evaluates u_3 BEFORE Phase 4b cancels A via u_2, permanently adding u_3
   to processed_13_txids and silently rejecting valid u_3 (outcome='rejected')!
   Negative control: Confirming u_3 one block later (H + 1) opens 0x13(B) cleanly!
2. Class I (Part 2b): Reversed same-block B_1 sequence `u_1 = 0x10(A)` BEFORE `u_2 = 0x13(A)`
   at height H: _apply_0x10_cancel_reb (L8823) omits `min_u_idx_at_h = u13_idx + 1`, so an
   EARLIER u_1=0x10(A) retroactively cancels a LATER u_2=0x13(A) in the same block!
   Negative control: u_1=0x10(A) at H - 1 does NOT cancel u_2=0x13(A) at H!
3. Class II (Part 1): Same-block chained recovery_seal spends `T_rec1 -> T_rec2` at height H
   (legal per SPEC-02 §5.1 L206 `prev_h <= h_tx`): tools/ handles it via undocumented
   `if next_rh == H: cur_h = H; continue` at L9448-9454 (setting recovery_burned=True while
   maturing T_rec1), whereas SPEC-04 §6.1(3) L258-264 omits same-height re-looping
   (causing strict spec-following impls to hit spurious ORIGIN_STATUS_INCOMPLETE at `spend_h < cur_h`)!

Spec citations:
  - spec/SPEC-04-origin-and-guardianship.md §6 (L215, L230), §6.1(3) (L258-264)
  - spec/SPEC-02-ledger-and-names.md §5.1 (L206)
Impl citations:
  - tools/seallink_verifier.py L8819-8854, L9377-9439, L9448-9455
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "300602010102010101"


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h30:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc-h30:{label}".encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def make_chain(tip_h: int = 750500, now: int = 1770000000) -> dict[str, Any]:
    blks = {bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fk = kp("funder")
    ftx = h32("fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": bh(tip_h)},
            "end": {"height": tip_h, "hash": bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            ftx: {
                "block_hash": bh(tip_h - 2999),
                "block_time": btimes[str(tip_h - 2999)],
                "confirmed_height": tip_h - 2999,
                "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_txid": ftx,
        "_fund_k": fk,
    }


def w_in(ch: dict[str, Any], prev_txid: str | None = None, prev_vout: int = 0, key_info: dict[str, Any] | None = None) -> dict[str, Any]:
    ptx = prev_txid or ch["_fund_txid"]
    ki = key_info or ch["_fund_k"]
    return sv.make_segwit_input(ptx, prev_vout, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])


def add_tx(ch: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None, version: int | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    tx: dict[str, Any] = {
        "block_hash": bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [w_in(ch)],
        "outputs": outs,
    }
    if version is not None:
        tx["version"] = version
    ch["txs"][txid] = tx


def add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int, upd_h: int, extra_updates: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h, extra_updates=extra_updates)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def clean_ch(ch: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema must be enabled"
    ch = make_chain(tip_h=750500)
    ki_o, ki_cred = kp("iss-o"), kp("iss-cred")
    kb1, kba, kbb, krec1, krec2 = kp("b1"), kp("ba"), kp("bb"), kp("rec1"), kp("rec2")
    k_bs, k_ss, kd, ka = kp("bseal"), kp("sseal"), kp("disp"), kp("arb")

    iss_reg = {"txid": h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)

    rec_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    rec_spk_b, rec_ws = sl.compile_script_policy(rec_pol)
    assert rec_ws is not None
    rec_spk = rec_spk_b.hex()

    bseal_tx, sseal_tx, rseal_tx = h32("bseal"), h32("sseal"), h32("rseal")
    add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, rseal_tx, 748200, {"0": {"script_pubkey_hex": rec_spk, "value_sat": 1000}})

    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kb1["owner_pol"]},
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": rec_pol, "txid": rseal_tx, "vout": 0},
        },
        "network": "main",
        "origin_class": "person",
        "request_sha256": h32("req-1"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kb1["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = h32("orig-atx")
    add_tx(ch, orig_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    b1_reg = {"txid": h32("b1-fu"), "vout": 0}
    b1_obj = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/b1",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb1["owner_pol"],
        "registration": b1_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_id = sl.object_id(b1_obj)
    bind_tx = h32("bind-tx")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(ch, bind_tx, 748500, {}, inputs=[w_in(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, b1_id, reg_txid_hex=b1_reg["txid"], reg_vout=0).hex())

    # Prepare two voluntary rebind targets A and B
    ba_reg, bb_reg = {"txid": h32("ba-fu"), "vout": 0}, {"txid": h32("bb-fu"), "vout": 0}
    off_a, off_b = h32("off-a"), h32("off-b")
    ba_obj = {
        "binding_mode": "voluntary", "consent_outpoint": {"txid": off_a, "vout": 1}, "delay_blocks": 144,
        "genesis": GENESIS, "name": "id/ba", "network": "main", "origin_id": oid,
        "owner_policy": kba["owner_pol"], "registration": ba_reg, "seq": 2, "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    bb_obj = {
        "binding_mode": "voluntary", "consent_outpoint": {"txid": off_b, "vout": 1}, "delay_blocks": 144,
        "genesis": GENESIS, "name": "id/bb", "network": "main", "origin_id": oid,
        "owner_policy": kbb["owner_pol"], "registration": bb_reg, "seq": 2, "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    ba_id, bb_id = sl.object_id(ba_obj), sl.object_id(bb_obj)
    f13_a = sl.encode_opreturn(0x13, ba_id, b2_reg_txid_hex=ba_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    f13_b = sl.encode_opreturn(0x13, bb_id, b2_reg_txid_hex=bb_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    f10_a = sl.encode_opreturn(0x10, ba_id).hex()

    ba_nrec = add_name(ch, "id/ba", ba_reg, kba["owner_pol"], {}, first_h=748700, upd_h=748800, extra_updates=[
        {"txid": off_a, "confirmed_height": 748900, "value": {}},
        {"txid": h32("ba-step3"), "confirmed_height": 749150, "value": {"link": {"origin": oid}}},
    ])
    bb_nrec = add_name(ch, "id/bb", bb_reg, kbb["owner_pol"], {}, first_h=748700, upd_h=748800, extra_updates=[
        {"txid": off_b, "confirmed_height": 748900, "value": {}},
        {"txid": h32("bb-step3"), "confirmed_height": 749160, "value": {"link": {"origin": oid}}},
    ])
    add_tx(ch, off_a, 748900, {"1": {"script_pubkey_hex": kba["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_in(ch, ba_nrec["updates"][1]["txid"], 0, key_info=kba)], version=0x7100)
    add_tx(ch, off_b, 748900, {"1": {"script_pubkey_hex": kbb["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_in(ch, bb_nrec["updates"][1]["txid"], 0, key_info=kbb)], version=0x7100)

    v = sv.Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=sv.ALL_OPTIONAL_MODULES)
    base_ob = {
        "name_binding": b1_obj, "name_binding_txid": bind_tx, "origin": orig_env, "origin_anchor_txid": orig_atx,
        "voluntary_rebind_bindings": [ba_obj, bb_obj],
    }

    # ==================================================================
    # PART 2a [Class I]: Same-block u_1=0x13(A), u_2=0x10(A), u_3=0x13(B) at H=749000!
    # Phase 4 processes u_3 while A is still open -> silently drops valid u_3!
    # ==================================================================
    ch_2a = copy.deepcopy(ch)
    t13a, t10a, t13b = h32("t13a"), h32("t10a"), h32("t13b")
    add_name(ch_2a, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[
        {"txid": t13a, "confirmed_height": 749000, "value": {}, "opreturn_hex": f13_a},
        {"txid": t10a, "confirmed_height": 749000, "value": {}, "opreturn_hex": f10_a},
        {"txid": t13b, "confirmed_height": 749000, "value": {}, "opreturn_hex": f13_b},
    ])
    add_tx(ch_2a, t13a, 749000, {}, inputs=[w_in(ch_2a), w_in(ch_2a, off_a, 1, key_info=kba)], opreturn_hex=f13_a, version=0x7100)
    add_tx(ch_2a, t13b, 749000, {}, inputs=[w_in(ch_2a), w_in(ch_2a, off_b, 1, key_info=kbb)], opreturn_hex=f13_b, version=0x7100)
    st_2a, err_2a = v.verify_origin_and_status(base_ob, clean_ch(ch_2a))
    assert err_2a is None and st_2a is not None and st_2a["binding"]["name"] == "id/b1", (st_2a, err_2a)
    assert any(ev.get("candidate_id") == bb_id and ev.get("outcome") == "rejected" for ev in st_2a["voluntary_rebind_events"])
    # Negative control: confirming u_3=0x13(B) at H+1 (749001) promotes B cleanly!
    ch_2a_ctrl = copy.deepcopy(ch)
    add_name(ch_2a_ctrl, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[
        {"txid": t13a, "confirmed_height": 749000, "value": {}, "opreturn_hex": f13_a},
        {"txid": t10a, "confirmed_height": 749000, "value": {}, "opreturn_hex": f10_a},
        {"txid": t13b, "confirmed_height": 749001, "value": {}, "opreturn_hex": f13_b},
    ])
    add_tx(ch_2a_ctrl, t13a, 749000, {}, inputs=[w_in(ch_2a_ctrl), w_in(ch_2a_ctrl, off_a, 1, key_info=kba)], opreturn_hex=f13_a, version=0x7100)
    add_tx(ch_2a_ctrl, t13b, 749001, {}, inputs=[w_in(ch_2a_ctrl), w_in(ch_2a_ctrl, off_b, 1, key_info=kbb)], opreturn_hex=f13_b, version=0x7100)
    st_2a_c, err_2a_c = v.verify_origin_and_status(base_ob, clean_ch(ch_2a_ctrl))
    assert err_2a_c is None and st_2a_c is not None and st_2a_c["binding"]["name"] == "id/bb", (st_2a_c, err_2a_c)
    print(f"PASS [Class-I part-2a]: Same-block u_1=0x13(A), u_2=0x10(A), u_3=0x13(B) silently drops u_3 (active={st_2a['binding']['name']}; H+1 control->{st_2a_c['binding']['name']})")

    # ==================================================================
    # PART 2b [Class I]: Same-block REVERSED u_1=0x10(A) BEFORE u_2=0x13(A) at H=749000!
    # _apply_0x10_cancel_reb (L8823) omits min_u_idx_at_h -> earlier 0x10 retroactively cancels later 0x13!
    # ==================================================================
    ch_2b = copy.deepcopy(ch)
    add_name(ch_2b, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[
        {"txid": t10a, "confirmed_height": 749000, "value": {}, "opreturn_hex": f10_a},
        {"txid": t13a, "confirmed_height": 749000, "value": {}, "opreturn_hex": f13_a},
    ])
    add_tx(ch_2b, t13a, 749000, {}, inputs=[w_in(ch_2b), w_in(ch_2b, off_a, 1, key_info=kba)], opreturn_hex=f13_a, version=0x7100)
    st_2b, err_2b = v.verify_origin_and_status(base_ob, clean_ch(ch_2b))
    assert err_2b is None and st_2b is not None and st_2b["binding"]["name"] == "id/b1", (st_2b, err_2b)
    assert any(ev.get("outcome") == "cancelled_restored" for ev in st_2b["voluntary_rebind_events"])
    # Negative control: earlier 0x10(A) at H-1 (748999) does NOT cancel 0x13(A) at H (749000)!
    ch_2b_ctrl = copy.deepcopy(ch)
    add_name(ch_2b_ctrl, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[
        {"txid": t10a, "confirmed_height": 748999, "value": {}, "opreturn_hex": f10_a},
        {"txid": t13a, "confirmed_height": 749000, "value": {}, "opreturn_hex": f13_a},
    ])
    add_tx(ch_2b_ctrl, t13a, 749000, {}, inputs=[w_in(ch_2b_ctrl), w_in(ch_2b_ctrl, off_a, 1, key_info=kba)], opreturn_hex=f13_a, version=0x7100)
    st_2b_c, err_2b_c = v.verify_origin_and_status(base_ob, clean_ch(ch_2b_ctrl))
    assert err_2b_c is None and st_2b_c is not None and st_2b_c["binding"]["name"] == "id/ba", (st_2b_c, err_2b_c)
    print(f"PASS [Class-I part-2b]: Earlier same-block u_1=0x10(A) retroactively cancels later u_2=0x13(A) (active={st_2b['binding']['name']}; H-1 control->{st_2b_c['binding']['name']})")

    # ==================================================================
    # PART 1 [Class II]: Same-block chained recovery_seal spends T_rec1 -> T_rec2 at H=749000!
    # tools/ L9448-9454 re-loops at cur_h=H -> sets recovery_burned=True AND matures T_rec1 cleanly,
    # whereas SPEC-04 §6.1(3) L258-264 omits same-height re-looping!
    # ==================================================================
    ch_p1 = copy.deepcopy(ch)
    add_name(ch_p1, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600)
    r1_reg, r2_reg = {"txid": h32("r1-fu"), "vout": 0}, {"txid": h32("r2-fu"), "vout": 0}
    add_name(ch_p1, "id/rec1", r1_reg, krec1["owner_pol"], {"link": {"origin": oid}}, first_h=748950, upd_h=748960)
    add_name(ch_p1, "id/rec2", r2_reg, krec2["owner_pol"], {"link": {"origin": oid}}, first_h=748950, upd_h=748960)
    r1_obj = {
        "binding_mode": "recovery", "genesis": GENESIS, "name": "id/rec1", "network": "main",
        "next_recovery_policy": rec_pol, "next_recovery_vout": 1, "origin_id": oid,
        "owner_policy": krec1["owner_pol"], "registration": r1_reg, "seq": 2, "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    trec1, trec2 = h32("trec1-same-h"), h32("trec2-same-h")
    ch_p1["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = trec1
    add_tx(
        ch_p1, trec1, 749000,
        {"1": {"script_pubkey_hex": rec_spk, "value_sat": 1000, "spent_by_txid": trec2}},
        inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, rec_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(r1_obj), reg_txid_hex=r1_reg["txid"], reg_vout=0).hex(),
    )
    add_tx(
        ch_p1, trec2, 749000,
        {"1": {"script_pubkey_hex": rec_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": trec1, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, rec_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0c, h32("r2-cand"), reg_txid_hex=r2_reg["txid"], reg_vout=0).hex(),
    )
    ob_p1 = {**base_ob, "recovery_bindings": [r1_obj]}
    st_p1, err_p1 = v.verify_origin_and_status(ob_p1, clean_ch(ch_p1))
    assert err_p1 is None and st_p1 is not None and st_p1["binding"]["name"] == "id/rec1" and st_p1["recovery_burned"] is True, (st_p1, err_p1)
    print(f"PASS [Class-II part-1]: Same-block T_rec1->T_rec2 handled by undocumented tools/ L9448-9454 re-loop -> active={st_p1['binding']['name']}, recovery_burned={st_p1['recovery_burned']} (omitted from SPEC-04 §6.1(3))")


if __name__ == "__main__":
    main()
