#!/usr/bin/env python3
"""PoC for H-36 [MEDIUM — Class II Spec-Only / Clean-Room Divergence]:
Empirically tests both ordering & cancellation ambiguities against unmodified tools/seallink_verifier.py:
  1. Sub-part (1) — Same-block Path-2 0x0c emancipation (H == h_promo) vs 0x13 (u_self == T_rebind):
     SPEC-04 §6.1(3) L259/L263 records establishing_u_idx only for Phase-1 handover blocks,
     omitting Phase-2 H == h_promo Path-2 emancipation.
     tools/ L8418-8420 & L9370-9392 record emancipation_txid in Phase 2 -> when B_rec's
     updates[1] at H == h_promo IS T_rebind (0x13, value="{}"), tools/ emancipates B_rec
     via updates[1] AND rejects T_rebind via `idx13 > act_order_idx` (1 > 1 False)!
     Negative control: updates[1] plain u_self + updates[2] T_rebind at H == h_promo opens 0x13 cleanly!
  2. Sub-part (2) — Rotated-key 0x10 on b2_reg:
     SPEC-04 §6.1(2) L256 clarifies successor-policy 0x10 strictly for B_1, omitting b2_reg.
     tools/ L8839 enforces `exp_prev_spk_hex = pending_reb["b2_spk_hex"]` on b2_reg ->
     a rotated-key 0x10 on b2_reg (P_2 -> P_2_new -> 0x10) is IGNORED, locking B_1 in
     RECOVERY_FORBIDDEN until h_13 + D (up to 35,000 blocks)!
     Negative control: Identical rotated-key 0x10 on B_1 (P_1 -> P_1_new -> 0x10) cancels
     immediately via L8829 (`exp_prev_spk_hex=None`) -> B_1 restored!

Spec citations:
  - spec/SPEC-04-origin-and-guardianship.md §5.1 (L193), §6.1(2) (L243, L256), §6.1(3) (L259, L260, L263)
Impl citations:
  - tools/seallink_verifier.py L8418-8420, L8822-8841, L9370-9396
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "300602010102010101"


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h36:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc-h36:{label}".encode("utf-8")).hex()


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


def add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int, upd_h: int, extra_updates: list[dict[str, Any]] | None = None, first_only: bool = False) -> dict[str, Any]:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h, extra_updates=extra_updates, first_only=first_only, firstupdate_self_funded=True)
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
    kw_g, k_adult, kb3, kb3_new, k_adult_new = kp("wg"), kp("adult"), kp("b3"), kp("b3-new"), kp("adult-new")
    kd, ka, kc, kg1_o, kg1_gr, k_bs, k_ss = kp("disp"), kp("arb"), kp("chal"), kp("g1-o"), kp("g1-gr"), kp("bseal"), kp("sseal")

    iss_reg = {"txid": h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)

    g1_reg = {"txid": h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    add_name(ch, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, first_h=748000, upd_h=748100)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()

    bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = h32("bseal"), h32("sseal"), h32("ros"), h32("vac"), h32("rseal")
    add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(ch, vac_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(ch, rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

    maj_t = ch["block_times"]["749000"]
    maj_salt = h32("maj-salt")
    q_one = {"den": 1, "min": 1, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {
            "intended_name": "id/ward",
            "intended_owner_policy": kw_g["owner_pol"],
            "majority_commitment": sl.clause_commit(maj_salt, {"majority_unix": maj_t}),
        },
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 144, "arbiter_pk": ka["pk33"], "challenger_pk": kc["pk33"], "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
            "revision": 1, "revision_size": 1,
            "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
            "slots": [{"initial_guardian_commitment": sl.clause_commit(h32("g1-s"), g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
        },
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"], "delay_blocks": 144, "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed", "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0},
        },
        "network": "main", "origin_class": "person", "request_sha256": h32("req-w"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kw_g["xonly"], "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = h32("orig-atx")
    add_tx(ch, orig_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    w_reg = {"txid": h32("w-fu"), "vout": 0}
    b1_obj = {
        "binding_mode": "initial", "genesis": GENESIS, "name": "id/ward", "network": "main",
        "origin_id": oid, "owner_policy": kw_g["owner_pol"], "registration": w_reg, "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_id = sl.object_id(b1_obj)
    bind_tx = h32("w-bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(ch, bind_tx, 748500, {}, inputs=[w_in(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, b1_id, reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name(ch, "id/ward", w_reg, kw_g["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600)

    # Path-2 0x0c at h_rec=749050 -> matures at H_promo = 749194 (block_time >= maj_t)
    rec_reg = {"txid": h32("brec-fu"), "vout": 0}
    b_rec = {
        "binding_mode": "recovery", "genesis": GENESIS, "name": "id/adult-rec", "network": "main",
        "next_recovery_policy": vac_pol, "next_recovery_vout": 1, "origin_id": oid,
        "owner_policy": k_adult["owner_pol"], "registration": rec_reg, "seq": 2, "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    b_rec_id = sl.object_id(b_rec)
    rec_tx = h32("rectx")
    ch["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec_tx
    add_tx(ch, rec_tx, 749050, {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}}, inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}], opreturn_hex=sl.encode_opreturn(0x0c, b_rec_id, reg_txid_hex=rec_reg["txid"], reg_vout=0).hex())

    # Voluntary rebind target B_3 for post-emancipation 0x13
    b3_reg = {"txid": h32("b3-fu"), "vout": 0}
    off3_tx = h32("b3-offer")
    b3_obj = {
        "binding_mode": "voluntary", "consent_outpoint": {"txid": off3_tx, "vout": 1}, "delay_blocks": 144,
        "genesis": GENESIS, "name": "id/b3", "network": "main", "origin_id": oid,
        "owner_policy": kb3["owner_pol"], "registration": b3_reg, "seq": 3, "supersedes_binding_id": b_rec_id,
        "type": "seallink-name-binding/1",
    }
    b3_id = sl.object_id(b3_obj)
    f13_b3 = sl.encode_opreturn(0x13, b3_id, b2_reg_txid_hex=b3_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    b3_nrec = add_name(ch, "id/b3", b3_reg, kb3["owner_pol"], {}, first_h=749000, upd_h=749020, extra_updates=[
        {"txid": off3_tx, "confirmed_height": 749100, "value": {}},
        {"txid": h32("b3-step3"), "confirmed_height": 749350, "value": {"link": {"origin": oid}}},
    ])
    add_tx(ch, off3_tx, 749100, {"1": {"script_pubkey_hex": kb3["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_in(ch, b3_nrec["updates"][1]["txid"], 0, key_info=kb3)], version=0x7100)

    v = sv.Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ob = {
        "majority_salt_hex": maj_salt, "name_binding": b1_obj, "name_binding_txid": bind_tx,
        "opened_majority_unix": maj_t, "origin": orig_env, "origin_anchor_txid": orig_atx,
        "recovery_bindings": [b_rec], "voluntary_rebind_bindings": [b3_obj],
    }

    # ==================================================================
    # SUB-PART (1) [Class II]: Same-block Path-2 emancipation (H == 749194) where
    # updates[1] IS T_rebind (co-loading u_self == T_rebind):
    # tools/ L8420 + L9370-9392 emancipate via updates[1] AND block T_rebind!
    # ==================================================================
    ch_1 = copy.deepcopy(ch)
    t13_coload = h32("t13-coload")
    add_name(ch_1, "id/adult-rec", rec_reg, k_adult["owner_pol"], {"link": {"origin": oid}}, first_h=749020, upd_h=749194, first_only=True, extra_updates=[
        {"txid": t13_coload, "confirmed_height": 749194, "value": {}, "opreturn_hex": f13_b3},
    ])
    add_tx(ch_1, t13_coload, 749194, {}, inputs=[w_in(ch_1), w_in(ch_1, off3_tx, 1, key_info=kb3)], opreturn_hex=f13_b3, version=0x7100)
    st_1, err_1 = v.verify_origin_and_status(ob, clean_ch(ch_1))
    assert err_1 is None and st_1 is not None and st_1["capacity"] == "autonomous" and st_1["binding"]["name"] == "id/adult-rec", (st_1, err_1)
    assert any(ev.get("outcome") == "rejected" and ev.get("txid") == t13_coload for ev in st_1["voluntary_rebind_events"])
    # Negative control: updates[1] = plain u_self at 749194, updates[2] = T_rebind at 749194 -> 0x13 OPENS & promotes id/b3!
    ch_1_ctrl = copy.deepcopy(ch)
    add_name(ch_1_ctrl, "id/adult-rec", rec_reg, k_adult["owner_pol"], {"link": {"origin": oid}}, first_h=749020, upd_h=749194, extra_updates=[
        {"txid": t13_coload, "confirmed_height": 749194, "value": {}, "opreturn_hex": f13_b3},
    ])
    add_tx(ch_1_ctrl, t13_coload, 749194, {}, inputs=[w_in(ch_1_ctrl), w_in(ch_1_ctrl, off3_tx, 1, key_info=kb3)], opreturn_hex=f13_b3, version=0x7100)
    st_1c, err_1c = v.verify_origin_and_status(ob, clean_ch(ch_1_ctrl))
    assert err_1c is None and st_1c is not None and st_1c["binding"]["name"] == "id/b3", (st_1c, err_1c)
    print(f"PASS [Class-II sub-part-1]: Phase-2 u_self==T_rebind co-loading blocked by tools/ L8420/L9392 (active=id/adult-rec; separate u_self+T_rebind -> active={st_1c['binding']['name']}) — omitted from SPEC-04 §6.1(3)")

    # ==================================================================
    # SUB-PART (2) [Class II]: Rotated-key 0x10 on b2_reg (id/b3) vs B_1 (id/adult-rec)!
    # On b2_reg: P_2 -> P_2_new -> 0x10(b3_id) at h=749210 is IGNORED by L8839 (exp_prev_spk_hex),
    # leaving active id/adult-rec locked in RECOVERY_FORBIDDEN at at_height=749250!
    # Negative control: Identical rotated-key 0x10 on B_1 restores id/adult-rec immediately at 749250!
    # ==================================================================
    ch_2_b2 = copy.deepcopy(ch_1_ctrl)
    add_name(ch_2_b2, "id/b3", b3_reg, kb3["owner_pol"], {}, first_h=749000, upd_h=749020, extra_updates=[
        {"txid": off3_tx, "confirmed_height": 749100, "value": {}},
        {"txid": h32("b3-rot-xfer"), "confirmed_height": 749200, "owner_policy": kb3_new["owner_pol"], "value": {}},
        {"txid": h32("b3-rot-0x10"), "confirmed_height": 749210, "owner_policy": kb3_new["owner_pol"], "value": {}, "opreturn_hex": sl.encode_opreturn(0x10, b3_id).hex()},
    ])
    _, err_2_b2 = v.verify_origin_and_status(ob, clean_ch(ch_2_b2), at_height=749250)
    assert err_2_b2 == "RECOVERY_FORBIDDEN", f"Expected L8839 to ignore b2_reg rotated-key 0x10, got {err_2_b2}"

    ch_2_b1 = copy.deepcopy(ch_1_ctrl)
    add_name(ch_2_b1, "id/adult-rec", rec_reg, k_adult["owner_pol"], {"link": {"origin": oid}}, first_h=749020, upd_h=749194, extra_updates=[
        {"txid": t13_coload, "confirmed_height": 749194, "value": {}, "opreturn_hex": f13_b3},
        {"txid": h32("b1-rot-xfer"), "confirmed_height": 749200, "owner_policy": k_adult_new["owner_pol"], "value": {}},
        {"txid": h32("b1-rot-0x10"), "confirmed_height": 749210, "owner_policy": k_adult_new["owner_pol"], "value": {}, "opreturn_hex": sl.encode_opreturn(0x10, b3_id).hex()},
    ])
    st_2_b1, err_2_b1 = v.verify_origin_and_status(ob, clean_ch(ch_2_b1), at_height=749250)
    assert err_2_b1 is None and st_2_b1 is not None and st_2_b1["binding"]["name"] == "id/adult-rec", (st_2_b1, err_2_b1)
    print(f"PASS [Class-II sub-part-2]: Rotated-key 0x10 on b2_reg ignored by L8839 ({err_2_b2} until h_13+D), whereas on B_1 cancels immediately -> ADMIT (omitted from SPEC-04 §6.1(2) L256)")


if __name__ == "__main__":
    main()
