#!/usr/bin/env python3
"""PoC for H-35 [MEDIUM-HIGH — Class I (sub-part 1 shallow 0x0c maturity reorg window) + Class II (sub-parts 2, 4)]:
1. Class I Exploit (Sub-part 1 — Shallow-maturity 0x0c reorg window):
   With operator_min_depth = 6, 0x0c confirms at h_rec = 748800 (D = 144 -> h_promo = 748944).
   At tip_height = 748944 (depth(h_promo) = 1 < 6; last 0x10 cancel block 748943 has depth = 2 < 6):
     - Autonomous 0x0c promotes IMMEDIATELY -> ADMIT (even though a 2-block reorg can
       retroactively insert a valid 0x10 cancel at 748943!).
     - Path-2 0x0c emancipation (with u_self confirmed earlier at 748850, depth=95 >= 6)
       ALSO promotes IMMEDIATELY -> ADMIT at depth(h_promo) = 1 < 6!
     - Negative control: A 0x10 cancel at 748943 evaluated at tip = 748944 IS refused
       CHAIN_DEPTH_INSUFFICIENT (L8163), proving the reorg-depth asymmetry!
2. Class II / III sub-part verifications:
   - Sub-part (2): Post-cancel next_recovery_vout (tools/ L8371 preserves promotion-time vout=1
     even after cancelled 0x0c #2 moves continuation seal to vout=2 -> ADMIT).
   - Sub-part (3): Cross-mode recovery/voluntary NameBinding substitution rejected (L9490/L9512 -> ORIGIN_BINDING_INVALID).
   - Sub-part (4): guardian_assent_anchors dual-key precedence (tools/ L6519 tries gid first,
     so invalid gid shadows valid content_addr -> zero_authority; unwritten in SPEC-04 §3.4(4)).

Spec citations:
  - spec/SPEC-04-origin-and-guardianship.md §3.4(4) (L130), §5.1 (L193), §6 (L211, L213, L215)
Impl citations:
  - tools/seallink_verifier.py L6519-6521, L8163, L8168-8424, L9189, L9490, L9512
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "300602010102010101"


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h35:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc-h35:{label}".encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def make_chain(tip_h: int = 748944, now: int = 1770000000) -> dict[str, Any]:
    blks = {bh(h): h for h in range(745000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(745000, tip_h + 1)}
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


def add_tx(ch: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [w_in(ch)],
        "outputs": outs,
    }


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
    h_rec = 748800
    h_promo = 748944  # h_rec + 144
    ch = make_chain(tip_h=h_promo)  # depth(h_promo) == 1 < operator_min_depth == 6!

    ki_o, ki_cred = kp("iss-o"), kp("iss-cred")
    kb1, kb2, kb3 = kp("b1"), kp("b2"), kp("b3")
    k_bs, k_ss, kd, ka, kc, kg1_o, kg1_gr, kg1_s = (
        kp("bseal"), kp("sseal"), kp("disp"), kp("arb"), kp("chal"), kp("g1-o"), kp("g1-gr"), kp("g1-s")
    )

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

    # Autonomous origin with 0x0c at h_rec=748800, maturing at h_promo=748944 == tip_height!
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
        "binding_mode": "initial", "genesis": GENESIS, "name": "id/b1", "network": "main",
        "origin_id": oid, "owner_policy": kb1["owner_pol"], "registration": b1_reg, "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_id = sl.object_id(b1_obj)
    bind_tx = h32("bind-tx")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(ch, bind_tx, 748500, {}, inputs=[w_in(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, b1_id, reg_txid_hex=b1_reg["txid"], reg_vout=0).hex())
    add_name(ch, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600)

    b2_reg = {"txid": h32("b2-fu"), "vout": 0}
    add_name(ch, "id/b2", b2_reg, kb2["owner_pol"], {"link": {"origin": oid}}, first_h=748780, upd_h=748850)
    b2_obj = {
        "binding_mode": "recovery", "genesis": GENESIS, "name": "id/b2", "network": "main",
        "next_recovery_policy": rec_pol, "next_recovery_vout": 1, "origin_id": oid,
        "owner_policy": kb2["owner_pol"], "registration": b2_reg, "seq": 2, "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    b2_id = sl.object_id(b2_obj)
    rec_tx = h32("rec-0x0c")
    ch["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec_tx
    add_tx(
        ch, rec_tx, h_rec,
        {"1": {"script_pubkey_hex": rec_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, rec_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0c, b2_id, reg_txid_hex=b2_reg["txid"], reg_vout=0).hex(),
    )

    v6 = sv.Tier1Verifier(operator_min_depth=6, trusted_origin_issuer_pins=[iss_pin], enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ob = {
        "name_binding": b1_obj, "name_binding_txid": bind_tx, "origin": orig_env,
        "origin_anchor_txid": orig_atx, "recovery_bindings": [b2_obj],
    }

    # ==================================================================
    # POSITIVE EXPLOIT (Class I — Sub-part 1): At tip_height == h_promo (depth = 1 < 6,
    # last 0x10 cancel block 748943 has depth = 2 < 6!), verify_origin_and_status
    # IMMEDIATELY promotes B_2 -> ADMIT!
    # ==================================================================
    st_sh, err_sh = v6.verify_origin_and_status(ob, clean_ch(ch))
    assert err_sh is None and st_sh is not None and st_sh["binding"]["name"] == "id/b2", (st_sh, err_sh)
    # Negative control: a 0x10 cancel at block 748943 (depth=2 < 6) IS refused CHAIN_DEPTH_INSUFFICIENT (L8163)!
    ch_10 = copy.deepcopy(ch)
    add_name(ch_10, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[
        {"txid": h32("b1-cancel-sh"), "confirmed_height": h_promo - 1, "value": {}, "opreturn_hex": sl.encode_opreturn(0x10, b2_id).hex()},
    ])
    _, err_10 = v6.verify_origin_and_status(ob, clean_ch(ch_10))
    assert err_10 == "CHAIN_DEPTH_INSUFFICIENT", err_10
    print(f"PASS [Class-I exploit-1]: Autonomous 0x0c promotes at tip==h_promo (depth=1 < operator_min_depth=6!) -> ADMIT on id/b2 (while 0x10 at h_promo-1 -> {err_10})")

    # ==================================================================
    # SUB-PART (2) [Class II]: Post-cancel next_recovery_vout preserved at promotion-time vout=1
    # even when cancelled 0x0c #2 moves active_recovery_seal to vout=2!
    # ==================================================================
    ch_s2 = make_chain(tip_h=749500)
    ch_s2["names"] = copy.deepcopy(ch["names"])
    ch_s2["txs"] = copy.deepcopy(ch["txs"])
    b3_reg = {"txid": h32("b3-fu"), "vout": 0}
    add_name(ch_s2, "id/b3", b3_reg, kb3["owner_pol"], {"link": {"origin": oid}}, first_h=749000, upd_h=749010)
    b3_id = h32("b3-cand-cancelled")
    rec_tx2 = h32("rec2-vout2")
    ch_s2["txs"][rec_tx]["outputs"]["1"]["spent_by_txid"] = rec_tx2
    # Continuation seal placed at vout = 2 (NOT vout = 1!)
    add_tx(
        ch_s2, rec_tx2, 749050,
        {"1": {"script_pubkey_hex": kb3["p2wpkh_spk"], "value_sat": 1000}, "2": {"script_pubkey_hex": rec_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": rec_tx, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, rec_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0c, b3_id, reg_txid_hex=b3_reg["txid"], reg_vout=0).hex(),
    )
    add_name(ch_s2, "id/b2", b2_reg, kb2["owner_pol"], {"link": {"origin": oid}}, first_h=748780, upd_h=748850, extra_updates=[
        {"txid": h32("b2-cancel-rec2"), "confirmed_height": 749060, "value": {}, "opreturn_hex": sl.encode_opreturn(0x10, b3_id).hex()},
    ])
    st_s2, err_s2 = v6.verify_origin_and_status(ob, clean_ch(ch_s2))
    assert err_s2 is None and st_s2 is not None and st_s2["binding"]["name"] == "id/b2" and st_s2["active_recovery_seal"]["vout"] == 2, (st_s2, err_s2)
    print("PASS [sub-part-2]: Post-cancel next_recovery_vout preserved (B_2.next_recovery_vout=1 vs active_recovery_seal.vout=2 -> ADMIT)")

    # ==================================================================
    # SUB-PART (3) [Class III]: Cross-mode voluntary NameBinding substituted into 0x0c rejected (L9490)
    # ==================================================================
    vol_fake = {
        "binding_mode": "voluntary", "consent_outpoint": {"txid": h32("fake-off"), "vout": 1}, "delay_blocks": 144,
        "genesis": GENESIS, "name": "id/b2", "network": "main", "origin_id": oid,
        "owner_policy": kb2["owner_pol"], "registration": b2_reg, "seq": 2, "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    ch_s3 = copy.deepcopy(ch)
    ch_s3["txs"][rec_tx]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x0c, sl.object_id(vol_fake), reg_txid_hex=b2_reg["txid"], reg_vout=0).hex()
    _, err_s3 = v6.verify_origin_and_status({**ob, "recovery_bindings": [vol_fake]}, clean_ch(ch_s3))
    assert err_s3 == "ORIGIN_BINDING_INVALID", err_s3
    print(f"PASS [sub-part-3]: Cross-mode voluntary NameBinding in 0x0c properly rejected -> {err_s3}")

    # ==================================================================
    # SUB-PART (4) [Class II]: guardian_assent_anchors dual-key precedence (L6519 tries gid before content_addr!)
    # ==================================================================
    ch_g = make_chain(tip_h=750000)
    add_name(ch_g, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)
    g1_reg = {"txid": h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    add_name(ch_g, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, first_h=748000, upd_h=748100)
    ros_tx, vac_tx = h32("ros"), h32("vac")
    add_tx(ch_g, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch_g, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch_g, rseal_tx, 748200, {"0": {"script_pubkey_hex": rec_spk, "value_sat": 1000}})
    add_tx(ch_g, ros_tx, 748200, {"0": {"script_pubkey_hex": rec_spk, "value_sat": 1000}})
    add_tx(ch_g, vac_tx, 748200, {"0": {"script_pubkey_hex": rec_spk, "value_sat": 1000}})
    disc_salt = h32("disc-s4")
    q_one = {"den": 1, "min": 1, "num": 1}
    w_orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kb1["owner_pol"]},
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 144, "arbiter_pk": ka["pk33"], "challenger_pk": kc["pk33"], "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
            "revision": 1, "revision_size": 1,
            "roster_seal": {"script_policy": rec_pol, "txid": ros_tx, "vout": 0},
            "slots": [{"initial_guardian_commitment": sl.clause_commit(disc_salt, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
        },
        "issuer": iss_role_pin,
        "name_recovery": {"arbiter_pk": ka["pk33"], "delay_blocks": 144, "disposer_pk": kd["pk33"], "mode": "dual_party_delayed", "recovery_seal": {"script_policy": rec_pol, "txid": rseal_tx, "vout": 0}},
        "network": "main", "origin_class": "agent", "request_sha256": h32("w-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kb1["xonly"], "type": "seallink-origin/1",
    }
    w_orig_env = sl.sign_envelope(w_orig_p, [ki_cred["sk"]])
    w_oid = sl.object_id(w_orig_p)
    w_atx = h32("w-atx")
    add_tx(ch_g, w_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(w_orig_env)).hex())
    w_bnd = {**b1_obj, "origin_id": w_oid}
    w_btx = h32("w-btx")
    ch_g["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = w_btx
    add_tx(ch_g, w_btx, 748500, {}, inputs=[w_in(ch_g, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=b1_reg["txid"], reg_vout=0).hex())
    add_name(ch_g, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": w_oid}}, first_h=748400, upd_h=748600)
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    g1_rec_p = {
        "activation_mode": "initial", "active_policy": act_pol, "active_vout": 1, "genesis": GENESIS,
        "guardian": g1_pin, "issuer": iss_role_pin, "network": "main", "origin_id": w_oid,
        "prev_outpoint": {"txid": vac_tx, "vout": 0}, "revision": 1, "slot": 1,
        "term": {"mode": "indefinite"}, "type": "seallink-guardian/1",
    }
    g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
    g1_id = sl.object_id(g1_rec_p)
    g1_as_p = {
        "expires_at": ch_g["block_times"]["748700"] + 3600, "genesis": GENESIS,
        "issued_at": ch_g["block_times"]["748700"] - 60, "network": "main",
        "nonce": h32("g1-as-n"), "party_id": "g1", "party_name": "id/g1", "party_role": "guardian",
        "target_id": g1_id, "target_type": "seallink-guardian/1", "type": "seallink-assent/1",
    }
    g1_as_env = sl.sign_envelope(g1_as_p, [kg1_gr["sk"]])
    ga_caddr = sl.content_addr(g1_as_env)
    act_tx = h32("g1-act-s4")
    ch_g["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
    add_tx(ch_g, act_tx, 748700, {"1": {"script_pubkey_hex": sl.compile_script_policy(act_pol)[0].hex(), "value_sat": 1000}}, inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, rec_ws.hex()]}], opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex())
    ga_tx = h32("ga-0x01-valid")
    add_tx(ch_g, ga_tx, 748700, {}, opreturn_hex=sl.encode_opreturn(0x01, ga_caddr).hex())
    ob_g_dual = {
        "guardian_assent_anchors": {g1_id: h32("bogus-txid"), ga_caddr: ga_tx},
        "guardian_assents": [g1_as_env], "guardian_records": [g1_rec_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": disc_salt}},
        "name_binding": w_bnd, "name_binding_txid": w_btx, "origin": w_orig_env, "origin_anchor_txid": w_atx,
    }
    st_dual, err_dual = v6.verify_origin_and_status(ob_g_dual, clean_ch(ch_g))
    assert err_dual is None and st_dual is not None and st_dual["slots"][1]["state"] == "zero_authority", (st_dual, err_dual)
    st_caddr, err_caddr = v6.verify_origin_and_status({**ob_g_dual, "guardian_assent_anchors": {ga_caddr: ga_tx}}, clean_ch(ch_g))
    assert err_caddr is None and st_caddr is not None and st_caddr["slots"][1]["state"] == "active", (st_caddr, err_caddr)
    print("PASS [Class-II sub-part-4]: guardian_assent_anchors gid-first precedence shadows valid content_addr -> zero_authority (content_addr-only -> active)")


if __name__ == "__main__":
    main()
