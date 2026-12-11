#!/usr/bin/env python3
"""PoC for H-33 [MEDIUM-HIGH — Class I]:
All four 0x13 max_history_steps boundary & truncation-ordering defects empirically verified
against unmodified tools/seallink_verifier.py (using max_history_steps = 4 to model 16,384):

  1. Defect (1) — b2_reg #cap (16,384) same-height Step-3 off-by-one (L6962):
     b2_reg has cap-1 (3) updates at h < h_13 + D and confirms Step-3 activation (#4) at
     exact maturity H == h_13 + D. _check_b2_onchain_invariant counts <= H (4 > 3) ->
     falsely aborts as aborted_b2_invalid!
     Negative control: Confirming the exact same #4 Step-3 at H + 1 succeeds -> ADMIT!
  2. Defect (2) — B_1 #cap (u_idx == cap - 1) zero-cancel trap (L8443, L8075, L9207):
     B_1 opens 0x13 at update #cap (u_idx == 3, allowed by L8443). Live owner's 0x10 cancel
     at #cap+1 (u_idx == 4) is IGNORED by L8075 (locking B_1 in RECOVERY_FORBIDDEN during
     the entire delay window!), then at maturity H L9207 aborts 0x13 and L9535 permanently
     bricks B_1 with ORIGIN_STATUS_INCOMPLETE!
  3. Defect (3) — Post-deadline B_1 #(cap+1) at H == h_13 + D aborts 0x13 (L9207):
     B_1 is clean (<= cap) across the entire 0x10 window [h_13, h_13 + D - 1], yet spam
     update #(cap+1) on B_1 at exact maturity H == h_13 + D (AFTER 0x10 closed!) hits
     L9207 `_binding_history_over_cap(nrec_b1_mat, H)` (closed <= H) -> falsely aborts
     0x13 and bricks B_1 (ORIGIN_STATUS_INCOMPLETE)!
     Negative control: Same spam update at H + 1 lets 0x13 promote cleanly -> ADMIT!
  4. Defect (4) — Truncated legacy-P2PKH b2_reg hits ORIGIN_STATUS_INCOMPLETE before inertness (L8649-8679):
     When b2_reg is present in chain.names with a non-SegWit-v0 legacy P2PKH NAME_FIRSTUPDATE
     (updates[0]) followed by a SegWit u_1 (T_offer) and history_truncated=True (first_error_height <= h_13),
     L8517-8553 (_is_sw_v0_hex) is skipped and L8649-8679 fails closed ORIGIN_STATUS_INCOMPLETE
     instead of rendering non-SegWit-v0 b2_reg inert!
     Negative control: Without history_truncated, the exact same legacy-P2PKH b2_reg is inert (B_1 stays active)!

Spec citations:
  - spec/SPEC-04-origin-and-guardianship.md §6.1(2)(1)-(2) (L241-248), §6.1(4) (L265)
Impl citations:
  - tools/seallink_verifier.py L6961-6963, L8075, L8443, L8517-8553, L8649-8679, L9207, L9535
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h33:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc-h33:{label}".encode("utf-8")).hex()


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
    kb1, kb2 = kp("b1"), kp("b2")
    k_bs, k_ss = kp("bseal"), kp("sseal")

    iss_reg = {"txid": h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)

    bseal_tx, sseal_tx = h32("bseal"), h32("sseal")
    add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})

    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kb1["owner_pol"]},
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {"mode": "none"},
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

    b2_reg = {"txid": h32("b2-fu"), "vout": 0}
    offer_tx = h32("b2-offer")
    b2_obj = {
        "binding_mode": "voluntary", "consent_outpoint": {"txid": offer_tx, "vout": 1}, "delay_blocks": 144,
        "genesis": GENESIS, "name": "id/b2", "network": "main", "origin_id": oid,
        "owner_policy": kb2["owner_pol"], "registration": b2_reg, "seq": 2, "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    b2_id = sl.object_id(b2_obj)
    tx13_id = h32("b1-tx13")
    frame_13 = sl.encode_opreturn(0x13, b2_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()

    # Use max_history_steps = 4 to model the exact 16,384 boundary (cap - 1 = 3, cap = 4, cap + 1 = 5)
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], max_history_steps=4, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ob = {
        "name_binding": b1_obj, "name_binding_txid": bind_tx, "origin": orig_env,
        "origin_anchor_txid": orig_atx, "voluntary_rebind_bindings": [b2_obj],
    }

    # ==================================================================
    # DEFECT (1) [Class I]: b2_reg has cap-1=3 updates before maturity H=749144
    # and confirms Step-3 activation (#4) at exact maturity H=749144 -> FALSELY ABORTED!
    # ==================================================================
    ch_1 = copy.deepcopy(ch)
    add_name(ch_1, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[
        {"txid": tx13_id, "confirmed_height": 749000, "value": {}, "opreturn_hex": frame_13},
    ])
    b2_n1 = add_name(ch_1, "id/b2", b2_reg, kb2["owner_pol"], {}, first_h=748700, upd_h=748800, extra_updates=[
        {"txid": offer_tx, "confirmed_height": 748900, "value": {}},
        # #4th update (== cap) at EXACT maturity H == h_13 + D == 749144!
        {"txid": h32("b2-s3-same-h"), "confirmed_height": 749144, "value": {"link": {"origin": oid}}},
    ])
    add_tx(ch_1, offer_tx, 748900, {"1": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_in(ch_1, b2_n1["updates"][1]["txid"], 0, key_info=kb2)], version=0x7100)
    add_tx(ch_1, tx13_id, 749000, {}, inputs=[w_in(ch_1), w_in(ch_1, offer_tx, 1, key_info=kb2)], opreturn_hex=frame_13, version=0x7100)
    st_1, err_1 = v.verify_origin_and_status(ob, clean_ch(ch_1))
    assert err_1 is None and st_1 is not None and st_1["binding"]["name"] == "id/b1", (st_1, err_1)
    assert any(ev.get("outcome") == "aborted_b2_invalid" for ev in st_1["voluntary_rebind_events"])
    # Negative control: Moving exact same #4 Step-3 activation 1 block later to H+1=749145 -> ADMIT on id/b2!
    ch_1_ctrl = copy.deepcopy(ch_1)
    ch_1_ctrl["names"]["id/b2"]["updates"][3]["confirmed_height"] = 749145
    ch_1_ctrl["names"]["id/b2"]["updates"][3]["block_hash"] = bh(749145)
    ch_1_ctrl["names"]["id/b2"]["updates"][3]["block_time"] = ch_1_ctrl["block_times"]["749145"]
    st_1_c, err_1_c = v.verify_origin_and_status(ob, clean_ch(ch_1_ctrl))
    assert err_1_c is None and st_1_c is not None and st_1_c["binding"]["name"] == "id/b2", (st_1_c, err_1_c)
    print(f"PASS [Class-I defect-1]: b2_reg #cap same-height Step-3 at H==h_13+D falsely aborted ({st_1['voluntary_rebind_events'][-1]['outcome']}; H+1 control -> ADMIT on id/b2)")

    # ==================================================================
    # DEFECT (2) [Class I]: B_1 opens 0x13 at update #cap (u_idx=3) ->
    # B_1's 0x10 cancel at u_idx=4 is IGNORED (RECOVERY_FORBIDDEN during window!),
    # then at maturity L9207 aborts 0x13 & L9535 permanently bricks B_1!
    # ==================================================================
    ch_2 = copy.deepcopy(ch_1_ctrl)
    add_name(ch_2, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[
        {"txid": h32("b1-u2"), "confirmed_height": 748700, "value": {}},
        # u_idx = 3 (#4 == cap): 0x13 ALLOWED to open!
        {"txid": tx13_id, "confirmed_height": 749000, "value": {}, "opreturn_hex": frame_13},
        # u_idx = 4 (#5 == cap+1): live owner's 0x10 cancel at h=749010 is IGNORED!
        {"txid": h32("b1-u4-0x10"), "confirmed_height": 749010, "value": {}, "opreturn_hex": sl.encode_opreturn(0x10, b2_id).hex()},
    ])
    _, err_2_mid = v.verify_origin_and_status(ob, clean_ch(ch_2), at_height=749050)
    assert err_2_mid == "RECOVERY_FORBIDDEN", f"Expected ignored 0x10 locking B_1 in RECOVERY_FORBIDDEN, got {err_2_mid}"
    _, err_2_fin = v.verify_origin_and_status(ob, clean_ch(ch_2))
    assert err_2_fin == "ORIGIN_STATUS_INCOMPLETE", f"Expected permanent bricking of mode=none B_1, got {err_2_fin}"
    print(f"PASS [Class-I defect-2]: B_1 0x13 at u_idx=cap-1 locks out 0x10 cancel ({err_2_mid} mid-window) & permanently bricks mode=none origin ({err_2_fin})")

    # ==================================================================
    # DEFECT (3) [Class I]: B_1 clean (<= cap) across entire 0x10 window [749000, 749143],
    # then spam update #(cap+1) at exact maturity H==749144 (POST-DEADLINE!) ->
    # L9207 aborts 0x13 and L9535 permanently bricks B_1 (ORIGIN_STATUS_INCOMPLETE)!
    # ==================================================================
    ch_3 = copy.deepcopy(ch_1_ctrl)
    add_name(ch_3, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[
        {"txid": h32("b1-u2-d3"), "confirmed_height": 748700, "value": {}},
        {"txid": tx13_id, "confirmed_height": 749000, "value": {}, "opreturn_hex": frame_13},
        # Update #5 (> cap) lands at EXACT maturity H == 749144 (after 0x10 window closed at 749143!)
        {"txid": h32("b1-u4-at-H"), "confirmed_height": 749144, "value": {}},
    ])
    _, err_3 = v.verify_origin_and_status(ob, clean_ch(ch_3))
    assert err_3 == "ORIGIN_STATUS_INCOMPLETE", err_3
    # Negative control: Same update #5 landing at H+1 (749145) lets 0x13 promote cleanly onto id/b2!
    ch_3_ctrl = copy.deepcopy(ch_3)
    ch_3_ctrl["names"]["id/b1"]["updates"][4]["confirmed_height"] = 749145
    ch_3_ctrl["names"]["id/b1"]["updates"][4]["block_hash"] = bh(749145)
    ch_3_ctrl["names"]["id/b1"]["updates"][4]["block_time"] = ch_3_ctrl["block_times"]["749145"]
    st_3_c, err_3_c = v.verify_origin_and_status(ob, clean_ch(ch_3_ctrl))
    assert err_3_c is None and st_3_c is not None and st_3_c["binding"]["name"] == "id/b2", (st_3_c, err_3_c)
    print(f"PASS [Class-I defect-3]: Post-deadline B_1 #(cap+1) at H==h_13+D falsely aborts 0x13 & bricks origin ({err_3}; H+1 control -> ADMIT on id/b2)")

    # ==================================================================
    # DEFECT (4) [Class I]: Truncated b2_reg in chain.names whose NAME_FIRSTUPDATE is
    # legacy P2PKH (non-SegWit-v0!) + SegWit u_1 (T_offer) triggers ORIGIN_STATUS_INCOMPLETE
    # at L8649-8679 instead of rendering non-SegWit-v0 b2_reg inert!
    # ==================================================================
    ch_4 = copy.deepcopy(ch)
    add_name(ch_4, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[
        {"txid": tx13_id, "confirmed_height": 749000, "value": {}, "opreturn_hex": frame_13},
    ])
    p2pkh_spk = bytes.fromhex("76a914" + "22" * 20 + "88ac")
    rand_b2 = sl.sha256(b"rand-b2-p2pkh")[:20]
    s_fu_p2pkh = sl.encode_name_output("NAME_FIRSTUPDATE", p2pkh_spk, name=b"id/b2", rand=rand_b2, value=b"{}")
    s_u1_sw = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(kb2["p2wpkh_spk"]), name=b"id/b2", value=b"{}")
    ch_4["names"]["id/b2"] = {
        "registration": copy.deepcopy(b2_reg),
        "history_truncated": True,
        "first_error_height": 748950,
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE", "txid": b2_reg["txid"], "vout": 0,
                "confirmed_height": 748700, "block_hash": bh(748700), "block_time": ch_4["block_times"]["748700"],
                "firstupdate_self_funded": True,
                "owner_policy": {"kind": "unsupported_script", "spk_hex": p2pkh_spk.hex()},
                "output_script_hex": s_fu_p2pkh.hex(),
            },
            {
                "op": "NAME_UPDATE", "txid": offer_tx, "vout": 0,
                "confirmed_height": 748900, "block_hash": bh(748900), "block_time": ch_4["block_times"]["748900"],
                "owner_policy": kb2["owner_pol"],
                "output_script_hex": s_u1_sw.hex(),
                "prev_input": {
                    "txid": b2_reg["txid"], "vout": 0,
                    "witness_policy": {"kind": "unsupported_script", "spk_hex": p2pkh_spk.hex()},
                    "sighash_bytes": [0x01],
                },
            },
        ],
    }
    add_tx(ch_4, offer_tx, 748900, {"0": {"script_pubkey_hex": s_u1_sw.hex(), "value_sat": 1000}, "1": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_in(ch_4)], version=0x7100)
    add_tx(ch_4, tx13_id, 749000, {}, inputs=[w_in(ch_4), w_in(ch_4, offer_tx, 1, key_info=kb2)], opreturn_hex=frame_13, version=0x7100)
    _, err_4 = v.verify_origin_and_status(ob, clean_ch(ch_4))
    assert err_4 == "ORIGIN_STATUS_INCOMPLETE", err_4
    # Negative control: Same legacy-P2PKH b2_reg WITHOUT truncation is inert -> B_1 stays active!
    ch_4_ctrl = copy.deepcopy(ch_4)
    ch_4_ctrl["names"]["id/b2"]["history_truncated"] = False
    ch_4_ctrl["names"]["id/b2"].pop("first_error_height", None)
    st_4_c, err_4_c = v.verify_origin_and_status(ob, clean_ch(ch_4_ctrl))
    assert err_4_c is None and st_4_c is not None and st_4_c["binding"]["name"] == "id/b1", (st_4_c, err_4_c)
    print(f"PASS [Class-I defect-4]: Truncated legacy-P2PKH b2_reg in chain.names fails closed ({err_4}) before inertness check (untruncated control -> inert, active=id/b1)")


if __name__ == "__main__":
    main()
