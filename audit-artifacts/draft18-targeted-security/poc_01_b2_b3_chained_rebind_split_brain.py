#!/usr/bin/env python3
"""PoC 01 (BLOCKER): Chained 0x13 (B_1 -> B_2 -> B_3) split-brain & unverified/garbage B_2 laundering.

Target: tools/seallink_verifier.py:5844-5887, 5979-5986, 4527-4542
Ref:    SPEC-04 §6.1 / R17-1 B-01 / D18-DEC-2

Demonstrates TWO critical failures on unmodified 4522c4baa63ca309034258e32f49db1fb4e2ef15:
  1. Consensus Split-Brain:
     When B_1 -> B_2 matures on-chain, B_2 activates Step 3 on-chain, and B_2 -> B_3
     matures + activates on-chain, if B_2's off-chain preimage matching cand_id_B2 is
     INVALID (e.g. wrong origin_id / wrong seq / wrong consent_outpoint / malformed JSON):
       - Verifier A (NOT shown B_2 JSON, only B_1 + B_3):
           Phase 1 sets active_binding=None, active_binding_invalid=False (L5846-5847).
           Phase 4 (B_2 -> B_3) checks `not active_binding_invalid` (L5985) -> True!
           B_3 matures with active_binding=B_3, active_binding_invalid=False -> ADMIT (id/b3)!
       - Verifier B (shown the exact invalid B_2 JSON matching cand_id_B2):
           Phase 1 sets active_binding=None, active_binding_invalid=True (L5847/5886).
           Phase 4 (B_2 -> B_3) checks `not active_binding_invalid` (L5985) -> False!
           B_2 -> B_3 is REJECTED -> REFUSE ORIGIN_BINDING_INVALID!
     Two conformant verifiers on IDENTICAL on-chain state diverge (ADMIT vs REFUSE)!
  2. Garbage B_2 Commitment Laundering:
     Even when cand_id_B2 is 32 arbitrary random bytes (NO valid seallink-name-binding/1
     for B_2 ever existed!), chaining B_1 -> B_2 (Step 3) -> B_3 (Step 3) launders
     the unverified B_2 hop into a clean ADMIT for B_3.

Exit code 0 iff BOTH exploits AND negative controls reproduce cleanly.
"""

from __future__ import annotations

import copy
import sys

from _audit_helpers import MAIN_GENESIS, add_name, add_tx, clean_ch, h32, kp, make_chain, make_verifier, sl, sv, w_input


def main() -> int:
    ch = make_chain(tip_h=751500)
    ki_o, ki_cred = kp("iss-o"), kp("iss-cred")
    kb1_o, kb2_o, kb3_o = kp("b1-own"), kp("b2-own"), kp("b3-own")
    k_bs, k_ss = kp("bseal"), kp("sseal")

    iss_reg = {"txid": h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)

    bseal_tx, sseal_tx = h32("bseal-tx"), h32("sseal-tx")
    add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})

    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kb1_o["owner_pol"]},
        "genesis": MAIN_GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "person",
        "request_sha256": h32("orig-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kb1_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = h32("orig-atx")
    add_tx(ch, orig_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    # Initial binding B_1
    b1_reg = {"txid": h32("b1-fu"), "vout": 0}
    b1_obj = {
        "binding_mode": "initial",
        "genesis": MAIN_GENESIS,
        "name": "id/b1",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb1_o["owner_pol"],
        "registration": b1_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_id = sl.object_id(b1_obj)
    bind_tx = h32("b1-bind-tx")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(
        ch,
        bind_tx,
        748500,
        {},
        inputs=[w_input(ch, bseal_tx, 0, key_info=k_bs)],
        opreturn_hex=sl.encode_opreturn(0x0C, b1_id).hex(),
    )

    # B_2 on-chain offer + invalid off-chain B_2 JSON (wrong origin_id!)
    b2_reg = {"txid": h32("b2-fu"), "vout": 0}
    offer2_tx = h32("b2-offer-tx")
    add_tx(ch, offer2_tx, 748900, {"1": {"script_pubkey_hex": kb2_o["p2wpkh_spk"], "value_sat": 1000}})

    b2_invalid_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": offer2_tx, "vout": 1},
        "delay_blocks": 144,
        "genesis": MAIN_GENESIS,
        "name": "id/b2",
        "network": "main",
        "origin_id": h32("WRONG-ORIGIN-ID"),  # INVALID off-chain B_2 JSON!
        "owner_policy": kb2_o["owner_pol"],
        "registration": b2_reg,
        "seq": 2,
        "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    b2_invalid_id = sl.object_id(b2_invalid_obj)

    # B_1 -> B_2 0x13 at H=749000 (matures at 749144)
    tx13_b1_b2 = h32("tx13-b1-b2")
    frame13_b1_b2 = sl.encode_opreturn(
        0x13, b2_invalid_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=b2_reg["vout"], delay_blocks=144
    ).hex()
    add_tx(
        ch,
        tx13_b1_b2,
        749000,
        {},
        inputs=[w_input(ch), w_input(ch, offer2_tx, 1, key_info=kb2_o)],
        opreturn_hex=frame13_b1_b2,
        version=0x7100,
    )
    add_name(
        ch,
        "id/b1",
        b1_reg,
        kb1_o["owner_pol"],
        {"link": {"origin": oid}},
        first_h=748400,
        upd_h=748600,
        extra_updates=[{"txid": tx13_b1_b2, "confirmed_height": 749000, "value": {}, "opreturn_hex": frame13_b1_b2}],
    )

    # B_3 offer + valid B_3 JSON superseding b2_invalid_id with seq=3
    b3_reg = {"txid": h32("b3-fu"), "vout": 0}
    offer3_tx = h32("b3-offer-tx")
    add_tx(ch, offer3_tx, 749180, {"1": {"script_pubkey_hex": kb3_o["p2wpkh_spk"], "value_sat": 1000}})
    b3_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": offer3_tx, "vout": 1},
        "delay_blocks": 144,
        "genesis": MAIN_GENESIS,
        "name": "id/b3",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb3_o["owner_pol"],
        "registration": b3_reg,
        "seq": 3,
        "supersedes_binding_id": b2_invalid_id,
        "type": "seallink-name-binding/1",
    }
    b3_id = sl.object_id(b3_obj)

    # B_2 Step-3 activation at H=749150, then B_2 -> B_3 0x13 at H=749200 (matures at 749344)
    tx13_b2_b3 = h32("tx13-b2-b3")
    frame13_b2_b3 = sl.encode_opreturn(
        0x13, b3_id, b2_reg_txid_hex=b3_reg["txid"], b2_reg_vout=b3_reg["vout"], delay_blocks=144
    ).hex()
    add_tx(
        ch,
        tx13_b2_b3,
        749200,
        {},
        inputs=[w_input(ch), w_input(ch, offer3_tx, 1, key_info=kb3_o)],
        opreturn_hex=frame13_b2_b3,
        version=0x7100,
    )
    add_name(
        ch,
        "id/b2",
        b2_reg,
        kb2_o["owner_pol"],
        {},
        first_h=748700,
        upd_h=748800,
        extra_updates=[
            {"txid": offer2_tx, "confirmed_height": 748900, "value": {}},
            {"txid": h32("b2-step3"), "confirmed_height": 749150, "value": {"link": {"origin": oid}}},
            {"txid": tx13_b2_b3, "confirmed_height": 749200, "value": {}, "opreturn_hex": frame13_b2_b3},
        ],
    )
    # B_3 Step-3 activation at H=749350
    add_name(
        ch,
        "id/b3",
        b3_reg,
        kb3_o["owner_pol"],
        {},
        first_h=749160,
        upd_h=749170,
        extra_updates=[
            {"txid": offer3_tx, "confirmed_height": 749180, "value": {}},
            {"txid": h32("b3-step3"), "confirmed_height": 749350, "value": {"link": {"origin": oid}}},
        ],
    )

    v = make_verifier(trusted_origin_issuer_pins=[iss_pin])
    base_ob = {
        "name_binding": b1_obj,
        "name_binding_txid": bind_tx,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
    }

    # --- POSITIVE CONTROL 1: Split-Brain on identical chain state ---
    ob_without_b2 = {**base_ob, "voluntary_rebind_bindings": [b3_obj]}
    ob_with_invalid_b2 = {**base_ob, "voluntary_rebind_bindings": [b2_invalid_obj, b3_obj]}

    st_a, err_a = v.verify_origin_and_status(ob_without_b2, clean_ch(ch), at_height=749500)
    st_b, err_b = v.verify_origin_and_status(ob_with_invalid_b2, clean_ch(ch), at_height=749500)

    print(f"[POS-1A] Verifier A (B_2 JSON withheld, only B_1+B_3): err={err_a!r}, active_name={st_a['binding']['name'] if st_a else None}")
    print(f"[POS-1B] Verifier B (invalid B_2 JSON supplied):       err={err_b!r}, active_name={st_b['binding']['name'] if st_b else None}")

    assert err_a is None and st_a is not None and st_a["binding"]["name"] == "id/b3", (st_a, err_a)
    assert err_b == "ORIGIN_BINDING_INVALID" and st_b is None, (st_b, err_b)

    # --- POSITIVE CONTROL 2: Garbage 32-byte cand_id_B2 laundered into ADMIT B_3 ---
    ch_g = copy.deepcopy(ch)
    garbage_b2_id = "de" * 32  # NO valid B_2 JSON ever existed!
    frame13_g1 = sl.encode_opreturn(
        0x13, garbage_b2_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=b2_reg["vout"], delay_blocks=144
    ).hex()
    add_tx(
        ch_g,
        tx13_b1_b2,
        749000,
        {},
        inputs=[w_input(ch_g), w_input(ch_g, offer2_tx, 1, key_info=kb2_o)],
        opreturn_hex=frame13_g1,
        version=0x7100,
    )
    add_name(
        ch_g,
        "id/b1",
        b1_reg,
        kb1_o["owner_pol"],
        {"link": {"origin": oid}},
        first_h=748400,
        upd_h=748600,
        extra_updates=[{"txid": tx13_b1_b2, "confirmed_height": 749000, "value": {}, "opreturn_hex": frame13_g1}],
    )
    b3_g_obj = {**b3_obj, "supersedes_binding_id": garbage_b2_id}
    b3_g_id = sl.object_id(b3_g_obj)
    frame13_g2 = sl.encode_opreturn(
        0x13, b3_g_id, b2_reg_txid_hex=b3_reg["txid"], b2_reg_vout=b3_reg["vout"], delay_blocks=144
    ).hex()
    add_tx(
        ch_g,
        tx13_b2_b3,
        749200,
        {},
        inputs=[w_input(ch_g), w_input(ch_g, offer3_tx, 1, key_info=kb3_o)],
        opreturn_hex=frame13_g2,
        version=0x7100,
    )
    add_name(
        ch_g,
        "id/b2",
        b2_reg,
        kb2_o["owner_pol"],
        {},
        first_h=748700,
        upd_h=748800,
        extra_updates=[
            {"txid": offer2_tx, "confirmed_height": 748900, "value": {}},
            {"txid": h32("b2-step3"), "confirmed_height": 749150, "value": {"link": {"origin": oid}}},
            {"txid": tx13_b2_b3, "confirmed_height": 749200, "value": {}, "opreturn_hex": frame13_g2},
        ],
    )
    st_g, err_g = v.verify_origin_and_status(
        {**base_ob, "voluntary_rebind_bindings": [b3_g_obj]}, clean_ch(ch_g), at_height=749500
    )
    print(f"[POS-2]  Garbage 32B cand_id_B2 (no B_2 ever existed) laundered to B_3: err={err_g!r}, active_name={st_g['binding']['name'] if st_g else None}")
    assert err_g is None and st_g is not None and st_g["binding"]["name"] == "id/b3", (st_g, err_g)

    # --- NEGATIVE CONTROLS ---
    # (N1) Stopping at H=749180 (before B_2 -> B_3 fires): withheld B_2 refuses ORIGIN_STATUS_INCOMPLETE, invalid B_2 refuses ORIGIN_BINDING_INVALID
    st_n1a, err_n1a = v.verify_origin_and_status(ob_without_b2, clean_ch(ch), at_height=749180)
    st_n1b, err_n1b = v.verify_origin_and_status(ob_with_invalid_b2, clean_ch(ch), at_height=749180)
    print(f"[NEG-1]  At H=749180 (before B_2->B_3): without B_2 -> {err_n1a!r}; with invalid B_2 -> {err_n1b!r}")
    assert st_n1a is None and err_n1a == "ORIGIN_STATUS_INCOMPLETE", (st_n1a, err_n1a)
    assert st_n1b is None and err_n1b == "ORIGIN_BINDING_INVALID", (st_n1b, err_n1b)

    # (N2) When B_2 IS genuinely valid and presented, B_1 -> B_2 -> B_3 legitimately admits B_3
    ch_ok = copy.deepcopy(ch)
    b2_valid_obj = {**b2_invalid_obj, "origin_id": oid}
    b2_valid_id = sl.object_id(b2_valid_obj)
    b3_ok_obj = {**b3_obj, "supersedes_binding_id": b2_valid_id}
    b3_ok_id = sl.object_id(b3_ok_obj)
    f_ok1 = sl.encode_opreturn(0x13, b2_valid_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=b2_reg["vout"], delay_blocks=144).hex()
    f_ok2 = sl.encode_opreturn(0x13, b3_ok_id, b2_reg_txid_hex=b3_reg["txid"], b2_reg_vout=b3_reg["vout"], delay_blocks=144).hex()
    add_tx(ch_ok, tx13_b1_b2, 749000, {}, inputs=[w_input(ch_ok), w_input(ch_ok, offer2_tx, 1, key_info=kb2_o)], opreturn_hex=f_ok1, version=0x7100)
    add_tx(ch_ok, tx13_b2_b3, 749200, {}, inputs=[w_input(ch_ok), w_input(ch_ok, offer3_tx, 1, key_info=kb3_o)], opreturn_hex=f_ok2, version=0x7100)
    add_name(ch_ok, "id/b1", b1_reg, kb1_o["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[{"txid": tx13_b1_b2, "confirmed_height": 749000, "value": {}, "opreturn_hex": f_ok1}])
    add_name(ch_ok, "id/b2", b2_reg, kb2_o["owner_pol"], {}, first_h=748700, upd_h=748800, extra_updates=[
        {"txid": offer2_tx, "confirmed_height": 748900, "value": {}},
        {"txid": h32("b2-step3"), "confirmed_height": 749150, "value": {"link": {"origin": oid}}},
        {"txid": tx13_b2_b3, "confirmed_height": 749200, "value": {}, "opreturn_hex": f_ok2},
    ])
    st_n2, err_n2 = v.verify_origin_and_status(
        {**base_ob, "voluntary_rebind_bindings": [b2_valid_obj, b3_ok_obj]}, clean_ch(ch_ok), at_height=749500
    )
    print(f"[NEG-2]  Valid B_1 -> B_2 -> B_3 with full chain: err={err_n2!r}, active_name={st_n2['binding']['name'] if st_n2 else None}")
    assert err_n2 is None and st_n2 is not None and st_n2["binding"]["name"] == "id/b3"

    print("SUCCESS: PoC 01 reproduced split-brain AND garbage B_2 laundering on draft.18.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
