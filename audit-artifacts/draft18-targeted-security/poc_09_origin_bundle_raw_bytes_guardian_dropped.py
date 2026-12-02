#!/usr/bin/env python3
"""PoC 09 (MEDIUM): Raw JCS bytes in origin_bundle silently dropped for guardian_records,
guardian_assents, and roster_records (M-01 incomplete closure).

Target: tools/seallink_verifier.py:6167-6198
Ref:    SPEC-04 / R17-1 M-01

Demonstrates that while draft.18 added raw `bytes`/`bytearray` support for `origin`, `card`,
`name_binding`, `binding_records`, `voluntary_rebind_bindings`, and `capacity_records`,
lines 6167-6198 still filter `roster_records`, `guardian_records`, and `guardian_assents`
with `isinstance(..., dict)` ONLY — silently discarding canonical JCS `bytes` wire objects!
Impact:
  - Passing canonical JCS `bytes` for `guardian_records` or `guardian_assents` silently drops
    them and falsely marks a valid active guardian slot as `contested_burned`!
  - Passing canonical JCS `bytes` for `roster_records` (when a roster transition exists)
    silently drops it and refuses `ORIGIN_STATUS_INCOMPLETE`!

Exit code 0 iff bug AND negative control reproduce cleanly.
"""

from __future__ import annotations

import sys

from _audit_helpers import MAIN_GENESIS, add_name, add_tx, clean_ch, h32, kp, make_chain, make_verifier, sl, w_input


def main() -> int:
    ch = make_chain(tip_h=750500)
    ki_o, ki_cred = kp("c09-io"), kp("c09-ic")
    k_bs, k_ss = kp("c09-bs"), kp("c09-ss")
    kd, ka, kc, kg1_o, kg1_gr, kg1_s, kw_o = (
        kp("c09-d"), kp("c09-a"), kp("c09-c"), kp("c09-g1o"), kp("c09-g1gr"), kp("c09-g1s"), kp("c09-wo")
    )

    iss_reg = {"txid": h32("c09-iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)

    g1_reg = {"txid": h32("c09-g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    add_name(ch, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, first_h=748000, upd_h=748100)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = (
        h32("c09-bseal"), h32("c09-sseal"), h32("c09-ros"), h32("c09-vac"), h32("c09-rseal")
    )
    add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
    add_tx(ch, vac_tx, 748200, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
    add_tx(ch, rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})

    disc_salt = h32("c09-disc-salt")
    q_one = {"den": 1, "min": 1, "num": 1}
    w_orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": MAIN_GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 144,
            "arbiter_pk": ka["pk33"],
            "challenger_pk": kc["pk33"],
            "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
            "slots": [{"initial_guardian_commitment": sl.clause_commit(disc_salt, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
        },
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0},
        },
        "network": "main",
        "origin_class": "agent",
        "request_sha256": h32("c09-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    w_orig_env = sl.sign_envelope(w_orig_p, [ki_cred["sk"]])
    w_oid = sl.object_id(w_orig_p)
    w_atx = h32("c09-orig-atx")
    add_tx(ch, w_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(w_orig_env)).hex())

    w_reg = {"txid": h32("c09-w-fu"), "vout": 0}
    w_bnd = {
        "binding_mode": "initial",
        "genesis": MAIN_GENESIS,
        "name": "id/ward1",
        "network": "main",
        "origin_id": w_oid,
        "owner_policy": kw_o["owner_pol"],
        "registration": w_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    w_bind_tx = h32("c09-bind-tx")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = w_bind_tx
    add_tx(ch, w_bind_tx, 748500, {}, inputs=[w_input(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0C, sl.object_id(w_bnd)).hex())
    add_name(ch, "id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": w_oid}}, first_h=748400, upd_h=748600)

    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act_spk = sl.compile_script_policy(act_pol)[0].hex()
    g1_rec_p = {
        "activation_mode": "initial",
        "active_policy": act_pol,
        "active_vout": 1,
        "genesis": MAIN_GENESIS,
        "guardian": g1_pin,
        "issuer": iss_role_pin,
        "network": "main",
        "origin_id": w_oid,
        "prev_outpoint": {"txid": vac_tx, "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
    g1_assent_p = {
        "expires_at": ch["block_times"]["748700"] + 3600,
        "genesis": MAIN_GENESIS,
        "issued_at": ch["block_times"]["748700"] - 60,
        "network": "main",
        "nonce": h32("c09-g1-n"),
        "party_id": "g1",
        "party_name": "id/g1",
        "party_role": "guardian",
        "target_id": sl.object_id(g1_rec_p),
        "target_type": "seallink-guardian/1",
        "type": "seallink-assent/1",
    }
    g1_assent_env = sl.sign_envelope(g1_assent_p, [kg1_gr["sk"]])
    act_tx = h32("c09-act-tx")
    sig_hex = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
    ch["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
    add_tx(
        ch,
        act_tx,
        748700,
        {"1": {"script_pubkey_hex": act_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", sig_hex, sig_hex, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex(),
    )

    v = make_verifier(trusted_origin_issuer_pins=[iss_pin])

    # NEGATIVE CONTROL: Decoded Python dicts -> valid active guardian slot!
    ob_dicts = {
        "guardian_assents": [g1_assent_env],
        "guardian_records": [g1_rec_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": disc_salt}},
        "name_binding": w_bnd,
        "name_binding_txid": w_bind_tx,
        "origin": w_orig_env,
        "origin_anchor_txid": w_atx,
    }
    st_dict, err_dict = v.verify_origin_and_status(ob_dicts, clean_ch(ch))
    print(f"[NEG] origin_bundle with dicts:     err={err_dict!r}, slot_1_state={st_dict['slots'][1]['state'] if st_dict else None}")
    assert err_dict is None and st_dict is not None and st_dict["slots"][1]["state"] == "active", (st_dict, err_dict)

    # POSITIVE CONTROL 1: Raw canonical JCS bytes for origin/name_binding WORK, but raw JCS bytes for guardian_records/guardian_assents are silently dropped -> false contested_burned!
    ob_bytes_g = {
        "guardian_assents": [sl.jcs_encode(g1_assent_env)],
        "guardian_records": [sl.jcs_encode(g1_rec_env)],
        "initial_guardian_disclosures": {"1": {"salt_hex": disc_salt}},
        "name_binding": sl.jcs_encode(w_bnd),
        "name_binding_txid": w_bind_tx,
        "origin": sl.jcs_encode(w_orig_env),
        "origin_anchor_txid": w_atx,
    }
    st_bg, err_bg = v.verify_origin_and_status(ob_bytes_g, clean_ch(ch))
    print(f"[POS-1] origin_bundle with raw JCS bytes (guardian_records + guardian_assents): err={err_bg!r}, slot_1_state={st_bg['slots'][1]['state'] if st_bg else None}")
    assert err_bg is None and st_bg is not None and st_bg["slots"][1]["state"] == "contested_burned", (st_bg, err_bg)

    # POSITIVE CONTROL 2: Raw JCS bytes for guardian_assents ONLY (guardian_records as dict) -> ALSO falsely marks slot contested_burned!
    ob_bytes_a = {
        **ob_dicts,
        "guardian_assents": [sl.jcs_encode(g1_assent_env)],
    }
    st_ba, err_ba = v.verify_origin_and_status(ob_bytes_a, clean_ch(ch))
    print(f"[POS-2] origin_bundle with raw JCS bytes (guardian_assents only):               err={err_ba!r}, slot_1_state={st_ba['slots'][1]['state'] if st_ba else None}")
    assert err_ba is None and st_ba is not None and st_ba["slots"][1]["state"] == "contested_burned", (st_ba, err_ba)

    print("SUCCESS: PoC 09 reproduced raw-bytes guardian_records/guardian_assents silent drop -> false contested_burned.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
