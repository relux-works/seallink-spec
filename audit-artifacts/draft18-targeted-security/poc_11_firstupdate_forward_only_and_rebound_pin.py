#!/usr/bin/env python3
"""PoC 11 (MEDIUM/LOW): Two edge-case regressions in origin verification:
  (A) `_get_indexed_events` (seallink_verifier.py:5459) skips `updates[0]` (`NAME_FIRSTUPDATE`
      with `firstupdate_self_funded=True`), swallowing forward-only critical `0x15..0x1f`
      frames on first-only names in `verify_origin_and_status`, whereas `resolve_name` refuses
      `CHAIN_FRAME_UNSUPPORTED` (M-02 inconsistency).
  (B) `_verify_rebound_pin` (seallink_verifier.py:3051) fails to forward `origin_bundles_by_oid`
      to `verify_origin_and_status`, breaking verification whenever a resolved actor's origin
      has a guardian whose own name is origin-bound (requiring nested lookup in
      `origin_bundles_by_oid`).

Exit code 0 iff BOTH defects AND negative controls reproduce cleanly.
"""

from __future__ import annotations

import copy
import sys

from _audit_helpers import MAIN_GENESIS, add_name, add_tx, clean_ch, h32, kp, make_chain, make_verifier, sl, w_input


def test_part_a_firstupdate_swallows_0x15() -> None:
    ch = make_chain(tip_h=750500)
    ki_o, ki_cred = kp("c11a-io"), kp("c11a-ic")
    kb1_o, k_bs, k_ss = kp("c11a-b1"), kp("c11a-bs"), kp("c11a-ss")

    iss_reg = {"txid": h32("c11a-iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)

    bseal_tx, sseal_tx = h32("c11a-bs"), h32("c11a-ss")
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
        "request_sha256": h32("c11a-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kb1_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = h32("c11a-atx")
    add_tx(ch, orig_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    b1_reg = {"txid": h32("c11a-b1-fu"), "vout": 0}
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
    bind_tx = h32("c11a-bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(ch, bind_tx, 748500, {}, inputs=[w_input(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0C, sl.object_id(b1_obj)).hex())

    # First-only self-funded name carrying a valid forward-only critical 0x15 SLNK OP_RETURN frame on updates[0]!
    frame_15 = (b"\x6a\x05SLNK\x15\x22\x01" + b"\xaa" * 32 + b"\x00").hex()
    assert sl.decode_opreturn_with_criticality(bytes.fromhex(frame_15)) == {"action": "0x15", "critical_scope": "forward_only"}
    rec_b1 = add_name(
        ch,
        "id/b1",
        b1_reg,
        kb1_o["owner_pol"],
        {"link": {"origin": oid}},
        first_h=748400,
        first_only=True,
        firstupdate_self_funded=True,
    )
    rec_b1["updates"][0]["opreturn_hex"] = frame_15

    v = make_verifier(trusted_origin_issuer_pins=[iss_pin])
    ob = {"name_binding": b1_obj, "name_binding_txid": bind_tx, "origin": orig_env, "origin_anchor_txid": orig_atx}

    # POSITIVE CONTROL A: verify_origin_and_status swallows 0x15 on updates[0] -> ADMIT!
    st_pos, err_pos = v.verify_origin_and_status(ob, clean_ch(ch))
    # NEGATIVE CONTROL A1: resolve_name on the EXACT SAME name refuses ORIGIN_STATUS_INCOMPLETE!
    nr_neg, err_rn = v.resolve_name("id/b1", clean_ch(ch))
    print(f"[POS-A]  verify_origin_and_status (0x15 on updates[0]): err={err_pos!r}, active={st_pos['binding']['name'] if st_pos else None}")
    print(f"[NEG-A1] resolve_name             (0x15 on updates[0]): err={err_rn!r}")
    assert err_pos is None and st_pos is not None, (st_pos, err_pos)
    assert nr_neg is None and err_rn == "ORIGIN_STATUS_INCOMPLETE", (nr_neg, err_rn)

    # NEGATIVE CONTROL A2: Putting the exact same 0x15 on updates[2] IS caught by verify_origin_and_status!
    ch_u1 = copy.deepcopy(ch)
    add_name(
        ch_u1,
        "id/b1",
        b1_reg,
        kb1_o["owner_pol"],
        {"link": {"origin": oid}},
        first_h=748400,
        upd_h=748600,
        extra_updates=[{"txid": h32("c11a-u2-15"), "confirmed_height": 748700, "value": {"link": {"origin": oid}}, "opreturn_hex": frame_15}],
    )
    st_u1, err_u1 = v.verify_origin_and_status(ob, clean_ch(ch_u1))
    print(f"[NEG-A2] verify_origin_and_status (0x15 on updates[2]): err={err_u1!r}")
    assert st_u1 is None and err_u1 == "ORIGIN_STATUS_INCOMPLETE", (st_u1, err_u1)


def test_part_b_rebound_pin_drops_origin_bundles_by_oid() -> None:
    """_verify_rebound_pin (L3051) fails to forward origin_bundles_by_oid to verify_origin_and_status."""
    ch = make_chain(tip_h=750500)
    ki_o, ki_cred = kp("c11b-io"), kp("c11b-ic")
    kd, ka, kc, kg1_o, kg1_gr, kg1_s, kw_o = (
        kp("c11b-d"), kp("c11b-a"), kp("c11b-c"), kp("c11b-g1o"), kp("c11b-g1gr"), kp("c11b-g1s"), kp("c11b-wo")
    )
    k_gbs, k_gss, k_wbs, k_wss = kp("c11b-gbs"), kp("c11b-gss"), kp("c11b-wbs"), kp("c11b-wss")

    iss_reg = {"txid": h32("c11b-iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)

    # 1. Guardian id/g1 has its OWN person origin (g_oid)!
    gbs_tx, gss_tx = h32("c11b-gbs"), h32("c11b-gss")
    add_tx(ch, gbs_tx, 748150, {"0": {"script_pubkey_hex": k_gbs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, gss_tx, 748150, {"0": {"script_pubkey_hex": k_gss["p2wpkh_spk"], "value_sat": 1000}})
    g_orig_p = {
        "binding_seal": {"script_policy": k_gbs["owner_pol"], "txid": gbs_tx, "vout": 0},
        "claims": {"intended_name": "id/g1", "intended_owner_policy": kg1_o["owner_pol"]},
        "genesis": MAIN_GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "person",
        "request_sha256": h32("c11b-greq"),
        "status_seal": {"script_policy": k_gss["owner_pol"], "txid": gss_tx, "vout": 0},
        "subject_initial_key": kg1_o["xonly"],
        "type": "seallink-origin/1",
    }
    g_orig_env = sl.sign_envelope(g_orig_p, [ki_cred["sk"]])
    g_oid = sl.object_id(g_orig_p)
    g_atx = h32("c11b-gatx")
    add_tx(ch, g_atx, 748200, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(g_orig_env)).hex())
    g1_reg = {"txid": h32("c11b-g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    g1_bnd = {"binding_mode": "initial", "genesis": MAIN_GENESIS, "name": "id/g1", "network": "main", "origin_id": g_oid, "owner_policy": kg1_o["owner_pol"], "registration": g1_reg, "seq": 1, "type": "seallink-name-binding/1"}
    g1_bind_tx = h32("c11b-gbind")
    ch["txs"][gbs_tx]["outputs"]["0"]["spent_by_txid"] = g1_bind_tx
    add_tx(ch, g1_bind_tx, 748300, {}, inputs=[w_input(ch, gbs_tx, 0, key_info=k_gbs)], opreturn_hex=sl.encode_opreturn(0x0C, sl.object_id(g1_bnd)).hex())
    add_name(ch, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"], "origin": g_oid}}, first_h=748250, upd_h=748350)
    ob_g1 = {"name_binding": g1_bnd, "name_binding_txid": g1_bind_tx, "origin": g_orig_env, "origin_anchor_txid": g_atx}

    # 2. Person id/ward1 has an origin with guardian id/g1, AND later emancipates (capacity="autonomous")!
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    wbs_tx, wss_tx, ros_tx, vac_tx, rseal_tx = (
        h32("c11b-wbs"), h32("c11b-wss"), h32("c11b-ros"), h32("c11b-vac"), h32("c11b-rseal")
    )
    add_tx(ch, wbs_tx, 748200, {"0": {"script_pubkey_hex": k_wbs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, wss_tx, 748200, {"0": {"script_pubkey_hex": k_wss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
    add_tx(ch, vac_tx, 748200, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
    add_tx(ch, rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
    disc_salt = h32("c11b-dsalt")
    q_one = {"den": 1, "min": 1, "num": 1}
    w_orig_p = {
        "binding_seal": {"script_policy": k_wbs["owner_pol"], "txid": wbs_tx, "vout": 0},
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
        "request_sha256": h32("c11b-wreq"),
        "status_seal": {"script_policy": k_wss["owner_pol"], "txid": wss_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    w_orig_env = sl.sign_envelope(w_orig_p, [ki_cred["sk"]])
    w_oid = sl.object_id(w_orig_p)
    w_atx = h32("c11b-watx")
    add_tx(ch, w_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(w_orig_env)).hex())
    w_reg = {"txid": h32("c11b-wfu"), "vout": 0}
    w_pin = {"name": "id/ward1", "owner_policy": kw_o["owner_pol"], "registration": w_reg}
    w_bnd = {"binding_mode": "initial", "genesis": MAIN_GENESIS, "name": "id/ward1", "network": "main", "origin_id": w_oid, "owner_policy": kw_o["owner_pol"], "registration": w_reg, "seq": 1, "type": "seallink-name-binding/1"}
    w_bind_tx = h32("c11b-wbind")
    ch["txs"][wbs_tx]["outputs"]["0"]["spent_by_txid"] = w_bind_tx
    add_tx(ch, w_bind_tx, 748500, {}, inputs=[w_input(ch, wbs_tx, 0, key_info=k_wbs)], opreturn_hex=sl.encode_opreturn(0x0C, sl.object_id(w_bnd)).hex())
    add_name(ch, "id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": w_oid}}, first_h=748400, upd_h=748600)

    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act_spk = sl.compile_script_policy(act_pol)[0].hex()
    g1_rec_p = {
        "activation_mode": "initial", "active_policy": act_pol, "active_vout": 1, "genesis": MAIN_GENESIS,
        "guardian": g1_pin, "issuer": iss_role_pin, "network": "main", "origin_id": w_oid,
        "prev_outpoint": {"txid": vac_tx, "vout": 0}, "revision": 1, "slot": 1,
        "term": {"mode": "indefinite"}, "type": "seallink-guardian/1",
    }
    g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
    g1_assent_p = {
        "expires_at": ch["block_times"]["748700"] + 3600, "genesis": MAIN_GENESIS,
        "issued_at": ch["block_times"]["748700"] - 60, "network": "main",
        "nonce": h32("c11b-g1an"), "party_id": "g1", "party_name": "id/g1", "party_role": "guardian",
        "target_id": sl.object_id(g1_rec_p), "target_type": "seallink-guardian/1", "type": "seallink-assent/1",
    }
    g1_assent_env = sl.sign_envelope(g1_assent_p, [kg1_gr["sk"]])
    act_tx = h32("c11b-act")
    sig_hex = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
    ch["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
    add_tx(
        ch, act_tx, 748700, {"1": {"script_pubkey_hex": act_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", sig_hex, sig_hex, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex(),
    )
    ob_ward = {
        "guardian_assents": [g1_assent_env],
        "guardian_records": [g1_rec_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": disc_salt}},
        "name_binding": w_bnd,
        "name_binding_txid": w_bind_tx,
        "origin": w_orig_env,
        "origin_anchor_txid": w_atx,
    }
    bundles = {w_oid: ob_ward, g_oid: ob_g1}
    v = make_verifier(trusted_origin_issuer_pins=[iss_pin])

    # NEGATIVE CONTROL B: Direct verify_origin_and_status WITH origin_bundles_by_oid resolves guardian slot as ACTIVE!
    st_dir, err_dir = v.verify_origin_and_status(ob_ward, clean_ch(ch), origin_bundles_by_oid=bundles)
    print(f"[NEG-B] Direct verify_origin_and_status(origin_bundles_by_oid): err={err_dir!r}, slot_1_state={st_dir['slots'][1]['state'] if st_dir else None}")
    assert err_dir is None and st_dir is not None and st_dir["slots"][1]["state"] == "active", (st_dir, err_dir)

    # POSITIVE CONTROL B: Without origin_bundles_by_oid forwarded (as in _verify_rebound_pin:3051),
    # guardian g1's origin cannot be resolved so slot 1 silently degrades to `contested_burned`!
    st_drop, err_drop = v.verify_origin_and_status(ob_ward, clean_ch(ch), origin_bundles_by_oid=None)
    print(f"[POS-B1] Direct verify_origin_and_status(origin_bundles_by_oid=None): err={err_drop!r}, slot_1_state={st_drop['slots'][1]['state'] if st_drop else None}")
    assert err_drop is None and st_drop is not None and st_drop["slots"][1]["state"] == "contested_burned", (st_drop, err_drop)

    # Now make g1 have a confirmed 0x13 voluntary rebind so missing origin_bundles_by_oid causes _verify_rebound_pin to REFUSE or degrade!
    # Even simpler: check directly via a spy / subclass or check that _verify_rebound_pin calls verify_origin_and_status with origin_bundles_by_oid=None!
    seen_kwargs: list[dict] = []
    orig_vos = v.verify_origin_and_status

    def spy_vos(*args, **kwargs):
        seen_kwargs.append(dict(kwargs))
        return orig_vos(*args, **kwargs)

    v.verify_origin_and_status = spy_vos  # type: ignore[method-assign]
    nrec_w, _ = v.resolve_name("id/ward1", clean_ch(ch))
    assert nrec_w is not None
    _ = v._verify_rebound_pin(nrec_w, w_pin, None, clean_ch(ch), origin_bundles_by_oid=bundles, enforce_origin_if_bound=True)
    print(f"[POS-B2] _verify_rebound_pin forwarded kwargs to verify_origin_and_status: {seen_kwargs}")
    assert seen_kwargs and seen_kwargs[0].get("origin_bundles_by_oid") is None, seen_kwargs


def main() -> int:
    test_part_a_firstupdate_swallows_0x15()
    test_part_b_rebound_pin_drops_origin_bundles_by_oid()
    print("SUCCESS: PoC 11 reproduced BOTH updates[0] 0x15 swallow and _verify_rebound_pin origin_bundles_by_oid drop.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
