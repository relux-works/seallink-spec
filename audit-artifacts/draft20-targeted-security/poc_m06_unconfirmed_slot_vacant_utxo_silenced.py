"""PoC 7: Unconfirmed / missing / missing-blocks[bh] origin.guardian_policy.slots[i].vacant_utxo
silenced as contested_burned instead of failing closed ORIGIN_STATUS_INCOMPLETE (SPEC-04 §2.1 #4, D20-FIX-32).

On a 2-slot 1-of-2 ward origin:
  - Negative control: Missing blocks[bh] on roster_seal or status_seal fails closed ORIGIN_STATUS_INCOMPLETE.
  - Positive exploit: Missing tx OR missing blocks[bh] OR wrong scriptPubKey on origin.guardian_policy.slots[2].vacant_utxo
    only marks Slot 2 'contested_burned', so verify_origin_and_status() SUCCEEDS and verify_statement() ADMITS a 1-of-2
    ward statement even though origin/1's declared Slot 2 vacant_utxo is unconfirmed / missing blocks[bh]!
"""
from __future__ import annotations

import sys
from pathlib import Path
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import copy
from _harness_s2 import (
    GENESIS_MAIN,
    add_confirmed_tx,
    assert_chainview_schema_valid,
    build_autonomous_origin_env,
    h32,
    kp,
    sl,
    spend_input_for_policy,
    sv,
)


def main():
    tip_h = 748300
    env = build_autonomous_origin_env(
        tag="p7",
        tip_h=tip_h,
        min_h=748000,
        h_origin=748100,
        h_fu=748110,
        h_bind=748120,
        recovery_delay=144,
        with_recovery=True,
        with_ward=True,
        majority_unix=None,
        num_slots=2,
        quorum_min=1,
    )
    cv = env["cv"]
    oid = env["oid"]
    v = env["v"]
    s1, s2 = env["slot_info"][0], env["slot_info"][1]

    # Activate Slot 1 via 0x12 at h=748130
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(s1["g_seal"]["cpk"], env["k_disp"]["cpk"])}
    act_spk, _ = sl.compile_script_policy(act_pol)
    g1_payload = {
        "type": "seallink-guardian/1", "network": "main", "genesis": GENESIS_MAIN,
        "activation_mode": "initial", "origin_id": oid, "issuer": env["iss_pin"],
        "slot": 1, "revision": 1, "guardian": s1["g_pin"],
        "prev_outpoint": {"txid": s1["vac_tx"], "vout": 0},
        "active_vout": 0, "active_policy": act_pol, "term": {"mode": "indefinite"},
    }
    g1_env = sl.sign_envelope(g1_payload, [env["k_iss_cred"]["sk"]])
    g1_id = sl.object_id(g1_payload)
    g1_assent = sl.sign_envelope({
        "type": "seallink-assent/1", "network": "main", "genesis": GENESIS_MAIN,
        "target_type": "seallink-guardian/1", "target_id": g1_id,
        "nonce": h32("p7-g1-n"),
        "party_id": "g1", "party_role": "guardian", "party_name": s1["g_pin"]["name"],
        "issued_at": cv["block_times"]["748130"] - 60,
        "expires_at": cv["block_times"]["748130"] + 3600,
    }, [s1["g_grant"]["sk"]])
    tx_init = h32("p7-init-0x12")
    cv["txs"][s1["vac_tx"]]["outputs"]["0"]["spent_by_txid"] = tx_init
    add_confirmed_tx(
        cv, tx_init, 748130,
        {"0": {"script_pubkey_hex": act_spk.hex(), "value_sat": 1000}},
        inputs=[spend_input_for_policy(cv, s1["vac_tx"], 0, env["both_pol"])],
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_env)).hex(),
    )

    ob = copy.deepcopy(env["ob"])
    ob["guardian_records"] = [g1_env]
    ob["guardian_assents"] = [g1_assent]
    ob["initial_guardian_disclosures"] = {"1": {"salt_hex": s1["g_salt"]}}

    k_org = kp("p7-org")
    stmt_env = sl.sign_guardian_envelope(
        {
            "type": "seallink-statement/1", "network": "main", "genesis": GENESIS_MAIN,
            "issuer": {"name": "id/p7-b1", "owner_policy": env["k_b1"]["owner_pol"], "registration": {"txid": env["b1_reg_tx"], "vout": 0}},
            "statement_kind": "identity-link",
            "seq": 1,
            "subject": {
                "relation": "member-of",
                "peer": {"name": "id/p7-org", "owner_policy": k_org["owner_pol"], "registration": {"txid": h32("p7-org-reg"), "vout": 0}},
            },
            "not_before": cv["now"] - 60,
            "not_after": cv["now"] + 3600,
            "guardian_context": {"origin_id": oid, "ward_name": "id/p7-b1", "revision": 1, "event_class": "contract_assent"},
        },
        [{"slot": 1, "revision": 1, "guardian_name": s1["g_pin"]["name"], "signers": [s1["g_grant"]["sk"]]}],
    )

    # --- NEGATIVE CONTROL: Missing blocks[bh] on roster_seal fails closed ORIGIN_STATUS_INCOMPLETE ---
    cv_neg = copy.deepcopy(cv)
    cv_neg["txs"][env["ros_tx"]]["block_hash"] = h32("missing-ros-bh")
    assert_chainview_schema_valid(cv_neg)
    assert v.verify_origin_and_status(ob, sv.ChainView(cv_neg)) == (None, "ORIGIN_STATUS_INCOMPLETE")
    print("[NEGATIVE CONTROL PASS] Missing blocks[bh] on roster_seal fails closed: ORIGIN_STATUS_INCOMPLETE")

    # --- POSITIVE EXPLOIT (A): Missing blocks[bh] on origin.guardian_policy.slots[2].vacant_utxo -> ADMITS! ---
    cv_exp_bh = copy.deepcopy(cv)
    cv_exp_bh["txs"][s2["vac_tx"]]["block_hash"] = h32("missing-slot2-bh")
    assert_chainview_schema_valid(cv_exp_bh)
    st_bh, err_bh = v.verify_origin_and_status(ob, sv.ChainView(cv_exp_bh))
    assert err_bh is None and st_bh is not None and st_bh["slots"][2]["state"] == "contested_burned"
    res_bh = v.verify_statement(stmt_env, sv.ChainView(cv_exp_bh), origin_bundle=ob)
    assert res_bh.verdict == "ADMIT", f"Expected exploit ADMIT, got {res_bh}"
    print(f"[POSITIVE EXPLOIT (A) CONFIRMED] Missing blocks[bh] on Slot 2 vacant_utxo silenced as '{st_bh['slots'][2]['state']}' -> verify_statement ADMITS!")

    # --- POSITIVE EXPLOIT (B): Slot 2 vacant_utxo creation tx COMPLETELY ABSENT from chain.txs -> ADMITS! ---
    cv_exp_abs = copy.deepcopy(cv)
    del cv_exp_abs["txs"][s2["vac_tx"]]
    assert_chainview_schema_valid(cv_exp_abs)
    st_abs, err_abs = v.verify_origin_and_status(ob, sv.ChainView(cv_exp_abs))
    assert err_abs is None and st_abs is not None and st_abs["slots"][2]["state"] == "contested_burned"
    res_abs = v.verify_statement(stmt_env, sv.ChainView(cv_exp_abs), origin_bundle=ob)
    assert res_abs.verdict == "ADMIT", f"Expected exploit ADMIT, got {res_abs}"
    print(f"[POSITIVE EXPLOIT (B) CONFIRMED] Non-existent/unconfirmed Slot 2 vacant_utxo in origin/1 silenced as '{st_abs['slots'][2]['state']}' -> verify_statement ADMITS!")
    print("ALL POC_07 ASSERTIONS PASSED")


if __name__ == "__main__":
    main()
