#!/usr/bin/env python3
"""PoC H-06 (HIGH): All 6 Ward Protocol Entrypoints Drop `origin_bundles_by_oid` When Calling
`verify_origin_and_status`, Breaking Origin-Certified (Including Sticky State-4 Adult) Guardians.

Demonstrates live:
  - Calling `verify_origin_and_status(ob_ward, ch, origin_bundles_by_oid=obs_map)` succeeds with
    origin-certified guardian Slot 1 == "active" (Negative control).
  - Calling `verify_statement(..., origin_bundles_by_oid=obs_map)` drops `origin_bundles_by_oid`
    at `seallink_verifier.py:11781`, causing `trace_slot` to mark Slot 1 as `contested_burned` and
    refuse `GUARDIAN_INACTIVE` (Positive control).
  - Also confirms the identical omission at all 6 ward entrypoints (`verify_assent`, `verify_termination`,
    `verify_statement`, `_verify_backing_grant_chain`, `_validate_session_backing_grant`, `verify_migration`).

Refs:
  - tools/seallink_verifier.py:7501, 11470, 11781, 13195, 14603, 15318

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def main() -> int:
    # Build an autonomous origin-certified guardian `rb_g1` (id/alice-v1)
    rb_g1 = bd11._build_autonomous_origin_rebind_fixture("poc-h06-g1", h_offer=749450, h_13=749500, h_act=None, tip_h=749950)
    rb_g1["chain"]["names"]["id/alice-v1"]["updates"].pop()
    g1_oid = rb_g1["_oid"]
    g1_name = "id/alice-v1"
    g1_reg = rb_g1["_b1"]["registration"]
    g1_own_pol = rb_g1["_b1_pol"]
    g1_grant_k = rm._kp("poc-h06-g1-grant")
    g1_cred_k = rm._kp("poc-h06-g1-cred")
    g1_val = sl.jcs_encode({"link": {"cred": g1_cred_k["xonly"], "grant": g1_grant_k["xonly"], "origin": g1_oid}})
    g1_spk = sl.compile_script_policy(g1_own_pol)[0]
    tx_g1_roles = rm._h32("poc-h06-g1-roles")

    # Appoint origin-certified id/alice-v1 into vacant Slot 2 of ward `of_w2` via 0x0d -> 0x0e!
    of_w2 = rm._base_origin_fixture()
    ch2 = copy.deepcopy(of_w2["chain"])
    for k_t, v_t in rb_g1["chain"]["txs"].items():
        ch2["txs"].setdefault(k_t, copy.deepcopy(v_t))
    for k_n, v_n in rb_g1["chain"]["names"].items():
        if k_n not in ch2["names"]:
            ch2["names"][k_n] = copy.deepcopy(v_n)
    g1_upds2 = ch2["names"][g1_name]["updates"]
    g1_upds2.append({
        "confirmed_height": 749520, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", g1_spk, name=g1_name.encode(), value=g1_val).hex(),
        "owner_policy": g1_own_pol,
        "prev_input": {"sighash_bytes": [0x01], "txid": g1_upds2[-1]["txid"], "vout": 0, "witness_policy": g1_own_pol},
        "txid": tx_g1_roles, "vout": 0,
    })
    ward_oid = of_w2["_origin_id"]
    gp_w2 = of_w2["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    s2_vac = gp_w2["slots"][1]["vacant_utxo"]
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(gp_w2["disposer_pk"], gp_w2["arbiter_pk"])}
    g1_act_k = rm._kp("poc-h06-g1-slot2-key")
    pending_pol = {
        "kind": "branch", "template": "guardian_slot_pending", "delay_blocks": gp_w2["appointment_delay_blocks"],
        "keys": {"disposer": gp_w2["disposer_pk"], "challenger": gp_w2["challenger_pk"], "guardian": g1_act_k["comp"]},
    }
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(g1_act_k["comp"], gp_w2["disposer_pk"])}
    grec2_p = {
        "type": "seallink-guardian/1", "network": "main", "genesis": rm.GENESIS_MAIN,
        "origin_id": ward_oid, "issuer": of_w2["origin_bundle"]["origin"]["payload"]["issuer"],
        "revision": 1, "slot": 2, "activation_mode": "appointed",
        "guardian": {"name": g1_name, "owner_policy": g1_own_pol, "registration": g1_reg},
        "prev_outpoint": s2_vac, "pending_vout": 0, "pending_policy": pending_pol,
        "active_policy": act_pol, "effective_delay_blocks": gp_w2["appointment_delay_blocks"],
        "term": copy.deepcopy(of_w2["origin_bundle"]["guardian_records"][0]["payload"]["term"]),
    }
    grec2_env = sl.sign_envelope(grec2_p, [of_w2["_keys"]["reg_cred"]["sk"]])
    grec2_ca = sl.content_addr(grec2_env)
    grec2_id = sl.object_id(grec2_p)

    # Guardian assent (seallink-assent/1) signed by origin-certified id/alice-v1 (link.grant)
    gassent_p = copy.deepcopy(of_w2["origin_bundle"]["guardian_assents"][0]["payload"])
    gassent_p["target_id"] = grec2_id
    gassent_p["party_id"] = "slot-2"
    gassent_p["party_name"] = g1_name
    gassent_p["nonce"] = rm._h32("poc-h06-g2-assent-nonce")
    gassent_env = sl.sign_envelope(gassent_p, [g1_grant_k["sk"]])

    tx_0d = rm._h32("poc-h06-0x0d-s2")
    tx_0e = rm._h32("poc-h06-0x0e-s2")
    pend_spk, pend_ws = sl.compile_script_policy(pending_pol)
    act_spk = sl.compile_script_policy(act_pol)[0].hex()
    der_sig = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"

    ch2["txs"][s2_vac["txid"]]["outputs"][str(s2_vac["vout"])]["spent_by_txid"] = tx_0d
    ch2["txs"][tx_0d] = {
        "confirmed_height": 749600,
        "inputs": [rm.make_policy_input(s2_vac["txid"], s2_vac["vout"], vac_pol)],
        "opreturn_hex": sl.encode_opreturn(0x0D, grec2_ca).hex(),
        "outputs": {"0": {"script_pubkey_hex": pend_spk.hex(), "spent_by_txid": tx_0e}},
    }
    ch2["txs"][tx_0e] = {
        "confirmed_height": 749600 + int(gp_w2["appointment_delay_blocks"]) + 5,
        "version": 2,
        "inputs": [{
            "prev_txid": tx_0d, "prev_vout": 0, "prevout_script_pubkey_hex": pend_spk.hex(),
            "script_sig_hex": "", "sequence": int(gp_w2["appointment_delay_blocks"]),
            "witness": [der_sig, "", "", pend_ws.hex()],
        }],
        "opreturn_hex": sl.encode_opreturn(0x0E, grec2_id).hex(),
        "outputs": {"0": {"script_pubkey_hex": act_spk}},
    }
    ob_w2 = copy.deepcopy(of_w2["origin_bundle"])
    ob_w2["guardian_records"].append(grec2_env)
    ob_w2["guardian_assents"] = list(ob_w2.get("guardian_assents", [])) + [gassent_env]

    all_pins = of_w2["trusted_origin_issuer_pins"] + rb_g1["trusted_origin_issuer_pins"]
    v = sv.Tier1Verifier(require_jsonschema=True, trusted_origin_issuer_pins=all_pins)
    ch2_v = sv.ChainView(rm.normalize_chain_fixture(ch2))
    obs_map = {ward_oid: ob_w2, g1_oid: rb_g1["origin_bundle"]}

    # Negative control: Calling verify_origin_and_status DIRECTLY with origin_bundles_by_oid works (Slot 2 == active!)
    st_ok, err_ok = v.verify_origin_and_status(ob_w2, ch2_v, origin_bundles_by_oid=obs_map)
    assert err_ok is None and st_ok["slots"][2]["state"] == "active", (st_ok, err_ok)
    print(f"[NEG] Direct verify_origin_and_status(..., origin_bundles_by_oid=obs_map): slot2={st_ok['slots'][2]['state']}")

    # Positive control: Calling verify_statement(..., origin_bundles_by_oid=obs_map) with Slot 2 approval
    # DROPS origin_bundles_by_oid at line 11781 -> marks Slot 2 contested_burned -> GUARDIAN_INACTIVE!
    stmt_p = {
        "type": "seallink-statement/1", "network": "main", "genesis": rm.GENESIS_MAIN,
        "issuer": {"name": "id/child-leo", "owner_policy": ob_w2["name_binding"]["owner_policy"], "registration": ob_w2["name_binding"]["registration"]},
        "guardian_context": {"origin_id": ward_oid, "ward_name": "id/child-leo", "revision": 1, "event_class": "custody_change"},
        "statement_kind": "identity-link",
        "subject": {"relation": "contact", "peer": {"name": g1_name, "owner_policy": g1_own_pol, "registration": g1_reg}},
        "seq": 1,
        "not_before": int(ch2["now"]) - 600,
        "not_after": int(ch2["now"]) + 3600,
    }
    stmt_env = sl.sign_guardian_envelope(stmt_p, [{
        "slot": 2, "revision": 1, "guardian_name": g1_name, "signers": [g1_grant_k["sk"]],
    }])
    res_stmt = v.verify_statement(stmt_env, ch2_v, origin_bundle=ob_w2, origin_bundles_by_oid=obs_map)
    assert res_stmt.verdict == "REFUSE" and res_stmt.refusal_code == "GUARDIAN_INACTIVE", res_stmt
    print(f"[POS-1] verify_statement(..., origin_bundles_by_oid=obs_map) DROPPED origin_bundles_by_oid -> {res_stmt.verdict} {res_stmt.refusal_code}")

    # Positive control 2: Static audit confirms all 6 ward entrypoints omit origin_bundles_by_oid in verify_origin_and_status
    src_lines = (REPO_ROOT / "tools/seallink_verifier.py").read_text(encoding="utf-8").splitlines()
    call_sites = [7501, 11470, 11781, 13195, 14603, 15318]
    for ln in call_sites:
        snippet = " ".join(src_lines[ln - 1 : ln + 4])
        assert "verify_origin_and_status(" in snippet, f"Line {ln} mismatch: {snippet}"
        assert "origin_bundles_by_oid=" not in snippet.split(")", 1)[0], f"Line {ln} unexpectedly passed origin_bundles_by_oid"
    print(f"[POS-2] Verified all 6 ward entrypoints ({call_sites}) omit origin_bundles_by_oid on verify_origin_and_status()")

    print("PASS: H-06 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
