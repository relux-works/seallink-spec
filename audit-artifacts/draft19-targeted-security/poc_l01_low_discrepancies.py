#!/usr/bin/env python3
"""PoC L-01 (LOW): Two Verified Residual Discrepancies:
  (L-01a) `verify_federation_disclosure:15557` omits `origin_bundles_by_oid` when calling
          `verify_origin_and_status` (causing valid ward issuers with origin-bound guardians to fail closed).
  (L-01b) `SPEC-05 §6` L154 claims `1 <= seq <= 4096` is enforced strictly in `schemas/log.schema.json`,
          whereas `schemas/log.schema.json:189` leaves `seq` unbounded (`PositiveUint53`) so Mode 4b
          `seq = 4097` fraud proofs remain schema-valid.

Target: SealLink v1.0.0-draft.19 @ fe8cc226fa1f4105bb15206e7299936c70227b0c
Exit 0 iff BOTH discrepancies reproduce AND negative controls hold.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import _audit_helpers as H
import poc_m01_guardian_halted_resurrection_on_0x0f_renumber as M01
import seallink_ref as sl
import seallink_verifier as sv


def test_l01a_federation_missing_origin_bundles_by_oid() -> None:
    fx = M01.make_ward_fixture()
    ch = fx["ch"]
    k_iss_cred = fx["k_iss_cred"]
    iss_pin = fx["iss_pin"]
    k_g1_o = H.make_kp("g1-o")
    k_g1_grant = fx["k_g1_grant"]
    k_g1_init = H.make_kp("g1-init")
    k_g1_bs = H.make_kp("g1-bs")
    k_g1_ss = H.make_kp("g1-ss")
    k_fund = H.make_kp("g1-fund")

    # Give guardian id/g1 its OWN autonomous origin (link.origin == g1_origin_id)
    g1_seals_tx = H.h32("g1-orig-seals")
    H.add_confirmed_tx(
        ch,
        g1_seals_tx,
        height=5,
        inputs=[H.make_p2wpkh_input(H.h32("g1-seed-f"), 0, k_fund, "g1sf")],
        outputs={
            "0": {"script_pubkey_hex": k_g1_bs["spk_hex"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_g1_ss["spk_hex"], "value_sat": 1000},
        },
    )
    g1_orig_payload = {
        "type": "seallink-origin/1",
        "network": H.NETWORK,
        "genesis": H.GENESIS,
        "origin_class": "person",
        "issuer": iss_pin,
        "request_sha256": H.h32("g1-orig-req"),
        "subject_initial_key": k_g1_init["xonly"],
        "binding_seal": {"txid": g1_seals_tx, "vout": 0, "script_policy": k_g1_bs["owner_pol"]},
        "status_seal": {"txid": g1_seals_tx, "vout": 1, "script_policy": k_g1_ss["owner_pol"]},
        "claims": {"intended_name": "id/g1", "intended_owner_policy": k_g1_o["owner_pol"]},
        "name_recovery": {"mode": "none"},
    }
    g1_orig_env = H.sign_bip340_env(g1_orig_payload, k_iss_cred)
    g1_oid = sl.object_id(g1_orig_payload)
    g1_orig_txid = H.h32("g1-orig-0x09")
    op09_g1 = sl.encode_opreturn(0x09, sl.content_addr(g1_orig_env)).hex()
    H.add_confirmed_tx(
        ch,
        g1_orig_txid,
        height=11,  # strictly after id/orig-ca reg at h=10 and before id/g1 reg at h=12
        inputs=[H.make_p2wpkh_input(H.h32("g1-of"), 0, k_fund, "g1of")],
        outputs={"0": {"script_pubkey_hex": op09_g1, "value_sat": 0}},
        opreturn_hex=op09_g1,
    )

    # Update id/g1's FIRSTUPDATE to bind link.origin = g1_oid (same reg txid as in fx!)
    ch_with_g1_orig = copy.deepcopy(ch)
    g1_reg = ch_with_g1_orig["names"]["id/g1"]["registration"]
    val_g1_orig = sl.jcs_encode({"link": {"grant": k_g1_grant["xonly"], "origin": g1_oid}})
    ch_with_g1_orig["names"]["id/g1"]["updates"][0]["output_script_hex"] = sl.encode_name_output(
        "NAME_FIRSTUPDATE",
        k_g1_o["spk"],
        name=b"id/g1",
        rand=bytes.fromhex(H.h32("rand-id/g1")[:40]),
        value=val_g1_orig,
    ).hex()
    ch_with_g1_orig["name_registrations"]["id/g1"][0] = ch_with_g1_orig["names"]["id/g1"]

    g1_nb1 = {
        "type": "seallink-name-binding/1",
        "network": H.NETWORK,
        "genesis": H.GENESIS,
        "origin_id": g1_oid,
        "seq": 1,
        "binding_mode": "initial",
        "name": "id/g1",
        "registration": g1_reg,
        "owner_policy": k_g1_o["owner_pol"],
    }
    g1_bind_txid = H.h32("g1-bind-0x0c")
    op0c_g1 = sl.encode_opreturn(0x0c, sl.object_id(g1_nb1)).hex()
    H.add_confirmed_tx(
        ch_with_g1_orig,
        g1_bind_txid,
        height=13,
        inputs=[H.make_p2wpkh_input(g1_seals_tx, 0, k_g1_bs, "g1bs")],
        outputs={"0": {"script_pubkey_hex": op0c_g1, "value_sat": 0}},
        opreturn_hex=op0c_g1,
    )
    ch_with_g1_orig["txs"][g1_seals_tx]["outputs"]["0"]["spent_by_txid"] = g1_bind_txid
    ob_g1 = {
        "origin": g1_orig_env,
        "origin_anchor_txid": g1_orig_txid,
        "name_binding": g1_nb1,
        "name_binding_txid": g1_bind_txid,
    }

    obs_map = {fx["origin_id"]: fx["ob"], g1_oid: ob_g1}
    v = H.new_verifier(
        trusted_origin_issuer_pins=[{"name": "id/orig-ca", "registration": iss_pin["registration"]}],
        enabled_modules={"core", "federated-screening"},
    )

    # Direct verify_origin_and_status WITH origin_bundles_by_oid ADMITs with slot 1 active!
    ws_direct, err_d = v.verify_origin_and_status(fx["ob"], sv.ChainView(ch_with_g1_orig), origin_bundles_by_oid=obs_map)
    assert err_d is None and ws_direct is not None and ws_direct["slots"][1]["state"] == "active"

    # Build a valid ward screening grant (signed via guardian_approvals by id/g1)
    k_exec = H.make_kp("fed-exec")
    k_peer_o = H.make_kp("fed-peer-o")
    k_grant_seal = H.make_kp("fed-grant-seal")
    peer_pin = H.register_name(ch_with_g1_orig, "id/peer-screener", k_peer_o, {}, height=40)
    # Also register peer in negative control chain (without g1 origin)
    ch_no_g1_orig = copy.deepcopy(ch)
    H.register_name(ch_no_g1_orig, "id/peer-screener", k_peer_o, {}, height=40)

    seal_tx = H.h32("fed-gseal-tx")
    fund_tx = H.h32("fed-gfund-tx")
    for ch_t in (ch_with_g1_orig, ch_no_g1_orig):
        H.add_confirmed_tx(
            ch_t,
            fund_tx,
            height=45,
            inputs=[H.make_p2wpkh_input(H.h32("fed-seed"), 0, k_grant_seal, "fseed")],
            outputs={
                "0": {"script_pubkey_hex": k_grant_seal["spk_hex"], "value_sat": 2000},
                "1": {"script_pubkey_hex": k_grant_seal["spk_hex"], "value_sat": 2000},
            },
        )
        H.add_confirmed_tx(
            ch_t,
            seal_tx,
            height=50,
            inputs=[H.make_p2wpkh_input(fund_tx, 0, k_grant_seal, "fgs")],
            outputs={
                "0": {"script_pubkey_hex": k_grant_seal["spk_hex"], "value_sat": 1000},
                "1": {"script_pubkey_hex": k_grant_seal["spk_hex"], "value_sat": 1000},  # linkage vout+1
            },
        )
        ch_t["txs"][fund_tx]["outputs"]["0"]["spent_by_txid"] = seal_tx

    ward_pin = {
        "name": "id/ward",
        "registration": ch_with_g1_orig["names"]["id/ward"]["registration"],
        "owner_policy": ch_with_g1_orig["names"]["id/ward"]["updates"][0]["owner_policy"],
    }
    gp = {
        "type": "seallink-grant/1",
        "network": H.NETWORK,
        "genesis": H.GENESIS,
        "issuer": ward_pin,
        "recipient": {"mode": "name", **peer_pin},
        "executor": {"name": "id/exec", "key": k_exec["xonly"]},
        "capabilities": [
            {
                "action": "mail/read",
                "target": "acct:ward",
                "quotas": [{"kind": "seallink/count", "resource": "acct:ward", "unit": "messages", "window": "term", "max": "5"}],
            }
        ],
        "not_before_height": 100,
        "not_after_height": 500,
        "recent_block": H.bh(100),
        "revocation": {
            "mode": "seal",
            "construction": "W",
            "kind": "revocable",
            "seal": {"txid": seal_tx, "vout": 0, "script_policy": k_grant_seal["owner_pol"]},
        },
        "guardian_context": {
            "origin_id": fx["origin_id"],
            "ward_name": "id/ward",
            "revision": 1,
            "event_class": "effect_grant",
        },
    }
    g_dig = sl.guardian_approval_digest(gp, 1, "id/g1")
    grant_env = {
        "payload": gp,
        "guardian_approvals": [
            {
                "slot": 1,
                "revision": 1,
                "guardian_name": "id/g1",
                "signatures": {
                    "policy": {"m": 1, "pks": [k_g1_grant["xonly"]]},
                    "sigs": [{"pk": k_g1_grant["xonly"], "sig": sl.schnorr_sign(g_dig, k_g1_grant["priv"])}],
                },
            }
        ],
    }
    iss_txid = H.h32("fed-iss-0x01")
    iss_prep = {
        "type": "seallink-issuance/1",
        "genesis": H.GENESIS,
        "grant_id": sl.object_id(gp),
        "grant_content_addr": sl.content_addr(grant_env),
    }
    op01 = sl.encode_opreturn(0x01, sl.signing_digest(iss_prep).hex()).hex()
    for ch_t in (ch_with_g1_orig, ch_no_g1_orig):
        H.add_confirmed_tx(
            ch_t,
            iss_txid,
            height=110,
            inputs=[H.make_p2wpkh_input(seal_tx, 1, k_grant_seal, "fiss")],
            outputs={"0": {"script_pubkey_hex": op01, "value_sat": 0}},
            opreturn_hex=op01,
        )
        ch_t["txs"][seal_tx]["outputs"]["1"]["spent_by_txid"] = iss_txid

    policy = {
        "trust_root_pin": ward_pin,
        "local_executor": {"name": "id/exec", "key": k_exec["xonly"]},
        "trusted_peers": ["id/peer-screener"],
    }
    peer_ctx = {
        "phase": "screening",
        "peer_id": "id/peer-screener",
        "issuance_txid": iss_txid,
        "origin_bundles_by_oid": obs_map,
    }

    # REPRODUCE L-01a: verify_federation_disclosure drops origin_bundles_by_oid at L15557 -> GUARDIAN_INACTIVE!
    r_bug = v.verify_federation_disclosure(
        policy, peer_ctx, grant_env, sv.ChainView(ch_with_g1_orig), journal=H.new_journal("l01a-bug")
    )
    print(f"[L-01a BUG]     verify_federation_disclosure(origin-bound guardian) -> verdict={r_bug.verdict}, code={r_bug.refusal_code}")
    assert r_bug.verdict == "REFUSE" and r_bug.refusal_code == "GUARDIAN_INACTIVE"

    # NEGATIVE CONTROL: Same grant when guardian id/g1 has NO origin -> ADMIT!
    peer_ctx_ctrl = {**peer_ctx, "origin_bundles_by_oid": {fx["origin_id"]: fx["ob"]}}
    r_ctrl = v.verify_federation_disclosure(
        policy, peer_ctx_ctrl, grant_env, sv.ChainView(ch_no_g1_orig), journal=H.new_journal("l01a-ctrl")
    )
    print(f"[L-01a CONTROL] verify_federation_disclosure(plain guardian)        -> verdict={r_ctrl.verdict}")
    assert r_ctrl.verdict == "ADMIT"


def test_l01b_spec_vs_schema_seq_4096() -> None:
    spec_text = (H.REPO_ROOT / "spec" / "SPEC-05-contracts-and-credentials.md").read_text(encoding="utf-8")
    schema_doc = json.loads((H.REPO_ROOT / "schemas" / "log.schema.json").read_text(encoding="utf-8"))
    seq_schema = schema_doc["$defs"]["LogCheckpoint"]["properties"]["payload"]["properties"]["seq"]

    assert "**`1 <= seq <= 4096`** (enforced strictly in `schemas/log.schema.json`" in spec_text
    assert seq_schema.get("$ref") == "common.schema.json#/$defs/PositiveUint53" and "maximum" not in seq_schema
    print(f"[L-01b DRIFT]   SPEC-05 §6 claims schema enforces seq<=4096, but schemas/log.schema.json seq={seq_schema}")


def main() -> int:
    test_l01a_federation_missing_origin_bundles_by_oid()
    test_l01b_spec_vs_schema_seq_4096()
    print("PASS: PoC L-01 reproduced L-01a & L-01b residual discrepancies + negative controls verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
