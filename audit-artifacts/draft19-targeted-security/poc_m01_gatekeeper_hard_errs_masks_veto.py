#!/usr/bin/env python3
"""PoC M-01 (MEDIUM): Gatekeeper `_PROPAGATE_HARD_ERRS` Contains Two Misspelled Dead Refusal Codes
and Propagates `CHAIN_DEPTH_INSUFFICIENT` / `CHAIN_TX_CONSTRUCTION` Early, Masking Global Deny-Wins
`"fail"` Vetoes.

Refs:
  - tools/seallink_verifier.py:10426-10439
  - profiles/PROFILE-artifact-v1.md:41-44
  - registry/refusal-codes.json:22, 25

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def main() -> int:
    # 1. Static check: `_PROPAGATE_HARD_ERRS` contains unregistered `"CHAIN_VOID"` and `"CHAIN_DISAGREEMENT"`
    reg = json.loads((REPO_ROOT / "registry/refusal-codes.json").read_text(encoding="utf-8"))
    reg_codes = {e["code"] for e in reg["codes"]}
    src = (REPO_ROOT / "tools/seallink_verifier.py").read_text(encoding="utf-8")
    assert '"CHAIN_VOID"' in src and '"CHAIN_DISAGREEMENT"' in src
    assert "CHAIN_VOID" not in reg_codes and "CHAIN_OBSERVATION_VOID" in reg_codes
    assert "CHAIN_DISAGREEMENT" not in reg_codes and "CHAIN_NODE_DISAGREEMENT" in reg_codes
    print("[POS-1] _PROPAGATE_HARD_ERRS contains dead unregistered codes 'CHAIN_VOID' & 'CHAIN_DISAGREEMENT' (real: CHAIN_OBSERVATION_VOID, CHAIN_NODE_DISAGREEMENT)")

    # 2. Live reproduction: notarizations[0] shallow (depth=2 < operator_min_depth=6) masks deeply confirmed
    #    "fail" veto at notarizations[1]!
    v = sv.Tier1Verifier(operator_min_depth=6, enabled_modules={"core", "artifact-notarization"}, require_jsonschema=True)
    eco1 = bd11._build_log_ecosystem("poc-m01-n1", role="notary", with_4_checkpoints=False)
    eco2 = bd11._build_log_ecosystem("poc-m01-n2", role="notary", with_4_checkpoints=False)

    art_dig = rm._h32("poc-m01-art")
    art_id = {"scheme": "sha256", "digest": art_dig}
    tid = sl.tagged_hash("seallink-artifact-id/1", sl.jcs_encode({"digest": art_dig, "scheme": "sha256"})).hex()

    # Merge chains
    ch = copy.deepcopy(eco1["chain_at_cp1"])
    for k_t, v_t in eco2["chain_at_cp1"]["txs"].items():
        ch["txs"].setdefault(k_t, copy.deepcopy(v_t))
    for k_n, v_n in eco2["chain_at_cp1"]["names"].items():
        ch["names"].setdefault(k_n, copy.deepcopy(v_n))
    tip_h = int(ch["tip_height"])

    # Notary 1: passing act anchored at shallow depth=2 (< 6)
    na1_p = {
        "type": "seallink-notary/1", "network": "main", "genesis": rm.GENESIS_MAIN,
        "act_kind": "artifact-notarization", "notary": eco1["iss_role_pin"],
        "lifecycle": "log_tracked", "log_id": eco1["log_id"], "target_sha256": tid,
        "details": {"kind": "artifact-notarization", "artifact_identity": art_id, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}]},
        "tip_height": tip_h, "tip_hash": ch["tip_hash"], "attested_at": int(ch["now"]) - 60,
    }
    na1_env = sl.sign_envelope(na1_p, [eco1["iss_role"]["sk"]])
    na1_leaf = sl.log_entry_digest(0x01, sl.content_addr(na1_env))
    br1, bp1 = sl.build_merkle_tree([na1_leaf])
    cp1_env = sl.sign_envelope({**eco1["cp1_env"]["payload"], "batch_count": 1, "batch_root": br1, "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT}, [eco1["iss_role"]["sk"]])
    ch["txs"][eco1["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex()
    ch["txs"][eco1["cp1_tx"]]["confirmed_height"] = tip_h - 1  # depth = 2 < 6 (shallow!)

    # Notary 2: deeply confirmed "fail" VETO (depth >= 15 >= 6)
    na2_p = {
        "type": "seallink-notary/1", "network": "main", "genesis": rm.GENESIS_MAIN,
        "act_kind": "artifact-notarization", "notary": eco2["iss_role_pin"],
        "lifecycle": "log_tracked", "log_id": eco2["log_id"], "target_sha256": tid,
        "details": {"kind": "artifact-notarization", "artifact_identity": art_id, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "fail"}]},
        "tip_height": tip_h, "tip_hash": ch["tip_hash"], "attested_at": int(ch["now"]) - 60,
    }
    na2_env = sl.sign_envelope(na2_p, [eco2["iss_role"]["sk"]])
    na2_leaf = sl.log_entry_digest(0x01, sl.content_addr(na2_env))
    br2, bp2 = sl.build_merkle_tree([na2_leaf])
    cp2_env = sl.sign_envelope({**eco2["cp1_env"]["payload"], "batch_count": 1, "batch_root": br2, "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT}, [eco2["iss_role"]["sk"]])
    ch["txs"][eco2["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex()
    ch["txs"][eco2["cp1_tx"]]["confirmed_height"] = tip_h - 15  # depth = 16 >= 6 (deep!)

    e1_shallow = {
        "notary_act": na1_env, "checkpoint": cp1_env, "checkpoint_txid": eco1["cp1_tx"],
        "batch_proof": bp1[na1_leaf], "head_checkpoint": cp1_env, "head_checkpoint_txid": eco1["cp1_tx"],
        "act_smt_proof": sl.smt_prove({}, f"act:{sl.object_id(na1_p)}|*"),
        "target_smt_proof": sl.smt_prove({}, f"target:{tid}|*"),
    }
    e2_veto = {
        "notary_act": na2_env, "checkpoint": cp2_env, "checkpoint_txid": eco2["cp1_tx"],
        "batch_proof": bp2[na2_leaf], "head_checkpoint": cp2_env, "head_checkpoint_txid": eco2["cp1_tx"],
        "act_smt_proof": sl.smt_prove({}, f"act:{sl.object_id(na2_p)}|*"),
        "target_smt_proof": sl.smt_prove({}, f"target:{tid}|*"),
    }
    pol = {
        "mode": "standard", "allow_reinstatement": True, "quorum_m": 1, "require_release": False,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [
            {"log_id": eco1["log_id"], "notary_pin": {"name": eco1["iss_name"], "owner_policy": eco1["iss_pol"], "registration": eco1["iss_reg"]}},
            {"log_id": eco2["log_id"], "notary_pin": {"name": eco2["iss_name"], "owner_policy": eco2["iss_pol"], "registration": eco2["iss_reg"]}},
        ],
    }
    ch_v = sv.ChainView(rm.normalize_chain_fixture(ch))

    # Negative control: [veto, shallow] returns ARTIFACT_POLICY_DENIED
    tkt_neg = {"type": "seallink-ticket/1", "network": "main", "genesis": rm.GENESIS_MAIN, "artifact_identity": art_id, "target_sha256": tid, "notarizations": [e2_veto, e1_shallow]}
    r_neg = v.verify_artifact_ticket(tkt_neg, pol, ch_v)
    assert r_neg.verdict == "REFUSE" and r_neg.refusal_code == "ARTIFACT_POLICY_DENIED", r_neg
    print(f"[NEG] [veto, shallow] returns global deny-wins: {r_neg.refusal_code}")

    # Positive control: [shallow, veto] returns CHAIN_DEPTH_INSUFFICIENT early, MASKING the "fail" veto!
    tkt_pos = {"type": "seallink-ticket/1", "network": "main", "genesis": rm.GENESIS_MAIN, "artifact_identity": art_id, "target_sha256": tid, "notarizations": [e1_shallow, e2_veto]}
    r_pos = v.verify_artifact_ticket(tkt_pos, pol, ch_v)
    assert r_pos.verdict == "REFUSE" and r_pos.refusal_code == "CHAIN_DEPTH_INSUFFICIENT", r_pos
    print(f"[POS-2] [shallow, veto] propagated {r_pos.refusal_code} early, MASKING ARTIFACT_POLICY_DENIED veto!")

    print("PASS: M-01 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
