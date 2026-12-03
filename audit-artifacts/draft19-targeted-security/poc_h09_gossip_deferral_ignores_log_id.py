#!/usr/bin/env python3
"""PoC H-09 (HIGH): Gatekeeper Provisional Gossip Revocation Deferral Ignores `log_id` /
`valid_log_ids` Lineage (D19-DEC-9C).

`verify_artifact_ticket` drops `prp["log_id"]` when populating `valid_gossip_vetoes`
(`seallink_verifier.py:10479`) and keys `verified_head_state_seq` solely on `(role, actor_key, denial_key)`:
  - Positive control 1 (Cross-log suppression): Notary N1 has pinned log L1 where `target:X|*`
    was revoked (state_seq=1) and reinstated (state_seq=2). N1 signs a brand-new gossip revocation
    on a separate log L2 (`log_id=L2, state_seq=1`). Because `log_id` is ignored, L1's
    `head_state_seq=2 > 1` suppresses L2's gossip revocation -> ADMIT!
  - Positive control 2 (Cross-log false veto): N1 signs a gossip revocation on unpinned staging log L2
    while pinned log L1 has `target:X|*` absent -> L2's unpinned gossip falsely vetoes L1 -> ARTIFACT_POLICY_DENIED!
  - Negative control: Same-log L1 gossip at state_seq=2 (== head_state_seq=2) IS properly refused ARTIFACT_POLICY_DENIED.

Refs:
  - tools/seallink_verifier.py:10443-10483, 10791-10799
  - profiles/PROFILE-artifact-v1.md:30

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
    v = sv.Tier1Verifier(enabled_modules={"core", "artifact-notarization"}, require_jsonschema=True)
    eco = bd11._build_log_ecosystem("poc-h09", role="notary", with_4_checkpoints=False)
    l1 = eco["log_id"]
    l2_other = rm._h32("poc-h09-other-log-l2")

    art_dig = rm._h32("poc-h09-artifact")
    art_id = {"scheme": "sha256", "digest": art_dig}
    tid = sl.tagged_hash("seallink-artifact-id/1", sl.jcs_encode({"digest": art_dig, "scheme": "sha256"})).hex()
    dk_tgt = f"target:{tid}|*"

    # Create a passing log_tracked notary act for tid in log L1
    na_p = {
        "type": "seallink-notary/1",
        "network": "main",
        "genesis": rm.GENESIS_MAIN,
        "act_kind": "artifact-notarization",
        "notary": eco["iss_role_pin"],
        "lifecycle": "log_tracked",
        "log_id": l1,
        "target_sha256": tid,
        "details": {
            "kind": "artifact-notarization",
            "artifact_identity": art_id,
            "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}],
        },
        "tip_height": int(eco["chain"]["tip_height"]),
        "tip_hash": eco["chain"]["tip_hash"],
        "attested_at": int(eco["chain"]["now"]) - 300,
    }
    na_env = sl.sign_envelope(na_p, [eco["iss_role"]["sk"]])
    na_id = sl.object_id(na_p)
    na_leaf = sl.log_entry_digest(0x01, sl.content_addr(na_env))

    # Reinstatement record for target:tid|* at state_seq=2 on log L1
    reinst_p = {
        "type": "seallink-log-reinstatement/1",
        "network": "main",
        "genesis": rm.GENESIS_MAIN,
        "role": "notary",
        "issuer": eco["iss_role_pin"],
        "log_id": l1,
        "denial_key": dk_tgt,
        "state_seq": 2,
        "prev_record_id": rm._h32("poc-h09-rev1-id"),
        "reason_code": "cleared",
        "issued_at": int(eco["chain"]["now"]) - 120,
    }
    reinst_env = sl.sign_envelope(reinst_p, [eco["iss_role"]["sk"]])
    reinst_ca = sl.content_addr(reinst_env)
    reinst_leaf = sl.log_entry_digest(0x03, reinst_ca)

    # Case 1 chain: L1 checkpoint has target:tid|* reinstated at state_seq=2
    batch_root1, batch_pfs1 = sl.build_merkle_tree([na_leaf, reinst_leaf])
    kv_reinst = {dk_tgt: reinst_ca}
    cp1_p = {
        **copy.deepcopy(eco["cp1_env"]["payload"]),
        "batch_count": 2,
        "batch_root": batch_root1,
        "cumulative_entries_count": 2,
        "denials_root": sl.smt_root(kv_reinst),
    }
    cp1_env = sl.sign_envelope(cp1_p, [eco["iss_role"]["sk"]])
    ch1 = copy.deepcopy(eco["chain_at_cp1"])
    ch1["txs"][eco["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex()
    ch1_v = sv.ChainView(rm.normalize_chain_fixture(ch1))

    entry_reinst = {
        "notary_act": na_env,
        "checkpoint": cp1_env,
        "checkpoint_txid": eco["cp1_tx"],
        "batch_proof": batch_pfs1[na_leaf],
        "head_checkpoint": cp1_env,
        "head_checkpoint_txid": eco["cp1_tx"],
        "act_smt_proof": sl.smt_prove(kv_reinst, f"act:{na_id}|*"),
        "target_smt_proof": sl.smt_prove(kv_reinst, dk_tgt),
        "target_state_record": reinst_env,
    }
    tkt_reinst = {
        "type": "seallink-ticket/1",
        "network": "main",
        "genesis": rm.GENESIS_MAIN,
        "artifact_identity": art_id,
        "target_sha256": tid,
        "notarizations": [entry_reinst],
    }
    pol = {
        "mode": "standard",
        "allow_reinstatement": True,
        "quorum_m": 1,
        "require_release": False,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [{"log_id": l1, "notary_pin": {"name": eco["iss_name"], "owner_policy": eco["iss_pol"], "registration": eco["iss_reg"]}}],
    }

    # Negative control: Same-log L1 gossip revocation at state_seq=2 (== head_state_seq=2) refuses ARTIFACT_POLICY_DENIED
    gossip_l1_s2 = sl.sign_envelope({
        "type": "seallink-log-revocation/1", "network": "main", "genesis": rm.GENESIS_MAIN,
        "role": "notary", "issuer": eco["iss_role_pin"], "log_id": l1,
        "denial_key": dk_tgt, "state_seq": 2, "prev_record_id": rm._h32("poc-h09-p"),
        "reason_code": "compromised", "issued_at": int(eco["chain"]["now"]) - 60,
    }, [eco["iss_role"]["sk"]])
    r_neg = v.verify_artifact_ticket(tkt_reinst, pol, ch1_v, provisional_revocations=[gossip_l1_s2])
    assert r_neg.verdict == "REFUSE" and r_neg.refusal_code == "ARTIFACT_POLICY_DENIED", r_neg
    print(f"[NEG] Same-log L1 gossip state_seq=2 (== head state_seq=2) refused: {r_neg.refusal_code}")

    # Positive control 1 (Cross-log suppression): Brand-new gossip revocation on DIFFERENT log L2 at state_seq=1
    # is silently SUPPRESSED by L1's unrelated state_seq=2 reinstatement -> ADMIT!
    gossip_l2_s1 = sl.sign_envelope({
        "type": "seallink-log-revocation/1", "network": "main", "genesis": rm.GENESIS_MAIN,
        "role": "notary", "issuer": eco["iss_role_pin"], "log_id": l2_other,
        "denial_key": dk_tgt, "state_seq": 1,
        "reason_code": "compromised", "issued_at": int(eco["chain"]["now"]) - 30,
    }, [eco["iss_role"]["sk"]])
    r_pos1 = v.verify_artifact_ticket(tkt_reinst, pol, ch1_v, provisional_revocations=[gossip_l2_s1])
    assert r_pos1.verdict == "ADMIT", f"[POS-1] Expected cross-log gossip suppression -> ADMIT, got {r_pos1}"
    print(f"[POS-1] L1 state_seq=2 SUPPRESSED brand-new gossip revocation from separate log L2 (state_seq=1): {r_pos1.verdict}")

    # Positive control 2 (Cross-log false veto): When pinned log L1 has target:tid|* absent (clean),
    # gossip from UNPINNED secondary log L2 falsely vetoes pinned log L1 -> ARTIFACT_POLICY_DENIED!
    batch_root2, batch_pfs2 = sl.build_merkle_tree([na_leaf])
    cp_clean_p = {
        **copy.deepcopy(eco["cp1_env"]["payload"]),
        "batch_count": 1, "batch_root": batch_root2, "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,
    }
    cp_clean_env = sl.sign_envelope(cp_clean_p, [eco["iss_role"]["sk"]])
    ch2 = copy.deepcopy(eco["chain_at_cp1"])
    ch2["txs"][eco["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp_clean_env)).hex()
    ch2_v = sv.ChainView(rm.normalize_chain_fixture(ch2))
    tkt_clean = {
        **tkt_reinst,
        "notarizations": [{
            "notary_act": na_env,
            "checkpoint": cp_clean_env,
            "checkpoint_txid": eco["cp1_tx"],
            "batch_proof": batch_pfs2[na_leaf],
            "head_checkpoint": cp_clean_env,
            "head_checkpoint_txid": eco["cp1_tx"],
            "act_smt_proof": sl.smt_prove({}, f"act:{na_id}|*"),
            "target_smt_proof": sl.smt_prove({}, dk_tgt),
        }],
    }
    assert v.verify_artifact_ticket(tkt_clean, pol, ch2_v).verdict == "ADMIT"
    r_pos2 = v.verify_artifact_ticket(tkt_clean, pol, ch2_v, provisional_revocations=[gossip_l2_s1])
    assert r_pos2.verdict == "REFUSE" and r_pos2.refusal_code == "ARTIFACT_POLICY_DENIED", r_pos2
    print(f"[POS-2] Unpinned secondary log L2 gossip FALSELY VETOED clean pinned log L1: {r_pos2.refusal_code}")

    print("PASS: H-09 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
