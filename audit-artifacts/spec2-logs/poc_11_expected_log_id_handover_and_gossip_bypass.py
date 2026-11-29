"""PoC-11 (HIGH): expected_log_id shadow-log pinning fails across legitimate L1->L2 handovers in ALL 4 entrypoints (violating SPEC-05 §6 & PROFILE-artifact-v1 §2), AND provisional gossip revocations across handover are silently ignored."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _helpers as H
import seallink_ref as sl
import seallink_verifier as sv


def main() -> None:
    chain_d = H.make_chain(tip_height=750000)
    actor = H.register_actor(
        chain_d, "id/ho-actor", "ha-own",
        {"cred": H.kp("ha-cred"), "notary": H.kp("ha-notary"), "release": H.kp("ha-release")},
    )
    subj_key = H.kp("ha-subj")["xonly"]
    art_digest = H.h32("ho-artifact")
    art_id = {"digest": art_digest, "scheme": "sha256"}
    tid = sl.artifact_target_id(art_id)

    verifier = H.make_verifier()

    # 1. Credential log handover L1 -> L2 with verifier pinning expected_log_id = L1
    c_l1 = H.LogBuilder(chain_d, actor, "cred", label="cred-l1")
    cred = H.make_credential(actor, {"key": subj_key, "mode": "key"}, lifecycle="log_tracked", log_id=c_l1.log_id)
    c_cp1, c_tx1, c_bp1 = c_l1.append_checkpoint(height=749200, batch_entries=[(0x01, cred)], terminal=True, handover=True)
    c_l2 = H.LogBuilder(
        chain_d, actor, "cred", label="cred-l2",
        predecessor_log_id=c_l1.log_id,
        predecessor_terminal_denials_root=c_cp1["payload"]["denials_root"],
        genesis_seal_outpoint={"txid": c_tx1, "vout": 1},
        genesis_seal_policy=c_cp1["payload"]["handover_next_policy"],
    )
    c_cp2, c_tx2, _ = c_l2.append_checkpoint(height=749210)
    cred_ctx = {
        "batch_proof": c_bp1[sl.log_entry_digest(0x01, sl.content_addr(cred))],
        "checkpoint": c_cp1, "checkpoint_txid": c_tx1,
        "head_checkpoint": c_cp2, "head_checkpoint_txid": c_tx2,
        "predecessor_chain": [{"checkpoint": c_cp1, "checkpoint_txid": c_tx1}],
        "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(cred['payload'])}|*"),
    }
    ch = sv.ChainView(chain_d)
    # Without expected_log_id: ADMITS cleanly!
    assert verifier.verify_credential(cred, None, ch, log_ctx=cred_ctx, journal=H.make_journal("p11-c0")).verdict == "ADMIT"
    # With expected_log_id = c_l1.log_id (authenticated predecessor in handover chain!): SPEC says ADMIT, code REFUSES!
    r_cred_pin = verifier.verify_credential(
        cred, None, ch, log_ctx=cred_ctx, expected_log_id=c_l1.log_id, journal=H.make_journal("p11-c1")
    )
    print("1) verify_credential with expected_log_id=L1 after L1->L2 handover:", r_cred_pin)
    assert r_cred_pin.verdict == "REFUSE" and r_cred_pin.refusal_code == "CHAIN_FRAME_INVALID"

    # 2. Notary & Release log handovers L1 -> L2 in verify_artifact_ticket (policy pins L1!)
    n_l1 = H.LogBuilder(chain_d, actor, "notary", label="not-l1")
    act = H.make_notary_act(
        actor, artifact_digest=art_digest, claims=[{"claim_id": "audit/safe", "verdict": "pass"}],
        lifecycle="log_tracked", log_id=n_l1.log_id,
    )
    n_cp1, n_tx1, n_bp1 = n_l1.append_checkpoint(height=749200, batch_entries=[(0x01, act)], terminal=True, handover=True)
    n_l2 = H.LogBuilder(
        chain_d, actor, "notary", label="not-l2",
        predecessor_log_id=n_l1.log_id,
        predecessor_terminal_denials_root=n_cp1["payload"]["denials_root"],
        genesis_seal_outpoint={"txid": n_tx1, "vout": 1},
        genesis_seal_policy=n_cp1["payload"]["handover_next_policy"],
    )
    n_cp2, n_tx2, _ = n_l2.append_checkpoint(height=749210)

    r_l1 = H.LogBuilder(chain_d, actor, "release", label="rel-l1")
    rel = H.make_release(actor, product_id="acme/app", release_seq=1, artifact_digest=art_digest, lifecycle="log_tracked", log_id=r_l1.log_id)
    r_cp1, r_tx1, r_bp1 = r_l1.append_checkpoint(height=749200, batch_entries=[(0x01, rel)], terminal=True, handover=True)
    r_l2 = H.LogBuilder(
        chain_d, actor, "release", label="rel-l2",
        predecessor_log_id=r_l1.log_id,
        predecessor_terminal_denials_root=r_cp1["payload"]["denials_root"],
        genesis_seal_outpoint={"txid": r_tx1, "vout": 1},
        genesis_seal_policy=r_cp1["payload"]["handover_next_policy"],
    )
    r_cp2, r_tx2, _ = r_l2.append_checkpoint(height=749210)
    ch = sv.ChainView(chain_d)

    ticket = {
        "artifact_identity": art_id,
        "genesis": H.GENESIS_MAIN,
        "network": "main",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove({}, f"act:{sl.object_id(act['payload'])}|*"),
            "batch_proof": n_bp1[sl.log_entry_digest(0x01, sl.content_addr(act))],
            "checkpoint": n_cp1, "checkpoint_txid": n_tx1,
            "head_checkpoint": n_cp2, "head_checkpoint_txid": n_tx2,
            "notary_act": act,
            "predecessor_chain": [{"checkpoint": n_cp1, "checkpoint_txid": n_tx1}],
            "target_smt_proof": sl.smt_prove({}, f"target:{tid}|*"),
        }],
        "release": rel,
        "release_batch_proof": r_bp1[sl.log_entry_digest(0x01, sl.content_addr(rel))],
        "release_checkpoint": r_cp1, "release_checkpoint_txid": r_tx1,
        "release_head_checkpoint": r_cp2, "release_head_checkpoint_txid": r_tx2,
        "release_predecessor_chain": [{"checkpoint": r_cp1, "checkpoint_txid": r_tx1}],
        "release_smt_proof": sl.smt_prove({}, f"rel:{sl.object_id(rel['payload'])}|*"),
        "target_sha256": tid,
        "type": "seallink-ticket/1",
    }
    policy_pin_l1 = {
        "allow_reinstatement": True,
        "mode": "hardened",
        "quorum_m": 1,
        "require_release": True,
        "required_claims": ["audit/safe"],
        "trusted_notaries": [{"log_id": n_l1.log_id, "notary_pin": actor["name_pin"]}],
        "trusted_release_issuers": [{
            "allowed_product_prefixes": ["acme/"],
            "issuer_pin": actor["name_pin"],
            "log_id": r_l1.log_id,
        }],
    }
    r_gk_pin_l1 = verifier.verify_artifact_ticket(ticket, policy_pin_l1, ch, journal=H.make_journal("p11-gk1"))
    print("2) verify_artifact_ticket pinning L1 after L1->L2 handover:", r_gk_pin_l1)
    assert r_gk_pin_l1.verdict == "REFUSE" and r_gk_pin_l1.refusal_code == "ARTIFACT_POLICY_DENIED"

    # 3. Provisional gossip revocation bypass across handover:
    #    Policy pins L2; trusted notary gossips a LIVE-key-signed target:<tid>|* revocation referencing L1 (or L3 after handover)
    #    -> verify_artifact_ticket SILENTLY IGNORES the valid live-key gossip revocation and ADMITS the revoked artifact!
    policy_pin_l2 = {
        "allow_reinstatement": True,
        "mode": "hardened",
        "quorum_m": 1,
        "require_release": True,
        "required_claims": ["audit/safe"],
        "trusted_notaries": [{"log_id": n_l2.log_id, "notary_pin": actor["name_pin"]}],
        "trusted_release_issuers": [{
            "allowed_product_prefixes": ["acme/"],
            "issuer_pin": actor["name_pin"],
            "log_id": r_l2.log_id,
        }],
    }
    gossip_rev_l1 = n_l1.make_revocation(f"target:{tid}|*", state_seq=1)
    r_gk_gossip = verifier.verify_artifact_ticket(
        ticket, policy_pin_l2, ch, journal=H.make_journal("p11-gk2"),
        provisional_revocations=[gossip_rev_l1],
    )
    print("3) verify_artifact_ticket pinning L2 with valid live-key gossip revocation carrying predecessor log_id L1:", r_gk_gossip)
    assert r_gk_gossip.verdict == "ADMIT", f"Expected gossip bypass ADMIT, got {r_gk_gossip}"
    print("POC-11 CONFIRMED: expected_log_id/pinned log_id breaks on L1->L2 handover across all entrypoints AND drops cross-handover provisional gossip revocations!")


if __name__ == "__main__":
    main()
