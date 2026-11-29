"""PoC-01 (BLOCKER): Mode 3 `illegal_reversion` absent-slot kill-switch permanently closes ANY honest log that ever reinstates an entry."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _helpers as H
import seallink_ref as sl
import seallink_verifier as sv


def main() -> None:
    chain_d = H.make_chain()
    notary = H.register_actor(chain_d, "id/honest-notary", "hn-owner", {"notary": H.kp("hn-notary")})
    log = H.LogBuilder(chain_d, notary, "notary", label="honest-log")

    # 1. Honest operator issues two completely legitimate acts in cp_1 (denials_root = SMT_EMPTY_ROOT)
    act_target = H.make_notary_act(
        notary, artifact_digest=H.h32("good-pkg-1"), claims=[{"claim_id": "audit/safe", "verdict": "pass"}],
        lifecycle="log_tracked", log_id=log.log_id,
    )
    act_innocent = H.make_notary_act(
        notary, artifact_digest=H.h32("innocent-pkg-2"), claims=[{"claim_id": "audit/safe", "verdict": "pass"}],
        lifecycle="log_tracked", log_id=log.log_id,
    )
    act_target_id = sl.object_id(act_target["payload"])
    act_innocent_id = sl.object_id(act_innocent["payload"])
    dk = f"act:{act_target_id}|*"

    cp1, tx1, bp1 = log.append_checkpoint(height=749200, batch_entries=[(0x01, act_target), (0x01, act_innocent)])
    kv_cp1 = dict(log.denials_kv)

    # 2. Honest operator revokes act_target in cp_2 (state_seq = 1)
    rev1 = log.make_revocation(dk, state_seq=1)
    log.denials_kv[dk] = sl.content_addr(rev1)
    cp2, tx2, _ = log.append_checkpoint(height=749210, batch_entries=[(0x02, rev1)])

    # 3. Honest operator reinstates act_target in cp_3 (state_seq = 2, prev_record_id = content_addr(rev1))
    reinst2 = log.make_reinstatement(dk, state_seq=2, prev_record_id=sl.content_addr(rev1))
    log.denials_kv[dk] = sl.content_addr(reinst2)
    cp3, tx3, _ = log.append_checkpoint(height=749220, batch_entries=[(0x03, reinst2)])
    kv_cp3 = dict(log.denials_kv)

    chain = sv.ChainView(chain_d)
    verifier = H.make_verifier()
    journal = H.make_journal("poc01")

    # Baseline: verify the honest log & reinstated act_target + innocent act_innocent BOTH ADMIT!
    cpr_1_in_3 = sl.rfc9162_inclusion_proof(log.ckpt_leaves[:2], 0)
    res_baseline = verifier.verify_notary_act(
        act_target, None, chain, journal=journal,
        log_ctx={
            "checkpoint": cp1, "checkpoint_txid": tx1,
            "batch_proof": bp1[sl.log_entry_digest(0x01, sl.content_addr(act_target))],
            "head_checkpoint": cp3, "head_checkpoint_txid": tx3,
            "checkpoints_proof": cpr_1_in_3,
            "smt_proof": sl.smt_prove(kv_cp3, dk),
            "state_record": reinst2,
        },
    )
    assert res_baseline.verdict == "ADMIT", f"Baseline honest act should ADMIT, got {res_baseline}"

    # ATTACK: Unprivileged attacker submits Mode 3 `illegal_reversion` with cp_a=cp_1 (absent) and cp_b=cp_3 (state_seq=2)
    fraud_kill = {
        "checkpoints_proof": cpr_1_in_3,
        "cp_a": cp1,
        "cp_a_txid": tx1,
        "cp_b": cp3,
        "cp_b_txid": tx3,
        "fraud_mode": "illegal_reversion",
        "genesis": H.GENESIS_MAIN,
        "genesis_seal_outpoint": log.gen_op,
        "log_id": log.log_id,
        "network": "main",
        "rec_b": reinst2,
        "role": "notary",
        "smt_proof_a": sl.smt_prove(kv_cp1, dk),
        "smt_proof_b": sl.smt_prove(kv_cp3, dk),
        "type": "seallink-log-fraud/1",
    }
    res_fraud = verifier.verify_log_fraud(fraud_kill, chain, journal=journal)
    print("Same-log honest reinstatement kill-switch result:", res_fraud)
    assert res_fraud.verdict == "ADMIT" and res_fraud.details.get("closure_cause") == "LOG_COMPROMISED"

    # Now even the UNRELATED innocent act in the honest log is permanently killed!
    res_innocent = verifier.verify_notary_act(
        act_innocent, None, chain, journal=journal,
        log_ctx={
            "checkpoint": cp1, "checkpoint_txid": tx1,
            "batch_proof": bp1[sl.log_entry_digest(0x01, sl.content_addr(act_innocent))],
            "head_checkpoint": cp3, "head_checkpoint_txid": tx3,
            "checkpoints_proof": cpr_1_in_3,
            "smt_proof": sl.smt_prove(kv_cp3, f"act:{act_innocent_id}|*"),
        },
    )
    print("Unrelated innocent act after false kill:", res_innocent)
    assert res_innocent.verdict == "REFUSE" and res_innocent.refusal_code == "LOG_COMPROMISED"

    # Cross-handover variant: L1.cp_1 (absent) -> L1.cp_2 (revoke, terminal handover) -> L2.cp_1 -> L2.cp_2 (reinstate)
    chain_d2 = H.make_chain()
    notary2 = H.register_actor(chain_d2, "id/honest-notary2", "hn2-owner", {"notary": H.kp("hn2-notary")})
    l1 = H.LogBuilder(chain_d2, notary2, "notary", label="l1-ho")
    act_h = H.make_notary_act(
        notary2, artifact_digest=H.h32("ho-pkg"), claims=[{"claim_id": "audit/safe", "verdict": "pass"}],
        lifecycle="log_tracked", log_id=l1.log_id,
    )
    dk_h = f"act:{sl.object_id(act_h['payload'])}|*"
    l1_cp1, l1_tx1, _ = l1.append_checkpoint(height=749200, batch_entries=[(0x01, act_h)])
    l1_kv1 = dict(l1.denials_kv)
    l1_rev1 = l1.make_revocation(dk_h, state_seq=1)
    l1.denials_kv[dk_h] = sl.content_addr(l1_rev1)
    l1_cp2, l1_tx2, _ = l1.append_checkpoint(height=749210, batch_entries=[(0x02, l1_rev1)], terminal=True, handover=True)

    l2 = H.LogBuilder(
        chain_d2, notary2, "notary", label="l2-ho",
        predecessor_log_id=l1.log_id,
        predecessor_terminal_denials_root=l1_cp2["payload"]["denials_root"],
        genesis_seal_outpoint={"txid": l1_tx2, "vout": 1},
        genesis_seal_policy=l1_cp2["payload"]["handover_next_policy"],
    )
    l2.denials_kv = dict(l1.denials_kv)
    l2_cp1, l2_tx1, _ = l2.append_checkpoint(height=749220)
    l2_reinst2 = l2.make_reinstatement(dk_h, state_seq=2, prev_record_id=sl.content_addr(l1_rev1))
    l2.denials_kv[dk_h] = sl.content_addr(l2_reinst2)
    l2_cp2, l2_tx2, _ = l2.append_checkpoint(height=749230, batch_entries=[(0x03, l2_reinst2)])

    fraud_ho = {
        "checkpoints_proof": sl.rfc9162_inclusion_proof(l1.ckpt_leaves[:1], 0),
        "cp_a": l1_cp1,
        "cp_a_txid": l1_tx1,
        "cp_b": l2_cp2,
        "cp_b_txid": l2_tx2,
        "fraud_mode": "illegal_reversion",
        "genesis": H.GENESIS_MAIN,
        "genesis_seal_outpoint": l2.gen_op,
        "log_id": l2.log_id,
        "network": "main",
        "predecessor_chain": [{"checkpoint": l1_cp2, "checkpoint_txid": l1_tx2}],
        "predecessor_log_id": l1.log_id,
        "rec_b": l2_reinst2,
        "role": "notary",
        "smt_proof_a": sl.smt_prove(l1_kv1, dk_h),
        "smt_proof_b": sl.smt_prove(l2.denials_kv, dk_h),
        "type": "seallink-log-fraud/1",
    }
    j2 = H.make_journal("poc01-ho")
    res_ho = verifier.verify_log_fraud(fraud_ho, sv.ChainView(chain_d2), journal=j2)
    print("Cross-handover honest reinstatement kill-switch result:", res_ho)
    assert res_ho.verdict == "ADMIT" and res_ho.details.get("closure_cause") == "LOG_COMPROMISED"
    print("POC-01 CONFIRMED: Unprivileged attacker permanently killed honest logs (same-log & cross-handover) with LOG_COMPROMISED.")


if __name__ == "__main__":
    main()
