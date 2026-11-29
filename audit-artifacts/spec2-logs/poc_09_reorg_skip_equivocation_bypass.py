"""PoC-09 (HIGH): Reorg-skip equivocation bypasses FencedJournal checkpoint_state_id divergence check when advancing seq across a reorg (p['seq'] > ex_head['max_seq']) while orphaned cp_k_A cannot trigger Modes 2/3/4."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _helpers as H
import seallink_ref as sl
import seallink_verifier as sv


def main() -> None:
    # Fork A (observed initially by Verifier 1): cp_1 -> cp_2_A (issues cred_A, height 749210 in block B2_A)
    chain_a = H.make_chain(tip_height=749210)
    issuer = H.register_actor(chain_a, "id/reorg-issuer", "ri-own", {"cred": H.kp("ri-cred")})
    subj_key = H.kp("ri-subj")["xonly"]
    log_a = H.LogBuilder(chain_a, issuer, "cred", label="reorg-log")

    cred_a = H.make_credential(issuer, {"key": subj_key, "mode": "key"}, lifecycle="log_tracked", log_id=log_a.log_id, claims={"role": "admin"})
    cred_b = H.make_credential(issuer, {"key": subj_key, "mode": "key"}, lifecycle="log_tracked", log_id=log_a.log_id, claims={"role": "guest"})

    cp1, tx1, _ = log_a.append_checkpoint(height=749200)
    # Save exact pre-fork state after cp_1 to build competing Fork B!
    chain_b = copy.deepcopy(chain_a)
    log_b = copy.deepcopy(log_a)
    log_b.chain = chain_b

    # On Fork A: cp_2_A confirms at height 749210 in block B2_A
    cp2_a, tx2_a, _ = log_a.append_checkpoint(height=749210, batch_entries=[(0x01, cred_a)], tx_label="reorg-cp2-forkA")
    b2_a = H.h32("block-749210-forkA")
    chain_a["txs"][tx2_a]["block_hash"] = b2_a
    H.add_block(chain_a, 749210, block_hash=b2_a)

    verifier = H.make_verifier(operator_min_depth=1)
    journal_v1 = H.make_journal("poc09-v1")

    # Verifier 1 verifies cp_2_A on Fork A and persists journal.log_heads[log_id] at max_seq=2, state_id=S_2A
    r_a = verifier.verify_log_checkpoint(cp2_a, tx2_a, sv.ChainView(chain_a), journal=journal_v1)
    assert r_a.verdict == "ADMIT", f"Fork A cp_2_A failed: {r_a}"
    s_2a = journal_v1.log_heads[log_a.log_id]["checkpoint_state_id"]

    # Now a 1-block reorg orphans B2_A! On winning Fork B, dishonest operator equivocates at seq=2
    # with DIVERGENT cp_2_B (different batch_root -> checkpoint_state_id S_2B != S_2A!) AND confirms cp_3_B!
    cp2_b, tx2_b, _ = log_b.append_checkpoint(height=749210, batch_entries=[(0x01, cred_b)], tx_label="reorg-cp2-forkB")
    b2_b = H.h32("block-749210-forkB")
    chain_b["txs"][tx2_b]["block_hash"] = b2_b
    H.add_block(chain_b, 749210, block_hash=b2_b)
    s_2b = sl.checkpoint_state_id(cp2_b["payload"])
    assert s_2a != s_2b, "cp_2_A and cp_2_B MUST have distinct checkpoint_state_id!"

    cp3_b, tx3_b, _ = log_b.append_checkpoint(height=749211, tx_label="reorg-cp3-forkB")
    H.set_tip(chain_b, 749212)

    # Sanity check: presenting cp_2_B directly at seq=2 WOULD trigger LOG_COMPROMISED on a copy of journal_v1!
    j_direct = copy.deepcopy(journal_v1)
    r_direct_2b = verifier.verify_log_checkpoint(cp2_b, tx2_b, sv.ChainView(chain_b), is_head=True, journal=j_direct)
    # (Mark tx2_b vout1 temporarily unspent just to show seq==2 triggers LOG_COMPROMISED)
    chain_b_at_2 = copy.deepcopy(chain_b)
    chain_b_at_2["txs"][tx2_b]["outputs"]["1"].pop("spent_by_txid", None)
    del chain_b_at_2["txs"][tx3_b]
    r_direct_2b = verifier.verify_log_checkpoint(cp2_b, tx2_b, sv.ChainView(chain_b_at_2), journal=copy.deepcopy(journal_v1))
    print("Presenting divergent cp_2_B directly at seq=2:", r_direct_2b)
    assert r_direct_2b.verdict == "REFUSE" and r_direct_2b.refusal_code == "LOG_COMPROMISED"

    # ATTACK: Skip presenting cp_2_B and present cp_3_B (seq=3 > max_seq=2) directly to Verifier 1!
    # Because B2_A is orphaned and p["seq"] == 3 > ex_head["max_seq"] == 2, line 6807 is skipped,
    # eff_ex_head becomes None, and Verifier 1 ADMITS cp_3_B and SILENTLY OVERWRITES journal.log_heads!
    r_skip = verifier.verify_log_checkpoint(cp3_b, tx3_b, sv.ChainView(chain_b), journal=journal_v1)
    print("Presenting cp_3_B (skipping divergent cp_2_B) after reorg:", r_skip)
    assert r_skip.verdict == "ADMIT", f"Expected reorg-skip bypass ADMIT, got {r_skip}"
    assert journal_v1.log_heads[log_a.log_id]["max_seq"] == 3
    assert not journal_v1.closures, "Zero LOG_COMPROMISED closure recorded!"

    # Meanwhile, offline Mode 1 is retired and cp_2_A is orphaned, so NO Mode 2/3/4 fraud proof can cite cp_2_A!
    m4_orphan = {
        "cp_next": cp3_b, "cp_next_txid": tx3_b,
        "cp_prev": cp2_a, "cp_prev_txid": tx2_a,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": H.GENESIS_MAIN, "genesis_seal_outpoint": log_a.gen_op,
        "log_id": log_a.log_id, "network": "main", "peaks": [sl.ckpt_leaf(1, sl.object_id(cp1["payload"])).hex()],
        "role": "cred", "type": "seallink-log-fraud/1",
    }
    r_m4 = verifier.verify_log_fraud(m4_orphan, sv.ChainView(chain_b), journal=journal_v1)
    print("Attempting fraud proof citing orphaned cp_2_A:", r_m4)
    assert r_m4.verdict == "REFUSE" and r_m4.refusal_code == "CRED_ANCHOR_MISSING"
    print("POC-09 CONFIRMED: Reorg-skip equivocation silently overwrote FencedJournal log-head with zero LOG_COMPROMISED detection!")


if __name__ == "__main__":
    main()
