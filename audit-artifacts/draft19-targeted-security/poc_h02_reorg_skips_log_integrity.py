#!/usr/bin/env python3
"""PoC H-02 (HIGH): ex_head_orphaned + seq == ex_head.max_seq + 1 Skips All 3 Stateful
Incremental Integrity Checks (prev_checkpoint_id, cumulative_entries_count, checkpoints_peaks[]),
Admitting Rewritten Historical Leaves Without LOG_COMPROMISED (D19-FIX-02 regression).

Refs:
  - tools/seallink_verifier.py:9066-9153, 9238-9254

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
    v = sv.Tier1Verifier(require_jsonschema=True)
    eco = bd11._build_log_ecosystem("poc-h02", role="notary", with_4_checkpoints=True)

    # Craft forged cp4 (seq=4) that:
    #   1. Forges prev_checkpoint_id != cp3_sid
    #   2. Inflates cumulative_entries_count = 99999
    #   3. Rewrites historical leaves C1, C2 in checkpoints_root while keeping REAL C3 at leaf_index=2!
    fake_c1 = sl.ckpt_leaf(1, rm._h32("poc-h02-rewritten-c1"))
    fake_c2 = sl.ckpt_leaf(2, rm._h32("poc-h02-rewritten-c2"))
    real_c3 = sl.ckpt_leaf(3, eco["cp3_sid"])
    forged_leaves = [fake_c1, fake_c2, real_c3]
    forged_cproot = sl.rfc9162_mth(forged_leaves).hex()
    proof_real_c3 = sl.rfc9162_inclusion_proof(forged_leaves, 2)

    cp4_evil_p = copy.deepcopy(eco["cp4_env"]["payload"])
    cp4_evil_p["prev_checkpoint_id"] = rm._h32("poc-h02-forged-prev-cp")
    cp4_evil_p["cumulative_entries_count"] = 99999
    cp4_evil_p["checkpoints_root"] = forged_cproot
    cp4_evil_env = sl.sign_envelope(cp4_evil_p, [eco["iss_role"]["sk"]])

    # Negative control: When ex_head (cp3) is NOT orphaned, seq=4 hits line 9066 and refuses LOG_COMPROMISED!
    j_neg = sv.FencedJournal(rm._h32("poc-h02-j-neg"), chain_scope=("main", rm.GENESIS_MAIN))
    ch_at_3 = sv.ChainView(rm.normalize_chain_fixture(copy.deepcopy(eco["chain_at_cp3"])))
    assert v.verify_log_checkpoint(eco["cp3_env"], eco["cp3_tx"], ch_at_3, journal=j_neg).verdict == "ADMIT"

    ch_4_neg = copy.deepcopy(eco["chain"])
    ch_4_neg["txs"][eco["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_evil_env)).hex()
    res_neg = v.verify_log_checkpoint(cp4_evil_env, eco["cp4_tx"], sv.ChainView(rm.normalize_chain_fixture(ch_4_neg)), journal=j_neg)
    assert res_neg.verdict == "REFUSE" and res_neg.refusal_code == "LOG_COMPROMISED", res_neg
    print(f"[NEG] Non-orphaned seq=4 catches forged prev_checkpoint_id / rewritten C1,C2: {res_neg.verdict} {res_neg.refusal_code}")

    # Positive control: Block containing cp3 is reorged and identical cp3 is re-mined in new_bh3!
    # Now ex_head_orphaned == True -> line 9066 is SKIPPED -> forged cp4 ADMITs without LOG_COMPROMISED!
    j_pos = sv.FencedJournal(rm._h32("poc-h02-j-pos"), chain_scope=("main", rm.GENESIS_MAIN))
    assert v.verify_log_checkpoint(eco["cp3_env"], eco["cp3_tx"], ch_at_3, journal=j_pos).verdict == "ADMIT"

    ch_4_reorg = copy.deepcopy(ch_4_neg)
    old_bh3 = ch_4_reorg["txs"][eco["cp3_tx"]]["block_hash"]
    new_bh3 = rm._h32("poc-h02-reorged-bh3")
    h3 = int(ch_4_reorg["txs"][eco["cp3_tx"]]["confirmed_height"])
    ch_4_reorg["txs"][eco["cp3_tx"]]["block_hash"] = new_bh3
    ch_4_reorg["blocks"].pop(old_bh3, None)
    ch_4_reorg["blocks"][new_bh3] = h3
    ch_4_reorg_v = sv.ChainView(rm.normalize_chain_fixture(ch_4_reorg))

    res_pos = v.verify_log_checkpoint(
        cp4_evil_env, eco["cp4_tx"], ch_4_reorg_v, journal=j_pos,
        reorg_prev_checkpoint=eco["cp3_env"],
        reorg_prev_checkpoint_txid=eco["cp3_tx"],
        reorg_prev_checkpoints_proof=proof_real_c3,
    )
    assert res_pos.verdict == "ADMIT", f"[POS] Expected ADMIT bypass on orphaned seq=3->4, got {res_pos}"
    assert j_pos.log_heads[eco["log_id"]]["cumulative_entries_count"] == 99999
    assert j_pos.log_heads[eco["log_id"]]["checkpoints_peaks"] == []
    print(f"[POS] Orphaned seq=3->4 SKIPPED all 3 checks & ADMITTED rewritten C1,C2 + forged prev_cp + count=99999 (peaks={j_pos.log_heads[eco['log_id']]['checkpoints_peaks']})")

    print("PASS: H-02 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
