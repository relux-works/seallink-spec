"""C-SBUG021-NONORPH: root L_0 seq==1 "physical anchor changed" re-anchor is REFUSED by the reference whenever the old
prev_head.block_hash is still in chain.blocks, although the D27-FIX-04.4 prose treats "orphaned OR physical anchor
changed" identically and mandates persisting log_root_height = h_cp for root seq==1.

SPEC-05:205 (draft.27): "... otherwise, on ANY honest same-state re-anchor where prev_head.block_hash was orphaned in a
reorg OR the physical anchor changed (checkpoint_txid, block_hash, or confirmed_height -- whether via a replacement
cp_txid OR the same cp_txid re-mined into a new block/height ...), MUST persist an updated log-head ... AND -
specifically when root L_0 seq == 1 re-anchors - recompute and persist log_root_height = h_cp".

Base row d27-sbug021-root-seq1-honest-reanchor-updates-lrh: step 3 removes the old block (orphaned) -> ADMIT.
Variant: identical step 3 but the old block a64b..@749900 stays in chain.blocks (only the tx moved to d2ff..@749902).
Prose -> ADMIT (+1 log-head, lrh=749902). CONFIRMED iff the reference refuses (CHAIN_FRAME_INVALID).
Control: same variant for a seq==2 head (reference self-test in seallink_verifier.py `_ch_lh27_s2b`) ADMITs, so the
divergence is specific to the root seq==1 path (`ex_head_orphaned` gate on the log_root_height cross-check).
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

RID = "d27-sbug021-root-seq1-honest-reanchor-updates-lrh"
case = C.load_case(RID, 3)
print("published row ->", C.run(case))
steps = case["inputs"]["steps"]
old_bh = steps[0]["chain"]["txs"][steps[0]["checkpoint_txid"]]["block_hash"]
old_h = steps[0]["chain"]["blocks"][old_bh]
var = copy.deepcopy(case)
for st in var["inputs"]["steps"][2:]:
    st["chain"]["blocks"][old_bh] = old_h  # old block NOT orphaned; tx re-mined into new block/height
var["inputs"]["steps"] = var["inputs"]["steps"][:3]
got = C.run(var)
print("variant (old block kept, tx moved 749900 -> 749902) ->", got, "| prose (SPEC-05:205) -> ('ADMIT', None)")
C.result(got != ("ADMIT", None))
