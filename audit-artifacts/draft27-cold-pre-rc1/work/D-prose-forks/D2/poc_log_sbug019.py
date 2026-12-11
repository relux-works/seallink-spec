"""D2 PoC SBUG-019: same-epoch historical item at cp_item.seq == anchor.seq (SPEC-05:162 branch (i)).

Text: cp_item.seq == anchor.seq -> cp_item MUST match the exact 6-field TEA identity (cp_txid, checkpoint_state_id,
denials_root, checkpoints_root, seq, terminal), skipping the UTXO walk below anchor; any non-exact cp_item at that
seq refuses CHAIN_FRAME_INVALID. In BOTH sub-cases, cp_item.seq == anchor_target_cp.seq -> direct state-id
equality (no checkpoints_proof required); cp_item.seq < anchor_target_cp.seq -> valid RFC 9162 checkpoints_proof
into anchor_target_cp.checkpoints_root (anchor_target_cp = head_checkpoint on the same epoch, = anchor when the
anchor is a terminal predecessor).
Variants (pinned rows, one alteration each):
  (a) S2 d26m-s4-same-epoch-seq-eq-tea-admit (exact TEA item, head same epoch seq 2)            -> ADMIT
  (b) (a) minus log_ctx.checkpoints_proof (item.seq 1 < head.seq 2 => proof required)            -> CHAIN_FRAME_INVALID
  (c) (a) with checkpoints_proof.leaf_index bumped (invalid proof)                               -> CHAIN_FRAME_INVALID
  (d) S2 d26m-s4-same-epoch-cp-gt-tea-height-refuse (same state, different cp_txid: non-exact)   -> CHAIN_FRAME_INVALID
  (e) S2 d26m-s12f-lt-term-tea-epoch-cp-admit (terminal TEA as predecessor, item == anchor)      -> ADMIT (no proof)
RESULT: CONFIRMED iff the reference contradicts a prescribed outcome; REFUTED (= verified clean) otherwise.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402

L = "spec/SPEC-05-contracts-and-credentials.md"
d2lib.assert_text(L, 162, "when **`cp_item.seq == anchor.seq`**, `cp_item` MUST directly match the exact 6-field `TrustedEpochAnchor` identity")
d2lib.assert_text(L, 162, "any non-exact `cp_item` at `seq == anchor.seq` MUST refuse **`CHAIN_FRAME_INVALID`**")
d2lib.assert_text(L, 162, "verify exact `checkpoint_state_id` equality directly (without requiring `checkpoints_proof`)")
d2lib.assert_text(L, 162, "`D27-FIX-06` / `SBUG-019`")

a = d2lib.case(2, "d26m-s4-same-epoch-seq-eq-tea-admit")
res = {"a_exact_tea_item": (d2lib.run(a), ("ADMIT", None))}
b = copy.deepcopy(a)
del b["inputs"]["log_ctx"]["checkpoints_proof"]
res["b_missing_checkpoints_proof"] = (d2lib.run(b), ("REFUSE", "CHAIN_FRAME_INVALID"))
c = copy.deepcopy(a)
c["inputs"]["log_ctx"]["checkpoints_proof"]["leaf_index"] = int(c["inputs"]["log_ctx"]["checkpoints_proof"]["leaf_index"]) + 1
res["c_bad_checkpoints_proof"] = (d2lib.run(c), ("REFUSE", "CHAIN_FRAME_INVALID"))
d = d2lib.case(2, "d26m-s4-same-epoch-cp-gt-tea-height-refuse")
res["d_non_exact_same_state_other_txid"] = (d2lib.run(d), ("REFUSE", "CHAIN_FRAME_INVALID"))
e = d2lib.case(2, "d26m-s12f-lt-term-tea-epoch-cp-admit")
res["e_terminal_pred_anchor_direct_equality"] = (d2lib.run(e), ("ADMIT", None))

bad = False
for k, (got, exp) in res.items():
    print(f"{k}: got={got} text-prescribed={exp}")
    bad |= tuple(got) != exp
d2lib.verdict(bad, "reference diverges from SBUG-019 text" if bad else "reference matches SBUG-019 text on all 5 variants")
