"""D2 PoC SBUG-022: exact-TEA sp_cands precedence (SPEC-05:202).

Text: a matching non-terminal TEA enters sp_cands strictly when cp.seq > anchor.seq (never when cp IS the exact
TEA at cp.seq == anchor.seq); prev_head enters whenever present; empty sp_cands (cold start) with any supplied
head_* proof refuses CHAIN_FRAME_INVALID.
Prescribed outcomes:
  (a) pinned S2 d25m-j-lc-exhead1-tea2-at-seq2-superfluous-inc12-admit (prev_head seq 1 -> exact TEA seq 2, valid
      superfluous hip leaf 0/size 1 against prev_head) -> ADMIT (if TEA were a candidate it would win max-seq and
      the proof would be inapplicable -> REFUSE).
  (b) same input, journal removed (cold start, empty sp_cands) -> REFUSE CHAIN_FRAME_INVALID.
  (c) same input, hip re-targeted at the TEA leaf (leaf_index = anchor.seq-1 = 1, tree_size = 1) -> REFUSE
      CHAIN_FRAME_INVALID (inapplicable: sp_new_sz <= sp_prev_sz for the TEA base, and wrong base for prev_head).
RESULT: CONFIRMED iff the reference contradicts any prescribed outcome; REFUTED (= verified clean) otherwise.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402

d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 202, "enters `sp_cands` **strictly when `cp.seq")
d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 202, "including empty `sp_cands` on cold start")
d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 202, "`D27-FIX-06` / `SBUG-022`")

base = d2lib.case(2, "d25m-j-lc-exhead1-tea2-at-seq2-superfluous-inc12-admit")
assert d2lib.pinned(base) == ("ADMIT", None)
res = {}
res["a_pinned_exact_tea_prev_head_base"] = (d2lib.run(base), ("ADMIT", None))

cold0 = copy.deepcopy(base)
del cold0["inputs"]["journal"]
del cold0["inputs"]["head_inclusion_proof"]
res["b0_cold_exact_tea_no_proof_control"] = (d2lib.run(cold0), ("ADMIT", None))

cold = copy.deepcopy(base)
del cold["inputs"]["journal"]
res["b_cold_empty_sp_cands"] = (d2lib.run(cold), ("REFUSE", "CHAIN_FRAME_INVALID"))

tea_based = copy.deepcopy(base)
tea_based["inputs"]["head_inclusion_proof"] = {"hashes": [], "leaf_index": 1, "tree_size": 1}
res["c_hip_against_tea_leaf"] = (d2lib.run(tea_based), ("REFUSE", "CHAIN_FRAME_INVALID"))

bad = False
for k, (got, exp) in res.items():
    print(f"{k}: got={got} text-prescribed={exp}")
    bad |= tuple(got) != exp
d2lib.verdict(bad, "reference diverges from SBUG-022 text" if bad else "reference matches SBUG-022 text on all 4 variants")
