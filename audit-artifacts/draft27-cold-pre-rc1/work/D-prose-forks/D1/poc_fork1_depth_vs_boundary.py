"""D1 PoC (D27-FORK-1): precedence of `pending_confirm` (CHAIN_DEPTH_INSUFFICIENT) vs the recovery-boundary rule.

Text: SPEC-06:163 "... `pending_confirm` -> CHAIN_DEPTH_INSUFFICIENT; ... and whenever an attended-recovery boundary
recovery_boundary_height is active, ANY confirmed 0x11 spend at spend_h <= recovery_boundary_height MUST be treated as
already consumed (refusing SEAL_SPENT ...)"; SPEC-06:217 "Any single_use 0x11 spend confirmed at use_tx_height <=
boundary_height MUST be treated as already consumed (refusing SEAL_SPENT ...)". A spend mined at 750005 is "confirmed at
750005" whatever operator_min_depth is; SPEC-02:313 uses "depth < effective_depth (mempool or shallow block)" for
pending_confirm. Neither text orders the two rules.
Code (evaluate_single_use_seal ~L3858-3864): depth check (pending_confirm) runs BEFORE the boundary check.
Variant: pinned row S3 `d19-mc2-su-recovery-boundary-eq` with operator_min_depth = 10 (spend depth 6 < 10, spend_h ==
boundary_height). CONFIRMED iff code returns retryable CHAIN_DEPTH_INSUFFICIENT where SPEC-06:217 literally prescribes
the permanent SEAL_SPENT.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

idx, c = pc.case("S3", "d19-mc2-su-recovery-boundary-eq")
ch = c["inputs"]["chain"]
spend = ch["txs"][c["inputs"]["use_txid"]]
b_h = c["inputs"]["journal"]["initial_entries"][0]["body"]["boundary_height"]
depth = ch["tip_height"] - spend["confirmed_height"] + 1
v = copy.deepcopy(c)
v["inputs"]["operator_min_depth"] = depth + 4
r0, r1 = pc.run(c), pc.run(v)
print(f"S3:{idx}: spend_h={spend['confirmed_height']} boundary_height={b_h} depth={depth}")
print(f"  pinned row (operator_min_depth default)        : {r0}")
print(f"  operator_min_depth={depth + 4} (spend still <= boundary): {r1}")
pc.verdict(r0 == ("REFUSE", "SEAL_SPENT") and r1 == ("REFUSE", "CHAIN_DEPTH_INSUFFICIENT") and spend["confirmed_height"] <= b_h,
           "code lets pending_confirm pre-empt the boundary rule; text does not order them (retryable vs permanent refusal)")
