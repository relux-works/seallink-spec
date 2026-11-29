#!/usr/bin/env python3
"""F-05 (MEDIUM): `max_total_0x14_steps` is a PER-WALK budget, not the cumulative per-verification-call
budget SPEC-05 §6 item 2 mandates ("Across an entire verification call (including any predecessor_chain
hops), verifiers MUST enforce a cumulative cold-walk UTXO budget of max_total_0x14_steps = 16384").

Claim proven: `_verify_0x14_utxo_chain` re-initialises `steps_left = self.max_total_0x14_steps` on every
invocation (tools/seallink_verifier.py:6485). `_authenticate_predecessor_chain` invokes
`verify_log_checkpoint` once per hop (L6310), `_verify_log_tracked_item` walks head AND item checkpoint
(L7427, L7446), and every `StateRecordInclusion` re-verifies its checkpoint and RE-AUTHENTICATES the whole
predecessor chain again (L6362). So one verification call performs many independent walks, each allowed
the full budget: worst case ~ (64 hops + extra walks) x 16384 steps instead of 16384.

Demonstration on the repository's own 3-log handover fixture (L0 -> L1 -> L2):
  * calibrate: the longest single walk (L0 terminal, seq 3) needs exactly 2 steps (budget 1 refuses);
  * with max_total_0x14_steps = 2 the whole L2 head verification -- which consumes 3 walk steps in total --
    still ADMITs (spec: cumulative budget exceeded -> CHAIN_FRAME_INVALID);
  * instrumented counts of walker invocations / steps for a single verify_notary_act call.
Limitation: amplification is measured in walk steps on the JSON ChainView; against a real node each step
is >= 1 RPC round trip.
"""
from __future__ import annotations

from _common import FIX_MODE, banner, bd14, chain_view, check, finish, mk_verifier, res_tuple, sl, sv

banner("F-05: cold-walk step budget resets per walk / per hop instead of being cumulative per call")

ho = bd14._mk_handover_log_chain("s2l-p05")
eco0 = ho["eco0"]
chain = ho["chain"]

# ---- instrumentation: count walker invocations and consumed steps (frames) without changing semantics ----
_orig_walk = sv.Tier1Verifier._verify_0x14_utxo_chain
STATS = {"walks": 0, "steps": 0}


def counting_walk(self, seq, prev_op, prev_cp_oid, gen_op, chain_v, ex_head=None):
    STATS["walks"] += 1
    if FIX_MODE:  # cumulative budget is shared state: never probe, just count invocations
        return _orig_walk(self, seq, prev_op, prev_cp_oid, gen_op, chain_v, ex_head)
    before = self.max_total_0x14_steps
    # measure the steps this walk consumes by binary probing a private copy of the verifier budget
    lo, hi = 0, before
    ok_full = _orig_walk(self, seq, prev_op, prev_cp_oid, gen_op, chain_v, ex_head)
    if ok_full:
        while lo < hi:
            mid = (lo + hi) // 2
            self.max_total_0x14_steps = mid
            if _orig_walk(self, seq, prev_op, prev_cp_oid, gen_op, chain_v, ex_head):
                hi = mid
            else:
                lo = mid + 1
        STATS["steps"] += lo
    self.max_total_0x14_steps = before
    return ok_full


def run(budget: int, fn):
    STATS.update(walks=0, steps=0)
    sv.Tier1Verifier._verify_0x14_utxo_chain = counting_walk
    try:
        return fn(mk_verifier(max_total_0x14_steps=budget)), dict(STATS)
    finally:
        sv.Tier1Verifier._verify_0x14_utxo_chain = _orig_walk


def l0_terminal(v):
    return res_tuple(v.verify_log_checkpoint(ho["l0_term_env"], ho["l0_term_tx"], chain_view(chain), is_head=False))


def l2_head(v):
    return res_tuple(v.verify_log_checkpoint(ho["l2_cp2_env"], ho["l2_cp2_tx"], chain_view(chain), predecessor_chain=ho["pred_chain_for_l2"]))


print("\n[calibration] longest single walk in the fixture")
r, s = run(2, l0_terminal)
check("L0 terminal (seq 3) with budget 2", r, ("ADMIT", None))
print(f"      walks={s['walks']} steps={s['steps']}")
r1 = res_tuple(mk_verifier(max_total_0x14_steps=1).verify_log_checkpoint(ho["l0_term_env"], ho["l0_term_tx"], chain_view(chain), is_head=False))
check("L0 terminal (seq 3) with budget 1 refuses (budget is enforced per walk)", r1, ("REFUSE", "CHAIN_FRAME_INVALID"))

print("\n[EXPLOIT] whole verification call exceeds the budget but still admits")
r, s = run(2, l2_head)
print(f"      L2 head + 2-hop predecessor_chain: walks={s['walks']} total_steps={s['steps']} budget=2")
if not FIX_MODE:
    check("total steps consumed by ONE call exceed max_total_0x14_steps", s["steps"] > 2, True)
check("L2 head verification ADMITs anyway (spec: cumulative budget -> CHAIN_FRAME_INVALID)", r, ("ADMIT", None), exploit=True)
r3, _ = run(3, l2_head)
check("control: L2 head with budget 3 (= total steps needed) ADMITs", r3, ("ADMIT", None))

print("\n[amplification] a single verify_notary_act (L0 act under L2 head, with StateRecordInclusion)")
log_ctx = {
    "batch_proof": eco0["b1_proof"],
    "checkpoint": eco0["cp1_env"], "checkpoint_txid": eco0["cp1_tx"],
    "checkpoints_proof": sl.rfc9162_inclusion_proof(eco0["leaves_2"], 0),
    "head_checkpoint": ho["l2_cp2_env"], "head_checkpoint_txid": ho["l2_cp2_tx"],
    "predecessor_chain": ho["pred_chain_for_l2"],
    "smt_proof": sl.smt_prove(eco0["kv3"], eco0["denial_key"]),
    "state_record": eco0["rev1_env"],
    "state_record_inclusion": {"batch_proof": eco0["b3_proof"], "checkpoint": ho["l0_term_env"], "checkpoint_txid": ho["l0_term_tx"]},
}
r, s = run(2, lambda v: res_tuple(v.verify_notary_act(eco0["item_env"], None, chain_view(chain), log_ctx=log_ctx)))
print(f"      budget=2 verdict={r} walker_invocations={s['walks']} total_steps={s['steps']}")
if not FIX_MODE:
    check("one call runs the walker 3 times (head, predecessor hop, inclusion re-walk)", s["walks"], 3)
    check("total steps (5) exceed the budget (2) ...", s["steps"] > 2, True)
check("... yet every walk passes and evaluation reaches the SMT stage (revoked act)", r, ("REFUSE", "LOG_ENTRY_REVOKED"), exploit=True)
r5, _ = run(5, lambda v: res_tuple(v.verify_notary_act(eco0["item_env"], None, chain_view(chain), log_ctx=log_ctx)))
check("control: same call with budget 5 (= total steps needed) reaches the SMT stage", r5, ("REFUSE", "LOG_ENTRY_REVOKED"))
print(f"      => worst-case work for this call shape ~ {s['walks']} x 16384 = {s['walks'] * 16384} steps; every extra "
      f"predecessor hop (<= 64) and every StateRecordInclusion (which re-authenticates the predecessor chain) adds another "
      f"full budget. Spec bound for the whole call: 16384.")

finish("poc_05_cold_walk_budget_not_cumulative")
