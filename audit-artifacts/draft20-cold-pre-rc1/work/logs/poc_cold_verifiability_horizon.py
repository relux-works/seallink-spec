#!/usr/bin/env python3
"""LOGS-04 PoC — `log_tracked` items have a hard, unstated COLD-verifiability horizon.

A cold (journal-less) verifier must authenticate the whole handover lineage above its trust root inside ONE per-call
budget `max_total_0x14_steps = 16384` (SPEC-05:162, :176), while each log epoch may hold 4096 checkpoints (SPEC-05:154).
A `TrustedEpochAnchor` only moves the trust root forward: items whose checkpoint lies in a log BEHIND the anchor are
refused (`CHAIN_FRAME_INVALID`, SPEC-05:157 "MUST descend from anchor"). Hence an item becomes permanently
unverifiable for every cold verifier, under every policy, once the lineage above its own log exceeds the budget.
ADR-035:37 tells such verifiers to "pin a recent epoch `expected_log_id`" — which does not shorten the walk at all.
Nothing in SPEC-05 states the horizon; SPEC-05:102 promises `log_tracked` credentials are never destroyed by later events.

Model: the real ratio budget/epoch = 16384/4096 = 4 is kept at small scale: epochs of 4 checkpoints and a per-call
budget of 16 steps (`Tier1Verifier(max_total_0x14_steps=16)`, the reference's own knob). The lineage has 7 epochs
(L0..L6, 28 checkpoints = 7 x 3 = 21 seal hops). The control run with the shipped budget (16384) ADMITs the same
material, so every refusal below is caused by the bound alone.
"""
from __future__ import annotations

import copy
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import loglab  # noqa: E402
from loglab import Lab, finish, res_str  # noqa: E402

EPOCH = 4      # checkpoints per log (models 4096)
BUDGET = 16    # models max_total_0x14_steps = 16384 (= 4 epochs)
NLOGS = 7


def main() -> None:
    repo = loglab.parse_repo_arg()
    lab = Lab(repo)
    iss = lab.issuer("hz", ("notary",))
    h = 749000
    logs = [lab.new_log(iss, "notary", "hz-L0", gen_height=h)]
    items: dict[int, dict] = {}
    first: dict[int, loglab.Cp] = {}
    last: dict[int, loglab.Cp] = {}
    for i in range(NLOGS):
        lg = logs[i]
        for s in range(1, EPOCH + 1):
            h += 10
            ents = []
            if s == 1:
                items[i] = lab.notary_act(lg, f"hz-item-L{i}")
                ents = [items[i]["leaf"]]
            final = s == EPOCH and i < NLOGS - 1
            cp = lg.checkpoint(h, entries=ents, terminal=final, handover=final)
            if s == 1:
                first[i] = cp
            last[i] = cp
        if i < NLOGS - 1:
            logs.append(lg.successor(f"hz-L{i + 1}"))
    head_log, head = logs[-1], last[NLOGS - 1]
    ch = lab.chain()
    full_pc = head_log.predecessor_chain()  # newest-to-oldest: L5term .. L0term

    def ctx_for(i: int, pc_upto: int | None) -> dict:
        lg, it, cpi = logs[i], items[i], first[i]
        ctx = {
            "batch_proof": copy.deepcopy(cpi.batch_proofs[it["leaf"]]),
            "checkpoint": copy.deepcopy(cpi.env), "checkpoint_txid": cpi.txid,
            "head_checkpoint": copy.deepcopy(head.env), "head_checkpoint_txid": head.txid,
            "smt_proof": head_log.smt_proof(head, it["dk"]),
        }
        tgt = head if i == NLOGS - 1 else last[i]
        ctx["checkpoints_proof"] = lg.ckpt_proof(cpi, tgt)
        pc = full_pc if pc_upto is None else full_pc[: (NLOGS - 1) - pc_upto]  # keep entries for L5 .. L_pc_upto
        if pc:
            ctx["predecessor_chain"] = copy.deepcopy(pc)
        return ctx

    def run(i: int, budget: int, *, anchor_log: int | None = None, expected_log_id: str | None = None, journal=None) -> object:
        v = lab.verifier(max_total_0x14_steps=budget)
        kw = {}
        pc_upto = None
        if anchor_log is not None:
            kw["trusted_epoch_anchor"] = logs[anchor_log].trusted_epoch_anchor(last[anchor_log])
            pc_upto = anchor_log
        if expected_log_id is not None:
            kw["expected_log_id"] = expected_log_id
        return v.verify_notary_act(copy.deepcopy(items[i]["env"]), None, ch, log_ctx=ctx_for(i, pc_upto), journal=journal, **kw)

    hops = NLOGS * (EPOCH - 1)
    print(f"lineage: {NLOGS} logs x {EPOCH} checkpoints = {hops} seal hops; modelled per-call budget = {BUDGET} (ratio 16384/4096 = {BUDGET // EPOCH})")
    r_ctl0 = run(0, 16384)
    r_ctl6 = run(NLOGS - 1, 16384)
    print(f"[ctl] shipped budget 16384: oldest item (L0) -> {res_str(r_ctl0)} ; newest item (L6) -> {res_str(r_ctl6)}")
    r_a0 = run(0, BUDGET)
    r_a6 = run(NLOGS - 1, BUDGET)
    print(f"[a] cold, no anchor: L0 item -> {res_str(r_a0)} ; L6 item -> {res_str(r_a6)}")
    r_b6 = run(NLOGS - 1, BUDGET, expected_log_id=logs[-1].log_id)
    print(f"[b] ADR-035:37 remedy 'pin a recent epoch expected_log_id' (= L6): L6 item -> {res_str(r_b6)}")
    r_c6 = run(NLOGS - 1, BUDGET, anchor_log=NLOGS - 2)
    r_c0 = run(0, BUDGET, anchor_log=NLOGS - 2)
    print(f"[c] policy TrustedEpochAnchor at L5 terminal: L6 item -> {res_str(r_c6)} ; L0 item (behind anchor, full JSON chain supplied) -> {res_str(r_c0)}")
    r_d0 = run(0, BUDGET, anchor_log=0)
    print(f"[d] policy TrustedEpochAnchor at L0 terminal (the item's own epoch): L0 item -> {res_str(r_d0)}  ({(NLOGS - 1) * (EPOCH - 1)} hops above the anchor > {BUDGET})")
    sweep = {}
    for k in range(NLOGS - 1):
        sweep[f"L{k}"] = res_str(run(0, BUDGET, anchor_log=k))
    print(f"[e] L0 item under an anchor at every possible epoch terminal: {sweep}")
    r_f0 = run(0, 16384, anchor_log=0)
    r_g0 = run(0, 16384, anchor_log=NLOGS - 2)
    print(f"[f] causality controls with the shipped budget: anchor at L0 terminal -> {res_str(r_f0)} (so [d] is the budget) ; "
          f"anchor at L5 terminal -> {res_str(r_g0)} (behind-anchor refusal is independent of the budget)")

    print("real-scale arithmetic (no anchor): walk = sum(seq_i - 1) over the lineage; 4 full epochs = 4 x 4095 = 16380 steps;")
    print("  the 5th epoch exceeds 16384 at its seq 6 -> every item of the lineage is cold-unverifiable without an anchor;")
    for label, blocks in (("1 checkpoint / block", 1), ("1 checkpoint / 6 blocks", 6), ("1 checkpoint / 144 blocks", 144)):
        days = 16385 * blocks * 10 / 60 / 24
        print(f"  {label:26s}: horizon reached after ~{days:,.0f} days")

    ok = (
        r_ctl0.verdict == "ADMIT" and r_ctl6.verdict == "ADMIT"
        and r_a0.verdict == "REFUSE" and r_a6.verdict == "REFUSE"
        and r_b6.verdict == "REFUSE"
        and r_c6.verdict == "ADMIT" and r_c0.verdict == "REFUSE"
        and r_d0.verdict == "REFUSE"
        and all(x.startswith("REFUSE") for x in sweep.values())
        and r_f0.verdict == "ADMIT" and r_g0.verdict == "REFUSE"
    )
    finish(
        ok,
        "once the lineage above an item's epoch exceeds max_total_0x14_steps, no cold policy (none, expected_log_id, or a "
        "TrustedEpochAnchor at any epoch) verifies that item; only anchors after it work and they refuse it as 'behind anchor'.",
    )


if __name__ == "__main__":
    main()
