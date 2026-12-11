#!/usr/bin/env python3
"""C-14 — One `head_inclusion_proof` / `head_consistency_proof` slot is claimed by both the
TEA-continuity rule (SPEC-05:165, proofs from the ANCHOR) and the stateful jump rule
(SPEC-05:203, proofs from prev_head), so a warm verifier whose journal head (seq 2, recorded
before the policy TEA existed, no tea_verified_at) sits above a later-configured non-terminal TEA
(seq 1) can NEVER accept the next jump head (seq 4): every proof combination is refused.

Fixture: build_draft22_suite._mk_4cp_log (seq 1..4, published jump proofs 2->4) +
build_draft24_suite._mk_tea_from_log4 (TEA at seq 1).
Exploit (liveness): warm journal head seq 2 + TEA seq 1, present head seq 4 with (a) TEA proof,
(b) jump proofs, (c) TEA inclusion + jump consistency, (d) consistency only, (e) nothing -> all
CHAIN_FRAME_INVALID.  Controls: same warm journal WITHOUT the TEA + jump proofs -> ADMIT; cold
verifier WITH the TEA + TEA inclusion proof -> ADMIT (so each proof set is individually valid).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, h32, run, sl  # noqa: E402
import build_draft22_suite as bd22  # noqa: E402
import build_draft24_suite as bd24  # noqa: E402

R = H.Result("C-14")
log4 = bd22._mk_4cp_log("c14poc", "notary", None)
L = log4["leaves"]
inc, cons = sl.rfc9162_inclusion_proof, sl.rfc9162_consistency_proof


def lh(idx: int) -> dict:
    cp = log4["cps"][idx]
    p = cp["payload"]
    return {"block_hash": log4["chain"]["txs"][log4["cp_txs"][idx]]["block_hash"], "checkpoint_id": sl.content_addr(cp),
            "checkpoint_object_id": sl.object_id(p), "checkpoint_state_id": log4["sids"][idx], "checkpoint_txid": log4["cp_txs"][idx],
            "checkpoints_peaks": sl.rfc9162_peaks(L[:idx]), "checkpoints_root": p["checkpoints_root"], "confirmed_height": log4["cp_hs"][idx],
            "cumulative_entries_count": p["cumulative_entries_count"], "denials_root": p["denials_root"], "issuer_name": log4["iss_name"],
            "issuer_registration": log4["iss_reg"], "log_id": log4["log_id"], "log_root_height": log4["cp_hs"][0], "max_seq": idx + 1,
            "next_log_outpoint": {"txid": log4["cp_txs"][idx], "vout": 1}, "next_log_policy": log4["seal_pol"], "role": "notary",
            "root_log_id": log4["log_id"], "terminal": False}


def head4(*, warm: bool, tea: bool, hip=None, hcp=None, tag: str = "") -> tuple:
    inp = {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3]}
    if warm:
        inp["journal"] = {"chain_scope": ["main", GEN], "initial_entries": [{"kind": "log-head", "body": lh(1)}], "journal_id": h32(f"c14-{tag}")}
    if tea:
        inp["trusted_epoch_anchor"] = bd24._mk_tea_from_log4(log4, 0)
    if hip is not None:
        inp["head_inclusion_proof"] = hip
    if hcp is not None:
        inp["head_consistency_proof"] = hcp
    return run("log_checkpoint", inp)


TEA_HIP = inc(L[:3], 0)                         # anchor seq 1 -> leaf 0, tree 3
JUMP_HIP, JUMP_HCP = inc(L[:3], 1), cons(L[:3], 1, 3)   # prev_head seq 2 -> leaf 1, tree 3; 1 -> 3
R.check("CONTROL: warm head seq2, no TEA, jump proofs -> ADMIT", head4(warm=True, tea=False, hip=JUMP_HIP, hcp=JUMP_HCP, tag="c0"), ("ADMIT", None))
R.check("CONTROL: cold, TEA seq1, TEA inclusion proof -> ADMIT", head4(warm=False, tea=True, hip=TEA_HIP, tag="c1"), ("ADMIT", None))
for lab, hip, hcp in (("TEA inclusion only", TEA_HIP, None), ("jump proofs", JUMP_HIP, JUMP_HCP), ("TEA inclusion + jump consistency", TEA_HIP, JUMP_HCP),
                      ("jump consistency only", None, JUMP_HCP), ("no proofs", None, None)):
    R.check(f"DEADLOCK: warm head seq2 + TEA seq1, {lab} -> refused", head4(warm=True, tea=True, hip=hip, hcp=hcp, tag=lab), ("REFUSE", "CHAIN_FRAME_INVALID"))
R.note("spec: SPEC-05:165 (unverified prev_head above TEA: proofs from anchor), :202-:203 (jump proofs from prev_head; superfluous proofs vs highest base)")
R.note("code: tools/seallink_verifier.py:13862-13889 (jump catch-up demands prev_head leaf), 13999-14025 (TEA branch demands anchor leaf), 14039-14083 (superfluous check)")
R.finish("CLASS I LOW CONFIRMED")
