#!/usr/bin/env python3
"""C-11 — Maturing-successor grace admits a revoked log_tracked credential for as long as the
revoking successor checkpoint stays unconfirmed; an anyone-can-spend P2A output (permitted at
vout >= 2, nVersion 3 not mandated) hands the holder a pinning handle to extend that window.

Fixture (reference builder, role "cred"): X batched in cp1, heartbeat cp2 @749990; the issuer's
cp3 (revoking X, state_seq 1) spends (cp2, 1).
Exploit: cp3 sits in the verifier's own mempool with a P2A output pinned by a large low-feerate
child; the holder keeps presenting head cp2 -> ADMIT (SPEC-05:183 grace).  With
operator_min_depth = 6 the window continues after confirmation for 5 more blocks.
Negative controls: cp3 confirmed at depth >= operator_min_depth -> superseded head refused;
a verifier that configured heartbeat_max_blocks bounds the window (stale cp2 refused).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import H, bd11, finalize, h32, run, sl  # noqa: E402

R = H.Result("C-11")
eco = bd11._build_log_ecosystem("c11poc", role="cred", with_4_checkpoints=True)
ctx = {"batch_proof": eco["b1_proof"], "checkpoint": eco["cp1_env"], "checkpoint_txid": eco["cp1_tx"], "checkpoints_proof": eco["cp1_in_cp2_proof"],
       "head_checkpoint": eco["cp2_env"], "head_checkpoint_txid": eco["cp2_tx"], "smt_proof": sl.smt_prove({}, eco["denial_key"])}


def chain_with_cp3(state: str, depth: int | None = None) -> dict:
    ch = copy.deepcopy(eco["chain_at_cp3"])
    t3 = ch["txs"][eco["cp3_tx"]]
    if state == "mempool_pinned":
        t3.pop("confirmed_height", None)
        t3.pop("block_hash", None)
        t3["in_mempool"] = True
        pin = h32("c11-pin-child")
        t3["outputs"]["2"] = {"script_pubkey_hex": "51024e73", "spent_by_txid": pin, "value_sat": 240}  # optional P2A at vout 2
        ch["txs"][pin] = {"in_mempool": True, "inputs": [{"prev_txid": eco["cp3_tx"], "prev_vout": 2, "prevout_script_pubkey_hex": "51024e73", "script_sig_hex": "", "witness": []}],
                          "outputs": {"0": {"script_pubkey_hex": "0014" + "11" * 20, "value_sat": 100}}}
    else:
        t3["confirmed_height"] = ch["tip_height"] - depth + 1
    return ch


def cred(ch, **kw):
    return run("credential", finalize({"chain": ch, "credential": eco["item_env"], "log_ctx": ctx, **kw}, positive=False))


R.check("CONTROL: revoking cp3 confirmed (depth 1 >= operator_min_depth 1) -> stale head cp2 refused", cred(chain_with_cp3("confirmed", 1)), ("REFUSE", "CHAIN_FRAME_INVALID"))
R.check("EXPLOIT: revoking cp3 pinned in mempool via P2A child -> revoked X ADMITTED with head cp2", cred(chain_with_cp3("mempool_pinned")), ("ADMIT", None))
R.check("EXPLOIT: cp3 confirmed at depth 1 with operator_min_depth=6 -> still ADMITTED (maturation grace)", cred(chain_with_cp3("confirmed", 1), operator_min_depth=6), ("ADMIT", None))
R.check("CONTROL: depth 6 with operator_min_depth=6 -> refused", cred(chain_with_cp3("confirmed", 6), operator_min_depth=6), ("REFUSE", "CHAIN_FRAME_INVALID"))
R.check("CONTROL: verifier-configured heartbeat_max_blocks bounds the window", cred(chain_with_cp3("mempool_pinned"), heartbeat_max_blocks=5), ("REFUSE", "CRED_WINDOW_CLOSED"))
R.note("spec: SPEC-05:183 (previous head MUST be accepted while successor is mempool/maturing), :180 (optional P2A at vout>=2), SPEC-02:324 (nVersion 3 not mandated)")
R.note("code: tools/seallink_verifier.py:14124-14150 (_check_vout1_liveness, is_head: a genuine-mempool or depth<min_d 0x14 spender keeps the old head valid)")
R.finish("CLASS I LOW CONFIRMED")
