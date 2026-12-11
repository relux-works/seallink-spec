#!/usr/bin/env python3
"""C-18 — After a reorg that re-orders the owner's lawful link.<role> rotation BEFORE the
re-mined checkpoint, the honest operator is convicted whichever way it follows the rules.

Fixture (reference builder, notary log): stateful verifier persisted head cp2 (K1 pin) in a block
that is then orphaned; on the new active chain the owner's rotation K1 -> K2 confirms at 749985
and the checkpoint tx is re-mined at 749990.
(1) Operator obeys SPEC-05:174 (re-broadcast the IDENTICAL checkpoint_state_id): head path refuses
    WIRE_SIGNATURE and anyone convicts it via Mode 4 raw (the C-01 kill switch) -> LOG_COMPROMISED.
(2) Operator instead re-signs cp2' with the K2 pin (different checkpoint_state_id): cold verifiers
    admit it, but every stateful verifier holding the orphaned cp2 refuses LOG_COMPROMISED and
    writes a durable closure (same-seq equivocation).
Control: without the reordered rotation, the identical re-broadcast is accepted by the same warm
verifier (honest reorg re-anchor).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, finalize, h32, issuer_history, kp, log_eco, mode4_raw_fraud, run, sl  # noqa: E402

R = H.Result("C-18")
ROLE, L = "notary", "c18poc"
eco = log_eco(L, role=ROLE)
k2 = kp(f"{L}-role2")
pin_k2 = {**eco["iss_role_pin"], "role_policy": {"m": 1, "pks": [k2["xonly"]]}}
cp2 = eco["cp2_env"]
p2 = cp2["payload"]
lh_cp2 = {"block_hash": h32(f"{L}-orphan-blk"), "checkpoint_id": sl.content_addr(cp2), "checkpoint_object_id": sl.object_id(p2),
          "checkpoint_state_id": eco["cp2_sid"], "checkpoint_txid": eco["cp2_tx"], "checkpoints_peaks": sl.rfc9162_peaks([sl.ckpt_leaf(1, eco["cp1_sid"])]),
          "checkpoints_root": p2["checkpoints_root"], "confirmed_height": 749990, "cumulative_entries_count": p2["cumulative_entries_count"],
          "denials_root": p2["denials_root"], "issuer_name": eco["iss_name"], "issuer_registration": eco["iss_reg"], "log_id": eco["log_id"],
          "log_root_height": 749200, "max_seq": 2, "next_log_outpoint": {"txid": eco["cp2_tx"], "vout": 1}, "next_log_policy": eco["seal_pol"],
          "role": ROLE, "root_log_id": eco["log_id"], "terminal": False}
jseed = {"chain_scope": ["main", GEN], "initial_entries": [{"kind": "log-head", "body": lh_cp2}], "journal_id": h32(f"{L}-j")}
ch_ctl = copy.deepcopy(eco["chain_at_cp2"])          # reorg without rotation
ch_rot = copy.deepcopy(eco["chain_at_cp2"])          # reorg that orders the rotation first
ch_rot["names"][eco["iss_name"]] = issuer_history(eco, ROLE, [{"value": {"link": {ROLE: k2["xonly"]}}, "txid": h32(f"{L}-rot"), "confirmed_height": 749985}])


def head(chain, env, *, expect_closure: bool | None = None):
    inp = {"chain": copy.deepcopy(chain), "checkpoint": env, "checkpoint_txid": eco["cp2_tx"], "journal": copy.deepcopy(jseed)}
    if expect_closure is not None:
        inp["expect_closure_written"] = expect_closure
    return run("log_checkpoint", finalize(inp, positive=False))


R.check("CONTROL: identical re-broadcast after a plain reorg is re-anchored by the warm verifier", head(ch_ctl, cp2), ("ADMIT", None))
R.check("(1) identical re-broadcast after the reordered rotation: head path refuses", head(ch_rot, cp2), ("REFUSE", "WIRE_SIGNATURE"))
R.check("(1) EXPLOIT: ...and anyone convicts it via Mode 4 raw",
        run("log_fraud", finalize({"chain": copy.deepcopy(ch_rot), "fraud": mode4_raw_fraud(eco, ROLE, eco["cp1_env"], eco["cp1_tx"], cp2, eco["cp2_tx"]), "journal": {"journal_id": h32(f"{L}-jf")}})),
        ("ADMIT", None))
cp2b = sl.sign_envelope({**p2, "issuer": pin_k2}, [k2["sk"]])
ch_rs = copy.deepcopy(ch_rot)
ch_rs["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2b)).hex()
R.check("(2) re-signed cp2' (K2 pin) is valid for a cold verifier", run("log_checkpoint", finalize({"chain": copy.deepcopy(ch_rs), "checkpoint": cp2b, "checkpoint_txid": eco["cp2_tx"]}, positive=False)), ("ADMIT", None))
R.check("(2) EXPLOIT: warm verifier holding orphaned cp2 refuses LOG_COMPROMISED with a durable closure", head(ch_rs, cp2b, expect_closure=True), ("REFUSE", "LOG_COMPROMISED"))
R.note("spec: SPEC-05:174 (MUST re-broadcast identical checkpoint_state_id), :190 (state id covers issuer pin), :176 (pin checked at own height), :205 (same-seq different sid)")
R.note("code: tools/seallink_verifier.py:15199-15240 (Mode 4 raw role check at h_cp_next), 13802-13810 (same seq, different checkpoint_state_id -> durable LOG_COMPROMISED)")
R.finish("CLASS I LOW CONFIRMED")
