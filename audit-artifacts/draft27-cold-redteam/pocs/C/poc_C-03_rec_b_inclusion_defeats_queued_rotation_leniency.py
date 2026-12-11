#!/usr/bin/env python3
"""C-03 — A prover-supplied `rec_b_inclusion` forces strict `h_intro` evaluation and convicts an
HONEST operator that flushes an already-signed queued state record after a lawful
`link.<role>` rotation (Mode 3 included-slot and Mode 2c), defeating the SPEC-05:230(iv)
"honest operators rotating link.<role> ... with already-signed queued records never trigger
false LOG_COMPROMISED" guarantee.

Fixture (reference builder, notary log): cp3 @749994 introduces rev1 (K1-signed); reinstatement
reinst2 (state_seq 2, prev_record_id = rev1) was signed by K1 and queued; the owner lawfully
rotates link.notary K1 -> K2 at 749996; the operator lawfully signs cp4 @749998 with K2 (head
path ADMITs cp4) and flushes reinst2 in it.  The transition rev1 -> reinst2 is structurally
perfect (delta == 1, state_seq + 1, prev_record_id chained).
Exploit: watcher submits Mode 3 (cp_a = cp3, cp_b = cp4, rec_b = reinst2) or Mode 2c and ADDS
rec_b_inclusion (cp4) -> ADMIT = durable LOG_COMPROMISED.
Negative controls: the identical proof WITHOUT rec_b_inclusion refuses CHAIN_FRAME_INVALID; with
no rotation the proof refuses with or without rec_b_inclusion.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, bd11, finalize, h32, issuer_history, kp, run, sl  # noqa: E402

R = H.Result("C-03")
ROLE = "notary"


def build(label: str, rot_h: int | None):
    eco = bd11._build_log_ecosystem(label, role=ROLE, with_4_checkpoints=True)
    ch = copy.deepcopy(eco["chain"])
    cp4_env = eco["cp4_env"]
    if rot_h is not None:
        k2 = kp(f"{label}-role2")
        ch["names"][eco["iss_name"]] = issuer_history(eco, ROLE, [{"value": {"link": {ROLE: k2["xonly"]}}, "txid": h32(f"{label}-rot"), "confirmed_height": rot_h}])
        pin_k2 = {**eco["iss_role_pin"], "role_policy": {"m": 1, "pks": [k2["xonly"]]}}
        cp4_env = sl.sign_envelope({**eco["cp4_env"]["payload"], "issuer": pin_k2}, [k2["sk"]])  # operator signs cp4 with the NEW key
        ch["txs"][eco["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_env)).hex()
    return eco, ch, cp4_env


def mode3(eco, cp4_env, with_inc):
    f = {"cp_a": eco["cp3_env"], "cp_a_txid": eco["cp3_tx"], "cp_b": cp4_env, "cp_b_txid": eco["cp4_tx"],
         "fraud_mode": "illegal_reversion", "genesis": GEN, "genesis_seal_outpoint": eco["gen_op"], "log_id": eco["log_id"],
         "network": "main", "rec_a": eco["rev1_env"], "rec_b": eco["reinst2_env"], "role": ROLE,
         "smt_proof_a": sl.smt_prove(eco["kv3"], eco["denial_key"]), "smt_proof_b": sl.smt_prove(eco["kv4"], eco["denial_key"]),
         "type": "seallink-log-fraud/1"}
    if with_inc:
        f["rec_b_inclusion"] = {"batch_proof": eco["b4_proof"], "checkpoint": cp4_env, "checkpoint_txid": eco["cp4_tx"]}
    return f


def mode2c(eco, cp4_env, with_inc):
    f = {"batch_proof": eco["b3_proof"], "checkpoints_proof": sl.rfc9162_inclusion_proof(eco["leaves_3"], 2),
         "cp_a": eco["cp3_env"], "cp_a_txid": eco["cp3_tx"], "cp_b": cp4_env, "cp_b_txid": eco["cp4_tx"],
         "fraud_mode": "revocation_omission", "genesis": GEN, "genesis_seal_outpoint": eco["gen_op"], "log_id": eco["log_id"],
         "network": "main", "rec_b": eco["reinst2_env"], "revocation": eco["rev1_env"], "role": ROLE,
         "smt_proof": sl.smt_prove(eco["kv4"], eco["denial_key"]), "type": "seallink-log-fraud/1"}
    if with_inc:
        f["rec_b_inclusion"] = {"batch_proof": eco["b4_proof"], "checkpoint": cp4_env, "checkpoint_txid": eco["cp4_tx"]}
    return f


def fraud(ch, f, tag):
    return run("log_fraud", finalize({"chain": copy.deepcopy(ch), "fraud": f, "journal": {"journal_id": h32(tag)}}))


eco, ch, cp4 = build("c03poc", 749996)
R.check("honest cp4 (signed by rotated-in K2) is a valid head", run("log_checkpoint", finalize({"chain": copy.deepcopy(ch), "checkpoint": cp4, "checkpoint_txid": eco["cp4_tx"]})), ("ADMIT", None))
R.check("CONTROL: Mode 3 without rec_b_inclusion (queued-rotation window [h_a,h_b]) refuses", fraud(ch, mode3(eco, cp4, False), "m3n"), ("REFUSE", "CHAIN_FRAME_INVALID"))
R.check("EXPLOIT: same Mode 3 proof + prover-chosen rec_b_inclusion convicts (LOG_COMPROMISED)", fraud(ch, mode3(eco, cp4, True), "m3y"), ("ADMIT", None))
R.check("CONTROL: Mode 2c without rec_b_inclusion refuses", fraud(ch, mode2c(eco, cp4, False), "m2n"), ("REFUSE", "CHAIN_FRAME_INVALID"))
R.check("EXPLOIT: Mode 2c + rec_b_inclusion convicts (LOG_COMPROMISED)", fraud(ch, mode2c(eco, cp4, True), "m2y"), ("ADMIT", None))

eco0, ch0, cp40 = build("c03ctl", None)
R.check("CONTROL (no rotation): Mode 3 + rec_b_inclusion refuses", fraud(ch0, mode3(eco0, cp40, True), "c3"), ("REFUSE", "CHAIN_FRAME_INVALID"))
R.check("CONTROL (no rotation): Mode 2c + rec_b_inclusion refuses", fraud(ch0, mode2c(eco0, cp40, True), "c2"), ("REFUSE", "CHAIN_FRAME_INVALID"))

eco1, ch1, cp41 = build("c03same", 749998)
R.check("EXPLOIT variant: rotation in cp4's own block, Mode 3 + rec_b_inclusion convicts", fraud(ch1, mode3(eco1, cp41, True), "s3"), ("ADMIT", None))
R.note("spec: SPEC-05:230 (ii) strict h_intro when rec_b_inclusion present vs (iv) leniency only when omitted; rec_b_inclusion optional in log.schema.json LogFraudProof")
R.note("code: tools/seallink_verifier.py:14757-14797 _resolve_rec_b_height -> 14906-14908 (Mode 2c) / 15101-15103 (Mode 3) _check_rec_sig_window(h_lo=None, exact_intro_height=True) -> 14691-14734")
R.finish("CLASS I HIGH CONFIRMED")
