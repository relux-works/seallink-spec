#!/usr/bin/env python3
"""C-15 — Verdicts depend on the ORDER in which a verifier observes a fraud proof and a
backdated `0x0b(role="log_seal")` freeze (and 0x0b frames need only depth 1).

Fixture (reference builder, release log): R batched in cp1 @749200; cp2 @749990 carries a forged
role signature (genuine Mode 4 fraud).  The owner later confirms 0x0b(log_seal, h_c = 749990)
@750002, making cp1 the EOL-equivalent frozen head.
V1 processes the fraud proof BEFORE the freeze confirms -> durable LOG_COMPROMISED -> R refused
forever.  V2 (or any cold verifier) processes it AFTER -> fraud refused CRED_ISSUER_CLOSED (no
conviction) -> R ADMITTED via the frozen head.  Same chain, same objects, permanent split.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import H, finalize, h32, journal, log_eco, log_seal_break, mode4_raw_fraud, norm_chain, run, sl, sv, verifier, vr  # noqa: E402
import build_draft21_suite as bd21  # noqa: E402

R = H.Result("C-15")
ROLE, L = "release", "c15poc"
eco = log_eco(L, role=ROLE)
ch = copy.deepcopy(eco["chain_at_cp2"])
cp2_forged = bd21._corrupt_first_sig(eco["cp2_env"])
ch["txs"][eco["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_forged)).hex()
fraud = mode4_raw_fraud(eco, ROLE, eco["cp1_env"], eco["cp1_tx"], cp2_forged, eco["cp2_tx"])
ctx1 = {"batch_proof": eco["b1_proof"], "checkpoint": eco["cp1_env"], "checkpoint_txid": eco["cp1_tx"],
        "head_checkpoint": eco["cp1_env"], "head_checkpoint_txid": eco["cp1_tx"], "smt_proof": sl.smt_prove({}, eco["denial_key"])}
ch_frz = copy.deepcopy(ch)
log_seal_break(ch_frz, eco, h_c=749990, at_height=750002, txid=h32(f"{L}-0b"))
objs = {"fraud": fraud, "release": eco["item_env"], "log_ctx": ctx1}
pre_n, post_n = norm_chain(copy.deepcopy(ch), objs), norm_chain(copy.deepcopy(ch_frz), objs)
v = verifier()
j1 = journal(v, {"journal_id": h32(f"{L}-v1")})
j2 = journal(v, {"journal_id": h32(f"{L}-v2")})
R.check("V1: fraud proof processed before the freeze -> convicted", vr(v.verify_log_fraud(fraud, sv.ChainView(pre_n), journal=j1)), ("ADMIT", None))
R.check("V1: R refused forever (durable LOG_COMPROMISED)", vr(v.verify_release(eco["item_env"], sv.ChainView(post_n), log_ctx=ctx1, journal=j1)), ("REFUSE", "LOG_COMPROMISED"))
R.check("V2: same fraud proof after the freeze -> CRED_ISSUER_CLOSED (no conviction)", vr(v.verify_log_fraud(fraud, sv.ChainView(post_n), journal=j2)), ("REFUSE", "CRED_ISSUER_CLOSED"))
R.check("V2: R ADMITTED via frozen head cp1", vr(v.verify_release(eco["item_env"], sv.ChainView(post_n), log_ctx=ctx1, journal=j2)), ("ADMIT", None))
R.check("cold verifier: R ADMITTED", run("release", finalize({"chain": copy.deepcopy(ch_frz), "release": eco["item_env"], "log_ctx": ctx1})), ("ADMIT", None))
R.note("spec: SPEC-05:214 (fraud returns CRED_ISSUER_CLOSED for h_cp >= h_c), :240 (durable 100% closure), :111-:118 (no depth rule for 0x0b)")
R.note("code: tools/seallink_verifier.py:15180-15186 (Mode 4 freeze check), 15382-15397 (durable closure); 4835+ / 11758+ (0x0b scan & log_seal closure: no depth gate)")
R.finish("CLASS I LOW CONFIRMED")
