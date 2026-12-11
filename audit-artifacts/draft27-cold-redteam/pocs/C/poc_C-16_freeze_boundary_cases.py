#!/usr/bin/env python3
"""C-16 — Freeze boundary cases.

Fixture (bd14._mk_handover_log_chain): L0 (item = notary act in cp1, whose act key L0 later revoked,
so a fully AUTHENTICATED presentation ends at the SMT with LOG_ENTRY_REVOKED) hands over at
L0_term @749994 -> L1 seq1 @749996 -> L2 seq1..2.
(b) CLASS I: an owner freeze SCOPED to L1 (0x0b(log_seal, log_id = L1, h_c = 749995), i.e. h_c
    before L1's first checkpoint) leaves L0's pre-h_c history with no usable head: via L0_term ->
    CHAIN_FRAME_INVALID (handover seal spent by matured L1, L0 not frozen), via the lineage head ->
    CRED_ISSUER_CLOSED.  The same h_c UNSCOPED keeps L0_term as the frozen head (item authenticates
    -> LOG_ENTRY_REVOKED), as SPEC-05:117(b) promises ("preserving all historical items < h_c").
(a) CLASS II note: a frozen head that is a HANDOVER-terminal checkpoint is exempted from
    heartbeat by the reference (still authenticates with heartbeat_max_blocks = 5 at age 16),
    while SPEC-05:206 says handover-terminal heads MUST keep enforcing heartbeat (SPEC-05:148
    exempts frozen heads) — spec conflict resolved silently in code.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import H, finalize, h32, log_seal_break, run, sl  # noqa: E402
import build_draft14_suite as bd14  # noqa: E402

R = H.Result("C-16")
ho = bd14._mk_handover_log_chain("c16poc")
e0 = ho["eco0"]
ch = copy.deepcopy(ho["chain"])
ctx_l0 = {"batch_proof": e0["b1_proof"], "checkpoint": e0["cp1_env"], "checkpoint_txid": e0["cp1_tx"],
          "checkpoints_proof": sl.rfc9162_inclusion_proof(e0["leaves_2"], 0), "head_checkpoint": ho["l0_term_env"],
          "head_checkpoint_txid": ho["l0_term_tx"], "smt_proof": sl.smt_prove(e0["kv3"], e0["denial_key"]), "state_record": e0["rev1_env"]}
ctx_l2 = {**ctx_l0, "head_checkpoint": ho["l2_cp2_env"], "head_checkpoint_txid": ho["l2_cp2_tx"], "predecessor_chain": ho["pred_chain_for_l2"]}


def na(chain, ctx, **kw):
    return run("notary_act", finalize({"chain": copy.deepcopy(chain), "notary": e0["item_env"], "log_ctx": ctx, **kw}, positive=False))


AUTH = ("REFUSE", "LOG_ENTRY_REVOKED")  # item + head fully authenticated (refused only by the SMT revocation)
R.check("CONTROL: no freeze, lineage head L2 authenticates the L0 item", na(ch, ctx_l2), AUTH)
ch_un = copy.deepcopy(ch)
log_seal_break(ch_un, e0, h_c=749995, at_height=750002, txid=h32("c16-0b-un"))
R.check("CONTROL: UNSCOPED freeze h_c=749995 -> L0_term is the frozen head, item authenticates", na(ch_un, ctx_l0), AUTH)
ch_sc = copy.deepcopy(ch)
log_seal_break(ch_sc, e0, h_c=749995, at_height=750002, txid=h32("c16-0b-sc"), log_id=ho["l1_lid"])
R.check("(b) EXPLOIT: L1-scoped freeze (h_c < L1.seq1) -> L0 item via L0_term refused", na(ch_sc, ctx_l0), ("REFUSE", "CHAIN_FRAME_INVALID"))
R.check("(b) EXPLOIT: ...and via the lineage head refused", na(ch_sc, ctx_l2), ("REFUSE", "CRED_ISSUER_CLOSED"))
R.check("(a) frozen HANDOVER-terminal head exempt from heartbeat (age 16 > 5)", na(ch_un, ctx_l0, heartbeat_max_blocks=5), AUTH)
R.note("spec: SPEC-05:114 (scoped freeze propagates to descendants), :117(b) (last h_cp < h_c is frozen head; preserve < h_c items), :148 vs :206 (heartbeat)")
R.note("code: tools/seallink_verifier.py:13698-13709 (freeze scope), 14136-14140 (spend-ignore only for frozen log), 15921-15925 (is_eol_final includes frozen head)")
R.finish("CLASS I LOW CONFIRMED")
