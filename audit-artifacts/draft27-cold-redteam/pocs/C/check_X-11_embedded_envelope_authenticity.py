#!/usr/bin/env python3
"""X-11 (CLASS III check) — embedded envelopes are re-authenticated before their roots are used.

For each embedded LogCheckpoint position, re-sign/forge the embedded envelope's signature while
ALSO re-committing the on-chain 0x14 OP_RETURN to the forged bytes (so only the signature, not the
commitment, is wrong), and confirm the reference refuses instead of trusting the embedded roots:
  (1) LogCtx.head_checkpoint, (2) LogCtx.checkpoint (item checkpoint),
  (3) StateRecordInclusion.checkpoint, (4) Mode 4 cp_prev (non-raw path), (5) predecessor_chain hop
  (published vector d26m-s4-pretea-hop-bad-wire-sig-refuse), (6) ticket-embedded notary act
  (published vector with a forged act, if any) — plus positive controls.
Exit 0 = defence verified.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, add_cp_tx, bd11, finalize, h32, issuer_history, kp, mode4_raw_fraud, next_checkpoint, run, sl  # noqa: E402
import build_draft21_suite as bd21  # noqa: E402

R = H.Result("X-11")
eco = bd11._build_log_ecosystem("x11", role="cred", with_4_checkpoints=True)
ch = copy.deepcopy(eco["chain_at_cp3"])
ctx = {"batch_proof": eco["b1_proof"], "checkpoint": eco["cp1_env"], "checkpoint_txid": eco["cp1_tx"],
       "checkpoints_proof": sl.rfc9162_inclusion_proof(eco["leaves_2"], 0), "head_checkpoint": eco["cp3_env"],
       "head_checkpoint_txid": eco["cp3_tx"], "smt_proof": sl.smt_prove(eco["kv3"], eco["denial_key"]), "state_record": eco["rev1_env"],
       "state_record_inclusion": {"batch_proof": eco["b3_proof"], "checkpoint": eco["cp3_env"], "checkpoint_txid": eco["cp3_tx"]}}


def cred(chain, c):
    return run("credential", finalize({"chain": copy.deepcopy(chain), "credential": eco["item_env"], "log_ctx": c}, positive=False))


R.check("positive control: revoked credential with authentic embedded envelopes -> LOG_ENTRY_REVOKED", cred(ch, ctx), ("REFUSE", "LOG_ENTRY_REVOKED"))
forged3 = bd21._corrupt_first_sig(eco["cp3_env"])
ch3 = copy.deepcopy(ch)
ch3["txs"][eco["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(forged3)).hex()
r1 = cred(ch3, {**ctx, "head_checkpoint": forged3, "state_record_inclusion": {**ctx["state_record_inclusion"], "checkpoint": forged3}})
R.check("(1)+(3) forged head / inclusion checkpoint (commitment matches) refused, not trusted", r1[0] == "REFUSE" and r1[1] != "LOG_ENTRY_REVOKED", True)
R.note(f"(1)+(3) refusal: {r1}")
forged1 = bd21._corrupt_first_sig(eco["cp1_env"])
ch1 = copy.deepcopy(ch)
ch1["txs"][eco["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(forged1)).hex()
r2 = cred(ch1, {**ctx, "checkpoint": forged1})
R.check("(2) forged item checkpoint refused", r2[0] == "REFUSE" and r2[1] != "LOG_ENTRY_REVOKED", True)
R.note(f"(2) refusal: {r2}")
# (4) Mode 4 structured with forged cp_prev
eco4 = bd11._build_log_ecosystem("x11m4", role="notary", with_4_checkpoints=False)
ch4 = copy.deepcopy(eco4["chain_at_cp2"])
fcp1 = bd21._corrupt_first_sig(eco4["cp1_env"])
ch4["txs"][eco4["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(fcp1)).hex()
bad_next = sl.sign_envelope({**eco4["cp2_env"]["payload"], "seq": 3}, [eco4["iss_role"]["sk"]])
ch4["txs"][eco4["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(bad_next)).hex()
fr = {"cp_next": bad_next, "cp_next_txid": eco4["cp2_tx"], "cp_prev": fcp1, "cp_prev_txid": eco4["cp1_tx"], "fraud_mode": "invalid_checkpoint_chain",
      "genesis": GEN, "genesis_seal_outpoint": eco4["gen_op"], "log_id": eco4["log_id"], "network": "main", "role": "notary", "type": "seallink-log-fraud/1"}
r4 = run("log_fraud", finalize({"chain": ch4, "fraud": fr, "journal": {"journal_id": h32("x11-j")}, "expect_zero_closures": True}, positive=False))
R.check("(4) Mode 4 with forged cp_prev cannot convict", r4[0], "REFUSE")
R.note(f"(4) refusal: {r4}")
R.check("(5) published: wire-invalid predecessor_chain hop refused", H.run(H.case("d26m-s4-pretea-hop-bad-wire-sig-refuse")), ("REFUSE", "CHAIN_FRAME_INVALID"))
R.note("code: every embedded checkpoint goes through verify_log_checkpoint / _auth_cp -> verify_issuer_role_at_height (role signature) before its roots are used: tools/seallink_verifier.py:15820-15838, 12606+, 14458+, 12147+")
R.finish("CLASS III (embedded envelopes re-authenticated; no bypass found)")
