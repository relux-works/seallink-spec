#!/usr/bin/env python3
"""C-01 — Mode 4 `cp_next_raw_hex` convicts an HONEST log whose in-flight checkpoint confirms
in the same block as a lawful name-state change (link.<role> rotation, planned cold owner
rotation tx1, or a third-party custody break).

Scenario (reference builders, release-role 0x14 log):
  cp1 @749200 batches release R (signed by K1).  The operator signs heartbeat cp2 with the
  then-valid pin (owner P1, link.release = K1) and broadcasts it.  In the SAME block 749990 the
  owner's lawful self-update rotating link.release K1 -> K2 confirms.  The operator then
  continues the log with cp3 signed by K2 (valid head).
Exploit: anyone holding cp2's public bytes submits seallink-log-fraud/1 Mode 4 with
  cp_prev = cp1, cp_next_raw_hex = bytes(cp2).  The reference ADMITs (LOG_COMPROMISED, durable
  closure) and R — issued and logged BEFORE the rotation — is refused LOG_COMPROMISED forever.
Negative control: the byte-identical cp2 without the rotation -> CHAIN_FRAME_INVALID, 0 closures.
Variants: planned cold rotation tx1 (P1 -> P2, SIGHASH_ALL) and a non-SIGHASH_ALL theft transfer
  in the same block also convict, although SPEC-05:176 / SPEC-02:156 promise rotation and theft
  never break pre-existing log history.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import H, finalize, h32, issuer_history, kp, log_eco, mode4_raw_fraud, next_checkpoint, add_cp_tx, run, sl  # noqa: E402

R = H.Result("C-01")
ROLE = "release"
H_SAME = 749990  # cp2's confirmation height in the reference fixture

# ---------------------------------------------------------------- main scenario: link.<role> rotation
L = "c01poc"
eco = log_eco(L, role=ROLE)
assert eco["chain_at_cp2"]["txs"][eco["cp2_tx"]]["confirmed_height"] == H_SAME
k2 = kp(f"{L}-role2")
ch = copy.deepcopy(eco["chain_at_cp2"])
ch["names"][eco["iss_name"]] = issuer_history(
    eco, ROLE, [{"value": {"link": {ROLE: k2["xonly"]}}, "txid": h32(f"{L}-rot"), "confirmed_height": H_SAME}]
)
pin_k2 = {**eco["iss_role_pin"], "role_policy": {"m": 1, "pks": [k2["xonly"]]}}
leaves2 = [sl.ckpt_leaf(1, eco["cp1_sid"]), sl.ckpt_leaf(2, eco["cp2_sid"])]
cp3_tx = h32(f"{L}-cp3-tx")
cp3_env, _, _ = next_checkpoint(eco, eco["cp2_env"], eco["cp2_tx"], leaves2, k2["sk"], pin_k2)
add_cp_tx(ch, eco, eco["cp2_tx"], cp3_tx, cp3_env, H_SAME + 5)

ctx = {
    "batch_proof": eco["b1_proof"], "checkpoint": eco["cp1_env"], "checkpoint_txid": eco["cp1_tx"],
    "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves2, 0),
    "head_checkpoint": cp3_env, "head_checkpoint_txid": cp3_tx,
    "smt_proof": sl.smt_prove({}, eco["denial_key"]),
}
rel_in = finalize({"chain": ch, "log_ctx": ctx, "release": eco["item_env"]})
R.check("pre-rotation release R verifies through the operator's K2 head cp3 (log healthy)", run("release", rel_in), ("ADMIT", None))
R.check("head path: in-flight cp2 is merely refused (non-closing)",
        run("log_checkpoint", {"chain": copy.deepcopy(rel_in["chain"]), "checkpoint": eco["cp2_env"], "checkpoint_txid": eco["cp2_tx"], "is_head": False, "journal": {"journal_id": h32(f"{L}-jh")}, "expect_closure_written": False}),
        ("REFUSE", "WIRE_SIGNATURE"))

fraud = mode4_raw_fraud(eco, ROLE, eco["cp1_env"], eco["cp1_tx"], eco["cp2_env"], eco["cp2_tx"])
f_in = {"chain": copy.deepcopy(rel_in["chain"]), "fraud": fraud, "journal": {"journal_id": h32(f"{L}-j")}}
R.check("EXPLOIT: Mode 4 raw proof over the honest in-flight cp2 is ADMITTED (LOG_COMPROMISED)", run("log_fraud", f_in), ("ADMIT", None))
R.check("EXPLOIT: durable closure then refuses the PRE-rotation release R",
        run("log_fraud", {**f_in, "post_fraud_release": eco["item_env"], "post_fraud_log_ctx": ctx}), ("REFUSE", "LOG_COMPROMISED"))

# ---------------------------------------------------------------- negative control: identical cp2 bytes, no name change
ctrl = finalize({"chain": copy.deepcopy(eco["chain_at_cp2"]), "fraud": fraud, "journal": {"journal_id": h32(f"{L}-j0")}, "expect_zero_closures": True})
R.check("CONTROL: byte-identical cp2 without the rotation refuses (lawful successor), 0 closures", run("log_fraud", ctrl), ("REFUSE", "CHAIN_FRAME_INVALID"))

# ---------------------------------------------------------------- variants: cold owner rotation tx1, custody-break theft
for tag, extra in [
    ("planned cold rotation tx1 P1->P2 (SIGHASH_ALL)", lambda l: [{"value": {}, "owner_policy": {"kind": "key", "pk": kp(f"{l}-own2")["comp"]}, "txid": h32(f"{l}-tx1"), "confirmed_height": H_SAME}]),
    ("third-party custody break (0x81 transfer to thief)", lambda l: [{"value": {}, "owner_policy": {"kind": "key", "pk": kp(f"{l}-thief")["comp"]}, "sighash_bytes": [0x81], "txid": h32(f"{l}-theft"), "confirmed_height": H_SAME}]),
]:
    lv = f"c01v{len(R.lines)}"
    e2 = log_eco(lv, role=ROLE)
    c2 = copy.deepcopy(e2["chain_at_cp2"])
    c2["names"][e2["iss_name"]] = issuer_history(e2, ROLE, extra(lv))
    fv = finalize({"chain": c2, "fraud": mode4_raw_fraud(e2, ROLE, e2["cp1_env"], e2["cp1_tx"], e2["cp2_env"], e2["cp2_tx"]), "journal": {"journal_id": h32(f"{lv}-j")}})
    R.check(f"EXPLOIT variant: {tag} in cp2's block convicts", run("log_fraud", fv), ("ADMIT", None))
    R.check(f"  head path for the same cp2 is non-closing ({tag})",
            run("log_checkpoint", {"chain": copy.deepcopy(fv["chain"]), "checkpoint": e2["cp2_env"], "checkpoint_txid": e2["cp2_tx"], "journal": {"journal_id": h32(f"{lv}-jh")}, "expect_closure_written": False})[0], "REFUSE")

R.note("spec: SPEC-05:238 (raw path convicts on role-sig/name codes in the 8-code set at h_cp_next); SPEC-05:176 and SPEC-02:156 promise the opposite")
R.note("code: tools/seallink_verifier.py:15199-15240 (resolve_name/resolve_role_policy at h_nr; raw_sig_err in m4_conclusive) -> 15260 lawful_basic False -> 15382-15391 durable LOG_COMPROMISED")
R.finish("CLASS I BLOCKER CONFIRMED")
