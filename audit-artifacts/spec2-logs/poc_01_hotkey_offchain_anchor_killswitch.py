#!/usr/bin/env python3
"""F-01 (BLOCKER): a leaked HOT link.<role> key alone permanently closes ANY 0x14 log (LOG_COMPROMISED).

Claim proven: `verify_log_fraud` authenticates every referenced checkpoint through the inner helper
`_auth_cp` (tools/seallink_verifier.py:6933-6972), which only checks
  (a) payload log_id / genesis_seal_outpoint / predecessor recomputation,
  (b) "some confirmed tx carries one SLNK 0x14 OP_RETURN committing content_addr(cp)", and
  (c) the link.<role> signature at that tx height.
It NEVER checks that the anchoring tx is a member of the log's single-use-seal chain
(spends prev_log_outpoint, chains back to genesis_seal_outpoint). Anyone holding only the hot
`link.<role>` key (NOT the log_seal key, NOT the cold owner key) can therefore sign a junk
checkpoint, anchor it in a self-funded 0x14 transaction, and satisfy Mode 4 / Mode 3 / Mode 2.
The verifier then durably writes ClosureSubject(log) = LOG_COMPROMISED and 100% of the log's
historical credentials / notary acts / releases refuse forever.

SPEC-05 §6 item 4 explicitly states the opposite design goal: confirmed on-chain checkpoints are
required "so leaking a hot link.<role> key alone can never retroactively kill historical log entries".

Controls:
  * the same forged checkpoint is REJECTED by verify_log_checkpoint (it is not a real log checkpoint);
  * the honest credential ADMITs before the forged fraud proof and refuses LOG_COMPROMISED after;
  * a Mode 4 proof over the GENUINE cp1 (honest log) is refused, i.e. the honest log has no real fraud.
Limitation: chain views are the repository's JSON ChainView fixtures (same as conformance), not a node.
"""
from __future__ import annotations

import copy

from _common import (
    GENESIS_MAIN, add_anchor_tx, banner, bd11, chain_view, check, finish, h32, log_closed,
    mk_journal, mk_verifier, res_tuple, sl,
)

banner("F-01: hot link.cred key + self-funded off-seal-chain 0x14 anchor => permanent LOG_COMPROMISED")

eco = bd11._build_log_ecosystem("s2l-p01", role="cred", with_4_checkpoints=False)
attacker_sk = eco["iss_role"]["sk"]  # ONLY the hot link.cred key; attacker has no log_seal / owner key
dk = eco["denial_key"]
log_id = eco["log_id"]

base_chain = copy.deepcopy(eco["chain"])  # honest log: cp1 (issues credential) -> cp2 (head, vout1 unspent)

cred_log_ctx = {
    "batch_proof": eco["b1_proof"],
    "checkpoint": eco["cp1_env"],
    "checkpoint_txid": eco["cp1_tx"],
    "checkpoints_proof": eco["cp1_in_cp2_proof"],
    "head_checkpoint": eco["cp2_env"],
    "head_checkpoint_txid": eco["cp2_tx"],
    "smt_proof": sl.smt_prove({}, dk),
}


def verify_cred(v, chain, journal):
    return res_tuple(v.verify_credential(eco["item_env"], None, chain_view(chain), journal=journal, log_ctx=cred_log_ctx))


def fraud_skeleton(mode: str) -> dict:
    return {
        "fraud_mode": mode, "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco["gen_op"],
        "log_id": log_id, "network": "main", "role": "cred", "type": "seallink-log-fraud/1",
    }


v = mk_verifier()

# ---------------------------------------------------------------------------------------------
# Baseline: honest log has no fraud; genuine Mode 4 over genuine cp1 is refused.
# ---------------------------------------------------------------------------------------------
print("\n[baseline] honest log")
j0 = mk_journal("p01-baseline")
check("honest log_tracked credential admits (cold+journal)", verify_cred(v, base_chain, j0), ("ADMIT", None))
f_gen = fraud_skeleton("invalid_checkpoint_chain")
f_gen.update({"cp_next": eco["cp1_env"], "cp_next_txid": eco["cp1_tx"]})
check("Mode 4 over GENUINE cp1 refused (no real fraud)", res_tuple(v.verify_log_fraud(f_gen, chain_view(base_chain), journal=j0)), ("REFUSE", "CHAIN_FRAME_INVALID"))
check("no closure written by refused proof", log_closed(j0, log_id, "cred"), False)


def run_variant(tag: str, forged_cps: list[tuple[dict, str]], fraud: dict) -> None:
    chain = copy.deepcopy(base_chain)
    for i, (cp_env, txid) in enumerate(forged_cps):
        add_anchor_tx(chain, txid, 749996 + i, 0x14, sl.content_addr(cp_env), funding_label=f"{tag}-{i}")
    j = mk_journal(f"p01-{tag}")
    check(f"[{tag}] before: honest credential admits", verify_cred(v, chain, j), ("ADMIT", None))
    for cp_env, txid in forged_cps:
        check(
            f"[{tag}] control: forged cp (seq={cp_env['payload']['seq']}) is NOT a valid log checkpoint",
            res_tuple(v.verify_log_checkpoint(cp_env, txid, chain_view(chain), is_head=False)),
            ("REFUSE", "CHAIN_FRAME_INVALID"),
        )
    check(f"[{tag}] forged fraud proof accepted", res_tuple(v.verify_log_fraud(fraud, chain_view(chain), journal=j)), ("ADMIT", None), exploit=True)
    check(f"[{tag}] durable LOG_COMPROMISED closure written", log_closed(j, log_id, "cred"), True, exploit=True)
    check(f"[{tag}] after: honest historical credential now refused", verify_cred(v, chain, j), ("REFUSE", "LOG_COMPROMISED"), exploit=True)
    check(f"[{tag}] after: honest head checkpoint refused", res_tuple(v.verify_log_checkpoint(eco["cp2_env"], eco["cp2_tx"], chain_view(chain), journal=j)), ("REFUSE", "LOG_COMPROMISED"), exploit=True)


# ---------------------------------------------------------------------------------------------
# Variant A: Mode 4 (invalid_checkpoint_chain) seq == 1 with non-empty checkpoints_root
# ---------------------------------------------------------------------------------------------
print("\n[variant A] Mode 4 seq==1, forged cp1' with checkpoints_root != EMPTY")
fa_p = copy.deepcopy(eco["cp1_env"]["payload"])
fa_p["checkpoints_root"] = h32("p01-junk-root")
fa_env = sl.sign_envelope(fa_p, [attacker_sk])
fa_tx = h32("p01-forged-A")
fraud_a = fraud_skeleton("invalid_checkpoint_chain")
fraud_a.update({"cp_next": fa_env, "cp_next_txid": fa_tx})
run_variant("A-mode4", [(fa_env, fa_tx)], fraud_a)

# ---------------------------------------------------------------------------------------------
# Variant B: Mode 2 (revocation_omission) with cp_a == cp_b == one forged checkpoint
# ---------------------------------------------------------------------------------------------
print("\n[variant B] Mode 2 with a self-referential forged checkpoint (cp_a == cp_b)")
rev_p = copy.deepcopy(eco["rev1_env"]["payload"])
rev_p["reason_code"] = "attacker-forged"
rev_env = sl.sign_envelope(rev_p, [attacker_sk])
e_rev = sl.log_entry_digest(0x02, sl.content_addr(rev_env))
b_root, b_proofs = sl.build_log_batch_root([e_rev])
fb_p = copy.deepcopy(eco["cp2_env"]["payload"])
fb_p.update({
    "batch_count": 1, "batch_root": b_root, "cumulative_entries_count": 2, "denials_root": sl.SMT_EMPTY_ROOT,
    "prev_checkpoint_id": h32("p01-fake-prev"), "prev_log_outpoint": {"txid": h32("p01-nowhere"), "vout": 1}, "seq": 7,
})
fb_env = sl.sign_envelope(fb_p, [attacker_sk])
fb_tx = h32("p01-forged-B")
fraud_b = fraud_skeleton("revocation_omission")
fraud_b.update({
    "batch_proof": b_proofs[e_rev], "cp_a": fb_env, "cp_a_txid": fb_tx, "cp_b": fb_env, "cp_b_txid": fb_tx,
    "revocation": rev_env, "smt_proof": sl.smt_prove({}, dk),
})
run_variant("B-mode2", [(fb_env, fb_tx)], fraud_b)

# ---------------------------------------------------------------------------------------------
# Variant C: Mode 3 (illegal_reversion) genesis path, forged cp1'' whose SMT holds a state_seq=2 record
# ---------------------------------------------------------------------------------------------
print("\n[variant C] Mode 3 genesis path, forged seq==1 checkpoint with an illegal initial SMT record")
rec_p = copy.deepcopy(eco["reinst2_env"]["payload"])
rec_p["prev_record_id"] = h32("p01-fake-prev-rec")
rec_env = sl.sign_envelope(rec_p, [attacker_sk])
fc_p = copy.deepcopy(eco["cp1_env"]["payload"])
fc_p["denials_root"] = sl.smt_root({dk: sl.content_addr(rec_env)})
fc_env = sl.sign_envelope(fc_p, [attacker_sk])
fc_tx = h32("p01-forged-C")
fraud_c = fraud_skeleton("illegal_reversion")
fraud_c.update({"cp_b": fc_env, "cp_b_txid": fc_tx, "rec_b": rec_env, "smt_proof_b": sl.smt_prove({dk: sl.content_addr(rec_env)}, dk)})
run_variant("C-mode3", [(fc_env, fc_tx)], fraud_c)

finish("poc_01_hotkey_offchain_anchor_killswitch")
