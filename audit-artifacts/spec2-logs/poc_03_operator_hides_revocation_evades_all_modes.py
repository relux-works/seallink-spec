#!/usr/bin/env python3
"""F-03 (BLOCKER): a dishonest log operator silently drops a confirmed revocation and NO fraud mode can prove it.

Claim proven:
  1. `verify_log_checkpoint` never binds `prev_checkpoint_id` to the real on-chain predecessor for cold
     verifiers: `_verify_0x14_utxo_chain` (tools/seallink_verifier.py:6474-6566) only compares `exp_oid`
     against a journaled `ex_head` (L6507); with no journal, or a journal head older than seq-1, the claimed
     `prev_checkpoint_id` -- and therefore `checkpoints_root` -- is never checked against anything.
  2. Mode 4 (`invalid_checkpoint_chain`, L7315-7323) treats `cp_next.prev_checkpoint_id == object_id(cp_prev)`
     as a PRECONDITION of fraud instead of as one of the violations. SPEC-05 §6 item 4.3 computes C_{k-2} on
     object_id(cp_prev.payload); it does not let the accused checkpoint pick its own predecessor.
So the operator publishes cp4' that spends (cp3_tx, 1) correctly, but
  * sets prev_checkpoint_id = object_id(fake cp3' WITHOUT the revocation),
  * sets checkpoints_root = MTH(C1, C2, C3(fake)), and
  * sets denials_root = SMT_EMPTY (revocation rev1 dropped).
Result: the revoked credential ADMITs again for every cold verifier, and
  * Mode 2 (revocation_omission) cannot link cp3 into cp4'.checkpoints_root,
  * Mode 3 (illegal_reversion 3a) cannot link cp3 either,
  * Mode 4 refuses because prev_checkpoint_id != object_id(cp3)  <- the escape hatch.

Controls:
  * under the honest head cp3 the credential is LOG_ENTRY_REVOKED;
  * a stateful verifier whose journal head is exactly cp3 rejects cp4' (L6507), but one whose head is cp2
    accepts it -- so only verifiers that happened to persist seq-1 are protected;
  * if the operator tells the truth about prev_checkpoint_id but still rewrites checkpoints_root,
    Mode 4 DOES prove fraud -- isolating the prev_checkpoint_id precondition as the gap.
"""
from __future__ import annotations

import copy

from _common import (
    GENESIS_MAIN, banner, bd11, chain_view, check, finish, h32, log_closed, mk_journal, mk_verifier,
    res_tuple, sl, spk_hex, sv,
)

banner("F-03: operator hides a revocation via forged prev_checkpoint_id + rewritten checkpoints_root; Modes 2/3/4 all fail")

eco = bd11._build_log_ecosystem("s2l-p03", role="cred", with_4_checkpoints=True)
dk = eco["denial_key"]
log_id = eco["log_id"]
op_sk = eco["iss_role"]["sk"]  # the OPERATOR (holds link.cred and the log_seal key)
v = mk_verifier()

# Honest history up to cp3 (rev1 active). Replace honest cp4 by the dishonest cp4'.
chain = copy.deepcopy(eco["chain_at_cp3"])
cp3_p = eco["cp3_env"]["payload"]
fake_cp3_p = copy.deepcopy(cp3_p)
fake_cp3_p.update({"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT})
fake_cp3_oid = sl.object_id(fake_cp3_p)  # never signed, never anchored
fake_leaves = [sl.ckpt_leaf(1, eco["cp1_oid"]), sl.ckpt_leaf(2, eco["cp2_oid"]), sl.ckpt_leaf(3, fake_cp3_oid)]


def mk_cp4(prev_oid: str, ck_root: str, tag: str) -> tuple[dict, str, dict]:
    p = copy.deepcopy(cp3_p)
    p.update({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": ck_root,
        "cumulative_entries_count": 2, "denials_root": sl.SMT_EMPTY_ROOT,
        "prev_checkpoint_id": prev_oid, "prev_log_outpoint": {"txid": eco["cp3_tx"], "vout": 1}, "seq": 4,
    })
    env = sl.sign_envelope(p, [op_sk])
    txid = h32(f"p03-cp4-{tag}")
    ch = copy.deepcopy(chain)
    ch["txs"][eco["cp3_tx"]]["outputs"]["1"]["spent_by_txid"] = txid
    ch["txs"][txid] = {
        "block_hash": h32(f"p03-blk-{tag}"), "confirmed_height": 749998,
        "inputs": [sv.make_segwit_input(eco["cp3_tx"], 1)],  # spends the real log seal: a VALID single-use-seal step
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": spk_hex(eco["seal_pol"])}},
    }
    return env, txid, ch


cp4x_env, cp4x_tx, ch_x = mk_cp4(fake_cp3_oid, sl.rfc9162_mth(fake_leaves).hex(), "dishonest")


def cred_ctx(head_env, head_tx, tree_leaves, smt_kv, state_rec=None):
    ctx = {
        "batch_proof": eco["b1_proof"], "checkpoint": eco["cp1_env"], "checkpoint_txid": eco["cp1_tx"],
        "checkpoints_proof": sl.rfc9162_inclusion_proof(tree_leaves, 0),
        "head_checkpoint": head_env, "head_checkpoint_txid": head_tx, "smt_proof": sl.smt_prove(smt_kv, dk),
    }
    if state_rec is not None:
        ctx["state_record"] = state_rec
    return ctx


print("\n[control] honest head cp3 carries the revocation")
check(
    "credential under honest head cp3 is revoked",
    res_tuple(v.verify_credential(eco["item_env"], None, chain_view(chain), log_ctx=cred_ctx(eco["cp3_env"], eco["cp3_tx"], eco["leaves_2"], eco["kv3"], eco["rev1_env"]))),
    ("REFUSE", "LOG_ENTRY_REVOKED"),
)

print("\n[EXPLOIT] dishonest head cp4' (revocation silently dropped)")
check("cp4' verifies as current head (cold verifier)", res_tuple(v.verify_log_checkpoint(cp4x_env, cp4x_tx, chain_view(ch_x))), ("ADMIT", None))
check(
    "revoked credential ADMITs again under cp4' (cold verifier)",
    res_tuple(v.verify_credential(eco["item_env"], None, chain_view(ch_x), log_ctx=cred_ctx(cp4x_env, cp4x_tx, fake_leaves, {}))),
    ("ADMIT", None),
)

# Stateful verifiers: journal head at cp2 accepts; journal head at cp3 rejects.
j_at2 = mk_journal("p03-j2")
check("journal: persist honest cp2 as head", res_tuple(v.verify_log_checkpoint(eco["cp2_env"], eco["cp2_tx"], chain_view(eco["chain_at_cp2"]), journal=j_at2)), ("ADMIT", None))
check(
    "stateful verifier (head=cp2) also ADMITs the revoked credential under cp4'",
    res_tuple(v.verify_credential(eco["item_env"], None, chain_view(ch_x), journal=j_at2, log_ctx=cred_ctx(cp4x_env, cp4x_tx, fake_leaves, {}))),
    ("ADMIT", None),
)
j_at3 = mk_journal("p03-j3")
check("journal: persist honest cp3 as head", res_tuple(v.verify_log_checkpoint(eco["cp3_env"], eco["cp3_tx"], chain_view(eco["chain_at_cp3"]), journal=j_at3)), ("ADMIT", None))
check("stateful verifier (head=cp3) rejects cp4' (only partial mitigation)", res_tuple(v.verify_log_checkpoint(cp4x_env, cp4x_tx, chain_view(ch_x), journal=j_at3)), ("REFUSE", "CHAIN_FRAME_INVALID"))

base = {"genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco["gen_op"], "log_id": log_id, "network": "main", "role": "cred", "type": "seallink-log-fraud/1"}
honest_leaves_3 = eco["leaves_3"]

print("\n[fraud attempts against cp4'] every mode fails")
f2 = dict(base, fraud_mode="revocation_omission", batch_proof=eco["b3_proof"], cp_a=eco["cp3_env"], cp_a_txid=eco["cp3_tx"],
          cp_b=cp4x_env, cp_b_txid=cp4x_tx, revocation=eco["rev1_env"], smt_proof=sl.smt_prove({}, dk),
          checkpoints_proof=sl.rfc9162_inclusion_proof(honest_leaves_3, 2))
j = mk_journal("p03-f2")
check("Mode 2 (cp3 -> cp4', honest-tree proof)", res_tuple(v.verify_log_fraud(f2, chain_view(ch_x), journal=j)), ("REFUSE", "CHAIN_FRAME_INVALID"))
f2b = dict(f2, checkpoints_proof=sl.rfc9162_inclusion_proof(fake_leaves, 2))
check("Mode 2 (cp3 -> cp4', fake-tree proof)", res_tuple(v.verify_log_fraud(f2b, chain_view(ch_x), journal=j)), ("REFUSE", "CHAIN_FRAME_INVALID"))

f3 = dict(base, fraud_mode="illegal_reversion", cp_a=eco["cp3_env"], cp_a_txid=eco["cp3_tx"], cp_b=cp4x_env, cp_b_txid=cp4x_tx,
          rec_a=eco["rev1_env"], smt_proof_a=sl.smt_prove(eco["kv3"], dk), smt_proof_b=sl.smt_prove({}, dk),
          checkpoints_proof=sl.rfc9162_inclusion_proof(honest_leaves_3, 2))
check("Mode 3a (rev1 included at cp3 -> absent at cp4')", res_tuple(v.verify_log_fraud(f3, chain_view(ch_x), journal=j)), ("REFUSE", "CHAIN_FRAME_INVALID"))

f4 = dict(base, fraud_mode="invalid_checkpoint_chain", cp_next=cp4x_env, cp_next_txid=cp4x_tx, cp_prev=eco["cp3_env"],
          cp_prev_txid=eco["cp3_tx"], peaks=sl.rfc9162_peaks(eco["leaves_2"]))
check("Mode 4 (cp_prev=cp3, cp_next=cp4')", res_tuple(v.verify_log_fraud(f4, chain_view(ch_x), journal=j)), ("REFUSE", "CHAIN_FRAME_INVALID"), exploit=True)
check("=> no closure: the omission is unprovable", log_closed(j, log_id, "cred"), False, exploit=True)

print("\n[isolating control] truthful prev_checkpoint_id + rewritten checkpoints_root IS caught by Mode 4")
cp4t_env, cp4t_tx, ch_t = mk_cp4(eco["cp3_oid"], sl.rfc9162_mth(fake_leaves).hex(), "truthful-prev")
f4t = dict(base, fraud_mode="invalid_checkpoint_chain", cp_next=cp4t_env, cp_next_txid=cp4t_tx, cp_prev=eco["cp3_env"],
           cp_prev_txid=eco["cp3_tx"], peaks=sl.rfc9162_peaks(eco["leaves_2"]))
jt = mk_journal("p03-f4t")
check("Mode 4 proves fraud when prev_checkpoint_id is truthful", res_tuple(v.verify_log_fraud(f4t, chain_view(ch_t), journal=jt)), ("ADMIT", None))

finish("poc_03_operator_hides_revocation_evades_all_modes")
