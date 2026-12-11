#!/usr/bin/env python3
"""C-06 — Mode 2 silently assumes every batched 0x02 revocation is applied to denials_root in the
SAME checkpoint (cp_b == cp_a allowed), a rule absent from the operator MUST list and impossible
at a handover successor's seq == 1 (which MUST perform zero SMT transitions).

(a) Handover: L0 (reference builder) hands over to L1.  The operator flushes a queued, validly
    signed revocation R (target:<T>|*, log_id = L1) into L1 seq 1's batch — it cannot apply it
    there (denials_root MUST equal predecessor_terminal_denials_root) — and applies it at seq 2
    (re-batched).  Head path ADMITs seq 1 and seq 2.  Exploit: Mode 2a with cp_a = cp_b = L1 seq 1
    -> ADMIT (durable LOG_COMPROMISED); afterwards the honest head L1 seq 2 is refused.
    Control: the same proof pointed at seq 2 (R applied) refuses.
(b) Duplicate retry: rev1 (state_seq 1) applied at cp3; a retried duplicate rev1' (same key,
    state_seq 1, different issued_at) is batched at cp4 and correctly NOT applied (applying it
    would be an illegal same-seq substitution).  Exploit: Mode 2b (rec_b = rev1) -> ADMIT although
    the item was never un-revoked.  Control: re-batching the identical rev1 refuses.
(c) Defended (Class III sub-case): an invalidly signed or foreign-log revocation cannot be used.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, add_cp_tx, bd11, finalize, h32, journal, next_checkpoint, norm_chain, rm, run, sl, spk_hex, sv, verifier, vr  # noqa: E402
import build_draft14_suite as bd14  # noqa: E402

R = H.Result("C-06")

# ------------------------------------------------------------------ (a) handover seq == 1
ho = bd14._mk_handover_log_chain("c06poc")
eco0 = ho["eco0"]
ch = copy.deepcopy(ho["chain"])
l0_term, l0_term_tx, l0_dr = ho["l0_term_env"], ho["l0_term_tx"], ho["l0_dr"]
seal, pin, sk = eco0["seal_pol"], eco0["iss_role_pin"], eco0["iss_role"]["sk"]
l1_gen = {"txid": l0_term_tx, "vout": 1}
l1_lid = sl.compute_log_id("main", GEN, "notary", eco0["iss_name"], eco0["iss_reg"], l1_gen, predecessor_log_id=eco0["log_id"], predecessor_terminal_denials_root=l0_dr)
dk = f"target:{eco0['tid']}|*"
rev = sl.sign_envelope({"denial_key": dk, "genesis": GEN, "issued_at": 1795219900, "issuer": pin, "log_id": l1_lid, "network": "main",
                        "reason_code": "cve-recalled", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1"}, [sk])
e_r = sl.log_entry_digest(0x02, sl.content_addr(rev))
broot, bproofs = sl.build_log_batch_root([e_r])
kv0 = dict(eco0["kv3"])
kv1 = {**kv0, dk: sl.content_addr(rev)}
assert sl.smt_root(kv0) == l0_dr
t1, t2 = h32("c06poc-l1c1"), h32("c06poc-l1c2")
l1c1_p = {"batch_count": 1, "batch_root": broot, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 1,
          "denials_root": l0_dr, "genesis": GEN, "genesis_seal_outpoint": l1_gen, "issuer": pin, "log_id": l1_lid, "network": "main",
          "next_log_policy": seal, "next_log_vout": 1, "predecessor_log_id": eco0["log_id"], "predecessor_terminal_denials_root": l0_dr,
          "prev_log_outpoint": l1_gen, "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1"}
l1c1 = sl.sign_envelope(l1c1_p, [sk])
l1c2_p = {"batch_count": 1, "batch_root": broot, "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, sl.checkpoint_state_id(l1c1_p))]).hex(),
          "cumulative_entries_count": 2, "denials_root": sl.smt_root(kv1), "genesis": GEN, "genesis_seal_outpoint": l1_gen, "issuer": pin,
          "log_id": l1_lid, "network": "main", "next_log_policy": seal, "next_log_vout": 1, "predecessor_log_id": eco0["log_id"],
          "prev_checkpoint_id": sl.checkpoint_state_id(l1c1_p), "prev_log_outpoint": {"txid": t1, "vout": 1}, "role": "notary", "seq": 2,
          "terminal": False, "type": "seallink-log-checkpoint/1"}
l1c2 = sl.sign_envelope(l1c2_p, [sk])
for t in (ho["l1_cp1_tx"], ho["l2_cp1_tx"], ho["l2_cp2_tx"]):
    ch["txs"].pop(t, None)
ch["txs"][l0_term_tx]["outputs"]["1"]["spent_by_txid"] = t1
ch["txs"][t1] = {"block_hash": h32("c06poc-b1"), "confirmed_height": 749996, "inputs": [rm.make_policy_input(l0_term_tx, 1, seal)],
                 "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l1c1)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_hex(seal), "spent_by_txid": t2}}}
ch["txs"][t2] = {"block_hash": h32("c06poc-b2"), "confirmed_height": 749999, "inputs": [rm.make_policy_input(t1, 1, seal)],
                 "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l1c2)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_hex(seal)}}}
pc = [{"checkpoint": l0_term, "checkpoint_txid": l0_term_tx}]
R.check("(a) head path: L1 seq1 (R batched, zero transitions) is lawful",
        run("log_checkpoint", finalize({"chain": copy.deepcopy(ch), "checkpoint": l1c1, "checkpoint_txid": t1, "predecessor_chain": pc, "is_head": False})), ("ADMIT", None))
R.check("(a) head path: L1 seq2 (R applied) is lawful",
        run("log_checkpoint", finalize({"chain": copy.deepcopy(ch), "checkpoint": l1c2, "checkpoint_txid": t2, "predecessor_chain": pc})), ("ADMIT", None))
fr_a = {"batch_proof": bproofs[e_r], "cp_a": l1c1, "cp_a_txid": t1, "cp_b": l1c1, "cp_b_txid": t1, "fraud_mode": "revocation_omission",
        "genesis": GEN, "genesis_seal_outpoint": l1_gen, "log_id": l1_lid, "network": "main", "predecessor_chain": pc,
        "predecessor_log_id": eco0["log_id"], "revocation": rev, "role": "notary", "smt_proof": sl.smt_prove(kv0, dk), "type": "seallink-log-fraud/1"}
R.check("(a) EXPLOIT: Mode 2a cp_a = cp_b = L1 seq1 convicts the honest log",
        run("log_fraud", finalize({"chain": copy.deepcopy(ch), "fraud": fr_a, "journal": {"journal_id": h32("c06poc-ja")}})), ("ADMIT", None))
fr_a2 = {**fr_a, "cp_b": l1c2, "cp_b_txid": t2, "smt_proof": sl.smt_prove(kv1, dk), "rec_b": rev,
         "checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, sl.checkpoint_state_id(l1c1_p))], 0)}
R.check("(a) CONTROL: same proof against seq2 (R applied) refuses",
        run("log_fraud", finalize({"chain": copy.deepcopy(ch), "fraud": fr_a2, "journal": {"journal_id": h32("c06poc-ja2")}})), ("REFUSE", "CHAIN_FRAME_INVALID"))
# durable effect: same verifier + journal -> the honest head L1 seq2 is refused afterwards
chn = norm_chain(copy.deepcopy(ch), {"fraud": fr_a, "checkpoint": l1c2, "predecessor_chain": pc})
v = verifier()
j = journal(v, {"journal_id": h32("c06poc-jd")})
R.check("(a) durable: fraud admitted with a journal", vr(v.verify_log_fraud(fr_a, sv.ChainView(chn), journal=j)), ("ADMIT", None))
R.check("(a) durable: honest head L1 seq2 now refused LOG_COMPROMISED",
        vr(v.verify_log_checkpoint(l1c2, t2, sv.ChainView(chn), predecessor_chain=pc, journal=j)), ("REFUSE", "LOG_COMPROMISED"))

# ------------------------------------------------------------------ (b) duplicate same-seq retry batched, not applied
eco = bd11._build_log_ecosystem("c06dup", role="notary", with_4_checkpoints=True)


def cp4_with(rec_env, tag):
    chx = copy.deepcopy(eco["chain_at_cp3"])
    e = sl.log_entry_digest(0x02, sl.content_addr(rec_env))
    br, bp = sl.build_log_batch_root([e])
    tx = h32(f"c06dup-cp4-{tag}")
    env, _, _ = next_checkpoint(eco, eco["cp3_env"], eco["cp3_tx"], eco["leaves_3"], eco["iss_role"]["sk"], eco["iss_role_pin"],
                                batch_count=1, batch_root=br, cumulative_entries_count=eco["cp3_env"]["payload"]["cumulative_entries_count"] + 1)
    add_cp_tx(chx, eco, eco["cp3_tx"], tx, env, 749998)
    fr = {"batch_proof": bp[e], "cp_a": env, "cp_a_txid": tx, "cp_b": env, "cp_b_txid": tx, "fraud_mode": "revocation_omission",
          "genesis": GEN, "genesis_seal_outpoint": eco["gen_op"], "log_id": eco["log_id"], "network": "main", "rec_b": eco["rev1_env"],
          "revocation": rec_env, "role": "notary", "smt_proof": sl.smt_prove(eco["kv3"], eco["denial_key"]), "type": "seallink-log-fraud/1"}
    return chx, env, tx, fr


dup_p = copy.deepcopy(eco["rev1_env"]["payload"])
dup_p["issued_at"] += 7
dup_p["reason_code"] = "cve-recalled-retry"
dup = sl.sign_envelope(dup_p, [eco["iss_role"]["sk"]])
chb, cp4b, tx4b, frb = cp4_with(dup, "dup")
R.check("(b) head path: cp4 batching the duplicate (not applied) is lawful", run("log_checkpoint", finalize({"chain": copy.deepcopy(chb), "checkpoint": cp4b, "checkpoint_txid": tx4b})), ("ADMIT", None))
R.check("(b) EXPLOIT: Mode 2b over the never-un-revoked key convicts", run("log_fraud", finalize({"chain": chb, "fraud": frb, "journal": {"journal_id": h32("c06dup-j")}})), ("ADMIT", None))
chc, _, _, frc = cp4_with(eco["rev1_env"], "same")
R.check("(b) CONTROL: re-batching the identical rev1 refuses", run("log_fraud", finalize({"chain": chc, "fraud": frc, "journal": {"journal_id": h32("c06dup-j0")}})), ("REFUSE", "CHAIN_FRAME_INVALID"))

# ------------------------------------------------------------------ (c) defended: invalid / foreign revocation
bad = copy.deepcopy(dup)
bad["signatures"]["sigs"][0]["sig"] = ("00" if bad["signatures"]["sigs"][0]["sig"][:2] != "00" else "01") + bad["signatures"]["sigs"][0]["sig"][2:]
chd, _, _, frd = cp4_with(bad, "bad")
R.check("(c) DEFENDED: invalidly signed batched revocation cannot convict", run("log_fraud", finalize({"chain": chd, "fraud": frd, "journal": {"journal_id": h32("c06dup-jb")}}))[0], "REFUSE")
fp = copy.deepcopy(dup_p)
fp["log_id"] = h32("c06-foreign-log")
che, _, _, fre = cp4_with(sl.sign_envelope(fp, [eco["iss_role"]["sk"]]), "foreign")
R.check("(c) DEFENDED: foreign-log revocation cannot convict", run("log_fraud", finalize({"chain": che, "fraud": fre, "journal": {"journal_id": h32("c06dup-jf")}})), ("REFUSE", "CHAIN_FRAME_INVALID"))
R.note("spec: SPEC-05:219 (Mode 2, cp_b may equal cp_a; 2b equal/lower state_seq), :173 (only <=1 transition/key/checkpoint), :193/:229 (handover seq==1 zero transitions)")
R.note("code: tools/seallink_verifier.py:14850-14928 (Mode 2: revocation validated at h_a 14862-14868; 2b rule 14895-14896; om_ok 14912-14928 with cp_b == cp_a allowed via _check_fraud_ancestry(allow_same_seq=True))")
R.finish("CLASS I MEDIUM CONFIRMED")
