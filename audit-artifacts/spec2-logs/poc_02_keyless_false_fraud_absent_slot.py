#!/usr/bin/env python3
"""F-02 (BLOCKER): ANYONE, holding NO keys, closes an HONEST 0x14 log with a Mode 3 "absent-slot" proof.

Claim proven: in `verify_log_fraud` Mode 3 absent-slot branch (tools/seallink_verifier.py:7190-7229)
`struct_bad_abs` flags `rec_b.type != seallink-log-revocation/1 OR rec_b.state_seq != 1` as fraud
for ANY ancestor `cp_a` linked into `cp_b.checkpoints_root` -- it never requires cp_a and cp_b to be
adjacent (`seq_b == seq_a + 1`). An honest log that ever went
    absent (cp2) -> revoke state_seq=1 (cp3) -> reinstate state_seq=2 (cp4)
is therefore "proven fraudulent" by pairing cp2 (absent) with cp4 (state_seq=2 reinstatement).
Every input is public data the honest operator itself published; no signature is forged.

The same holds for a later honest re-revocation (state_seq=3, type=revocation), exercised below.
(The cross-handover variant -- cp_a in an authenticated predecessor log -- reaches the same branch
but is not exercised by this script.)

Controls:
  * the honest log verifies end-to-end (all four checkpoints, credential reinstated => ADMIT);
  * the ADJACENT honest pair cp2->cp3 (absent -> legit state_seq=1 revocation) is correctly refused;
  * the included-slot pair cp3->cp4 (rev1 -> reinst2, correct prev_record_id) is correctly refused;
  * a genuinely illegal ADJACENT transition (cp3' holding state_seq=2 right after absent cp2) is still
    caught after the proposed fix (see poc_06_fix_validation.py).
"""
from __future__ import annotations

import copy

from _common import (
    GENESIS_MAIN, banner, bd11, chain_view, check, finish, log_closed, mk_journal, mk_verifier,
    res_tuple, sl, sv,
)

banner("F-02: keyless false-positive LOG_COMPROMISED against an honest log (Mode 3 absent-slot, non-adjacent)")

eco = bd11._build_log_ecosystem("s2l-p02", role="cred", with_4_checkpoints=True)
dk = eco["denial_key"]
log_id = eco["log_id"]
chain = copy.deepcopy(eco["chain"])  # honest: cp1(issue) -> cp2(clean) -> cp3(rev1, ss=1) -> cp4(reinst2, ss=2, terminal EOL)
v = mk_verifier()

leaves_3 = eco["leaves_3"]  # [C(1,cp1), C(2,cp2), C(3,cp3)] == cp4.checkpoints_root
assert sl.rfc9162_mth(leaves_3).hex() == eco["cp4_env"]["payload"]["checkpoints_root"]

cred_log_ctx_head4 = {
    "batch_proof": eco["b1_proof"],
    "checkpoint": eco["cp1_env"],
    "checkpoint_txid": eco["cp1_tx"],
    "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves_3, 0),
    "head_checkpoint": eco["cp4_env"],
    "head_checkpoint_txid": eco["cp4_tx"],
    "smt_proof": sl.smt_prove(eco["kv4"], dk),
    "state_record": eco["reinst2_env"],
}


def verify_cred(journal):
    return res_tuple(v.verify_credential(eco["item_env"], None, chain_view(chain), journal=journal, log_ctx=cred_log_ctx_head4))


def base_fraud() -> dict:
    return {
        "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco["gen_op"],
        "log_id": log_id, "network": "main", "role": "cred", "type": "seallink-log-fraud/1",
    }


print("\n[baseline] the log is honest")
j_base = mk_journal("p02-base")
for i in (1, 2, 3, 4):
    cpe, cpt = eco[f"cp{i}_env"], eco[f"cp{i}_tx"]
    check(f"cp{i} verifies as a genuine checkpoint (is_head=False)", res_tuple(v.verify_log_checkpoint(cpe, cpt, chain_view(chain), is_head=False)), ("ADMIT", None))
check("reinstated credential admits under honest terminal head cp4", verify_cred(j_base), ("ADMIT", None))

print("\n[control] honest ADJACENT absent(cp2) -> state_seq=1 revocation(cp3): correctly NOT fraud")
f_adj = base_fraud()
f_adj.update({
    "checkpoints_proof": sl.rfc9162_inclusion_proof(eco["leaves_2"], 1),
    "cp_a": eco["cp2_env"], "cp_a_txid": eco["cp2_tx"],
    "cp_b": eco["cp3_env"], "cp_b_txid": eco["cp3_tx"],
    "rec_b": eco["rev1_env"],
    "smt_proof_a": sl.smt_prove({}, dk),
    "smt_proof_b": sl.smt_prove(eco["kv3"], dk),
})
j_c1 = mk_journal("p02-ctl-adj")
check("adjacent honest initial entry refused", res_tuple(v.verify_log_fraud(f_adj, chain_view(chain), journal=j_c1)), ("REFUSE", "CHAIN_FRAME_INVALID"))
check("no closure", log_closed(j_c1, log_id, "cred"), False)

print("\n[control] honest included-slot rev1(cp3) -> reinst2(cp4): correctly NOT fraud")
f_inc = base_fraud()
f_inc.update({
    "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves_3, 2),
    "cp_a": eco["cp3_env"], "cp_a_txid": eco["cp3_tx"],
    "cp_b": eco["cp4_env"], "cp_b_txid": eco["cp4_tx"],
    "rec_a": eco["rev1_env"], "rec_b": eco["reinst2_env"],
    "smt_proof_a": sl.smt_prove(eco["kv3"], dk),
    "smt_proof_b": sl.smt_prove(eco["kv4"], dk),
})
j_c2 = mk_journal("p02-ctl-inc")
check("honest included-slot transition refused", res_tuple(v.verify_log_fraud(f_inc, chain_view(chain), journal=j_c2)), ("REFUSE", "CHAIN_FRAME_INVALID"))

print("\n[EXPLOIT] non-adjacent absent(cp2) -> reinstatement state_seq=2 (cp4), all public honest data")
for cpa_idx in (1, 2):
    f_x = base_fraud()
    f_x.update({
        "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves_3, cpa_idx - 1),
        "cp_a": eco[f"cp{cpa_idx}_env"], "cp_a_txid": eco[f"cp{cpa_idx}_tx"],
        "cp_b": eco["cp4_env"], "cp_b_txid": eco["cp4_tx"],
        "rec_b": eco["reinst2_env"],
        "smt_proof_a": sl.smt_prove({}, dk),
        "smt_proof_b": sl.smt_prove(eco["kv4"], dk),
    })
    j_x = mk_journal(f"p02-exploit-{cpa_idx}")
    check(f"cp_a=cp{cpa_idx}(absent), cp_b=cp4(reinst ss=2): honest log 'proven' fraudulent", res_tuple(v.verify_log_fraud(f_x, chain_view(chain), journal=j_x)), ("ADMIT", None), exploit=True)
    check("durable LOG_COMPROMISED written for the honest log", log_closed(j_x, log_id, "cred"), True, exploit=True)
    check("honest reinstated credential now refused forever", verify_cred(j_x), ("REFUSE", "LOG_COMPROMISED"), exploit=True)

print("\n[EXPLOIT variant] honest re-revocation (state_seq=3) at a later checkpoint")
# Build cp5 continuing the honest log after reinstatement: cp4 must be non-terminal for that, so we
# re-derive an honest 5-checkpoint log by re-signing cp4 non-terminal (operator-side) and adding cp5.
eco5 = bd11._build_log_ecosystem("s2l-p02b", role="cred", with_4_checkpoints=True)
ch5 = copy.deepcopy(eco5["chain"])
k_sk = eco5["iss_role"]["sk"]
cp4n_p = copy.deepcopy(eco5["cp4_env"]["payload"])
cp4n_p.update({"terminal": False, "next_log_policy": eco5["seal_pol"], "next_log_vout": 1})
cp4n_env = sl.sign_envelope(cp4n_p, [k_sk])
cp4n_oid = sl.object_id(cp4n_p)
leaves_4 = eco5["leaves_3"] + [sl.ckpt_leaf(4, cp4n_oid)]
e_rev3 = sl.log_entry_digest(0x02, eco5["rev3_ca"])
b5_root, _ = sl.build_log_batch_root([e_rev3])
kv5 = {eco5["denial_key"]: eco5["rev3_ca"]}
cp5_p = copy.deepcopy(cp4n_p)
cp5_p.update({
    "batch_count": 1, "batch_root": b5_root, "checkpoints_root": sl.rfc9162_mth(leaves_4).hex(),
    "cumulative_entries_count": 4, "denials_root": sl.smt_root(kv5), "prev_checkpoint_id": cp4n_oid,
    "prev_log_outpoint": {"txid": eco5["cp4_tx"], "vout": 1}, "seq": 5,
})
cp5_env = sl.sign_envelope(cp5_p, [k_sk])
cp5_tx = sl.sha256(b"s2l-p02b-cp5").hex()
ch5["txs"][eco5["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4n_env)).hex()
ch5["txs"][eco5["cp4_tx"]]["outputs"] = {"1": {"script_pubkey_hex": sl.compile_script_policy(eco5["seal_pol"])[0].hex(), "spent_by_txid": cp5_tx}}
ch5["txs"][cp5_tx] = {
    "block_hash": sl.sha256(b"s2l-p02b-blk5").hex(), "confirmed_height": 750001,
    "inputs": [sv.make_segwit_input(eco5["cp4_tx"], 1)],
    "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp5_env)).hex(),
    "outputs": {"1": {"script_pubkey_hex": sl.compile_script_policy(eco5["seal_pol"])[0].hex()}},
}
check("honest cp5 (re-revocation ss=3) verifies as head", res_tuple(v.verify_log_checkpoint(cp5_env, cp5_tx, chain_view(ch5))), ("ADMIT", None))
f_r3 = {
    "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco5["gen_op"],
    "log_id": eco5["log_id"], "network": "main", "role": "cred", "type": "seallink-log-fraud/1",
    "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves_4, 1),
    "cp_a": eco5["cp2_env"], "cp_a_txid": eco5["cp2_tx"],
    "cp_b": cp5_env, "cp_b_txid": cp5_tx,
    "rec_b": eco5["rev3_env"],
    "smt_proof_a": sl.smt_prove({}, eco5["denial_key"]),
    "smt_proof_b": sl.smt_prove(kv5, eco5["denial_key"]),
}
j_r3 = mk_journal("p02-exploit-r3")
check("cp_a=cp2(absent), cp_b=cp5(revocation ss=3): honest log 'proven' fraudulent", res_tuple(v.verify_log_fraud(f_r3, chain_view(ch5), journal=j_r3)), ("ADMIT", None), exploit=True)
check("durable LOG_COMPROMISED written", log_closed(j_r3, eco5["log_id"], "cred"), True, exploit=True)

print("\n[positive control, must hold before AND after the fix] genuinely illegal ADJACENT transition")
# Dishonest operator: right after absent cp2, cp3'' holds a state_seq=2 reinstatement whose predecessor never existed.
ecoD = bd11._build_log_ecosystem("s2l-p02d", role="cred", with_4_checkpoints=True)
chD = copy.deepcopy(ecoD["chain_at_cp2"])
cp3d_p = copy.deepcopy(ecoD["cp3_env"]["payload"])
kvD = {ecoD["denial_key"]: ecoD["reinst2_ca"]}
e_re = sl.log_entry_digest(0x03, ecoD["reinst2_ca"])
bD_root, _ = sl.build_log_batch_root([e_re])
cp3d_p.update({"batch_root": bD_root, "denials_root": sl.smt_root(kvD)})
cp3d_env = sl.sign_envelope(cp3d_p, [ecoD["iss_role"]["sk"]])
cp3d_tx = sl.sha256(b"s2l-p02d-cp3").hex()
chD["txs"][ecoD["cp2_tx"]]["outputs"]["1"]["spent_by_txid"] = cp3d_tx
chD["txs"][cp3d_tx] = {
    "block_hash": sl.sha256(b"s2l-p02d-blk3").hex(), "confirmed_height": 749994,
    "inputs": [sv.make_segwit_input(ecoD["cp2_tx"], 1)],
    "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp3d_env)).hex(),
    "outputs": {"1": {"script_pubkey_hex": sl.compile_script_policy(ecoD["seal_pol"])[0].hex()}},
}
f_d = {
    "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": ecoD["gen_op"],
    "log_id": ecoD["log_id"], "network": "main", "role": "cred", "type": "seallink-log-fraud/1",
    "checkpoints_proof": sl.rfc9162_inclusion_proof(ecoD["leaves_2"], 1),
    "cp_a": ecoD["cp2_env"], "cp_a_txid": ecoD["cp2_tx"], "cp_b": cp3d_env, "cp_b_txid": cp3d_tx,
    "rec_b": ecoD["reinst2_env"], "smt_proof_a": sl.smt_prove({}, ecoD["denial_key"]),
    "smt_proof_b": sl.smt_prove(kvD, ecoD["denial_key"]),
}
j_d = mk_journal("p02-dishonest-adj")
check("adjacent absent -> state_seq=2 (dishonest) is proven fraud", res_tuple(v.verify_log_fraud(f_d, chain_view(chD), journal=j_d)), ("ADMIT", None))

finish("poc_02_keyless_false_fraud_absent_slot")
