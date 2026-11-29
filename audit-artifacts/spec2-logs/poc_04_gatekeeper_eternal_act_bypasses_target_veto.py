#!/usr/bin/env python3
"""F-04 (HIGH): hardened Gatekeeper ignores a trusted notary's own `target:<target_id>|*` veto when the
ticket carries an ETERNAL (0x04) notarization from that notary.

Claim proven (tools/seallink_verifier.py `verify_artifact_ticket`):
  * the `target:` SMT veto is evaluated ONLY for `log_tracked` notarizations (L7800-7876) and for trusted
    notaries ABSENT from `notarizations[]` (L7906-7952);
  * an eternal/revocable notarization goes through `verify_notary_act` only (L7877-7886) -- the notary's
    pinned 0x14 log is never consulted -- AND it marks the notary as present (`seen_trusted_notaries`,
    `seen_trusted_log_ids`, L7791-7793), which (a) skips the hardened-mode absent-notary veto and
    (b) makes any `absent_notary_proofs` entry for that log refuse TICKET_PROOF_INVALID (L7903).
So once notary N (policy-pinned log_id L) later publishes `target:T|*` in L -- e.g. together with a
`"fail"` act, exactly as PROFILE-artifact-v1 §2.4 requires -- an attacker simply presents N's older
eternal `"pass"` act and the artifact is ADMITTED in hardened mode. N's veto is weaker than N's silence.

Controls:
  * same ticket shape with N's log_tracked act under the vetoing head => ARTIFACT_POLICY_DENIED;
  * log_tracked act under the pre-veto head => ADMIT (so the veto is what denies);
  * the target revocation delivered as provisional gossip => ARTIFACT_POLICY_DENIED (only an optional,
    non-durable mitigation);
  * eternal act + an honest absent_notary_proof showing the veto => TICKET_PROOF_INVALID (the veto cannot
    even be supplied).
"""
from __future__ import annotations

import copy

from _common import (
    GENESIS_MAIN, banner, bd11, chain_view, check, finish, h32, mk_verifier, res_tuple, sl, spk_hex, sv,
)

banner("F-04: hardened Gatekeeper admits an artifact vetoed by its trusted notary via that notary's eternal act")

eco = bd11._build_log_ecosystem("s2l-p04", role="notary", with_4_checkpoints=False)
n_sk = eco["iss_role"]["sk"]
tid = eco["tid"]
art = eco["art"]
log_id = eco["log_id"]
act_key_lt = f"act:{eco['item_id']}|*"
tgt_key = f"target:{tid}|*"
v = mk_verifier(enabled_modules=["core", "artifact-notarization"])

# Eternal 0x04 artifact-notarization by the SAME trusted notary N for the SAME target (earlier, honest "pass").
et_p = copy.deepcopy(eco["item_env"]["payload"])
et_p.pop("log_id")
et_p["lifecycle"] = "eternal"
et_p["attested_at"] = 1795210000
et_env = sl.sign_envelope(et_p, [n_sk])
et_tx = h32("p04-eternal-0x04")

# Later: N publishes target:T|* in its pinned log L (cp3 on top of honest cp2).
trev_p = {
    "denial_key": tgt_key, "genesis": GENESIS_MAIN, "issued_at": 1795219500, "issuer": eco["iss_role_pin"],
    "log_id": log_id, "network": "main", "reason_code": "malware-found", "role": "notary", "state_seq": 1,
    "type": "seallink-log-revocation/1",
}
trev_env = sl.sign_envelope(trev_p, [n_sk])
e_t = sl.log_entry_digest(0x02, sl.content_addr(trev_env))
b3_root, _ = sl.build_log_batch_root([e_t])
kv3 = {tgt_key: sl.content_addr(trev_env)}
leaves_2 = [sl.ckpt_leaf(1, eco["cp1_oid"]), sl.ckpt_leaf(2, eco["cp2_oid"])]
cp3_p = copy.deepcopy(eco["cp2_env"]["payload"])
cp3_p.update({
    "batch_count": 1, "batch_root": b3_root, "checkpoints_root": sl.rfc9162_mth(leaves_2).hex(),
    "cumulative_entries_count": 2, "denials_root": sl.smt_root(kv3), "prev_checkpoint_id": eco["cp2_oid"],
    "prev_log_outpoint": {"txid": eco["cp2_tx"], "vout": 1}, "seq": 3,
})
cp3_env = sl.sign_envelope(cp3_p, [n_sk])
cp3_tx = h32("p04-cp3")

pre_chain = copy.deepcopy(eco["chain"])  # head = cp2 (no veto)
pre_chain["txs"][et_tx] = {"confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x04, sl.content_addr(et_env)).hex(), "outputs": {}}
veto_chain = copy.deepcopy(pre_chain)
veto_chain["txs"][eco["cp2_tx"]]["outputs"]["1"]["spent_by_txid"] = cp3_tx
veto_chain["txs"][cp3_tx] = {
    "block_hash": h32("p04-blk3"), "confirmed_height": 750002, "inputs": [sv.make_segwit_input(eco["cp2_tx"], 1)],
    "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp3_env)).hex(),
    "outputs": {"1": {"script_pubkey_hex": spk_hex(eco["seal_pol"])}},
}

policy = {
    "allow_reinstatement": False, "mode": "hardened", "quorum_m": 1,
    "required_claims": ["seallink.org/build-repro"],
    "trusted_notaries": [{"log_id": log_id, "notary_pin": eco["iss_pin"]}],
}


def ticket(notarizations, absent=None):
    t = {"artifact_identity": art, "genesis": GENESIS_MAIN, "network": "main", "notarizations": notarizations,
         "target_sha256": tid, "type": "seallink-ticket/1"}
    if absent is not None:
        t["absent_notary_proofs"] = absent
    return t


def gk(chain, tkt, **kw):
    return res_tuple(v.verify_artifact_ticket(tkt, policy, chain_view(chain), **kw))


lt_entry_pre = {
    "act_smt_proof": sl.smt_prove({}, act_key_lt), "batch_proof": eco["b1_proof"], "checkpoint": eco["cp1_env"],
    "checkpoint_txid": eco["cp1_tx"], "checkpoints_proof": eco["cp1_in_cp2_proof"], "head_checkpoint": eco["cp2_env"],
    "head_checkpoint_txid": eco["cp2_tx"], "notary_act": eco["item_env"], "target_smt_proof": sl.smt_prove({}, tgt_key),
}
lt_entry_veto = {
    "act_smt_proof": sl.smt_prove(kv3, act_key_lt), "batch_proof": eco["b1_proof"], "checkpoint": eco["cp1_env"],
    "checkpoint_txid": eco["cp1_tx"], "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves_2, 0), "head_checkpoint": cp3_env,
    "head_checkpoint_txid": cp3_tx, "notary_act": eco["item_env"], "target_smt_proof": sl.smt_prove(kv3, tgt_key),
    "target_state_record": trev_env,
}
et_entry = {"anchor_txid": et_tx, "notary_act": et_env}
abs_veto = [{"head_checkpoint": cp3_env, "head_checkpoint_txid": cp3_tx, "log_id": log_id,
             "target_smt_proof": sl.smt_prove(kv3, tgt_key), "target_state_record": trev_env}]

print("\n[controls]")
check("eternal act verifies on its own", res_tuple(v.verify_notary_act(et_env, et_tx, chain_view(veto_chain))), ("ADMIT", None))
check("cp3 (target veto) is the genuine current head", res_tuple(v.verify_log_checkpoint(cp3_env, cp3_tx, chain_view(veto_chain))), ("ADMIT", None))
check("log_tracked act, pre-veto head cp2 => ADMIT", gk(pre_chain, ticket([lt_entry_pre])), ("ADMIT", None))
check("log_tracked act, vetoing head cp3 => DENIED (veto works here)", gk(veto_chain, ticket([lt_entry_veto])), ("REFUSE", "ARTIFACT_POLICY_DENIED"))
check("eternal act + gossip of the target revocation => DENIED (optional mitigation only)",
      gk(veto_chain, ticket([et_entry]), provisional_revocations=[trev_env]), ("REFUSE", "ARTIFACT_POLICY_DENIED"))
check("eternal act + honest absent_notary_proof carrying the veto => TICKET_PROOF_INVALID",
      gk(veto_chain, ticket([et_entry], abs_veto)), ("REFUSE", "TICKET_PROOF_INVALID"), exploit=True)

print("\n[EXPLOIT]")
check("hardened mode: eternal 'pass' act of the vetoing notary => ADMIT", gk(veto_chain, ticket([et_entry])), ("ADMIT", None), exploit=True)

finish("poc_04_gatekeeper_eternal_act_bypasses_target_veto")
