#!/usr/bin/env python3
"""PoC (domain: Gatekeeper provisional gossip deny-wins vs reversible LOG_ENTRY_REVOKED):
a superseded, already-reinstated seallink-log-revocation/1 can be replayed by ANYONE as
"provisional gossip" and permanently vetoes the artifact, although the notary's own 0x14 log
(state_seq 2 reinstatement, allow_reinstatement = true) says the target is admissible.

Normative basis:
  * PROFILE-artifact-v1 §2 item 2: "Any wire-valid seallink-log-revocation/1 signed by a trusted
    notary's or release issuer's live link.<role> targeting target:<target_id>|*, act:..., or
    rel:... MUST immediately refuse ARTIFACT_POLICY_DENIED" -- no freshness, no state_seq, no
    comparison with the authenticated head denials_root.
  * SPEC-00 SL-ARCH-002 / SPEC-05 §4.1, §6: LOG_ENTRY_REVOKED is "non-closing reversible" and a
    seallink-log-reinstatement/1 (state_seq >= 2) re-admits when allow_reinstatement = true.

Scenario: trusted notary N publishes revocation R1 = revoke(target:T, state_seq=1) (gossiped and
batched in cp1), then reinstates with R2 (state_seq=2, prev_record_id=R1) in cp2 (final EOL head).
  1. Ticket with head cp2 (SMT: target:T -> R2), allow_reinstatement = true -> ADMIT.
  2. Same ticket + provisional_revocations=[R1] supplied by any third party -> ARTIFACT_POLICY_DENIED.
  3. The only escape is for N to rotate link.notary (R1 stops verifying "live").
"""
from __future__ import annotations

import copy
import os
import re
import sys


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


REPO = _repo_root()
sys.path.insert(0, os.path.join(REPO, "tools"))

import build_draft11_suite as bd11  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN


def _h32(s: str) -> str:
    return sl.sha256(s.encode()).hex()


def _spk(pol: dict) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def main() -> int:
    ok = True
    prof = open(os.path.join(REPO, "profiles/PROFILE-artifact-v1.md"), encoding="utf-8").read()
    pat = r"Any wire-valid `seallink-log-revocation/1` signed by a trusted notary's or release issuer's live `link.<role>` targeting `target:<target_id>\|\*`.*?MUST immediately refuse \*\*`ARTIFACT_POLICY_DENIED`\*\*"
    m = re.search(pat, prof)
    print(f"[profile] provisional gossip rule present: {bool(m)}")
    ok &= bool(m)
    print(f"[profile] gossip rule mentions state_seq/reinstatement/freshness: {bool(m and re.search(r'state_seq|reinstat|fresh|issued_at', m.group(0)))}")

    eco = bd11._build_log_ecosystem("poc-gsp", role="notary")
    sk = eco["iss_role"]["sk"]
    pin_role = eco["iss_role_pin"]
    seal_pol = eco["seal_pol"]
    art = {"digest": _h32("poc-gsp-artifact"), "scheme": "sha256"}
    tid = sl.artifact_target_id(art)
    g_tx, c1_tx, c2_tx = _h32("poc-gsp-gen"), _h32("poc-gsp-cp1"), _h32("poc-gsp-cp2")
    gen_op = {"txid": g_tx, "vout": 0}
    lid = sl.compute_log_id("main", GEN, "notary", eco["iss_name"], eco["iss_reg"], gen_op)
    claim = "seallink.org/build-repro"
    act_p = {
        "act_kind": "artifact-notarization", "attested_at": 1795219500,
        "details": {"artifact_identity": art, "claims": [{"claim_id": claim, "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GEN, "lifecycle": "log_tracked", "log_id": lid, "network": "main", "notary": pin_role,
        "target_sha256": tid, "tip_hash": eco["chain"]["tip_hash"], "tip_height": eco["chain"]["tip_height"], "type": "seallink-notary/1",
    }
    act_env = sl.sign_envelope(act_p, [sk])
    act_id = sl.object_id(act_p)
    tkey = f"target:{tid}|*"
    r1_p = {"denial_key": tkey, "genesis": GEN, "issued_at": 1795219600, "issuer": pin_role, "log_id": lid, "network": "main",
            "reason_code": "suspected-malware", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1"}
    r1 = sl.sign_envelope(r1_p, [sk])
    r2_p = {"denial_key": tkey, "genesis": GEN, "issued_at": 1795219700, "issuer": pin_role, "log_id": lid, "network": "main",
            "prev_record_id": sl.content_addr(r1), "reason_code": "false-positive-cleared", "role": "notary", "state_seq": 2,
            "type": "seallink-log-reinstatement/1"}
    r2 = sl.sign_envelope(r2_p, [sk])
    e_act = sl.log_entry_digest(0x01, sl.content_addr(act_env))
    e_r1 = sl.log_entry_digest(0x02, sl.content_addr(r1))
    e_r2 = sl.log_entry_digest(0x03, sl.content_addr(r2))
    b1_root, b1_proofs = sl.build_log_batch_root([e_act, e_r1])
    kv1 = {tkey: sl.content_addr(r1)}
    cp1_p = {"batch_count": 2, "batch_root": b1_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 2,
             "denials_root": sl.smt_root(kv1), "genesis": GEN, "genesis_seal_outpoint": gen_op, "issuer": pin_role, "log_id": lid,
             "network": "main", "next_log_policy": seal_pol, "next_log_vout": 1, "prev_log_outpoint": gen_op, "role": "notary",
             "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1"}
    cp1 = sl.sign_envelope(cp1_p, [sk])
    b2_root, _ = sl.build_log_batch_root([e_r2])
    kv2 = {tkey: sl.content_addr(r2)}
    leaves = [sl.ckpt_leaf(1, sl.checkpoint_state_id(cp1_p))]
    cp2_p = {"batch_count": 1, "batch_root": b2_root, "checkpoints_root": sl.rfc9162_mth(leaves).hex(), "cumulative_entries_count": 3,
             "denials_root": sl.smt_root(kv2), "genesis": GEN, "genesis_seal_outpoint": gen_op, "issuer": pin_role, "log_id": lid,
             "network": "main", "prev_checkpoint_id": sl.checkpoint_state_id(cp1_p), "prev_log_outpoint": {"txid": c1_tx, "vout": 1},
             "role": "notary", "seq": 2, "terminal": True, "type": "seallink-log-checkpoint/1"}  # permanent EOL head
    cp2 = sl.sign_envelope(cp2_p, [sk])
    ch = copy.deepcopy(eco["chain"])
    ch["txs"][g_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk(seal_pol), "spent_by_txid": c1_tx}}}
    ch["txs"][c1_tx] = {"block_hash": _h32("poc-gsp-b1"), "confirmed_height": 749950, "inputs": [rm.make_policy_input(g_tx, 0, seal_pol)],
                        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1)).hex(),
                        "outputs": {"1": {"script_pubkey_hex": _spk(seal_pol), "spent_by_txid": c2_tx}}}
    ch["txs"][c2_tx] = {"block_hash": _h32("poc-gsp-b2"), "confirmed_height": 749995, "inputs": [rm.make_policy_input(c1_tx, 1, seal_pol)],
                        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2)).hex(), "outputs": {}}
    rm.normalize_chain_fixture(ch, extra_policies=[seal_pol, eco["iss_pol"]], upgrade_witness_w=True)
    policy = {"allow_reinstatement": True, "mode": "standard", "quorum_m": 1, "required_claims": [claim],
              "trusted_notaries": [{"log_id": lid, "notary_pin": eco["iss_pin"]}]}
    ticket = {
        "artifact_identity": art, "genesis": GEN, "network": "main", "target_sha256": tid, "type": "seallink-ticket/1",
        "notarizations": [{
            "notary_act": act_env, "checkpoint": cp1, "checkpoint_txid": c1_tx, "batch_proof": b1_proofs[e_act],
            "head_checkpoint": cp2, "head_checkpoint_txid": c2_tx,
            "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves, 0),
            "act_smt_proof": sl.smt_prove(kv2, f"act:{act_id}|*"),
            "target_smt_proof": sl.smt_prove(kv2, tkey), "target_state_record": r2,
        }],
    }
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True,
                         require_jsonschema=False, enabled_modules=["core", "artifact-notarization"])
    chv = sv.ChainView(ch)
    r = v.verify_artifact_ticket(ticket, policy, chv)
    print(f"[1] notary's own log head: target:T reinstated (state_seq 2), allow_reinstatement=true -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "ADMIT"
    pol_no = dict(policy, allow_reinstatement=False)
    r = v.verify_artifact_ticket(ticket, pol_no, chv)
    print(f"[1b] same with allow_reinstatement=false -> {r.verdict} {r.refusal_code} (sanity: reinstatement is what admits)")
    ok &= r.verdict == "REFUSE"
    r = v.verify_artifact_ticket(ticket, policy, chv, provisional_revocations=[r1])
    print(f"[2] + provisional_revocations=[R1 (state_seq 1, superseded by R2 in the authenticated head)] -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "REFUSE" and r.refusal_code == "ARTIFACT_POLICY_DENIED"
    print("    R1 is distributed by design (gossip; SMT state_record presentations of the cp1 state); anyone holding it can replay it to every Gatekeeper until N rotates link.notary")
    if ok:
        print("CONFIRMED: a superseded seallink-log-revocation/1 replayed as provisional gossip permanently vetoes a target that the "
              "trusted notary's authenticated log head has reinstated (allow_reinstatement=true) -> ARTIFACT_POLICY_DENIED")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
