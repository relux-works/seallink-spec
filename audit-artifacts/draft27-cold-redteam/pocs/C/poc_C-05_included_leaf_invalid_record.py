#!/usr/bin/env python3
"""C-05 — An SMT leaf that points to a state record which no longer validates at h_head
(revocation R signed under K1, issuer lawfully rotated link.<role> K1 -> K2, holder omits
state_record_inclusion).  CLASS II: the reference FAILS CLOSED, but the normative decision table
(SPEC-05:109) only defines outcomes for *valid* records and SPEC-05:211 only lists four codes that
propagate "unconditionally", so a spec-literal clean-room implementation can fall through to ADMIT.
No published vector pins this case (scan: no item-path vector carries a rotated-key state_record
without state_record_inclusion other than an issuer-name mismatch).

(1) Reference: credential (cred:) and notary act (act:) paths refuse for R without inclusion,
    without state_record, and with the empty-object inclusion probe; with inclusion it is the
    expected LOG_ENTRY_REVOKED.
(2) Spec-literal model (SPEC-05:109 table + :211 propagation list) ADMITS the same input.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import H, add_cp_tx, bd11, finalize, h32, issuer_history, kp, next_checkpoint, run, sl  # noqa: E402

R = H.Result("C-05")
PROPAGATE = {"CRED_ISSUER_CLOSED", "LOG_COMPROMISED", "JOURNAL_LOST", "JOURNAL_FENCED"}


def spec_literal_smt_decision(smt_state: str, record_type: str | None, record_verify_err: str | None, allow_reinstatement: bool) -> tuple:
    """Literal transcription of SPEC-05:109 (decision table) + SPEC-05:211 (verify at h_intro / h_head,
    propagate exactly four codes unconditionally).  The table has no row for an invalid record."""
    if smt_state == "absent":
        return ("ADMIT", None)
    if record_verify_err in PROPAGATE:
        return ("REFUSE", record_verify_err)
    if record_verify_err is None and record_type == "seallink-log-revocation/1":
        return ("REFUSE", "LOG_ENTRY_REVOKED")
    if record_verify_err is None and record_type == "seallink-log-reinstatement/1":
        return ("ADMIT", None) if allow_reinstatement else ("REFUSE", "LOG_ENTRY_REVOKED")
    return ("ADMIT", None)  # "included" but no *valid* revocation: no normative row refuses


def scenario(role: str, label: str):
    eco = bd11._build_log_ecosystem(label, role=role, with_4_checkpoints=True)
    ch = copy.deepcopy(eco["chain_at_cp3"])  # cp3 @749994 introduced rev1 (K1-signed)
    k2 = kp(f"{label}-role2")
    ch["names"][eco["iss_name"]] = issuer_history(eco, role, [{"value": {"link": {role: k2["xonly"]}}, "txid": h32(f"{label}-rot"), "confirmed_height": 749996}])
    pin_k2 = {**eco["iss_role_pin"], "role_policy": {"m": 1, "pks": [k2["xonly"]]}}
    cp4_tx = h32(f"{label}-cp4b")
    cp4_env, _, _ = next_checkpoint(eco, eco["cp3_env"], eco["cp3_tx"], eco["leaves_3"], k2["sk"], pin_k2)
    add_cp_tx(ch, eco, eco["cp3_tx"], cp4_tx, cp4_env, 749998)
    base = {"batch_proof": eco["b1_proof"], "checkpoint": eco["cp1_env"], "checkpoint_txid": eco["cp1_tx"],
            "checkpoints_proof": sl.rfc9162_inclusion_proof(eco["leaves_3"], 0), "head_checkpoint": cp4_env,
            "head_checkpoint_txid": cp4_tx, "smt_proof": sl.smt_prove(eco["kv3"], eco["denial_key"])}
    inc = {"batch_proof": eco["b3_proof"], "checkpoint": eco["cp3_env"], "checkpoint_txid": eco["cp3_tx"],
           "checkpoints_proof": sl.rfc9162_inclusion_proof(eco["leaves_3"], 2)}
    return eco, ch, cp4_env, cp4_tx, base, inc


for role, runner, item_key in (("cred", "credential", "credential"), ("notary", "notary_act", "notary")):
    eco, ch, cp4_env, cp4_tx, base, inc = scenario(role, f"c05{role}")

    def go(ctx):
        return run(runner, finalize({"chain": copy.deepcopy(ch), item_key: eco["item_env"], "log_ctx": ctx}))

    R.check(f"[{role}] rotated-in K2 head cp4 is valid", run("log_checkpoint", finalize({"chain": copy.deepcopy(ch), "checkpoint": cp4_env, "checkpoint_txid": cp4_tx})), ("ADMIT", None))
    R.check(f"[{role}] R + state_record_inclusion -> LOG_ENTRY_REVOKED", go({**base, "state_record": eco["rev1_env"], "state_record_inclusion": inc}), ("REFUSE", "LOG_ENTRY_REVOKED"))
    R.check(f"[{role}] DEFENDED: R, inclusion omitted (fails at h_head) -> fail closed", go({**base, "state_record": eco["rev1_env"]}), ("REFUSE", "CHAIN_FRAME_INVALID"))
    R.check(f"[{role}] DEFENDED: state_record omitted -> fail closed", go(base), ("REFUSE", "CHAIN_FRAME_INVALID"))
    R.check(f"[{role}] DEFENDED: empty-object inclusion probe -> fail closed", go({**base, "state_record": eco["rev1_env"], "state_record_inclusion": {}}), ("REFUSE", "CHAIN_FRAME_INVALID"))

# What a spec-literal implementation computes for the omitted-inclusion input: R verified at h_head
# against link.cred = K2 fails WIRE_SIGNATURE (not in the 4-code propagation list).
lit = spec_literal_smt_decision("included", "seallink-log-revocation/1", "WIRE_SIGNATURE", allow_reinstatement=False)
R.check("CLASS II: spec-literal model ADMITS the revoked credential (fail-open)", lit, ("ADMIT", None))
R.check("  model sanity: valid revocation -> LOG_ENTRY_REVOKED", spec_literal_smt_decision("included", "seallink-log-revocation/1", None, True), ("REFUSE", "LOG_ENTRY_REVOKED"))
R.note("spec: SPEC-05:109 (table covers only valid records), SPEC-05:211 (presenter MAY supply inclusion; only 4 codes propagate unconditionally), RUNNERS.md:113")
R.note("reference defence: tools/seallink_verifier.py:12889-12891 (state_record required), 12904-12914 (field checks), 12932-12945 (s_err -> proof_err CHAIN_FRAME_INVALID); same helper used by ticket paths 16546/16748")
R.finish("CLASS II MEDIUM CONFIRMED")
