#!/usr/bin/env python3
"""F-07 / F-08 (LOW): spec <-> code mismatches in the log_tracked / notary surface (both fail closed).

F-07 claim: SPEC-05 §6 item 1 says that when `expected_log_id` is configured "the verified head checkpoint's
  log_id (OR AN AUTHENTICATED PREDECESSOR IN ITS HANDOVER CHAIN) MUST match expected_log_id".
  `_verify_log_tracked_item` (tools/seallink_verifier.py:7381-7384) compares ONLY the head's log_id, before
  any authentication, so a verifier pinned to L0 refuses every L0 item once L0 has handed over to L2.
  Shown on the repository's own L0 -> L1 -> L2 handover fixture: pin=L2 reaches the SMT stage
  (LOG_ENTRY_REVOKED, the fixture's act is revoked in L0), pin=L0 stops at CHAIN_FRAME_INVALID.
F-08 claim: SPEC-05 §5 item 1 assigns `CONTRACT_ID_MISMATCH` / `CONTRACT_TERMS_MISMATCH` to the optional
  `contract_obj` cross-check of a `contract-ruling` (`idx < len(contract_obj.clause_commitments)`), but
  `verify_notary_act` returns WIRE_INTEGER (L6103-6104) and conformance vector
  `d16-h13-contract-ruling-clause-index-oob-refuse` locks the non-spec code in.
Limitation: both are refusal-code / availability mismatches; neither admits anything it should not.
"""
from __future__ import annotations

import json
import os

from _common import TREE, banner, bd14, chain_view, check, finish, mk_verifier, res_tuple, sl

banner("F-07/F-08: expected_log_id ignores authenticated predecessors; contract-ruling OOB refusal code")

print("\n[F-07] expected_log_id pinned to an authenticated predecessor log")
ho = bd14._mk_handover_log_chain("s2l-p08")
eco0 = ho["eco0"]
log_ctx = {
    "batch_proof": eco0["b1_proof"], "checkpoint": eco0["cp1_env"], "checkpoint_txid": eco0["cp1_tx"],
    "checkpoints_proof": sl.rfc9162_inclusion_proof(eco0["leaves_2"], 0),
    "head_checkpoint": ho["l2_cp2_env"], "head_checkpoint_txid": ho["l2_cp2_tx"],
    "predecessor_chain": ho["pred_chain_for_l2"],
    "smt_proof": sl.smt_prove(eco0["kv3"], eco0["denial_key"]), "state_record": eco0["rev1_env"],
}
v = mk_verifier()


def run(pin):
    return res_tuple(v.verify_notary_act(eco0["item_env"], None, chain_view(ho["chain"]), log_ctx=log_ctx, expected_log_id=pin))


check("no pin: full evaluation (act revoked in L0)", run(None), ("REFUSE", "LOG_ENTRY_REVOKED"))
check("pin = head log L2: full evaluation", run(ho["l2_lid"]), ("REFUSE", "LOG_ENTRY_REVOKED"))
check("pin = authenticated predecessor L0 (item's own log): refused before authentication", run(eco0["log_id"]), ("REFUSE", "CHAIN_FRAME_INVALID"), exploit=True)
check("L0 is in the head's authenticated lineage (valid_log_ids)",
      eco0["log_id"] in v.verify_log_checkpoint(ho["l2_cp2_env"], ho["l2_cp2_tx"], chain_view(ho["chain"]), predecessor_chain=ho["pred_chain_for_l2"]).details["valid_log_ids"], True)

print("\n[F-08] contract-ruling disclosed_clause_indices out of range of the supplied contract_obj")
import build_security_suite as bss  # noqa: E402

case = next(c for c in json.load(open(os.path.join(TREE, "vectors", "security-conformance.json")))["cases"] if c["id"] == "d16-h13-contract-ruling-clause-index-oob-refuse")
got = tuple(bss.execute_security_case(case))
check("verifier refusal code for OOB clause index", got, ("REFUSE", "WIRE_INTEGER"), exploit=True)
check("conformance vector locks the same non-spec code", (case["expected_verdict"], case.get("expected_refusal")), ("REFUSE", "WIRE_INTEGER"), exploit=True)
spec = open(os.path.join(TREE, "spec", "SPEC-05-contracts-and-credentials.md"), encoding="utf-8").read()
check("SPEC-05 §5 prescribes CONTRACT_ID_MISMATCH / CONTRACT_TERMS_MISMATCH for this cross-check",
      "idx < len(contract_obj.clause_commitments)` (`CONTRACT_ID_MISMATCH` / `CONTRACT_TERMS_MISMATCH`)" in spec, True)

finish("poc_08_low_spec_code_mismatches", "both spec<->code mismatches reproduced")
