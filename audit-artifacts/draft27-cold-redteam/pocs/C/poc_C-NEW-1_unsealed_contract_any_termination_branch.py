#!/usr/bin/env python3
"""C-NEW-1 — verify_termination never validates `termination_branch` when the contract has no
seal, although SPEC-05:64/:69 derive the termination type strictly from `contract.seal.script_policy`
("Every seallink-termination/1 MUST carry a termination_branch permitted by contract.seal.script_policy
(CONTRACT_TERMS_MISMATCH otherwise)").

Fixture: build_refusal_matrix._contract_fx() with the seal removed.
Exploit: a single party's detached `either_party` termination, and the issuer's `issuer_only`
termination, are ADMITTED as valid termination evidence of a contract whose script-derived
termination type does not exist (a party can "terminate" a contract unilaterally on paper).
Control: the same statements against the sealed either_of_2 contract -> issuer_only refused
CONTRACT_TERMS_MISMATCH (only either_party is permitted).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, finalize, rm, run, sl  # noqa: E402

R = H.Result("C-NEW-1")
f = rm._contract_fx()
K = f["_keys"]
unsealed = copy.deepcopy(f["bundle"]["contract"])
unsealed.pop("seal")
sealed = copy.deepcopy(f["bundle"]["contract"])


def term(con, branch, key):
    tp = {"contract_id": sl.object_id(con), "genesis": GEN, "issued_at": 1795220000, "network": "main", "reason": "x", "termination_branch": branch, "type": "seallink-termination/1"}
    return run("termination", finalize({"chain": copy.deepcopy(f["chain"]), "contract": con, "termination": sl.sign_envelope(tp, [key["sk"]])}))


R.check("CONTROL: sealed either_of_2 contract, issuer_only refused", term(sealed, "issuer_only", K["alice_gr"]), ("REFUSE", "CONTRACT_TERMS_MISMATCH"))
R.check("EXPLOIT: unsealed contract, unilateral either_party termination ADMITTED", term(unsealed, "either_party", K["agent_req"]), ("ADMIT", None))
R.check("EXPLOIT: unsealed contract, issuer_only termination ADMITTED", term(unsealed, "issuer_only", K["alice_gr"]), ("ADMIT", None))
R.note("spec: SPEC-05:64-:69 (type derived strictly from seal.script_policy; branch MUST be permitted -> CONTRACT_TERMS_MISMATCH)")
R.note("code: tools/seallink_verifier.py:17991-17996 (branch check only `if isinstance(c_seal, dict)`; no-seal + detached falls through)")
R.finish("CLASS I LOW CONFIRMED")
