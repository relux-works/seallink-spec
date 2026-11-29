#!/usr/bin/env python3
"""
SESS-02 (MEDIUM) - Federation admits contract-bound grants without SPEC-06 §4 Step 8 verification.

Spec (SPEC-07 §3, SL-SERV-004): services MUST perform "full `contract_id` / `framework_id`
verification whenever the grant carries `contract_id` (matching `SPEC-06 §4` Step 8: live
contract/framework seal, contract window & `not_after_unix`, disclosed `machine_clause_indices`
-> `CONTRACT_NOT_PRESENTED` / `CONTRACT_ID_MISMATCH` / `SEAL_SPENT` / `GRANT_WINDOW_CLOSED` /
`CONTRACT_TERMS_MISMATCH`) in BOTH phases".

Code (tools/seallink_verifier.py, verify_federation_disclosure -> _validate_session_contract_env):
only wire validity, id equality, live seal and "tip inside contract window" are checked. There is
no input for (and no verification of) `disclosed_clauses`, party assents, party binding or
machine-term narrowing. Every contract failure is additionally collapsed to FEDERATION_POLICY_DENIED.

This PoC uses ONE contract (machine clause 0 caps `agent/session` at 5 starts) and shows:
  A. grant inside the machine terms, clauses disclosed + assents -> invocation ADMIT, federation ADMIT (controls)
  B. grant issued 100x WIDER than the machine clause (500 starts):
       verify_invocation        -> CONTRACT_TERMS_MISMATCH   (negative control: Step 8 forbids it)
       federation screening     -> ADMIT                     (VULNERABLE; spec: CONTRACT_TERMS_MISMATCH)
  C. same contract, but NO party ever assented and NO clause is disclosed:
       verify_invocation        -> CONTRACT_ASSENT_INVALID   (negative control)
       federation screening     -> ADMIT                     (VULNERABLE)

Exit 0 iff the vulnerability reproduces.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as brm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

H = brm._h32


def invocation(fx: dict, bundle: dict | None = None) -> tuple[str, str | None]:
    v = sv.Tier1Verifier()
    r = v.verify_invocation(
        fx["invocation"],
        bundle if bundle is not None else fx["bundle"],
        sv.ChainView(copy.deepcopy(fx["chain"])),
        sv.FencedJournal.from_dict({"journal_id": H("poc-sess-02-inv-journal")}),
        fx["executor_cfg"],
    )
    return r.verdict, r.refusal_code


def federation(fx: dict, phase_ctx: dict) -> tuple[str, str | None]:
    v = sv.Tier1Verifier(enabled_modules=["core", "federated-screening"])
    g = fx["bundle"]["grants"][0]
    policy = {
        "trusted_peers": ["id/peer-hosp"],
        "local_executor": {"key": g["payload"]["executor"]["key"], "name": g["payload"]["executor"]["name"]},
    }
    ctx = {
        "phase": "screening",
        "peer_id": "id/peer-hosp",
        "issuance_txid": fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"],
        **phase_ctx,
    }
    r = v.verify_federation_disclosure(
        policy,
        ctx,
        g,
        chain=sv.ChainView(copy.deepcopy(fx["chain"])),
        journal=sv.FencedJournal.from_dict({"journal_id": H("poc-sess-02-fed-journal")}),
    )
    return r.verdict, r.refusal_code


def main() -> int:
    # ---- A. controls: grant == machine clause (5 starts) -------------------------------------
    fx_a = brm._contract_fx()
    contract = fx_a["bundle"]["contract"]
    assert contract["machine_clause_indices"] == [0]
    a_inv = invocation(fx_a)
    a_fed = federation(fx_a, {"contract": contract})
    a_fed_missing = federation(fx_a, {})
    print(f"[positive control] in-terms grant, invocation            : {a_inv}")
    print(f"[positive control] in-terms grant, federation screening   : {a_fed}")
    print(f"[negative control] federation, contract omitted          : {a_fed_missing}")

    # ---- B. issuer re-issues the contract-bound grant 100x wider than the machine clause -------
    fx_b = brm._contract_fx()
    gp = copy.deepcopy(fx_b["bundle"]["grants"][0]["payload"])
    gp["capabilities"][0]["quotas"][0]["max"] = "500"  # machine clause 0 says max "5"
    brm._reanchor_grant(fx_b, gp)
    # _reanchor_grant re-signs the base (mail/read) invocation payload; restore the agent/session one
    inv_p = copy.deepcopy(fx_a["invocation"]["payload"])
    inv_p["proof_path"] = fx_b["invocation"]["payload"]["proof_path"]
    fx_b["invocation"] = sl.sign_envelope(inv_p, [fx_b["_keys"]["agent_req"]["sk"]])
    b_inv = invocation(fx_b)
    b_fed = federation(fx_b, {"contract": fx_b["bundle"]["contract"]})
    print(f"[negative control] 100x-wider grant, invocation (Step 8) : {b_inv}")
    print(f"[ATTACK B] 100x-wider grant, federation screening         : {b_fed}")
    print("           spec-expected: REFUSE CONTRACT_TERMS_MISMATCH (SPEC-07 §3 'disclosed machine_clause_indices')")

    # ---- C. contract that no party assented to, no clause disclosed ---------------------------
    fx_c = brm._contract_fx()
    bundle_c = {k: v for k, v in fx_c["bundle"].items() if k not in ("contract_assents", "disclosed_clauses")}
    c_inv = invocation(fx_c, bundle_c)
    c_fed = federation(fx_c, {"contract": fx_c["bundle"]["contract"]})  # federation has no input for assents/clauses at all
    print(f"[negative control] un-assented contract, invocation      : {c_inv}")
    print(f"[ATTACK C] un-assented/undisclosed contract, federation  : {c_fed}")
    print("           spec-expected: REFUSE (CONTRACT_ASSENT_INVALID / CONTRACT_TERMS_MISMATCH per SPEC-06 §4 Step 8)")

    controls_ok = (
        a_inv == ("ADMIT", None)
        and a_fed == ("ADMIT", None)
        and a_fed_missing[0] == "REFUSE"
        and b_inv == ("REFUSE", "CONTRACT_TERMS_MISMATCH")
        and c_inv == ("REFUSE", "CONTRACT_ASSENT_INVALID")
    )
    if not controls_ok:
        print("RESULT: controls did not behave as expected - inconclusive")
        return 2
    if b_fed == ("ADMIT", None) and c_fed == ("ADMIT", None):
        print("RESULT: VULNERABLE - federation admitted a grant exceeding the contract's machine terms and an un-assented contract")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
