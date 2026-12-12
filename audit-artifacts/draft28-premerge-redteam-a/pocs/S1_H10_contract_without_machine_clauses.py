"""S1-H10 (ii) -- a contract-bound grant is unconstrained when the contract declares no machine clauses.

Class:    II (literal SPEC-05 §2.1(3)(a) + MachineClauseTerms schema text refuse; the reference and a
          vector admit)
Severity: LOW (determinism / clean-room divergence; the grant issuer is a contract party, so the
          practical effect is that "contract-bound" adds no capability ceiling for prose-only contracts)

Claim
-----
SPEC-05:36 (a) requires that "every capability in grant.capabilities[] is authorized by at least one
disclosed clause i whose machine_terms.capabilities[] contains a capability narrowed by the grant
capability", and the `MachineClauseTerms` schema description says "Every bound grant capability MUST
narrow (<=) at least one declared clause capability".  When `machine_clause_indices` is absent or
empty, no clause can authorize anything, so a literal implementation refuses every bound grant
(`CONTRACT_TERMS_MISMATCH`).  The reference skips rule (a) entirely when no machine capability is
declared (`if leaf_gp is not None and declared_machine_caps:`), and the corpus vector
`bnd-grant-exact-window-recency-rk-depth-admit` pins ADMIT for such a contract-bound grant.
(Sub-claim (i) is defended: disclosed clauses outside `machine_clause_indices` are ignored, never used
to authorize; sub-claim (iii) per-grant ceilings is spec-consistent.)

Spec anchors
------------
* spec/SPEC-05-contracts-and-credentials.md:36 (rule (a); "Prose-only clauses outside
  machine_clause_indices[] MAY remain undisclosed").
* schemas/contract.schema.json `$defs/MachineClauseTerms.description`, `Contract.machine_clause_indices` (optional).

Code anchors
------------
* tools/seallink_verifier.py:20897-20958 (only listed indices are read), 20976-20978 (rule (a) gated on
  `declared_machine_caps` being non-empty).

Proposed minimal fix
--------------------
Either state normatively that a contract with an empty/absent `machine_clause_indices` imposes no
machine capability ceiling (and say so in the schema description), or refuse contract-bound grants
whose contract declares no machine clause (`CONTRACT_TERMS_MISMATCH`) and update the vector.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S1-H10"


def load(cid: str) -> dict:
    data = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text("utf-8"))
    for case in data["cases"]:
        if case["id"] == cid:
            return copy.deepcopy(case)
    raise SystemExit(f"missing vector {cid}")


def literal_rule_a(contract: dict, grant: dict) -> str | None:
    """SPEC-05:36 (a) read literally: each grant capability needs >= 1 authorizing disclosed machine clause."""
    indices = contract.get("machine_clause_indices", [])
    if grant["capabilities"] and not indices:
        return "CONTRACT_TERMS_MISMATCH"  # no clause can authorize any capability
    return None  # (with clauses present the reference implements (a); not re-implemented here)


def main() -> int:
    ok = True
    case = load("bnd-grant-exact-window-recency-rk-depth-admit")
    bundle = case["inputs"]["bundle"]
    contract = bundle["contract"].get("payload", bundle["contract"])
    grant = bundle["grants"][0]["payload"]
    schema_ok = sv.validate_against_schema("schemas/contract.schema.json#/$defs/Contract", contract) is None
    print(f"[info] contract: machine_clause_indices={contract.get('machine_clause_indices')}, "
          f"clause_commitments={len(contract['clause_commitments'])}, strict schema valid={schema_ok}")
    print(f"[info] grant: contract_id bound={grant.get('contract_id') is not None}, capabilities={grant['capabilities']}")
    ref = bss.execute_security_case(case)
    lit = literal_rule_a(contract, grant)
    print(f"[defect] reference/vector -> {ref}; SPEC-05:36 (a) + MachineClauseTerms literal -> {lit}")
    ok &= schema_ok and grant.get("contract_id") is not None and ref == ("ADMIT", None) and lit == "CONTRACT_TERMS_MISMATCH"

    ctrl = load("d7-r3b5-grant-wider-than-machine-clause-terms-refuse")
    c_contract = ctrl["inputs"]["bundle"]["contract"].get("payload", ctrl["inputs"]["bundle"]["contract"])
    r_ctrl = bss.execute_security_case(ctrl)
    print(f"[control] contract WITH machine_clause_indices={c_contract.get('machine_clause_indices')} and a grant wider than "
          f"the clause -> {r_ctrl} (rule (a) enforced when clauses exist)")
    ok &= r_ctrl == ("REFUSE", "CONTRACT_TERMS_MISMATCH")
    if ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
