"""S5-H12 (sub-item 4: where the depth-1 R8.5 check runs) -- Class II, Severity LOW.

Claim
-----
For a delegating root grant invoked directly (depth 1), SPEC-06 orders the Step-12 checks as
"verify required quota presence ... with exact resource == target, [then] enforce R8.5 whole-parent
budget compliance on depth-1 delegating roots (GRANT_CHILD_WIDER), run Pass-1 ... watermark checks
... strictly before ceiling checks" (spec/SPEC-06-grants-and-delegation.md:175), and SPEC-06 §2.2
item 1 (spec/SPEC-06-grants-and-delegation.md:69) likewise lists "verifies that every required
profile quota ... is present on the matched capability" before the depth-1 "first enforces
whole-parent R8.5 ... and then caps direct own usage". A literal clean-room implementation therefore
returns QUOTA_EXCEEDED (required quota missing on every matched capability) before it ever reaches
R8.5. The reference `admit_and_reserve` runs the depth-1 R8.5 check FIRST
(tools/seallink_verifier.py:20317-20326) and only afterwards the per-capability required-quota
presence check (tools/seallink_verifier.py:20341-20364, backtracking `continue`, final
QUOTA_EXCEEDED at :20467-20468), so the same signed request yields GRANT_CHILD_WIDER. The reference's own
`verify_session_open` uses the spec order (required quotas tools/seallink_verifier.py:22312
before R8.5 tools/seallink_verifier.py:22361-22367, matching SPEC-06:190 "(b) ... -> (c) R8.5").
No vector pins this pair (the only depth-1 R8.5 vector,
d17-mut-admit-depth1-delegate-pool-exceeds-root-cap-refuse, carries the required quota), so a
SPEC-06-literal Go/Rust port passes the corpus and still disagrees with the reference on the
refusal code. Both outcomes are non-closing refusals: refusal-code determinism only, no
authorization impact.

Control path: the depth-1 R8.5 check is correctly placed after Step 11e `where` evaluation
(INVOKE_CONSTRAINT_FAILED wins over GRANT_CHILD_WIDER, as SPEC-06:174-175 require) and an honest
delegating root admits.

Code anchors: tools/seallink_verifier.py:20307-20326 (Step 12: rebracket, INVOKE_TIME_INVALID,
depth-1 R8.5), :20332-20334 (lost_quota), :20341-20364 + :20467-20468 (required_quotas per matched
capability);
tools/seallink_ref.py:3498 check_whole_parent_budget_r85.

Minimal fix: in admit_and_reserve move the depth-1 `check_whole_parent_budget_r85` block after the
required-quota presence check (i.e. refuse QUOTA_EXCEEDED first when every matched capability lacks
a registry-required quota), or amend SPEC-06:69/:175 to state "R8.5 before required-quota
presence" and add a vector pinning whichever order is chosen (also for verify_bearer_session,
tools/seallink_verifier.py:23316-23326 vs :23362).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S5-H12"
VECTOR_ID = "d17-mut-admit-depth1-delegate-pool-exceeds-root-cap-refuse"


def fail(msg: str) -> None:
    print("FAIL:", msg)
    print(f"RESULT: NOT-REPRODUCED {ID}")
    sys.exit(1)


def load_case() -> dict:
    data = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text())
    for case in data["cases"]:
        if case["id"] == VECTOR_ID:
            return case
    fail("base vector missing")
    raise SystemExit(1)


BASE = load_case()
# Fixture keys are derived from public labels (tools/build_refusal_matrix.py fixture convention).
SK_GRANT = sl.deterministic_privkey("matrix:alice-grant")
SK_REQ = sl.deterministic_privkey("matrix:agent-req")


def rebuild(mut_grant, mut_args=None) -> dict:
    """Re-sign the root grant, re-anchor its 0x01 issuance digest, and re-sign the invocation."""
    case = copy.deepcopy(BASE)
    inp = case["inputs"]
    gp = copy.deepcopy(inp["bundle"]["grants"][0]["payload"])
    mut_grant(gp)
    genv = sl.sign_envelope(gp, [SK_GRANT])
    gid = sl.object_id(gp)
    itx = inp["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    digest = sl.signing_digest({
        "genesis": gp["genesis"],
        "grant_content_addr": sl.content_addr(genv),
        "grant_id": gid,
        "type": "seallink-issuance/1",
    }).hex()
    inp["chain"]["txs"][itx]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x01, digest).hex()
    ip = copy.deepcopy(inp["invocation"]["payload"])
    ip["proof_path"] = [{"grant_id": gid, "issuance_txid": itx}]
    if mut_args is not None:
        mut_args(ip["arguments"])
    inp["invocation"] = sl.sign_envelope(ip, [SK_REQ])
    inp["bundle"]["grants"] = [genv]
    return case


def r85_ok(case: dict) -> bool:
    gp = case["inputs"]["bundle"]["grants"][0]["payload"]
    return bool(sl.check_whole_parent_budget_r85(gp["delegate"], parent_capabilities=gp["capabilities"],
                                                  arg_types_by_action={})[0])


def required_quota_present(case: dict) -> bool:
    """SL-GRNT-007 required_quotas presence on the matched capability (registry/actions.json)."""
    inv = case["inputs"]["invocation"]["payload"]
    gp = case["inputs"]["bundle"]["grants"][0]["payload"]
    req = sv.ACTION_PROFILES[inv["action"]]["required_quotas"]
    caps = [c for c in gp["capabilities"] if c["action"] == inv["action"] and c["target"] == inv["target"]]
    for cap in caps:
        if all(any(q["kind"] == rq["kind"] and q["unit"] == rq["unit"]
                   and q["resource"] == (inv["target"] if rq["resource"] == "{target}" else rq["resource"])
                   for q in cap.get("quotas", [])) for rq in req):
            return True
    return False


def spec_step12_first_refusal(case: dict) -> str | None:
    """Literal SPEC-06:175 order: required-quota presence (QUOTA_EXCEEDED) -> depth-1 R8.5 (GRANT_CHILD_WIDER)."""
    if not required_quota_present(case):
        return "QUOTA_EXCEEDED"
    if not r85_ok(case):
        return "GRANT_CHILD_WIDER"
    return None


def main() -> None:
    # Spec text: required-quota presence is listed before depth-1 R8.5 in both normative passages.
    spec = (ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text().splitlines()
    l175, l69 = spec[174], spec[68]
    a = l175.find("Next, verify required quota presence")
    b = l175.find("enforce R8.5 whole-parent budget compliance on depth-1 delegating roots")
    c = l69.find("verifies that every required profile quota")
    d = l69.find("first enforces whole-parent R8.5 aggregate budget compliance")
    if not (0 <= a < b and 0 <= c < d):
        fail("spec ordering text not found as expected")
    print("SPEC-06:175 lists required-quota presence (col %d) before depth-1 R8.5 (col %d)" % (a, b))
    print("SPEC-06:69  lists required-quota presence (col %d) before depth-1 R8.5 (col %d)" % (c, d))

    # Key derivation sanity: the derived keys are the vector's signers.
    gsig = BASE["inputs"]["bundle"]["grants"][0]["signatures"]["policy"]["pks"]
    isig = BASE["inputs"]["invocation"]["signatures"]["policy"]["pks"]
    if gsig != [sl.xonly_pubkey(SK_GRANT)] or isig != [sl.xonly_pubkey(SK_REQ)]:
        fail("fixture key derivation mismatch")

    results = {}

    # Control 0: published vector (required quota present, pool 10 > root cap 5) -> GRANT_CHILD_WIDER.
    results["control_published"] = bss.execute_security_case(copy.deepcopy(BASE))

    # Defect: root capability WITHOUT the registry-required seallink/count calls quota, and a
    # delegate whose template totals (2 rows x 2 = 4) exceed pool 3 (R8.5 item 1 failure).
    def defect(gp):
        gp["capabilities"][0].pop("quotas")
        gp["delegate"]["pools"][0]["max"] = "3"
    defect_case = rebuild(defect)
    results["defect"] = bss.execute_security_case(copy.deepcopy(defect_case))

    # Same request with R8.5 satisfied (pool 4): the required-quota refusal is reachable on this input.
    def quota_only(gp):
        gp["capabilities"][0].pop("quotas")
        gp["delegate"]["pools"][0]["max"] = "4"
    quota_only_case = rebuild(quota_only)
    results["required_quota_only"] = bss.execute_security_case(copy.deepcopy(quota_only_case))

    # Control 1: where-predicate failure + R8.5 failure -> Step 11e wins (spec-conformant placement).
    def where_fail(gp):
        gp["capabilities"][0]["where"] = {"tool_name": {"in": ["pytest"]}}
    def other_tool(args):
        args["tool_name"] = "ruff"
    where_case = rebuild(where_fail, other_tool)
    results["control_where_vs_r85"] = bss.execute_security_case(copy.deepcopy(where_case))

    # Control 2: honest delegating root (root cap 20 > pool 4, quota present) -> ADMIT.
    def honest(gp):
        gp["capabilities"][0]["quotas"][0]["max"] = "20"
        gp["delegate"]["pools"][0]["max"] = "4"
    results["control_honest"] = bss.execute_security_case(copy.deepcopy(rebuild(honest)))

    for k, v in results.items():
        print(f"{k:28s} -> {v}")

    spec_expect = spec_step12_first_refusal(defect_case)
    print("literal SPEC-06 Step-12 first refusal for the defect input:", spec_expect,
          "| R8.5 ok:", r85_ok(defect_case), "| required quota present:", required_quota_present(defect_case))

    defect_ok = (
        results["defect"] == ("REFUSE", "GRANT_CHILD_WIDER")
        and spec_expect == "QUOTA_EXCEEDED"
        and results["required_quota_only"] == ("REFUSE", "QUOTA_EXCEEDED")
        and not r85_ok(defect_case)
        and r85_ok(quota_only_case)
    )
    control_ok = (
        results["control_published"] == ("REFUSE", "GRANT_CHILD_WIDER")
        and results["control_where_vs_r85"] == ("REFUSE", "INVOKE_CONSTRAINT_FAILED")
        and not r85_ok(where_case)
        and results["control_honest"] == ("ADMIT", None)
    )
    print("defect assertion:", defect_ok, "| control assertion:", control_ok)
    if defect_ok and control_ok:
        print(f"RESULT: CONFIRMED {ID}")
        sys.exit(0)
    print(f"RESULT: NOT-REPRODUCED {ID}")
    sys.exit(1)


if __name__ == "__main__":
    main()
