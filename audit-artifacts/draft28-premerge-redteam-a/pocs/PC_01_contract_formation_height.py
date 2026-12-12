"""PC-01 -- moderated/arbitrated contracts with window.not_before_height == 0: schema and SPEC-01 Step 8 admit,
SPEC-05:71 and the reference refuse WIRE_MEMBER.

ID(s):     PC-01 (also the first bullet of the S4 section contradiction S4-C3)
Class:     II  (clean-room divergence between normative texts; the reference defends)
Severity:  LOW (fail-closed refusal-code determinism; even without the Step-8 rule the reference's
           formation resolver never uses a zero lower bound -- it falls back to the seal height or returns
           None -> CHAIN_FRAME_INVALID, tools/seallink_verifier.py:18024-18037)

Claim.  SPEC-05:71 (D28-FORK-1) requires contracts declaring `moderation` or `arbiter_signing_policy` to
commit to `window.not_before_height >= 1` "(wire Step 8, WIRE_MEMBER)".  The closed Draft 2020-12 schema
(`schemas/contract.schema.json#/$defs/Contract`, `window.not_before_height: Uint53`) accepts 0, and the
SPEC-01 §7 Step-8 cross-field list (SPEC-01:224-228) names only `parties[].party_id` uniqueness for
contracts.  A clean-room wire pipeline built from SPEC-01 + schemas therefore accepts the object that the
reference refuses at Step 8.  The reference implements the SPEC-05 rule in its shared Step-8 hook
(`_check_wire_semantics_step8_member`, tools/seallink_verifier.py:3188, :3197-3198) and the vector
`d28-verdict-zero-bound` pins WIRE_MEMBER; every contract entry point wire-validates the contract
(:11227, :11459, :18201, :18377, :20023, :20657, :22516), so the reference has no gap.

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:71; spec/SPEC-01-wire-and-crypto.md:222-228;
               schemas/contract.schema.json ($defs/Contract/properties/window).
Code anchors:  tools/seallink_verifier.py:3188-3203 (Step-8 hook), :18024-18037 (formation height resolver).
Minimal fix:   Add the D28-FORK-1 invariant (and the SPEC-05 §5 act-kind bindings / unique claim_id, see C3)
               to the SPEC-01 §7 Step-8 enumeration, or encode it in contract.schema.json with an
               if/then (`moderation` or `arbiter_signing_policy` present => not_before_height minimum 1).
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "PC-01"
SCHEMA = "schemas/contract.schema.json#/$defs/Contract"


def main() -> int:
    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    case = copy.deepcopy(next(c for c in doc["cases"] if c["id"] == "d28-verdict-zero-bound"))
    contract = case["inputs"]["contract"]
    assert "moderation" in contract and contract["window"]["not_before_height"] == 0

    spec01 = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text().splitlines()
    step8 = "\n".join(spec01[223:228])
    spec05_71 = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()[70]
    assert "`window.not_before_height >= 1` (wire Step 8, `WIRE_MEMBER`)" in spec05_71
    step8_mentions_window = "not_before_height" in step8
    print("SPEC-05:71 requires not_before_height >= 1 at wire Step 8; SPEC-01:224-228 Step-8 list mentions it:", step8_mentions_window)

    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=contract["genesis"], enforce_schemas=True, require_jsonschema=True)

    variants = {"moderation, nb=0": copy.deepcopy(contract)}
    arb = copy.deepcopy(contract)
    arb.pop("moderation")
    arb["arbiter_signing_policy"] = {"m": 1, "pks": [sl.xonly_pubkey(sl.deterministic_privkey("audit-pc01-arbiter"))]}
    variants["arbiter_signing_policy, nb=0"] = arb

    ok = not step8_mentions_window
    for label, obj in variants.items():
        schema_err = sv.validate_against_schema(SCHEMA, obj, require_jsonschema=True)
        wire = v.verify_wire_bytes(sl.jcs_encode(obj))
        print(f"[{label}] strict Draft 2020-12 schema: {'PASS' if schema_err is None else schema_err}; reference wire pipeline: {wire[0] if wire[0] else wire}")
        # (a) defect: schema (and the SPEC-01 Step-8 list) accept; the reference refuses WIRE_MEMBER.
        ok &= schema_err is None and wire == (False, "WIRE_MEMBER")

    got = bss.execute_security_case(copy.deepcopy(case))
    print(f"vector d28-verdict-zero-bound through the public runner: {got}")
    ok &= got == ("REFUSE", "WIRE_MEMBER")

    # (b) paired controls through the same wire pipeline.
    ctl1 = copy.deepcopy(contract)
    ctl1["window"]["not_before_height"] = 1
    ctl2 = copy.deepcopy(contract)
    ctl2.pop("moderation")
    for label, obj in (("moderation, nb=1", ctl1), ("no moderation/arbiter, nb=0", ctl2)):
        schema_err = sv.validate_against_schema(SCHEMA, obj, require_jsonschema=True)
        wire = v.verify_wire_bytes(sl.jcs_encode(obj))
        print(f"[control {label}] schema: {'PASS' if schema_err is None else schema_err}; reference wire pipeline ok: {wire[0]}")
        ok &= schema_err is None and wire[0] is True

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
