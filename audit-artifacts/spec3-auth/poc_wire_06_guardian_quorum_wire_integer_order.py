#!/usr/bin/env python3
"""WIRE-06: guardian quorum / slot `WIRE_INTEGER` check runs at the TAIL of the wire pipeline,
after WIRE_KEY / WIRE_SIGNATURE (fixed Step 9b order violated; three normative artifacts disagree).

  * CONFORMANCE.md §2.1 + schemas/common.schema.json description: fixed Step 9b order
    WIRE_INTEGER -> WIRE_STRING -> WIRE_KEY -> WIRE_SIGNATURE -> WIRE_CONSTRAINT -> CHAIN_SCRIPT_UNSUPPORTED.
  * registry/refusal-codes.json WIRE_INTEGER: "Integer semantic bound violation in Step 9b (… guardian
    quorum/slot bounds …)"; schemas/common.schema.json RationalQuorum / QuorumMap: "Step 9b enforces
    1 <= num <= den and 1 <= min <= revision_size (WIRE_INTEGER)".
  * SPEC-01 §7 Step 9b.1 lists only receipt / contract / notary / grant / credential and says
    guardian_policy / guardian-roster consistency is enforced "in their respective domain verifiers".

tools/seallink_verifier.py `_check_wire_semantics_post_key` calls
`sl.check_guardian_policy_consistency` LAST (after signatures, constraints and script checks) and
returns its `WIRE_INTEGER` from `verify_wire_bytes`. Hence for one roster with a quorum defect:
  - alone                      -> WIRE_INTEGER   (contradicts SPEC-01 §7: not a wire-pass check)
  - plus an off-curve key      -> WIRE_KEY       (contradicts fixed order: WIRE_INTEGER pass is first)
  - plus a broken signature    -> WIRE_SIGNATURE (contradicts fixed order)

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_wire_06_guardian_quorum_wire_integer_order.py
Exit status 0 iff the defect reproduces.
"""
import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

V = sv.Tier1Verifier()
SK = sl.deterministic_privkey("poc-wire-06-signer")


def wire(obj):
    try:
        ok, res = V.verify_wire_bytes(sl.jcs_encode(obj))
    except Exception as exc:
        return f"EXCEPTION {type(exc).__name__}: {exc}"
    return "ADMIT" if ok else res


def find_roster(node):
    if isinstance(node, dict):
        p = node.get("payload")
        if isinstance(p, dict) and p.get("type") == "seallink-guardian-roster/1" and "signatures" in node:
            return node
        for v in node.values():
            r = find_roster(v)
            if r is not None:
                return r
    elif isinstance(node, list):
        for v in node:
            r = find_roster(v)
            if r is not None:
                return r
    return None


def sign(payload):
    # wire-level self-consistent SignatureSet (policy binding to link.cred is a domain check, not Step 9b)
    return sl.sign_envelope(payload, [SK])


def break_sig(env):
    e = copy.deepcopy(env)
    s = e["signatures"]["sigs"][0]["sig"]
    e["signatures"]["sigs"][0]["sig"] = ("1" if s[0] == "0" else "0") + s[1:]
    return e


def main() -> int:
    src = json.loads((ROOT / "vectors" / "trace-02-guardian-succession-assent.json").read_text(encoding="utf-8"))
    roster = find_roster(src)
    if roster is None:
        print("no roster fixture found")
        return 2
    orig = wire(roster)
    p = copy.deepcopy(roster["payload"])
    base = wire(sign(p))
    print(f"POSITIVE CONTROL  vector roster as published                       -> {orig}")
    print(f"POSITIVE CONTROL  same payload, re-signed with PoC key             -> {base}")

    bad_q = copy.deepcopy(p)
    bad_q["quorums"]["routine_read"] = {"num": 5, "den": 3, "min": 1}      # schema-valid (1..32), num > den
    bad_key = copy.deepcopy(p)
    bad_key["issuer"]["owner_policy"] = {"kind": "key", "pk": "02" + "00" * 31 + "07"}   # not on secp256k1
    both = copy.deepcopy(bad_q)
    both["issuer"]["owner_policy"] = bad_key["issuer"]["owner_policy"]

    r_q = wire(sign(bad_q))
    r_k = wire(sign(bad_key))
    r_s = wire(break_sig(sign(p)))
    print(f"SINGLE DEFECT     quorum num>den only                              -> {r_q}")
    print(f"SINGLE DEFECT     off-curve issuer.owner_policy.pk only            -> {r_k}")
    print(f"SINGLE DEFECT     broken signature only                            -> {r_s}")

    r_qk = wire(sign(both))
    r_qs = wire(break_sig(sign(bad_q)))
    print()
    print(f"DOUBLE DEFECT     quorum num>den + off-curve key                   -> {r_qk}")
    print("                  fixed Step 9b order (CONFORMANCE.md §2.1, registry WIRE_INTEGER = Step 9b): WIRE_INTEGER")
    print(f"DOUBLE DEFECT     quorum num>den + broken signature                -> {r_qs}")
    print("                  fixed Step 9b order: WIRE_INTEGER")
    print()
    print("SPEC-01 §7 Step 9b.1 reading (quorum consistency is a DOMAIN check, not a wire pass):")
    print(f"                  wire pipeline on quorum-only defect should ADMIT; observed {r_q}")

    controls_ok = orig == "ADMIT" and base == "ADMIT" and r_k == "WIRE_KEY" and r_s == "WIRE_SIGNATURE"
    print()
    if not controls_ok:
        print("RESULT: controls failed -> fixture problem, NOT a confirmed reproduction")
        return 2
    if r_q == "WIRE_INTEGER" and r_qk == "WIRE_KEY" and r_qs == "WIRE_SIGNATURE":
        print("RESULT: VULNERABLE - the wire pipeline emits WIRE_INTEGER for quorum bounds, but only AFTER WIRE_KEY/WIRE_SIGNATURE")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
