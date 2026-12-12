"""
ID(s): S6-NEW-2 (incidental, cross-surface: S2 chain observation / lead L-11 family; found while
       dispositioning S6-H22 with the normative negative ChainView fixtures)
Class: I (reference verifier robustness bug)
Severity: LOW (needs a schema-invalid ChainView, i.e. malformed output of the operator's own
          adapter; no attacker-controlled path found)

Claim:
  SPEC-02:56 says omitted or malformed ChainView fields "fail closed as indicated" and SPEC-00
  SL-ARCH-002 requires a deterministic (verdict, refusal) tuple. The normative fixture
  constraints-and-schemas.json#negative_chainview_schema_fixtures/chainview-nondict-rebracket-tip
  (expected REFUSE / CHAIN_UNHEALTHY) makes Tier1Verifier.check_chain_observation raise
  AttributeError ("'str' object has no attribute 'get'") from _is_bracket_consistent, and the
  exception also escapes the public `chain_obs` runner (build_security_suite.execute_security_case).
  The dedicated check_rebracket() handles the same value and returns CHAIN_CLOCK_ERROR, so the
  crash is an ordering/typing slip, not a design decision.

Spec anchors: spec/SPEC-02-ledger-and-names.md:56, :66 (rebracket_tip rules); spec/SPEC-00-architecture.md:50
Code anchors: tools/seallink_verifier.py:3632-3633 (`rb = c.get("rebracket_tip"); if rb and (rb.get(...` ),
  tools/seallink_verifier.py:3640 (called first by check_chain_observation)

Paired control: a dict rebracket_tip that disagrees with the tip is refused cleanly
  (CHAIN_OBSERVATION_VOID) by the same method, and check_rebracket() returns CHAIN_CLOCK_ERROR for
  the non-dict value.

Proposed minimal fix: `if rb is not None and (not isinstance(rb, dict) or rb.get("height") != ... )`
  -> return False (CHAIN_OBSERVATION_VOID), mirroring check_rebracket's type guard.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as sec  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S6-NEW-2"


def call(fn):
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        return f"EXC:{type(exc).__name__}"


def main() -> int:
    v = sv.Tier1Verifier(require_jsonschema=True)
    fx = next(f for f in json.loads((ROOT / "vectors/constraints-and-schemas.json").read_text(encoding="utf-8"))["negative_chainview_schema_fixtures"]
              if f["id"] == "chainview-nondict-rebracket-tip")
    got_fixture = call(lambda: v.check_chain_observation(sv.ChainView(copy.deepcopy(fx["object"]))))
    print(f"[defect] fixture {fx['id']} (vector expects {fx['expected_refusal']}): check_chain_observation -> {got_fixture}")

    case = next(c for c in json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))["cases"]
                if c.get("runner") == "chain_obs")
    bad = copy.deepcopy(case)
    bad["inputs"]["chain"]["rebracket_tip"] = "not-a-dict"
    got_runner = call(lambda: sec.execute_security_case(bad, require_jsonschema=True))
    print(f"[defect] public chain_obs runner ({case['id']}) with rebracket_tip='not-a-dict' -> {got_runner}")

    snap = json.loads((ROOT / "vectors/trace-01-mail-offline-revoke.json").read_text(encoding="utf-8"))["initial_chain_state"]
    s_dict = copy.deepcopy(snap)
    s_dict["rebracket_tip"] = {"height": s_dict["tip_height"] + 1, "hash": s_dict["tip_hash"]}
    ctl1 = call(lambda: v.check_chain_observation(sv.ChainView(s_dict)))
    s_str = copy.deepcopy(snap)
    s_str["rebracket_tip"] = "not-a-dict"
    ctl2 = call(lambda: v.check_rebracket(sv.ChainView(s_str)))
    ctl3 = call(lambda: sec.execute_security_case(copy.deepcopy(case), require_jsonschema=True))
    print(f"[control] mismatching dict rebracket_tip -> {ctl1}; check_rebracket(non-dict) -> {ctl2}; unmodified runner case -> {ctl3} "
          f"(expected {(case['expected_verdict'], case.get('expected_refusal'))})")
    defect = got_fixture == "EXC:AttributeError" and got_runner == "EXC:AttributeError"
    control = ctl1 == "CHAIN_OBSERVATION_VOID" and ctl2 == "CHAIN_CLOCK_ERROR" and ctl3 == (case["expected_verdict"], case.get("expected_refusal"))
    if defect and control:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
