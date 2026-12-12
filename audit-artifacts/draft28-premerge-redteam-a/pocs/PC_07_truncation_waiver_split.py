#!/usr/bin/env python3
"""PC-07 (= S2-H08(a) = S2 contradiction C3): one truncated name lineage, two truncation rules.

Class: II (spec/spec contradiction; the reference implements BOTH texts, one per layer)
Severity: LOW-MEDIUM (clean-room determinism split on historical origin reads; the
          ChainView flag comes from the verifier's own node, so it is not attacker-forged,
          but a retroactive 0x0b hidden in the truncated tail is ignored by the origin layer)

Claim
-----
SPEC-02 rule 5 says that a truncated lineage with an explicit `first_error_height`
greater than the query height is NOT complete on its own: "An explicit
`first_error_height > at_height` alone does not waive truncation. A historical read
requires a verified post-query custody break at or before that error."  SPEC-02:150
says this is the ONE unified rule that binds SPEC-04.  SPEC-04:211 instead says a
0x0c target lineage is complete through h_promo iff `history_truncated == false or
first_error_height > h_promo` (no custody-break requirement).

The reference follows SPEC-02:158 in `resolve_name` and SPEC-04:211 in the origin
automaton.  For the SAME schema-valid ChainView (target lineage truncated with
first_error_height = h_promo + 5, no custody break) at the SAME historical height
h_promo + 4:
  * origin status ADMITs and reports the 0x0c target as promoted (truncation waived);
  * resolve_name of that target registration refuses NAME_HISTORY_UNAVAILABLE.
A clean-room implementation applying the "ONE unified rule" of SPEC-02:150/158 to the
origin walk returns ORIGIN_STATUS_INCOMPLETE where the reference returns ADMIT.

Control: the identical case without truncation ADMITs in both layers.

Spec anchors
  spec/SPEC-02-ledger-and-names.md:150  (ONE unified rule binding SPEC-04)
  spec/SPEC-02-ledger-and-names.md:158  (first_error_height > at_height alone does not waive truncation)
  spec/SPEC-04-origin-and-guardianship.md:211 (history_truncated == false or first_error_height > h_promo)
Code anchors
  tools/seallink_verifier.py:4555-4578  (resolve_name: waiver only with custody break <= first_error_height)
  tools/seallink_verifier.py:7292-7305  (_binding_history_ok_until: waiver on first_error_height > cutoff)
  tools/seallink_verifier.py:8584       (0x0c target check uses _binding_history_ok_until(cand, h_promo))
  tools/seallink_verifier.py:9906       (final active binding checked the same way at eval_h)

Proposed minimal fix
  Pick one rule and state it once.  Either amend SPEC-04:211 to "non-truncated, or
  truncated with a verified custody break at or before first_error_height", and make
  _binding_history_ok_until require that break; or amend SPEC-02:158 to exempt SPEC-04
  promotion reads (and say why a retroactive 0x0b in the missing tail cannot matter).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import nc_rpc_adapter as nca  # noqa: E402,F401
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402

ID = "PC-07"
CASE_ID = "d19-mc3-0x10-non-owner-authored-same-block-ignored"
TARGET = "id/alice-rec-48"      # the 0x0c target registration that the vector promotes
H_PROMO = 749744                # first historical height at which the vector reports the promotion


def main() -> int:
    if not sv.jsonschema_available():
        print("jsonschema unavailable")
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    cv_schema = json.loads((ROOT / "conformance/schemas/chainview.schema.json").read_text(encoding="utf-8"))
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    assert base["runner"] == "origin_status"

    def origin_case(chain: dict, at_height: int) -> dict:
        c = copy.deepcopy(base)
        c["inputs"]["chain"] = chain
        c["inputs"]["at_height"] = at_height
        return c

    def resolve_case(chain: dict, at_height: int) -> dict:
        return {
            "id": "pc07-resolve",
            "runner": "name_resolve",
            "inputs": {
                "chain": chain,
                "name": TARGET,
                "at_height": at_height,
                "expected_registration": chain["names"][TARGET]["registration"],
                "require_writer": False,
            },
        }

    def active_name(chain: dict, at_height: int) -> str | None:
        # Public verifier API, same construction as the official runner (strict schemas).
        inp = base["inputs"]
        v = sv.Tier1Verifier(
            trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"),
            enforce_schemas=True,
            require_jsonschema=True,
        )
        st, err = v.verify_origin_and_status(
            inp["origin_bundle"], sv.ChainView(chain), assert_binding_id=inp.get("assert_binding_id"), at_height=at_height
        )
        if err is not None or not isinstance(st, dict):
            return None
        return (st.get("binding") or {}).get("name")

    at_h = H_PROMO + 4
    feh = H_PROMO + 5

    # ---- Control: untruncated lineage, both layers agree (ADMIT) ----
    clean = copy.deepcopy(base["inputs"]["chain"])
    assert "history_truncated" not in clean["names"][TARGET]
    assert sv.validate_against_schema(cv_schema, clean) is None, "control ChainView must be schema-valid"
    ctl_origin = bss.execute_security_case(origin_case(clean, at_h))
    ctl_resolve = bss.execute_security_case(resolve_case(clean, at_h))
    ctl_active = active_name(clean, at_h)
    print(f"control  (untruncated)          origin@{at_h} -> {ctl_origin}, active={ctl_active}; resolve_name@{at_h} -> {ctl_resolve}")
    control_ok = ctl_origin[0].startswith("ADMIT") and ctl_active == TARGET and ctl_resolve == ("ADMIT", None)

    # ---- Defect input: target lineage truncated after h_promo, no custody break ----
    trunc = copy.deepcopy(clean)
    trunc["names"][TARGET]["history_truncated"] = True
    trunc["names"][TARGET]["first_error_height"] = feh
    assert feh <= trunc["tip_height"], "first_error_height stays <= tip (adapter-reachable shape)"
    assert sv.validate_against_schema(cv_schema, trunc) is None, "defect ChainView must be schema-valid"
    upds = trunc["names"][TARGET]["updates"]
    assert all(u["confirmed_height"] <= at_h for u in upds), "no update (hence no custody break) between at_height and the error"
    d_origin = bss.execute_security_case(origin_case(trunc, at_h))
    d_active = active_name(trunc, at_h)
    d_resolve = bss.execute_security_case(resolve_case(trunc, at_h))
    d_live = bss.execute_security_case(origin_case(trunc, trunc["tip_height"]))
    print(f"defect   (truncated, feh={feh})  origin@{at_h} -> {d_origin}, active={d_active}; resolve_name@{at_h} -> {d_resolve}")
    print(f"context  same truncated chain   origin@tip({trunc['tip_height']}) -> {d_live}  (truncation enforced once eval_h >= feh)")

    defect_ok = (
        d_origin[0].startswith("ADMIT")            # SPEC-04:211 waiver: target treated as complete through h_promo / eval_h
        and d_active == TARGET                     # ... and actually promoted
        and d_resolve == ("REFUSE", "NAME_HISTORY_UNAVAILABLE")  # SPEC-02:158: same lineage, same height, incomplete
        and d_live == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
    )
    if control_ok and defect_ok:
        print("Same lineage + same height: origin layer waives truncation (SPEC-04:211), resolve_name does not (SPEC-02:158).")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"control_ok={control_ok} defect_ok={defect_ok}")
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
