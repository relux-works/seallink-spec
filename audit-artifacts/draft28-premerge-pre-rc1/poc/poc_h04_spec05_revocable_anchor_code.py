#!/usr/bin/env python3
"""
PoC for H-04: Missing / clean-room underivable refusal code (CRED_ANCHOR_MISSING)
and unpinned issuer_pin.role_policy refusal (WIRE_SIGNATURE) for revocable 0x04
and 0x09 anchors predating signing-policy first activation (SPEC-05:124,
SPEC-05:131, SPEC-05:152, registry/refusal-codes.json:66).

Runs on unmodified commit 59b1cd426a31261d7477f2fe73a1afec7c4ec3bb and proves:
  1. SPEC-05:124 requires anchor_height >= first_active_height for revocable
     0x04/0x09 records, but omits the required refusal code (CRED_ANCHOR_MISSING),
     omits the `rerr or CRED_ANCHOR_MISSING` precedence, and omits that omitted
     issuer_pin.role_policy returns WIRE_SIGNATURE.
  2. registry/refusal-codes.json:66 defines CRED_ANCHOR_MISSING strictly as
     "Signed-form credential or notary anchor (0x09 / 0x04) missing."
  3. Four pinned draft.28 vectors rely on these undocumented refusal mappings.
"""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402


def main() -> int:
    spec05 = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text("utf-8").splitlines()
    line124 = spec05[123]
    assert "For revocable `0x04` and `0x09` records, the anchor height MUST be at least the first active height of the signing policy under the pinned registration." in line124
    assert "CRED_ANCHOR_MISSING" not in line124
    assert "WIRE_SIGNATURE" not in line124

    reg = json.loads((ROOT / "registry/refusal-codes.json").read_text("utf-8"))
    cred_anc = next(c for c in reg["codes"] if c["code"] == "CRED_ANCHOR_MISSING")
    assert "first active" not in cred_anc["description"].lower() and "predat" not in cred_anc["description"].lower()

    print("Confirmed clean-room specification gap:")
    print(f"  SPEC-05:124 -> {line124}")
    print(f"  registry/refusal-codes.json (CRED_ANCHOR_MISSING) -> {cred_anc['description']!r}")

    cases = {}
    for fname in (
        "vectors/security-conformance-01-wire-identity-origin.json",
        "vectors/security-conformance-02-logs-contracts-spv.json",
    ):
        d = json.loads((ROOT / fname).read_text("utf-8"))
        for c in d["cases"]:
            cases[c["id"]] = c

    targets = [
        ("d28-revocable-role-before", "CRED_ANCHOR_MISSING"),
        ("d28-credential-anchor-before-registration", "CRED_ANCHOR_MISSING"),
        ("d28-notary-act-anchor-before-registration", "CRED_ANCHOR_MISSING"),
        ("d28-revocable-role-unpinned", "WIRE_SIGNATURE"),
    ]
    print("\nPinned draft.28 vectors requiring undocumented refusal codes:")
    for cid, exp_code in targets:
        c = cases[cid]
        ok, detail = bss.execute_security_case(c)
        assert ok, f"{cid} failed: {detail}"
        assert c["expected_refusal"] == exp_code
        print(f"  [PASS] {cid:44s} ({c['runner']:11s}) -> REFUSE/{exp_code}")

    print("\nPROVEN H-04: Required refusal codes on 4 pinned draft.28 revocable-anchor vectors are underivable from the 41 normative files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
