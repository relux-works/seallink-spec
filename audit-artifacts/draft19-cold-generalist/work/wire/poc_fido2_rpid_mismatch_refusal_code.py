#!/usr/bin/env python3
"""
PoC WIRE-02: prose <-> vector <-> registry disagreement on the refusal code for a mismatched FIDO2
`expected_rp_id` in `verify_auth_challenge` / `verify_auth_upgrade`.

Claim
-----
SPEC-01 §4.1 rule 1 (spec/SPEC-01-wire-and-crypto.md:74) lists `verify_auth_challenge` and `verify_auth_upgrade`
among the domain verifiers that MUST bind `signatures.policy.rp_id` to a local `expected_rp_id` (or, without one,
to the exact `service_id` host) and ends with: "An unconfigured or mismatched `expected_rp_id` MUST fail closed
`WIRE_SIGNATURE`."  vectors/RUNNERS.md §3.3 (line 122) repeats `... signature & FIDO2 expected_rp_id /
expected_hosts (WIRE_SIGNATURE)` for the auth entry points, and SPEC-01 line 103 says every failed presence /
UP / UV check "across ALL entrypoints refuses uniformly with WIRE_SIGNATURE".

The published vectors and the reference instead mandate `AUTH_CHALLENGE_INVALID`
(tools/seallink_verifier.py:4142-4143 and :4347-4350; registry/refusal-codes.json AUTH_CHALLENGE_INVALID
description "... rp_id mismatch ..."; SPEC-03 §5 item 4, spec/SPEC-03-identity-and-custody.md:181, hedges with
"AUTH_CHALLENGE_INVALID / WIRE_SIGNATURE").

Scenario
--------
Execute the four published `webauthn-fido2` cases through the reference runner and print the code each returns,
next to the code SPEC-01:74 prescribes.  A clean-room implementation following SPEC-01 fails these vectors; one
following the vectors violates SPEC-01 (`SL-ARCH-010`: such disagreement makes the release defective).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ROOT = _repo_root()
os.environ.setdefault("SEALLINK_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402

CASES = [
    "d16-b04-fido2-expected-rp-id-mismatch-refuse",             # explicit expected_rp_id != rp_id (auth-challenge)
    "d15-hw-auth-challenge-fido2-rpid-service-mismatch-refuse",  # no expected_rp_id, rp_id != service_id host
    "d15-hw-auth-upgrade-fido2-bad-rpid-refuse",                 # auth-upgrade, rp_id != service_id host
]
CONTRAST = [
    "d17-mut-owner-cmd-fido2-rp-mismatch-refuse",                # same defect class on verify_owner_command
    "d19-mc6-stmt-expected-pol-fido2-rpid-mismatch-refuse",      # ... and on verify_statement
]


def main() -> int:
    spec01 = (ROOT / "spec" / "SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8").split("\n")
    line74 = spec01[73]
    m = re.search(r"Every domain verifier accepting FIDO2 assertions \(([^)]*)\)", line74)
    listed = m.group(1) if m else ""
    tail = line74[line74.index("An unconfigured or mismatched"):][:90]
    print("SPEC-01:74 verifier list :", listed)
    print("SPEC-01:74 normative tail:", tail)
    runners = (ROOT / "vectors" / "RUNNERS.md").read_text(encoding="utf-8").split("\n")
    r122 = next(ln for ln in runners if ln.startswith("| **`verify_auth_challenge` / `verify_auth_upgrade`"))
    print("RUNNERS.md §3.3          :", r122[r122.index("`sets.auth`"):][:150])
    reg = json.loads((ROOT / "registry" / "refusal-codes.json").read_text(encoding="utf-8"))
    print("registry AUTH_CHALLENGE_INVALID:", next(c["description"] for c in reg["codes"] if c["code"] == "AUTH_CHALLENGE_INVALID"))

    doc = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in doc["cases"]}
    ok = "verify_auth_challenge" in listed and "verify_auth_upgrade" in listed and "WIRE_SIGNATURE" in tail
    print()
    print(f"{'published case':62s} {'runner':15s} {'vector expects':24s} {'reference returns':24s} SPEC-01:74")
    for cid in CASES + CONTRAST:
        c = by_id[cid]
        verdict, code = bss.execute_security_case(c)
        print(f"{cid:62s} {c['runner']:15s} {str(c['expected_refusal']):24s} {str(code):24s} WIRE_SIGNATURE")
        if cid in CASES:
            ok &= (verdict == "REFUSE" and code == "AUTH_CHALLENGE_INVALID" and c["expected_refusal"] == "AUTH_CHALLENGE_INVALID")
        else:
            ok &= (code == "WIRE_SIGNATURE")
    if ok:
        print("CONFIRMED: published vectors + reference refuse a mismatched FIDO2 rp_id on auth-challenge/auth-upgrade with AUTH_CHALLENGE_INVALID while SPEC-01 §4.1 rule 1 (and RUNNERS.md §3.3) mandate WIRE_SIGNATURE")
        return 0
    print("NOT REPRODUCED: codes or prose differ from the claim")
    return 1


if __name__ == "__main__":
    sys.exit(main())
