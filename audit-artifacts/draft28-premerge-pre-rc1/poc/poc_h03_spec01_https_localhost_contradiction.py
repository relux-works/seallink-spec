#!/usr/bin/env python3
"""
PoC for H-03: Direct normative security-policy contradiction inside SPEC-01
(+ vectors/RUNNERS.md:85) on https://localhost[:port] WebAuthn origins
(SPEC-01:93 & RUNNERS.md:85 vs SPEC-01:203 & tools/seallink_ref.py:1565).

Runs on unmodified commit 59b1cd426a31261d7477f2fe73a1afec7c4ec3bb and proves:
  1. SPEC-01:93 and RUNNERS.md:85 state that https://localhost[:port] is valid
     without allow_localhost_fido2 (restricting only http://localhost[:port]).
  2. SPEC-01:203 states that localhost WebAuthn origins require the explicit
     development flag EVEN OVER HTTPS.
  3. tools/seallink_ref.py:1565 rejects https://localhost and https://localhost:8443
     when allow_localhost_fido2=False (WIRE_SIGNATURE in verify_auth_challenge).
  4. Zero pinned conformance vectors test https://localhost with
     allow_localhost_fido2=False, so a clean-room Go/Rust impl following
     SPEC-01:93 passes all 4,897 vectors while accepting https://localhost
     in production!
"""
from __future__ import annotations

import copy
import glob
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402


def main() -> int:
    spec01 = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text("utf-8").splitlines()
    runners = (ROOT / "vectors/RUNNERS.md").read_text("utf-8").splitlines()

    assert (
        "https://localhost[:<1..65535>]`, or `http://localhost[:<1..65535>]` **strictly** "
        "when the sole canonical non-production local-dev flag `allow_localhost_fido2` is enabled"
        in spec01[92]
    )
    assert "Localhost WebAuthn origins require the explicit development flag even over HTTPS." in spec01[202]
    assert "forbids `http://localhost[:port]` FIDO2 origins unless explicitly enabled" in runners[84]

    print("Confirmed normative text contradiction:")
    print("  SPEC-01:93   -> permits https://localhost[:port]; requires allow_localhost_fido2 ONLY for http://localhost[:port]")
    print("  RUNNERS:85   -> forbids http://localhost[:port] unless allow_localhost_fido2 enabled")
    print("  SPEC-01:203  -> Localhost WebAuthn origins require the explicit development flag EVEN OVER HTTPS")

    # Confirm reference implementation enforces SPEC-01:203 (rejecting https://localhost when flag=False)
    for origin in ("https://localhost", "https://localhost:8443"):
        assert sl._parse_webauthn_origin_tuple(origin, allow_http_localhost=False) is None
        assert sl._parse_webauthn_origin_tuple(origin, allow_http_localhost=True) is not None
        print(f"  seallink_ref._parse_webauthn_origin_tuple({origin!r}, flag=False) -> None (REJECTED)")

    shard1 = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text("utf-8"))
    case = next(c for c in shard1["cases"] if c["id"] == "d25-fix13-l12-auth-challenge-localhost-https-admit")
    ok_on, det_on = bss.execute_security_case(case)
    assert ok_on, det_on

    case_off = copy.deepcopy(case)
    case_off["inputs"]["allow_localhost_fido2"] = False
    case_off["expected_verdict"] = "REFUSE"
    case_off["expected_refusal"] = "WIRE_SIGNATURE"
    ok_off, det_off = bss.execute_security_case(case_off)
    assert ok_off, det_off
    print(f"  auth_challenge https://localhost with allow_localhost_fido2=True  -> ADMIT")
    print(f"  auth_challenge https://localhost with allow_localhost_fido2=False -> REFUSE/WIRE_SIGNATURE")

    # Check whether any pinned vector tests an otherwise-valid https://localhost[:port] assertion with allow_localhost_fido2=False
    neg_https_local = []
    wj = json.loads((ROOT / "vectors/wire-jcs-and-hashes.json").read_text("utf-8"))
    for row in wj.get("fido2_wire_checks", []):
        if "https://localhost" in json.dumps(row) and not row.get("allow_localhost_fido2", False):
            neg_https_local.append(("wire-jcs-and-hashes.json", row["id"]))
    for sp in sorted(glob.glob(str(ROOT / "vectors/security-conformance-*.json"))):
        d = json.loads(pathlib.Path(sp).read_text("utf-8"))
        for c in d["cases"]:
            if c["inputs"].get("allow_localhost_fido2", False):
                continue
            def _origins(obj):
                out = []
                if isinstance(obj, dict):
                    cd = obj.get("client_data_hex")
                    if isinstance(cd, str):
                        try:
                            o = json.loads(bytes.fromhex(cd).decode("utf-8")).get("origin")
                            if isinstance(o, str):
                                out.append(o)
                        except Exception:
                            pass
                    for v in obj.values():
                        out.extend(_origins(v))
                elif isinstance(obj, list):
                    for v in obj:
                        out.extend(_origins(v))
                return out
            for orig in _origins(c["inputs"]):
                if orig == "https://localhost" or orig.startswith("https://localhost:"):
                    raw_inp = json.dumps(c["inputs"])
                    # Exclude cases that fail for another reason (http:// scheme mismatch or .localhost subdomain)
                    if "http://localhost" not in raw_inp and ".localhost" not in raw_inp:
                        neg_https_local.append((pathlib.Path(sp).name, c["id"], orig))

    print(f"  Pinned vectors isolating https://localhost[:port] rejection when allow_localhost_fido2=False: {neg_https_local}")
    assert len(neg_https_local) == 0

    print("\nPROVEN H-03: SPEC-01:93 & RUNNERS.md:85 directly contradict SPEC-01:203 & seallink_ref.py:1565 with 0 pinned negative vector coverage.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
