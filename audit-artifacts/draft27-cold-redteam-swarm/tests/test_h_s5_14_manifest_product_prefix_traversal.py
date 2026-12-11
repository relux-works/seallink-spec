#!/usr/bin/env python3
"""
H-S5-14 (Badge I, tier-2): `schemas/manifest.schema.json:123` (`release.allowed_product_prefixes`)
omits the `.`/`..` path-traversal segment ban enforced by `GatekeeperPolicy`
(`schemas/profile-artifact.schema.json:522`, `seallink_verifier.py:16150`) and
`ReleaseRecord` (`schemas/log.schema.json`).

Root cause:
- Both `schemas/manifest.schema.json:123` AND unmodified `Tier1Verifier.verify_wire_bytes`
  accept `seallink-manifest/1` objects carrying `"../"`, `"./"`, and `"org/../secret/"`
  in `release.allowed_product_prefixes`, whereas `GatekeeperPolicy` forbids those
  exact same prefixes as path-traversal vectors (`WIRE_MEMBER` / `ARTIFACT_POLICY_DENIED`).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        p = Path(env).resolve()
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    cur = Path(__file__).resolve().parent
    for cand in (cur, *cur.parents):
        if (cand / "tools" / "seallink_verifier.py").is_file():
            return cand
    cwd = Path.cwd().resolve()
    if (cwd / "tools" / "seallink_verifier.py").is_file():
        return cwd
    fallback = Path("/home/agent/seallink-spec")
    if (fallback / "tools" / "seallink_verifier.py").is_file():
        return fallback
    raise RuntimeError("Cannot locate SealLink repository root")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _make_manifest(prefixes: list[str]) -> dict[str, Any]:
    return {
        "type": "seallink-manifest/1",
        "network": "main",
        "owner": "id/publisher",
        "seq": 1,
        "release": {"allowed_product_prefixes": prefixes},
    }


def _make_gatekeeper_policy(prefixes: list[str]) -> dict[str, Any]:
    return {
        "mode": "standard",
        "quorum_m": 1,
        "required_claims": ["seallink/build-reproducible"],
        "allow_reinstatement": False,
        "trusted_notaries": [
            {
                "notary_pin": {
                    "name": "id/notary",
                    "registration": {"txid": "a" * 64, "vout": 0},
                }
            }
        ],
        "trusted_release_issuers": [
            {
                "issuer_pin": {
                    "name": "id/publisher",
                    "registration": {"txid": "b" * 64, "vout": 0},
                },
                "allowed_product_prefixes": prefixes,
            }
        ],
    }


def test_regression_control() -> None:
    """Clean prefix 'org/app/' is accepted by BOTH Manifest and GatekeeperPolicy; traversal '../' IS rejected by GatekeeperPolicy."""
    v = sv.Tier1Verifier("main", GENESIS, require_jsonschema=True)
    clean_man = _make_manifest(["org/app/"])
    assert sv.validate_against_schema("schemas/manifest.schema.json", clean_man, require_jsonschema=True) is None
    ok, _ = v.verify_wire_bytes(sl.jcs_encode(clean_man))
    assert ok, "Clean manifest should pass verify_wire_bytes"

    clean_pol = _make_gatekeeper_policy(["org/app/"])
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", clean_pol, require_jsonschema=True) is None

    # GatekeeperPolicy schema DOES reject '.' and '..' segments
    for bad in ("../", "./", "org/../secret/"):
        bad_pol = _make_gatekeeper_policy([bad])
        err = sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", bad_pol, require_jsonschema=True)
        assert err == "WIRE_MEMBER", f"GatekeeperPolicy should reject {bad!r}, got {err!r}"


def test_demonstration_gap() -> None:
    """
    Intended invariant: `seallink-manifest/1` `release.allowed_product_prefixes[]`
    MUST enforce the same `.`/`..` path-traversal ban as `GatekeeperPolicy` and
    `ReleaseRecord` (`WIRE_MEMBER`).
    """
    v = sv.Tier1Verifier("main", GENESIS, require_jsonschema=True)
    accepted: list[str] = []
    for bad in ("../", "./", "org/../secret/"):
        man = _make_manifest([bad])
        sch_err = sv.validate_against_schema("schemas/manifest.schema.json", man, require_jsonschema=True)
        ok_wire, _ = v.verify_wire_bytes(sl.jcs_encode(man))
        if sch_err is None and ok_wire:
            accepted.append(bad)

    assert not accepted, (
        f"H-S5-14 Badge I CONFIRMED: schemas/manifest.schema.json:123 AND Tier1Verifier.verify_wire_bytes "
        f"accepted path-traversal prefixes {accepted!r} in manifest.release.allowed_product_prefixes "
        f"(banned by GatekeeperPolicy & ReleaseRecord schemas!)"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"DEMONSTRATED GAP (expected AssertionError): {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED EXCEPTION IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("GAP TEST UNEXPECTEDLY PASSED (invariant held)", file=sys.stderr)
    sys.exit(3)
