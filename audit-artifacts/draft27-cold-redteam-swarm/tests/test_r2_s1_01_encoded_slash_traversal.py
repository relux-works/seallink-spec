#!/usr/bin/env python3
"""
Standalone counterexample test for R2-S1-01 (Badge I, tier-2):
`_is_safe_authority_path` (`tools/seallink_ref.py:5528-5539`) splits the path on
literal '/' BEFORE percent-decoding `%2f`/`%2F`, allowing percent-encoded path
traversal (`..%2f`, `%2e%2e%2f`, `a%2f..%2fb`) and percent-encoded empty
segments (`a%2f%2fb`) to bypass the Step 9b.2 traversal guard across `HttpsUri`,
`RelayUri`, `LocatorUri`, and transport endpoints (`seallink-manifest/1`,
`seallink-card/1`, `seallink-statement/1`).
"""

from __future__ import annotations

import copy
import os
import sys
from pathlib import Path


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        return Path(env).resolve()
    cur = Path(__file__).resolve()
    for p in [cur.parent, *cur.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd().resolve()
    return Path("/home/agent/seallink-spec").resolve()


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def _make_manifest(endpoint: str) -> dict:
    sk = bytes.fromhex("00" * 31 + "07")
    pk = sl.xonly_pubkey(sk)
    man = {
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "service": {
            "actions": [],
            "endpoint": endpoint,
            "receipt_key": pk,
            "service_type": "sso",
        },
        "type": "seallink-manifest/1",
    }
    assert sv.validate_against_schema("schemas/manifest.schema.json", man) is None
    return man


def _make_card(*, link_url: str, relay_url: str, transport_addr: str) -> dict:
    card = {
        "contact": "",
        "display": "Alice",
        "kind": "person",
        "links": [{"label": "site", "url": link_url}],
        "name": "id/alice",
        "network": "main",
        "relays": [relay_url],
        "replaces": 0,
        "role": "tester",
        "seq": 1,
        "transports": [{"address": transport_addr, "transport": "https"}],
        "type": "seallink-card/1",
    }
    assert sv.validate_against_schema("schemas/card.schema.json", card) is None
    return card


def test_regression_control() -> None:
    """Literal-slash percent-encoded dot-segment (%2e%2e/) and literal // ARE refused as WIRE_STRING."""
    v = sv.Tier1Verifier(enabled_modules={"core"})
    man_ok = _make_manifest("https://example.com/api/v1")
    ok_good, _ = v.verify_wire_bytes(sl.jcs_encode(man_ok))
    assert ok_good is True

    man_dot = _make_manifest("https://example.com/%2e%2e/admin")
    assert v.verify_wire_bytes(sl.jcs_encode(man_dot)) == (False, "WIRE_STRING")

    man_dbl = _make_manifest("https://example.com/a//b")
    assert v.verify_wire_bytes(sl.jcs_encode(man_dbl)) == (False, "WIRE_STRING")


def test_demonstration_gap() -> None:
    """Percent-encoded slash traversal (..%2f, %2e%2e%2f, a%2f..%2fb) and double-slash (a%2f%2fb)
    MUST be refused with WIRE_STRING at Step 9b.2."""
    v = sv.Tier1Verifier(enabled_modules={"core"})

    man_trav = _make_manifest("https://example.com/..%2fadmin")
    res_man = v.verify_wire_bytes(sl.jcs_encode(man_trav))
    assert res_man == (False, "WIRE_STRING"), (
        f"R2-S1-01 CONFIRMED: verify_wire_bytes accepted schema-valid seallink-manifest/1 with "
        f"service.endpoint='https://example.com/..%2fadmin' (got ok={res_man[0]})"
    )

    card_trav = _make_card(
        link_url="https://example.com/%2e%2e%2fsecret",
        relay_url="wss://relay.example.com/a%2f..%2fadmin",
        transport_addr="https://example.com/a%2f%2fb",
    )
    res_card = v.verify_wire_bytes(sl.jcs_encode(card_trav))
    assert res_card == (False, "WIRE_STRING"), (
        f"R2-S1-01 CONFIRMED: verify_wire_bytes accepted seallink-card/1 with %2f traversal/empty-segment URLs"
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
        print(f"GAP DEMONSTRATED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: gap did not reproduce on this codebase.", file=sys.stderr)
    sys.exit(3)
