#!/usr/bin/env python3
"""
Standalone counterexample test for H-S1-07 (Badge I, tier-2):
Transport endpoint & LocatorUri grammar gaps at SPEC-01 §7 Step 9b.2:
  1. (Badge I) Non-public host + non-numeric service port (`localhost:ssh`,
     `meta.internal:admin`, `metadata:admin`) falls through the digit-only
     authority check in BOTH `seallink_verifier.py:440-461` (`_validate_transport_endpoint`)
     and `seallink_ref.py:5969-5980` (`validate_locator_uri`), admitting SSRF-blocked
     non-public host targets inside schema-valid `seallink-card/1`.
  2. (Badge I) `[2606:4700:4700::1111]:443/` and `example.com:80/` are rejected by
     `seallink_verifier.py:450-451` (`tail_c == ""` fails `_TRANSPORT_RFC3986_RE`) even
     though bare `example.com/` is accepted and `_canonicalize_transport_endpoint` L526
     normalizes trailing `/` on `[ipv6]:port/`.
  3. (Badge II prose gap) `SPEC-01 §7 Step 9b.2` L235 Clause (4) omits lowercasing the
     prefix before checking `forbidden_schemes` (`JAVASCRIPT:alert(1)`), and Clause (3)
     omits the `transport == "ssh"` guard on `ssh://`, whereas `tools/` defends both.
"""

from __future__ import annotations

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


def _make_card(*, transports: list[dict], links: list[dict] | None = None) -> dict:
    card: dict = {
        "contact": "",
        "display": "Alice",
        "kind": "person",
        "name": "id/alice",
        "network": "main",
        "relays": [],
        "replaces": 0,
        "role": "tester",
        "seq": 1,
        "transports": transports,
        "type": "seallink-card/1",
    }
    if links is not None:
        card["links"] = links
    assert sv.validate_against_schema("schemas/card.schema.json", card) is None
    return card


def test_regression_control() -> None:
    """Numeric-port non-public endpoints (localhost:80, meta.internal:80), uppercase forbidden
    schemes in tools/ (JAVASCRIPT:alert(1)), and ssh:// on non-ssh transport ARE refused."""
    v = sv.Tier1Verifier(enabled_modules={"core"})
    for bad_tr, bad_addr in [
        ("custom", "localhost:80"),
        ("custom", "meta.internal:80"),
        ("custom", "JAVASCRIPT:alert(1)"),
        ("custom", "ssh://example.com:22"),
    ]:
        c = _make_card(transports=[{"address": bad_addr, "transport": bad_tr}])
        assert v.verify_wire_bytes(sl.jcs_encode(c)) == (False, "WIRE_STRING"), (
            f"Expected WIRE_STRING for ({bad_tr}, {bad_addr})"
        )
    # Valid public opaque URI and bare host/path pass
    c_ok = _make_card(
        transports=[
            {"address": "signal:alice.42", "transport": "signal"},
            {"address": "example.com/", "transport": "custom"},
            {"address": "[2606:4700:4700::1111]:443", "transport": "custom"},
        ]
    )
    assert v.verify_wire_bytes(sl.jcs_encode(c_ok))[0] is True


def test_demonstration_gap() -> None:
    """Non-public DNS hosts with non-numeric service names (`localhost:ssh`, `meta.internal:admin`,
    `metadata:admin`) MUST NOT bypass SSRF checks in either transport endpoints or LocatorUri."""
    v = sv.Tier1Verifier(enabled_modules={"core"})

    for bad_addr in ("localhost:ssh", "meta.internal:admin", "metadata:admin"):
        c_tr = _make_card(transports=[{"address": bad_addr, "transport": "custom"}])
        res_tr = v.verify_wire_bytes(sl.jcs_encode(c_tr))
        assert res_tr == (False, "WIRE_STRING"), (
            f"H-S1-07 CONFIRMED (transport): verify_wire_bytes accepted non-public host endpoint "
            f"{bad_addr!r} (got ok={res_tr[0]})"
        )
        c_loc = _make_card(transports=[], links=[{"label": "x", "url": bad_addr}])
        res_loc = v.verify_wire_bytes(sl.jcs_encode(c_loc))
        assert res_loc == (False, "WIRE_STRING"), (
            f"H-S1-07 CONFIRMED (LocatorUri): verify_wire_bytes accepted non-public host locator "
            f"{bad_addr!r} (got ok={res_loc[0]})"
        )

    # Also verify asymmetric trailing-slash rejection on valid public [ipv6]:port/
    c_v6_slash = _make_card(transports=[{"address": "[2606:4700:4700::1111]:443/", "transport": "custom"}])
    assert v.verify_wire_bytes(sl.jcs_encode(c_v6_slash))[0] is True, (
        "H-S1-07 CONFIRMED: [2606:4700:4700::1111]:443/ rejected while example.com/ is accepted"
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
