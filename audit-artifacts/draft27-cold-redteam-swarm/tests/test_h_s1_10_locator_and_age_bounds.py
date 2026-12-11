#!/usr/bin/env python3
"""
Standalone counterexample test for H-S1-10 (Badge I, tier-2):
Wire validation bounds at SPEC-01 §7 Step 9b.2 across `age`, `magnet:`, and `nostr:`:
  1. (Badge I) `SPEC-01 §7 Step 9b.2` L235 Clause (2b) requires `transport == "age"` to
     carry "a Bech32 `age1[a-z0-9]{1,256}` recipient key", yet `seallink_verifier.py:361,391-392`
     checks ONLY `^age1[a-z0-9]{1,256}$` — admitting invalid non-Bech32 characters (`b`, `i`, `o`,
     `1` in `"age1b1o1i1"`) and 5-char `"age1a"` with invalid BIP-173 checksum & non-32B payload!
  2. (Badge I) `validate_locator_uri` (`seallink_ref.py:5902-5923`) skips `_has_valid_percent_encoding`
     on `magnet:` URIs — admitting malformed `%ZZ` escapes (`&dn=foo%ZZbar`) even though `https://`,
     `wss://`, and unknown schemes strictly reject malformed `%XX`!
  3. (Badge II prose gap) `SPEC-01 §7 Step 9b.2` L238–239 omits `nostr:` 32B `npub`/`note` length,
     mandatory Type 0 on `nprofile`/`nevent`, and duplicate singleton TLV bans (all enforced by
     `seallink_ref.py:5729-5780`) as well as `magnet:` `btih` base32/hex case rules.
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
    """Real valid Bech32 age1 recipient, valid magnet URI, and valid nostr npub1 ADMIT,
    while malformed %ZZ on https:// and forbidden magnet tr= tracker param REFUSE WIRE_STRING."""
    v = sv.Tier1Verifier(enabled_modules={"core"})
    valid_age = sl.bech32_encode("age", b"\x11" * 32)
    valid_npub = "nostr:" + sl.bech32_encode("npub", b"\x22" * 32)
    valid_mag = "magnet:?xt=urn:btih:" + ("a" * 40) + "&dn=file%20name"

    c_ok = _make_card(
        transports=[{"address": valid_age, "transport": "age"}],
        links=[{"label": "n", "url": valid_npub}, {"label": "m", "url": valid_mag}],
    )
    assert v.verify_wire_bytes(sl.jcs_encode(c_ok))[0] is True

    # Malformed %ZZ on https:// and tracker tr= on magnet: ARE rejected
    c_bad_https = _make_card(transports=[], links=[{"label": "h", "url": "https://example.com/a%ZZ"}])
    assert v.verify_wire_bytes(sl.jcs_encode(c_bad_https)) == (False, "WIRE_STRING")

    c_bad_tr = _make_card(
        transports=[],
        links=[{"label": "m", "url": "magnet:?xt=urn:btih:" + ("a" * 40) + "&tr=https://t.example"}],
    )
    assert v.verify_wire_bytes(sl.jcs_encode(c_bad_tr)) == (False, "WIRE_STRING")


def test_demonstration_gap() -> None:
    """Non-Bech32 age1 recipients ('age1b1o1i1', 'age1a') and magnet: URIs with malformed
    percent-encoding ('%ZZ') MUST be refused with WIRE_STRING at Step 9b.2."""
    v = sv.Tier1Verifier(enabled_modules={"core"})

    for bad_age in ("age1b1o1i1", "age1a"):
        c_age = _make_card(transports=[{"address": bad_age, "transport": "age"}])
        res_age = v.verify_wire_bytes(sl.jcs_encode(c_age))
        assert res_age == (False, "WIRE_STRING"), (
            f"H-S1-10 CONFIRMED (age Bech32): verify_wire_bytes accepted non-Bech32 age recipient "
            f"{bad_age!r} (contains forbidden Bech32 chars / invalid checksum / non-32B key; got ok={res_age[0]})"
        )

    bad_mag = "magnet:?xt=urn:btih:" + ("a" * 40) + "&dn=foo%ZZbar"
    c_mag = _make_card(transports=[], links=[{"label": "m", "url": bad_mag}])
    res_mag = v.verify_wire_bytes(sl.jcs_encode(c_mag))
    assert res_mag == (False, "WIRE_STRING"), (
        f"H-S1-10 CONFIRMED (magnet %ZZ): verify_wire_bytes accepted magnet URI with invalid "
        f"percent-encoding {bad_mag!r} (got ok={res_mag[0]})"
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
