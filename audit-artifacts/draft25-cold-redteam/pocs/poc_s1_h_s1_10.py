#!/usr/bin/env python3
"""
PoC for H-S1-10 (Class I on Locators / `%`-escapes / `https?q`, Class II on CIDv1 varint/base32, MEDIUM):
  1. LocatorUri Denylist & Unrecognized-Scheme Bypass (Class I): `validate_locator_uri()`
     (seallink_ref.py:5529-5616) and `registry/locator-schemes.json` omit dangerous/internal
     schemes (`about:`, `chrome-extension:`, `moz-extension:`, `redis://127.0.0.1:6379/`)
     and blindly return True for ANY unrecognized scheme — allowing authority-bearing
     loopback/SSRF + fragment URIs (`redis://127.0.0.1:6379/`, `foo://127.0.0.1:8080/a#frag`),
     browser/extension URIs (`about:blank`, `chrome-extension://abcdefghijklmnop/evil.html`),
     and opaque userinfo/fragment URIs (`custom:a@b#frag`) to PASS verify_wire_bytes()
     with strict Draft 2020-12 JSON Schema validation ON!
  2. Malformed Percent-Escape Divergence (Class I): `HttpsUri`, `RelayUri`, and
     `_AUTHORITY_URI_RE` (seallink_ref.py:5230) ACCEPT `https://example.com/%ZZ`,
     `https://example.com/%`, and `wss://relay.example.com/%GG`, all of which Go's
     `net/url.Parse` rejects with `invalid URL escape`.
  3. `https://example.com?q=1` Schema-vs-Registry ABNF Contradiction (Class I):
     `registry/locator-schemes.json` explicitly specifies `https://<host>[:<port>][/<path>][?<query>]`
     (independent optional path & query), yet `schemas/common.schema.json#/$defs/HttpsUri`
     and `_AUTHORITY_URI_RE` reject `https://example.com?q=1` with `WIRE_MEMBER`.
  4. `ipfs://` CIDv1 Unbounded Varint Width & Base32 Pad-Bit Split (Class II):
     `SPEC-01 §7` L237 omits any LEB128 bit-width ceiling and base32 pad-bit rule, while
     `_decode_uvarint_minimal` (seallink_ref.py:5468-5482) enforces an undocumented 9-byte
     (63-bit) cap — rejecting a valid minimal 10-byte uint64 CIDv1 (`codec = 2^63`) that
     standard Go `binary.Uvarint` / Rust `unsigned-varint` (`u64`) decoders accept!
  5. Negative controls: `javascript:alert(1)`, `http://127.0.0.1/`, `file:///etc/passwd`,
     `https://example.com/#frag` (on HttpsUri -> WIRE_MEMBER, on LocatorUri -> WIRE_STRING),
     and valid 9-byte CIDv1 all behave as expected.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def main() -> None:
    assert sv.jsonschema_available(), "strict Draft 2020-12 jsonschema must be available"
    v_core = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True, enabled_modules={"core"})

    card_base = {
        "contact": "a@example.com",
        "display": "Alice",
        "kind": "person",
        "name": "id/alice",
        "network": "main",
        "relays": [],
        "replaces": 0,
        "role": "dev",
        "seq": 1,
        "transports": [],
        "type": "seallink-card/1",
    }

    # 1. LocatorUri denylist & unrecognized-scheme SSRF/fragment/userinfo bypasses (strict schema ON!)
    locator_bypasses = [
        "about:blank",
        "chrome-extension://abcdefghijklmnop/evil.html",
        "moz-extension://12345678-1234-1234-1234-1234567890ab/page.html",
        "redis://127.0.0.1:6379/0",
        "foo://127.0.0.1:8080/internal#frag",
        "custom:alice@127.0.0.1#frag",
    ]
    for u in locator_bypasses:
        card = dict(card_base, links=[{"label": "poc", "url": u}])
        ok, res = v_core.verify_wire_bytes(sl.jcs_encode(card))
        assert ok, f"expected LocatorUri bypass {u!r} to pass verify_wire_bytes, got {res}"

    # 2. Malformed percent-escapes accepted by HttpsUri / RelayUri (breaks Go net/url.Parse!)
    rcpt_pk = sl.xonly_pubkey(sl.deterministic_privkey("h-s1-10-rcpt"))
    for bad_https in ("https://example.com/%ZZ", "https://example.com/%"):
        man = {
            "network": "main",
            "owner": "id/svc",
            "seq": 1,
            "service": {"actions": ["mail/send"], "endpoint": bad_https, "receipt_key": rcpt_pk, "service_type": "mail"},
            "type": "seallink-manifest/1",
        }
        ok_m, res_m = v_core.verify_wire_bytes(sl.jcs_encode(man))
        assert ok_m, f"expected malformed percent-escape {bad_https!r} to pass Manifest wire validation, got {res_m}"

    card_bad_relay = dict(card_base, relays=["wss://relay.example.com/%GG"])
    assert v_core.verify_wire_bytes(sl.jcs_encode(card_bad_relay))[0]

    # 3. Registry ABNF vs HttpsUri schema contradiction on `https://example.com?q=1`
    reg_loc = json.loads((ROOT / "registry" / "locator-schemes.json").read_text(encoding="utf-8"))
    https_entry = next(e for e in reg_loc["allowed_schemes"] if e["scheme"] == "https")
    assert "[/<path-abempty>][?<query>]" in https_entry["abnf"]
    man_q = {
        "network": "main",
        "owner": "id/svc",
        "seq": 1,
        "service": {"actions": ["mail/send"], "endpoint": "https://example.com?q=1", "receipt_key": rcpt_pk, "service_type": "mail"},
        "type": "seallink-manifest/1",
    }
    assert v_core.verify_wire_bytes(sl.jcs_encode(man_q)) == (False, "WIRE_MEMBER")
    card_q = dict(card_base, links=[{"label": "q", "url": "https://example.com?q=1"}])
    assert v_core.verify_wire_bytes(sl.jcs_encode(card_q)) == (False, "WIRE_MEMBER")

    # 4. Class II: Valid minimal 10-byte uint64 CIDv1 (codec = 2^63) rejected by ref's undocumented 9-byte cap!
    raw_cid10 = b"\x01" + (b"\x80" * 9) + b"\x01" + b"\x12\x20" + (b"\xaa" * 32)
    cid10_uri = "ipfs://f" + raw_cid10.hex()
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/LocatorUri", cid10_uri) is None
    assert not sl.validate_locator_uri(cid10_uri)  # rejected by 9-byte cap at seallink_ref.py:5473!
    # Whereas 9-byte uint64 CIDv1 (codec = 2^56) passes!
    raw_cid9 = b"\x01" + (b"\x80" * 8) + b"\x01" + b"\x12\x20" + (b"\xaa" * 32)
    cid9_uri = "ipfs://f" + raw_cid9.hex()
    assert sl.validate_locator_uri(cid9_uri)
    # Non-canonical base32 trailing pad bit in CIDv1 (last 5-bit char has unused LSB=1) rejected in ref code
    raw_cid_ok = b"\x01\x55\x12\x20" + (b"\xaa" * 32)  # 36 bytes = 288 bits -> 58 base32 chars (290 bits -> 2 trailing pad bits)
    b32_canon = base64.b32encode(raw_cid_ok).decode("ascii").rstrip("=").lower()
    assert sl.validate_locator_uri("ipfs://b" + b32_canon)
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    mut_idx = alphabet.index(b32_canon[-1]) ^ 1  # flip non-zero trailing pad bit
    b32_noncanon = b32_canon[:-1] + alphabet[mut_idx]
    assert b32_noncanon != b32_canon
    assert base64.b32decode(b32_noncanon.upper() + "======") == raw_cid_ok  # permissive decoder decodes identical bytes!
    assert not sl.validate_locator_uri("ipfs://b" + b32_noncanon)  # ref rejects via re-encode check (seallink_ref.py:5496)

    # === NEGATIVE CONTROLS ===
    for bad_loc in ("javascript:alert(1)", "file://localhost/etc/passwd", "http://example.com", "https://example.com/#frag"):
        c_bad = dict(card_base, links=[{"label": "bad", "url": bad_loc}])
        assert v_core.verify_wire_bytes(sl.jcs_encode(c_bad)) == (False, "WIRE_STRING"), f"expected WIRE_STRING on {bad_loc}"
    assert v_core.verify_wire_bytes(sl.jcs_encode(dict(card_base, links=[{"label": "bad", "url": "file:///etc/passwd"}]))) == (False, "WIRE_MEMBER")
    man_frag = {
        "network": "main",
        "owner": "id/svc",
        "seq": 1,
        "service": {"actions": ["mail/send"], "endpoint": "https://example.com/#frag", "receipt_key": rcpt_pk, "service_type": "mail"},
        "type": "seallink-manifest/1",
    }
    assert v_core.verify_wire_bytes(sl.jcs_encode(man_frag)) == (False, "WIRE_MEMBER")

    print("PASS H-S1-10: LocatorUri denylist/unknown-scheme SSRF+fragment bypass, malformed % escapes, https?q ABNF clash, CIDv1 9B-vs-10B & base32 pad-bit split, and negative controls verified.")


if __name__ == "__main__":
    main()
