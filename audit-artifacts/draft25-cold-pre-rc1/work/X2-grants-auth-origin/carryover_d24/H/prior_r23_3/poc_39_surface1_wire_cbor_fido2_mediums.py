#!/usr/bin/env python3
"""PoC F-39: Consolidated Surface 1 Medium & Low findings:
  - H1-01: ClauseObject LF & dual-path envelope-vs-bare LF split
  - H1-02: Step 2b WIRE_SIZE precedence on depth-17+dup / truncated / trailing garbage
  - H1-03: Class II -0 / 1e0 / 1e9999 / 5000-digit / lone-surrogate parser traps
  - H1-05: Shared H_tag("seallink-clause/1", ...) across 5 commitment types
  - H1-08: CBOR RFC 8949 s4.2.1 vs CTAP2 sorting & numeric-duplicate Class II checks
  - H1-09: clientDataJSON I-JSON safe-int bypass (9007199254740992.0 / 1e-9999)
  - NEW-S1-03: allow_untyped=True breaks NameValue "m" & ClaimObject
  - NEW-S1-04: C1 control U+0080 bypasses FIDO2 native allowed_origins & fido2_verify_entry
  - NEW-S1-05: Uppercase DNS hostnames accepted vs registry public_dns_hostname_pattern
  - NEW-S1-06: NIP-19 TLV-1 illegal RFC 3986 chars & sftp:// dot-segment traversal
  - NEW-S1-07: Surrogate-key UnicodeEncodeError leak & _uses_webauthn_fido2 missing fields

Zero external network calls. Resolves REPO_ROOT dynamically.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path("/home/agent/seallink-spec-d24-cold-7a6ae2d2")
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def main() -> None:
    v_core = sv.Tier1Verifier()
    v_all = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)

    sk1 = sl.deterministic_privkey("poc39-sk1")
    pk1 = sl.xonly_pubkey(sk1)
    cpk1 = sl.compressed_pubkey(sk1)
    p256_sk = sl.deterministic_p256_privkey("poc39-p256")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)

    # =========================================================================
    # 1. H1-01: ClauseObject LF & dual-path envelope-vs-bare LF split
    # =========================================================================
    clause_lf = b'{"text":"Line 1\\nLine 2"}'
    assert sl.jcs_validate(clause_lf) == (False, "WIRE_STRING")
    assert v_core.verify_wire_bytes(clause_lf, allow_untyped=True) == (False, "WIRE_STRING")
    # Negative control: explicit CLAUSE_LF_PATHS accepts multiline ClauseObject
    assert sl.jcs_validate(clause_lf, allow_lf_paths=sl.CLAUSE_LF_PATHS) == (
        True,
        {"text": "Line 1\nLine 2"},
    )
    # Dual-path defense (Class II): root terms_text/role forbidden when "payload" is present
    assert v_core.verify_wire_bytes(
        b'{"payload":{"type":"seallink-grant/1"},"terms_text":"a\\nb"}'
    ) == (False, "WIRE_STRING")
    assert v_core.verify_wire_bytes(
        b'{"payload":1,"role":"a\\nb","type":"seallink-card/1"}'
    ) == (False, "WIRE_STRING")
    # Negative control: bare card with LF in "role" passes jcs_validate
    assert sl.jcs_validate(b'{"role":"a\\nb","type":"seallink-card/1"}')[0] is True

    # =========================================================================
    # 2. H1-02: Step 2b WIRE_SIZE precedence on depth-17+dup / truncated / trailing
    # =========================================================================
    d17_dup = ('{"a":1,"a":2,"b":' + "[" * 16 + "1" + "]" * 16 + "}").encode("utf-8")
    d17_trunc = ("{" + "[" * 16 + "bad").encode("utf-8")
    d17_trail = ('{"a":1}' + "[" * 17).encode("utf-8")
    d17_underflow = ('{"a":' + "}" * 18 + "[" * 18).encode("utf-8")
    assert sl.jcs_validate(d17_dup) == (False, "WIRE_SIZE")
    assert sl.jcs_validate(d17_trunc) == (False, "WIRE_SIZE")
    assert sl.jcs_validate(d17_trail) == (False, "WIRE_SIZE")
    assert sl.jcs_validate(d17_underflow) == (False, "WIRE_JSON")

    # Negative controls: depth-16 + dup -> WIRE_DUPLICATE; depth-16 valid -> True; depth-1 truncated -> WIRE_JSON
    d16_dup = ('{"a":1,"a":2,"b":' + "[" * 15 + "1" + "]" * 15 + "}").encode("utf-8")
    d16_ok = ('{"a":' + "[" * 15 + "1" + "]" * 15 + "}").encode("utf-8")
    assert sl.jcs_validate(d16_dup) == (False, "WIRE_DUPLICATE")
    assert sl.jcs_validate(d16_ok)[0] is True
    assert sl.jcs_validate(b"{bad") == (False, "WIRE_JSON")

    # =========================================================================
    # 3. H1-03: Class II parser traps (-0, 1e0, 1e9999, 5000-digit, \uD800)
    # =========================================================================
    assert sl.jcs_validate(b'{"a":-0,"b":"\\t"}') == (False, "WIRE_NUMBER")
    assert sl.jcs_validate(b'{"a":1e0,"b":"\\t"}') == (False, "WIRE_NUMBER")
    assert sl.jcs_validate(b'{"a":1e9999,"b":null}') == (False, "WIRE_VALUE")
    assert sl.jcs_validate(('{"a":' + "9" * 5000 + ',"b":null}').encode("utf-8")) == (
        False,
        "WIRE_VALUE",
    )
    assert sl.jcs_validate(b'{"\\uD800":1,"\\uD800":2}') == (False, "WIRE_DUPLICATE")
    assert sl.jcs_validate(b'{"\\uD800":1,"\\uD801":2}') == (False, "WIRE_STRING")
    assert sl.jcs_validate(b'{"a":"\\uD800","b":null}') == (False, "WIRE_VALUE")
    assert sl.jcs_validate(b'{"a":"\\uD800","b":01}') == (False, "WIRE_NUMBER")
    # Negative controls: valid integer bounds & canonical UTF-8 astral char pass (escaped pair fails WIRE_NOT_CANONICAL)
    assert sl.jcs_validate(b'{"a":0}') == (True, {"a": 0})
    assert sl.jcs_validate(b'{"a":9007199254740991}') == (True, {"a": 9007199254740991})
    assert sl.jcs_validate('{"a":"\U0001F600"}'.encode("utf-8")) == (True, {"a": "\U0001F600"})
    assert sl.jcs_validate(b'{"a":"\\uD83D\\uDE00"}') == (False, "WIRE_NOT_CANONICAL")

    # =========================================================================
    # 4. H1-05: Shared H_tag("seallink-clause/1", ...) across 5 commitment types
    # =========================================================================
    salt_a = h32("poc39-shared-salt-a")
    salt_b = h32("poc39-shared-salt-b")
    commit_objs = [
        {"text": "Clause text"},
        {"key": "name", "value": "Alice"},
        {"majority_unix": 1900000000},
        {
            "name": "id/g1",
            "owner_policy": {"kind": "key", "pk": cpk1},
            "registration": {"txid": h32("g1-reg"), "vout": 0},
        },
    ]
    for obj in commit_objs:
        c_clause = sl.clause_commit(salt_a, obj)
        # Private profile-section raw body_sha256 commitment uses identical tag & preimage
        c_raw = sl.tagged_hash(
            "seallink-clause/1", bytes.fromhex(salt_a) + sl.jcs_encode(obj)
        ).hex()
        assert c_clause == c_raw
        # Negative control: distinct fresh salt yields distinct commitment
        assert sl.clause_commit(salt_b, obj) != c_clause

    # =========================================================================
    # 5. H1-08: CBOR RFC 8949 s4.2.1 vs CTAP2 sorting & numeric-duplicate Class II
    # =========================================================================
    # CTAP2 / RFC 7049 s3.9 length-first {-1: 1, 24: 2} (0x20 before 0x1818) -> rejected!
    assert sl._is_valid_cbor_map(bytes.fromhex("a2 20 01 1818 02")) is False
    # RFC 8949 s4.2.1 bytewise {24: 2, -1: 1} (0x1818 before 0x20) -> accepted!
    assert sl._is_valid_cbor_map(bytes.fromhex("a2 1818 02 20 01")) is True

    # Class II defenses verified in Python (and positive/negative controls)
    assert sl._is_valid_cbor_map(bytes.fromhex("a2 00 01 f4 02")) is True  # {0:1, false:2} distinct
    assert sl._is_valid_cbor_map(bytes.fromhex("a2 01 01 f5 02")) is True  # {1:1, true:2} distinct
    for dup_cbor_hex in (
        "a2 00 01 f90000 02",  # {0:1, 0.0:2}
        "a2 00 01 f98000 02",  # {0:1, -0.0:2}
        "a2 f90000 01 f98000 02",  # {0.0:1, -0.0:2}
        "a2 20 01 f9bc00 02",  # {-1:1, -1.0:2}
        "a2 f97e00 01 f97e00 02",  # {NaN:1, NaN:2}
        "a2 1b0020000000000000 01 fb4340000000000000 02",  # {2^53:1, 2^53.0:2}
        "a2 c249010000000000000000 01 fa5f800000 02",  # {Tag2(2^64):1, f32(2^64):2}
        "a2 3bffffffffffffffff 01 fadf800000 02",  # {-2^64(MT1):1, f32(-2^64):2}
        "a1 00 f97e01",  # non-canonical f16 NaN
        "a1 00 c2480102030405060708",  # non-canonical 8-byte Tag 2
        "a1" + "81" * 16 + "00" + "01",  # depth 17
    ):
        assert sl._is_valid_cbor_map(bytes.fromhex(dup_cbor_hex)) is False, f"Expected False: {dup_cbor_hex}"

    # Negative controls: canonical NaN, valid 9-byte Tag 2, depth 16 pass
    assert sl._is_valid_cbor_map(bytes.fromhex("a1 00 f97e00")) is True
    assert sl._is_valid_cbor_map(bytes.fromhex("a1 00 c249010000000000000000")) is True
    assert sl._is_valid_cbor_map(bytes.fromhex("a1" + "81" * 15 + "00" + "01")) is True

    # =========================================================================
    # 6. H1-09: clientDataJSON safe-int bypass (9007199254740992.0 / 1e-9999)
    # =========================================================================
    d9 = sl.sha256(b"poc39-h09")
    ch_b64 = sl.base64url_nopad(d9)
    ad9 = sl.fido2_make_authenticator_data("example.com", flags=0x05)
    cd_base = f'"type":"webauthn.get","challenge":"{ch_b64}","origin":"https://example.com"'

    def verify_cd(cd_bytes: bytes) -> tuple[bool, int]:
        sig = sl.p256_sign_low_s(sl.sha256(ad9 + sl.sha256(cd_bytes)), p256_sk)
        return sl.fido2_verify_entry(
            "fido2-es256", d9, p256_pk, sig, ad9.hex(), cd_bytes.hex(), "example.com"
        )

    for tok in ("9007199254740992.0", "9007199254740992e0", "1e20", "1e-9999"):
        assert verify_cd(("{" + cd_base + f',"x":{tok}' + "}").encode("utf-8")) == (True, 5), (
            f"Expected clientDataJSON bypass for token {tok}"
        )

    # Negative controls: integer > 2^53-1, overflow 1e9999, escaped dup key, BOM, astral nonchar, depth 17
    for neg_cd in (
        ("{" + cd_base + ',"x":9007199254740992}').encode("utf-8"),
        ("{" + cd_base + ',"x":1e9999}').encode("utf-8"),
        ("{" + cd_base + ',"\\u006frig\\u0069n":"https://example.com"}').encode("utf-8"),
        b"\xef\xbb\xbf" + ("{" + cd_base + "}").encode("utf-8"),
        ("{" + cd_base + ',"x":"\\uD83F\\uDFFE"}').encode("utf-8"),
        ("{" + cd_base + ',"d":' + "[" * 16 + "1" + "]" * 16 + "}").encode("utf-8"),
    ):
        assert verify_cd(neg_cd) == (False, 0), f"Negative control failed for {neg_cd!r}"

    # =========================================================================
    # 7. NEW-S1-03: allow_untyped=True breaks valid NameValue "m" & ClaimObject
    # =========================================================================
    nv_m = {"m": {"h": h32("man-h"), "s": 1}}
    claim_ok = {"key": "bio", "value": "hi"}
    assert v_all.verify_wire_bytes(sl.jcs_encode(nv_m), allow_untyped=True) == (False, "WIRE_SIGNATURE")
    assert v_all.verify_wire_bytes(sl.jcs_encode(claim_ok), allow_untyped=True) == (False, "WIRE_KEY")
    # Negative controls: both objects are schema-valid & JCS-valid; benign untyped object passes
    assert sv.validate_against_schema("schemas/name-value.schema.json", nv_m) is None
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/ClaimObject", claim_ok) is None
    assert sl.jcs_validate(sl.jcs_encode(nv_m))[0] is True
    assert sl.jcs_validate(sl.jcs_encode(claim_ok))[0] is True
    assert v_all.verify_wire_bytes(b'{"custom":"ok"}', allow_untyped=True)[0] is True

    # =========================================================================
    # 8. NEW-S1-04: C1 control U+0080 in FIDO2 native origin
    # =========================================================================
    c1_origin = "android:apk\x80"
    assert sl._is_valid_native_fido2_origin(c1_origin) is True
    cd_c1 = json.dumps(
        {"type": "webauthn.get", "challenge": ch_b64, "origin": c1_origin},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    sig_c1 = sl.p256_sign_low_s(sl.sha256(ad9 + sl.sha256(cd_c1)), p256_sk)
    assert sl.fido2_verify_entry(
        "fido2-es256",
        d9,
        p256_pk,
        sig_c1,
        ad9.hex(),
        cd_c1.hex(),
        "example.com",
        allowed_origins={c1_origin},
    ) == (True, 5)
    # Negative controls: C0 control, DEL, and ASCII space are rejected
    for ctrl_origin in ("android:apk\x01", "android:apk\x7f", "android:apk x"):
        assert sl._is_valid_native_fido2_origin(ctrl_origin) is False

    # =========================================================================
    # 9. NEW-S1-05: Uppercase DNS hostnames accepted vs registry lowercase regex
    # =========================================================================
    reg_loc = json.loads((REPO_ROOT / "registry" / "locator-schemes.json").read_text(encoding="utf-8"))
    pub_dns_re = re.compile(reg_loc["ssrf_protection_rules"]["public_dns_hostname_pattern"])
    assert pub_dns_re.match("example.com") is not None
    assert pub_dns_re.match("EXAMPLE.COM") is None  # registry forbids uppercase

    # Python accepts uppercase hostnames across https, blossom, sftp, and seallink-manifest/1
    assert sl.is_public_locator_host("EXAMPLE.COM") is True
    assert sl.validate_https_uri("https://EXAMPLE.COM/") is True
    assert sl.validate_locator_uri("blossom://EXAMPLE.COM/" + "a" * 64) is True
    assert sl.validate_locator_uri("sftp://EXAMPLE.COM/path") is True
    man_upper = {
        "network": "main",
        "owner": "id/svc",
        "seq": 1,
        "service": {
            "actions": [],
            "endpoint": "https://EXAMPLE.COM/",
            "receipt_key": pk1,
            "service_type": "sso",
        },
        "type": "seallink-manifest/1",
    }
    assert v_core.verify_wire_bytes(sl.jcs_encode(man_upper))[0] is True
    # Negative control: uppercase LOCALHOST is still caught after lowercasing
    assert sl.is_public_locator_host("LOCALHOST") is False
    assert sl.validate_https_uri("https://LOCALHOST/") is False

    # =========================================================================
    # 10. NEW-S1-06: NIP-19 TLV-1 illegal RFC 3986 chars & sftp:// ".." traversal
    # =========================================================================
    bad_relay = "wss://relay.example.com/<script>"
    nprof_xss = "nostr:" + sl.bech32_encode(
        "nprofile",
        b"\x00\x20" + b"\x11" * 32 + b"\x01" + bytes([len(bad_relay)]) + bad_relay.encode("utf-8"),
    )
    assert sl.validate_locator_uri(nprof_xss) is True
    card_base = {
        "avatar": {
            "bytes": 100,
            "locators": [nprof_xss],
            "mime": "image/png",
            "sha256": h32("poc39-av"),
        },
        "contact": "a@example.com",
        "display": "Alice",
        "kind": "person",
        "name": "id/alice",
        "network": "main",
        "relays": [],
        "replaces": 0,
        "role": "user",
        "seq": 1,
        "transports": [],
        "type": "seallink-card/1",
    }
    assert v_core.verify_wire_bytes(sl.jcs_encode(card_base))[0] is True
    # Negative control: same illegal RFC 3986 relay directly in Card.relays[] fails schema
    card_direct_bad_relay = {**card_base, "relays": [bad_relay]}
    assert v_core.verify_wire_bytes(sl.jcs_encode(card_direct_bad_relay)) == (False, "WIRE_MEMBER")

    # sftp:// dot-segment traversal passes validate_locator_uri & Card.links[]
    sftp_trav = "sftp://example.com/a/../../etc/passwd"
    assert sl.validate_locator_uri(sftp_trav) is True
    card_sftp = {**card_base, "links": [{"label": "sftp", "url": sftp_trav}]}
    assert v_core.verify_wire_bytes(sl.jcs_encode(card_sftp))[0] is True
    # Negative controls: seallink:// and ipfs:// reject dot-segment traversal
    assert sl.validate_locator_uri("seallink://id/alice/..") is False
    assert sl.validate_locator_uri("ipfs://b" + "a" * 50 + "/../secret") is False

    # =========================================================================
    # 11. NEW-S1-07: Surrogate-key UnicodeEncodeError leak & _uses_webauthn_fido2
    # =========================================================================
    ok_surr_key, err_surr_key = v_core._verify_object_wire({"\ud800": 1})
    assert ok_surr_key is False
    assert err_surr_key != "WIRE_STRING", "Expected raw UnicodeEncodeError leak instead of WIRE_STRING"
    assert "surrogates not allowed" in str(err_surr_key)
    # Negative control: lone surrogate in VALUE properly returns canonical WIRE_STRING
    assert v_core._verify_object_wire({"a": "\ud800"}) == (False, "WIRE_STRING")

    # _uses_webauthn_fido2 omits authenticator_data_hex & client_data_hex (and rp_id) on core-only verifier
    assert v_core.verify_wire_bytes(
        b'{"authenticator_data_hex":"00","client_data_hex":"00"}', allow_untyped=True
    )[0] is True
    assert sv._uses_webauthn_fido2({"authenticator_data_hex": "00", "client_data_hex": "00"}) is False
    # Negative controls: recognized webauthn-fido2 fields ("alg": "fido2-es256", "presence": "up") ARE gated
    assert v_core.verify_wire_bytes(b'{"alg":"fido2-es256"}', allow_untyped=True) == (
        False,
        "ACTION_UNSUPPORTED",
    )
    assert v_core.verify_wire_bytes(b'{"presence":"up"}', allow_untyped=True) == (
        False,
        "ACTION_UNSUPPORTED",
    )

    print("PASS: poc_39_surface1_wire_cbor_fido2_mediums")


if __name__ == "__main__":
    main()
