#!/usr/bin/env python3
"""
PoC for H-S1-09 (Class I on Part A / Class II on Part B, MEDIUM):
webauthn-fido2 I-JSON clientDataJSON `9007199254740991.5` Decimal-vs-Float64 Split
(Class I Implementation Divergence) and RFC 8949 CBOR Cross-Type Numeric Duplicates
Exceeding int64/uint64 (`-2^64`, `2^64`, `-2^64 - 4096`) + Tag-6 Depth > 16
(Class II Clean-Room Hazard).

Demonstrates against unmodified tools/seallink_ref.py and tools/seallink_verifier.py
with strict Draft 2020-12 JSON Schema validation ENABLED:
  1. Part A (Class I — Implementation Divergence): `SPEC-01 §4.1` L87 rejects "integer
     values OR integral floating-point values (e.g., 9007199254740992.0, 1e20) outside
     the I-JSON safe range [-(2^53 - 1), 2^53 - 1]". The JSON token `9007199254740991.5`
     (and `-9007199254740991.5`) is strictly NON-integral (fractional `.5`), so an exact-
     decimal clean-room parser ACCEPTS it. Yet `_parse_fido2_client_data()`
     (seallink_ref.py:1628-1640) converts to IEEE 754 float64 FIRST, rounding `9007199254740991.5`
     to `9007199254740992.0` (`v.is_integer() == True`), and REJECTS an otherwise valid
     FIDO2 envelope with `WIRE_SIGNATURE`! By contrast, `9007199254740991.4999999999999999`
     rounds to `9007199254740991.0` (`<= MAX_UINT53`) and PASSES verify_wire_bytes()!
  2. Part B (Class II — Clean-Room CBOR Hazard): Demonstrates valid RFC 8949 §4.2.1
     shortest-form CBOR map encodings that carry cross-type numeric duplicates outside
     int64/uint64 (`-2^64` MT 1 vs f32; `2^64` Tag 2 vs f32; `-2^64 - 4096` Tag 3 vs f64)
     and 16 nested Major-Type-6 tags inside a root map (depth 17 > 16). Reference
     `tools/seallink_ref.py` (lines 1297-1453) defends ALL FOUR via custom raw-byte
     parsing, whereas standard Go/Rust CBOR libraries silently misclassify int64/uint64/
     bignum/float map keys or omit Tag-6 from container depth.
  3. Negative controls: exact integral out-of-range `9007199254740992.0` is rejected;
     depth-16 CBOR tag nesting (15 nested tags inside depth-1 root map) is accepted.
"""

from __future__ import annotations

import decimal
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def _sign_fido2_with_raw_cd(payload: dict, priv: bytes, rp_id: str, cd_bytes: bytes, ext_cbor: bytes = b"") -> dict:
    digest = sl.signing_digest(payload)
    flags = 0x85 if ext_cbor else 0x05
    ad = sl.fido2_make_authenticator_data(rp_id, flags=flags, sign_count=1, extensions_cbor=ext_cbor)
    signed_msg = ad + sl.sha256(cd_bytes)
    pk = sl.p256_compressed_pubkey(priv)
    sig = sl.p256_sign_low_s(sl.sha256(signed_msg), priv)
    return {
        "payload": payload,
        "signatures": {
            "policy": {"alg": "fido2-es256", "m": 1, "pks": [pk], "rp_id": rp_id},
            "sigs": [{"authenticator_data_hex": ad.hex(), "client_data_hex": cd_bytes.hex(), "pk": pk, "sig": sig}],
        },
    }


def _exact_decimal_ijson_is_integral(tok: str) -> bool:
    d = decimal.Decimal(tok)
    return d == d.to_integral_value()


def main() -> None:
    assert sv.jsonschema_available(), "strict Draft 2020-12 jsonschema must be available"
    v_all = sv.Tier1Verifier(
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )

    fido_sk = sl.deterministic_p256_privkey("h-s1-09-fido")
    rp_id = "example.com"
    oc_payload = {
        "arguments": {"scope": "all"},
        "command": "keyholder-halt",
        "exp": 1770000300,
        "genesis": v_all.pinned_genesis,
        "iat": 1770000000,
        "level": 2,
        "network": "main",
        "nonce": "11" * 32,
        "owner": "id/alice",
        "target_executor": "id/host-a",
        "type": "seallink-owner-command/1",
    }
    chal = sl.base64url_nopad(sl.signing_digest(oc_payload))

    # 1. Part A (Class I): Non-integral 9007199254740991.5 (and -9007199254740991.5) rounds to ±2^53 in float64!
    assert not _exact_decimal_ijson_is_integral("9007199254740991.5")
    assert float("9007199254740991.5") == 9007199254740992.0
    assert float("9007199254740991.5").is_integer()

    cd_half = f'{{"challenge":"{chal}","extra":9007199254740991.5,"origin":"https://{rp_id}","type":"webauthn.get"}}'.encode()
    env_half = _sign_fido2_with_raw_cd(oc_payload, fido_sk, rp_id, cd_half)
    # Reference verifier REJECTS this strictly non-integral clientDataJSON token with WIRE_SIGNATURE!
    assert v_all.verify_wire_bytes(sl.jcs_encode(env_half)) == (False, "WIRE_SIGNATURE")

    cd_neg_half = f'{{"challenge":"{chal}","extra":-9007199254740991.5,"origin":"https://{rp_id}","type":"webauthn.get"}}'.encode()
    env_neg_half = _sign_fido2_with_raw_cd(oc_payload, fido_sk, rp_id, cd_neg_half)
    assert v_all.verify_wire_bytes(sl.jcs_encode(env_neg_half)) == (False, "WIRE_SIGNATURE")

    # Contrast: 9007199254740991.4999999999999999 rounds to 9007199254740991.0 (<= MAX_UINT53) and PASSES!
    cd_below_half = f'{{"challenge":"{chal}","extra":9007199254740991.4999999999999999,"origin":"https://{rp_id}","type":"webauthn.get"}}'.encode()
    env_below_half = _sign_fido2_with_raw_cd(oc_payload, fido_sk, rp_id, cd_below_half)
    assert v_all.verify_wire_bytes(sl.jcs_encode(env_below_half))[0], "expected .4999999999999999 to pass ref verifier"

    # Negative control for Part A: exact integral 9007199254740992.0 MUST be rejected by both!
    assert _exact_decimal_ijson_is_integral("9007199254740992.0")
    cd_exact_out = f'{{"challenge":"{chal}","extra":9007199254740992.0,"origin":"https://{rp_id}","type":"webauthn.get"}}'.encode()
    env_exact_out = _sign_fido2_with_raw_cd(oc_payload, fido_sk, rp_id, cd_exact_out)
    assert v_all.verify_wire_bytes(sl.jcs_encode(env_exact_out)) == (False, "WIRE_SIGNATURE")

    # 2. Part B (Class II): CBOR cross-type numeric duplicates beyond int64/uint64 & Tag-6 depth > 16
    cd_ok = sl.fido2_make_client_data(sl.signing_digest(oc_payload), f"https://{rp_id}")
    # Each pair is strictly ascending bytewise RFC 8949 §4.2.1 AND shortest-form individually,
    # differing ONLY by cross-type exact integer equivalence outside int64/uint64:
    cbor_attacks = [
        # {-2^64 (MT1 3b ffffffffffffffff): 1, -2^64 (f32 fa df800000): 2}
        ("neg_2_64_mt1_vs_f32", bytes.fromhex("a23bffffffffffffffff01fadf80000002")),
        # {2^64 (Tag2 c2 49 0100..00): 1, 2^64 (f32 fa 5f800000): 2}
        ("pos_2_64_tag2_vs_f32", bytes.fromhex("a2c24901000000000000000001fa5f80000002")),
        # {-2^64 - 4096 (Tag3 c3 49 0100..0fff): 1, -2^64 - 4096 (f64 fb c3f0000000000001): 2}
        ("neg_2_64_minus_4096_tag3_vs_f64", bytes.fromhex("a2c349010000000000000fff01fbc3f000000000000102")),
        # Depth 17 via 16 nested Major Type 6 tags inside depth-1 root map: {0: Tag6^16(1)}
        ("tag6_depth_17", bytes.fromhex("a100" + "c6" * 16 + "01")),
    ]
    for label, ext_cbor in cbor_attacks:
        assert not sl._is_valid_cbor_map(ext_cbor), f"ref verifier must reject {label}"
        env_cbor = _sign_fido2_with_raw_cd(oc_payload, fido_sk, rp_id, cd_ok, ext_cbor=ext_cbor)
        assert v_all.verify_wire_bytes(sl.jcs_encode(env_cbor)) == (False, "WIRE_SIGNATURE"), f"ref must reject {label}"

    # Negative control for Part B: Depth 16 (15 nested Major Type 6 tags inside depth-1 root map) MUST PASS!
    ext_depth16 = bytes.fromhex("a100" + "c6" * 15 + "01")
    assert sl._is_valid_cbor_map(ext_depth16)
    env_d16 = _sign_fido2_with_raw_cd(oc_payload, fido_sk, rp_id, cd_ok, ext_cbor=ext_depth16)
    assert v_all.verify_wire_bytes(sl.jcs_encode(env_d16))[0], "expected depth-16 CBOR tag map to pass"

    # Also verify each single key in the 3 cross-type pairs IS individually valid RFC 8949 §4.2.1!
    for single_hx in ("a13bffffffffffffffff01", "a1fadf80000002", "a1c24901000000000000000001", "a1fa5f80000002", "a1c349010000000000000fff01", "a1fbc3f000000000000102"):
        assert sl._is_valid_cbor_map(bytes.fromhex(single_hx)), f"single key {single_hx} must be valid RFC 8949"

    print("PASS H-S1-09: clientDataJSON 9007199254740991.5 float64-vs-decimal split (Class I), CBOR cross-type bignum/int64/float & Tag-6 depth clean-room contrast (Class II), and negative controls verified.")


if __name__ == "__main__":
    main()
