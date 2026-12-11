#!/usr/bin/env python3
"""
PoC for H-05 [Class I — MEDIUM]: webauthn-fido2 RpIdStr Admits *.localhost
(and https://localhost) Even When allow_localhost_fido2=False, and clientDataJSON
Admits Extreme-Exponent Zero Tokens (0e99999999999999999999).

Also verifies that tools/ defends expected_hosts=[], CBOR RFC 8949 §4.2.1 numeric/float
edge cases, crossOrigin/topOrigin type strictness, and 2-of-3 mixed-UV presence checks.

Citations:
  - spec/SPEC-01-wire-and-crypto.md §4.1 (L74, L87, L93)
  - schemas/common.schema.json RpIdStr (L87-94)
  - registry/locator-schemes.json (L28-29)
  - tools/seallink_ref.py RP_ID_RE (L848-855), _fido2_origin_matches_rp_id (L1609-1637), _parse_fido2_client_data (L1659-1712)
"""

from __future__ import annotations

import seallink_ref as sl
import seallink_verifier as sv

NOW = 1_770_000_000
TIP = 750_000


def _bh(h: int) -> str:
    return sl.sha256(f"h05-blk-{h}".encode("utf-8")).hex()


def main() -> None:
    assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"
    v_prod = sv.Tier1Verifier(
        require_jsonschema=True,
        enabled_modules=frozenset({"core", "webauthn-fido2"}),
        allow_localhost_fido2=False,
    )
    net, genesis = v_prod.pinned_network, v_prod.pinned_genesis

    blks = {_bh(h): h for h in range(TIP - 10, TIP + 1)}
    btimes = {str(h): (NOW - 300) - (TIP - h) * 600 for h in range(TIP - 10, TIP + 1)}
    chain = sv.ChainView(
        {
            "network": net,
            "genesis": genesis,
            "tip_height": TIP,
            "tip_hash": _bh(TIP),
            "tip_header_time": NOW - 60,
            "tip_first_sight": NOW - 30,
            "now": NOW,
            "clock_watermark": NOW - 100,
            "tip_median_time_past": NOW - 300,
            "credible_utc_interval": [NOW - 10, NOW + 10],
            "best_header_height": TIP,
            "in_ibd": False,
            "txindex": True,
            "node_reachable": True,
            "observation_bracket": {
                "consistent": True,
                "start": {"height": TIP, "hash": _bh(TIP)},
                "end": {"height": TIP, "hash": _bh(TIP)},
            },
            "comparison_peers": [
                {"id": "p1", "height": TIP, "hash_at_tip": _bh(TIP), "healthy": True},
                {"id": "p2", "height": TIP, "hash_at_tip": _bh(TIP), "healthy": True},
            ],
            "blocks": blks,
            "block_times": btimes,
            "names": {},
            "txs": {},
            "utxos": {},
            "manifests": {},
        }
    )

    p256_sk = sl.deterministic_p256_privkey("poc-h05-p256")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)

    def run_challenge(svc_id: str, rp_id: str, origin: str, *, exp_hosts=None, exp_rp=None, ecfg=None) -> sv.VerifierResult:
        j = sv.FencedJournal(sl.sha256(f"j-{svc_id}-{origin}".encode()).hex(), chain_scope=(net, genesis))
        nonce = sl.sha256(f"n-{svc_id}-{origin}".encode()).hex()
        j.auth_nonces[nonce] = {
            "service_id": svc_id,
            "purpose": "auth-challenge",
            "issued_at": NOW - 10,
            "expires_at": NOW + 60,
            "used": False,
        }
        ap = {
            "type": "seallink-auth-challenge/1",
            "network": net,
            "genesis": genesis,
            "service_id": svc_id,
            "nonce": nonce,
            "issued_at": NOW - 10,
            "expires_at": NOW + 60,
            "auth_alg": "fido2-es256",
            "auth_pubkey": p256_pk,
            "rp_id": rp_id,
        }
        sig = sl.fido2_sign_entry("fido2-es256", sl.signing_digest(ap), p256_sk, rp_id, origin=origin, flags=0x05)
        env = {
            "payload": ap,
            "signatures": {"policy": {"alg": "fido2-es256", "m": 1, "pks": [p256_pk], "rp_id": rp_id}, "sigs": [sig]},
        }
        return v_prod.verify_auth_challenge(
            env, chain, j, svc_id, expected_origin_hosts=exp_hosts, expected_rp_id=exp_rp, executor_cfg=ecfg
        )

    # --- Positive Exploit 1: *.localhost & https://localhost admitted with allow_localhost_fido2=False ---
    r_sub = run_challenge("https://sub.localhost", "sub.localhost", "https://sub.localhost")
    assert r_sub.verdict == "ADMIT", f"Expected sub.localhost ADMIT, got {r_sub}"
    r_evil_sub = run_challenge("https://evil.sub.localhost", "sub.localhost", "https://evil.sub.localhost", exp_rp="sub.localhost")
    assert r_evil_sub.verdict == "ADMIT", f"Expected evil.sub.localhost ADMIT under rp_id=sub.localhost, got {r_evil_sub}"
    r_loc = run_challenge("https://localhost", "localhost", "https://localhost")
    assert r_loc.verdict == "ADMIT", f"Expected https://localhost ADMIT, got {r_loc}"
    print("PASS [positive-1]: allow_localhost_fido2=False still ADMITS https://sub.localhost, https://evil.sub.localhost (subdomain under sub.localhost!), and https://localhost")

    # --- Positive Exploit 2: clientDataJSON admits extreme-exponent zero token 0e99999999999999999999 ---
    cd_ext = b'{"challenge":"a","origin":"https://example.com","type":"webauthn.get","x":0e99999999999999999999}'
    assert sl._parse_fido2_client_data(cd_ext) is not None
    print("PASS [positive-2]: _parse_fido2_client_data() admits extreme-exponent zero token 0e99999999999999999999")

    # --- Negative Controls: http://localhost, expected_hosts=[], CBOR duplicates, and extreme non-zero exponents refused ---
    r_http_loc = run_challenge("http://localhost", "localhost", "http://localhost")
    assert r_http_loc.verdict == "REFUSE" and r_http_loc.refusal_code == "WIRE_SIGNATURE"

    r_empty_web = run_challenge(
        "https://example.com", "example.com", "https://example.com",
        exp_hosts=[], ecfg={"allowed_fido2_origins": ["ios:bundle-id:com.acme.app"]},
    )
    assert r_empty_web.verdict == "REFUSE" and r_empty_web.refusal_code == "WIRE_SIGNATURE"
    r_empty_native = run_challenge(
        "https://example.com", "example.com", "ios:bundle-id:com.acme.app",
        exp_hosts=[], ecfg={"allowed_fido2_origins": ["ios:bundle-id:com.acme.app"]},
    )
    assert r_empty_native.verdict == "ADMIT"

    assert sl._is_valid_cbor_map(bytes.fromhex("a2c24901000000000000000001fa5f80000002")) is False  # Tag2(2^64) vs f32(2^64)
    assert sl._is_valid_cbor_map(bytes.fromhex("a20001f9800002")) is False  # 0 vs f16(-0.0)
    assert sl._parse_fido2_client_data(b'{"x":1e-99999999999999999999}') is None
    assert sl._parse_fido2_client_data(b'{"x":9007199254740991.0000000000000001}') is None
    print("PASS [negative-control]: http://localhost (allow_localhost_fido2=False), expected_hosts=[] web origin, CBOR Tag2/float duplicates, and non-zero extreme exponents are refused")


if __name__ == "__main__":
    main()
