#!/usr/bin/env python3
"""PoC F-08 (H1-07): Live silent apex fallback in verify_auth_challenge & verify_auth_upgrade,
allowed_origins non-fail-closed / scheme gaps, and Class II clean-room path-stripping trap.

Zero external network calls. Resolves REPO_ROOT dynamically.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path("/home/agent/seallink-spec-d24-cold-7a6ae2d2")
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def run_auth_challenge(
    service_id: str,
    origin: str,
    p256_sk: int,
    p256_pk: str,
    *,
    rp_id: str = "example.com",
    allow_http_localhost: bool = False,
) -> tuple[str, str | None]:
    v = sv.Tier1Verifier(
        expected_rp_id=rp_id,
        allow_http_localhost=allow_http_localhost,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )
    nonce = h32(f"ac:{service_id}:{origin}:{rp_id}:{allow_http_localhost}")
    j = sv.FencedJournal(h32("poc08-ac-j"), chain_scope=("main", GEN))
    j.auth_nonces[nonce] = {
        "purpose": "auth-challenge",
        "service_id": service_id,
        "issued_at": 1000,
        "expires_at": 1100,
        "used": False,
    }
    ch = sv.ChainView(
        {
            "network": "main",
            "genesis": GEN,
            "tip_height": 100,
            "tip_hash": h32("ac-th"),
            "now": 1050,
            "clock_watermark": 1000,
            "blocks": {h32("ac-th"): 100},
        }
    )
    payload = {
        "auth_alg": "fido2-es256",
        "auth_pubkey": p256_pk,
        "expires_at": 1100,
        "genesis": GEN,
        "issued_at": 1000,
        "network": "main",
        "nonce": nonce,
        "rp_id": rp_id,
        "service_id": service_id,
        "type": "seallink-auth-challenge/1",
    }
    env = sl.sign_envelope(payload, [p256_sk], alg="fido2-es256", rp_id=rp_id, origin=origin)
    res = v.verify_auth_challenge(env, ch, j, service_id)
    return (res.verdict, res.refusal_code)


def run_auth_upgrade(
    service_id: str,
    origin: str,
    p256_sk: int,
    p256_pk: str,
    *,
    rp_id: str = "example.com",
    allow_http_localhost: bool = False,
) -> tuple[str, str | None]:
    owner_sk = sl.deterministic_privkey("poc08-au-owner")
    owner_pol = {"kind": "key", "pk": sl.compressed_pubkey(owner_sk)}
    seal_sk = sl.deterministic_privkey("poc08-au-seal")
    seal_cpk = sl.compressed_pubkey(seal_sk)
    seal_pol = {"kind": "key", "pk": seal_cpk}
    seal_spk_hex = sl.compile_script_policy(seal_pol)[0].hex()
    seal_txid = h32(f"au-seal-tx:{rp_id}")
    reg_txid = h32(f"au-reg-tx:{rp_id}")
    # Valid canonical BIP-66 DER signature (r=1, s=1) + SIGHASH_ALL (0x01)
    wit_w_input = {
        "prevout_script_pubkey_hex": seal_spk_hex,
        "script_sig_hex": "",
        "witness": ["300602010102010101", seal_cpk],
    }

    auth_entry = {
        "alg": "fido2-es256",
        "key": p256_pk,
        "label": "passkey-1",
        "network": "main",
        "owner": "id/alice",
        "presence": "up",
        "rp_id": rp_id,
        "salt": h32(f"au-salt:{rp_id}"),
        "seal": {"script_policy": seal_pol, "txid": seal_txid, "vout": 0},
        "type": "seallink-auth-entry/1",
    }
    root, proofs_by_dig = sl.build_salted_set_merkle(
        [auth_entry],
        depth=sl.FIXED_SALTED_SET_PROOF_STEPS,
        mask_seed=sl.sha256(f"au-mask:{rp_id}".encode("utf-8")),
    )
    set_head = {
        "merkle_root": root,
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "set_kind": "auth",
        "type": "seallink-set-head/1",
    }
    auth_proof = {
        "entry": auth_entry,
        "head": set_head,
        "proof": proofs_by_dig[sl.signing_digest(auth_entry).hex()],
    }
    manifest = {
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "sets": {"auth": {"seq": int(set_head["seq"]), "sha256": sl.content_addr(set_head)}},
        "type": "seallink-manifest/1",
    }
    man_ca = sl.content_addr(manifest)
    nv_obj = {"m": {"h": man_ca, "s": 1}}

    bh = lambda h: h32(f"au-bh-{h}")
    nrec = sv.make_name_history(
        "id/alice",
        {"txid": reg_txid, "vout": 0},
        owner_pol,
        nv_obj,
        first_height=50,
        update_height=80,
    )
    for u in nrec["updates"]:
        u["block_hash"] = bh(u["confirmed_height"])

    ch = sv.ChainView(
        {
            "network": "main",
            "genesis": GEN,
            "tip_height": 100,
            "tip_hash": bh(100),
            "tip_header_time": 1050,
            "tip_first_sight": 1050,
            "now": 1050,
            "clock_watermark": 1000,
            "in_ibd": False,
            "txindex": True,
            "node_reachable": True,
            "best_header_height": 100,
            "comparison_peers": [{"id": "p1", "height": 100, "hash_at_tip": bh(100), "healthy": True}],
            "blocks": {bh(h): h for h in range(40, 101)},
            "names": {"id/alice": nrec},
            "txs": {
                seal_txid: {
                    "block_hash": bh(60),
                    "confirmed_height": 60,
                    "inputs": [wit_w_input],
                    "outputs": {"0": {"script_pubkey_hex": seal_spk_hex}},
                }
            },
        }
    )

    v = sv.Tier1Verifier(
        expected_rp_id=rp_id,
        allow_http_localhost=allow_http_localhost,
        require_observation_bracket=False,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )
    nonce = h32(f"au:{service_id}:{origin}:{rp_id}:{allow_http_localhost}")
    j = sv.FencedJournal(h32("poc08-au-j"), chain_scope=("main", GEN))
    j.auth_nonces[nonce] = {
        "account_id": "acct-1",
        "purpose": "auth-upgrade",
        "service_id": service_id,
        "issued_at": 1000,
        "expires_at": 1100,
        "used": False,
    }
    payload = {
        "account_id": "acct-1",
        "auth_alg": "fido2-es256",
        "auth_pubkey": p256_pk,
        "expires_at": 1100,
        "firstupdate_txid": reg_txid,
        "genesis": GEN,
        "issued_at": 1000,
        "name": "id/alice",
        "network": "main",
        "nonce": nonce,
        "rp_id": rp_id,
        "service_id": service_id,
        "type": "seallink-auth-upgrade/1",
    }
    env = sl.sign_envelope(payload, [p256_sk], alg="fido2-es256", rp_id=rp_id, origin=origin)
    res = v.verify_auth_upgrade(
        env,
        service_id,
        p256_pk,
        ch,
        j,
        {man_ca: manifest},
        expected_provisional_auth_alg="fido2-es256",
        expected_provisional_rp_id=rp_id,
        auth_proof=auth_proof,
        expected_account_id="acct-1",
    )
    return (res.verdict, res.refusal_code)


def main() -> None:
    p256_sk = sl.deterministic_p256_privkey("poc08-fido2")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)

    # =========================================================================
    # 1. Live silent apex fallback in verify_auth_challenge
    # =========================================================================
    # 1a. service_id="https://login.example.com?x=1" blocks real subdomain & ADMITS apex https://example.com
    assert run_auth_challenge(
        "https://login.example.com?x=1", "https://login.example.com", p256_sk, p256_pk
    ) == ("REFUSE", "WIRE_SIGNATURE")
    assert run_auth_challenge(
        "https://login.example.com?x=1", "https://example.com", p256_sk, p256_pk
    ) == ("ADMIT", None)

    # 1b. service_id="http://localhost:3000/v1" (allow_http_localhost=False) silently falls back to https://localhost
    assert run_auth_challenge(
        "http://localhost:3000/v1",
        "http://localhost:3000",
        p256_sk,
        p256_pk,
        rp_id="localhost",
        allow_http_localhost=False,
    ) == ("REFUSE", "WIRE_SIGNATURE")
    assert run_auth_challenge(
        "http://localhost:3000/v1",
        "https://localhost",
        p256_sk,
        p256_pk,
        rp_id="localhost",
        allow_http_localhost=False,
    ) == ("ADMIT", None)

    # Negative controls for verify_auth_challenge
    assert run_auth_challenge(
        "https://login.example.com:8443/v1", "https://example.com", p256_sk, p256_pk
    ) == ("REFUSE", "WIRE_SIGNATURE")
    assert run_auth_challenge(
        "https://login.example.com:8443/v1", "https://login.example.com:8443", p256_sk, p256_pk
    ) == ("ADMIT", None)
    assert run_auth_challenge(
        "https://example.com", "https://evil.example.com", p256_sk, p256_pk
    ) == ("REFUSE", "WIRE_SIGNATURE")
    assert run_auth_challenge(
        "https://example.com", "https://example.com:443", p256_sk, p256_pk
    ) == ("ADMIT", None)

    # =========================================================================
    # 2. Live silent apex fallback in verify_auth_upgrade (end-to-end ADMIT)
    # =========================================================================
    assert run_auth_upgrade(
        "https://login.example.com?x=1", "https://login.example.com", p256_sk, p256_pk
    ) == ("REFUSE", "WIRE_SIGNATURE")
    assert run_auth_upgrade(
        "https://login.example.com?x=1", "https://example.com", p256_sk, p256_pk
    ) == ("ADMIT", None)

    assert run_auth_upgrade(
        "http://localhost:3000/v1",
        "http://localhost:3000",
        p256_sk,
        p256_pk,
        rp_id="localhost",
        allow_http_localhost=False,
    ) == ("REFUSE", "WIRE_SIGNATURE")
    assert run_auth_upgrade(
        "http://localhost:3000/v1",
        "https://localhost",
        p256_sk,
        p256_pk,
        rp_id="localhost",
        allow_http_localhost=False,
    ) == ("ADMIT", None)

    # Negative controls for verify_auth_upgrade
    assert run_auth_upgrade(
        "https://login.example.com:8443/v1", "https://example.com", p256_sk, p256_pk
    ) == ("REFUSE", "WIRE_SIGNATURE")
    assert run_auth_upgrade(
        "https://login.example.com:8443/v1", "https://login.example.com:8443", p256_sk, p256_pk
    ) == ("ADMIT", None)

    # =========================================================================
    # 3. allowed_origins accepts dangerous schemes & silently ignores forbidden https://
    # =========================================================================
    d = sl.sha256(b"poc08-allowed-origins")
    ad = sl.fido2_make_authenticator_data("example.com", flags=0x05)
    for bad_native_origin in (
        "chrome-extension://abcdef",
        "filesystem:https://evil.com",
        "view-source:https://evil.com",
    ):
        assert sl._is_valid_native_fido2_origin(bad_native_origin) is True
        assert (
            sl._fido2_origin_matches_rp_id(
                bad_native_origin, "example.com", allowed_origins={bad_native_origin}
            )
            is True
        )
        cd = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": sl.base64url_nopad(d),
                "origin": bad_native_origin,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        sig = sl.p256_sign_low_s(sl.sha256(ad + sl.sha256(cd)), p256_sk)
        assert sl.fido2_verify_entry(
            "fido2-es256",
            d,
            p256_pk,
            sig,
            ad.hex(),
            cd.hex(),
            "example.com",
            allowed_origins={bad_native_origin},
        ) == (True, 5)

    # Tier1Verifier does not fail closed on forbidden https:// in allowed_fido2_origins
    v_mixed = sv.Tier1Verifier(
        allowed_fido2_origins={"https://evil.com", "android:ok"},
        expected_rp_id="example.com",
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )
    assert "https://evil.com" in v_mixed.allowed_fido2_origins
    # Silently ignored at match time while android:ok remains admitted
    assert (
        sl._fido2_origin_matches_rp_id(
            "https://evil.com",
            "example.com",
            allowed_origins=v_mixed.allowed_fido2_origins,
            expected_hosts={"example.com"},
        )
        is False
    )
    assert (
        sl._fido2_origin_matches_rp_id(
            "android:ok",
            "example.com",
            allowed_origins=v_mixed.allowed_fido2_origins,
            expected_hosts={"example.com"},
        )
        is True
    )

    # Negative controls: forbidden web/script schemes rejected in allowed_origins
    for forbidden_origin in (
        "https://evil.example.com",
        "HTTPS://evil.example.com",
        "http://evil.example.com",
        "javascript:alert(1)",
        "data:text/html,x",
    ):
        assert sl._is_valid_native_fido2_origin(forbidden_origin) is False
        assert (
            sl._fido2_origin_matches_rp_id(
                forbidden_origin,
                "example.com",
                allowed_origins={forbidden_origin},
                expected_hosts={"example.com"},
            )
            is False
        )

    # =========================================================================
    # 4. Class II clean-room path-stripping trap on https://login.example.com:8443/v1
    # =========================================================================
    # Python strips `/v1` in _parse_service_origin -> binds exact subdomain+port
    assert sv._parse_service_origin("https://login.example.com:8443/v1", allow_http_localhost=False) == (
        "https",
        "login.example.com",
        8443,
    )
    # Strict SPEC-01:90 web origin parser rejects paths -> None (clean-room falls back to apex example.com:443!)
    assert sl._parse_webauthn_origin_tuple("https://login.example.com:8443/v1") is None
    # Negative control: pathless origin parses identically in both
    assert sl._parse_webauthn_origin_tuple("https://login.example.com:8443") == (
        "https",
        "login.example.com",
        8443,
    )

    print("PASS: poc_08_fido2_apex_fallback")


if __name__ == "__main__":
    main()
