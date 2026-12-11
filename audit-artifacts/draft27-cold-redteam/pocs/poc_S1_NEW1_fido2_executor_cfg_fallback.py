#!/usr/bin/env python3
"""
PoC for S1-NEW1 [Class I — MEDIUM, Brand-New Phase 2 Code-Level Finding]:
Tier1Verifier FIDO2 executor_cfg Silently Strips Forbidden Web/Script
allowed_fido2_origins (Violating SPEC-01 §4.1 L92 Fail-Closed Config Rule)
AND Falls Back From executor_cfg.expected_rp_id == "" to verifier.expected_rp_id
(Enabling Cross-Tenant RP Confusion).

Citations:
  - spec/SPEC-01-wire-and-crypto.md §4.1 (L74, L92)
  - tools/seallink_verifier.py _resolve_fido2_allowed_origins (L5683-5692) & _resolve_fido2_expected_rp_id (L5694-5706)
"""

from __future__ import annotations

import seallink_ref as sl
import seallink_verifier as sv

NOW = 1_770_000_000
TIP = 750_000


def _bh(h: int) -> str:
    return sl.sha256(f"new1-blk-{h}".encode("utf-8")).hex()


def main() -> None:
    assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"

    # Shared verifier configured with a default/admin expected_rp_id
    v_multi = sv.Tier1Verifier(
        require_jsonschema=True,
        expected_rp_id="admin.example.com",
        enabled_modules=frozenset({"core", "webauthn-fido2"}),
    )
    net, genesis = v_multi.pinned_network, v_multi.pinned_genesis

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

    p256_sk = sl.deterministic_p256_privkey("poc-new1-p256")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)
    nonce = sl.sha256(b"poc-new1-nonce").hex()
    ap = {
        "type": "seallink-auth-challenge/1",
        "network": net,
        "genesis": genesis,
        "service_id": "https://admin.example.com",
        "nonce": nonce,
        "issued_at": NOW - 10,
        "expires_at": NOW + 60,
        "auth_alg": "fido2-es256",
        "auth_pubkey": p256_pk,
        "rp_id": "admin.example.com",
    }
    sig = sl.fido2_sign_entry("fido2-es256", sl.signing_digest(ap), p256_sk, "admin.example.com", origin="https://admin.example.com", flags=0x05)
    env = {"payload": ap, "signatures": {"policy": {"alg": "fido2-es256", "m": 1, "pks": [p256_pk], "rp_id": "admin.example.com"}, "sigs": [sig]}}

    # --- Positive Exploit: executor_cfg with expected_rp_id="" AND forbidden allowed_fido2_origins=["https://evil.com"] ADMITS ---
    j_pos = sv.FencedJournal("31" * 32, chain_scope=(net, genesis))
    j_pos.auth_nonces[nonce] = {
        "service_id": "https://admin.example.com",
        "purpose": "auth-challenge",
        "issued_at": NOW - 10,
        "expires_at": NOW + 60,
        "used": False,
    }
    bad_ecfg = {"expected_rp_id": "", "allowed_fido2_origins": ["https://evil.com", "javascript:alert(1)"]}
    assert v_multi._resolve_fido2_expected_rp_id(None, bad_ecfg) == "admin.example.com"
    assert v_multi._resolve_fido2_allowed_origins(bad_ecfg) is None  # silently dropped instead of failing closed!
    r_pos = v_multi.verify_auth_challenge(env, chain, j_pos, "https://admin.example.com", executor_cfg=bad_ecfg)
    assert r_pos.verdict == "ADMIT", f"Expected ADMIT via executor_cfg fallback + silent strip, got {r_pos}"
    print("PASS [positive]: verify_auth_challenge(executor_cfg={'expected_rp_id':'', 'allowed_fido2_origins':['https://evil.com','javascript:alert(1)']}) silently stripped forbidden origins, fell back to verifier.expected_rp_id='admin.example.com', and returned ADMIT")

    # --- Negative Controls: Direct kwarg expected_rp_id="" refuses AUTH_CHALLENGE_INVALID; __init__(allowed_fido2_origins=['https://evil.com']) fails closed with ValueError ---
    j_ctrl = sv.FencedJournal("32" * 32, chain_scope=(net, genesis))
    j_ctrl.auth_nonces[nonce] = {
        "service_id": "https://admin.example.com",
        "purpose": "auth-challenge",
        "issued_at": NOW - 10,
        "expires_at": NOW + 60,
        "used": False,
    }
    r_ctrl = v_multi.verify_auth_challenge(env, chain, j_ctrl, "https://admin.example.com", expected_rp_id="")
    assert r_ctrl.verdict == "REFUSE" and r_ctrl.refusal_code == "AUTH_CHALLENGE_INVALID"

    raised = False
    try:
        sv.Tier1Verifier(allowed_fido2_origins=["https://evil.com"])
    except ValueError:
        raised = True
    assert raised is True, "Expected Tier1Verifier.__init__ to raise ValueError on forbidden web origin"
    print("PASS [negative-control]: Direct kwarg expected_rp_id='' refuses AUTH_CHALLENGE_INVALID and Tier1Verifier.__init__(allowed_fido2_origins=['https://evil.com']) fails closed with ValueError")


if __name__ == "__main__":
    main()
