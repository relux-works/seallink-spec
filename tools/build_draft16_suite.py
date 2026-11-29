#!/usr/bin/env python3
"""
SealLink v1.0.0-draft.16 Audit-Closure, Symmetry & Hardening Conformance Suite.

Appends executable conformance, adversarial, and boundary vectors to
`vectors/security-conformance.json`, exercising every draft.16 change:

  - Section 1 (Q1 / B-02 / B-04 / H-06): Optional `webauthn-fido2` module gating,
    strict CTAP2 authData flags (UP/AT/ED/CBOR), strict I-JSON clientDataJSON &
    origin validation, explicit `allowed_fido2_origins`, `expected_rp_id` /
    `expected_provisional_rp_id`, and bare-TLD `RpIdStr` refusal.
  - Section 2 (Q5 / Q8): `recipient.mode="name"` authenticated exclusively via
    confirmed `sets.auth` `AuthEntryProof` (incl. `ssh-ed25519` and `fido2-es256`
    `min_presence="uv"` on contract-bound grants), depth-2 `min_presence` /
    `presence` / `min_depth` monotonicity.
  - Section 3 (B-05 / B-06 / H-02 / H-03 / Q2 / Q4 / Q7f): Historical subject check
    at `item_height` (`h_cp`), honest 0x14 RBF reorg via `checkpoint_state_id`,
    retired Mode 1 `equivocation` wire refusal, Mode 2 invalid `rec_b` at
    `state_seq >= rev.state_seq`, Mode 3 absent-slot illegal genesis `state_seq`,
    Mode 3d queued-rotation window `[h_a, h_hi]`, trailing unused `predecessor_chain`,
    `max_total_0x14_steps` budget, `expected_log_id`, and `heartbeat_max_blocks`.
  - Section 4 (B-09 / H-12 / Q6): Unregistered multi-chain network fail-closed,
    `FencedJournal` cross-chain `(network, genesis)` mismatch, mainnet Tier-2 SPV
    genesis checkpoint / `minimum_chainwork` / `current_time` enforcement, Namecoin
    profile `delay_blocks <= 35000` vs schema `525600`, and `0x1b` `forward_only`.
  - Section 5 (H-01 / H-04 / H-05 / H-07 / H-08 / H-09 / H-10 / H-13 / CORE-10):
    Foreign-verifier device statement ban, `rebracket_tip` `not_after_unix` &
    `session_open` `exp <= not_after_unix`, `operator_min_depth` uniform enforcement,
    unified `verify_set_entry` across all 4 `set_kind`s + chain-anchored
    `verify_cert_entry_proof`, federation contract/executor/linkage hardening,
    `SL-IDEN-003` dormant `{"p": H}` collision & 1-of-1 hash-pin invariance,
    `seallink/cost` (`max_cost`) & `seallink/coins` (`amount`), and all H-13
    invariants (0x0c unknown-preimage 0x10 rescue, curve-key skip on opaque hashes,
    arbiter termination hardening, registrar FIRSTUPDATE isolation, duplicate
    guardian key & slot-binding, bearer `executor_ref` cut-over & `disclosed_clauses`,
    private salted `profile-section` body, `contract-ruling` `contract_obj`
    cross-check, `check_rebracket` watermark/future bound, and `auth_upgrade`
    server-issued nonce enforcement).
"""

from __future__ import annotations

import base64
import copy
import json
import struct
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft14_suite as bd14
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"seallink-d16-hex:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"d16-{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(policy: dict[str, Any]) -> str:
    return sl.compile_script_policy(policy)[0].hex()


def _issuance_digest(grant_env: dict[str, Any]) -> str:
    gp = grant_env["payload"]
    prep: dict[str, Any] = {
        "genesis": gp["genesis"],
        "grant_content_addr": sl.content_addr(grant_env),
        "grant_id": sl.object_id(gp),
        "type": "seallink-issuance/1",
    }
    if "contract_id" in gp:
        prep["contract_id"] = gp["contract_id"]
    return sl.signing_digest(prep).hex()


def _raw_fido2_env(
    payload: dict[str, Any],
    p256_sk: bytes,
    *,
    rp_id: str,
    auth_data: bytes,
    client_data_bytes: bytes,
) -> dict[str, Any]:
    """Build a valid P-256 low-S WebAuthn assertion over custom authData & clientDataJSON bytes."""
    p256_pk = sl.p256_compressed_pubkey(p256_sk)
    signed_msg = auth_data + sl.sha256(client_data_bytes)
    sig_hex = sl.p256_sign_low_s(sl.sha256(signed_msg), p256_sk)
    return {
        "payload": payload,
        "signatures": {
            "policy": {"alg": "fido2-es256", "m": 1, "pks": [p256_pk], "rp_id": rp_id},
            "sigs": [{
                "authenticator_data_hex": auth_data.hex(),
                "client_data_hex": client_data_bytes.hex(),
                "pk": p256_pk,
                "sig": sig_hex,
            }],
        },
    }


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def add_draft16_conformance_cases(add: Callable[..., None]) -> None:
    fx0 = rm._base_invocation_fixture()
    now0 = fx0["chain"]["now"]

    p256_sk = sl.deterministic_p256_privkey("d16-fido2-p256")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)
    ed_seed = sl.deterministic_ed25519_seed("d16-ssh-ed25519")
    ed_pk = sl.ed25519_pubkey(ed_seed)

    aseal_pol = {"kind": "key", "pk": _kp("aseal")["comp"]}
    aseal_tx = _h32("aseal-tx")
    dseal_pol = {"kind": "key", "pk": _kp("dseal")["comp"]}
    dseal_tx = _h32("dseal-tx")
    fx0["chain"]["txs"][aseal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(aseal_pol)}}}
    fx0["chain"]["txs"][dseal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(dseal_pol)}}}
    aseal = {"script_policy": aseal_pol, "txid": aseal_tx, "vout": 0}
    dseal = {"script_policy": dseal_pol, "txid": dseal_tx, "vout": 0}

    ah16, aps16 = rm.make_salted_auth_set(
        "id/alice",
        [
            {"alg": "fido2-es256", "key": p256_pk, "label": "yk-sso", "presence": "uv", "rp_id": "example.org", "seal": aseal},
            {"alg": "ssh-ed25519", "key": ed_pk, "label": "ssh-auth", "seal": aseal},
        ],
        salt_prefix="d16-auth",
    )
    dh16, dps16 = rm.make_salted_device_set(
        "id/alice",
        [
            {"alg": "fido2-es256", "ceiling": 2, "key": p256_pk, "label": "yk-dev", "presence": "uv", "rp_id": "seallink.local", "seal": dseal},
            {"alg": "ssh-ed25519", "ceiling": 1, "key": ed_pk, "label": "ssh-dev", "presence": "none", "seal": dseal},
        ],
        salt_prefix="d16-dev",
    )
    ch16 = copy.deepcopy(fx0["chain"])
    man16 = rm.bind_sets_manifest(
        ch16, "id/alice", fx0["_alice_owner_pol"], fx0["_alice_reg"],
        auth_head=ah16, device_head=dh16, extra_link={"grant": fx0["_keys"]["alice_gr"]["xonly"]},
    )
    man16_h = sl.content_addr(man16)

    def _aj(nonce: str, svc: str = "sso.example.org") -> dict[str, Any]:
        return {"auth_nonces": {nonce: {"expires_at": now0 + 60, "issued_at": now0, "service_id": svc, "used": False}}, "journal_id": _h32(f"j-{nonce}")}

    # ========================================================================
    # SECTION 1: Q1 / B-02 / B-04 / H-06 — webauthn-fido2 Module & Hardening
    # ========================================================================
    n_mod = _h32("d16-f2-mod")
    ac_f2_p = {
        "auth_alg": "fido2-es256", "auth_pubkey": p256_pk, "expires_at": now0 + 60,
        "genesis": GENESIS_MAIN, "issued_at": now0, "name": "id/alice", "network": "main",
        "nonce": n_mod, "rp_id": "example.org", "service_id": "sso.example.org", "type": "seallink-auth-challenge/1",
    }
    ac_f2_ok = sl.sign_envelope(ac_f2_p, [p256_sk], alg="fido2-es256", rp_id="example.org", origin="https://sso.example.org", fido2_flags=0x05)
    # 1.1 Core-only verifier refuses FIDO2 with ACTION_UNSUPPORTED (0 journal writes)
    add(
        "d16-q1-fido2-disabled-auth-challenge-action-unsupported",
        ["SL-WIRE-012", "SL-IDEN-010"],
        "auth_challenge",
        {"auth_proof": aps16[0], "chain": ch16, "challenge": ac_f2_ok, "enabled_modules": ["core"], "journal": _aj(n_mod), "manifests": {man16_h: man16}, "service_id": "sso.example.org"},
        "REFUSE",
        "ACTION_UNSUPPORTED",
        "draft.16 (Q1): Core-only verifier without 'webauthn-fido2' MUST refuse FIDO2 AuthChallenge with ACTION_UNSUPPORTED.",
        module="core",
    )
    au_f2_p = {
        "account_id": "acct-d16-1", "auth_alg": "fido2-es256", "auth_pubkey": p256_pk,
        "expires_at": now0 + 60, "firstupdate_txid": fx0["_alice_reg"]["txid"],
        "genesis": GENESIS_MAIN, "issued_at": now0, "name": "id/alice", "network": "main",
        "nonce": _h32("d16-f2-au"), "rp_id": "example.org", "service_id": "sso.example.org", "type": "seallink-auth-upgrade/1",
    }
    au_f2_ok = sl.sign_envelope(au_f2_p, [p256_sk], alg="fido2-es256", rp_id="example.org", origin="https://sso.example.org", fido2_flags=0x05)
    add(
        "d16-q1-fido2-disabled-auth-upgrade-action-unsupported",
        ["SL-WIRE-012", "SL-IDEN-010"],
        "auth_upgrade",
        {"auth_proof": aps16[0], "chain": ch16, "enabled_modules": ["core"], "expected_provisional_auth_alg": "fido2-es256", "expected_provisional_auth_pubkey": p256_pk, "expected_service_id": "sso.example.org", "journal": _aj(au_f2_p["nonce"]), "manifests": {man16_h: man16}, "upgrade": au_f2_ok},
        "REFUSE",
        "ACTION_UNSUPPORTED",
        "draft.16 (Q1): Core-only verifier without 'webauthn-fido2' MUST refuse FIDO2 AuthUpgrade with ACTION_UNSUPPORTED.",
        module="core",
    )

    # 1.2 Strict CTAP2 authData flags (UP=0, AT=1, ED=0 trailing, ED=1 valid CBOR map vs non-map/invalid CBOR)
    ch_b64 = _b64u(sl.signing_digest(ac_f2_p))
    cd_ok = json.dumps({"challenge": ch_b64, "origin": "https://sso.example.org", "type": "webauthn.get"}, separators=(",", ":")).encode("utf-8")
    rph = sl.sha256(b"example.org")
    # Valid ED=1 with minimal CBOR map {1: true} = 0xa1 0x01 0xf5
    ad_ed_ok = rph + bytes([0x85]) + struct.pack(">I", 1) + bytes.fromhex("a101f5")
    add(
        "d16-b02-fido2-ed1-valid-cbor-map-admit",
        ["SL-WIRE-012"],
        "auth_challenge",
        {"auth_proof": aps16[0], "chain": ch16, "challenge": _raw_fido2_env(ac_f2_p, p256_sk, rp_id="example.org", auth_data=ad_ed_ok, client_data_bytes=cd_ok), "journal": _aj(n_mod), "manifests": {man16_h: man16}, "service_id": "sso.example.org"},
        "ADMIT",
        None,
        "draft.16 (B-02): FIDO2 authData with ED=1 (0x85) and exact canonical CBOR map extensions admits.",
        module="webauthn-fido2",
    )
    for lbl_ad, ad_bad, note_ad in [
        ("at1-refuse", rph + bytes([0x45]) + struct.pack(">I", 1), "AT=1 flag MUST be refused in assertion authData."),
        ("ed0-trailing-refuse", rph + bytes([0x05]) + struct.pack(">I", 1) + b"\x00", "ED=0 with trailing bytes MUST refuse WIRE_SIGNATURE."),
        ("ed1-nonmap-cbor-refuse", rph + bytes([0x85]) + struct.pack(">I", 1) + bytes.fromhex("8101"), "ED=1 whose CBOR value is an array (not map) MUST refuse WIRE_SIGNATURE."),
        ("ed1-trailing-garbage-refuse", rph + bytes([0x85]) + struct.pack(">I", 1) + bytes.fromhex("a101f5ff"), "ED=1 with trailing bytes after CBOR map MUST refuse WIRE_SIGNATURE."),
    ]:
        add(
            f"d16-b02-fido2-authdata-{lbl_ad}",
            ["SL-WIRE-012"],
            "auth_challenge",
            {"auth_proof": aps16[0], "chain": ch16, "challenge": _raw_fido2_env(ac_f2_p, p256_sk, rp_id="example.org", auth_data=ad_bad, client_data_bytes=cd_ok), "journal": _aj(n_mod), "manifests": {man16_h: man16}, "service_id": "sso.example.org"},
            "REFUSE",
            "WIRE_SIGNATURE",
            f"draft.16 (B-02): {note_ad}",
            module="webauthn-fido2",
        )

    # 1.3 Strict I-JSON clientDataJSON & origin hardening (crossOrigin, topOrigin, duplicate keys, BOM, origin bypasses, allowed_fido2_origins)
    ad_std = rph + bytes([0x05]) + struct.pack(">I", 1)
    for lbl_cd, cd_bad, note_cd in [
        ("crossorigin-true", json.dumps({"challenge": ch_b64, "crossOrigin": True, "origin": "https://sso.example.org", "type": "webauthn.get"}).encode("utf-8"), "crossOrigin=true MUST refuse WIRE_SIGNATURE."),
        ("toporigin-present", json.dumps({"challenge": ch_b64, "origin": "https://sso.example.org", "topOrigin": "https://evil.org", "type": "webauthn.get"}).encode("utf-8"), "topOrigin present MUST refuse WIRE_SIGNATURE."),
        ("dup-key", ('{"type":"webauthn.get","challenge":"' + ch_b64 + '","challenge":"' + ch_b64 + '","origin":"https://sso.example.org"}').encode("utf-8"), "Duplicate key in clientDataJSON MUST refuse WIRE_SIGNATURE."),
        ("utf8-bom", b"\xef\xbb\xbf" + cd_ok, "UTF-8 BOM in clientDataJSON MUST refuse WIRE_SIGNATURE."),
        ("origin-http", json.dumps({"challenge": ch_b64, "origin": "http://sso.example.org", "type": "webauthn.get"}).encode("utf-8"), "Non-https origin MUST refuse WIRE_SIGNATURE."),
        ("origin-userinfo", json.dumps({"challenge": ch_b64, "origin": "https://evil.org@sso.example.org", "type": "webauthn.get"}).encode("utf-8"), "Userinfo '@' in origin MUST refuse WIRE_SIGNATURE."),
        ("origin-path", json.dumps({"challenge": ch_b64, "origin": "https://sso.example.org/p", "type": "webauthn.get"}).encode("utf-8"), "Path in origin MUST refuse WIRE_SIGNATURE."),
        ("origin-query", json.dumps({"challenge": ch_b64, "origin": "https://sso.example.org?a=1", "type": "webauthn.get"}).encode("utf-8"), "Query in origin MUST refuse WIRE_SIGNATURE."),
        ("origin-backslash", json.dumps({"challenge": ch_b64, "origin": "https://evil.org\\sso.example.org", "type": "webauthn.get"}).encode("utf-8"), "Backslash in origin MUST refuse WIRE_SIGNATURE."),
    ]:
        add(
            f"d16-b02-fido2-clientdata-{lbl_cd}-refuse",
            ["SL-WIRE-012"],
            "auth_challenge",
            {"auth_proof": aps16[0], "chain": ch16, "challenge": _raw_fido2_env(ac_f2_p, p256_sk, rp_id="example.org", auth_data=ad_std, client_data_bytes=cd_bad), "journal": _aj(n_mod), "manifests": {man16_h: man16}, "service_id": "sso.example.org"},
            "REFUSE",
            "WIRE_SIGNATURE",
            f"draft.16 (B-02): {note_cd}",
            module="webauthn-fido2",
        )
    # allowed_fido2_origins native allowlist + expected_rp_id / expected_provisional_rp_id + bare-TLD RpIdStr
    cd_native = json.dumps({"challenge": ch_b64, "origin": "android:apk-key-hash:d16-native-app", "type": "webauthn.get"}, separators=(",", ":")).encode("utf-8")
    ac_f2_native = _raw_fido2_env(ac_f2_p, p256_sk, rp_id="example.org", auth_data=ad_std, client_data_bytes=cd_native)
    add(
        "d16-b02-fido2-native-origin-without-allowlist-refuse",
        ["SL-WIRE-012"],
        "auth_challenge",
        {"auth_proof": aps16[0], "chain": ch16, "challenge": ac_f2_native, "journal": _aj(n_mod), "manifests": {man16_h: man16}, "service_id": "sso.example.org"},
        "REFUSE",
        "WIRE_SIGNATURE",
        "draft.16 (B-02): Non-HTTPS native origin without explicit allowed_fido2_origins MUST refuse WIRE_SIGNATURE.",
        module="webauthn-fido2",
    )
    add(
        "d16-b02-fido2-native-origin-with-allowlist-admit",
        ["SL-WIRE-012"],
        "auth_challenge",
        {"allowed_fido2_origins": ["android:apk-key-hash:d16-native-app"], "auth_proof": aps16[0], "chain": ch16, "challenge": ac_f2_native, "journal": _aj(n_mod), "manifests": {man16_h: man16}, "service_id": "sso.example.org"},
        "ADMIT",
        None,
        "draft.16 (B-02): Non-HTTPS native origin explicitly listed in allowed_fido2_origins admits.",
        module="webauthn-fido2",
    )
    add(
        "d16-b04-fido2-expected-rp-id-mismatch-refuse",
        ["SL-IDEN-010"],
        "auth_challenge",
        {"auth_proof": aps16[0], "chain": ch16, "challenge": ac_f2_ok, "expected_rp_id": "sso.example.org", "journal": _aj(n_mod), "manifests": {man16_h: man16}, "service_id": "sso.example.org"},
        "REFUSE",
        "AUTH_CHALLENGE_INVALID",
        "draft.16 (B-04): AuthChallenge rp_id != expected_rp_id MUST refuse AUTH_CHALLENGE_INVALID.",
        module="webauthn-fido2",
    )
    add(
        "d16-b04-fido2-expected-provisional-rp-id-mismatch-refuse",
        ["SL-IDEN-010"],
        "auth_upgrade",
        {"auth_proof": aps16[0], "chain": ch16, "expected_provisional_auth_alg": "fido2-es256", "expected_provisional_auth_pubkey": p256_pk, "expected_provisional_rp_id": "sso.example.org", "expected_service_id": "sso.example.org", "journal": _aj(au_f2_p["nonce"]), "manifests": {man16_h: man16}, "upgrade": au_f2_ok},
        "REFUSE",
        "AUTH_KEY_UNPINNED",
        "draft.16 (B-04): AuthUpgrade rp_id != expected_provisional_rp_id MUST refuse AUTH_KEY_UNPINNED.",
        module="webauthn-fido2",
    )
    add(
        "d16-b02-rpid-bare-tld-refuse",
        ["SL-WIRE-010"],
        "raw_wire",
        {"object": {**aps16[0]["entry"], "rp_id": "com"}},
        "REFUSE",
        "WIRE_MEMBER",
        "draft.16 (B-02): Bare-TLD RpIdStr ('com', lacking a dot) MUST refuse WIRE_MEMBER at Step 8 schema check.",
    )

    # ========================================================================
    # SECTION 2: Q5 / Q8 — recipient.mode="name" via sets.auth & min_presence
    # ========================================================================
    # 2.1 Contract-bound grant with recipient.mode="name", min_presence="uv" authenticated via sets.auth (fido2-es256)
    fx_q5 = rm._contract_fx()
    rec_own_q5 = fx0["_alice_owner_pol"]
    rec_reg_q5 = fx0["_alice_reg"]
    # Give id/alice-acct-agent a fido2-es256 (uv) AND ssh-ed25519 sets.auth entry!
    ag_q5_tx = _h32("d16-q5-ag-aseal")
    ag_q5_spol = {"kind": "key", "pk": _kp("d16-q5-ag-s")["comp"]}
    fx_q5["chain"]["txs"][ag_q5_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(ag_q5_spol)}}}
    ag_q5_seal = {"script_policy": ag_q5_spol, "txid": ag_q5_tx, "vout": 0}
    ag_ah, ag_aps = rm.make_salted_auth_set(
        "id/alice-acct-agent",
        [
            {"alg": "fido2-es256", "key": p256_pk, "label": "ag-yk", "presence": "uv", "rp_id": "seallink.local", "seal": ag_q5_seal},
            {"alg": "ssh-ed25519", "key": ed_pk, "label": "ag-ssh", "seal": ag_q5_seal},
        ],
        salt_prefix="d16-q5-ag",
    )
    ag_reg_q5 = fx_q5["chain"]["names"]["id/alice-acct-agent"]["registration"]
    ag_pol_q5 = fx_q5["chain"]["names"]["id/alice-acct-agent"]["updates"][-1]["owner_policy"]
    ag_man_q5 = rm.bind_sets_manifest(
        fx_q5["chain"], "id/alice-acct-agent", ag_pol_q5, ag_reg_q5,
        auth_head=ag_ah, extra_link={"grant": fx_q5["_keys"]["agent_req"]["xonly"]},
    )
    c_q5 = copy.deepcopy(fx_q5["bundle"]["contract"])
    c_q5["parties"][1]["name_pin"] = {"name": "id/alice-acct-agent", "owner_policy": ag_pol_q5, "registration": ag_reg_q5}
    cid_q5 = sl.object_id(c_q5)
    fx_q5["bundle"]["contract"] = c_q5
    fx_q5["bundle"]["contract_assents"] = [
        sl.sign_envelope(
            {**a["payload"], "target_id": cid_q5, **({"party_name": "id/alice-acct-agent"} if a["payload"]["party_id"] == "worker-1" else {})},
            [fx_q5["_keys"]["alice_gr"]["sk"] if a["payload"]["party_id"] == "client-1" else fx_q5["_keys"]["agent_req"]["sk"]],
        )
        for a in fx_q5["bundle"]["contract_assents"]
    ]
    gp_q5 = copy.deepcopy(fx_q5["bundle"]["grants"][0]["payload"])
    gp_q5["contract_id"] = cid_q5
    gp_q5["recipient"] = {
        "min_presence": "uv",
        "mode": "name",
        "name": "id/alice-acct-agent",
        "owner_policy": ag_pol_q5,
        "registration": ag_reg_q5,
    }
    g_q5 = sl.sign_envelope(gp_q5, [fx_q5["_keys"]["alice_gr"]["sk"]])
    gid_q5 = sl.object_id(gp_q5)
    fx_q5["chain"]["txs"][fx_q5["invocation"]["payload"]["proof_path"][0]["issuance_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_q5)).hex()
    fx_q5["bundle"]["grants"] = [g_q5]
    fx_q5["bundle"]["recipient_manifest"] = ag_man_q5
    fx_q5["bundle"]["recipient_auth_proof"] = ag_aps[0]
    inv_q5_p = copy.deepcopy(fx_q5["invocation"]["payload"])
    inv_q5_p["proof_path"][0]["grant_id"] = gid_q5
    fx_q5["invocation"] = sl.sign_envelope(inv_q5_p, [p256_sk], alg="fido2-es256", rp_id="seallink.local", fido2_flags=0x05)
    add(
        "d16-q5-contract-bound-name-recipient-fido2-uv-admit",
        ["SL-GRNT-001", "SL-IDEN-010"],
        "invocation",
        fx_q5,
        "ADMIT",
        None,
        "draft.16 (Q5/Q8): Contract-bound grant with recipient.mode='name', min_presence='uv' authenticated via sets.auth fido2-es256 admits.",
        module="webauthn-fido2",
    )
    # Missing recipient_auth_proof -> WIRE_SIGNATURE
    fx_q5_nopf = copy.deepcopy(fx_q5)
    fx_q5_nopf["bundle"].pop("recipient_auth_proof", None)
    add(
        "d16-q5-name-recipient-missing-auth-proof-refuse",
        ["SL-GRNT-001"],
        "invocation",
        fx_q5_nopf,
        "REFUSE",
        "WIRE_SIGNATURE",
        "draft.16 (Q5): recipient.mode='name' omitting bundle.recipient_auth_proof MUST refuse WIRE_SIGNATURE.",
        module="webauthn-fido2",
    )
    # Unmet min_presence='uv' using ssh-ed25519 (declared < uv) -> WIRE_SIGNATURE
    fx_q5_ssh_low = copy.deepcopy(fx_q5)
    fx_q5_ssh_low["bundle"]["recipient_auth_proof"] = ag_aps[1]
    fx_q5_ssh_low["invocation"] = sl.sign_envelope(inv_q5_p, [ed_seed], alg="ssh-ed25519")
    add(
        "d16-q5-name-recipient-min-presence-uv-unmet-by-ssh-refuse",
        ["SL-GRNT-001", "SL-WIRE-012"],
        "invocation",
        fx_q5_ssh_low,
        "REFUSE",
        "WIRE_SIGNATURE",
        "draft.16 (Q5/Q8): recipient.mode='name' with min_presence='uv' MUST refuse ssh-ed25519 (presence='none') with WIRE_SIGNATURE.",
        module="webauthn-fido2",
    )
    add(
        "d16-q1-core-only-refuses-grant-min-presence-uv-action-unsupported",
        ["SL-GRNT-001", "SL-WIRE-012"],
        "invocation",
        {**fx_q5_ssh_low, "enabled_modules": ["core"]},
        "REFUSE",
        "ACTION_UNSUPPORTED",
        "draft.16 (Q1): Core-only verifier without 'webauthn-fido2' MUST refuse grant carrying min_presence='uv' with ACTION_UNSUPPORTED.",
        module="core",
    )
    # Spent sets.auth seal -> SEAL_SPENT
    fx_q5_spent = copy.deepcopy(fx_q5)
    fx_q5_spent["chain"]["txs"][ag_q5_tx]["outputs"]["0"]["spent_by_txid"] = _h32("d16-q5-ag-spend")
    fx_q5_spent["chain"]["txs"][_h32("d16-q5-ag-spend")] = {"confirmed_height": 750000, "inputs": [sv.make_segwit_input(ag_q5_tx, 0)]}
    add(
        "d16-q5-name-recipient-spent-auth-seal-refuse",
        ["SL-GRNT-001", "SL-LDGR-011"],
        "invocation",
        fx_q5_spent,
        "REFUSE",
        "SEAL_SPENT",
        "draft.16 (Q5): recipient.mode='name' whose sets.auth entry revocation seal is spent MUST refuse SEAL_SPENT.",
        module="webauthn-fido2",
    )

    # 2.2 Depth-2 exact_name min_presence monotonicity & leaf.min_depth < root.min_depth -> GRANT_CHILD_WIDER
    def _d2_mono_fx(*, parent_mp: str | None = None, child_mp: str | None = None, parent_md: int = 1, child_md: int = 1) -> dict[str, Any]:
        fx_m = rm._delegation_fx()
        pp = copy.deepcopy(fx_m["bundle"]["grants"][0]["payload"])
        pp["min_depth"] = parent_md
        if parent_mp is not None:
            pp["delegate"]["groups"][0]["template"]["recipient_rule"] = {
                "min_presence": parent_mp,
                "mode": "exact_name",
                "name": "id/alice-acct-agent",
                "owner_policy": fx_m["chain"]["names"]["id/alice-acct-agent"]["updates"][-1]["owner_policy"],
                "registration": fx_m["chain"]["names"]["id/alice-acct-agent"]["registration"],
            }
        p_e = sl.sign_envelope(pp, [fx_m["_keys"]["alice_gr"]["sk"]])
        pid = sl.object_id(pp)
        fx_m["chain"]["txs"][fx_m["invocation"]["payload"]["proof_path"][0]["issuance_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(p_e)).hex()
        cp = copy.deepcopy(fx_m["bundle"]["grants"][1]["payload"])
        cp["parent"]["grant_id"] = pid
        cp["min_depth"] = child_md
        if child_mp is not None:
            cp["recipient"] = {
                "min_presence": child_mp,
                "mode": "name",
                "name": "id/alice-acct-agent",
                "owner_policy": fx_m["chain"]["names"]["id/alice-acct-agent"]["updates"][-1]["owner_policy"],
                "registration": fx_m["chain"]["names"]["id/alice-acct-agent"]["registration"],
            }
        c_e = sl.sign_envelope(cp, [fx_m["_del_k"]["sk"]])
        cid = sl.object_id(cp)
        fx_m["chain"]["txs"][fx_m["invocation"]["payload"]["proof_path"][1]["issuance_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(c_e)).hex()
        fx_m["bundle"]["grants"] = [p_e, c_e]
        ip = copy.deepcopy(fx_m["invocation"]["payload"])
        ip["proof_path"][0]["grant_id"] = pid
        ip["proof_path"][1]["grant_id"] = cid
        fx_m["invocation"] = sl.sign_envelope(ip, [fx_m["_keys"]["agent_req"]["sk"]])
        return fx_m

    add(
        "d16-q8-child-min-presence-wider-than-parent-refuse",
        ["SL-GRNT-010"],
        "invocation",
        _d2_mono_fx(parent_mp="uv", child_mp="up"),
        "REFUSE",
        "GRANT_CHILD_WIDER",
        "draft.16 (Q8): Child grant relaxing parent recipient_rule.min_presence ('uv' -> 'up') MUST refuse GRANT_CHILD_WIDER.",
        module="webauthn-fido2",
    )
    add(
        "d16-q8-child-min-depth-lower-than-parent-refuse",
        ["SL-GRNT-010"],
        "invocation",
        _d2_mono_fx(parent_md=6, child_md=3),
        "REFUSE",
        "GRANT_CHILD_WIDER",
        "draft.16 (Q8): Child grant with min_depth (3) < parent min_depth (6) MUST refuse GRANT_CHILD_WIDER.",
    )

    # ========================================================================
    # SECTION 3: B-05 / B-06 / H-02 / H-03 / Q2 / Q4 / Q7f — 0x14 Log Hardening
    # ========================================================================
    eco_c = bd11._build_log_ecosystem("d16-cred-hist", role="cred", with_4_checkpoints=True)
    # 3.1 B-05: log_tracked verify_credential where subject name expired AFTER h_cp (749200) -> ADMIT!
    ch_subj_exp = copy.deepcopy(eco_c["chain_at_cp2"])
    sub_own_k = _kp("d16-b05-sub-own")
    sub_pol = {"kind": "key", "pk": sub_own_k["comp"]}
    sub_reg = {"txid": _h32("d16-b05-sub-reg"), "vout": 0}
    # Subject registered at 740000 -> live at h_cp=749200 (< 740000+36000=776000), expired at tip=780000 (>= 776000)!
    ch_subj_exp["names"]["id/grad-alice"] = sv.make_name_history(
        "id/grad-alice", sub_reg, sub_pol, {"link": {"grant": _kp("d16-b05-sub-gr")["xonly"]}},
        first_height=739900, update_height=740000,
    )
    # Keep issuer live at tip=780000 by renewing issuer update at 775000!
    iss_u_old = ch_subj_exp["names"][eco_c["iss_name"]]["updates"][-1]
    ch_subj_exp["names"][eco_c["iss_name"]]["updates"].append({
        "block_time": 1795219800, "confirmed_height": 775000, "op": "NAME_UPDATE",
        "output_script_hex": iss_u_old["output_script_hex"], "owner_policy": eco_c["iss_pol"],
        "prev_input": {"sighash_bytes": [1], "txid": iss_u_old["txid"], "vout": 0, "witness_policy": eco_c["iss_pol"]},
        "txid": _h32("d16-b05-iss-ren"), "vout": 0,
    })
    rm.sync_chain_tip(ch_subj_exp, height=780000)
    # Mint a log_tracked credential with subject.mode="name" pointing to id/grad-alice!
    cr_b05_p = {
        **eco_c["item_env"]["payload"],
        "subject": {"mode": "name", "name_pin": {"name": "id/grad-alice", "owner_policy": sub_pol, "registration": sub_reg}},
    }
    cr_b05_env = sl.sign_envelope(cr_b05_p, [eco_c["iss_role"]["sk"]])
    cr_b05_id = sl.object_id(cr_b05_p)
    e_b05 = sl.log_entry_digest(0x01, sl.content_addr(cr_b05_env))
    b_b05_r, b_b05_pfs = sl.build_log_batch_root([e_b05])
    cp1_b05_p = {**eco_c["cp1_env"]["payload"], "batch_root": b_b05_r}
    cp1_b05_env = sl.sign_envelope(cp1_b05_p, [eco_c["iss_role"]["sk"]])
    cp1_b05_oid = sl.object_id(cp1_b05_p)
    lv1_b05 = [sl.ckpt_leaf(1, cp1_b05_oid)]
    cp2_b05_p = {**eco_c["cp2_env"]["payload"], "checkpoints_root": sl.rfc9162_mth(lv1_b05).hex(), "prev_checkpoint_id": cp1_b05_oid}
    cp2_b05_env = sl.sign_envelope(cp2_b05_p, [eco_c["iss_role"]["sk"]])
    ch_subj_exp["txs"][eco_c["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_b05_env)).hex()
    ch_subj_exp["txs"][eco_c["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_b05_env)).hex()
    add(
        "d16-b05-log-tracked-cred-historical-subject-expired-after-hcp-admit",
        ["SL-CONT-008", "SL-CONT-012"],
        "credential",
        {
            "chain": ch_subj_exp,
            "credential": cr_b05_env,
            "log_ctx": {
                "batch_proof": b_b05_pfs[e_b05],
                "checkpoint": cp1_b05_env,
                "checkpoint_txid": eco_c["cp1_tx"],
                "checkpoints_proof": sl.rfc9162_inclusion_proof(lv1_b05, 0),
                "head_checkpoint": cp2_b05_env,
                "head_checkpoint_txid": eco_c["cp2_tx"],
                "smt_proof": sl.smt_prove({}, f"cred:{cr_b05_id}|*"),
            },
        },
        "ADMIT",
        None,
        "draft.16 (B-05): log_tracked credential checks subject name at historical h_cp (item_height), admitting even after subject expires at tip.",
    )

    # 3.2 H-02: Honest RBF reorg (different prev_log_outpoint & cp_txid, SAME checkpoint_state_id) -> ADMIT without LOG_COMPROMISED!
    eco_rbf = bd11._build_log_ecosystem("d16-rbf", role="notary", with_4_checkpoints=False)
    cp1_rbf_tx = _h32("d16-rbf-cp1-new")
    cp2_rbf_tx = _h32("d16-rbf-cp2-new")
    blk_rbf_new = _h32("d16-rbf-blk-new")
    cp2_rbf_p = {**eco_rbf["cp2_env"]["payload"], "prev_log_outpoint": {"txid": cp1_rbf_tx, "vout": 1}}
    cp2_rbf_env = sl.sign_envelope(cp2_rbf_p, [eco_rbf["iss_role"]["sk"]])
    assert sl.checkpoint_state_id(cp2_rbf_p) == sl.checkpoint_state_id(eco_rbf["cp2_env"]["payload"])
    assert sl.object_id(cp2_rbf_p) != sl.object_id(eco_rbf["cp2_env"]["payload"])
    ch_rbf = copy.deepcopy(eco_rbf["chain_at_cp2"])
    ch_rbf["txs"].pop(eco_rbf["cp1_tx"])
    ch_rbf["txs"].pop(eco_rbf["cp2_tx"])
    ch_rbf["txs"][eco_rbf["gen_op"]["txid"]]["outputs"]["0"]["spent_by_txid"] = cp1_rbf_tx
    ch_rbf["txs"][cp1_rbf_tx] = {
        "block_hash": _h32("d16-rbf-blk1-new"), "confirmed_height": 749201,
        "inputs": [sv.make_segwit_input(eco_rbf["gen_op"]["txid"], 0)],
        "opreturn_hex": sl.encode_opreturn(0x14, eco_rbf["cp1_ca"]).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco_rbf["seal_pol"]), "spent_by_txid": cp2_rbf_tx}},
    }
    ch_rbf["txs"][cp2_rbf_tx] = {
        "block_hash": blk_rbf_new, "confirmed_height": 749991,
        "inputs": [sv.make_segwit_input(cp1_rbf_tx, 1)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_rbf_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco_rbf["seal_pol"])}},
    }
    ch_rbf["blocks"] = {blk_rbf_new: 749991}
    j_rbf = {
        "journal_id": _h32("d16-rbf-j"),
        "initial_entries": [{
            "body": {
                "block_hash": eco_rbf["chain"]["txs"][eco_rbf["cp2_tx"]]["block_hash"],
                "checkpoint_id": eco_rbf["cp2_ca"],
                "checkpoint_object_id": eco_rbf["cp2_oid"],
                "checkpoint_state_id": sl.checkpoint_state_id(eco_rbf["cp2_env"]["payload"]),
                "checkpoint_txid": eco_rbf["cp2_tx"],
                "checkpoints_root": eco_rbf["cp2_env"]["payload"]["checkpoints_root"],
                "confirmed_height": 749990, "denials_root": sl.SMT_EMPTY_ROOT,
                "issuer_name": eco_rbf["iss_name"], "issuer_registration": eco_rbf["iss_reg"],
                "log_id": eco_rbf["log_id"], "max_seq": 2,
                "next_log_outpoint": {"txid": eco_rbf["cp2_tx"], "vout": 1},
                "next_log_policy": eco_rbf["seal_pol"],
                "role": "notary", "terminal": False,
            },
            "kind": "log-head",
        }],
    }
    add(
        "d16-h02-honest-rbf-same-checkpoint-state-id-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": ch_rbf, "checkpoint": cp2_rbf_env, "checkpoint_txid": cp2_rbf_tx, "journal": j_rbf},
        "ADMIT",
        None,
        "draft.16 (H-02): Honest RBF fee-bump replacing prev_log_outpoint with identical checkpoint_state_id admits without LOG_COMPROMISED.",
    )

    # 3.3 Q2: Retired Mode 1 'equivocation' fails closed at wire schema (WIRE_MEMBER)
    add(
        "d16-q2-retired-mode1-equivocation-wire-member",
        ["SL-CONT-013"],
        "raw_wire",
        {"object": {"cp_a": eco_rbf["cp2_env"], "cp_b": cp2_rbf_env, "fraud_mode": "equivocation", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_rbf["gen_op"], "log_id": eco_rbf["log_id"], "network": "main", "role": "notary", "type": "seallink-log-fraud/1"}},
        "REFUSE",
        "WIRE_MEMBER",
        "draft.16 (Q2): Retired fraud_mode='equivocation' MUST be rejected at Step 8 closed schema (WIRE_MEMBER).",
    )

    # 3.4 H-03: Mode 2 invalid rec_b (forged sig) at state_seq >= rev.state_seq -> ADMIT fraud!
    eco_f = bd11._build_log_ecosystem("d16-h03-fraud", role="notary", with_4_checkpoints=True)
    stranger_f = _kp("d16-h03-stranger")
    forged_reinst2 = sl.sign_envelope(eco_f["reinst2_env"]["payload"], [stranger_f["sk"]])
    forged_r2_ca = sl.content_addr(forged_reinst2)
    kv4_f2 = {eco_f["denial_key"]: forged_r2_ca}
    cp4_f2_env = sl.sign_envelope({**eco_f["cp4_env"]["payload"], "denials_root": sl.smt_root(kv4_f2)}, [eco_f["iss_role"]["sk"]])
    ch_f2 = copy.deepcopy(eco_f["chain"])
    ch_f2["txs"][eco_f["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_f2_env)).hex()
    add(
        "d16-h03-mode2-forged-rec-b-higher-seq-admit-fraud",
        ["SL-CONT-013"],
        "log_fraud",
        {
            "chain": ch_f2,
            "fraud": {
                "batch_proof": eco_f["b3_proof"],
                "checkpoints_proof": sl.rfc9162_inclusion_proof(eco_f["leaves_3"], 2),
                "cp_a": eco_f["cp3_env"], "cp_a_txid": eco_f["cp3_tx"],
                "cp_b": cp4_f2_env, "cp_b_txid": eco_f["cp4_tx"],
                "fraud_mode": "revocation_omission", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_f["gen_op"], "log_id": eco_f["log_id"],
                "network": "main", "rec_b": forged_reinst2, "revocation": eco_f["rev1_env"],
                "role": "notary", "smt_proof": sl.smt_prove(kv4_f2, eco_f["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d16-h03-m2-j")},
        },
        "ADMIT",
        None,
        "draft.16 (H-03): Mode 2 revocation_omission with forged rec_b at state_seq=2 >= rev.state_seq=1 proves fraud.",
    )

    # 3.5 H-03: Mode 3 absent-slot illegal genesis entry (rec_a omitted, rec_b has state_seq=2 != 1) -> ADMIT fraud!
    bad_gen_rev_p = {**eco_f["rev1_env"]["payload"], "prev_record_id": _h32("fake-prev"), "state_seq": 2}
    bad_gen_rev = sl.sign_envelope(bad_gen_rev_p, [eco_f["iss_role"]["sk"]])
    kv3_bg = {eco_f["denial_key"]: sl.content_addr(bad_gen_rev)}
    cp3_bg_env = sl.sign_envelope({**eco_f["cp3_env"]["payload"], "denials_root": sl.smt_root(kv3_bg)}, [eco_f["iss_role"]["sk"]])
    ch_bg = copy.deepcopy(eco_f["chain_at_cp3"])
    ch_bg["txs"][eco_f["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_bg_env)).hex()
    add(
        "d16-h03-mode3-absent-slot-illegal-seq2-admit-fraud",
        ["SL-CONT-013"],
        "log_fraud",
        {
            "chain": ch_bg,
            "fraud": {
                "checkpoints_proof": sl.rfc9162_inclusion_proof(eco_f["leaves_2"], 1),
                "cp_a": eco_f["cp2_env"], "cp_a_txid": eco_f["cp2_tx"],
                "cp_b": cp3_bg_env, "cp_b_txid": eco_f["cp3_tx"],
                "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_f["gen_op"], "log_id": eco_f["log_id"],
                "network": "main", "rec_b": bad_gen_rev, "role": "notary",
                "smt_proof_a": sl.smt_prove({}, eco_f["denial_key"]),
                "smt_proof_b": sl.smt_prove(kv3_bg, eco_f["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d16-h03-m3a-j")},
        },
        "ADMIT",
        None,
        "draft.16 (H-03): Mode 3 illegal_reversion from absent slot (rec_a omitted) to state_seq=2 (!= 1) proves fraud.",
    )

    # 3.6 H-03: Mode 3 queued-rotation window [h_a, h_hi]: honest queued rec_b signed by K1 active at h_a before rotation -> NOT fraud!
    k2_qr = _kp("d16-qr-k2")
    ch_qr = copy.deepcopy(eco_f["chain"])
    u_prev_qr = ch_qr["names"][eco_f["iss_name"]]["updates"][-1]
    ch_qr["names"][eco_f["iss_name"]]["updates"].append({
        "block_time": 1795219700, "confirmed_height": 749995, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(eco_f["iss_pol"])), name=eco_f["iss_name"].encode("utf-8"), value=sl.jcs_encode({"link": {"notary": k2_qr["xonly"]}})).hex(),
        "owner_policy": eco_f["iss_pol"],
        "prev_input": {"sighash_bytes": [1], "txid": u_prev_qr["txid"], "vout": 0, "witness_policy": eco_f["iss_pol"]},
        "txid": _h32("d16-qr-rot-tx"), "vout": 0,
    })
    # cp4 at 749998 is signed by K2, but carries reinst2_env signed by K1 (active at h_a=749994!) -> honest queued rotation, NOT fraud!
    k2_qr_pin = {**eco_f["iss_role_pin"], "role_policy": {"m": 1, "pks": [k2_qr["xonly"]]}}
    cp4_qr_env = sl.sign_envelope({**eco_f["cp4_env"]["payload"], "issuer": k2_qr_pin}, [k2_qr["sk"]])
    ch_qr["txs"][eco_f["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_qr_env)).hex()
    add(
        "d16-h03-mode3-queued-rotation-window-honest-not-fraud-refuse",
        ["SL-CONT-013"],
        "log_fraud",
        {
            "chain": ch_qr, "expect_zero_closures": True,
            "fraud": {
                "checkpoints_proof": sl.rfc9162_inclusion_proof(eco_f["leaves_3"], 2),
                "cp_a": eco_f["cp3_env"], "cp_a_txid": eco_f["cp3_tx"],
                "cp_b": cp4_qr_env, "cp_b_txid": eco_f["cp4_tx"],
                "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_f["gen_op"], "log_id": eco_f["log_id"],
                "network": "main", "rec_a": eco_f["rev1_env"], "rec_b": eco_f["reinst2_env"],
                "role": "notary",
                "smt_proof_a": sl.smt_prove(eco_f["kv3"], eco_f["denial_key"]),
                "smt_proof_b": sl.smt_prove(eco_f["kv4"], eco_f["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d16-h03-qr-j")},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.16 (H-03): Honest queued rec_b signed by K1 (active within [h_a, h_hi]) across routine K1->K2 rotation MUST NOT falsely close the log.",
    )

    # 3.7 Trailing unused predecessor_chain, max_total_0x14_steps budget, expected_log_id, heartbeat_max_blocks
    ho16 = bd14._mk_handover_log_chain("d16-ho")
    add(
        "d16-b06-trailing-unused-predecessor-chain-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ho16["chain"], "checkpoint": ho16["l2_cp2_env"], "checkpoint_txid": ho16["l2_cp2_tx"],
            "predecessor_chain": ho16["pred_chain_for_l2"] + [{"checkpoint": ho16["l0_term_env"], "checkpoint_txid": ho16["l0_term_tx"]}],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.16 (B-06): Trailing unused element in predecessor_chain MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d16-b06-max-total-0x14-steps-exceeded-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": eco_f["chain"], "checkpoint": eco_f["cp4_env"], "checkpoint_txid": eco_f["cp4_tx"], "max_total_0x14_steps": 2},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.16 (B-06): Exceeding max_total_0x14_steps budget across 0x14 UTXO walk MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d16-h03-expected-log-id-mismatch-credential-refuse",
        ["SL-CONT-012"],
        "credential",
        {
            "chain": eco_c["chain_at_cp2"], "credential": eco_c["item_env"], "expected_log_id": _h32("wrong-lid"),
            "log_ctx": {"batch_proof": eco_c["b1_proof"], "checkpoint": eco_c["cp1_env"], "checkpoint_txid": eco_c["cp1_tx"], "checkpoints_proof": eco_c["cp1_in_cp2_proof"], "head_checkpoint": eco_c["cp2_env"], "head_checkpoint_txid": eco_c["cp2_tx"], "smt_proof": sl.smt_prove({}, eco_c["denial_key"])},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.16: verify_credential with mismatched expected_log_id MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d16-h03-heartbeat-max-blocks-credential-refuse",
        ["SL-CONT-012"],
        "credential",
        {
            "chain": eco_c["chain_at_cp2"], "credential": eco_c["item_env"], "heartbeat_max_blocks": 19,
            "log_ctx": {"batch_proof": eco_c["b1_proof"], "checkpoint": eco_c["cp1_env"], "checkpoint_txid": eco_c["cp1_tx"], "checkpoints_proof": eco_c["cp1_in_cp2_proof"], "head_checkpoint": eco_c["cp2_env"], "head_checkpoint_txid": eco_c["cp2_tx"], "smt_proof": sl.smt_prove({}, eco_c["denial_key"])},
        },
        "REFUSE",
        "CRED_WINDOW_CLOSED",
        "draft.16: verify_credential with non-terminal log head older than heartbeat_max_blocks MUST refuse CRED_WINDOW_CLOSED.",
    )

    # ========================================================================
    # SECTION 4: B-09 / H-12 / Q6 — Multi-Chain / Tier-2 SPV / 0x13 Profile / 0x1b
    # ========================================================================
    # 4.1 Unregistered network -> CHAIN_MISMATCH; FencedJournal cross-chain mismatch -> CHAIN_MISMATCH
    add(
        "d16-b09-unregistered-network-chain-mismatch",
        ["SL-LDGR-001"],
        "credential",
        {"anchor_txid": _h32("unreg-tx"), "chain": {**fx0["chain"], "network": "nmc:main"}, "credential": eco_c["item_env"], "pinned_network": "nmc:main"},
        "REFUSE",
        "CHAIN_MISMATCH",
        "draft.16 (B-09): Unregistered LedgerBindingProfile network ('nmc:main') MUST fail closed with CHAIN_MISMATCH.",
    )
    add(
        "d16-b09-journal-cross-chain-genesis-mismatch",
        ["SL-LDGR-001", "SL-SERV-001"],
        "invocation",
        {**fx0, "journal": {"genesis": _h32("other-genesis"), "journal_id": _h32("d16-xc-j"), "network": "main"}},
        "REFUSE",
        "CHAIN_MISMATCH",
        "draft.16 (B-09): FencedJournal pinned to a different genesis MUST refuse CHAIN_MISMATCH.",
    )

    # 4.2 Mainnet Tier-2 SPV genesis height==0 (real 80B Namecoin mainnet genesis header!) & minimum_chainwork / current_time enforcement
    spv_hdr_main = (
        struct.pack("<I", 1)
        + (b"\x00" * 32)
        + bytes.fromhex("41c62dbd9068c89a449525e3cd5ac61b20ece28c3c38b3f35b2161f0e6d3cb0d")[::-1]
        + struct.pack("<III", 1303000001, 0x1C007FFF, 0xA21EA192)
    )
    assert sl.dsha256(spv_hdr_main)[::-1].hex() == GENESIS_MAIN
    gen_main_work = (1 << 256) // (sl.bits_to_target(0x1C007FFF) + 1)
    spv_page_main = {
        "genesis": GENESIS_MAIN, "has_more": True, "headers": [{"header_hex": spv_hdr_main.hex(), "height": 0}],
        "limit": 1, "name": "id/spv-main", "network": "main",
        "next_header_checkpoint": {
            "block_hash": GENESIS_MAIN,
            "epoch_start_time": 1303000001,
            "height": 0,
            "nbits_hex": "1c007fff",
        },
        "registration": fx0["_alice_reg"],
        "type": "seallink-tier2-name-history/1", "updates": [],
    }
    add(
        "d16-b09-tier2-mainnet-height0-exact-work-admit",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {"current_time": 1303001000, "expected_owner_policy": fx0["_alice_owner_pol"], "minimum_chainwork": gen_main_work, "page": spv_page_main, "pinned_network": "main"},
        "ADMIT",
        None,
        "draft.16 (B-09): Mainnet Tier-2 SPV at real height==0 genesis with current_time and exact minimum_chainwork admits.",
        module="artifact-notarization",
    )
    add(
        "d16-b09-tier2-mainnet-height0-no-checkpoint-or-work-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {"current_time": 1303001000, "expected_owner_policy": fx0["_alice_owner_pol"], "minimum_chainwork": 0, "page": spv_page_main, "pinned_network": "main"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "draft.16 (B-09): Mainnet Tier-2 SPV at height==0 without trusted_checkpoint and minimum_chainwork==0 MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d16-b09-tier2-mainnet-height0-insufficient-work-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {"current_time": 1303001000, "expected_owner_policy": fx0["_alice_owner_pol"], "minimum_chainwork": gen_main_work + 1, "page": spv_page_main, "pinned_network": "main"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "draft.16 (B-09): Mainnet Tier-2 SPV with total_chainwork < minimum_chainwork MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d16-b09-tier2-mainnet-missing-current-time-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {"expected_owner_policy": fx0["_alice_owner_pol"], "minimum_chainwork": gen_main_work, "page": spv_page_main, "pinned_network": "main"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "draft.16 (B-09): Mainnet Tier-2 SPV omitting current_time MUST refuse TICKET_PROOF_INVALID (cannot verify header timestamp <= now + 7200).",
        module="artifact-notarization",
    )

    # 4.3 H-12: Namecoin profile refuses voluntary rebind delay_blocks == 35001 in origin_status (while schema permits <= 525600)
    rb_35k = bd11._build_autonomous_origin_rebind_fixture("d16-35001", recovery_mode="none", delay_blocks=35001, h_offer=749500, h_13=749600, h_act=784601, tip_h=784610)
    add(
        "d16-h12-voluntary-rebind-delay-35001-raw-wire-admit",
        ["SL-ORIG-017"],
        "raw_wire",
        {"object": rb_35k["_b2"]},
        "ADMIT",
        None,
        "draft.16 (H-12): Profile-agnostic schema admits voluntary NameBinding with delay_blocks=35001 (<= 525600).",
    )
    add(
        "d16-h12-voluntary-rebind-delay-35001-namecoin-profile-refuse",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_35k["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "rejected", "origin_bundle": rb_35k["origin_bundle"], "trusted_origin_issuer_pins": rb_35k["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "draft.16 (H-12): Namecoin Core LedgerBindingProfile enforces delay_blocks <= 35000 on 0x13 voluntary rebind, rejecting B_2 (outcome='rejected') while B_1 survives.",
    )

    # ========================================================================
    # SECTION 5: H-01 / H-04 / H-05 / H-07 / H-08 / H-09 / H-10 / H-13 / CORE-10
    # ========================================================================
    # 5.1 H-01: Foreign verifier refuses device-signed transport-binding / identity-link / profile-section
    st_dev_tb = sl.sign_envelope({
        "genesis": GENESIS_MAIN,
        "issuer": {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]},
        "network": "main", "not_after": now0 + 600, "not_before": now0, "seq": 1,
        "statement_kind": "transport-binding",
        "subject": {"endpoint": "ssh://alice.example.org", "key_alg": "ed25519", "key_hex": ed_pk, "transport": "ssh"},
        "type": "seallink-statement/1",
    }, [ed_seed], alg="ssh-ed25519")
    add(
        "d16-h01-foreign-service-refuses-device-signed-statement",
        ["SL-IDEN-006", "SL-IDEN-011"],
        "statement",
        {"chain": ch16, "device_proof": dps16[1], "is_foreign_service": True, "owner_manifest": man16, "statement": st_dev_tb},
        "REFUSE",
        "DEVICE_UNAUTHORIZED",
        "draft.16 (H-01): Foreign verifier (is_foreign_service=True) MUST refuse device-signed transport-binding statement (DEVICE_UNAUTHORIZED).",
    )

    # 5.2 H-04: session_open exp > grant.not_after_unix -> SESSION_INVALID; rebracket_tip.now >= not_after_unix -> GRANT_WINDOW_CLOSED
    fx_h04 = rm._base_invocation_fixture()
    gp_h04 = copy.deepcopy(fx_h04["bundle"]["grants"][0]["payload"])
    gp_h04["not_after_unix"] = now0 + 100
    g_h04 = sl.sign_envelope(gp_h04, [fx_h04["_keys"]["alice_gr"]["sk"]])
    gid_h04 = sl.object_id(gp_h04)
    fx_h04["chain"]["txs"][fx_h04["invocation"]["payload"]["proof_path"][0]["issuance_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_h04)).hex()
    fx_h04["bundle"]["grants"] = [g_h04]
    inv_h04_p = {**fx_h04["invocation"]["payload"], "proof_path": [{"grant_id": gid_h04, "issuance_txid": fx_h04["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}]}
    fx_h04["invocation"] = sl.sign_envelope(inv_h04_p, [fx_h04["_keys"]["agent_req"]["sk"]])
    so_h04_wide = sl.sign_envelope({
        "executor": inv_h04_p["executor"], "exp": now0 + 101, "genesis": GENESIS_MAIN, "iat": now0,
        "network": "main", "nonce": _h32("d16-h04-so"), "op": "open", "proof_path": inv_h04_p["proof_path"],
        "quotas": [], "slot_binding": "slot:h04", "type": "seallink-session-open/1",
    }, [fx_h04["_keys"]["agent_req"]["sk"]])
    add(
        "d16-h04-session-open-exp-exceeds-grant-not-after-unix-refuse",
        ["SL-GRNT-004", "SL-GRNT-012"],
        "session_lifecycle",
        {
            "executor_cfg": fx_h04["executor_cfg"],
            "journal": {"journal_id": _h32("d16-h04-so-j")},
            "steps": [{"bundle": fx_h04["bundle"], "chain": fx_h04["chain"], "kind": "session_open", "label": "open-exp-gt-nau", "session_open": so_h04_wide, "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"}],
        },
        "ADMIT",
        None,
        "draft.16 (H-04): verify_session_open MUST refuse SESSION_INVALID when session.exp > grant.not_after_unix.",
        module="bearer-sessions",
    )
    ch_h04_rb = copy.deepcopy(fx_h04["chain"])
    ch_h04_rb["rebracket_tip"] = {
        "first_sight": now0 + 40, "hash": ch_h04_rb["tip_hash"], "header_time": now0 + 40,
        "height": ch_h04_rb["tip_height"], "now": now0 + 100,
    }
    add(
        "d16-h04-rebracket-tip-now-reaches-not-after-unix-refuse",
        ["SL-GRNT-004"],
        "invocation",
        {**fx_h04, "chain": ch_h04_rb},
        "REFUSE",
        "GRANT_WINDOW_CLOSED",
        "draft.16 (H-04): Step 12 rebracket_tip.now >= grant.not_after_unix MUST refuse GRANT_WINDOW_CLOSED.",
    )

    # 5.3 H-07: Unified verify_set_entry across auth/devices/certs/members + unpinned cert_entry_proof attack
    st_c16 = sl.sign_envelope({
        "body_sha256": _h32("d16-c16-body"), "genesis": GENESIS_MAIN,
        "issuer": {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]},
        "network": "main", "not_after": now0 + 600, "not_before": now0, "seq": 1,
        "statement_kind": "profile-section", "subject": {"section_kind": "org.seallink/pay", "visibility": "private"},
        "type": "seallink-statement/1",
    }, [fx0["_keys"]["alice_gr"]["sk"]])
    ch_set16 = copy.deepcopy(ch16)
    chead16, cproofs16 = rm.make_salted_cert_set("id/alice", [st_c16], salt_prefix="d16-cs")
    mem_pin16 = {"name": "id/mem16", "owner_policy": {"kind": "key", "pk": _kp("d16-m16")["comp"]}, "registration": {"txid": _h32("d16-m16-reg"), "vout": 0}}
    mhead16, mproofs16 = rm.make_salted_member_set("id/alice", [{**mem_pin16, "seal": aseal}], salt_prefix="d16-ms")
    man_all4 = rm.bind_sets_manifest(
        ch_set16, "id/alice", fx0["_alice_owner_pol"], fx0["_alice_reg"],
        auth_head=ah16, device_head=dh16,
        extra_sets={
            "certs": {"seq": 1, "sha256": sl.content_addr(chead16)},
            "members": {"seq": 1, "sha256": sl.content_addr(mhead16)},
        },
        extra_link={"grant": fx0["_keys"]["alice_gr"]["xonly"]},
    )
    for sk_name, pf_obj in [("auth", aps16[1]), ("devices", dps16[1]), ("certs", cproofs16[0]), ("members", mproofs16[0])]:
        add(
            f"d16-h07-verify-set-entry-{sk_name}-admit",
            ["SL-IDEN-005", "SL-IDEN-006"],
            "set_entry",
            {"chain": ch_set16, "entry_proof": pf_obj, "owner_manifest": man_all4, "owner_name": "id/alice", "set_kind": sk_name},
            "ADMIT",
            None,
            f"draft.16 (H-07): Unified verify_set_entry(set_kind='{sk_name}') verifies confirmed manifest pin, depth, Merkle proof, and seal.",
        )
    # Unpinned fake owner_manifest on verify_cert_entry_proof MUST refuse MANIFEST_MISMATCH (H-07 closes unanchored attack!)
    man_fake_cs = {**copy.deepcopy(man_all4), "seq": 99}
    add(
        "d16-h07-cert-entry-proof-unanchored-manifest-refuse",
        ["SL-IDEN-005", "SL-IDEN-006"],
        "cert_entry_proof",
        {"cert_proof": cproofs16[0], "chain": ch_set16, "owner_manifest": man_fake_cs, "statement": st_c16},
        "REFUSE",
        "MANIFEST_MISMATCH",
        "draft.16 (H-07): verify_cert_entry_proof with unanchored owner_manifest mismatching on-chain m.h MUST refuse MANIFEST_MISMATCH.",
    )
    # Non-SetHead object as head -> WIRE_TYPE; 15 steps (< 16) -> WIRE_MEMBER
    add(
        "d16-h07-set-entry-non-sethead-wire-type",
        ["SL-WIRE-009"],
        "set_entry",
        {"chain": ch_set16, "entry_proof": {**cproofs16[0], "head": man_all4}, "owner_manifest": man_all4, "owner_name": "id/alice", "set_kind": "certs"},
        "REFUSE",
        "WIRE_TYPE",
        "draft.16: Non-seallink-set-head/1 object in SetEntryProof.head MUST refuse WIRE_TYPE.",
    )
    pf_15 = copy.deepcopy(aps16[1])
    pf_15["proof"]["steps"] = pf_15["proof"]["steps"][:15]
    add(
        "d16-h07-set-entry-15-steps-wire-member",
        ["SL-WIRE-010"],
        "set_entry",
        {"chain": ch_set16, "entry_proof": pf_15, "owner_manifest": man_all4, "owner_name": "id/alice", "set_kind": "auth"},
        "REFUSE",
        "WIRE_MEMBER",
        "draft.16: SetEntryMerkleProof with 15 (< 16 schema minItems) steps MUST refuse WIRE_MEMBER.",
    )

    # 5.4 H-09: SL-IDEN-003 dormant {"p": H} collision in sets.auth & 64-hex <-> {"p": H} semantic role-key invariance
    ch_dorm = copy.deepcopy(ch16)
    dorm_k = _kp("d16-dorm-k")
    dorm_p_hash = sl.sha256(sl.jcs_encode({"m": 1, "pks": [dorm_k["xonly"]]})).hex()
    ah_dorm, aps_dorm = rm.make_salted_auth_set(
        "id/alice",
        [{"alg": "bip340", "key": dorm_k["xonly"], "label": "coll", "seal": aseal}],
        salt_prefix="d16-dorm",
    )
    man_dorm = rm.bind_sets_manifest(
        ch_dorm, "id/alice", fx0["_alice_owner_pol"], fx0["_alice_reg"],
        auth_head=ah_dorm, extra_link={"grant": fx0["_keys"]["alice_gr"]["xonly"], "notary": {"p": dorm_p_hash}},
    )
    n_dorm = _h32("d16-dorm-n")
    ac_dorm = sl.sign_envelope({
        "auth_alg": "bip340", "auth_pubkey": dorm_k["xonly"], "expires_at": now0 + 60,
        "genesis": GENESIS_MAIN, "issued_at": now0, "name": "id/alice", "network": "main",
        "nonce": n_dorm, "service_id": "sso.example.org", "type": "seallink-auth-challenge/1",
    }, [dorm_k["sk"]])
    add(
        "d16-h09-dormant-role-pin-collision-in-sets-auth-refuse",
        ["SL-IDEN-003"],
        "auth_challenge",
        {"auth_proof": aps_dorm[0], "chain": ch_dorm, "challenge": ac_dorm, "journal": _aj(n_dorm), "manifests": {sl.content_addr(man_dorm): man_dorm}, "service_id": "sso.example.org"},
        "REFUSE",
        "NAME_VALUE_INVALID",
        "draft.16 (H-09 / SL-IDEN-003): sets.auth BIP-340 key colliding with dormant link.notary={'p': H(1-of-1)} MUST refuse NAME_VALUE_INVALID.",
    )
    # 64-hex K -> {"p": H({"m": 1, "pks": [K]})} semantic re-encoding does NOT trigger NAME_ROLE_CHANGED!
    fx_reenc = rm._base_invocation_fixture()
    al_gr_pk = fx_reenc["_keys"]["alice_gr"]["xonly"]
    al_gr_ph = sl.sha256(sl.jcs_encode({"m": 1, "pks": [al_gr_pk]})).hex()
    fx_reenc["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_reenc["_alice_reg"], fx_reenc["_alice_owner_pol"],
        {"link": {"grant": al_gr_pk}, "m": {"h": sl.content_addr(fx_reenc["_alice_man"]), "s": 1}},
        first_height=748000, update_height=749000,
        extra_updates=[{"confirmed_height": 750002, "txid": _h32("d16-reenc-u"), "value": {"link": {"grant": {"p": al_gr_ph}}, "m": {"h": sl.content_addr(fx_reenc["_alice_man"]), "s": 1}}}],
    )
    add(
        "d16-h09-role-key-64hex-to-hashpin-same-policy-admit",
        ["SL-IDEN-004"],
        "invocation",
        fx_reenc,
        "ADMIT",
        None,
        "draft.16 (H-09): Re-encoding 64-hex link.grant=K to {'p': H({'m':1,'pks':[K]})} after issuance is semantically identical and admits.",
    )

    # 5.5 H-10: seallink/cost reserves max_cost (NOT max_tokens) and fails closed when absent
    fx_cost = rm._base_invocation_fixture()
    gp_cost = copy.deepcopy(fx_cost["bundle"]["grants"][0]["payload"])
    gp_cost["executor"]["name"] = "id/station-a"
    gp_cost["capabilities"] = [{
        "action": "agent/tool",
        "quotas": [
            {"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:tools", "unit": "calls", "window": "term"},
            {"kind": "seallink/cost", "max": "100", "resource": "station:id/station-a:tools", "unit": "microusd", "window": "term"},
        ],
        "target": "station:id/station-a:tools",
    }]
    g_cost = sl.sign_envelope(gp_cost, [fx_cost["_keys"]["alice_gr"]["sk"]])
    gid_cost = sl.object_id(gp_cost)
    fx_cost["chain"]["txs"][fx_cost["invocation"]["payload"]["proof_path"][0]["issuance_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_cost)).hex()
    fx_cost["bundle"]["grants"] = [g_cost]
    fx_cost["executor_cfg"]["name"] = "id/station-a"
    fx_cost["executor_cfg"].pop("pin", None)
    fx_cost["executor_cfg"]["actions"] = ["agent/tool"]
    fx_cost["executor_cfg"]["station_slot_bindings"] = {
        "station:id/station-a:tools": [{"name": "id/alice", "owner_policy": fx_cost["_alice_owner_pol"], "registration": fx_cost["_alice_reg"]}]
    }
    inv_cost_ok = sl.sign_envelope({
        **fx_cost["invocation"]["payload"],
        "action": "agent/tool",
        "arguments": {"input_sha256": _h32("c-in"), "max_cost": "80", "max_output_bytes": "128", "max_tokens": "500", "tool_name": "pytest"},
        "executor": {"key": fx_cost["executor_cfg"]["key"], "name": "id/station-a"},
        "proof_path": [{"grant_id": gid_cost, "issuance_txid": fx_cost["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}],
        "target": "station:id/station-a:tools",
    }, [fx_cost["_keys"]["agent_req"]["sk"]])
    add(
        "d16-h10-seallink-cost-uses-max-cost-not-max-tokens-admit",
        ["SL-GRNT-006"],
        "invocation",
        {**fx_cost, "invocation": inv_cost_ok},
        "ADMIT",
        None,
        "draft.16 (H-10): seallink/cost quota reserves arguments.max_cost (80 <= 100), ignoring max_tokens (500).",
    )
    inv_cost_miss = sl.sign_envelope({
        **inv_cost_ok["payload"],
        "arguments": {"input_sha256": _h32("c-in"), "max_output_bytes": "128", "max_tokens": "50", "tool_name": "pytest"},
        "nonce": _h32("d16-cost-miss"),
    }, [fx_cost["_keys"]["agent_req"]["sk"]])
    add(
        "d16-h10-seallink-cost-missing-max-cost-fail-closed-refuse",
        ["SL-GRNT-006"],
        "invocation",
        {**fx_cost, "invocation": inv_cost_miss},
        "REFUSE",
        "QUOTA_EXCEEDED",
        "draft.16 (H-10): seallink/cost quota without arguments.max_cost MUST fail closed with QUOTA_EXCEEDED.",
    )

    # 5.6 H-13 #1, #3, #4, #5, #8, #9, #10, #11
    # H-13 #1: Confirmed 0x0c with unknown preimage rescued by confirmed owner 0x10 -> ADMIT_WARD!
    of_r0 = rm._base_origin_fixture()
    rec_s0 = of_r0["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    unk_bid = _h32("d16-unk-0x0c-bid")
    unk_0c_tx = _h32("d16-unk-0x0c-tx")
    of_r0["chain"]["txs"][rec_s0["txid"]]["outputs"]["0"]["spent_by_txid"] = unk_0c_tx
    of_r0["chain"]["txs"][unk_0c_tx] = {
        "confirmed_height": 749900, "opreturn_hex": sl.encode_opreturn(0x0C, unk_bid).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_s0["script_policy"])}},
    }
    cancel_10_u = {
        "block_time": 1795219800, "confirmed_height": 749950, "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x10, unk_bid).hex(),
        "output_script_hex": of_r0["chain"]["names"]["id/child-leo"]["updates"][-1]["output_script_hex"],
        "owner_policy": of_r0["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": of_r0["chain"]["names"]["id/child-leo"]["updates"][-1]["txid"], "vout": 0, "witness_policy": of_r0["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]},
        "txid": _h32("d16-cancel-0x10-tx"), "vout": 0,
    }
    of_r0["chain"]["names"]["id/child-leo"]["updates"].append(cancel_10_u)
    add(
        "d16-h13-unknown-0x0c-rescued-by-0x10-cancel-admit",
        ["SL-ORIG-013"],
        "origin_status",
        {"chain": of_r0["chain"], "expect_recovery_outcome": "cancelled_restored", "origin_bundle": of_r0["origin_bundle"], "trusted_origin_issuer_pins": of_r0["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "draft.16 (H-13 #1): Unknown-preimage confirmed 0x0c spend cancelled by confirmed owner 0x10 rescues active binding.",
    )

    # H-13 #3: verify_termination forbids ordinary party signing termination_branch='arbiter'
    fx_tm = rm._contract_fx()
    c_tm = copy.deepcopy(fx_tm["bundle"]["contract"])
    c_tm_id = sl.object_id(c_tm)
    tm_party_as_arb = sl.sign_envelope({
        "contract_id": c_tm_id, "genesis": GENESIS_MAIN, "issued_at": now0,
        "network": "main", "reason": "party forging arbiter branch",
        "termination_branch": "arbiter", "type": "seallink-termination/1",
    }, [fx_tm["_keys"]["alice_gr"]["sk"]])
    add(
        "d16-h13-termination-ordinary-party-arbiter-branch-refuse",
        ["SL-CONT-007"],
        "termination",
        {"chain": fx_tm["chain"], "contract": c_tm, "termination": tm_party_as_arb},
        "REFUSE",
        "WIRE_SIGNATURE",
        "draft.16 (H-13 #3): Ordinary contract party MUST NOT authorize termination_branch='arbiter' (WIRE_SIGNATURE).",
    )

    # H-13 #4: Non-self-funded registrar OP_NAME_FIRSTUPDATE spoofing link.origin is ignored -> ADMIT
    ch_reg_sp = copy.deepcopy(fx0["chain"])
    sp_own = _kp("d16-regsp-own")
    sp_pol = {"kind": "key", "pk": sp_own["comp"]}
    sp_reg = {"txid": _h32("d16-regsp-reg"), "vout": 0}
    sp_gr = _kp("d16-regsp-gr")
    ch_reg_sp["names"]["id/reg-spoof"] = sv.make_name_history(
        "id/reg-spoof", sp_reg, sp_pol, {"link": {"grant": sp_gr["xonly"]}}, first_height=748000, update_height=749000,
    )
    # Inject spoofed link.origin ONLY in index-0 FIRSTUPDATE with firstupdate_self_funded=False!
    ch_reg_sp["names"]["id/reg-spoof"]["updates"][0]["output_script_hex"] = sl.encode_name_output(
        "NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(sp_pol)), name=b"id/reg-spoof", rand=b"\x22" * 20,
        value=sl.jcs_encode({"link": {"grant": sp_gr["xonly"], "origin": _h32("spoofed-oid")}}),
    ).hex()
    ch_reg_sp["names"]["id/reg-spoof"]["updates"][0]["firstupdate_self_funded"] = False
    st_regsp = sl.sign_envelope({
        "body_sha256": _h32("d16-regsp-b"), "genesis": GENESIS_MAIN,
        "issuer": {"name": "id/reg-spoof", "owner_policy": sp_pol, "registration": sp_reg},
        "network": "main", "not_after": now0 + 600, "not_before": now0, "seq": 1,
        "statement_kind": "profile-section", "subject": {"section_kind": "org.seallink/bio"},
        "type": "seallink-statement/1",
    }, [sp_gr["sk"]])
    add(
        "d16-h13-registrar-firstupdate-spoofed-origin-ignored-admit",
        ["SL-ORIG-002", "SL-LDGR-007"],
        "statement",
        {"chain": ch_reg_sp, "statement": st_regsp},
        "ADMIT",
        None,
        "draft.16 (H-13 #4): Non-self-funded registrar OP_NAME_FIRSTUPDATE carrying spoofed link.origin MUST be ignored.",
    )

    # H-13 #8: Salted private profile-section body verification (ADMIT valid vs REFUSE MANIFEST_MISMATCH tampered)
    priv_body_b = b'{"iban":"CH9300762011623852957"}'
    priv_salt_b = bytes.fromhex(_h32("d16-priv-salt"))
    priv_commit = sl.tagged_hash("seallink-clause/1", priv_salt_b + priv_body_b).hex()
    st_priv_b = sl.sign_envelope({
        "body_sha256": priv_commit, "genesis": GENESIS_MAIN,
        "issuer": {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]},
        "network": "main", "not_after": now0 + 600, "not_before": now0, "seq": 1,
        "statement_kind": "profile-section", "subject": {"section_kind": "org.seallink/iban", "visibility": "private"},
        "type": "seallink-statement/1",
    }, [fx0["_keys"]["alice_gr"]["sk"]])
    add(
        "d16-h13-statement-private-salted-body-admit",
        ["SL-IDEN-006"],
        "statement",
        {"chain": fx0["chain"], "private_body_hex": priv_body_b.hex(), "private_body_salt_hex": priv_salt_b.hex(), "statement": st_priv_b},
        "ADMIT",
        None,
        "draft.16 (H-13 #8): Private profile-section with valid H_tag('seallink-clause/1', salt || body) admits.",
    )
    add(
        "d16-h13-statement-private-salted-body-tampered-refuse",
        ["SL-IDEN-006"],
        "statement",
        {"chain": fx0["chain"], "private_body_hex": b'{"iban":"TAMPERED"}'.hex(), "private_body_salt_hex": priv_salt_b.hex(), "statement": st_priv_b},
        "REFUSE",
        "MANIFEST_MISMATCH",
        "draft.16 (H-13 #8): Private profile-section with tampered body MUST refuse MANIFEST_MISMATCH.",
    )

    # H-13 #9: contract-ruling contract_obj cross-check (out-of-range index -> WIRE_INTEGER; wrong contract_id -> CONTRACT_ID_MISMATCH)
    eco_nr = bd11._build_log_ecosystem("d16-ruling-cc", role="notary", with_4_checkpoints=False)
    c_rul = copy.deepcopy(fx_tm["bundle"]["contract"])
    c_rul_id = sl.object_id(c_rul)
    r_p_ok = {
        "act_kind": "contract-ruling", "attested_at": now0,
        "details": {"contract_id": c_rul_id, "disclosed_clause_indices": [0], "kind": "contract-ruling", "outcome": "breach", "ruling_sha256": _h32("d16-rdoc")},
        "genesis": GENESIS_MAIN, "lifecycle": "eternal", "network": "main",
        "notary": eco_nr["iss_role_pin"], "target_sha256": c_rul_id,
        "tip_hash": eco_nr["chain_at_cp2"]["tip_hash"], "tip_height": eco_nr["chain_at_cp2"]["tip_height"],
        "type": "seallink-notary/1",
    }
    r_env_oob = sl.sign_envelope({**r_p_ok, "details": {**r_p_ok["details"], "disclosed_clause_indices": [len(c_rul["clause_commitments"])]}}, [eco_nr["iss_role"]["sk"]])
    r_tx_oob = _h32("d16-roob-tx")
    ch_roob = copy.deepcopy(eco_nr["chain_at_cp2"])
    ch_roob["txs"][r_tx_oob] = {"confirmed_height": 749995, "opreturn_hex": sl.encode_opreturn(0x04, sl.content_addr(r_env_oob)).hex()}
    add(
        "d16-h13-contract-ruling-clause-index-oob-refuse",
        ["SL-CONT-009"],
        "notary_act",
        {"anchor_txid": r_tx_oob, "chain": ch_roob, "contract_obj": c_rul, "notary": r_env_oob},
        "REFUSE",
        "WIRE_INTEGER",
        "draft.16 (H-13 #9): contract-ruling with disclosed_clause_indices >= len(contract.clause_commitments) MUST refuse WIRE_INTEGER.",
    )
    r_env_ok = sl.sign_envelope(r_p_ok, [eco_nr["iss_role"]["sk"]])
    ch_roob["txs"][r_tx_oob]["opreturn_hex"] = sl.encode_opreturn(0x04, sl.content_addr(r_env_ok)).hex()
    add(
        "d16-h13-contract-ruling-contract-obj-mismatch-refuse",
        ["SL-CONT-009"],
        "notary_act",
        {"anchor_txid": r_tx_oob, "chain": ch_roob, "contract_obj": {**c_rul, "config_sha256": _h32("other-cfg")}, "notary": r_env_ok},
        "REFUSE",
        "CONTRACT_ID_MISMATCH",
        "draft.16 (H-13 #9): contract-ruling with contract_obj whose object_id != target_sha256 MUST refuse CONTRACT_ID_MISMATCH.",
    )

    # H-13 #11: verify_auth_upgrade refusing unissued nonce (not in journal.issued_auth_nonces)
    add(
        "d16-h13-auth-upgrade-unissued-nonce-refuse",
        ["SL-IDEN-010"],
        "auth_upgrade",
        {
            "auth_proof": aps16[1], "chain": ch16,
            "expected_provisional_auth_alg": "ssh-ed25519", "expected_provisional_auth_pubkey": ed_pk,
            "expected_service_id": "sso.example.org",
            "journal": {"journal_id": _h32("d16-unissued-au-j")},
            "manifests": {man16_h: man16},
            "upgrade": sl.sign_envelope({
                "account_id": "acct-u", "auth_alg": "ssh-ed25519", "auth_pubkey": ed_pk,
                "expires_at": now0 + 60, "firstupdate_txid": fx0["_alice_reg"]["txid"],
                "genesis": GENESIS_MAIN, "issued_at": now0, "name": "id/alice", "network": "main",
                "nonce": _h32("unissued-nonce"), "service_id": "sso.example.org", "type": "seallink-auth-upgrade/1",
            }, [ed_seed], alg="ssh-ed25519"),
        },
        "REFUSE",
        "AUTH_CHALLENGE_INVALID",
        "draft.16 (H-13 #11): verify_auth_upgrade MUST refuse AUTH_CHALLENGE_INVALID when nonce was never issued by the service.",
    )

    # H-13 #10: check_rebracket watermark regression & future_bound_s violation
    fx_rb_wm = rm._base_invocation_fixture()
    fx_rb_wm["chain"]["clock_watermark"] = now0
    fx_rb_wm["chain"]["rebracket_tip"] = {
        "first_sight": now0 - 60, "hash": fx_rb_wm["chain"]["tip_hash"], "header_time": now0 - 60,
        "height": fx_rb_wm["chain"]["tip_height"], "now": now0 - 1,
    }
    add(
        "d16-h13-rebracket-clock-watermark-regression-refuse",
        ["SL-GRNT-006", "SL-LDGR-001"],
        "invocation",
        fx_rb_wm,
        "REFUSE",
        "CHAIN_CLOCK_ERROR",
        "draft.16 (H-13 #10): Step 12 rebracket_tip.now < clock_watermark MUST refuse CHAIN_CLOCK_ERROR.",
    )
    fx_rb_fut = rm._base_invocation_fixture()
    fx_rb_fut["chain"]["rebracket_tip"] = {
        "first_sight": now0 - 60, "hash": fx_rb_fut["chain"]["tip_hash"], "header_time": now0 + 10000,
        "height": fx_rb_fut["chain"]["tip_height"], "now": now0,
    }
    add(
        "d16-h13-rebracket-future-bound-exceeded-refuse",
        ["SL-LDGR-001"],
        "invocation",
        fx_rb_fut,
        "REFUSE",
        "CHAIN_CLOCK_ERROR",
        "draft.16 (H-13 #10): Step 12 rebracket_tip header_time - now > future_bound_s MUST refuse CHAIN_CLOCK_ERROR.",
    )

    # ========================================================================
    # SECTION 6: Exhaustive Verifier Mutation-Closure & Exact-Boundary Cases
    # ========================================================================
    # 6.1 LocatorUri blossom port 65535 ADMIT vs 65536 WIRE_STRING (L90) & _rp_id_matches_service port 65535 ADMIT vs 65536 REFUSE (L289)
    card_bl_base = {
        "contact": "alice@example.org", "display": "Alice", "kind": "person", "name": "id/alice",
        "network": "main", "relays": [], "replaces": 0, "role": "Member", "seq": 1,
        "transports": [], "type": "seallink-card/1",
    }
    add(
        "d16-bnd-locator-blossom-port-65535-admit",
        ["SL-WIRE-010"],
        "raw_wire",
        {"object": {**card_bl_base, "links": [{"label": "blob", "url": f"blossom://example.org:65535/{_h32('b65535')}"}]}},
        "ADMIT",
        None,
        "draft.16: Blossom locator port == 65535 (exact max port) admits Step 9b.",
    )
    add(
        "d16-bnd-locator-blossom-port-65536-wire-string",
        ["SL-WIRE-010"],
        "raw_wire",
        {"object": {**card_bl_base, "links": [{"label": "blob", "url": f"blossom://example.org:65536/{_h32('b65536')}"}]}},
        "REFUSE",
        "WIRE_STRING",
        "draft.16: Blossom locator port == 65536 (> 65535) MUST refuse WIRE_STRING.",
    )
    n_p65 = _h32("d16-f2-p65535")
    ac_p65_p = {**ac_f2_p, "nonce": n_p65, "service_id": "https://sso.example.org:65535"}
    ac_p65 = sl.sign_envelope(ac_p65_p, [p256_sk], alg="fido2-es256", rp_id="example.org", origin="https://sso.example.org:65535", fido2_flags=0x05)
    add(
        "d16-bnd-rpid-service-port-65535-admit",
        ["SL-IDEN-010"],
        "auth_challenge",
        {"auth_proof": aps16[0], "chain": ch16, "challenge": ac_p65, "journal": _aj(n_p65, svc="https://sso.example.org:65535"), "manifests": {man16_h: man16}, "service_id": "https://sso.example.org:65535"},
        "ADMIT",
        None,
        "draft.16: FIDO2 AuthChallenge service_id with exact port 65535 admits.",
        module="webauthn-fido2",
    )
    n_p66 = _h32("d16-f2-p65536")
    ac_p66_p = {**ac_f2_p, "nonce": n_p66, "service_id": "https://sso.example.org:65536"}
    ac_p66 = sl.sign_envelope(ac_p66_p, [p256_sk], alg="fido2-es256", rp_id="example.org", origin="https://sso.example.org", fido2_flags=0x05)
    add(
        "d16-bnd-rpid-service-port-65536-refuse",
        ["SL-IDEN-010"],
        "auth_challenge",
        {"auth_proof": aps16[0], "chain": ch16, "challenge": ac_p66, "journal": _aj(n_p66, svc="https://sso.example.org:65536"), "manifests": {man16_h: man16}, "service_id": "https://sso.example.org:65536"},
        "REFUSE",
        "AUTH_CHALLENGE_INVALID",
        "draft.16: FIDO2 AuthChallenge service_id with port 65536 (> 65535) MUST refuse AUTH_CHALLENGE_INVALID.",
        module="webauthn-fido2",
    )

    # 6.2 compute_quota_debit fail-closed for missing max_tokens (L650) and missing amount on seallink/coins (L660)
    for qk_m, qu_m, cid_m in [
        ("seallink/tokens", "tokens", "d16-mut-quota-tokens-missing-max-tokens-refuse"),
        ("seallink/coins", "satoshis", "d16-mut-quota-coins-missing-amount-refuse"),
    ]:
        fx_qm = rm._base_invocation_fixture()
        gp_qm = copy.deepcopy(fx_qm["bundle"]["grants"][0]["payload"])
        gp_qm["executor"]["name"] = "id/station-a"
        gp_qm["capabilities"] = [{
            "action": "agent/tool",
            "quotas": [
                {"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:tools", "unit": "calls", "window": "term"},
                {"kind": qk_m, "max": "100", "resource": "station:id/station-a:tools", "unit": qu_m, "window": "term"},
            ],
            "target": "station:id/station-a:tools",
        }]
        g_qm = sl.sign_envelope(gp_qm, [fx_qm["_keys"]["alice_gr"]["sk"]])
        gid_qm = sl.object_id(gp_qm)
        itx_qm = fx_qm["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        fx_qm["chain"]["txs"][itx_qm]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_qm)).hex()
        fx_qm["bundle"]["grants"] = [g_qm]
        fx_qm["executor_cfg"]["name"] = "id/station-a"
        fx_qm["executor_cfg"].pop("pin", None)
        fx_qm["executor_cfg"]["actions"] = ["agent/tool"]
        fx_qm["executor_cfg"]["station_slot_bindings"] = {
            "station:id/station-a:tools": [{"name": "id/alice", "owner_policy": fx_qm["_alice_owner_pol"], "registration": fx_qm["_alice_reg"]}]
        }
        fx_qm["invocation"] = sl.sign_envelope({
            **fx_qm["invocation"]["payload"],
            "action": "agent/tool",
            "arguments": {"input_sha256": _h32(cid_m), "max_output_bytes": "128", "tool_name": "pytest"},
            "executor": {"key": fx_qm["executor_cfg"]["key"], "name": "id/station-a"},
            "proof_path": [{"grant_id": gid_qm, "issuance_txid": itx_qm}],
            "target": "station:id/station-a:tools",
        }, [fx_qm["_keys"]["agent_req"]["sk"]])
        add(
            cid_m,
            ["SL-GRNT-006"],
            "invocation",
            fx_qm,
            "REFUSE",
            "QUOTA_EXCEEDED",
            f"draft.16: {qk_m} quota without required argument MUST fail closed with QUOTA_EXCEEDED.",
        )
    # Also verify non-integer string quota argument fails closed with registered QUOTA_EXCEEDED (never leaking raw ValueError!)
    fx_qbad = rm._base_invocation_fixture()
    gp_qb = copy.deepcopy(fx_qbad["bundle"]["grants"][0]["payload"])
    gp_qb["capabilities"] = [{
        "action": "com.example/blob-put",
        "quotas": [{"kind": "seallink/bytes", "max": "1024", "resource": "blob:id/alice:b1", "unit": "bytes", "window": "term"}],
        "target": "blob:id/alice:b1",
    }]
    g_qb = sl.sign_envelope(gp_qb, [fx_qbad["_keys"]["alice_gr"]["sk"]])
    gid_qb = sl.object_id(gp_qb)
    itx_qb = fx_qbad["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_qbad["chain"]["txs"][itx_qb]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_qb)).hex()
    fx_qbad["bundle"]["grants"] = [g_qb]
    fx_qbad["executor_cfg"]["actions"] = ["com.example/blob-put"]
    fx_qbad["executor_cfg"]["action_profiles"] = {
        "com.example/blob-put": {
            "allows_bearer_session": False, "allows_executor_ref": False, "discloses_data": False,
            "external_mutation": True, "quota_consuming": True, "require_seal": True,
            "requires_contract": False, "risk_class": 1, "target_authority": "none",
            "target_regex": r"^blob:id/[a-z0-9-]+:[a-z0-9-]+$",
        }
    }
    fx_qbad["invocation"] = sl.sign_envelope({
        **fx_qbad["invocation"]["payload"],
        "action": "com.example/blob-put",
        "arguments": {"max_bytes": "not-a-number"},
        "proof_path": [{"grant_id": gid_qb, "issuance_txid": itx_qb}],
        "target": "blob:id/alice:b1",
    }, [fx_qbad["_keys"]["agent_req"]["sk"]])
    add(
        "d16-mut-quota-non-integer-arg-fail-closed-refuse",
        ["SL-GRNT-006"],
        "invocation",
        fx_qbad,
        "REFUSE",
        "QUOTA_EXCEEDED",
        "draft.16: Non-integer string quota argument on custom action MUST fail closed with registered QUOTA_EXCEEDED (never raw ValueError).",
    )

    # 6.3 JournalEntry uncertain settlement with released != 0 (FencedJournal.append L987 & raw_wire Step 8 L1511)
    unc_body = {
        "grant_id": _h32("unc-g"), "invocation_id": _h32("unc-i"), "outcome": "uncertain",
        "receipt_sha256": _h32("unc-r"), "recorded_at": now0,
        "settlements": [{
            "account": "own", "bucket_id": "term", "grant_id": _h32("unc-g"),
            "quota_kind": "seallink/count", "released": "1",
            "resource": "mailbox:id/alice:inbox", "settled": "0", "unit": "messages", "window": "term",
        }],
    }
    unc_jid = _h32("unc-jid")
    add(
        "d16-mut-journal-uncertain-settlement-released-nonzero-refuse",
        ["SL-GRNT-007"],
        "journal_entry_wire",
        {"body": unc_body, "journal_id": unc_jid, "kind": "settlement"},
        "REFUSE",
        "WIRE_MEMBER",
        "draft.16: FencedJournal.append MUST refuse WIRE_MEMBER for outcome='uncertain' settlement releasing non-zero quota.",
    )
    add(
        "d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse",
        ["SL-GRNT-007"],
        "raw_wire",
        {"object": {"body": unc_body, "journal_id": unc_jid, "kind": "settlement", "pos": 1, "prev_commitment": sl.journal_commit_init(unc_jid), "type": "seallink-journal-entry/1"}},
        "REFUSE",
        "WIRE_MEMBER",
        "draft.16: Standalone verify_wire_bytes MUST refuse WIRE_MEMBER for outcome='uncertain' JournalEntry with released != 0.",
    )

    # 6.4 Wire Step 8 & Step 9b semantic/boundary checks (L1460, L1517, L1539/1540, L1544, L1549, L1552/1553, L1618, L1621)
    ac_rp_mis_p = {**ac_f2_p, "rp_id": "other.example.org"}
    ac_rp_mis = sl.sign_envelope(ac_rp_mis_p, [p256_sk], alg="fido2-es256", rp_id="example.org", origin="https://sso.example.org", fido2_flags=0x05)
    add(
        "d16-mut-wire-fido2-payload-vs-policy-rpid-mismatch-refuse",
        ["SL-WIRE-012"],
        "raw_wire",
        {"object": ac_rp_mis},
        "REFUSE",
        "WIRE_SIGNATURE",
        "draft.16: FIDO2 AuthChallenge with payload.rp_id != signatures.policy.rp_id MUST refuse WIRE_SIGNATURE.",
        module="webauthn-fido2",
    )
    prov_pin_dup1 = {"name": "id/mail-prov-1", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]}
    prov_pin_dup2 = {"name": "id/mail-prov-2", "owner_policy": fx0["_alice_owner_pol"], "registration": {"txid": _h32("mp2-reg"), "vout": 0}}
    man_dup_prov = {
        "network": "main", "owner": "id/alice",
        "providers": [
            {"label": "primary", "provider": prov_pin_dup1, "service_type": "mail"},
            {"label": "primary", "provider": prov_pin_dup2, "service_type": "mail"},
        ],
        "seq": 1, "type": "seallink-manifest/1",
    }
    add(
        "d16-mut-wire-manifest-duplicate-provider-key-refuse",
        ["SL-WIRE-010"],
        "raw_wire",
        {"object": man_dup_prov},
        "REFUSE",
        "WIRE_MEMBER",
        "draft.16: Manifest with duplicate (service_type, label) in providers[] MUST refuse WIRE_MEMBER.",
    )
    c_eq_win = copy.deepcopy(c_rul)
    c_eq_win["window"] = {"not_after_height": 750000, "not_before_height": 750000}
    add(
        "d16-bnd-wire-contract-window-eq-refuse",
        ["SL-WIRE-010"],
        "raw_wire",
        {"object": c_eq_win},
        "REFUSE",
        "WIRE_INTEGER",
        "draft.16: Contract with window.not_after_height == window.not_before_height MUST refuse WIRE_INTEGER.",
    )
    c_dup_mci = {**copy.deepcopy(c_rul), "machine_clause_indices": [0, 0]}
    add(
        "d16-bnd-wire-contract-mci-dup-refuse",
        ["SL-WIRE-010"],
        "raw_wire",
        {"object": c_dup_mci},
        "REFUSE",
        "WIRE_INTEGER",
        "draft.16: Contract with duplicate machine_clause_indices [0, 0] MUST refuse WIRE_INTEGER.",
    )
    r_dup_dci = sl.sign_envelope({**r_p_ok, "details": {**r_p_ok["details"], "disclosed_clause_indices": [0, 0]}}, [eco_nr["iss_role"]["sk"]])
    add(
        "d16-bnd-wire-notary-ruling-dci-dup-refuse",
        ["SL-CONT-009"],
        "raw_wire",
        {"object": r_dup_dci},
        "REFUSE",
        "WIRE_INTEGER",
        "draft.16: Notary contract-ruling with duplicate disclosed_clause_indices [0, 0] MUST refuse WIRE_INTEGER.",
    )
    cr_eq_win_p = {**eco_c["item_env"]["payload"], "not_after_height": 750000, "not_before_height": 750000}
    add(
        "d16-bnd-wire-credential-window-eq-refuse",
        ["SL-WIRE-010"],
        "raw_wire",
        {"object": sl.sign_envelope(cr_eq_win_p, [eco_c["iss_role"]["sk"]])},
        "REFUSE",
        "WIRE_INTEGER",
        "draft.16: Credential with not_after_height == not_before_height MUST refuse WIRE_INTEGER.",
    )
    br_pol_t2 = {"keys": sl.canonical_branch_pair(_kp("t2b-a")["comp"], _kp("t2b-b")["comp"]), "kind": "branch", "template": "either_of_2"}
    spv_page_cur = {k: v for k, v in spv_page_main.items() if k not in ("next_header_checkpoint", "next_cursor", "final_owner_policy")}
    spv_page_cur["cursor_height"] = 0
    spv_page_cur["cursor_txid"] = _h32("t2-cur-tx")
    spv_page_cur["cursor_vout"] = 0
    add(
        "d16-mut-wire-tier2-final-owner-branch-refuse",
        ["SL-ARTF-005"],
        "raw_wire",
        {"object": {**spv_page_cur, "final_owner_policy": br_pol_t2, "has_more": False, "updates": []}},
        "REFUSE",
        "CHAIN_SCRIPT_UNSUPPORTED",
        "draft.16: Tier2NameHistoryPage with branch final_owner_policy MUST refuse CHAIN_SCRIPT_UNSUPPORTED.",
        module="artifact-notarization",
    )
    add(
        "d16-mut-wire-tier2-next-cursor-branch-refuse",
        ["SL-ARTF-005"],
        "raw_wire",
        {"object": {**spv_page_cur, "has_more": True, "next_cursor": {"height": 0, "owner_policy": br_pol_t2, "txid": _h32("nc-tx"), "vout": 0}, "updates": []}},
        "REFUSE",
        "CHAIN_SCRIPT_UNSUPPORTED",
        "draft.16: Tier2NameHistoryPage with branch next_cursor.owner_policy MUST refuse CHAIN_SCRIPT_UNSUPPORTED.",
        module="artifact-notarization",
    )

    # 6.5 check_rebracket exact future_bound_s == 600 ADMIT (L1833)
    fx_rb_eq = rm._base_invocation_fixture()
    rb_now = fx_rb_eq["chain"]["now"]
    fx_rb_eq["chain"]["rebracket_tip"] = {
        "first_sight": rb_now - 60, "hash": fx_rb_eq["chain"]["tip_hash"], "header_time": rb_now + 600,
        "height": fx_rb_eq["chain"]["tip_height"], "now": rb_now,
    }
    add(
        "d16-bnd-rebracket-future-bound-exact-600-admit",
        ["SL-LDGR-001"],
        "invocation",
        fx_rb_eq,
        "ADMIT",
        None,
        "draft.16: Step 12 rebracket_tip with header_time - now == future_bound_s (600) admits.",
    )

    # 6.6 verify_set_entry refusal branches (L2793, L2809, L2843, L2846) & verify_cert_entry_proof mismatch (L8430)
    add(
        "d16-mut-set-entry-bad-set-kind-refuse",
        ["SL-IDEN-005"],
        "set_entry",
        {"chain": ch_set16, "entry_proof": aps16[1], "owner_manifest": man_all4, "owner_name": "id/alice", "set_kind": "bogus"},
        "REFUSE",
        "WIRE_MEMBER",
        "draft.16: verify_set_entry with unknown set_kind MUST refuse WIRE_MEMBER.",
    )
    add(
        "d16-mut-set-entry-missing-owner-name-refuse",
        ["SL-IDEN-005"],
        "set_entry",
        {"chain": ch_set16, "entry_proof": aps16[1], "owner_manifest": man_all4, "owner_name": "id/no-such-set-owner", "set_kind": "auth"},
        "REFUSE",
        "NAME_NOT_FOUND",
        "draft.16: verify_set_entry for unregistered owner_name MUST refuse NAME_NOT_FOUND.",
    )
    ah_rk_coll, aps_rk_coll = rm.make_salted_auth_set(
        "id/alice",
        [{"alg": "bip340", "key": fx0["_keys"]["alice_gr"]["xonly"], "label": "rk-coll", "seal": aseal}],
        salt_prefix="d16-rk-coll",
    )
    ch_rk_coll = copy.deepcopy(ch16)
    man_rk_coll = rm.bind_sets_manifest(
        ch_rk_coll, "id/alice", fx0["_alice_owner_pol"], fx0["_alice_reg"],
        auth_head=ah_rk_coll, extra_link={"grant": fx0["_keys"]["alice_gr"]["xonly"]},
    )
    add(
        "d16-mut-set-entry-auth-collides-role-key-refuse",
        ["SL-IDEN-003"],
        "set_entry",
        {"chain": ch_rk_coll, "entry_proof": aps_rk_coll[0], "owner_manifest": man_rk_coll, "owner_name": "id/alice", "set_kind": "auth"},
        "REFUSE",
        "NAME_VALUE_INVALID",
        "draft.16: verify_set_entry(auth) whose BIP-340 key collides with active link.grant MUST refuse NAME_VALUE_INVALID.",
    )
    add(
        "d16-mut-set-entry-auth-collides-dormant-pin-refuse",
        ["SL-IDEN-003"],
        "set_entry",
        {"chain": ch_dorm, "entry_proof": aps_dorm[0], "owner_manifest": man_dorm, "owner_name": "id/alice", "set_kind": "auth"},
        "REFUSE",
        "NAME_VALUE_INVALID",
        "draft.16: verify_set_entry(auth) whose BIP-340 key collides with dormant link.notary={'p': H} MUST refuse NAME_VALUE_INVALID.",
    )
    st_c16_other = sl.sign_envelope({**st_c16["payload"], "seq": 2}, [fx0["_keys"]["alice_gr"]["sk"]])
    add(
        "d16-mut-cert-entry-proof-statement-mismatch-refuse",
        ["SL-IDEN-005", "SL-IDEN-006"],
        "cert_entry_proof",
        {"cert_proof": cproofs16[0], "chain": ch_set16, "owner_manifest": man_all4, "statement": st_c16_other},
        "REFUSE",
        "MANIFEST_MISMATCH",
        "draft.16: verify_cert_entry_proof where CertEntryProof does not match presented Statement MUST refuse MANIFEST_MISMATCH.",
    )

    # 6.7 verify_origin_and_status unrescued 0x0c unknown_preimage -> ORIGIN_STATUS_INCOMPLETE (kills L4926 wrong-code!)
    of_unresc = copy.deepcopy(of_r0)
    of_unresc["chain"]["names"]["id/child-leo"]["updates"].pop()  # remove 0x10 cancel update
    add(
        "d16-mut-origin-unrescued-unknown-0x0c-incomplete",
        ["SL-ORIG-013"],
        "origin_status",
        {"chain": of_unresc["chain"], "origin_bundle": of_unresc["origin_bundle"], "trusted_origin_issuer_pins": of_unresc["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "draft.16: Unrescued matured 0x0c spend with unknown preimage MUST refuse ORIGIN_STATUS_INCOMPLETE.",
    )
    of_unresc_pend = copy.deepcopy(of_unresc)
    of_unresc_pend["chain"]["txs"][unk_0c_tx]["confirmed_height"] = 750050  # deadline 750194 > tip 750100 -> still pending at L4934!
    add(
        "d16-mut-origin-still-pending-unknown-0x0c-incomplete",
        ["SL-ORIG-013"],
        "origin_status",
        {"chain": of_unresc_pend["chain"], "origin_bundle": of_unresc_pend["origin_bundle"], "trusted_origin_issuer_pins": of_unresc_pend["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "draft.16: Still-pending (unmatured) 0x0c spend with unknown preimage at tip MUST refuse ORIGIN_STATUS_INCOMPLETE.",
    )

    # 6.8 verify_ward_approvals duplicate guardian signer pubkey across 2 distinct slots -> GUARDIAN_INACTIVE (L5628)
    of_dup_g = rm._base_origin_fixture()
    ch_dg = of_dup_g["chain"]
    g_shared_k = of_dup_g["_keys"]["g1_gr"]
    g2_own_dg = rm._kp("o-g2-own")
    g2_seal_dg = _kp("d16-dg-g2-seal")
    g2_pin_dg = {"name": "id/parent-b", "owner_policy": {"kind": "key", "pk": g2_own_dg["comp"]}, "registration": {"txid": rm._h32("g2-reg"), "vout": 0}}
    act_pol_2 = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(of_dup_g["_keys"]["disp"]["comp"], g2_seal_dg["comp"])}
    g2_rec_p = {
        "active_policy": act_pol_2, "active_vout": 0, "activation_mode": "initial",
        "genesis": GENESIS_MAIN, "guardian": g2_pin_dg,
        "issuer": of_dup_g["origin_bundle"]["origin"]["payload"]["issuer"],
        "network": "main", "origin_id": of_dup_g["_origin_id"],
        "prev_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "revision": 1, "slot": 2,
        "term": {"ceiling_height": 1750000, "mode": "calendar", "not_after_unix": of_dup_g["_maj_unix"]},
        "type": "seallink-guardian/1",
    }
    g2_rec_dg = sl.sign_envelope(g2_rec_p, [of_dup_g["_keys"]["reg_cred"]["sk"]])
    g2_assent_dg = sl.sign_envelope({
        "expires_at": 1795400000, "genesis": GENESIS_MAIN, "issued_at": 1795220000,
        "network": "main", "nonce": _h32("dg-g2-assent"), "party_id": "slot-2",
        "party_name": "id/parent-b", "party_role": "guardian",
        "target_id": sl.object_id(g2_rec_p), "target_type": "seallink-guardian/1", "type": "seallink-assent/1",
    }, [g_shared_k["sk"]])
    g2_init_tx = _h32("dg-g2-init-0x12")
    ch_dg["names"]["id/parent-b"] = sv.make_name_history(
        "id/parent-b", g2_pin_dg["registration"], g2_pin_dg["owner_policy"],
        {"link": {"grant": g_shared_k["xonly"]}}, first_height=748000, update_height=748600,
    )
    ch_dg["txs"][rm._h32("os2-vac")]["outputs"]["0"]["spent_by_txid"] = g2_init_tx
    ch_dg["txs"][g2_init_tx] = {
        "confirmed_height": 749020, "opreturn_hex": sl.encode_opreturn(0x12, sl.content_addr(g2_rec_dg)).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(act_pol_2)}},
    }
    of_dup_g["origin_bundle"]["guardian_records"].append(g2_rec_dg)
    of_dup_g["origin_bundle"]["guardian_assents"].append(g2_assent_dg)
    of_dup_g["origin_bundle"]["initial_guardian_disclosures"]["2"] = {"name_pin": g2_pin_dg, "salt_hex": rm._h32("salt-g2")}
    w_assent_p = {
        "expires_at": 1795400000, "genesis": GENESIS_MAIN,
        "guardian_context": {"event_class": "contract_assent", "origin_id": of_dup_g["_origin_id"], "revision": 1, "ward_name": "id/child-leo"},
        "issued_at": 1795220000, "network": "main", "nonce": _h32("dg-wa-n"),
        "party_id": "student-1", "party_name": "id/child-leo", "party_role": "student_ward",
        "target_id": sl.object_id(of_dup_g["contract"]), "target_type": "seallink-contract/1", "type": "seallink-assent/1",
    }
    w_assent_dup_g = sl.sign_guardian_envelope(w_assent_p, [
        {"guardian_name": "id/parent-a", "revision": 1, "signers": [g_shared_k["sk"]], "slot": 1},
        {"guardian_name": "id/parent-b", "revision": 1, "signers": [g_shared_k["sk"]], "slot": 2},
    ])
    add(
        "d16-mut-ward-duplicate-guardian-signer-pk-across-slots-refuse",
        ["SL-ORIG-005"],
        "assent",
        {"assent": w_assent_dup_g, "chain": ch_dg, "contract": of_dup_g["contract"], "origin_bundle": of_dup_g["origin_bundle"], "trusted_origin_issuer_pins": of_dup_g["trusted_origin_issuer_pins"]},
        "REFUSE",
        "GUARDIAN_INACTIVE",
        "draft.16: Two distinct guardian slots signing with the same BIP-340 pubkey MUST refuse GUARDIAN_INACTIVE.",
    )

    # 6.9 verify_log_checkpoint / verify_log_fraud / _resolve_rec_b_height (L6668, L6932, L6959, L7068..7268)
    add(
        "d16-mut-log-checkpoint-genesis-unexpected-pred-chain-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": eco_f["chain_at_cp2"], "checkpoint": eco_f["cp2_env"], "checkpoint_txid": eco_f["cp2_tx"], "predecessor_chain": [{"checkpoint": eco_f["cp1_env"], "checkpoint_txid": eco_f["cp1_tx"]}]},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.16: Non-handover genesis log checkpoint with non-empty predecessor_chain MUST refuse CHAIN_FRAME_INVALID.",
    )
    fraud_m2_base = {
        "batch_proof": eco_f["b3_proof"],
        "checkpoints_proof": sl.rfc9162_inclusion_proof(eco_f["leaves_3"], 2),
        "cp_a": eco_f["cp3_env"], "cp_a_txid": eco_f["cp3_tx"],
        "cp_b": cp4_f2_env, "cp_b_txid": eco_f["cp4_tx"],
        "fraud_mode": "revocation_omission", "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco_f["gen_op"], "log_id": eco_f["log_id"],
        "network": "main", "rec_b": forged_reinst2, "revocation": eco_f["rev1_env"],
        "role": "notary", "smt_proof": sl.smt_prove(kv4_f2, eco_f["denial_key"]),
        "type": "seallink-log-fraud/1",
    }
    add(
        "d16-mut-log-fraud-genesis-unexpected-pred-chain-refuse",
        ["SL-CONT-013"],
        "log_fraud",
        {"chain": ch_f2, "fraud": {**fraud_m2_base, "predecessor_chain": [{"checkpoint": eco_f["cp1_env"], "checkpoint_txid": eco_f["cp1_tx"]}]}},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.16: Non-handover genesis log fraud proof carrying predecessor_chain MUST refuse CHAIN_FRAME_INVALID.",
    )
    cp3_bad_gen_p = {**eco_f["cp3_env"]["payload"], "genesis_seal_outpoint": {"txid": _h32("wrong-gen"), "vout": 0}}
    cp3_bad_gen = sl.sign_envelope(cp3_bad_gen_p, [eco_f["iss_role"]["sk"]])
    lvs3_bg = eco_f["leaves_2"] + [sl.ckpt_leaf(3, sl.object_id(cp3_bad_gen_p))]
    cp4_bg_p = {**cp4_f2_env["payload"], "checkpoints_root": sl.rfc9162_mth(lvs3_bg).hex(), "prev_checkpoint_id": sl.object_id(cp3_bad_gen_p)}
    cp4_bg = sl.sign_envelope(cp4_bg_p, [eco_f["iss_role"]["sk"]])
    ch_f2_bg = copy.deepcopy(ch_f2)
    ch_f2_bg["txs"][eco_f["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_bad_gen)).hex()
    ch_f2_bg["txs"][eco_f["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_bg)).hex()
    add(
        "d16-mut-log-fraud-cp-genesis-outpoint-mismatch-refuse",
        ["SL-CONT-013"],
        "log_fraud",
        {"chain": ch_f2_bg, "fraud": {**fraud_m2_base, "checkpoints_proof": sl.rfc9162_inclusion_proof(lvs3_bg, 2), "cp_a": cp3_bad_gen, "cp_b": cp4_bg}},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.16: Log fraud proof whose cp_a.genesis_seal_outpoint != fraud.genesis_seal_outpoint MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Build 4-checkpoint chain where forged_reinst2 is committed in cp3's batch (seq_ib=3) AND cp4's batch (seq_ib=4) for exact _resolve_rec_b_height boundary tests!
    eco_rb = bd11._build_log_ecosystem("d16-rb-inc", role="notary", with_4_checkpoints=True)
    fr_rb = sl.sign_envelope(eco_rb["reinst2_env"]["payload"], [_kp("d16-rb-stranger")["sk"]])
    fr_rb_ca = sl.content_addr(fr_rb)
    e_rev_rb = sl.log_entry_digest(0x02, sl.content_addr(eco_rb["rev1_env"]))
    e_fr_rb = sl.log_entry_digest(0x03, fr_rb_ca)
    b3_r, b3_pfs = sl.build_log_batch_root([e_rev_rb, e_fr_rb])
    b4_r, b4_pfs = sl.build_log_batch_root([e_fr_rb])
    kv4_rb = {eco_rb["denial_key"]: fr_rb_ca}
    cp3_rb_p = {**eco_rb["cp3_env"]["payload"], "batch_count": 2, "batch_root": b3_r, "cumulative_entries_count": 3}
    cp3_rb = sl.sign_envelope(cp3_rb_p, [eco_rb["iss_role"]["sk"]])
    cp3_rb_oid = sl.object_id(cp3_rb_p)
    lvs3_rb = eco_rb["leaves_2"] + [sl.ckpt_leaf(3, cp3_rb_oid)]
    cp4_rb_p = {**eco_rb["cp4_env"]["payload"], "batch_count": 1, "batch_root": b4_r, "checkpoints_root": sl.rfc9162_mth(lvs3_rb).hex(), "cumulative_entries_count": 4, "denials_root": sl.smt_root(kv4_rb), "prev_checkpoint_id": cp3_rb_oid}
    cp4_rb = sl.sign_envelope(cp4_rb_p, [eco_rb["iss_role"]["sk"]])
    ch_rb_inc = copy.deepcopy(eco_rb["chain"])
    ch_rb_inc["txs"][eco_rb["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_rb)).hex()
    ch_rb_inc["txs"][eco_rb["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_rb)).hex()
    inc_at_cp3 = {"batch_proof": b3_pfs[e_fr_rb], "checkpoint": cp3_rb, "checkpoint_txid": eco_rb["cp3_tx"], "checkpoints_proof": sl.rfc9162_inclusion_proof(lvs3_rb, 2)}
    inc_at_cp4 = {"batch_proof": b4_pfs[e_fr_rb], "checkpoint": cp4_rb, "checkpoint_txid": eco_rb["cp4_tx"]}
    m2_rb_base = {
        "batch_proof": b3_pfs[e_rev_rb], "checkpoints_proof": sl.rfc9162_inclusion_proof(lvs3_rb, 2),
        "cp_a": cp3_rb, "cp_a_txid": eco_rb["cp3_tx"], "cp_b": cp4_rb, "cp_b_txid": eco_rb["cp4_tx"],
        "fraud_mode": "revocation_omission", "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco_rb["gen_op"], "log_id": eco_rb["log_id"],
        "network": "main", "rec_b": fr_rb, "revocation": eco_rb["rev1_env"],
        "role": "notary", "smt_proof": sl.smt_prove(kv4_rb, eco_rb["denial_key"]),
        "type": "seallink-log-fraud/1",
    }
    # Mode 2 rec_b_inclusion at seq_ib == seq_a (3 == 3, kills >= -> >!) and seq_ib == seq_b (4 == 4, kills <= -> <!) -> ADMIT!
    add(
        "d16-bnd-log-fraud-m2-rec-b-inc-seq-eq-seq-a-admit",
        ["SL-CONT-013"],
        "log_fraud",
        {"chain": ch_rb_inc, "fraud": {**m2_rb_base, "rec_b_inclusion": inc_at_cp3}, "journal": {"journal_id": _h32("d16-rb-j1")}},
        "ADMIT",
        None,
        "draft.16: Mode 2 rec_b_inclusion at exact seq_ib == seq_a admits.",
    )
    add(
        "d16-bnd-log-fraud-m2-rec-b-inc-seq-eq-seq-b-admit",
        ["SL-CONT-013"],
        "log_fraud",
        {"chain": ch_rb_inc, "fraud": {**m2_rb_base, "rec_b_inclusion": inc_at_cp4}, "journal": {"journal_id": _h32("d16-rb-j2")}},
        "ADMIT",
        None,
        "draft.16: Mode 2 rec_b_inclusion at exact seq_ib == seq_b admits.",
    )
    # Wrong log_id in rec_b_inclusion -> CHAIN_FRAME_INVALID; invalid batch proof -> CHAIN_FRAME_INVALID
    add(
        "d16-mut-log-fraud-rec-b-inc-wrong-log-id-refuse",
        ["SL-CONT-013"],
        "log_fraud",
        {"chain": ch_rb_inc, "fraud": {**m2_rb_base, "rec_b_inclusion": {**inc_at_cp4, "checkpoint": eco_f["cp4_env"], "checkpoint_txid": eco_f["cp4_tx"]}}},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.16: rec_b_inclusion pointing to another log_id MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d16-mut-log-fraud-rec-b-inc-bad-proof-refuse",
        ["SL-CONT-013"],
        "log_fraud",
        {"chain": ch_rb_inc, "fraud": {**m2_rb_base, "rec_b_inclusion": {**inc_at_cp4, "batch_proof": b3_pfs[e_rev_rb]}}},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.16: rec_b_inclusion with non-matching batch_proof MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Mode 3 present-slot rec_b_inclusion at seq_ib == seq_a (3 == 3, violates strict seq_ib > seq_a!) -> REFUSE CHAIN_FRAME_INVALID!
    m3_rb_base = {
        "checkpoints_proof": sl.rfc9162_inclusion_proof(lvs3_rb, 2),
        "cp_a": cp3_rb, "cp_a_txid": eco_rb["cp3_tx"], "cp_b": cp4_rb, "cp_b_txid": eco_rb["cp4_tx"],
        "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco_rb["gen_op"], "log_id": eco_rb["log_id"],
        "network": "main", "rec_a": eco_rb["rev1_env"], "rec_b": fr_rb,
        "rec_b_inclusion": inc_at_cp3, "role": "notary",
        "smt_proof_a": sl.smt_prove(eco_rb["kv3"], eco_rb["denial_key"]),
        "smt_proof_b": sl.smt_prove(kv4_rb, eco_rb["denial_key"]),
        "type": "seallink-log-fraud/1",
    }
    add(
        "d16-bnd-log-fraud-m3-rec-b-inc-seq-eq-seq-a-refuse",
        ["SL-CONT-013"],
        "log_fraud",
        {"chain": ch_rb_inc, "fraud": m3_rb_base},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.16: Mode 3 illegal_reversion rec_b_inclusion at seq_ib == seq_a (not strictly > seq_a) MUST refuse CHAIN_FRAME_INVALID.",
    )

    # 6.10 verify_statement FIDO2 device presence='uv' with UP-only 0x01 flags -> WIRE_SIGNATURE (L8632)
    st_f2_up = sl.sign_envelope({
        "genesis": GENESIS_MAIN,
        "issuer": {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]},
        "network": "main", "not_after": now0 + 600, "not_before": now0, "seq": 1,
        "statement_kind": "transport-binding",
        "subject": {"endpoint": "ssh://alice.example.org", "key_alg": "ed25519", "key_hex": ed_pk, "transport": "ssh"},
        "type": "seallink-statement/1",
    }, [p256_sk], alg="fido2-es256", rp_id="seallink.local", fido2_flags=0x01)
    add(
        "d16-mut-statement-fido2-device-uv-missing-refuse",
        ["SL-WIRE-012", "SL-IDEN-006"],
        "statement",
        {"chain": ch16, "device_proof": dps16[0], "owner_manifest": man16, "statement": st_f2_up},
        "REFUSE",
        "WIRE_SIGNATURE",
        "draft.16: FIDO2 device statement with UP-only flags (0x01) against DeviceEntry presence='uv' MUST refuse WIRE_SIGNATURE.",
        module="webauthn-fido2",
    )

    # 6.11 _verify_named_recipient_auth 2-of-2 signer policy on recipient.mode='name' -> WIRE_SIGNATURE before seal check (L8839)
    fx_q5_2of2 = rm._base_invocation_fixture()
    ag_22_reg = fx_q5_2of2["chain"]["names"]["id/alice-acct-agent"]["registration"]
    ag_22_pol = fx_q5_2of2["chain"]["names"]["id/alice-acct-agent"]["updates"][-1]["owner_policy"]
    gp_22 = copy.deepcopy(fx_q5_2of2["bundle"]["grants"][0]["payload"])
    gp_22["recipient"] = {"mode": "name", "name": "id/alice-acct-agent", "owner_policy": ag_22_pol, "registration": ag_22_reg}
    g_22 = sl.sign_envelope(gp_22, [fx_q5_2of2["_keys"]["alice_gr"]["sk"]])
    gid_22 = sl.object_id(gp_22)
    itx_22 = fx_q5_2of2["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_q5_2of2["chain"]["txs"][itx_22]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_22)).hex()
    fx_q5_2of2["bundle"]["grants"] = [g_22]
    k_a_22 = fx_q5_2of2["_keys"]["agent_req"]
    k_b_22 = next(_kp(f"d16-name-2of2-{i}") for i in range(64) if _kp(f"d16-name-2of2-{i}")["xonly"] > k_a_22["xonly"])
    # Mark auth seal spent so removing L8839 falls through to _verify_salted_set_entry_proof -> SEAL_SPENT instead of WIRE_SIGNATURE!
    a_seal_22 = fx_q5_2of2["bundle"]["recipient_auth_proof"]["entry"]["seal"]
    fx_q5_2of2["chain"]["txs"][a_seal_22["txid"]]["outputs"][str(a_seal_22["vout"])]["spent_by_txid"] = _h32("d16-2of2-auth-spend")
    fx_q5_2of2["chain"]["txs"][_h32("d16-2of2-auth-spend")] = {"confirmed_height": 750000, "outputs": {}}
    fx_q5_2of2["invocation"] = sl.sign_envelope(
        {**fx_q5_2of2["invocation"]["payload"], "proof_path": [{"grant_id": gid_22, "issuance_txid": itx_22}]},
        [k_a_22["sk"], k_b_22["sk"]],
        m=2,
    )
    add(
        "d16-mut-named-recipient-2of2-sig-policy-refuse",
        ["SL-GRNT-001", "SL-WIRE-013"],
        "invocation",
        fx_q5_2of2,
        "REFUSE",
        "WIRE_SIGNATURE",
        "draft.16: Invocation for recipient.mode='name' signed with 2-of-2 SignatureSet MUST refuse WIRE_SIGNATURE before auth-entry seal check.",
    )

    # 6.12 Exact not_after_unix boundaries across framework (L9526/9527), contract (L9579/9580, L10520), and grant (L9839, L10623)
    fx_fw_nau = rm._contract_fx()
    fw_now = fx_fw_nau["chain"]["now"]
    fw_seal_tx = _h32("d16-fw-seal-tx")
    fw_seal_pol = {"kind": "key", "pk": _kp("d16-fw-seal")["comp"]}
    fx_fw_nau["chain"]["txs"][fw_seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(fw_seal_pol)}}}
    fw_obj_nau = {
        "clause_commitments": [_h32("fw-cl-0")], "contract_salt": _h32("fw-csalt"), "genesis": GENESIS_MAIN,
        "machine_clause_indices": [], "network": "main",
        "parties": copy.deepcopy(fx_fw_nau["bundle"]["contract"]["parties"]),
        "profile": "org.seallink/agent-session-v1",
        "seal": {"script_policy": fw_seal_pol, "txid": fw_seal_tx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 780000, "not_after_unix": fw_now, "not_before_height": 749000},
    }
    fw_id_nau = sl.object_id(fw_obj_nau)
    c_fw_nau = {**copy.deepcopy(fx_fw_nau["bundle"]["contract"]), "framework_id": fw_id_nau, "window": {"not_after_height": 770000, "not_after_unix": fw_now + 100, "not_before_height": 749000}}
    cid_fw_nau = sl.object_id(c_fw_nau)
    fx_fw_nau["bundle"]["framework_contract"] = fw_obj_nau
    fx_fw_nau["bundle"]["contract"] = c_fw_nau
    fx_fw_nau["bundle"]["contract_assents"] = [
        sl.sign_envelope({**a["payload"], "target_id": cid_fw_nau}, [fx_fw_nau["_keys"]["alice_gr"]["sk"] if a["payload"]["party_id"] == "client-1" else fx_fw_nau["_keys"]["agent_req"]["sk"]])
        for a in fx_fw_nau["bundle"]["contract_assents"]
    ]
    gp_fw_nau = {**fx_fw_nau["bundle"]["grants"][0]["payload"], "contract_id": cid_fw_nau}
    g_fw_nau = sl.sign_envelope(gp_fw_nau, [fx_fw_nau["_keys"]["alice_gr"]["sk"]])
    gid_fw_nau = sl.object_id(gp_fw_nau)
    itx_fw_nau = fx_fw_nau["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_fw_nau["chain"]["txs"][itx_fw_nau]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_fw_nau)).hex()
    fx_fw_nau["bundle"]["grants"] = [g_fw_nau]
    fx_fw_nau["invocation"] = sl.sign_envelope({**fx_fw_nau["invocation"]["payload"], "proof_path": [{"grant_id": gid_fw_nau, "issuance_txid": itx_fw_nau}]}, [fx_fw_nau["_keys"]["agent_req"]["sk"]])
    add(
        "d16-bnd-framework-not-after-unix-exact-eq-refuse",
        ["SL-GRNT-004"],
        "invocation",
        fx_fw_nau,
        "REFUSE",
        "GRANT_WINDOW_CLOSED",
        "draft.16: Invocation at chain.now == framework.window.not_after_unix MUST refuse GRANT_WINDOW_CLOSED.",
    )
    fx_c_nau = rm._contract_fx()
    c_nau_now = fx_c_nau["chain"]["now"]
    c_nau_obj = {**copy.deepcopy(fx_c_nau["bundle"]["contract"]), "window": {"not_after_height": 770000, "not_after_unix": c_nau_now, "not_before_height": 749000}}
    cid_cnau = sl.object_id(c_nau_obj)
    fx_c_nau["bundle"]["contract"] = c_nau_obj
    fx_c_nau["bundle"]["contract_assents"] = [
        sl.sign_envelope({**a["payload"], "target_id": cid_cnau}, [fx_c_nau["_keys"]["alice_gr"]["sk"] if a["payload"]["party_id"] == "client-1" else fx_c_nau["_keys"]["agent_req"]["sk"]])
        for a in fx_c_nau["bundle"]["contract_assents"]
    ]
    gp_cnau = {**fx_c_nau["bundle"]["grants"][0]["payload"], "contract_id": cid_cnau}
    g_cnau = sl.sign_envelope(gp_cnau, [fx_c_nau["_keys"]["alice_gr"]["sk"]])
    gid_cnau = sl.object_id(gp_cnau)
    itx_cnau = fx_c_nau["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_c_nau["chain"]["txs"][itx_cnau]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_cnau)).hex()
    fx_c_nau["bundle"]["grants"] = [g_cnau]
    fx_c_nau["invocation"] = sl.sign_envelope({**fx_c_nau["invocation"]["payload"], "proof_path": [{"grant_id": gid_cnau, "issuance_txid": itx_cnau}]}, [fx_c_nau["_keys"]["agent_req"]["sk"]])
    add(
        "d16-bnd-contract-not-after-unix-exact-eq-refuse",
        ["SL-GRNT-004"],
        "invocation",
        fx_c_nau,
        "REFUSE",
        "GRANT_WINDOW_CLOSED",
        "draft.16: Invocation at chain.now == contract.window.not_after_unix MUST refuse GRANT_WINDOW_CLOSED.",
    )
    fx_g_nau_eq = copy.deepcopy(fx_h04)
    fx_g_nau_eq["chain"]["now"] = now0 + 100
    fx_g_nau_eq["chain"]["tip_header_time"] = now0 + 40
    fx_g_nau_eq["chain"]["tip_first_sight"] = now0 + 40
    fx_g_nau_eq["invocation"] = sl.sign_envelope({**fx_g_nau_eq["invocation"]["payload"], "iat": now0 + 100, "exp": now0 + 200}, [fx_h04["_keys"]["agent_req"]["sk"]])
    add(
        "d16-bnd-grant-not-after-unix-exact-eq-refuse",
        ["SL-GRNT-004"],
        "invocation",
        fx_g_nau_eq,
        "REFUSE",
        "GRANT_WINDOW_CLOSED",
        "draft.16: Invocation at chain.now == grant.not_after_unix MUST refuse GRANT_WINDOW_CLOSED.",
    )
    # Also test exact chain.now == not_after_unix via session_open so _verify_backing_grant_chain (L9523/9524, L9576/9577, L9836) is directly exercised unshadowed by admit_and_reserve Step 12!
    for label_so_nau, fx_so_nau, gid_so_nau, itx_so_nau, q_so_nau, cid_so_nau in [
        ("framework", fx_fw_nau, gid_fw_nau, itx_fw_nau, [{"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}], "d16-bnd-session-open-framework-not-after-unix-exact-eq-refuse"),
        ("contract", fx_c_nau, gid_cnau, itx_cnau, [{"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}], "d16-bnd-session-open-contract-not-after-unix-exact-eq-refuse"),
        ("grant", fx_g_nau_eq, sl.object_id(g_h04["payload"]), fx_h04["invocation"]["payload"]["proof_path"][0]["issuance_txid"], [], "d16-bnd-session-open-grant-not-after-unix-exact-eq-refuse"),
    ]:
        t_now_s = fx_so_nau["chain"]["now"]
        so_nau_env = sl.sign_envelope({
            "executor": fx_so_nau["invocation"]["payload"]["executor"], "exp": t_now_s + 60, "genesis": GENESIS_MAIN, "iat": t_now_s,
            "network": "main", "nonce": _h32(f"d16-so-nau-{label_so_nau}"), "op": "open",
            "proof_path": [{"grant_id": gid_so_nau, "issuance_txid": itx_so_nau}],
            "quotas": q_so_nau, "slot_binding": f"slot:nau-{label_so_nau}", "type": "seallink-session-open/1",
        }, [fx_so_nau["_keys"]["agent_req"]["sk"]])
        add(
            cid_so_nau,
            ["SL-GRNT-004", "SL-GRNT-012"],
            "session_lifecycle",
            {
                "executor_cfg": fx_so_nau["executor_cfg"],
                "journal": {"journal_id": _h32(f"d16-j-nau-{label_so_nau}")},
                "steps": [
                    {"bundle": fx_so_nau["bundle"], "chain": fx_so_nau["chain"], "kind": "session_open", "label": f"open-nau-{label_so_nau}", "session_open": so_nau_env, "want_refusal": "GRANT_WINDOW_CLOSED", "want_verdict": "REFUSE"},
                ],
            },
            "ADMIT",
            None,
            f"draft.16: session_open at exact chain.now == {label_so_nau}.not_after_unix MUST refuse GRANT_WINDOW_CLOSED (not SESSION_INVALID).",
            module="bearer-sessions",
        )

    # 6.13 Depth-2 exact_name min_presence == rrule.min_presence ('up' == 'up') ADMIT (kills L9772 >= -> >!)
    fx_d2_eq_mp = _d2_mono_fx(parent_mp="up", child_mp="up")
    ag_eq_tx = _h32("d16-d2-eq-aseal")
    ag_eq_spol = {"kind": "key", "pk": _kp("d16-d2-eq-s")["comp"]}
    fx_d2_eq_mp["chain"]["txs"][ag_eq_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(ag_eq_spol)}}}
    ag_eq_ah, ag_eq_aps = rm.make_salted_auth_set(
        "id/alice-acct-agent",
        [{"alg": "fido2-es256", "key": p256_pk, "label": "ag-up", "presence": "up", "rp_id": "seallink.local", "seal": {"script_policy": ag_eq_spol, "txid": ag_eq_tx, "vout": 0}}],
        salt_prefix="d16-d2-eq",
    )
    ag_eq_reg = fx_d2_eq_mp["chain"]["names"]["id/alice-acct-agent"]["registration"]
    ag_eq_pol = fx_d2_eq_mp["chain"]["names"]["id/alice-acct-agent"]["updates"][-1]["owner_policy"]
    ag_eq_man = rm.bind_sets_manifest(fx_d2_eq_mp["chain"], "id/alice-acct-agent", ag_eq_pol, ag_eq_reg, auth_head=ag_eq_ah)
    fx_d2_eq_mp["bundle"]["recipient_manifest"] = ag_eq_man
    fx_d2_eq_mp["bundle"]["recipient_auth_proof"] = ag_eq_aps[0]
    fx_d2_eq_mp["invocation"] = sl.sign_envelope(fx_d2_eq_mp["invocation"]["payload"], [p256_sk], alg="fido2-es256", rp_id="seallink.local", fido2_flags=0x01)
    add(
        "d16-bnd-d2-exact-name-min-presence-equal-up-admit",
        ["SL-GRNT-010"],
        "invocation",
        fx_d2_eq_mp,
        "ADMIT",
        None,
        "draft.16: Depth-2 exact_name child with min_presence=='up' equal to parent template min_presence=='up' admits.",
        module="webauthn-fido2",
    )

    # 6.14 Session lifecycle: contract/grant not_after_unix == now (L10520, L10623), _verify_issuance_anchor_live exact boundaries (L10565, L10584, L10590, L10592), & executor_ref bearer checks (L10939..10969)
    # (a) Backing grant not_after_unix == now0 + 100 at bearer use -> SESSION_INVALID (L10623)
    so_h04_ok = sl.sign_envelope({**so_h04_wide["payload"], "exp": now0 + 100, "nonce": _h32("d16-h04-so-ok")}, [fx_h04["_keys"]["agent_req"]["sk"]])
    ch_h04_at_nau = copy.deepcopy(fx_h04["chain"])
    ch_h04_at_nau["now"] = now0 + 100
    ch_h04_at_nau["tip_header_time"] = now0 + 40
    ch_h04_at_nau["tip_first_sight"] = now0 + 40
    ch_h04_at_nau_m1 = copy.deepcopy(fx_h04["chain"])
    ch_h04_at_nau_m1["now"] = now0 + 99
    ch_h04_at_nau_m1["tip_header_time"] = now0 + 40
    ch_h04_at_nau_m1["tip_first_sight"] = now0 + 40
    add(
        "d16-bnd-session-grant-not-after-unix-exact-eq-refuse",
        ["SL-GRNT-004", "SL-GRNT-012"],
        "session_lifecycle",
        {
            "executor_cfg": fx_h04["executor_cfg"],
            "journal": {"journal_id": _h32("d16-snau-j")},
            "steps": [
                {"bundle": fx_h04["bundle"], "chain": fx_h04["chain"], "kind": "session_open", "label": "open", "session_open": so_h04_ok, "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "msg-1"}, "chain": ch_h04_at_nau_m1, "grant_env": g_h04, "kind": "bearer_session", "label": "use-now-m1-admit", "manifests": fx_h04["bundle"]["manifests"], "slot_binding": "slot:h04", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "msg-1"}, "chain": ch_h04_at_nau, "grant_env": g_h04, "kind": "bearer_session", "label": "use-now-eq-refuse", "manifests": fx_h04["bundle"]["manifests"], "slot_binding": "slot:h04", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "draft.16: Bearer session admits at now == grant.not_after_unix - 1 and refuses SESSION_INVALID at exact now == grant.not_after_unix.",
        module="bearer-sessions",
    )
    # (b) Backing contract.window.not_after_unix == now at bearer use -> SESSION_INVALID (L10520)
    fx_scn = rm._contract_fx()
    c_scn = {**copy.deepcopy(fx_scn["bundle"]["contract"]), "window": {"not_after_height": 770000, "not_after_unix": now0 + 100, "not_before_height": 749000}}
    cid_scn = sl.object_id(c_scn)
    fx_scn["bundle"]["contract"] = c_scn
    fx_scn["bundle"]["contract_assents"] = [
        sl.sign_envelope({**a["payload"], "target_id": cid_scn}, [fx_scn["_keys"]["alice_gr"]["sk"] if a["payload"]["party_id"] == "client-1" else fx_scn["_keys"]["agent_req"]["sk"]])
        for a in fx_scn["bundle"]["contract_assents"]
    ]
    gp_scn = {**fx_scn["bundle"]["grants"][0]["payload"], "contract_id": cid_scn}
    g_scn = sl.sign_envelope(gp_scn, [fx_scn["_keys"]["alice_gr"]["sk"]])
    gid_scn = sl.object_id(gp_scn)
    itx_scn = fx_scn["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_scn["chain"]["txs"][itx_scn]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_scn)).hex()
    fx_scn["bundle"]["grants"] = [g_scn]
    so_scn = sl.sign_envelope({
        "executor": fx_scn["invocation"]["payload"]["executor"], "exp": now0 + 100, "genesis": GENESIS_MAIN, "iat": now0,
        "network": "main", "nonce": _h32("d16-scn-so"), "op": "open", "proof_path": [{"grant_id": gid_scn, "issuance_txid": itx_scn}],
        "quotas": [{"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}],
        "slot_binding": "slot:scn", "type": "seallink-session-open/1",
    }, [fx_scn["_keys"]["agent_req"]["sk"]])
    ch_scn_eq = copy.deepcopy(fx_scn["chain"])
    ch_scn_eq["now"] = now0 + 100
    ch_scn_eq["tip_header_time"] = now0 + 40
    ch_scn_eq["tip_first_sight"] = now0 + 40
    add(
        "d16-bnd-session-contract-not-after-unix-exact-eq-refuse",
        ["SL-GRNT-004", "SL-GRNT-012"],
        "session_lifecycle",
        {
            "executor_cfg": fx_scn["executor_cfg"],
            "journal": {"journal_id": _h32("d16-scn-j")},
            "steps": [
                {"bundle": fx_scn["bundle"], "chain": fx_scn["chain"], "kind": "session_open", "label": "open", "session_open": so_scn, "want_verdict": "ADMIT"},
                {"action": "agent/session", "arguments": {}, "chain": ch_scn_eq, "contract_env": c_scn, "disclosed_clauses": fx_scn["bundle"]["disclosed_clauses"], "grant_env": g_scn, "kind": "bearer_session", "label": "use-contract-nau-eq-refuse", "manifests": fx_scn["bundle"]["manifests"], "slot_binding": "slot:scn", "target": "station:id/station-a:slot1", "token": "__FROM_OPEN__", "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "draft.16: Bearer session MUST refuse SESSION_INVALID at exact chain.now == contract.window.not_after_unix.",
        module="bearer-sessions",
    )
    # (c) _verify_issuance_anchor_live exact boundaries: depth == req_d (L10565), linkage ph_i == a_h ADMIT vs non-linkage fee ph_i == a_h REFUSE (L10584), issuer update at == a_h & not_after_height == a_h + 36000 ADMIT (L10590, L10592)
    fx_ial = rm._base_invocation_fixture()
    itx_ial = fx_ial["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    a_h_ial = fx_ial["chain"]["txs"][itx_ial]["confirmed_height"]  # 749996
    seal_tx_ial = fx_ial["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["txid"]
    # Move seal_tx confirmed_height to exact == a_h_ial (same-block linkage parent!) and issuer's latest update to exact == a_h_ial!
    fx_ial["chain"]["txs"][seal_tx_ial]["confirmed_height"] = a_h_ial
    fee_tx_ial = _h32("d16-ial-fee-tx")
    fx_ial["chain"]["txs"][fee_tx_ial] = {"confirmed_height": a_h_ial - 1, "outputs": {"0": {"script_pubkey_hex": _spk_hex(fx_ial["_alice_owner_pol"])}}}
    fx_ial["chain"]["txs"][itx_ial]["inputs"].append(sv.make_segwit_input(fee_tx_ial, 0))
    u_ial_prev = fx_ial["chain"]["names"]["id/alice"]["updates"][-1]
    fx_ial["chain"]["names"]["id/alice"]["updates"].append({
        "block_time": now0 - 120, "confirmed_height": a_h_ial, "op": "NAME_UPDATE",
        "output_script_hex": u_ial_prev["output_script_hex"], "owner_policy": fx_ial["_alice_owner_pol"],
        "prev_input": {"sighash_bytes": [1], "txid": u_ial_prev["txid"], "vout": 0, "witness_policy": fx_ial["_alice_owner_pol"]},
        "txid": _h32("d16-ial-ren-tx"), "vout": 0,
    })
    # Exact SL-GRNT-004 boundary: not_after_height == a_h_ial + 36000; min_depth == tip - a_h_ial + 1 (exact!)
    req_d_ial = fx_ial["chain"]["tip_height"] - a_h_ial + 1
    gp_ial = {**fx_ial["bundle"]["grants"][0]["payload"], "min_depth": req_d_ial, "not_after_height": a_h_ial + 36000}
    g_ial = sl.sign_envelope(gp_ial, [fx_ial["_keys"]["alice_gr"]["sk"]])
    gid_ial = sl.object_id(gp_ial)
    fx_ial["chain"]["txs"][itx_ial]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_ial)).hex()
    fx_ial["bundle"]["grants"] = [g_ial]
    so_ial = sl.sign_envelope({
        "executor": fx_ial["invocation"]["payload"]["executor"], "exp": now0 + 600, "genesis": GENESIS_MAIN, "iat": now0,
        "network": "main", "nonce": _h32("d16-ial-so"), "op": "open", "proof_path": [{"grant_id": gid_ial, "issuance_txid": itx_ial}],
        "quotas": [], "slot_binding": "slot:ial", "type": "seallink-session-open/1",
    }, [fx_ial["_keys"]["agent_req"]["sk"]])
    ch_ial_fee_same = copy.deepcopy(fx_ial["chain"])
    ch_ial_fee_same["txs"][fee_tx_ial]["confirmed_height"] = a_h_ial  # non-linkage input at ph_i == a_h -> MUST REFUSE!
    ch_ial_rh_eq = copy.deepcopy(fx_ial["chain"])
    ch_ial_rh_eq["blocks"][gp_ial["recent_block"]] = a_h_ial  # r_h == a_h (not strictly r_h < a_h) -> MUST REFUSE!
    add(
        "d16-bnd-session-issuance-anchor-live-exact-boundaries",
        ["SL-GRNT-004", "SL-GRNT-012", "SL-LDGR-013"],
        "session_lifecycle",
        {
            "executor_cfg": fx_ial["executor_cfg"],
            "journal": {"journal_id": _h32("d16-ial-j")},
            "steps": [
                {"bundle": fx_ial["bundle"], "chain": fx_ial["chain"], "kind": "session_open", "label": "open", "session_open": so_ial, "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "msg-1"}, "chain": fx_ial["chain"], "grant_env": g_ial, "kind": "bearer_session", "label": "use-exact-depth-linkage-expiry-admit", "manifests": fx_ial["bundle"]["manifests"], "slot_binding": "slot:ial", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "msg-1"}, "chain": ch_ial_fee_same, "grant_env": g_ial, "kind": "bearer_session", "label": "use-non-linkage-same-block-refuse", "manifests": fx_ial["bundle"]["manifests"], "slot_binding": "slot:ial", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "msg-1"}, "chain": ch_ial_rh_eq, "grant_env": g_ial, "kind": "bearer_session", "label": "use-recent-block-eq-anchor-height-refuse", "manifests": fx_ial["bundle"]["manifests"], "slot_binding": "slot:ial", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "draft.16: Bearer session re-check admits exact depth==req_d, same-block linkage ph==a_h, issuer update==a_h, and not_after==a_h+36000; refuses non-linkage input at ph==a_h and recent_block height == a_h.",
        module="bearer-sessions",
    )
    # (d) verify_bearer_session executor_ref checks (L10939, L10943, L10949, L10958, L10967, L10969)
    fx_er = rm._base_invocation_fixture()
    prov_own_er = _kp("d16-er-prov-own")
    prov_pol_er = {"kind": "key", "pk": prov_own_er["comp"]}
    prov_reg_er = {"txid": _h32("d16-er-prov-reg"), "vout": 0}
    prov_man_er = {
        "network": "main", "owner": "id/mail-cloud", "seq": 1,
        "service": {"actions": ["mail/read"], "endpoint": "https://mail-cloud.example.org/seallink", "receipt_key": fx_er["executor_cfg"]["key"], "service_type": "mail"},
        "type": "seallink-manifest/1",
    }
    prov_man_er_h = sl.content_addr(prov_man_er)
    fx_er["chain"]["names"]["id/mail-cloud"] = sv.make_name_history(
        "id/mail-cloud", prov_reg_er, prov_pol_er, {"link": {"grant": _kp("d16-er-prov-gr")["xonly"]}, "m": {"h": prov_man_er_h, "s": 1}},
        first_height=748000, update_height=749000,
    )
    al_man_er = {
        "network": "main", "owner": "id/alice",
        "providers": [{"label": "work", "provider": {"name": "id/mail-cloud", "owner_policy": prov_pol_er, "registration": prov_reg_er}, "service_type": "mail"}],
        "seq": 1, "type": "seallink-manifest/1",
    }
    al_man_er_h = sl.content_addr(al_man_er)
    fx_er["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_er["_alice_reg"], fx_er["_alice_owner_pol"],
        {"link": {"grant": fx_er["_keys"]["alice_gr"]["xonly"]}, "m": {"h": al_man_er_h, "s": 1}},
        first_height=748000, update_height=749000,
    )
    gp_er = copy.deepcopy(fx_er["bundle"]["grants"][0]["payload"])
    gp_er.pop("executor", None)
    gp_er["executor_ref"] = {"label": "work", "provider_of": "id/alice", "service_type": "mail"}
    g_er = sl.sign_envelope(gp_er, [fx_er["_keys"]["alice_gr"]["sk"]])
    gid_er = sl.object_id(gp_er)
    itx_er = fx_er["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_er["chain"]["txs"][itx_er]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_er)).hex()
    er_mans_ok = {al_man_er_h: al_man_er, prov_man_er_h: prov_man_er}
    fx_er["bundle"]["grants"] = [g_er]
    fx_er["bundle"]["manifests"] = er_mans_ok
    fx_er["executor_cfg"]["name"] = "id/mail-cloud"
    fx_er["executor_cfg"]["pin"] = {"name": "id/mail-cloud", "owner_policy": prov_pol_er, "registration": prov_reg_er}
    so_er = sl.sign_envelope({
        "executor": {"key": fx_er["executor_cfg"]["key"], "name": "id/mail-cloud"}, "exp": now0 + 600, "genesis": GENESIS_MAIN, "iat": now0,
        "network": "main", "nonce": _h32("d16-er-so"), "op": "open", "proof_path": [{"grant_id": gid_er, "issuance_txid": itx_er}],
        "quotas": [], "slot_binding": "slot:er", "type": "seallink-session-open/1",
    }, [fx_er["_keys"]["agent_req"]["sk"]])
    al_man_unbound = {**al_man_er, "providers": [], "seq": 2}
    al_man_unbound_h = sl.content_addr(al_man_unbound)
    ch_er_unb = copy.deepcopy(fx_er["chain"])
    ch_er_unb["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_er["_alice_reg"], fx_er["_alice_owner_pol"],
        {"link": {"grant": fx_er["_keys"]["alice_gr"]["xonly"]}, "m": {"h": al_man_unbound_h, "s": 2}},
        first_height=748000, update_height=749000,
    )
    ch_er_noprov = copy.deepcopy(fx_er["chain"])
    ch_er_noprov["names"].pop("id/mail-cloud")
    er_base_use = {
        "action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "msg-1"}, "chain": fx_er["chain"],
        "grant_env": g_er, "kind": "bearer_session", "manifests": er_mans_ok, "slot_binding": "slot:er",
        "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__",
    }
    add(
        "d16-mut-session-executor-ref-all-refusal-paths",
        ["SL-GRNT-012", "SL-IDEN-005"],
        "session_lifecycle",
        {
            "executor_cfg": fx_er["executor_cfg"],
            "journal": {"journal_id": _h32("d16-er-j")},
            "steps": [
                {"bundle": fx_er["bundle"], "chain": fx_er["chain"], "kind": "session_open", "label": "open-er", "session_open": so_er, "want_verdict": "ADMIT"},
                {**er_base_use, "label": "use-ok", "want_verdict": "ADMIT"},
                {**er_base_use, "executor_cfg": None, "label": "use-no-exec-cfg", "want_refusal": "GRANT_EXECUTOR_MISMATCH", "want_verdict": "REFUSE"},
                {**er_base_use, "label": "use-no-holder-man", "manifests": {}, "want_refusal": "MANIFEST_UNAVAILABLE", "want_verdict": "REFUSE"},
                {**er_base_use, "chain": ch_er_unb, "label": "use-provider-unbound", "manifests": {al_man_unbound_h: al_man_unbound, prov_man_er_h: prov_man_er}, "want_refusal": "SERVICE_PROVIDER_UNBOUND", "want_verdict": "REFUSE"},
                {**er_base_use, "chain": ch_er_noprov, "label": "use-provider-name-missing", "want_refusal": "NAME_NOT_FOUND", "want_verdict": "REFUSE"},
                {**er_base_use, "label": "use-no-prov-man", "manifests": {al_man_er_h: al_man_er}, "want_refusal": "MANIFEST_UNAVAILABLE", "want_verdict": "REFUSE"},
                {**er_base_use, "executor_cfg": {**fx_er["executor_cfg"], "key": _h32("wrong-rkey")}, "label": "use-wrong-rkey", "want_refusal": "GRANT_EXECUTOR_MISMATCH", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "draft.16: verify_bearer_session re-resolves executor_ref on every use, enforcing executor_cfg, holder manifest, provider binding, provider name, provider manifest, and receipt_key.",
        module="bearer-sessions",
    )

    # (e) Defense-in-depth standalone bearer_session with persisted session exp > grant.not_after_unix at exact chain.now == grant.not_after_unix (kills L10620 >= -> >!)
    bs_tok_did = _h32("d16-bs-did-tok")
    bs_gid_did = sl.object_id(g_h04["payload"])
    bs_itx_did = fx_h04["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    add(
        "d16-bnd-bearer-session-persisted-grant-not-after-unix-exact-eq-refuse",
        ["SL-GRNT-004", "SL-GRNT-012"],
        "bearer_session",
        {
            "action": "mail/read", "actual_message_meta": {"folder": "Invoices"},
            "arguments": {"folder": "Invoices", "message_id": "msg-1"},
            "chain": ch_h04_at_nau, "executor_cfg": fx_h04["executor_cfg"], "grant_env": g_h04,
            "journal": {
                "initial_entries": [{
                    "body": {
                        "expires_at": now0 + 500, "grant_id": bs_gid_did, "nonce": _h32("d16-bs-did-n"),
                        "op": "open", "proof_path": [{"grant_id": bs_gid_did, "issuance_txid": bs_itx_did}],
                        "quotas": [], "recorded_at": now0, "root_recent_height": 749990,
                        "session_id": _h32("d16-bs-did-sid"), "slot_binding": "slot:did",
                        "token_sha256": sl.sha256(bs_tok_did.encode("utf-8")).hex(),
                    },
                    "kind": "session-state",
                }],
                "journal_id": _h32("d16-bs-did-j"),
            },
            "manifests": fx_h04["bundle"]["manifests"], "slot_binding": "slot:did",
            "target": "mailbox:id/alice:work", "token": bs_tok_did,
        },
        "REFUSE",
        "SESSION_INVALID",
        "draft.16: Defense-in-depth verify_bearer_session MUST refuse SESSION_INVALID at exact chain.now == grant.not_after_unix even if persisted session.exp is later.",
        module="bearer-sessions",
    )

    # 6.15 verify_federation_disclosure local_executor, contract, framework_contract, and exact contract.window.not_after_unix checks (L10517, L11491, L11495, L11497)
    fed_base_pol = {
        "local_executor": {"key": fx_fw_nau["executor_cfg"]["key"], "name": fx_fw_nau["executor_cfg"]["name"]},
        "peer_policies": {"id/peer-hosp": {"allow_pii": False}},
        "trusted_peers": ["id/peer-hosp"],
    }
    fx_fed_c = copy.deepcopy(fx_fw_nau)
    fx_fed_c["bundle"]["framework_contract"]["window"]["not_after_unix"] = fw_now + 600
    fw_id_fc = sl.object_id(fx_fed_c["bundle"]["framework_contract"])
    c_fc = {**fx_fed_c["bundle"]["contract"], "framework_id": fw_id_fc, "window": {"not_after_height": 770000, "not_after_unix": fw_now + 600, "not_before_height": 749000}}
    cid_fc = sl.object_id(c_fc)
    gp_fc = {**fx_fed_c["bundle"]["grants"][0]["payload"], "contract_id": cid_fc}
    g_fc = sl.sign_envelope(gp_fc, [fx_fed_c["_keys"]["alice_gr"]["sk"]])
    itx_fc = fx_fed_c["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_fed_c["chain"]["txs"][itx_fc]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_fc)).hex()
    add(
        "d16-mut-federation-local-executor-mismatch-refuse",
        ["SL-GRNT-003"],
        "federation",
        {
            "chain": fx_fed_c["chain"], "grant": g_fc,
            "journal": {"journal_id": _h32("d16-fed-j1")},
            "peer_ctx": {"contract": c_fc, "framework_contract": fx_fed_c["bundle"]["framework_contract"], "issuance_txid": itx_fc, "peer_id": "id/peer-hosp", "phase": "screening"},
            "policy": {**fed_base_pol, "local_executor": {"key": _h32("wrong-le"), "name": fx_fw_nau["executor_cfg"]["name"]}},
        },
        "REFUSE",
        "GRANT_EXECUTOR_MISMATCH",
        "draft.16: verify_federation_disclosure MUST refuse GRANT_EXECUTOR_MISMATCH when policy.local_executor != grant.executor.",
        module="federated-screening",
    )
    add(
        "d16-mut-federation-missing-contract-refuse",
        ["SL-CONT-004"],
        "federation",
        {
            "chain": fx_fed_c["chain"], "grant": g_fc,
            "journal": {"journal_id": _h32("d16-fed-j2")},
            "peer_ctx": {"issuance_txid": itx_fc, "peer_id": "id/peer-hosp", "phase": "screening"},
            "policy": fed_base_pol,
        },
        "REFUSE",
        "FEDERATION_POLICY_DENIED",
        "draft.16: verify_federation_disclosure MUST refuse FEDERATION_POLICY_DENIED when grant binds contract_id but contract is omitted.",
        module="federated-screening",
    )
    add(
        "d16-mut-federation-missing-framework-contract-refuse",
        ["SL-CONT-004"],
        "federation",
        {
            "chain": fx_fed_c["chain"], "grant": g_fc,
            "journal": {"journal_id": _h32("d16-fed-j3")},
            "peer_ctx": {"contract": c_fc, "issuance_txid": itx_fc, "peer_id": "id/peer-hosp", "phase": "screening"},
            "policy": fed_base_pol,
        },
        "REFUSE",
        "FEDERATION_POLICY_DENIED",
        "draft.16: verify_federation_disclosure MUST refuse FEDERATION_POLICY_DENIED when contract binds framework_id but framework_contract is omitted.",
        module="federated-screening",
    )
    # Exact chain.now == contract.window.not_after_unix in verify_federation_disclosure -> kills _validate_session_contract_env L10517 >= -> >!
    c_fc_eq = {**c_fc, "window": {"not_after_height": 770000, "not_after_unix": fw_now, "not_before_height": 749000}}
    cid_fc_eq = sl.object_id(c_fc_eq)
    gp_fc_eq = {**gp_fc, "contract_id": cid_fc_eq}
    g_fc_eq = sl.sign_envelope(gp_fc_eq, [fx_fed_c["_keys"]["alice_gr"]["sk"]])
    ch_fed_eq = copy.deepcopy(fx_fed_c["chain"])
    ch_fed_eq["txs"][itx_fc]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_fc_eq)).hex()
    add(
        "d16-bnd-federation-contract-not-after-unix-exact-eq-refuse",
        ["SL-CONT-004", "SL-GRNT-004"],
        "federation",
        {
            "chain": ch_fed_eq, "grant": g_fc_eq,
            "journal": {"journal_id": _h32("d16-fed-j4")},
            "peer_ctx": {"contract": c_fc_eq, "framework_contract": fx_fed_c["bundle"]["framework_contract"], "issuance_txid": itx_fc, "peer_id": "id/peer-hosp", "phase": "screening"},
            "policy": fed_base_pol,
        },
        "REFUSE",
        "FEDERATION_POLICY_DENIED",
        "draft.16: verify_federation_disclosure MUST refuse FEDERATION_POLICY_DENIED at exact chain.now == contract.window.not_after_unix.",
        module="federated-screening",
    )
    # Exact recent_block height == issuance anchor height in _verify_issuance_anchor_live -> kills L10562 r_h < a_h -> <=!
    ch_fed_rh_eq = copy.deepcopy(fx_fed_c["chain"])
    ch_fed_rh_eq["blocks"][gp_fc["recent_block"]] = ch_fed_rh_eq["txs"][itx_fc]["confirmed_height"]
    add(
        "d16-bnd-federation-recent-block-eq-anchor-height-refuse",
        ["SL-LDGR-013"],
        "federation",
        {
            "chain": ch_fed_rh_eq, "grant": g_fc,
            "journal": {"journal_id": _h32("d16-fed-j5")},
            "peer_ctx": {"contract": c_fc, "framework_contract": fx_fed_c["bundle"]["framework_contract"], "issuance_txid": itx_fc, "peer_id": "id/peer-hosp", "phase": "screening"},
            "policy": fed_base_pol,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.16: _verify_issuance_anchor_live MUST refuse when recent_block height == issuance anchor height (requires strictly r_h < a_h).",
        module="federated-screening",
    )


def add_draft16_audit_closure_cases(add: Callable[..., None], cases: list[dict[str, Any]]) -> None:
    """spec1-crypto audit closure (F-01..F-08, `audit-artifacts/spec1-crypto/REPORT.md`).

    Every case is derived from an already published ADMIT case by re-signing with the same deterministic
    fixture keys, so each vector isolates exactly one audited rule.
    """
    by_id = {c["id"]: c for c in cases}

    def base(cid: str) -> dict[str, Any]:
        return copy.deepcopy(by_id[cid]["inputs"])

    p256_d16 = sl.deterministic_p256_privkey("d16-fido2-p256")
    p256_d15 = sl.deterministic_p256_privkey("d15-hw-p256")
    ed_d15 = sl.deterministic_ed25519_seed("d15-hw-ed")
    sk_by_pk = {sl.p256_compressed_pubkey(p256_d16): p256_d16, sl.p256_compressed_pubkey(p256_d15): p256_d15, sl.ed25519_pubkey(ed_d15): ed_d15}

    def resign(env: dict[str, Any], origin: str, *, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Same payload / policy / UP-UV flags as `env`, but a WebAuthn assertion collected on `origin`."""
        pol = env["signatures"]["policy"]
        flags = int(env["signatures"]["sigs"][0]["authenticator_data_hex"][64:66], 16) & 0x7F
        return sl.sign_envelope(
            payload if payload is not None else env["payload"], [sk_by_pk[pol["pks"][0]]],
            alg=pol["alg"], rp_id=pol["rp_id"], origin=origin, fido2_flags=flags,
        )

    f2 = "webauthn-fido2"

    # ---------------------------------------------------------------- F-01 / F-02: user-keyed maps are opaque to Step 9a / 9b.3
    g_base = by_id["d16-h09-role-key-64hex-to-hashpin-same-policy-admit"]["inputs"]["bundle"]["grants"][0]["payload"]
    wire_sk = _kp("sc1-wire")["sk"]

    def grant_where(where: dict[str, Any]) -> dict[str, Any]:
        gp = copy.deepcopy(g_base)
        gp["capabilities"] = [{"action": "com.example/sign", "target": gp["capabilities"][0]["target"], "where": where}]
        return sl.sign_envelope(gp, [wire_sk])

    for lbl, where, rule_note in [
        ("alg", {"alg": {"eq": "ES256"}}, "argument named `alg`"),
        ("auth-alg-auth-pubkey", {"auth_alg": {"eq": "a"}, "auth_pubkey": {"eq": "b"}}, "arguments named `auth_alg` + `auth_pubkey`"),
        ("key-alg-key-hex", {"key_alg": {"in": ["a"]}, "key_hex": {"prefix": "00"}}, "arguments named `key_alg` + `key_hex`"),
        ("m-pks-alg", {"alg": {"eq": "x"}, "m": {"eq": "1"}, "pks": {"eq": "x"}}, "arguments named `m` + `pks` + `alg`"),
        ("fido2-member-names", {"authenticator_data_hex": {"eq": "00"}, "client_data_hex": {"eq": "00"}, "min_presence": {"eq": "uv"}, "presence": {"eq": "up"}},
         "arguments named like FIDO2 members"),
    ]:
        add(
            f"d16-sc1-f01-grant-where-{lbl}-core-admit",
            ["SL-WIRE-018", "SL-WIRE-012"],
            "raw_wire",
            {"object": grant_where(where)},
            "ADMIT",
            None,
            f"audit F-01/F-02: Capability.where is a user-keyed map; {rule_note} MUST NOT crash or trigger Step 9a / 9b.3 on a core-only verifier.",
        )
    av_sc1 = {"bytes": 1024, "locators": ["https://cdn.example.org/a.png"], "mime": "image/png", "sha256": _h32("sc1-avatar")}
    card_sc1 = {
        "avatars": {"alg": av_sc1, "client_data_hex": av_sc1, "key_alg": av_sc1, "key_hex": av_sc1, "m": av_sc1, "pks": av_sc1},
        "contact": "alice@example.org", "display": "Alice", "kind": "person", "name": "id/alice", "network": "main",
        "relays": [], "replaces": 0, "role": "owner", "seq": 1, "transports": [], "type": "seallink-card/1",
    }
    add(
        "d16-sc1-f01-card-avatars-crypto-member-names-core-admit",
        ["SL-WIRE-018", "SL-WIRE-012"],
        "raw_wire",
        {"object": card_sc1},
        "ADMIT",
        None,
        "audit F-01/F-02: card.avatars is a user-keyed map; avatar names `alg`, `m`, `pks`, `key_alg`, `client_data_hex` MUST NOT crash or trigger Step 9a / 9b.3.",
    )
    card_bad_loc = copy.deepcopy(card_sc1)
    card_bad_loc["avatars"]["alg"] = {**av_sc1, "locators": ["http://cdn.example.org/a.png"]}
    add(
        "d16-sc1-f01-card-avatars-locator-policy-still-enforced-refuse",
        ["SL-WIRE-018"],
        "raw_wire",
        {"object": card_bad_loc},
        "REFUSE",
        "WIRE_STRING",
        "audit F-01: skipping card.avatars in the name-driven scanners MUST NOT skip the Step 9b.2 LocatorUri policy inside it.",
    )

    # ---------------------------------------------------------------- F-03: clientData.origin is bound to the verifying party
    ac = base("d16-b02-fido2-native-origin-with-allowlist-admit")
    ac.pop("allowed_fido2_origins")
    ac_env = ac["challenge"]
    for lbl, origin, extra, verdict, code, note in [
        ("service-origin", "https://sso.example.org", {}, "ADMIT", None, "assertion collected on the service's own origin admits."),
        ("service-origin-port", "https://sso.example.org:8443", {}, "ADMIT", None, "the origin host is compared exactly; an explicit port does not change the host."),
        ("sibling-origin", "https://evil.example.org", {}, "REFUSE", "WIRE_SIGNATURE", "a sibling origin under rp_id MUST refuse WIRE_SIGNATURE (relay phishing)."),
        ("sibling-origin-expected-rp-id", "https://evil.example.org", {"expected_rp_id": "example.org"}, "REFUSE", "WIRE_SIGNATURE", "expected_rp_id does not legitimise a sibling origin."),
        ("rp-id-apex-origin", "https://example.org", {}, "ADMIT", None, "the exact rp_id host itself is an acceptable origin."),
        ("subdomain-of-service", "https://a.sso.example.org", {}, "REFUSE", "WIRE_SIGNATURE", "a sub-domain of the service host is not the service origin."),
        ("sibling-origin-allowlisted", "https://app.example.org", {"allowed_fido2_origins": ["https://app.example.org"]}, "ADMIT", None,
         "an explicitly allow-listed web origin under rp_id admits."),
    ]:
        add(
            f"d16-sc1-f03-auth-challenge-{lbl}-{'admit' if verdict == 'ADMIT' else 'refuse'}",
            ["SL-WIRE-012", "SL-IDEN-010"],
            "auth_challenge",
            {**copy.deepcopy(ac), "challenge": resign(ac_env, origin), **extra},
            verdict,
            code,
            f"audit F-03 (auth-challenge, service_id sso.example.org, rp_id example.org): {note}",
            module=f2,
        )
    au = base("d15-hw-auth-upgrade-fido2-es256-admit")
    au_rp = au["upgrade"]["signatures"]["policy"]["rp_id"]
    add(
        "d16-sc1-f03-auth-upgrade-sibling-origin-refuse",
        ["SL-WIRE-012", "SL-IDEN-010"],
        "auth_upgrade",
        {**au, "upgrade": resign(au["upgrade"], f"https://evil.{au_rp}")},
        "REFUSE",
        "WIRE_SIGNATURE",
        "audit F-03 (auth-upgrade): an assertion collected on a sibling origin under rp_id MUST refuse WIRE_SIGNATURE.",
        module=f2,
    )
    oc = base("d15-hw-owner-command-fido2-uv-admit")
    add(
        "d16-sc1-f03-owner-command-subdomain-origin-refuse",
        ["SL-WIRE-012", "SL-IDEN-011"],
        "owner_command",
        {**oc, "command": resign(oc["command"], "https://panel.seallink.local")},
        "REFUSE",
        "WIRE_SIGNATURE",
        "audit F-03 (owner-command): the assertion origin host MUST equal the DeviceEntry rp_id exactly; a sub-domain refuses WIRE_SIGNATURE.",
        module=f2,
    )
    st = base("d15-hw-statement-fido2-up-admit")
    add(
        "d16-sc1-f03-device-statement-subdomain-origin-refuse",
        ["SL-WIRE-012", "SL-IDEN-006"],
        "statement",
        {**st, "statement": resign(st["statement"], "https://panel.seallink.local")},
        "REFUSE",
        "WIRE_SIGNATURE",
        "audit F-03 (device statement): the assertion origin host MUST equal the DeviceEntry rp_id exactly.",
        module=f2,
    )
    inv_n = base("d16-q5-contract-bound-name-recipient-fido2-uv-admit")
    add(
        "d16-sc1-f03-invocation-name-recipient-subdomain-origin-refuse",
        ["SL-WIRE-012", "SL-GRNT-001"],
        "invocation",
        {**inv_n, "invocation": resign(inv_n["invocation"], "https://login-phish.seallink.local"), "expect_zero_writes": True},
        "REFUSE",
        "WIRE_SIGNATURE",
        "audit F-03 (invocation, recipient.mode='name'): an assertion collected on a sub-domain of the AuthEntry rp_id MUST refuse WIRE_SIGNATURE with zero journal writes.",
        module=f2,
    )
    inv_k = base("d15-hw-grant-recipient-fido2-uv-invocation-admit")
    add(
        "d16-sc1-f03-invocation-key-recipient-subdomain-origin-refuse",
        ["SL-WIRE-012", "SL-GRNT-001"],
        "invocation",
        {**inv_k, "invocation": resign(inv_k["invocation"], "https://login-phish.seallink.local"), "expect_zero_writes": True},
        "REFUSE",
        "WIRE_SIGNATURE",
        "audit F-03 (invocation, recipient.mode='key'): an assertion collected on a sub-domain of recipient.rp_id MUST refuse WIRE_SIGNATURE with zero journal writes.",
        module=f2,
    )
    so = base("d15-hw-session-open-ed25519-admit")
    so_step = so["steps"][0]
    so_p = {**so_step["session_open"]["payload"], "executor": inv_k["invocation"]["payload"]["executor"],
            "nonce": _h32("sc1-so-nonce"), "proof_path": inv_k["invocation"]["payload"]["proof_path"], "slot_binding": "slot:hw-fido2"}
    for lbl, origin, verdict, code in [
        ("exact-origin", "https://seallink.local", "ADMIT", None),
        ("subdomain-origin", "https://login-phish.seallink.local", "REFUSE", "WIRE_SIGNATURE"),
    ]:
        add(
            f"d16-sc1-f03-session-open-key-recipient-{lbl}-{'admit' if verdict == 'ADMIT' else 'refuse'}",
            ["SL-WIRE-012", "SL-GRNT-001"],
            "session_lifecycle",
            {
                "enabled_modules": ["core", "bearer-sessions", f2],
                "executor_cfg": inv_k["executor_cfg"],
                "journal": {"journal_id": _h32(f"sc1-so-j-{lbl}")},
                "steps": [{"bundle": inv_k["bundle"], "chain": inv_k["chain"], "kind": "session_open", "label": f"open-fido2-{lbl}",
                           "session_open": resign(inv_k["invocation"], origin, payload=so_p), "want_refusal": code, "want_verdict": verdict}],
            },
            "ADMIT",
            None,
            f"audit F-03 (session-open, recipient.mode='key', fido2-es256): assertion origin {origin} -> {verdict}{' ' + code if code else ''}.",
            module="bearer-sessions",
        )

    # ---------------------------------------------------------------- F-04: plaintext http only for the exact host `localhost`
    def provisional(service_id: str, rp_id: str, origin: str) -> dict[str, Any]:
        inp = copy.deepcopy(ac)
        payload = {k: v for k, v in ac_env["payload"].items() if k != "name"}
        payload.update(rp_id=rp_id, service_id=service_id)
        for rec in inp["journal"]["auth_nonces"].values():
            rec["service_id"] = service_id
        inp.pop("auth_proof", None)
        inp["service_id"] = service_id
        inp["challenge"] = sl.sign_envelope(payload, [p256_d16], alg="fido2-es256", rp_id=rp_id, origin=origin, fido2_flags=0x05)
        return inp

    add(
        "d16-sc1-f04-http-localhost-exact-admit",
        ["SL-WIRE-012"],
        "auth_challenge",
        provisional("http://localhost:8080", "localhost", "http://localhost:8080"),
        "ADMIT",
        None,
        "audit F-04: for rp_id 'localhost' the plaintext origin http://localhost:8080 admits.",
        module=f2,
    )
    add(
        "d16-sc1-f04-http-localhost-subdomain-refuse",
        ["SL-WIRE-012"],
        "auth_challenge",
        provisional("http://dev.localhost:8080", "localhost", "http://dev.localhost:8080"),
        "REFUSE",
        "WIRE_SIGNATURE",
        "audit F-04: plaintext http://dev.localhost:8080 MUST refuse WIRE_SIGNATURE even when the service itself is configured at that host.",
        module=f2,
    )

    # ---------------------------------------------------------------- F-05: deterministic (CTAP2 canonical) extension map
    ac_ed = base("d16-b02-fido2-ed1-valid-cbor-map-admit")
    ac_ed_p = ac_ed["challenge"]["payload"]
    rph_sc1 = sl.sha256(b"example.org")
    cd_sc1 = sl.fido2_make_client_data(sl.signing_digest(ac_ed_p), "https://sso.example.org")

    def ext_case(ext_hex: str) -> dict[str, Any]:
        ad = rph_sc1 + bytes([0x85]) + struct.pack(">I", 1) + bytes.fromhex(ext_hex)
        return {**copy.deepcopy(ac_ed), "challenge": _raw_fido2_env(ac_ed_p, p256_d16, rp_id="example.org", auth_data=ad, client_data_bytes=cd_sc1)}

    for lbl, ext_hex, verdict, note in [
        ("two-sorted-keys", "a2010202f5", "ADMIT", "{1: 2, 2: true} with shortest heads and ascending keys admits."),
        ("length-first-key-order", "a202016161f5", "ADMIT", "key 2 (1 byte) sorts before key 'a' (2 bytes)."),
        ("head-boundary-24", "a1181801", "ADMIT", "0x18 0x18 is the shortest encoding of 24."),
        ("non-minimal-key-head", "a1180102", "REFUSE", "key 1 encoded as 0x18 0x01 is not shortest-form."),
        ("non-minimal-text-length", "a178016101", "REFUSE", "text length 1 encoded as 0x78 0x01 is not shortest-form."),
        ("semantic-duplicate-key", "a20102180103", "REFUSE", "{1: 2, 1: 3} hidden behind a non-minimal second key."),
        ("byte-identical-duplicate-key", "a201020103", "REFUSE", "duplicate key."),
        ("descending-keys", "a202000100", "REFUSE", "keys MUST be strictly ascending."),
        ("longer-key-first", "a26161f50201", "REFUSE", "the 2-byte key 'a' MUST NOT precede the 1-byte key 2."),
        ("indefinite-length-map", "bf0102ff", "REFUSE", "indefinite-length encoding is not part of the profile."),
    ]:
        add(
            f"d16-sc1-f05-ext-cbor-{lbl}-{'admit' if verdict == 'ADMIT' else 'refuse'}",
            ["SL-WIRE-012"],
            "auth_challenge",
            ext_case(ext_hex),
            verdict,
            None if verdict == "ADMIT" else "WIRE_SIGNATURE",
            f"audit F-05 (ED=1 extension map, CTAP2 canonical CBOR): {note}",
            module=f2,
        )

    # ---------------------------------------------------------------- F-06: clientDataJSON is I-JSON
    ch_sc1 = _b64u(sl.signing_digest(ac_ed_p))
    ad_sc1 = rph_sc1 + bytes([0x05]) + struct.pack(">I", 1)

    def cd_case(extra_json: str) -> dict[str, Any]:
        cd = ('{"type":"webauthn.get","challenge":"' + ch_sc1 + '","origin":"https://sso.example.org"' + extra_json + "}").encode("utf-8")
        return {**copy.deepcopy(ac_ed), "challenge": _raw_fido2_env(ac_ed_p, p256_d16, rp_id="example.org", auth_data=ad_sc1, client_data_bytes=cd)}

    for lbl, extra_json, verdict, note in [
        ("paired-surrogate-escape", ',"x":"\\ud83d\\ude00"', "ADMIT", "a correctly paired surrogate escape is an ordinary scalar value."),
        ("lone-high-surrogate-value", ',"x":"\\ud800"', "REFUSE", "lone surrogate in a string value."),
        ("lone-low-surrogate-name", ',"\\udfff":1', "REFUSE", "lone surrogate in a member name."),
        ("noncharacter-ffff", ',"x":["\\uffff"]', "REFUSE", "noncharacter U+FFFF inside a nested array."),
        ("noncharacter-fdd0", ',"x":{"y":"\\ufdd0"}', "REFUSE", "noncharacter U+FDD0 inside a nested object."),
    ]:
        add(
            f"d16-sc1-f06-clientdata-{lbl}-{'admit' if verdict == 'ADMIT' else 'refuse'}",
            ["SL-WIRE-012"],
            "auth_challenge",
            cd_case(extra_json),
            verdict,
            None if verdict == "ADMIT" else "WIRE_SIGNATURE",
            f"audit F-06 (RFC 7493 I-JSON clientDataJSON): {note}",
            module=f2,
        )

    # ---------------------------------------------------------------- F-07: RpIdStr last label starts with a letter
    entry_sc1 = ac_ed["auth_proof"]["entry"]
    for lbl, rp, verdict in [
        ("ipv4-literal", "1.2.3.4", "REFUSE"),
        ("numeric-suffix", "0.1", "REFUSE"),
        ("digit-leading-tld", "example.1org", "REFUSE"),
        ("digit-leading-label", "3com.example", "ADMIT"),
        ("punycode", "xn--e1afmkfd.xn--p1ai", "ADMIT"),
    ]:
        add(
            f"d16-sc1-f07-rpid-{lbl}-{'admit' if verdict == 'ADMIT' else 'refuse'}",
            ["SL-WIRE-010", "SL-WIRE-012"],
            "raw_wire",
            {"object": {**entry_sc1, "rp_id": rp}},
            verdict,
            None if verdict == "ADMIT" else "WIRE_MEMBER",
            f"audit F-07: RpIdStr '{rp}' -> {verdict} (the last label MUST start with a letter; IPv4 literals and all-numeric names are not RP IDs).",
            module=f2,
        )

    # ---------------------------------------------------------------- F-08: shared signer key is a Pass-1 refusal
    wd = base("d16-mut-ward-duplicate-guardian-signer-pk-across-slots-refuse")
    shared_pk = wd["assent"]["guardian_approvals"][0]["signatures"]["sigs"][0]["pk"]
    b_rec = wd["chain"]["names"]["id/parent-b"]
    wd["chain"]["names"]["id/parent-b"] = sv.make_name_history(
        "id/parent-b", b_rec["registration"], b_rec["updates"][-1]["owner_policy"], {"link": {"grant": shared_pk}},
        first_height=748000, update_height=748600,
        extra_updates=[{"confirmed_height": 750050, "txid": _h32("sc1-f08-rotate"), "value": {"link": {"grant": _kp("sc1-f08-rotated")["xonly"]}}}],
    )
    add(
        "d16-sc1-f08-ward-shared-signer-key-beats-pass2-policy-mismatch-refuse",
        ["SL-ORIG-006", "SL-ORIG-005"],
        "assent",
        wd,
        "REFUSE",
        "GUARDIAN_INACTIVE",
        "audit F-08: a signing key shared by two approving slots is a Pass-1 GUARDIAN_INACTIVE refusal and MUST take precedence over the Pass-2 "
        "policy mismatch (WIRE_SIGNATURE) of the second slot.",
    )
