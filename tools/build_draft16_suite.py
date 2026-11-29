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

    # 4.2 Mainnet Tier-2 SPV genesis height==0 without trusted_checkpoint/minimum_chainwork & missing current_time -> TICKET_PROOF_INVALID
    spv_hdr_main = struct.pack("<I32s32sIII", 1, b"\x00" * 32, b"\x11" * 32, 1303000001, 0x1C007FFF, 0)
    spv_page_main = {
        "genesis": GENESIS_MAIN, "has_more": True, "headers": [{"header_hex": spv_hdr_main.hex(), "height": 0}],
        "limit": 1, "name": "id/spv-main", "network": "main",
        "next_header_checkpoint": {
            "block_hash": sl.sha256(sl.sha256(spv_hdr_main))[::-1].hex(),
            "epoch_start_time": 1303000001,
            "height": 0,
            "nbits_hex": "1c007fff",
        },
        "registration": fx0["_alice_reg"],
        "type": "seallink-tier2-name-history/1", "updates": [],
    }
    add(
        "d16-b09-tier2-mainnet-height0-no-checkpoint-or-work-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {"current_time": 1303001000, "expected_owner_policy": fx0["_alice_owner_pol"], "page": spv_page_main, "pinned_network": "main"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "draft.16 (B-09): Mainnet Tier-2 SPV at height==0 without trusted_checkpoint or minimum_chainwork MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d16-b09-tier2-mainnet-missing-current-time-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {"expected_owner_policy": fx0["_alice_owner_pol"], "minimum_chainwork": 1, "page": spv_page_main, "pinned_network": "main"},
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
