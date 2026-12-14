#!/usr/bin/env python3
"""Cluster 1 D19-DEC-10B vectors: helpers, FencedJournal, BindingProfile, Tier1Verifier.__init__, & wire ingress."""
from __future__ import annotations

import copy
from typing import Any, Callable

import build_draft18_suite as bd18
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
GENESIS_REGTEST = bd18.GENESIS_REGTEST


def _h32(label: str) -> str:
    return sl.sha256(f"seallink-d19-mc1-{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"d19-mc1:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def add_cases(add: Callable[..., None]) -> None:
    fx0 = rm._base_invocation_fixture()
    now0 = int(fx0["chain"]["now"])
    k1 = _kp("k1")
    off_xonly = "ff" * 32
    off_ed = "ff" * 32

    # -------------------------------------------------------------------------
    # 1. LedgerBindingProfile & Tier1Verifier.__init__ (L1536..1541, L1742..1794)
    # -------------------------------------------------------------------------
    add(
        "d19-mc1-init-main-exact-bounds-admit",
        ["SL-LDGR-001", "SL-ORIG-002"],
        "init_verifier",
        {
            "pinned_network": "nmc-test:bounds",
            "pinned_genesis": GENESIS_MAIN,
            "binding_profile": {
                "network": "nmc-test:bounds",
                "is_regtest": False,
                "name_expiry_blocks": 36000,
                "voluntary_rebind_max_delay_blocks": 35000,
                "supports_namecoin_tier2_spv": True,
                "recency_window_blocks": 432,
                "block_time_lag_slack_seconds": 0,
                "max_name_history_entries": 1,
            },
            "trusted_origin_issuer_pins": [
                {"name": "id/origin-ca0", "registration": {"txid": _h32("origin-ca0-reg"), "vout": 0}, "valid_from_height": 0},
                {"name": "id/origin-camax", "registration": {"txid": _h32("origin-camax-reg"), "vout": 0}, "valid_from_height": sl.MAX_UINT53},
            ],
            "enabled_modules": ["core"],
        },
        "ADMIT",
        None,
        "Exact LedgerBindingProfile & TrustedOriginIssuerPin bounds (lag=0, max_hist=1, delay=35000, vfh=0/MAX_UINT53) ADMIT on custom binding profile without overriding fixed Namecoin consensus constants.",
    )
    add(
        "d19-mc1-init-regtest-delay-gt-expiry-admit",
        ["SL-LDGR-001"],
        "init_verifier",
        {
            "pinned_network": "nmc-test:regtest-bounds",
            "pinned_genesis": GENESIS_REGTEST,
            "binding_profile": {
                "network": "nmc-test:regtest-bounds",
                "is_regtest": True,
                "name_expiry_blocks": 30,
                "voluntary_rebind_max_delay_blocks": 35000,
                "recency_window_blocks": 12,
            },
            "enabled_modules": ["core"],
        },
        "ADMIT",
        None,
        "Regtest-class custom LedgerBindingProfile allows voluntary_rebind_max_delay_blocks > name_expiry_blocks - 1000 without overriding fixed Namecoin regtest constants.",
    )
    add(
        "d19-mc1-init-bp-delay-over-max",
        ["SL-LDGR-001"],
        "init_verifier",
        {
            "pinned_network": "main",
            "pinned_genesis": GENESIS_MAIN,
            "binding_profile": {
                "network": "main",
                "is_regtest": False,
                "name_expiry_blocks": 36000,
                "voluntary_rebind_max_delay_blocks": 35001,
                "recency_window_blocks": 432,
            },
            "enabled_modules": ["core"],
        },
        "REFUSE",
        "ORIGIN_UNVERIFIED",
        "Non-regtest voluntary_rebind_max_delay_blocks > name_expiry_blocks - 1000 MUST fail.",
    )

    for cid_s, pins_v, note_s in [
        ("missing-name", [{}], "TrustedOriginIssuerPin missing required 'name' key MUST fail."),
        ("extra-key", [{"name": "id/ok", "bogus": 1}], "TrustedOriginIssuerPin with unknown extra key MUST fail."),
        ("bad-namestr", [{"name": "BAD/ns"}], "TrustedOriginIssuerPin with invalid NameStr MUST fail."),
        ("vfh-neg", [{"name": "id/ok", "valid_from_height": -1}], "TrustedOriginIssuerPin valid_from_height < 0 MUST fail."),
        ("vfh-over", [{"name": "id/ok", "valid_from_height": sl.MAX_UINT53 + 1}], "TrustedOriginIssuerPin valid_from_height > MAX_UINT53 MUST fail."),
        ("bad-reg-schema", [{"name": "id/ok", "registration": {"txid": "not-hex", "vout": 0}}], "TrustedOriginIssuerPin failing TrustedOriginIssuerPin schema MUST fail."),
    ]:
        add(
            f"d19-mc1-init-pin-{cid_s}",
            ["SL-ORIG-002"],
            "init_verifier",
            {"trusted_origin_issuer_pins": pins_v, "enabled_modules": ["core"]},
            "REFUSE",
            "ORIGIN_UNVERIFIED",
            note_s,
        )

    add(
        "d19-mc1-init-mods-missing-core",
        ["SL-ARCH-006"],
        "init_verifier",
        {"enabled_modules": ["artifact-notarization"]},
        "REFUSE",
        "ORIGIN_UNVERIFIED",
        "enabled_modules omitting mandatory 'core' MUST fail verifier initialization.",
    )

    # -------------------------------------------------------------------------
    # 2. Wire ingress: _is_opaque_user_map, _uses_webauthn_fido2, _collect_curve_key_errors, _check_wire_semantics_pre_key
    # -------------------------------------------------------------------------
    card_ok = {
        "contact": "alice@example.org",
        "display": "Alice",
        "kind": "person",
        "name": "id/alice",
        "network": "main",
        "relays": ["wss://relay.example.org"],
        "replaces": 0,
        "role": "issuer",
        "seq": 1,
        "transports": [{"address": "https://mail.example.org", "transport": "https"}],
        "type": "seallink-card/1",
    }
    # Card with non-public relay URI -> WIRE_STRING (kills L2058)
    add(
        "d19-mc1-wire-card-private-relay",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": {**card_ok, "relays": ["wss://127.0.0.1/ws"]}},
        "REFUSE",
        "WIRE_STRING",
        "Card with loopback relay URI MUST refuse WIRE_STRING (L2058).",
    )
    # _verify_object_wire L1953: dict containing Unicode noncharacter fails jcs_encode -> WIRE_STRING
    add(
        "d19-mc1-wire-obj-nonchar-jcs-encode",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": {**card_ok, "display": "bad\ufdd0name"}},
        "REFUSE",
        "WIRE_STRING",
        "Object containing U+FDD0 noncharacter fails _verify_object_wire jcs_encode with WIRE_STRING (L1953).",
    )

    # Credential with off-curve pubkey in signatures (kills L383!)
    cred_p = {
        "claims": {"degree": "MSc"},
        "credential_kind": "education/diploma",
        "genesis": GENESIS_MAIN,
        "issued_at": now0,
        "issuer": {
            "name": "id/ca",
            "owner_policy": {"kind": "key", "pk": k1["comp"]},
            "registration": {"txid": _h32("ca-reg"), "vout": 0},
            "role_policy": {"m": 1, "pks": [k1["xonly"]]},
        },
        "lifecycle": "eternal",
        "network": "main",
        "not_after_height": 760000,
        "not_before_height": 749000,
        "subject": {"key": k1["xonly"], "mode": "key"},
        "type": "seallink-credential/1",
    }
    cred_bad_pk = {
        "payload": cred_p,
        "signatures": {"policy": {"m": 1, "pks": [off_xonly]}, "sigs": [{"pk": off_xonly, "sig": "11" * 64}]},
    }
    add(
        "d19-mc1-wire-cred-offcurve-sig-key",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": cred_bad_pk},
        "REFUSE",
        "WIRE_KEY",
        "Credential envelope with off-curve pubkey in signatures MUST refuse WIRE_KEY (kills L383).",
    )

    # Invocation with off-curve pubkey in signatures (kills L385!)
    inv_bad_pk = copy.deepcopy(fx0["invocation"])
    inv_bad_pk["signatures"]["policy"]["pks"] = [off_xonly]
    inv_bad_pk["signatures"]["sigs"][0]["pk"] = off_xonly
    add(
        "d19-mc1-wire-inv-offcurve-sig-key",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": inv_bad_pk},
        "REFUSE",
        "WIRE_KEY",
        "Invocation envelope with off-curve pubkey in signatures MUST refuse WIRE_KEY (kills L385).",
    )
    # SignatureSet with valid policy.pks but off-curve sigs[0].pk (kills L498!)
    inv_bad_sig_pk = copy.deepcopy(fx0["invocation"])
    inv_bad_sig_pk["signatures"]["sigs"][0]["pk"] = off_xonly
    add(
        "d19-mc1-wire-sigset-offcurve-sig-entry-pk",
        ["SL-WIRE-012", "SL-WIRE-013"],
        "raw_wire",
        {"object": inv_bad_sig_pk},
        "REFUSE",
        "WIRE_KEY",
        "SignatureSet with valid policy.pks but off-curve sigs[0].pk MUST refuse WIRE_KEY (L498).",
    )

    # auth-challenge with auth_alg=fido2-es256 under core-only -> MODULE_UNSUPPORTED (kills L400!)
    f2_p256_sk = sl.deterministic_p256_privkey("mc1-f2-p256")
    f2_p256_pk = sl.p256_compressed_pubkey(f2_p256_sk)
    ch_fido_p = {
        "auth_alg": "fido2-es256",
        "auth_pubkey": f2_p256_pk,
        "expires_at": now0 + 120,
        "genesis": GENESIS_MAIN,
        "issued_at": now0,
        "network": "main",
        "nonce": _h32("n1"),
        "rp_id": "svc.example.org",
        "service_id": "https://svc.example.org",
        "type": "seallink-auth-challenge/1",
    }
    ch_fido_env = {
        "payload": ch_fido_p,
        "signatures": {"policy": {"m": 1, "pks": [k1["xonly"]]}, "sigs": [{"pk": k1["xonly"], "sig": sl.schnorr_sign(sl.signing_digest(ch_fido_p), k1["sk"])}]},
    }
    add(
        "d19-mc1-wire-auth-challenge-fido2-core-only",
        ["SL-ARCH-006"],
        "raw_wire",
        {"object": ch_fido_env, "enabled_modules": ["core"]},
        "REFUSE",
        "ACTION_UNSUPPORTED",
        "seallink-auth-challenge/1 using auth_alg=fido2-es256 MUST refuse ACTION_UNSUPPORTED when webauthn-fido2 disabled (L400).",
    )
    # auth-challenge with auth_alg=ed25519 and off-curve auth_pubkey (kills L515!)
    ch_bad_ed_p = {k: v for k, v in ch_fido_p.items() if k != "rp_id"} | {"auth_alg": "ed25519", "auth_pubkey": off_ed}
    ch_bad_ed_env = {
        "payload": ch_bad_ed_p,
        "signatures": {"policy": {"m": 1, "pks": [k1["xonly"]]}, "sigs": [{"pk": k1["xonly"], "sig": sl.schnorr_sign(sl.signing_digest(ch_bad_ed_p), k1["sk"])}]},
    }
    add(
        "d19-mc1-wire-auth-challenge-offcurve-ed",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": ch_bad_ed_env},
        "REFUSE",
        "WIRE_KEY",
        "seallink-auth-challenge/1 with off-curve ed25519 auth_pubkey MUST refuse WIRE_KEY (L515).",
    )

    # auth-entry with alg=ed25519 and off-curve key (kills L507!)
    ae_bad_ed = {
        "alg": "ed25519",
        "key": off_ed,
        "label": "ed-dev",
        "network": "main",
        "owner": "id/alice",
        "salt": _h32("ae-salt"),
        "seal": {"script_policy": {"kind": "key", "pk": k1["comp"]}, "txid": _h32("ae-tx"), "vout": 0},
        "type": "seallink-auth-entry/1",
    }
    add(
        "d19-mc1-wire-auth-entry-offcurve-ed",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": ae_bad_ed},
        "REFUSE",
        "WIRE_KEY",
        "seallink-auth-entry/1 with off-curve ed25519 key MUST refuse WIRE_KEY (L507).",
    )

    # statement transport-binding with key_alg=ed25519 and off-curve key_hex (kills L520!)
    st_issuer = {"name": "id/alice", "owner_policy": {"kind": "key", "pk": k1["comp"]}, "registration": {"txid": _h32("al-reg"), "vout": 0}}
    st_tb_bad = sl.sign_envelope(
        {
            "genesis": GENESIS_MAIN,
            "issuer": st_issuer,
            "network": "main",
            "not_after": now0 + 3600,
            "not_before": now0 - 60,
            "seq": 1,
            "statement_kind": "transport-binding",
            "subject": {"endpoint": "https://svc.example.org/ep", "key_alg": "ed25519", "key_hex": off_ed, "transport": "ssh"},
            "type": "seallink-statement/1",
        },
        [k1["sk"]],
    )
    add(
        "d19-mc1-wire-stmt-tb-offcurve-key-hex",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": st_tb_bad},
        "REFUSE",
        "WIRE_KEY",
        "transport-binding statement with off-curve ed25519 key_hex MUST refuse WIRE_KEY (L520).",
    )

    # statement profile-section with bad locator -> WIRE_STRING (kills L2072 & L2074!) + valid transport-binding -> ADMIT
    st_ps_bad = sl.sign_envelope(
        {
            "body_sha256": _h32("ps-sha"),
            "genesis": GENESIS_MAIN,
            "issuer": st_issuer,
            "locators": ["http://example.org/insecure"],
            "network": "main",
            "not_after": now0 + 3600,
            "not_before": now0 - 60,
            "seal": {"script_policy": {"kind": "key", "pk": k1["comp"]}, "txid": _h32("ps-seal"), "vout": 0},
            "seq": 1,
            "statement_kind": "profile-section",
            "subject": {"section_kind": "org.seallink/payments-v1", "visibility": "public"},
            "type": "seallink-statement/1",
        },
        [k1["sk"]],
    )
    add(
        "d19-mc1-wire-stmt-profile-section-bad-loc",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": st_ps_bad},
        "REFUSE",
        "WIRE_STRING",
        "profile-section statement with forbidden http:// locator MUST refuse WIRE_STRING (L2072/2074).",
    )
    st_tb_ok = sl.sign_envelope(
        {
            "genesis": GENESIS_MAIN,
            "issuer": st_issuer,
            "network": "main",
            "not_after": now0 + 3600,
            "not_before": now0 - 60,
            "seq": 1,
            "statement_kind": "transport-binding",
            "subject": {"endpoint": "https://svc.example.org/ep", "key_alg": "ed25519", "key_hex": sl.ed25519_pubkey(k1["sk"]), "transport": "ssh"},
            "type": "seallink-statement/1",
        },
        [k1["sk"]],
    )
    add(
        "d19-mc1-wire-stmt-tb-valid-admit",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": st_tb_ok},
        "ADMIT",
        None,
        "Valid transport-binding statement ADMITS wire ingress.",
    )

    # Manifest with off-curve service.receipt_key -> WIRE_KEY (kills L530!)
    man_base = copy.deepcopy(fx0["_host_man"])
    man_bad_rk = copy.deepcopy(man_base)
    man_bad_rk["service"]["receipt_key"] = off_xonly
    add(
        "d19-mc1-wire-manifest-offcurve-receipt-key",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": man_bad_rk},
        "REFUSE",
        "WIRE_KEY",
        "Manifest with off-curve service.receipt_key MUST refuse WIRE_KEY (L530).",
    )
    # Manifest with loopback service.endpoint -> WIRE_STRING (kills L2063!)
    man_bad_ep = copy.deepcopy(man_base)
    man_bad_ep["service"]["endpoint"] = "https://127.0.0.1/api"
    add(
        "d19-mc1-wire-manifest-private-endpoint",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": man_bad_ep},
        "REFUSE",
        "WIRE_STRING",
        "Manifest with loopback service.endpoint MUST refuse WIRE_STRING (L2063).",
    )
    # Manifest with loopback cred.mirror_endpoints -> WIRE_STRING (kills L2071!)
    man_bad_mir = copy.deepcopy(man_base)
    man_bad_mir["cred"] = {"mirror_endpoints": [{"url": "https://127.0.0.1/mirror"}]}
    add(
        "d19-mc1-wire-manifest-private-mirror",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": man_bad_mir},
        "REFUSE",
        "WIRE_STRING",
        "Manifest with loopback cred.mirror_endpoints URL MUST refuse WIRE_STRING (L2071).",
    )

    # Notary contract-ruling with non-ascending disclosed_clause_indices -> WIRE_INTEGER (kills L2021!)
    not_cr_bad = sl.sign_envelope(
        {
            "act_kind": "contract-ruling",
            "attested_at": now0,
            "details": {
                "contract_id": _h32("cid-cr"),
                "disclosed_clause_indices": [2, 1],
                "kind": "contract-ruling",
                "outcome": "breach",
                "ruling_sha256": _h32("sum-cr"),
            },
            "genesis": GENESIS_MAIN,
            "lifecycle": "eternal",
            "network": "main",
            "notary": {
                "name": "id/notary",
                "owner_policy": {"kind": "key", "pk": k1["comp"]},
                "registration": {"txid": _h32("not-reg"), "vout": 0},
                "role_policy": {"m": 1, "pks": [k1["xonly"]]},
            },
            "target_sha256": _h32("cid-cr"),
            "tip_hash": _h32("tip-cr"),
            "tip_height": 750010,
            "type": "seallink-notary/1",
        },
        [k1["sk"]],
    )
    add(
        "d19-mc1-wire-notary-cr-dup-indices",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": not_cr_bad},
        "REFUSE",
        "WIRE_INTEGER",
        "Notary contract-ruling with non-strictly-ascending disclosed_clause_indices MUST refuse WIRE_INTEGER (L2021).",
    )

    # -------------------------------------------------------------------------
    # 3. _parse_service_origin & _rp_id_matches_service via auth_challenge (L251..268)
    # -------------------------------------------------------------------------
    f2_sk_a = sl.deterministic_privkey("d19-mc1-f2-auth")
    for cid_s, svc_id, rp_use, orig_use, exp_v, exp_c, note_s in [
        ("http-localhost-disallowed", "http://localhost:8080", "localhost", "https://localhost:8080", "REFUSE", "WIRE_SIGNATURE", "http://localhost:8080 with allow_http_localhost=False MUST refuse WIRE_SIGNATURE at origin verification."),
        ("leading-zero-port", "https://svc.example.org:0443", "svc.example.org", "https://svc.example.org:443", "REFUSE", "AUTH_CHALLENGE_INVALID", "Leading-zero port :0443 MUST refuse AUTH_CHALLENGE_INVALID (kills L264/265)."),
        ("non-ascii-digit-port", "https://svc.example.org:\u0668\u0660", "svc.example.org", "https://svc.example.org:80", "REFUSE", "AUTH_CHALLENGE_INVALID", "Non-ASCII digit port MUST refuse AUTH_CHALLENGE_INVALID (kills L264 isascii)."),
        ("port-over-65535", "https://svc.example.org:65536", "svc.example.org", "https://svc.example.org", "REFUSE", "AUTH_CHALLENGE_INVALID", "Port 65536 MUST refuse AUTH_CHALLENGE_INVALID (kills L268)."),
        ("port-65535-exact-admit", "https://svc.example.org:65535", "svc.example.org", "https://svc.example.org:65535", "ADMIT", None, "Exact max port 65535 ADMITS provisional fido2 auth_challenge."),
    ]:
        ac_nonce = _h32(f"ac-n-{cid_s}")
        ch_p = {
            "auth_alg": "fido2-eddsa",
            "auth_pubkey": sl.ed25519_pubkey(f2_sk_a),
            "expires_at": now0 + 120,
            "genesis": GENESIS_MAIN,
            "issued_at": now0,
            "network": "main",
            "nonce": ac_nonce,
            "rp_id": rp_use,
            "service_id": svc_id,
            "type": "seallink-auth-challenge/1",
        }
        ch_env = sl.sign_envelope(ch_p, [f2_sk_a], alg="fido2-eddsa", rp_id=rp_use, origin=orig_use)
        add(
            f"d19-mc1-svc-origin-{cid_s}",
            ["SL-SERV-001"],
            "auth_challenge",
            {
                "chain": copy.deepcopy(fx0["chain"]),
                "challenge": ch_env,
                "journal": {
                    "journal_id": _h32(f"j-ac-{cid_s}"),
                    "network": "main",
                    "genesis": GENESIS_MAIN,
                    "auth_nonces": {
                        ac_nonce: {
                            "purpose": "auth-challenge",
                            "service_id": svc_id,
                            "issued_at": now0,
                            "expires_at": now0 + 120,
                            "used": False,
                        }
                    },
                },
                "service_id": svc_id,
                "enabled_modules": ["core", "webauthn-fido2"],
            },
            exp_v,
            exp_c,
            note_s,
            module="webauthn-fido2",
        )

    # raw_wire via raw_bytes_utf8 failing Step 9 (kills L1882 verify_wire_bytes return False, err)
    add(
        "d19-mc1-raw-wire-bytes-step9-refuse",
        ["SL-WIRE-005"],
        "raw_wire",
        {"raw_bytes_utf8": sl.jcs_encode(not_cr_bad).decode("utf-8")},
        "REFUSE",
        "WIRE_INTEGER",
        "verify_wire_bytes propagates Step 9 refusal WIRE_INTEGER on raw UTF-8 JCS bytes (L1882).",
    )
    # seallink-credential/1 with bad curve key in subject.key (kills L383 _is_opaque_user_map and->or)
    cred_bad_subj = {
        "claims": {"degree": "BS"},
        "credential_kind": "education/diploma",
        "genesis": GENESIS_MAIN,
        "issued_at": now0,
        "issuer": {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"], "role_policy": {"m": 1, "pks": [fx0["_keys"]["alice_gr"]["xonly"]]}},
        "lifecycle": "eternal",
        "network": "main",
        "not_before_height": 749000,
        "subject": {"key": "ff" * 32, "mode": "key"},
        "type": "seallink-credential/1",
    }
    add(
        "d19-mc1-wire-cred-bad-subject-key",
        ["SL-WIRE-005"],
        "raw_wire",
        {"object": sl.sign_envelope(cred_bad_subj, [fx0["_keys"]["alice_gr"]["sk"]])},
        "REFUSE",
        "WIRE_KEY",
        "seallink-credential/1 with invalid curve key in subject.key (outside claims) MUST refuse WIRE_KEY (kills L383 and->or).",
    )

    # -------------------------------------------------------------------------
    # 4. FencedJournal: check_continuity, append, _validate_log_head_peaks, _record_closure_checked, recovery/boundary 7200s
    # -------------------------------------------------------------------------
    jid0 = _h32("j-cas-0")
    init_c0 = sl.journal_commit_init(jid0, "main", GENESIS_MAIN)
    base_ew = {
        "journal_id": jid0,
        "network": "main",
        "genesis": GENESIS_MAIN,
        "pos": 0,
        "commitment": init_c0,
        "active_write_token": 1,
    }
    good_nonce_body = {"expires_at": now0 + 600, "invocation_id": _h32("req-ok"), "nonce": _h32("n-ok"), "scope": "invocation"}

    lh_base = {
        "block_hash": _h32("bh-lh"),
        "checkpoint_id": _h32("cp-id"),
        "checkpoint_object_id": _h32("cp-oid"),
        "checkpoint_state_id": _h32("cp-sid"),
        "checkpoint_txid": _h32("cp-tx"),
        "checkpoints_peaks": [],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "confirmed_height": 749010,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "issuer_name": "id/notary",
        "issuer_registration": {"txid": _h32("nr"), "vout": 0},
        "log_id": _h32("lid"),
        "log_root_height": 749010,
        "max_seq": 1,
        "next_log_outpoint": {"txid": _h32("cp-tx"), "vout": 1},
        "next_log_policy": {"kind": "key", "pk": k1["comp"]},
        "role": "notary",
        "terminal": False,
    }
    add(
        "d19-mc1-j-loghead-seq1-empty-peaks-admit",
        ["SL-LDGR-012"],
        "journal_entry_wire",
        {"journal_id": _h32("j-lh1"), "kind": "log-head", "body": lh_base},
        "ADMIT",
        None,
        "Valid log-head at max_seq=1 with empty checkpoints_peaks ADMITS (L872).",
    )
    add(
        "d19-mc1-j-loghead-seq1-nonempty-peaks",
        ["SL-LDGR-012"],
        "journal_entry_wire",
        {"journal_id": _h32("j-lh2"), "kind": "log-head", "body": {**lh_base, "checkpoints_peaks": [_h32("pk0")]}},
        "REFUSE",
        "WIRE_MEMBER",
        "log-head at max_seq=1 with non-empty checkpoints_peaks MUST refuse WIRE_MEMBER (L871/1219).",
    )
    add(
        "d19-mc1-j-loghead-seq1-empty-peaks-wrong-root",
        ["SL-LDGR-012"],
        "journal_entry_wire",
        {"journal_id": _h32("j-lh3"), "kind": "log-head", "body": {**lh_base, "max_seq": 1, "checkpoints_peaks": [], "checkpoints_root": _h32("wrong-root")}},
        "REFUSE",
        "WIRE_MEMBER",
        "log-head at max_seq=1 with empty checkpoints_peaks and wrong checkpoints_root MUST refuse WIRE_MEMBER (L872).",
    )
    add(
        "d19-mc1-j-loghead-seq2-wrong-root",
        ["SL-LDGR-012"],
        "journal_entry_wire",
        {"journal_id": _h32("j-lh4"), "kind": "log-head", "body": {**lh_base, "max_seq": 2, "checkpoints_peaks": [_h32("pk0")], "checkpoints_root": _h32("wrong-root")}},
        "REFUSE",
        "WIRE_MEMBER",
        "log-head at max_seq=2 whose bagged checkpoints_peaks != checkpoints_root MUST refuse WIRE_MEMBER (L864/873).",
    )

    for cid_s, ew_ov, exp_c, note_s in [
        ("ew-wrong-jid", {**base_ew, "journal_id": _h32("other-jid")}, "JOURNAL_LOST", "External witness journal_id mismatch MUST refuse JOURNAL_LOST (L1232)."),
        ("ew-wrong-net", {**base_ew, "network": "regtest"}, "JOURNAL_LOST", "External witness network mismatch MUST refuse JOURNAL_LOST (L1236/1239)."),
        ("ew-wrong-gen", {**base_ew, "genesis": GENESIS_REGTEST}, "JOURNAL_LOST", "External witness genesis mismatch MUST refuse JOURNAL_LOST (L1236/1239)."),
        ("ew-pos-ahead", {**base_ew, "pos": 1}, "JOURNAL_FENCED", "External witness pos > local pos (same token) MUST refuse JOURNAL_FENCED (L1244)."),
        ("ew-bad-commit", {**base_ew, "commitment": _h32("bad-c")}, "JOURNAL_LOST", "External witness commitment mismatch at same pos MUST refuse JOURNAL_LOST (L1246)."),
    ]:
        add(
            f"d19-mc1-cas-{cid_s}",
            ["SL-GRNT-008"],
            "journal_cas_fence",
            {"journal_id": jid0, "external_witness": ew_ov, "append_kind": "nonce", "append_body": good_nonce_body},
            "REFUSE",
            exp_c,
            note_s,
        )

    # Live recovery and boundary blocks are recent: within six blocks of the tip (750010).
    # The tip block keeps the chain's tip hash because a snapshot names one hash per height.
    ch_cas_bnd = copy.deepcopy(fx0["chain"])
    ch_cas_bnd["tip_header_time"] = 1795220000 + 8000
    ch_cas_bnd["tip_median_time_past"] = 1795220000 + 7201
    ch_cas_bnd["tip_first_sight"] = 1795220000 + 8000
    ch_cas_bnd["now"] = 1795220000 + 8000
    ch_cas_bnd["clock_watermark"] = 1795220000 + 7900
    ch_cas_bnd.setdefault("blocks", {})[_h32("rec7200")] = 750009
    ch_cas_bnd.setdefault("block_times", {})["750009"] = 1795220000 + 7200
    ch_cas_bnd["block_times"]["750010"] = 1795220000 + 7201
    tip_cas = ch_cas_bnd["tip_hash"]
    rec_fenced_exact = {"block_hash": _h32("rec7200"), "boundary_header_time": 1795220000 + 7200, "boundary_height": 750009, "fenced_at": 1795220000, "new_write_token": 1, "prev_write_token": 0}
    rec_cleared_exact = {"block_hash": tip_cas, "boundary_header_time": 1795220000 + 7201, "boundary_height": 750010, "fenced_at": 1795220000, "new_write_token": 1, "prev_write_token": 0}
    add(
        "d19-mc1-cas-rec-boundary-7200-still-fenced",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {"chain": copy.deepcopy(ch_cas_bnd), "journal_id": jid0, "initial_entries": [{"kind": "recovery", "body": rec_fenced_exact}], "append_kind": "nonce", "append_body": good_nonce_body},
        "REFUSE",
        "JOURNAL_FENCED",
        "Recovery entry with boundary_header_time == fenced_at + 7200 remains fenced (L1439, L1241).",
    )
    add(
        "d19-mc1-cas-rec-boundary-7201-cleared-admit",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {"chain": copy.deepcopy(ch_cas_bnd), "journal_id": jid0, "initial_entries": [{"kind": "recovery", "body": rec_cleared_exact}], "append_kind": "nonce", "append_body": good_nonce_body},
        "ADMIT",
        None,
        "Recovery entry with boundary_header_time == fenced_at + 7201 clears fencing when backed by confirmed ChainView header proof (D26-FIX-15 / H-S5-08).",
    )
    add(
        "d19-mc1-cas-bnd-entry-7200-still-fenced",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "chain": copy.deepcopy(ch_cas_bnd),
            "journal_id": jid0,
            "initial_entries": [
                {"kind": "recovery", "body": rec_fenced_exact},
                {"kind": "boundary", "body": {"block_hash": _h32("rec7200"), "block_height": 750009, "header_time": 1795220000 + 7200}},
            ],
            "append_kind": "nonce",
            "append_body": good_nonce_body,
        },
        "REFUSE",
        "JOURNAL_FENCED",
        "Boundary entry with header_time == fenced_at + 7200 keeps journal fenced (L1461).",
    )
    add(
        "d19-mc1-cas-bnd-entry-7201-cleared-admit",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "chain": copy.deepcopy(ch_cas_bnd),
            "journal_id": jid0,
            "initial_entries": [
                {"kind": "recovery", "body": rec_fenced_exact},
                {"kind": "boundary", "body": {"block_hash": tip_cas, "block_height": 750010, "header_time": 1795220000 + 7201}},
            ],
            "append_kind": "nonce",
            "append_body": good_nonce_body,
        },
        "ADMIT",
        None,
        "Boundary entry with header_time == fenced_at + 7201 clears recovery fence when backed by confirmed ChainView header proof (D26-FIX-15 / H-S5-08).",
    )

    add(
        "d19-mc1-cas-closure-fenced",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "journal_id": jid0,
            "external_witness": {**base_ew, "active_write_token": 2},
            "use_closure_helper": True,
            "append_body": {"cause": "SEAL_SPENT", "observed_at": now0, "observed_height": 749010, "subject": {"subject_id": _h32("g-cl1"), "subject_kind": "grant"}},
        },
        "REFUSE",
        "JOURNAL_FENCED",
        "_record_closure_checked on fenced journal maps PermissionError -> JOURNAL_FENCED (L1507).",
    )
    add(
        "d19-mc1-cas-closure-lost",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "journal_id": jid0,
            "external_witness": {**base_ew, "journal_id": _h32("wrong-j")},
            "use_closure_helper": True,
            "append_body": {"cause": "SEAL_SPENT", "observed_at": now0, "observed_height": 749010, "subject": {"subject_id": _h32("g-cl2"), "subject_kind": "grant"}},
        },
        "REFUSE",
        "JOURNAL_LOST",
        "_record_closure_checked on lost witness maps RuntimeError -> JOURNAL_LOST (L1509).",
    )
    add(
        "d19-mc1-cas-closure-bad-schema",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "journal_id": jid0,
            # Replica B takes token 2 with a plain entry: a live recovery needs a recent authenticated block.
            "replica_b_advance": {
                "new_write_token": 2,
                "append_kind": "nonce",
                "append_body": {"expires_at": now0 + 600, "invocation_id": _h32("rb-inv-bad"), "nonce": _h32("rb-n-bad"), "scope": "invocation"},
            },
            "use_closure_helper": True,
            "append_body": {"cause": "SEAL_SPENT", "observed_at": now0, "subject": {"subject_id": "not-hex", "subject_kind": "grant"}},
        },
        "REFUSE",
        "WIRE_MEMBER",
        "_record_closure_checked on schema-invalid closure subject maps ValueError -> WIRE_MEMBER (L1512).",
    )

    add(
        "d19-mc1-cont-ew-wrong-net",
        ["SL-GRNT-008"],
        "continuity",
        {"journal": {"journal_id": jid0, "network": "main", "genesis": GENESIS_MAIN, "external_witness": {**base_ew, "network": "regtest"}}},
        "REFUSE",
        "JOURNAL_LOST",
        "check_continuity refuses JOURNAL_LOST when external_witness.network != chain_scope.network (L1101/1104).",
    )
    add(
        "d19-mc1-cont-ew-wrong-gen",
        ["SL-GRNT-008"],
        "continuity",
        {"journal": {"journal_id": jid0, "network": "main", "genesis": GENESIS_MAIN, "external_witness": {**base_ew, "genesis": GENESIS_REGTEST}}},
        "REFUSE",
        "JOURNAL_LOST",
        "check_continuity refuses JOURNAL_LOST when external_witness.genesis != chain_scope.genesis (L1101/1104).",
    )
    add(
        "d19-mc1-cont-wrong-wjid",
        ["SL-GRNT-008"],
        "continuity",
        {"journal": {"journal_id": jid0, "network": "main", "genesis": GENESIS_MAIN, "witness_journal_id": _h32("other-wjid")}},
        "REFUSE",
        "JOURNAL_LOST",
        "check_continuity refuses JOURNAL_LOST when witness_journal_id != journal_id (L1108).",
    )
    add(
        "d19-mc1-cont-recovery-fenced",
        ["SL-GRNT-008"],
        "continuity",
        {"journal": {"journal_id": jid0, "network": "main", "genesis": GENESIS_MAIN, "initial_entries": [{"kind": "recovery", "body": rec_fenced_exact}]}},
        "REFUSE",
        "JOURNAL_FENCED",
        "check_continuity refuses JOURNAL_FENCED while recovery boundary is uncleared (L1112).",
    )
    add(
        "d19-mc1-cont-crash-lag1-admit",
        ["SL-GRNT-008"],
        "continuity",
        {
            "journal": {
                "journal_id": jid0,
                "network": "main",
                "genesis": GENESIS_MAIN,
                "initial_entries": [{"kind": "nonce", "body": good_nonce_body}],
                "witness_pos": 0,
                "witness_commitment": init_c0,
            }
        },
        "ADMIT",
        None,
        "check_continuity heals single-entry crash lag (pos == witness_pos + 1 with matching prev_commitment) and ADMITS (L1115/1121).",
    )
    add(
        "d19-mc1-cont-crash-lag1-bad-commit",
        ["SL-GRNT-008"],
        "continuity",
        {
            "journal": {
                "journal_id": jid0,
                "network": "main",
                "genesis": GENESIS_MAIN,
                "initial_entries": [{"kind": "nonce", "body": good_nonce_body}],
                "witness_pos": 0,
                "witness_commitment": _h32("mismatch-c0"),
            }
        },
        "REFUSE",
        "JOURNAL_LOST",
        "check_continuity refuses JOURNAL_LOST when pos == witness_pos + 1 but prev_commitment != witness_commitment (L1115).",
    )

    fx_lag2 = copy.deepcopy(fx0)
    fx_lag2["journal"] = {
        "journal_id": jid0,
        "network": "main",
        "genesis": GENESIS_MAIN,
        "initial_entries": [
            {"kind": "nonce", "body": good_nonce_body},
            {"kind": "nonce", "body": {"expires_at": now0 + 600, "invocation_id": _h32("req-ok2"), "nonce": _h32("n-ok2"), "scope": "invocation"}},
        ],
        "witness_pos": 0,
        "witness_commitment": init_c0,
    }
    add(
        "d19-mc1-inv-journal-lag2-lost",
        ["SL-GRNT-008"],
        "invocation",
        fx_lag2,
        "REFUSE",
        "JOURNAL_LOST",
        "Journal with pos=2 and witness_pos=0 MUST refuse JOURNAL_LOST.",
    )
    fx_wt0 = copy.deepcopy(fx0)
    fx_wt0["journal"] = {"journal_id": jid0, "network": "main", "genesis": GENESIS_MAIN, "write_token_active": False}
    add(
        "d19-mc1-inv-journal-wt-inactive-fenced",
        ["SL-GRNT-008"],
        "invocation",
        fx_wt0,
        "REFUSE",
        "JOURNAL_FENCED",
        "Journal with write_token_active=False MUST refuse JOURNAL_FENCED.",
    )
    fx_rd = copy.deepcopy(fx0)
    fx_rd["journal"] = {"journal_id": jid0, "network": "main", "genesis": GENESIS_MAIN, "witness_readable": False}
    add(
        "d19-mc1-inv-journal-witness-readable-false",
        ["SL-GRNT-008"],
        "invocation",
        fx_rd,
        "REFUSE",
        "JOURNAL_LOST",
        "Journal with witness_readable=False MUST refuse JOURNAL_LOST.",
    )

    # agent/session op="start" with unit="starts" at max MUST debit 1 and refuse QUOTA_EXCEEDED (kills both L747 and->or!)
    fx_ag = rm._contract_fx()
    ag_gid = sl.object_id(fx_ag["bundle"]["grants"][0]["payload"])
    fx_ag["journal"]["quotas_used"] = [{
        "bucket_id": "term",
        "quota_key": ["seallink/count", "station:id/station-a:slot1", "starts", "term"],
        "scope": f"own:{ag_gid}",
        "used": 5,  # max == 5 -> starts exhausted!
    }]
    add(
        "d19-mc1-agent-session-start-debits-starts-quota",
        ["SL-AGNT-002", "SL-GRNT-007"],
        "invocation",
        fx_ag,
        "REFUSE",
        "QUOTA_EXCEEDED",
        "agent/session op='start' MUST debit 1 against unit='starts' (L747) and refuse QUOTA_EXCEEDED when max=5 is reached.",
    )

    # Unsettled single_use reservation burned by recovery entry (L1450)
    fx_su_rec = rm._base_invocation_fixture()
    su_pol = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"grantee": fx_su_rec["_keys"]["agent_own"]["comp"], "issuer": fx_su_rec["_keys"]["alice_seal"]["comp"]}}
    su_spk, su_ws = sl.compile_script_policy(su_pol)
    assert su_ws is not None
    su_tx = _h32("mc1-su-seal")
    gp_su = copy.deepcopy(fx_su_rec["bundle"]["grants"][0]["payload"])
    gp_su["revocation"] = {"construction": "W", "kind": "single_use", "mode": "seal", "seal": {"script_policy": su_pol, "txid": su_tx, "vout": 0}}
    su_g = sl.sign_envelope(gp_su, [fx_su_rec["_keys"]["alice_gr"]["sk"]])
    su_gid = sl.object_id(gp_su)
    su_anc = fx_su_rec["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_su_rec["chain"]["txs"][su_tx] = {"confirmed_height": 749995, "inputs": [sv.make_segwit_input(_h32("mc1-su-f"), 0)], "outputs": {"0": {"script_pubkey_hex": su_spk.hex()}, "1": {"script_pubkey_hex": sl.compile_script_policy(fx_su_rec["_alice_owner_pol"])[0].hex()}}}
    fx_su_rec["chain"]["txs"][su_anc]["inputs"] = [sv.make_segwit_input(su_tx, 1)]
    fx_su_rec["chain"]["txs"][su_anc]["opreturn_hex"] = sl.encode_opreturn(
        0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(su_g), "grant_id": su_gid, "type": "seallink-issuance/1"}).hex()
    ).hex()
    fx_su_rec["chain"]["txs"][su_anc].pop("outputs", None)
    fx_su_rec["bundle"]["grants"][0] = su_g
    inv_su1 = sl.sign_envelope(
        {**fx_su_rec["invocation"]["payload"], "proof_path": [{"grant_id": su_gid, "issuance_txid": su_anc}], "nonce": _h32("su-n1")},
        [fx_su_rec["_keys"]["agent_req"]["sk"]],
    )
    su_inv_id = sl.object_id(inv_su1["payload"])
    su_use = _h32("mc1-su-use")
    fx_su_rec["chain"]["txs"][su_tx]["outputs"]["0"]["spent_by_txid"] = su_use
    fx_su_rec["chain"]["txs"][su_use] = {
        "confirmed_height": 750002,
        "inputs": [{"prev_txid": su_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01", "", su_ws.hex()]}],
        "opreturn_hex": sl.encode_opreturn(0x11, sl.content_addr(inv_su1)).hex(),
        "outputs": {},
    }
    res_body = {
        "action": "mail/read",
        "expires_at": now0 + 3600,
        "grant_id": su_gid,
        "invocation_id": su_inv_id,
        "nonce": inv_su1["payload"]["nonce"],
        "recorded_at": now0,
        "reservations": [
            {
                "account": "own",
                "amount": "1",
                "bucket_id": "term",
                "grant_id": su_gid,
                "quota_kind": "seallink/count",
                "resource": "mailbox:id/alice:inbox",
                "unit": "reads",
                "window": "term",
            }
        ],
        "single_use": True,
        "use_txid": su_use,
    }
    rec_su_cleared = {"new_write_token": 1, "prev_write_token": 0, "boundary_header_time": now0 - 100, "boundary_height": 749990, "fenced_at": now0 - 8000}
    fx_su_rec["journal"] = {
        "journal_id": _h32("j-su-rec"),
        "network": "main",
        "genesis": GENESIS_MAIN,
        "initial_entries": [{"kind": "reservation", "body": res_body}, {"kind": "recovery", "body": rec_su_cleared}],
    }
    inv2_p = {**inv_su1["payload"], "iat": now0, "nonce": _h32("su-n2")}
    fx_su_rec["invocation"] = sl.sign_envelope(inv2_p, [fx_su_rec["_keys"]["agent_req"]["sk"]])
    add(
        "d19-mc1-recovery-burns-unsettled-single-use",
        ["SL-GRNT-008", "SL-GRNT-006"],
        "invocation",
        fx_su_rec,
        "REFUSE",
        "INVOKE_REPLAY",
        "Recovery entry MUST permanently burn unsettled single_use reservation into SINGLE_USE_CONSUMED closure -> INVOKE_REPLAY (L1450).",
    )
    # Regular (non-single_use) unsettled reservation across recovery MUST NOT burn the grant into SINGLE_USE_CONSUMED (kills L1450 and->or!)
    fx_reg_rec = rm._base_invocation_fixture()
    reg_gid = sl.object_id(fx_reg_rec["bundle"]["grants"][0]["payload"])
    reg_res_body = {
        "action": "mail/read",
        "expires_at": now0 + 3600,
        "grant_id": reg_gid,
        "invocation_id": _h32("reg-res-inv1"),
        "nonce": _h32("reg-res-n1"),
        "recorded_at": now0 - 9000,
        "reservations": [
            {
                "account": "own",
                "amount": "1",
                "bucket_id": "term",
                "grant_id": reg_gid,
                "quota_kind": "seallink/count",
                "resource": "mailbox:id/alice:inbox",
                "unit": "reads",
                "window": "term",
            }
        ],
    }
    fx_reg_rec["journal"] = {
        "journal_id": _h32("j-reg-rec"),
        "network": "main",
        "genesis": GENESIS_MAIN,
        "initial_entries": [{"kind": "reservation", "body": reg_res_body}, {"kind": "recovery", "body": rec_su_cleared}],
    }
    fx_reg_rec["invocation"] = sl.sign_envelope(
        {**fx_reg_rec["invocation"]["payload"], "iat": now0, "nonce": _h32("reg-n2")},
        [fx_reg_rec["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d19-mc1-recovery-does-not-burn-regular-grant",
        ["SL-GRNT-008", "SL-GRNT-006"],
        "invocation",
        fx_reg_rec,
        "ADMIT",
        None,
        "Recovery entry on unsettled non-single_use reservation MUST NOT create SINGLE_USE_CONSUMED grant closure (kills L1450 and->or).",
    )

    # journal_cas_fence with chain_scope=None & scopeless external_witness -> JOURNAL_LOST (kills L1195 x2)
    add(
        "d19-mc1-cas-null-chain-scope-lost",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "journal_id": jid0,
            "chain_scope": None,
            "external_witness": {"journal_id": jid0, "pos": 0, "commitment": init_c0, "active_write_token": 1},
            "append_kind": "nonce",
            "append_body": good_nonce_body,
        },
        "REFUSE",
        "JOURNAL_LOST",
        "FencedJournal.append with chain_scope=None MUST refuse JOURNAL_LOST (L1195).",
    )
    # journal_entry_wire log-head with invalid checkpoints_peaks -> WIRE_MEMBER (kills L1219 x2)
    add(
        "d19-mc1-jew-loghead-bad-peaks",
        ["SL-LDGR-012", "SL-WIRE-005"],
        "journal_entry_wire",
        {
            "journal_id": jid0,
            "kind": "log-head",
            "body": {**lh_base, "max_seq": 2, "checkpoints_peaks": [_h32("pk-wrong-jew")], "checkpoints_root": _h32("root-wrong-jew")},
        },
        "REFUSE",
        "WIRE_MEMBER",
        "FencedJournal.append('log-head') with mismatched checkpoints_peaks MUST refuse WIRE_MEMBER (L1219).",
    )
    # record_closure idempotent short-circuit for existing non-role closure with distinct cause (kills L1138!)
    cl_idem_body = {"cause": "SEAL_SPENT", "observed_at": now0, "observed_height": 749010, "subject": {"subject_id": _h32("g-cl-idem"), "subject_kind": "grant"}}
    cl_idem_body2 = {"cause": "GRANT_CLOSED", "observed_at": now0, "observed_height": 749010, "subject": {"subject_id": _h32("g-cl-idem"), "subject_kind": "grant"}}
    add(
        "d19-mc1-cas-record-closure-idempotent-admit",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "journal_id": jid0,
            "initial_entries": [{"kind": "closure", "body": cl_idem_body}],
            "replica_b_advance": {
                "new_write_token": 2,
                "append_kind": "nonce",
                "append_body": {"expires_at": now0 + 600, "invocation_id": _h32("rb-inv"), "nonce": _h32("rb-n"), "scope": "invocation"},
            },
            "use_closure_helper": True,
            "append_body": cl_idem_body2,
        },
        "ADMIT",
        None,
        "record_closure on an already-closed non-role subject short-circuits without appending even for a different cause when witness is fenced (kills L1138).",
    )
    # bind_chain on unbound journal with single-field external_witness network/genesis mismatch (kills L885, L886 x2)
    ew_base_no_scope = {"journal_id": jid0, "pos": 0, "commitment": init_c0, "active_write_token": 1}
    for cid_s, ew_ov, note_s in [
        ("ew-wrong-net", {**ew_base_no_scope, "network": "regtest"}, "Unbound journal with external_witness.network != pinned_network refuses CHAIN_MISMATCH (L885/886)."),
        ("ew-wrong-gen", {**ew_base_no_scope, "genesis": GENESIS_REGTEST}, "Unbound journal with external_witness.genesis != pinned_genesis refuses CHAIN_MISMATCH (L885/886)."),
    ]:
        fx_ub = copy.deepcopy(fx0)
        fx_ub["journal"] = {"chain_scope": None, "journal_id": jid0, "external_witness": ew_ov}
        add(
            f"d19-mc1-inv-unbound-journal-{cid_s}",
            ["SL-GRNT-008", "SL-LDGR-001"],
            "invocation",
            fx_ub,
            "REFUSE",
            "CHAIN_MISMATCH",
            note_s,
        )
    # from_dict L904: unbound journal with witness_commitment defaults to mainnet -> continuity ADMIT
    add(
        "d19-mc1-cont-unbound-witness-commitment-defaults-main",
        ["SL-GRNT-008"],
        "continuity",
        {"journal": {"journal_id": jid0, "witness_pos": 0, "witness_commitment": init_c0}},
        "ADMIT",
        None,
        "FencedJournal.from_dict with explicit witness_commitment and omitted chain_scope defaults to mainnet scope (kills L904 or->and).",
    )
    # append settlement L1345: uncertain settlement with rsha in receipt_store MUST NOT cache receipt!
    # D22-FIX-17: Populate 1:1 reconciled settlements[] line matching reservation (SPEC-06:75-77)!
    fx_unc_rs = rm._base_invocation_fixture()
    unc_gid = sl.object_id(fx_unc_rs["bundle"]["grants"][0]["payload"])
    unc_inv_id = sl.object_id(fx_unc_rs["invocation"]["payload"])
    unc_rcpt_line = {
        "account": "own",
        "kind": "seallink/count",
        "released": "0",
        "reserved": "1",
        "resource": "mailbox:id/alice:work",
        "settled": "1",
        "unit": "reads",
        "window": "term",
    }
    unc_set_line = {
        "account": "own",
        "bucket_id": "term",
        "grant_id": unc_gid,
        "quota_kind": "seallink/count",
        "released": "0",
        "resource": "mailbox:id/alice:work",
        "settled": "1",
        "unit": "reads",
        "window": "term",
    }
    unc_rcpt = sl.sign_envelope(
        {
            "action": "mail/read",
            "executor_name": "id/mail-host-a",
            "genesis": GENESIS_MAIN,
            "grant_id": unc_gid,
            "invocation_id": unc_inv_id,
            "network": "main",
            "outcome": "uncertain",
            "recorded_at": now0,
            "settlements": [unc_rcpt_line],
            "tip_hash": fx_unc_rs["chain"]["tip_hash"],
            "tip_height": fx_unc_rs["chain"]["tip_height"],
            "type": "seallink-receipt/1",
        },
        [fx_unc_rs["_keys"]["host_rcpt"]["sk"]],
    )
    unc_rsha = sl.content_addr(unc_rcpt)
    unc_res_b = {
        "action": "mail/read",
        "expires_at": now0 + 3600,
        "grant_id": unc_gid,
        "invocation_id": unc_inv_id,
        "nonce": fx_unc_rs["invocation"]["payload"]["nonce"],
        "recorded_at": now0,
        "reservations": [
            {
                "account": "own",
                "amount": "1",
                "bucket_id": "term",
                "grant_id": unc_gid,
                "quota_kind": "seallink/count",
                "resource": "mailbox:id/alice:work",
                "unit": "reads",
                "window": "term",
            }
        ],
    }
    unc_set_b = {
        "grant_id": unc_gid,
        "invocation_id": unc_inv_id,
        "outcome": "uncertain",
        "receipt_sha256": unc_rsha,
        "recorded_at": now0,
        "settlements": [unc_set_line],
    }
    fx_unc_rs["journal"] = {
        "journal_id": _h32("j-unc-rs"),
        "network": "main",
        "genesis": GENESIS_MAIN,
        "receipt_store": {unc_rsha: unc_rcpt},
        "initial_entries": [
            {"kind": "reservation", "body": unc_res_b},
            {"kind": "settlement", "body": unc_set_b},
            {"kind": "recovery", "body": rec_su_cleared},
        ],
    }
    add(
        "d19-mc1-inv-uncertain-settlement-not-cached-from-receipt-store",
        ["SL-GRNT-008"],
        "invocation",
        fx_unc_rs,
        "REFUSE",
        "INVOKE_REPLAY",
        "Uncertain settlement followed by recovery MUST NOT populate cached terminal receipt even when receipt_sha256 is in receipt_store (kills L1345 and->or).",
    )
    # _tx_confirmed_height L1813: confirmed_height == 0 on active regtest chain ADMITS (kills h < 0 -> h <= 0 without mainnet height-0 FIRSTUPDATE, R19-2 BLOCKER #7!)
    h0_pol = {"kind": "key", "pk": fx0["_keys"]["alice_own"]["comp"]}
    h0_spk = sl.compile_script_policy(h0_pol)[0]
    h0_val = sl.jcs_encode({"link": {"grant": fx0["_keys"]["alice_gr"]["xonly"]}})
    h0_script = sl.encode_name_output("NAME_FIRSTUPDATE", h0_spk, name=b"id/h0-genesis", rand=b"\x11" * 20, value=h0_val).hex()
    h0_tx = _h32("name-h0-tx")
    bh0 = GENESIS_REGTEST
    bh10 = _h32("tip-h10")
    ch_h0 = copy.deepcopy(fx0["chain"])
    ch_h0["network"] = "regtest"
    ch_h0["genesis"] = bh0
    ch_h0["tip_height"] = 10
    ch_h0["best_header_height"] = 10
    ch_h0["tip_hash"] = bh10
    ch_h0["tip_header_time"] = now0
    ch_h0["tip_median_time_past"] = now0
    ch_h0["tip_first_sight"] = now0
    ch_h0["clock_watermark"] = now0
    ch_h0["now"] = now0
    ch_h0["observation_bracket"] = {"consistent": True, "start": {"height": 10, "hash": bh10}, "end": {"height": 10, "hash": bh10}}
    ch_h0["comparison_peers"] = [{"id": "peer-1", "healthy": True, "height": 10, "hash_at_tip": bh10}]
    ch_h0["blocks"] = {bh0: 0, bh10: 10}
    ch_h0["block_times"] = {"0": now0 - 6000, "10": now0}
    ch_h0["txs"] = {
        h0_tx: {
            "confirmed_height": 0,
            "block_hash": bh0,
            "block_time": now0 - 6000,
            "outputs": {"0": {"script_pubkey_hex": h0_script}},
        }
    }
    ch_h0["names"] = {
        "id/h0-genesis": {
            "registration": {"txid": h0_tx, "vout": 0},
            "updates": [
                {
                    "op": "NAME_FIRSTUPDATE",
                    "txid": h0_tx,
                    "vout": 0,
                    "confirmed_height": 0,
                    "block_hash": bh0,
                    "block_time": now0 - 6000,
                    "owner_policy": h0_pol,
                    "output_script_hex": h0_script,
                    "firstupdate_self_funded": False,
                }
            ],
        }
    }
    ch_h0.pop("name_registrations", None)
    add(
        "d19-mc1-tx-confirmed-height-zero-admit",
        ["SL-LDGR-001"],
        "name_resolve",
        {"chain": ch_h0, "name": "id/h0-genesis", "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "require_writer": False},
        "ADMIT",
        None,
        "Active-chain confirmed update at confirmed_height == 0 on regtest admits cleanly (kills L1813 h < 0 -> h <= 0 without mainnet height-0 FIRSTUPDATE).",
    )

    # -------------------------------------------------------------------------
    # Wave 6 Final Closure Additions (C1: L190, L275/277, L862/869, L878/879, L1227..1256, L1539, L1744..1781, L2178)
    # -------------------------------------------------------------------------
    add(
        "d19-mc1-init-bp-max-hist-zero",
        ["SL-LDGR-001"],
        "init_verifier",
        {
            "pinned_network": "main",
            "pinned_genesis": GENESIS_MAIN,
            "binding_profile": {
                "network": "main",
                "is_regtest": False,
                "name_expiry_blocks": 36000,
                "voluntary_rebind_max_delay_blocks": 35000,
                "recency_window_blocks": 432,
                "max_name_history_entries": 0,
            },
            "enabled_modules": ["core"],
        },
        "REFUSE",
        "ORIGIN_UNVERIFIED",
        "LedgerBindingProfile max_name_history_entries == 0 MUST fail (kills L1539 <= -> < and or -> and).",
    )
    for cid_i, inp_i, note_i in [
        ("pins-not-list", {"trusted_origin_issuer_pins": {}, "enabled_modules": ["core"]}, "Non-list (empty dict) trusted_origin_issuer_pins MUST fail (kills L1744)."),
        ("pin-bad-str", {"trusted_origin_issuer_pins": ["BAD/ns"], "enabled_modules": ["core"]}, "Invalid NameStr string in trusted_origin_issuer_pins MUST fail (kills L1748)."),
        ("mods-dict", {"enabled_modules": {"core": 1}}, "Dict enabled_modules MUST fail (kills L1781)."),
    ]:
        add(f"d19-mc1-init-{cid_i}", ["SL-ORIG-002", "SL-ARCH-006"], "init_verifier", inp_i, "REFUSE", "ORIGIN_UNVERIFIED", note_i)

    # L1227..1256 (FencedJournal.append witness_readable, store_readable, witness_journal_id, external_witness=None paths)
    nonce_ok2 = {"expires_at": now0 + 601, "invocation_id": _h32("req-ok2"), "nonce": _h32("n-ok2"), "scope": "invocation"}
    add(
        "d19-mc1-jcf-witness-unreadable",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {"journal_id": jid0, "witness_readable": False, "append_kind": "nonce", "append_body": good_nonce_body},
        "REFUSE",
        "JOURNAL_LOST",
        "witness_readable=False on append MUST refuse JOURNAL_LOST (kills L1227, L1228).",
    )
    add(
        "d19-mc1-jcf-store-unreadable",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {"journal_id": jid0, "store_readable": False, "append_kind": "nonce", "append_body": good_nonce_body},
        "REFUSE",
        "JOURNAL_LOST",
        "store_readable=False on append MUST refuse JOURNAL_LOST (kills L1227).",
    )
    add(
        "d19-mc1-jcf-witness-jid-mismatch",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {"journal_id": jid0, "witness_journal_id": _h32("wrong-wjid"), "append_kind": "nonce", "append_body": good_nonce_body},
        "REFUSE",
        "JOURNAL_LOST",
        "witness_journal_id != journal_id on append MUST refuse JOURNAL_LOST (kills L1227).",
    )
    add(
        "d19-mc1-jcf-noew-token-inactive",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {"journal_id": jid0, "external_witness": None, "write_token_active": False, "append_kind": "nonce", "append_body": good_nonce_body},
        "REFUSE",
        "JOURNAL_FENCED",
        "external_witness=None with write_token_active=False MUST refuse JOURNAL_FENCED (kills L1251).",
    )
    add(
        "d19-mc1-jcf-noew-recovery-fenced",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {"chain": copy.deepcopy(ch_cas_bnd), "journal_id": jid0, "external_witness": None, "initial_entries": [{"kind": "recovery", "body": rec_fenced_exact}], "append_kind": "nonce", "append_body": good_nonce_body},
        "REFUSE",
        "JOURNAL_FENCED",
        "external_witness=None with uncleared recovery fence MUST refuse JOURNAL_FENCED (kills L1253).",
    )
    add(
        "d19-mc1-jcf-noew-lag-one-admit",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "journal_id": jid0,
            "external_witness": None,
            "initial_entries": [{"kind": "nonce", "body": good_nonce_body}],
            "witness_pos": 0,
            "witness_commitment": init_c0,
            "append_kind": "nonce",
            "append_body": nonce_ok2,
        },
        "ADMIT",
        None,
        "external_witness=None with 1-step witness lag matching prev_commitment ADMITS (kills L1254, L1255).",
    )
    add(
        "d19-mc1-jcf-noew-lag-bad-comm",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "journal_id": jid0,
            "external_witness": None,
            "initial_entries": [{"kind": "nonce", "body": good_nonce_body}],
            "witness_pos": 0,
            "witness_commitment": _h32("wrong-lag-comm"),
            "append_kind": "nonce",
            "append_body": nonce_ok2,
        },
        "REFUSE",
        "JOURNAL_LOST",
        "external_witness=None with 1-step witness lag and wrong commitment MUST refuse JOURNAL_LOST (kills L1255, L1256).",
    )
    add(
        "d19-mc1-jcf-noew-pos-mismatch",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "journal_id": jid0,
            "external_witness": None,
            "initial_entries": [{"kind": "nonce", "body": good_nonce_body}],
            "witness_pos": 2,
            "witness_commitment": init_c0,
            "append_kind": "nonce",
            "append_body": nonce_ok2,
        },
        "REFUSE",
        "JOURNAL_FENCED",
        "D26-FORK-4: external_witness=None with witness_pos > pos MUST unify to JOURNAL_FENCED.",
    )
    add(
        "d19-mc1-jcf-noew-same-pos-bad-comm",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "journal_id": jid0,
            "external_witness": None,
            "initial_entries": [{"kind": "nonce", "body": good_nonce_body}],
            "witness_pos": 1,
            "witness_commitment": _h32("wrong-same-pos-comm"),
            "append_kind": "nonce",
            "append_body": nonce_ok2,
        },
        "REFUSE",
        "JOURNAL_LOST",
        "external_witness=None with pos == witness_pos and mismatched commitment MUST refuse JOURNAL_LOST (kills L1254 and->or).",
    )

    # L862, L869 (_validate_log_head_peaks via JournalSeed log_heads) + L878, L879 (bind_chain uninitialized scope with nonzero pos/wpos/explicit wc)
    ch_nr_j = copy.deepcopy(fx0["chain"])
    ch_nr_j.pop("name_registrations", None)
    k_nr_j = _kp("nr-j-own")
    pol_nr_j = {"kind": "key", "pk": k_nr_j["comp"]}
    tx_nr_j = _h32("nr-j-tx")
    bh_nr_j = _h32("nr-j-bh")
    ch_nr_j["blocks"][bh_nr_j] = 749000
    man_nr_j = {
        "network": "main",
        "owner": "id/nrj",
        "seq": 1,
        "service": {"actions": ["mail/read"], "endpoint": "https://mail.example.org/sl", "receipt_key": k_nr_j["xonly"], "service_type": "mail"},
        "type": "seallink-manifest/1",
    }
    man_nr_j_h = sl.content_addr(man_nr_j)
    ch_nr_j["names"]["id/nrj"] = {
        "registration": {"txid": tx_nr_j, "vout": 0},
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE",
                "txid": tx_nr_j,
                "vout": 0,
                "confirmed_height": 749000,
                "block_hash": bh_nr_j,
                "block_time": now0 - 600,
                "owner_policy": pol_nr_j,
                "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", sl.compile_script_policy(pol_nr_j)[0], name=b"id/nrj", rand=b"\x07" * 20, value=sl.jcs_encode({"m": {"h": man_nr_j_h, "s": 1}})).hex(),
                "firstupdate_self_funded": True,
            }
        ],
    }
    for cid_lh, lh_map, note_lh in [
        ("lh-non-dict", {_h32("lid-nd"): "not-a-dict"}, "JournalSeed log_heads non-dict entry fails _validate_log_head_peaks -> JOURNAL_LOST (kills L862)."),
        ("lh-bad-peaks-type", {_h32("lid-bp"): {"checkpoints_peaks": "not-a-list", "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "max_seq": 2}}, "JournalSeed log_heads non-list checkpoints_peaks fails _validate_log_head_peaks -> JOURNAL_LOST (kills L869)."),
    ]:
        add(
            f"d19-mc1-j-{cid_lh}",
            ["SL-LDGR-012"],
            "name_resolve",
            {
                "chain": ch_nr_j,
                "name": "id/nrj",
                "check_manifest": True,
                "manifests": {man_nr_j_h: man_nr_j},
                "journal": {"journal_id": _h32(cid_lh), "chain_scope": ["main", GENESIS_MAIN], "log_heads": lh_map},
            },
            "REFUSE",
            "JOURNAL_LOST",
            note_lh,
        )
    for cid_bc, j_bc, note_bc in [
        ("wpos-nonzero", {"journal_id": _h32("bc-wpos"), "chain_scope": None, "witness_pos": 1}, "Scopeless journal with witness_pos != 0 refuses CHAIN_MISMATCH in bind_chain (kills L878, L879)."),
        ("explicit-wc", {"journal_id": _h32("bc-ewc"), "chain_scope": None, "witness_pos": 0, "witness_commitment": _h32("ewc-val")}, "Scopeless journal with explicit witness_commitment refuses CHAIN_MISMATCH in bind_chain (kills L878)."),
    ]:
        add(
            f"d19-mc1-bind-chain-{cid_bc}",
            ["SL-LDGR-001", "SL-GRNT-008"],
            "name_resolve",
            {"chain": ch_nr_j, "name": "id/nrj", "check_manifest": True, "manifests": {man_nr_j_h: man_nr_j}, "journal": j_bc},
            "REFUSE",
            "CHAIN_MISMATCH",
            note_bc,
        )

    # L275, L277 (_parse_service_origin bad rp_id host & http non-localhost in FIDO2 auth_challenge)
    for cid_fo, bad_svc, rp_fo, orig_fo, exp_rp_fo, exp_v_fo, exp_c_fo, note_fo in [
        ("bad-rp-host", "https://bad..example.org", "example.org", "https://example.org", "example.org", "REFUSE", "AUTH_CHALLENGE_INVALID", "D24-FIX-13 (F-08): Malformed URI service_id MUST fail closed AUTH_CHALLENGE_INVALID with NO silent fallback to apex expected_rp_id."),
        ("http-nonlocal", "http://example.com", "example.com", "https://example.com", None, "REFUSE", "AUTH_CHALLENGE_INVALID", "FIDO2 service_id with non-localhost http:// fails _parse_service_origin (kills L277)."),
    ]:
        ac_n_fo = _h32(f"ac-fo-{cid_fo}")
        ch_fo_p = {
            "auth_alg": "fido2-eddsa",
            "auth_pubkey": sl.ed25519_pubkey(f2_sk_a),
            "expires_at": now0 + 120,
            "genesis": GENESIS_MAIN,
            "issued_at": now0,
            "network": "main",
            "nonce": ac_n_fo,
            "rp_id": rp_fo,
            "service_id": bad_svc,
            "type": "seallink-auth-challenge/1",
        }
        ch_fo_env = sl.sign_envelope(ch_fo_p, [f2_sk_a], alg="fido2-eddsa", rp_id=rp_fo, origin=orig_fo)
        inp_fo: dict[str, Any] = {
            "chain": copy.deepcopy(fx0["chain"]),
            "challenge": ch_fo_env,
            "enabled_modules": ["core", "webauthn-fido2"],
            "journal": {
                "journal_id": _h32(f"j-fo-{cid_fo}"),
                "network": "main",
                "genesis": GENESIS_MAIN,
                "auth_nonces": {
                    ac_n_fo: {
                        "purpose": "auth-challenge",
                        "service_id": bad_svc,
                        "issued_at": now0,
                        "expires_at": now0 + 120,
                        "used": False,
                    }
                },
            },
            "service_id": bad_svc,
        }
        if exp_rp_fo is not None:
            inp_fo["expected_rp_id"] = exp_rp_fo
        add(
            f"d19-mc1-fido2-origin-{cid_fo}",
            ["SL-SERV-001"],
            "auth_challenge",
            inp_fo,
            exp_v_fo,
            exp_c_fo,
            note_fo,
            module="webauthn-fido2",
        )

    # L2178 (_extract_slnk_bytes_strict and->or): tx with BOTH outputs["0"] SLNK OP_RETURN AND opreturn_hex set passes _decode_opreturn_tx (then refuses CHAIN_DEPTH_INSUFFICIENT, NOT CRED_ANCHOR_MISSING)!
    k_op_o, k_op_n = _kp("op2178-o"), _kp("op2178-n")
    pol_op_o = {"kind": "key", "pk": k_op_o["comp"]}
    ch_op = copy.deepcopy(fx0["chain"])
    ch_op.pop("name_registrations", None)
    op_reg_tx = _h32("op2178-reg")
    op_anc_tx = _h32("op2178-anc")
    op_f_tx = _h32("op2178-fund")
    op_bh0 = _h32("op2178-bh0")
    op_tip_h = int(ch_op["tip_height"])
    op_tip_bh = ch_op["tip_hash"]
    ch_op["blocks"][op_bh0] = 749050
    ch_op["names"]["id/op2178"] = {
        "registration": {"txid": op_reg_tx, "vout": 0},
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE",
                "txid": op_reg_tx,
                "vout": 0,
                "confirmed_height": 749050,
                "block_hash": op_bh0,
                "block_time": now0 - 6000,
                "owner_policy": pol_op_o,
                "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", sl.compile_script_policy(pol_op_o)[0], name=b"id/op2178", rand=b"\x07" * 20, value=sl.jcs_encode({"link": {"notary": k_op_n["xonly"]}})).hex(),
                "firstupdate_self_funded": True,
            }
        ],
    }
    op_art = {"digest": _h32("art2178"), "scheme": "sha256"}
    not_op = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization",
            "attested_at": now0 - 100,
            "details": {"artifact_identity": op_art, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GENESIS_MAIN,
            "lifecycle": "eternal",
            "network": "main",
            "notary": {"name": "id/op2178", "owner_policy": pol_op_o, "registration": {"txid": op_reg_tx, "vout": 0}, "role_policy": {"m": 1, "pks": [k_op_n["xonly"]]}},
            "target_sha256": sl.artifact_target_id(op_art),
            "tip_hash": ch_op["tip_hash"],
            "tip_height": ch_op["tip_height"],
            "type": "seallink-notary/1",
        },
        [k_op_n["sk"]],
    )
    op04_hex = sl.encode_opreturn(0x04, sl.content_addr(not_op)).hex()
    ch_op["txs"][op_f_tx] = {"block_hash": op_bh0, "block_time": now0 - 6000, "confirmed_height": 749050, "inputs": [rm.make_policy_input(_h32("op2178-src"), 0, pol_op_o)], "outputs": {"0": {"script_pubkey_hex": sl.compile_script_policy(pol_op_o)[0].hex(), "value_sat": 10000}}}
    ch_op["txs"][op_anc_tx] = {
        "block_hash": op_tip_bh,
        "block_time": now0 - 100,
        "confirmed_height": op_tip_h,
        "inputs": [rm.make_policy_input(op_f_tx, 0, pol_op_o)],
        "outputs": {"0": {"script_pubkey_hex": op04_hex, "value_sat": 0}},
    }
    rm.normalize_chain_fixture(ch_op)
    ch_op["txs"][op_anc_tx]["opreturn_hex"] = op04_hex
    add(
        "d19-mc1-tx-outputs-and-opreturn-hex-depth-refuse",
        ["SL-LDGR-005"],
        "notary_act",
        {"anchor_txid": op_anc_tx, "chain": ch_op, "notary": not_op, "operator_min_depth": 6},
        "REFUSE",
        "CHAIN_DEPTH_INSUFFICIENT",
        "Transaction carrying both outputs['0'] SLNK OP_RETURN and redundant opreturn_hex prefers outputs[] without double-counting (reaches CHAIN_DEPTH_INSUFFICIENT instead of CRED_ANCHOR_MISSING, SPEC-02 §2.2).",
        normalize_chain=False,
        allow_malformed_chain=True,
    )

    # L1806 (_tx_confirmed_height h > chain.tip_height -> return None): anchor tx with confirmed_height = tip_height + 1 -> CRED_ANCHOR_MISSING!
    ch_ht = copy.deepcopy(ch_op)
    ht_hi = int(ch_ht["tip_height"]) + 1
    ht_bh = _h32("ht-gt-tip-bh")
    ch_ht["txs"][op_anc_tx]["confirmed_height"] = ht_hi
    ch_ht["txs"][op_anc_tx]["block_hash"] = ht_bh
    add(
        "d19-mc1-tx-confirmed-height-gt-tip-refuse",
        ["SL-LDGR-001"],
        "notary_act",
        {"anchor_txid": op_anc_tx, "chain": ch_ht, "notary": not_op},
        "REFUSE",
        "CRED_ANCHOR_MISSING",
        "Anchor transaction with confirmed_height > chain.tip_height is treated as unconfirmed by _tx_confirmed_height (kills L1806).",
        normalize_chain=False,
        allow_malformed_chain=True,
    )
