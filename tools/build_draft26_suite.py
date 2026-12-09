#!/usr/bin/env python3
"""SealLink v1.0.0-draft.26 Unit 1 Core Closure conformance vectors (D26-FIX-01..)."""
from __future__ import annotations

import copy
import hashlib
from typing import Any, Callable

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = sv.Tier1Verifier().pinned_genesis


def _h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(label)
    return {
        "sk": sk,
        "comp": sl.compressed_pubkey(sk),
        "xonly": sl.xonly_pubkey(sk),
    }


def _find_ed25519_order8_point() -> tuple[int, int, int, int]:
    p = sl._ED_P
    for y_cand in range(2, 100):
        x_cand = sl._ed_recover_x(y_cand, 0)
        if x_cand is None:
            continue
        pt = (x_cand, y_cand, 1, (x_cand * y_cand) % p)
        t = sl._ed_mul(pt, sl._ED_L)
        t2 = sl._ed_add(t, t)
        t4 = sl._ed_add(t2, t2)
        t8 = sl._ed_add(t4, t4)
        if not sl._ed_is_identity(t4) and sl._ed_is_identity(t8):
            return t
    raise RuntimeError("failed to find Ed25519 order-8 torsion point")


def _sign_ed25519_raw(msg: bytes, pk_hex: str, eff_scalar: int) -> str:
    pub_b = bytes.fromhex(pk_hex)
    r_try = 1
    while True:
        r_pt = sl._ed_mul(sl._ED_B, r_try)
        r_b = sl._ed_encode_point(r_pt)
        k = int.from_bytes(hashlib.sha512(r_b + pub_b + msg).digest(), "little") % sl._ED_L
        if k % 8 == 0:
            s_val = (r_try + k * eff_scalar) % sl._ED_L
            return (r_b + s_val.to_bytes(32, "little")).hex()
        r_try += 1


def _add_wave1_core_cases(add: Callable[..., None]) -> None:
    """Wave 1 (D26-FIX-01..04): Ed25519 prime-order & point dedup, ClauseObject & Step 7b, transport/locator SSRF, SL-IDEN-003 & FIDO2."""
    # --- D26-FIX-01 (H-S1-01): Ed25519 prime-order subgroup + Ed25519/P-256 canonical point deduplication ---
    inv_payload = {
        "action": "mail/send",
        "arguments": {
            "body_sha256": _h32("d26-f01-body"),
            "size_bytes": "42",
            "subject": "d26-fix-01",
            "to": "bob@example.com",
        },
        "executor": {"key": _kp("d26-f01-exec")["xonly"], "name": "id/mail-svc"},
        "exp": 1770000300,
        "genesis": GENESIS_MAIN,
        "iat": 1770000000,
        "network": "main",
        "nonce": _h32("d26-f01-nonce"),
        "proof_path": [{"grant_id": _h32("d26-f01-gid")}],
        "target": "mailbox:alice@example.com",
        "type": "seallink-invocation/1",
    }
    inv_dig = sl.signing_digest(inv_payload)

    ed_seed = sl.deterministic_ed25519_seed("d26-fix01-ed")
    h_ed = hashlib.sha512(ed_seed).digest()
    a_sc = int.from_bytes(h_ed[:32], "little")
    a_sc &= (1 << 254) - 8
    a_sc |= 1 << 254
    q_pt = sl._ed_mul(sl._ED_B, a_sc)
    neg_q_pt = ((-q_pt[0]) % sl._ED_P, q_pt[1], q_pt[2], (-q_pt[3]) % sl._ED_P)
    t1 = _find_ed25519_order8_point()
    mixed_pt = sl._ed_add(q_pt, t1)
    mixed_pk = sl._ed_encode_point(mixed_pt).hex()
    mixed_sig = _sign_ed25519_raw(inv_dig, mixed_pk, a_sc % sl._ED_L)
    add(
        "d26-fix01-ed25519-mixed-order-pk-refuse",
        ["SL-WIRE-013"],
        "raw_wire",
        {
            "object": {
                "payload": inv_payload,
                "signatures": {
                    "policy": {"alg": "ed25519", "m": 1, "pks": [mixed_pk]},
                    "sigs": [{"pk": mixed_pk, "sig": mixed_sig}],
                },
            }
        },
        "REFUSE",
        "WIRE_KEY",
        "D26-FIX-01 (H-S1-01): Mixed-order Ed25519 public key (Q + T_1, failing [L]P == O) MUST refuse WIRE_KEY.",
    )

    pk_q = sl._ed_encode_point(q_pt).hex()
    pk_neg_q = sl._ed_encode_point(neg_q_pt).hex()
    ed_pair = sorted([(pk_q, a_sc % sl._ED_L), (pk_neg_q, (-a_sc) % sl._ED_L)], key=lambda x: x[0])
    add(
        "d26-fix01-ed25519-negated-pair-refuse",
        ["SL-WIRE-013"],
        "raw_wire",
        {
            "object": {
                "payload": inv_payload,
                "signatures": {
                    "policy": {"alg": "ed25519", "m": 2, "pks": [p for p, _ in ed_pair]},
                    "sigs": [{"pk": p, "sig": _sign_ed25519_raw(inv_dig, p, s)} for p, s in ed_pair],
                },
            }
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "D26-FIX-01 (H-S1-01): Prime-order Ed25519 negated-point pair (+Q, -Q) sharing canonical y-coordinate in DeviceThresholdPolicy.pks[] MUST refuse WIRE_SIGNATURE.",
    )

    p256_sk = sl.deterministic_p256_privkey("d26-fix01-p256")
    neg_p256_sk = (sl._P256_N - int.from_bytes(p256_sk, "big")).to_bytes(32, "big")
    env_p256_neg = sl.sign_envelope(inv_payload, [p256_sk, neg_p256_sk], m=2, alg="p256")
    add(
        "d26-fix01-p256-negated-pair-refuse",
        ["SL-WIRE-013"],
        "raw_wire",
        {"object": env_p256_neg},
        "REFUSE",
        "WIRE_SIGNATURE",
        "D26-FIX-01 (H-S1-01): P-256 negated-point pair (02||X, 03||X) sharing canonical x-coordinate in DeviceThresholdPolicy.pks[] MUST refuse WIRE_SIGNATURE.",
    )

    # --- D26-FIX-02 (H-S1-04, H-S1-11): Standalone ClauseObject allow_untyped + Step 7b gates ---
    add(
        "d26-fix02-untyped-clause-bad-title-refuse",
        ["SL-WIRE-001", "SL-CONT-001"],
        "raw_wire",
        {"allow_untyped": True, "raw_bytes_utf8": '{"text":"a\\nb","title":123}'},
        "REFUSE",
        "WIRE_MEMBER",
        "D26-FIX-02 (D26-FORK-6(2) / H-S1-04): Standalone untyped ClauseObject with non-string title MUST refuse WIRE_MEMBER under closed ClauseObject schema.",
    )
    add(
        "d26-fix02-untyped-clause-inverted-window-refuse",
        ["SL-WIRE-001", "SL-CONT-001"],
        "raw_wire",
        {
            "allow_untyped": True,
            "raw_bytes_utf8": '{"machine_terms":{"capabilities":[{"action":"mail/send","target":"mailbox:id/alice"}],"not_after_height":100,"not_before_height":200},"text":"a\\nb"}',
        },
        "REFUSE",
        "WIRE_INTEGER",
        "D26-FIX-02 (D26-FORK-6(2) / H-S1-04): Standalone untyped ClauseObject with inverted machine_terms height window MUST refuse WIRE_INTEGER at Step 9b.1.",
    )

    je_sh_mig = {
        "body": {
            "issuer_name": "id/svc",
            "issuer_registration": {"txid": _h32("d26-sh-reg"), "vout": 0},
            "scope_key": _h32("d26-sh-scope"),
            "seq": 1,
            "signer_class": "role",
            "statement_id": _h32("d26-sh-sid"),
            "statement_kind": "migration-accept",
        },
        "journal_id": _h32("d26-sh-jid"),
        "kind": "statement-head",
        "pos": 1,
        "prev_commitment": _h32("d26-sh-prev"),
        "type": "seallink-journal-entry/1",
    }
    add(
        "d26-fix02-step7b-statement-head-migration-core-refuse",
        ["SL-WIRE-017"],
        "raw_wire",
        {"enabled_modules": ["core"], "object": je_sh_mig},
        "REFUSE",
        "ACTION_UNSUPPORTED",
        "D26-FIX-02 (H-S1-11): Core-only Step 7b MUST refuse statement-head with statement_kind='migration-accept' as ACTION_UNSUPPORTED.",
    )
    je_sh_unreg = copy.deepcopy(je_sh_mig)
    je_sh_unreg["body"]["statement_kind"] = "unregistered-kind"
    add(
        "d26-fix02-step7b-statement-head-unregistered-kind-refuse",
        ["SL-WIRE-017"],
        "raw_wire",
        {"object": je_sh_unreg},
        "REFUSE",
        "WIRE_MEMBER",
        "D26-FIX-02 (H-S1-11): statement-head.body.statement_kind is closed to the 8-value enum (unregistered string MUST refuse WIRE_MEMBER).",
    )
    je_res_sess = {
        "body": {
            "action": "mail/send",
            "expires_at": 1770000300,
            "grant_id": _h32("d26-rs-gid"),
            "invocation_id": _h32("d26-rs-iid"),
            "nonce": _h32("d26-rs-n"),
            "recorded_at": 1770000000,
            "reservations": [
                {
                    "account": "session",
                    "amount": "1",
                    "bucket_id": "term",
                    "grant_id": _h32("d26-rs-gid"),
                    "quota_kind": "seallink/count",
                    "resource": "mail/send",
                    "unit": "count",
                    "window": "term",
                }
            ],
        },
        "journal_id": _h32("d26-rs-jid"),
        "kind": "reservation",
        "pos": 1,
        "prev_commitment": _h32("d26-rs-prev"),
        "type": "seallink-journal-entry/1",
    }
    add(
        "d26-fix02-step7b-reservation-session-core-refuse",
        ["SL-WIRE-017"],
        "raw_wire",
        {"enabled_modules": ["core"], "object": je_res_sess},
        "REFUSE",
        "ACTION_UNSUPPORTED",
        "D26-FIX-02 (H-S1-11): Core-only Step 7b MUST refuse reservation journal entry with account='session' as ACTION_UNSUPPORTED.",
    )
    rcpt_sess = sl.sign_envelope(
        {
            "action": "mail/send",
            "executor_name": "id/mail-svc",
            "genesis": GENESIS_MAIN,
            "grant_id": _h32("d26-rc-gid"),
            "invocation_id": _h32("d26-rc-iid"),
            "network": "main",
            "outcome": "executed",
            "recorded_at": 1770000000,
            "result_sha256": _h32("d26-rc-res"),
            "settlements": [
                {
                    "account": "session",
                    "kind": "seallink/count",
                    "released": "0",
                    "reserved": "1",
                    "resource": "mail/send",
                    "settled": "1",
                    "unit": "count",
                    "window": "term",
                }
            ],
            "tip_hash": _h32("d26-rc-th"),
            "tip_height": 750000,
            "type": "seallink-receipt/1",
        },
        [_kp("d26-rc-sk")["sk"]],
    )
    add(
        "d26-fix02-step7b-receipt-session-core-refuse",
        ["SL-WIRE-017"],
        "raw_wire",
        {"enabled_modules": ["core"], "object": rcpt_sess},
        "REFUSE",
        "ACTION_UNSUPPORTED",
        "D26-FIX-02 (H-S1-11): Core-only Step 7b MUST refuse seallink-receipt/1 with settlements[].account='session' as ACTION_UNSUPPORTED.",
    )

    # --- D26-FIX-03 (F-08, H-S1-02, H-S1-10): Transport endpoint SSRF & LocatorUri hygiene ---
    def _card(transports: list[dict[str, str]], links: list[dict[str, str]] | None = None) -> dict[str, Any]:
        c: dict[str, Any] = {
            "contact": "",
            "display": "Alice",
            "kind": "person",
            "name": "id/alice",
            "network": "main",
            "relays": [],
            "replaces": 0,
            "role": "",
            "seq": 1,
            "transports": transports,
            "type": "seallink-card/1",
        }
        if links is not None:
            c["links"] = links
        return c

    for cid, tr, addr, want_code, note in [
        ("d26-fix03-transport-bare-ipv6-linklocal-refuse", "custom", "fe80::dead:beef", "WIRE_STRING", "Bare IPv6 link-local literal MUST refuse WIRE_STRING before Branch 4 opaque URI fallback."),
        ("d26-fix03-transport-ipv6-zoneid-refuse", "custom", "fe80::1%eth0", "WIRE_STRING", "IPv6 zone-ID endpoint MUST refuse WIRE_STRING."),
        ("d26-fix03-transport-hostport-path-localhost-refuse", "custom", "localhost:80/admin", "WIRE_STRING", "Private host:port/path MUST refuse WIRE_STRING."),
        ("d26-fix03-transport-colonfree-metadata-path-refuse", "custom", "169.254.169.254/latest/meta-data", "WIRE_STRING", "Colon-free metadata IP path MUST refuse WIRE_STRING."),
        ("d26-fix03-transport-uppercase-card-refuse", "HTTPS", "https://example.org/", "WIRE_MEMBER", "Uppercase Card.transports[].transport MUST refuse WIRE_MEMBER under ^[a-z0-9._-]{1,64}$."),
        ("d26-fix03-transport-encoded-traversal-ssh-refuse", "ssh", "ssh://example.com/%2e%2e/etc/passwd", "WIRE_STRING", "Percent-encoded dot-segment traversal on ssh:// MUST refuse WIRE_STRING."),
    ]:
        add(cid, ["SL-WIRE-018"], "raw_wire", {"object": _card([{"address": addr, "transport": tr}])}, "REFUSE", want_code, f"D26-FIX-03 (F-08 / H-S1-02): {note}")

    for cid, loc_u, note in [
        ("d26-fix03-locator-about-blank-refuse", "about:blank", "Forbidden about: scheme MUST refuse WIRE_STRING."),
        ("d26-fix03-locator-redis-ssrf-refuse", "redis://127.0.0.1:6379/0", "Forbidden redis:// SSRF URI MUST refuse WIRE_STRING."),
        ("d26-fix03-https-malformed-pct-refuse", "https://example.com/%ZZ", "Malformed percent-escape in HttpsUri/LocatorUri MUST refuse WIRE_STRING."),
    ]:
        add(cid, ["SL-WIRE-018"], "raw_wire", {"object": _card([], links=[{"label": "x", "url": loc_u}])}, "REFUSE", "WIRE_STRING", f"D26-FIX-03 (H-S1-10): {note}")

    # --- D26-FIX-04 (H-S1-05, P2-S1-01, F-18, H-S1-07): SL-IDEN-003 + FIDO2 bare expected_hosts ---
    fx_nv = rm._base_invocation_fixture()
    k_o1, k_o2, k_o3 = _kp("d26-f04-o1"), _kp("d26-f04-o2"), _kp("d26-f04-o3")
    k_nr = _kp("d26-f04-nr")
    pol_o1 = {"kind": "key", "pk": k_o1["comp"]}
    ch_nr = copy.deepcopy(fx_nv["chain"])
    reg_nr = {"txid": _h32("d26-f04-nr-reg"), "vout": 0}
    ch_nr["names"]["id/d26-f04-relays"] = sv.make_name_history(
        "id/d26-f04-relays",
        reg_nr,
        pol_o1,
        {"nostr": {"names": {"_": k_nr["xonly"]}, "relays": {k_o1["xonly"]: ["wss://relay.example.com"]}}},
        first_height=748000,
        update_height=749000,
        firstupdate_self_funded=True,
    )
    add(
        "d26-fix04-nostr-relays-owner-key-refuse",
        ["SL-IDEN-003"],
        "name_resolve",
        {"chain": ch_nr, "expected_owner_policy": pol_o1, "expected_registration": reg_nr, "name": "id/d26-f04-relays"},
        "REFUSE",
        "NAME_VALUE_INVALID",
        "D26-FIX-04 (P2-S1-01 / H-S1-05): nostr.relays map key colliding with cold owner_policy key MUST refuse NAME_VALUE_INVALID.",
    )

    pol_2of3 = {"kind": "multisig", "m": 2, "pks": sorted([k_o1["comp"], k_o2["comp"], k_o3["comp"]])}
    sub_h = sl.sha256(sl.jcs_encode({"m": 1, "pks": sorted([k_o1["xonly"], k_o2["xonly"]])})).hex()
    ch_sub = copy.deepcopy(fx_nv["chain"])
    reg_sub = {"txid": _h32("d26-f04-sub-reg"), "vout": 0}
    ch_sub["names"]["id/d26-f04-sub"] = sv.make_name_history(
        "id/d26-f04-sub",
        reg_sub,
        pol_2of3,
        {"link": {"grant": {"p": sub_h}}},
        first_height=748000,
        update_height=749000,
        firstupdate_self_funded=True,
    )
    add(
        "d26-fix04-dormant-subset-owner-pin-refuse",
        ["SL-IDEN-003"],
        "name_resolve",
        {"chain": ch_sub, "expected_owner_policy": pol_2of3, "expected_registration": reg_sub, "name": "id/d26-f04-sub"},
        "REFUSE",
        "NAME_VALUE_INVALID",
        "D26-FIX-04 (H-S1-05): Dormant link.grant hashed pin matching a proper 2-key subset of a 2-of-3 owner_policy MUST refuse NAME_VALUE_INVALID.",
    )

    pol_br = {
        "kind": "branch",
        "template": "either_of_2",
        "keys": sl.canonical_branch_pair({"m": 2, "pks": sorted([k_o1["comp"], k_o2["comp"]])}, k_o3["comp"]),
    }
    br_h = sl.sha256(sl.jcs_encode({"m": 2, "pks": sorted([k_o1["xonly"], k_o2["xonly"]])})).hex()
    ch_br = copy.deepcopy(fx_nv["chain"])
    reg_br = {"txid": _h32("d26-f04-br-reg"), "vout": 0}
    ch_br["names"]["id/d26-f04-br"] = sv.make_name_history(
        "id/d26-f04-br",
        reg_br,
        pol_br,
        {"link": {"grant": {"p": br_h}}},
        first_height=748000,
        update_height=749000,
        firstupdate_self_funded=True,
    )
    add(
        "d26-fix04-dormant-branch-subpolicy-pin-refuse",
        ["SL-IDEN-003"],
        "name_resolve",
        {"chain": ch_br, "expected_owner_policy": pol_br, "expected_registration": reg_br, "name": "id/d26-f04-br"},
        "REFUSE",
        "NAME_VALUE_INVALID",
        "D26-FIX-04 (H-S1-05 / F-18): Dormant link.grant hashed pin matching a nested BranchKeySpec m-of-n sub-clause MUST refuse NAME_VALUE_INVALID.",
    )


def add_draft26_conformance_cases(add: Callable[..., None]) -> None:
    _add_wave1_core_cases(add)
