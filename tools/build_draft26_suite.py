#!/usr/bin/env python3
"""SealLink v1.0.0-draft.26 Unit 1 Core Closure conformance vectors (D26-FIX-01..)."""
from __future__ import annotations

import copy
import hashlib
import struct
from typing import Any, Callable

import build_d19_mut_c6 as mc6
import build_draft11_suite as bd11
import build_draft13_suite as bd13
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


def _add_wave2_log_cases(add: Callable[..., None]) -> None:
    """Wave 2 (D26-FIX-05..08): Pre-TEA binding, TEA tea_verified_at, SRI warm-journal, custody chain, Mode 4b root reset, batch_count==0 denials_root & Merkle bounds, orphaned predecessor reorg, rollback ratchet, superfluous proofs, handover gossip veto, unique claim_id, GatekeeperPolicy dependentRequired, pre-write issuer check, Mode 2/3 schema."""
    import build_draft22_suite as bd22
    import build_draft24_suite as bd24

    def _spk(pol: dict[str, Any]) -> str:
        return sl.compile_script_policy(pol)[0].hex()

    # --- D26-FIX-05 (H-S4-04): Cold-started warm prev_head (max_seq >= TEA.seq) without tea_verified_at ---
    log4 = bd22._mk_4cp_log("d26-f05-tea", "notary", None)
    tea_s2 = bd24._mk_tea_from_log4(log4, 1)  # TEA at seq=2
    lh_cp3 = {
        "block_hash": log4["chain"]["txs"][log4["cp_txs"][2]]["block_hash"],
        "checkpoint_id": sl.content_addr(log4["cps"][2]),
        "checkpoint_object_id": sl.object_id(log4["cps"][2]["payload"]),
        "checkpoint_state_id": log4["sids"][2],
        "checkpoint_txid": log4["cp_txs"][2],
        "checkpoints_peaks": [log4["cps"][2]["payload"]["checkpoints_root"]],
        "checkpoints_root": log4["cps"][2]["payload"]["checkpoints_root"],
        "confirmed_height": log4["cp_hs"][2],
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "issuer_name": log4["iss_name"],
        "issuer_registration": log4["iss_reg"],
        "log_id": log4["log_id"],
        "log_root_height": log4["cp_hs"][0],
        "max_seq": 3,
        "next_log_outpoint": {"txid": log4["cp_txs"][2], "vout": 1},
        "next_log_policy": log4["seal_pol"],
        "role": "notary",
        "root_log_id": log4["log_id"],
        "terminal": False,
    }
    j_no_tea_ver = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [{"kind": "log-head", "body": copy.deepcopy(lh_cp3)}],
        "journal_id": _h32("d26-f05-notea-j"),
    }
    add(
        "d26-fix05-warm-head-unverified-tea-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": copy.deepcopy(log4["chain"]),
            "checkpoint": log4["cps"][3],
            "checkpoint_txid": log4["cp_txs"][3],
            "journal": copy.deepcopy(j_no_tea_ver),
            "trusted_epoch_anchor": copy.deepcopy(tea_s2),
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-05 (H-S4-04): Warm journal prev_head (max_seq=3 >= TEA.seq=2) lacking tea_verified_at MUST NOT bypass RFC 9162 continuity from TEA -> CHAIN_FRAME_INVALID.",
    )
    add(
        "d26-fix05-warm-head-tea-verified-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": copy.deepcopy(log4["chain"]),
            "checkpoint": log4["cps"][3],
            "checkpoint_txid": log4["cp_txs"][3],
            "head_consistency_proof": log4["cons_2_to_4"],
            "head_inclusion_proof": log4["inc_2_in_4"],
            "journal": copy.deepcopy(j_no_tea_ver),
            "trusted_epoch_anchor": copy.deepcopy(tea_s2),
        },
        "ADMIT",
        None,
        "D26-FIX-05 (H-S4-04): Warm journal prev_head (max_seq=3 >= TEA.seq=2) presenting valid RFC 9162 inclusion + consistency proofs from TEA ADMITS and records tea_verified_at.",
    )

    # --- D26-FIX-05 (D26-FORK-8(2) / H-XM-06): Unconditional pre-h_seg custody chain even when require_custody_chain=False ---
    pre_brk = bd24._mk_pre_theft_log_fixture("d26-f05-xm06", log_root_height=749000, h_seg=749200, h_c=749250, h_cp=749000)
    ch_xm = copy.deepcopy(pre_brk["chain"])
    cp1_xm_p = pre_brk["checkpoint"]["payload"]
    cp1_xm_sid = sl.checkpoint_state_id(cp1_xm_p)
    cp2_xm_tx = _h32("d26-f05-xm06-cp2")
    cp2_xm_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, cp1_xm_sid)]).hex(),
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": cp1_xm_p["genesis_seal_outpoint"],
        "issuer": {**cp1_xm_p["issuer"], "owner_policy": pre_brk["pol2"]},
        "log_id": pre_brk["log_id"],
        "network": "main",
        "next_log_policy": pre_brk["seal_pol"],
        "next_log_vout": 1,
        "prev_checkpoint_id": cp1_xm_sid,
        "prev_log_outpoint": {"txid": pre_brk["checkpoint_txid"], "vout": 1},
        "role": "notary",
        "seq": 2,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp2_xm_env = sl.sign_envelope(cp2_xm_p, [pre_brk["k_role"]["sk"]])
    ch_xm["txs"][pre_brk["checkpoint_txid"]]["outputs"]["1"]["spent_by_txid"] = cp2_xm_tx
    ch_xm["txs"][cp2_xm_tx] = {
        "confirmed_height": 749260,
        "inputs": [rm.make_policy_input(pre_brk["checkpoint_txid"], 1, pre_brk["seal_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_xm_env)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": _spk(pre_brk["seal_pol"]), "value_sat": 10000},
        },
    }
    bd22._populate_blocks(ch_xm)
    add(
        "d26-fix05-pre-hseg-log-explicit-optout-refuse",
        ["SL-LDGR-007", "SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_xm,
            "checkpoint": cp2_xm_env,
            "checkpoint_txid": cp2_xm_tx,
            "genesis_seal": pre_brk["genesis_seal"],
            "require_custody_chain": False,
        },
        "REFUSE",
        "NAME_WRITER_UNVERIFIED",
        "D26-FIX-05 (D26-FORK-8(2) / H-XM-06): Pre-h_seg 0x14 log (log_root_height=749000 < h_seg=749200 <= h_cp=749260) MUST enforce custody chain unconditionally even when require_custody_chain=false -> NAME_WRITER_UNVERIFIED.",
    )

    # --- D26-FIX-05 (H-S4-02): Pre-TEA zombie checkpoint spliced onto post-TEA spine MUST refuse ---
    ch_z2 = copy.deepcopy(log4["chain"])
    # Create a 2-epoch lineage: L0 (seq 1..2 terminal) -> L1 (seq 1..2, TEA at seq 1) and splice post-TEA L0 zombie at seq 4!
    k_z2_o = _kp("d26-z2-own")
    k_z2_r = _kp("d26-z2-role")
    k_z2_s = _kp("d26-z2-seal")
    pol_z2_o = {"kind": "key", "pk": k_z2_o["comp"]}
    pol_z2_s = {"kind": "key", "pk": k_z2_s["comp"]}
    z2_reg = {"txid": _h32("d26-z2-reg"), "vout": 0}
    z2_pin = {"name": "id/d26-z2", "owner_policy": pol_z2_o, "registration": z2_reg, "role_policy": {"m": 1, "pks": [k_z2_r["xonly"]]}}
    ch_z2["names"]["id/d26-z2"] = sv.make_name_history("id/d26-z2", z2_reg, pol_z2_o, {"link": {"cred": k_z2_r["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    z2_g0 = _h32("d26-z2-g0")
    z2_l0_t1, z2_l0_t2 = _h32("d26-z2-l0-1"), _h32("d26-z2-l0-2")
    z2_l1_t1, z2_z_tx, z2_l1_t3 = _h32("d26-z2-l1-1"), _h32("d26-z2-ztx"), _h32("d26-z2-l1-3")
    z2_g0_op = {"txid": z2_g0, "vout": 0}
    z2_l0 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/d26-z2", z2_reg, z2_g0_op)
    z2_l0_cp1 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": z2_g0_op, "issuer": z2_pin, "log_id": z2_l0, "network": "main",
        "next_log_policy": pol_z2_s, "next_log_vout": 1, "prev_log_outpoint": z2_g0_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [k_z2_r["sk"]])
    z2_l0_sid1 = sl.checkpoint_state_id(z2_l0_cp1["payload"])
    z2_l0_cp2 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, z2_l0_sid1)]).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": z2_g0_op, "handover_next_policy": pol_z2_s, "handover_next_vout": 1,
        "issuer": z2_pin, "log_id": z2_l0, "network": "main", "prev_checkpoint_id": z2_l0_sid1,
        "prev_log_outpoint": {"txid": z2_l0_t1, "vout": 1}, "role": "cred", "seq": 2, "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }, [k_z2_r["sk"]])
    z2_l1_gop = {"txid": z2_l0_t2, "vout": 1}
    z2_l1 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/d26-z2", z2_reg, z2_l1_gop, predecessor_log_id=z2_l0, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
    z2_l1_cp1 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": z2_l1_gop, "issuer": z2_pin, "log_id": z2_l1, "network": "main",
        "next_log_policy": pol_z2_s, "next_log_vout": 1, "predecessor_log_id": z2_l0,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": z2_l1_gop,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [k_z2_r["sk"]])
    z2_l1_sid1 = sl.checkpoint_state_id(z2_l1_cp1["payload"])
    z2_cred = sl.sign_envelope({
        "claims": {"degree": "zombie"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN,
        "issued_at": 1770000000, "issuer": z2_pin, "lifecycle": "log_tracked", "log_id": z2_l0,
        "network": "main", "not_before_height": 749000, "subject": {"key": _kp("d26-z2-subj")["xonly"], "mode": "key"},
        "type": "seallink-credential/1",
    }, [k_z2_r["sk"]])
    z2_leaf = sl.log_entry_digest(0x01, sl.content_addr(z2_cred))
    z2_br, z2_bps = sl.build_log_batch_root([z2_leaf])
    z2_zcp = sl.sign_envelope({
        "batch_count": 1, "batch_root": z2_br, "checkpoints_root": _h32("d26-z2-cr"),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": z2_g0_op, "issuer": z2_pin, "log_id": z2_l0, "network": "main",
        "next_log_policy": pol_z2_s, "next_log_vout": 1, "prev_checkpoint_id": z2_l1_sid1,
        "prev_log_outpoint": {"txid": z2_l1_t1, "vout": 1}, "role": "cred", "seq": 4, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, [k_z2_r["sk"]])
    z2_zsid = sl.checkpoint_state_id(z2_zcp["payload"])
    z2_l1_leaves = [sl.ckpt_leaf(1, z2_l1_sid1), sl.ckpt_leaf(2, z2_zsid)]
    z2_l1_cp3 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth(z2_l1_leaves).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": z2_l1_gop, "issuer": z2_pin, "log_id": z2_l1, "network": "main",
        "next_log_policy": pol_z2_s, "next_log_vout": 1, "predecessor_log_id": z2_l0,
        "prev_checkpoint_id": z2_zsid, "prev_log_outpoint": {"txid": z2_z_tx, "vout": 1},
        "role": "cred", "seq": 3, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [k_z2_r["sk"]])
    z2_spk = _spk(pol_z2_s)
    ch_z2["txs"][z2_g0] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": z2_spk, "spent_by_txid": z2_l0_t1, "value_sat": 10000}}}
    ch_z2["txs"][z2_l0_t1] = {"confirmed_height": 749901, "inputs": [rm.make_policy_input(z2_g0, 0, pol_z2_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(z2_l0_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": z2_spk, "spent_by_txid": z2_l0_t2, "value_sat": 10000}}}
    ch_z2["txs"][z2_l0_t2] = {"confirmed_height": 749902, "inputs": [rm.make_policy_input(z2_l0_t1, 1, pol_z2_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(z2_l0_cp2)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": z2_spk, "spent_by_txid": z2_l1_t1, "value_sat": 10000}}}
    ch_z2["txs"][z2_l1_t1] = {"confirmed_height": 749903, "inputs": [rm.make_policy_input(z2_l0_t2, 1, pol_z2_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(z2_l1_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": z2_spk, "spent_by_txid": z2_z_tx, "value_sat": 10000}}}
    ch_z2["txs"][z2_z_tx] = {"confirmed_height": 749908, "inputs": [rm.make_policy_input(z2_l1_t1, 1, pol_z2_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(z2_zcp)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": z2_spk, "spent_by_txid": z2_l1_t3, "value_sat": 10000}}}
    ch_z2["txs"][z2_l1_t3] = {"confirmed_height": 749910, "inputs": [rm.make_policy_input(z2_z_tx, 1, pol_z2_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(z2_l1_cp3)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": z2_spk, "value_sat": 10000}}}
    bd22._populate_blocks(ch_z2)
    z2_tea = {
        "checkpoint_state_id": z2_l1_sid1, "checkpoint_txid": z2_l1_t1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": z2_l1_gop, "issuer_name": "id/d26-z2",
        "issuer_registration": z2_reg, "log_id": z2_l1, "log_root_height": 749901, "next_log_policy": pol_z2_s,
        "next_log_vout": 1, "predecessor_log_id": z2_l0, "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": z2_l0, "seq": 1, "terminal": False,
    }
    add(
        "d26-fix05-pre-tea-zombie-splice-refuse",
        ["SL-CONT-012"],
        "credential",
        {
            "chain": ch_z2,
            "credential": z2_cred,
            "log_ctx": {
                "batch_proof": z2_bps[z2_leaf],
                "checkpoint": z2_zcp,
                "checkpoint_txid": z2_z_tx,
                "head_checkpoint": z2_l1_cp3,
                "head_checkpoint_txid": z2_l1_t3,
                "head_inclusion_proof": sl.rfc9162_inclusion_proof(z2_l1_leaves, 0),
                "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(z2_cred['payload'])}|*"),
            },
            "trusted_epoch_anchor": z2_tea,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-05 (H-S4-02 BLOCKER): Pre-TEA zombie checkpoint spliced onto post-TEA spine MUST refuse CHAIN_FRAME_INVALID.",
    )

    # --- D26-FIX-05 (H-S4-02): 3-epoch pre-TEA L0 -> L1 -> L2(TEA) non-root seq==1 valid ADMIT + trailing garbage REFUSE ---
    ch_pt3 = copy.deepcopy(log4["chain"])
    k_pt3_o, k_pt3_r, k_pt3_s = _kp("d26-pt3-own"), _kp("d26-pt3-role"), _kp("d26-pt3-seal")
    pol_pt3_o = {"kind": "key", "pk": k_pt3_o["comp"]}
    pol_pt3_s = {"kind": "key", "pk": k_pt3_s["comp"]}
    pt3_reg = {"txid": _h32("d26-pt3-reg"), "vout": 0}
    pt3_pin = {"name": "id/d26-pt3", "owner_policy": pol_pt3_o, "registration": pt3_reg, "role_policy": {"m": 1, "pks": [k_pt3_r["xonly"]]}}
    ch_pt3["names"]["id/d26-pt3"] = sv.make_name_history("id/d26-pt3", pt3_reg, pol_pt3_o, {"link": {"cred": k_pt3_r["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    pt3_g0 = _h32("d26-pt3-g0")
    pt3_l0_t1, pt3_l0_t2 = _h32("d26-pt3-l0-1"), _h32("d26-pt3-l0-2")
    pt3_l1_t1, pt3_l1_t2 = _h32("d26-pt3-l1-1"), _h32("d26-pt3-l1-2")
    pt3_l2_t1 = _h32("d26-pt3-l2-1")
    pt3_g0_op = {"txid": pt3_g0, "vout": 0}
    pt3_l0 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/d26-pt3", pt3_reg, pt3_g0_op)
    pt3_l0_cp1 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": pt3_g0_op, "issuer": pt3_pin, "log_id": pt3_l0, "network": "main",
        "next_log_policy": pol_pt3_s, "next_log_vout": 1, "prev_log_outpoint": pt3_g0_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [k_pt3_r["sk"]])
    pt3_l0_sid1 = sl.checkpoint_state_id(pt3_l0_cp1["payload"])
    pt3_l0_cp2 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, pt3_l0_sid1)]).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": pt3_g0_op, "handover_next_policy": pol_pt3_s, "handover_next_vout": 1,
        "issuer": pt3_pin, "log_id": pt3_l0, "network": "main", "prev_checkpoint_id": pt3_l0_sid1,
        "prev_log_outpoint": {"txid": pt3_l0_t1, "vout": 1}, "role": "cred", "seq": 2, "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }, [k_pt3_r["sk"]])
    pt3_l1_gop = {"txid": pt3_l0_t2, "vout": 1}
    pt3_l1 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/d26-pt3", pt3_reg, pt3_l1_gop, predecessor_log_id=pt3_l0, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
    pt3_cred = sl.sign_envelope({
        "claims": {"degree": "valid-pre-tea-seq1"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN,
        "issued_at": 1770000000, "issuer": pt3_pin, "lifecycle": "log_tracked", "log_id": pt3_l1,
        "network": "main", "not_before_height": 749000, "subject": {"key": _kp("d26-pt3-subj")["xonly"], "mode": "key"},
        "type": "seallink-credential/1",
    }, [k_pt3_r["sk"]])
    pt3_cid = sl.object_id(pt3_cred["payload"])
    pt3_dk = f"cred:{pt3_cid}|*"
    pt3_rein = sl.sign_envelope({
        "denial_key": pt3_dk, "genesis": GENESIS_MAIN, "issued_at": 1770000005,
        "issuer": pt3_pin, "log_id": pt3_l1, "network": "main", "prev_record_id": _h32("d26-pt3-prev-rev"),
        "reason_code": "reinstated", "role": "cred", "state_seq": 2, "type": "seallink-log-reinstatement/1",
    }, [k_pt3_r["sk"]])
    pt3_smt_map = {pt3_dk: sl.content_addr(pt3_rein)}
    pt3_dr_rein = sl.smt_root(pt3_smt_map)
    pt3_leaf_cred = sl.log_entry_digest(0x01, sl.content_addr(pt3_cred))
    pt3_br1, pt3_bps1 = sl.build_log_batch_root([pt3_leaf_cred])
    pt3_l1_cp1 = sl.sign_envelope({
        "batch_count": 1, "batch_root": pt3_br1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": pt3_l1_gop, "issuer": pt3_pin, "log_id": pt3_l1, "network": "main",
        "next_log_policy": pol_pt3_s, "next_log_vout": 1, "predecessor_log_id": pt3_l0,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": pt3_l1_gop,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [k_pt3_r["sk"]])
    pt3_l1_sid1 = sl.checkpoint_state_id(pt3_l1_cp1["payload"])
    pt3_leaf_rein = sl.log_entry_digest(0x03, sl.content_addr(pt3_rein))
    pt3_br2, pt3_bps2 = sl.build_log_batch_root([pt3_leaf_rein])
    pt3_l1_leaves = [sl.ckpt_leaf(1, pt3_l1_sid1)]
    pt3_l1_cp2 = sl.sign_envelope({
        "batch_count": 1, "batch_root": pt3_br2,
        "checkpoints_root": sl.rfc9162_mth(pt3_l1_leaves).hex(),
        "cumulative_entries_count": 2, "denials_root": pt3_dr_rein, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": pt3_l1_gop, "handover_next_policy": pol_pt3_s, "handover_next_vout": 1,
        "issuer": pt3_pin, "log_id": pt3_l1, "network": "main", "predecessor_log_id": pt3_l0,
        "prev_checkpoint_id": pt3_l1_sid1, "prev_log_outpoint": {"txid": pt3_l1_t1, "vout": 1},
        "role": "cred", "seq": 2, "terminal": True, "type": "seallink-log-checkpoint/1",
    }, [k_pt3_r["sk"]])
    pt3_l2_gop = {"txid": pt3_l1_t2, "vout": 1}
    pt3_l2 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/d26-pt3", pt3_reg, pt3_l2_gop, predecessor_log_id=pt3_l1, predecessor_terminal_denials_root=pt3_dr_rein)
    pt3_l2_cp1 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": pt3_dr_rein, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": pt3_l2_gop, "issuer": pt3_pin, "log_id": pt3_l2, "network": "main",
        "next_log_policy": pol_pt3_s, "next_log_vout": 1, "predecessor_log_id": pt3_l1,
        "predecessor_terminal_denials_root": pt3_dr_rein, "prev_log_outpoint": pt3_l2_gop,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [k_pt3_r["sk"]])
    pt3_l2_sid1 = sl.checkpoint_state_id(pt3_l2_cp1["payload"])
    pt3_spk = _spk(pol_pt3_s)
    ch_pt3["txs"][pt3_g0] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": pt3_spk, "spent_by_txid": pt3_l0_t1, "value_sat": 10000}}}
    ch_pt3["txs"][pt3_l0_t1] = {"confirmed_height": 749901, "inputs": [rm.make_policy_input(pt3_g0, 0, pol_pt3_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(pt3_l0_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": pt3_spk, "spent_by_txid": pt3_l0_t2, "value_sat": 10000}}}
    ch_pt3["txs"][pt3_l0_t2] = {"confirmed_height": 749902, "inputs": [rm.make_policy_input(pt3_l0_t1, 1, pol_pt3_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(pt3_l0_cp2)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": pt3_spk, "spent_by_txid": pt3_l1_t1, "value_sat": 10000}}}
    ch_pt3["txs"][pt3_l1_t1] = {"confirmed_height": 749903, "inputs": [rm.make_policy_input(pt3_l0_t2, 1, pol_pt3_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(pt3_l1_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": pt3_spk, "spent_by_txid": pt3_l1_t2, "value_sat": 10000}}}
    ch_pt3["txs"][pt3_l1_t2] = {"confirmed_height": 749904, "inputs": [rm.make_policy_input(pt3_l1_t1, 1, pol_pt3_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(pt3_l1_cp2)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": pt3_spk, "spent_by_txid": pt3_l2_t1, "value_sat": 10000}}}
    ch_pt3["txs"][pt3_l2_t1] = {"confirmed_height": 749905, "inputs": [rm.make_policy_input(pt3_l1_t2, 1, pol_pt3_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(pt3_l2_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": pt3_spk, "value_sat": 10000}}}
    bd22._populate_blocks(ch_pt3)
    pt3_tea = {
        "ancestor_log_ids": [pt3_l0, pt3_l1],
        "checkpoint_state_id": pt3_l2_sid1, "checkpoint_txid": pt3_l2_t1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": pt3_dr_rein, "genesis_seal_outpoint": pt3_l2_gop, "issuer_name": "id/d26-pt3",
        "issuer_registration": pt3_reg, "log_id": pt3_l2, "log_root_height": 749901, "next_log_policy": pol_pt3_s,
        "next_log_vout": 1, "predecessor_log_id": pt3_l1, "predecessor_terminal_denials_root": pt3_dr_rein,
        "root_log_id": pt3_l0, "seq": 1, "terminal": False,
    }
    pt3_sri_l1 = {
        "batch_proof": pt3_bps2[pt3_leaf_rein],
        "checkpoint": pt3_l1_cp2,
        "checkpoint_txid": pt3_l1_t2,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
    }
    pt3_log_ctx_ok = {
        "batch_proof": pt3_bps1[pt3_leaf_cred],
        "checkpoint": pt3_l1_cp1,
        "checkpoint_txid": pt3_l1_t1,
        "checkpoints_proof": sl.rfc9162_inclusion_proof(pt3_l1_leaves, 0),
        "head_checkpoint": pt3_l2_cp1,
        "head_checkpoint_txid": pt3_l2_t1,
        "predecessor_chain": [{"checkpoint": pt3_l1_cp2, "checkpoint_txid": pt3_l1_t2}],
        "smt_proof": sl.smt_prove(pt3_smt_map, pt3_dk),
        "state_record": pt3_rein,
        "state_record_inclusion": pt3_sri_l1,
    }
    add(
        "d26-fix05-pre-tea-nonroot-seq1-valid-admit",
        ["SL-CONT-012"],
        "credential",
        {
            "chain": copy.deepcopy(ch_pt3),
            "credential": pt3_cred,
            "log_ctx": copy.deepcopy(pt3_log_ctx_ok),
            "trusted_epoch_anchor": copy.deepcopy(pt3_tea),
        },
        "ADMIT",
        None,
        "D26-FIX-05 (H-S4-02): Valid 1-hop pre-TEA non-root credential at seq==1 (L0->L1->L2(TEA), predecessor_chain=[L1_term]) MUST ADMIT by deriving hop_pred_dr from cp.predecessor_terminal_denials_root.",
    )
    add(
        "d26-fix05-pre-tea-cp-and-sri-trailing-garbage-refuse",
        ["SL-CONT-012"],
        "credential",
        {
            "chain": copy.deepcopy(ch_pt3),
            "credential": pt3_cred,
            "log_ctx": {
                **copy.deepcopy(pt3_log_ctx_ok),
                "predecessor_chain": [
                    {"checkpoint": pt3_l1_cp2, "checkpoint_txid": pt3_l1_t2},
                    {"checkpoint": pt3_l0_cp2, "checkpoint_txid": pt3_l0_t2},
                ],
            },
            "trusted_epoch_anchor": copy.deepcopy(pt3_tea),
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-05 (H-S4-02): Pre-TEA credential & state_record_inclusion both in L1 with unconsumed trailing entry [L1_term, L0_term] MUST refuse CHAIN_FRAME_INVALID (zero trailing entries).",
    )

    # --- D26-FIX-06 (F-13): Structured Mode 4b convicts root L_0 seq>=1 -> seq==1 reset ---
    ch_f13 = copy.deepcopy(log4["chain"])
    f13_rst_tx = _h32("d26-f13-rst")
    f13_rst_p = {
        **copy.deepcopy(log4["cps"][0]["payload"]),
        "prev_log_outpoint": {"txid": log4["cp_txs"][0], "vout": 1},
    }
    f13_rst_env = sl.sign_envelope(f13_rst_p, [log4["iss_role"]["sk"]])
    ch_f13["txs"][log4["cp_txs"][0]]["outputs"]["1"]["spent_by_txid"] = f13_rst_tx
    ch_f13["txs"][f13_rst_tx] = {
        "confirmed_height": log4["cp_hs"][1],
        "inputs": [rm.make_policy_input(log4["cp_txs"][0], 1, log4["seal_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(f13_rst_env)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": _spk(log4["seal_pol"]), "value_sat": 10000},
        },
    }
    ch_f13["txs"].pop(log4["cp_txs"][1], None)
    ch_f13["txs"].pop(log4["cp_txs"][2], None)
    ch_f13["txs"].pop(log4["cp_txs"][3], None)
    bd22._populate_blocks(ch_f13)
    add(
        "d26-fix06-mode4b-structured-root-reset-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_f13,
            "fraud": {
                "cp_next": f13_rst_env,
                "cp_next_txid": f13_rst_tx,
                "cp_prev": log4["cps"][0],
                "cp_prev_txid": log4["cp_txs"][0],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": log4["gen_op"],
                "log_id": log4["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d26-f13-j")},
        },
        "ADMIT",
        None,
        "D26-FIX-06 (F-13): Structured Mode 4b verify_log_fraud MUST convict root L_0 seq==1 -> seq==1 resets identically to raw cp_next_raw_hex -> LOG_COMPROMISED.",
    )

    # --- D26-FIX-06 (H-S4-11): Empty-batch genesis denials_root tampering & batch_count Merkle undercounting ---
    ch_eb = copy.deepcopy(log4["chain"])
    eb_cp1_p = {**copy.deepcopy(log4["cps"][0]["payload"]), "denials_root": _h32("d26-eb-garbage-dr")}
    eb_cp1_env = sl.sign_envelope(eb_cp1_p, [log4["iss_role"]["sk"]])
    ch_eb["txs"][log4["cp_txs"][0]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(eb_cp1_env)).hex()
    ch_eb["txs"][log4["cp_txs"][0]]["outputs"]["1"].pop("spent_by_txid", None)
    for _drop_tx in log4["cp_txs"][1:]:
        ch_eb["txs"].pop(_drop_tx, None)
    add(
        "d26-fix06-empty-batch-genesis-denials-root-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": copy.deepcopy(ch_eb), "checkpoint": eb_cp1_env, "checkpoint_txid": log4["cp_txs"][0]},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-06 (H-S4-11): Root genesis seq==1 with batch_count==0 and denials_root != SMT_EMPTY_ROOT MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d26-fix06-empty-batch-genesis-mode4-fraud-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": copy.deepcopy(ch_eb),
            "fraud": {
                "cp_next": eb_cp1_env,
                "cp_next_txid": log4["cp_txs"][0],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": log4["gen_op"],
                "log_id": log4["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d26-eb-m4-j")},
        },
        "ADMIT",
        None,
        "D26-FIX-06 (H-S4-11): Mode 4 genesis MUST convict batch_count==0 root genesis with denials_root != SMT_EMPTY_ROOT -> LOG_COMPROMISED.",
    )

    ch_uc = copy.deepcopy(log4["chain"])
    uc_acts = []
    uc_leaves = []
    for _ui in range(4):
        _na = sl.sign_envelope({
            "act_kind": "fact-attestation",
            "attested_at": 1770000000,
            "details": {"fact_schema": "seallink/test", "fact_sha256": _h32(f"d26-uc-{_ui}"), "kind": "fact-attestation"},
            "genesis": GENESIS_MAIN,
            "lifecycle": "log_tracked",
            "log_id": log4["log_id"],
            "network": "main",
            "notary": log4["iss_role_pin"],
            "target_sha256": _h32(f"d26-uc-{_ui}"),
            "tip_hash": ch_uc["tip_hash"],
            "tip_height": 749890,
            "type": "seallink-notary/1",
        }, [log4["iss_role"]["sk"]])
        uc_acts.append(_na)
        uc_leaves.append(sl.log_entry_digest(0x01, sl.content_addr(_na)))
    uc_br, uc_bps = sl.build_log_batch_root(uc_leaves)
    uc_cp1_env = sl.sign_envelope({
        **copy.deepcopy(log4["cps"][0]["payload"]),
        "batch_count": 1,
        "batch_root": uc_br,
        "cumulative_entries_count": 1,
    }, [log4["iss_role"]["sk"]])
    ch_uc["txs"][log4["cp_txs"][0]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(uc_cp1_env)).hex()
    ch_uc["txs"][log4["cp_txs"][0]]["outputs"]["1"].pop("spent_by_txid", None)
    for _drop_tx in log4["cp_txs"][1:]:
        ch_uc["txs"].pop(_drop_tx, None)
    add(
        "d26-fix06-batch-count-undercount-merkle-refuse",
        ["SL-LDGR-014", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_uc,
            "log_ctx": {
                "batch_proof": uc_bps[uc_leaves[0]],
                "checkpoint": uc_cp1_env,
                "checkpoint_txid": log4["cp_txs"][0],
                "smt_proof": sl.smt_prove({}, f"act:{sl.object_id(uc_acts[0]['payload'])}|*"),
            },
            "notary": uc_acts[0],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-06 (H-S4-11): 4-leaf depth-2 batch_proof under declared batch_count==1 MUST refuse CHAIN_FRAME_INVALID via verify_merkle_proof batch_count bounds.",
    )

    # --- D26-FIX-07 (H-S4-13 / F-16): Superfluous reorg_prev_* on cold start & superfluous head_consistency_proof on idempotent seq == max_seq ---
    add(
        "d26-fix07-superfluous-reorg-prev-cold-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": copy.deepcopy(log4["chain"]),
            "checkpoint": log4["cps"][3],
            "checkpoint_txid": log4["cp_txs"][3],
            "reorg_prev_checkpoint": log4["cps"][1],
            "reorg_prev_checkpoint_txid": log4["cp_txs"][1],
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-07 (H-S4-13 / F-16): Superfluous reorg_prev_* args on cold start MUST refuse CHAIN_FRAME_INVALID.",
    )
    j_idemp = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [{"kind": "log-head", "body": copy.deepcopy(log4["lh_cp2"])}],
        "journal_id": _h32("d26-f16-idemp-j"),
    }
    ch_idemp = copy.deepcopy(log4["chain"])
    ch_idemp["txs"][log4["cp_txs"][1]]["outputs"]["1"].pop("spent_by_txid", None)
    ch_idemp["txs"].pop(log4["cp_txs"][2], None)
    ch_idemp["txs"].pop(log4["cp_txs"][3], None)
    add(
        "d26-fix07-superfluous-consistency-idempotent-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_idemp,
            "checkpoint": log4["cps"][1],
            "checkpoint_txid": log4["cp_txs"][1],
            "head_consistency_proof": {"first": 1, "hashes": [], "second": 1},
            "journal": j_idemp,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-07 (F-16): Superfluous head_consistency_proof on idempotent cp.seq == prev_head.max_seq MUST refuse CHAIN_FRAME_INVALID.",
    )

    # --- D26-FIX-07 (H-S4-10): Orphaned persisted predecessor in warm journal MUST refuse CHAIN_FRAME_INVALID ---
    ho_l0_t = bd22._mk_4cp_log("d26-f07-orph", "notary", None, handover_cp4=True)
    ho_l1_gop = {"txid": ho_l0_t["cp_txs"][3], "vout": 1}
    ho_l1_lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", ho_l0_t["iss_name"], ho_l0_t["iss_reg"], ho_l1_gop, predecessor_log_id=ho_l0_t["log_id"], predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
    ho_l1_cp1 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": ho_l1_gop, "issuer": ho_l0_t["iss_role_pin"], "log_id": ho_l1_lid,
        "network": "main", "next_log_policy": ho_l0_t["seal_pol"], "next_log_vout": 1,
        "predecessor_log_id": ho_l0_t["log_id"], "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "prev_log_outpoint": ho_l1_gop, "role": "notary", "seq": 1, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, [ho_l0_t["iss_role"]["sk"]])
    ho_l1_tx = _h32("d26-f07-orph-l1-tx")
    ch_ho_o = copy.deepcopy(ho_l0_t["chain"])
    ch_ho_o["txs"][ho_l0_t["cp_txs"][3]]["outputs"]["1"]["spent_by_txid"] = ho_l1_tx
    ch_ho_o["txs"][ho_l1_tx] = {
        "confirmed_height": 749940,
        "inputs": [rm.make_policy_input(ho_l0_t["cp_txs"][3], 1, ho_l0_t["seal_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(ho_l1_cp1)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": _spk(ho_l0_t["seal_pol"]), "value_sat": 10000},
        },
    }
    bd22._populate_blocks(ch_ho_o)
    j_orph_pred = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [{
            "kind": "log-head",
            "body": {
                "block_hash": _h32("d26-orphaned-l0-blk"),
                "checkpoint_id": sl.content_addr(ho_l0_t["cps"][3]),
                "checkpoint_object_id": sl.object_id(ho_l0_t["cps"][3]["payload"]),
                "checkpoint_state_id": ho_l0_t["sids"][3],
                "checkpoint_txid": ho_l0_t["cp_txs"][3],
                "checkpoints_peaks": [],
                "checkpoints_root": ho_l0_t["cps"][3]["payload"]["checkpoints_root"],
                "confirmed_height": ho_l0_t["cp_hs"][3],
                "cumulative_entries_count": 0,
                "denials_root": sl.SMT_EMPTY_ROOT,
                "handover_next_outpoint": ho_l1_gop,
                "handover_next_policy": ho_l0_t["seal_pol"],
                "issuer_name": ho_l0_t["iss_name"],
                "issuer_registration": ho_l0_t["iss_reg"],
                "log_id": ho_l0_t["log_id"],
                "log_root_height": ho_l0_t["cp_hs"][0],
                "max_seq": 4,
                "role": "notary",
                "root_log_id": ho_l0_t["log_id"],
                "terminal": True,
            },
        }],
        "journal_id": _h32("d26-f07-orph-j"),
    }
    add(
        "d26-fix07-orphaned-pred-warm-handover-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_ho_o,
            "checkpoint": ho_l1_cp1,
            "checkpoint_txid": ho_l1_tx,
            "journal": j_orph_pred,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-07 (H-S4-10): Warm handover shortcut referencing an orphaned journal.log_heads[L0] (block_hash not on active chain) MUST refuse CHAIN_FRAME_INVALID.",
    )

    # --- D26-FIX-07 (H-S4-15): Duplicate claim_id in NotaryAct & handover gossip malware veto in standard mode ---
    art_id_15 = {"digest": _h32("d26-f15-art"), "scheme": "sha256"}
    art_tid_15 = sl.artifact_target_id(art_id_15)
    dup_claim_na = sl.sign_envelope({
        "act_kind": "artifact-notarization",
        "attested_at": 1770000000,
        "details": {
            "artifact_identity": art_id_15,
            "claims": [
                {"claim_id": "seallink/malware-free", "verdict": "pass"},
                {"claim_id": "seallink/malware-free", "verdict": "fail"},
            ],
            "kind": "artifact-notarization",
        },
        "genesis": GENESIS_MAIN,
        "lifecycle": "eternal",
        "network": "main",
        "notary": log4["iss_role_pin"],
        "target_sha256": art_tid_15,
        "tip_hash": log4["chain"]["tip_hash"],
        "tip_height": 749890,
        "type": "seallink-notary/1",
    }, [log4["iss_role"]["sk"]])
    add(
        "d26-fix07-duplicate-notary-claim-id-refuse",
        ["SL-CONT-011"],
        "notary_act",
        {"anchor_txid": _h32("d26-dup-atx"), "chain": copy.deepcopy(log4["chain"]), "notary": dup_claim_na},
        "REFUSE",
        "WIRE_MEMBER",
        "D26-FIX-07 (H-S4-15): Duplicate claim_id entries in NotaryAct.details.claims[] MUST refuse WIRE_MEMBER at Step 8.",
    )

    ok_na_15 = sl.sign_envelope({
        "act_kind": "artifact-notarization",
        "attested_at": 1770000000,
        "details": {
            "artifact_identity": art_id_15,
            "claims": [{"claim_id": "seallink/malware-free", "verdict": "pass"}],
            "kind": "artifact-notarization",
        },
        "genesis": GENESIS_MAIN,
        "lifecycle": "log_tracked",
        "log_id": log4["log_id"],
        "network": "main",
        "notary": log4["iss_role_pin"],
        "target_sha256": art_tid_15,
        "tip_hash": log4["chain"]["tip_hash"],
        "tip_height": 749890,
        "type": "seallink-notary/1",
    }, [log4["iss_role"]["sk"]])
    log_g15 = bd22._mk_4cp_log("d26-f15-tkt", "notary", None)
    ok_na_15 = sl.sign_envelope({
        **ok_na_15["payload"],
        "log_id": log_g15["log_id"],
        "notary": log_g15["iss_role_pin"],
        "tip_hash": log_g15["chain"]["tip_hash"],
    }, [log_g15["iss_role"]["sk"]])
    g15_leaf = sl.log_entry_digest(0x01, sl.content_addr(ok_na_15))
    g15_br, g15_bps = sl.build_log_batch_root([g15_leaf])
    g15_cp1 = sl.sign_envelope({
        **copy.deepcopy(log_g15["cps"][0]["payload"]),
        "batch_count": 1,
        "batch_root": g15_br,
        "cumulative_entries_count": 1,
    }, [log_g15["iss_role"]["sk"]])
    ch_g15 = copy.deepcopy(log_g15["chain"])
    ch_g15["txs"][log_g15["cp_txs"][0]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(g15_cp1)).hex()
    ch_g15["txs"][log_g15["cp_txs"][0]]["outputs"]["1"].pop("spent_by_txid", None)
    for _drop_tx in log_g15["cp_txs"][1:]:
        ch_g15["txs"].pop(_drop_tx, None)
    g15_aid = sl.object_id(ok_na_15["payload"])
    tkt_g15 = {
        "artifact_identity": art_id_15,
        "genesis": GENESIS_MAIN,
        "network": "main",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove({}, f"act:{g15_aid}|*"),
            "batch_proof": g15_bps[g15_leaf],
            "checkpoint": g15_cp1,
            "checkpoint_txid": log_g15["cp_txs"][0],
            "notary_act": ok_na_15,
            "target_smt_proof": sl.smt_prove({}, f"target:{art_tid_15}|*"),
        }],
        "target_sha256": art_tid_15,
        "type": "seallink-ticket/1",
    }
    pol_g15 = {
        "allow_reinstatement": True,
        "mode": "standard",
        "quorum_m": 1,
        "required_claims": ["seallink/malware-free"],
        "trusted_notaries": [{
            "log_id": log_g15["log_id"],
            "notary_pin": {"name": log_g15["iss_name"], "registration": log_g15["iss_reg"]},
        }],
    }
    gossip_new_l1 = sl.sign_envelope({
        "denial_key": f"target:{art_tid_15}|*",
        "genesis": GENESIS_MAIN,
        "issued_at": 1770000010,
        "issuer": log_g15["iss_role_pin"],
        "log_id": _h32("d26-f15-maturing-l1-new"),
        "network": "main",
        "reason_code": "compromised",
        "role": "notary",
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }, [log_g15["iss_role"]["sk"]])
    add(
        "d26-fix07-gossip-handover-malware-veto-refuse",
        ["SL-ARTF-003", "SL-ARTF-004"],
        "artifact_ticket",
        {
            "chain": copy.deepcopy(ch_g15),
            "policy": copy.deepcopy(pol_g15),
            "provisional_revocations": [gossip_new_l1],
            "ticket": copy.deepcopy(tkt_g15),
        },
        "REFUSE",
        "ARTIFACT_POLICY_DENIED",
        "D26-FIX-07 (H-S4-15): Verified trusted notary provisional gossip malware veto on a mempool/maturing handover successor L1_new MUST refuse ARTIFACT_POLICY_DENIED in standard mode.",
        module="artifact-notarization",
    )

    # --- D26-FIX-07 (H-S4-15): Embedded log_tracked NotaryAct with duplicate claim_id inside seallink-ticket/1 MUST refuse WIRE_MEMBER ---
    dup_tkt_na = sl.sign_envelope({
        **ok_na_15["payload"],
        "details": {
            "artifact_identity": art_id_15,
            "claims": [
                {"claim_id": "seallink/malware-free", "verdict": "pass"},
                {"claim_id": "seallink/malware-free", "verdict": "inconclusive"},
            ],
            "kind": "artifact-notarization",
        },
    }, [log_g15["iss_role"]["sk"]])
    dup_tkt_leaf = sl.log_entry_digest(0x01, sl.content_addr(dup_tkt_na))
    dup_tkt_br, dup_tkt_bps = sl.build_log_batch_root([dup_tkt_leaf])
    dup_tkt_cp1 = sl.sign_envelope({
        **copy.deepcopy(log_g15["cps"][0]["payload"]),
        "batch_count": 1,
        "batch_root": dup_tkt_br,
        "cumulative_entries_count": 1,
    }, [log_g15["iss_role"]["sk"]])
    ch_g15_dup = copy.deepcopy(ch_g15)
    ch_g15_dup["txs"][log_g15["cp_txs"][0]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(dup_tkt_cp1)).hex()
    dup_tkt_aid = sl.object_id(dup_tkt_na["payload"])
    tkt_g15_dup = {
        "artifact_identity": art_id_15,
        "genesis": GENESIS_MAIN,
        "network": "main",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove({}, f"act:{dup_tkt_aid}|*"),
            "batch_proof": dup_tkt_bps[dup_tkt_leaf],
            "checkpoint": dup_tkt_cp1,
            "checkpoint_txid": log_g15["cp_txs"][0],
            "notary_act": dup_tkt_na,
            "target_smt_proof": sl.smt_prove({}, f"target:{art_tid_15}|*"),
        }],
        "target_sha256": art_tid_15,
        "type": "seallink-ticket/1",
    }
    add(
        "d26-fix07-ticket-embedded-dup-claim-id-refuse",
        ["SL-ARTF-003", "SL-CONT-011"],
        "artifact_ticket",
        {"chain": ch_g15_dup, "policy": copy.deepcopy(pol_g15), "ticket": tkt_g15_dup},
        "REFUSE",
        "WIRE_MEMBER",
        "D26-FIX-07 (H-S4-15): Embedded log_tracked NotaryAct inside seallink-ticket/1 with duplicate claim_id (pass+inconclusive) MUST refuse WIRE_MEMBER at Step 8.",
        module="artifact-notarization",
    )

    # --- D26-FIX-08 (H-S4-07): GatekeeperPolicy trusted_epoch_anchor without log_id MUST refuse WIRE_MEMBER ---
    tea_g15 = {
        "checkpoint_state_id": sl.checkpoint_state_id(g15_cp1["payload"]),
        "checkpoint_txid": log_g15["cp_txs"][0],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": log_g15["gen_op"],
        "issuer_name": log_g15["iss_name"],
        "issuer_registration": log_g15["iss_reg"],
        "log_id": log_g15["log_id"],
        "log_root_height": log_g15["cp_hs"][0],
        "next_log_policy": log_g15["seal_pol"],
        "next_log_vout": 1,
        "root_log_id": log_g15["log_id"],
        "seq": 1,
        "terminal": False,
    }
    pol_no_lid = {
        **copy.deepcopy(pol_g15),
        "trusted_notaries": [{
            "notary_pin": {"name": log_g15["iss_name"], "registration": log_g15["iss_reg"]},
            "trusted_epoch_anchor": tea_g15,
        }],
    }
    add(
        "d26-fix08-gatekeeper-tea-missing-log-id-refuse",
        ["SL-ARTF-003"],
        "artifact_ticket",
        {"chain": copy.deepcopy(ch_g15), "policy": pol_no_lid, "ticket": copy.deepcopy(tkt_g15)},
        "REFUSE",
        "WIRE_MEMBER",
        "D26-FIX-08 (H-S4-07): GatekeeperPolicy trusted_notaries[] entry setting trusted_epoch_anchor without log_id MUST refuse WIRE_MEMBER.",
        module="artifact-notarization",
    )

    # --- D26-FIX-08 (H-S4-09): Cross-issuer checkpoint mismatch MUST refuse CHAIN_FRAME_INVALID with ZERO journal writes ---
    k_vic_o, k_vic_c = _kp("d26-f09-vic-o"), _kp("d26-f09-vic-c")
    vic_reg = {"txid": _h32("d26-f09-vic-reg"), "vout": 0}
    vic_pol = {"kind": "key", "pk": k_vic_o["comp"]}
    vic_pin = {"name": "id/d26-f09-vic", "owner_policy": vic_pol, "registration": vic_reg, "role_policy": {"m": 1, "pks": [k_vic_c["xonly"]]}}
    ch_f09 = copy.deepcopy(ch_g15)
    ch_f09["names"]["id/d26-f09-vic"] = sv.make_name_history("id/d26-f09-vic", vic_reg, vic_pol, {"link": {"notary": k_vic_c["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    vic_na = sl.sign_envelope({
        **ok_na_15["payload"],
        "notary": vic_pin,
    }, [k_vic_c["sk"]])
    add(
        "d26-fix08-cross-issuer-cp-zero-journal-write-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {
            "chain": ch_f09,
            "expect_zero_writes": True,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d26-f09-j")},
            "log_ctx": {
                "batch_proof": g15_bps[g15_leaf],
                "checkpoint": g15_cp1,
                "checkpoint_txid": log_g15["cp_txs"][0],
                "smt_proof": sl.smt_prove({}, f"act:{sl.object_id(vic_na['payload'])}|*"),
            },
            "notary": vic_na,
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-08 (H-S4-09): Cross-issuer checkpoint mismatch MUST refuse CHAIN_FRAME_INVALID BEFORE verify_log_checkpoint with ZERO journal writes.",
    )

    # --- D26-FIX-08 (H-S4-12): Mode 2 smt_proof.state=='absent' with rec_b_raw_hex MUST refuse WIRE_MEMBER ---
    m2_rev = sl.sign_envelope({
        "denial_key": f"act:{g15_aid}|*",
        "genesis": GENESIS_MAIN,
        "issued_at": 1770000005,
        "issuer": log_g15["iss_role_pin"],
        "log_id": log_g15["log_id"],
        "network": "main",
        "reason_code": "revoked",
        "role": "notary",
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }, [log_g15["iss_role"]["sk"]])
    add(
        "d26-fix08-mode2-absent-with-rec-b-refuse",
        ["SL-CONT-012", "SL-WIRE-005"],
        "log_fraud",
        {
            "chain": copy.deepcopy(ch_g15),
            "expect_zero_closures": True,
            "fraud": {
                "batch_proof": g15_bps[g15_leaf],
                "cp_a": g15_cp1,
                "cp_a_txid": log_g15["cp_txs"][0],
                "cp_b": g15_cp1,
                "cp_b_txid": log_g15["cp_txs"][0],
                "fraud_mode": "revocation_omission",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": log_g15["gen_op"],
                "log_id": log_g15["log_id"],
                "network": "main",
                "rec_b_raw_hex": "deadbeef",
                "revocation": m2_rev,
                "role": "notary",
                "smt_proof": sl.smt_prove({}, f"act:{g15_aid}|*"),
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d26-f12-j")},
        },
        "REFUSE",
        "WIRE_MEMBER",
        "D26-FIX-08 (H-S4-12 / log.schema.json): Mode 2 revocation_omission with smt_proof.state=='absent' carrying rec_b_raw_hex MUST refuse WIRE_MEMBER at Step 8.",
    )


def _add_wave3_origin_chain_spv_cases(add: Callable[..., None]) -> None:
    """Wave 3 (D26-FIX-09..12): Origin Automaton, Ward Emancipation (D26-FORK-1/5), Namecoin Consensus & Tier-2 SPV."""
    def _spk(pol: dict[str, Any]) -> str:
        return sl.compile_script_policy(pol)[0].hex()

    # =========================================================================
    # 1. D26-FIX-09: D26-FORK-1 (H-S3-01 / C2-03), F-01, H-S3-03, F-02
    # =========================================================================
    of_f1 = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_f1["origin_bundle"], of_f1["chain"])
    # Open majority so we can test post-majority Path-2 (0x0c) & Path-1 emancipation under D26-FORK-1
    orig_p_f1 = copy.deepcopy(of_f1["origin_bundle"]["origin"]["payload"])
    maj_salt_f1 = _h32("d26-f1-maj-salt")
    maj_u_f1 = int(of_f1["chain"]["tip_median_time_past"]) - 200
    orig_p_f1["claims"]["majority_commitment"] = sl.clause_commit(maj_salt_f1, {"majority_unix": maj_u_f1})
    orig_e_f1 = sl.sign_envelope(orig_p_f1, [of_f1["_keys"]["reg_cred"]["sk"]])
    oid_f1 = sl.object_id(orig_p_f1)
    of_f1["origin_bundle"]["origin"] = orig_e_f1
    of_f1["origin_bundle"]["majority_salt_hex"] = maj_salt_f1
    of_f1["origin_bundle"]["opened_majority_unix"] = maj_u_f1
    of_f1["origin_bundle"]["name_binding"]["origin_id"] = oid_f1
    of_f1["origin_bundle"]["guardian_records"] = []
    of_f1["origin_bundle"]["guardian_assents"] = []
    of_f1["origin_bundle"].pop("guardian_assent_anchors", None)
    of_f1["chain"]["txs"][of_f1["origin_bundle"]["origin_anchor_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(orig_e_f1)).hex()
    of_f1["chain"]["txs"][of_f1["origin_bundle"]["name_binding_txid"]]["opreturn_hex"] = rm.encode_0c(of_f1["origin_bundle"]["name_binding"]).hex()
    rm.sync_ward_origin_link(of_f1, oid_f1)

    k_em_f1 = _kp("d26-f1-em-adult")
    pol_em_f1 = {"kind": "key", "pk": k_em_f1["comp"]}
    spk_em_f1 = _spk(pol_em_f1)
    rec_reg_f1 = {"txid": _h32("d26-f1-rec-reg"), "vout": 0}
    rec_pol_f1 = orig_p_f1["name_recovery"]["recovery_seal"]["script_policy"]
    rec_obj_f1 = {
        "binding_mode": "recovery",
        "genesis": GENESIS_MAIN,
        "name": "id/leo-adult-d26",
        "network": "main",
        "next_recovery_policy": rec_pol_f1,
        "next_recovery_vout": 1,
        "origin_id": oid_f1,
        "owner_policy": pol_em_f1,
        "registration": rec_reg_f1,
        "seq": 2,
        "supersedes_binding_id": sl.object_id(of_f1["origin_bundle"]["name_binding"]),
        "type": "seallink-name-binding/1",
    }
    rec_tx_f1 = _h32("d26-f1-rec-0c")
    ch_f1_p2 = copy.deepcopy(of_f1["chain"])
    rseal_tx_f1 = orig_p_f1["name_recovery"]["recovery_seal"]["txid"]
    ch_f1_p2["txs"][rseal_tx_f1]["outputs"]["0"]["spent_by_txid"] = rec_tx_f1
    ch_f1_p2["txs"][rec_tx_f1] = {
        "confirmed_height": 749900,
        "inputs": [rm.make_policy_input(rseal_tx_f1, 0, rec_pol_f1)],
        "opreturn_hex": rm.encode_0c(rec_obj_f1).hex(),
        "outputs": {
            "0": {"script_pubkey_hex": rm.encode_0c(rec_obj_f1).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": _spk(rec_pol_f1), "value_sat": 1000},
        },
    }
    # Maturity height 749900 + 144 = 750044 <= 750100; give block_times[750044] >= maj_u_f1
    ch_f1_p2["names"]["id/leo-adult-d26"] = sv.make_name_history(
        "id/leo-adult-d26", rec_reg_f1, pol_em_f1, {"link": {"origin": oid_f1}},
        first_height=749850, update_height=750050, firstupdate_self_funded=True,
    )
    ob_f1_p2 = {**copy.deepcopy(of_f1["origin_bundle"]), "recovery_bindings": [rec_obj_f1]}

    def _with_b1_pretrigger_upd(base_ch: dict[str, Any], spk_hex_u: str, pol_u: dict[str, Any], tag: str) -> dict[str, Any]:
        c2 = copy.deepcopy(base_ch)
        u_b1 = c2["names"]["id/child-leo"]["updates"]
        prev_u = u_b1[-1]
        u_b1.append({
            "confirmed_height": 749500,
            "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(spk_hex_u), name=b"id/child-leo", value=b"{}").hex(),
            "owner_policy": pol_u,
            "prev_input": {"sighash_bytes": [1], "txid": prev_u["txid"], "vout": 0, "witness_policy": prev_u["owner_policy"]},
            "txid": _h32(f"d26-f1-pre-{tag}"),
            "vout": 0,
        })
        return c2

    # 1a. D26-FORK-1: Path-2 with disjoint unspent pre-trigger P2WPKH -> ADMIT_AUTONOMOUS
    spk_disj_wpkh = "0014" + "88" * 20
    add(
        "d26-fix09-fork1-p2wpkh-disjoint-admit",
        ["SL-ORIG-011"],
        "origin_status",
        {
            "chain": _with_b1_pretrigger_upd(ch_f1_p2, spk_disj_wpkh, {"kind": "unknown_unspent_spk", "spk_hex": spk_disj_wpkh}, "wpkh-disj"),
            "origin_bundle": copy.deepcopy(ob_f1_p2),
            "trusted_origin_issuer_pins": of_f1["trusted_origin_issuer_pins"],
        },
        "ADMIT_AUTONOMOUS",
        None,
        "D26-FORK-1 (H-S3-01): Unspent pre-trigger P2WPKH provably disjoint from emancipated owner_policy via HASH160(02/03||x) != h20 ADMITS.",
    )
    # 1b. D26-FORK-1: Pre-trigger unspent P2WPKH colliding with emancipated key -> GUARDIAN_TRANSFER_PENDING
    add(
        "d26-fix09-fork1-p2wpkh-collision-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {
            "chain": _with_b1_pretrigger_upd(ch_f1_p2, spk_em_f1, {"kind": "unknown_unspent_spk", "spk_hex": spk_em_f1}, "wpkh-coll"),
            "origin_bundle": copy.deepcopy(ob_f1_p2),
            "trusted_origin_issuer_pins": of_f1["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "GUARDIAN_TRANSFER_PENDING",
        "D26-FORK-1 (H-S3-01 / C2-03): Unspent pre-trigger P2WPKH colliding with emancipated key HASH160 MUST refuse GUARDIAN_TRANSFER_PENDING.",
    )
    # 1c. D26-FORK-1 (C2-03): Pre-trigger legacy P2PKH (unsupported_script) hiding emancipated key -> GUARDIAN_TRANSFER_PENDING
    p2pkh_em_f1 = "76a914" + sl.hash160(bytes.fromhex(k_em_f1["comp"])).hex() + "88ac"
    add(
        "d26-fix09-fork1-p2pkh-collision-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {
            "chain": _with_b1_pretrigger_upd(ch_f1_p2, p2pkh_em_f1, {"kind": "unsupported_script"}, "p2pkh-coll"),
            "origin_bundle": copy.deepcopy(ob_f1_p2),
            "trusted_origin_issuer_pins": of_f1["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "GUARDIAN_TRANSFER_PENDING",
        "D26-FORK-1 (C2-03): Pre-trigger legacy P2PKH (unsupported_script) hiding emancipated key HASH160 MUST refuse GUARDIAN_TRANSFER_PENDING.",
    )
    # 1d. D26-FORK-1: Path-2 (0x0c) with pre-trigger unspent burn P2WSH on superseded B_1 -> ADMIT_AUTONOMOUS (immune to guardian burn DoS!)
    spk_burn_wsh = "0020" + "77" * 32
    add(
        "d26-fix09-fork1-path2-p2wsh-exempt-admit",
        ["SL-ORIG-011"],
        "origin_status",
        {
            "chain": _with_b1_pretrigger_upd(ch_f1_p2, spk_burn_wsh, {"kind": "unknown_unspent_spk", "spk_hex": spk_burn_wsh}, "wsh-p2"),
            "origin_bundle": copy.deepcopy(ob_f1_p2),
            "trusted_origin_issuer_pins": of_f1["trusted_origin_issuer_pins"],
        },
        "ADMIT_AUTONOMOUS",
        None,
        "D26-FORK-1 (H-S3-01): Path-2 governed 0x0c recovery is exempt from failing closed on unspent pre-trigger burn P2WSH on superseded B_1 -> ADMIT_AUTONOMOUS.",
    )
    # 1e. D26-FORK-1: Path-1 (unilateral handover without 0x0c) with unspent pre-trigger P2WSH -> ORIGIN_STATUS_INCOMPLETE
    add(
        "d26-fix09-fork1-path1-p2wsh-failclosed-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {
            "chain": _with_b1_pretrigger_upd(of_f1["chain"], spk_burn_wsh, {"kind": "unknown_unspent_spk", "spk_hex": spk_burn_wsh}, "wsh-p1"),
            "origin_bundle": copy.deepcopy(of_f1["origin_bundle"]),
            "trusted_origin_issuer_pins": of_f1["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "D26-FORK-1 (H-S3-01): Path-1 without 0x0c MUST remain strictly fail-closed ORIGIN_STATUS_INCOMPLETE on unspent pre-trigger P2WSH.",
    )

    # 1f. F-01: Pre-cap #4 0x10 cancellation survives #5 over-cap update (never retroactively erased!)
    of_f01 = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_f01["origin_bundle"], of_f01["chain"])
    ch_f01 = copy.deepcopy(of_f01["chain"])
    ob_f01 = copy.deepcopy(of_f01["origin_bundle"])
    rseal_f01 = ob_f01["origin"]["payload"]["name_recovery"]["recovery_seal"]
    rec_pol_01 = rseal_f01["script_policy"]
    k_rec01 = _kp("d26-f01-rec-k")
    pol_rec01 = {"kind": "key", "pk": k_rec01["comp"]}
    reg_rec01 = {"txid": _h32("d26-f01-rec-reg"), "vout": 0}
    rec_obj_01 = {
        "binding_mode": "recovery",
        "genesis": GENESIS_MAIN,
        "name": "id/leo-f01-rec",
        "network": "main",
        "next_recovery_policy": rec_pol_01,
        "next_recovery_vout": 1,
        "origin_id": of_f01["_origin_id"],
        "owner_policy": pol_rec01,
        "registration": reg_rec01,
        "seq": 2,
        "supersedes_binding_id": sl.object_id(ob_f01["name_binding"]),
        "type": "seallink-name-binding/1",
    }
    rec_id_01 = sl.object_id(rec_obj_01)
    tx_0c_01 = _h32("d26-f01-0c")
    ch_f01["txs"][rseal_f01["txid"]]["outputs"]["0"]["spent_by_txid"] = tx_0c_01
    ch_f01["txs"][tx_0c_01] = {
        "confirmed_height": 749700,
        "inputs": [rm.make_policy_input(rseal_f01["txid"], 0, rec_pol_01)],
        "outputs": {
            "0": {"script_pubkey_hex": rm.encode_0c(rec_obj_01).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": _spk(rec_pol_01), "value_sat": 1000},
        },
    }
    ch_f01["names"]["id/leo-f01-rec"] = sv.make_name_history(
        "id/leo-f01-rec", reg_rec01, pol_rec01, {"link": {"origin": of_f01["_origin_id"]}},
        first_height=749650, update_height=749660, firstupdate_self_funded=True,
    )
    # Build 5 updates on id/child-leo with max_history_steps=4: idx 0 (FU), 1 (upd), 2 (upd), 3 (#4 pre-cap 0x10 cancel!), 4 (#5 post-cap noise!)
    b1_upds = ch_f01["names"]["id/child-leo"]["updates"]
    b1_pol_01 = b1_upds[-1]["owner_policy"]
    b1_spk_01 = bytes.fromhex(_spk(b1_pol_01))
    tx_u2_01, tx_u3_10, tx_u4_01 = _h32("d26-f01-u2"), _h32("d26-f01-u3-10"), _h32("d26-f01-u4-postcap")
    op10_01 = sl.encode_opreturn(0x10, rec_id_01).hex()
    b1_upds.extend([
        {"confirmed_height": 749600, "op": "NAME_UPDATE", "output_script_hex": sl.encode_name_output("NAME_UPDATE", b1_spk_01, name=b"id/child-leo", value=b"{}").hex(), "owner_policy": b1_pol_01, "prev_input": {"sighash_bytes": [1], "txid": b1_upds[-1]["txid"], "vout": 0, "witness_policy": b1_pol_01}, "txid": tx_u2_01, "vout": 0},
        {"confirmed_height": 749750, "op": "NAME_UPDATE", "opreturn_hex": op10_01, "output_script_hex": sl.encode_name_output("NAME_UPDATE", b1_spk_01, name=b"id/child-leo", value=b"{}").hex(), "owner_policy": b1_pol_01, "prev_input": {"sighash_bytes": [1], "txid": tx_u2_01, "vout": 0, "witness_policy": b1_pol_01}, "txid": tx_u3_10, "vout": 0},
        {"confirmed_height": 749900, "op": "NAME_UPDATE", "output_script_hex": sl.encode_name_output("NAME_UPDATE", b1_spk_01, name=b"id/child-leo", value=b"{}").hex(), "owner_policy": b1_pol_01, "prev_input": {"sighash_bytes": [1], "txid": tx_u3_10, "vout": 0, "witness_policy": b1_pol_01}, "txid": tx_u4_01, "vout": 0},
    ])
    ob_f01["recovery_bindings"] = [rec_obj_01]
    add(
        "d26-fix09-f01-precap-0x10-survives-overcap-no-hijack-refuse",
        ["SL-ORIG-013"],
        "origin_status",
        {
            "chain": copy.deepcopy(ch_f01),
            "max_history_steps": 4,
            "origin_bundle": copy.deepcopy(ob_f01),
            "trusted_origin_issuer_pins": of_f01["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "D26-FIX-09 (F-01 / H-S3-03): #5 over-cap update MUST NOT retroactively erase confirmed pre-cap #4 0x10 cancellation to promote rogue 0x0c (fails closed ORIGIN_STATUS_INCOMPLETE on over-cap B_1 instead of hijacking).",
    )
    add(
        "d26-fix09-f01-precap-0x10-survives-overcap-hist-admit",
        ["SL-ORIG-013"],
        "origin_status",
        {
            "at_height": 749850,
            "chain": copy.deepcopy(ch_f01),
            "expect_active_name": "id/child-leo",
            "expect_recovery_outcome": "cancelled_restored",
            "max_history_steps": 4,
            "origin_bundle": copy.deepcopy(ob_f01),
            "trusted_origin_issuer_pins": of_f01["trusted_origin_issuer_pins"],
        },
        "ADMIT_WARD",
        None,
        "D26-FIX-09 (F-01 / H-S3-03): At historical height 749850 past 0x0c maturity (with #5 post-cap update at 749900 present in updates[]), pre-cap #4 0x10 cancels 0x0c and preserves id/child-leo.",
    )

    # 1g. H-S3-03: Non-truncated over-cap 0x0c target_reg deterministically aborts as aborted_rec_invalid
    ch_oc_tgt = copy.deepcopy(of_f01["chain"])
    ch_oc_tgt["txs"][rseal_f01["txid"]]["outputs"]["0"]["spent_by_txid"] = tx_0c_01
    ch_oc_tgt["txs"][tx_0c_01] = copy.deepcopy(ch_f01["txs"][tx_0c_01])
    ch_oc_tgt["names"]["id/leo-f01-rec"] = sv.make_name_history(
        "id/leo-f01-rec", reg_rec01, pol_rec01, {"link": {"origin": of_f01["_origin_id"]}},
        first_height=749650, update_height=749660, firstupdate_self_funded=True,
        extra_updates=[
            {"confirmed_height": 749670, "txid": _h32("d26-oct-u2"), "value": {}},
            {"confirmed_height": 749680, "txid": _h32("d26-oct-u3"), "value": {}},
            {"confirmed_height": 749690, "txid": _h32("d26-oct-u4"), "value": {}},
        ],
    )
    add(
        "d26-fix09-hs303-overcap-0x0c-target-aborts-admit",
        ["SL-ORIG-013"],
        "origin_status",
        {
            "chain": ch_oc_tgt,
            "expect_active_name": "id/child-leo",
            "expect_recovery_outcome": "aborted_rec_invalid",
            "max_history_steps": 4,
            "origin_bundle": copy.deepcopy(ob_f01),
            "trusted_origin_issuer_pins": of_f01["trusted_origin_issuer_pins"],
        },
        "ADMIT_WARD",
        None,
        "D26-FIX-09 (H-S3-03): Non-truncated over-cap 0x0c target registration (5 > 4) aborts deterministically as aborted_rec_invalid without promoting.",
    )

    # 1h. F-02: 0x13 targeting a legacy P2PKH (non-SegWit-v0) NAME_FIRSTUPDATE b2_reg is strictly inert
    rb_f02 = bd11._build_autonomous_origin_rebind_fixture("d26-f02-p2pkh")
    ch_f02 = copy.deepcopy(rb_f02["chain"])
    ob_f02 = copy.deepcopy(rb_f02["origin_bundle"])
    b2_reg_tx_f02 = rb_f02["_b2"]["registration"]["txid"]
    p2pkh_b2 = "76a914" + ("44" * 20) + "88ac"
    ch_f02["names"].pop(rb_f02["_b2"]["name"], None)
    ch_f02["txs"][b2_reg_tx_f02] = {
        "confirmed_height": 749400,
        "outputs": {
            "0": {
                "script_pubkey_hex": sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(p2pkh_b2), name=b"id/d26-f02-b2", rand=b"\x22" * 20, value=b"{}").hex(),
                "value_sat": 1000,
            }
        },
    }
    add(
        "d26-fix09-f02-non-swv0-b2-reg-0x13-inert-admit",
        ["SL-ORIG-014"],
        "origin_status",
        {
            "chain": ch_f02,
            "expect_active_name": rb_f02["_b1"]["name"],
            "expect_rebind_outcome": "rejected",
            "origin_bundle": ob_f02,
            "trusted_origin_issuer_pins": rb_f02["trusted_origin_issuer_pins"],
        },
        "ADMIT_AUTONOMOUS",
        None,
        "D26-FIX-09 (F-02): 0x13 targeting a non-SegWit-v0 (legacy P2PKH) NAME_FIRSTUPDATE b2_reg MUST be strictly inert (B_1 survives).",
    )

    # =========================================================================
    # 2. D26-FIX-10: D26-FORK-5 (H-XM-08), H-S3-19, H-S3-20
    # =========================================================================
    of_f5 = rm._base_origin_fixture()
    # Build a 1-of-1 quorum ward so slot 1 alone controls ADMIT vs GUARDIAN_INACTIVE!
    orig_f5_p = copy.deepcopy(of_f5["origin_bundle"]["origin"]["payload"])
    orig_f5_p["guardian_policy"]["quorums"] = {k: {"den": 2, "min": 1, "num": 1} for k in orig_f5_p["guardian_policy"]["quorums"]}
    orig_f5_e = sl.sign_envelope(orig_f5_p, [of_f5["_keys"]["reg_cred"]["sk"]])
    oid_f5 = sl.object_id(orig_f5_p)
    g1_f5_p = {**of_f5["origin_bundle"]["guardian_records"][0]["payload"], "origin_id": oid_f5}
    g1_f5_e = sl.sign_envelope(g1_f5_p, [of_f5["_keys"]["reg_cred"]["sk"]])
    g1_f5_id = sl.object_id(g1_f5_p)
    g1_f5_ass = sl.sign_envelope({**of_f5["origin_bundle"]["guardian_assents"][0]["payload"], "target_id": g1_f5_id}, [of_f5["_keys"]["g1_gr"]["sk"]])
    of_f5["origin_bundle"]["origin"] = orig_f5_e
    of_f5["origin_bundle"]["name_binding"]["origin_id"] = oid_f5
    of_f5["origin_bundle"]["guardian_records"] = [g1_f5_e]
    of_f5["origin_bundle"]["guardian_assents"] = [g1_f5_ass]
    of_f5["chain"]["txs"][of_f5["origin_bundle"]["origin_anchor_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(orig_f5_e)).hex()
    of_f5["chain"]["txs"][of_f5["origin_bundle"]["name_binding_txid"]]["opreturn_hex"] = rm.encode_0c(of_f5["origin_bundle"]["name_binding"]).hex()
    rm.sync_ward_origin_link(of_f5, oid_f5)
    tx12_f5 = rm._h32("og1-init-0x12")
    h12_f5 = int(of_f5["chain"]["txs"][tx12_f5]["confirmed_height"])
    of_f5["chain"]["txs"][tx12_f5]["opreturn_hex"] = sl.encode_opreturn(0x12, sl.content_addr(g1_f5_e)).hex()
    c_f5 = copy.deepcopy(of_f5["contract"])
    c_f5["parties"][0]["ward_origin_id"] = oid_f5
    wa_f5 = sl.sign_guardian_envelope(
        {
            "expires_at": 1795400000, "genesis": GENESIS_MAIN,
            "guardian_context": {"event_class": "contract_assent", "origin_id": oid_f5, "revision": 1, "ward_name": "id/child-leo"},
            "issued_at": 1795220000, "network": "main", "nonce": _h32("d26-f5-wa"),
            "party_id": "student-1", "party_name": "id/child-leo", "party_role": "student_ward",
            "target_id": sl.object_id(c_f5), "target_type": "seallink-contract/1", "type": "seallink-assent/1",
        },
        [{"guardian_name": "id/parent-a", "revision": 1, "signers": [of_f5["_keys"]["g1_gr"]["sk"]], "slot": 1}],
    )
    # 2a. D26-FORK-5: Missing guardian_assent_anchors -> GUARDIAN_INACTIVE
    add(
        "d26-fix10-fork5-missing-assent-anchor-refuse",
        ["SL-ORIG-005"],
        "assent",
        {
            "assent": wa_f5, "chain": copy.deepcopy(of_f5["chain"]), "contract": c_f5,
            "origin_bundle": copy.deepcopy(of_f5["origin_bundle"]),
            "trusted_origin_issuer_pins": of_f5["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "GUARDIAN_INACTIVE",
        "D26-FORK-5 (H-XM-08): Incoming guardian assent lacking on-chain 0x01/0x02 anchor leaves slot in zero_authority -> GUARDIAN_INACTIVE.",
    )
    # 2b. D26-FORK-5: Late anchor h_assent == h_init + 1 > h_init -> GUARDIAN_INACTIVE
    ch_f5_late = copy.deepcopy(of_f5["chain"])
    ga_fund_pol = {"kind": "key", "pk": _kp("d26-f5-ga-funder")["comp"]}
    tx_ga_late, tx_ga_lfund = _h32("d26-f5-ga-late"), _h32("d26-f5-ga-lfund")
    ch_f5_late["txs"][tx_ga_lfund] = {"confirmed_height": h12_f5 - 2, "outputs": {"0": {"script_pubkey_hex": _spk(ga_fund_pol), "spent_by_txid": tx_ga_late, "value_sat": 10000}}}
    ch_f5_late["txs"][tx_ga_late] = {"confirmed_height": h12_f5 + 1, "inputs": [rm.make_policy_input(tx_ga_lfund, 0, ga_fund_pol)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, sl.content_addr(g1_f5_ass)).hex(), "value_sat": 0}}}
    add(
        "d26-fix10-fork5-late-assent-anchor-refuse",
        ["SL-ORIG-005"],
        "assent",
        {
            "assent": wa_f5, "chain": ch_f5_late, "contract": c_f5,
            "origin_bundle": {**copy.deepcopy(of_f5["origin_bundle"]), "guardian_assent_anchors": {g1_f5_id: tx_ga_late}},
            "trusted_origin_issuer_pins": of_f5["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "GUARDIAN_INACTIVE",
        "D26-FORK-5 (H-XM-08): Incoming guardian assent anchored at h_assent == h_init + 1 (> h_init) MUST fail closed -> GUARDIAN_INACTIVE.",
    )
    # 2c. D26-FORK-5: Valid 0x01 anchor at exact h_assent == h_init -> ADMIT
    ch_f5_ok1 = copy.deepcopy(of_f5["chain"])
    tx_ga_ok1, tx_ga_f1 = _h32("d26-f5-ga-ok1"), _h32("d26-f5-ga-f1")
    ch_f5_ok1["txs"][tx_ga_f1] = {"confirmed_height": h12_f5 - 2, "outputs": {"0": {"script_pubkey_hex": _spk(ga_fund_pol), "spent_by_txid": tx_ga_ok1, "value_sat": 10000}}}
    ch_f5_ok1["txs"][tx_ga_ok1] = {"confirmed_height": h12_f5, "inputs": [rm.make_policy_input(tx_ga_f1, 0, ga_fund_pol)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, sl.content_addr(g1_f5_ass)).hex(), "value_sat": 0}}}
    add(
        "d26-fix10-fork5-valid-0x01-assent-anchor-admit",
        ["SL-ORIG-005"],
        "assent",
        {
            "assent": wa_f5, "chain": ch_f5_ok1, "contract": c_f5,
            "origin_bundle": {**copy.deepcopy(of_f5["origin_bundle"]), "guardian_assent_anchors": {g1_f5_id: tx_ga_ok1}},
            "trusted_origin_issuer_pins": of_f5["trusted_origin_issuer_pins"],
        },
        "ADMIT",
        None,
        "D26-FORK-5 (H-XM-08): Incoming guardian assent anchored via confirmed 0x01 at exact h_assent == h_init ADMITS.",
    )
    # 2d. D26-FORK-5: Valid 0x02 batch Merkle anchor at h_assent <= h_init -> ADMIT
    ga_caddr_f5 = sl.content_addr(g1_f5_ass)
    ga_broot, ga_bproofs = sl.build_merkle_tree([ga_caddr_f5, _h32("d26-f5-batch-sib")])
    ch_f5_ok2 = copy.deepcopy(of_f5["chain"])
    tx_ga_ok2, tx_ga_f2 = _h32("d26-f5-ga-ok2"), _h32("d26-f5-ga-f2")
    ch_f5_ok2["txs"][tx_ga_f2] = {"confirmed_height": h12_f5 - 3, "outputs": {"0": {"script_pubkey_hex": _spk(ga_fund_pol), "spent_by_txid": tx_ga_ok2, "value_sat": 10000}}}
    ch_f5_ok2["txs"][tx_ga_ok2] = {"confirmed_height": h12_f5 - 1, "inputs": [rm.make_policy_input(tx_ga_f2, 0, ga_fund_pol)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x02, ga_broot).hex(), "value_sat": 0}}}
    add(
        "d26-fix10-fork5-valid-0x02-batch-assent-anchor-admit",
        ["SL-ORIG-005"],
        "assent",
        {
            "assent": wa_f5, "chain": ch_f5_ok2, "contract": c_f5,
            "origin_bundle": {**copy.deepcopy(of_f5["origin_bundle"]), "guardian_assent_anchors": {g1_f5_id: {"batch_proof": ga_bproofs[ga_caddr_f5], "txid": tx_ga_ok2}}},
            "trusted_origin_issuer_pins": of_f5["trusted_origin_issuer_pins"],
        },
        "ADMIT",
        None,
        "D26-FORK-5 (H-XM-08): Incoming guardian assent anchored via confirmed 0x02 batch Merkle proof at h_assent <= h_init ADMITS.",
    )
    # 2e. H-S3-19: Calendar-term guardian straddled by credible_utc_interval -> GUARDIAN_TIME_BOUNDARY
    g1_cal_p = {**g1_f5_p, "term": {"ceiling_height": 760000, "mode": "calendar", "not_after_unix": 1795220010}}
    g1_cal_e = sl.sign_envelope(g1_cal_p, [of_f5["_keys"]["reg_cred"]["sk"]])
    g1_cal_id = sl.object_id(g1_cal_p)
    g1_cal_ass = sl.sign_envelope({**g1_f5_ass["payload"], "target_id": g1_cal_id}, [of_f5["_keys"]["g1_gr"]["sk"]])
    ch_s319 = copy.deepcopy(of_f5["chain"])
    ch_s319["txs"][tx12_f5]["opreturn_hex"] = sl.encode_opreturn(0x12, sl.content_addr(g1_cal_e)).hex()
    tx_ga_s19, tx_ga_s19f = _h32("d26-s319-ga"), _h32("d26-s319-gaf")
    ch_s319["txs"][tx_ga_s19f] = {"confirmed_height": h12_f5 - 2, "outputs": {"0": {"script_pubkey_hex": _spk(ga_fund_pol), "spent_by_txid": tx_ga_s19, "value_sat": 10000}}}
    ch_s319["txs"][tx_ga_s19] = {"confirmed_height": h12_f5, "inputs": [rm.make_policy_input(tx_ga_s19f, 0, ga_fund_pol)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, sl.content_addr(g1_cal_ass)).hex(), "value_sat": 0}}}
    ch_s319["now"] = 1795220010
    ch_s319["tip_header_time"] = 1795220005
    ch_s319["tip_median_time_past"] = 1795220005
    ch_s319["tip_first_sight"] = 1795220005
    ch_s319["credible_utc_interval"] = [1795220005, 1795220015]
    add(
        "d26-fix10-hs319-calendar-term-straddle-refuse",
        ["SL-ORIG-005"],
        "assent",
        {
            "assent": wa_f5, "chain": ch_s319, "contract": c_f5,
            "origin_bundle": {
                **copy.deepcopy(of_f5["origin_bundle"]),
                "guardian_assent_anchors": {g1_cal_id: tx_ga_s19},
                "guardian_assents": [g1_cal_ass],
                "guardian_records": [g1_cal_e],
            },
            "trusted_origin_issuer_pins": of_f5["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "GUARDIAN_TIME_BOUNDARY",
        "D26-FIX-10 (H-S3-19): Calendar-term guardian whose not_after_unix is straddled by credible_utc_interval MUST refuse GUARDIAN_TIME_BOUNDARY.",
    )
    # 2f. H-S3-20: guardian_seal_pk restricted to single CompressedPubkey66 (reject multisig active_policy.keys.a!)
    s320_pks = [_kp(f"d26-s320-k{i}")["comp"] for i in range(4)]
    s320_m1 = {"m": 1, "pks": sorted(s320_pks[:2])}
    s320_m2 = {"m": 1, "pks": sorted(s320_pks[2:])}
    g_bad_gsp_p = {
        **copy.deepcopy(g1_f5_p),
        "active_policy": {"keys": sl.canonical_branch_pair(s320_m1, s320_m2), "kind": "branch", "template": "either_of_2"},
    }
    g_bad_gsp = sl.sign_envelope(g_bad_gsp_p, [of_f5["_keys"]["reg_cred"]["sk"]])
    add(
        "d26-fix10-hs320-guardian-seal-pk-non-compressed-refuse",
        ["SL-ORIG-005", "SL-WIRE-005"],
        "raw_wire",
        {"object": g_bad_gsp},
        "REFUSE",
        "WIRE_MEMBER",
        "D26-FIX-10 (H-S3-20): GuardianRecord active_policy guardian_seal_pk MUST be a single CompressedPubkey66 (reject multisig keys.a -> WIRE_MEMBER).",
    )
    # 2g. H-S3-20: RosterRecord revision != prev_revision + 1 -> WIRE_INTEGER
    gp_f5 = orig_f5_p["guardian_policy"]
    rost_gap_p = {
        "arbiter_pk": gp_f5["arbiter_pk"],
        "challenger_pk": gp_f5["challenger_pk"],
        "disposer_pk": gp_f5["disposer_pk"],
        "effective_delay_blocks": gp_f5["appointment_delay_blocks"],
        "genesis": GENESIS_MAIN,
        "issuer": orig_f5_p["issuer"],
        "network": "main",
        "next_roster_policy": gp_f5["roster_seal"]["script_policy"],
        "next_roster_vout": 0,
        "origin_id": oid_f5,
        "prev_revision": 1,
        "prev_roster_outpoint": {"txid": gp_f5["roster_seal"]["txid"], "vout": 0},
        "quorums": gp_f5["quorums"],
        "revision": 3,
        "revision_size": 1,
        "slots": [{"action": "new_vacant", "new_vacant_policy": gp_f5["roster_seal"]["script_policy"], "new_vacant_vout": 1, "slot": 1}],
        "type": "seallink-guardian-roster/1",
    }
    add(
        "d26-fix10-hs320-roster-revision-gap-refuse",
        ["SL-ORIG-005", "SL-WIRE-007"],
        "raw_wire",
        {"object": sl.sign_envelope(rost_gap_p, [of_f5["_keys"]["reg_cred"]["sk"]])},
        "REFUSE",
        "WIRE_INTEGER",
        "D26-FIX-10 (H-S3-20 / SPEC-01 §7 Step 9b.1): RosterRecord with revision != prev_revision + 1 MUST refuse WIRE_INTEGER.",
    )

    # =========================================================================
    # 3. D26-FIX-11: F-09, F-10, H-S2-11, H-S2-09, F-17, H-S2-10
    # =========================================================================
    fx_n11 = rm._base_invocation_fixture()
    k_not11 = _kp("d26-not11")
    not_pol11 = {"kind": "key", "pk": k_not11["comp"]}
    not_reg11 = {"txid": _h32("d26-not11-reg"), "vout": 0}
    not_art11 = {"digest": _h32("d26-not11-art"), "scheme": "sha256"}
    not_env11 = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization",
            "attested_at": fx_n11["chain"]["now"] - 10,
            "details": {"artifact_identity": not_art11, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GENESIS_MAIN,
            "lifecycle": "eternal",
            "network": "main",
            "notary": {"name": "id/d26-not11", "owner_policy": not_pol11, "registration": not_reg11, "role_policy": {"m": 1, "pks": [k_not11["xonly"]]}},
            "target_sha256": sl.artifact_target_id(not_art11),
            "tip_hash": fx_n11["chain"]["tip_hash"],
            "tip_height": fx_n11["chain"]["tip_height"],
            "type": "seallink-notary/1",
        },
        [k_not11["sk"]],
    )
    not_caddr11 = sl.content_addr(not_env11)
    op04_11 = sl.encode_opreturn(0x04, not_caddr11)
    ch_not_base = copy.deepcopy(fx_n11["chain"])
    ch_not_base["names"]["id/d26-not11"] = sv.make_name_history(
        "id/d26-not11", not_reg11, not_pol11, {"link": {"notary": k_not11["xonly"]}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    rm.normalize_chain_fixture(ch_not_base)
    bh_749800 = _h32("d26-bh-749800")
    bh_749900 = _h32("d26-bh-749900")
    bh_749905 = _h32("d26-bh-749905")
    ch_not_base["blocks"][bh_749800] = 749800
    ch_not_base["blocks"][bh_749900] = 749900
    ch_not_base["blocks"][bh_749905] = 749905
    anc11_tx, par11_tx = _h32("d26-f09-anc"), _h32("d26-f09-par")

    # 3a. F-09: Confirmed Witness-W anchor tx spending in_mempool parent -> CHAIN_TX_CONSTRUCTION
    ch_f09_mp = copy.deepcopy(ch_not_base)
    ch_f09_mp["txs"][par11_tx] = {"in_mempool": True, "outputs": {"0": {"script_pubkey_hex": _spk(not_pol11), "spent_by_txid": anc11_tx, "value_sat": 10000}}}
    ch_f09_mp["txs"][anc11_tx] = {"block_hash": bh_749900, "confirmed_height": 749900, "inputs": [rm.make_policy_input(par11_tx, 0, not_pol11)], "outputs": {"0": {"script_pubkey_hex": op04_11.hex(), "value_sat": 0}}}
    add(
        "d26-fix11-f09-mempool-parent-witness-w-refuse",
        ["SL-LDGR-005"],
        "notary_act",
        {"_preserve_orphan_txids": (par11_tx,), "anchor_txid": anc11_tx, "chain": ch_f09_mp, "notary": not_env11},
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "D26-FIX-11 (F-09): Confirmed Witness Profile W tx spending an unconfirmed in_mempool parent MUST refuse CHAIN_TX_CONSTRUCTION.",
        normalize_chain=False,
        allow_malformed_chain=True,
    )
    # 3b. F-09: Confirmed Witness-W anchor tx spending future parent (prev_h > h_tx) -> CHAIN_TX_CONSTRUCTION
    ch_f09_fut = copy.deepcopy(ch_not_base)
    ch_f09_fut["txs"][par11_tx] = {"block_hash": bh_749905, "confirmed_height": 749905, "outputs": {"0": {"script_pubkey_hex": _spk(not_pol11), "spent_by_txid": anc11_tx, "value_sat": 10000}}}
    ch_f09_fut["txs"][anc11_tx] = {"block_hash": bh_749900, "confirmed_height": 749900, "inputs": [rm.make_policy_input(par11_tx, 0, not_pol11)], "outputs": {"0": {"script_pubkey_hex": op04_11.hex(), "value_sat": 0}}}
    add(
        "d26-fix11-f09-future-parent-witness-w-refuse",
        ["SL-LDGR-005"],
        "notary_act",
        {"anchor_txid": anc11_tx, "chain": ch_f09_fut, "notary": not_env11},
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "D26-FIX-11 (F-09): Confirmed Witness Profile W tx spending a future-height parent (prev_h > h_tx) MUST refuse CHAIN_TX_CONSTRUCTION.",
        normalize_chain=False,
        allow_malformed_chain=True,
    )
    # 3c. F-10: Bijective blocks[] rejects two distinct block hashes at the same height -> CHAIN_OBSERVATION_VOID
    ch_f10_dup = copy.deepcopy(fx_n11["chain"])
    ch_f10_dup["blocks"][_h32("d26-f10-fork-a")] = 749500
    ch_f10_dup["blocks"][_h32("d26-f10-fork-b")] = 749500
    add(
        "d26-fix11-f10-blocks-duplicate-height-refuse",
        ["SL-LDGR-015"],
        "chain_obs",
        {"_preserve_blocks_integrity": True, "chain": ch_f10_dup},
        "REFUSE",
        "CHAIN_OBSERVATION_VOID",
        "D26-FIX-11 (F-10): Equivocating blocks[] mapping two distinct block hashes to the same height MUST refuse CHAIN_OBSERVATION_VOID.",
        allow_malformed_chain=True,
    )
    # 3d. F-05: history_truncated=True with omitted first_error_height fails closed NAME_HISTORY_UNAVAILABLE!
    ch_trunc_nfeh = copy.deepcopy(fx_n11["chain"])
    ch_trunc_nfeh["names"]["id/alice"]["history_truncated"] = True
    ch_trunc_nfeh["names"]["id/alice"].pop("first_error_height", None)
    add(
        "d26-fix11-f05-history-truncated-no-feh-refuse",
        ["SL-LDGR-006"],
        "name_resolve",
        {"at_height": 749000, "chain": ch_trunc_nfeh, "name": "id/alice"},
        "REFUSE",
        "NAME_HISTORY_UNAVAILABLE",
        "D26-FIX-11 (F-05): history_truncated=True without first_error_height MUST fail closed NAME_HISTORY_UNAVAILABLE even for historical at_height queries.",
    )
    # 3e. H-S2-11: rebracket_tip with hash == tip_hash but mismatched header_time -> CHAIN_OBSERVATION_VOID
    ch_rb_mm = copy.deepcopy(fx_n11["chain"])
    ch_rb_mm["rebracket_tip"] = {
        "first_sight": ch_rb_mm["tip_first_sight"],
        "hash": ch_rb_mm["tip_hash"],
        "header_time": ch_rb_mm["tip_header_time"] + 1,
        "height": ch_rb_mm["tip_height"],
        "now": ch_rb_mm["now"],
    }
    add(
        "d26-fix11-hs211-rebracket-same-hash-time-mismatch-refuse",
        ["SL-LDGR-015"],
        "chain_obs",
        {"chain": ch_rb_mm, "rebracket": True},
        "REFUSE",
        "CHAIN_OBSERVATION_VOID",
        "D26-FIX-11 (H-S2-11): rebracket_tip matching tip_hash with altered header_time != tip_header_time MUST refuse CHAIN_OBSERVATION_VOID.",
    )
    # 3f. H-S2-09: Same-block K1 -> K2 -> K1 role bounce at uh == recent_block_height -> NAME_ROLE_CHANGED (admits at uh + 1!)
    ch_aba26 = copy.deepcopy(fx_n11["chain"])
    k_g1_26 = fx_n11["_keys"]["alice_gr"]["xonly"]
    k_g2_26 = _kp("d26-aba-g2")["xonly"]
    al_pol26 = fx_n11["_alice_owner_pol"]
    ch_aba26["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_n11["_alice_reg"], al_pol26, {"link": {"grant": k_g1_26}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
        extra_updates=[
            {"confirmed_height": 749500, "txid": _h32("d26-aba-to-k2"), "value": {"link": {"grant": k_g2_26}}},
            {"confirmed_height": 749500, "txid": _h32("d26-aba-back-k1"), "value": {"link": {"grant": k_g1_26}}},
        ],
    )
    add(
        "d26-fix11-hs209-same-block-aba-refuse",
        ["SL-IDEN-003"],
        "name_resolve",
        {"chain": copy.deepcopy(ch_aba26), "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [k_g1_26]}, "recent_block_height": 749500},
        "REFUSE",
        "NAME_ROLE_CHANGED",
        "D26-FIX-11 (H-S2-09): Same-block K1->K2->K1 role bounce at uh == recent_block_height MUST refuse NAME_ROLE_CHANGED.",
    )
    add(
        "d26-fix11-hs209-same-block-aba-next-height-admit",
        ["SL-IDEN-003"],
        "name_resolve",
        {"chain": copy.deepcopy(ch_aba26), "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [k_g1_26]}, "recent_block_height": 749501},
        "ADMIT",
        None,
        "D26-FIX-11 (H-S2-09): Post-bounce recent_block_height == uh + 1 (after K1 restored at uh) ADMITS cleanly.",
    )
    # 3g. F-17: Non-owner transfer at uh == recent_block_height resets baseline_entry -> NAME_ROLE_CHANGED until new owner self-updates!
    k_o2_26 = _kp("d26-f17-o2")
    pol_o2_26 = {"kind": "key", "pk": k_o2_26["comp"]}
    ch_f17 = copy.deepcopy(fx_n11["chain"])
    u_f17 = ch_f17["names"]["id/alice"]["updates"]
    u_f17.append({
        "confirmed_height": 749500, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk(pol_o2_26)), name=b"id/alice", value=sl.jcs_encode({"link": {"grant": k_g1_26}})).hex(),
        "owner_policy": pol_o2_26,
        "prev_input": {"sighash_bytes": [1], "txid": u_f17[-1]["txid"], "vout": 0, "witness_policy": al_pol26},
        "txid": _h32("d26-f17-xfer"), "vout": 0,
    })
    u_f17.append({
        "confirmed_height": 749510, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk(pol_o2_26)), name=b"id/alice", value=sl.jcs_encode({"link": {"grant": k_g1_26}})).hex(),
        "owner_policy": pol_o2_26,
        "prev_input": {"sighash_bytes": [1], "txid": _h32("d26-f17-xfer"), "vout": 0, "witness_policy": pol_o2_26},
        "txid": _h32("d26-f17-self"), "vout": 0,
    })
    add(
        "d26-fix11-f17-stale-pre-transfer-baseline-refuse",
        ["SL-IDEN-003"],
        "name_resolve",
        {"chain": ch_f17, "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [k_g1_26]}, "recent_block_height": 749500},
        "REFUSE",
        "NAME_ROLE_CHANGED",
        "D26-FIX-11 (F-17): Non-owner transfer at uh == recent_block_height resets baseline_entry so pre-transfer role value cannot survive into new owner epoch -> NAME_ROLE_CHANGED.",
    )
    # 3h. H-S2-10: SLNK OP_RETURN with value_sat != 0 & non-minimal OP_PUSHDATA1 rejected!
    ch_nz = copy.deepcopy(ch_not_base)
    ch_nz["txs"][par11_tx] = {"block_hash": bh_749800, "confirmed_height": 749800, "outputs": {"0": {"script_pubkey_hex": _spk(not_pol11), "spent_by_txid": anc11_tx, "value_sat": 10000}}}
    ch_nz["txs"][anc11_tx] = {"block_hash": bh_749900, "confirmed_height": 749900, "inputs": [rm.make_policy_input(par11_tx, 0, not_pol11)], "outputs": {"0": {"script_pubkey_hex": op04_11.hex(), "value_sat": 1}}}
    add(
        "d26-fix11-hs210-opreturn-nonzero-value-sat-refuse",
        ["SL-LDGR-005"],
        "notary_act",
        {"anchor_txid": anc11_tx, "chain": ch_nz, "notary": not_env11},
        "REFUSE",
        "CRED_ANCHOR_MISSING",
        "D26-FIX-11 (H-S2-10): SLNK OP_RETURN output with value_sat != 0 MUST be rejected as non-canonical -> CRED_ANCHOR_MISSING.",
        normalize_chain=False,
        allow_malformed_chain=True,
    )
    # Non-minimal OP_PUSHDATA1 (6a 4c 28 <40B SLNK payload>) -> ignored / rejected!
    raw_payload_04 = op04_11[2:]
    nonmin_opret = (b"\x6a\x4c" + bytes([len(raw_payload_04)]) + raw_payload_04).hex()
    ch_nm = copy.deepcopy(ch_nz)
    ch_nm["txs"][anc11_tx]["outputs"]["0"] = {"script_pubkey_hex": nonmin_opret, "value_sat": 0}
    add(
        "d26-fix11-hs210-nonminimal-pushdata1-slnk-refuse",
        ["SL-LDGR-005"],
        "notary_act",
        {"anchor_txid": anc11_tx, "chain": ch_nm, "notary": not_env11},
        "REFUSE",
        "CRED_ANCHOR_MISSING",
        "D26-FIX-11 (H-S2-10): Non-minimal OP_PUSHDATA1 SLNK OP_RETURN push MUST be rejected -> CRED_ANCHOR_MISSING.",
        normalize_chain=False,
        allow_malformed_chain=True,
    )

    # =========================================================================
    # 4. D26-FIX-12: Tier-2 SPV Parity (H-S2-12, H-S2-06/F-11, H-S2-02, P2-S2-02, H-S2-07)
    # =========================================================================
    rt_gen_hdr = bytes.fromhex(
        "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff7f2002000000"
    )
    rt_genesis = sl.dsha256(rt_gen_hdr)[::-1].hex()
    t2_k = _kp("d26-t2-own")
    t2_pol = {"kind": "key", "pk": t2_k["comp"]}
    t2_spk = bytes.fromhex(_spk(t2_pol))
    t2_pk_b = bytes.fromhex(t2_k["comp"])
    t2_sc = b"\x76\xa9\x14" + sl.hash160(t2_pk_b) + b"\x88\xac"
    t2_nm = "id/d26-spv"
    t2_nm_b = t2_nm.encode("utf-8")
    t2_rand = b"\x41" * 20

    def _mk_blk_proof(prev_hdr: bytes, height: int, ntime: int, prevout_raw: bytes, tx_raw: bytes) -> tuple[bytes, dict[str, Any]]:
        tp = sl.parse_raw_tx(tx_raw)
        wroot_le, w_br = bd11._btc_merkle_root_and_branches([b"\x00" * 32, tp["wtxid_le"]])
        wit_res = b"\x00" * 32
        cb_raw = bd11._encode_raw_tx(
            2,
            [{"prev_txid": "00" * 32, "prev_vout": 0xFFFFFFFF, "script_sig": b"\x03" + struct.pack("<I", height)[:3] + b"d26t2"}],
            [(5_000_000_000, b"\x00\x14" + b"\x33" * 20), (0, b"\x6a\x24\xaa\x21\xa9\xed" + sl.dsha256(wroot_le + wit_res))],
            witnesses=[[wit_res]],
        )
        cb_p = sl.parse_raw_tx(cb_raw)
        troot_le, t_br = bd11._btc_merkle_root_and_branches([cb_p["txid_le"], tp["txid_le"]])
        hdr = bd13._mine_regtest_hdr(0x00010004, sl.dsha256(prev_hdr), troot_le, ntime, 0x207FFFFF)
        bhash = sl.dsha256(hdr)[::-1].hex()
        return hdr, {
            "block_hash": bhash, "block_header_hex": hdr.hex(), "block_height": height,
            "coinbase_merkle_branch": t_br[0], "coinbase_tx_hex": cb_raw.hex(),
            "prevout_tx_hex": prevout_raw.hex(), "tx_hex": tx_raw.hex(), "tx_index": 1,
            "txid_branch": t_br[1], "wtxid_branch": w_br[1], "wtxid_coinbase_branch": w_br[0],
        }

    # Build genesis (h=0) -> h=1 (NAME_FIRSTUPDATE) -> h=2 (valid NAME_UPDATE) -> h=3 (post-at_height P2PKH / malformed value!)
    t2_new_raw = bd11._encode_raw_tx(
        0x7100,
        [{"prev_txid": _h32("d26-t2-nn-fund"), "prev_vout": 0, "script_sig": b"\x01\x01"}],
        [(1000, sl.encode_name_output("NAME_NEW", t2_spk, hash20=sl.hash160(t2_rand + t2_nm_b)))],
    )
    t2_new_p = sl.parse_raw_tx(t2_new_raw)
    t2_fu_vins = [{"prev_txid": t2_new_p["txid"], "prev_vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFF}]
    t2_fu_vouts = [(1000, sl.encode_name_output("NAME_FIRSTUPDATE", t2_spk, name=t2_nm_b, rand=t2_rand, value=b"{}"))]
    t2_fu_u = sl.parse_raw_tx(bd11._encode_raw_tx(0x7100, t2_fu_vins, t2_fu_vouts))
    t2_fu_sig = bd11._ecdsa_sign_bip66(sl.compute_bip143_sighash(t2_fu_u, 0, t2_sc, 1000, 0x01), t2_k["sk"])
    t2_fu_raw = bd11._encode_raw_tx(0x7100, t2_fu_vins, t2_fu_vouts, witnesses=[[t2_fu_sig, t2_pk_b]])
    t2_fu_p = sl.parse_raw_tx(t2_fu_raw)
    t2_h1, t2_u1 = _mk_blk_proof(rt_gen_hdr, 1, 1296688610, t2_new_raw, t2_fu_raw)
    t2_reg_d26 = {"txid": t2_fu_p["txid"], "vout": 0}

    # h=2: post-at_height rotation to legacy P2PKH (unsupported_script) with non-JSON junk value!
    t2_p2pkh_spk = b"\x76\xa9\x14" + (b"\x55" * 20) + b"\x88\xac"
    t2_u2_vins = [{"prev_txid": t2_fu_p["txid"], "prev_vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFF}]
    t2_u2_vouts = [(1000, sl.encode_name_output("NAME_UPDATE", t2_p2pkh_spk, name=t2_nm_b, value=b"NOT_JSON_POST_AT_HEIGHT"))]
    t2_u2_u = sl.parse_raw_tx(bd11._encode_raw_tx(0x7100, t2_u2_vins, t2_u2_vouts))
    t2_u2_sig = bd11._ecdsa_sign_bip66(sl.compute_bip143_sighash(t2_u2_u, 0, t2_sc, 1000, 0x01), t2_k["sk"])
    t2_u2_raw = bd11._encode_raw_tx(0x7100, t2_u2_vins, t2_u2_vouts, witnesses=[[t2_u2_sig, t2_pk_b]])
    t2_h2, t2_u2 = _mk_blk_proof(t2_h1, 2, 1296688620, t2_fu_raw, t2_u2_raw)

    # 4a. H-S2-12: Regtest page with trusted_checkpoint=None and headers[0].height == 1 > 0 -> TICKET_PROOF_INVALID
    pg_t2_float = {
        "genesis": rt_genesis, "has_more": False,
        "headers": [{"header_hex": t2_h1.hex(), "height": 1}],
        "limit": 10, "name": t2_nm, "network": "regtest", "registration": t2_reg_d26,
        "type": "seallink-tier2-name-history/1", "updates": [t2_u1],
    }
    add(
        "d26-fix12-hs212-regtest-floating-headers-no-checkpoint-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {"expected_owner_policy": t2_pol, "page": pg_t2_float, "pinned_genesis": rt_genesis, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "D26-FIX-12 (H-S2-12): Unseeded Tier-2 page with trusted_checkpoint=None and headers[0].height > 0 MUST refuse TICKET_PROOF_INVALID even on regtest.",
        module="artifact-notarization",
    )
    # 4b. H-S2-06/F-11 + H-S2-02 + P2-S2-02: Post-at_height SegWit->P2PKH with malformed value & stale tip (current_time >> tip) -> ADMIT at at_height=1!
    pg_t2_p2pkh = {
        "genesis": rt_genesis, "has_more": False,
        "headers": [{"header_hex": rt_gen_hdr.hex(), "height": 0}, {"header_hex": t2_h1.hex(), "height": 1}, {"header_hex": t2_h2.hex(), "height": 2}],
        "limit": 10, "name": t2_nm, "network": "regtest", "registration": t2_reg_d26,
        "type": "seallink-tier2-name-history/1", "updates": [t2_u1, t2_u2],
    }
    add(
        "d26-fix12-hs206-p2s202-post-at-height-p2pkh-malformed-stale-tip-admit",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"at_height": 1, "current_time": 1296688620 + 999999, "expected_owner_policy": t2_pol, "page": pg_t2_p2pkh, "pinned_genesis": rt_genesis, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "D26-FIX-12 (H-S2-02, H-S2-06/F-11, P2-S2-02): Post-at_height SegWit->P2PKH rotation with non-JSON value and stale tip stops cleanly at h_seg -> ADMIT.",
        module="artifact-notarization",
    )
    # 4c. H-S2-07: entries_seen bounded strictly to confirmed_height <= at_height (3 updates, max_history_steps=2 -> ADMIT at at_height=1, REFUSE at at_height=3!)
    t2_v2_vouts = [(1000, sl.encode_name_output("NAME_UPDATE", t2_spk, name=t2_nm_b, value=b"{}"))]
    t2_v2_u = sl.parse_raw_tx(bd11._encode_raw_tx(0x7100, t2_u2_vins, t2_v2_vouts))
    t2_v2_sig = bd11._ecdsa_sign_bip66(sl.compute_bip143_sighash(t2_v2_u, 0, t2_sc, 1000, 0x01), t2_k["sk"])
    t2_v2_raw = bd11._encode_raw_tx(0x7100, t2_u2_vins, t2_v2_vouts, witnesses=[[t2_v2_sig, t2_pk_b]])
    t2_v2_p = sl.parse_raw_tx(t2_v2_raw)
    t2_vh2, t2_vu2 = _mk_blk_proof(t2_h1, 2, 1296688620, t2_fu_raw, t2_v2_raw)
    t2_v3_vins = [{"prev_txid": t2_v2_p["txid"], "prev_vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFF}]
    t2_v3_u = sl.parse_raw_tx(bd11._encode_raw_tx(0x7100, t2_v3_vins, t2_v2_vouts))
    t2_v3_sig = bd11._ecdsa_sign_bip66(sl.compute_bip143_sighash(t2_v3_u, 0, t2_sc, 1000, 0x01), t2_k["sk"])
    t2_v3_raw = bd11._encode_raw_tx(0x7100, t2_v3_vins, t2_v2_vouts, witnesses=[[t2_v3_sig, t2_pk_b]])
    t2_vh3, t2_vu3 = _mk_blk_proof(t2_vh2, 3, 1296688630, t2_v2_raw, t2_v3_raw)
    pg_t2_3u = {
        "genesis": rt_genesis, "has_more": False,
        "headers": [{"header_hex": rt_gen_hdr.hex(), "height": 0}, {"header_hex": t2_h1.hex(), "height": 1}, {"header_hex": t2_vh2.hex(), "height": 2}, {"header_hex": t2_vh3.hex(), "height": 3}],
        "limit": 10, "name": t2_nm, "network": "regtest", "registration": t2_reg_d26,
        "type": "seallink-tier2-name-history/1", "updates": [t2_u1, t2_vu2, t2_vu3],
    }
    add(
        "d26-fix12-hs207-post-at-height-updates-uncounted-admit",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"at_height": 1, "current_time": 1296688660, "expected_owner_policy": t2_pol, "max_history_steps": 2, "page": pg_t2_3u, "pinned_genesis": rt_genesis, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "D26-FIX-12 (H-S2-07): Post-at_height updates MUST NOT count toward entries_seen against max_history_steps -> ADMIT at at_height=1.",
        module="artifact-notarization",
    )
    add(
        "d26-fix12-hs207-at-height-exceeds-cap-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"at_height": 3, "current_time": 1296688660, "expected_owner_policy": t2_pol, "max_history_steps": 2, "page": pg_t2_3u, "pinned_genesis": rt_genesis, "pinned_network": "regtest"},
        "REFUSE",
        "NAME_HISTORY_UNAVAILABLE",
        "D26-FIX-12 (H-S2-07): 3 updates confirmed <= at_height=3 with max_history_steps=2 exceeds cap -> NAME_HISTORY_UNAVAILABLE.",
        module="artifact-notarization",
    )

    # =========================================================================
    # 5. Wave 3 Deep-Audit Targeted Regressions (P1b, P2b, P3, P4a, P5, P6, P7b, P8a/b)
    # =========================================================================
    # 5a. Defect #1 (P1b): cap_confirmed_height == h_bind (cap_pre=True) + pre-trigger unspent burn P2WSH on B_1 + post-h_bind Path-2 0x0c -> ADMIT_AUTONOMOUS
    of_p1b = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_p1b["origin_bundle"], of_p1b["chain"])
    ob_p1b = copy.deepcopy(of_p1b["origin_bundle"])
    ch_p1b = copy.deepcopy(of_p1b["chain"])
    op_p1b = ob_p1b["origin"]["payload"]
    oid_p1b = of_p1b["_origin_id"]
    btx_p1b = ob_p1b["name_binding_txid"]
    b1u_p1b = ch_p1b["names"]["id/child-leo"]["updates"]
    hb_p1b = max(int(ch_p1b["txs"][btx_p1b]["confirmed_height"]), int(b1u_p1b[-1]["confirmed_height"]) + 20)
    ch_p1b["txs"][btx_p1b]["confirmed_height"] = hb_p1b
    ch_p1b["txs"][btx_p1b].pop("block_hash", None)
    ss_p1b = op_p1b["status_seal"]
    cap_tx_p1b = _h32("d26-p1b-cap-tx")
    k_cap_p1b = _kp("d26-p1b-cap-subj")
    cap_e_p1b = sl.sign_envelope({
        "basis_sha256": _h32("d26-p1b-basis"), "genesis": GENESIS_MAIN, "issued_at": ch_p1b["now"] - 300,
        "issuer": op_p1b["issuer"], "network": "main", "next_status_policy": ss_p1b["script_policy"],
        "next_status_vout": 1, "origin_id": oid_p1b, "status_prev_outpoint": {"txid": ss_p1b["txid"], "vout": ss_p1b["vout"]},
        "subject_new_owner_policy": {"kind": "key", "pk": k_cap_p1b["comp"]}, "type": "seallink-capacity/1",
    }, [of_p1b["_keys"]["reg_cred"]["sk"]])
    ch_p1b["txs"][ss_p1b["txid"]]["outputs"][str(ss_p1b["vout"])]["spent_by_txid"] = cap_tx_p1b
    ch_p1b["txs"][cap_tx_p1b] = {
        "confirmed_height": hb_p1b,
        "inputs": [rm.make_policy_input(ss_p1b["txid"], ss_p1b["vout"], ss_p1b["script_policy"])],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_e_p1b)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk(ss_p1b["script_policy"]), "value_sat": 1000}},
    }
    ob_p1b["capacity_record"] = cap_e_p1b
    b1u_p1b.append({
        "confirmed_height": hb_p1b - 5, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(spk_burn_wsh), name=b"id/child-leo", value=b"{}").hex(),
        "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk_burn_wsh},
        "prev_input": {"sighash_bytes": [1], "txid": b1u_p1b[-1]["txid"], "vout": 0, "witness_policy": b1u_p1b[-1]["owner_policy"]},
        "txid": _h32("d26-p1b-burn"), "vout": 0,
    })
    k_em_p1b = _kp("d26-p1b-adult")
    pol_em_p1b = {"kind": "key", "pk": k_em_p1b["comp"]}
    reg_p1b = {"txid": _h32("d26-p1b-rec-reg"), "vout": 0}
    rpol_p1b = op_p1b["name_recovery"]["recovery_seal"]["script_policy"]
    rec_p1b = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/leo-p1b-d26", "network": "main",
        "next_recovery_policy": rpol_p1b, "next_recovery_vout": 1, "origin_id": oid_p1b,
        "owner_policy": pol_em_p1b, "registration": reg_p1b, "seq": 2,
        "supersedes_binding_id": sl.object_id(ob_p1b["name_binding"]), "type": "seallink-name-binding/1",
    }
    rtx_p1b = _h32("d26-p1b-0c")
    rseal_p1b = op_p1b["name_recovery"]["recovery_seal"]["txid"]
    ch_p1b["txs"][rseal_p1b]["outputs"]["0"]["spent_by_txid"] = rtx_p1b
    ch_p1b["txs"][rtx_p1b] = {
        "confirmed_height": hb_p1b + 10,
        "inputs": [rm.make_policy_input(rseal_p1b, 0, rpol_p1b)],
        "outputs": {"0": {"script_pubkey_hex": rm.encode_0c(rec_p1b).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk(rpol_p1b), "value_sat": 1000}},
    }
    ch_p1b["names"]["id/leo-p1b-d26"] = sv.make_name_history(
        "id/leo-p1b-d26", reg_p1b, pol_em_p1b, {"link": {"origin": oid_p1b}},
        first_height=hb_p1b + 5, update_height=hb_p1b + 200, firstupdate_self_funded=True,
    )
    ob_p1b["recovery_bindings"] = [rec_p1b]
    add(
        "d26-fix09-fork1-cap-pre-hbind-p2wsh-path2-admit",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": ch_p1b, "origin_bundle": ob_p1b, "trusted_origin_issuer_pins": of_p1b["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "D26-FORK-1 + H-S3-09: cap_confirmed_height == h_bind with pre-trigger burn P2WSH on B_1 MUST NOT abort pre-h_bind before post-h_bind Path-2 0x0c promotes -> ADMIT_AUTONOMOUS.",
    )

    # 5b. Defect #2 (P2b): Path-1 with P2SH remains pending without transfer evidence
    p2sh_burn = "a914" + ("66" * 20) + "87"
    add(
        "d26-fix09-fork1-path1-p2sh-unsupported-failclosed-refuse",
        ["SL-ORIG-011"],
        "origin_status",
        {
            "chain": _with_b1_pretrigger_upd(of_f1["chain"], p2sh_burn, {"kind": "unsupported_script"}, "p2sh-p1"),
            "origin_bundle": copy.deepcopy(of_f1["origin_bundle"]),
            "trusted_origin_issuer_pins": of_f1["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "GUARDIAN_TRANSFER_PENDING",
        "D28-FORK-4: unsupported P2SH does not trigger the unspent P2WSH proof requirement.",
    )

    # 5c. Defect #3 (P3): D26-FORK-5 incoming guardian assent anchor missing block_time fails closed -> GUARDIAN_INACTIVE
    ch_p3 = copy.deepcopy(ch_f5_ok1)
    h_p3_anc = h12_f5 - 5
    ch_p3["txs"][tx_ga_ok1]["confirmed_height"] = h_p3_anc
    ch_p3["txs"][tx_ga_ok1].pop("block_time", None)
    ch_p3.get("block_times", {}).pop(str(h_p3_anc), None)
    ch_p3["txs"][tx_ga_f1]["confirmed_height"] = h_p3_anc - 2
    add(
        "d26-fix10-fork5-missing-anchor-blocktime-refuse",
        ["SL-ORIG-005"],
        "assent",
        {
            "_preserve_missing_block_time_txids": (tx_ga_ok1,),
            "assent": wa_f5, "chain": ch_p3, "contract": c_f5,
            "origin_bundle": {**copy.deepcopy(of_f5["origin_bundle"]), "guardian_assent_anchors": {g1_f5_id: tx_ga_ok1}},
            "trusted_origin_issuer_pins": of_f5["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "GUARDIAN_INACTIVE",
        "D26-FORK-5 (H-XM-08 / SPEC-04 §3.4): Missing block_time on incoming guardian assent 0x01 anchor MUST fail closed to zero_authority -> GUARDIAN_INACTIVE.",
    )

    # 5d. Defect #4 (P5): Same-block inert 0x81 sandwich K2 -> inert -> K1 at uh == recent_block_height -> NAME_ROLE_CHANGED
    ch_p5 = copy.deepcopy(fx_n11["chain"])
    u_p5 = ch_p5["names"]["id/alice"]["updates"]
    t_p5_1, t_p5_2, t_p5_3 = _h32("d26-p5-k2"), _h32("d26-p5-inert"), _h32("d26-p5-k1")
    al_spk26 = bytes.fromhex(_spk(al_pol26))
    u_p5.extend([
        {"confirmed_height": 749500, "op": "NAME_UPDATE", "output_script_hex": sl.encode_name_output("NAME_UPDATE", al_spk26, name=b"id/alice", value=sl.jcs_encode({"link": {"grant": k_g2_26}})).hex(), "owner_policy": al_pol26, "prev_input": {"sighash_bytes": [1], "txid": u_p5[-1]["txid"], "vout": 0, "witness_policy": al_pol26}, "txid": t_p5_1, "vout": 0},
        {"confirmed_height": 749500, "op": "NAME_UPDATE", "output_script_hex": sl.encode_name_output("NAME_UPDATE", al_spk26, name=b"id/alice", value=sl.jcs_encode({"link": {"grant": k_g2_26}})).hex(), "owner_policy": al_pol26, "prev_input": {"sighash_bytes": [0x81], "txid": t_p5_1, "vout": 0, "witness_policy": al_pol26}, "txid": t_p5_2, "vout": 0},
        {"confirmed_height": 749500, "op": "NAME_UPDATE", "output_script_hex": sl.encode_name_output("NAME_UPDATE", al_spk26, name=b"id/alice", value=sl.jcs_encode({"link": {"grant": k_g1_26}})).hex(), "owner_policy": al_pol26, "prev_input": {"sighash_bytes": [1], "txid": t_p5_2, "vout": 0, "witness_policy": al_pol26}, "txid": t_p5_3, "vout": 0},
    ])
    add(
        "d26-fix11-hs209-same-block-inert-sandwich-refuse",
        ["SL-IDEN-003"],
        "name_resolve",
        {"chain": ch_p5, "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [k_g1_26]}, "recent_block_height": 749500},
        "REFUSE",
        "NAME_ROLE_CHANGED",
        "D26-FIX-11 (H-S2-09): Same-block non-SIGHASH_ALL inert sandwich (K2 -> 0x81 -> K1) at uh == recent_block_height MUST NOT mask role change -> NAME_ROLE_CHANGED.",
    )

    # 5e. Defect #6 (P4a): block_times[h] > tip_median_time_past -> CHAIN_CLOCK_ERROR
    ch_p4a = copy.deepcopy(fx_n11["chain"])
    rm.normalize_chain_fixture(ch_p4a)
    ch_p4a.setdefault("block_times", {})[str(int(ch_p4a["tip_height"]) - 1)] = int(ch_p4a["tip_median_time_past"]) + 50
    add(
        "d26-fix11-f10-block-times-exceeds-mtp-refuse",
        ["SL-LDGR-015"],
        "chain_obs",
        {"_preserve_blocks_integrity": True, "chain": ch_p4a},
        "REFUSE",
        "CHAIN_CLOCK_ERROR",
        "D26-FIX-11 (F-10 / SPEC-02 §2.2): block_times[h <= tip_height] > tip_median_time_past MUST refuse CHAIN_CLOCK_ERROR.",
        normalize_chain=False,
        allow_malformed_chain=True,
    )

    # 5f. Defect #7 (P6): H-S3-19 live calendar-term guardian admits via credible_utc_interval + mtp < not_after_unix even when raw chain.now >= not_after_unix
    ch_p6 = copy.deepcopy(ch_s319)
    ch_p6["now"] = 1795220012  # raw chain.now > not_after_unix (1795220010), while credible_utc_interval & mtp are strictly < not_after_unix!
    ch_p6["tip_header_time"] = 1795220005
    ch_p6["tip_median_time_past"] = 1795220005
    ch_p6["tip_first_sight"] = 1795220005
    ch_p6["credible_utc_interval"] = [1795220000, 1795220005]
    add(
        "d26-fix10-hs319-drifted-raw-now-calendar-admit",
        ["SL-ORIG-005"],
        "assent",
        {
            "assent": wa_f5, "chain": ch_p6, "contract": c_f5,
            "origin_bundle": {
                **copy.deepcopy(of_f5["origin_bundle"]),
                "guardian_assent_anchors": {g1_cal_id: tx_ga_s19},
                "guardian_assents": [g1_cal_ass],
                "guardian_records": [g1_cal_e],
            },
            "trusted_origin_issuer_pins": of_f5["trusted_origin_issuer_pins"],
        },
        "ADMIT",
        None,
        "D26-FIX-10 (H-S3-19 / SPEC-04 §3.2): Live calendar-term guardian MUST evaluate credible_utc_interval + tip_median_time_past (never raw chain.now) -> ADMIT.",
    )

    # 5g. Defect #8b (P7b): Conflicting SLNK frames across outputs['0'] and opreturn_hex MUST merge and reject (never shadow opreturn_hex!)
    ch_p7b = copy.deepcopy(ch_nz)
    ch_p7b["txs"][anc11_tx]["outputs"]["0"] = {"script_pubkey_hex": op04_11.hex(), "value_sat": 0}
    ch_p7b["txs"][anc11_tx]["opreturn_hex"] = sl.encode_opreturn(0x04, _h32("d26-p7b-second-slnk")).hex()
    add(
        "d26-fix11-hs210-conflicting-outputs-and-opreturn-hex-refuse",
        ["SL-LDGR-005"],
        "notary_act",
        {"anchor_txid": anc11_tx, "chain": ch_p7b, "notary": not_env11},
        "REFUSE",
        "CRED_ANCHOR_MISSING",
        "D26-FIX-11 (H-S2-10 / SPEC-02 §2.2): Distinct SLNK frames across outputs{} and opreturn_hex MUST merge and fail <=1 SLNK rule -> CRED_ANCHOR_MISSING.",
        normalize_chain=False,
        allow_malformed_chain=True,
    )

    # 5h. Defect #5 (P8a + P8b): Multi-page Tier-2 Page 2 carrying cursor_owner_policy=unknown_unspent_spk (P2-S2-03) + 0x0b(h_c=1) extraction -> ADMIT
    p8_k2 = _kp("d26-p8-rot-own")
    p8_pol2 = {"kind": "key", "pk": p8_k2["comp"]}
    p8_spk2 = bytes.fromhex(_spk(p8_pol2))
    p8_pk2_b = bytes.fromhex(p8_k2["comp"])
    p8_sc2 = b"\x76\xa9\x14" + sl.hash160(p8_pk2_b) + b"\x88\xac"
    p8_u2_vins = [{"prev_txid": t2_fu_p["txid"], "prev_vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFF}]
    p8_u2_vouts = [(1000, sl.encode_name_output("NAME_UPDATE", p8_spk2, name=t2_nm_b, value=b"{}"))]
    p8_u2_sig = bd11._ecdsa_sign_bip66(sl.compute_bip143_sighash(sl.parse_raw_tx(bd11._encode_raw_tx(0x7100, p8_u2_vins, p8_u2_vouts)), 0, t2_sc, 1000, 0x01), t2_k["sk"])
    p8_u2_raw = bd11._encode_raw_tx(0x7100, p8_u2_vins, p8_u2_vouts, witnesses=[[p8_u2_sig, t2_pk_b]])
    p8_u2_p = sl.parse_raw_tx(p8_u2_raw)
    p8_h2, p8_u2 = _mk_blk_proof(t2_h1, 2, 1296688620, t2_fu_raw, p8_u2_raw)
    p8_op0b = sl.encode_opreturn(0x0B, _h32("d26-p8-0b-comm"), h_c=1)
    p8_u3_vins = [{"prev_txid": p8_u2_p["txid"], "prev_vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFF}]
    p8_u3_vouts = [(1000, sl.encode_name_output("NAME_UPDATE", p8_spk2, name=t2_nm_b, value=b"{}")), (0, p8_op0b)]
    p8_u3_sig = bd11._ecdsa_sign_bip66(sl.compute_bip143_sighash(sl.parse_raw_tx(bd11._encode_raw_tx(0x7100, p8_u3_vins, p8_u3_vouts)), 0, p8_sc2, 1000, 0x01), p8_k2["sk"])
    p8_u3_raw = bd11._encode_raw_tx(0x7100, p8_u3_vins, p8_u3_vouts, witnesses=[[p8_u3_sig, p8_pk2_b]])
    p8_h3, p8_u3 = _mk_blk_proof(p8_h2, 3, 1296688630, p8_u2_raw, p8_u3_raw)
    p8_nc = {
        "at_height_snapshot": {"at_height": 1, "custody_broken": False, "height": 1, "owner_policy": t2_pol, "tip_value_validated": True, "writer_verified": True},
        "custody_broken": False, "entries_seen": 1, "h_seg": 1, "height": 2,
        "last_block_hash": p8_u2["block_hash"], "last_tx_index": 1,
        "name": t2_nm, "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": p8_spk2.hex()},
        "registration": t2_reg_d26, "registration_height": 1,
        "tip_value_validated": False, "txid": p8_u2_p["txid"], "vout": 0, "writer_verified": False,
    }
    p8_nhc = {
        "block_hash": p8_u2["block_hash"], "epoch_start_time": 1296688602, "height": 2,
        "nbits_hex": "207fffff", "recent_11_times": [1296688602, 1296688610, 1296688620],
    }
    pg_p8_p1 = {
        "genesis": rt_genesis, "has_more": True,
        "headers": [{"header_hex": rt_gen_hdr.hex(), "height": 0}, {"header_hex": t2_h1.hex(), "height": 1}, {"header_hex": p8_h2.hex(), "height": 2}],
        "limit": 2, "name": t2_nm, "network": "regtest", "next_cursor": p8_nc,
        "registration": t2_reg_d26, "type": "seallink-tier2-name-history/1", "updates": [t2_u1, p8_u2],
    }
    pg_p8_p2 = {
        "cursor_height": 2, "cursor_owner_policy": p8_nc["owner_policy"],
        "cursor_txid": p8_u2_p["txid"], "cursor_vout": 0,
        "genesis": rt_genesis, "has_more": False,
        "headers": [{"header_hex": p8_h2.hex(), "height": 2}, {"header_hex": p8_h3.hex(), "height": 3}],
        "limit": 2, "name": t2_nm, "network": "regtest", "registration": t2_reg_d26,
        "type": "seallink-tier2-name-history/1", "updates": [p8_u3],
    }
    add(
        "d26-fix12-p2s203-multipage-page1-unknown-spk-cursor-admit",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"at_height": 1, "current_time": 1296688660, "expected_owner_policy": t2_pol, "page": pg_p8_p1, "pinned_genesis": rt_genesis, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "D26-FIX-12 (P2-S2-03): Page 1 post-at_height rotation emits next_cursor.owner_policy=unknown_unspent_spk alongside at_height_snapshot -> ADMIT.",
        module="artifact-notarization",
    )
    add(
        "d26-fix12-p2s203-multipage-page2-cursor-unknown-spk-0x0b-admit",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"at_height": 1, "current_time": 1296688660, "expected_cursor": p8_nc, "expected_owner_policy": t2_pol, "page": pg_p8_p2, "pinned_genesis": rt_genesis, "pinned_network": "regtest", "trusted_checkpoint": p8_nhc},
        "ADMIT",
        None,
        "D26-FIX-12 (P2-S2-03): Page 2 carrying cursor_owner_policy=unknown_unspent_spk validates against schema, verifies P2WPKH witness, and extracts post-at_height 0x0b(h_c=1) -> ADMIT.",
        module="artifact-notarization",
    )


def _add_wave4_contracts_r85_journal_modules_cases(add: Callable[..., None]) -> None:
    """Wave 4 (D26-FIX-13..16): Contract neutrality at h_formation (D26-FORK-2), R8.5 deterministic DP (D26-FORK-3 / CL-2), transactional ReadOnlyJournalOverlay & FencedJournal (D26-FORK-4 / CL-3..CL-5), & Bearer/Migration/Federation/Mail/Global Schema hardening."""

    def _spk4(pol: dict[str, Any]) -> str:
        return sl.compile_script_policy(pol)[0].hex()

    # =========================================================================
    # 1. D26-FIX-13 (D26-FORK-2, H-S4-05, H-S4-14, H-S4-16)
    # =========================================================================
    fx_c13 = rm._contract_fx()
    k_mod13 = _kp("d26-w4-mod13")
    c_13 = copy.deepcopy(fx_c13["bundle"]["contract"])
    c_13["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": fx_c13["_alice_owner_pol"], "registration": fx_c13["_alice_reg"]}
    c_13["moderation"] = {"moderator_key": k_mod13["xonly"], "moderator_kind": "agent", "rules_sha256": _h32("d26-w4-r13")}
    cid_13 = sl.object_id(c_13)
    v_13 = sl.sign_envelope(
        {
            "contract_id": cid_13, "genesis": GENESIS_MAIN,
            "grant_id": sl.object_id(fx_c13["bundle"]["grants"][0]["payload"]),
            "network": "main", "ordinal": 1, "request_salted_sha256": _h32("d26-w4-rq13"),
            "response_salted_sha256": _h32("d26-w4-rs13"), "rules_sha256": _h32("d26-w4-r13"),
            "tip_height": 750000, "type": "seallink-verdict/1", "violated_rule": "rule-1",
        },
        [k_mod13["sk"]],
    )
    anc_07_13 = _h32("d26-w4-anc07-13")

    # 1a. D26-FORK-2: Disjoint at h_formation=749500 (confirmed 0x07 anchor), party rotates to moderator_key AFTER h_formation (at 750000) -> ADMIT!
    ch_13_post = copy.deepcopy(fx_c13["chain"])
    ch_13_post["txs"][anc_07_13] = {"confirmed_height": 749500, "inputs": [rm.make_policy_input(_h32("d28-f13-funding"), 0, {"kind": "key", "pk": fx_c13["_keys"]["alice_gr"]["comp"]})], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x07, cid_13).hex(), "value_sat": 0}}}
    ch_13_post["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_c13["_alice_reg"], fx_c13["_alice_owner_pol"],
        {"link": {"grant": fx_c13["_keys"]["alice_gr"]["xonly"]}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
        extra_updates=[{"confirmed_height": 750000, "txid": _h32("d26-w4-postrot"), "value": {"link": {"grant": k_mod13["xonly"]}}}],
    )
    add(
        "d26-fix13-fork2-hformation-post-rot-admit",
        ["SL-CONT-006"], "verdict",
        {"chain": ch_13_post, "contract": c_13, "contract_anchor_txid": anc_07_13, "verdict": v_13},
        "ADMIT", None,
        "D26-FIX-13 (D26-FORK-2): Party rotating link.grant to moderator_key AFTER confirmed 0x07 h_formation (749500) MUST ADMIT (neutrality fixed at h_formation).",
    )

    # 1b. D26-FORK-2: Party overlapped moderator_key AT h_formation=749500, then scrubbed by rotating away at 750000 -> WIRE_SIGNATURE!
    ch_13_pre = copy.deepcopy(fx_c13["chain"])
    ch_13_pre["txs"][anc_07_13] = {"confirmed_height": 749500, "inputs": [rm.make_policy_input(_h32("d28-f13-funding"), 0, {"kind": "key", "pk": fx_c13["_keys"]["alice_gr"]["comp"]})], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x07, cid_13).hex(), "value_sat": 0}}}
    ch_13_pre["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_c13["_alice_reg"], fx_c13["_alice_owner_pol"],
        {"link": {"grant": k_mod13["xonly"]}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
        extra_updates=[{"confirmed_height": 750000, "txid": _h32("d26-w4-scrub"), "value": {"link": {"grant": fx_c13["_keys"]["alice_gr"]["xonly"]}}}],
    )
    add(
        "d26-fix13-fork2-hformation-pre-rot-scrub-refuse",
        ["SL-CONT-006"], "verdict",
        {"chain": ch_13_pre, "contract": c_13, "contract_anchor_txid": anc_07_13, "verdict": v_13},
        "REFUSE", "WIRE_SIGNATURE",
        "D26-FIX-13 (D26-FORK-2): Party link.grant overlapping moderator_key AT h_formation (749500) MUST refuse WIRE_SIGNATURE even after post-formation rotation away.",
    )

    # 1c. H-S4-05: Party owner_policy kind="branch" key x-only overlapping moderator_key -> WIRE_SIGNATURE!
    k_br_other = _kp("d26-w4-br-other")
    br_pol_13 = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(k_mod13["comp"], k_br_other["comp"])}
    c_13_br = copy.deepcopy(c_13)
    c_13_br["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": br_pol_13, "registration": fx_c13["_alice_reg"]}
    v_13_br = sl.sign_envelope({**v_13["payload"], "contract_id": sl.object_id(c_13_br)}, [k_mod13["sk"]])
    ch_13_br = copy.deepcopy(fx_c13["chain"])
    ch_13_br["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_c13["_alice_reg"], br_pol_13,
        {"link": {"grant": fx_c13["_keys"]["alice_gr"]["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    add(
        "d26-fix13-hs405-branch-owner-overlap-refuse",
        ["SL-CONT-006"], "verdict",
        {"chain": ch_13_br, "contract": c_13_br, "verdict": v_13_br},
        "REFUSE", "WIRE_SIGNATURE",
        "D26-FIX-13 (H-S4-05): Party owner_policy kind='branch' containing moderator_key x-only MUST refuse WIRE_SIGNATURE.",
    )

    # 1d. H-S4-05: contract.seal ECDSA x-only overlapping moderator_key -> WIRE_SIGNATURE!
    c_13_cs = copy.deepcopy(c_13)
    c_13_cs["seal"]["script_policy"] = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(k_mod13["comp"], k_br_other["comp"])}
    v_13_cs = sl.sign_envelope({**v_13["payload"], "contract_id": sl.object_id(c_13_cs)}, [k_mod13["sk"]])
    add(
        "d26-fix13-hs405-contract-seal-ecdsa-overlap-refuse",
        ["SL-CONT-006"], "verdict",
        {"chain": copy.deepcopy(fx_c13["chain"]), "contract": c_13_cs, "verdict": v_13_cs},
        "REFUSE", "WIRE_SIGNATURE",
        "D26-FIX-13 (H-S4-05): contract.seal ECDSA pubkey x-coord overlapping moderator_key MUST refuse WIRE_SIGNATURE.",
    )

    # 1e. H-S4-14: Detached verify_termination with termination_branch="both_together" signed by only 1 party -> WIRE_SIGNATURE!
    c_13_bt = copy.deepcopy(fx_c13["bundle"]["contract"])
    _bt_k1, _bt_k2 = _kp("d26-w4-bt-k1"), _kp("d26-w4-bt-k2")
    c_13_bt["seal"]["script_policy"] = {"kind": "multisig", "m": 2, "pks": sorted([_bt_k1["comp"], _bt_k2["comp"]])}
    tm_bt_1 = sl.sign_envelope(
        {
            "contract_id": sl.object_id(c_13_bt), "genesis": GENESIS_MAIN,
            "issued_at": fx_c13["chain"]["now"] - 10, "network": "main",
            "reason": "unilateral-both-together", "termination_branch": "both_together",
            "type": "seallink-termination/1",
        },
        [fx_c13["_keys"]["alice_gr"]["sk"]],
    )
    add(
        "d26-fix13-hs414-detached-both-together-single-sig-refuse",
        ["SL-CONT-005"], "termination",
        {"chain": copy.deepcopy(fx_c13["chain"]), "contract": c_13_bt, "termination": tm_bt_1},
        "REFUSE", "CONTRACT_TERMS_MISMATCH",
        "D26-FIX-13 (H-S4-14): Detached verify_termination(termination_branch='both_together') without on-chain 0x08 co-spend MUST refuse CONTRACT_TERMS_MISMATCH.",
    )

    # 1f. H-S4-16: verify_termination with spend_txid neither confirmed nor in_mempool -> CHAIN_FRAME_INVALID!
    ch_13_stx = copy.deepcopy(fx_c13["chain"])
    stx_ghost = _h32("d26-w4-ghost-stx")
    cseal_13 = fx_c13["bundle"]["contract"]["seal"]
    tm_ep_1 = sl.sign_envelope(
        {
            "contract_id": sl.object_id(fx_c13["bundle"]["contract"]), "genesis": GENESIS_MAIN,
            "issued_at": fx_c13["chain"]["now"] - 10, "network": "main",
            "reason": "done", "termination_branch": "either_party", "type": "seallink-termination/1",
        },
        [fx_c13["_keys"]["alice_gr"]["sk"]],
    )
    ch_13_stx["txs"][stx_ghost] = {
        "in_mempool": False,
        "inputs": [rm.make_policy_input(cseal_13["txid"], cseal_13["vout"], cseal_13["script_policy"])],
        "opreturn_hex": sl.encode_opreturn(0x08, sl.content_addr(tm_ep_1)).hex(),
        "outputs": {},
    }
    add(
        "d26-fix13-hs416-termination-nonmempool-unconfirmed-stx-refuse",
        ["SL-CONT-005"], "termination",
        {"chain": ch_13_stx, "contract": fx_c13["bundle"]["contract"], "spend_txid": stx_ghost, "termination": tm_ep_1},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-13 (H-S4-16): verify_termination spend_txid with neither confirmed_height nor in_mempool==True MUST refuse CHAIN_FRAME_INVALID.",
    )

    # =========================================================================
    # 2. D26-FIX-14 (D26-FORK-3, CL-2, H-S5-05, H-XM-10, F-14/H-S5-01, H-S5-11)
    # =========================================================================
    def _mk_r85_case(
        tag: str,
        parent_caps: list[dict[str, Any]],
        tmpl_caps: list[dict[str, Any]],
        pools: list[dict[str, Any]],
        *,
        leaf_caps: list[dict[str, Any]] | None = None,
        leaf_exec_override: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        df = rm._delegation_fx()
        rg_p = copy.deepcopy(df["bundle"]["grants"][0]["payload"])
        cg_p = copy.deepcopy(df["bundle"]["grants"][1]["payload"])
        rg_p["capabilities"] = parent_caps
        rg_p["delegate"]["groups"][0]["template"]["capabilities"] = tmpl_caps
        rg_p["delegate"]["pools"] = pools
        rg_env = sl.sign_envelope(rg_p, [df["_keys"]["alice_gr"]["sk"]])
        rg_id = sl.object_id(rg_p)
        cg_p["parent"]["grant_id"] = rg_id
        cg_p["capabilities"] = leaf_caps if leaf_caps is not None else copy.deepcopy(tmpl_caps[:1])
        if leaf_exec_override is not None:
            cg_p["executor"] = leaf_exec_override
        cg_env = sl.sign_envelope(cg_p, [rm._kp("del-key")["sk"]])
        cg_id = sl.object_id(cg_p)
        itx_r = df["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        itx_c = df["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
        df["chain"]["txs"][itx_r]["opreturn_hex"] = sl.encode_opreturn(
            0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(rg_env), "grant_id": rg_id, "type": "seallink-issuance/1"}).hex()
        ).hex()
        df["chain"]["txs"][itx_c]["opreturn_hex"] = sl.encode_opreturn(
            0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(cg_env), "grant_id": cg_id, "type": "seallink-issuance/1"}).hex()
        ).hex()
        inv_p = copy.deepcopy(df["invocation"]["payload"])
        inv_p["nonce"] = _h32(f"d26-r85-n-{tag}")
        inv_p["proof_path"] = [{"grant_id": rg_id, "issuance_txid": itx_r}, {"grant_id": cg_id, "issuance_txid": itx_c}]
        inv_e = sl.sign_envelope(inv_p, [df["_keys"]["agent_req"]["sk"]])
        return {
            "bundle": {"grants": [rg_env, cg_env]},
            "chain": df["chain"],
            "executed_resource_path": df["executed_resource_path"],
            "executor_cfg": df["executor_cfg"],
            "invocation": inv_e,
            "journal": {"journal_id": _h32(f"d26-r85-j-{tag}")},
            "raw_input_hex": df["raw_input_hex"],
        }

    # 2a. CL-2 (D26-FORK-3(1)): Parent capability declares NO quota on seallink/count -> unbounded axis ADMITS!
    _q_cnt5 = {"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:tools", "unit": "calls", "window": "term"}
    _q_cnt10 = {**_q_cnt5, "max": "10"}
    _q_cnt20 = {**_q_cnt5, "max": "20"}
    _cap_unb_p = {"action": "agent/tool", "target": "station:id/station-a:tools", "where": {"tool_name": {"in": ["pytest", "ruff"]}}}
    _cap_cl2_t = {"action": "agent/tool", "quotas": [_q_cnt5], "target": "station:id/station-a:tools", "where": {"tool_name": {"eq": "pytest"}}}
    add(
        "d26-fix14-fork3-cl2-unbounded-parent-axis-admit",
        ["SL-GRNT-009"], "invocation",
        _mk_r85_case("cl2", [_cap_unb_p], [_cap_cl2_t], [_q_cnt10]),
        "ADMIT", None,
        "D26-FIX-14 (D26-FORK-3 / CL-2): Matched parent capability declaring no quota on seallink/count imposes no upper bound on that axis (2 rows * 5 <= pool 10) -> ADMIT.",
    )

    # 2b. H-S5-05(B) (D26-FORK-3(2)): Two parent caps each max=10 MUST cap pool_max at max(10,10)=10 (zero 2x amplification to 20 -> GRANT_CHILD_WIDER)!
    _cap_p10 = {"action": "agent/tool", "quotas": [_q_cnt10], "target": "station:id/station-a:tools", "where": {"tool_name": {"eq": "pytest"}}}
    add(
        "d26-fix14-fork3-hs505b-zero-kx-amplification-refuse",
        ["SL-GRNT-009"], "invocation",
        _mk_r85_case("kx", [_cap_p10, copy.deepcopy(_cap_p10)], [_cap_cl2_t], [_q_cnt20]),
        "REFUSE", "GRANT_CHILD_WIDER",
        "D26-FIX-14 (D26-FORK-3 / H-S5-05(B)): Duplicate parent capabilities (each max=10) MUST NOT sum to allow delegate.pools max=20 -> GRANT_CHILD_WIDER.",
    )

    # 2c. H-XM-10 (D26-FORK-3(1)): Orphan delegate.pools entry not present on any template capability -> GRANT_CHILD_WIDER!
    _q_orph = {"kind": "seallink/bytes", "max": "1024", "resource": "station:id/station-a:tools", "unit": "bytes", "window": "term"}
    add(
        "d26-fix14-fork3-hxm10-orphan-pool-refuse",
        ["SL-GRNT-009"], "invocation",
        _mk_r85_case("orph", [_cap_p10], [_cap_cl2_t], [_q_cnt5, _q_orph]),
        "REFUSE", "GRANT_CHILD_WIDER",
        "D26-FIX-14 (D26-FORK-3 / H-XM-10): Orphan delegate.pools entry whose (kind, resource, unit) appears on no template capability MUST refuse GRANT_CHILD_WIDER.",
    )

    # 2d. D26-FORK-3(3): >8 distinct ambiguous (|cands|>=2) equivalence classes -> normative GRANT_CHILD_WIDER (zero exponential blowup)!
    _pcaps_9 = [
        {"action": "agent/tool", "quotas": [{**_q_cnt5, "max": "100"}], "target": "station:id/station-a:tools", "where": {"tool_name": {"in": ["pytest", "ruff"]}}},
        {"action": "agent/tool", "quotas": [{**_q_cnt5, "max": "100"}], "target": "station:id/station-a:tools", "where": {"tool_name": {"in": ["pytest", "ruff"]}}},
    ]
    _tcaps_9 = [
        {"action": "agent/tool", "quotas": [{**_q_cnt5, "max": str(i + 1)}], "target": "station:id/station-a:tools", "where": {"tool_name": {"eq": "pytest"}}}
        for i in range(9)
    ]
    add(
        "d26-fix14-fork3-gt8-ambiguous-classes-refuse",
        ["SL-GRNT-009"], "invocation",
        _mk_r85_case("gt8", _pcaps_9, _tcaps_9, [{**_q_cnt5, "max": "100"}]),
        "REFUSE", "GRANT_CHILD_WIDER",
        "D26-FIX-14 (D26-FORK-3): >8 distinct ambiguous multi-candidate (tcap_qmap, cands) equivalence classes MUST deterministically refuse GRANT_CHILD_WIDER.",
    )

    # 2e. D26-FORK-3(3): Wrong leaf.executor checked strictly BEFORE Step 9 R8.5 -> GRANT_EXECUTOR_MISMATCH (not GRANT_CHILD_WIDER)!
    add(
        "d26-fix14-fork3-executor-before-r85-refuse",
        ["SL-GRNT-009"], "invocation",
        _mk_r85_case(
            "exfirst", [_cap_p10], [_cap_cl2_t], [_q_cnt20],
            leaf_exec_override={"key": _kp("d26-w4-wrong-exec")["xonly"], "name": "id/wrong-station"},
        ),
        "REFUSE", "GRANT_EXECUTOR_MISMATCH",
        "D26-FIX-14 (D26-FORK-3): leaf.executor authentication MUST execute strictly before Step 9 R8.5 -> GRANT_EXECUTOR_MISMATCH.",
    )

    # 2f. H-XM-10: Unknown custom reverse-DNS quota kind fails closed (QUOTA_EXCEEDED, never defaults to 1)!
    fx_cq = rm._base_invocation_fixture()
    gp_cq = copy.deepcopy(fx_cq["bundle"]["grants"][0]["payload"])
    gp_cq["capabilities"][0]["quotas"] = [{"kind": "org.example/widgets", "max": "10", "resource": "mailbox:id/alice:work", "unit": "widgets", "window": "term"}]
    rm._reanchor_grant(fx_cq, gp_cq)
    add(
        "d26-fix14-hxm10-unknown-custom-quota-failclosed-refuse",
        ["SL-GRNT-005"], "invocation",
        {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_cq["bundle"], "chain": fx_cq["chain"], "executor_cfg": fx_cq["executor_cfg"], "invocation": fx_cq["invocation"], "journal": {"journal_id": _h32("d26-w4-cq-j")}},
        "REFUSE", "QUOTA_EXCEEDED",
        "D26-FIX-14 (H-XM-10): Unrecognized custom reverse-DNS quota kind (org.example/widgets) MUST fail closed (never default to 1) -> QUOTA_EXCEEDED.",
    )

    # 2g. F-14 / H-S5-01: single_use revocation.seal.vout == 4294967295 (0xFFFFFFFF) violates SealVout -> WIRE_MEMBER!
    fx_su14 = rm._base_invocation_fixture()
    gp_su14 = copy.deepcopy(fx_su14["bundle"]["grants"][0]["payload"])
    gp_su14["revocation"] = {
        "construction": "W", "kind": "single_use", "mode": "seal",
        "seal": {"script_policy": {"keys": {"grantee": _kp("d26-su-g")["comp"], "issuer": _kp("d26-su-i")["comp"]}, "kind": "branch", "template": "single_use_1_of_2"}, "txid": _h32("d26-su-tx"), "vout": 4294967295},
    }
    add(
        "d26-fix14-f14-single-use-seal-vout-4294967295-refuse",
        ["SL-GRNT-004"], "raw_wire",
        {"expected_type": "seallink-grant/1", "object": sl.sign_envelope(gp_su14, [fx_su14["_keys"]["alice_gr"]["sk"]])},
        "REFUSE", "WIRE_MEMBER",
        "D26-FIX-14 (F-14 / H-S5-01): single_use revocation.seal.vout == 0xFFFFFFFF violates SealVout (<= 4294967294) -> WIRE_MEMBER.",
    )

    # 2h. H-S5-11: delegate.groups[].ranges first + count > 2^32 -> WIRE_CONSTRAINT!
    df_511 = rm._delegation_fx()
    rg_511 = copy.deepcopy(df_511["bundle"]["grants"][0]["payload"])
    rg_511["delegate"]["groups"][0]["ranges"][0]["first"] = 4294967290
    rg_511["delegate"]["groups"][0]["ranges"][0]["count"] = 10
    add(
        "d26-fix14-hs511-rows-uint32-overflow-refuse",
        ["SL-GRNT-009"], "raw_wire",
        {"expected_type": "seallink-grant/1", "object": sl.sign_envelope(rg_511, [df_511["_keys"]["alice_gr"]["sk"]])},
        "REFUSE", "WIRE_CONSTRAINT",
        "D26-FIX-14 (H-S5-11): delegate.groups[].ranges with first + count > 2^32 MUST refuse WIRE_CONSTRAINT at Step 9b.5.",
    )

    # =========================================================================
    # 3. D26-FIX-15 (ReadOnlyJournalOverlay, H-S5-08, P2-S5-01, H-S3-12, CL-3..5)
    # =========================================================================
    # 3a. H-S5-03: Unauthenticated invocation (forged sig) + spent root grant seal -> WIRE_SIGNATURE with ZERO journal writes/closures!
    fx_ov_inv = rm._base_invocation_fixture()
    g_sp_ov = fx_ov_inv["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
    sp_ov_tx = _h32("d26-w4-ov-sp")
    fx_ov_inv["chain"]["txs"][g_sp_ov["txid"]]["outputs"][str(g_sp_ov["vout"])]["spent_by_txid"] = sp_ov_tx
    fx_ov_inv["chain"]["txs"][sp_ov_tx] = {"confirmed_height": 749999, "inputs": [rm.make_policy_input(g_sp_ov["txid"], g_sp_ov["vout"], g_sp_ov["script_policy"])], "outputs": {}}
    inv_forged_ov = sl.sign_envelope(fx_ov_inv["invocation"]["payload"], [_kp("d26-w4-forger")["sk"]])
    add(
        "d26-fix15-hs503-unauth-invocation-zero-closure-writes-refuse",
        ["SL-GRNT-008"], "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"}, "bundle": fx_ov_inv["bundle"], "chain": fx_ov_inv["chain"],
            "executor_cfg": fx_ov_inv["executor_cfg"], "expect_zero_closures": True, "expect_zero_writes": True,
            "invocation": inv_forged_ov, "journal": {"journal_id": _h32("d26-w4-ov-ij")},
        },
        "REFUSE", "WIRE_SIGNATURE",
        "D26-FIX-15 (H-S5-03 / ReadOnlyJournalOverlay): Unauthenticated invocation carrying spent grant seal MUST refuse WIRE_SIGNATURE with zero journal writes/closures.",
    )

    # 3b. H-S4-08: Unauthenticated log_tracked credential (forged sig) + valid confirmed 0x14 checkpoint -> WIRE_SIGNATURE with ZERO log-head writes!
    eco_c15 = bd11._build_log_ecosystem("d26-w4-ovcred", role="cred", with_4_checkpoints=False)
    cred_p15 = copy.deepcopy(eco_c15["item_env"]["payload"])
    cred_bad15 = sl.sign_envelope(cred_p15, [_kp("d26-w4-badcred")["sk"]])
    cred_ca15 = sl.content_addr(cred_bad15)
    cred_oid15 = sl.object_id(cred_p15)
    b_ent15 = sl.log_entry_digest(0x01, cred_ca15)
    broot15, bproofs15 = sl.build_log_batch_root([b_ent15])
    cp15_p = {
        "batch_count": 1, "batch_root": broot15, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco_c15["gen_op"], "issuer": eco_c15["iss_role_pin"],
        "log_id": eco_c15["log_id"], "network": "main", "next_log_policy": eco_c15["seal_pol"],
        "next_log_vout": 1, "prev_log_outpoint": eco_c15["gen_op"], "role": "cred",
        "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp15_e = sl.sign_envelope(cp15_p, [eco_c15["iss_role"]["sk"]])
    cp15_tx = _h32("d26-w4-ovcred-cp1")
    ch_c15 = copy.deepcopy(eco_c15["chain_at_cp1"])
    ch_c15["txs"].pop(eco_c15["cp1_tx"], None)
    ch_c15["txs"][eco_c15["gen_op"]["txid"]]["outputs"]["0"]["spent_by_txid"] = cp15_tx
    ch_c15["txs"][cp15_tx] = {
        "confirmed_height": 749900,
        "inputs": [rm.make_policy_input(eco_c15["gen_op"]["txid"], 0, eco_c15["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp15_e)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk4(eco_c15["seal_pol"]), "value_sat": 9000}},
    }
    rm.normalize_chain_fixture(ch_c15)
    add(
        "d26-fix15-hs408-unauth-credential-zero-loghead-writes-refuse",
        ["SL-CONT-009", "SL-GRNT-008"], "credential",
        {
            "chain": ch_c15, "credential": cred_bad15, "expect_zero_writes": True,
            "journal": {"journal_id": _h32("d26-w4-ovcred-j")},
            "log_ctx": {
                "batch_proof": bproofs15[b_ent15], "checkpoint": cp15_e, "checkpoint_txid": cp15_tx,
                "smt_proof": sl.smt_prove({}, f"cred:{cred_oid15}|*"),
            },
        },
        "REFUSE", "WIRE_SIGNATURE",
        "D26-FIX-15 (H-S4-08 / ReadOnlyJournalOverlay): Forged log_tracked credential MUST refuse WIRE_SIGNATURE with zero log-head journal writes.",
    )

    # 3c. H-S5-08: Live recovery clearing fence (boundary_header_time > fenced_at + 7200) without confirmed ChainView proof -> CHAIN_FRAME_INVALID!
    add(
        "d26-fix15-hs508-recovery-no-chain-proof-refuse",
        ["SL-GRNT-008"], "journal_cas_fence",
        {
            "append_body": {"boundary_header_time": 1795220000 + 7201, "boundary_height": 749011, "fenced_at": 1795220000, "new_write_token": 1, "prev_write_token": 0},
            "append_kind": "recovery",
            "journal_id": _h32("d26-w4-rec-nochain"),
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-15 (H-S5-08): Live recovery entry clearing boundary_header_time > fenced_at + 7200 without confirmed ChainView header proof MUST refuse CHAIN_FRAME_INVALID.",
    )

    # 3d. H-S5-08: Second recovery entry with non-increasing new_write_token -> WIRE_INTEGER!
    # The first recovery is live, so it names the tip block and the token its writer holds.
    ch_wt = rm._base_invocation_fixture()["chain"]
    ch_wt["block_times"] = {str(ch_wt["tip_height"]): ch_wt["tip_median_time_past"]}
    add(
        "d26-fix15-hs508-recovery-nonincreasing-token-refuse",
        ["SL-GRNT-008"], "journal_cas_fence",
        {
            "append_body": {"boundary_header_time": 0, "boundary_height": 0, "fenced_at": 1795220010, "new_write_token": 2, "prev_write_token": 1},
            "append_kind": "recovery",
            "chain": ch_wt,
            "external_witness": {"active_write_token": 2, "commitment": sl.journal_commit_init(_h32("d26-w4-rec-wt"), "main", GENESIS_MAIN), "genesis": GENESIS_MAIN, "journal_id": _h32("d26-w4-rec-wt"), "network": "main", "pos": 0},
            "initial_entries": [{"body": {"block_hash": ch_wt["tip_hash"], "boundary_header_time": ch_wt["tip_median_time_past"], "boundary_height": ch_wt["tip_height"], "fenced_at": 1795220000, "new_write_token": 2, "prev_write_token": 1}, "kind": "recovery"}],
            "journal_id": _h32("d26-w4-rec-wt"),
            "write_token": 2,
        },
        "REFUSE", "WIRE_INTEGER",
        "D26-FIX-15 (H-S5-08): Second recovery entry with new_write_token <= previous recovery new_write_token MUST refuse WIRE_INTEGER.",
    )

    # 3e. P2-S5-01: Duplicate session-state op="close" on already-closed session_id -> SESSION_INVALID!
    _sid15 = _h32("d26-w4-sid15")
    _gid15 = _h32("d26-w4-gid15")
    _ss_op15 = {"body": {"expires_at": 1795221200, "grant_id": _gid15, "nonce": _h32("d26-w4-sn1"), "op": "open", "recorded_at": 1795220000, "request_id": _sid15, "session_id": _sid15, "slot_binding": "s1", "token_sha256": _h32("d26-w4-tok1")}, "kind": "session-state"}
    _ss_cl15 = {"body": {"expires_at": 1795221200, "grant_id": _gid15, "nonce": _h32("d26-w4-sn2"), "op": "close", "recorded_at": 1795220005, "request_id": _h32("d26-w4-rqcl1"), "session_id": _sid15, "slot_binding": "s1"}, "kind": "session-state"}
    add(
        "d26-fix15-p2s501-duplicate-session-close-refuse",
        ["SL-GRNT-013"], "journal_cas_fence",
        {
            "append_body": {**_ss_cl15["body"], "nonce": _h32("d26-w4-sn3"), "request_id": _h32("d26-w4-rqcl2")},
            "append_kind": "session-state",
            "initial_entries": [_ss_op15, _ss_cl15],
            "journal_id": _h32("d26-w4-dupcl-j"),
        },
        "REFUSE", "SESSION_INVALID",
        "D26-FIX-15 (P2-S5-01): Appending op='close' on an already-closed session_id MUST refuse SESSION_INVALID.",
        module="bearer-sessions",
    )

    # 3f. CL-3: session-state op="open" with request_id != session_id -> SESSION_INVALID!
    add(
        "d26-fix15-cl3-session-open-request-id-mismatch-refuse",
        ["SL-GRNT-013"], "journal_cas_fence",
        {
            "append_body": {**_ss_op15["body"], "request_id": _h32("d26-w4-wrong-req")},
            "append_kind": "session-state",
            "journal_id": _h32("d26-w4-cl3-j"),
        },
        "REFUSE", "SESSION_INVALID",
        "D26-FIX-15 (CL-3): session-state op='open' with request_id != session_id MUST refuse SESSION_INVALID.",
        module="bearer-sessions",
    )

    # 3g. CL-4: session-state entry under core-only module -> ACTION_UNSUPPORTED!
    add(
        "d26-fix15-cl4-session-state-core-module-refuse",
        ["SL-GRNT-013"], "journal_cas_fence",
        {"append_body": _ss_op15["body"], "append_kind": "session-state", "journal_id": _h32("d26-w4-cl4-j")},
        "REFUSE", "ACTION_UNSUPPORTED",
        "D26-FIX-15 (CL-4): Appending bearer-sessions journal entry ('session-state') under core-only enabled_modules MUST refuse ACTION_UNSUPPORTED.",
        module="core",
    )

    # 3h. H-S3-12: closure JournalEntry omitting observed_height -> WIRE_MEMBER!
    add(
        "d26-fix15-hs312-closure-missing-observed-height-refuse",
        ["SL-GRNT-008"], "journal_entry_wire",
        {"body": {"cause": "SEAL_SPENT", "observed_at": 1795220000, "subject": {"subject_id": _h32("d26-w4-cl-g"), "subject_kind": "grant"}}, "journal_id": _h32("d26-w4-cloh-j"), "kind": "closure"},
        "REFUSE", "WIRE_MEMBER",
        "D26-FIX-15 (H-S3-12): closure JournalEntry omitting mandatory observed_height MUST refuse WIRE_MEMBER.",
    )

    # =========================================================================
    # 4. D26-FIX-16 (F-04/H-S5-02, H-XM-03/H-S5-06/D26-FORK-6(1), D26-FORK-8(3),
    #    H-XM-09/H-S5-14, H-S5-12, H-XM-13, H-XM-15)
    # =========================================================================
    # 4a. F-04 / H-S5-02: agent/session op="halt" (zero-debit on starts=1 + duration=3600) -> 1st ADMIT, 2nd QUOTA_EXCEEDED!
    fx_h04 = rm._contract_fx()
    _starts_q = {"kind": "seallink/count", "max": "1", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}
    _dur_q = {"kind": "seallink/duration", "max": "3600", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"}
    _dur_cap = {"action": "agent/session", "quotas": [_starts_q, _dur_q], "target": "station:id/station-a:slot1"}
    c_h04 = copy.deepcopy(fx_h04["bundle"]["contract"])
    c0_h04 = {"machine_terms": {"capabilities": [_dur_cap]}, "text": "Halt-bounded session"}
    c0_salt_h04 = _h32("d26-w4-h04-s")
    c_h04["clause_commitments"] = [sl.clause_commit(c0_salt_h04, c0_h04)]
    cid_h04 = sl.object_id(c_h04)
    as_h04 = [
        sl.sign_envelope({"expires_at": fx_h04["chain"]["now"] + 180000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32("d26-w4-h04-a1"), "party_id": "client-1", "party_role": "client", "target_id": cid_h04, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_h04["_keys"]["alice_gr"]["sk"]]),
        sl.sign_envelope({"expires_at": fx_h04["chain"]["now"] + 180000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32("d26-w4-h04-a2"), "party_id": "worker-1", "party_role": "worker", "target_id": cid_h04, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_h04["_keys"]["agent_req"]["sk"]]),
    ]
    gp_h04 = copy.deepcopy(fx_h04["bundle"]["grants"][0]["payload"])
    gp_h04["contract_id"] = cid_h04
    gp_h04["capabilities"] = [_dur_cap]
    rm._reanchor_grant(fx_h04, gp_h04)
    gid_h04 = sl.object_id(gp_h04)
    itx_h04 = fx_h04["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    b_h04 = {
        "contract": c_h04, "contract_assents": as_h04,
        "disclosed_clauses": {"0": {"clause": c0_h04, "salt_hex": c0_salt_h04}},
        "grants": fx_h04["bundle"]["grants"],
    }
    rm.attach_assent_anchors(fx_h04["chain"], b_h04, as_h04, anchor_height=749500, tag="d26-w4-h04")
    rm.normalize_chain_fixture(fx_h04["chain"])
    _halt_args_h04 = {"config_sha256": c_h04["config_sha256"], "op": "halt", "session_slot": "slot1"}
    inv_h04_1 = sl.sign_envelope({**fx_h04["invocation"]["payload"], "action": "agent/session", "arguments": _halt_args_h04, "nonce": _h32("d26-w4-h04-n1"), "proof_path": [{"grant_id": gid_h04, "issuance_txid": itx_h04}], "target": "station:id/station-a:slot1"}, [fx_h04["_keys"]["agent_req"]["sk"]])
    inv_h04_2 = sl.sign_envelope({**inv_h04_1["payload"], "nonce": _h32("d26-w4-h04-n2")}, [fx_h04["_keys"]["agent_req"]["sk"]])
    add(
        "d26-fix16-f04-halt-duration-only-second-refuse",
        ["SL-GRNT-005"], "multi_step_journal",
        {
            "journal": {"journal_id": _h32("d26-w4-h04-j")},
            "steps": [
                {"bundle": b_h04, "chain": fx_h04["chain"], "executor_cfg": fx_h04["executor_cfg"], "invocation": inv_h04_1, "kind": "invocation", "label": "halt-1-admit", "want_refusal": None, "want_verdict": "ADMIT"},
                {"bundle": b_h04, "chain": fx_h04["chain"], "executor_cfg": fx_h04["executor_cfg"], "invocation": inv_h04_2, "kind": "invocation", "label": "halt-2-refuse", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D26-FIX-16 (F-04 / H-S5-02): agent/session op='halt' zero-debit ceiling (max(1, starts_ceiling)=1) admits 1st emergency halt and refuses 2nd halt with QUOTA_EXCEEDED.",
    )

    # 4b. H-XM-03 / P2-S5-02: verify_bearer_session on agent/session (requires_contract=True) grant lacking contract_id -> GRANT_CONTRACT_REQUIRED!
    fx_h03 = rm._contract_fx()
    gp_h03 = copy.deepcopy(fx_h03["bundle"]["grants"][0]["payload"])
    gp_h03.pop("contract_id", None)
    gp_h03["capabilities"] = [_dur_cap]
    rm._reanchor_grant(fx_h03, gp_h03)
    rm.normalize_chain_fixture(fx_h03["chain"])
    gid_h03 = sl.object_id(gp_h03)
    itx_h03 = fx_h03["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    tok_h03 = _h32("d26-w4-h03-tok")
    sid_h03 = _h32("d26-w4-h03-sid")
    add(
        "d26-fix16-hxm03-bearer-session-requires-contract-refuse",
        ["SL-GRNT-013"], "bearer_session",
        {
            "action": "agent/session",
            "arguments": _halt_args_h04,
            "chain": fx_h03["chain"], "executor_cfg": fx_h03["executor_cfg"],
            "grant_env": fx_h03["bundle"]["grants"][0],
            "journal": {
                "initial_entries": [{
                    "body": {
                        "expires_at": fx_h03["chain"]["now"] + 300, "grant_id": gid_h03, "nonce": _h32("d26-w4-h03-n"),
                        "op": "open", "proof_path": [{"grant_id": gid_h03, "issuance_txid": itx_h03}],
                        "quotas": [_starts_q, _dur_q], "recorded_at": fx_h03["chain"]["now"],
                        "request_id": sid_h03, "root_recent_height": 749990, "session_id": sid_h03,
                        "slot_binding": "slot:h03", "token_sha256": sl.sha256(tok_h03.encode("utf-8")).hex(),
                    },
                    "kind": "session-state",
                }],
                "journal_id": _h32("d26-w4-h03-j"),
            },
            "slot_binding": "slot:h03", "target": "station:id/station-a:slot1", "token": tok_h03,
        },
        "REFUSE", "GRANT_CONTRACT_REQUIRED",
        "D26-FIX-16 (H-XM-03 / P2-S5-02): verify_bearer_session for requires_contract action (agent/session) on grant lacking contract_id MUST refuse GRANT_CONTRACT_REQUIRED.",
        module="bearer-sessions",
    )

    # 4c. D26-FORK-6(1) (C2-02): verify_session_open aligned to Risk Class 2 (5400s freshness -> 4000s tip age ADMITS)!
    fx_so4 = rm._base_invocation_fixture()
    gp_so4 = copy.deepcopy(fx_so4["bundle"]["grants"][0]["payload"])
    gp_so4["capabilities"] = [{"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "calls", "window": "term"}], "target": "mailbox:id/alice:work"}]
    rm._reanchor_grant(fx_so4, gp_so4)
    gid_so4 = sl.object_id(gp_so4)
    itx_so4 = fx_so4["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    ch_so4 = copy.deepcopy(fx_so4["chain"])
    ch_so4["tip_header_time"] = ch_so4["now"] - 4000
    ch_so4["tip_first_sight"] = ch_so4["now"] - 4000
    ch_so4["tip_median_time_past"] = ch_so4["now"] - 4000
    ch_so4["block_times"] = {k: min(v, ch_so4["tip_median_time_past"]) for k, v in ch_so4.get("block_times", {}).items()}
    so_4k = sl.sign_envelope(
        {
            "executor": gp_so4["executor"], "exp": ch_so4["now"] + 600, "genesis": GENESIS_MAIN,
            "iat": ch_so4["now"] - 10, "network": "main", "nonce": _h32("d26-w4-so4-n"), "op": "open",
            "proof_path": [{"grant_id": gid_so4, "issuance_txid": itx_so4}], "quotas": gp_so4["capabilities"][0]["quotas"],
            "slot_binding": "slot:d26-so4", "type": "seallink-session-open/1",
        },
        [fx_so4["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d26-fix16-fork6-session-open-risk-class2-4000s-admit",
        ["SL-GRNT-013", "SL-LDGR-008"], "session_lifecycle",
        {
            "executor_cfg": fx_so4["executor_cfg"],
            "journal": {"journal_id": _h32("d26-w4-so4-j")},
            "steps": [{"bundle": fx_so4["bundle"], "chain": ch_so4, "kind": "session_open", "label": "open-4000s-rc2", "session_open": so_4k, "want_refusal": None, "want_verdict": "ADMIT"}],
        },
        "ADMIT", None,
        "D26-FIX-16 (D26-FORK-6(1) / C2-02): verify_session_open evaluates chain freshness at Risk Class 2 (5400s), admitting 4000s tip age.",
        module="bearer-sessions",
    )

    # 4d. D28-FORK-3: predecessor activation needs an explicit confirmed spend.
    mf4 = mc6._mk_mig_fx("d26w4-f8", now_base=1795220010)
    k_p8 = _kp("d26-w4-mig-pseal")
    pol_p8 = {"kind": "key", "pk": k_p8["comp"]}
    tx_p8 = _h32("d26-w4-mig-pseal-tx")
    sp_p8 = _h32("d28-mig-spend")
    mf4["chain"]["txs"][sp_p8] = {
        "confirmed_height": 749001,
        "inputs": [rm.make_policy_input(tx_p8, 0, pol_p8)],
        "outputs": {},
    }
    mf4["chain"]["txs"][tx_p8] = {
        "confirmed_height": 749000,
        "outputs": {"0": {"spent_by_txid": sp_p8, "script_pubkey_hex": _spk4(pol_p8), "value_sat": 1000}},
    }
    f_p8 = copy.deepcopy(mf4["_f_stmt_p"])
    f_p8["subject"]["predecessor_grant_seals"] = [{"script_policy": pol_p8, "txid": tx_p8, "vout": 0}]
    f_e8 = sl.sign_envelope(f_p8, [mf4["_src_rk"]["sk"]])
    acc_p8 = copy.deepcopy(mf4["dest_accept_stmt"]["payload"])
    acc_p8["subject"]["fencing_statement_id"] = sl.object_id(f_p8)
    acc_e8 = sl.sign_envelope(acc_p8, [mf4["_dst_rk"]["sk"]])
    add(
        "d26-fix16-fork8-migration-absent-utxo-confirmed-admit",
        ["SL-SERV-003", "SL-LDGR-011"], "migration",
        {
            "chain": mf4["chain"], "dest_accept_stmt": acc_e8,
            "export_bundle": {**mf4["export_bundle"], "fencing_statement": f_e8},
            "holder_assent": mf4["holder_assent"], "journal": {"journal_id": _h32("d26-w4-f8-j")},
            "local_executor_pin": mf4["local_executor_pin"], "manifests": mf4["manifests"],
            "migration": mf4["migration"], "mode": "activate",
        },
        "ADMIT", None,
        "D28-FORK-3: Activation accepts a confirmed Profile W spend of the predecessor grant seal at sufficient depth.",
        module="service-migration",
    )

    # 4e. H-XM-09: verify_federation_disclosure omitting mandatory policy.local_executor_key -> FEDERATION_POLICY_DENIED!
    ff_h9 = mc6._mk_fed_fx("d26w4-hxm09")
    pol_h9_no_k = {k: v for k, v in ff_h9["policy"].items() if k != "local_executor_key"}
    add(
        "d26-fix16-hxm09-federation-missing-local-exec-key-refuse",
        ["SL-SERV-004"], "federation",
        {"chain": ff_h9["chain"], "grant": ff_h9["grant"], "journal": {"journal_id": _h32("d26-w4-h9-j")}, "peer_ctx": ff_h9["peer_ctx"], "policy": pol_h9_no_k},
        "REFUSE", "FEDERATION_POLICY_DENIED",
        "D26-FIX-16 (H-XM-09): verify_federation_disclosure omitting mandatory policy.local_executor_key MUST refuse FEDERATION_POLICY_DENIED.",
        module="federated-screening",
    )

    # 4f. H-S5-14: Phase-1 federated screening durably meters max_screening_cap=2 across calls (1st ADMIT, 2nd ADMIT, 3rd FEDERATION_POLICY_DENIED)!
    ff_14 = mc6._mk_fed_fx("d26w4-hs514")
    gp_f14 = copy.deepcopy(ff_14["_gp"])
    gp_f14["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "2", "resource": "mail/read", "unit": "count", "window": "term"}]
    g_f14 = sl.sign_envelope(gp_f14, [ff_14["_alice_gr"]["sk"]])
    ff_14["chain"]["txs"][ff_14["_itx"]]["opreturn_hex"] = sl.encode_opreturn(
        0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(g_f14), "grant_id": sl.object_id(gp_f14), "type": "seallink-issuance/1"}).hex()
    ).hex()
    rm.normalize_chain_fixture(ff_14["chain"])
    pol_f14 = {**ff_14["policy"], "max_screening_cap": 2}
    add(
        "d26-fix16-hs514-federation-screening-cap-durable-metering-refuse",
        ["SL-SERV-004"], "multi_step_journal",
        {
            "journal": {"journal_id": _h32("d26-w4-f14-j")},
            "steps": [
                {"chain": ff_14["chain"], "grant": g_f14, "kind": "federation", "label": "scr-1-admit", "peer_ctx": ff_14["peer_ctx"], "policy": pol_f14, "want_refusal": None, "want_verdict": "ADMIT"},
                {"chain": ff_14["chain"], "grant": g_f14, "kind": "federation", "label": "scr-2-admit", "peer_ctx": ff_14["peer_ctx"], "policy": pol_f14, "want_refusal": None, "want_verdict": "ADMIT"},
                {"chain": ff_14["chain"], "grant": g_f14, "kind": "federation", "label": "scr-3-cap-refuse", "peer_ctx": ff_14["peer_ctx"], "policy": pol_f14, "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D26-FIX-16 (H-S5-14): Phase-1 federated screening durably meters max_screening_cap in FencedJournal (1st & 2nd ADMIT, 3rd QUOTA_EXCEEDED).",
        module="federated-screening",
    )

    # 4g. H-S5-12: mail/read with NO where clause and actual_message_meta={} (missing "folder") -> INVOKE_CONSTRAINT_FAILED!
    fx_mr12 = rm._base_invocation_fixture()
    gp_mr12 = copy.deepcopy(fx_mr12["bundle"]["grants"][0]["payload"])
    gp_mr12["capabilities"][0].pop("where", None)
    rm._reanchor_grant(fx_mr12, gp_mr12)
    add(
        "d26-fix16-hs512-mail-read-missing-folder-meta-refuse",
        ["SL-GRNT-005"], "invocation",
        {"actual_message_meta": {}, "bundle": fx_mr12["bundle"], "chain": fx_mr12["chain"], "executor_cfg": fx_mr12["executor_cfg"], "invocation": fx_mr12["invocation"], "journal": {"journal_id": _h32("d26-w4-mr12-j")}},
        "REFUSE", "INVOKE_CONSTRAINT_FAILED",
        "D26-FIX-16 (H-S5-12): mail/read MUST unconditionally require 'folder' in actual_message_meta even when capability.where is absent -> INVOKE_CONSTRAINT_FAILED.",
    )

    # 4h. H-XM-13: verify_statement for root-rotate omitting local_host_id -> DEVICE_UNAUTHORIZED!
    fx_rr13 = rm._base_invocation_fixture()
    st_rr13 = sl.sign_envelope(
        {
            "genesis": GENESIS_MAIN,
            "issuer": {"name": "id/alice", "owner_policy": fx_rr13["_alice_owner_pol"], "registration": fx_rr13["_alice_reg"]},
            "network": "main", "not_after": fx_rr13["chain"]["now"] + 3600, "not_before": fx_rr13["chain"]["now"] - 10,
            "seq": 1, "statement_kind": "root-rotate",
            "subject": {"host_id": "id/station-a", "new_role_policy": {"m": 1, "pks": [_kp("d26-w4-rr-new")["xonly"]]}},
            "type": "seallink-statement/1",
        },
        [fx_rr13["_keys"]["alice_gr"]["sk"]],
    )
    add(
        "d26-fix16-hxm13-root-rotate-missing-local-host-id-refuse",
        ["SL-IDEN-012"], "statement",
        {"chain": fx_rr13["chain"], "statement": st_rr13},
        "REFUSE", "DEVICE_UNAUTHORIZED",
        "D26-FIX-16 (H-XM-13): verify_statement on own-host-only kind (root-rotate) omitting local_host_id MUST fail closed DEVICE_UNAUTHORIZED.",
    )

    # 4i. H-XM-15: BucketIdStr leading zero ("blk:000100") on reservation JournalEntry -> WIRE_MEMBER!
    add(
        "d26-fix16-hxm15-bucket-id-leading-zero-refuse",
        ["SL-GRNT-008"], "journal_entry_wire",
        {
            "body": {
                "action": "mail/read", "expires_at": 1795220300, "grant_id": _h32("d26-w4-bkt-g"),
                "invocation_id": _h32("d26-w4-bkt-i"), "nonce": _h32("d26-w4-bkt-n"), "recorded_at": 1795220000,
                "reservations": [{"account": "own", "amount": "1", "bucket_id": "blk:000100", "grant_id": _h32("d26-w4-bkt-g"), "quota_kind": "seallink/count", "resource": "mail/read", "unit": "calls", "window": "blocks:10"}],
            },
            "journal_id": _h32("d26-w4-bkt-j"), "kind": "reservation",
        },
        "REFUSE", "WIRE_MEMBER",
        "D26-FIX-16 (H-XM-15): Leading-zero BucketIdStr 'blk:000100' MUST refuse WIRE_MEMBER.",
    )

    # 4j. H-XM-15: log-head with max_seq=4096 and terminal=False -> WIRE_MEMBER!
    add(
        "d26-fix16-hxm15-log-head-4096-nonterminal-refuse",
        ["SL-LDGR-012"], "journal_entry_wire",
        {
            "body": {
                "block_hash": _h32("d26-w4-lh-bh"), "checkpoint_id": _h32("d26-w4-lh-cid"),
                "checkpoint_object_id": _h32("d26-w4-lh-oid"), "checkpoint_state_id": _h32("d26-w4-lh-sid"),
                "checkpoint_txid": _h32("d26-w4-lh-tx"), "checkpoints_peaks": [],
                "checkpoints_root": _h32("d26-w4-lh-cr"), "confirmed_height": 749000,
                "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
                "issuer_name": "id/issuer", "issuer_registration": {"txid": _h32("d26-w4-lh-reg"), "vout": 0},
                "log_id": _h32("d26-w4-lh-lid"), "log_root_height": 748000, "max_seq": 4096,
                "next_log_outpoint": {"txid": _h32("d26-w4-lh-tx"), "vout": 1},
                "next_log_policy": {"kind": "key", "pk": _kp("d26-w4-lh-pk")["comp"]},
                "role": "notary", "terminal": False,
            },
            "journal_id": _h32("d26-w4-lh-j"), "kind": "log-head",
        },
        "REFUSE", "WIRE_MEMBER",
        "D26-FIX-16 (H-XM-15): log-head JournalEntry with max_seq=4096 and terminal=False MUST refuse WIRE_MEMBER.",
    )

    # =========================================================================
    # 5. Wave 4 Verifier Deep-Probe Hardening Regressions (Defects #1..#4)
    # =========================================================================
    # 5a. Defect #1 (D26-FORK-8(3)): Unspent predecessor_grant_seal with bogus spend hint pointing to empty-inputs tx -> SERVICE_MIGRATION_INVALID!
    mf4_bog = mc6._mk_mig_fx("d26w4-boghint", now_base=1795220010)
    k_pbog = _kp("d26-w4-mig-pbog")
    pol_pbog = {"kind": "key", "pk": k_pbog["comp"]}
    tx_pbog = _h32("d26-w4-mig-pbog-tx")
    tx_bog_sp = _h32("d26-w4-mig-bogsp-tx")
    mf4_bog["chain"]["txs"][tx_pbog] = {
        "confirmed_height": 749000,
        "outputs": {"0": {"script_pubkey_hex": _spk4(pol_pbog), "value_sat": 1000}},
    }
    mf4_bog["chain"]["txs"][tx_bog_sp] = {"confirmed_height": 749500, "inputs": [], "outputs": {}}
    f_pbog = copy.deepcopy(mf4_bog["_f_stmt_p"])
    f_pbog["subject"]["predecessor_grant_seals"] = [{"script_policy": pol_pbog, "txid": tx_pbog, "vout": 0}]
    f_ebog = sl.sign_envelope(f_pbog, [mf4_bog["_src_rk"]["sk"]])
    acc_pbog = copy.deepcopy(mf4_bog["dest_accept_stmt"]["payload"])
    acc_pbog["subject"]["fencing_statement_id"] = sl.object_id(f_pbog)
    acc_ebog = sl.sign_envelope(acc_pbog, [mf4_bog["_dst_rk"]["sk"]])
    add(
        "d26-fix16-fork8-migration-bogus-spend-hint-unspent-refuse",
        ["SL-SERV-003", "SL-LDGR-011"], "migration",
        {
            "chain": mf4_bog["chain"], "dest_accept_stmt": acc_ebog,
            "export_bundle": {
                **mf4_bog["export_bundle"],
                "fencing_statement": f_ebog,
                "predecessor_seal_spend_hints": {f"{tx_pbog}:0": tx_bog_sp},
            },
            "holder_assent": mf4_bog["holder_assent"], "journal": {"journal_id": _h32("d26-w4-boghint-j")},
            "local_executor_pin": mf4_bog["local_executor_pin"], "manifests": mf4_bog["manifests"],
            "migration": mf4_bog["migration"], "mode": "activate",
        },
        "REFUSE", "SERVICE_MIGRATION_INVALID",
        "D26-FIX-16 (D26-FORK-8(3)): Unspent predecessor grant seal with spend hint pointing to a tx with empty inputs (not spending the seal) MUST refuse SERVICE_MIGRATION_INVALID.",
        module="service-migration",
    )

    # 5b. Defect #2 (D26-FORK-3(3)): Order-independent R8.5 fixed-point propagation — [g_ambig, g_unambig] collapses 9 multi-cand classes to unit on P1 -> ADMIT!
    df_perm = rm._delegation_fx()
    rg_perm_p = copy.deepcopy(df_perm["bundle"]["grants"][0]["payload"])
    cg_perm_p = copy.deepcopy(df_perm["bundle"]["grants"][1]["payload"])
    _qp_10 = {"kind": "seallink/count", "max": "10", "resource": "station:id/station-a:tools", "unit": "calls", "window": "term"}
    _qp_100 = {"kind": "seallink/count", "max": "100", "resource": "station:id/station-a:tools", "unit": "calls", "window": "term"}
    rg_perm_p["capabilities"] = [
        {"action": "agent/tool", "quotas": [_qp_10], "target": "station:id/station-a:tools", "where": {"tool_name": {"in": ["pytest", "ruff"]}}},
        {"action": "agent/tool", "quotas": [_qp_100], "target": "station:id/station-a:tools", "where": {"tool_name": {"eq": "pytest"}}},
    ]
    _base_grp = copy.deepcopy(rg_perm_p["delegate"]["groups"][0])
    _r0_tx = _base_grp["ranges"][0]["txid"]
    _r0_sp = _base_grp["ranges"][0]["script_policy"]
    _grp_ambig = {
        "ranges": [{"count": 1, "first": 0, "script_policy": _r0_sp, "txid": _r0_tx}],
        "template": {
            **_base_grp["template"],
            "capabilities": [
                {"action": "agent/tool", "quotas": [{"kind": "seallink/count", "max": str(i + 1), "resource": "station:id/station-a:tools", "unit": "calls", "window": "term"}], "target": "station:id/station-a:tools", "where": {"tool_name": {"eq": "pytest"}}}
                for i in range(9)
            ],
        },
    }
    _grp_unambig = {
        "ranges": [{"count": 1, "first": 1, "script_policy": _r0_sp, "txid": _r0_tx}],
        "template": {
            **_base_grp["template"],
            "capabilities": [{"action": "agent/tool", "quotas": [_qp_10], "target": "station:id/station-a:tools", "where": {"tool_name": {"eq": "ruff"}}}],
        },
    }
    rg_perm_p["delegate"]["groups"] = [_grp_ambig, _grp_unambig]
    rg_perm_p["delegate"]["pools"] = [{"kind": "seallink/count", "max": "55", "resource": "station:id/station-a:tools", "unit": "calls", "window": "term"}]
    rg_perm_e = sl.sign_envelope(rg_perm_p, [df_perm["_keys"]["alice_gr"]["sk"]])
    rg_perm_id = sl.object_id(rg_perm_p)
    cg_perm_p["parent"]["grant_id"] = rg_perm_id
    cg_perm_p["capabilities"] = [copy.deepcopy(_grp_ambig["template"]["capabilities"][0])]
    cg_perm_e = sl.sign_envelope(cg_perm_p, [rm._kp("del-key")["sk"]])
    cg_perm_id = sl.object_id(cg_perm_p)
    _p_itx_p = df_perm["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    _c_itx_p = df_perm["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    df_perm["chain"]["txs"][_p_itx_p]["opreturn_hex"] = sl.encode_opreturn(
        0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(rg_perm_e), "grant_id": rg_perm_id, "type": "seallink-issuance/1"}).hex()
    ).hex()
    df_perm["chain"]["txs"][_c_itx_p]["opreturn_hex"] = sl.encode_opreturn(
        0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(cg_perm_e), "grant_id": cg_perm_id, "type": "seallink-issuance/1"}).hex()
    ).hex()
    inv_perm_e = sl.sign_envelope(
        {**df_perm["invocation"]["payload"], "nonce": _h32("d26-w4-perm-n"), "proof_path": [{"grant_id": rg_perm_id, "issuance_txid": _p_itx_p}, {"grant_id": cg_perm_id, "issuance_txid": _c_itx_p}]},
        [df_perm["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d26-fix14-fork3-r85-permutation-invariance-admit",
        ["SL-GRNT-009"], "invocation",
        {
            "bundle": {"grants": [rg_perm_e, cg_perm_e]}, "chain": df_perm["chain"],
            "executed_resource_path": df_perm["executed_resource_path"], "executor_cfg": df_perm["executor_cfg"],
            "invocation": inv_perm_e, "journal": {"journal_id": _h32("d26-w4-perm-j")},
            "raw_input_hex": df_perm["raw_input_hex"],
        },
        "ADMIT", None,
        "D26-FIX-14 (D26-FORK-3(3)): R8.5 Pass-1 + Pass-2 fixed-point unit propagation collapses 9 multi-candidate classes onto P1 even when [g_ambig, g_unambig] appears before g_unambig -> ADMIT.",
    )

    # 5c. Defect #3 (D26-FORK-2): _verify_contract_and_framework forwards bundle["manifests"] to verify_contract_assents so dormant link.grant={"p":H} disclosed in manifest ADMITS!
    fx_dm = rm._contract_fx()
    k_mod_dm = _kp("d26-w4-dm-mod")
    al_pol_dm = {"m": 1, "pks": [fx_dm["_keys"]["alice_gr"]["xonly"]]}
    al_pol_dm_h = sl.sha256(sl.jcs_encode(al_pol_dm)).hex()
    al_man_dm = {
        "network": "main", "owner": "id/alice", "seq": 1,
        "role_policies": {"grant": al_pol_dm},
        "type": "seallink-manifest/1",
    }
    al_man_dm_h = sl.content_addr(al_man_dm)
    c_dm = copy.deepcopy(fx_dm["bundle"]["contract"])
    c_dm["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": fx_dm["_alice_owner_pol"], "registration": fx_dm["_alice_reg"]}
    c_dm["moderation"] = {"moderator_key": k_mod_dm["xonly"], "moderator_kind": "agent", "rules_sha256": _h32("d26-w4-dm-r")}
    cid_dm = sl.object_id(c_dm)
    as_dm = [
        sl.sign_envelope({"expires_at": fx_dm["chain"]["now"] + 180000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32("d26-w4-dm-a1"), "party_id": "client-1", "party_name": "id/alice", "party_role": "client", "target_id": cid_dm, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_dm["_keys"]["alice_gr"]["sk"]]),
        sl.sign_envelope({"expires_at": fx_dm["chain"]["now"] + 180000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32("d26-w4-dm-a2"), "party_id": "worker-1", "party_role": "worker", "target_id": cid_dm, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_dm["_keys"]["agent_req"]["sk"]]),
    ]
    gp_dm = copy.deepcopy(fx_dm["bundle"]["grants"][0]["payload"])
    gp_dm["contract_id"] = cid_dm
    rm._reanchor_grant(fx_dm, gp_dm)
    fx_dm["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_dm["_alice_reg"], fx_dm["_alice_owner_pol"],
        {"link": {"grant": {"p": al_pol_dm_h}}, "m": {"h": al_man_dm_h, "s": 1}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    b_dm = {
        **fx_dm["bundle"],
        "contract": c_dm, "contract_assents": as_dm,
        "manifests": {al_man_dm_h: al_man_dm},
    }
    rm.attach_assent_anchors(fx_dm["chain"], b_dm, as_dm, anchor_height=749500, tag="d26-w4-dm")
    rm.normalize_chain_fixture(fx_dm["chain"])
    inv_dm = sl.sign_envelope(
        {
            **fx_dm["invocation"]["payload"],
            "action": "agent/session",
            "arguments": {"config_sha256": c_dm["config_sha256"], "op": "start", "session_slot": "slot1"},
            "nonce": _h32("d26-w4-dm-inv"),
            "proof_path": [{"grant_id": sl.object_id(gp_dm), "issuance_txid": fx_dm["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}],
            "target": "station:id/station-a:slot1",
        },
        [fx_dm["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d26-fix13-fork2-invocation-dormant-hash-manifest-disclosed-admit",
        ["SL-CONT-006", "SL-GRNT-004"], "invocation",
        {"bundle": b_dm, "chain": fx_dm["chain"], "executor_cfg": fx_dm["executor_cfg"], "invocation": inv_dm, "journal": {"journal_id": _h32("d26-w4-dm-j")}},
        "ADMIT", None,
        "D26-FIX-13 (D26-FORK-2): _verify_contract_and_framework forwards bundle['manifests'] to verify_contract_assents so dormant link.grant={'p':H} disclosed via manifest ADMITS.",
    )

    # 5d. Defect #4a (H-S5-08): Live recovery clearing fence against foreign-chain (regtest) ChainView on main journal -> CHAIN_MISMATCH!
    ch_reg_4a = copy.deepcopy(fx_c13["chain"])
    ch_reg_4a["network"] = "regtest"
    ch_reg_4a["genesis"] = _h32("d26-w4-regtest-gen")
    ch_reg_4a["tip_header_time"] = 1795220000 + 8000
    ch_reg_4a["tip_median_time_past"] = 1795220000 + 8000
    ch_reg_4a["tip_first_sight"] = 1795220000 + 8000
    ch_reg_4a["now"] = 1795220000 + 8000
    ch_reg_4a["clock_watermark"] = 1795220000 + 7900
    ch_reg_4a["txs"] = {}
    ch_reg_4a["names"] = {}
    ch_reg_4a.pop("name_registrations", None)
    ch_reg_4a["blocks"] = {ch_reg_4a["tip_hash"]: ch_reg_4a["tip_height"]}
    ch_reg_4a["block_times"] = {"749011": 1795220000 + 7201}
    add(
        "d26-fix15-hs508-recovery-foreign-chain-refuse",
        ["SL-GRNT-008"], "journal_cas_fence",
        {
            "append_body": {"boundary_header_time": 1795220000 + 7201, "boundary_height": 749011, "fenced_at": 1795220000, "new_write_token": 1, "prev_write_token": 0},
            "append_kind": "recovery",
            "chain": ch_reg_4a,
            "chain_scope": ["main", GENESIS_MAIN],
            "journal_id": _h32("d26-w4-rec-fchain"),
        },
        "REFUSE", "CHAIN_MISMATCH",
        "D26-FIX-15 (H-S5-08): Live recovery clearing boundary against foreign-chain ChainView MUST refuse CHAIN_MISMATCH.",
        normalize_chain=False,
    )

    # 5e. Defect #4b (H-S5-08): Live boundary with block_height > chain.tip_height -> CHAIN_FRAME_INVALID!
    ch_bnd_4b = copy.deepcopy(fx_c13["chain"])
    ch_bnd_4b["tip_height"] = 750010
    ch_bnd_4b["tip_header_time"] = 1795220000 + 8000
    ch_bnd_4b["tip_median_time_past"] = 1795220000 + 8000
    ch_bnd_4b["tip_first_sight"] = 1795220000 + 8000
    ch_bnd_4b["now"] = 1795220000 + 8000
    ch_bnd_4b["clock_watermark"] = 1795220000 + 7900
    ch_bnd_4b.setdefault("blocks", {})[_h32("d26-w4-b-future")] = 750011
    ch_bnd_4b.setdefault("block_times", {})["750011"] = 1795220000 + 7201
    ch_bnd_4b["blocks"][_h32("d26-749010")] = 750009
    ch_bnd_4b["block_times"]["750009"] = 1795220000 + 7200
    add(
        "d26-fix15-hs508-boundary-above-tip-refuse",
        ["SL-GRNT-008"], "journal_cas_fence",
        {
            "append_body": {"block_hash": _h32("d26-w4-b-future"), "block_height": 750011, "header_time": 1795220000 + 7201},
            "append_kind": "boundary",
            "chain": ch_bnd_4b,
            "initial_entries": [{"body": {"block_hash": _h32("d26-749010"), "boundary_header_time": 1795220000 + 7200, "boundary_height": 750009, "fenced_at": 1795220000, "new_write_token": 1, "prev_write_token": 0}, "kind": "recovery"}],
            "journal_id": _h32("d26-w4-bnd-above-tip"),
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-15 (H-S5-08): Live boundary clearing recovery fence with block_height > chain.tip_height MUST refuse CHAIN_FRAME_INVALID.",
        normalize_chain=False,
        allow_malformed_chain=True,
    )


def add_draft26_conformance_cases(add: Callable[..., None]) -> None:
    _add_wave1_core_cases(add)
    _add_wave2_log_cases(add)
    _add_wave3_origin_chain_spv_cases(add)
    _add_wave4_contracts_r85_journal_modules_cases(add)
