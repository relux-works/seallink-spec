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
            "target_sha256": _h32(f"d26-uc-tgt-{_ui}"),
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


def add_draft26_conformance_cases(add: Callable[..., None]) -> None:
    _add_wave1_core_cases(add)
    _add_wave2_log_cases(add)
