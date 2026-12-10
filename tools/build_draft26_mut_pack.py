#!/usr/bin/env python3
"""
v1.0.0-draft.26 Portable Mutation Closure & PoC/CL Conformance Pack (D26-FIX-19).

Compact, physically coherent, schema-valid portable conformance vectors covering:
  - Paired positive/negative controls for CL-1..CL-5
  - High-impact Class I/II PoC regressions from R25-1..R25-5
  - Monotonic portable `--vectors-only` AST mutation coverage on `seallink_verifier.py`
    (>= 84.5% overall, >= 80.0% on touched lines vs draft.25, 0 exceptions, 0 timeouts)
    while keeping all 3 domain-sharded security conformance files well below 55 MiB.
"""

from __future__ import annotations

import copy
import json
from typing import Any, Callable

import build_d19_mut_c6 as mc6
import build_draft22_suite as bd22
import build_draft24_suite as bd24
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
GENESIS_REGTEST = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
_h32 = rm._h32
_kp = rm._kp
_spk_hex = rm._spk_hex
_flip_hex64 = bd24._flip_hex64
_issuance_digest = bd24._issuance_digest
_name_upd = bd24._name_upd


def _sig_set(dig: bytes, kp: dict[str, Any]) -> dict[str, Any]:
    return {"policy": {"m": 1, "pks": [kp["xonly"]]}, "sigs": [{"pk": kp["xonly"], "sig": sl.schnorr_sign(dig, kp["sk"])}]}


def _card(
    transports: list[dict[str, str]] | None = None,
    links: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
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
        "transports": transports or [],
        "type": "seallink-card/1",
    }
    if links is not None:
        c["links"] = links
    return c


def _fenced_journal_seed(tag: str) -> dict[str, Any]:
    jid = _h32(f"d26m-fj-{tag}")
    return {
        "chain_scope": ["main", GENESIS_MAIN],
        "journal_id": jid,
        "pos": 0,
        "witness_commitment": _h32(f"d26m-fwc-{tag}"),
        "witness_journal_id": jid,
        "witness_pos": 2,
    }


def _materialize_opreturn_outputs(chain: dict[str, Any]) -> None:
    """D27-FIX-02: Materialize any legacy tx opreturn_hex into an indexed value_sat=0 output and remove bare opreturn_hex."""
    for tx in (chain.get("txs") or {}).values():
        if not isinstance(tx, dict):
            continue
        opret = tx.get("opreturn_hex")
        if not isinstance(opret, str) or not opret:
            continue
        outs = tx.setdefault("outputs", {})
        if not isinstance(outs, dict):
            continue
        slnk_vk = next(
            (
                vk
                for vk, ov in outs.items()
                if isinstance(ov, dict) and isinstance(ov.get("script_pubkey_hex"), str) and ov["script_pubkey_hex"].lower().startswith("6a")
            ),
            None,
        )
        if slnk_vk is not None:
            outs[slnk_vk]["script_pubkey_hex"] = opret
            outs[slnk_vk]["value_sat"] = 0
        else:
            i = 0
            while str(i) in outs:
                i += 1
            outs[str(i)] = {"script_pubkey_hex": opret, "value_sat": 0}
        tx.pop("opreturn_hex", None)


def _add_sec1_wire_transport_cl1_identity(add: Callable[..., None]) -> None:
    """Section 1: CL-1, CL-2, Wire Steps 7b/8/9b, Transport SSRF & Canonicalization, LocatorUri, SL-IDEN-003, F-12, H-S1-06."""
    # --- 1a. CL-1 paired controls: standalone allow_untyped ClauseObject exact 65536 vs 65537 + Step 9b.1/9b.5 ---
    # 16381 * 4-byte UTF-8 scalar U+1F600 (65524 B) + "a" (1 B) + '{"text":""}' (11 B) == 65536 B (16382 chars <= 16384 maxLength)!
    base_prefix = '{"text":"'
    base_suffix = '"}'
    pad_4b = "\U0001f600" * 16381
    raw_65536 = base_prefix + pad_4b + "a" + base_suffix
    assert len(raw_65536.encode("utf-8")) == 65536
    add(
        "d26m-cl1-untyped-clause-exact-65536-admit",
        ["SL-WIRE-001", "SL-CONT-001"],
        "raw_wire",
        {"allow_untyped": True, "raw_bytes_utf8": raw_65536},
        "ADMIT",
        None,
        "CL-1 / D26-FIX-02: Standalone allow_untyped ClauseObject at exact 65536 bytes MUST ADMIT.",
    )
    add(
        "d26m-cl1-untyped-clause-65537-size-refuse",
        ["SL-WIRE-001", "SL-CONT-001"],
        "raw_wire",
        {"allow_untyped": True, "raw_bytes_utf8": base_prefix + pad_4b + "aa" + base_suffix},
        "REFUSE",
        "WIRE_SIZE",
        "CL-1 / D26-FIX-02: Standalone allow_untyped ClauseObject at 65537 bytes MUST refuse WIRE_SIZE.",
    )
    # Standalone ClauseObject Step 9b.1 equal window (not_before_height == not_after_height) -> WIRE_INTEGER
    add(
        "d26m-s1-untyped-clause-equal-window-refuse",
        ["SL-WIRE-001", "SL-CONT-001"],
        "raw_wire",
        {
            "allow_untyped": True,
            "raw_bytes_utf8": sl.jcs_encode(
                {
                    "machine_terms": {
                        "capabilities": [{"action": "mail/send", "target": "mailbox:id/alice"}],
                        "not_after_height": 200,
                        "not_before_height": 200,
                    },
                    "text": "eq window",
                }
            ).decode("utf-8"),
        },
        "REFUSE",
        "WIRE_INTEGER",
        "D26-FIX-02: Standalone ClauseObject with not_before_height == not_after_height MUST refuse WIRE_INTEGER.",
    )
    # Standalone ClauseObject Step 9b.5: invalid predicate, disallowed arg/op, duplicate quotas
    for cid, mt_cap, note in [
        (
            "d26m-s1-untyped-clause-bad-pred-refuse",
            {
                "action": "mail/send",
                "target": "mailbox:id/alice",
                "where": {"size_bytes": {"range": ["20", "10"]}},
            },
            "Invalid range predicate (min > max) inside standalone ClauseObject MUST refuse WIRE_CONSTRAINT.",
        ),
        (
            "d26m-s1-untyped-clause-disallowed-where-arg-refuse",
            {
                "action": "mail/send",
                "target": "mailbox:id/alice",
                "where": {"unknown_arg": {"eq": "x"}},
            },
            "Disallowed where argument on registered action inside standalone ClauseObject MUST refuse WIRE_CONSTRAINT.",
        ),
        (
            "d26m-s1-untyped-clause-dup-quota-refuse",
            {
                "action": "mail/send",
                "quotas": [
                    {"kind": "seallink/count", "max": "5", "resource": "mail/send", "unit": "messages", "window": "term"},
                    {"kind": "seallink/count", "max": "10", "resource": "mail/send", "unit": "messages", "window": "term"},
                ],
                "target": "mailbox:id/alice",
            },
            "Duplicate quota 4-tuple inside standalone ClauseObject MUST refuse WIRE_CONSTRAINT.",
        ),
    ]:
        add(
            cid,
            ["SL-WIRE-001", "SL-CONT-001"],
            "raw_wire",
            {
                "allow_untyped": True,
                "raw_bytes_utf8": sl.jcs_encode({"machine_terms": {"capabilities": [mt_cap]}, "text": "clause"}).decode("utf-8"),
            },
            "REFUSE",
            "WIRE_CONSTRAINT",
            f"D26-FIX-02: {note}",
        )

    # --- 1b. Step 7b: nonce scope="session-open" core-only vs bearer-sessions paired ---
    je_nonce_so = {
        "body": {
            "expires_at": 1770000300,
            "invocation_id": _h32("d26m-ns-r"),
            "nonce": _h32("d26m-ns-n"),
            "scope": "session-open",
        },
        "journal_id": _h32("d26m-ns-jid"),
        "kind": "nonce",
        "pos": 1,
        "prev_commitment": _h32("d26m-ns-prev"),
        "type": "seallink-journal-entry/1",
    }
    add(
        "d26m-s1-step7b-nonce-session-open-core-refuse",
        ["SL-WIRE-017"],
        "raw_wire",
        {"enabled_modules": ["core"], "object": je_nonce_so},
        "REFUSE",
        "ACTION_UNSUPPORTED",
        "D26-FIX-02: Core-only Step 7b MUST refuse journal nonce entry with scope='session-open' as ACTION_UNSUPPORTED.",
    )
    add(
        "d26m-s1-step7b-nonce-session-open-mod-admit",
        ["SL-WIRE-017"],
        "raw_wire",
        {"enabled_modules": ["core", "bearer-sessions"], "object": je_nonce_so},
        "ADMIT",
        None,
        "D26-FIX-02: With bearer-sessions enabled, journal nonce entry with scope='session-open' MUST ADMIT.",
    )

    # --- 1c. Step 8 & 9b.5: delegate ranges first+count == 2^32 (ADMIT) vs +1 (REFUSE), stop_first+count == 2^32 vs +1 ---
    fx_w1 = rm._base_invocation_fixture()
    k_del = _kp("d26m-w1-del")
    k_csk = _kp("d26m-w1-csk")
    k_n_own = _kp("d26m-w1-nown")
    k_iss = fx_w1["_keys"]["alice_gr"]
    base_g0 = fx_w1["bundle"]["grants"][0]["payload"]
    stop_sp = {"kind": "key", "pk": k_csk["comp"]}
    notary_pin_w1 = {"name": "id/notary-w1", "owner_policy": {"kind": "key", "pk": k_n_own["comp"]}, "registration": {"txid": _h32("d26m-w1-nreg"), "vout": 0}}
    base_del_gp: dict[str, Any] = {
        **base_g0,
        "delegate": {
            "child_seal_key": k_csk["comp"],
            "groups": [
                {
                    "ranges": [
                        {
                            "count": 1,
                            "first": 0xFFFFFFFF,
                            "script_policy": stop_sp,
                            "stop_first": 0xFFFFFFFF,
                            "stop_script_policy": stop_sp,
                            "stop_txid": _h32("d26m-w1-stx"),
                            "txid": _h32("d26m-w1-rtx"),
                        }
                    ],
                    "template": {
                        "capabilities": [{"action": "mail/read", "target": "mailbox:id/alice:work"}],
                        "executor": base_g0["executor"],
                        "notary_mode": "optional_stop",
                        "notary_name": "id/notary-w1",
                        "recipient_rule": {"key": fx_w1["_keys"]["agent_req"]["xonly"], "mode": "exact_key"},
                    },
                }
            ],
            "key": k_del["xonly"],
            "notaries": [notary_pin_w1],
            "pools": [],
        },
    }
    add(
        "d26m-s1-grant-range-exact-u32-admit",
        ["SL-WIRE-014", "SL-GRNT-003"],
        "raw_wire",
        {"object": sl.sign_envelope(base_del_gp, [k_iss["sk"]])},
        "ADMIT",
        None,
        "D26-FIX-14 (H-S5-11): Delegate range with first+count == 2^32 and stop_first+count == 2^32 MUST ADMIT.",
    )
    gp_bad_stop = copy.deepcopy(base_del_gp)
    gp_bad_stop["delegate"]["groups"][0]["ranges"][0]["first"] = 0
    gp_bad_stop["delegate"]["groups"][0]["ranges"][0]["count"] = 2
    add(
        "d26m-s1-grant-range-stop-overflow-refuse",
        ["SL-WIRE-014", "SL-GRNT-003"],
        "raw_wire",
        {"object": sl.sign_envelope(gp_bad_stop, [k_iss["sk"]])},
        "REFUSE",
        "WIRE_CONSTRAINT",
        "D26-FIX-14 (H-S5-11): Delegate range with stop_first + count > 2^32 MUST refuse WIRE_CONSTRAINT.",
    )

    # --- 1d. Step 8 ticket superfluous *_predecessor_terminal_denials_root + H-S1-06 embedded receipt tampered sig ---
    k_t_rel = _kp("d26m-t-rel")
    k_t_not = _kp("d26m-t-not")
    k_t_own = _kp("d26m-t-own")
    k_t_sp = _kp("d26m-t-sp")
    art_id_t1 = {"digest": _h32("d26m-t-art"), "scheme": "sha256"}
    art_tid_t1 = sl.artifact_target_id(art_id_t1)
    rel_env_s = sl.sign_envelope(
        {
            "artifact": art_id_t1,
            "genesis": GENESIS_MAIN,
            "issued_at": 1770000000,
            "issuer": {"name": "id/rel", "owner_policy": {"kind": "key", "pk": k_t_own["comp"]}, "registration": {"txid": _h32("d26m-t-reg"), "vout": 0}, "role_policy": {"m": 1, "pks": [k_t_rel["xonly"]]}},
            "lifecycle": "revocable",
            "network": "main",
            "not_before_height": 749000,
            "release_seal": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": {"kind": "key", "pk": k_t_sp["comp"]}, "txid": _h32("d26m-t-rseal"), "vout": 0}},
            "type": "seallink-release/1",
            "version": "1.0.0",
        },
        [k_t_rel["sk"]],
    )
    na_env_s = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization",
            "attested_at": 1770000010,
            "details": {"artifact_identity": art_id_t1, "claims": [{"claim_id": "seallink/malware-free", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GENESIS_MAIN,
            "notary": {"name": "id/not", "owner_policy": {"kind": "key", "pk": k_t_own["comp"]}, "registration": {"txid": _h32("d26m-t-nreg"), "vout": 0}, "role_policy": {"m": 1, "pks": [k_t_not["xonly"]]}},
            "lifecycle": "revocable",
            "network": "main",
            "notary_seal": {"script_policy": {"kind": "key", "pk": k_t_sp["comp"]}, "txid": _h32("d26m-t-nseal"), "vout": 0},
            "target_sha256": art_tid_t1,
            "tip_hash": _h32("d26m-t-tip"),
            "tip_height": 749000,
            "type": "seallink-notary/1",
        },
        [k_t_not["sk"]],
    )
    tkt_p_base: dict[str, Any] = {
        "artifact_identity": art_id_t1,
        "genesis": GENESIS_MAIN,
        "network": "main",
        "notarizations": [{"notary_act": na_env_s}],
        "target_sha256": art_tid_t1,
        "type": "seallink-ticket/1",
    }
    tkt_rel_extra = copy.deepcopy(tkt_p_base)
    tkt_rel_extra["release_predecessor_terminal_denials_root"] = _h32("d26m-t-extra-dr")
    add(
        "d26m-s1-ticket-rel-superfluous-pred-dr-refuse",
        ["SL-WIRE-007"],
        "raw_wire",
        {"enabled_modules": ["core", "artifact-notarization"], "object": tkt_rel_extra},
        "REFUSE",
        "WIRE_MEMBER",
        "D26-FIX-07 (F-16): seallink-ticket/1 with release_predecessor_terminal_denials_root without log_tracked release MUST refuse WIRE_MEMBER.",
        module="artifact-notarization",
    )
    tkt_na_extra = copy.deepcopy(tkt_p_base)
    tkt_na_extra["notarizations"][0]["predecessor_terminal_denials_root"] = _h32("d26m-t-na-extra-dr")
    add(
        "d26m-s1-ticket-na-superfluous-pred-dr-refuse",
        ["SL-WIRE-007"],
        "raw_wire",
        {"enabled_modules": ["core", "artifact-notarization"], "object": tkt_na_extra},
        "REFUSE",
        "WIRE_MEMBER",
        "D26-FIX-07 (F-16): seallink-ticket/1 with notarizations[].predecessor_terminal_denials_root on revocable notary_act MUST refuse WIRE_MEMBER.",
        module="artifact-notarization",
    )
    # H-S1-06 / D26-FORK-8(1): raw_wire scopes Step 9b.4 signature verification strictly to top-level enveloped objects
    # (composite seallink-ticket/1 with tampered embedded notary_act sig ADMITS at raw_wire; domain verifier verifies embedded sigs!)
    na_tampered = copy.deepcopy(na_env_s)
    na_tampered["signatures"]["sigs"][0]["sig"] = _flip_hex64(na_tampered["signatures"]["sigs"][0]["sig"][:64]) + na_tampered["signatures"]["sigs"][0]["sig"][64:]
    tkt_tamp_embed = copy.deepcopy(tkt_p_base)
    tkt_tamp_embed["notarizations"][0]["notary_act"] = na_tampered
    add(
        "d26m-s1-hs106-ticket-raw-wire-top-level-scope-admit",
        ["SL-WIRE-013"],
        "raw_wire",
        {"enabled_modules": ["core", "artifact-notarization"], "object": tkt_tamp_embed},
        "ADMIT",
        None,
        "D26-FIX-02 / D26-FORK-8(1) (H-S1-06): Step 9b.4 scopes raw_wire signature check to top-level enveloped objects; composite seallink-ticket/1 defers embedded signature checks to domain verifier.",
        module="artifact-notarization",
    )

    # Step 9b.6: seallink-tier2-name-history/1 with next_cursor.at_height_snapshot.owner_policy kind="branch" -> CHAIN_SCRIPT_UNSUPPORTED
    t2_k1, t2_k2 = _kp("d26m-t2-k1"), _kp("d26m-t2-k2")
    t2_br_pol = {"kind": "branch", "keys": sl.canonical_branch_pair(t2_k1["comp"], t2_k2["comp"]), "template": "either_of_2"}
    t2_reg_s1 = {"txid": _h32("d26m-t2-reg"), "vout": 0}
    t2_snap_br = {
        "cursor_height": 100,
        "cursor_txid": _h32("d26m-t2-ctx"),
        "cursor_vout": 0,
        "genesis": GENESIS_MAIN,
        "has_more": True,
        "headers": [{"header_hex": "00" * 80, "height": 100}],
        "limit": 10,
        "name": "id/t2br",
        "network": "main",
        "next_cursor": {
            "at_height_snapshot": {
                "at_height": 100,
                "custody_broken": False,
                "height": 100,
                "owner_policy": t2_br_pol,
                "tip_value_validated": True,
                "writer_verified": True,
            },
            "custody_broken": False,
            "entries_seen": 1,
            "h_seg": 100,
            "height": 100,
            "last_block_hash": _h32("d26m-t2-bh"),
            "last_tx_index": 1,
            "name": "id/t2br",
            "owner_policy": {"kind": "key", "pk": t2_k1["comp"]},
            "registration": t2_reg_s1,
            "registration_height": 100,
            "tip_value_validated": True,
            "txid": _h32("d26m-t2-ctx"),
            "vout": 0,
            "writer_verified": True,
        },
        "next_header_checkpoint": {
            "block_hash": _h32("d26m-t2-bh"),
            "epoch_start_time": 1700000000,
            "height": 100,
            "nbits_hex": "1d00ffff",
            "recent_11_times": [1700000000 + i for i in range(11)],
        },
        "registration": t2_reg_s1,
        "type": "seallink-tier2-name-history/1",
        "updates": [],
    }
    add(
        "d26m-s1-t2-at-height-snap-branch-refuse",
        ["SL-WIRE-015"],
        "raw_wire",
        {"enabled_modules": ["core", "artifact-notarization"], "object": t2_snap_br},
        "REFUSE",
        "CHAIN_SCRIPT_UNSUPPORTED",
        "D26-FIX-12 (H-S2-05): seallink-tier2-name-history/1 with branch owner_policy in next_cursor.at_height_snapshot MUST refuse CHAIN_SCRIPT_UNSUPPORTED.",
        module="artifact-notarization",
    )

    # --- 1e. Transport endpoint SSRF & RFC 3986 hygiene (_validate_transport_endpoint L436..488) ---
    for cid, tr, addr, note in [
        ("d26m-s1-tr-uncompressed-ipv6-path-refuse", "custom", "fe80:0:0:0:0:0:0:a/admin", "H-S1-02: Uncompressed IPv6 literal with /path MUST refuse WIRE_STRING."),
        ("d26m-s1-tr-uncompressed-pub-ipv6-refuse", "custom", "2001:db8:0:0:0:0:0:1/x", "H-S1-02: Bare uncompressed IPv6 literal MUST refuse WIRE_STRING via ip_address()."),
        ("d26m-s1-tr-hostport-bad-char-refuse", "custom", "example.org:8080/a^b", "Invalid RFC3986 char in host:port/path MUST refuse WIRE_STRING."),
        ("d26m-s1-tr-hostport-bad-pct-refuse", "custom", "example.org:8080/a%ZZ", "Malformed percent-encoding in host:port/path MUST refuse WIRE_STRING."),
        ("d26m-s1-tr-hostport-traversal-refuse", "custom", "example.org:8080/a/../b", "Dot-segment traversal in host:port/path MUST refuse WIRE_STRING."),
        ("d26m-s1-tr-hostport-query-no-slash-refuse", "custom", "example.org:8080?x=1", "Query without slash on host:port MUST refuse WIRE_STRING."),
        ("d26m-s1-tr-colonfree-bad-char-refuse", "custom", "example.org/a^b", "Invalid RFC3986 char in colon-free endpoint MUST refuse WIRE_STRING."),
        ("d26m-s1-tr-colonfree-bad-pct-refuse", "custom", "example.org/a%ZZ", "Malformed percent-encoding in colon-free endpoint MUST refuse WIRE_STRING."),
        ("d26m-s1-tr-colonfree-query-no-slash-refuse", "custom", "example.org?x=1", "Query without slash in colon-free endpoint MUST refuse WIRE_STRING."),
        ("d26m-s1-tr-colonfree-trailing-dot-refuse", "custom", "example.org./path", "Trailing dot FQDN in colon-free endpoint MUST refuse WIRE_STRING."),
        ("d26m-s1-tr-colonfree-single-label-refuse", "custom", "metadata/latest", "Single-label host in colon-free endpoint MUST refuse WIRE_STRING."),
        ("d26m-s1-tr-colonfree-public-ipv4-refuse", "custom", "93.184.216.34/path", "Raw IPv4 (fails is_valid_rp_id) in colon-free endpoint MUST refuse WIRE_STRING."),
        ("d26m-s1-tr-colonfree-private-fqdn-refuse", "custom", "host.internal/admin", "Private .internal FQDN in colon-free endpoint MUST refuse WIRE_STRING."),
        ("d26m-s1-tr-colonfree-traversal-refuse", "custom", "example.org/a/../b", "Dot-segment traversal in colon-free endpoint MUST refuse WIRE_STRING."),
    ]:
        add(
            cid,
            ["SL-WIRE-018"],
            "raw_wire",
            {"object": _card([{"address": addr, "transport": tr}])},
            "REFUSE",
            "WIRE_STRING",
            f"D26-FIX-03: {note}",
        )
    # Positive controls for host:port/path and colon-free FQDN/path
    for cid, tr, addr in [
        ("d26m-s1-tr-hostport-path-admit", "custom", "example.org:8443/v1/ok"),
        ("d26m-s1-tr-colonfree-fqdn-path-admit", "custom", "example.org/v1/ok"),
    ]:
        add(
            cid,
            ["SL-WIRE-018"],
            "raw_wire",
            {"object": _card([{"address": addr, "transport": tr}])},
            "ADMIT",
            None,
            "D26-FIX-03: Valid public host:port/path and FQDN/path transport endpoints MUST ADMIT.",
        )

    # H-S1-10: LocatorUri bare IPv6, chrome-extension, moz-extension
    for cid, loc_u, note in [
        ("d26m-s1-loc-bare-ipv6-refuse", "foo://2001:db8::1/x", "H-S1-10: Unknown authority scheme with bare IPv6 host MUST refuse WIRE_STRING."),
        ("d26m-s1-loc-chrome-ext-refuse", "chrome-extension://abcdefghijklmnop/index.html", "H-S1-10: Forbidden chrome-extension:// scheme MUST refuse WIRE_STRING."),
        ("d26m-s1-loc-moz-ext-refuse", "moz-extension://12345678-1234-1234-1234-1234567890ab/a.html", "H-S1-10: Forbidden moz-extension:// scheme MUST refuse WIRE_STRING."),
    ]:
        add(
            cid,
            ["SL-WIRE-018"],
            "raw_wire",
            {"object": _card([], links=[{"label": "l", "url": loc_u}])},
            "REFUSE",
            "WIRE_STRING",
            f"D26-FIX-03: {note}",
        )

    # --- 1f. H-S1-08: TransportBindingSubject.endpoint canonicalization (_canonicalize_transport_endpoint L494, 515..537) ---
    # Seed journal with seq=2 on canonical endpoint; presenting seq=1 on equivalent non-canonical form MUST refuse MANIFEST_ROLLBACK;
    # presenting seq=1 on genuinely DISTINCT endpoint (non-default port or non-empty path) MUST ADMIT!
    ch_tb = copy.deepcopy(fx_w1["chain"])
    now_tb = ch_tb["now"]
    tb_pin = {"name": "id/alice", "owner_policy": fx_w1["_alice_owner_pol"], "registration": fx_w1["_alice_reg"]}
    k_tb_g = fx_w1["_keys"]["alice_gr"]
    ed_tb_pk = sl.ed25519_pubkey(sl.sha256(b"d26m-tb-ed"))

    def _tb_stmt(transport: str, endpoint: str, seq: int) -> dict[str, Any]:
        tr_kind = "https-tls-spki" if transport == "https" else "example.org/custom"
        k_alg = "sha256-spki" if tr_kind == "https-tls-spki" else "ed25519"
        k_hex = _h32("d26m-tb-spki") if k_alg == "sha256-spki" else ed_tb_pk
        return sl.sign_envelope(
            {
                "genesis": GENESIS_MAIN,
                "issuer": tb_pin,
                "network": "main",
                "not_after": now_tb + 3600,
                "not_before": now_tb - 10,
                "seq": seq,
                "statement_kind": "transport-binding",
                "subject": {
                    "endpoint": endpoint,
                    "key_alg": k_alg,
                    "key_hex": k_hex,
                    "transport": tr_kind,
                },
                "type": "seallink-statement/1",
            },
            [k_tb_g["sk"]],
        )

    def _seed_tb_j(tag: str, seed_ep: str, tr: str = "https") -> dict[str, Any]:
        st2 = _tb_stmt(tr, seed_ep, 2)
        sc = sv._statement_subject_scope_key(st2["payload"])
        return {
            "chain_scope": ["main", GENESIS_MAIN],
            "initial_entries": [
                {
                    "body": {
                        "issuer_name": "id/alice",
                        "issuer_registration": fx_w1["_alice_reg"],
                        "scope_key": sc,
                        "seq": 2,
                        "signer_class": "role",
                        "statement_id": sl.object_id(st2["payload"]),
                        "statement_kind": "transport-binding",
                    },
                    "kind": "statement-head",
                }
            ],
            "journal_id": _h32(f"d26m-tbj-{tag}"),
        }

    # Same canonical scope -> seq=1 MUST refuse MANIFEST_ROLLBACK
    for cid, tr, seed_ep, test_ep, note in [
        ("d26m-s1-hs108-https-defport-slash-rollback", "https", "https://example.org", "https://example.org:443/", "Default :443 & trailing / canonicalize identically -> rollback."),
        ("d26m-s1-hs108-https-path-eq-rollback", "https", "https://example.org/p", "https://example.org:443/p", "Non-empty path preserved under canonicalization -> rollback."),
        ("d26m-s1-hs108-ipv6-bracket-rollback", "custom", "custom://[2001:4860:4860::8888]:9000", "custom://[2001:4860:4860:0000::8888]:9000/", "Bracketed public IPv6 RFC 5952 canonicalizes identically -> rollback."),
        ("d26m-s1-hs108-hostport-ipv6-rollback", "custom", "[2001:4860:4860::8888]:8443", "[2001:4860:4860:0000::8888]:8443", "Bare bracketed IPv6 host:port RFC 5952 canonicalizes identically -> rollback."),
        ("d26m-s1-hs108-colonfree-slash-rollback", "custom", "example.org", "example.org/", "Colon-free FQDN trailing / canonicalizes identically -> rollback."),
    ]:
        add(
            cid,
            ["SL-IDEN-008"],
            "statement",
            {"chain": ch_tb, "journal": _seed_tb_j(cid, seed_ep, tr), "statement": _tb_stmt(tr, test_ep, 1)},
            "REFUSE",
            "MANIFEST_ROLLBACK",
            f"D26-FIX-03 (H-S1-08): {note}",
        )
    # Distinct canonical scope -> seq=1 MUST ADMIT (kills or->and / and->or on port, slash, rest!)
    for cid, tr, seed_ep, test_ep, note in [
        ("d26m-s1-hs108-https-nondefport-distinct-admit", "https", "https://example.org", "https://example.org:8443", "Non-default port :8443 is distinct from default :443 -> ADMIT."),
        ("d26m-s1-hs108-https-nonempty-path-distinct-admit", "https", "https://example.org", "https://example.org/sub", "Non-empty /sub path is distinct from empty path -> ADMIT."),
        ("d26m-s1-hs108-hostport-nonempty-path-distinct-admit", "custom", "example.org:8443", "example.org:8443/sub", "Bare host:port/sub is distinct from bare host:port -> ADMIT."),
        ("d26m-s1-hs108-colonfree-nonempty-path-distinct-admit", "custom", "example.org", "example.org/sub", "Colon-free FQDN/sub is distinct from bare FQDN -> ADMIT."),
        ("d26m-s1-hs108-opaque-uri-distinct-admit", "custom", "sig:alice.1", "sig:alice.2", "Opaque non-port URI preserves distinct opaque suffix -> ADMIT."),
    ]:
        add(
            cid,
            ["SL-IDEN-008"],
            "statement",
            {"chain": ch_tb, "journal": _seed_tb_j(cid, seed_ep, tr), "statement": _tb_stmt(tr, test_ep, 1)},
            "ADMIT",
            None,
            f"D26-FIX-03 (H-S1-08): {note}",
        )

    # --- 1g. F-12: verify_statement with BOTH expected_policy AND device_proof -> DEVICE_UNAUTHORIZED ---
    ed_d_seed = sl.deterministic_ed25519_seed("d26m-f12-dev")
    ed_d_pk = sl.ed25519_pubkey(ed_d_seed)
    st_f12 = _tb_stmt("https", "https://example.org/f12", 1)
    dev_proof_f12 = {
        "device_entry": {
            "added_at": now_tb - 100,
            "device_id": _h32("d26m-f12-did"),
            "key": {"alg": "ed25519", "pk": ed_d_pk},
            "label": "laptop",
            "status": "active",
        },
        "device_set_proof": {
            "leaf_digest": _h32("d26m-f12-ld"),
            "leaf_index": 0,
            "root": _h32("d26m-f12-rt"),
            "siblings": [],
            "tree_size": 1,
        },
    }
    add(
        "d26m-s1-f12-both-expected-policy-and-device-proof-refuse",
        ["SL-IDEN-008"],
        "statement",
        {
            "chain": ch_tb,
            "device_proof": dev_proof_f12,
            "expected_policy": {"m": 1, "pks": [k_tb_g["xonly"]]},
            "statement": st_f12,
        },
        "REFUSE",
        "DEVICE_UNAUTHORIZED",
        "D26-FIX-04 (F-12): verify_statement given BOTH expected_policy AND device_proof MUST unconditionally refuse DEVICE_UNAUTHORIZED.",
    )

    # --- 1h. H-S1-05 (service.receipt_key reuse), _check_group (n==8 size-3 subset), _check_name_value_disjointness (invalid nostr xonly) ---
    # 8-key owner_policy with dormant link.grant matching a size-3 subset (kills _check_group n <= 8 -> n < 8!)
    ks8 = [_kp(f"d26m-g8-{i}") for i in range(8)]
    pol_8 = {"kind": "multisig", "m": 2, "pks": sorted(k["comp"] for k in ks8)}
    sub3_h = sl.sha256(sl.jcs_encode({"m": 2, "pks": sorted(k["xonly"] for k in ks8[:3])})).hex()
    ch_g8 = copy.deepcopy(fx_w1["chain"])
    reg_g8 = {"txid": _h32("d26m-g8-reg"), "vout": 0}
    ch_g8["names"]["id/d26m-g8"] = sv.make_name_history(
        "id/d26m-g8", reg_g8, pol_8, {"link": {"grant": {"p": sub3_h}}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    add(
        "d26m-s1-dormant-8key-size3-subset-refuse",
        ["SL-IDEN-003"],
        "name_resolve",
        {"chain": ch_g8, "expected_owner_policy": pol_8, "expected_registration": reg_g8, "name": "id/d26m-g8"},
        "REFUSE",
        "NAME_VALUE_INVALID",
        "D26-FIX-04 (H-S1-05): Dormant link.grant pin matching a size-3 subset of an exact 8-key owner_policy MUST refuse NAME_VALUE_INVALID.",
    )
    # Invalid off-curve x-only pubkey in nostr string and nostr.relays map key (kills L4126, L4134!)
    # Find an x-coord not on secp256k1 (5 is non-residue: 5^3 + 7 = 132)
    off_curve_x = None
    for cand_i in range(1, 50):
        hx = f"{cand_i:064x}"
        if not sl.is_valid_xonly_pubkey(hx):
            off_curve_x = hx
            break
    assert off_curve_x is not None
    k_nv_o = _kp("d26m-nv-o")
    pol_nvo = {"kind": "key", "pk": k_nv_o["comp"]}
    for cid, nm, nv_obj, note in [
        (
            "d26m-s1-nostr-str-offcurve-refuse",
            "id/d26m-nstr-bad",
            {"nostr": off_curve_x},
            "Off-curve x-only pubkey in nostr string MUST refuse NAME_VALUE_INVALID.",
        ),
        (
            "d26m-s1-nostr-relays-offcurve-refuse",
            "id/d26m-nrel-bad",
            {"nostr": {"relays": {off_curve_x: ["wss://relay.example.com"]}}},
            "Off-curve x-only pubkey key in nostr.relays map MUST refuse NAME_VALUE_INVALID.",
        ),
    ]:
        ch_nv = copy.deepcopy(fx_w1["chain"])
        reg_nv = {"txid": _h32(cid), "vout": 0}
        ch_nv["names"][nm] = sv.make_name_history(
            nm, reg_nv, pol_nvo, nv_obj, first_height=748000, update_height=749000, firstupdate_self_funded=True,
        )
        add(
            cid,
            ["SL-IDEN-003"],
            "name_resolve",
            {"chain": ch_nv, "expected_owner_policy": pol_nvo, "expected_registration": reg_nv, "name": nm},
            "REFUSE",
            "NAME_VALUE_INVALID",
            f"D26-FIX-04 (P2-S1-01): {note}",
        )
    # H-S1-05: Manifest service.receipt_key reusing cold owner_policy key MUST refuse MANIFEST_INVALID
    ch_rk = copy.deepcopy(fx_w1["chain"])
    k_rk_o = _kp("d26m-rk-o")
    k_rk_g = _kp("d26m-rk-g")
    pol_rko = {"kind": "key", "pk": k_rk_o["comp"]}
    reg_rk = {"txid": _h32("d26m-rk-reg"), "vout": 0}
    man_rk = {
        **copy.deepcopy(fx_w1["_host_man"]),
        "owner": "id/d26m-rk",
        "service": {
            **copy.deepcopy(fx_w1["_host_man"]["service"]),
            "receipt_key": k_rk_o["xonly"],
        },
    }
    man_rk_h = sl.content_addr(man_rk)
    ch_rk["names"]["id/d26m-rk"] = sv.make_name_history(
        "id/d26m-rk",
        reg_rk,
        pol_rko,
        {"link": {"grant": k_rk_g["xonly"]}, "m": {"h": man_rk_h, "s": 1}},
        first_height=748000,
        update_height=749000,
        firstupdate_self_funded=True,
    )
    add(
        "d26m-s1-hs105-manifest-receipt-key-owner-reuse-refuse",
        ["SL-IDEN-003"],
        "name_resolve",
        {
            "chain": ch_rk,
            "check_manifest": True,
            "expected_owner_policy": pol_rko,
            "expected_registration": reg_rk,
            "manifests": {man_rk_h: man_rk},
            "name": "id/d26m-rk",
        },
        "REFUSE",
        "NAME_VALUE_INVALID",
        "D26-FIX-04 (H-S1-05): Manifest service.receipt_key colliding with cold owner_policy key MUST refuse NAME_VALUE_INVALID.",
    )

    # --- 1i. CL-2 paired controls: bounded-parent overflow alongside unbounded axis -> GRANT_CHILD_WIDER ---
    fx_cl2 = rm._base_invocation_fixture()
    k_c2_del = _kp("d26m-cl2-del")
    k_c2_iss = fx_cl2["_keys"]["alice_gr"]
    k_c2_cseal = _kp("d26m-cl2-cseal-k")
    c2_base_g = fx_cl2["bundle"]["grants"][0]["payload"]
    c_seal_tx = _h32("d26m-cl2-cseal")
    c2_seal_sp = {"kind": "key", "pk": k_c2_cseal["comp"]}
    # Root delegate grant has TWO quotas: count (bounded max=5) + bytes (unbounded / omitted on parent)
    # Child attempts count max=6 (exceeds parent count=5!) while keeping bytes=100 -> MUST refuse GRANT_CHILD_WIDER!
    root_cl2_p = {
        **c2_base_g,
        "delegate": {
            "child_seal_key": k_c2_cseal["comp"],
            "groups": [
                {
                    "ranges": [{"count": 2, "first": 0, "script_policy": c2_seal_sp, "txid": c_seal_tx}],
                    "template": {
                        "capabilities": [
                            {
                                "action": "mail/read",
                                "quotas": [
                                    {"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "calls", "window": "term"},
                                ],
                                "target": "mailbox:id/alice:work",
                            }
                        ],
                        "executor": c2_base_g["executor"],
                        "notary_mode": "none",
                        "recipient_rule": {"key": fx_cl2["_keys"]["agent_req"]["xonly"], "mode": "exact_key"},
                    },
                }
            ],
            "key": k_c2_del["xonly"],
            "pools": [{"kind": "seallink/count", "max": "10", "resource": "mailbox:id/alice:work", "unit": "calls", "window": "term"}],
        },
    }
    root_cl2_g = sl.sign_envelope(root_cl2_p, [k_c2_iss["sk"]])
    root_cl2_gid = sl.object_id(root_cl2_p)
    child_cl2_p = {
        k: v for k, v in c2_base_g.items() if k != "issuer"
    }
    child_cl2_p.update(
        {
            "capabilities": [
                {
                    "action": "mail/read",
                    "quotas": [
                        {"kind": "seallink/count", "max": "6", "resource": "mailbox:id/alice:work", "unit": "calls", "window": "term"},
                        {"kind": "seallink/bytes", "max": "100", "resource": "mailbox:id/alice:work", "unit": "bytes", "window": "term"},
                    ],
                    "target": "mailbox:id/alice:work",
                }
            ],
            "parent": {"grant_id": root_cl2_gid, "ordinal": 1},
            "revocation": {
                "construction": "W",
                "kind": "revocable",
                "mode": "seal",
                "seal": {"script_policy": c2_seal_sp, "txid": c_seal_tx, "vout": 0},
            },
        }
    )
    child_cl2_g = sl.sign_envelope(child_cl2_p, [k_c2_del["sk"]])
    child_cl2_gid = sl.object_id(child_cl2_p)
    ch_cl2 = copy.deepcopy(fx_cl2["chain"])
    r_itx = _h32("d26m-cl2-ritx")
    c_itx = _h32("d26m-cl2-citx")
    ch_cl2["txs"][r_itx] = {
        "confirmed_height": 749950,
        "opreturn_hex": sl.encode_opreturn(0x01, _issuance_digest(root_cl2_g)).hex(),
        "outputs": {},
    }
    ch_cl2["txs"][c_seal_tx] = {"confirmed_height": 749950, "outputs": {"0": {"script_pubkey_hex": _spk_hex(child_cl2_p["revocation"]["seal"]["script_policy"])}}}
    ch_cl2["txs"][c_itx] = {
        "confirmed_height": 749955,
        "opreturn_hex": sl.encode_opreturn(0x01, _issuance_digest(child_cl2_g)).hex(),
        "outputs": {},
    }
    inv_cl2 = sl.sign_envelope(
        {
            **fx_cl2["invocation"]["payload"],
            "nonce": _h32("d26m-cl2-inv-n"),
            "proof_path": [
                {"grant_id": root_cl2_gid, "issuance_txid": r_itx},
                {"grant_id": child_cl2_gid, "issuance_txid": c_itx},
            ],
        },
        [fx_cl2["_keys"]["agent_req"]["sk"]],
    )
    b_cl2 = copy.deepcopy(fx_cl2["bundle"])
    b_cl2["grants"] = [root_cl2_g, child_cl2_g]
    add(
        "d26m-cl2-bounded-parent-overflow-with-unbounded-axis-refuse",
        ["SL-GRNT-003"],
        "invocation",
        {"bundle": b_cl2, "chain": ch_cl2, "executor_cfg": fx_cl2["executor_cfg"], "invocation": inv_cl2, "journal": {"journal_id": _h32("d26m-cl2-j")}},
        "REFUSE",
        "GRANT_CHILD_WIDER",
        "CL-2 / D26-FIX-14: Child exceeding parent bounded quota max (6 > 5) alongside an extra unbounded quota axis MUST refuse GRANT_CHILD_WIDER.",
    )


def _add_sec2_chain_obs_provisional_history(add: Callable[..., None]) -> None:
    """Section 2: check_chain_observation (29 surv), check_rebracket, _check_provisional_auth_clock (12 surv), history & custody breaks."""
    fx = rm._base_invocation_fixture()
    base_ch = copy.deepcopy(fx["chain"])
    rm.normalize_chain_fixture(base_ch)
    base_ch.setdefault("blocks", {})
    base_ch.setdefault("block_times", {})
    now0 = int(base_ch["now"])
    tip_h = int(base_ch["tip_height"])
    tip_hash = base_ch["tip_hash"]

    def _obs_case(cid: str, mut_fn: Callable[[dict[str, Any]], None], want_v: str, want_c: str | None, note: str, *, allow_malformed: bool = True) -> None:
        ch = copy.deepcopy(base_ch)
        mut_fn(ch)
        add(
            cid,
            ["SL-LDGR-015"],
            "chain_obs",
            {"chain": ch, "_preserve_blocks_integrity": True},
            want_v,
            want_c,
            f"D26-FIX-11: {note}",
            normalize_chain=False,
            allow_malformed_chain=allow_malformed,
        )

    # 2a. check_chain_observation blocks[] & txs[] & block_times[] boundaries
    _obs_case("d26m-s2-obs-blocks-bad-hash-len-refuse", lambda c: c["blocks"].__setitem__("deadbeef", tip_h - 1), "REFUSE", "CHAIN_OBSERVATION_VOID", "Non-64-hex key in blocks[] MUST refuse CHAIN_OBSERVATION_VOID.")
    _obs_case("d26m-s2-obs-blocks-zero-height-admit", lambda c: c["blocks"].__setitem__(_h32("h0-b"), 0), "ADMIT", None, "Height 0 in blocks[] MUST ADMIT (kills b_h < 0 -> <=).", allow_malformed=False)
    _obs_case("d26m-s2-obs-blocks-above-tip-refuse", lambda c: c["blocks"].__setitem__(_h32("hi-b"), tip_h + 1), "REFUSE", "CHAIN_OBSERVATION_VOID", "Height > tip_height in blocks[] MUST refuse CHAIN_OBSERVATION_VOID.")
    def _mut_tip_alias(c: dict[str, Any]) -> None:
        c["blocks"] = {_h32("other-tip"): tip_h}
    _obs_case("d26m-s2-obs-blocks-tip-height-wrong-hash-refuse", _mut_tip_alias, "REFUSE", "CHAIN_OBSERVATION_VOID", "blocks[] mapping a different hash to tip_height MUST refuse CHAIN_OBSERVATION_VOID.")
    # Note: tx with both confirmed_height and in_mempool=True is schema-forbidden by runner-contract.schema.json; tested in self_test().

    # block_times[] checks (note: negative block_times value fails chainview.schema.json minimum:0; tested in self_test().)
    def _mut_bt_zero_val(c: dict[str, Any]) -> None:
        c["tip_height"] = 5
        c["best_header_height"] = 5
        c["tip_header_time"] = 100
        c["tip_first_sight"] = 100
        c["now"] = 100
        c["clock_watermark"] = 0
        c["tip_median_time_past"] = 0
        c["blocks"] = {tip_hash: 5}
        c["block_times"] = {"0": 0}
        c["txs"] = {}
        c["names"] = {}
        c["observation_bracket"] = {"consistent": True, "end": {"hash": tip_hash, "height": 5}, "start": {"hash": tip_hash, "height": 5}}
        c["comparison_peers"] = [{"hash_at_tip": tip_hash, "healthy": True, "height": 5, "id": "peer-1"}]
    _obs_case("d26m-s2-obs-bt-zero-val-mtp-zero-admit", _mut_bt_zero_val, "ADMIT", None, "block_times value 0 and tip_median_time_past 0 MUST ADMIT (kills >=0 and <0 boundary!).", allow_malformed=False)
    def _mut_bt_future_exact(c: dict[str, Any]) -> None:
        c["tip_header_time"] = now0 + 600
        c["tip_median_time_past"] = now0 + 600
        c["block_times"] = {str(tip_h): now0 + 600}
    _obs_case("d26m-s2-obs-bt-future-exact-admit", _mut_bt_future_exact, "ADMIT", None, "block_times == now + future_bound_s MUST ADMIT (kills > -> >=).", allow_malformed=False)
    def _mut_bt_future_over(c: dict[str, Any]) -> None:
        c["tip_median_time_past"] = now0 + 601
        c["block_times"] = {str(tip_h): now0 + 601}
    _obs_case("d26m-s2-obs-bt-future-over-refuse", _mut_bt_future_over, "REFUSE", "CHAIN_CLOCK_ERROR", "block_times == now + future_bound_s + 1 MUST refuse CHAIN_CLOCK_ERROR.")
    _obs_case("d26m-s2-obs-bt-unknown-key-refuse", lambda c: c["block_times"].__setitem__("not-a-height", now0 - 100), "REFUSE", "CHAIN_OBSERVATION_VOID", "Unrecognized block_times key MUST refuse CHAIN_OBSERVATION_VOID.")
    _obs_case("d26m-s2-obs-bt-height-above-tip-refuse", lambda c: c["block_times"].__setitem__(str(tip_h + 1), now0 - 100), "REFUSE", "CHAIN_OBSERVATION_VOID", "block_times key > tip_height MUST refuse CHAIN_OBSERVATION_VOID.")
    def _mut_bt_equivoc_same_h(c: dict[str, Any]) -> None:
        bh = _h32("d26m-bt-eqh")
        c["blocks"][bh] = tip_h - 2
        c["block_times"][str(tip_h - 2)] = now0 - 200
        c["block_times"][bh] = now0 - 150
    _obs_case("d26m-s2-obs-bt-same-height-conflict-refuse", _mut_bt_equivoc_same_h, "REFUSE", "CHAIN_OBSERVATION_VOID", "Conflicting block_times for same height (int-str key vs block-hash key) MUST refuse CHAIN_OBSERVATION_VOID.")
    def _mut_bt_decreasing(c: dict[str, Any]) -> None:
        c["block_times"] = {str(tip_h - 2): now0 - 100, str(tip_h - 1): now0 - 101}
    _obs_case("d26m-s2-obs-bt-decreasing-refuse", _mut_bt_decreasing, "REFUSE", "CHAIN_CLOCK_ERROR", "Decreasing block_times across increasing heights MUST refuse CHAIN_CLOCK_ERROR.")
    def _mut_bt_equal_adj(c: dict[str, Any]) -> None:
        c["block_times"] = {str(tip_h - 2): 1795219995, str(tip_h - 1): 1795219995}
    _obs_case("d26m-s2-obs-bt-equal-adj-admit", _mut_bt_equal_adj, "ADMIT", None, "Equal block_times across increasing heights MUST ADMIT (kills < -> <=).", allow_malformed=False)

    # 2b. check_rebracket first_sight mismatch (L3522)
    def _mut_rb_fs(c: dict[str, Any]) -> None:
        c["rebracket_tip"] = {
            "clock_watermark": c["clock_watermark"],
            "first_sight": int(c["tip_first_sight"]) + 1,
            "hash": tip_hash,
            "header_time": c["tip_header_time"],
            "height": tip_h,
            "now": now0,
        }
    _obs_case("d26m-s2-rebracket-first-sight-mismatch-refuse", _mut_rb_fs, "REFUSE", "CHAIN_OBSERVATION_VOID", "rebracket_tip with matching tip_hash but different first_sight MUST refuse CHAIN_OBSERVATION_VOID.")

    # 2c. _check_provisional_auth_clock (12 touched survivors via auth_challenge!)
    k_ac_g = fx["_keys"]["alice_gr"]
    ac_ch = copy.deepcopy(base_ch)
    ac_nonce_s2 = _h32("d26m-ac-n")
    ac_env = sl.sign_envelope(
        {
            "auth_alg": "bip340",
            "auth_pubkey": k_ac_g["xonly"],
            "expires_at": now0 + 100,
            "genesis": GENESIS_MAIN,
            "issued_at": now0 - 10,
            "network": "main",
            "nonce": ac_nonce_s2,
            "service_id": "https://app.example.org",
            "type": "seallink-auth-challenge/1",
        },
        [k_ac_g["sk"]],
    )

    def _ac_case(cid: str, mut_fn: Callable[[dict[str, Any]], None], want_v: str, want_c: str | None, note: str, *, allow_malformed: bool = True) -> None:
        ch = copy.deepcopy(ac_ch)
        mut_fn(ch)
        add(
            cid,
            ["SL-LDGR-015"],
            "auth_challenge",
            {
                "chain": ch,
                "challenge": ac_env,
                "journal": {
                    "auth_nonces": {
                        ac_nonce_s2: {
                            "expires_at": now0 + 100,
                            "issued_at": now0 - 10,
                            "purpose": "auth-challenge",
                            "service_id": "https://app.example.org",
                        }
                    },
                    "journal_id": _h32(f"j-{cid}"),
                },
                "service_id": "https://app.example.org",
            },
            want_v,
            want_c,
            f"D26-FIX-11: {note}",
            normalize_chain=False,
            allow_malformed_chain=allow_malformed,
        )

    _ac_case("d26m-s2-pac-bracket-inconsistent-refuse", lambda c: c["observation_bracket"].__setitem__("consistent", False), "REFUSE", "CHAIN_OBSERVATION_VOID", "Provisional auth_challenge with observation_bracket.consistent=False MUST refuse CHAIN_OBSERVATION_VOID.")
    _ac_case(
        "d26m-s2-pac-rb-ht-mismatch-refuse",
        lambda c: c.__setitem__("rebracket_tip", {"hash": tip_hash, "header_time": int(c["tip_header_time"]) + 1, "height": tip_h, "first_sight": c["tip_first_sight"], "now": now0}),
        "REFUSE", "CHAIN_OBSERVATION_VOID",
        "Provisional auth_challenge with rebracket_tip.header_time != tip_header_time on same hash MUST refuse CHAIN_OBSERVATION_VOID.",
    )
    _ac_case(
        "d26m-s2-pac-rb-fs-mismatch-refuse",
        lambda c: c.__setitem__("rebracket_tip", {"hash": tip_hash, "header_time": c["tip_header_time"], "height": tip_h, "first_sight": int(c["tip_first_sight"]) + 1, "now": now0}),
        "REFUSE", "CHAIN_OBSERVATION_VOID",
        "Provisional auth_challenge with rebracket_tip.first_sight != tip_first_sight on same hash MUST refuse CHAIN_OBSERVATION_VOID.",
    )
    def _mut_pac_rb_exact(c: dict[str, Any]) -> None:
        c["tip_header_time"] = now0 + 600
        c["tip_first_sight"] = now0 + 600
        c["rebracket_tip"] = {"first_sight": now0 + 600, "hash": tip_hash, "header_time": now0 + 600, "height": tip_h, "now": now0}
    _ac_case(
        "d26m-s2-pac-rb-ht-future-exact-admit",
        _mut_pac_rb_exact,
        "ADMIT", None,
        "Provisional auth_challenge with rebracket_tip header_time/first_sight == now + future_bound_s MUST ADMIT.",
        allow_malformed=False,
    )
    _ac_case(
        "d26m-s2-pac-rb-ht-future-over-refuse",
        lambda c: c.__setitem__("rebracket_tip", {"hash": _h32("new-tip-2"), "header_time": now0 + 601, "height": tip_h + 1, "first_sight": now0, "now": now0}),
        "REFUSE", "CHAIN_CLOCK_ERROR",
        "Provisional auth_challenge with rebracket_tip header_time > now + future_bound_s MUST refuse CHAIN_CLOCK_ERROR.",
    )
    _ac_case(
        "d26m-s2-pac-rb-fs-future-over-refuse",
        lambda c: c.__setitem__("rebracket_tip", {"hash": _h32("new-tip-3"), "header_time": now0, "height": tip_h + 1, "first_sight": now0 + 601, "now": now0}),
        "REFUSE", "CHAIN_CLOCK_ERROR",
        "Provisional auth_challenge with rebracket_tip first_sight > now + future_bound_s MUST refuse CHAIN_CLOCK_ERROR.",
    )

    # 2d. resolve_name & _scan_confirmed_0x0b_breaks truncated history without first_external_height (L4282, L4851)
    ch_tr = copy.deepcopy(base_ch)
    ch_tr["names"]["id/alice"]["history_truncated"] = True
    ch_tr["names"]["id/alice"].pop("first_external_height", None)
    add(
        "d26m-s2-trunc-history-no-feh-name-resolve-refuse",
        ["SL-IDEN-002"],
        "name_resolve",
        {"chain": ch_tr, "expected_owner_policy": fx["_alice_owner_pol"], "expected_registration": fx["_alice_reg"], "name": "id/alice", "require_history": True},
        "REFUSE",
        "NAME_HISTORY_UNAVAILABLE",
        "D26-FIX-11: Truncated name history missing integer first_external_height MUST refuse NAME_HISTORY_UNAVAILABLE.",
    )

    # 2e. _first_role_change_height & resolve_role_policy exact recent_block_height boundaries (L4535, L4715, L4728)
    k_rc_o = _kp("d26m-rc-o")
    k_rc_g1 = _kp("d26m-rc-g1")
    k_rc_g2 = _kp("d26m-rc-g2")
    pol_rco = {"kind": "key", "pk": k_rc_o["comp"]}
    reg_rc = {"txid": _h32("d26m-rc-reg"), "vout": 0}
    ch_rc = copy.deepcopy(base_ch)
    ch_rc["names"]["id/d26m-rc"] = sv.make_name_history(
        "id/d26m-rc",
        reg_rc,
        pol_rco,
        {"link": {"grant": k_rc_g1["xonly"]}},
        first_height=748000,
        update_height=749000,
        firstupdate_self_funded=True,
    )
    prev_rc_tx = ch_rc["names"]["id/d26m-rc"]["updates"][-1]["txid"]
    ch_rc["names"]["id/d26m-rc"]["updates"].append(
        _name_upd(
            "id/d26m-rc",
            pol_rco,
            {"link": {"grant": k_rc_g2["xonly"]}},
            txid=_h32("d26m-rc-u2"),
            height=749500,
            prev_txid=prev_rc_tx,
            prev_pol=pol_rco,
        )
    )
    st_rc1 = sl.sign_envelope(
        {
            "genesis": GENESIS_MAIN,
            "issuer": {"name": "id/d26m-rc", "owner_policy": pol_rco, "registration": reg_rc},
            "network": "main",
            "not_after": now0 + 3600,
            "not_before": now0 - 10,
            "seq": 1,
            "statement_kind": "transport-binding",
            "subject": {"endpoint": "https://rc1.example.org", "key_alg": "sha256-spki", "key_hex": _h32("d26m-rc1-spki"), "transport": "https-tls-spki"},
            "type": "seallink-statement/1",
        },
        [k_rc_g1["sk"]],
    )
    st_rc2 = sl.sign_envelope(
        {
            "genesis": GENESIS_MAIN,
            "issuer": {"name": "id/d26m-rc", "owner_policy": pol_rco, "registration": reg_rc},
            "network": "main",
            "not_after": now0 + 3600,
            "not_before": now0 - 10,
            "seq": 1,
            "statement_kind": "transport-binding",
            "subject": {"endpoint": "https://rc2.example.org", "key_alg": "sha256-spki", "key_hex": _h32("d26m-rc2-spki"), "transport": "https-tls-spki"},
            "type": "seallink-statement/1",
        },
        [k_rc_g2["sk"]],
    )
    # Historical verification at exact h=749500 with new key g2 MUST ADMIT, while old key g1 at h=749499 MUST ADMIT!
    add(
        "d26m-s2-issuer-role-at-rotation-h-newkey-admit",
        ["SL-IDEN-002"],
        "issuer_role",
        {"anchor_height": 749500, "chain": ch_rc, "envelope": st_rc2, "issuer_pin": {"name": "id/d26m-rc", "owner_policy": pol_rco, "registration": reg_rc}, "role": "grant"},
        "ADMIT",
        None,
        "D26-FIX-05: Role key rotated at h=749500 MUST ADMIT at exact height h=749500.",
    )
    add(
        "d26m-s2-issuer-role-before-rotation-h-oldkey-admit",
        ["SL-IDEN-002"],
        "issuer_role",
        {"anchor_height": 749499, "chain": ch_rc, "envelope": st_rc1, "issuer_pin": {"name": "id/d26m-rc", "owner_policy": pol_rco, "registration": reg_rc}, "role": "grant"},
        "ADMIT",
        None,
        "D26-FIX-05: Prior role key active at h=749499 (just before rotation at 749500) MUST ADMIT.",
    )

    # 2f. _extract_slnk_bytes_strict (L3285 duplicate (vout, hex) merge + L3298 from_outputs_merge without SLNK)
    ch_slnk = copy.deepcopy(fx["chain"])
    itx_id = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    op_spk = ch_slnk["txs"][itx_id].get("opreturn_hex")
    rm.normalize_chain_fixture(ch_slnk)
    ch_slnk["txs"][itx_id].pop("opreturn_hex", None)
    ch_slnk["txs"][itx_id]["opreturns"] = [{"script_pubkey_hex": op_spk, "value_sat": 0, "vout": 0}]
    ch_slnk["txs"][itx_id]["outputs"]["0"] = {"script_pubkey_hex": op_spk, "value_sat": 0}
    ch_slnk["txs"][itx_id]["outputs"]["1"] = {"script_pubkey_hex": "6a04deadbeef", "value_sat": 0}
    add(
        "d26m-s2-slnk-dedup-opreturns-and-outputs-admit",
        ["SL-LDGR-003"],
        "invocation",
        {"actual_message_meta": fx["actual_message_meta"], "bundle": fx["bundle"], "chain": ch_slnk, "executor_cfg": fx["executor_cfg"], "invocation": fx["invocation"], "journal": {"journal_id": _h32("d26m-slnk-j")}},
        "ADMIT",
        None,
        "D26-FIX-11: Duplicate OP_RETURN listed in both tx.opreturns and tx.outputs at same (vout, spk) plus non-SLNK OP_RETURN MUST deduplicate cleanly and ADMIT.",
        normalize_chain=False,
    )


def _add_sec3_journal_cl3_cl4_cl5_halt(add: Callable[..., None]) -> None:
    """Section 3: Journal append/CAS/boundary, CL-3/CL-4/CL-5 paired controls, _validate_log_head_peaks, _validate_entry_fallback, zero-debit halt, record_closure."""
    fx = rm._base_invocation_fixture()
    base_ch = copy.deepcopy(fx["chain"])
    rm.normalize_chain_fixture(base_ch)
    base_ch.setdefault("blocks", {})
    base_ch.setdefault("block_times", {})
    tip_h = int(base_ch["tip_height"])
    now0 = 1795220000

    # --- 3a. CL-3 paired positive controls: session-state op="open" (request_id == session_id) + op="extend" (request_id != session_id) ---
    sid_cl3 = _h32("d26m-cl3-sid")
    tok_cl3_1 = _h32("d26m-cl3-tok1")
    tok_cl3_2 = _h32("d26m-cl3-tok2")
    open_body_cl3 = {
        "expires_at": now0 + 3600,
        "grant_id": _h32("d26m-cl3-gid"),
        "nonce": _h32("d26m-cl3-n1"),
        "op": "open",
        "proof_path": [{"grant_id": _h32("d26m-cl3-gid"), "issuance_txid": _h32("d26m-cl3-itx")}],
        "recorded_at": now0,
        "request_id": sid_cl3,
        "root_recent_height": 749900,
        "session_id": sid_cl3,
        "slot_binding": _h32("d26m-cl3-sb"),
        "token_sha256": tok_cl3_1,
    }
    ext_body_cl3 = {
        **open_body_cl3,
        "expires_at": now0 + 7200,
        "nonce": _h32("d26m-cl3-n2"),
        "op": "extend",
        "recorded_at": now0 + 60,
        "request_id": _h32("d26m-cl3-ext-req"),
        "token_sha256": tok_cl3_2,
    }
    add(
        "d26m-cl3-session-open-reqid-eq-sid-admit",
        ["SL-GRNT-010"],
        "journal_cas_fence",
        {
            "append_body": open_body_cl3,
            "append_kind": "session-state",
            "journal_id": _h32("d26m-cl3-j1"),
        },
        "ADMIT",
        None,
        "CL-3 / D26-FIX-15: session-state op='open' with request_id == session_id MUST ADMIT.",
        module="bearer-sessions",
    )
    add(
        "d26m-cl3-session-extend-reqid-neq-sid-admit",
        ["SL-GRNT-010"],
        "journal_cas_fence",
        {
            "append_body": ext_body_cl3,
            "append_kind": "session-state",
            "initial_entries": [{"body": open_body_cl3, "kind": "session-state"}],
            "journal_id": _h32("d26m-cl3-j2"),
        },
        "ADMIT",
        None,
        "CL-3 / D26-FIX-15: session-state op='extend' with distinct request_id != session_id MUST ADMIT.",
        module="bearer-sessions",
    )

    # --- 3b. CL-4 paired controls: session-state with bearer-sessions enabled (ADMIT) + session-use core-only (REFUSE ACTION_UNSUPPORTED) ---
    je_ss_cl4 = {
        "body": open_body_cl3,
        "journal_id": _h32("d26m-cl4-j1"),
        "kind": "session-state",
        "pos": 1,
        "prev_commitment": _h32("d26m-cl4-prev1"),
        "type": "seallink-journal-entry/1",
    }
    add(
        "d26m-cl4-session-state-mod-enabled-admit",
        ["SL-WIRE-017"],
        "raw_wire",
        {"enabled_modules": ["core", "bearer-sessions"], "object": je_ss_cl4},
        "ADMIT",
        None,
        "CL-4 / D26-FIX-15: session-state journal entry with enabled_modules=['core','bearer-sessions'] MUST ADMIT.",
    )
    suse_body_cl4 = {
        "action": "mail/read",
        "debits": [
            {
                "account": "session",
                "amount": "1",
                "bucket_id": "term",
                "grant_id": _h32("d26m-cl3-gid"),
                "quota_kind": "seallink/count",
                "resource": "mailbox:id/alice:work",
                "unit": "calls",
                "window": "term",
            }
        ],
        "grant_id": _h32("d26m-cl3-gid"),
        "recorded_at": now0 + 10,
        "session_id": sid_cl3,
    }
    je_su_cl4 = {
        "body": suse_body_cl4,
        "journal_id": _h32("d26m-cl4-j2"),
        "kind": "session-use",
        "pos": 1,
        "prev_commitment": _h32("d26m-cl4-prev2"),
        "type": "seallink-journal-entry/1",
    }
    add(
        "d26m-cl4-session-use-core-only-refuse",
        ["SL-WIRE-017"],
        "raw_wire",
        {"enabled_modules": ["core"], "object": je_su_cl4},
        "REFUSE",
        "ACTION_UNSUPPORTED",
        "CL-4 / D26-FIX-15: session-use journal entry with core-only enabled_modules MUST refuse ACTION_UNSUPPORTED.",
    )

    # --- 3c. CL-5 paired controls: cross-scope auth_challenge nonce ("grant", n) ADMIT vs ("auth", n) REFUSE ---
    ch_cl5 = copy.deepcopy(base_ch)
    n_cl5 = _h32("d26m-cl5-nonce")
    ac_cl5 = sl.sign_envelope(
        {
            "auth_alg": "bip340",
            "auth_pubkey": fx["_keys"]["alice_gr"]["xonly"],
            "expires_at": int(ch_cl5["now"]) + 100,
            "genesis": GENESIS_MAIN,
            "issued_at": int(ch_cl5["now"]) - 10,
            "network": "main",
            "nonce": n_cl5,
            "service_id": "https://app.example.org",
            "type": "seallink-auth-challenge/1",
        },
        [fx["_keys"]["alice_gr"]["sk"]],
    )
    ac_cl5_nonces = {
        n_cl5: {
            "expires_at": int(ch_cl5["now"]) + 100,
            "issued_at": int(ch_cl5["now"]) - 10,
            "purpose": "auth-challenge",
            "service_id": "https://app.example.org",
        }
    }
    add(
        "d26m-cl5-auth-nonce-cross-scope-grant-admit",
        ["SL-GRNT-008"],
        "auth_challenge",
        {
            "chain": ch_cl5,
            "challenge": ac_cl5,
            "journal": {
                "auth_nonces": ac_cl5_nonces,
                "chain_scope": ["main", GENESIS_MAIN],
                "initial_entries": [
                    {"body": {"expires_at": int(ch_cl5["now"]) + 300, "invocation_id": _h32("d26m-cl5-gr"), "nonce": n_cl5, "scope": "invocation"}, "kind": "nonce"}
                ],
                "journal_id": _h32("d26m-cl5-j1"),
            },
            "service_id": "https://app.example.org",
        },
        "ADMIT",
        None,
        "CL-5 / D26-FIX-15: Same nonce previously recorded under scope='invocation' MUST NOT collide with auth_challenge (scope='auth') -> ADMIT.",
    )
    add(
        "d26m-cl5-auth-nonce-same-scope-auth-refuse",
        ["SL-GRNT-008"],
        "auth_challenge",
        {
            "chain": ch_cl5,
            "challenge": ac_cl5,
            "journal": {
                "auth_nonces": ac_cl5_nonces,
                "chain_scope": ["main", GENESIS_MAIN],
                "initial_entries": [
                    {"body": {"expires_at": int(ch_cl5["now"]) + 300, "invocation_id": _h32("d26m-cl5-ar"), "nonce": n_cl5, "scope": "auth"}, "kind": "nonce"}
                ],
                "journal_id": _h32("d26m-cl5-j2"),
            },
            "service_id": "https://app.example.org",
        },
        "REFUSE",
        "AUTH_CHALLENGE_INVALID",
        "CL-5 / D26-FIX-15: Same nonce already recorded under scope='auth' MUST collide on auth_challenge -> REFUSE AUTH_CHALLENGE_INVALID.",
    )

    # --- 3d. Journal append recovery/boundary external-witness & chain checks (L1643..1682, L1764, L1785) ---
    ch_jb = copy.deepcopy(base_ch)
    rm.normalize_chain_fixture(ch_jb)
    ch_jb.setdefault("blocks", {})
    ch_jb.setdefault("block_times", {})
    ch_jb["tip_height"] = tip_h
    ch_jb["tip_header_time"] = now0 + 7201
    ch_jb["tip_median_time_past"] = now0 + 7201
    ch_jb["tip_first_sight"] = now0 + 7202
    ch_jb["now"] = now0 + 7205
    ch_jb["clock_watermark"] = now0 + 7100
    bh_tip = ch_jb["tip_hash"]
    ch_jb["block_times"][str(tip_h)] = now0 + 7201
    ch_jb_reg = copy.deepcopy(ch_jb)
    ch_jb_reg["network"] = "regtest"
    ch_jb_reg["genesis"] = GENESIS_REGTEST

    # Recovery with exact bh_r == tip_height (ADMIT, kills > -> >= at L1662), bh_r == tip_height+1 (REFUSE), block_time mismatch (REFUSE), chain=None (REFUSE)
    add(
        "d26m-s3-recovery-clear-exact-tip-admit",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "append_body": {"boundary_header_time": now0 + 7201, "boundary_height": tip_h, "fenced_at": now0, "new_write_token": 1, "prev_write_token": 0},
            "append_kind": "recovery",
            "chain": ch_jb,
            "journal_id": _h32("d26m-s3-r-tip-ok"),
        },
        "ADMIT",
        None,
        "D26-FIX-15: Live recovery clearing fence at exact boundary_height == chain.tip_height MUST ADMIT.",
        normalize_chain=False,
    )
    add(
        "d26m-s3-recovery-clear-above-tip-refuse",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "append_body": {"boundary_header_time": now0 + 7201, "boundary_height": tip_h + 1, "fenced_at": now0, "new_write_token": 1, "prev_write_token": 0},
            "append_kind": "recovery",
            "chain": ch_jb,
            "journal_id": _h32("d26m-s3-r-tip-hi"),
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-15: Live recovery clearing fence at boundary_height > chain.tip_height MUST refuse CHAIN_FRAME_INVALID.",
        normalize_chain=False,
    )
    add(
        "d26m-s3-recovery-clear-bt-mismatch-refuse",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "append_body": {"boundary_header_time": now0 + 7202, "boundary_height": tip_h, "fenced_at": now0, "new_write_token": 1, "prev_write_token": 0},
            "append_kind": "recovery",
            "chain": ch_jb,
            "journal_id": _h32("d26m-s3-r-bt-bad"),
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-15: Live recovery clearing fence with mismatched block_times MUST refuse CHAIN_FRAME_INVALID.",
        normalize_chain=False,
    )
    add(
        "d26m-s3-recovery-clear-no-chain-refuse",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "append_body": {"boundary_header_time": now0 + 7201, "boundary_height": tip_h, "fenced_at": now0, "new_write_token": 1, "prev_write_token": 0},
            "append_kind": "recovery",
            "journal_id": _h32("d26m-s3-r-no-ch"),
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-15: Live recovery clearing fence without ChainView MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Boundary clearing recovery fence: exact tip_h (ADMIT), no chain (REFUSE), foreign chain (CHAIN_MISMATCH), bt mismatch (CHAIN_FRAME_INVALID)
    rec_init = [{"body": {"boundary_header_time": now0 + 7200, "boundary_height": tip_h - 10, "fenced_at": now0, "new_write_token": 1, "prev_write_token": 0}, "kind": "recovery"}]
    add(
        "d26m-s3-boundary-clear-exact-tip-admit",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "append_body": {"block_hash": bh_tip, "block_height": tip_h, "header_time": now0 + 7201},
            "append_kind": "boundary",
            "chain": ch_jb,
            "initial_entries": rec_init,
            "journal_id": _h32("d26m-s3-b-tip-ok"),
        },
        "ADMIT",
        None,
        "D26-FIX-15: Live boundary clearing recovery fence at exact block_height == chain.tip_height MUST ADMIT.",
        normalize_chain=False,
    )
    add(
        "d26m-s3-boundary-clear-no-chain-refuse",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "append_body": {"block_hash": bh_tip, "block_height": tip_h, "header_time": now0 + 7201},
            "append_kind": "boundary",
            "initial_entries": rec_init,
            "journal_id": _h32("d26m-s3-b-no-ch"),
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-15: Live boundary clearing recovery fence without ChainView MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d26m-s3-boundary-clear-foreign-chain-refuse",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "append_body": {"block_hash": bh_tip, "block_height": tip_h, "header_time": now0 + 7201},
            "append_kind": "boundary",
            "chain": ch_jb_reg,
            "chain_scope": ["main", GENESIS_MAIN],
            "initial_entries": rec_init,
            "journal_id": _h32("d26m-s3-b-fchain"),
        },
        "REFUSE",
        "CHAIN_MISMATCH",
        "D26-FIX-15: Live boundary clearing recovery fence against foreign-chain ChainView MUST refuse CHAIN_MISMATCH.",
        normalize_chain=False,
    )
    add(
        "d26m-s3-boundary-clear-bt-mismatch-refuse",
        ["SL-GRNT-008"],
        "journal_cas_fence",
        {
            "append_body": {"block_hash": bh_tip, "block_height": tip_h, "header_time": now0 + 7202},
            "append_kind": "boundary",
            "chain": ch_jb,
            "initial_entries": rec_init,
            "journal_id": _h32("d26m-s3-b-bt-bad"),
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D26-FIX-15: Live boundary clearing recovery fence with mismatched block_times MUST refuse CHAIN_FRAME_INVALID.",
        normalize_chain=False,
    )

    # --- 3e. BucketIdStr uint53 exact boundary (L1643) ---
    def _res_bkt(bkt_str: str) -> dict[str, Any]:
        return {
            "action": "mail/send",
            "expires_at": now0 + 300,
            "grant_id": _h32("d26m-bkt-g"),
            "invocation_id": _h32("d26m-bkt-i"),
            "nonce": _h32("d26m-bkt-n"),
            "recorded_at": now0,
            "reservations": [
                {
                    "account": "own",
                    "amount": "1",
                    "bucket_id": bkt_str,
                    "grant_id": _h32("d26m-bkt-g"),
                    "quota_kind": "seallink/count",
                    "resource": "mailbox:id/alice:work",
                    "unit": "messages",
                    "window": "seconds:60",
                }
            ],
        }
    add(
        "d26m-s3-bucket-id-exact-uint53-admit",
        ["SL-WIRE-007"],
        "journal_cas_fence",
        {"append_body": _res_bkt("sec:9007199254740991"), "append_kind": "reservation", "journal_id": _h32("d26m-bkt-ok")},
        "ADMIT",
        None,
        "D26-FIX-16 (H-XM-15): BucketIdStr at exact MAX_UINT53 (sec:9007199254740991) MUST ADMIT.",
    )
    add(
        "d26m-s3-bucket-id-over-uint53-refuse",
        ["SL-WIRE-007"],
        "journal_cas_fence",
        {"append_body": _res_bkt("sec:9007199254740992"), "append_kind": "reservation", "journal_id": _h32("d26m-bkt-hi")},
        "REFUSE",
        "WIRE_MEMBER",
        "D26-FIX-16 (H-XM-15): BucketIdStr above MAX_UINT53 (sec:9007199254740992) MUST refuse WIRE_MEMBER.",
    )

    # --- 3f. _validate_log_head_peaks (L1158, L1160): power-of-2 tree_sz w/ empty peaks + empty croot ---
    def _lh_body(max_seq: int, croot: str, peaks: list[str] | None = None) -> dict[str, Any]:
        b: dict[str, Any] = {
            "block_hash": _h32("d26m-lh-bh"),
            "checkpoint_id": _h32("d26m-lh-cid"),
            "checkpoint_object_id": _h32("d26m-lh-oid"),
            "checkpoint_state_id": _h32("d26m-lh-sid"),
            "checkpoint_txid": _h32("d26m-lh-tx"),
            "checkpoints_peaks": peaks if peaks is not None else [],
            "checkpoints_root": croot,
            "confirmed_height": 749900,
            "cumulative_entries_count": 1,
            "denials_root": sl.SMT_EMPTY_ROOT,
            "issuer_name": "id/alice",
            "issuer_registration": fx["_alice_reg"],
            "log_id": _h32("d26m-lh-lid"),
            "log_root_height": 749800,
            "max_seq": max_seq,
            "role": "cred",
            "terminal": True,
        }
        return b

    # max_seq=3 -> tree_size=2 (power of 2!) with empty peaks -> WIRE_MEMBER!
    # max_seq=4 -> tree_size=3 (non-power of 2!) with empty peaks & non-empty croot -> ADMIT; with EMPTY_CHECKPOINTS_ROOT -> WIRE_MEMBER!
    add(
        "d26m-s3-log-head-pow2-no-peaks-refuse",
        ["SL-CONT-012"],
        "journal_cas_fence",
        {"append_body": _lh_body(3, _h32("d26m-lh-cr")), "append_kind": "log-head", "journal_id": _h32("d26m-lh-j1")},
        "REFUSE",
        "WIRE_MEMBER",
        "D26-FIX-06: log-head with power-of-2 tree_size (max_seq=3) and empty checkpoints_peaks MUST refuse WIRE_MEMBER.",
    )
    add(
        "d26m-s3-log-head-nonpow2-no-peaks-admit",
        ["SL-CONT-012"],
        "journal_cas_fence",
        {"append_body": _lh_body(4, _h32("d26m-lh-cr4")), "append_kind": "log-head", "journal_id": _h32("d26m-lh-j2")},
        "ADMIT",
        None,
        "D26-FIX-06: log-head with non-power-of-2 tree_size (max_seq=4, popcount>1) cold-start sentinel empty peaks & non-empty croot MUST ADMIT.",
    )
    add(
        "d26m-s3-log-head-nonpow2-empty-croot-refuse",
        ["SL-CONT-012"],
        "journal_cas_fence",
        {"append_body": _lh_body(4, sl.EMPTY_CHECKPOINTS_ROOT), "append_kind": "log-head", "journal_id": _h32("d26m-lh-j3")},
        "REFUSE",
        "WIRE_MEMBER",
        "D26-FIX-06: log-head with non-power-of-2 tree_size (max_seq=4) and EMPTY_CHECKPOINTS_ROOT MUST refuse WIRE_MEMBER.",
    )


def _add_sec4_logs_pretea_checkpoints(add: Callable[..., None]) -> None:
    """Section 4: Pre-TEA terminal resolution (51 surv), _verify_log_tracked_item[_impl] (26 surv), verify_log_checkpoint (9 surv), consistency/fraud/ticket (~110 touched targets)."""
    fx = rm._base_invocation_fixture()
    k_o, k_r, k_s, k_s2 = _kp("d26m-pt-own"), _kp("d26m-pt-role"), _kp("d26m-pt-seal"), _kp("d26m-pt-seal2")
    pol_o = {"kind": "key", "pk": k_o["comp"]}
    pol_s = {"kind": "key", "pk": k_s["comp"]}
    pol_s2 = {"kind": "key", "pk": k_s2["comp"]}
    reg = {"txid": _h32("d26m-pt-reg"), "vout": 0}
    pin = {"name": "id/d26m-pt", "owner_policy": pol_o, "registration": reg, "role_policy": {"m": 1, "pks": [k_r["xonly"]]}}
    subj_k = _kp("d26m-pt-subj")["xonly"]

    ch = copy.deepcopy(fx["chain"])
    ch["names"]["id/d26m-pt"] = sv.make_name_history(
        "id/d26m-pt", reg, pol_o, {"link": {"cred": k_r["xonly"]}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    g0 = _h32("d26m-pt-g0")
    l0_t1, l0_t2 = _h32("d26m-pt-l0-1"), _h32("d26m-pt-l0-2")
    l1_t1, l1_t2 = _h32("d26m-pt-l1-1"), _h32("d26m-pt-l1-2")
    l2_t1, l2_t2 = _h32("d26m-pt-l2-1"), _h32("d26m-pt-l2-2")
    g0_op = {"txid": g0, "vout": 0}
    l0 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/d26m-pt", reg, g0_op)

    # Credential in L0 (2 hops below TEA=L2)
    cred_l0 = sl.sign_envelope({
        "claims": {"tier": "l0"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN,
        "issued_at": 1770000000, "issuer": pin, "lifecycle": "log_tracked", "log_id": l0,
        "network": "main", "not_before_height": 749000, "subject": {"key": subj_k, "mode": "key"},
        "type": "seallink-credential/1",
    }, [k_r["sk"]])
    cid_l0 = sl.object_id(cred_l0["payload"])
    dk_l0 = f"cred:{cid_l0}|*"
    leaf_l0 = sl.log_entry_digest(0x01, sl.content_addr(cred_l0))
    br_l0_1, bps_l0_1 = sl.build_log_batch_root([leaf_l0])
    l0_cp1 = sl.sign_envelope({
        "batch_count": 1, "batch_root": br_l0_1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": g0_op, "issuer": pin, "log_id": l0, "network": "main",
        "next_log_policy": pol_s, "next_log_vout": 1, "prev_log_outpoint": g0_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [k_r["sk"]])
    l0_sid1 = sl.checkpoint_state_id(l0_cp1["payload"])
    l0_leaves = [sl.ckpt_leaf(1, l0_sid1)]
    l0_cp2 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth(l0_leaves).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": g0_op, "handover_next_policy": pol_s, "handover_next_vout": 1,
        "issuer": pin, "log_id": l0, "network": "main", "prev_checkpoint_id": l0_sid1,
        "prev_log_outpoint": {"txid": l0_t1, "vout": 1}, "role": "cred", "seq": 2, "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }, [k_r["sk"]])
    l0_sid2 = sl.checkpoint_state_id(l0_cp2["payload"])

    # L1 (1 hop below TEA=L2): cred_l1_seq1 in L1.cp1, cred_l1_term in L1.cp2 (direct terminal!)
    l1_gop = {"txid": l0_t2, "vout": 1}
    l1 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/d26m-pt", reg, l1_gop, predecessor_log_id=l0, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
    cred_l1 = sl.sign_envelope({
        "claims": {"tier": "l1-s1"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN,
        "issued_at": 1770000001, "issuer": pin, "lifecycle": "log_tracked", "log_id": l1,
        "network": "main", "not_before_height": 749000, "subject": {"key": subj_k, "mode": "key"},
        "type": "seallink-credential/1",
    }, [k_r["sk"]])
    cid_l1 = sl.object_id(cred_l1["payload"])
    dk_l1 = f"cred:{cid_l1}|*"
    cred_l1_t = sl.sign_envelope({
        "claims": {"tier": "l1-term"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN,
        "issued_at": 1770000002, "issuer": pin, "lifecycle": "log_tracked", "log_id": l1,
        "network": "main", "not_before_height": 749000, "subject": {"key": subj_k, "mode": "key"},
        "type": "seallink-credential/1",
    }, [k_r["sk"]])
    cid_l1_t = sl.object_id(cred_l1_t["payload"])
    dk_l1_t = f"cred:{cid_l1_t}|*"

    leaf_l1_1 = sl.log_entry_digest(0x01, sl.content_addr(cred_l1))
    br_l1_1, bps_l1_1 = sl.build_log_batch_root([leaf_l1_1])
    l1_cp1 = sl.sign_envelope({
        "batch_count": 1, "batch_root": br_l1_1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l1_gop, "issuer": pin, "log_id": l1, "network": "main",
        "next_log_policy": pol_s, "next_log_vout": 1, "predecessor_log_id": l0,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": l1_gop,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [k_r["sk"]])
    l1_sid1 = sl.checkpoint_state_id(l1_cp1["payload"])
    l1_leaves = [sl.ckpt_leaf(1, l1_sid1)]

    leaf_l1_2 = sl.log_entry_digest(0x01, sl.content_addr(cred_l1_t))
    br_l1_2, bps_l1_2 = sl.build_log_batch_root([leaf_l1_2])
    l1_cp2 = sl.sign_envelope({
        "batch_count": 1, "batch_root": br_l1_2,
        "checkpoints_root": sl.rfc9162_mth(l1_leaves).hex(),
        "cumulative_entries_count": 2, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l1_gop, "handover_next_policy": pol_s, "handover_next_vout": 1,
        "issuer": pin, "log_id": l1, "network": "main", "predecessor_log_id": l0,
        "prev_checkpoint_id": l1_sid1, "prev_log_outpoint": {"txid": l1_t1, "vout": 1},
        "role": "cred", "seq": 2, "terminal": True, "type": "seallink-log-checkpoint/1",
    }, [k_r["sk"]])
    l1_sid2 = sl.checkpoint_state_id(l1_cp2["payload"])

    # L2 (TEA at seq 1, head at seq 2): cred_l2 in L2.cp1 (seq == TEA.seq!)
    l2_gop = {"txid": l1_t2, "vout": 1}
    l2 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/d26m-pt", reg, l2_gop, predecessor_log_id=l1, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
    cred_l2 = sl.sign_envelope({
        "claims": {"tier": "l2-tea"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN,
        "issued_at": 1770000003, "issuer": pin, "lifecycle": "log_tracked", "log_id": l2,
        "network": "main", "not_before_height": 749000, "subject": {"key": subj_k, "mode": "key"},
        "type": "seallink-credential/1",
    }, [k_r["sk"]])
    cid_l2 = sl.object_id(cred_l2["payload"])
    dk_l2 = f"cred:{cid_l2}|*"
    leaf_l2_1 = sl.log_entry_digest(0x01, sl.content_addr(cred_l2))
    br_l2_1, bps_l2_1 = sl.build_log_batch_root([leaf_l2_1])
    l2_cp1 = sl.sign_envelope({
        "batch_count": 1, "batch_root": br_l2_1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l2_gop, "issuer": pin, "log_id": l2, "network": "main",
        "next_log_policy": pol_s, "next_log_vout": 1, "predecessor_log_id": l1,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": l2_gop,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [k_r["sk"]])
    l2_sid1 = sl.checkpoint_state_id(l2_cp1["payload"])
    l2_leaves = [sl.ckpt_leaf(1, l2_sid1)]
    l2_cp2 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth(l2_leaves).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l2_gop, "issuer": pin, "log_id": l2, "network": "main",
        "next_log_policy": pol_s, "next_log_vout": 1, "predecessor_log_id": l1,
        "prev_checkpoint_id": l2_sid1, "prev_log_outpoint": {"txid": l2_t1, "vout": 1},
        "role": "cred", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [k_r["sk"]])

    spk_s = _spk_hex(pol_s)
    ch["txs"][g0] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": spk_s, "spent_by_txid": l0_t1, "value_sat": 10000}}}
    ch["txs"][l0_t1] = {"confirmed_height": 749901, "inputs": [rm.make_policy_input(g0, 0, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l0_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l0_t2, "value_sat": 10000}}}
    ch["txs"][l0_t2] = {"confirmed_height": 749902, "inputs": [rm.make_policy_input(l0_t1, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l0_cp2)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l1_t1, "value_sat": 10000}}}
    ch["txs"][l1_t1] = {"confirmed_height": 749903, "inputs": [rm.make_policy_input(l0_t2, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l1_t2, "value_sat": 10000}}}
    ch["txs"][l1_t2] = {"confirmed_height": 749904, "inputs": [rm.make_policy_input(l1_t1, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_cp2)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l2_t1, "value_sat": 10000}}}
    ch["txs"][l2_t1] = {"confirmed_height": 749905, "inputs": [rm.make_policy_input(l1_t2, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l2_t2, "value_sat": 10000}}}
    ch["txs"][l2_t2] = {"confirmed_height": 749906, "inputs": [rm.make_policy_input(l2_t1, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_cp2)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "value_sat": 10000}}}
    bd22._populate_blocks(ch)

    tea_l2 = {
        "ancestor_log_ids": [l0, l1],
        "checkpoint_state_id": l2_sid1, "checkpoint_txid": l2_t1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": l2_gop, "issuer_name": "id/d26m-pt",
        "issuer_registration": reg, "log_id": l2, "log_root_height": 749901, "next_log_policy": pol_s,
        "next_log_vout": 1, "predecessor_log_id": l1, "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": l0, "seq": 1, "terminal": False,
    }
    # Block hash map for journal log_heads
    bh_by_h = {v_h: k_bh for k_bh, v_h in ch["blocks"].items()}

    def _mk_jhead(lid: str, cp_env: dict[str, Any], txid: str, h_conf: int, *, pred_lid: str | None = None, term: bool = True) -> dict[str, Any]:
        p = cp_env["payload"]
        sid = sl.checkpoint_state_id(p)
        out: dict[str, Any] = {
            "block_hash": bh_by_h[h_conf],
            "checkpoint_id": sl.object_id(p),
            "checkpoint_object_id": sl.object_id(p),
            "checkpoint_state_id": sid,
            "checkpoint_txid": txid,
            "checkpoints_peaks": [p["checkpoints_root"]] if p["seq"] == 2 else [],
            "checkpoints_root": p["checkpoints_root"],
            "confirmed_height": h_conf,
            "cumulative_entries_count": p["cumulative_entries_count"],
            "denials_root": p["denials_root"],
            "issuer_name": "id/d26m-pt",
            "issuer_registration": reg,
            "log_id": lid,
            "log_root_height": 749901,
            "max_seq": p["seq"],
            "role": "cred",
            "terminal": term,
        }
        if pred_lid is not None:
            out["predecessor_log_id"] = pred_lid
            out["root_log_id"] = l0
        if term:
            out["handover_next_outpoint"] = {"txid": txid, "vout": 1}
            out["handover_next_policy"] = pol_s
        else:
            out["next_log_outpoint"] = {"txid": txid, "vout": 1}
            out["next_log_policy"] = pol_s
        return out

    # 4a. Case A direct terminal pre-TEA (cred_l1_t in L1.cp2 == TEA.genesis_seal_outpoint): ADMIT + negative mutations
    ctx_dir_ok = {
        "batch_proof": bps_l1_2[leaf_l1_2],
        "checkpoint": l1_cp2,
        "checkpoint_txid": l1_t2,
        "head_checkpoint": l2_cp2,
        "head_checkpoint_txid": l2_t2,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "smt_proof": sl.smt_prove({}, dk_l1_t),
    }
    add(
        "d26m-s4-pretea-direct-terminal-admit",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l1_t, "log_ctx": copy.deepcopy(ctx_dir_ok), "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "ADMIT", None,
        "D26-FIX-05 (H-S4-02): Pre-TEA direct terminal checkpoint (cp_txid == TEA.genesis_seal_outpoint.txid, empty predecessor_chain) MUST ADMIT.",
    )
    # Direct terminal negative: TEA checkpoint_txid missing from chain -> h_tea is None -> CHAIN_FRAME_INVALID (L11988)
    ch_no_tea = copy.deepcopy(ch)
    ch_no_tea["txs"].pop(l2_t1)
    _materialize_opreturn_outputs(ch_no_tea)
    add(
        "d26m-s4-pretea-tea-tx-missing-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": ch_no_tea, "credential": cred_l1_t, "log_ctx": copy.deepcopy(ctx_dir_ok), "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Missing TEA checkpoint tx in ChainView (h_tea is None) MUST refuse CHAIN_FRAME_INVALID.",
        normalize_chain=False,
    )
    # Direct terminal negatives: non-terminal cp, wrong handover_next_vout, wrong denials_root (L12000-12004)
    tea_bad_vout = {**copy.deepcopy(tea_l2), "genesis_seal_outpoint": {"txid": l1_t2, "vout": 2}}
    add(
        "d26m-s4-pretea-direct-bad-vout-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l1_t, "log_ctx": copy.deepcopy(ctx_dir_ok), "trusted_epoch_anchor": tea_bad_vout},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Direct terminal checkpoint with handover_next_vout != TEA.genesis_seal_outpoint.vout MUST refuse CHAIN_FRAME_INVALID.",
    )
    tea_bad_dr = {**copy.deepcopy(tea_l2), "predecessor_terminal_denials_root": _h32("d26m-wrong-dr")}
    add(
        "d26m-s4-pretea-direct-bad-dr-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l1_t, "log_ctx": copy.deepcopy(ctx_dir_ok), "trusted_epoch_anchor": tea_bad_dr},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Direct terminal checkpoint with denials_root != TEA.predecessor_terminal_denials_root MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Direct terminal with non-terminal cp (L12000) & missing handover_next_policy (L12001): use terminal cp with handover_next_policy omitted on wire
    l1_cp2_no_hnp = sl.sign_envelope({k: v for k, v in l1_cp2["payload"].items() if k not in ("handover_next_policy", "handover_next_vout")}, [k_r["sk"]])
    ch_no_hnp = copy.deepcopy(ch)
    ch_no_hnp["txs"][l1_t2]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(l1_cp2_no_hnp)).hex()
    _materialize_opreturn_outputs(ch_no_hnp)
    add(
        "d26m-s4-pretea-direct-no-hnp-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": ch_no_hnp, "credential": cred_l1_t, "log_ctx": {**copy.deepcopy(ctx_dir_ok), "checkpoint": l1_cp2_no_hnp}, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Direct terminal checkpoint missing handover_next_policy MUST refuse CHAIN_FRAME_INVALID.",
        normalize_chain=False,
    )
    # Direct terminal with non-empty predecessor_chain -> skips Case A, fails Case B trailing (L11996)
    add(
        "d26m-s4-pretea-direct-extra-pt-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l1_t, "log_ctx": {**copy.deepcopy(ctx_dir_ok), "predecessor_chain": [{"checkpoint": l1_cp2, "checkpoint_txid": l1_t2}, {"checkpoint": l0_cp2, "checkpoint_txid": l0_t2}]}, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Direct terminal checkpoint carrying extra predecessor_chain items MUST NOT bypass Case B trailing check -> CHAIN_FRAME_INVALID.",
    )

    # 4b. Case B 2-hop pre-TEA (cred_l0 in L0.cp1, predecessor_chain=[L1.cp2, L0.cp2]) -> ADMIT + hop mutations (L12035..L12170)
    ctx_l0_2hop = {
        "batch_proof": bps_l0_1[leaf_l0],
        "checkpoint": l0_cp1,
        "checkpoint_txid": l0_t1,
        "checkpoints_proof": sl.rfc9162_inclusion_proof(l0_leaves, 0),
        "head_checkpoint": l2_cp2,
        "head_checkpoint_txid": l2_t2,
        "predecessor_chain": [
            {"checkpoint": l1_cp2, "checkpoint_txid": l1_t2},
            {"checkpoint": l0_cp2, "checkpoint_txid": l0_t2},
        ],
        "smt_proof": sl.smt_prove({}, dk_l0),
    }
    add(
        "d26m-s4-pretea-2hop-l0-valid-admit",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l0, "log_ctx": copy.deepcopy(ctx_l0_2hop), "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "ADMIT", None,
        "D26-FIX-05 (H-S4-02 / H-S4-03): Valid 2-hop pre-TEA credential (L0->L1->L2(TEA)) MUST ADMIT.",
    )
    # 2-hop with LOG_COMPROMISED closure on L1 -> LOG_COMPROMISED (L12039)
    add(
        "d26m-s4-pretea-hop-log-compromised-refuse",
        ["SL-CONT-012"], "credential",
        {
            "chain": copy.deepcopy(ch), "credential": cred_l0, "log_ctx": copy.deepcopy(ctx_l0_2hop),
            "journal": {
                "chain_scope": ["main", GENESIS_MAIN],
                "initial_entries": [{"body": {"cause": "LOG_COMPROMISED", "observed_at": 1795220000, "observed_height": 749904, "subject": {"log_id": l1, "role": "cred", "subject_kind": "log"}}, "kind": "closure"}],
                "journal_id": _h32("d26m-pt-comp-j"),
            },
            "trusted_epoch_anchor": copy.deepcopy(tea_l2),
        },
        "REFUSE", "LOG_COMPROMISED",
        "D26-FIX-05: Pre-TEA walk encountering a LOG_COMPROMISED ancestor epoch MUST refuse LOG_COMPROMISED.",
    )
    # 2-hop with hop_h == h_tea (ADMIT, kills hop_h > cur_h_max -> >= at L12106!) vs hop_h > h_tea (REFUSE CHAIN_FRAME_INVALID, L12107!)
    ch_hop_eq = copy.deepcopy(ch)
    ch_hop_eq["txs"][l1_t2]["confirmed_height"] = 749905  # == h_tea (749905)
    add(
        "d26m-s4-pretea-hop-height-eq-tea-admit",
        ["SL-CONT-012"], "credential",
        {"chain": ch_hop_eq, "credential": cred_l0, "log_ctx": copy.deepcopy(ctx_l0_2hop), "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "ADMIT", None,
        "D26-FIX-05: Pre-TEA terminal hop confirmed at exact same height h_tea MUST ADMIT.",
    )
    # Seed l1 in warm journal at confirmed_height=749904 (setting cur_h_max=749904), and pass l0_cp2 at height 749905 > cur_h_max in predecessor_chain -> hop_h > cur_h_max -> CHAIN_FRAME_INVALID!
    ch_hop_gt = copy.deepcopy(ch)
    ch_hop_gt["txs"].pop(l1_t1, None)
    ch_hop_gt["txs"][l0_t2]["outputs"]["1"].pop("spent_by_txid", None)
    ch_hop_gt["txs"][l0_t2]["confirmed_height"] = 749905  # > cur_h_max (749904) from jh_l1!
    ch_hop_gt["txs"][l0_t2]["block_hash"] = next(bh for bh, h in ch_hop_gt["blocks"].items() if h == 749905)
    _materialize_opreturn_outputs(ch_hop_gt)
    jh_l1_for_gt = _mk_jhead(l1, l1_cp2, l1_t2, 749904, pred_lid=l0, term=True)
    ctx_l0_gt = {**copy.deepcopy(ctx_l0_2hop), "predecessor_chain": [{"checkpoint": l0_cp2, "checkpoint_txid": l0_t2}]}
    add(
        "d26m-s4-pretea-hop-height-gt-tea-refuse",
        ["SL-CONT-012"], "credential",
        {
            "chain": ch_hop_gt, "credential": cred_l0, "log_ctx": ctx_l0_gt,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": jh_l1_for_gt, "kind": "log-head"}], "journal_id": _h32("d26m-pt-gt-j")},
            "trusted_epoch_anchor": copy.deepcopy(tea_l2),
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Pre-TEA terminal hop confirmed at height > cur_h_max MUST refuse CHAIN_FRAME_INVALID.",
        normalize_chain=False,
    )
    # 2-hop with hop wire-invalid (L12046), wrong log_id (L12050), wrong role (L12051), terminal=False (L12052), no handover_next_policy (L12053), wrong handover_next_vout (L12054), bad 0x14 commit (L12104), missing hop_pred_dr (L12125)
    bad_hop_sig = copy.deepcopy(l1_cp2)
    bad_hop_sig["signatures"]["sigs"][0]["sig"] = _flip_hex64(bad_hop_sig["signatures"]["sigs"][0]["sig"][:64]) + bad_hop_sig["signatures"]["sigs"][0]["sig"][64:]
    add(
        "d26m-s4-pretea-hop-bad-wire-sig-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l0, "log_ctx": {**copy.deepcopy(ctx_l0_2hop), "predecessor_chain": [{"checkpoint": bad_hop_sig, "checkpoint_txid": l1_t2}, {"checkpoint": l0_cp2, "checkpoint_txid": l0_t2}]}, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Wire-invalid checkpoint inside pre-TEA predecessor_chain MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Wrong log_id on hop 0 (put l0_cp2 with l1_t2)
    add(
        "d26m-s4-pretea-hop-wrong-lid-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l0, "log_ctx": {**copy.deepcopy(ctx_l0_2hop), "predecessor_chain": [{"checkpoint": l0_cp2, "checkpoint_txid": l1_t2}, {"checkpoint": l0_cp2, "checkpoint_txid": l0_t2}]}, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Pre-TEA hop with log_id != cur_lid MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Wrong role on hop 0
    hop_bad_role = sl.sign_envelope({**copy.deepcopy(l1_cp2["payload"]), "role": "notary"}, [k_r["sk"]])
    add(
        "d26m-s4-pretea-hop-wrong-role-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l0, "log_ctx": {**copy.deepcopy(ctx_l0_2hop), "predecessor_chain": [{"checkpoint": hop_bad_role, "checkpoint_txid": l1_t2}, {"checkpoint": l0_cp2, "checkpoint_txid": l0_t2}]}, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Pre-TEA hop with role != expected role MUST refuse CHAIN_FRAME_INVALID.",
    )
    # terminal=False on hop 0 (use l1_cp1 at l1_t2)
    add(
        "d26m-s4-pretea-hop-nonterminal-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l0, "log_ctx": {**copy.deepcopy(ctx_l0_2hop), "predecessor_chain": [{"checkpoint": l1_cp1, "checkpoint_txid": l1_t2}, {"checkpoint": l0_cp2, "checkpoint_txid": l0_t2}]}, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Non-terminal checkpoint in pre-TEA predecessor_chain MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Missing handover_next_policy on hop 0
    add(
        "d26m-s4-pretea-hop-no-hnp-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l0, "log_ctx": {**copy.deepcopy(ctx_l0_2hop), "predecessor_chain": [{"checkpoint": l1_cp2_no_hnp, "checkpoint_txid": l1_t2}, {"checkpoint": l0_cp2, "checkpoint_txid": l0_t2}]}, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Pre-TEA hop missing handover_next_policy MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Hop fails verify_log_checkpoint (bad 0x14 commitment on l1_t2 -> L12104)
    ch_hop_bad14 = copy.deepcopy(ch)
    ch_hop_bad14["txs"][l1_t2]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, _h32("d26m-bad-14")).hex()
    _materialize_opreturn_outputs(ch_hop_bad14)
    add(
        "d26m-s4-pretea-hop-bad-commit-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": ch_hop_bad14, "credential": cred_l0, "log_ctx": copy.deepcopy(ctx_l0_2hop), "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Pre-TEA hop failing 0x14 commitment verification MUST refuse CHAIN_FRAME_INVALID.",
        normalize_chain=False,
    )
    # Missing hop_pred_dr when walking past L1 (only [l1_cp2] given for L0 cred, no journal head for L0 -> L12125!)
    add(
        "d26m-s4-pretea-hop-missing-pred-dr-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l0, "log_ctx": {**copy.deepcopy(ctx_l0_2hop), "predecessor_chain": [{"checkpoint": l1_cp2, "checkpoint_txid": l1_t2}]}, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Pre-TEA multi-hop walk missing next predecessor denials_root MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Missing BOTH predecessor_chain AND journal head (L12168!)
    ctx_l0_no_pt = {k: v for k, v in copy.deepcopy(ctx_l0_2hop).items() if k != "predecessor_chain"}
    add(
        "d26m-s4-pretea-missing-pred-and-journal-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l0, "log_ctx": ctx_l0_no_pt, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Pre-TEA walk with neither predecessor_chain nor warm journal log_heads MUST refuse CHAIN_FRAME_INVALID.",
    )

    # 4c. Case B journal-cached pre-TEA path (L12127..L12167: 2-hop warm journal ADMIT + every field mismatch!)
    jh_l1 = _mk_jhead(l1, l1_cp2, l1_t2, 749904, pred_lid=l0, term=True)
    jh_l0 = _mk_jhead(l0, l0_cp2, l0_t2, 749902, pred_lid=None, term=True)
    add(
        "d26m-s4-pretea-journal-2hop-valid-admit",
        ["SL-CONT-012"], "credential",
        {
            "chain": copy.deepcopy(ch), "credential": cred_l0, "log_ctx": copy.deepcopy(ctx_l0_no_pt),
            "journal": {
                "chain_scope": ["main", GENESIS_MAIN],
                "initial_entries": [{"body": copy.deepcopy(jh_l0), "kind": "log-head"}, {"body": copy.deepcopy(jh_l1), "kind": "log-head"}],
                "journal_id": _h32("d26m-pt-jh-2hop"),
            },
            "trusted_epoch_anchor": copy.deepcopy(tea_l2),
        },
        "ADMIT", None,
        "D26-FIX-05: Warm journal carrying active terminal log_heads for L1 and L0 MUST satisfy 2-hop pre-TEA walk without predecessor_chain -> ADMIT.",
    )
    # Journal 2-hop missing L0 (L12163)
    add(
        "d26m-s4-pretea-journal-missing-nxt-refuse",
        ["SL-CONT-012"], "credential",
        {
            "chain": copy.deepcopy(ch), "credential": cred_l0, "log_ctx": copy.deepcopy(ctx_l0_no_pt),
            "journal": {
                "chain_scope": ["main", GENESIS_MAIN],
                "initial_entries": [{"body": copy.deepcopy(jh_l1), "kind": "log-head"}],
                "journal_id": _h32("d26m-pt-jh-miss0"),
            },
            "trusted_epoch_anchor": copy.deepcopy(tea_l2),
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05: Warm journal pre-TEA walk missing predecessor L0 log_head MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Journal 1-hop (cred_l1 in L1.cp1) exact height jh_h == h_tea (ADMIT, kills > -> >= at L12142) + field mismatches (L12131..12143)
    ctx_l1_no_pt = {
        "batch_proof": bps_l1_1[leaf_l1_1], "checkpoint": l1_cp1, "checkpoint_txid": l1_t1,
        "checkpoints_proof": sl.rfc9162_inclusion_proof(l1_leaves, 0),
        "head_checkpoint": l2_cp2, "head_checkpoint_txid": l2_t2,
        "smt_proof": sl.smt_prove({}, dk_l1),
    }
    jh_l1_eq_tea = {**copy.deepcopy(jh_l1), "confirmed_height": 749905, "block_hash": bh_by_h[749905]}
    ch_l1_eq = copy.deepcopy(ch)
    ch_l1_eq["txs"][l1_t2]["confirmed_height"] = 749905
    ch_l1_eq["txs"][l1_t2]["block_hash"] = bh_by_h[749905]
    if "749905" in ch_l1_eq.get("block_times", {}):
        ch_l1_eq["txs"][l1_t2]["block_time"] = ch_l1_eq["block_times"]["749905"]
    add(
        "d26m-s4-pretea-journal-1hop-h-eq-tea-admit",
        ["SL-CONT-012"], "credential",
        {
            "chain": ch_l1_eq, "credential": cred_l1, "log_ctx": copy.deepcopy(ctx_l1_no_pt),
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": jh_l1_eq_tea, "kind": "log-head"}], "journal_id": _h32("d26m-pt-jh-eq")},
            "trusted_epoch_anchor": copy.deepcopy(tea_l2),
        },
        "ADMIT", None,
        "D26-FIX-05: Warm journal pre-TEA terminal log_head at exact height == h_tea MUST ADMIT.",
    )
    for tag, mut_jh, note in [
        ("bad-role", {"role": "notary"}, "mismatched role"),
        ("nonterm", {"terminal": False, "next_log_outpoint": {"txid": l1_t2, "vout": 1}, "next_log_policy": pol_s}, "non-terminal log_head"),
        ("bad-iss", {"issuer_name": "id/other"}, "mismatched issuer_name"),
        ("bad-reg", {"issuer_registration": {"txid": _h32("d26m-other-reg"), "vout": 0}}, "mismatched issuer_registration"),
        ("bad-txid", {"checkpoint_txid": _h32("d26m-other-tx")}, "mismatched checkpoint_txid"),
        ("bad-dr", {"denials_root": _h32("d26m-other-dr")}, "mismatched denials_root"),
        ("bad-hno", {"handover_next_outpoint": {"txid": l1_t2, "vout": 2}}, "mismatched handover_next_outpoint"),
        ("bad-lrh", {"log_root_height": 749900}, "mismatched log_root_height"),
        ("h-gt-tea", {"confirmed_height": 749906, "block_hash": bh_by_h[749906]}, "confirmed_height > h_tea"),
    ]:
        jh_m = copy.deepcopy(jh_l1)
        if tag == "nonterm":
            jh_m.pop("handover_next_outpoint", None)
            jh_m.pop("handover_next_policy", None)
        jh_m.update(mut_jh)
        ch_m = copy.deepcopy(ch)
        norm_m = True
        if tag == "h-gt-tea":
            ch_m["txs"].pop(l1_t2, None)
            _materialize_opreturn_outputs(ch_m)
            norm_m = False
        add(
            f"d26m-s4-pretea-jh-{tag}-refuse",
            ["SL-CONT-012"], "credential",
            {
                "chain": ch_m, "credential": cred_l1, "log_ctx": copy.deepcopy(ctx_l1_no_pt),
                "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": jh_m, "kind": "log-head"}], "journal_id": _h32(f"d26m-pt-jh-{tag}")},
                "trusted_epoch_anchor": copy.deepcopy(tea_l2),
            },
            "REFUSE", "CHAIN_FRAME_INVALID",
            f"D26-FIX-05: Warm journal pre-TEA terminal log_head with {note} MUST refuse CHAIN_FRAME_INVALID.",
            normalize_chain=norm_m,
        )

    # 4d. _verify_log_tracked_item_impl & _verify_log_tracked_item (L15524..15534, L15631..15941)
    # Same-epoch cred_l2 in L2.cp1 (seq == TEA.seq == 1) with head at L2.cp2 -> ADMIT (kills <= -> < at L15853!)
    ctx_l2_ok = {
        "batch_proof": bps_l2_1[leaf_l2_1], "checkpoint": l2_cp1, "checkpoint_txid": l2_t1,
        "checkpoints_proof": sl.rfc9162_inclusion_proof(l2_leaves, 0),
        "head_checkpoint": l2_cp2, "head_checkpoint_txid": l2_t2,
        "smt_proof": sl.smt_prove({}, dk_l2),
    }
    add(
        "d26m-s4-same-epoch-seq-eq-tea-admit",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l2, "log_ctx": copy.deepcopy(ctx_l2_ok), "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "ADMIT", None,
        "D26-FIX-05: Credential in TEA epoch at exact seq == TEA.seq with head at seq+1 MUST ADMIT.",
    )
    # Same-epoch cred_l2 with fenced journal -> JOURNAL_FENCED (L15524!)
    add(
        "d26m-s4-log-tracked-fenced-journal-refuse",
        ["SL-CONT-012", "SL-GRNT-008"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l2, "journal": _fenced_journal_seed("s4-lt"), "log_ctx": copy.deepcopy(ctx_l2_ok), "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "JOURNAL_FENCED",
        "D26-FIX-08: Valid log_tracked credential committing overlay log-head to fenced journal MUST refuse JOURNAL_FENCED.",
    )
    # Checkpoint as head (is_cp_head=True) with foreign genesis -> CHAIN_MISMATCH (L15631, L15633); head_checkpoint with foreign genesis -> CHAIN_MISMATCH (L15718, L15720)
    cp_fgen = sl.sign_envelope({**copy.deepcopy(l2_cp1["payload"]), "genesis": GENESIS_REGTEST}, [k_r["sk"]])
    ctx_l2_cphead = {"batch_proof": bps_l2_1[leaf_l2_1], "checkpoint": cp_fgen, "checkpoint_txid": l2_t1, "smt_proof": sl.smt_prove({}, dk_l2)}
    add(
        "d26m-s4-lt-cp-foreign-genesis-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l2, "log_ctx": ctx_l2_cphead, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_MISMATCH",
        "D26-FIX-08: log_ctx.checkpoint (is_cp_head) carrying foreign genesis MUST refuse CHAIN_MISMATCH.",
    )
    hp_fgen = sl.sign_envelope({**copy.deepcopy(l2_cp2["payload"]), "genesis": GENESIS_REGTEST}, [k_r["sk"]])
    add(
        "d26m-s4-lt-head-foreign-genesis-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l2, "log_ctx": {**copy.deepcopy(ctx_l2_ok), "head_checkpoint": hp_fgen}, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_MISMATCH",
        "D26-FIX-08: log_ctx.head_checkpoint carrying foreign genesis MUST refuse CHAIN_MISMATCH.",
    )
    # Checkpoint as head (is_cp_head=True) with wrong role -> CHAIN_FRAME_INVALID (L15636, L15640)
    cp_brole = sl.sign_envelope({**copy.deepcopy(l2_cp1["payload"]), "role": "notary"}, [k_r["sk"]])
    add(
        "d26m-s4-lt-cp-wrong-role-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l2, "log_ctx": {"batch_proof": bps_l2_1[leaf_l2_1], "checkpoint": cp_brole, "checkpoint_txid": l2_t1, "smt_proof": sl.smt_prove({}, dk_l2)}, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-08: log_ctx.checkpoint (is_cp_head) with mismatched role MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Head checkpoint with wrong role -> CHAIN_FRAME_INVALID (L15726)
    hp_brole = sl.sign_envelope({**copy.deepcopy(l2_cp2["payload"]), "role": "notary"}, [k_r["sk"]])
    add(
        "d26m-s4-lt-head-wrong-role-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(ch), "credential": cred_l2, "log_ctx": {**copy.deepcopy(ctx_l2_ok), "head_checkpoint": hp_brole}, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-08: log_ctx.head_checkpoint with mismatched role MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Same-epoch cred_l2 with h_cp > h_tea (L13395 / L15889): put decoy cp1 at height 749906 > h_tea=749905 spending a distinct UTXO (no double spend!)
    ch_gt_tea_same = copy.deepcopy(ch)
    decoy_prev = _h32("d26m-pt-decoy-prev")
    decoy_t = _h32("d26m-pt-decoy-l2-cp1")
    ch_gt_tea_same["txs"][decoy_prev] = {"confirmed_height": 749905, "outputs": {"0": {"script_pubkey_hex": spk_s, "spent_by_txid": decoy_t, "value_sat": 10000}}}
    ch_gt_tea_same["txs"][decoy_t] = {
        "confirmed_height": 749906,
        "inputs": [rm.make_policy_input(decoy_prev, 0, pol_s)],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "value_sat": 10000}},
    }
    rm.normalize_chain_fixture(ch_gt_tea_same)
    add(
        "d26m-s4-same-epoch-cp-gt-tea-height-refuse",
        ["SL-CONT-012"], "credential",
        {"chain": ch_gt_tea_same, "credential": cred_l2, "log_ctx": {**copy.deepcopy(ctx_l2_ok), "checkpoint_txid": decoy_t}, "trusted_epoch_anchor": copy.deepcopy(tea_l2)},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-05 (H-S4-01): Same-epoch checkpoint at seq <= TEA.seq confirmed above h_TEA MUST refuse CHAIN_FRAME_INVALID.",
        normalize_chain=False,
    )

    # 4e. verify_log_checkpoint cold-started ex_head matching/mismatching TEA fields (L13640-13645) + consistency proof (L13874, L14080)
    jh_l2_cold = _mk_jhead(l2, l2_cp1, l2_t1, 749905, pred_lid=l1, term=False)
    ch_l2_unspent1 = copy.deepcopy(ch)
    ch_l2_unspent1["txs"][l2_t1]["outputs"]["1"].pop("spent_by_txid", None)
    ch_l2_unspent1["txs"].pop(l2_t2, None)
    rm.normalize_chain_fixture(ch_l2_unspent1)
    # Exact match on all 5 fields without tea_verified_at -> ADMIT (kills L13640 or->and!)
    add(
        "d26m-s4-cp-cold-exhead-exact-tea-admit",
        ["SL-CONT-012"], "log_checkpoint",
        {
            "chain": ch_l2_unspent1, "checkpoint": l2_cp1, "checkpoint_txid": l2_t1, "is_head": True,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": copy.deepcopy(jh_l2_cold), "kind": "log-head"}], "journal_id": _h32("d26m-cp-ct-ok")},
            "trusted_epoch_anchor": copy.deepcopy(tea_l2),
        },
        "ADMIT", None,
        "D26-FIX-05 (H-S4-04): Warm ex_head at exact TEA seq matching all 5 TEA fields MUST ADMIT idempotently.",
        normalize_chain=False,
    )
    # Empty-batch seq=2 with modified denials_root vs ex_head -> LOG_COMPROMISED (L13874!)
    l2_cp2_bad_dr = sl.sign_envelope({**copy.deepcopy(l2_cp2["payload"]), "denials_root": _h32("d26m-bad-empty-dr")}, [k_r["sk"]])
    ch_bad_dr = copy.deepcopy(ch)
    ch_bad_dr["txs"][l2_t2]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(l2_cp2_bad_dr)).hex()
    _materialize_opreturn_outputs(ch_bad_dr)
    add(
        "d26m-s4-cp-empty-batch-dr-change-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {
            "chain": ch_bad_dr, "checkpoint": l2_cp2_bad_dr, "checkpoint_txid": l2_t2, "is_head": True,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {**copy.deepcopy(jh_l2_cold), "tea_verified_at": l2_sid1}, "kind": "log-head"}], "journal_id": _h32("d26m-cp-edr")},
            "trusted_epoch_anchor": copy.deepcopy(tea_l2),
        },
        "REFUSE", "LOG_COMPROMISED",
        "D26-FIX-06 (H-S4-11): Empty-batch (batch_count==0) continuation checkpoint changing denials_root MUST refuse LOG_COMPROMISED.",
        normalize_chain=False,
    )
    # Unconsumed reorg_prev_consistency_proof on non-orphaned warm ex_head -> CHAIN_FRAME_INVALID (L14080!)
    add(
        "d26m-s4-cp-unconsumed-reorg-cons-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {
            "chain": copy.deepcopy(ch), "checkpoint": l2_cp2, "checkpoint_txid": l2_t2, "is_head": True,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {**copy.deepcopy(jh_l2_cold), "tea_verified_at": l2_sid1}, "kind": "log-head"}], "journal_id": _h32("d26m-cp-rcons")},
            "reorg_prev_consistency_proof": {"first": 1, "hashes": [], "second": 1},
            "trusted_epoch_anchor": copy.deepcopy(tea_l2),
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-07 (H-S4-13): Superfluous unconsumed reorg_prev_consistency_proof on non-orphaned warm journal MUST refuse CHAIN_FRAME_INVALID.",
    )

    # 4f. verify_artifact_ticket: GatekeeperPolicy trusted_notaries with trusted_epoch_anchor/heartbeat_max_blocks without log_id -> WIRE_MEMBER (L16146-16149!)
    art_id_tk = {"digest": _h32("d26m-tk-art"), "scheme": "sha256"}
    art_tid_tk = sl.artifact_target_id(art_id_tk)
    k_tk_n = _kp("d26m-tk-n")
    k_tk_o = _kp("d26m-tk-o")
    k_tk_s = _kp("d26m-tk-s")
    na_tk = sl.sign_envelope({
        "act_kind": "artifact-notarization",
        "attested_at": 1770000010,
        "details": {"artifact_identity": art_id_tk, "claims": [{"claim_id": "seallink/malware-free", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GENESIS_MAIN,
        "lifecycle": "revocable",
        "network": "main",
        "notary": {"name": "id/d26m-tkn", "owner_policy": {"kind": "key", "pk": k_tk_o["comp"]}, "registration": {"txid": _h32("d26m-tkn-reg"), "vout": 0}, "role_policy": {"m": 1, "pks": [k_tk_n["xonly"]]}},
        "notary_seal": {"script_policy": {"kind": "key", "pk": k_tk_s["comp"]}, "txid": _h32("d26m-tkn-seal"), "vout": 0},
        "target_sha256": art_tid_tk,
        "tip_hash": ch["tip_hash"],
        "tip_height": ch["tip_height"],
        "type": "seallink-notary/1",
    }, [k_tk_n["sk"]])
    tkt_tk = {"artifact_identity": art_id_tk, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"notary_act": na_tk}], "target_sha256": art_tid_tk, "type": "seallink-ticket/1"}
    add(
        "d26m-s4-ticket-policy-heartbeat-without-logid-refuse",
        ["SL-ARTF-003"], "artifact_ticket",
        {
            "chain": copy.deepcopy(ch),
            "policy": {
                "allow_reinstatement": True, "mode": "standard", "quorum_m": 1,
                "required_claims": ["seallink/malware-free"],
                "trusted_notaries": [{"heartbeat_max_blocks": 100, "notary_pin": {"name": "id/d26m-tkn", "registration": {"txid": _h32("d26m-tkn-reg"), "vout": 0}}}],
            },
            "ticket": tkt_tk,
        },
        "REFUSE", "WIRE_MEMBER",
        "D26-FIX-08 (H-S4-07): GatekeeperPolicy trusted_notaries[] entry carrying heartbeat_max_blocks without log_id MUST refuse WIRE_MEMBER.",
        module="artifact-notarization",
    )


def _activate_slot2(of: dict[str, Any]) -> None:
    """Activate slot 2 (id/parent-b) on a copy of rm._base_origin_fixture() so contract_assent quorum (min=2) passes."""
    g2_own = rm._kp("o-g2-own")
    g2_gr = of["_keys"]["g2_gr"]
    g2_seal = _kp("d26m-o-g2-seal")
    disp = of["_keys"]["disp"]
    arb = of["_keys"]["arb"]
    reg_cred = of["_keys"]["reg_cred"]
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(disp["comp"], arb["comp"])}
    act_pol_2 = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disp["comp"], g2_seal["comp"])}
    g2_pin = {"name": "id/parent-b", "owner_policy": {"kind": "key", "pk": g2_own["comp"]}, "registration": {"txid": rm._h32("g2-reg"), "vout": 0}}
    origin_p = of["origin_bundle"]["origin"]["payload"]
    origin_id = sl.object_id(origin_p)
    g2_rec_p = {
        "active_policy": act_pol_2,
        "active_vout": 0,
        "activation_mode": "initial",
        "genesis": GENESIS_MAIN,
        "guardian": g2_pin,
        "issuer": origin_p["issuer"],
        "network": "main",
        "origin_id": origin_id,
        "prev_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0},
        "revision": 1,
        "slot": 2,
        "term": {"ceiling_height": 1750000, "mode": "calendar", "not_after_unix": int(of["_maj_unix"])},
        "type": "seallink-guardian/1",
    }
    g2_rec = sl.sign_envelope(g2_rec_p, [reg_cred["sk"]])
    g2_assent = sl.sign_envelope(
        {
            "expires_at": 1795400000,
            "genesis": GENESIS_MAIN,
            "issued_at": 1795220000,
            "network": "main",
            "nonce": _h32("d26m-og2-assent-nonce"),
            "party_id": "slot-2",
            "party_name": "id/parent-b",
            "party_role": "guardian",
            "target_id": sl.object_id(g2_rec_p),
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        },
        [g2_gr["sk"]],
    )
    g2_init_txid = _h32("d26m-og2-init-0x12")
    of["chain"]["names"]["id/parent-b"] = sv.make_name_history(
        "id/parent-b", g2_pin["registration"], g2_pin["owner_policy"], {"link": {"grant": g2_gr["xonly"]}}, first_height=748000, update_height=748600
    )
    of["chain"]["txs"][rm._h32("os2-vac")]["outputs"]["0"]["spent_by_txid"] = g2_init_txid
    of["chain"]["txs"][g2_init_txid] = {
        "confirmed_height": 749022,
        "inputs": [rm.make_policy_input(rm._h32("os2-vac"), 0, vac_pol)],
        "opreturn_hex": sl.encode_opreturn(0x12, sl.content_addr(g2_rec)).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(act_pol_2)}},
    }
    of["origin_bundle"]["guardian_records"].append(g2_rec)
    of["origin_bundle"]["guardian_assents"].append(g2_assent)
    of["origin_bundle"]["initial_guardian_disclosures"]["2"] = {"name_pin": g2_pin, "salt_hex": rm._h32("salt-g2")}
    rm.ensure_guardian_assent_anchors(of["origin_bundle"], of["chain"])


def _add_sec5_origin_guardianship_wards(add: Callable[..., None]) -> None:
    """Section 5: _verify_guardian_incoming_assent (12 surv), verify_ward_approvals (15 surv), origin depth/custody/slot/F-15 (~75 touched targets)."""
    # --- 5a. _verify_guardian_incoming_assent (L6522..6557) ---
    of_ga = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_ga["origin_bundle"], of_ga["chain"])
    ga_map = of_ga["origin_bundle"]["guardian_assent_anchors"]
    ga_id0 = next(iter(ga_map.keys()))
    ga_tx0 = ga_map[ga_id0] if isinstance(ga_map[ga_id0], str) else ga_map[ga_id0]["txid"]
    ga_env0 = of_ga["origin_bundle"]["guardian_assents"][0]
    ga_caddr0 = sl.content_addr(ga_env0)

    def _ga_inactive_case(cid: str, mut_fn: Callable[[dict[str, Any], dict[str, Any]], None], note: str, *, op_min_depth: int = 1, extra_inp: dict[str, Any] | None = None, norm: bool = True) -> None:
        ob_m = copy.deepcopy(of_ga["origin_bundle"])
        ch_m = copy.deepcopy(of_ga["chain"])
        mut_fn(ob_m, ch_m)
        inp_m: dict[str, Any] = {
            "chain": ch_m,
            "expect_slot_states": {"1": "zero_authority"},
            "operator_min_depth": op_min_depth,
            "origin_bundle": ob_m,
            "trusted_origin_issuer_pins": of_ga["trusted_origin_issuer_pins"],
        }
        if extra_inp:
            inp_m.update(extra_inp)
        add(cid, ["SL-ORIG-003"], "origin_status", inp_m, "ADMIT_WARD", None, f"D26-FORK-5 (H-XM-08): {note}", normalize_chain=norm)

    # Bad anchor entry type (L6522) is schema-forbidden by runner-contract.schema.json; tested in self_test().
    # Missing anchor tx on chain (L6525)
    def _mut_ga_miss(ob: dict[str, Any], ch: dict[str, Any]) -> None:
        rm.normalize_chain_fixture(ch)
        for tv in ch["txs"].values():
            for ov in (tv.get("outputs") or {}).values():
                if isinstance(ov, dict) and ov.get("spent_by_txid") == ga_tx0:
                    ov.pop("spent_by_txid", None)
        ch["txs"].pop(ga_tx0, None)
    _ga_inactive_case("d26m-s5-ga-missing-anchor-tx-pending", _mut_ga_miss, "Missing guardian assent anchor tx in ChainView keeps slot pending.", norm=False)
    # Shallow anchor depth (tip - h_assent + 1 < operator_min_depth, L6531)
    def _mut_ga_shallow(ob: dict[str, Any], ch: dict[str, Any]) -> None:
        ch["txs"][ga_tx0]["confirmed_height"] = ch["tip_height"]
    _ga_inactive_case("d26m-s5-ga-shallow-depth-pending", _mut_ga_shallow, "Guardian assent anchor below operator_min_depth keeps slot pending.", op_min_depth=3)
    # Missing witness-W on anchor tx (L6533)
    def _mut_ga_bad_wit(ob: dict[str, Any], ch: dict[str, Any]) -> None:
        rm.normalize_chain_fixture(ch)
        for tv in ch["txs"].values():
            for ov in (tv.get("outputs") or {}).values():
                if isinstance(ov, dict) and ov.get("spent_by_txid") == ga_tx0:
                    ov.pop("spent_by_txid", None)
        ch["txs"][ga_tx0]["inputs"] = [{"prev_txid": _h32("d26m-ga-legacy"), "prev_vout": 0, "script_sig_hex": "00", "witness": []}]
    _ga_inactive_case("d26m-s5-ga-no-witness-w-pending", _mut_ga_bad_wit, "Guardian assent anchor lacking SegWit witness-W keeps slot pending.", norm=False)
    # No OP_RETURN on anchor tx (L6536)
    def _mut_ga_no_opret(ob: dict[str, Any], ch: dict[str, Any]) -> None:
        rm.normalize_chain_fixture(ch)
        ch["txs"][ga_tx0].pop("opreturn_hex", None)
        ch["txs"][ga_tx0]["opreturns"] = []
        ch["txs"][ga_tx0]["outputs"] = {}
    _ga_inactive_case("d26m-s5-ga-no-opreturn-pending", _mut_ga_no_opret, "Guardian assent anchor lacking OP_RETURN keeps slot pending.", norm=False)
    # 0x01 with superfluous batch_proof (L6538-6539)
    _ga_inactive_case(
        "d26m-s5-ga-0x01-with-batch-proof-pending",
        lambda ob, ch: ob["guardian_assent_anchors"].__setitem__(ga_id0, {"batch_proof": {"leaf_digest": ga_caddr0, "root": ga_caddr0, "steps": []}, "txid": ga_tx0}),
        "0x01 guardian assent anchor with superfluous batch_proof keeps slot pending.",
    )
    def _set_ga_opret(ch: dict[str, Any], spk_op: str) -> None:
        ch["txs"][ga_tx0].pop("opreturn_hex", None)
        ch["txs"][ga_tx0]["outputs"]["0"] = {"script_pubkey_hex": spk_op, "value_sat": 0}
        ch["txs"][ga_tx0]["opreturns"] = [{"script_pubkey_hex": spk_op, "value_sat": 0, "vout": 0}]
    # 0x01 with wrong commitment (L6538-6539)
    def _mut_ga_wrong_commit(ob: dict[str, Any], ch: dict[str, Any]) -> None:
        rm.normalize_chain_fixture(ch)
        _set_ga_opret(ch, sl.encode_opreturn(0x01, _h32("d26m-ga-wrong")).hex())
    _ga_inactive_case("d26m-s5-ga-0x01-wrong-commit-pending", _mut_ga_wrong_commit, "0x01 guardian assent anchor with wrong commitment keeps slot pending.", norm=False)
    # 0x02 with bad batch_proof (L6547)
    def _mut_ga_0x02_bad(ob: dict[str, Any], ch: dict[str, Any]) -> None:
        rm.normalize_chain_fixture(ch)
        _set_ga_opret(ch, sl.encode_opreturn(0x02, _h32("d26m-ga-root02")).hex())
        ob["guardian_assent_anchors"][ga_id0] = {"batch_proof": {"leaf_digest": ga_caddr0, "root": _h32("d26m-ga-root02"), "steps": [{"hash": _h32("d26m-bad-sib"), "side": "R"}]}, "txid": ga_tx0}
    _ga_inactive_case("d26m-s5-ga-0x02-bad-proof-pending", _mut_ga_0x02_bad, "0x02 guardian assent anchor with invalid Merkle proof keeps slot pending.", norm=False)
    # Wrong OP_RETURN action 0x07 (L6549)
    def _mut_ga_wrong_act(ob: dict[str, Any], ch: dict[str, Any]) -> None:
        rm.normalize_chain_fixture(ch)
        _set_ga_opret(ch, sl.encode_opreturn(0x07, ga_caddr0).hex())
    _ga_inactive_case("d26m-s5-ga-wrong-action-0x07-pending", _mut_ga_wrong_act, "Guardian assent anchor using OP_RETURN action 0x07 instead of 0x01/0x02 keeps slot pending.", norm=False)
    # Timestamp boundaries: place ga_tx0 AFTER act_tx (h_act + 1) so anc_bt > ref_time (bypassing L6490 to hit L6542 directly!),
    # AND test ref_time == expires_at with ga_tx0 BEFORE act_tx (hitting L6490 directly)!
    def _mut_ga_bt_eq_exp(ob: dict[str, Any], ch: dict[str, Any]) -> None:
        h_act0 = int(ch["txs"][rm._h32("og1-init-0x12")]["confirmed_height"])
        ch["txs"][ga_tx0]["confirmed_height"] = h_act0 + 1
        ch["txs"][ga_tx0].pop("block_hash", None)
        ch["txs"][ga_tx0].pop("block_time", None)
        rm.normalize_chain_fixture(ch)
        bt_g = int(ch["txs"][ga_tx0]["block_time"])
        ap_e = copy.deepcopy(ob["guardian_assents"][0]["payload"])
        ap_e["issued_at"] = bt_g - 100
        ap_e["expires_at"] = bt_g
        ga_new = sl.sign_envelope(ap_e, [of_ga["_keys"]["g1_gr"]["sk"]])
        ob["guardian_assents"][0] = ga_new
        ob["guardian_assent_anchors"] = {sl.object_id(ap_e): ga_tx0}
        _set_ga_opret(ch, sl.encode_opreturn(0x01, sl.content_addr(ga_new)).hex())
    _ga_inactive_case("d26m-s5-ga-bt-eq-expires-pending", _mut_ga_bt_eq_exp, "Guardian assent anchor with anc_bt == expires_at (> ref_time) keeps slot pending.", norm=False)
    def _mut_ga_reftime_eq_exp(ob: dict[str, Any], ch: dict[str, Any]) -> None:
        rm.normalize_chain_fixture(ch)
        rt_g = int(ch["txs"][rm._h32("og1-init-0x12")]["block_time"])
        ap_e = copy.deepcopy(ob["guardian_assents"][0]["payload"])
        ap_e["issued_at"] = rt_g - 100
        ap_e["expires_at"] = rt_g
        ga_new = sl.sign_envelope(ap_e, [of_ga["_keys"]["g1_gr"]["sk"]])
        ob["guardian_assents"][0] = ga_new
        ob["guardian_assent_anchors"] = {sl.object_id(ap_e): ga_tx0}
        _set_ga_opret(ch, sl.encode_opreturn(0x01, sl.content_addr(ga_new)).hex())
    _ga_inactive_case("d26m-s5-ga-reftime-eq-expires-pending", _mut_ga_reftime_eq_exp, "Guardian assent with activation ref_time == expires_at (> anc_bt) keeps slot pending.", norm=False)
    def _mut_ga_bt_too_early(ob: dict[str, Any], ch: dict[str, Any]) -> None:
        h_act0 = int(ch["txs"][rm._h32("og1-init-0x12")]["confirmed_height"])
        ch["txs"][ga_tx0]["confirmed_height"] = h_act0 + 1
        ch["txs"][ga_tx0].pop("block_hash", None)
        ch["txs"][ga_tx0].pop("block_time", None)
        rm.normalize_chain_fixture(ch)
        bt_g = int(ch["txs"][ga_tx0]["block_time"])
        ap_e = copy.deepcopy(ob["guardian_assents"][0]["payload"])
        ap_e["issued_at"] = bt_g + 10000
        ap_e["expires_at"] = bt_g + 20000
        ga_new = sl.sign_envelope(ap_e, [of_ga["_keys"]["g1_gr"]["sk"]])
        ob["guardian_assents"][0] = ga_new
        ob["guardian_assent_anchors"] = {sl.object_id(ap_e): ga_tx0}
        _set_ga_opret(ch, sl.encode_opreturn(0x01, sl.content_addr(ga_new)).hex())
    _ga_inactive_case("d26m-s5-ga-bt-too-early-pending", _mut_ga_bt_too_early, "Guardian assent anchor with issued_at > anc_bt + lag_slack keeps slot pending.", norm=False)

    # --- 5b. verify_ward_approvals (L10577..L10687): calendar-term boundaries + durable guardian NAME_ROLE_CHANGED ---
    of_wa = rm._base_origin_fixture()
    _activate_slot2(of_wa)
    # Give slot 1 calendar term not_after_unix = opened_majority_unix - 10000 so ward remains a ward while slot 1 hits calendar boundaries!
    na_unix_wa = int(of_wa["_maj_unix"]) - 10000
    now_wa = na_unix_wa - 500
    gr0_p = copy.deepcopy(of_wa["origin_bundle"]["guardian_records"][0]["payload"])
    gr0_p["term"] = {"ceiling_height": 1750000, "mode": "calendar", "not_after_unix": na_unix_wa}
    gr0_e = sl.sign_envelope(gr0_p, [of_wa["_keys"]["reg_cred"]["sk"]])
    of_wa["origin_bundle"]["guardian_records"][0] = gr0_e
    g1_tx_wa = rm._h32("og1-init-0x12")
    new_12_hex = sl.encode_opreturn(0x12, sl.content_addr(gr0_e)).hex()
    of_wa["chain"]["txs"][g1_tx_wa]["opreturn_hex"] = new_12_hex
    of_wa["chain"]["txs"][g1_tx_wa].pop("opreturns", None)
    ga0_p = copy.deepcopy(of_wa["origin_bundle"]["guardian_assents"][0]["payload"])
    ga0_p["target_id"] = sl.object_id(gr0_p)
    of_wa["origin_bundle"]["guardian_assents"][0] = sl.sign_envelope(ga0_p, [of_wa["_keys"]["g1_gr"]["sk"]])
    of_wa["origin_bundle"].pop("guardian_assent_anchors", None)
    rm.ensure_guardian_assent_anchors(of_wa["origin_bundle"], of_wa["chain"])
    gr1_p = of_wa["origin_bundle"]["guardian_records"][1]["payload"]

    # Build a ward contract + ward assent signed by BOTH slot 1 & slot 2 (quorum min=2)
    c_wa = copy.deepcopy(rm._contract_fx()["bundle"]["contract"])
    oid_wa = sl.object_id(of_wa["origin_bundle"]["origin"]["payload"])
    ward_pin_wa = {"name": of_wa["origin_bundle"]["name_binding"]["name"], "owner_policy": of_wa["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_wa["origin_bundle"]["name_binding"]["registration"]}
    c_wa["parties"][0] = {"name_pin": ward_pin_wa, "party_id": "ward_p", "role": "beneficiary", "ward_origin_id": oid_wa}
    cid_wa = sl.object_id(c_wa)
    assent_wa_p = {
        "expires_at": na_unix_wa + 3600,
        "genesis": GENESIS_MAIN,
        "guardian_context": {
            "event_class": "contract_assent",
            "origin_id": oid_wa,
            "revision": 1,
            "ward_name": ward_pin_wa["name"],
        },
        "issued_at": now_wa - 10,
        "network": "main",
        "nonce": _h32("d26m-wa-an"),
        "party_id": "ward_p",
        "party_role": "beneficiary",
        "target_id": cid_wa,
        "target_type": "seallink-contract/1",
        "type": "seallink-assent/1",
    }
    ga_dig_wa0 = sl.guardian_approval_digest(assent_wa_p, 1, gr0_p["guardian"]["name"])
    ga_dig_wa1 = sl.guardian_approval_digest(assent_wa_p, 2, gr1_p["guardian"]["name"])
    assent_wa = {
        "guardian_approvals": [
            {
                "guardian_name": gr0_p["guardian"]["name"],
                "revision": 1,
                "signatures": _sig_set(ga_dig_wa0, of_wa["_keys"]["g1_gr"]),
                "slot": 1,
            },
            {
                "guardian_name": gr1_p["guardian"]["name"],
                "revision": 1,
                "signatures": _sig_set(ga_dig_wa1, of_wa["_keys"]["g2_gr"]),
                "slot": 2,
            },
        ],
        "payload": assent_wa_p,
    }
    # Copy guardian names & ward name into a clean chain with credible_utc_interval near not_after_unix
    ch_wa = copy.deepcopy(of_wa["chain"])
    rm.normalize_chain_fixture(ch_wa)
    ch_wa["now"] = now_wa
    ch_wa["tip_header_time"] = now_wa - 10
    ch_wa["tip_first_sight"] = now_wa - 5
    ch_wa["clock_watermark"] = now_wa - 1000
    ch_wa["credible_utc_interval"] = [now_wa - 5, now_wa + 5]
    ch_wa["tip_median_time_past"] = now_wa - 10

    def _wa_case(cid: str, mut_ch: Callable[[dict[str, Any]], None], want_v: str, want_c: str | None, note: str, *, extra: dict[str, Any] | None = None, norm: bool = False) -> None:
        ch_x = copy.deepcopy(ch_wa)
        mut_ch(ch_x)
        inp_x: dict[str, Any] = {
            "assent": assent_wa,
            "chain": ch_x,
            "contract": c_wa,
            "origin_bundle": copy.deepcopy(of_wa["origin_bundle"]),
            "trusted_origin_issuer_pins": of_wa["trusted_origin_issuer_pins"],
        }
        if extra:
            inp_x.update(extra)
        add(cid, ["SL-ORIG-005"], "assent", inp_x, want_v, want_c, f"D26-FIX-10 (H-S3-19): {note}", normalize_chain=norm)

    # Historical anchor_time == not_after_unix - 1 (ADMIT) vs == not_after_unix (GUARDIAN_INACTIVE, kills >= -> > at L10577!)
    def _wa_hist_case(cid: str, anc_t: int, want_v: str, want_c: str | None, note: str) -> None:
        ch_h = copy.deepcopy(ch_wa)
        aa_tx_h = _h32(f"d26m-wa-hist-{cid}")
        anc_h = ch_h["tip_height"] - 1
        ch_h["txs"][aa_tx_h] = {
            "block_time": anc_t,
            "confirmed_height": anc_h,
            "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(assent_wa)).hex(),
            "outputs": {},
        }
        rm.normalize_chain_fixture(ch_h)
        add(
            cid, ["SL-ORIG-005"], "assent",
            {
                "anchor_height": anc_h, "anchor_time": anc_t, "assent": assent_wa,
                "assent_anchor_txid": aa_tx_h, "chain": ch_h, "contract": c_wa,
                "origin_bundle": copy.deepcopy(of_wa["origin_bundle"]),
                "trusted_origin_issuer_pins": of_wa["trusted_origin_issuer_pins"],
            },
            want_v, want_c, f"D26-FIX-10 (H-S3-19): {note}", normalize_chain=False,
        )

    _wa_hist_case("d26m-s5-wa-hist-before-exp-admit", na_unix_wa - 1, "ADMIT", None, "Historical ward assent at anchor_time == not_after_unix - 1 MUST ADMIT.")
    _wa_hist_case("d26m-s5-wa-hist-at-exp-refuse", na_unix_wa, "REFUSE", "GUARDIAN_INACTIVE", "Historical ward assent at exact anchor_time == not_after_unix MUST refuse GUARDIAN_INACTIVE.")
    # Live credible_utc_interval boundaries (L10594..L10602)
    _wa_case("d26m-s5-wa-live-eq-interval-admit", lambda c: c.__setitem__("credible_utc_interval", [now_wa, now_wa]), "ADMIT", None, "Live ward assent with credible_utc_interval [t, t] (t < not_after_unix) MUST ADMIT.")
    _wa_case("d26m-s5-wa-live-inverted-interval-refuse", lambda c: c.__setitem__("credible_utc_interval", [now_wa + 10, now_wa + 5]), "REFUSE", "GUARDIAN_TIME_BOUNDARY", "Inverted credible_utc_interval [hi, lo] MUST refuse GUARDIAN_TIME_BOUNDARY.")
    _wa_case("d26m-s5-wa-live-thigh-eq-na-refuse", lambda c: c.__setitem__("credible_utc_interval", [na_unix_wa - 10, na_unix_wa]), "REFUSE", "GUARDIAN_TIME_BOUNDARY", "Live calendar guardian with t_low < t_na == t_high MUST refuse GUARDIAN_TIME_BOUNDARY.")
    def _mut_wa_mtp_eq_na(c: dict[str, Any]) -> None:
        c["credible_utc_interval"] = [na_unix_wa - 10, na_unix_wa - 1]
        c["tip_median_time_past"] = na_unix_wa
        c["tip_header_time"] = na_unix_wa + 10
        c["tip_first_sight"] = na_unix_wa + 12
        c["now"] = na_unix_wa + 15
    _wa_case("d26m-s5-wa-live-mtp-eq-na-refuse", _mut_wa_mtp_eq_na, "REFUSE", "GUARDIAN_TIME_BOUNDARY", "Live calendar guardian with t_high < t_na <= tip_median_time_past MUST refuse GUARDIAN_TIME_BOUNDARY.")
    def _mut_wa_just_below(c: dict[str, Any]) -> None:
        c["credible_utc_interval"] = [na_unix_wa - 10, na_unix_wa - 1]
        c["tip_median_time_past"] = na_unix_wa - 1
        c["tip_header_time"] = na_unix_wa + 10
        c["tip_first_sight"] = na_unix_wa + 12
        c["now"] = na_unix_wa + 15
    _wa_case("d26m-s5-wa-live-all-just-below-na-admit", _mut_wa_just_below, "ADMIT", None, "Live calendar guardian with t_high == mtp == not_after_unix - 1 MUST ADMIT.")
    # Durable guardian NAME_ROLE_CHANGED closure (L10653-10654: recent_blk_h < retired_before_height -> GUARDIAN_INACTIVE, == -> ADMIT!)
    # Note: verify_assent passes recent_blk_h = None for assents (no recent_block field), so omit retired_before_height for GUARDIAN_INACTIVE refusal!
    g0_pol_sha = sv._policy_sha256({"m": 1, "pks": [of_wa["_keys"]["g1_gr"]["xonly"]]})
    g0_rot_subj = {"name": gr0_p["guardian"]["name"], "policy_sha256": g0_pol_sha, "registration": gr0_p["guardian"]["registration"], "role": "grant", "subject_kind": "role"}
    _wa_case(
        "d26m-s5-wa-durable-role-closure-refuse",
        lambda c: None, "REFUSE", "GUARDIAN_INACTIVE",
        "Durable guardian NAME_ROLE_CHANGED closure (retired_before_height absent) MUST refuse GUARDIAN_INACTIVE.",
        extra={"journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {"cause": "NAME_ROLE_CHANGED", "observed_at": now_wa, "observed_height": ch_wa["tip_height"], "subject": g0_rot_subj}, "kind": "closure"}], "journal_id": _h32("d26m-wa-cl1")}},
    )
    # Live guardian role rotation on fenced journal -> JOURNAL_FENCED (L10687!)
    k_g0_new = _kp("d26m-wa-g0-new")
    def _mut_wa_rot(c: dict[str, Any]) -> None:
        gnm = gr0_p["guardian"]["name"]
        prev_u = c["names"][gnm]["updates"][-1]
        c["names"][gnm]["updates"].append(
            _name_upd(gnm, gr0_p["guardian"]["owner_policy"], {"link": {"grant": k_g0_new["xonly"]}}, txid=_h32("d26m-wa-g0-rot"), height=c["tip_height"], prev_txid=prev_u["txid"], prev_pol=prev_u["owner_policy"])
        )
        rm.normalize_chain_fixture(c)
    _wa_case(
        "d26m-s5-wa-live-rot-fenced-journal-refuse",
        _mut_wa_rot, "REFUSE", "JOURNAL_FENCED",
        "Live guardian role rotation persisting durable NAME_ROLE_CHANGED closure on fenced journal MUST refuse JOURNAL_FENCED.",
        extra={"journal": _fenced_journal_seed("s5-wa-rot")},
    )

    # --- 5c. F-15 (ORIGIN_BINDING_INVALID on mismatched active custody spk_hex, L10441) + trace_slot h_rtx_ro < h_origin (L10281-10282) ---
    of_f15 = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_f15["origin_bundle"], of_f15["chain"])
    ch_f15_w = copy.deepcopy(of_f15["chain"])
    k_f15_wrong = _kp("d26m-f15-wrong")
    wnm_f15 = of_f15["origin_bundle"]["name_binding"]["name"]
    prev_w_u = ch_f15_w["names"][wnm_f15]["updates"][-1]
    u_f15 = _name_upd(
        wnm_f15,
        {"kind": "key", "pk": k_f15_wrong["comp"]},
        {"link": {"origin": sl.object_id(of_f15["origin_bundle"]["origin"]["payload"])}},
        txid=_h32("d26m-f15-w-bad"),
        height=ch_f15_w["tip_height"] - 5,
        prev_txid=prev_w_u["txid"],
        prev_pol=prev_w_u["owner_policy"],
    )
    u_f15["owner_policy"] = {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex({"kind": "key", "pk": k_f15_wrong["comp"]})}
    ch_f15_w["names"][wnm_f15]["updates"].append(u_f15)
    add(
        "d26m-s5-f15-ward-custody-spk-mismatch-refuse",
        ["SL-ORIG-002"], "origin_status",
        {"chain": ch_f15_w, "origin_bundle": copy.deepcopy(of_f15["origin_bundle"]), "trusted_origin_issuer_pins": of_f15["trusted_origin_issuer_pins"]},
        "REFUSE", "ORIGIN_BINDING_INVALID",
        "D26-FIX-09 (F-15): Active ward custody name UTXO with unknown_unspent_spk != active binding owner_policy MUST refuse ORIGIN_BINDING_INVALID.",
    )
    # trace_slot h_rtx_ro < h_origin (L10281-10282): roster_seal funded at orig_h - 5 and spent at orig_h - 1 (< h_origin) -> ORIGIN_STATUS_INCOMPLETE
    of_ro = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_ro["origin_bundle"], of_ro["chain"])
    ch_ro = copy.deepcopy(of_ro["chain"])
    orig_h_ro = int(ch_ro["txs"][of_ro["origin_bundle"]["origin_anchor_txid"]]["confirmed_height"])
    rseal_ro = of_ro["origin_bundle"]["origin"]["payload"]["guardian_policy"]["roster_seal"]
    rtx_pre = _h32("d26m-ro-pre-orig")
    ch_ro["txs"][rseal_ro["txid"]]["confirmed_height"] = orig_h_ro - 5
    ch_ro["txs"][rseal_ro["txid"]]["outputs"][str(rseal_ro["vout"])]["spent_by_txid"] = rtx_pre
    ch_ro["txs"][rtx_pre] = {"confirmed_height": orig_h_ro - 1, "inputs": [rm.make_policy_input(rseal_ro["txid"], rseal_ro["vout"], rseal_ro["script_policy"])], "outputs": {}}
    rm.normalize_chain_fixture(ch_ro)
    add(
        "d26m-s5-trace-slot-roster-spend-before-origin-refuse",
        ["SL-ORIG-003"], "origin_status",
        {"chain": ch_ro, "origin_bundle": copy.deepcopy(of_ro["origin_bundle"]), "trusted_origin_issuer_pins": of_ro["trusted_origin_issuer_pins"]},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
        "D26-FIX-10: Roster seal spent at confirmed_height < h_origin MUST refuse ORIGIN_STATUS_INCOMPLETE.",
        normalize_chain=False,
    )


def _add_sec6_contracts_terminations_depth(add: Callable[..., None]) -> None:
    """Section 6: verify_contract_assents (7 surv), _check_name_pin_actor (6 surv), _verify_0x08_spend & termination (11 surv), depth checks (17 surv), CL-1 disclosed clauses."""
    # --- 6a. verify_contract_assents guardian/party disjointness (L11156, L11160, L11162, L11188) ---
    of_ca = rm._base_origin_fixture()
    _activate_slot2(of_ca)
    now_ca = int(of_ca["chain"]["now"])
    oid_ca = sl.object_id(of_ca["origin_bundle"]["origin"]["payload"])
    ward_pin_ca = {"name": of_ca["origin_bundle"]["name_binding"]["name"], "owner_policy": of_ca["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_ca["origin_bundle"]["name_binding"]["registration"]}
    g0_pin_ca = of_ca["origin_bundle"]["guardian_records"][0]["payload"]["guardian"]
    g1_pin_ca = of_ca["origin_bundle"]["guardian_records"][1]["payload"]["guardian"]
    g0_gr_ca = of_ca["_keys"]["g1_gr"]
    g1_gr_ca = of_ca["_keys"]["g2_gr"]

    def _mk_ward_contract_pair(party1: dict[str, Any], party1_sk: bytes, *, mod_key: str | None = None, extra_ch_fn: Callable[[dict[str, Any]], None] | None = None) -> dict[str, Any]:
        ch_x = copy.deepcopy(of_ca["chain"])
        c_x = copy.deepcopy(rm._contract_fx()["bundle"]["contract"])
        c_x["parties"] = [
            {"name_pin": ward_pin_ca, "party_id": "ward_p", "role": "beneficiary", "ward_origin_id": oid_ca},
            party1,
        ]
        if mod_key is not None:
            c_x["moderation"] = {"moderator_key": mod_key, "moderator_kind": "agent", "rules_sha256": _h32("d26m-ca-mod")}
        cid_x = sl.object_id(c_x)
        ap0 = {
            "expires_at": now_ca + 3600,
            "genesis": GENESIS_MAIN,
            "guardian_context": {
                "event_class": "contract_assent",
                "origin_id": oid_ca,
                "revision": 1,
                "ward_name": ward_pin_ca["name"],
            },
            "issued_at": now_ca - 10,
            "network": "main",
            "nonce": _h32(f"d26m-ca-n0-{cid_x[:8]}"),
            "party_id": "ward_p",
            "party_role": "beneficiary",
            "target_id": cid_x,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        }
        ga_d0 = sl.guardian_approval_digest(ap0, 1, g0_pin_ca["name"])
        ga_d1 = sl.guardian_approval_digest(ap0, 2, g1_pin_ca["name"])
        a0 = {
            "guardian_approvals": [
                {"guardian_name": g0_pin_ca["name"], "revision": 1, "signatures": _sig_set(ga_d0, g0_gr_ca), "slot": 1},
                {"guardian_name": g1_pin_ca["name"], "revision": 1, "signatures": _sig_set(ga_d1, g1_gr_ca), "slot": 2},
            ],
            "payload": ap0,
        }
        ap1 = {
            "expires_at": now_ca + 3600,
            "genesis": GENESIS_MAIN,
            "issued_at": now_ca - 10,
            "network": "main",
            "nonce": _h32(f"d26m-ca-n1-{cid_x[:8]}"),
            "party_id": party1["party_id"],
            "party_role": party1["role"],
            "target_id": cid_x,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        }
        a1 = {"payload": ap1, "signatures": {"policy": party1["signing_policy"], "sigs": [{"pk": sl.xonly_pubkey(party1_sk), "sig": sl.schnorr_sign(sl.signing_digest(ap1), party1_sk)}]}}
        if extra_ch_fn:
            extra_ch_fn(ch_x)
        b_tmp: dict[str, Any] = {}
        rm.attach_assent_anchors(ch_x, b_tmp, [a0, a1], anchor_height=ch_x["tip_height"] - 5, tag=f"d26m-ca-{cid_x[:8]}")
        return {
            "assent_anchors": b_tmp["assent_anchors"],
            "assents": [a0, a1],
            "chain": ch_x,
            "contract": c_x,
            "origin_bundle": copy.deepcopy(of_ca["origin_bundle"]),
            "trusted_origin_issuer_pins": of_ca["trusted_origin_issuer_pins"],
        }

    # L11156: autonomous party signing_policy shares key with ward's guardian slot key -> CONTRACT_TERMS_MISMATCH
    p1_gpk = {"party_id": "counter", "role": "provider", "signing_policy": {"m": 1, "pks": [g0_gr_ca["xonly"]]}}
    add(
        "d26m-s6-ca-guardian-pk-collides-party-refuse",
        ["SL-CONT-003", "SL-ORIG-005"], "contract_assents",
        _mk_ward_contract_pair(p1_gpk, g0_gr_ca["sk"]),
        "REFUSE", "CONTRACT_TERMS_MISMATCH",
        "D26-FIX-13: Autonomous party signing_policy reusing ward guardian's approval pubkey MUST refuse CONTRACT_TERMS_MISMATCH.",
    )
    # L11160: autonomous party name_pin == ward guardian (name, reg) -> CONTRACT_TERMS_MISMATCH
    k_p1_disj = _kp("d26m-ca-p1-disj")
    p1_gpin = {"name_pin": copy.deepcopy(g0_pin_ca), "party_id": "counter", "role": "provider", "signing_policy": {"m": 1, "pks": [k_p1_disj["xonly"]]}}
    add(
        "d26m-s6-ca-guardian-pin-collides-party-refuse",
        ["SL-CONT-003", "SL-ORIG-005"], "contract_assents",
        _mk_ward_contract_pair(p1_gpin, k_p1_disj["sk"]),
        "REFUSE", "CONTRACT_TERMS_MISMATCH",
        "D26-FIX-13: Autonomous party name_pin matching ward guardian's (name, reg) MUST refuse CONTRACT_TERMS_MISMATCH.",
    )
    # L11162: autonomous party signing_policy shares key with ward guardian's cold owner_policy -> CONTRACT_TERMS_MISMATCH
    g0_own_x = g0_pin_ca["owner_policy"]["pk"][2:]
    p1_gown = {"party_id": "counter", "role": "provider", "signing_policy": {"m": 1, "pks": sorted([g0_own_x, k_p1_disj["xonly"]])}}
    add(
        "d26m-s6-ca-guardian-owner-collides-party-refuse",
        ["SL-CONT-003", "SL-ORIG-005"], "contract_assents",
        _mk_ward_contract_pair(p1_gown, k_p1_disj["sk"]),
        "REFUSE", "CONTRACT_TERMS_MISMATCH",
        "D26-FIX-13: Autonomous party signing_policy reusing ward guardian's cold owner_policy key MUST refuse CONTRACT_TERMS_MISMATCH.",
    )
    # L11188: contract_assents neutral moderator key overlaps autonomous party -> WIRE_SIGNATURE
    p1_mod = {"party_id": "counter", "role": "provider", "signing_policy": {"m": 1, "pks": [k_p1_disj["xonly"]]}}
    add(
        "d26m-s6-ca-neutral-mod-overlap-refuse",
        ["SL-CONT-006"], "contract_assents",
        _mk_ward_contract_pair(p1_mod, k_p1_disj["sk"], mod_key=k_p1_disj["xonly"]),
        "REFUSE", "WIRE_SIGNATURE",
        "D26-FIX-13: verify_contract_assents enforcing neutral moderator disjointness against party signing_policy MUST refuse WIRE_SIGNATURE.",
    )

    # --- 6b. _check_name_pin_actor (L17756 missing actor NAME_NOT_FOUND, L17758 owner_policy overlap, L17765 inline threshold link.grant overlap) ---
    fx_v6 = rm._contract_fx()
    k_m6 = _kp("d26m-v6-mod")
    c_v6 = copy.deepcopy(fx_v6["bundle"]["contract"])
    c_v6["moderation"] = {"moderator_key": k_m6["xonly"], "moderator_kind": "agent", "rules_sha256": _h32("d26m-v6-r")}
    def _v6_env(c_obj: dict[str, Any]) -> dict[str, Any]:
        return sl.sign_envelope({
            "contract_id": sl.object_id(c_obj), "genesis": GENESIS_MAIN,
            "grant_id": sl.object_id(fx_v6["bundle"]["grants"][0]["payload"]),
            "network": "main", "ordinal": 1, "request_salted_sha256": _h32("d26m-v6-rq"),
            "response_salted_sha256": _h32("d26m-v6-rs"), "rules_sha256": _h32("d26m-v6-r"),
            "tip_height": 750000, "type": "seallink-verdict/1", "violated_rule": "rule-1",
        }, [k_m6["sk"]])

    # L17756: party name_pin absent from chain -> NAME_NOT_FOUND
    c_v6_miss = copy.deepcopy(c_v6)
    c_v6_miss["parties"][0]["name_pin"] = {"name": "id/d26m-missing-party", "owner_policy": fx_v6["_alice_owner_pol"], "registration": {"txid": _h32("d26m-miss-r"), "vout": 0}}
    add(
        "d26m-s6-neutral-actor-name-missing-refuse",
        ["SL-CONT-006"], "verdict",
        {"chain": copy.deepcopy(fx_v6["chain"]), "contract": c_v6_miss, "verdict": _v6_env(c_v6_miss)},
        "REFUSE", "NAME_NOT_FOUND",
        "D26-FIX-13: Party name_pin absent on chain during neutral-policy disjointness check MUST refuse NAME_NOT_FOUND.",
    )
    # L17765/dormant: party dormant link.grant {"p": H} disclosed via manifest containing moderator_key -> WIRE_SIGNATURE
    k_m6_other = _kp("d26m-v6-other")
    dorm_g_pol = {"m": 1, "pks": sorted([k_m6["xonly"], k_m6_other["xonly"]])}
    dorm_g_h = sl.sha256(sl.jcs_encode(dorm_g_pol)).hex()
    man_v6_d = {**copy.deepcopy(fx_v6["_alice_man"]), "role_policies": {"grant": dorm_g_pol}}
    man_v6_dh = sl.content_addr(man_v6_d)
    c_v6_thr = copy.deepcopy(c_v6)
    c_v6_thr["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": fx_v6["_alice_owner_pol"], "registration": fx_v6["_alice_reg"]}
    ch_v6_thr = copy.deepcopy(fx_v6["chain"])
    ch_v6_thr["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_v6["_alice_reg"], fx_v6["_alice_owner_pol"],
        {"link": {"grant": {"p": dorm_g_h}}, "m": {"h": man_v6_dh, "s": 1}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    add(
        "d26m-s6-neutral-dormant-manifest-grant-overlap-refuse",
        ["SL-CONT-006"], "verdict",
        {"chain": ch_v6_thr, "contract": c_v6_thr, "manifests": {man_v6_dh: man_v6_d}, "verdict": _v6_env(c_v6_thr)},
        "REFUSE", "WIRE_SIGNATURE",
        "D26-FIX-13: Party dormant link.grant disclosed via manifest.role_policies containing moderator_key MUST refuse WIRE_SIGNATURE.",
    )
    # L17930-17931: verify_verdict shallow anchor_txid (< operator_min_depth) -> CHAIN_DEPTH_INSUFFICIENT
    ch_v6_dep = copy.deepcopy(fx_v6["chain"])
    v6_ok = _v6_env(c_v6)
    v6_anc = _h32("d26m-v6-anc")
    ch_v6_dep["txs"][v6_anc] = {"confirmed_height": ch_v6_dep["tip_height"], "opreturn_hex": sl.encode_opreturn(0x03, sl.signing_digest(v6_ok["payload"]).hex()).hex(), "outputs": {}}
    add(
        "d26m-s6-verdict-shallow-anchor-depth-refuse",
        ["SL-CONT-006", "SL-LDGR-015"], "verdict",
        {"anchor_txid": v6_anc, "chain": ch_v6_dep, "contract": c_v6, "operator_min_depth": 3, "verdict": v6_ok},
        "REFUSE", "CHAIN_DEPTH_INSUFFICIENT",
        "D26-FIX-10: verify_verdict with anchor_txid below operator_min_depth MUST refuse CHAIN_DEPTH_INSUFFICIENT.",
    )

    # --- 6c. _verify_0x08_spend & verify_termination (L18061, L18086, L18095-18096, L18257) ---
    c_t6 = copy.deepcopy(fx_v6["bundle"]["contract"])
    c_t6["parties"][0]["signing_policy"] = {"m": 1, "pks": [fx_v6["_keys"]["alice_gr"]["xonly"]]}
    cid_t6 = sl.object_id(c_t6)
    tm_t6 = sl.sign_envelope({
        "contract_id": cid_t6, "genesis": GENESIS_MAIN, "issued_at": fx_v6["chain"]["now"] - 10,
        "network": "main", "reason": "done", "termination_branch": "either_party", "type": "seallink-termination/1",
    }, [fx_v6["_keys"]["alice_gr"]["sk"]])
    # L18086: missing spend_txid in chain.txs -> CHAIN_FRAME_INVALID
    add(
        "d26m-s6-term-missing-spend-tx-refuse",
        ["SL-CONT-005"], "termination",
        {"chain": copy.deepcopy(fx_v6["chain"]), "contract": c_t6, "spend_txid": _h32("d26m-t6-miss"), "termination": tm_t6},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D26-FIX-13: verify_termination with spend_txid absent from ChainView MUST refuse CHAIN_FRAME_INVALID.",
    )
    # L18095-18096: shallow spend_txid depth (< operator_min_depth) -> CHAIN_DEPTH_INSUFFICIENT
    ch_t6_dep = copy.deepcopy(fx_v6["chain"])
    stx_t6 = _h32("d26m-t6-stx")
    cseal_t6 = c_t6["seal"]
    ch_t6_dep["txs"][stx_t6] = {
        "confirmed_height": ch_t6_dep["tip_height"],
        "inputs": [rm.make_policy_input(cseal_t6["txid"], cseal_t6["vout"], cseal_t6["script_policy"])],
        "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(tm_t6["payload"]).hex()).hex(),
        "outputs": {},
    }
    add(
        "d26m-s6-term-shallow-spend-depth-refuse",
        ["SL-CONT-005", "SL-LDGR-015"], "termination",
        {"chain": ch_t6_dep, "contract": c_t6, "operator_min_depth": 3, "spend_txid": stx_t6, "termination": tm_t6},
        "REFUSE", "CHAIN_DEPTH_INSUFFICIENT",
        "D26-FIX-10: verify_termination spend_txid below operator_min_depth MUST refuse CHAIN_DEPTH_INSUFFICIENT.",
    )
    # L18061: detached both_together on arbiter_or_both contract -> WIRE_SIGNATURE
    k_a6, k_b6, k_arb6 = _kp("d26m-t6-a"), _kp("d26m-t6-b"), _kp("d26m-t6-arb")
    c_t6_ab = copy.deepcopy(c_t6)
    ab_pair = sl.canonical_branch_pair(k_a6["comp"], k_b6["comp"])
    c_t6_ab["seal"]["script_policy"] = {
        "kind": "branch", "template": "arbiter_or_both",
        "keys": {"a": ab_pair["a"], "arbiter": k_arb6["comp"], "b": ab_pair["b"]},
    }
    tm_t6_bt = sl.sign_envelope({
        "contract_id": sl.object_id(c_t6_ab), "genesis": GENESIS_MAIN, "issued_at": fx_v6["chain"]["now"] - 10,
        "network": "main", "reason": "both", "termination_branch": "both_together", "type": "seallink-termination/1",
    }, [fx_v6["_keys"]["alice_gr"]["sk"]])
    add(
        "d26m-s6-term-detached-both-together-arbiter-refuse",
        ["SL-CONT-005"], "termination",
        {"chain": copy.deepcopy(fx_v6["chain"]), "contract": c_t6_ab, "termination": tm_t6_bt},
        "REFUSE", "WIRE_SIGNATURE",
        "D26-FIX-13 (H-S4-14): Detached both_together termination on arbiter_or_both without on-chain spend MUST refuse WIRE_SIGNATURE.",
    )
    # L18257: designated_issuer party mismatch (signed by party[0], but party[1] has role="issuer"!) -> WIRE_SIGNATURE
    c_t6_des = copy.deepcopy(c_t6)
    c_t6_des["seal"]["script_policy"] = {"kind": "key", "pk": k_a6["comp"]}
    c_t6_des["parties"][0]["role"] = "tenant"
    c_t6_des["parties"][1]["role"] = "issuer"
    tm_t6_des = sl.sign_envelope({
        "contract_id": sl.object_id(c_t6_des), "genesis": GENESIS_MAIN, "issued_at": fx_v6["chain"]["now"] - 10,
        "network": "main", "reason": "wrong-issuer", "termination_branch": "issuer_only", "type": "seallink-termination/1",
    }, [fx_v6["_keys"]["alice_gr"]["sk"]])
    add(
        "d26m-s6-term-designated-issuer-wrong-party-refuse",
        ["SL-CONT-005"], "termination",
        {"chain": copy.deepcopy(fx_v6["chain"]), "contract": c_t6_des, "termination": tm_t6_des},
        "REFUSE", "WIRE_SIGNATURE",
        "D26-FIX-13: Termination signed by non-designated party MUST refuse WIRE_SIGNATURE.",
    )

    # --- 6d. Depth-insufficient checks on assent (L10867), anchored assent (L10908/10920-10921), & disclosed clauses CL-1 (L20521-20522) ---
    fx_a6 = rm._contract_fx()
    c_a6 = copy.deepcopy(fx_a6["bundle"]["contract"])
    as_a6 = fx_a6["bundle"]["contract_assents"]
    ch_a6_dep = copy.deepcopy(fx_a6["chain"])
    c07_a6 = _h32("d26m-a6-07")
    ch_a6_dep["txs"][c07_a6] = {"confirmed_height": ch_a6_dep["tip_height"], "opreturn_hex": sl.encode_opreturn(0x07, sl.object_id(c_a6)).hex(), "outputs": {}}
    add(
        "d26m-s6-assent-shallow-contract-anchor-depth-refuse",
        ["SL-CONT-003", "SL-LDGR-015"], "assent",
        {"assent": as_a6[0], "chain": ch_a6_dep, "contract": c_a6, "contract_anchor_txid": c07_a6, "operator_min_depth": 3},
        "REFUSE", "CHAIN_DEPTH_INSUFFICIENT",
        "D26-FIX-10: verify_assent with shallow contract_anchor_txid (< operator_min_depth) MUST refuse CHAIN_DEPTH_INSUFFICIENT.",
    )
    ch_a6_aa = copy.deepcopy(fx_a6["chain"])
    aa_tx6 = _h32("d26m-a6-aa")
    ch_a6_aa["txs"][aa_tx6] = {"confirmed_height": ch_a6_aa["tip_height"], "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(as_a6[0])).hex(), "outputs": {}}
    add(
        "d26m-s6-assent-shallow-assent-anchor-depth-refuse",
        ["SL-CONT-003", "SL-LDGR-015"], "assent",
        {"anchor_height": ch_a6_aa["tip_height"], "anchor_time": ch_a6_aa["now"] - 10, "assent": as_a6[0], "assent_anchor_txid": aa_tx6, "chain": ch_a6_aa, "contract": c_a6, "operator_min_depth": 3},
        "REFUSE", "CHAIN_DEPTH_INSUFFICIENT",
        "D26-FIX-10: verify_assent with shallow 0x01 assent_anchor_txid (< operator_min_depth) MUST refuse CHAIN_DEPTH_INSUFFICIENT.",
    )
    # Also 0x02 batch proof shallow assent_anchor_txid (L10920-10921!)
    ch_a6_aa2 = copy.deepcopy(fx_a6["chain"])
    aa_tx6_2 = _h32("d26m-a6-aa02")
    aa_caddr = sl.content_addr(as_a6[0])
    aa_root2, aa_bps2 = sl.build_log_batch_root([aa_caddr, _h32("d26m-a6-otherleaf")])
    ch_a6_aa2["txs"][aa_tx6_2] = {"confirmed_height": ch_a6_aa2["tip_height"], "opreturn_hex": sl.encode_opreturn(0x02, aa_root2).hex(), "outputs": {}}
    add(
        "d26m-s6-assent-shallow-0x02-assent-anchor-depth-refuse",
        ["SL-CONT-003", "SL-LDGR-015"], "assent",
        {"anchor_height": ch_a6_aa2["tip_height"], "anchor_time": ch_a6_aa2["now"] - 10, "assent": as_a6[0], "assent_anchor_txid": aa_tx6_2, "assent_batch_proof": aa_bps2[aa_caddr], "chain": ch_a6_aa2, "contract": c_a6, "operator_min_depth": 3},
        "REFUSE", "CHAIN_DEPTH_INSUFFICIENT",
        "D26-FIX-10: verify_assent with shallow 0x02 batch assent_anchor_txid (< operator_min_depth) MUST refuse CHAIN_DEPTH_INSUFFICIENT.",
    )

    # CL-1 disclosed contract clause: exact 65536 B ADMIT vs 65537 B CONTRACT_TERMS_MISMATCH (L20521-20522!)
    mt_dc = copy.deepcopy(rm._contract_fx()["bundle"]["disclosed_clauses"]["0"]["clause"]["machine_terms"])
    mt_jcs_len = len(sl.jcs_encode({"machine_terms": mt_dc, "text": ""}))
    rem_dc = 65536 - mt_jcs_len
    n4_dc, n1_dc = divmod(rem_dc, 4)
    cl_65536 = {"machine_terms": mt_dc, "text": ("\U0001f600" * n4_dc) + ("a" * n1_dc)}
    assert len(sl.jcs_encode(cl_65536)) == 65536
    cl_65537 = {"machine_terms": mt_dc, "text": ("\U0001f600" * n4_dc) + ("a" * (n1_dc + 1))}
    assert len(sl.jcs_encode(cl_65537)) == 65537
    for tag_dc, cl_obj, want_v, want_c, note_dc in [
        ("exact-65536-admit", cl_65536, "ADMIT", None, "Disclosed contract clause at exact 65536 JCS bytes MUST ADMIT."),
        ("over-65537-refuse", cl_65537, "REFUSE", "CONTRACT_TERMS_MISMATCH", "Disclosed contract clause at 65537 JCS bytes MUST refuse CONTRACT_TERMS_MISMATCH."),
    ]:
        fx_i = rm._contract_fx()
        c_i = copy.deepcopy(fx_i["bundle"]["contract"])
        salt_i = _h32(f"d26m-dc-salt-{tag_dc}")
        c_i["clause_commitments"] = [sl.clause_commit(salt_i, cl_obj)]
        c_i["machine_clause_indices"] = [0]
        cid_i = sl.object_id(c_i)
        as_i = [
            sl.sign_envelope({"expires_at": fx_i["chain"]["now"] + 3600, "genesis": GENESIS_MAIN, "issued_at": fx_i["chain"]["now"] - 10, "network": "main", "nonce": _h32(f"d26m-dc-a0-{tag_dc}"), "party_id": c_i["parties"][0]["party_id"], "party_role": c_i["parties"][0]["role"], "target_id": cid_i, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_i["_keys"]["alice_gr"]["sk"]]),
            sl.sign_envelope({"expires_at": fx_i["chain"]["now"] + 3600, "genesis": GENESIS_MAIN, "issued_at": fx_i["chain"]["now"] - 10, "network": "main", "nonce": _h32(f"d26m-dc-a1-{tag_dc}"), "party_id": c_i["parties"][1]["party_id"], "party_role": c_i["parties"][1]["role"], "target_id": cid_i, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_i["_keys"]["agent_req"]["sk"]]),
        ]
        gp_i = copy.deepcopy(fx_i["bundle"]["grants"][0]["payload"])
        gp_i["contract_id"] = cid_i
        rm._reanchor_grant(fx_i, gp_i)
        gid_i = sl.object_id(gp_i)
        itx_i = fx_i["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        inv_i = sl.sign_envelope({**fx_i["invocation"]["payload"], "nonce": _h32(f"d26m-dc-n-{tag_dc}"), "proof_path": [{"grant_id": gid_i, "issuance_txid": itx_i}]}, [fx_i["_keys"]["agent_req"]["sk"]])
        b_i = {"contract": c_i, "contract_assents": as_i, "disclosed_clauses": {"0": {"clause": cl_obj, "salt_hex": salt_i}}, "grants": fx_i["bundle"]["grants"]}
        rm.attach_assent_anchors(fx_i["chain"], b_i, as_i, anchor_height=749500, tag=f"d26m-dc-{tag_dc}")
        add(
            f"d26m-cl1-disclosed-clause-{tag_dc}",
            ["SL-CONT-001", "SL-WIRE-001"], "invocation",
            {"actual_message_meta": fx_i["actual_message_meta"], "bundle": b_i, "chain": fx_i["chain"], "executor_cfg": fx_i["executor_cfg"], "invocation": inv_i, "journal": {"journal_id": _h32(f"d26m-dc-j-{tag_dc}")}},
            want_v, want_c,
            f"CL-1 / D26-FIX-02: {note_dc}",
        )


def _add_sec7_fed_mig_grants_sessions(add: Callable[..., None]) -> None:
    """Section 7: Federation preauth/quotas/executor (38 surv), Migration hints/preauth/ward (17 surv), Grants executor_ref/depth2/anchors (25 surv), Bearer sessions & zero-debit halt (34 surv)."""
    import build_d19_mut_c6 as mc6

    # =========================================================================
    # 7a. Federation: executor config, Phase-1 quotas, & Phase-1/2 pre-auth closure gating (38 touched targets)
    # =========================================================================
    fed0 = mc6._mk_fed_fx("d26m-fed0")
    fed_le_key = fed0["policy"]["local_executor_key"]
    fed_le_name = fed0["policy"]["local_executor_name"]
    fed_wrong_key = _h32("d26m-fed-wrong-key")

    def _fed_base(tag: str) -> dict[str, Any]:
        fx = mc6._mk_fed_fx(f"d26m-fed-{tag}")
        return {
            "chain": fx["chain"], "grant": fx["grant"], "journal": fx["journal"],
            "peer_ctx": fx["peer_ctx"], "policy": fx["policy"], "_fx": fx,
        }

    # Executor config mismatches (L23984, L23995, L23998, L24005, L24011)
    for tag, mut_pol, want_c, note in [
        ("missing-le-key", lambda p: p.pop("local_executor_key", None), "FEDERATION_POLICY_DENIED", "missing local_executor_key"),
        ("le-dict-wrong-key", lambda p: (p.pop("local_executor_key", None), p.pop("local_executor_name", None), p.__setitem__("local_executor", {"key": fed_wrong_key, "name": fed_le_name})), "GRANT_EXECUTOR_MISMATCH", "local_executor.key mismatch"),
        ("le-dict-conflict-key", lambda p: p.__setitem__("local_executor", {"key": fed_wrong_key, "name": fed_le_name}), "GRANT_EXECUTOR_MISMATCH", "local_executor.key conflicting with top-level local_executor_key"),
        ("ecfg-conflict-key", lambda p: p.__setitem__("executor_cfg", {"key": fed_wrong_key, "name": fed_le_name}), "GRANT_EXECUTOR_MISMATCH", "executor_cfg.key mismatch"),
        ("top-key-conflict", lambda p: (p.__setitem__("local_executor", {"key": fed_le_key, "name": fed_le_name}), p.__setitem__("local_executor_key", fed_wrong_key)), "GRANT_EXECUTOR_MISMATCH", "local_executor_key mismatch alongside matching local_executor"),
    ]:
        fb = _fed_base(tag)
        mut_pol(fb["policy"])
        add(
            f"d26m-s7-fed-exec-{tag}-refuse",
            ["SL-SERV-004"], "federation",
            {"chain": fb["chain"], "grant": fb["grant"], "journal": fb["journal"], "peer_ctx": fb["peer_ctx"], "policy": fb["policy"]},
            "REFUSE", want_c,
            f"D26-FIX-16 (H-XM-09): Federation policy with {note} MUST refuse {want_c}.",
            module="federated-screening",
        )

    # Phase-1 screening quotas: duplicate 4-tuple min(), clock regression (== vs <), 64 vs 65 lines, fenced journal (L24332, L24339-24340, L24373-24374, L24394)
    def _reanchor_fed_grant(fx: dict[str, Any], new_gp: dict[str, Any], tag: str) -> tuple[dict[str, Any], str]:
        g_e = sl.sign_envelope(new_gp, [fx["_alice_gr"]["sk"]])
        gid_n = sl.object_id(new_gp)
        itx_id = fx["peer_ctx"]["issuance_txid"]
        iss_prep = {"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(g_e), "grant_id": gid_n, "type": "seallink-issuance/1"}
        fx["chain"]["txs"][itx_id]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest(iss_prep).hex()).hex()
        fx["chain"]["txs"][itx_id].pop("opreturns", None)
        return g_e, gid_n

    # Duplicate 4-tuple min(): cap[0] max=5, cap[1] max=1, journal used=1 -> QUOTA_EXCEEDED (L24332!)
    fb_dup = _fed_base("scr-dup")
    gp_dup = copy.deepcopy(fb_dup["_fx"]["_gp"])
    q_base_s = gp_dup["capabilities"][0]["quotas"][0]
    gp_dup["capabilities"] = [
        {**copy.deepcopy(gp_dup["capabilities"][0]), "quotas": [{**copy.deepcopy(q_base_s), "max": "5"}]},
        {**copy.deepcopy(gp_dup["capabilities"][0]), "quotas": [{**copy.deepcopy(q_base_s), "max": "1"}]},
    ]
    g_dup, gid_dup = _reanchor_fed_grant(fb_dup["_fx"], gp_dup, "dup")
    j_dup = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [{
            "body": {
                "action": gp_dup["capabilities"][0]["action"], "expires_at": fb_dup["chain"]["now"],
                "grant_id": gid_dup, "invocation_id": _h32("d26m-fed-dup-inv"), "nonce": _h32("d26m-fed-dup-n"),
                "recorded_at": fb_dup["chain"]["now"] - 5,
                "reservations": [{"account": "own", "amount": "1", "bucket_id": "term", "grant_id": gid_dup, "quota_kind": q_base_s["kind"], "resource": q_base_s["resource"], "unit": q_base_s["unit"], "window": q_base_s["window"]}],
            },
            "kind": "reservation",
        }],
        "journal_id": _h32("d26m-fed-dup-j"),
    }
    add(
        "d26m-s7-fed-scr-dup-min-quota-refuse",
        ["SL-SERV-004"], "federation",
        {"chain": fb_dup["chain"], "grant": g_dup, "journal": j_dup, "peer_ctx": fb_dup["peer_ctx"], "policy": fb_dup["policy"]},
        "REFUSE", "QUOTA_EXCEEDED",
        "D26-FIX-16 (H-S5-14): Duplicate screening quota 4-tuple across capabilities MUST enforce min(max) -> QUOTA_EXCEEDED.",
        module="federated-screening",
    )

    # Seconds-window quota watermark: decision_now == wm (ADMIT) vs decision_now < wm (QUOTA_CLOCK_REGRESSION, L24339-24340!)
    for tag_w, wm_delta, want_v, want_c in [
        ("wm-eq-admit", 0, "ADMIT", None),
        ("wm-gt-refuse", 10, "REFUSE", "QUOTA_CLOCK_REGRESSION"),
    ]:
        fb_w = _fed_base(tag_w)
        gp_w = copy.deepcopy(fb_w["_fx"]["_gp"])
        gp_w["capabilities"][0]["quotas"][0]["window"] = "seconds:3600"
        q_w = gp_w["capabilities"][0]["quotas"][0]
        g_w, gid_w = _reanchor_fed_grant(fb_w["_fx"], gp_w, tag_w)
        now_w = int(fb_w["chain"]["now"])
        b_w = f"sec:{(now_w // 3600) * 3600}"
        j_w = {
            "chain_scope": ["main", GENESIS_MAIN],
            "initial_entries": [{
                "body": {
                    "action": gp_w["capabilities"][0]["action"], "expires_at": now_w + wm_delta,
                    "grant_id": gid_w, "invocation_id": _h32(f"d26m-fed-{tag_w}-inv"), "nonce": _h32(f"d26m-fed-{tag_w}-n"),
                    "recorded_at": now_w + wm_delta,
                    "reservations": [{"account": "own", "amount": "1", "bucket_id": b_w, "grant_id": gid_w, "quota_kind": q_w["kind"], "resource": q_w["resource"], "unit": q_w["unit"], "window": "seconds:3600"}],
                },
                "kind": "reservation",
            }],
            "journal_id": _h32(f"d26m-fed-{tag_w}-j"),
        }
        add(
            f"d26m-s7-fed-scr-{tag_w}",
            ["SL-SERV-004"], "federation",
            {"chain": fb_w["chain"], "grant": g_w, "journal": j_w, "peer_ctx": fb_w["peer_ctx"], "policy": fb_w["policy"]},
            want_v, want_c,
            f"D26-FIX-16 (H-S5-14): Phase-1 screening seconds-window watermark delta={wm_delta} -> {want_v}/{want_c}.",
            module="federated-screening",
        )

    # 64 vs 65 distinct screening quotas across capabilities (L24373-24374!)
    for n_q, tag_q, want_v, want_c in [(64, "q64-admit", "ADMIT", None), (65, "q65-refuse", "REFUSE", "QUOTA_EXCEEDED")]:
        fb_q = _fed_base(tag_q)
        gp_q = copy.deepcopy(fb_q["_fx"]["_gp"])
        base_cap_q = gp_q["capabilities"][0]
        # Each capability may hold up to 16 quotas (schema maxItems=16), so spread across 5 capabilities (13 each -> 65)
        caps_q = []
        idx_q = 0
        while idx_q < n_q:
            chunk = []
            for _ in range(min(13, n_q - idx_q)):
                chunk.append({"kind": "seallink/count", "max": "5", "resource": f"pool:r{idx_q}", "unit": "queries", "window": "term"})
                idx_q += 1
            caps_q.append({**copy.deepcopy(base_cap_q), "quotas": chunk})
        gp_q["capabilities"] = caps_q
        g_q, _ = _reanchor_fed_grant(fb_q["_fx"], gp_q, tag_q)
        add(
            f"d26m-s7-fed-scr-{tag_q}",
            ["SL-SERV-004"], "federation",
            {"chain": fb_q["chain"], "grant": g_q, "journal": fb_q["journal"], "peer_ctx": fb_q["peer_ctx"], "policy": fb_q["policy"]},
            want_v, want_c,
            f"D26-FIX-16 (H-S5-14): Phase-1 screening with {n_q} distinct quota lines MUST {want_v}/{want_c}.",
            module="federated-screening",
        )

    # Phase-1 screening on fenced journal -> JOURNAL_FENCED (L24394)
    fb_fj = _fed_base("p1-fenced")
    add(
        "d26m-s7-fed-p1-fenced-journal-refuse",
        ["SL-SERV-004", "SL-GRNT-008"], "federation",
        {"chain": fb_fj["chain"], "grant": fb_fj["grant"], "journal": _fenced_journal_seed("s7-fed-p1"), "peer_ctx": fb_fj["peer_ctx"], "policy": fb_fj["policy"]},
        "REFUSE", "JOURNAL_FENCED",
        "D26-FIX-16: Valid Phase-1 screening committing reservation to fenced journal MUST refuse JOURNAL_FENCED.",
        module="federated-screening",
    )

    # Pre-auth closure gating in Phase 1 & Phase 2 (_fed_caller_preauth_ok L23810..23916 & L23787/23792)
    def _mk_fed_p2_fx(tag: str, *, spend_seal: bool = False) -> dict[str, Any]:
        fx = mc6._mk_fed_fx(f"d26m-fedp2-{tag}")
        l2_dev = _kp(f"d26m-fedp2-dev-{tag}")
        l2_spol = {"kind": "key", "pk": _kp(f"d26m-fedp2-dseal-{tag}")["comp"]}
        l2_stx = _h32(f"d26m-fedp2-dseal-tx-{tag}")
        fx["chain"]["txs"][l2_stx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(l2_spol)}}}
        dev_head, dev_proofs = rm.make_salted_device_set(
            "id/alice",
            [{"alg": "bip340", "ceiling": 2, "key": l2_dev["xonly"], "label": "dev-l2", "presence": True, "seal": {"script_policy": l2_spol, "txid": l2_stx, "vout": 0}}],
        )
        al_man = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"devices": {"seq": 1, "sha256": sl.content_addr(dev_head)}}, "type": "seallink-manifest/1"}
        al_man_h = sl.content_addr(al_man)
        fx["chain"]["names"]["id/alice"] = sv.make_name_history(
            "id/alice", fx["_alice_reg"], fx["_alice_pol"],
            {"link": {"grant": fx["_alice_gr"]["xonly"]}, "m": {"h": al_man_h, "s": 1}},
            first_height=748000, update_height=749000, firstupdate_self_funded=True,
        )
        fx["chain"].setdefault("manifests", {})[al_man_h] = al_man
        manifests = {al_man_h: al_man}
        gid_p2 = sl.object_id(fx["_gp"])
        pii_map = {"email": _h32(f"d26m-fedp2-email-{tag}")}
        fsha = sl.pii_disclosure_digest("id/alice", "id/peer-b", fed_le_name, pii_map)
        now_p2 = int(fx["chain"]["now"])
        cmd_p = {
            "arguments": {"fields_sha256": fsha, "grant_id": gid_p2, "recipient_name": "id/peer-b", "route_mode": "direct"},
            "command": "approve-pii-disclosure", "exp": now_p2 + 300, "genesis": GENESIS_MAIN, "iat": now_p2 - 10,
            "level": 2, "network": "main", "nonce": _h32(f"d26m-fedp2-n-{tag}"),
            "owner": "id/alice", "target_executor": fed_le_name, "type": "seallink-owner-command/1",
        }
        l2_cmd = sl.sign_envelope(cmd_p, [l2_dev["sk"]])
        if spend_seal:
            sp_op = fx["_gp"]["revocation"]["seal"]
            sp_tx = _h32(f"d26m-fedp2-sp-{tag}")
            fx["chain"]["txs"][sp_op["txid"]]["outputs"][str(sp_op["vout"])]["spent_by_txid"] = sp_tx
            fx["chain"]["txs"][sp_tx] = {"confirmed_height": 749999, "inputs": [rm.make_policy_input(sp_op["txid"], sp_op["vout"], sp_op["script_policy"])], "outputs": {}}
        pol = {**copy.deepcopy(fx["policy"]), "disclosure_fields": pii_map}
        pctx = {
            "approval_command": l2_cmd, "device_proof": dev_proofs[0], "disclosure_fields": pii_map,
            "fields_sha256": fsha, "issuance_txid": fx["peer_ctx"]["issuance_txid"],
            "peer_id": "id/peer-b", "phase": "pii_disclosure",
            "route_hops": [{"actor": "id/peer-b", "role": "counterparty"}],
        }
        rm.normalize_chain_fixture(fx["chain"])
        return {"chain": fx["chain"], "grant": fx["grant"], "journal": fx["journal"], "manifests": manifests, "peer_ctx": pctx, "policy": pol, "_dev": l2_dev, "_cmd_p": cmd_p, "_fx": fx}

    # Phase-1 spent seal: authenticated peer on fenced journal -> JOURNAL_FENCED (L23787/23792); untrusted peer -> SEAL_SPENT with 0 writes (L23814!)
    fb_sp1 = _fed_base("sp1-ok")
    rm.normalize_chain_fixture(fb_sp1["chain"])
    sp1_op = fb_sp1["_fx"]["_gp"]["revocation"]["seal"]
    sp1_tx = _h32("d26m-fed-sp1-tx")
    fb_sp1["chain"]["txs"][sp1_op["txid"]]["outputs"][str(sp1_op["vout"])]["spent_by_txid"] = sp1_tx
    sp1_bh = next((bh for bh, hh in fb_sp1["chain"]["blocks"].items() if hh == 749999), _h32("d26m-fed-sp1-bh"))
    fb_sp1["chain"]["blocks"][sp1_bh] = 749999
    fb_sp1["chain"]["txs"][sp1_tx] = {"block_hash": sp1_bh, "block_time": 1795219984, "confirmed_height": 749999, "inputs": [rm.make_policy_input(sp1_op["txid"], sp1_op["vout"], sp1_op["script_policy"])], "outputs": {}}
    add(
        "d26m-s7-fed-p1-spent-seal-auth-fenced-refuse",
        ["SL-SERV-004", "SL-GRNT-008"], "federation",
        {"chain": copy.deepcopy(fb_sp1["chain"]), "grant": fb_sp1["grant"], "journal": _fenced_journal_seed("s7-fed-sp1"), "peer_ctx": fb_sp1["peer_ctx"], "policy": fb_sp1["policy"]},
        "REFUSE", "JOURNAL_FENCED",
        "D26-FIX-15: Authenticated Phase-1 screening committing buffered SEAL_SPENT closure on fenced journal MUST refuse JOURNAL_FENCED.",
        module="federated-screening",
        normalize_chain=False,
    )
    add(
        "d26m-s7-fed-p1-spent-seal-untrusted-peer-0w",
        ["SL-SERV-004"], "federation",
        {"chain": copy.deepcopy(fb_sp1["chain"]), "expect_zero_writes": True, "grant": fb_sp1["grant"], "journal": fb_sp1["journal"], "peer_ctx": {**fb_sp1["peer_ctx"], "peer_id": "id/untrusted-peer"}, "policy": fb_sp1["policy"]},
        "REFUSE", "SEAL_SPENT",
        "D26-FIX-15 (P2-XM-02): Untrusted Phase-1 peer hitting spent seal MUST refuse SEAL_SPENT with 0 journal writes.",
        module="federated-screening",
        normalize_chain=False,
    )

    # Phase-2 valid ADMIT + Phase-2 valid on fenced journal (L24491) + Phase-2 spent seal authenticated on fenced journal -> JOURNAL_FENCED
    f2_ok = _mk_fed_p2_fx("ok", spend_seal=False)
    add(
        "d26m-s7-fed-p2-valid-admit",
        ["SL-SERV-004"], "federation",
        {"chain": f2_ok["chain"], "grant": f2_ok["grant"], "journal": f2_ok["journal"], "manifests": f2_ok["manifests"], "peer_ctx": f2_ok["peer_ctx"], "policy": f2_ok["policy"]},
        "ADMIT", None,
        "D26-FIX-15: Valid Phase-2 direct pii_disclosure with L2 approve-pii-disclosure MUST ADMIT.",
        module="federated-screening",
    )
    add(
        "d26m-s7-fed-p2-valid-fenced-refuse",
        ["SL-SERV-004", "SL-GRNT-008"], "federation",
        {"chain": copy.deepcopy(f2_ok["chain"]), "grant": f2_ok["grant"], "journal": _fenced_journal_seed("s7-f2-ok"), "manifests": f2_ok["manifests"], "peer_ctx": f2_ok["peer_ctx"], "policy": f2_ok["policy"]},
        "REFUSE", "JOURNAL_FENCED",
        "D26-FIX-15: Valid Phase-2 pii_disclosure committing on fenced journal MUST refuse JOURNAL_FENCED.",
        module="federated-screening",
    )
    f2_sp_auth = _mk_fed_p2_fx("sp-auth", spend_seal=True)
    add(
        "d26m-s7-fed-p2-spent-seal-auth-fenced-refuse",
        ["SL-SERV-004", "SL-GRNT-008"], "federation",
        {"chain": f2_sp_auth["chain"], "grant": f2_sp_auth["grant"], "journal": _fenced_journal_seed("s7-f2-sp"), "manifests": f2_sp_auth["manifests"], "peer_ctx": f2_sp_auth["peer_ctx"], "policy": f2_sp_auth["policy"]},
        "REFUSE", "JOURNAL_FENCED",
        "D26-FIX-15: Authenticated Phase-2 pii_disclosure committing buffered SEAL_SPENT closure on fenced journal MUST refuse JOURNAL_FENCED.",
        module="federated-screening",
        normalize_chain=False,
    )

    # Phase-2 spent-seal pre-auth negative matrix (expect_zero_writes=True, kills ALL 18 Phase-2 survivors of _fed_caller_preauth_ok!)
    def _mut_f2_cmd(d: dict[str, Any], patch_fn: Callable[[dict[str, Any]], None]) -> None:
        cp = copy.deepcopy(d["_cmd_p"])
        patch_fn(cp)
        d["peer_ctx"]["approval_command"] = sl.sign_envelope(cp, [d["_dev"]["sk"]])

    def _mut_f2_rcpt_key(d: dict[str, Any]) -> None:
        gp_k = copy.deepcopy(d["_fx"]["_gp"])
        gp_k["recipient"] = {"key": d["_fx"]["_pb_gr"]["xonly"], "mode": "key"}
        g_k, _ = _reanchor_fed_grant(d["_fx"], gp_k, "rcptk")
        _materialize_opreturn_outputs(d["chain"])
        d["grant"] = g_k

    for tag_m, mut_f2, note_m in [
        ("rcpt-key-mode", _mut_f2_rcpt_key, "recipient.mode == key"),
        ("peer-mismatch", lambda d: (d["policy"].__setitem__("trusted_peers", ["id/peer-b", "id/other-peer"]), d["peer_ctx"].__setitem__("peer_id", "id/other-peer")), "peer_id != recipient.name"),
        ("peer-untrusted", lambda d: d["policy"].__setitem__("trusted_peers", ["id/someone-else"]), "peer_id not in trusted_peers"),
        ("hop-relay", lambda d: d["peer_ctx"].__setitem__("route_hops", [{"actor": "id/peer-b", "role": "relay"}]), "forbidden route_hop role"),
        ("df-mismatch", lambda d: d["peer_ctx"].__setitem__("disclosure_fields", {"email": _h32("wrong-em")}), "peer_ctx.disclosure_fields mismatch"),
        ("fsha-mismatch", lambda d: d["peer_ctx"].__setitem__("fields_sha256", _h32("wrong-fsha")), "peer_ctx.fields_sha256 mismatch"),
        ("missing-man", lambda d: (d.__setitem__("manifests", {}), d["chain"].__setitem__("manifests", {})), "missing holder manifest"),
        ("cmd-wrong-gid", lambda d: _mut_f2_cmd(d, lambda p: p["arguments"].__setitem__("grant_id", _h32("wrong-gid"))), "approval_command wrong grant_id"),
        ("cmd-wrong-rcpt", lambda d: _mut_f2_cmd(d, lambda p: p["arguments"].__setitem__("recipient_name", "id/other")), "approval_command wrong recipient_name"),
        ("cmd-wrong-fsha", lambda d: _mut_f2_cmd(d, lambda p: p["arguments"].__setitem__("fields_sha256", _h32("wrong-cf"))), "approval_command wrong fields_sha256"),
        ("cmd-bad-sig", lambda d: d["peer_ctx"]["approval_command"]["signatures"]["sigs"][0].__setitem__("sig", _flip_hex64(d["peer_ctx"]["approval_command"]["signatures"]["sigs"][0]["sig"][:64]) + d["peer_ctx"]["approval_command"]["signatures"]["sigs"][0]["sig"][64:]), "approval_command invalid signature"),
    ]:
        f2m = _mk_fed_p2_fx(tag_m, spend_seal=True)
        mut_f2(f2m)
        add(
            f"d26m-s7-fed-p2-preauth-{tag_m}-0w",
            ["SL-SERV-004"], "federation",
            {"chain": f2m["chain"], "expect_zero_writes": True, "grant": f2m["grant"], "journal": f2m["journal"], "manifests": f2m["manifests"], "peer_ctx": f2m["peer_ctx"], "policy": f2m["policy"]},
            "REFUSE", "SEAL_SPENT",
            f"D26-FIX-15 (P2-XM-02): Phase-2 spent-seal refusal with {note_m} MUST NOT persist closure (0 writes).",
            module="federated-screening",
            normalize_chain=False,
        )

    # =========================================================================
    # 7b. Migration: predecessor_grant_seals hints/absence, _dest_accept_preauth_ok_mig, _mig_refuse, ward holder (17 touched targets)
    # =========================================================================
    def _mk_mig_with_pred_seal(tag: str, *, p_cre_h: int = 749990, p_sp_h: int | None = 749995, use_hint: bool = False, absent_utxo: bool = False, bad_spend_op: bool = False, bad_spend_wit: bool = False) -> dict[str, Any]:
        mx = mc6._mk_mig_fx(f"d26m-mp-{tag}", now_base=1795220010)
        k_ps = _kp(f"d26m-mp-ps-{tag}")
        ps_pol = {"kind": "key", "pk": k_ps["comp"]}
        ps_tx = _h32(f"d26m-mp-ps-tx-{tag}")
        p_seal = {"script_policy": ps_pol, "txid": ps_tx, "vout": 0}
        out0: dict[str, Any] = {"script_pubkey_hex": _spk_hex(ps_pol)}
        hints: dict[str, str] = {}
        if absent_utxo:
            out0["absent_from_utxo"] = True
        elif p_sp_h is not None:
            sp_tx = _h32(f"d26m-mp-sp-tx-{tag}")
            if use_hint:
                hints[f"{ps_tx}:0"] = sp_tx
            else:
                out0["spent_by_txid"] = sp_tx
            in_tx = _h32(f"d26m-mp-other-{tag}") if bad_spend_op else ps_tx
            if bad_spend_wit:
                sp_inp = {"prev_txid": in_tx, "prev_vout": 0, "script_sig_hex": "00", "witness": []}
            else:
                sp_inp = rm.make_policy_input(in_tx, 0, ps_pol)
            mx["chain"]["txs"][sp_tx] = {"confirmed_height": p_sp_h, "inputs": [sp_inp], "outputs": {}}
        mx["chain"]["txs"][ps_tx] = {"confirmed_height": p_cre_h, "inputs": [sv.make_segwit_input(_h32(f"d26m-mp-fund-{tag}"), 0)], "outputs": {"0": out0}}
        rm.normalize_chain_fixture(mx["chain"])
        if use_hint and not absent_utxo and p_sp_h is not None:
            mx["chain"]["txs"][ps_tx]["outputs"]["0"].pop("spent_by_txid", None)
        if bad_spend_wit and not absent_utxo and p_sp_h is not None:
            mx["chain"]["txs"][sp_tx]["inputs"] = [{"prev_txid": in_tx, "prev_vout": 0, "script_sig_hex": "00", "witness": []}]
        # Re-sign fencing_statement with predecessor_grant_seals=[p_seal] and update dest_accept_stmt.fencing_statement_id
        fp = copy.deepcopy(mx["_f_stmt_p"])
        fp["subject"]["predecessor_grant_seals"] = [p_seal]
        f_env = sl.sign_envelope(fp, [mx["_src_rk"]["sk"]])
        mx["export_bundle"]["fencing_statement"] = f_env
        dp = copy.deepcopy(mx["dest_accept_stmt"]["payload"])
        dp["subject"]["fencing_statement_id"] = sl.object_id(fp)
        mx["dest_accept_stmt"] = sl.sign_envelope(dp, [mx["_dst_rk"]["sk"]])
        if hints:
            mx["predecessor_seal_spend_hints"] = hints
        return mx

    def _mig_inp(mx: dict[str, Any], **extra: Any) -> dict[str, Any]:
        out = {
            "chain": mx["chain"], "dest_accept_stmt": mx["dest_accept_stmt"], "export_bundle": mx["export_bundle"],
            "holder_assent": mx["holder_assent"], "journal": mx["journal"],
            "local_executor_pin": mx["local_executor_pin"], "manifests": mx["manifests"],
            "migration": mx["migration"], "mode": "activate",
        }
        if "predecessor_seal_spend_hints" in mx:
            out["predecessor_seal_spend_hints"] = mx["predecessor_seal_spend_hints"]
        out.update(extra)
        return out

    # Predecessor seal hint boundaries (L23492-23495) + absent_from_utxo depth boundary (L23503-23504; mig tip_height=750010!)
    add("d26m-s7-mig-spend-eq-cre-admit", ["SL-SERV-005"], "migration", _mig_inp(_mk_mig_with_pred_seal("heq", p_cre_h=749990, p_sp_h=749990, use_hint=False)), "ADMIT", None, "D26-FORK-8(3): Predecessor seal spend confirmed at p_sp_h == p_cre_h MUST ADMIT.", module="service-migration", normalize_chain=False)
    add("d26m-s7-mig-hint-wrong-op-refuse", ["SL-SERV-005"], "migration", _mig_inp(_mk_mig_with_pred_seal("hwop", p_cre_h=749990, p_sp_h=749995, use_hint=True, bad_spend_op=True)), "REFUSE", "SERVICE_MIGRATION_INVALID", "D26-FORK-8(3): Predecessor seal spend hint not spending p_seal MUST refuse SERVICE_MIGRATION_INVALID.", module="service-migration", normalize_chain=False)
    add("d26m-s7-mig-hint-bad-wit-refuse", ["SL-SERV-005"], "migration", _mig_inp(_mk_mig_with_pred_seal("hwit", p_cre_h=749990, p_sp_h=749995, use_hint=True, bad_spend_wit=True)), "REFUSE", "SERVICE_MIGRATION_INVALID", "D26-FORK-8(3): Predecessor seal spend hint lacking witness-W MUST refuse SERVICE_MIGRATION_INVALID.", module="service-migration", normalize_chain=False)
    add("d26m-s7-mig-absent-exact-depth-admit", ["SL-SERV-005"], "migration", _mig_inp(_mk_mig_with_pred_seal("abseq", p_cre_h=750007, absent_utxo=True), operator_min_depth=3), "ADMIT", None, "D26-FORK-8(3): absent_from_utxo predecessor seal at tip - p_cre_h == operator_min_depth MUST ADMIT.", module="service-migration", normalize_chain=False)
    add("d26m-s7-mig-absent-shallow-refuse", ["SL-SERV-005"], "migration", _mig_inp(_mk_mig_with_pred_seal("abssh", p_cre_h=750008, absent_utxo=True), operator_min_depth=3), "REFUSE", "SERVICE_MIGRATION_INVALID", "D26-FORK-8(3): absent_from_utxo predecessor seal at tip - p_cre_h < operator_min_depth MUST refuse SERVICE_MIGRATION_INVALID.", module="service-migration", normalize_chain=False)

    # _dest_accept_preauth_ok_mig (L23224..23251) & _mig_refuse (L23268): holder 0x0b break -> CRED_ISSUER_CLOSED buffered in mig_overlay!
    def _mk_mig_holder_0b(tag: str) -> dict[str, Any]:
        mx = mc6._mk_mig_fx(f"d26m-m0b-{tag}", now_base=1795220010)
        brk_tx = _h32(f"d26m-m0b-brk-{tag}")
        al_val = {"link": {"grant": mx["_alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(mx["_al_man"]), "s": 1}}
        base_nh = sv.make_name_history(
            "id/alice", mx["_alice_reg"], mx["_alice_pol"], al_val,
            first_height=748000, update_height=749000, firstupdate_self_funded=True,
        )
        prev_u_txid = base_nh["updates"][-1]["txid"]
        brk_obj = {
            "compromised_policy": {"m": 1, "pks": [mx["_alice_gr"]["xonly"]]},
            "genesis": GENESIS_MAIN,
            "h_c": 749000,
            "issuer": {"name": "id/alice", "registration": mx["_alice_reg"]},
            "name_input": {"txid": prev_u_txid, "vout": 0},
            "role": "grant",
            "type": "seallink-credential-break/1",
        }
        mx["chain"]["names"]["id/alice"] = sv.make_name_history(
            "id/alice", mx["_alice_reg"], mx["_alice_pol"], al_val,
            first_height=748000, update_height=749000, firstupdate_self_funded=True,
            extra_updates=[{"confirmed_height": 749950, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj).hex(), 0x00, h_c=749000).hex(), "txid": brk_tx, "value": al_val}],
        )
        rm.normalize_chain_fixture(mx["chain"])
        return mx

    # Valid dest_accept_stmt + holder 0x0b on fenced journal -> JOURNAL_FENCED (kills _mig_refuse L23268!)
    mx_0b_f = _mk_mig_holder_0b("fenced")
    add(
        "d26m-s7-mig-0b-auth-fenced-refuse",
        ["SL-SERV-005", "SL-GRNT-008"], "migration",
        _mig_inp(mx_0b_f, journal=_fenced_journal_seed("s7-mig-0b")),
        "REFUSE", "JOURNAL_FENCED",
        "D26-FIX-15: Authenticated migration committing holder CRED_ISSUER_CLOSED closure on fenced journal MUST refuse JOURNAL_FENCED.",
        module="service-migration",
        normalize_chain=False,
    )
    # Unauthenticated dest_accept_stmt mutations with expect_zero_writes=True (kills L23224, L23227, L23235, L23251!)
    def _mut_mig_bad_mid(d: dict[str, Any]) -> None:
        dp = copy.deepcopy(d["dest_accept_stmt"]["payload"])
        dp["subject"]["migration_id"] = _h32("d26m-mig-wrong-mid")
        d["dest_accept_stmt"] = sl.sign_envelope(dp, [d["_dst_rk"]["sk"]])

    for tag_dm, mut_dm, note_dm in [
        ("missing-dstmt", lambda d: d.__setitem__("dest_accept_stmt", None), "missing dest_accept_stmt"),
        ("wrong-mid", _mut_mig_bad_mid, "mismatched migration_id"),
        ("missing-dman", lambda d: (d["manifests"].pop(sl.content_addr(d["_dst_man"]), None), d["chain"].get("manifests", {}).pop(sl.content_addr(d["_dst_man"]), None)), "missing dest manifest receipt_key"),
    ]:
        mx_m = _mk_mig_holder_0b(tag_dm)
        mut_dm(mx_m)
        add(
            f"d26m-s7-mig-preauth-{tag_dm}-0w",
            ["SL-SERV-005"], "migration",
            _mig_inp(mx_m, expect_zero_writes=True),
            "REFUSE", "CRED_ISSUER_CLOSED",
            f"D26-FIX-15: Migration refusal with {note_dm} MUST NOT persist buffered holder CRED_ISSUER_CLOSED closure (0 writes).",
            module="service-migration",
            normalize_chain=False,
        )

    # =========================================================================
    # 7c. Grants: _grant_targets_this_executor (10 surv), _backing_grant_preauth_ok (4 surv), depth-2 & child/fw 0x07 depth (6 surv), vout=0xFFFFFFFE (3 surv)
    # =========================================================================
    def _mk_eref_spent_fx(tag: str) -> dict[str, Any]:
        fx = rm._base_invocation_fixture()
        gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
        gp.pop("executor", None)
        gp["executor_ref"] = {"label": "work", "provider_of": "id/alice", "service_type": "mail"}
        rm._reanchor_grant(fx, gp)
        gid_e = sl.object_id(gp)
        itx_e = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        fx["invocation"] = sl.sign_envelope({**fx["invocation"]["payload"], "nonce": _h32(f"d26m-er-n-{tag}"), "proof_path": [{"grant_id": gid_e, "issuance_txid": itx_e}]}, [fx["_keys"]["agent_req"]["sk"]])
        # Spend grant seal so evaluate_seal buffers SEAL_SPENT in backing-grant overlay!
        sp_op = gp["revocation"]["seal"]
        sp_tx = _h32(f"d26m-er-sp-{tag}")
        fx["chain"]["txs"][sp_op["txid"]]["outputs"][str(sp_op["vout"])]["spent_by_txid"] = sp_tx
        sp_bh = next((bh for bh, hh in fx["chain"]["blocks"].items() if hh == 749999), _h32(f"bh-{sp_tx}"))
        fx["chain"]["blocks"][sp_bh] = 749999
        fx["chain"]["txs"][sp_tx] = {"block_hash": sp_bh, "block_time": 1795219984, "confirmed_height": 749999, "inputs": [rm.make_policy_input(sp_op["txid"], sp_op["vout"], sp_op["script_policy"])], "outputs": {}}
        _materialize_opreturn_outputs(fx["chain"])
        return fx

    # Valid executor_ref + spent seal on fenced journal -> JOURNAL_FENCED (L20671!)
    fx_er_f = _mk_eref_spent_fx("fenced")
    add(
        "d26m-s7-grant-eref-spent-auth-fenced-refuse",
        ["SL-GRNT-008"], "invocation",
        {"actual_message_meta": fx_er_f["actual_message_meta"], "bundle": fx_er_f["bundle"], "chain": fx_er_f["chain"], "executor_cfg": fx_er_f["executor_cfg"], "invocation": fx_er_f["invocation"], "journal": _fenced_journal_seed("s7-er-f")},
        "REFUSE", "JOURNAL_FENCED",
        "D26-FIX-15: Authenticated executor_ref grant committing buffered SEAL_SPENT closure on fenced journal MUST refuse JOURNAL_FENCED.",
        normalize_chain=False,
    )
    # 8 mutations of _grant_targets_this_executor with expect_zero_writes=True (kills ALL 10 survivors L19243..L19295!)
    def _mut_er_prov_of(fx: dict[str, Any]) -> None:
        gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
        gp["executor_ref"]["provider_of"] = "id/bob"
        rm._reanchor_grant(fx, gp)
        fx["invocation"] = sl.sign_envelope({**fx["invocation"]["payload"], "proof_path": [{"grant_id": sl.object_id(gp), "issuance_txid": fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}]}, [fx["_keys"]["agent_req"]["sk"]])

    def _mut_er_bad_lbl(fx: dict[str, Any]) -> None:
        gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
        gp["executor_ref"]["label"] = "nonexistent-label"
        rm._reanchor_grant(fx, gp)
        fx["invocation"] = sl.sign_envelope({**fx["invocation"]["payload"], "proof_path": [{"grant_id": sl.object_id(gp), "issuance_txid": fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}]}, [fx["_keys"]["agent_req"]["sk"]])

    def _mut_er_bad_pin(fx: dict[str, Any]) -> None:
        fx["executor_cfg"]["pin"] = {"name": "id/mail-host-a", "owner_policy": fx["_host_owner_pol"], "registration": {"txid": _h32("d26m-er-wrong-reg"), "vout": 0}}

    def _mut_er_bad_name(fx: dict[str, Any]) -> None:
        fx["executor_cfg"].pop("pin", None)
        fx["executor_cfg"]["name"] = "id/other-host"

    for tag_er, mut_er, want_c_er, note_er in [
        ("bad-prov-of", _mut_er_prov_of, "SEAL_SPENT", "executor_ref.provider_of != issuer.name"),
        ("miss-hman", lambda f: (f["bundle"]["manifests"].pop(sl.content_addr(f["_alice_man"]), None), f["chain"].get("manifests", {}).pop(sl.content_addr(f["_alice_man"]), None)), "SEAL_SPENT", "missing holder manifest"),
        ("bad-lbl", _mut_er_bad_lbl, "SEAL_SPENT", "unmatched executor_ref.label"),
        ("bad-ecfg-pin", _mut_er_bad_pin, "SEAL_SPENT", "executor_cfg.pin mismatch"),
        ("bad-ecfg-name", _mut_er_bad_name, "GRANT_EXECUTOR_MISMATCH", "executor_cfg.name mismatch"),
        ("miss-prov-name", lambda f: f["chain"]["names"].pop("id/mail-host-a", None), "SEAL_SPENT", "missing provider name on chain"),
        ("miss-pman", lambda f: (f["bundle"]["manifests"].pop(sl.content_addr(f["_host_man"]), None), f["chain"].get("manifests", {}).pop(sl.content_addr(f["_host_man"]), None)), "SEAL_SPENT", "missing provider manifest"),
        ("bad-rkey", lambda f: f["executor_cfg"].__setitem__("key", _h32("d26m-er-wrong-rk")), "GRANT_EXECUTOR_MISMATCH", "provider receipt_key != executor_cfg.key"),
    ]:
        fxe = _mk_eref_spent_fx(tag_er)
        mut_er(fxe)
        _materialize_opreturn_outputs(fxe["chain"])
        add(
            f"d26m-s7-grant-eref-preauth-{tag_er}-0w",
            ["SL-GRNT-003"], "invocation",
            {"actual_message_meta": fxe["actual_message_meta"], "bundle": fxe["bundle"], "chain": fxe["chain"], "executor_cfg": fxe["executor_cfg"], "expect_zero_writes": True, "invocation": fxe["invocation"], "journal": {"journal_id": _h32(f"d26m-er-j-{tag_er}")}},
            "REFUSE", want_c_er,
            f"D26-FIX-15: Spent-seal executor_ref grant failing {note_er} MUST refuse {want_c_er} with 0 journal writes.",
            normalize_chain=False,
        )

    # Depth-2 _backing_grant_preauth_ok (L19314..L19343 + L20697 + L21028): spent root seal + bad parent.grant_id / bad delegate sig / wrong executor key!
    def _mk_d2_spent_fx(tag: str) -> dict[str, Any]:
        fx = rm._delegation_fx()
        rgp = fx["bundle"]["grants"][0]["payload"]
        sp_op = rgp["revocation"]["seal"]
        sp_tx = _h32(f"d26m-d2sp-{tag}")
        fx["chain"]["txs"][sp_op["txid"]]["outputs"][str(sp_op["vout"])]["spent_by_txid"] = sp_tx
        sp_bh = next((bh for bh, hh in fx["chain"]["blocks"].items() if hh == 749999), _h32(f"bh-{sp_tx}"))
        fx["chain"]["blocks"][sp_bh] = 749999
        fx["chain"]["txs"][sp_tx] = {"block_hash": sp_bh, "block_time": 1795219984, "confirmed_height": 749999, "inputs": [rm.make_policy_input(sp_op["txid"], sp_op["vout"], sp_op["script_policy"])], "outputs": {}}
        _materialize_opreturn_outputs(fx["chain"])
        return fx

    fx_d2_f = _mk_d2_spent_fx("fenced")
    add(
        "d26m-s7-d2-spent-auth-fenced-refuse",
        ["SL-GRNT-008"], "invocation",
        {"actual_message_meta": fx_d2_f["actual_message_meta"], "bundle": fx_d2_f["bundle"], "chain": fx_d2_f["chain"], "executor_cfg": fx_d2_f["executor_cfg"], "invocation": fx_d2_f["invocation"], "journal": _fenced_journal_seed("s7-d2-f")},
        "REFUSE", "JOURNAL_FENCED",
        "D26-FIX-15: Authenticated depth-2 grant committing buffered root SEAL_SPENT on fenced journal MUST refuse JOURNAL_FENCED.",
        normalize_chain=False,
    )
    # Depth-2 bad delegate sig on leaf grant with spent root seal -> 0 writes (L19332!)
    fx_d2_bsig = _mk_d2_spent_fx("badsig")
    lsig0 = fx_d2_bsig["bundle"]["grants"][1]["signatures"]["sigs"][0]["sig"]
    fx_d2_bsig["bundle"]["grants"][1]["signatures"]["sigs"][0]["sig"] = _flip_hex64(lsig0[:64]) + lsig0[64:]
    add(
        "d26m-s7-d2-preauth-bad-del-sig-0w",
        ["SL-GRNT-005"], "invocation",
        {"actual_message_meta": fx_d2_bsig["actual_message_meta"], "bundle": fx_d2_bsig["bundle"], "chain": fx_d2_bsig["chain"], "executor_cfg": fx_d2_bsig["executor_cfg"], "expect_zero_writes": True, "invocation": fx_d2_bsig["invocation"], "journal": {"journal_id": _h32("d26m-d2-bsig-j")}},
        "REFUSE", "WIRE_SIGNATURE",
        "D26-FIX-15 (H-S5-03): Depth-2 leaf grant with forged delegate signature hitting spent root seal MUST refuse WIRE_SIGNATURE with 0 closures.",
        normalize_chain=False,
    )
    # Depth-2 wrong executor key on leaf grant with spent root seal -> 0 writes (L19343, L20697, L21028!)
    fx_d2_wek = _mk_d2_spent_fx("wrong-ek")
    fx_d2_wek["executor_cfg"]["key"] = _h32("d26m-d2-wrong-ek")
    add(
        "d26m-s7-d2-preauth-wrong-exec-key-0w",
        ["SL-GRNT-005"], "invocation",
        {"actual_message_meta": fx_d2_wek["actual_message_meta"], "bundle": fx_d2_wek["bundle"], "chain": fx_d2_wek["chain"], "executor_cfg": fx_d2_wek["executor_cfg"], "expect_zero_writes": True, "invocation": fx_d2_wek["invocation"], "journal": {"journal_id": _h32("d26m-d2-wek-j")}},
        "REFUSE", "GRANT_EXECUTOR_MISMATCH",
        "D26-FIX-15: Depth-2 grant targeting different executor key MUST refuse GRANT_EXECUTOR_MISMATCH with 0 writes.",
        normalize_chain=False,
    )

    # Shallow child 0x07 contract anchor (L20284-20285) & shallow framework 0x07 anchor (L20343-20344) via mc6._mk_contract_with_fw_fx
    for tag_fw, bump_key, note_fw in [
        ("child-shallow", "contract_anchor_txid", "child contract 0x07 anchor below operator_min_depth"),
        ("fw-shallow", "framework_anchor_txid", "framework contract 0x07 anchor below operator_min_depth"),
    ]:
        fx_fw = mc6._mk_contract_with_fw_fx(f"d26m-fw-{tag_fw}", with_fw_anchor=True, with_c_anchor=True)
        fx_fw["chain"]["txs"][fx_fw["bundle"][bump_key]]["confirmed_height"] = fx_fw["chain"]["tip_height"] - 1
        rm.normalize_chain_fixture(fx_fw["chain"])
        add(
            f"d26m-s7-contract-{tag_fw}-depth-refuse",
            ["SL-CONT-003", "SL-LDGR-015"], "invocation",
            {"actual_message_meta": fx_fw["actual_message_meta"], "bundle": fx_fw["bundle"], "chain": fx_fw["chain"], "executor_cfg": fx_fw["executor_cfg"], "invocation": fx_fw["invocation"], "journal": {"journal_id": _h32(f"d26m-fw-j-{tag_fw}")}, "operator_min_depth": 3},
            "REFUSE", "CHAIN_DEPTH_INSUFFICIENT",
            f"D26-FIX-10: {note_fw} MUST refuse CHAIN_DEPTH_INSUFFICIENT.",
            normalize_chain=False,
        )

    # Seal vout == 0xFFFFFFFE (exact boundary ADMIT in _verify_issuance_anchor_live L22173!)
    fx_vfe = rm._base_invocation_fixture()
    gp_vfe = copy.deepcopy(fx_vfe["bundle"]["grants"][0]["payload"])
    old_stx = gp_vfe["revocation"]["seal"]["txid"]
    old_spol = gp_vfe["revocation"]["seal"]["script_policy"]
    gp_vfe["revocation"]["seal"]["vout"] = 0xFFFFFFFE
    itx_vfe = fx_vfe["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    if "1" in fx_vfe["chain"]["txs"][old_stx].get("outputs", {}):
        fx_vfe["chain"]["txs"][old_stx]["outputs"]["1"].pop("spent_by_txid", None)
    fx_vfe["chain"]["txs"][old_stx]["outputs"][str(0xFFFFFFFE)] = {"script_pubkey_hex": _spk_hex(old_spol)}
    fx_vfe["chain"]["txs"][old_stx]["outputs"][str(0xFFFFFFFF)] = {"script_pubkey_hex": _spk_hex(old_spol), "spent_by_txid": itx_vfe}
    fx_vfe["chain"]["txs"][itx_vfe]["inputs"] = [rm.make_policy_input(old_stx, 0xFFFFFFFF, old_spol)]
    rm._reanchor_grant(fx_vfe, gp_vfe)
    fx_vfe["invocation"] = sl.sign_envelope({**fx_vfe["invocation"]["payload"], "nonce": _h32("d26m-vfe-n"), "proof_path": [{"grant_id": sl.object_id(gp_vfe), "issuance_txid": itx_vfe}]}, [fx_vfe["_keys"]["agent_req"]["sk"]])
    rm.normalize_chain_fixture(fx_vfe["chain"])
    add(
        "d26m-s7-grant-seal-vout-fffffffe-admit",
        ["SL-GRNT-003"], "invocation",
        {"actual_message_meta": fx_vfe["actual_message_meta"], "bundle": fx_vfe["bundle"], "chain": fx_vfe["chain"], "executor_cfg": fx_vfe["executor_cfg"], "invocation": fx_vfe["invocation"], "journal": {"journal_id": _h32("d26m-vfe-j")}},
        "ADMIT", None,
        "D26-FIX-14 (F-14): Grant revocation seal at exact max SealVout 0xFFFFFFFE (linkage 0xFFFFFFFF) MUST ADMIT.",
        normalize_chain=False,
    )

    # =========================================================================
    # 7d. Bearer Sessions & Zero-Debit Halt (34 touched targets)
    # =========================================================================
    def _mk_session_fx(tag: str, grant_qs: list[dict[str, Any]], sess_qs: list[dict[str, Any]], *, slot: str = "slot1") -> dict[str, Any]:
        fx = rm._contract_fx()
        c_obj = copy.deepcopy(fx["bundle"]["contract"])
        cl0 = copy.deepcopy(fx["bundle"]["disclosed_clauses"]["0"]["clause"])
        cl0["machine_terms"]["capabilities"][0]["quotas"] = copy.deepcopy(grant_qs)
        salt0 = _h32(f"d26m-bs-csalt-{tag}")
        c_obj["clause_commitments"] = [sl.clause_commit(salt0, cl0)]
        cid_s = sl.object_id(c_obj)
        now_s = int(fx["chain"]["now"])
        a0 = sl.sign_envelope({"expires_at": now_s + 3600, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32(f"d26m-bs-a0-{tag}"), "party_id": c_obj["parties"][0]["party_id"], "party_role": c_obj["parties"][0]["role"], "target_id": cid_s, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx["_keys"]["alice_gr"]["sk"]])
        a1 = sl.sign_envelope({"expires_at": now_s + 3600, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32(f"d26m-bs-a1-{tag}"), "party_id": c_obj["parties"][1]["party_id"], "party_role": c_obj["parties"][1]["role"], "target_id": cid_s, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx["_keys"]["agent_req"]["sk"]])
        gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
        gp["contract_id"] = cid_s
        gp["capabilities"][0]["quotas"] = copy.deepcopy(grant_qs)
        rm._reanchor_grant(fx, gp)
        g_env = fx["bundle"]["grants"][0]
        gid_s = sl.object_id(gp)
        itx_s = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        bundle = {"contract": c_obj, "contract_assents": [a0, a1], "disclosed_clauses": {"0": {"clause": cl0, "salt_hex": salt0}}, "grants": [g_env]}
        rm.attach_assent_anchors(fx["chain"], bundle, [a0, a1], anchor_height=749500, tag=f"d26m-bs-{tag}")
        rm.normalize_chain_fixture(fx["chain"])
        so_env = sl.sign_envelope({
            "exp": now_s + 300, "executor": {"key": fx["executor_cfg"]["key"], "name": fx["executor_cfg"]["name"]},
            "genesis": GENESIS_MAIN, "iat": now_s - 10, "network": "main", "nonce": _h32(f"d26m-bs-son-{tag}"),
            "op": "open", "proof_path": [{"grant_id": gid_s, "issuance_txid": itx_s}],
            "quotas": copy.deepcopy(sess_qs), "slot_binding": f"station:id/station-a:{slot}", "type": "seallink-session-open/1",
        }, [fx["_keys"]["agent_req"]["sk"]])
        return {"bundle": bundle, "chain": fx["chain"], "contract": c_obj, "disclosed_clauses": bundle["disclosed_clauses"], "executor_cfg": fx["executor_cfg"], "fx": fx, "gid": gid_s, "grant": g_env, "itx": itx_s, "so_env": so_env}

    # _sess_win_narrows (L21972-21976) & _sess_q_bounded (L21987): seconds, blocks, cross-unit
    q_sec3600 = {"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "seconds:3600"}
    q_blk100 = {"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "blocks:100"}
    for tag_sw, gqs, sqs, want_v, want_c, note_sw in [
        ("sec-narrow-eqmax-admit", [q_sec3600], [{**q_sec3600, "window": "seconds:1800"}], "ADMIT", None, "narrowed seconds:1800 <= seconds:3600 with max == gmax"),
        ("sec-wider-refuse", [q_sec3600], [{**q_sec3600, "window": "seconds:3601"}], "REFUSE", "SESSION_INVALID", "wider seconds:3601 > seconds:3600"),
        ("blk-narrow-admit", [q_blk100], [{**q_blk100, "window": "blocks:50"}], "ADMIT", None, "narrowed blocks:50 <= blocks:100"),
        ("blk-wider-refuse", [q_blk100], [{**q_blk100, "window": "blocks:101"}], "REFUSE", "SESSION_INVALID", "wider blocks:101 > blocks:100"),
        ("cross-unit-refuse", [q_sec3600], [{**q_sec3600, "window": "blocks:10"}], "REFUSE", "SESSION_INVALID", "cross-unit blocks:10 vs seconds:3600"),
    ]:
        sfx = _mk_session_fx(tag_sw, gqs, sqs)
        add(
            f"d26m-s7-sess-win-{tag_sw}",
            ["SL-GRNT-013"], "session_lifecycle",
            {
                "executor_cfg": sfx["executor_cfg"],
                "journal": {"journal_id": _h32(f"d26m-sw-j-{tag_sw}")},
                "steps": [{"bundle": sfx["bundle"], "chain": sfx["chain"], "kind": "session_open", "label": tag_sw, "session_open": sfx["so_env"], "want_refusal": want_c, "want_verdict": want_v}],
            },
            "ADMIT", None,
            f"D26-FIX-16 (P2-S5-02): session_open quota window {note_sw} -> {want_v}/{want_c}.",
            module="bearer-sessions",
        )

    # Zero-debit halt in bearer_session (_resource_covers_target L23052..23114 + append L2069..2073):
    # 1) Grant-level starts max=1 -> 1st halt ADMIT, 2nd halt QUOTA_EXCEEDED
    # 2) Grant-level duration-only -> 1st halt ADMIT, 2nd halt QUOTA_EXCEEDED
    # 3) extra_sess_qs starts (narrowed seconds:1800 max=1 vs grant term max=5) -> 1st halt ADMIT, 2nd halt QUOTA_EXCEEDED
    # 4) extra_sess_qs duration-only (narrowed seconds:1800 vs grant term) -> 1st halt ADMIT, 2nd halt QUOTA_EXCEEDED
    q_st1 = {"kind": "seallink/count", "max": "1", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}
    q_st5 = {"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}
    q_dur = {"kind": "seallink/duration", "max": "600", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"}
    for tag_zd, gqs, sqs, note_zd in [
        ("grant-starts", [q_st1], [q_st1], "grant-level starts max=1"),
        ("extra-starts", [q_st5], [{**q_st1, "window": "seconds:1800"}], "extra_sess_qs narrowed starts max=1"),
        ("grant-starts-plus-dur", [q_st1, q_dur], [q_st1, q_dur], "grant-level starts+duration"),
    ]:
        sfx = _mk_session_fx(f"zd-{tag_zd}", gqs, sqs)
        halt_args = {"config_sha256": rm._h32("cfg-agreed"), "op": "halt", "session_slot": "slot1"}
        add(
            f"d26m-s7-bs-zd-halt-{tag_zd}",
            ["SL-GRNT-013"], "session_lifecycle",
            {
                "executor_cfg": sfx["executor_cfg"],
                "journal": {"journal_id": _h32(f"d26m-zd-j-{tag_zd}")},
                "steps": [
                    {"bundle": sfx["bundle"], "chain": sfx["chain"], "expect_bearer_token": True, "kind": "session_open", "label": "open", "session_open": sfx["so_env"], "want_verdict": "ADMIT"},
                    {"action": "agent/session", "arguments": halt_args, "chain": sfx["chain"], "contract_env": sfx["contract"], "disclosed_clauses": sfx["disclosed_clauses"], "grant_env": sfx["grant"], "kind": "bearer_session", "label": "halt-1", "slot_binding": "station:id/station-a:slot1", "target": "station:id/station-a:slot1", "token": "__FROM_OPEN__", "want_verdict": "ADMIT"},
                    {"action": "agent/session", "arguments": halt_args, "chain": sfx["chain"], "contract_env": sfx["contract"], "disclosed_clauses": sfx["disclosed_clauses"], "grant_env": sfx["grant"], "kind": "bearer_session", "label": "halt-2-cap", "slot_binding": "station:id/station-a:slot1", "target": "station:id/station-a:slot1", "token": "__FROM_OPEN__", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
                ],
            },
            "ADMIT", None,
            f"D26-FIX-16 (F-04/H-S5-02): Bearer session zero-debit agent/session op=halt with {note_zd} MUST admit once then refuse QUOTA_EXCEEDED.",
            module="bearer-sessions",
        )

    # Zero-debit halt settlement(outcome="refused") decrements zero_debit_halt_counts in append() (L1920..1931!)
    for tag_sr, gqs_sr, rlines_sr in [
        ("starts", [q_st1], [q_st1]),
        ("starts-and-duration", [q_st1, q_dur], [q_st1, q_dur]),
    ]:
        sfx_sr = _mk_session_fx(f"sr-{tag_sr}", gqs_sr, [])
        fx_sr = sfx_sr["fx"]
        inv_sr = sl.sign_envelope({
            **fx_sr["invocation"]["payload"],
            "arguments": {"config_sha256": rm._h32("cfg-agreed"), "op": "halt", "session_slot": "slot1"},
            "nonce": _h32(f"d26m-sr-n-{tag_sr}"),
            "proof_path": [{"grant_id": sfx_sr["gid"], "issuance_txid": sfx_sr["itx"]}],
        }, [fx_sr["_keys"]["agent_req"]["sk"]])
        now_sr = int(fx_sr["chain"]["now"])
        prev_inv_id = _h32(f"d26m-sr-prev-inv-{tag_sr}")
        j_sr = {
            "chain_scope": ["main", GENESIS_MAIN],
            "initial_entries": [
                {
                    "body": {
                        "action": "agent/session", "expires_at": now_sr + 60, "grant_id": sfx_sr["gid"],
                        "invocation_id": prev_inv_id, "nonce": _h32(f"d26m-sr-pn-{tag_sr}"), "op": "halt",
                        "recorded_at": now_sr - 5,
                        "reservations": [
                            {"account": "own", "amount": "0", "bucket_id": "term", "grant_id": sfx_sr["gid"], "quota_kind": qx["kind"], "resource": qx["resource"], "unit": qx["unit"], "window": "term"}
                            for qx in rlines_sr
                        ],
                    },
                    "kind": "reservation",
                },
                {
                    "body": {
                        "grant_id": sfx_sr["gid"], "invocation_id": prev_inv_id, "outcome": "refused",
                        "receipt_sha256": _h32(f"d26m-sr-rcpt-{tag_sr}"), "recorded_at": now_sr - 4,
                        "settlements": [
                            {"account": "own", "bucket_id": "term", "grant_id": sfx_sr["gid"], "quota_kind": qx["kind"], "released": "0", "resource": qx["resource"], "settled": "0", "unit": qx["unit"], "window": "term"}
                            for qx in rlines_sr
                        ],
                    },
                    "kind": "settlement",
                },
            ],
            "journal_id": _h32(f"d26m-sr-j-{tag_sr}"),
        }
        add(
            f"d26m-s7-zd-halt-refused-settlement-releases-{tag_sr}-admit",
            ["SL-GRNT-009"], "invocation",
            {"actual_message_meta": fx_sr["actual_message_meta"], "bundle": sfx_sr["bundle"], "chain": fx_sr["chain"], "executor_cfg": fx_sr["executor_cfg"], "invocation": inv_sr, "journal": j_sr},
            "ADMIT", None,
            f"D26-FIX-16 (H-S5-02): Settlement(outcome=refused) on zero-debit halt ({tag_sr}) MUST decrement zero_debit_halt_counts so retry ADMITs.",
        )

    # _sess_hard (L22384..22412): Depth-2 bearer session with required_act notary!
    dfx_n = rm._delegation_fx()
    k_not_n = _kp("d26m-bs-not-key")
    k_not_o = _kp("d26m-bs-not-own")
    not_reg = {"txid": _h32("d26m-bs-not-reg"), "vout": 0}
    not_opol = {"kind": "key", "pk": k_not_o["comp"]}
    not_pin = {"name": "id/notary-bs", "owner_policy": not_opol, "registration": not_reg}
    dfx_n["chain"]["names"]["id/notary-bs"] = sv.make_name_history(
        "id/notary-bs", not_reg, not_opol, {"link": {"notary": k_not_n["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True
    )
    # Rebuild root grant with notary_mode="required_act" + notaries=[not_pin], and re-sign child grant + notary_act
    rg_np = copy.deepcopy(dfx_n["bundle"]["grants"][0]["payload"])
    rg_np["delegate"]["notaries"] = [not_pin]
    rg_np["delegate"]["groups"][0]["template"]["notary_mode"] = "required_act"
    rg_np["delegate"]["groups"][0]["template"]["notary_name"] = "id/notary-bs"
    rg_n = sl.sign_envelope(rg_np, [dfx_n["_keys"]["alice_gr"]["sk"]])
    rg_nid = sl.object_id(rg_np)
    ritx_n = dfx_n["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    dfx_n["chain"]["txs"][ritx_n]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(rg_n), "grant_id": rg_nid, "type": "seallink-issuance/1"}).hex()).hex()
    dfx_n["chain"]["txs"][ritx_n].pop("opreturns", None)
    cg_np = copy.deepcopy(dfx_n["bundle"]["grants"][1]["payload"])
    cg_np["parent"]["grant_id"] = rg_nid
    cg_n = sl.sign_envelope(cg_np, [rm._kp("del-key")["sk"]])
    cg_nid = sl.object_id(cg_np)
    citx_n = dfx_n["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    dfx_n["chain"]["txs"][citx_n]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(cg_n), "grant_id": cg_nid, "type": "seallink-issuance/1"}).hex()).hex()
    dfx_n["chain"]["txs"][citx_n].pop("opreturns", None)
    # Build valid notary_act + 0x04 anchor tx
    now_bn = int(dfx_n["chain"]["now"])
    na_bn_p = {
        "act_kind": "child-within-parent", "attested_at": now_bn - 5,
        "details": {"child_grant_id": cg_nid, "kind": "child-within-parent", "ordinal": 1, "parent_grant_id": rg_nid},
        "genesis": GENESIS_MAIN, "lifecycle": "eternal", "network": "main",
        "notary": {**not_pin, "role_policy": {"m": 1, "pks": [k_not_n["xonly"]]}},
        "target_sha256": sl.sha256(sl.jcs_encode({"child_grant_id": cg_nid, "ordinal": 1, "parent_grant_id": rg_nid})).hex(),
        "tip_hash": dfx_n["chain"]["tip_hash"], "tip_height": dfx_n["chain"]["tip_height"],
        "type": "seallink-notary/1",
    }
    na_bn = sl.sign_envelope(na_bn_p, [k_not_n["sk"]])
    na_anc_tx = _h32("d26m-bs-not-anc")
    dfx_n["chain"]["txs"][na_anc_tx] = {"confirmed_height": 749995, "opreturn_hex": sl.encode_opreturn(0x04, sl.content_addr(na_bn)).hex(), "outputs": {}}
    # Seed open session in journal for cg_nid
    tok_bn = "ab" * 32
    tok_bn_sha = sl.sha256(tok_bn.encode("utf-8")).hex()
    sid_bn = _h32("d26m-bs-not-sid")
    j_bn = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [{
            "body": {
                "expires_at": now_bn + 300, "grant_id": cg_nid, "nonce": _h32("d26m-bs-not-sn"),
                "op": "open", "proof_path": [{"grant_id": rg_nid, "issuance_txid": ritx_n}, {"grant_id": cg_nid, "issuance_txid": citx_n}],
                "recorded_at": now_bn - 10, "request_id": sid_bn, "root_recent_height": 749990,
                "session_id": sid_bn, "slot_binding": "slot:notary", "token_sha256": tok_bn_sha,
            },
            "kind": "session-state",
        }],
        "journal_id": _h32("d26m-bs-not-j"),
    }
    bs_not_base = {
        "action": "mail/read", "arguments": {"folder": "Inbox"}, "chain": dfx_n["chain"],
        "executor_cfg": dfx_n["executor_cfg"], "grant_env": cg_n, "journal": j_bn,
        "manifests": dfx_n["bundle"]["manifests"], "parent_grant_env": rg_n,
        "slot_binding": "slot:notary", "target": "mailbox:id/alice:work", "token": tok_bn,
    }
    # 1) Missing notary_act -> NOTARY_REQUIRED (L22384!)
    add("d26m-s7-bs-req-notary-missing-refuse", ["SL-GRNT-013"], "bearer_session", copy.deepcopy(bs_not_base), "REFUSE", "NOTARY_REQUIRED", "D26-FIX-16 (H-XM-03): Depth-2 bearer session with required_act missing notary_act MUST refuse NOTARY_REQUIRED.", module="bearer-sessions")
    # 2) Bad notary signature -> NOTARY_REQUIRED (L22412!)
    na_bn_bsig = copy.deepcopy(na_bn)
    s0n = na_bn_bsig["signatures"]["sigs"][0]["sig"]
    na_bn_bsig["signatures"]["sigs"][0]["sig"] = _flip_hex64(s0n[:64]) + s0n[64:]
    add("d26m-s7-bs-req-notary-badsig-refuse", ["SL-GRNT-013"], "bearer_session", {**copy.deepcopy(bs_not_base), "notary_act": na_bn_bsig, "notary_anchor_txid": na_anc_tx}, "REFUSE", "NOTARY_REQUIRED", "D26-FIX-16 (H-XM-03): Depth-2 bearer session with invalid notary_act signature MUST refuse NOTARY_REQUIRED.", module="bearer-sessions")
    # 3) Shallow notary anchor (CHAIN_DEPTH_INSUFFICIENT propagates, L22401!)
    ch_bn_sh = copy.deepcopy(dfx_n["chain"])
    ch_bn_sh["txs"][na_anc_tx]["confirmed_height"] = ch_bn_sh["tip_height"]
    add("d26m-s7-bs-req-notary-shallow-propagates-refuse", ["SL-GRNT-013", "SL-LDGR-015"], "bearer_session", {**copy.deepcopy(bs_not_base), "chain": ch_bn_sh, "notary_act": na_bn, "notary_anchor_txid": na_anc_tx, "operator_min_depth": 3}, "REFUSE", "CHAIN_DEPTH_INSUFFICIENT", "D26-FIX-16 (H-XM-03): Depth-2 bearer session notary CHAIN_DEPTH_INSUFFICIENT MUST propagate.", module="bearer-sessions")


def _add_sec8_closures_wire_custody_t2_origin_pocs(add: Callable[..., None]) -> None:
    """Section 8: record_closure, Step 8/9b wire checks, _has_custody_break_after, Tier-2 SPV, Origin Automaton depth/F-15/caps, & H-S5-06/H-S5-09/H-XM-13 PoCs."""
    import build_draft11_suite as bd11
    import build_draft13_suite as bd13

    # =========================================================================
    # 8a. record_closure monotonic cutoff/retired_before_height ordering (L2207-2218, 6 surv)
    # =========================================================================
    ls_lid = _h32("d26m-rc-lid")
    role_reg = {"txid": _h32("d26m-rc-reg"), "vout": 0}
    role_psha = _h32("d26m-rc-psha")
    add(
        "d26m-s8-record-closure-logseal-and-role-monotonic",
        ["SL-GRNT-008"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d26m-rc-j")},
            "steps": [
                {"cause": "SEAL_SPENT", "expect_entries_delta": 1, "kind": "record_closure", "label": "ls-init-500", "observed_at": 1795220000, "observed_height": 750000, "subject": {"cutoff_height": 749500, "log_id": ls_lid, "name": "id/rc-ls", "registration": role_reg, "subject_kind": "log_seal"}},
                {"cause": "SEAL_SPENT", "expect_entries_delta": 0, "kind": "record_closure", "label": "ls-eq-500-noop", "observed_at": 1795220001, "observed_height": 750000, "subject": {"cutoff_height": 749500, "log_id": ls_lid, "name": "id/rc-ls", "registration": role_reg, "subject_kind": "log_seal"}},
                {"cause": "SEAL_SPENT", "expect_entries_delta": 1, "kind": "record_closure", "label": "ls-tight-400-write", "observed_at": 1795220002, "observed_height": 750000, "subject": {"cutoff_height": 749400, "log_id": ls_lid, "name": "id/rc-ls", "registration": role_reg, "subject_kind": "log_seal"}},
                {"cause": "SEAL_SPENT", "expect_entries_delta": 0, "kind": "record_closure", "label": "ls-wider-450-noop", "observed_at": 1795220003, "observed_height": 750000, "subject": {"cutoff_height": 749450, "log_id": ls_lid, "name": "id/rc-ls", "registration": role_reg, "subject_kind": "log_seal"}},
                {"cause": "NAME_ROLE_CHANGED", "expect_entries_delta": 1, "kind": "record_closure", "label": "rc-init-500", "observed_at": 1795220004, "observed_height": 750000, "subject": {"name": "id/rc-test", "policy_sha256": role_psha, "registration": role_reg, "retired_before_height": 749500, "role": "grant", "subject_kind": "role"}},
                {"cause": "NAME_ROLE_CHANGED", "expect_entries_delta": 0, "kind": "record_closure", "label": "rc-eq-500-noop", "observed_at": 1795220005, "observed_height": 750000, "subject": {"name": "id/rc-test", "policy_sha256": role_psha, "registration": role_reg, "retired_before_height": 749500, "role": "grant", "subject_kind": "role"}},
                {"cause": "NAME_ROLE_CHANGED", "expect_entries_delta": 1, "kind": "record_closure", "label": "rc-higher-600-write", "observed_at": 1795220006, "observed_height": 750000, "subject": {"name": "id/rc-test", "policy_sha256": role_psha, "registration": role_reg, "retired_before_height": 749600, "role": "grant", "subject_kind": "role"}},
                {"cause": "NAME_ROLE_CHANGED", "expect_entries_delta": 0, "kind": "record_closure", "label": "rc-lower-550-noop", "observed_at": 1795220007, "observed_height": 750000, "subject": {"name": "id/rc-test", "policy_sha256": role_psha, "registration": role_reg, "retired_before_height": 749550, "role": "grant", "subject_kind": "role"}},
            ],
        },
        "ADMIT", None,
        "D26-FIX-06/15: record_closure MUST tighten log_seal cutoff_height strictly downward and NAME_ROLE_CHANGED retired_before_height strictly upward.",
    )

    # =========================================================================
    # 8b. Step 8 / 9b.1 / 9b.5 wire semantics (20 touched targets: L2922-2937, L3009, L3087-3140)
    # =========================================================================
    # ClauseObject Step 9b.1 (not_before_height == not_after_height -> WIRE_INTEGER, L3009!)
    cl_nb_eq = {"machine_terms": {"capabilities": [{"action": "mail/read", "target": "mailbox:id/alice:work"}], "not_after_height": 750000, "not_before_height": 750000}, "text": "eq window"}
    add("d26m-s8-clause-window-eq-refuse", ["SL-WIRE-001", "SL-CONT-001"], "raw_wire", {"allow_untyped": True, "raw_bytes_utf8": sl.jcs_encode(cl_nb_eq).decode("utf-8")}, "REFUSE", "WIRE_INTEGER", "D26-FIX-02: ClauseObject machine_terms with not_before_height == not_after_height MUST refuse WIRE_INTEGER.")
    # ClauseObject Step 9b.5: invalid where predicate (L3127), disallowed where arg (L3131), duplicate quota 4-tuple (L3140)
    cl_bad_pred = {"machine_terms": {"capabilities": [{"action": "mail/read", "target": "mailbox:id/alice:work", "where": {"folder": {"range": ["20", "10"]}}}]}, "text": "bad pred"}
    add("d26m-s8-clause-bad-where-pred-refuse", ["SL-WIRE-001"], "raw_wire", {"allow_untyped": True, "raw_bytes_utf8": sl.jcs_encode(cl_bad_pred).decode("utf-8")}, "REFUSE", "WIRE_CONSTRAINT", "D26-FIX-02: ClauseObject capability with invalid where predicate MUST refuse WIRE_CONSTRAINT.")
    cl_bad_arg = {"machine_terms": {"capabilities": [{"action": "mail/read", "target": "mailbox:id/alice:work", "where": {"bogus_arg": {"eq": "x"}}}]}, "text": "bad arg"}
    add("d26m-s8-clause-disallowed-where-arg-refuse", ["SL-WIRE-001"], "raw_wire", {"allow_untyped": True, "raw_bytes_utf8": sl.jcs_encode(cl_bad_arg).decode("utf-8")}, "REFUSE", "WIRE_CONSTRAINT", "D26-FIX-02: ClauseObject capability with disallowed where arg MUST refuse WIRE_CONSTRAINT.")
    q_dup_cl = {"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "reads", "window": "term"}
    cl_dup_q = {"machine_terms": {"capabilities": [{"action": "mail/read", "quotas": [q_dup_cl, copy.deepcopy(q_dup_cl)], "target": "mailbox:id/alice:work"}]}, "text": "dup q"}
    add("d26m-s8-clause-dup-quota-4tuple-refuse", ["SL-WIRE-001"], "raw_wire", {"allow_untyped": True, "raw_bytes_utf8": sl.jcs_encode(cl_dup_q).decode("utf-8")}, "REFUSE", "WIRE_CONSTRAINT", "D26-FIX-02: ClauseObject capability with duplicate quota 4-tuple MUST refuse WIRE_CONSTRAINT.")

    # seallink-grant/1 delegate range exact uint32 ceiling 0x100000000 (ADMIT, L3087/L3090) vs 0x100000001 (WIRE_CONSTRAINT, L3090-3091)
    dfx_w8 = rm._delegation_fx()
    rg_w8_base = copy.deepcopy(dfx_w8["bundle"]["grants"][0]["payload"])
    for tag_r8, first_v, stop_v, cnt_v, want_v, want_c in [
        ("first-exact-2p32-admit", 0xFFFFFFFF, 0, 1, "ADMIT", None),
        ("stop-exact-2p32-admit", 0, 0xFFFFFFFF, 1, "ADMIT", None),
        ("stop-over-2p32-refuse", 0, 0xFFFFFFFF, 2, "REFUSE", "WIRE_CONSTRAINT"),
    ]:
        gp_r8 = copy.deepcopy(rg_w8_base)
        gp_r8["delegate"]["notaries"] = [{"name": "id/d26m-r8-not", "owner_policy": {"kind": "key", "pk": dfx_w8["_keys"]["alice_seal"]["comp"]}, "registration": {"txid": _h32("d26m-r8-nreg"), "vout": 0}}]
        gp_r8["delegate"]["groups"][0]["template"]["notary_mode"] = "optional_stop"
        gp_r8["delegate"]["groups"][0]["template"]["notary_name"] = "id/d26m-r8-not"
        r0 = gp_r8["delegate"]["groups"][0]["ranges"][0]
        r0["first"] = first_v
        r0["count"] = cnt_v
        r0["stop_txid"] = _h32(f"d26m-r8-st-{tag_r8}")
        r0["stop_first"] = stop_v
        r0["stop_script_policy"] = {"kind": "key", "pk": dfx_w8["_keys"]["alice_seal"]["comp"]}
        g_r8 = sl.sign_envelope(gp_r8, [dfx_w8["_keys"]["alice_gr"]["sk"]])
        add(
            f"d26m-s8-grant-range-{tag_r8}",
            ["SL-WIRE-001", "SL-GRNT-005"], "raw_wire",
            {"expected_type": "seallink-grant/1", "raw_bytes_utf8": sl.jcs_encode(g_r8).decode("utf-8")},
            want_v, want_c,
            f"D26-FIX-14: Delegate range first={first_v} stop_first={stop_v} count={cnt_v} -> {want_v}/{want_c}.",
        )

    # seallink-ticket/1 Step 8 defense-in-depth (L2922-2923, L2936-2937): log_tracked release/notary with predecessor_terminal_denials_root missing checkpoint or checkpoint_txid!
    eco_tk = bd11._build_log_ecosystem("d26m-tk8", role="notary", with_4_checkpoints=False)
    k_tk_r = _kp("d26m-tk8-rel")
    k_tk_o = _kp("d26m-tk8-own")
    art_tk8 = {"digest": _h32("d26m-tk8-art"), "scheme": "sha256"}
    tid_tk8 = sl.artifact_target_id(art_tk8)
    na_lt8 = sl.sign_envelope({
        "act_kind": "artifact-notarization", "attested_at": 1795220000,
        "details": {"artifact_identity": art_tk8, "claims": [{"claim_id": "seallink/malware-free", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": eco_tk["log_id"], "network": "main",
        "notary": {"name": "id/d26m-tk8-n", "owner_policy": {"kind": "key", "pk": k_tk_o["comp"]}, "registration": {"txid": _h32("d26m-tk8-nr"), "vout": 0}, "role_policy": {"m": 1, "pks": [eco_tk["iss_role"]["xonly"]]}},
        "target_sha256": tid_tk8, "tip_hash": eco_tk["chain_at_cp1"]["tip_hash"], "tip_height": eco_tk["chain_at_cp1"]["tip_height"],
        "type": "seallink-notary/1",
    }, [eco_tk["iss_role"]["sk"]])
    rel_lt8 = sl.sign_envelope({
        "artifact_identity": art_tk8, "genesis": GENESIS_MAIN, "issued_at": 1795220000,
        "issuer": {"name": "id/d26m-tk8-r", "owner_policy": {"kind": "key", "pk": k_tk_o["comp"]}, "registration": {"txid": _h32("d26m-tk8-rr"), "vout": 0}, "role_policy": {"m": 1, "pks": [k_tk_r["xonly"]]}},
        "lifecycle": "log_tracked", "log_id": _h32("d26m-tk8-rlid"), "network": "main", "package": "pkg/d26m",
        "target_sha256": tid_tk8, "type": "seallink-release/1", "version": "1.0.0",
    }, [k_tk_r["sk"]])
    rel_et8 = sl.sign_envelope({
        "artifact": art_tk8, "genesis": GENESIS_MAIN, "issued_at": 1770000000, "issuer": eco_tk["iss_role_pin"],
        "lifecycle": "eternal", "network": "main", "not_before_height": 749000, "product": "demo", "version": "1.0.0",
        "type": "seallink-release/1",
    }, [eco_tk["iss_role"]["sk"]])
    na_et8 = sl.sign_envelope({
        "act_kind": "artifact-notarization", "details": {"target_sha256": tid_tk8, "verdict": "pass"},
        "genesis": GENESIS_MAIN, "issued_at": 1770000000, "issuer": eco_tk["iss_role_pin"],
        "lifecycle": "eternal", "network": "main", "not_before_height": 749000, "type": "seallink-notary-act/1",
    }, [eco_tk["iss_role"]["sk"]])
    for tag_tk8, tkt_obj, note_tk8 in [
        ("rel-ptdr-no-cp", {"artifact_identity": art_tk8, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"notary_act": na_lt8}], "release": rel_lt8, "release_checkpoint_txid": eco_tk["cp1_tx"], "release_predecessor_terminal_denials_root": _h32("d26m-ptdr1"), "target_sha256": tid_tk8, "type": "seallink-ticket/1"}, "release_predecessor_terminal_denials_root missing release_checkpoint"),
        ("rel-ptdr-no-tx", {"artifact_identity": art_tk8, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"notary_act": na_lt8}], "release": rel_lt8, "release_checkpoint": eco_tk["cp1_env"], "release_predecessor_terminal_denials_root": _h32("d26m-ptdr2"), "target_sha256": tid_tk8, "type": "seallink-ticket/1"}, "release_predecessor_terminal_denials_root missing release_checkpoint_txid"),
        ("rel-ptdr-eternal", {"artifact_identity": art_tk8, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"notary_act": na_lt8}], "release": rel_et8, "release_checkpoint": eco_tk["cp1_env"], "release_checkpoint_txid": eco_tk["cp1_tx"], "release_predecessor_terminal_denials_root": _h32("d26m-ptdr5"), "target_sha256": tid_tk8, "type": "seallink-ticket/1"}, "release_predecessor_terminal_denials_root on eternal release"),
        ("not-ptdr-no-cp", {"artifact_identity": art_tk8, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"checkpoint_txid": eco_tk["cp1_tx"], "notary_act": na_lt8, "predecessor_terminal_denials_root": _h32("d26m-ptdr3")}], "target_sha256": tid_tk8, "type": "seallink-ticket/1"}, "notary predecessor_terminal_denials_root missing checkpoint"),
        ("not-ptdr-no-tx", {"artifact_identity": art_tk8, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"checkpoint": eco_tk["cp1_env"], "notary_act": na_lt8, "predecessor_terminal_denials_root": _h32("d26m-ptdr4")}], "target_sha256": tid_tk8, "type": "seallink-ticket/1"}, "notary predecessor_terminal_denials_root missing checkpoint_txid"),
        ("not-ptdr-eternal", {"artifact_identity": art_tk8, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"checkpoint": eco_tk["cp1_env"], "checkpoint_txid": eco_tk["cp1_tx"], "notary_act": na_et8, "predecessor_terminal_denials_root": _h32("d26m-ptdr6")}], "target_sha256": tid_tk8, "type": "seallink-ticket/1"}, "notary predecessor_terminal_denials_root on eternal notary_act"),
    ]:
        add(
            f"d26m-s8-ticket-{tag_tk8}-refuse",
            ["SL-WIRE-001", "SL-ARTF-003"], "raw_wire",
            {"expected_type": "seallink-ticket/1", "raw_bytes_utf8": sl.jcs_encode(tkt_obj).decode("utf-8")},
            "REFUSE", "WIRE_MEMBER",
            f"D26-FIX-07 (F-16): Ticket with {note_tk8} MUST refuse WIRE_MEMBER.",
            module="artifact-notarization",
        )

    # =========================================================================
    # 8c. _has_custody_break_after (L4986-5006, 7 surv) via log_checkpoint
    # =========================================================================
    eco_cb = bd11._build_log_ecosystem("d26m-hcba", role="notary", with_4_checkpoints=True)
    cp1_cb = eco_cb["cp1_env"]
    cp1_cb_tx = eco_cb["cp1_tx"]
    cp2_cb = eco_cb["cp2_env"]
    cp2_cb_tx = eco_cb["cp2_tx"]
    cb_name = cp1_cb["payload"]["issuer"]["name"]
    cb_reg = cp1_cb["payload"]["issuer"]["registration"]
    cb_opol = cp1_cb["payload"]["issuer"]["owner_policy"]
    lrh_cb = int(eco_cb["chain_at_cp2"]["txs"][cp1_cb_tx]["confirmed_height"])
    h_cp_cb = int(eco_cb["chain_at_cp2"]["txs"][cp2_cb_tx]["confirmed_height"])
    k_cb_alt = _kp("d26m-hcba-alt")
    pol_cb_alt = {"kind": "key", "pk": k_cb_alt["comp"]}
    val_cb = {"link": {"notary": eco_cb["iss_role"]["xonly"]}}

    def _cb_case(cid: str, extra_upds: list[dict[str, Any]], want_v: str, want_c: str | None, note_cb: str, *, use_cp1: bool = False, init_pol: dict[str, Any] | None = None) -> None:
        ch_x = copy.deepcopy(eco_cb["chain_at_cp1"] if use_cp1 else eco_cb["chain_at_cp2"])
        ch_x["names"][cb_name] = sv.make_name_history(
            cb_name, cb_reg, init_pol or cb_opol, val_cb,
            first_height=749000, update_height=749100, firstupdate_self_funded=True,
            extra_updates=extra_upds,
        )
        rm.normalize_chain_fixture(ch_x)
        if cid.endswith("unavail-refuse"):
            ch_x["names"][cb_name]["updates"][-2].pop("prev_input", None)
        add(
            cid, ["SL-CONT-012"], "log_checkpoint",
            {"chain": ch_x, "checkpoint": cp1_cb if use_cp1 else cp2_cb, "checkpoint_txid": cp1_cb_tx if use_cp1 else cp2_cb_tx, "is_head": True, "require_custody_chain": False},
            want_v, want_c, f"D26-FIX-05 (D26-FORK-8(2)): {note_cb}", normalize_chain=False,
        )

    # 1) up_to_height == after_height (seq==1: h_cp == log_root_height) with earlier custody break -> ADMIT (kills L4972/L4973!)
    _cb_case(
        "d26m-s8-hcba-hcp-eq-lrh-admit",
        [
            {"confirmed_height": lrh_cb - 2, "owner_policy": cb_opol, "sighash_bytes": [2], "txid": _h32("d26m-hcba-s1-brk"), "value": val_cb},
            {"confirmed_height": lrh_cb, "owner_policy": cb_opol, "txid": _h32("d26m-hcba-s1-ok"), "value": val_cb},
        ],
        "ADMIT", None,
        "seq==1 checkpoint (h_cp == log_root_height) skips post-root custody break scan even with pre-root break.",
        use_cp1=True, init_pol=pol_cb_alt,
    )
    # 1b) Custody break AT exact uh == log_root_height (not strictly > after_height) followed by valid self-renewal -> ADMIT (kills L4992 > -> >=!)
    _cb_case(
        "d26m-s8-hcba-break-at-lrh-admit",
        [
            {"confirmed_height": lrh_cb, "owner_policy": cb_opol, "sighash_bytes": [2], "txid": _h32("d26m-hcba-lrh"), "value": val_cb},
            {"confirmed_height": lrh_cb + 1, "owner_policy": cb_opol, "txid": _h32("d26m-hcba-lrh-ok"), "value": val_cb},
        ],
        "ADMIT", None,
        "Custody break at exact uh == log_root_height followed by valid update (not > log_root_height) with require_custody_chain=False MUST ADMIT.",
        init_pol=pol_cb_alt,
    )
    # 2) Intermediate custody break at exact uh == h_cp_cb followed by valid self-renewal at same h_cp_cb -> bypasses resolve_name(require_writer) and hits _has_custody_break_after at uh == up_to_height -> NAME_WRITER_UNVERIFIED (kills L4987 > -> >= & L4992!)
    _cb_case(
        "d26m-s8-hcba-break-at-hcp-refuse",
        [
            {"confirmed_height": h_cp_cb, "owner_policy": cb_opol, "sighash_bytes": [2], "txid": _h32("d26m-hcba-at"), "value": val_cb},
            {"confirmed_height": h_cp_cb, "owner_policy": cb_opol, "txid": _h32("d26m-hcba-at-ok"), "value": val_cb},
        ],
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "Intermediate custody break at exact uh == h_cp (> log_root_height) followed by valid update MUST refuse NAME_WRITER_UNVERIFIED.",
        init_pol=pol_cb_alt,
    )
    # 3) Custody break at uh == h_cp_cb + 1 (> up_to_height) -> ADMIT
    _cb_case("d26m-s8-hcba-break-after-hcp-admit", [{"confirmed_height": h_cp_cb + 1, "owner_policy": pol_cb_alt, "sighash_bytes": [2], "txid": _h32("d26m-hcba-gt"), "value": val_cb}], "ADMIT", None, "Custody break strictly after h_cp (uh > h_cp) MUST NOT retroactively invalidate earlier checkpoint.")
    # 4) Intermediate unavailable authorship (stripped prev_input on [-2]) followed by valid update at h_cp_cb -> hits _has_custody_break_after -> NAME_HISTORY_UNAVAILABLE (kills L4991 x2!)
    _cb_case(
        "d26m-s8-hcba-unavail-refuse",
        [
            {"confirmed_height": h_cp_cb - 1, "owner_policy": cb_opol, "txid": _h32("d26m-hcba-unav"), "value": val_cb},
            {"confirmed_height": h_cp_cb, "owner_policy": cb_opol, "txid": _h32("d26m-hcba-unav-ok"), "value": val_cb},
        ],
        "REFUSE", "NAME_HISTORY_UNAVAILABLE",
        "Intermediate unavailable name update authorship between log_root_height and h_cp followed by valid update MUST refuse NAME_HISTORY_UNAVAILABLE.",
    )

    # =========================================================================
    # 8d. Tier-2 SPV _compile_t2_owner_spk_or_unk (L16926..17382, 9 surv) + _validate_at_height_snap (L17526)
    # =========================================================================
    k_t2a, k_t2b = _kp("d26m-t2-a"), _kp("d26m-t2-b")
    pol_t2_p2wpkh = {"kind": "key", "pk": k_t2a["comp"]}
    pol_t2_p2wsh = {"kind": "multisig", "m": 2, "pks": sorted([k_t2a["comp"], k_t2b["comp"]])}
    spk_p2wpkh_hex = _spk_hex(pol_t2_p2wpkh)
    spk_p2wsh_hex = _spk_hex(pol_t2_p2wsh)
    hdr0_t2 = bd13._mine_regtest_hdr(1, b"\x00" * 32, bytes.fromhex(GENESIS_REGTEST)[::-1], 1795219900)
    h0_le = sl.sha256(sl.sha256(hdr0_t2))
    # Build P2WPKH -> P2WSH valid rotation (sighash 0x01) AND P2WSH -> P2WPKH custody-break rotation (sighash 0x02)!
    pr_t2_1, hdr1_t2 = bd11._build_synthetic_spv_proof(
        "d26m-t2-u1", pol_t2_p2wpkh, [k_t2a["sk"]], "id/d26m-t2-rot", "{}",
        block_height=1, op_kind="NAME_UPDATE", new_owner_pol=pol_t2_p2wsh,
        prev_block_hash_le=h0_le, block_time=1795220000, sighash_byte=0x01,
    )
    h1_le = sl.sha256(sl.sha256(hdr1_t2))
    pr_t2_2, hdr2_t2 = bd11._build_synthetic_spv_proof(
        "d26m-t2-u2", pol_t2_p2wsh, [k_t2a["sk"], k_t2b["sk"]], "id/d26m-t2-rot", "{}",
        block_height=2, op_kind="NAME_UPDATE", new_owner_pol=pol_t2_p2wpkh,
        prev_raw_override=bytes.fromhex(pr_t2_1["tx_hex"]), prev_vout=0,
        prev_block_hash_le=h1_le, block_time=1795220060, sighash_byte=0x02,
    )
    # Build trusted_checkpoint at height 1 (== headers[0]["height"] -> kills L17209 >= -> > & or->and!)
    t2_u1_txid = sl.parse_raw_tx(bytes.fromhex(pr_t2_1["tx_hex"]))["txid"]
    ah_snap_0 = {"at_height": 0, "custody_broken": False, "height": 0, "owner_policy": pol_t2_p2wpkh, "tip_value_validated": True, "writer_verified": True}
    exp_cur_t2 = {
        "at_height_snapshot": ah_snap_0, "custody_broken": False, "entries_seen": 1, "h_seg": 0,
        "height": 1, "last_block_hash": h1_le[::-1].hex(), "last_tx_index": 1, "name": "id/d26m-t2-rot",
        "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk_p2wsh_hex},
        "registration": {"txid": t2_u1_txid, "vout": 0},
        "registration_height": 0, "tip_value_validated": True, "txid": t2_u1_txid, "vout": 0, "writer_verified": True,
    }
    pg_t2_p2wsh_unk = {
        **bd13._mk_t2_page(
            "id/d26m-t2-rot", [pr_t2_2],
            headers=[{"header_hex": hdr1_t2.hex(), "height": 1}, {"header_hex": hdr2_t2.hex(), "height": 2}],
            cursor_height=1, cursor_txid=t2_u1_txid, cursor_vout=0,
            cursor_owner_policy={"kind": "unknown_unspent_spk", "spk_hex": spk_p2wsh_hex},
            has_more=False,
        ),
        "final_owner_policy": pol_t2_p2wpkh,
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d26m-s8-t2-p2wsh-unk-and-sighash02-break-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {
            "at_height": 0, "current_time": 1795220120,
            "expected_cursor": copy.deepcopy(exp_cur_t2),
            "expected_owner_policy": pol_t2_p2wpkh,
            "page": copy.deepcopy(pg_t2_p2wsh_unk),
            "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest",
            "require_custody_chain": True,
            "trusted_checkpoint": {"block_hash": h1_le[::-1].hex(), "epoch_start_time": 1795219900, "height": 1, "nbits_hex": "207fffff", "recent_11_times": [1795219900, 1795220000]},
        },
        "ADMIT", None,
        "D26-FIX-12: Tier-2 SPV page at historical at_height=0 with post-at_height P2WSH unknown_unspent_spk and sighash 0x02 break stops cleanly at h_seg.",
        module="artifact-notarization",
    )
    # Valid sighash 0x01 P2WSH -> P2WPKH rotation with unknown_unspent_spk -> ADMIT (kills L16926, L16927, L17209, L17299, L17382!)
    pr_t2_ok2, hdr2_ok = bd11._build_synthetic_spv_proof(
        "d26m-t2-u2ok", pol_t2_p2wsh, [k_t2a["sk"], k_t2b["sk"]], "id/d26m-t2-rot", "{}",
        block_height=2, op_kind="NAME_UPDATE", new_owner_pol=pol_t2_p2wpkh,
        prev_raw_override=bytes.fromhex(pr_t2_1["tx_hex"]), prev_vout=0,
        prev_block_hash_le=h1_le, block_time=1795220060, sighash_byte=0x01,
    )
    pg_t2_ok = {
        **bd13._mk_t2_page(
            "id/d26m-t2-rot", [pr_t2_ok2],
            headers=[{"header_hex": hdr1_t2.hex(), "height": 1}, {"header_hex": hdr2_ok.hex(), "height": 2}],
            cursor_height=1, cursor_txid=t2_u1_txid, cursor_vout=0,
            cursor_owner_policy={"kind": "unknown_unspent_spk", "spk_hex": spk_p2wsh_hex},
            has_more=False,
        ),
        "final_owner_policy": pol_t2_p2wpkh,
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d26m-s8-t2-p2wsh-to-p2wpkh-unk-valid-admit",
        ["SL-ARTF-005"], "tier2_name_history",
        {
            "at_height": 0, "current_time": 1795220120,
            "expected_cursor": copy.deepcopy(exp_cur_t2),
            "expected_owner_policy": pol_t2_p2wpkh,
            "page": pg_t2_ok,
            "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest",
            "require_custody_chain": True,
            "trusted_checkpoint": {"block_hash": h1_le[::-1].hex(), "epoch_start_time": 1795219900, "height": 1, "nbits_hex": "207fffff", "recent_11_times": [1795219900, 1795220000]},
        },
        "ADMIT", None,
        "D26-FIX-12: Tier-2 SPV page with valid P2WSH -> P2WPKH unknown_unspent_spk SIGHASH_ALL rotation at trusted_checkpoint MUST ADMIT.",
        module="artifact-notarization",
    )

    # =========================================================================
    # 8e. Origin Automaton: shallow 0x13 depth, F-15 autonomous custody spk mismatch, emancipation forbidden_p2wsh
    # =========================================================================
    # Shallow 0x13 rebind activation (tip_h == h_act + 1, operator_min_depth == 3 -> CHAIN_DEPTH_INSUFFICIENT, kills L9148/9176/9601!)
    rb_sh = bd11._build_autonomous_origin_rebind_fixture("d26m-rb-sh", h_offer=749500, h_13=749600, h_act=749744, tip_h=749745)
    add(
        "d26m-s8-origin-rebind-shallow-depth-refuse",
        ["SL-ORIG-017", "SL-LDGR-015"], "origin_status",
        {"chain": rb_sh["chain"], "operator_min_depth": 3, "origin_bundle": rb_sh["origin_bundle"], "trusted_origin_issuer_pins": rb_sh["trusted_origin_issuer_pins"]},
        "REFUSE", "CHAIN_DEPTH_INSUFFICIENT",
        "D26-FIX-10: Autonomous 0x13 rebind activation confirmed below operator_min_depth MUST refuse CHAIN_DEPTH_INSUFFICIENT.",
    )
    # F-15 autonomous active custody mismatch (unknown_unspent_spk != active binding owner_policy -> ORIGIN_BINDING_INVALID, kills L9624/L9665!)
    rb_f15 = bd11._build_autonomous_origin_rebind_fixture("d26m-rb-f15", h_offer=749500, h_13=749600, h_act=749744, tip_h=749800)
    k_rb_bad = _kp("d26m-rb-f15-bad")
    b2_n_f15 = rb_f15["chain"]["names"]["id/alice-v2"]
    prev_b2_u = b2_n_f15["updates"][-1]
    u_rb_bad = _name_upd("id/alice-v2", {"kind": "key", "pk": k_rb_bad["comp"]}, {}, txid=_h32("d26m-rb-f15-utx"), height=749790, prev_txid=prev_b2_u["txid"], prev_pol=prev_b2_u["owner_policy"])
    u_rb_bad["owner_policy"] = {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex({"kind": "key", "pk": k_rb_bad["comp"]})}
    b2_n_f15["updates"].append(u_rb_bad)
    add(
        "d26m-s8-origin-auto-f15-custody-spk-mismatch-refuse",
        ["SL-ORIG-002"], "origin_status",
        {"chain": rb_f15["chain"], "origin_bundle": rb_f15["origin_bundle"], "trusted_origin_issuer_pins": rb_f15["trusted_origin_issuer_pins"]},
        "REFUSE", "ORIGIN_BINDING_INVALID",
        "D26-FIX-09 (F-15): Autonomous active binding whose latest custody UTXO has mismatched unknown_unspent_spk MUST refuse ORIGIN_BINDING_INVALID.",
    )
    # Emancipated leo origin with forbidden_p2wsh (L6725!): drop the 2 post-emancipation updates so latest UTXO is still forbidden ward 2-of-3 P2WSH -> stays ADMIT_WARD (not ADMIT_AUTONOMOUS)!
    em_leo = mc6._mk_emancipated_leo_origin("d26m-em-forb")
    em_leo["chain"]["names"]["id/child-leo"]["updates"] = em_leo["chain"]["names"]["id/child-leo"]["updates"][:2]
    add(
        "d26m-s8-emancipation-handover-forbidden-p2wsh-refuse",
        ["SL-ORIG-004"], "origin_status",
        {"chain": em_leo["chain"], "origin_bundle": em_leo["origin_bundle"], "trusted_origin_issuer_pins": em_leo["trusted_origin_issuer_pins"]},
        "REFUSE", "GUARDIAN_TRANSFER_PENDING",
        "D26-FIX-09: Emancipated ward whose latest name UTXO still uses forbidden ward custody P2WSH MUST refuse GUARDIAN_TRANSFER_PENDING.",
    )

    # =========================================================================
    # 8f. Class I/II PoC Controls: H-S5-06 (F-31b), H-S5-09 (F-19 / L22734), & H-XM-13 (L18656)
    # =========================================================================
    # H-S5-06 (F-31b): Cross-action bytes quota, hierarchical prefix mailbox:id/alice, & same-action global seallink/count in extra_sess_qs (kills L23016!)
    fx_f31 = rm._base_invocation_fixture()
    gp_f31 = copy.deepcopy(fx_f31["bundle"]["grants"][0]["payload"])
    q_mail_r = {"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "reads", "window": "term"}
    q_glob_cnt = {"kind": "seallink/count", "max": "1", "resource": "global:reads", "unit": "reads", "window": "term"}
    q_pfx_r = {"kind": "seallink/count", "max": "1", "resource": "mailbox:id/alice", "unit": "reads", "window": "term"}
    q_xact_bytes = {"kind": "seallink/bytes", "max": "10", "resource": "global:bytes", "unit": "bytes", "window": "term"}
    gp_f31["capabilities"] = [
        {"action": "mail/read", "quotas": [q_mail_r, q_glob_cnt], "target": "mailbox:id/alice:work"},
        {"action": "mail/send", "quotas": [q_xact_bytes], "target": "mailbox:id/alice:work"},
    ]
    rm._reanchor_grant(fx_f31, gp_f31)
    g_f31 = fx_f31["bundle"]["grants"][0]
    gid_f31 = sl.object_id(gp_f31)
    itx_f31 = fx_f31["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    now_f31 = int(fx_f31["chain"]["now"])
    # Open session with narrowed global seallink/count (seconds:1800 max=1) -> lands in extra_sess_qs via clause (iii) L23014!
    tok_f31 = "cd" * 32
    sid_f31 = _h32("d26m-f31-sid")
    j_f31 = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [{
            "body": {
                "expires_at": now_f31 + 300, "grant_id": gid_f31, "nonce": _h32("d26m-f31-sn"),
                "op": "open", "proof_path": [{"grant_id": gid_f31, "issuance_txid": itx_f31}],
                "quotas": [{**q_glob_cnt, "window": "seconds:1800"}, q_pfx_r],
                "recorded_at": now_f31 - 10, "request_id": sid_f31, "root_recent_height": 749990,
                "session_id": sid_f31, "slot_binding": "slot:f31", "token_sha256": sl.sha256(tok_f31.encode()).hex(),
            },
            "kind": "session-state",
        }],
        "journal_id": _h32("d26m-f31-j"),
    }
    add(
        "d26m-s8-hs506-f31b-extra-sess-global-count-and-prefix",
        ["SL-GRNT-013"], "session_lifecycle",
        {
            "executor_cfg": fx_f31["executor_cfg"],
            "journal": j_f31,
            "manifests": fx_f31["bundle"]["manifests"],
            "steps": [
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "msg-1"}, "chain": fx_f31["chain"], "grant_env": g_f31, "kind": "bearer_session", "label": "use-1-ok", "slot_binding": "slot:f31", "target": "mailbox:id/alice:work", "token": tok_f31, "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "msg-2"}, "chain": fx_f31["chain"], "grant_env": g_f31, "kind": "bearer_session", "label": "use-2-cap", "slot_binding": "slot:f31", "target": "mailbox:id/alice:work", "token": tok_f31, "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D26-FIX-16 (H-S5-06 / F-31b): Same-action global seallink/count and hierarchical prefix mailbox:id/alice MUST be enforced in extra_sess_qs -> 2nd use QUOTA_EXCEEDED.",
        module="bearer-sessions",
    )

    # H-S5-09 (F-19 / L22734): verify_bearer_session with action="agent/session" on grant omitting contract_id -> SESSION_INVALID!
    fx_f19 = rm._base_invocation_fixture()
    gp_f19 = copy.deepcopy(fx_f19["bundle"]["grants"][0]["payload"])
    gp_f19["capabilities"] = [{"action": "agent/session", "quotas": [{"kind": "seallink/count", "max": "5", "resource": "station:id/mail-host-a:slot1", "unit": "starts", "window": "term"}], "target": "station:id/mail-host-a:slot1"}]
    rm._reanchor_grant(fx_f19, gp_f19)
    g_f19 = fx_f19["bundle"]["grants"][0]
    gid_f19 = sl.object_id(gp_f19)
    itx_f19 = fx_f19["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    now_f19 = int(fx_f19["chain"]["now"])
    tok_f19 = "ef" * 32
    sid_f19 = _h32("d26m-f19-sid")
    j_f19 = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [{
            "body": {
                "expires_at": now_f19 + 300, "grant_id": gid_f19, "nonce": _h32("d26m-f19-sn"),
                "op": "open", "proof_path": [{"grant_id": gid_f19, "issuance_txid": itx_f19}],
                "recorded_at": now_f19 - 10, "request_id": sid_f19, "root_recent_height": 749990,
                "session_id": sid_f19, "slot_binding": "station:id/mail-host-a:slot1", "token_sha256": sl.sha256(tok_f19.encode()).hex(),
            },
            "kind": "session-state",
        }],
        "journal_id": _h32("d26m-f19-j"),
    }
    add(
        "d26m-s8-hs509-f19-bs-agent-session-no-contract-refuse",
        ["SL-GRNT-013"], "bearer_session",
        {
            "action": "agent/session", "arguments": {"config_sha256": rm._h32("cfg-agreed"), "op": "start", "session_slot": "slot1"},
            "chain": fx_f19["chain"], "executor_cfg": fx_f19["executor_cfg"], "grant_env": g_f19,
            "journal": j_f19, "manifests": fx_f19["bundle"]["manifests"],
            "slot_binding": "station:id/mail-host-a:slot1", "target": "station:id/mail-host-a:slot1", "token": tok_f19,
        },
        "REFUSE", "GRANT_CONTRACT_REQUIRED",
        "D26-FIX-16 (H-S5-09 / F-19): verify_bearer_session for agent/session on a contractless grant MUST refuse GRANT_CONTRACT_REQUIRED.",
        module="bearer-sessions",
    )

    # H-XM-13 (L18656): verify_statement root-cancel with 0x0b-compromised old BIP-340 expected_policy falling back to rotated live link.grant -> ADMIT!
    fx_rc = rm._base_invocation_fixture()
    k_rc_new = _kp("d26m-hxm13-newgr")
    old_gr_pol = {"m": 1, "pks": [fx_rc["_keys"]["alice_gr"]["xonly"]]}
    rc_nh0 = sv.make_name_history("id/alice", fx_rc["_alice_reg"], fx_rc["_alice_owner_pol"], {"link": {"grant": fx_rc["_keys"]["alice_gr"]["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    rc_brk = {
        "compromised_policy": old_gr_pol, "genesis": GENESIS_MAIN, "h_c": 749000,
        "issuer": {"name": "id/alice", "registration": fx_rc["_alice_reg"]},
        "name_input": {"txid": rc_nh0["updates"][-1]["txid"], "vout": 0}, "role": "grant",
        "type": "seallink-credential-break/1",
    }
    ch_rc = copy.deepcopy(fx_rc["chain"])
    ch_rc["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_rc["_alice_reg"], fx_rc["_alice_owner_pol"], {"link": {"grant": fx_rc["_keys"]["alice_gr"]["xonly"]}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
        extra_updates=[{"confirmed_height": 749950, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(rc_brk).hex(), 0x00, h_c=749000).hex(), "txid": _h32("d26m-hxm13-brk"), "value": {"link": {"grant": k_rc_new["xonly"]}}}],
    )
    stmt_rc = sl.sign_envelope({
        "genesis": GENESIS_MAIN,
        "issuer": {"name": "id/alice", "owner_policy": fx_rc["_alice_owner_pol"], "registration": fx_rc["_alice_reg"]},
        "network": "main", "not_after": ch_rc["now"] + 3600, "not_before": ch_rc["now"] - 60, "seq": 1, "statement_kind": "root-cancel",
        "subject": {"host_id": "id/mail-host-a", "override_id": _h32("d26m-hxm13-ovr")},
        "type": "seallink-statement/1",
    }, [k_rc_new["sk"]])
    add(
        "d26m-s8-hxm13-root-cancel-0b-compromised-fallback-admit",
        ["SL-IDEN-005"], "statement",
        {
            "chain": ch_rc, "expected_policy": old_gr_pol, "journal": {"journal_id": _h32("d26m-hxm13-j")},
            "local_host_id": "id/mail-host-a",
            "pending_override": {"host_id": "id/mail-host-a", "override_id": _h32("d26m-hxm13-ovr"), "started_height": ch_rc["tip_height"] - 10},
            "statement": stmt_rc,
        },
        "ADMIT", None,
        "D26-FIX-16 (H-XM-13): root-cancel signed by live rotated link.grant after 0x0b(role=grant) compromise of old pinned policy MUST ADMIT.",
    )


def _add_sec9_pre_tea_logs_and_ticket_wire(add: Callable[..., None]) -> None:
    """Section 9: _resolve_pre_tea_terminal_for_epoch (Case A / B1 / B2, ~35 surv), TEA warm/live boundaries, log_seal freeze boundaries, _verify_log_tracked_item_impl genesis/seq, & artifact_ticket eternal TEA policy."""
    import build_draft11_suite as bd11
    import build_draft22_suite as bd22
    import build_draft24_suite as bd24

    # =========================================================================
    # 9a. 3-epoch L0 (seq 1..2 term) -> L1 (seq 1..2 term) -> L2 (seq 1..2, TEA at L2 seq=1)
    #     Exercises _resolve_pre_tea_terminal_for_epoch Case A, Case B1 (pt_items), & Case B2 (journal.log_heads)!
    # =========================================================================
    def _mk_3ep_fx(tag: str) -> dict[str, Any]:
        log_base = bd22._mk_4cp_log(f"d26m-s9-{tag}-b", "cred", None)
        ch = copy.deepcopy(log_base["chain"])
        k_o, k_r, k_s = _kp(f"d26m-s9-{tag}-o"), _kp(f"d26m-s9-{tag}-r"), _kp(f"d26m-s9-{tag}-s")
        pol_o = {"kind": "key", "pk": k_o["comp"]}
        pol_s = {"kind": "key", "pk": k_s["comp"]}
        spk_s = _spk_hex(pol_s)
        reg = {"txid": _h32(f"d26m-s9-{tag}-reg"), "vout": 0}
        nm = f"id/d26m-s9-{tag}"
        pin = {"name": nm, "owner_policy": pol_o, "registration": reg, "role_policy": {"m": 1, "pks": [k_r["xonly"]]}}
        ch["names"][nm] = sv.make_name_history(nm, reg, pol_o, {"link": {"cred": k_r["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        g0_tx = _h32(f"d26m-s9-{tag}-g0")
        g0_op = {"txid": g0_tx, "vout": 0}
        l0_id = sl.compute_log_id("main", GENESIS_MAIN, "cred", nm, reg, g0_op)
        # Credential in L0 cp1 (seq 1)
        cred_l0 = sl.sign_envelope({
            "claims": {"ep": "l0"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN,
            "issued_at": 1770000000, "issuer": pin, "lifecycle": "log_tracked", "log_id": l0_id,
            "network": "main", "not_before_height": 749000, "subject": {"key": _kp(f"d26m-s9-{tag}-sub0")["xonly"], "mode": "key"},
            "type": "seallink-credential/1",
        }, [k_r["sk"]])
        l0_leaf = sl.log_entry_digest(0x01, sl.content_addr(cred_l0))
        l0_br, l0_bps = sl.build_log_batch_root([l0_leaf])
        l0_t1, l0_t2 = _h32(f"d26m-s9-{tag}-l0t1"), _h32(f"d26m-s9-{tag}-l0t2")
        l0_cp1 = sl.sign_envelope({
            "batch_count": 1, "batch_root": l0_br, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": g0_op, "issuer": pin, "log_id": l0_id, "network": "main",
            "next_log_policy": pol_s, "next_log_vout": 1, "prev_log_outpoint": g0_op,
            "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
        }, [k_r["sk"]])
        l0_sid1 = sl.checkpoint_state_id(l0_cp1["payload"])
        l0_leaves = [sl.ckpt_leaf(1, l0_sid1)]
        l0_cp2 = sl.sign_envelope({
            "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
            "checkpoints_root": sl.rfc9162_mth(l0_leaves).hex(),
            "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": g0_op, "handover_next_policy": pol_s, "handover_next_vout": 1,
            "issuer": pin, "log_id": l0_id, "network": "main", "prev_checkpoint_id": l0_sid1,
            "prev_log_outpoint": {"txid": l0_t1, "vout": 1}, "role": "cred", "seq": 2, "terminal": True,
            "type": "seallink-log-checkpoint/1",
        }, [k_r["sk"]])
        l0_sid2 = sl.checkpoint_state_id(l0_cp2["payload"])

        # L1 (seq 1..2 terminal, cred_l1_term inside L1 cp2!)
        l1_gop = {"txid": l0_t2, "vout": 1}
        l1_id = sl.compute_log_id("main", GENESIS_MAIN, "cred", nm, reg, l1_gop, predecessor_log_id=l0_id, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
        cred_l1 = sl.sign_envelope({
            "claims": {"ep": "l1"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN,
            "issued_at": 1770000000, "issuer": pin, "lifecycle": "log_tracked", "log_id": l1_id,
            "network": "main", "not_before_height": 749000, "subject": {"key": _kp(f"d26m-s9-{tag}-sub1")["xonly"], "mode": "key"},
            "type": "seallink-credential/1",
        }, [k_r["sk"]])
        l1_leaf = sl.log_entry_digest(0x01, sl.content_addr(cred_l1))
        l1_br, l1_bps = sl.build_log_batch_root([l1_leaf])
        l1_t1, l1_t2 = _h32(f"d26m-s9-{tag}-l1t1"), _h32(f"d26m-s9-{tag}-l1t2")
        l1_cp1 = sl.sign_envelope({
            "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": l1_gop, "issuer": pin, "log_id": l1_id, "network": "main",
            "next_log_policy": pol_s, "next_log_vout": 1, "predecessor_log_id": l0_id,
            "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": l1_gop,
            "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
        }, [k_r["sk"]])
        l1_sid1 = sl.checkpoint_state_id(l1_cp1["payload"])
        l1_leaves = [sl.ckpt_leaf(1, l1_sid1)]
        l1_cp2 = sl.sign_envelope({
            "batch_count": 1, "batch_root": l1_br,
            "checkpoints_root": sl.rfc9162_mth(l1_leaves).hex(),
            "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": l1_gop, "handover_next_policy": pol_s, "handover_next_vout": 1,
            "issuer": pin, "log_id": l1_id, "network": "main", "predecessor_log_id": l0_id,
            "prev_checkpoint_id": l1_sid1, "prev_log_outpoint": {"txid": l1_t1, "vout": 1},
            "role": "cred", "seq": 2, "terminal": True, "type": "seallink-log-checkpoint/1",
        }, [k_r["sk"]])
        l1_sid2 = sl.checkpoint_state_id(l1_cp2["payload"])

        # L2 (seq 1 TEA, seq 2 head)
        l2_gop = {"txid": l1_t2, "vout": 1}
        l2_id = sl.compute_log_id("main", GENESIS_MAIN, "cred", nm, reg, l2_gop, predecessor_log_id=l1_id, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
        l2_t1, l2_t2 = _h32(f"d26m-s9-{tag}-l2t1"), _h32(f"d26m-s9-{tag}-l2t2")
        l2_cp1 = sl.sign_envelope({
            "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": l2_gop, "issuer": pin, "log_id": l2_id, "network": "main",
            "next_log_policy": pol_s, "next_log_vout": 1, "predecessor_log_id": l1_id,
            "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": l2_gop,
            "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
        }, [k_r["sk"]])
        l2_sid1 = sl.checkpoint_state_id(l2_cp1["payload"])
        l2_leaves = [sl.ckpt_leaf(1, l2_sid1)]
        l2_cp2 = sl.sign_envelope({
            "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
            "checkpoints_root": sl.rfc9162_mth(l2_leaves).hex(),
            "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": l2_gop, "issuer": pin, "log_id": l2_id, "network": "main",
            "next_log_policy": pol_s, "next_log_vout": 1, "predecessor_log_id": l1_id,
            "prev_checkpoint_id": l2_sid1, "prev_log_outpoint": {"txid": l2_t1, "vout": 1},
            "role": "cred", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
        }, [k_r["sk"]])

        ch["txs"][g0_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": spk_s, "spent_by_txid": l0_t1, "value_sat": 10000}}}
        ch["txs"][l0_t1] = {"confirmed_height": 749901, "inputs": [rm.make_policy_input(g0_tx, 0, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l0_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l0_t2, "value_sat": 10000}}}
        ch["txs"][l0_t2] = {"confirmed_height": 749902, "inputs": [rm.make_policy_input(l0_t1, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l0_cp2)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l1_t1, "value_sat": 10000}}}
        ch["txs"][l1_t1] = {"confirmed_height": 749903, "inputs": [rm.make_policy_input(l0_t2, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l1_t2, "value_sat": 10000}}}
        ch["txs"][l1_t2] = {"confirmed_height": 749904, "inputs": [rm.make_policy_input(l1_t1, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_cp2)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l2_t1, "value_sat": 10000}}}
        ch["txs"][l2_t1] = {"confirmed_height": 749905, "inputs": [rm.make_policy_input(l1_t2, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l2_t2, "value_sat": 10000}}}
        ch["txs"][l2_t2] = {"confirmed_height": 749906, "inputs": [rm.make_policy_input(l2_t1, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_cp2)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "value_sat": 10000}}}
        bd22._populate_blocks(ch)

        tea = {
            "ancestor_log_ids": [l0_id, l1_id],
            "checkpoint_state_id": l2_sid1, "checkpoint_txid": l2_t1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": l2_gop, "issuer_name": nm,
            "issuer_registration": reg, "log_id": l2_id, "log_root_height": 749901, "next_log_policy": pol_s,
            "next_log_vout": 1, "predecessor_log_id": l1_id, "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
            "root_log_id": l0_id, "seq": 1, "terminal": False,
        }
        return {
            "ch": ch, "k_r": k_r, "pol_s": pol_s, "spk_s": spk_s, "nm": nm, "reg": reg, "pin": pin,
            "l0_id": l0_id, "l0_cp1": l0_cp1, "l0_t1": l0_t1, "l0_cp2": l0_cp2, "l0_t2": l0_t2, "l0_sid1": l0_sid1, "l0_sid2": l0_sid2, "l0_leaves": l0_leaves, "l0_bps": l0_bps, "l0_leaf": l0_leaf, "cred_l0": cred_l0,
            "l1_id": l1_id, "l1_cp1": l1_cp1, "l1_t1": l1_t1, "l1_cp2": l1_cp2, "l1_t2": l1_t2, "l1_sid1": l1_sid1, "l1_sid2": l1_sid2, "l1_leaves": l1_leaves, "l1_bps": l1_bps, "l1_leaf": l1_leaf, "cred_l1": cred_l1,
            "l2_id": l2_id, "l2_cp1": l2_cp1, "l2_t1": l2_t1, "l2_cp2": l2_cp2, "l2_t2": l2_t2, "l2_sid1": l2_sid1, "l2_leaves": l2_leaves,
            "tea": tea,
        }

    def _lctx_l0(fx3: dict[str, Any], pred_chain: list[dict[str, Any]] | None = None, **extra: Any) -> dict[str, Any]:
        out: dict[str, Any] = {
            "batch_proof": fx3["l0_bps"][fx3["l0_leaf"]],
            "checkpoint": fx3["l0_cp1"], "checkpoint_txid": fx3["l0_t1"],
            "checkpoints_proof": sl.rfc9162_inclusion_proof(fx3["l0_leaves"], 0),
            "head_checkpoint": fx3["l2_cp2"], "head_checkpoint_txid": fx3["l2_t2"],
            "head_inclusion_proof": sl.rfc9162_inclusion_proof(fx3["l2_leaves"], 0),
            "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(fx3['cred_l0']['payload'])}|*"),
        }
        if pred_chain is not None:
            out["predecessor_chain"] = pred_chain
        out.update(extra)
        return out

    def _lctx_l1_case_a(fx3: dict[str, Any], **extra: Any) -> dict[str, Any]:
        out: dict[str, Any] = {
            "batch_proof": fx3["l1_bps"][fx3["l1_leaf"]],
            "checkpoint": fx3["l1_cp2"], "checkpoint_txid": fx3["l1_t2"],
            "head_checkpoint": fx3["l2_cp2"], "head_checkpoint_txid": fx3["l2_t2"],
            "head_inclusion_proof": sl.rfc9162_inclusion_proof(fx3["l2_leaves"], 0),
            "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(fx3['cred_l1']['payload'])}|*"),
        }
        out.update(extra)
        return out

    def _lh_body(fx3: dict[str, Any], cp_e: dict[str, Any], txid: str, height: int, *, pred_lid: str | None = None, vout: int = 1) -> dict[str, Any]:
        p = cp_e["payload"]
        b: dict[str, Any] = {
            "block_hash": fx3["ch"]["txs"][txid]["block_hash"],
            "checkpoint_id": sl.content_addr(cp_e),
            "checkpoint_object_id": sl.object_id(p),
            "checkpoint_state_id": sl.checkpoint_state_id(p),
            "checkpoint_txid": txid,
            "checkpoints_peaks": [p["checkpoints_root"]],
            "checkpoints_root": p["checkpoints_root"],
            "confirmed_height": height,
            "cumulative_entries_count": p["cumulative_entries_count"],
            "denials_root": p["denials_root"],
            "handover_next_outpoint": {"txid": txid, "vout": vout},
            "handover_next_policy": fx3["pol_s"],
            "issuer_name": fx3["nm"],
            "issuer_registration": fx3["reg"],
            "log_id": p["log_id"],
            "log_root_height": 749901,
            "max_seq": p["seq"],
            "role": "cred",
            "root_log_id": fx3["l0_id"],
            "terminal": True,
        }
        if pred_lid is not None:
            b["predecessor_log_id"] = pred_lid
        return b

    # 9a-1: Case A (direct terminal match at TEA.genesis_seal_outpoint) ADMIT + 3 field-tamper refusals (L12001-12005!)
    fx_a = _mk_3ep_fx("casea")
    add("d26m-s9-pretea-casea-valid-admit", ["SL-CONT-012"], "credential", {"chain": fx_a["ch"], "credential": fx_a["cred_l1"], "log_ctx": _lctx_l1_case_a(fx_a, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT), "trusted_epoch_anchor": fx_a["tea"]}, "ADMIT", None, "D26-FIX-05 (H-S4-02): Pre-TEA Case A direct terminal match ADMITS.")
    # Case A bad denials_root mismatch vs TEA.predecessor_terminal_denials_root (keep TEA & L2 valid, give L1 a valid DIFFERENT denials_root -> L11988!)
    fx_a_dr = _mk_3ep_fx("casea-dr")
    p_dr = copy.deepcopy(fx_a_dr["l1_cp2"]["payload"])
    p_dr["denials_root"] = sl.smt_root({"cred:" + _h32("d26m-s9-other-cred") + "|*": _h32("d26m-s9-other-val")})
    cp_dr = sl.sign_envelope(p_dr, [fx_a_dr["k_r"]["sk"]])
    fx_a_dr["ch"]["txs"][fx_a_dr["l1_t2"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp_dr)).hex()
    add("d26m-s9-pretea-casea-bad-dr-refuse", ["SL-CONT-012"], "credential", {"chain": fx_a_dr["ch"], "credential": fx_a_dr["cred_l1"], "log_ctx": _lctx_l1_case_a(fx_a_dr, checkpoint=cp_dr, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT), "trusted_epoch_anchor": fx_a_dr["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA Case A denials_root mismatch vs TEA MUST refuse CHAIN_FRAME_INVALID.")
    # Case A non-terminal cp at TEA.genesis_seal_outpoint (L11985!)
    fx_a_nt = _mk_3ep_fx("casea-nt")
    p_nt = copy.deepcopy(fx_a_nt["l1_cp2"]["payload"])
    p_nt["terminal"] = False
    p_nt.pop("handover_next_policy", None)
    p_nt.pop("handover_next_vout", None)
    p_nt["next_log_policy"] = fx_a_nt["pol_s"]
    p_nt["next_log_vout"] = 1
    cp_nt = sl.sign_envelope(p_nt, [fx_a_nt["k_r"]["sk"]])
    fx_a_nt["ch"]["txs"][fx_a_nt["l1_t2"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp_nt)).hex()
    add("d26m-s9-pretea-casea-nonterminal-refuse", ["SL-CONT-012"], "credential", {"chain": fx_a_nt["ch"], "credential": fx_a_nt["cred_l1"], "log_ctx": _lctx_l1_case_a(fx_a_nt, checkpoint=cp_nt, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT), "trusted_epoch_anchor": fx_a_nt["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA Case A non-terminal checkpoint at TEA.genesis_seal_outpoint MUST refuse CHAIN_FRAME_INVALID.")
    # Case A EOL terminal (no handover_next_policy -> L11986!)
    fx_a_eol = _mk_3ep_fx("casea-eol")
    p_eol = copy.deepcopy(fx_a_eol["l1_cp2"]["payload"])
    p_eol.pop("handover_next_policy", None)
    p_eol.pop("handover_next_vout", None)
    cp_eol = sl.sign_envelope(p_eol, [fx_a_eol["k_r"]["sk"]])
    fx_a_eol["ch"]["txs"][fx_a_eol["l1_t2"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp_eol)).hex()
    add("d26m-s9-pretea-casea-eol-no-handover-refuse", ["SL-CONT-012"], "credential", {"chain": fx_a_eol["ch"], "credential": fx_a_eol["cred_l1"], "log_ctx": _lctx_l1_case_a(fx_a_eol, checkpoint=cp_eol, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT), "trusted_epoch_anchor": fx_a_eol["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA Case A EOL terminal checkpoint without handover_next_policy MUST refuse CHAIN_FRAME_INVALID.")
    # Case A: L2 genesis_seal_outpoint at vout=2 while L1 handover_next_vout==1 (schema-valid! -> kills L11987!)
    def _rebind_l2_vout2(fx_v: dict[str, Any]) -> None:
        gop_v2 = {"txid": fx_v["l1_t2"], "vout": 2}
        l2_id_v2 = sl.compute_log_id("main", GENESIS_MAIN, "cred", fx_v["nm"], fx_v["reg"], gop_v2, predecessor_log_id=fx_v["l1_id"], predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
        p1_v2 = {**copy.deepcopy(fx_v["l2_cp1"]["payload"]), "genesis_seal_outpoint": gop_v2, "log_id": l2_id_v2, "prev_log_outpoint": gop_v2}
        cp1_v2 = sl.sign_envelope(p1_v2, [fx_v["k_r"]["sk"]])
        sid1_v2 = sl.checkpoint_state_id(p1_v2)
        leaves_v2 = [sl.ckpt_leaf(1, sid1_v2)]
        p2_v2 = {**copy.deepcopy(fx_v["l2_cp2"]["payload"]), "checkpoints_root": sl.rfc9162_mth(leaves_v2).hex(), "genesis_seal_outpoint": gop_v2, "log_id": l2_id_v2, "prev_checkpoint_id": sid1_v2}
        cp2_v2 = sl.sign_envelope(p2_v2, [fx_v["k_r"]["sk"]])
        fx_v["ch"]["txs"][fx_v["l1_t2"]]["outputs"]["1"].pop("spent_by_txid", None)
        fx_v["ch"]["txs"][fx_v["l1_t2"]]["outputs"]["2"] = {"script_pubkey_hex": fx_v["spk_s"], "spent_by_txid": fx_v["l2_t1"], "value_sat": 10000}
        fx_v["ch"]["txs"][fx_v["l2_t1"]]["inputs"] = [rm.make_policy_input(fx_v["l1_t2"], 2, fx_v["pol_s"])]
        fx_v["ch"]["txs"][fx_v["l2_t1"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_v2)).hex()
        fx_v["ch"]["txs"][fx_v["l2_t2"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_v2)).hex()
        fx_v["l2_id"], fx_v["l2_cp1"], fx_v["l2_cp2"], fx_v["l2_sid1"], fx_v["l2_leaves"] = l2_id_v2, cp1_v2, cp2_v2, sid1_v2, leaves_v2
        fx_v["tea"] = {**fx_v["tea"], "checkpoint_state_id": sid1_v2, "genesis_seal_outpoint": gop_v2, "log_id": l2_id_v2}
    fx_a_vo = _mk_3ep_fx("casea-vo")
    _rebind_l2_vout2(fx_a_vo)
    add("d26m-s9-pretea-casea-bad-vout-refuse", ["SL-CONT-012"], "credential", {"chain": fx_a_vo["ch"], "credential": fx_a_vo["cred_l1"], "log_ctx": _lctx_l1_case_a(fx_a_vo, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT), "trusted_epoch_anchor": fx_a_vo["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA Case A handover_next_vout==1 mismatch vs TEA.genesis_seal_outpoint.vout==2 MUST refuse CHAIN_FRAME_INVALID.")

    # 9a-2: Case B1 (pt_items 2-hop pre-TEA walk L2(TEA) -> L1_cp2 -> L0_cp2) ADMIT + negative matrix (L12025..12155!)
    fx_b1 = _mk_3ep_fx("caseb1")
    pt_ok = [{"checkpoint": fx_b1["l1_cp2"], "checkpoint_txid": fx_b1["l1_t2"]}, {"checkpoint": fx_b1["l0_cp2"], "checkpoint_txid": fx_b1["l0_t2"]}]
    add("d26m-s9-pretea-b1-2hop-valid-admit", ["SL-CONT-012"], "credential", {"chain": fx_b1["ch"], "credential": fx_b1["cred_l0"], "log_ctx": _lctx_l0(fx_b1, pt_ok), "trusted_epoch_anchor": fx_b1["tea"]}, "ADMIT", None, "D26-FIX-05: 2-hop pre-TEA walk L2(TEA)->L1->L0 ADMITS.")
    # Compromised intermediate L1 closure -> LOG_COMPROMISED (L12025 x2!)
    j_l1_comp = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {"cause": "LOG_COMPROMISED", "observed_at": fx_b1["ch"]["now"] - 10, "observed_height": fx_b1["ch"]["tip_height"], "subject": {"log_id": fx_b1["l1_id"], "role": "cred", "subject_kind": "log"}}, "kind": "closure"}], "journal_id": _h32("d26m-s9-jcomp")}
    add("d26m-s9-pretea-b1-l1-compromised-refuse", ["SL-CONT-012"], "credential", {"chain": fx_b1["ch"], "credential": fx_b1["cred_l0"], "journal": j_l1_comp, "log_ctx": _lctx_l0(fx_b1, pt_ok), "trusted_epoch_anchor": fx_b1["tea"]}, "REFUSE", "LOG_COMPROMISED", "D26-FIX-05: Pre-TEA walk encountering LOG_COMPROMISED closure on intermediate epoch MUST refuse LOG_COMPROMISED.")
    # Missing pt_items & absent from journal.log_heads -> CHAIN_FRAME_INVALID (L12153!)
    add("d26m-s9-pretea-b1-missing-pt-refuse", ["SL-CONT-012"], "credential", {"chain": fx_b1["ch"], "credential": fx_b1["cred_l0"], "log_ctx": _lctx_l0(fx_b1, []), "trusted_epoch_anchor": fx_b1["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA walk with neither predecessor_chain nor warm log_heads MUST refuse CHAIN_FRAME_INVALID.")
    # Trailing unused item in pt_items -> CHAIN_FRAME_INVALID (L12155!)
    add("d26m-s9-pretea-b1-trailing-pt-refuse", ["SL-CONT-012"], "credential", {"chain": fx_b1["ch"], "credential": fx_b1["cred_l0"], "log_ctx": _lctx_l0(fx_b1, pt_ok + [{"checkpoint": fx_b1["l0_cp1"], "checkpoint_txid": fx_b1["l0_t1"]}]), "trusted_epoch_anchor": fx_b1["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA walk with trailing unused predecessor_chain item MUST refuse CHAIN_FRAME_INVALID.")
    # Missing L0_cp2 when L1_cp2 is seq==2 (hop_pred_dr is None -> L12110!)
    add("d26m-s9-pretea-b1-missing-l0-term-refuse", ["SL-CONT-012"], "credential", {"chain": fx_b1["ch"], "credential": fx_b1["cred_l0"], "log_ctx": _lctx_l0(fx_b1, [{"checkpoint": fx_b1["l1_cp2"], "checkpoint_txid": fx_b1["l1_t2"]}]), "trusted_epoch_anchor": fx_b1["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA walk missing L0 terminal checkpoint for seq>1 L1 MUST refuse CHAIN_FRAME_INVALID.")
    # Bad signature on pt_items[0] (hop_res WIRE_SIGNATURE collapses -> L12089!)
    pt_bsig = copy.deepcopy(pt_ok)
    s0_pt = pt_bsig[0]["checkpoint"]["signatures"]["sigs"][0]["sig"]
    pt_bsig[0]["checkpoint"]["signatures"]["sigs"][0]["sig"] = _flip_hex64(s0_pt[:64]) + s0_pt[64:]
    add("d26m-s9-pretea-b1-bad-hop-sig-refuse", ["SL-CONT-012"], "credential", {"chain": fx_b1["ch"], "credential": fx_b1["cred_l0"], "log_ctx": _lctx_l0(fx_b1, pt_bsig), "trusted_epoch_anchor": fx_b1["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA walk hop failing signature verification MUST refuse CHAIN_FRAME_INVALID.")
    # Hop field mismatches on pt_items[0] WITH valid on-chain 0x14 OP_RETURN so L12036..L12040 are SOLE discriminators!
    for tag_h in ("nonterm", "eol", "bad-vout", "wrong-role", "wrong-lid"):
        fx_hm = _mk_3ep_fx(f"b1h-{tag_h}")
        hp_m = copy.deepcopy(fx_hm["l1_cp2"]["payload"])
        if tag_h == "nonterm":
            hp_m["terminal"] = False
            hp_m.pop("handover_next_policy", None)
            hp_m.pop("handover_next_vout", None)
            hp_m["next_log_policy"] = fx_hm["pol_s"]
            hp_m["next_log_vout"] = 1
        elif tag_h == "eol":
            hp_m.pop("handover_next_policy", None)
            hp_m.pop("handover_next_vout", None)
        elif tag_h == "bad-vout":
            _rebind_l2_vout2(fx_hm)
        elif tag_h == "wrong-role":
            fx_hm["ch"]["names"][fx_hm["nm"]] = sv.make_name_history(
                fx_hm["nm"], fx_hm["reg"], fx_hm["pin"]["owner_policy"],
                {"link": {"cred": fx_hm["k_r"]["xonly"], "notary": fx_hm["k_r"]["xonly"]}},
                first_height=748000, update_height=749000, firstupdate_self_funded=True,
            )
            rm.normalize_chain_fixture(fx_hm["ch"])
            alt_gop_r = {"txid": fx_hm["l1_t1"], "vout": 1}
            alt_lid_r = sl.compute_log_id("main", GENESIS_MAIN, "notary", fx_hm["nm"], fx_hm["reg"], alt_gop_r)
            hp_m = {
                "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
                "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": alt_gop_r, "handover_next_policy": fx_hm["pol_s"], "handover_next_vout": 1,
                "issuer": fx_hm["pin"], "log_id": alt_lid_r, "network": "main",
                "prev_log_outpoint": alt_gop_r, "role": "notary", "seq": 1, "terminal": True,
                "type": "seallink-log-checkpoint/1",
            }
            fx_hm["tea"]["ancestor_log_ids"].append(alt_lid_r)
        elif tag_h == "wrong-lid":
            alt_gop_l = {"txid": fx_hm["l1_t1"], "vout": 1}
            alt_lid_l = sl.compute_log_id("main", GENESIS_MAIN, "cred", fx_hm["nm"], fx_hm["reg"], alt_gop_l)
            hp_m = {
                "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
                "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": alt_gop_l, "handover_next_policy": fx_hm["pol_s"], "handover_next_vout": 1,
                "issuer": fx_hm["pin"], "log_id": alt_lid_l, "network": "main",
                "prev_log_outpoint": alt_gop_l, "role": "cred", "seq": 1, "terminal": True,
                "type": "seallink-log-checkpoint/1",
            }
            fx_hm["tea"]["ancestor_log_ids"].append(alt_lid_l)
        hop_env_m = fx_hm["l1_cp2"] if tag_h == "bad-vout" else sl.sign_envelope(hp_m, [fx_hm["k_r"]["sk"]])
        if tag_h != "bad-vout":
            fx_hm["ch"]["txs"][fx_hm["l1_t2"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(hop_env_m)).hex()
        pt_m = [{"checkpoint": hop_env_m, "checkpoint_txid": fx_hm["l1_t2"]}, {"checkpoint": fx_hm["l0_cp2"], "checkpoint_txid": fx_hm["l0_t2"]}]
        add(f"d26m-s9-pretea-b1-hop-{tag_h}-refuse", ["SL-CONT-012"], "credential", {"chain": fx_hm["ch"], "credential": fx_hm["cred_l0"], "log_ctx": _lctx_l0(fx_hm, pt_m), "trusted_epoch_anchor": fx_hm["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", f"D26-FIX-05: Pre-TEA hop with {tag_h} (valid 0x14 anchor) MUST refuse CHAIN_FRAME_INVALID.")

    # 9a-3: Case B2 (warm journal.log_heads pre-TEA walk L1 -> L0, L12127..12167 & L12036-12037!)
    lh_l1 = _lh_body(fx_b1, fx_b1["l1_cp2"], fx_b1["l1_t2"], 749904, pred_lid=fx_b1["l0_id"])
    lh_l0 = _lh_body(fx_b1, fx_b1["l0_cp2"], fx_b1["l0_t2"], 749902)
    j_warm_ok = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_l0, "kind": "log-head"}, {"body": lh_l1, "kind": "log-head"}], "journal_id": _h32("d26m-s9-jwok")}
    add("d26m-s9-pretea-b2-warm-valid-admit", ["SL-CONT-012"], "credential", {"chain": fx_b1["ch"], "credential": fx_b1["cred_l0"], "journal": j_warm_ok, "log_ctx": _lctx_l0(fx_b1, []), "trusted_epoch_anchor": fx_b1["tea"]}, "ADMIT", None, "D26-FIX-05: Warm journal.log_heads pre-TEA walk L1->L0 ADMITS.")
    for tag_w, mut_jw in [
        ("wrong-role", lambda e0, e1: e1.__setitem__("role", "notary")),
        ("nonterm", lambda e0, e1: (e1.__setitem__("terminal", False), e1.pop("handover_next_outpoint", None), e1.pop("handover_next_policy", None), e1.__setitem__("next_log_outpoint", {"txid": fx_b1["l1_t2"], "vout": 1}), e1.__setitem__("next_log_policy", fx_b1["pol_s"]))),
        ("wrong-issuer", lambda e0, e1: e1.__setitem__("issuer_name", "id/other-issuer")),
        ("wrong-reg", lambda e0, e1: e1.__setitem__("issuer_registration", {"txid": _h32("d26m-s9-wreg"), "vout": 0})),
        ("cyclic-lid", lambda e0, e1: e1.__setitem__("predecessor_log_id", fx_b1["l1_id"])),
        ("missing-l0", lambda e0, e1: e0.__setitem__("log_id", _h32("d26m-s9-other-l0"))),
    ]:
        e0_m, e1_m = copy.deepcopy(lh_l0), copy.deepcopy(lh_l1)
        mut_jw(e0_m, e1_m)
        jw_m = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": e0_m, "kind": "log-head"}, {"body": e1_m, "kind": "log-head"}], "journal_id": _h32(f"d26m-s9-jw-{tag_w}")}
        add(f"d26m-s9-pretea-b2-warm-{tag_w}-refuse", ["SL-CONT-012"], "credential", {"chain": fx_b1["ch"], "credential": fx_b1["cred_l0"], "journal": jw_m, "log_ctx": _lctx_l0(fx_b1, []), "trusted_epoch_anchor": fx_b1["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", f"D26-FIX-05: Warm pre-TEA journal.log_heads with {tag_w} MUST refuse CHAIN_FRAME_INVALID.")

    # =========================================================================
    # 9b. Warm TEA direct-match field tampering (L13640-13645), batch_count==0 denials_root (L13873),
    #     seq == TEA.seq / max_seq boundaries (L14037, L14258, L14265, L15850),
    #     _verify_log_tracked_item_impl wrong genesis (L15630/15715), & eternal notary TEA policy (L16143/16146)
    # =========================================================================
    log4_9 = bd22._mk_4cp_log("d26m-s9-l4", "notary", None)
    tea_s2_9 = bd24._mk_tea_from_log4(log4_9, 1)  # TEA at seq=2
    lh_cp2_9 = {
        "block_hash": log4_9["chain"]["txs"][log4_9["cp_txs"][1]]["block_hash"],
        "checkpoint_id": sl.content_addr(log4_9["cps"][1]),
        "checkpoint_object_id": sl.object_id(log4_9["cps"][1]["payload"]),
        "checkpoint_state_id": log4_9["sids"][1],
        "checkpoint_txid": log4_9["cp_txs"][1],
        "checkpoints_peaks": [log4_9["cps"][1]["payload"]["checkpoints_root"]],
        "checkpoints_root": log4_9["cps"][1]["payload"]["checkpoints_root"],
        "confirmed_height": log4_9["cp_hs"][1],
        "cumulative_entries_count": log4_9["cps"][1]["payload"]["cumulative_entries_count"],
        "denials_root": log4_9["cps"][1]["payload"]["denials_root"],
        "issuer_name": log4_9["iss_name"],
        "issuer_registration": log4_9["iss_reg"],
        "log_id": log4_9["log_id"],
        "log_root_height": log4_9["cp_hs"][0],
        "max_seq": 2,
        "next_log_outpoint": {"txid": log4_9["cp_txs"][1], "vout": 1},
        "next_log_policy": log4_9["seal_pol"],
        "role": "notary",
        "root_log_id": log4_9["log_id"],
        "terminal": False,
    }
    # Build chain views where cp3 (seq=3) and cp2 (seq=2) are live heads (vout 1 unspent)!
    ch_l4_cp3 = copy.deepcopy(log4_9["chain"])
    ch_l4_cp3["txs"][log4_9["cp_txs"][2]]["outputs"]["1"].pop("spent_by_txid", None)
    ch_l4_cp3["txs"].pop(log4_9["cp_txs"][3], None)
    ch_l4_cp2 = copy.deepcopy(ch_l4_cp3)
    ch_l4_cp2["txs"][log4_9["cp_txs"][1]]["outputs"]["1"].pop("spent_by_txid", None)
    ch_l4_cp2["txs"].pop(log4_9["cp_txs"][2], None)

    # Direct warm TEA match at seq=2 advancing to seq=3 ADMITS (kills L13640-13645 positive + L14037 exact ex_head_live_seq == tea.seq!)
    j_l4_s2 = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": copy.deepcopy(lh_cp2_9), "kind": "log-head"}], "journal_id": _h32("d26m-s9-jl4-s2")}
    add("d26m-s9-warm-tea-direct-seq2-to-seq3-admit", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_l4_cp3), "checkpoint": log4_9["cps"][2], "checkpoint_txid": log4_9["cp_txs"][2], "journal": copy.deepcopy(j_l4_s2), "trusted_epoch_anchor": copy.deepcopy(tea_s2_9)}, "ADMIT", None, "D26-FIX-05: Warm log-head directly matching TEA at seq==2 advancing to seq==3 ADMITS.")
    # Replay exact p.seq == TEA.seq == ex_head.max_seq == 2 ADMITS (kills L14258 & L14265 >= -> >!)
    add("d26m-s9-warm-tea-exact-seq2-replay-admit", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_l4_cp2), "checkpoint": log4_9["cps"][1], "checkpoint_txid": log4_9["cp_txs"][1], "journal": copy.deepcopy(j_l4_s2), "trusted_epoch_anchor": copy.deepcopy(tea_s2_9)}, "ADMIT", None, "D26-FIX-05: Checkpoint at exact p.seq == TEA.seq == ex_head.max_seq ADMITS.")
    # Tamper each of the 4 direct-match TEA fields in lh_cp2_9 -> kills L13627, L13628, L13629, L13630!
    for fld_t, val_t, want_v_t, want_c_t in [
        ("checkpoint_state_id", _h32("d26m-s9-t-sid"), "REFUSE", "LOG_COMPROMISED"),
        ("checkpoint_txid", log4_9["cp_txs"][0], "ADMIT", None),
        ("denials_root", _h32("d26m-s9-t-dr"), "REFUSE", "LOG_COMPROMISED"),
        ("checkpoints_root", _h32("d26m-s9-t-cr"), "REFUSE", "LOG_COMPROMISED"),
    ]:
        lh_bad = copy.deepcopy(lh_cp2_9)
        lh_bad[fld_t] = val_t
        if fld_t == "checkpoint_txid":
            lh_bad["block_hash"] = log4_9["chain"]["txs"][val_t]["block_hash"]
            lh_bad["confirmed_height"] = log4_9["cp_hs"][0]
            lh_bad["next_log_outpoint"] = {"txid": val_t, "vout": 1}
        if fld_t == "checkpoints_root":
            lh_bad["checkpoints_peaks"] = [val_t]
        j_bad = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_bad, "kind": "log-head"}], "journal_id": _h32(f"d26m-s9-jt-{fld_t}")}
        add(f"d26m-s9-warm-tea-direct-tamper-{fld_t}", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_l4_cp3), "checkpoint": log4_9["cps"][2], "checkpoint_txid": log4_9["cp_txs"][2], "journal": j_bad, "trusted_epoch_anchor": copy.deepcopy(tea_s2_9)}, want_v_t, want_c_t, f"D26-FIX-05: Warm log-head tampering {fld_t} vs TEA MUST return {want_v_t}/{want_c_t}.")

    # batch_count == 0 with denials_root != ex_head["denials_root"] -> LOG_COMPROMISED (L13873!)
    lh_cp2_tv = {**copy.deepcopy(lh_cp2_9), "denials_root": _h32("d26m-s9-dr-drift"), "tea_verified_at": log4_9["sids"][1]}
    j_dr_drift = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_cp2_tv, "kind": "log-head"}], "journal_id": _h32("d26m-s9-jdr")}
    add("d26m-s9-batch0-denials-root-drift-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_l4_cp3), "checkpoint": log4_9["cps"][2], "checkpoint_txid": log4_9["cp_txs"][2], "journal": j_dr_drift}, "REFUSE", "LOG_COMPROMISED", "D26-FIX-05: batch_count==0 checkpoint with denials_root != ex_head MUST refuse LOG_COMPROMISED.")

    # _verify_log_tracked_item_impl: wrong genesis + wrong role on is_cp_head checkpoint (L15615/L15617) & non-head head_checkpoint (L15700/L15702) -> CHAIN_MISMATCH MUST win before role check (CRED_PROOF_INVALID)!
    eco_9g = bd11._build_log_ecosystem("d26m-s9-gen", role="cred", with_4_checkpoints=True)
    cp1_wg_p = {**copy.deepcopy(eco_9g["cp1_env"]["payload"]), "genesis": _h32("d26m-s9-other-gen"), "role": "notary"}
    cp1_wg = sl.sign_envelope(cp1_wg_p, [eco_9g["iss_role"]["sk"]])
    cp2_wg_p = {**copy.deepcopy(eco_9g["cp2_env"]["payload"]), "genesis": _h32("d26m-s9-other-gen"), "role": "notary"}
    cp2_wg = sl.sign_envelope(cp2_wg_p, [eco_9g["iss_role"]["sk"]])
    add("d26m-s9-lt-cp-wrong-genesis-refuse", ["SL-CONT-012", "SL-WIRE-001"], "credential", {"chain": copy.deepcopy(eco_9g["chain_at_cp1"]), "credential": eco_9g["item_env"], "log_ctx": {"batch_proof": eco_9g["b1_proof"], "checkpoint": cp1_wg, "checkpoint_txid": eco_9g["cp1_tx"], "smt_proof": sl.smt_prove({}, eco_9g["denial_key"])}}, "REFUSE", "CHAIN_MISMATCH", "D26-FIX-05: Embedded is_cp_head checkpoint with foreign genesis + mismatched role MUST refuse CHAIN_MISMATCH before role check.")
    add("d26m-s9-lt-headcp-wrong-genesis-refuse", ["SL-CONT-012", "SL-WIRE-001"], "credential", {"chain": copy.deepcopy(eco_9g["chain_at_cp2"]), "credential": eco_9g["item_env"], "log_ctx": {"batch_proof": eco_9g["b1_proof"], "checkpoint": eco_9g["cp1_env"], "checkpoint_txid": eco_9g["cp1_tx"], "checkpoints_proof": eco_9g["cp1_in_cp2_proof"], "head_checkpoint": cp2_wg, "head_checkpoint_txid": eco_9g["cp2_tx"], "smt_proof": sl.smt_prove({}, eco_9g["denial_key"])}}, "REFUSE", "CHAIN_MISMATCH", "D26-FIX-05: Embedded head_checkpoint with foreign genesis + mismatched role MUST refuse CHAIN_MISMATCH before role check.")

    # artifact_ticket: eternal notary policy entry carrying trusted_epoch_anchor OR heartbeat_max_blocks -> WIRE_MEMBER (L16143, L16146 x2!)
    eco_t9 = bd11._build_log_ecosystem("d26m-s9-tkt", role="notary", with_4_checkpoints=False)
    tid_t9 = eco_t9["tid"]
    rel_t9 = sl.sign_envelope({"artifact": eco_t9["art"], "genesis": GENESIS_MAIN, "issued_at": 1770000000, "issuer": eco_t9["iss_role_pin"], "lifecycle": "eternal", "network": "main", "not_before_height": 749000, "product": "demo", "version": "1.0.0", "type": "seallink-release/1"}, [eco_t9["iss_role"]["sk"]])
    na_t9 = sl.sign_envelope({"act_kind": "artifact-notarization", "details": {"target_sha256": tid_t9, "verdict": "pass"}, "genesis": GENESIS_MAIN, "issued_at": 1770000000, "issuer": eco_t9["iss_role_pin"], "lifecycle": "eternal", "network": "main", "not_before_height": 749000, "type": "seallink-notary-act/1"}, [eco_t9["iss_role"]["sk"]])
    tkt_t9 = {"artifact_identity": eco_t9["art"], "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"notary_act": na_t9}], "release": rel_t9, "target_sha256": tid_t9, "type": "seallink-ticket/1"}
    tea_t9 = {"checkpoint_state_id": eco_t9["cp1_sid"], "checkpoint_txid": eco_t9["cp1_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": eco_t9["gen_op"], "issuer_name": eco_t9["iss_name"], "issuer_registration": eco_t9["iss_reg"], "log_id": eco_t9["log_id"], "log_root_height": eco_t9["chain_at_cp1"]["txs"][eco_t9["cp1_tx"]]["confirmed_height"], "next_log_policy": eco_t9["seal_pol"], "next_log_vout": 1, "root_log_id": eco_t9["log_id"], "seq": 1, "terminal": False}
    for tag_et, extra_ne in [("with-tea", {"trusted_epoch_anchor": tea_t9}), ("with-hb", {"heartbeat_max_blocks": 100})]:
        pol_t9 = {
            "mode": "standard", "notary_quorum": 1,
            "release_issuers": [{"actor": {"name": eco_t9["iss_name"], "owner_policy": eco_t9["iss_pol"], "registration": eco_t9["iss_reg"]}, "lifecycle": "eternal", "product_prefix": "demo"}],
            "trusted_notaries": [{**{"actor": {"name": eco_t9["iss_name"], "owner_policy": eco_t9["iss_pol"], "registration": eco_t9["iss_reg"]}, "lifecycle": "eternal"}, **extra_ne}],
        }
        add(f"d26m-s9-ticket-eternal-notary-{tag_et}-refuse", ["SL-ARTF-003"], "artifact_ticket", {"chain": copy.deepcopy(eco_t9["chain_at_cp1"]), "policy": pol_t9, "ticket": tkt_t9}, "REFUSE", "WIRE_MEMBER", f"D26-FIX-08: Eternal notary policy entry {tag_et} MUST refuse WIRE_MEMBER.", module="artifact-notarization")


def _add_sec10_depth_journal_sessions_fed_locators(add: Callable[..., None]) -> None:
    """Section 10: Exact operator_min_depth ADMITs, termination/verdict/contract neutrality, journal recovery & zero-debit halt, bearer/fed/mig boundaries, transport/p256/wire/chain_obs, Tier-2 SPV, & ref LocatorUri/NIP-19."""
    import build_d19_mut_c6 as mc6
    import build_draft11_suite as bd11
    import build_draft13_suite as bd13

    # =========================================================================
    # 10a. Exact operator_min_depth == depth ADMITs (verdict L17924, termination L18089, assent L10921, child/fw 0x07 L20278/L20337)
    #      + termination wrong-branch (L18080 x2) & ward arbiter (L18104 x2) + contract neutrality (L17653, L17666, L17721, L17755 x2)
    # =========================================================================
    fx_v10 = rm._contract_fx()
    k_m10 = _kp("d26m-s10-mod")
    c_v10 = copy.deepcopy(fx_v10["bundle"]["contract"])
    c_v10["moderation"] = {"moderator_key": k_m10["xonly"], "moderator_kind": "agent", "rules_sha256": _h32("d26m-s10-r")}
    v10_ok = sl.sign_envelope({
        "contract_id": sl.object_id(c_v10), "genesis": GENESIS_MAIN, "grant_id": sl.object_id(fx_v10["bundle"]["grants"][0]["payload"]),
        "network": "main", "ordinal": 1, "request_salted_sha256": _h32("d26m-s10-rq"),
        "response_salted_sha256": _h32("d26m-s10-rs"), "rules_sha256": _h32("d26m-s10-r"),
        "tip_height": 750000, "type": "seallink-verdict/1", "violated_rule": "rule-1",
    }, [k_m10["sk"]])
    # Verdict anchor at tip - h + 1 == 3 with operator_min_depth == 3 -> ADMIT (kills L17924 < -> <=!)
    ch_v10_eq = copy.deepcopy(fx_v10["chain"])
    v10_anc = _h32("d26m-s10-vanc")
    ch_v10_eq["txs"][v10_anc] = {
        "confirmed_height": ch_v10_eq["tip_height"] - 2,
        "inputs": [sv.make_segwit_input(_h32("d26m-s10-vfund"), 0)],
        "opreturn_hex": sl.encode_opreturn(0x03, sl.signing_digest(v10_ok["payload"]).hex()).hex(),
        "outputs": {},
    }
    add("d26m-s10-verdict-exact-depth3-admit", ["SL-CONT-006", "SL-LDGR-015"], "verdict", {"anchor_txid": v10_anc, "chain": ch_v10_eq, "contract": c_v10, "operator_min_depth": 3, "verdict": v10_ok}, "ADMIT", None, "D26-FIX-10: verify_verdict anchor at exact depth == operator_min_depth (3) MUST ADMIT.")

    # Contract neutrality: window.not_before_height == 0 (L17653!), arbiter_or_both seal key overlap (L17666!), party signing_policy exact 8 keys (L17721!), party name_pin owner_policy overlap (L17755 x2!)
    c_nb0 = copy.deepcopy(c_v10)
    c_nb0["window"]["not_before_height"] = 0
    v10_nb0 = sl.sign_envelope({**v10_ok["payload"], "contract_id": sl.object_id(c_nb0)}, [k_m10["sk"]])
    add("d26m-s10-neutral-nb0-admit", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(fx_v10["chain"]), "contract": c_nb0, "verdict": v10_nb0}, "ADMIT", None, "D26-FIX-13: Contract with window.not_before_height==0 resolves formation height safely (kills nb > 0 -> >=).")

    k_ab_a, k_ab_arb = _kp("d26m-s10-aba"), _kp("d26m-s10-abarb")
    ab_pair10 = sl.canonical_branch_pair(k_m10["comp"], k_ab_a["comp"])
    c_ab_ov = copy.deepcopy(c_v10)
    c_ab_ov["seal"]["script_policy"] = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": ab_pair10["a"], "arbiter": k_ab_arb["comp"], "b": ab_pair10["b"]}}
    v10_ab = sl.sign_envelope({**v10_ok["payload"], "contract_id": sl.object_id(c_ab_ov)}, [k_m10["sk"]])
    add("d26m-s10-neutral-arbiter-or-both-seal-overlap-refuse", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(fx_v10["chain"]), "contract": c_ab_ov, "verdict": v10_ab}, "REFUSE", "WIRE_SIGNATURE", "D26-FIX-13: arbiter_or_both seal party key overlapping moderator_key MUST refuse WIRE_SIGNATURE.")

    pks8 = sorted([_kp(f"d26m-s10-p8-{i}")["xonly"] for i in range(8)])
    c_8k = copy.deepcopy(c_v10)
    c_8k["parties"][0]["signing_policy"] = {"m": 1, "pks": pks8}
    v10_8k = sl.sign_envelope({**v10_ok["payload"], "contract_id": sl.object_id(c_8k)}, [k_m10["sk"]])
    add("d26m-s10-neutral-party-8pks-admit", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(fx_v10["chain"]), "contract": c_8k, "verdict": v10_8k}, "ADMIT", None, "D26-FIX-13: Party signing_policy with exact 8 keys (<= 8 cap) MUST ADMIT.")

    # Party name_pin on-chain owner_policy overlaps moderator key (L17755 x2!)
    c_own_ov = copy.deepcopy(c_v10)
    c_own_ov["moderation"] = {"moderator_key": fx_v10["_keys"]["alice_own"]["xonly"], "moderator_kind": "agent", "rules_sha256": _h32("d26m-s10-r")}
    c_own_ov["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": fx_v10["_alice_owner_pol"], "registration": fx_v10["_alice_reg"]}
    v10_own_ov = sl.sign_envelope({**v10_ok["payload"], "contract_id": sl.object_id(c_own_ov)}, [fx_v10["_keys"]["alice_own"]["sk"]])
    add("d26m-s10-neutral-namepin-owner-overlap-refuse", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(fx_v10["chain"]), "contract": c_own_ov, "verdict": v10_own_ov}, "REFUSE", "WIRE_SIGNATURE", "D26-FIX-13: Party name_pin active owner_policy overlapping moderator_key MUST refuse WIRE_SIGNATURE.")

    # Termination: exact depth == 3 ADMIT (L18089!) + 0x08 wrong witness branch (L18080 x2!) + ward arbiter termination (L18104 x2!)
    c_t10 = copy.deepcopy(fx_v10["bundle"]["contract"])
    c_t10["parties"][0]["signing_policy"] = {"m": 1, "pks": [fx_v10["_keys"]["alice_gr"]["xonly"]]}
    tm_t10 = sl.sign_envelope({
        "contract_id": sl.object_id(c_t10), "genesis": GENESIS_MAIN, "issued_at": fx_v10["chain"]["now"] - 10,
        "network": "main", "reason": "done", "termination_branch": "either_party", "type": "seallink-termination/1",
    }, [fx_v10["_keys"]["alice_gr"]["sk"]])
    cseal_t10 = c_t10["seal"]
    ch_t10_eq = copy.deepcopy(fx_v10["chain"])
    stx_t10_eq = _h32("d26m-s10-stx-eq")
    ch_t10_eq["txs"][stx_t10_eq] = {
        "confirmed_height": ch_t10_eq["tip_height"] - 2,
        "inputs": [rm.make_policy_input(cseal_t10["txid"], cseal_t10["vout"], cseal_t10["script_policy"])],
        "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(tm_t10["payload"]).hex()).hex(),
        "outputs": {},
    }
    add("d26m-s10-term-exact-depth3-admit", ["SL-CONT-005", "SL-LDGR-015"], "termination", {"chain": ch_t10_eq, "contract": c_t10, "operator_min_depth": 3, "spend_txid": stx_t10_eq, "termination": tm_t10}, "ADMIT", None, "D26-FIX-10: verify_termination spend_txid at exact depth == operator_min_depth (3) MUST ADMIT.")

    # 0x08 spend with wrong witness branch on arbiter_or_both (arbiter termination spent via both_together witness -> CHAIN_FRAME_INVALID, L18080 x2!)
    k_t10_a, k_t10_b, k_t10_arb = _kp("d26m-s10-ta"), _kp("d26m-s10-tb"), _kp("d26m-s10-tarb")
    ab_t10 = sl.canonical_branch_pair(k_t10_a["comp"], k_t10_b["comp"])
    c_t10_ab = copy.deepcopy(c_t10)
    c_t10_ab["arbiter_signing_policy"] = {"m": 1, "pks": [k_t10_arb["xonly"]]}
    c_t10_ab["seal"]["script_policy"] = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": ab_t10["a"], "arbiter": k_t10_arb["comp"], "b": ab_t10["b"]}}
    tm_t10_arb = sl.sign_envelope({
        "contract_id": sl.object_id(c_t10_ab), "genesis": GENESIS_MAIN, "issued_at": fx_v10["chain"]["now"] - 10,
        "network": "main", "reason": "arb-wrong-br", "termination_branch": "arbiter", "type": "seallink-termination/1",
    }, [k_t10_arb["sk"]])
    ch_t10_wb = copy.deepcopy(fx_v10["chain"])
    _, ws_ab = sl.compile_script_policy(c_t10_ab["seal"]["script_policy"])
    assert ws_ab is not None
    ch_t10_wb["txs"][c_t10_ab["seal"]["txid"]]["outputs"][str(c_t10_ab["seal"]["vout"])]["script_pubkey_hex"] = _spk_hex(c_t10_ab["seal"]["script_policy"])
    stx_t10_wb = _h32("d26m-s10-stx-wb")
    fake_der = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
    ch_t10_wb["txs"][stx_t10_wb] = {
        "confirmed_height": ch_t10_wb["tip_height"] - 3,
        "inputs": [{"prev_txid": c_t10_ab["seal"]["txid"], "prev_vout": c_t10_ab["seal"]["vout"], "prevout_script_pubkey_hex": _spk_hex(c_t10_ab["seal"]["script_policy"]), "script_sig_hex": "", "witness": ["", fake_der, fake_der, "01", ws_ab.hex()]}],
        "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(tm_t10_arb["payload"]).hex()).hex(),
        "outputs": {},
    }
    add("d26m-s10-term-0x08-wrong-witness-branch-refuse", ["SL-CONT-005"], "termination", {"chain": ch_t10_wb, "contract": c_t10_ab, "spend_txid": stx_t10_wb, "termination": tm_t10_arb}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-13: 0x08 spend whose witness executes both_together while termination_branch=='arbiter' MUST refuse CHAIN_FRAME_INVALID.")

    # Ward guardian_approvals termination with unmatched ward_origin_id -> WIRE_SIGNATURE (L18104 x2!)
    of_t10w = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_t10w["origin_bundle"], of_t10w["chain"])
    oid_t10w = sl.object_id(of_t10w["origin_bundle"]["origin"]["payload"])
    ward_pin_10w = {"name": of_t10w["origin_bundle"]["name_binding"]["name"], "owner_policy": of_t10w["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_t10w["origin_bundle"]["name_binding"]["registration"]}
    c_t10_w = copy.deepcopy(c_t10)
    c_t10_w["parties"][0] = {"name_pin": ward_pin_10w, "party_id": c_t10["parties"][0]["party_id"], "role": c_t10["parties"][0]["role"], "ward_origin_id": _h32("d26m-s10-other-ward")}
    tm_t10_wp = {
        "contract_id": sl.object_id(c_t10_w), "genesis": GENESIS_MAIN,
        "guardian_context": {"event_class": "contract_assent", "origin_id": oid_t10w, "revision": 1, "ward_name": of_t10w["origin_bundle"]["name_binding"]["name"]},
        "issued_at": of_t10w["chain"]["now"] - 10, "network": "main", "reason": "ward-mismatch",
        "termination_branch": "either_party", "type": "seallink-termination/1",
    }
    gr0_t10w = of_t10w["origin_bundle"]["guardian_records"][0]["payload"]
    ga_dig_t10w = sl.guardian_approval_digest(tm_t10_wp, gr0_t10w["slot"], gr0_t10w["guardian"]["name"])
    tm_t10_w = {"guardian_approvals": [{"guardian_name": gr0_t10w["guardian"]["name"], "revision": 1, "signatures": _sig_set(ga_dig_t10w, of_t10w["_keys"]["g1_gr"]), "slot": gr0_t10w["slot"]}], "payload": tm_t10_wp}
    add("d26m-s10-term-ward-origin-mismatch-refuse", ["SL-CONT-005"], "termination", {"chain": copy.deepcopy(of_t10w["chain"]), "contract": c_t10_w, "origin_bundle": of_t10w["origin_bundle"], "termination": tm_t10_w, "trusted_origin_issuer_pins": of_t10w["trusted_origin_issuer_pins"]}, "REFUSE", "WIRE_SIGNATURE", "D26-FIX-13: Ward termination whose guardian_context.origin_id matches no contract party MUST refuse WIRE_SIGNATURE.")

    # Assent 0x02 batch anchor at exact depth == 3 ADMIT (kills L10921 < -> <=!)
    c_a10 = copy.deepcopy(fx_v10["bundle"]["contract"])
    as_a10 = fx_v10["bundle"]["contract_assents"][0]
    ch_a10_eq = copy.deepcopy(fx_v10["chain"])
    aa_tx10 = _h32("d26m-s10-aa02-eq")
    aa_c10 = sl.content_addr(as_a10)
    aa_r10, aa_bps10 = sl.build_log_batch_root([aa_c10, _h32("d26m-s10-aa-other")])
    ch_a10_eq["txs"][aa_tx10] = {"confirmed_height": ch_a10_eq["tip_height"] - 2, "inputs": [sv.make_segwit_input(_h32("d26m-s10-aafund"), 0)], "opreturn_hex": sl.encode_opreturn(0x02, aa_r10).hex(), "outputs": {}}
    add("d26m-s10-assent-exact-0x02-depth3-admit", ["SL-CONT-003", "SL-LDGR-015"], "assent", {"anchor_height": ch_a10_eq["tip_height"] - 2, "anchor_time": ch_a10_eq["now"] - 30, "assent": as_a10, "assent_anchor_txid": aa_tx10, "assent_batch_proof": aa_bps10[aa_c10], "chain": ch_a10_eq, "contract": c_a10, "operator_min_depth": 3}, "ADMIT", None, "D26-FIX-10: verify_assent 0x02 batch anchor at exact depth == operator_min_depth (3) MUST ADMIT.")

    # Invocation child 0x07 (L20278!) & framework 0x07 (L20337!) at exact depth == 3 ADMIT!
    fx_c10 = rm._contract_fx()
    c10_id = sl.object_id(fx_c10["bundle"]["contract"])
    c10_atx = _h32("d26m-s10-c07-eq")
    fx_c10["chain"]["txs"][c10_atx] = {"confirmed_height": fx_c10["chain"]["tip_height"] - 2, "inputs": [sv.make_segwit_input(_h32("d26m-s10-cfund"), 0)], "opreturn_hex": sl.encode_opreturn(0x07, c10_id).hex(), "outputs": {}}
    fx_c10["bundle"]["contract_anchor_txid"] = c10_atx
    add("d26m-s10-inv-child-0x07-exact-depth3-admit", ["SL-CONT-001", "SL-LDGR-015"], "invocation", {"actual_message_meta": fx_c10["actual_message_meta"], "bundle": fx_c10["bundle"], "chain": fx_c10["chain"], "executor_cfg": fx_c10["executor_cfg"], "invocation": fx_c10["invocation"], "journal": {"journal_id": _h32("d26m-s10-c07j")}, "operator_min_depth": 3}, "ADMIT", None, "D26-FIX-10: verify_invocation child 0x07 anchor at exact depth == operator_min_depth (3) MUST ADMIT.")

    # Framework 0x07 exact depth == 3 ADMIT (kills L20337!)
    fx_fw10 = rm._contract_fx()
    fw_c10 = copy.deepcopy(fx_fw10["bundle"]["contract"])
    fw_c10["contract_salt"] = _h32("d26m-s10-fw-salt")
    fw_c10_id = sl.object_id(fw_c10)
    ch_c10_fw = copy.deepcopy(fx_fw10["bundle"]["contract"])
    ch_c10_fw["framework_id"] = fw_c10_id
    ch_c10_fw_id = sl.object_id(ch_c10_fw)
    gp_fw10 = copy.deepcopy(fx_fw10["bundle"]["grants"][0]["payload"])
    gp_fw10["contract_id"] = ch_c10_fw_id
    rm._reanchor_grant(fx_fw10, gp_fw10)
    fx_fw10["invocation"] = sl.sign_envelope({**fx_fw10["invocation"]["payload"], "nonce": _h32("d26m-s10-fwn"), "proof_path": [{"grant_id": sl.object_id(gp_fw10), "issuance_txid": fx_fw10["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}]}, [fx_fw10["_keys"]["agent_req"]["sk"]])
    fw_as10 = [sl.sign_envelope({**a["payload"], "target_id": fw_c10_id}, [sk]) for a, sk in zip(fx_fw10["bundle"]["contract_assents"], [fx_fw10["_keys"]["alice_gr"]["sk"], fx_fw10["_keys"]["agent_req"]["sk"]])]
    ch_as10 = [sl.sign_envelope({**a["payload"], "target_id": ch_c10_fw_id}, [sk]) for a, sk in zip(fx_fw10["bundle"]["contract_assents"], [fx_fw10["_keys"]["alice_gr"]["sk"], fx_fw10["_keys"]["agent_req"]["sk"]])]
    fw10_atx = _h32("d26m-s10-fw07-eq")
    fx_fw10["chain"]["txs"][fw10_atx] = {"confirmed_height": fx_fw10["chain"]["tip_height"] - 2, "inputs": [sv.make_segwit_input(_h32("d26m-s10-fwfund"), 0)], "opreturn_hex": sl.encode_opreturn(0x07, fw_c10_id).hex(), "outputs": {}}
    fx_fw10["bundle"]["contract"] = ch_c10_fw
    fx_fw10["bundle"]["contract_assents"] = ch_as10
    fx_fw10["bundle"]["framework_contract"] = fw_c10
    fx_fw10["bundle"]["framework_assents"] = fw_as10
    fx_fw10["bundle"]["framework_anchor_txid"] = fw10_atx
    rm.attach_assent_anchors(fx_fw10["chain"], fx_fw10["bundle"], ch_as10, anchor_height=749500, tag="d26m-s10-fw-ch")
    rm.attach_assent_anchors(fx_fw10["chain"], fx_fw10["bundle"], fw_as10, anchor_height=749500, anchor_key="framework_assent_anchors", tag="d26m-s10-fw-fw")
    add("d26m-s10-inv-fw-0x07-exact-depth3-admit", ["SL-CONT-001", "SL-LDGR-015"], "invocation", {"actual_message_meta": fx_fw10["actual_message_meta"], "bundle": fx_fw10["bundle"], "chain": fx_fw10["chain"], "executor_cfg": fx_fw10["executor_cfg"], "invocation": fx_fw10["invocation"], "journal": {"journal_id": _h32("d26m-s10-fw07j")}, "operator_min_depth": 3}, "ADMIT", None, "D26-FIX-10: verify_invocation framework 0x07 anchor at exact depth == operator_min_depth (3) MUST ADMIT.")

    # =========================================================================
    # 10b. Journal recovery new_wt == prev_wt (L1652-1653), zero-debit halt in invocation + bearer_session (L1921..2073, L20039/20044, L23019..23075),
    #      invocation write_race="fence" on spent seal (L20657!), & non-witness-W issuance tx (L22141 x2!)
    # =========================================================================
    add(
        "d26m-s10-j-rec-new-wt-eq-prev-refuse",
        ["SL-GRNT-009"], "journal_cas_fence",
        {"append_body": {"boundary_header_time": 0, "boundary_height": 0, "fenced_at": 1795220010, "new_write_token": 1, "prev_write_token": 1}, "append_kind": "recovery", "chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d26m-s10-jrec")},
        "REFUSE", "WIRE_INTEGER",
        "D26-FIX-15: FencedJournal.append recovery with new_write_token == prev_write_token MUST refuse WIRE_INTEGER (kills <= -> <).",
    )

    # Zero-debit agent/session halt: 1st ADMIT + 2nd REFUSE QUOTA_EXCEEDED via multi_step_journal (kills L1921, L1922, L1932, L20039, L20044!)
    fx_zh = rm._contract_fx()
    q_zh1 = [{"kind": "seallink/count", "max": "1", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}]
    c_zh = copy.deepcopy(fx_zh["bundle"]["contract"])
    cl0_zh = copy.deepcopy(fx_zh["bundle"]["disclosed_clauses"]["0"]["clause"])
    cl0_zh["machine_terms"]["capabilities"][0]["quotas"] = copy.deepcopy(q_zh1)
    salt_zh = _h32("d26m-s10-zh-salt")
    c_zh["clause_commitments"] = [sl.clause_commit(salt_zh, cl0_zh)]
    cid_zh = sl.object_id(c_zh)
    now_zh = int(fx_zh["chain"]["now"])
    a0_zh = sl.sign_envelope({"expires_at": now_zh + 3600, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32("d26m-s10-zh-a0"), "party_id": c_zh["parties"][0]["party_id"], "party_role": c_zh["parties"][0]["role"], "target_id": cid_zh, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_zh["_keys"]["alice_gr"]["sk"]])
    a1_zh = sl.sign_envelope({"expires_at": now_zh + 3600, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32("d26m-s10-zh-a1"), "party_id": c_zh["parties"][1]["party_id"], "party_role": c_zh["parties"][1]["role"], "target_id": cid_zh, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_zh["_keys"]["agent_req"]["sk"]])
    gp_zh = copy.deepcopy(fx_zh["bundle"]["grants"][0]["payload"])
    gp_zh["contract_id"] = cid_zh
    gp_zh["capabilities"][0]["quotas"] = copy.deepcopy(q_zh1)
    rm._reanchor_grant(fx_zh, gp_zh)
    g_zh = fx_zh["bundle"]["grants"][0]
    gid_zh = sl.object_id(gp_zh)
    itx_zh = fx_zh["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    b_zh = {"contract": c_zh, "contract_assents": [a0_zh, a1_zh], "disclosed_clauses": {"0": {"clause": cl0_zh, "salt_hex": salt_zh}}, "grants": [g_zh]}
    rm.attach_assent_anchors(fx_zh["chain"], b_zh, [a0_zh, a1_zh], anchor_height=749500, tag="d26m-s10-zh")
    rm.normalize_chain_fixture(fx_zh["chain"])
    cfg_zh_h = c_zh["config_sha256"]
    inv_zh_start = sl.sign_envelope({**fx_zh["invocation"]["payload"], "action": "agent/session", "arguments": {"config_sha256": cfg_zh_h, "op": "start", "session_slot": "slot1"}, "nonce": _h32("d26m-s10-zn0"), "proof_path": [{"grant_id": gid_zh, "issuance_txid": itx_zh}], "target": "station:id/station-a:slot1"}, [fx_zh["_keys"]["agent_req"]["sk"]])
    inv_zh_h1 = sl.sign_envelope({**fx_zh["invocation"]["payload"], "action": "agent/session", "arguments": {"config_sha256": cfg_zh_h, "op": "halt", "session_slot": "slot1"}, "nonce": _h32("d26m-s10-zn1"), "proof_path": [{"grant_id": gid_zh, "issuance_txid": itx_zh}], "target": "station:id/station-a:slot1"}, [fx_zh["_keys"]["agent_req"]["sk"]])
    inv_zh_h2 = sl.sign_envelope({**fx_zh["invocation"]["payload"], "action": "agent/session", "arguments": {"config_sha256": cfg_zh_h, "op": "halt", "session_slot": "slot1"}, "nonce": _h32("d26m-s10-zn2"), "proof_path": [{"grant_id": gid_zh, "issuance_txid": itx_zh}], "target": "station:id/station-a:slot1"}, [fx_zh["_keys"]["agent_req"]["sk"]])
    inv_zh_cp = sl.sign_envelope({**fx_zh["invocation"]["payload"], "action": "agent/session", "arguments": {"config_sha256": cfg_zh_h, "op": "checkpoint", "session_slot": "slot1"}, "nonce": _h32("d26m-s10-zn3"), "proof_path": [{"grant_id": gid_zh, "issuance_txid": itx_zh}], "target": "station:id/station-a:slot1"}, [fx_zh["_keys"]["agent_req"]["sk"]])
    ecfg_zh = fx_zh["executor_cfg"]
    add(
        "d26m-s10-zero-debit-halt-inv-1st-admit-2nd-refuse",
        ["SL-GRNT-009"], "multi_step_journal",
        {
            "journal": {"journal_id": _h32("d26m-s10-zh-j")},
            "steps": [
                {"bundle": b_zh, "chain": fx_zh["chain"], "executor_cfg": ecfg_zh, "invocation": inv_zh_start, "kind": "invocation", "label": "start-exhaust-1of1", "want_verdict": "ADMIT"},
                {"bundle": b_zh, "chain": fx_zh["chain"], "executor_cfg": ecfg_zh, "invocation": inv_zh_cp, "kind": "invocation", "label": "checkpoint-refused-when-exhausted", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
                {"bundle": b_zh, "chain": fx_zh["chain"], "executor_cfg": ecfg_zh, "invocation": inv_zh_h1, "kind": "invocation", "label": "halt-1-admit", "want_verdict": "ADMIT"},
                {"bundle": b_zh, "chain": fx_zh["chain"], "executor_cfg": ecfg_zh, "invocation": inv_zh_h2, "kind": "invocation", "label": "halt-2-refuse-quota", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D26-FIX-16 (P2-S5-02): agent/session op='halt' zero-debit ceiling allows 1st halt after exhausted starts quota and refuses 2nd halt with QUOTA_EXCEEDED.",
    )

    # Zero-debit halt via session_lifecycle bearer_session (kills L2070-2073, L23019, L23030, L23073, L23075!)
    so_bzh = sl.sign_envelope({
        "exp": now_zh + 600, "executor": {"key": ecfg_zh["key"], "name": ecfg_zh["name"]},
        "genesis": GENESIS_MAIN, "iat": now_zh - 10, "network": "main", "nonce": _h32("d26m-s10-bzh-n"),
        "op": "open", "proof_path": [{"grant_id": gid_zh, "issuance_txid": itx_zh}],
        "quotas": copy.deepcopy(q_zh1),
        "slot_binding": "station:id/station-a:slot1", "type": "seallink-session-open/1",
    }, [fx_zh["_keys"]["agent_req"]["sk"]])
    add(
        "d26m-s10-zero-debit-halt-bearer-1st-admit-2nd-refuse",
        ["SL-GRNT-013"], "session_lifecycle",
        {
            "executor_cfg": ecfg_zh,
            "journal": {"journal_id": _h32("d26m-s10-bzh-j")},
            "steps": [
                {"bundle": b_zh, "chain": fx_zh["chain"], "expect_bearer_token": True, "kind": "session_open", "label": "open-zh", "session_open": so_bzh, "want_verdict": "ADMIT"},
                {"action": "agent/session", "arguments": {"config_sha256": cfg_zh_h, "op": "start", "session_slot": "slot1"}, "chain": fx_zh["chain"], "contract_env": c_zh, "disclosed_clauses": b_zh["disclosed_clauses"], "grant_env": g_zh, "kind": "bearer_session", "label": "bs-start-1of1", "slot_binding": "station:id/station-a:slot1", "target": "station:id/station-a:slot1", "token": "__FROM_OPEN__", "want_verdict": "ADMIT"},
                {"action": "agent/session", "arguments": {"config_sha256": cfg_zh_h, "op": "checkpoint", "session_slot": "slot1"}, "chain": fx_zh["chain"], "contract_env": c_zh, "disclosed_clauses": b_zh["disclosed_clauses"], "grant_env": g_zh, "kind": "bearer_session", "label": "bs-cp-refused-when-exhausted", "slot_binding": "station:id/station-a:slot1", "target": "station:id/station-a:slot1", "token": "__FROM_OPEN__", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
                {"action": "agent/session", "arguments": {"config_sha256": cfg_zh_h, "op": "halt", "session_slot": "slot1"}, "chain": fx_zh["chain"], "contract_env": c_zh, "disclosed_clauses": b_zh["disclosed_clauses"], "grant_env": g_zh, "kind": "bearer_session", "label": "bs-halt-1", "slot_binding": "station:id/station-a:slot1", "target": "station:id/station-a:slot1", "token": "__FROM_OPEN__", "want_verdict": "ADMIT"},
                {"action": "agent/session", "arguments": {"config_sha256": cfg_zh_h, "op": "halt", "session_slot": "slot1"}, "chain": fx_zh["chain"], "contract_env": c_zh, "disclosed_clauses": b_zh["disclosed_clauses"], "grant_env": g_zh, "kind": "bearer_session", "label": "bs-halt-2-refuse", "slot_binding": "station:id/station-a:slot1", "target": "station:id/station-a:slot1", "token": "__FROM_OPEN__", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D26-FIX-16 (P2-S5-02): Bearer session agent/session op='halt' zero-debit ceiling allows 1st halt and refuses 2nd halt with QUOTA_EXCEEDED.",
        module="bearer-sessions",
    )

    # Authenticated invocation with write_race="fence" hitting spent seal -> JOURNAL_FENCED on overlay.commit() (kills L20657!)
    fx_wr = rm._base_invocation_fixture()
    sp_wr_op = fx_wr["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
    sp_wr_tx = _h32("d26m-s10-wr-sp")
    fx_wr["chain"]["txs"][sp_wr_op["txid"]]["outputs"][str(sp_wr_op["vout"])]["spent_by_txid"] = sp_wr_tx
    sp_wr_bh = next((bh for bh, hh in fx_wr["chain"]["blocks"].items() if hh == 749999), _h32("d26m-s10-wr-bh"))
    fx_wr["chain"]["blocks"][sp_wr_bh] = 749999
    fx_wr["chain"]["txs"][sp_wr_tx] = {"block_hash": sp_wr_bh, "block_time": 1795219984, "confirmed_height": 749999, "inputs": [rm.make_policy_input(sp_wr_op["txid"], sp_wr_op["vout"], sp_wr_op["script_policy"])], "outputs": {}}
    _materialize_opreturn_outputs(fx_wr["chain"])
    j_wr_id = _h32("d26m-s10-wr-j")
    ew_wr = {"active_write_token": 1, "commitment": sl.journal_commit_init(j_wr_id, "main", GENESIS_MAIN), "journal_id": j_wr_id, "pos": 0}
    add("d26m-s10-inv-spent-seal-write-race-fence-refuse", ["SL-GRNT-008"], "invocation", {"actual_message_meta": fx_wr["actual_message_meta"], "bundle": fx_wr["bundle"], "chain": fx_wr["chain"], "executor_cfg": fx_wr["executor_cfg"], "external_witness": ew_wr, "invocation": fx_wr["invocation"], "journal": {"journal_id": j_wr_id}, "write_race": "fence", "write_token": 1}, "REFUSE", "JOURNAL_FENCED", "D26-FIX-15: Authenticated invocation committing buffered SEAL_SPENT closure against fenced external CAS witness MUST refuse JOURNAL_FENCED.", normalize_chain=False)

    # Non-witness-W issuance tx on bearer session_open -> CHAIN_TX_CONSTRUCTION (kills L22141 x2!)
    fx_iw = rm._base_invocation_fixture()
    itx_iw = fx_iw["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_iw["chain"]["txs"][itx_iw]["inputs"] = [{"prev_txid": _h32("d26m-s10-iw-p"), "prev_vout": 0, "script_sig_hex": "00", "witness": []}]
    k_iw_auth = _kp("d26m-s10-iw-auth")
    gp_iw = copy.deepcopy(fx_iw["bundle"]["grants"][0]["payload"])
    gp_iw["recipient"] = {"key": k_iw_auth["xonly"], "mode": "key"}
    q_iw = [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "calls", "window": "term"}]
    gp_iw["capabilities"][0]["quotas"] = q_iw
    rm._reanchor_grant(fx_iw, gp_iw)
    so_iw = sl.sign_envelope({"exp": fx_iw["chain"]["now"] + 600, "executor": {"key": fx_iw["executor_cfg"]["key"], "name": fx_iw["executor_cfg"]["name"]}, "genesis": GENESIS_MAIN, "iat": fx_iw["chain"]["now"] - 10, "network": "main", "nonce": _h32("d26m-s10-iw-n"), "op": "open", "proof_path": [{"grant_id": sl.object_id(gp_iw), "issuance_txid": itx_iw}], "quotas": q_iw, "slot_binding": "mailbox:id/alice:work", "type": "seallink-session-open/1"}, [k_iw_auth["sk"]])
    add("d26m-s10-session-open-issuance-no-witness-w-refuse", ["SL-GRNT-013", "SL-LDGR-005"], "session_lifecycle", {"executor_cfg": fx_iw["executor_cfg"], "journal": {"journal_id": _h32("d26m-s10-iw-j")}, "manifests": fx_iw["bundle"]["manifests"], "steps": [{"bundle": fx_iw["bundle"], "chain": fx_iw["chain"], "kind": "session_open", "label": "bad-wit-w", "session_open": so_iw, "want_refusal": "CHAIN_TX_CONSTRUCTION", "want_verdict": "REFUSE"}]}, "ADMIT", None, "D26-FIX-16: session_open with issuance tx failing Witness Profile W MUST refuse CHAIN_TX_CONSTRUCTION.", module="bearer-sessions")

    # =========================================================================
    # 10c. Federation (L23948, L23959, L23975 x2, L24290, L23806 no trusted_peers) + Migration ward GUARDIAN_QUORUM_UNMET (L23542 x2)
    # =========================================================================
    fb10_nm = mc6._mk_fed_fx("d26m-s10-fnm")
    pol_fnm = {**copy.deepcopy(fb10_nm["policy"]), "local_executor_name": "id/wrong-exec"}
    add("d26m-s10-fed-wrong-le-name-refuse", ["SL-SERV-004"], "federation", {"chain": fb10_nm["chain"], "grant": fb10_nm["grant"], "journal": fb10_nm["journal"], "peer_ctx": fb10_nm["peer_ctx"], "policy": pol_fnm}, "REFUSE", "GRANT_EXECUTOR_MISMATCH", "D26-FIX-16: Federation policy with mismatched local_executor_name MUST refuse GRANT_EXECUTOR_MISMATCH.", module="federated-screening")
    pol_empty_nm = {**copy.deepcopy(fb10_nm["policy"]), "local_executor_name": ""}
    add("d26m-s10-fed-empty-le-name-refuse", ["SL-SERV-004"], "federation", {"chain": fb10_nm["chain"], "grant": fb10_nm["grant"], "journal": fb10_nm["journal"], "peer_ctx": fb10_nm["peer_ctx"], "policy": pol_empty_nm}, "REFUSE", "FEDERATION_POLICY_DENIED", "D26-FIX-16: Federation policy with empty local_executor_name MUST refuse FEDERATION_POLICY_DENIED.", module="federated-screening")
    pol_ecfg_nm = {**copy.deepcopy(fb10_nm["policy"]), "executor_cfg": {"key": fb10_nm["policy"]["local_executor_key"], "name": "id/conflict-exec"}}
    add("d26m-s10-fed-ecfg-name-conflict-refuse", ["SL-SERV-004"], "federation", {"chain": fb10_nm["chain"], "grant": fb10_nm["grant"], "journal": fb10_nm["journal"], "peer_ctx": fb10_nm["peer_ctx"], "policy": pol_ecfg_nm}, "REFUSE", "GRANT_EXECUTOR_MISMATCH", "D26-FIX-16: Federation policy with executor_cfg.name conflicting with local_executor_name MUST refuse GRANT_EXECUTOR_MISMATCH.", module="federated-screening")
    # Duplicate screening quota 4-tuple with EQUAL max == max (kills L24290 < -> <=!)
    fb10_eq = mc6._mk_fed_fx("d26m-s10-feq")
    gp_feq = copy.deepcopy(fb10_eq["_gp"])
    q_feq = gp_feq["capabilities"][0]["quotas"][0]
    gp_feq["capabilities"] = [copy.deepcopy(gp_feq["capabilities"][0]), copy.deepcopy(gp_feq["capabilities"][0])]
    g_feq = sl.sign_envelope(gp_feq, [fb10_eq["_alice_gr"]["sk"]])
    gid_feq = sl.object_id(gp_feq)
    itx_feq = fb10_eq["peer_ctx"]["issuance_txid"]
    fb10_eq["chain"]["txs"][itx_feq]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(g_feq), "grant_id": gid_feq, "type": "seallink-issuance/1"}).hex()).hex()
    fb10_eq["chain"]["txs"][itx_feq].pop("opreturns", None)
    add("d26m-s10-fed-dup-equal-max-admit", ["SL-SERV-004"], "federation", {"chain": fb10_eq["chain"], "grant": g_feq, "journal": fb10_eq["journal"], "peer_ctx": fb10_eq["peer_ctx"], "policy": fb10_eq["policy"]}, "ADMIT", None, "D26-FIX-16: Duplicate screening quota 4-tuple with equal max MUST ADMIT (kills < -> <=).", module="federated-screening")

    # =========================================================================
    # 10d. Transport canonicalization (L494, L522-529), p256 negated pair (L745), root-rotate (L18650),
    #      nonce scope="grant" core ADMIT (L2769), chain_obs mtp==0 + bt={"0":1} (L3464), Tier-2 SPV (L16923-16927, L17523),
    #      & ref validate_locator_uri + _validate_nostr_nip19 portable vectors!
    # =========================================================================
    fx_st10 = rm._base_invocation_fixture()
    for tag_ep, tr_ep, ep1, ep2 in [
        ("ipv6-brack", "https-tls-spki", "https://[2606:2800:220:1::1]:443", "https://[2606:2800:0220:0001::1]"),
        ("host-port", "xmpp", "example.org:5222/room", "example.org:5222/room"),
        ("host-slash", "https-tls-spki", "https://example.org:443/", "https://example.org"),
    ]:
        tk_ep = _h32(f"d26m-s10-tk-{tag_ep}")
        st_ep1 = sl.sign_envelope({
            "genesis": GENESIS_MAIN, "issuer": {"name": "id/alice", "owner_policy": fx_st10["_alice_owner_pol"], "registration": fx_st10["_alice_reg"]},
            "network": "main", "not_after": fx_st10["chain"]["now"] + 3600, "not_before": fx_st10["chain"]["now"] - 60, "seq": 1,
            "statement_kind": "transport-binding", "subject": {"endpoint": ep1, "key_alg": "sha256-spki", "key_hex": tk_ep, "transport": tr_ep}, "type": "seallink-statement/1",
        }, [fx_st10["_keys"]["alice_gr"]["sk"]])
        st_ep2 = sl.sign_envelope({
            "genesis": GENESIS_MAIN, "issuer": {"name": "id/alice", "owner_policy": fx_st10["_alice_owner_pol"], "registration": fx_st10["_alice_reg"]},
            "network": "main", "not_after": fx_st10["chain"]["now"] + 3600, "not_before": fx_st10["chain"]["now"] - 60, "seq": 2,
            "statement_kind": "transport-binding", "subject": {"endpoint": ep2, "key_alg": "sha256-spki", "key_hex": tk_ep, "transport": tr_ep}, "type": "seallink-statement/1",
        }, [fx_st10["_keys"]["alice_gr"]["sk"]])
        add(
            f"d26m-s10-stmt-canon-{tag_ep}-admit",
            ["SL-IDEN-012"], "multi_step_journal",
            {
                "journal": {"journal_id": _h32(f"d26m-s10-epj-{tag_ep}")},
                "steps": [
                    {"chain": copy.deepcopy(fx_st10["chain"]), "is_foreign_service": False, "kind": "statement", "label": "s1", "statement": st_ep1, "want_verdict": "ADMIT"},
                    {"chain": copy.deepcopy(fx_st10["chain"]), "is_foreign_service": False, "kind": "statement", "label": "s2-same-canon-scope", "statement": st_ep2, "want_verdict": "ADMIT"},
                ],
            },
            "ADMIT", None,
            f"D26-FIX-03 (H-S1-08): Canonicalized transport-binding endpoints ({ep1} vs {ep2}) share scope and advance seq cleanly.",
        )

    # DeviceThresholdPolicy p256 negated pair (02X / 03X) on Grant.recipient -> WIRE_SIGNATURE (kills L745!)
    p256_pk = sl.p256_compressed_pubkey(bytes.fromhex(_h32("d26m-s10-p256")))
    p256_neg = ("03" if p256_pk.startswith("02") else "02") + p256_pk[2:]
    gp_p256_neg = copy.deepcopy(fx_st10["bundle"]["grants"][0]["payload"])
    gp_p256_neg["recipient"] = {"mode": "group", "threshold": {"alg": "p256", "m": 1, "pks": sorted([p256_pk, p256_neg])}}
    g_p256_neg = sl.sign_envelope(gp_p256_neg, [fx_st10["_keys"]["alice_gr"]["sk"]])
    add("d26m-s10-p256-negated-device-policy-refuse", ["SL-WIRE-005"], "raw_wire", {"expected_type": "seallink-grant/1", "object": g_p256_neg}, "REFUSE", "WIRE_SIGNATURE", "D26-FIX-01 (H-S1-01): DeviceThresholdPolicy with negated P-256 point pair (02X/03X) MUST refuse WIRE_SIGNATURE.")

    # root-rotate statement (kills L18650!)
    stmt_rr = sl.sign_envelope({
        "genesis": GENESIS_MAIN, "issuer": {"name": "id/alice", "owner_policy": fx_st10["_alice_owner_pol"], "registration": fx_st10["_alice_reg"]},
        "network": "main", "not_after": fx_st10["chain"]["now"] + 3600, "not_before": fx_st10["chain"]["now"] - 60, "seq": 1, "statement_kind": "root-rotate",
        "subject": {"host_id": "id/mail-host-a", "new_role_policy": {"m": 1, "pks": [_kp("d26m-s10-rrnew")["xonly"]]}}, "type": "seallink-statement/1",
    }, [fx_st10["_keys"]["alice_gr"]["sk"]])
    add("d26m-s10-stmt-root-rotate-admit", ["SL-IDEN-005"], "statement", {"chain": copy.deepcopy(fx_st10["chain"]), "expected_policy": {"m": 1, "pks": [fx_st10["_keys"]["alice_gr"]["xonly"]]}, "journal": {"journal_id": _h32("d26m-s10-rrj")}, "local_host_id": "id/mail-host-a", "statement": stmt_rr}, "ADMIT", None, "D26-FIX-16: root-rotate statement signed by active link.grant MUST ADMIT.")

    # Core-only Step 7b: nonce with scope="invocation" ADMITS (kills L2769 and->or!)
    add("d26m-s10-step7b-nonce-invocation-core-admit", ["SL-WIRE-017"], "raw_wire", {"enabled_modules": ["core"], "object": {"body": {"expires_at": 1770000300, "invocation_id": _h32("d26m-s10-ng-r"), "nonce": _h32("d26m-s10-ng-n"), "scope": "invocation"}, "journal_id": _h32("d26m-s10-ng-j"), "kind": "nonce", "pos": 1, "prev_commitment": _h32("d26m-s10-ng-p"), "type": "seallink-journal-entry/1"}}, "ADMIT", None, "D26-FIX-02: Core-only Step 7b MUST ADMIT journal nonce entry with scope='invocation'.")

    # check_chain_observation: tip_median_time_past == 0 with block_times["0"] == 1 -> CHAIN_CLOCK_ERROR (kills L3464 >= -> >!)
    ch_mtp0 = copy.deepcopy(fx_st10["chain"])
    t_h0 = ch_mtp0["tip_hash"]
    ch_mtp0.update({"best_header_height": 5, "block_times": {"0": 1}, "blocks": {t_h0: 5}, "clock_watermark": 0, "comparison_peers": [{"hash_at_tip": t_h0, "healthy": True, "height": 5, "id": "peer-1"}], "names": {}, "now": 100, "observation_bracket": {"consistent": True, "end": {"hash": t_h0, "height": 5}, "start": {"hash": t_h0, "height": 5}}, "tip_first_sight": 100, "tip_header_time": 100, "tip_height": 5, "tip_median_time_past": 0, "txs": {}})
    add("d26m-s10-obs-mtp0-bt-exceeds-refuse", ["SL-LDGR-015"], "chain_obs", {"chain": ch_mtp0}, "REFUSE", "CHAIN_CLOCK_ERROR", "D26-FIX-11: block_times['0']=1 exceeding tip_median_time_past=0 MUST refuse CHAIN_CLOCK_ERROR (kills >= 0 -> > 0).", normalize_chain=False, allow_malformed_chain=True)

    # Tier-2 SPV _compile_t2_owner_spk_or_unk (L16923): P2WPKH unknown_unspent_spk on cursor -> ADMIT!
    k_t10 = _kp("d26m-s10-t2")
    pol_t10 = {"kind": "key", "pk": k_t10["comp"]}
    hdr0_10 = bd13._mine_regtest_hdr(1, b"\x00" * 32, bytes.fromhex(GENESIS_REGTEST)[::-1], 1795219900)
    h0_10 = sl.sha256(sl.sha256(hdr0_10))
    pr_10_1, hdr1_10 = bd11._build_synthetic_spv_proof("d26m-s10-t2u1", pol_t10, [k_t10["sk"]], "id/d26m-s10-t2", "{}", block_height=1, op_kind="NAME_UPDATE", new_owner_pol=pol_t10, prev_block_hash_le=h0_10, block_time=1795220000, sighash_byte=0x01)
    h1_10 = sl.sha256(sl.sha256(hdr1_10))
    pr_10_2, hdr2_10 = bd11._build_synthetic_spv_proof("d26m-s10-t2u2", pol_t10, [k_t10["sk"]], "id/d26m-s10-t2", "{}", block_height=2, op_kind="NAME_UPDATE", new_owner_pol=pol_t10, prev_raw_override=bytes.fromhex(pr_10_1["tx_hex"]), prev_vout=0, prev_block_hash_le=h1_10, block_time=1795220060, sighash_byte=0x01)
    u1_tx10 = sl.parse_raw_tx(bytes.fromhex(pr_10_1["tx_hex"]))["txid"]
    unk_pol_10 = {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex(pol_t10)}
    cur_t10 = {"at_height_snapshot": {"at_height": 0, "custody_broken": False, "height": 0, "owner_policy": pol_t10, "tip_value_validated": True, "writer_verified": True}, "custody_broken": False, "entries_seen": 1, "h_seg": 0, "height": 1, "last_block_hash": h1_10[::-1].hex(), "last_tx_index": 1, "name": "id/d26m-s10-t2", "owner_policy": unk_pol_10, "registration": {"txid": u1_tx10, "vout": 0}, "registration_height": 0, "tip_value_validated": True, "txid": u1_tx10, "vout": 0, "writer_verified": True}
    pg_t10 = {**bd13._mk_t2_page("id/d26m-s10-t2", [pr_10_2], headers=[{"header_hex": hdr1_10.hex(), "height": 1}, {"header_hex": hdr2_10.hex(), "height": 2}], cursor_height=1, cursor_txid=u1_tx10, cursor_vout=0, cursor_owner_policy=unk_pol_10, has_more=False), "final_owner_policy": pol_t10, "genesis": GENESIS_REGTEST}
    add("d26m-s10-t2-unknown-spk-p2wpkh-admit", ["SL-ARTF-005"], "tier2_name_history", {"at_height": 0, "current_time": 1795220120, "expected_cursor": cur_t10, "expected_owner_policy": pol_t10, "page": pg_t10, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": {"block_hash": h1_10[::-1].hex(), "epoch_start_time": 1795219900, "height": 1, "nbits_hex": "207fffff", "recent_11_times": [1795219900, 1795220000]}}, "ADMIT", None, "D26-FIX-12: Tier-2 cursor unknown_unspent_spk P2WPKH MUST ADMIT.", module="artifact-notarization")

    # Portable ref validate_locator_uri + _validate_nostr_nip19 vectors via seallink-card/1 raw_wire!
    def _mk_card10(*, transports: list[dict[str, str]] | None = None, locators: list[str] | None = None) -> dict[str, Any]:
        c10: dict[str, Any] = {"contact": "", "display": "Alice", "kind": "person", "name": "id/alice", "network": "main", "relays": [], "replaces": 0, "role": "", "seq": 1, "transports": transports or [], "type": "seallink-card/1"}
        if locators is not None:
            c10["avatar"] = {"bytes": 1024, "locators": locators, "mime": "image/png", "sha256": _h32("d26m-s10-av")}
        return c10

    for tag_lu, uri_v, want_v, want_c in [
        ("custom-ok", "custom://example.com:8080/ok", "ADMIT", None),
        ("custom-frag", "custom://example.com/a#frag", "REFUSE", "WIRE_STRING"),
        ("custom-userinfo", "custom://user@example.com/a", "REFUSE", "WIRE_MEMBER"),
        ("custom-badpct", "custom://example.com/%ZZ", "REFUSE", "WIRE_STRING"),
        ("custom-ssrf-ip", "custom://169.254.169.254/a", "REFUSE", "WIRE_STRING"),
        ("custom-ssrf-lh", "custom://localhost/a", "REFUSE", "WIRE_STRING"),
        ("custom-ssrf-meta", "custom://metadata/a", "REFUSE", "WIRE_STRING"),
        ("custom-dotseg", "custom://example.com/a/../b", "REFUSE", "WIRE_STRING"),
        ("magnet-xpe", "magnet:?xt=urn:btih:" + ("aa" * 20) + "&x.pe=1.2.3.4:80", "REFUSE", "WIRE_STRING"),
        ("magnet-xpe0", "magnet:?xt=urn:btih:" + ("aa" * 20) + "&x.pe.0=1.2.3.4:80", "REFUSE", "WIRE_STRING"),
        ("magnet-tr", "magnet:?xt=urn:btih:" + ("aa" * 20) + "&tr=https://tracker.example", "REFUSE", "WIRE_STRING"),
        ("bare-lh-port", "localhost:8080", "REFUSE", "WIRE_STRING"),
        ("bare-meta-port", "metadata.google.internal:80", "REFUSE", "WIRE_MEMBER"),
        ("bare-local-port", "host.local:80", "REFUSE", "WIRE_STRING"),
    ]:
        add(f"d26m-s10-loc-{tag_lu}", ["SL-WIRE-012"], "raw_wire", {"expected_type": "seallink-card/1", "object": _mk_card10(locators=[uri_v])}, want_v, want_c, f"D26-FIX-03: Card avatar LocatorUri '{uri_v}' MUST return {want_v}/{want_c}.")

    # Card NIP-19 invalid checksum/length/uppercase -> exercises seallink_ref._validate_nostr_nip19!
    for tag_n19, ep_n19, want_v, want_c in [
        ("bad-chk", "npub1" + ("q" * 58), "REFUSE", "WIRE_STRING"),
        ("short", "npub1qqqq", "REFUSE", "WIRE_STRING"),
        ("upper-mix", "NPUB1" + ("q" * 58), "REFUSE", "WIRE_STRING"),
    ]:
        add(f"d26m-s10-nip19-{tag_n19}", ["SL-WIRE-012"], "raw_wire", {"expected_type": "seallink-card/1", "object": _mk_card10(transports=[{"address": ep_n19, "transport": "nostr"}])}, want_v, want_c, f"D26-FIX-03: Card nostr address '{ep_n19}' MUST return {want_v}/{want_c}.")


def _add_sec11_origin_automaton_and_role_boundaries(add: Callable[..., None]) -> None:
    """Section 11: trace_slot/tx_bt h==h_origin, verify_ward_approvals & incoming assent exact boundaries, resolve_role_policy uh==recent_block_height, 0x0b(log_seal) multi-break min_hc, & origin automaton max_history_steps / operator_min_depth / emancipation exact boundaries."""
    import build_draft11_suite as bd11
    import build_draft24_suite as bd24

    # =========================================================================
    # 11a. trace_slot & _tx_bt exact h == h_origin ADMIT (L7467, L9825, L10066, L10142, L10282)
    # =========================================================================
    of_ho = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_ho["origin_bundle"], of_ho["chain"])
    h_orig_0 = int(of_ho["chain"]["txs"][of_ho["origin_bundle"]["origin_anchor_txid"]]["confirmed_height"])
    # Place 0x12 initial activation at exact h == h_origin -> ADMIT_WARD (kills L9810 < -> <=!)
    ch_ho = copy.deepcopy(of_ho["chain"])
    gr0_ho = of_ho["origin_bundle"]["guardian_records"][0]["payload"]
    s1_tx_ho = gr0_ho["prev_outpoint"]["txid"]
    act_tx_ho = ch_ho["txs"][s1_tx_ho]["outputs"][str(gr0_ho["prev_outpoint"]["vout"])].get("spent_by_txid")
    if act_tx_ho and act_tx_ho in ch_ho["txs"]:
        ch_ho["txs"][act_tx_ho]["confirmed_height"] = h_orig_0
    rm.normalize_chain_fixture(ch_ho)
    add("d26m-s11-trace-slot-act-at-horigin-admit", ["SL-ORIG-002", "SL-ORIG-003"], "origin_status", {"chain": ch_ho, "expect_slot_states": {"1": "zero_authority"}, "origin_bundle": copy.deepcopy(of_ho["origin_bundle"]), "trusted_origin_issuer_pins": of_ho["trusted_origin_issuer_pins"]}, "ADMIT_WARD", None, "D26-FIX-09: Slot 0x12 initial activation confirmed at exact h == h_origin MUST NOT contest-burn slot 1 (kills < -> <=).", normalize_chain=False)

    # Roster update 0x0f confirmed at exact h == h_origin (kills L10282!)
    of_ro = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_ro["origin_bundle"], of_ro["chain"])
    ch_ro = copy.deepcopy(of_ro["chain"])
    h_orig_ro = int(ch_ro["txs"][of_ro["origin_bundle"]["origin_anchor_txid"]]["confirmed_height"])
    gp_ro = of_ro["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    rseal_ro = gp_ro["roster_seal"]
    vac_pol_ro = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(gp_ro["disposer_pk"], gp_ro["arbiter_pk"])}
    rr_p = {
        "arbiter_pk": gp_ro["arbiter_pk"],
        "challenger_pk": gp_ro["challenger_pk"],
        "disposer_pk": gp_ro["disposer_pk"],
        "effective_delay_blocks": 144,
        "genesis": GENESIS_MAIN,
        "issuer": copy.deepcopy(of_ro["origin_bundle"]["origin"]["payload"]["issuer"]),
        "network": "main",
        "next_roster_policy": vac_pol_ro,
        "next_roster_vout": 0,
        "origin_id": sl.object_id(of_ro["origin_bundle"]["origin"]["payload"]),
        "prev_revision": 1,
        "prev_roster_outpoint": {"txid": rseal_ro["txid"], "vout": rseal_ro["vout"]},
        "quorums": {k: {"den": 1, "min": 1, "num": 1} for k in ("routine_read", "effect_grant", "contract_assent", "custody_change")},
        "revision": 2,
        "revision_size": 1,
        "slots": [{"action": "new_vacant", "new_vacant_policy": vac_pol_ro, "new_vacant_vout": 1, "slot": 1}],
        "type": "seallink-guardian-roster/1",
    }
    rr_env = sl.sign_envelope(rr_p, [of_ro["_keys"]["reg_cred"]["sk"]])
    rr_tx = _h32("d26m-s11-ro-tx")
    ch_ro["txs"][rseal_ro["txid"]]["confirmed_height"] = h_orig_ro - 5
    ch_ro["txs"][rseal_ro["txid"]]["outputs"][str(rseal_ro["vout"])]["spent_by_txid"] = rr_tx
    ch_ro["txs"][rr_tx] = {"confirmed_height": h_orig_ro, "inputs": [rm.make_policy_input(rseal_ro["txid"], rseal_ro["vout"], rseal_ro["script_policy"])], "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(rr_env)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pol_ro)}, "1": {"script_pubkey_hex": _spk_hex(vac_pol_ro)}}}
    ob_ro = {**copy.deepcopy(of_ro["origin_bundle"]), "roster_records": [rr_env]}
    rm.normalize_chain_fixture(ch_ro)
    add("d26m-s11-roster-0x0f-at-horigin-admit", ["SL-ORIG-005"], "origin_status", {"chain": ch_ro, "origin_bundle": ob_ro, "trusted_origin_issuer_pins": of_ro["trusted_origin_issuer_pins"]}, "ADMIT_WARD", None, "D26-FIX-09: Roster 0x0f update confirmed at exact h == h_origin MUST ADMIT_WARD (kills L10282 < -> <=).", normalize_chain=False)

    # =========================================================================
    # 11b. verify_ward_approvals exact retired_before_height == recent_blk_h (L10639)
    # =========================================================================
    of_wb = rm._base_origin_fixture()
    _activate_slot2(of_wb)
    rm.ensure_guardian_assent_anchors(of_wb["origin_bundle"], of_wb["chain"])
    rm.normalize_chain_fixture(of_wb["chain"])
    now_wb = int(of_wb["chain"]["now"])
    gr0_wb = of_wb["origin_bundle"]["guardian_records"][0]["payload"]
    gr1_wb = of_wb["origin_bundle"]["guardian_records"][1]["payload"]
    oid_wb = sl.object_id(of_wb["origin_bundle"]["origin"]["payload"])
    ward_pin_wb = {"name": of_wb["origin_bundle"]["name_binding"]["name"], "owner_policy": of_wb["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_wb["origin_bundle"]["name_binding"]["registration"]}
    c_wb = copy.deepcopy(rm._contract_fx()["bundle"]["contract"])
    c_wb["parties"][0] = {"name_pin": ward_pin_wb, "party_id": "ward_p", "role": "beneficiary", "ward_origin_id": oid_wb}
    cid_wb = sl.object_id(c_wb)
    as_wb_p = {"expires_at": now_wb + 3600, "genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": oid_wb, "revision": 1, "ward_name": ward_pin_wb["name"]}, "issued_at": now_wb - 10, "network": "main", "nonce": _h32("d26m-s11-asn"), "party_id": "ward_p", "party_role": "beneficiary", "target_id": cid_wb, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}
    as_wb = {"guardian_approvals": [
        {"guardian_name": gr0_wb["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(as_wb_p, 1, gr0_wb["guardian"]["name"]), of_wb["_keys"]["g1_gr"]), "slot": 1},
        {"guardian_name": gr1_wb["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(as_wb_p, 2, gr1_wb["guardian"]["name"]), of_wb["_keys"]["g2_gr"]), "slot": 2},
    ], "payload": as_wb_p}
    # retired_before_height == tip_height (exact equality -> recent_blk_h == g_ex_rbh -> ADMIT, kills L10639 < -> <=!)
    g0_subj_wb = {"name": gr0_wb["guardian"]["name"], "policy_sha256": sv._policy_sha256({"m": 1, "pks": [of_wb["_keys"]["g1_gr"]["xonly"]]}), "registration": gr0_wb["guardian"]["registration"], "retired_before_height": of_wb["chain"]["tip_height"], "role": "grant", "subject_kind": "role"}
    j_wb_rbh = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {"cause": "NAME_ROLE_CHANGED", "observed_at": now_wb, "observed_height": of_wb["chain"]["tip_height"], "subject": g0_subj_wb}, "kind": "closure"}], "journal_id": _h32("d26m-s11-jwrbh")}
    add("d26m-s11-wa-rbh-eq-recent-h-admit", ["SL-ORIG-005"], "assent", {"assent": as_wb, "chain": copy.deepcopy(of_wb["chain"]), "contract": c_wb, "journal": j_wb_rbh, "origin_bundle": copy.deepcopy(of_wb["origin_bundle"]), "trusted_origin_issuer_pins": of_wb["trusted_origin_issuer_pins"]}, "ADMIT", None, "D26-FIX-15: Guardian NAME_ROLE_CHANGED closure with retired_before_height == recent_blk_h MUST ADMIT (kills < -> <=).", normalize_chain=False)

    # =========================================================================
    # 11c. resolve_role_policy & _first_role_change_height exact uh == recent_block_height (L4532, L4536, L4716, L4729)
    # =========================================================================
    fx_rr11 = rm._base_invocation_fixture()
    k_old_r11 = _kp("d26m-s11-old-gr")
    ch_rr11 = copy.deepcopy(fx_rr11["chain"])
    gp_rr11 = fx_rr11["bundle"]["grants"][0]["payload"]
    rb_h11 = int(ch_rr11["blocks"][gp_rr11["recent_block"]])
    # Set id/alice history: initial key k_old_r11 at 749000, rotated to alice_gr at EXACT uh == rb_h11!
    ch_rr11["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_rr11["_alice_reg"], fx_rr11["_alice_owner_pol"],
        {"link": {"grant": k_old_r11["xonly"]}, "m": {"h": sl.content_addr(fx_rr11["_alice_man"]), "s": 1}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
        extra_updates=[{
            "confirmed_height": rb_h11,
            "txid": _h32("d26m-s11-rot-at-rb"),
            "value": {"link": {"grant": fx_rr11["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(fx_rr11["_alice_man"]), "s": 1}},
        }],
    )
    add("d26m-s11-role-update-exact-rb-height-admit", ["SL-IDEN-002"], "invocation", {"actual_message_meta": fx_rr11["actual_message_meta"], "bundle": fx_rr11["bundle"], "chain": ch_rr11, "executor_cfg": fx_rr11["executor_cfg"], "invocation": fx_rr11["invocation"], "journal": {"journal_id": _h32("d26m-s11-rrj")}}, "ADMIT", None, "D26-FIX-15: Name update establishing link.grant at exact uh == recent_block_height MUST ADMIT (kills L4532/L4536/L4716/L4729).")

    # =========================================================================
    # 11d. 0x0b(log_seal) multi-break min_hc boundaries (L4954, L4955, L4970)
    # =========================================================================
    eco_ls = bd11._build_log_ecosystem("d26m-s11-ls", role="notary", with_4_checkpoints=True)
    cp2_ls_h = int(eco_ls["chain_at_cp2"]["txs"][eco_ls["cp2_tx"]]["confirmed_height"])
    val_ls = {"link": {"notary": eco_ls["iss_role"]["xonly"]}}
    nh0_ls = sv.make_name_history(eco_ls["iss_name"], eco_ls["iss_reg"], eco_ls["iss_pol"], val_ls, first_height=749000, update_height=749100, firstupdate_self_funded=True)
    u1_tx_ls = nh0_ls["updates"][-1]["txid"]
    u2_tx_ls = _h32("d26m-s11-ls-u2")
    u3_tx_ls = _h32("d26m-s11-ls-u3")
    brk_hi = {"genesis": GENESIS_MAIN, "h_c": cp2_ls_h + 5, "issuer": {"name": eco_ls["iss_name"], "registration": eco_ls["iss_reg"]}, "log_id": eco_ls["log_id"], "name_input": {"txid": u1_tx_ls, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    brk_lo = {"genesis": GENESIS_MAIN, "h_c": cp2_ls_h, "issuer": {"name": eco_ls["iss_name"], "registration": eco_ls["iss_reg"]}, "log_id": eco_ls["log_id"], "name_input": {"txid": u2_tx_ls, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    ch_ls_m = copy.deepcopy(eco_ls["chain_at_cp2"])
    ch_ls_m["names"][eco_ls["iss_name"]] = sv.make_name_history(
        eco_ls["iss_name"], eco_ls["iss_reg"], eco_ls["iss_pol"], val_ls,
        first_height=749000, update_height=749100, firstupdate_self_funded=True,
        extra_updates=[
            {"confirmed_height": cp2_ls_h + 6, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_hi).hex(), 0x00, h_c=cp2_ls_h + 5).hex(), "txid": u2_tx_ls, "value": val_ls},
            {"confirmed_height": cp2_ls_h + 7, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_lo).hex(), 0x00, h_c=cp2_ls_h).hex(), "txid": u3_tx_ls, "value": val_ls},
        ],
    )
    add("d26m-s11-logseal-multi-break-min-hc-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": ch_ls_m, "checkpoint": eco_ls["cp2_env"], "checkpoint_txid": eco_ls["cp2_tx"], "is_head": True}, "REFUSE", "CRED_ISSUER_CLOSED", "D26-FIX-06: Two 0x0b(log_seal) breaks (hi then lo == h_cp) MUST adopt strictly tighter min_hc -> CRED_ISSUER_CLOSED.")

    # =========================================================================
    # 11e. Origin Automaton max_history_steps (L6954, L7945, L7967, L8435, L8635, L8637, L9005),
    #      operator_min_depth=3 shallow + exact ADMIT pairs (L8155, L8407-8408, L8796, L8834-8835, L8890-8891, L9149-9150, L9177-9178, L9554, L9602-9603),
    #      & Path-2 / majority / rebind exact equality boundaries (L8101-8103, L8852, L8856, L8940, L8946, L9041, L9574-9576)!
    # =========================================================================
    # 11e-1: Autonomous 0x13 rebind max_history_steps exact boundary + operator_min_depth=3 shallow vs exact ADMIT + h_b2s == e13_h!
    rb11 = bd11._build_autonomous_origin_rebind_fixture("d26m-s11-rb", h_offer=749500, h_13=749600, h_act=749744, tip_h=749800)
    b1_upds_n = len(rb11["chain"]["names"]["id/alice-v1"]["updates"])
    b2_upds_n = len(rb11["chain"]["names"]["id/alice-v2"]["updates"])
    # max_history_steps == max(b1_upds_n, b2_upds_n + 1) -> ADMIT_AUTONOMOUS; max_history_steps == b2_upds_n -> REFUSE / inert skip!
    eff_cap_ok = max(b1_upds_n, b2_upds_n + 1)
    add("d26m-s11-rebind-max-hist-exact-admit", ["SL-ORIG-014"], "origin_status", {"chain": copy.deepcopy(rb11["chain"]), "expect_active_name": "id/alice-v2", "max_history_steps": eff_cap_ok, "origin_bundle": copy.deepcopy(rb11["origin_bundle"]), "trusted_origin_issuer_pins": rb11["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-10: Voluntary 0x13 rebind at exact max_history_steps cap MUST ADMIT_AUTONOMOUS (kills L6954/L7945/L8435/L8637/L9005).")
    # Shallow Step 3 (s3_h_p1 at tip_height -> depth 1 < operator_min_depth 3 -> CHAIN_DEPTH_INSUFFICIENT, kills L9177-9178!)
    rb11_sh = bd11._build_autonomous_origin_rebind_fixture("d26m-s11-rbsh", h_offer=749500, h_13=749600, h_act=749744, tip_h=749744)
    add("d26m-s11-rebind-s3-shallow-depth-refuse", ["SL-ORIG-014", "SL-LDGR-015"], "origin_status", {"chain": copy.deepcopy(rb11_sh["chain"]), "operator_min_depth": 3, "origin_bundle": copy.deepcopy(rb11_sh["origin_bundle"]), "trusted_origin_issuer_pins": rb11_sh["trusted_origin_issuer_pins"]}, "REFUSE", "CHAIN_DEPTH_INSUFFICIENT", "D26-FIX-10: 0x13 rebind Step 3 maturity below operator_min_depth MUST refuse CHAIN_DEPTH_INSUFFICIENT.")
    # Exact Step 3 depth == 3 (tip_h = 749746, h_act = 749744 -> depth = 3 == operator_min_depth -> ADMIT_AUTONOMOUS, kills L9177 < -> <=!)
    rb11_eq = bd11._build_autonomous_origin_rebind_fixture("d26m-s11-rbeq", h_offer=749500, h_13=749600, h_act=749744, tip_h=749746)
    add("d26m-s11-rebind-s3-exact-depth3-admit", ["SL-ORIG-014", "SL-LDGR-015"], "origin_status", {"chain": copy.deepcopy(rb11_eq["chain"]), "expect_active_name": "id/alice-v2", "operator_min_depth": 3, "origin_bundle": copy.deepcopy(rb11_eq["origin_bundle"]), "trusted_origin_issuer_pins": rb11_eq["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-10: 0x13 rebind Step 3 maturity at exact depth == operator_min_depth (3) MUST ADMIT_AUTONOMOUS.")

    # 11e-2: 0x10 cancel of pending 0x13 rebind: shallow depth (CHAIN_DEPTH_INSUFFICIENT) + exact depth 3 (ADMIT_AUTONOMOUS) (kills L8834, L8835 x2!)
    rb11_c = bd11._build_autonomous_origin_rebind_fixture("d26m-s11-rbc", h_offer=749500, h_13=749600, h_act=None, tip_h=749700)
    cand_id_rbc = sl.object_id(rb11_c["origin_bundle"]["voluntary_rebind_bindings"][0])
    c10_tx_rb = _h32("d26m-s11-rbc10")
    ch_rbc_sh = copy.deepcopy(rb11_c["chain"])
    b1_last_u = ch_rbc_sh["names"]["id/alice-v1"]["updates"][-1]
    b1_pol_rb = b1_last_u["owner_policy"]
    b1_last_vout = int(b1_last_u.get("vout", 0))
    ch_rbc_sh["names"]["id/alice-v1"]["updates"].append({
        "confirmed_height": ch_rbc_sh["tip_height"], "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x10, cand_id_rbc).hex(),
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(b1_pol_rb)), name=b"id/alice-v1", value=b"{}").hex(),
        "owner_policy": b1_pol_rb,
        "prev_input": {"sighash_bytes": [1], "txid": b1_last_u["txid"], "vout": b1_last_vout, "witness_policy": b1_pol_rb},
        "txid": c10_tx_rb, "vout": 0,
    })
    ch_rbc_sh["txs"][c10_tx_rb] = {"confirmed_height": ch_rbc_sh["tip_height"], "inputs": [rm.make_policy_input(b1_last_u["txid"], b1_last_vout, b1_pol_rb)], "opreturn_hex": sl.encode_opreturn(0x10, cand_id_rbc).hex(), "outputs": {}}
    add("d26m-s11-rebind-0x10-cancel-shallow-refuse", ["SL-ORIG-014", "SL-LDGR-015"], "origin_status", {"chain": ch_rbc_sh, "operator_min_depth": 3, "origin_bundle": copy.deepcopy(rb11_c["origin_bundle"]), "trusted_origin_issuer_pins": rb11_c["trusted_origin_issuer_pins"]}, "REFUSE", "CHAIN_DEPTH_INSUFFICIENT", "D26-FIX-10: 0x10 cancel of pending 0x13 rebind below operator_min_depth MUST refuse CHAIN_DEPTH_INSUFFICIENT.")
    ch_rbc_eq = copy.deepcopy(ch_rbc_sh)
    ch_rbc_eq["names"]["id/alice-v1"]["updates"][-1]["confirmed_height"] = ch_rbc_eq["tip_height"] - 2
    ch_rbc_eq["txs"][c10_tx_rb]["confirmed_height"] = ch_rbc_eq["tip_height"] - 2
    add("d26m-s11-rebind-0x10-cancel-exact-depth3-admit", ["SL-ORIG-014", "SL-LDGR-015"], "origin_status", {"chain": ch_rbc_eq, "expect_rebind_outcome": "cancelled_restored", "operator_min_depth": 3, "origin_bundle": copy.deepcopy(rb11_c["origin_bundle"]), "trusted_origin_issuer_pins": rb11_c["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-10: 0x10 cancel of pending 0x13 rebind at exact depth == operator_min_depth (3) MUST ADMIT_AUTONOMOUS.")

    # 11e-3: Emancipation Path-2 (0x0c recovery at majority) exact boundaries + operator_min_depth=3 shallow vs exact (kills L8101-8103, L8940, L8946, L9574-9576, L9602-9603!)
    of_em = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_em["origin_bundle"], of_em["chain"])
    orig_p_em = copy.deepcopy(of_em["origin_bundle"]["origin"]["payload"])
    maj_salt_em = _h32("d26m-s11-maj-salt")
    # Advance/set chain tip cleanly to 750046 with consistent tip_hash / blocks / observation_bracket / comparison_peers!
    ch_em = copy.deepcopy(of_em["chain"])
    ch_em["tip_height"] = 750046
    ch_em["best_header_height"] = 750046
    ch_em["blocks"] = {bh: hh for bh, hh in ch_em["blocks"].items() if hh <= 750046}
    th_em = _h32("d26m-s11-em-tip-750046")
    ch_em["tip_hash"] = th_em
    ch_em["blocks"][th_em] = 750046
    ch_em["observation_bracket"] = {"consistent": True, "end": {"hash": th_em, "height": 750046}, "start": {"hash": th_em, "height": 750046}}
    ch_em["comparison_peers"] = [{"hash_at_tip": th_em, "healthy": True, "height": 750046, "id": "peer-1"}]
    rm.normalize_chain_fixture(ch_em)
    # Place 0x0c recovery at 749900 -> maturity at 750044; set block_times consistent with tip_median_time_past (1s/block)!
    mtp_em = int(ch_em["tip_median_time_past"])
    ch_em["block_times"] = {str(hh): mtp_em - (750046 - hh) for hh in range(749895, 750047)}
    maj_u_em = int(ch_em["block_times"]["750044"])
    orig_p_em["claims"]["majority_commitment"] = sl.clause_commit(maj_salt_em, {"majority_unix": maj_u_em})
    orig_e_em = sl.sign_envelope(orig_p_em, [of_em["_keys"]["reg_cred"]["sk"]])
    oid_em = sl.object_id(orig_p_em)
    of_em["origin_bundle"]["origin"] = orig_e_em
    of_em["origin_bundle"]["majority_salt_hex"] = maj_salt_em
    of_em["origin_bundle"]["opened_majority_unix"] = maj_u_em
    of_em["origin_bundle"]["name_binding"]["origin_id"] = oid_em
    of_em["origin_bundle"]["guardian_records"] = []
    of_em["origin_bundle"]["guardian_assents"] = []
    of_em["origin_bundle"].pop("guardian_assent_anchors", None)
    ch_em["txs"][of_em["origin_bundle"]["origin_anchor_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(orig_e_em)).hex()
    ch_em["txs"][of_em["origin_bundle"]["name_binding_txid"]]["opreturn_hex"] = rm.encode_0c(of_em["origin_bundle"]["name_binding"]).hex()
    of_em["chain"] = ch_em
    rm.sync_ward_origin_link(of_em, oid_em)
    for _u_em in ch_em["names"]["id/child-leo"]["updates"]:
        if _u_em["txid"] in ch_em["txs"] and "0" in ch_em["txs"][_u_em["txid"]].get("outputs", {}):
            ch_em["txs"][_u_em["txid"]]["outputs"]["0"]["script_pubkey_hex"] = _u_em["output_script_hex"]
    k_ad_em = _kp("d26m-s11-em-ad")
    pol_ad_em = {"kind": "key", "pk": k_ad_em["comp"]}
    rec_reg_em = {"txid": _h32("d26m-s11-rec-reg"), "vout": 0}
    rec_pol_em = orig_p_em["name_recovery"]["recovery_seal"]["script_policy"]
    rec_obj_em = {"binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/leo-s11-adult", "network": "main", "next_recovery_policy": rec_pol_em, "next_recovery_vout": 1, "origin_id": oid_em, "owner_policy": pol_ad_em, "registration": rec_reg_em, "seq": 2, "supersedes_binding_id": sl.object_id(of_em["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1"}
    rec_tx_em = _h32("d26m-s11-rec-tx")
    rseal_em_tx = orig_p_em["name_recovery"]["recovery_seal"]["txid"]
    ch_em["txs"][rseal_em_tx]["outputs"]["0"]["spent_by_txid"] = rec_tx_em
    ch_em["txs"][rec_tx_em] = {"confirmed_height": 749900, "inputs": [rm.make_policy_input(rseal_em_tx, 0, rec_pol_em)], "opreturn_hex": rm.encode_0c(rec_obj_em).hex(), "outputs": {"0": {"script_pubkey_hex": rm.encode_0c(rec_obj_em).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(rec_pol_em), "value_sat": 1000}}}
    ch_em["names"]["id/leo-s11-adult"] = sv.make_name_history("id/leo-s11-adult", rec_reg_em, pol_ad_em, {"link": {"origin": oid_em}}, first_height=749850, update_height=750044, firstupdate_self_funded=True)
    rm.normalize_chain_fixture(ch_em)
    ob_em = {**copy.deepcopy(of_em["origin_bundle"]), "recovery_bindings": [rec_obj_em]}
    # Exact depth == 3 (tip 750046 - 750044 + 1 == 3) -> ADMIT_AUTONOMOUS (kills L9602 < -> <=, L8946, L9574, L9576!)
    add("d26m-s11-emancip-path2-exact-depth3-maj-eq-admit", ["SL-ORIG-011", "SL-LDGR-015"], "origin_status", {"chain": copy.deepcopy(ch_em), "expect_emancipated_by_majority": True, "operator_min_depth": 3, "origin_bundle": copy.deepcopy(ob_em), "trusted_origin_issuer_pins": of_em["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-09/10: Path-2 emancipation at exact bt_promo == opened_majority and depth == operator_min_depth (3) MUST ADMIT_AUTONOMOUS.", normalize_chain=False)
    # Shallow depth == 1 (tip 750044 -> depth 1 < 3) -> CHAIN_DEPTH_INSUFFICIENT (kills L9602/L9603 x2!)
    ch_em_sh = copy.deepcopy(ch_em)
    ch_em_sh["tip_height"] = 750044
    ch_em_sh["best_header_height"] = 750044
    ch_em_sh["blocks"] = {bh: hh for bh, hh in ch_em_sh["blocks"].items() if hh <= 750044}
    ch_em_sh["block_times"] = {hk: hv for hk, hv in ch_em_sh["block_times"].items() if int(hk) <= 750044}
    th_sh = next((bh for bh, hh in ch_em_sh["blocks"].items() if hh == 750044), _h32("d26m-s11-emsh-th"))
    ch_em_sh["blocks"][th_sh] = 750044
    ch_em_sh["tip_hash"] = th_sh
    ch_em_sh["tip_median_time_past"] = int(ch_em_sh["block_times"]["750044"])
    ch_em_sh["observation_bracket"] = {"consistent": True, "end": {"hash": th_sh, "height": 750044}, "start": {"hash": th_sh, "height": 750044}}
    ch_em_sh["comparison_peers"] = [{"hash_at_tip": th_sh, "healthy": True, "height": 750044, "id": "peer-1"}]
    add("d26m-s11-emancip-path2-shallow-depth-refuse", ["SL-ORIG-011", "SL-LDGR-015"], "origin_status", {"chain": ch_em_sh, "operator_min_depth": 3, "origin_bundle": copy.deepcopy(ob_em), "trusted_origin_issuer_pins": of_em["trusted_origin_issuer_pins"]}, "REFUSE", "CHAIN_DEPTH_INSUFFICIENT", "D26-FIX-10: Path-2 emancipation maturity below operator_min_depth MUST refuse CHAIN_DEPTH_INSUFFICIENT.", normalize_chain=False)
    # Historical at_height == 750044 == h_em -> ADMIT_AUTONOMOUS (kills L8940 h_em > eval_h -> >=!)
    add("d26m-s11-emancip-path2-at-height-eq-hem-admit", ["SL-ORIG-011"], "origin_status", {"at_height": 750044, "chain": copy.deepcopy(ch_em), "origin_bundle": copy.deepcopy(ob_em), "trusted_origin_issuer_pins": of_em["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-09: Historical origin_status at exact at_height == h_em MUST ADMIT_AUTONOMOUS (kills > -> >=).", normalize_chain=False)


def _add_sec12a_logs_pretea_tickets(add: Callable[..., None]) -> None:
    """Section 12a: Pre-TEA 4-epoch warm closure + exact height/seq/txid boundaries, log_checkpoint TEA/freeze/peaks boundaries, log_fraud rec_b/seq boundaries, artifact_ticket pre-TEA trailing & dup checks, & _extract_slnk_bytes_strict."""
    import build_draft11_suite as bd11
    import build_draft22_suite as bd22

    # --- 12a-1: 4-epoch chain L0 -> L1 -> L2 -> L3(TEA) for L12025 (LOG_COMPROMISED on intermediate L1 omitted from ancestor_log_ids),
    #            warm L1->L0 missing/orphaned nxt_jh (L12148), L1 seq==1 (L12075), exact h==h_tea (L13115/L13199/L13247),
    #            same-epoch cp.seq==tea.seq h_cp>h_tea (L15835/L15871/L13380), missing tea tx (L15839), forbidden txid (L13382),
    #            head_cp wrong role (L15708), cp.seq>pred_term.seq (L15921), cp_txid!=pred_term.txid (L15923)! ---
    def _mk_4ep(tag: str, *, same_block_h: int | None = None, l1_seq1_term: bool = False) -> dict[str, Any]:
        k_o = _kp(f"d26m-s12a-{tag}-own")
        k_r = _kp(f"d26m-s12a-{tag}-role")
        k_s = _kp(f"d26m-s12a-{tag}-seal")
        pol_o = {"kind": "key", "pk": k_o["comp"]}
        pol_s = {"kind": "key", "pk": k_s["comp"]}
        spk_s = _spk_hex(pol_s)
        nm = f"id/d26m-s12a-{tag}"
        reg = {"txid": _h32(f"d26m-s12a-{tag}-reg"), "vout": 0}
        pin = {"name": nm, "owner_policy": pol_o, "registration": reg, "role_policy": {"m": 1, "pks": [k_r["xonly"]]}}
        ch = copy.deepcopy(rm._base_invocation_fixture()["chain"])
        ch["names"][nm] = sv.make_name_history(nm, reg, pol_o, {"link": {"cred": k_r["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        rm.normalize_chain_fixture(ch)
        hs = [same_block_h or 749900, same_block_h or 749901, same_block_h or 749902, same_block_h or 749903, same_block_h or 749904, same_block_h or 749905, same_block_h or 749906, same_block_h or 749907, same_block_h or 749908]
        # L0: seq1(cred_l0) -> seq2(terminal)
        g0_tx = _h32(f"d26m-s12a-{tag}-g0")
        l0_gop = {"txid": g0_tx, "vout": 0}
        l0_id = sl.compute_log_id("main", GENESIS_MAIN, "cred", nm, reg, l0_gop)
        cred_l0 = sl.sign_envelope({"claims": {"ep": "l0"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN, "issued_at": 1770000000, "issuer": pin, "lifecycle": "log_tracked", "log_id": l0_id, "network": "main", "not_before_height": 749000, "subject": {"key": _kp(f"d26m-s12a-{tag}-sub0")["xonly"], "mode": "key"}, "type": "seallink-credential/1"}, [k_r["sk"]])
        l0_leaf = sl.log_entry_digest(0x01, sl.content_addr(cred_l0))
        l0_br, l0_bps = sl.build_log_batch_root([l0_leaf])
        l0_t1, l0_t2 = _h32(f"d26m-s12a-{tag}-l0t1"), _h32(f"d26m-s12a-{tag}-l0t2")
        l0_cp1 = sl.sign_envelope({"batch_count": 1, "batch_root": l0_br, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN, "genesis_seal_outpoint": l0_gop, "issuer": pin, "log_id": l0_id, "network": "main", "next_log_policy": pol_s, "next_log_vout": 1, "prev_log_outpoint": l0_gop, "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1"}, [k_r["sk"]])
        l0_sid1 = sl.checkpoint_state_id(l0_cp1["payload"])
        l0_leaves = [sl.ckpt_leaf(1, l0_sid1)]
        l0_cp2 = sl.sign_envelope({"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth(l0_leaves).hex(), "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN, "genesis_seal_outpoint": l0_gop, "handover_next_policy": pol_s, "handover_next_vout": 1, "issuer": pin, "log_id": l0_id, "network": "main", "prev_checkpoint_id": l0_sid1, "prev_log_outpoint": {"txid": l0_t1, "vout": 1}, "role": "cred", "seq": 2, "terminal": True, "type": "seallink-log-checkpoint/1"}, [k_r["sk"]])
        l0_sid2 = sl.checkpoint_state_id(l0_cp2["payload"])
        # L1: either seq1 terminal (l1_seq1_term=True) or seq1->seq2 terminal
        l1_gop = {"txid": l0_t2, "vout": 1}
        l1_id = sl.compute_log_id("main", GENESIS_MAIN, "cred", nm, reg, l1_gop, predecessor_log_id=l0_id, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
        l1_t1, l1_t2 = _h32(f"d26m-s12a-{tag}-l1t1"), _h32(f"d26m-s12a-{tag}-l1t2")
        if l1_seq1_term:
            l1_term = sl.sign_envelope({"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN, "genesis_seal_outpoint": l1_gop, "handover_next_policy": pol_s, "handover_next_vout": 1, "issuer": pin, "log_id": l1_id, "network": "main", "predecessor_log_id": l0_id, "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": l1_gop, "role": "cred", "seq": 1, "terminal": True, "type": "seallink-log-checkpoint/1"}, [k_r["sk"]])
            l1_term_tx = l1_t1
            l1_cp1 = l1_term
        else:
            l1_cp1 = sl.sign_envelope({"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN, "genesis_seal_outpoint": l1_gop, "issuer": pin, "log_id": l1_id, "network": "main", "next_log_policy": pol_s, "next_log_vout": 1, "predecessor_log_id": l0_id, "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": l1_gop, "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1"}, [k_r["sk"]])
            l1_sid1 = sl.checkpoint_state_id(l1_cp1["payload"])
            l1_term = sl.sign_envelope({"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, l1_sid1)]).hex(), "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN, "genesis_seal_outpoint": l1_gop, "handover_next_policy": pol_s, "handover_next_vout": 1, "issuer": pin, "log_id": l1_id, "network": "main", "predecessor_log_id": l0_id, "prev_checkpoint_id": l1_sid1, "prev_log_outpoint": {"txid": l1_t1, "vout": 1}, "role": "cred", "seq": 2, "terminal": True, "type": "seallink-log-checkpoint/1"}, [k_r["sk"]])
            l1_term_tx = l1_t2
        # L2: seq1 terminal
        l2_gop = {"txid": l1_term_tx, "vout": 1}
        l2_id = sl.compute_log_id("main", GENESIS_MAIN, "cred", nm, reg, l2_gop, predecessor_log_id=l1_id, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
        l2_t1 = _h32(f"d26m-s12a-{tag}-l2t1")
        l2_term = sl.sign_envelope({"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN, "genesis_seal_outpoint": l2_gop, "handover_next_policy": pol_s, "handover_next_vout": 1, "issuer": pin, "log_id": l2_id, "network": "main", "predecessor_log_id": l1_id, "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": l2_gop, "role": "cred", "seq": 1, "terminal": True, "type": "seallink-log-checkpoint/1"}, [k_r["sk"]])
        # L3: seq1 (TEA, carries cred_l3!) -> seq2 (head)
        l3_gop = {"txid": l2_t1, "vout": 1}
        l3_id = sl.compute_log_id("main", GENESIS_MAIN, "cred", nm, reg, l3_gop, predecessor_log_id=l2_id, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
        cred_l3 = sl.sign_envelope({"claims": {"ep": "l3"}, "credential_kind": "education/diploma", "genesis": GENESIS_MAIN, "issued_at": 1770000000, "issuer": pin, "lifecycle": "log_tracked", "log_id": l3_id, "network": "main", "not_before_height": 749000, "subject": {"key": _kp(f"d26m-s12a-{tag}-sub3")["xonly"], "mode": "key"}, "type": "seallink-credential/1"}, [k_r["sk"]])
        l3_leaf = sl.log_entry_digest(0x01, sl.content_addr(cred_l3))
        l3_br, l3_bps = sl.build_log_batch_root([l3_leaf])
        l3_t1, l3_t2 = _h32(f"d26m-s12a-{tag}-l3t1"), _h32(f"d26m-s12a-{tag}-l3t2")
        l3_cp1 = sl.sign_envelope({"batch_count": 1, "batch_root": l3_br, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN, "genesis_seal_outpoint": l3_gop, "issuer": pin, "log_id": l3_id, "network": "main", "next_log_policy": pol_s, "next_log_vout": 1, "predecessor_log_id": l2_id, "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": l3_gop, "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1"}, [k_r["sk"]])
        l3_sid1 = sl.checkpoint_state_id(l3_cp1["payload"])
        l3_leaves = [sl.ckpt_leaf(1, l3_sid1)]
        l3_cp2 = sl.sign_envelope({"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth(l3_leaves).hex(), "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN, "genesis_seal_outpoint": l3_gop, "issuer": pin, "log_id": l3_id, "network": "main", "next_log_policy": pol_s, "next_log_vout": 1, "predecessor_log_id": l2_id, "prev_checkpoint_id": l3_sid1, "prev_log_outpoint": {"txid": l3_t1, "vout": 1}, "role": "cred", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1"}, [k_r["sk"]])
        ch["txs"][g0_tx] = {"confirmed_height": hs[0], "outputs": {"0": {"script_pubkey_hex": spk_s, "spent_by_txid": l0_t1, "value_sat": 10000}}}
        ch["txs"][l0_t1] = {"confirmed_height": hs[1], "inputs": [rm.make_policy_input(g0_tx, 0, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l0_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l0_t2, "value_sat": 10000}}}
        ch["txs"][l0_t2] = {"confirmed_height": hs[2], "inputs": [rm.make_policy_input(l0_t1, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l0_cp2)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l1_t1, "value_sat": 10000}}}
        if l1_seq1_term:
            ch["txs"][l1_t1] = {"confirmed_height": hs[3], "inputs": [rm.make_policy_input(l0_t2, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_term)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l2_t1, "value_sat": 10000}}}
        else:
            ch["txs"][l1_t1] = {"confirmed_height": hs[3], "inputs": [rm.make_policy_input(l0_t2, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l1_t2, "value_sat": 10000}}}
            ch["txs"][l1_t2] = {"confirmed_height": hs[4], "inputs": [rm.make_policy_input(l1_t1, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_term)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l2_t1, "value_sat": 10000}}}
        ch["txs"][l2_t1] = {"confirmed_height": hs[5], "inputs": [rm.make_policy_input(l1_term_tx, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_term)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l3_t1, "value_sat": 10000}}}
        ch["txs"][l3_t1] = {"confirmed_height": hs[6], "inputs": [rm.make_policy_input(l2_t1, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l3_cp1)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "spent_by_txid": l3_t2, "value_sat": 10000}}}
        ch["txs"][l3_t2] = {"confirmed_height": hs[7], "inputs": [rm.make_policy_input(l3_t1, 1, pol_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l3_cp2)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": spk_s, "value_sat": 10000}}}
        bd22._populate_blocks(ch)
        tea = {"ancestor_log_ids": [l0_id, l2_id], "checkpoint_state_id": l3_sid1, "checkpoint_txid": l3_t1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": l3_gop, "issuer_name": nm, "issuer_registration": reg, "log_id": l3_id, "log_root_height": hs[1], "next_log_policy": pol_s, "next_log_vout": 1, "predecessor_log_id": l2_id, "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "root_log_id": l0_id, "seq": 1, "terminal": False}
        return {"ch": ch, "k_r": k_r, "pol_s": pol_s, "spk_s": spk_s, "nm": nm, "reg": reg, "pin": pin, "l0_id": l0_id, "l0_cp1": l0_cp1, "l0_t1": l0_t1, "l0_cp2": l0_cp2, "l0_t2": l0_t2, "l0_sid1": l0_sid1, "l0_sid2": l0_sid2, "l0_leaves": l0_leaves, "l0_bps": l0_bps, "l0_leaf": l0_leaf, "cred_l0": cred_l0, "l1_id": l1_id, "l1_cp1": l1_cp1, "l1_term": l1_term, "l1_term_tx": l1_term_tx, "l2_id": l2_id, "l2_term": l2_term, "l2_t1": l2_t1, "l3_id": l3_id, "l3_cp1": l3_cp1, "l3_t1": l3_t1, "l3_cp2": l3_cp2, "l3_t2": l3_t2, "l3_leaves": l3_leaves, "l3_bps": l3_bps, "l3_leaf": l3_leaf, "cred_l3": cred_l3, "tea": tea}

    def _mk_lh4(fx4: dict[str, Any], cp_e: dict[str, Any], txid: str, pred_lid: str | None = None) -> dict[str, Any]:
        p = cp_e["payload"]
        h_tx = int(fx4["ch"]["txs"][txid]["confirmed_height"])
        b: dict[str, Any] = {"block_hash": fx4["ch"]["txs"][txid]["block_hash"], "checkpoint_id": sl.content_addr(cp_e), "checkpoint_object_id": sl.object_id(p), "checkpoint_state_id": sl.checkpoint_state_id(p), "checkpoint_txid": txid, "checkpoints_peaks": ([] if p["seq"] == 1 else [p["checkpoints_root"]]), "checkpoints_root": p["checkpoints_root"], "confirmed_height": h_tx, "cumulative_entries_count": p["cumulative_entries_count"], "denials_root": p["denials_root"], "handover_next_outpoint": {"txid": txid, "vout": 1}, "handover_next_policy": fx4["pol_s"], "issuer_name": fx4["nm"], "issuer_registration": fx4["reg"], "log_id": p["log_id"], "log_root_height": int(fx4["tea"]["log_root_height"]), "max_seq": p["seq"], "role": "cred", "root_log_id": fx4["l0_id"], "terminal": True}
        if pred_lid is not None:
            b["predecessor_log_id"] = pred_lid
        return b

    # 1) 4-epoch warm journal walk where intermediate L1 (omitted from TEA.ancestor_log_ids!) has LOG_COMPROMISED closure -> L12025 x2 SOLE discriminator!
    fx4_c = _mk_4ep("c4")
    j_4c = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [
            {"body": _mk_lh4(fx4_c, fx4_c["l0_cp2"], fx4_c["l0_t2"]), "kind": "log-head"},
            {"body": _mk_lh4(fx4_c, fx4_c["l1_term"], fx4_c["l1_term_tx"], pred_lid=fx4_c["l0_id"]), "kind": "log-head"},
            {"body": _mk_lh4(fx4_c, fx4_c["l2_term"], fx4_c["l2_t1"], pred_lid=fx4_c["l1_id"]), "kind": "log-head"},
            {"body": {"cause": "LOG_COMPROMISED", "observed_at": fx4_c["ch"]["now"] - 10, "observed_height": fx4_c["ch"]["tip_height"], "subject": {"log_id": fx4_c["l1_id"], "role": "cred", "subject_kind": "log"}}, "kind": "closure"},
        ],
        "journal_id": _h32("d26m-s12a-j4c"),
    }
    lctx_4c = {"batch_proof": fx4_c["l0_bps"][fx4_c["l0_leaf"]], "checkpoint": fx4_c["l0_cp1"], "checkpoint_txid": fx4_c["l0_t1"], "checkpoints_proof": sl.rfc9162_inclusion_proof(fx4_c["l0_leaves"], 0), "head_checkpoint": fx4_c["l3_cp2"], "head_checkpoint_txid": fx4_c["l3_t2"], "head_inclusion_proof": sl.rfc9162_inclusion_proof(fx4_c["l3_leaves"], 0), "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(fx4_c['cred_l0']['payload'])}|*")}
    add("d26m-s12a-pretea-4ep-warm-l1-comp-refuse", ["SL-CONT-012"], "credential", {"chain": fx4_c["ch"], "credential": fx4_c["cred_l0"], "journal": j_4c, "log_ctx": lctx_4c, "trusted_epoch_anchor": fx4_c["tea"]}, "REFUSE", "LOG_COMPROMISED", "D26-FIX-05: 4-epoch warm pre-TEA walk MUST refuse LOG_COMPROMISED on intermediate epoch absent from TEA.ancestor_log_ids.")

    # 2) Warm journal 2-hop where L2 exists in log_heads, L1 is missing from log_heads (L12148!)
    j_4m = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": _mk_lh4(fx4_c, fx4_c["l2_term"], fx4_c["l2_t1"], pred_lid=fx4_c["l1_id"]), "kind": "log-head"}], "journal_id": _h32("d26m-s12a-j4m")}
    add("d26m-s12a-pretea-warm-missing-nxt-jh-refuse", ["SL-CONT-012"], "credential", {"chain": copy.deepcopy(fx4_c["ch"]), "credential": fx4_c["cred_l0"], "journal": j_4m, "log_ctx": copy.deepcopy(lctx_4c), "trusted_epoch_anchor": copy.deepcopy(fx4_c["tea"])}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Warm pre-TEA walk missing predecessor log-head in journal MUST refuse CHAIN_FRAME_INVALID.")

    # 3) Exact same-block height h_l0 == h_l1 == h_l2 == h_tea + L1 seq==1 terminal -> ADMIT (kills L12075, L13115, L13199, L13247!)
    fx4_sb = _mk_4ep("sb", same_block_h=749905, l1_seq1_term=True)
    fx4_sb["tea"]["ancestor_log_ids"] = [fx4_sb["l0_id"], fx4_sb["l1_id"], fx4_sb["l2_id"]]
    pt_sb = [{"checkpoint": fx4_sb["l2_term"], "checkpoint_txid": fx4_sb["l2_t1"]}, {"checkpoint": fx4_sb["l1_term"], "checkpoint_txid": fx4_sb["l1_term_tx"]}, {"checkpoint": fx4_sb["l0_cp2"], "checkpoint_txid": fx4_sb["l0_t2"]}]
    lctx_sb = {"batch_proof": fx4_sb["l0_bps"][fx4_sb["l0_leaf"]], "checkpoint": fx4_sb["l0_cp1"], "checkpoint_txid": fx4_sb["l0_t1"], "checkpoints_proof": sl.rfc9162_inclusion_proof(fx4_sb["l0_leaves"], 0), "head_checkpoint": fx4_sb["l3_cp2"], "head_checkpoint_txid": fx4_sb["l3_t2"], "head_inclusion_proof": sl.rfc9162_inclusion_proof(fx4_sb["l3_leaves"], 0), "predecessor_chain": pt_sb, "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(fx4_sb['cred_l0']['payload'])}|*")}
    add("d26m-s12a-pretea-same-block-h-eq-htea-seq1-admit", ["SL-CONT-012"], "credential", {"chain": fx4_sb["ch"], "credential": fx4_sb["cred_l0"], "log_ctx": lctx_sb, "trusted_epoch_anchor": fx4_sb["tea"]}, "ADMIT", None, "D26-FIX-05: Pre-TEA checkpoints and genesis confirmed at exact h == h_tea with seq==1 terminal hop MUST ADMIT.")

    # 4) Pre-TEA L0 cp confirmed at h_cp > pred_term_h (kills L13380 & L15871!) + L0 cp spending forbidden TEA txid (L13382!)
    fx4_hi = _mk_4ep("hi", l1_seq1_term=True)
    fx4_hi["tea"]["ancestor_log_ids"] = [fx4_hi["l0_id"], fx4_hi["l1_id"], fx4_hi["l2_id"]]
    pt_hi = [{"checkpoint": fx4_hi["l2_term"], "checkpoint_txid": fx4_hi["l2_t1"]}, {"checkpoint": fx4_hi["l1_term"], "checkpoint_txid": fx4_hi["l1_term_tx"]}, {"checkpoint": fx4_hi["l0_cp2"], "checkpoint_txid": fx4_hi["l0_t2"]}]
    # Put cloned L0_t1_late at height 749904 > L0_t2 height 749902 -> h_cp > cp_max_h (kills L13380 & L15871!)
    ch_hi_cp = copy.deepcopy(fx4_hi["ch"])
    l0_t1_late = _h32("d26m-s12a-hi-l0t1-late")
    ch_hi_cp["txs"][l0_t1_late] = {**copy.deepcopy(ch_hi_cp["txs"][fx4_hi["l0_t1"]]), "confirmed_height": 749904}
    ch_hi_cp["txs"][l0_t1_late].pop("block_hash", None)
    ch_hi_cp["txs"][l0_t1_late].pop("block_time", None)
    bd22._populate_blocks(ch_hi_cp)
    lctx_hi = {"batch_proof": fx4_hi["l0_bps"][fx4_hi["l0_leaf"]], "checkpoint": fx4_hi["l0_cp1"], "checkpoint_txid": l0_t1_late, "checkpoints_proof": sl.rfc9162_inclusion_proof(fx4_hi["l0_leaves"], 0), "head_checkpoint": fx4_hi["l3_cp2"], "head_checkpoint_txid": fx4_hi["l3_t2"], "head_inclusion_proof": sl.rfc9162_inclusion_proof(fx4_hi["l3_leaves"], 0), "predecessor_chain": pt_hi, "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(fx4_hi['cred_l0']['payload'])}|*")}
    add("d26m-s12a-pretea-cp-gt-pred-term-h-refuse", ["SL-CONT-012"], "credential", {"chain": ch_hi_cp, "credential": fx4_hi["cred_l0"], "log_ctx": lctx_hi, "trusted_epoch_anchor": fx4_hi["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA item checkpoint confirmed strictly after its terminal height MUST refuse CHAIN_FRAME_INVALID.", allow_malformed_chain=True)

    # 5) Same-epoch cp_p.seq == tea.seq with h_cp > h_tea (kills L15835 <= -> <!) + cp.seq > head.seq (L15921) + pre-TEA cp_txid != pred_term.txid (L15923!)
    fx4_se = _mk_4ep("se", l1_seq1_term=True)
    # Create an alternate L3 seq=1 tx at h=749907 > h_tea=749906 with same payload -> h_cp > cp_max_h -> refuses CHAIN_FRAME_INVALID (kills L15835 <= -> <!)
    l3_t1_late = _h32("d26m-s12a-se-l3t1-late")
    ch_se = copy.deepcopy(fx4_se["ch"])
    ch_se["txs"][l3_t1_late] = {**copy.deepcopy(ch_se["txs"][fx4_se["l3_t1"]]), "confirmed_height": 749907}
    ch_se["txs"][l3_t1_late].pop("block_hash", None)
    ch_se["txs"][l3_t1_late].pop("block_time", None)
    ch_se["txs"][fx4_se["l3_t2"]]["confirmed_height"] = 749908
    ch_se["txs"][fx4_se["l3_t2"]].pop("block_hash", None)
    ch_se["txs"][fx4_se["l3_t2"]].pop("block_time", None)
    bd22._populate_blocks(ch_se)
    lctx_se = {"batch_proof": fx4_se["l3_bps"][fx4_se["l3_leaf"]], "checkpoint": fx4_se["l3_cp1"], "checkpoint_txid": l3_t1_late, "checkpoints_proof": sl.rfc9162_inclusion_proof(fx4_se["l3_leaves"], 0), "head_checkpoint": fx4_se["l3_cp2"], "head_checkpoint_txid": fx4_se["l3_t2"], "head_inclusion_proof": sl.rfc9162_inclusion_proof(fx4_se["l3_leaves"], 0), "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(fx4_se['cred_l3']['payload'])}|*")}
    add("d26m-s12a-same-epoch-cp-seq-eq-tea-late-h-refuse", ["SL-CONT-012"], "credential", {"chain": ch_se, "credential": fx4_se["cred_l3"], "log_ctx": lctx_se, "trusted_epoch_anchor": fx4_se["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Same-epoch cp at exact seq==TEA.seq confirmed after h_TEA MUST refuse CHAIN_FRAME_INVALID (kills <= -> <).", allow_malformed_chain=True)

    # Pre-TEA cp at seq == pred_term.seq with identical cp_sid but DIFFERENT cp_txid -> CHAIN_FRAME_INVALID (kills L15923!)
    fx4_txm = _mk_4ep("txm", l1_seq1_term=True)
    fx4_txm["tea"]["ancestor_log_ids"] = [fx4_txm["l0_id"], fx4_txm["l1_id"], fx4_txm["l2_id"]]
    # Put cred_l0 inside l0_cp2 (seq==2 terminal) AND clone l0_t2 as l0_t2_alt at same height 749902!
    l0_cp2_c = sl.sign_envelope({**copy.deepcopy(fx4_txm["l0_cp2"]["payload"]), "batch_count": 1, "batch_root": fx4_txm["l0_cp1"]["payload"]["batch_root"], "cumulative_entries_count": 2}, [fx4_txm["k_r"]["sk"]])
    l0_t2_alt = _h32("d26m-s12a-txm-alt")
    fx4_txm["ch"]["txs"][fx4_txm["l0_t2"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(l0_cp2_c)).hex()
    fx4_txm["ch"]["txs"][l0_t2_alt] = copy.deepcopy(fx4_txm["ch"]["txs"][fx4_txm["l0_t2"]])
    pt_txm = [{"checkpoint": fx4_txm["l2_term"], "checkpoint_txid": fx4_txm["l2_t1"]}, {"checkpoint": fx4_txm["l1_term"], "checkpoint_txid": fx4_txm["l1_term_tx"]}, {"checkpoint": l0_cp2_c, "checkpoint_txid": fx4_txm["l0_t2"]}]
    lctx_txm = {"batch_proof": fx4_txm["l0_bps"][fx4_txm["l0_leaf"]], "checkpoint": l0_cp2_c, "checkpoint_txid": l0_t2_alt, "head_checkpoint": fx4_txm["l3_cp2"], "head_checkpoint_txid": fx4_txm["l3_t2"], "head_inclusion_proof": sl.rfc9162_inclusion_proof(fx4_txm["l3_leaves"], 0), "predecessor_chain": pt_txm, "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(fx4_txm['cred_l0']['payload'])}|*")}
    add("d26m-s12a-pretea-cp-seq-eq-term-diff-txid-refuse", ["SL-CONT-012"], "credential", {"chain": fx4_txm["ch"], "credential": fx4_txm["cred_l0"], "log_ctx": lctx_txm, "trusted_epoch_anchor": fx4_txm["tea"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA item cp matching pred_term seq & sid on a different txid MUST refuse CHAIN_FRAME_INVALID.", allow_malformed_chain=True)

    # Non-head head_cp wrong role (same valid genesis -> kills L15708!)
    eco_hr = bd11._build_log_ecosystem("d26m-s12a-hr", role="cred", with_4_checkpoints=True)
    cp2_hr = sl.sign_envelope({**copy.deepcopy(eco_hr["cp2_env"]["payload"]), "role": "notary"}, [eco_hr["iss_role"]["sk"]])
    add("d26m-s12a-lt-headcp-wrong-role-refuse", ["SL-CONT-012"], "credential", {"chain": copy.deepcopy(eco_hr["chain_at_cp2"]), "credential": eco_hr["item_env"], "log_ctx": {"batch_proof": eco_hr["b1_proof"], "checkpoint": eco_hr["cp1_env"], "checkpoint_txid": eco_hr["cp1_tx"], "checkpoints_proof": eco_hr["cp1_in_cp2_proof"], "head_checkpoint": cp2_hr, "head_checkpoint_txid": eco_hr["cp2_tx"], "smt_proof": sl.smt_prove({}, eco_hr["denial_key"])}}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-08: Non-head head_checkpoint with mismatched role MUST refuse CHAIN_FRAME_INVALID before mutating journal.")

    # --- 12a-2: verify_log_checkpoint TEA seq==4 (non-pow2 sz=3) warm ex_head advancing to seq==5 without HIP -> ADMIT (kills L14022!),
    #            TEA log_root_height==1 & len(ancestor_log_ids)==1 (L11635, L11688), _join_warm_tea role mismatch (L12465),
    #            log-head peaks=[] at tree_sz==1 (L1158), & unscoped 0x0b(log_seal) multi-break + ratchet cur_ex.h == freeze_hc (L4939/L4940/L14273)! ---
    import build_draft24_suite as bd24
    log5_12 = bd22._mk_4cp_log("d26m-s12a-l5", "notary", None)
    # Append cp5 (seq=5) spending cp_txs[3]:1 so TEA at seq=4 (non-power-of-2 anc_sz=3!) advances cleanly to seq=5!
    l5_leaves4 = [sl.ckpt_leaf(i + 1, log5_12["sids"][i]) for i in range(4)]
    cp5_p12 = {
        **copy.deepcopy(log5_12["cps"][3]["payload"]),
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth(l5_leaves4).hex(),
        "prev_checkpoint_id": log5_12["sids"][3],
        "prev_log_outpoint": {"txid": log5_12["cp_txs"][3], "vout": 1},
        "seq": 5, "terminal": False,
    }
    cp5_e12 = sl.sign_envelope(cp5_p12, [log5_12["iss_role"]["sk"]])
    cp5_tx12 = _h32("d26m-s12a-l5-cp5")
    ch_l5_cp5 = copy.deepcopy(log5_12["chain"])
    ch_l5_cp5["txs"][log5_12["cp_txs"][3]]["outputs"]["1"]["spent_by_txid"] = cp5_tx12
    ch_l5_cp5["txs"][cp5_tx12] = {"confirmed_height": log5_12["cp_hs"][3] + 2, "inputs": [rm.make_policy_input(log5_12["cp_txs"][3], 1, log5_12["seal_pol"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp5_e12)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(log5_12["seal_pol"]), "value_sat": 10000}}}
    bd22._populate_blocks(ch_l5_cp5)
    tea_s4 = bd24._mk_tea_from_log4(log5_12, 3)
    p4_12 = log5_12["cps"][3]["payload"]
    peaks3 = [sl.rfc9162_mth(l5_leaves4[:2]).hex(), sl.rfc9162_mth(l5_leaves4[2:3]).hex()]
    lh_s4 = {"block_hash": ch_l5_cp5["txs"][log5_12["cp_txs"][3]]["block_hash"], "checkpoint_id": sl.content_addr(log5_12["cps"][3]), "checkpoint_object_id": sl.object_id(p4_12), "checkpoint_state_id": log5_12["sids"][3], "checkpoint_txid": log5_12["cp_txs"][3], "checkpoints_peaks": peaks3, "checkpoints_root": p4_12["checkpoints_root"], "confirmed_height": log5_12["cp_hs"][3], "cumulative_entries_count": p4_12["cumulative_entries_count"], "denials_root": p4_12["denials_root"], "issuer_name": log5_12["iss_name"], "issuer_registration": log5_12["iss_reg"], "log_id": log5_12["log_id"], "log_root_height": log5_12["cp_hs"][0], "max_seq": 4, "next_log_outpoint": {"txid": log5_12["cp_txs"][3], "vout": 1}, "next_log_policy": log5_12["seal_pol"], "role": "notary", "root_log_id": log5_12["log_id"], "tea_verified_at": log5_12["sids"][3], "terminal": False}
    j_l5_s4 = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_s4, "kind": "log-head"}], "journal_id": _h32("d26m-s12a-jl5s4")}
    add("d26m-s12a-warm-tea-nonpow2-seq4-to-seq5-admit", ["SL-CONT-012"], "log_checkpoint", {"chain": ch_l5_cp5, "checkpoint": cp5_e12, "checkpoint_txid": cp5_tx12, "journal": j_l5_s4, "trusted_epoch_anchor": tea_s4}, "ADMIT", None, "D26-FIX-05: Warm verified log-head at non-power-of-2 TEA seq==4 advancing to seq==5 without head_inclusion_proof MUST ADMIT (kills L14022 < -> <=).")

    # TEA log_root_height == 1 (L11635 <= -> <) & 1-element ancestor_log_ids on 2-epoch log (L11688 <= -> <)!
    eco_t1 = bd11._build_log_ecosystem("d26m-s12a-lrh1", role="notary", with_4_checkpoints=False)
    ch_t1 = copy.deepcopy(eco_t1["chain_at_cp1"])
    ch_t1["txs"][eco_t1["gen_op"]["txid"]]["confirmed_height"] = 1
    ch_t1["txs"][eco_t1["cp1_tx"]]["confirmed_height"] = 1
    ch_t1["txs"][eco_t1["gen_op"]["txid"]].pop("block_hash", None); ch_t1["txs"][eco_t1["gen_op"]["txid"]].pop("block_time", None)
    ch_t1["txs"][eco_t1["cp1_tx"]].pop("block_hash", None); ch_t1["txs"][eco_t1["cp1_tx"]].pop("block_time", None)
    ch_t1["names"][eco_t1["iss_name"]] = sv.make_name_history(eco_t1["iss_name"], eco_t1["iss_reg"], eco_t1["iss_pol"], {"link": {"notary": eco_t1["iss_role"]["xonly"]}}, first_height=1, update_height=1, firstupdate_self_funded=True)
    bd22._populate_blocks(ch_t1)
    tea_lrh1 = {"checkpoint_state_id": eco_t1["cp1_sid"], "checkpoint_txid": eco_t1["cp1_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": eco_t1["gen_op"], "issuer_name": eco_t1["iss_name"], "issuer_registration": eco_t1["iss_reg"], "log_id": eco_t1["log_id"], "log_root_height": 1, "next_log_policy": eco_t1["seal_pol"], "next_log_vout": 1, "root_log_id": eco_t1["log_id"], "seq": 1, "terminal": False}
    add("d26m-s12a-tea-lrh1-admit", ["SL-CONT-012"], "log_checkpoint", {"chain": ch_t1, "checkpoint": eco_t1["cp1_env"], "checkpoint_txid": eco_t1["cp1_tx"], "trusted_epoch_anchor": tea_lrh1}, "ADMIT", None, "D26-FIX-05: TEA with exact log_root_height==1 MUST ADMIT (kills L11635 <= -> <).")
    # 1-element ancestor_log_ids on fx4_sb's L1 (predecessor_log_id=l0_id, ancestor_log_ids=[l0_id], is_head=False) -> ADMIT (kills L11688 <= -> <!)
    tea_anc1 = {"ancestor_log_ids": [fx4_sb["l0_id"]], "checkpoint_state_id": sl.checkpoint_state_id(fx4_sb["l1_term"]["payload"]), "checkpoint_txid": fx4_sb["l1_term_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": fx4_sb["l1_term"]["payload"]["genesis_seal_outpoint"], "handover_next_policy": fx4_sb["pol_s"], "handover_next_vout": 1, "issuer_name": fx4_sb["nm"], "issuer_registration": fx4_sb["reg"], "log_id": fx4_sb["l1_id"], "log_root_height": int(fx4_sb["tea"]["log_root_height"]), "predecessor_log_id": fx4_sb["l0_id"], "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "root_log_id": fx4_sb["l0_id"], "seq": 1, "terminal": True}
    add("d26m-s12a-tea-1-ancestor-admit", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(fx4_sb["ch"]), "checkpoint": fx4_sb["l1_term"], "checkpoint_txid": fx4_sb["l1_term_tx"], "is_head": False, "trusted_epoch_anchor": tea_anc1}, "ADMIT", None, "D26-FIX-05: TEA with 1-element ancestor_log_ids MUST ADMIT (kills L11688 <= -> <).")

    # Unscoped 0x0b(log_seal) multi-break: (a) hi then lo unscoped + (b) scoped==h_c then unscoped==h_c (kills L4939, L4940!)
    # + rollback ratchet with cur_ex.confirmed_height == freeze_hc (kills L14273 >= -> >!)
    eco_ub = bd11._build_log_ecosystem("d26m-s12a-ub", role="notary", with_4_checkpoints=True)
    cp2_ub_h = int(eco_ub["chain_at_cp2"]["txs"][eco_ub["cp2_tx"]]["confirmed_height"])
    val_ub = {"link": {"notary": eco_ub["iss_role"]["xonly"]}}
    nh_ub0 = sv.make_name_history(eco_ub["iss_name"], eco_ub["iss_reg"], eco_ub["iss_pol"], val_ub, first_height=749000, update_height=749100, firstupdate_self_funded=True)
    u1_ub, u2_ub, u3_ub = nh_ub0["updates"][-1]["txid"], _h32("d26m-s12a-ub2"), _h32("d26m-s12a-ub3")
    brk_u_hi = {"genesis": GENESIS_MAIN, "h_c": cp2_ub_h + 4, "issuer": {"name": eco_ub["iss_name"], "registration": eco_ub["iss_reg"]}, "name_input": {"txid": u1_ub, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    brk_u_lo = {"genesis": GENESIS_MAIN, "h_c": cp2_ub_h, "issuer": {"name": eco_ub["iss_name"], "registration": eco_ub["iss_reg"]}, "name_input": {"txid": u2_ub, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    ch_ub = copy.deepcopy(eco_ub["chain_at_cp2"])
    ch_ub["names"][eco_ub["iss_name"]] = sv.make_name_history(
        eco_ub["iss_name"], eco_ub["iss_reg"], eco_ub["iss_pol"], val_ub,
        first_height=749000, update_height=749100, firstupdate_self_funded=True,
        extra_updates=[
            {"confirmed_height": cp2_ub_h + 5, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_u_hi).hex(), 0x00, h_c=cp2_ub_h + 4).hex(), "txid": u2_ub, "value": val_ub},
            {"confirmed_height": cp2_ub_h + 6, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_u_lo).hex(), 0x00, h_c=cp2_ub_h).hex(), "txid": u3_ub, "value": val_ub},
        ],
    )
    add("d26m-s12a-logseal-unscoped-multi-break-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": ch_ub, "checkpoint": eco_ub["cp2_env"], "checkpoint_txid": eco_ub["cp2_tx"], "is_head": True}, "REFUSE", "CRED_ISSUER_CLOSED", "D26-FIX-07: Two unscoped 0x0b(log_seal) breaks (hi then lo == h_cp) MUST adopt strictly tighter min_hc -> CRED_ISSUER_CLOSED.")
    # Scoped break at h_c == cp2_ub_h followed by unscoped break at EQUAL h_c == cp2_ub_h (kills L4940 or->and!)
    brk_sc_eq = {"genesis": GENESIS_MAIN, "h_c": cp2_ub_h, "issuer": {"name": eco_ub["iss_name"], "registration": eco_ub["iss_reg"]}, "log_id": _h32("d26m-s12a-other-log"), "name_input": {"txid": u1_ub, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    brk_un_eq = {"genesis": GENESIS_MAIN, "h_c": cp2_ub_h, "issuer": {"name": eco_ub["iss_name"], "registration": eco_ub["iss_reg"]}, "name_input": {"txid": u2_ub, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    ch_ub_eq = copy.deepcopy(eco_ub["chain_at_cp2"])
    ch_ub_eq["names"][eco_ub["iss_name"]] = sv.make_name_history(
        eco_ub["iss_name"], eco_ub["iss_reg"], eco_ub["iss_pol"], val_ub,
        first_height=749000, update_height=749100, firstupdate_self_funded=True,
        extra_updates=[
            {"confirmed_height": cp2_ub_h + 5, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_sc_eq).hex(), 0x00, h_c=cp2_ub_h).hex(), "txid": u2_ub, "value": val_ub},
            {"confirmed_height": cp2_ub_h + 6, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_un_eq).hex(), 0x00, h_c=cp2_ub_h).hex(), "txid": u3_ub, "value": val_ub},
        ],
    )
    add("d26m-s12a-logseal-scoped-to-unscoped-equal-hc-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": ch_ub_eq, "checkpoint": eco_ub["cp2_env"], "checkpoint_txid": eco_ub["cp2_tx"], "is_head": True}, "REFUSE", "CRED_ISSUER_CLOSED", "D26-FIX-07: Equal-h_c unscoped 0x0b(log_seal) upgrading prior scoped break MUST freeze log -> CRED_ISSUER_CLOSED.")

    # --- 12a-3: verify_log_fraud Mode 2 (revocation_omission) & Mode 3 (illegal_reversion) stray rec_b_raw_hex/rec_b_inclusion (L14892 x2, L15084 x2!) + Mode 4 cp_next.seq == cp_prev.seq (L15272!) ---
    eco_fr12 = bd11._build_log_ecosystem("d26m-s12a-fr", role="notary", with_4_checkpoints=True)
    ch_fr12 = copy.deepcopy(eco_fr12["chain_at_cp2"])
    rm.normalize_chain_fixture(ch_fr12)
    dk_fr12 = f"act:{_h32('d26m-s12a-fr-dk')}|*"
    rev_a12 = sl.sign_envelope({"denial_key": dk_fr12, "genesis": GENESIS_MAIN, "issued_at": 1770000000, "issuer": eco_fr12["iss_role_pin"], "log_id": eco_fr12["log_id"], "network": "main", "reason_code": "revoked", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1"}, [eco_fr12["iss_role"]["sk"]])
    rev_a12_leaf = sl.log_entry_digest(0x02, sl.content_addr(rev_a12))
    rev_br12, rev_bps12 = sl.build_log_batch_root([rev_a12_leaf])
    smt_a12 = {dk_fr12: sl.content_addr(rev_a12)}
    dr_a12 = sl.smt_root(smt_a12)
    cp1_fr_p = {**copy.deepcopy(eco_fr12["cp1_env"]["payload"]), "batch_count": 1, "batch_root": rev_br12, "cumulative_entries_count": 1, "denials_root": dr_a12}
    cp1_fr = sl.sign_envelope(cp1_fr_p, [eco_fr12["iss_role"]["sk"]])
    sid1_fr = sl.checkpoint_state_id(cp1_fr_p)
    cp1_fr_leaf = sl.ckpt_leaf(1, sid1_fr)
    cp2_fr_p = {**copy.deepcopy(eco_fr12["cp2_env"]["payload"]), "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": cp1_fr_leaf.hex(), "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "prev_checkpoint_id": sid1_fr}
    cp2_fr = sl.sign_envelope(cp2_fr_p, [eco_fr12["iss_role"]["sk"]])
    ch_fr12["txs"][eco_fr12["cp1_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_fr)).hex()
    ch_fr12["txs"][eco_fr12["cp2_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_fr)).hex()
    cpr_1_in_2 = sl.rfc9162_inclusion_proof([cp1_fr_leaf], 0)
    # Mode 2 (revocation_omission): absent in cp_b -> clean ADMIT vs stray rec_b_raw_hex / rec_b_inclusion -> CHAIN_FRAME_INVALID (kills L14892 x2!)
    fp_m2_base = {
        "batch_proof": rev_bps12[rev_a12_leaf], "checkpoints_proof": cpr_1_in_2,
        "cp_a": cp1_fr, "cp_a_txid": eco_fr12["cp1_tx"], "cp_b": cp2_fr, "cp_b_txid": eco_fr12["cp2_tx"],
        "fraud_mode": "revocation_omission", "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco_fr12["gen_op"], "log_id": eco_fr12["log_id"], "network": "main",
        "revocation": rev_a12, "role": "notary", "smt_proof": sl.smt_prove({}, dk_fr12),
        "type": "seallink-log-fraud/1",
    }
    add("d26m-s12a-fraud-m2-clean-admit", ["SL-CONT-013"], "log_fraud", {"chain": copy.deepcopy(ch_fr12), "fraud": copy.deepcopy(fp_m2_base), "journal": {"journal_id": _h32("d26m-s12a-jm20")}}, "ADMIT", None, "D26-FIX-07: revocation_omission with absent SMT proof and no rec_b fields MUST ADMIT.")
    add("d26m-s12a-fraud-m2-stray-rawhex-refuse", ["SL-CONT-013"], "log_fraud", {"chain": copy.deepcopy(ch_fr12), "fraud": {**copy.deepcopy(fp_m2_base), "rec_b_raw_hex": "deadbeef"}, "journal": {"journal_id": _h32("d26m-s12a-jm21")}}, "REFUSE", "WIRE_MEMBER", "D26-FIX-07: revocation_omission with absent SMT proof + stray rec_b_raw_hex MUST refuse WIRE_MEMBER.")
    add("d26m-s12a-fraud-m2-stray-inc-refuse", ["SL-CONT-013"], "log_fraud", {"chain": copy.deepcopy(ch_fr12), "fraud": {**copy.deepcopy(fp_m2_base), "rec_b_inclusion": {"batch_proof": rev_bps12[rev_a12_leaf], "checkpoint": cp1_fr, "checkpoint_txid": eco_fr12["cp1_tx"], "checkpoints_proof": cpr_1_in_2}}, "journal": {"journal_id": _h32("d26m-s12a-jm22")}}, "REFUSE", "WIRE_MEMBER", "D26-FIX-07: revocation_omission with absent SMT proof + stray rec_b_inclusion MUST refuse WIRE_MEMBER.")
    # Mode 3 (illegal_reversion): present in cp_a, absent in cp_b -> clean ADMIT vs stray rec_b_raw_hex / rec_b_inclusion -> WIRE_MEMBER!
    fp_m3_base = {
        "checkpoints_proof": cpr_1_in_2, "cp_a": cp1_fr, "cp_a_txid": eco_fr12["cp1_tx"],
        "cp_b": cp2_fr, "cp_b_txid": eco_fr12["cp2_tx"], "fraud_mode": "illegal_reversion",
        "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_fr12["gen_op"], "log_id": eco_fr12["log_id"],
        "network": "main", "rec_a": rev_a12, "role": "notary",
        "smt_proof_a": sl.smt_prove(smt_a12, dk_fr12), "smt_proof_b": sl.smt_prove({}, dk_fr12),
        "type": "seallink-log-fraud/1",
    }
    add("d26m-s12a-fraud-m3-clean-admit", ["SL-CONT-013"], "log_fraud", {"chain": copy.deepcopy(ch_fr12), "fraud": copy.deepcopy(fp_m3_base), "journal": {"journal_id": _h32("d26m-s12a-jm30")}}, "ADMIT", None, "D26-FIX-07: illegal_reversion with absent SMT proof b and no rec_b fields MUST ADMIT.")
    add("d26m-s12a-fraud-m3-stray-rawhex-refuse", ["SL-CONT-013"], "log_fraud", {"chain": copy.deepcopy(ch_fr12), "fraud": {**copy.deepcopy(fp_m3_base), "rec_b_raw_hex": "deadbeef"}, "journal": {"journal_id": _h32("d26m-s12a-jm31")}}, "REFUSE", "WIRE_MEMBER", "D26-FIX-07: illegal_reversion with absent SMT proof b + stray rec_b_raw_hex MUST refuse WIRE_MEMBER.")
    add("d26m-s12a-fraud-m3-stray-inc-refuse", ["SL-CONT-013"], "log_fraud", {"chain": copy.deepcopy(ch_fr12), "fraud": {**copy.deepcopy(fp_m3_base), "rec_b_inclusion": {"batch_proof": rev_bps12[rev_a12_leaf], "checkpoint": cp1_fr, "checkpoint_txid": eco_fr12["cp1_tx"], "checkpoints_proof": cpr_1_in_2}}, "journal": {"journal_id": _h32("d26m-s12a-jm32")}}, "REFUSE", "WIRE_MEMBER", "D26-FIX-07: illegal_reversion with absent SMT proof b + stray rec_b_inclusion MUST refuse WIRE_MEMBER.")
    # Mode 4 with cp_next.seq == cp_prev.seq (same log_id & genesis_seal_outpoint, spending cp1:1 with seq==1 <= 1!) -> ADMIT (kills L15272 <= -> <!)
    ch_m4_eq = copy.deepcopy(eco_fr12["chain_at_cp2"])
    rm.normalize_chain_fixture(ch_m4_eq)
    cp2_eq_p = {**copy.deepcopy(eco_fr12["cp1_env"]["payload"]), "prev_log_outpoint": {"txid": eco_fr12["cp1_tx"], "vout": 1}}
    cp2_eq = sl.sign_envelope(cp2_eq_p, [eco_fr12["iss_role"]["sk"]])
    ch_m4_eq["txs"][eco_fr12["cp2_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_eq)).hex()
    fp_m4_eq = {"cp_next": cp2_eq, "cp_next_txid": eco_fr12["cp2_tx"], "cp_prev": eco_fr12["cp1_env"], "cp_prev_txid": eco_fr12["cp1_tx"], "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_fr12["gen_op"], "log_id": eco_fr12["log_id"], "network": "main", "role": "notary", "type": "seallink-log-fraud/1"}
    add("d26m-s12a-fraud-m4-seq-eq-admit", ["SL-CONT-013"], "log_fraud", {"chain": ch_m4_eq, "fraud": fp_m4_eq, "journal": {"journal_id": _h32("d26m-s12a-jm4eq")}}, "ADMIT", None, "D26-FIX-07: invalid_checkpoint_chain with cp_next.seq == cp_prev.seq proves unlawful non-monotonic spend -> ADMIT.")

    # --- 12a-4: verify_credential custody_broken at h_cp (L11277!) & _extract_slnk_bytes_strict outputs+opreturns merge (L3271, L3284!) ---
    eco_cr12 = bd11._build_log_ecosystem("d26m-s12a-cb", role="cred", with_4_checkpoints=False)
    ch_cr12 = copy.deepcopy(eco_cr12["chain_at_cp1"])
    k_cr_alt = _kp("d26m-s12a-cb-alt")
    val_cr12 = {"link": {"cred": eco_cr12["iss_role"]["xonly"]}}
    ch_cr12["names"][eco_cr12["iss_name"]] = sv.make_name_history(
        eco_cr12["iss_name"], eco_cr12["iss_reg"], {"kind": "key", "pk": k_cr_alt["comp"]}, val_cr12,
        first_height=749000, update_height=749100, firstupdate_self_funded=True,
        extra_updates=[{"confirmed_height": 749150, "owner_policy": eco_cr12["iss_pol"], "sighash_bytes": [2], "txid": _h32("d26m-s12a-cb-brk"), "value": val_cr12}, {"confirmed_height": 749160, "owner_policy": eco_cr12["iss_pol"], "txid": _h32("d26m-s12a-cb-ok"), "value": val_cr12}],
    )
    add("d26m-s12a-cred-custody-broken-refuse", ["SL-CONT-012"], "credential", {"chain": ch_cr12, "credential": eco_cr12["item_env"], "log_ctx": {"batch_proof": eco_cr12["b1_proof"], "checkpoint": eco_cr12["cp1_env"], "checkpoint_txid": eco_cr12["cp1_tx"], "smt_proof": sl.smt_prove({}, eco_cr12["denial_key"])}}, "REFUSE", "NAME_WRITER_UNVERIFIED", "D26-FIX-06: Log-tracked credential whose issuer suffered custody break <= h_cp MUST refuse NAME_WRITER_UNVERIFIED.")
    # _extract_slnk_bytes_strict: tx with BOTH outputs (non-SLNK OP_RETURN + SLNK) AND opreturns matching (vout, spk) (kills L3271 & L3284!)
    ch_slnk = copy.deepcopy(eco_cr12["chain_at_cp1"])
    rm.normalize_chain_fixture(ch_slnk)
    cp1_tx_s = ch_slnk["txs"][eco_cr12["cp1_tx"]]
    slnk_hex0 = cp1_tx_s["outputs"]["0"]["script_pubkey_hex"]
    cp1_tx_s["outputs"]["2"] = {"script_pubkey_hex": "6a04deadbeef", "value_sat": 0}
    cp1_tx_s["opreturns"] = [{"script_pubkey_hex": slnk_hex0, "value_sat": 0, "vout": 0}]
    add("d26m-s12a-extract-slnk-outputs-merge-dedup-admit", ["SL-LDGR-001"], "log_checkpoint", {"chain": ch_slnk, "checkpoint": eco_cr12["cp1_env"], "checkpoint_txid": eco_cr12["cp1_tx"]}, "ADMIT", None, "D26-FIX-05: Transaction carrying both outputs (with non-SLNK OP_RETURN) and deduplicated opreturns MUST ADMIT.", normalize_chain=False)


def _add_sec12b_contracts_origin_roles(add: Callable[..., None]) -> None:
    """Section 12b: Contract neutrality (no-seal nb=0, 8-pk dormant 3-of-8), 0x08 orphan & ward issuer_only, root-rotate 0x0b cutoff & started_height=0, role 2-upds@rb, ward grant rbh==recent_h, & origin automaton pre-h_bind/max_history_steps/Path-1-depth/0x10-rec-depth/0x0d-0x0e@h_origin."""
    import build_d19_mut_c6 as mc6
    import build_draft11_suite as bd11

    # =========================================================================
    # 12b-1: Contract Neutrality (L17638 nb>0, L17706 n_cpks<=8) & 0x08 Termination (L18066 x2, L18090 x2)
    # =========================================================================
    # 1) Seal-less contract with window.not_before_height = 0 + party id/alice holding moderator key at h=749000 (> 0, <= tip=750000) -> WIRE_SIGNATURE (kills L17633 > -> >=!)
    fx_nb0 = rm._contract_fx()
    k_nb0_mod = _kp("d26m-s12b-nb0-mod")
    ch_nb0 = copy.deepcopy(fx_nb0["chain"])
    ch_nb0["names"]["id/alice"] = sv.make_name_history("id/alice", fx_nb0["_alice_reg"], fx_nb0["_alice_owner_pol"], {"link": {"grant": k_nb0_mod["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    c_nb0 = copy.deepcopy(fx_nb0["bundle"]["contract"])
    c_nb0.pop("seal", None)
    c_nb0["parties"][0] = {**c_nb0["parties"][0], "name_pin": {"name": "id/alice", "owner_policy": fx_nb0["_alice_owner_pol"], "registration": fx_nb0["_alice_reg"]}}
    c_nb0["window"] = {"not_before_height": 0}
    c_nb0["moderation"] = {"moderator_key": k_nb0_mod["xonly"], "moderator_kind": "agent", "rules_sha256": _h32("d26m-s12b-nb0-r")}
    v_nb0 = sl.sign_envelope({"contract_id": sl.object_id(c_nb0), "genesis": GENESIS_MAIN, "grant_id": sl.object_id(fx_nb0["bundle"]["grants"][0]["payload"]), "network": "main", "ordinal": 1, "request_salted_sha256": _h32("d26m-s12b-rq"), "response_salted_sha256": _h32("d26m-s12b-rs"), "rules_sha256": _h32("d26m-s12b-nb0-r"), "tip_height": 750000, "type": "seallink-verdict/1", "violated_rule": "rule-1"}, [k_nb0_mod["sk"]])
    add("d26m-s12b-contract-noseal-nb0-admit", ["SL-CONT-003"], "verdict", {"chain": ch_nb0, "contract": c_nb0, "verdict": v_nb0}, "REFUSE", "WIRE_SIGNATURE", "D26-FORK-2: Seal-less contract with window.not_before_height==0 MUST resolve formation height at tip_height (not 0), catching moderator overlap at h=749000 -> WIRE_SIGNATURE (kills L17633 > -> >=).")

    # 2) 8-key arbiter policy overlapping autonomous party dormant link.grant without manifest disclosure -> WIRE_SIGNATURE!
    ks_8d = [_kp(f"d26m-s12b-8d-{i}") for i in range(8)]
    pks_8d = sorted(k["xonly"] for k in ks_8d)
    sub3_pks = pks_8d[:3]
    h_sub3 = sl.sha256(sl.jcs_encode({"m": 2, "pks": sub3_pks})).hex()
    fx_8d = rm._contract_fx()
    ch_8d = copy.deepcopy(fx_8d["chain"])
    p_8d_own = {"kind": "key", "pk": _kp("d26m-s12b-8d-pown")["comp"]}
    p_8d_reg = {"txid": _h32("d26m-s12b-8d-preg"), "vout": 0}
    ch_8d["names"]["id/d26m-s12b-8d-p"] = sv.make_name_history("id/d26m-s12b-8d-p", p_8d_reg, p_8d_own, {"link": {"grant": {"p": h_sub3}}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    rm.normalize_chain_fixture(ch_8d)
    c_8d = copy.deepcopy(fx_8d["bundle"]["contract"])
    c_8d.pop("seal", None)
    c_8d["window"] = {"not_before_height": 749500}
    c_8d["parties"][0] = {**copy.deepcopy(fx_8d["bundle"]["contract"]["parties"][0]), "name_pin": {"name": "id/d26m-s12b-8d-p", "owner_policy": p_8d_own, "registration": p_8d_reg}}
    c_8d["arbiter_signing_policy"] = {"m": 1, "pks": pks_8d}
    tm_8d_p = {"contract_id": sl.object_id(c_8d), "genesis": GENESIS_MAIN, "issued_at": 1770000000, "network": "main", "reason": "dispute", "termination_branch": "arbiter", "type": "seallink-termination/1"}
    tm_8d = {"payload": tm_8d_p, "signatures": {"policy": {"m": 1, "pks": pks_8d}, "sigs": [{"pk": ks_8d[0]["xonly"], "sig": sl.schnorr_sign(sl.signing_digest(tm_8d_p), ks_8d[0]["sk"])}]}}
    add("d26m-s12b-neutral-8pk-dormant-3of8-refuse", ["SL-CONT-003"], "termination", {"chain": ch_8d, "contract": c_8d, "termination": tm_8d}, "REFUSE", "WIRE_SIGNATURE", "D26-FORK-2: 8-key arbiter policy against party with undisclosed dormant link.grant MUST refuse WIRE_SIGNATURE.", normalize_chain=False)

    # 3) 0x08 termination spend_txid orphaned (neither confirmed in blocks nor in_mempool: True) -> CHAIN_FRAME_INVALID (kills L18066 x2!)
    fx_or = rm._contract_fx()
    c_or = copy.deepcopy(fx_or["bundle"]["contract"])
    c_or["parties"][0]["signing_policy"] = {"m": 1, "pks": [fx_or["_keys"]["alice_gr"]["xonly"]]}
    tm_or = sl.sign_envelope({"contract_id": sl.object_id(c_or), "genesis": GENESIS_MAIN, "issued_at": 1770000000, "network": "main", "reason": "mutual", "termination_branch": "either_party", "type": "seallink-termination/1"}, [fx_or["_keys"]["alice_gr"]["sk"]])
    ch_or = copy.deepcopy(fx_or["chain"])
    sp_or = _h32("d26m-s12b-or-sp")
    seal_or = c_or["seal"]
    ch_or["txs"][seal_or["txid"]]["outputs"][str(seal_or["vout"])]["spent_by_txid"] = sp_or
    ch_or["txs"][sp_or] = {"inputs": [rm.make_policy_input(seal_or["txid"], seal_or["vout"], seal_or["script_policy"])], "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(tm_or["payload"]).hex()).hex(), "outputs": {}}
    rm.normalize_chain_fixture(ch_or)
    # Remove confirmed_height / block_hash / in_mempool so sp_or is genuinely orphaned!
    ch_or["txs"][sp_or].pop("confirmed_height", None)
    ch_or["txs"][sp_or].pop("block_hash", None)
    ch_or["txs"][sp_or].pop("block_time", None)
    ch_or["txs"][sp_or].pop("in_mempool", None)
    add("d26m-s12b-term-0x08-orphaned-spend-refuse", ["SL-CONT-005"], "termination", {"chain": ch_or, "contract": c_or, "spend_txid": sp_or, "termination": tm_or}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-13: 0x08 termination spend_txid that is orphaned (neither confirmed nor mempool) MUST refuse CHAIN_FRAME_INVALID.", normalize_chain=False)

    # 4) Detached issuer_only ward guardian_approvals where ward is NOT designated issuer party -> WIRE_SIGNATURE (kills L18090 x2!)
    of_tw = rm._base_origin_fixture()
    _activate_slot2(of_tw)
    rm.ensure_guardian_assent_anchors(of_tw["origin_bundle"], of_tw["chain"])
    rm.normalize_chain_fixture(of_tw["chain"])
    oid_tw = sl.object_id(of_tw["origin_bundle"]["origin"]["payload"])
    ward_pin_tw = {"name": of_tw["origin_bundle"]["name_binding"]["name"], "owner_policy": of_tw["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_tw["origin_bundle"]["name_binding"]["registration"]}
    c_tw = copy.deepcopy(rm._contract_fx()["bundle"]["contract"])
    c_tw.pop("seal", None)
    c_tw["parties"][0]["role"] = "issuer"
    c_tw["parties"][1] = {"name_pin": ward_pin_tw, "party_id": "ward_p2", "role": "beneficiary", "ward_origin_id": oid_tw}
    gr0_tw = of_tw["origin_bundle"]["guardian_records"][0]["payload"]
    gr1_tw = of_tw["origin_bundle"]["guardian_records"][1]["payload"]
    tm_tw_p = {"contract_id": sl.object_id(c_tw), "genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": oid_tw, "revision": 1, "ward_name": ward_pin_tw["name"]}, "issued_at": int(of_tw["chain"]["now"]) - 10, "network": "main", "reason": "unilateral", "termination_branch": "issuer_only", "type": "seallink-termination/1"}
    tm_tw = {"guardian_approvals": [
        {"guardian_name": gr0_tw["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(tm_tw_p, 1, gr0_tw["guardian"]["name"]), of_tw["_keys"]["g1_gr"]), "slot": 1},
        {"guardian_name": gr1_tw["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(tm_tw_p, 2, gr1_tw["guardian"]["name"]), of_tw["_keys"]["g2_gr"]), "slot": 2},
    ], "payload": tm_tw_p}
    add("d26m-s12b-term-ward-issuer-only-non-desig-refuse", ["SL-CONT-005"], "termination", {"chain": copy.deepcopy(of_tw["chain"]), "contract": c_tw, "origin_bundle": copy.deepcopy(of_tw["origin_bundle"]), "termination": tm_tw, "trusted_origin_issuer_pins": of_tw["trusted_origin_issuer_pins"]}, "REFUSE", "WIRE_SIGNATURE", "D26-FIX-13: Detached issuer_only ward termination by non-designated ward party MUST refuse WIRE_SIGNATURE.", normalize_chain=False)

    # =========================================================================
    # 12b-2: Statements root-rotate 0x0b cutoff == tip_height (L18636, L18651, L18655) & pending_override.started_height == 0 (L18936)
    # =========================================================================
    fx_rrt = rm._base_invocation_fixture()
    k_rrt_new = _kp("d26m-s12b-rrt-new")
    k_rrt_rot = _kp("d26m-s12b-rrt-rot")
    old_pol_rrt = {"m": 1, "pks": [fx_rrt["_keys"]["alice_gr"]["xonly"]]}
    nh_rrt0 = sv.make_name_history("id/alice", fx_rrt["_alice_reg"], fx_rrt["_alice_owner_pol"], {"link": {"grant": fx_rrt["_keys"]["alice_gr"]["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    tip_rrt = int(fx_rrt["chain"]["tip_height"])
    brk_rrt = {"compromised_policy": old_pol_rrt, "genesis": GENESIS_MAIN, "h_c": tip_rrt, "issuer": {"name": "id/alice", "registration": fx_rrt["_alice_reg"]}, "name_input": {"txid": nh_rrt0["updates"][-1]["txid"], "vout": 0}, "role": "grant", "type": "seallink-credential-break/1"}
    ch_rrt = copy.deepcopy(fx_rrt["chain"])
    ch_rrt["names"]["id/alice"] = sv.make_name_history("id/alice", fx_rrt["_alice_reg"], fx_rrt["_alice_owner_pol"], {"link": {"grant": fx_rrt["_keys"]["alice_gr"]["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True, extra_updates=[{"confirmed_height": tip_rrt, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_rrt).hex(), 0x00, h_c=tip_rrt).hex(), "txid": _h32("d26m-s12b-rrt-brk"), "value": {"link": {"grant": k_rrt_new["xonly"]}}}])
    stmt_rrt = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": {"name": "id/alice", "owner_policy": fx_rrt["_alice_owner_pol"], "registration": fx_rrt["_alice_reg"]}, "network": "main", "not_after": ch_rrt["now"] + 3600, "not_before": ch_rrt["now"] - 60, "seq": 1, "statement_kind": "root-rotate", "subject": {"host_id": "id/mail-host-a", "new_role_policy": {"m": 1, "pks": [k_rrt_rot["xonly"]]}}, "type": "seallink-statement/1"}, [k_rrt_new["sk"]])
    add("d26m-s12b-stmt-root-rotate-0b-hc-eq-tip-admit", ["SL-IDEN-005"], "statement", {"chain": ch_rrt, "expected_policy": old_pol_rrt, "journal": {"journal_id": _h32("d26m-s12b-jrrt")}, "local_host_id": "id/mail-host-a", "statement": stmt_rrt}, "ADMIT", None, "D26-FIX-15: root-rotate with 0x0b break at exact h_c == tip_height MUST ADMIT via compromised-key fallback (kills L18636/L18655).")
    # root-cancel with durable CRED_ISSUER_CLOSED cutoff_height == tip_height (100) + pending_override.started_height == 0 (< 1008) (kills L18651 & L18936!)
    stmt_rc0 = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": {"name": "id/alice", "owner_policy": fx_rrt["_alice_owner_pol"], "registration": fx_rrt["_alice_reg"]}, "network": "main", "not_after": ch_rrt["now"] + 3600, "not_before": ch_rrt["now"] - 60, "seq": 1, "statement_kind": "root-cancel", "subject": {"host_id": "id/mail-host-a", "override_id": _h32("d26m-s12b-ovr0")}, "type": "seallink-statement/1"}, [k_rrt_new["sk"]])
    ch_rc0 = copy.deepcopy(fx_rrt["chain"])
    ch_rc0["tip_height"] = 100
    ch_rc0["best_header_height"] = 100
    th_rc0 = _h32("d26m-s12b-rc0-th")
    ch_rc0["tip_hash"] = th_rc0
    ch_rc0["blocks"] = {th_rc0: 100}
    ch_rc0["txs"] = {}
    ch_rc0["observation_bracket"] = {"consistent": True, "end": {"hash": th_rc0, "height": 100}, "start": {"hash": th_rc0, "height": 100}}
    ch_rc0["comparison_peers"] = [{"hash_at_tip": th_rc0, "healthy": True, "height": 100, "id": "peer-1"}]
    ch_rc0["names"] = {"id/alice": sv.make_name_history("id/alice", fx_rrt["_alice_reg"], fx_rrt["_alice_owner_pol"], {"link": {"grant": k_rrt_new["xonly"]}}, first_height=10, update_height=20, firstupdate_self_funded=True)}
    j_rc0 = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {"cause": "CRED_ISSUER_CLOSED", "observed_at": ch_rc0["now"] - 10, "observed_height": 100, "subject": {"cutoff_height": 100, "name": "id/alice", "policy_sha256": sv._policy_sha256(old_pol_rrt), "registration": fx_rrt["_alice_reg"], "role": "grant", "subject_kind": "role"}}, "kind": "closure"}], "journal_id": _h32("d26m-s12b-jrc0")}
    add("d26m-s12b-stmt-root-cancel-cl-hc-eq-tip-h0-admit", ["SL-IDEN-005"], "statement", {"chain": ch_rc0, "expected_policy": old_pol_rrt, "journal": j_rc0, "local_host_id": "id/mail-host-a", "pending_override": {"host_id": "id/mail-host-a", "override_id": _h32("d26m-s12b-ovr0"), "started_height": 0}, "statement": stmt_rc0}, "ADMIT", None, "D26-FIX-15: root-cancel with durable cutoff_height == tip_height and pending_override.started_height == 0 MUST ADMIT (kills L18651/L18936).")

    # =========================================================================
    # 12b-3: Role Policy script_unsupported @ rb_h without prior rb_h role entry (L4517, L4521) & Ward Grant retired_before_height == recent_blk_h (L10639)
    # =========================================================================
    fx_r2 = rm._base_invocation_fixture()
    ch_r2 = copy.deepcopy(fx_r2["chain"])
    rb_h_r2 = int(ch_r2["blocks"][fx_r2["bundle"]["grants"][0]["payload"]["recent_block"]])
    # Update 1 at rb_h_r2 - 1 (k_old), Update 2 at rb_h_r2 with unsupported P2PKH script (saw_role_entry_at_rb == False!), Update 3 at rb_h_r2 restores alice_gr -> ADMIT!
    # Mutating L4521 (and->or) latches role_changed=True and refuses NAME_ROLE_CHANGED -> INSTANT KILL!
    nh_r2 = sv.make_name_history(
        "id/alice", fx_r2["_alice_reg"], fx_r2["_alice_owner_pol"],
        {"link": {"grant": fx_r2["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(fx_r2["_alice_man"]), "s": 1}},
        first_height=748000, update_height=rb_h_r2 - 1, firstupdate_self_funded=True,
        extra_updates=[
            {"confirmed_height": rb_h_r2, "txid": _h32("d26m-s12b-r2-u1"), "value": {"link": {"grant": fx_r2["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(fx_r2["_alice_man"]), "s": 1}}},
            {"confirmed_height": rb_h_r2, "txid": _h32("d26m-s12b-r2-u2"), "value": {"link": {"grant": fx_r2["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(fx_r2["_alice_man"]), "s": 1}}},
            {"confirmed_height": rb_h_r2, "txid": _h32("d26m-s12b-r2-u3"), "value": {"link": {"grant": fx_r2["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(fx_r2["_alice_man"]), "s": 1}}},
        ],
    )
    # Turn update [-3] (first update in block rb_h_r2) into non-SegWit P2PKH script_unsupported (saw_role_entry_at_rb == False!),
    # update [-2] rotates P2PKH -> alice_owner_pol, update [-1] self-renews alice_owner_pol -> alice_owner_pol (owner_authored=True!) -> ADMIT (kills L4517 & L4521)!
    p2pkh_u1 = bytes.fromhex("76a914" + ("aa" * 20) + "88ac")
    nh_r2["updates"][-3]["owner_policy"] = {"kind": "unsupported_script"}
    nh_r2["updates"][-3]["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", p2pkh_u1, name=b"id/alice", value=b"{}").hex()
    nh_r2["updates"][-2]["prev_input"]["witness_policy"] = {"kind": "unsupported_script"}
    ch_r2["names"]["id/alice"] = nh_r2
    add("d26m-s12b-role-unsupported-at-rb-no-prior-rb-admit", ["SL-IDEN-002"], "invocation", {"actual_message_meta": fx_r2["actual_message_meta"], "bundle": fx_r2["bundle"], "chain": ch_r2, "executor_cfg": fx_r2["executor_cfg"], "invocation": fx_r2["invocation"], "journal": {"journal_id": _h32("d26m-s12b-jr2")}}, "ADMIT", None, "D26-FIX-11: Unsupported script update at exact uh == recent_block_height with no prior same-block role entry followed by valid self-renewal MUST ADMIT (kills L4517/L4521).")

    # Ward-issued grant with recent_block at height H and guardian NAME_ROLE_CHANGED closure with retired_before_height == H -> ADMIT (kills L10639 < -> <=!)
    fx_wg = rm._base_invocation_fixture()
    of_wg = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_wg["origin_bundle"], of_wg["chain"])
    rm.normalize_chain_fixture(of_wg["chain"])
    oid_wg = sl.object_id(of_wg["origin_bundle"]["origin"]["payload"])
    ward_nm_wg = of_wg["origin_bundle"]["name_binding"]["name"]
    ward_reg_wg = of_wg["origin_bundle"]["name_binding"]["registration"]
    ward_opol_wg = of_wg["origin_bundle"]["name_binding"]["owner_policy"]
    gr0_wg = of_wg["origin_bundle"]["guardian_records"][0]["payload"]
    ch_wg = copy.deepcopy(of_wg["chain"])
    # Merge mail host + alice manifest into ch_wg
    for _k_tx, _v_tx in fx_wg["chain"]["txs"].items():
        ch_wg["txs"].setdefault(_k_tx, copy.deepcopy(_v_tx))
    for _k_nm, _v_nm in fx_wg["chain"]["names"].items():
        ch_wg["names"].setdefault(_k_nm, copy.deepcopy(_v_nm))
    for _k_bh, _v_bh in fx_wg["chain"]["blocks"].items():
        if _v_bh <= ch_wg["tip_height"]:
            ch_wg["blocks"].setdefault(_k_bh, _v_bh)
    rm.normalize_chain_fixture(ch_wg)
    rb_hash_wg = ch_wg["tip_hash"]
    rb_h_wg = int(ch_wg["tip_height"])
    gp_wg = copy.deepcopy(fx_wg["bundle"]["grants"][0]["payload"])
    gp_wg["issuer"] = {"name": ward_nm_wg, "owner_policy": ward_opol_wg, "registration": ward_reg_wg}
    gp_wg["recent_block"] = rb_hash_wg
    gp_wg["capabilities"][0]["target"] = f"mailbox:{ward_nm_wg}:work"
    for _q_wg in gp_wg["capabilities"][0].get("quotas", []):
        _q_wg["resource"] = f"mailbox:{ward_nm_wg}:work"
    gp_wg["guardian_context"] = {"event_class": "routine_read", "origin_id": oid_wg, "revision": 1, "ward_name": ward_nm_wg}
    g_wg = {"guardian_approvals": [{"guardian_name": gr0_wg["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(gp_wg, 1, gr0_wg["guardian"]["name"]), of_wg["_keys"]["g1_gr"]), "slot": 1}], "payload": gp_wg}
    # Re-anchor issuance tx for g_wg at tip_height (wait: issuance a_h > r_h! So use recent_block at tip_height - 5 and anchor at tip_height - 4!)
    rb_h_wg = ch_wg["tip_height"] - 5
    rb_hash_wg = next((bh for bh, hh in ch_wg["blocks"].items() if hh == rb_h_wg), _h32("d26m-s12b-wg-rb"))
    ch_wg["blocks"][rb_hash_wg] = rb_h_wg
    gp_wg["recent_block"] = rb_hash_wg
    gp_wg["not_before_height"] = rb_h_wg
    gp_wg["not_after_height"] = ch_wg["tip_height"] + 1000
    # Give g_wg its own dedicated fresh seal & funding tx at rb_h_wg - 10 so it never collides with fx_wg's original seal/issuance!
    seal_wg_tx = _h32("d26m-s12b-wg-seal")
    seal_wg_pol = copy.deepcopy(gp_wg["revocation"]["seal"]["script_policy"])
    gp_wg["revocation"]["seal"] = {"script_policy": seal_wg_pol, "txid": seal_wg_tx, "vout": 0}
    g_wg = {"guardian_approvals": [{"guardian_name": gr0_wg["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(gp_wg, 1, gr0_wg["guardian"]["name"]), of_wg["_keys"]["g1_gr"]), "slot": 1}], "payload": gp_wg}
    itx_wg = _h32("d26m-s12b-wg-itx")
    iss_prep_wg = {"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(g_wg), "grant_id": sl.object_id(gp_wg), "type": "seallink-issuance/1"}
    ch_wg["txs"][seal_wg_tx] = {"confirmed_height": rb_h_wg - 10, "inputs": [sv.make_segwit_input(_h32("d26m-s12b-wg-fnd"), 0)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(seal_wg_pol), "value_sat": 1000}, "1": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": fx_wg["_keys"]["alice_gr"]["comp"]}), "spent_by_txid": itx_wg, "value_sat": 1000}}}
    ch_wg["txs"][itx_wg] = {"confirmed_height": rb_h_wg + 1, "inputs": [rm.make_policy_input(seal_wg_tx, 1, {"kind": "key", "pk": fx_wg["_keys"]["alice_gr"]["comp"]})], "opreturn_hex": sl.encode_opreturn(0x01, sl.signing_digest(iss_prep_wg).hex()).hex(), "outputs": {}}
    rm.normalize_chain_fixture(ch_wg)
    inv_wg_p = copy.deepcopy(fx_wg["invocation"]["payload"])
    inv_wg_p["target"] = f"mailbox:{ward_nm_wg}:work"
    inv_wg_p["proof_path"][0]["grant_id"] = sl.object_id(gp_wg)
    inv_wg_p["proof_path"][0]["issuance_txid"] = itx_wg
    inv_wg = sl.sign_envelope(inv_wg_p, [fx_wg["_keys"]["agent_req"]["sk"]])
    g0_subj_wg = {"name": gr0_wg["guardian"]["name"], "policy_sha256": sv._policy_sha256({"m": 1, "pks": [of_wg["_keys"]["g1_gr"]["xonly"]]}), "registration": gr0_wg["guardian"]["registration"], "retired_before_height": rb_h_wg, "role": "grant", "subject_kind": "role"}
    j_wg_rbh = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {"cause": "NAME_ROLE_CHANGED", "observed_at": ch_wg["now"], "observed_height": ch_wg["tip_height"], "subject": g0_subj_wg}, "kind": "closure"}], "journal_id": _h32("d26m-s12b-jwgrbh")}
    ecfg_wg = copy.deepcopy(fx_wg["executor_cfg"])
    ecfg_wg["mailbox_bindings"][f"mailbox:{ward_nm_wg}:work"] = {"name": ward_nm_wg, "owner_policy": ward_opol_wg, "registration": ward_reg_wg}
    # Bind ward manifest declaring id/mail-host-a as mail provider so SERVICE_PROVIDER_UNBOUND passes!
    ward_man_wg = {**copy.deepcopy(fx_wg["_alice_man"]), "owner": ward_nm_wg}
    ward_man_h = sl.content_addr(ward_man_wg)
    u_leo_wg = ch_wg["names"][ward_nm_wg]["updates"][-1]
    u_leo_wg["output_script_hex"] = sl.encode_name_output(
        "NAME_UPDATE", bytes.fromhex(_spk_hex(u_leo_wg["owner_policy"])),
        name=ward_nm_wg.encode(), value=sl.jcs_encode({"link": {"origin": oid_wg}, "m": {"h": ward_man_h, "s": 1}}),
    ).hex()
    u_leo_wg.pop("value", None)
    ch_wg.setdefault("manifests", {})[ward_man_h] = ward_man_wg
    rm.normalize_chain_fixture(ch_wg)
    b_wg = {**copy.deepcopy(fx_wg["bundle"]), "grants": [g_wg], "manifests": {**copy.deepcopy(fx_wg["bundle"]["manifests"]), ward_man_h: ward_man_wg}, "origin_bundle": copy.deepcopy(of_wg["origin_bundle"])}
    add("d26m-s12b-ward-grant-rbh-eq-recent-h-admit", ["SL-ORIG-005"], "invocation", {"actual_message_meta": fx_wg["actual_message_meta"], "bundle": b_wg, "chain": ch_wg, "executor_cfg": ecfg_wg, "invocation": inv_wg, "journal": j_wg_rbh, "trusted_origin_issuer_pins": of_wg["trusted_origin_issuer_pins"]}, "ADMIT", None, "D26-FIX-15: Ward grant with recent_block height == guardian NAME_ROLE_CHANGED retired_before_height MUST ADMIT (kills L10639 < -> <=).", normalize_chain=False)

    # =========================================================================
    # 12b-4: Origin Automaton: status_seal spend @ h_origin & pre-h_bind emancipation (L7452, L8837, L8841, L8847, L8875 x2, L8876 x2, L8882),
    #        0x13 max_history_steps boundaries (L7930, L7952, L8420 x2, L8620, L8622, L8990 x2, L8505),
    #        Path-1 ward emancipation operator_min_depth (L9134, L9135 x2, L9162, L9163 x2),
    #        0x10 recovery cancel shallow depth (L8781 x2), & 0x0d/0x0e @ h_origin (L10051, L10127)!
    # =========================================================================
    # 1) status_seal capacity/1 confirmed at exact h_spend == h_origin (with pre-h_bind handover) -> ADMIT_AUTONOMOUS (kills L7452, L8837, L8847, L8882!)
    of_ph = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_ph["origin_bundle"], of_ph["chain"])
    ch_ph = copy.deepcopy(of_ph["chain"])
    orig_p_ph = of_ph["origin_bundle"]["origin"]["payload"]
    h_orig_ph = int(ch_ph["txs"][of_ph["origin_bundle"]["origin_anchor_txid"]]["confirmed_height"])
    h_bind_ph = int(ch_ph["txs"][of_ph["origin_bundle"]["name_binding_txid"]]["confirmed_height"])
    ss_ph = orig_p_ph["status_seal"]
    k_cap_ns = _kp("d26m-s12b-ph-ns")
    pol_cap_ns = {"kind": "key", "pk": k_cap_ns["comp"]}
    k_ad_ph = _kp("d26m-s12b-ph-ad")
    pol_ad_ph = {"kind": "key", "pk": k_ad_ph["comp"]}
    cap_p_ph = {"basis_sha256": _h32("d26m-s12b-ph-basis"), "genesis": GENESIS_MAIN, "issued_at": int(ch_ph["now"]) - 100, "issuer": copy.deepcopy(orig_p_ph["issuer"]), "network": "main", "next_status_policy": pol_cap_ns, "next_status_vout": 1, "origin_id": sl.object_id(orig_p_ph), "status_prev_outpoint": {"txid": ss_ph["txid"], "vout": ss_ph["vout"]}, "subject_new_owner_policy": pol_ad_ph, "type": "seallink-capacity/1"}
    cap_e_ph = sl.sign_envelope(cap_p_ph, [of_ph["_keys"]["reg_cred"]["sk"]])
    cap_tx_ph = _h32("d26m-s12b-ph-captx")
    ch_ph["txs"][ss_ph["txid"]]["confirmed_height"] = h_orig_ph - 5
    ch_ph["txs"][ss_ph["txid"]]["outputs"][str(ss_ph["vout"])]["spent_by_txid"] = cap_tx_ph
    ch_ph["txs"][cap_tx_ph] = {"confirmed_height": h_orig_ph, "inputs": [rm.make_policy_input(ss_ph["txid"], ss_ph["vout"], ss_ph["script_policy"])], "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_e_ph)).hex(), "outputs": {"1": {"script_pubkey_hex": _spk_hex(pol_cap_ns), "value_sat": 1000}}}
    # Handover ward name to pol_ad_ph at h_bind_ph (so pre-h_bind emancipation completes at h_bind_ph!)
    u1_ph = ch_ph["names"]["id/child-leo"]["updates"][-1]
    u2_ph = _name_upd("id/child-leo", pol_ad_ph, {"link": {"origin": sl.object_id(orig_p_ph)}}, txid=_h32("d26m-s12b-ph-ho1"), height=h_bind_ph, prev_txid=u1_ph["txid"], prev_pol=u1_ph["owner_policy"])
    u3_ph = _name_upd("id/child-leo", pol_ad_ph, {"link": {"origin": sl.object_id(orig_p_ph)}}, txid=_h32("d26m-s12b-ph-ho2"), height=h_bind_ph, prev_txid=u2_ph["txid"], prev_pol=pol_ad_ph)
    ch_ph["names"]["id/child-leo"]["updates"][-1]["confirmed_height"] = h_bind_ph
    ch_ph["names"]["id/child-leo"]["updates"].extend([u2_ph, u3_ph])
    ob_ph = {**copy.deepcopy(of_ph["origin_bundle"]), "capacity_record": cap_e_ph}
    rm.normalize_chain_fixture(ch_ph)
    add("d26m-s12b-cap-at-horigin-pre-hbind-admit", ["SL-ORIG-011"], "origin_status", {"chain": copy.deepcopy(ch_ph), "origin_bundle": copy.deepcopy(ob_ph), "trusted_origin_issuer_pins": of_ph["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-10: capacity/1 confirmed at exact h_spend == h_origin (<= h_bind) with handover MUST ADMIT_AUTONOMOUS (kills L7452/L8837/L8847/L8882).", normalize_chain=False)
    # Shallow pre-h_bind emancipation depth (tip_height == h_bind_ph -> depth 1 < 3 -> CHAIN_DEPTH_INSUFFICIENT, kills L8875 x2, L8876 x2!)
    ch_ph_sh = copy.deepcopy(ch_ph)
    ch_ph_sh["tip_height"] = h_bind_ph
    ch_ph_sh["best_header_height"] = h_bind_ph
    ch_ph_sh["blocks"] = {bh: hh for bh, hh in ch_ph_sh["blocks"].items() if hh <= h_bind_ph}
    ch_ph_sh["txs"] = {tk: tv for tk, tv in ch_ph_sh["txs"].items() if int(tv.get("confirmed_height", 0)) <= h_bind_ph}
    ch_ph_sh["block_times"] = {hk: hv for hk, hv in ch_ph_sh.get("block_times", {}).items() if int(hk) <= h_bind_ph}
    bt_hb_ph = int(ch_ph_sh["txs"][of_ph["origin_bundle"]["name_binding_txid"]].get("block_time") or ch_ph_sh["block_times"].get(str(h_bind_ph), ch_ph_sh["tip_median_time_past"]))
    ch_ph_sh["block_times"][str(h_bind_ph)] = bt_hb_ph
    ch_ph_sh["tip_median_time_past"] = bt_hb_ph
    th_ph_sh = next((bh for bh, hh in ch_ph_sh["blocks"].items() if hh == h_bind_ph), _h32("d26m-s12b-phsh"))
    ch_ph_sh["blocks"][th_ph_sh] = h_bind_ph
    ch_ph_sh["tip_hash"] = th_ph_sh
    ch_ph_sh["observation_bracket"] = {"consistent": True, "end": {"hash": th_ph_sh, "height": h_bind_ph}, "start": {"hash": th_ph_sh, "height": h_bind_ph}}
    ch_ph_sh["comparison_peers"] = [{"hash_at_tip": th_ph_sh, "healthy": True, "height": h_bind_ph, "id": "peer-1"}]
    ob_ph_sh = {**copy.deepcopy(ob_ph), "guardian_records": [], "guardian_assents": []}
    ob_ph_sh.pop("guardian_assent_anchors", None)
    add("d26m-s12b-pre-hbind-emancip-shallow-depth-refuse", ["SL-ORIG-011", "SL-LDGR-015"], "origin_status", {"chain": ch_ph_sh, "operator_min_depth": 3, "origin_bundle": ob_ph_sh, "trusted_origin_issuer_pins": of_ph["trusted_origin_issuer_pins"]}, "REFUSE", "CHAIN_DEPTH_INSUFFICIENT", "D26-FIX-10: Pre-h_bind emancipation handover below operator_min_depth MUST refuse CHAIN_DEPTH_INSUFFICIENT.", normalize_chain=False)

    # 2) 0x13 rebind max_history_steps over-cap (b1 & b2) (kills L7930, L7952, L8420 x2, L8620, L8622, L8990 x2!)
    rb12 = bd11._build_autonomous_origin_rebind_fixture("d26m-s12b-rb", h_offer=749500, h_13=749600, h_act=749744, tip_h=749800)
    b1_n12 = len(rb12["chain"]["names"]["id/alice-v1"]["updates"])
    # max_history_steps == b1_n12 - 1 -> b1 history exceeds max_history_steps -> ORIGIN_STATUS_INCOMPLETE!
    add("d26m-s12b-rebind-b1-over-cap-incomplete-refuse", ["SL-ORIG-014"], "origin_status", {"chain": copy.deepcopy(rb12["chain"]), "max_history_steps": b1_n12 - 1, "origin_bundle": copy.deepcopy(rb12["origin_bundle"]), "trusted_origin_issuer_pins": rb12["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "D26-FIX-10: Origin whose active binding exceeds max_history_steps MUST refuse ORIGIN_STATUS_INCOMPLETE.")
    # b2_cnt_h13 == 3 (fu, ex1, off <= h_13; plus act at 749744 -> 4 total): max_history_steps=3 -> rejected (3 > 2), max_history_steps=4 -> promoted id/alice-v2 (3 <= 3, kills L8620/L8622!)
    rb12_b2 = bd11._build_autonomous_origin_rebind_fixture("d26m-s12b-rbb2", h_offer=749500, h_13=749600, h_act=749744, tip_h=749800)
    b2_upds_12 = rb12_b2["chain"]["names"]["id/alice-v2"]["updates"]
    b2_u_fu, b2_u_off, b2_u_act = b2_upds_12[0], copy.deepcopy(b2_upds_12[1]), copy.deepcopy(b2_upds_12[2])
    b2_pol_12 = b2_u_fu["owner_policy"]
    b2_ex1 = _name_upd("id/alice-v2", b2_pol_12, {}, txid=_h32("d26m-s12b-b2ex1"), height=749420, prev_txid=b2_u_fu["txid"], prev_pol=b2_pol_12)
    b2_u_off["prev_input"] = {**b2_u_off["prev_input"], "txid": b2_ex1["txid"], "vout": 0}
    rb12_b2["chain"]["names"]["id/alice-v2"]["updates"] = [b2_u_fu, b2_ex1, b2_u_off, b2_u_act]
    rb12_b2["chain"]["txs"][b2_ex1["txid"]] = {"confirmed_height": 749420, "inputs": [rm.make_policy_input(b2_u_fu["txid"], 0, b2_pol_12)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(b2_pol_12), "spent_by_txid": b2_u_off["txid"], "value_sat": 1000}}}
    if b2_u_fu["txid"] in rb12_b2["chain"]["txs"] and "0" in rb12_b2["chain"]["txs"][b2_u_fu["txid"]].get("outputs", {}):
        rb12_b2["chain"]["txs"][b2_u_fu["txid"]]["outputs"]["0"]["spent_by_txid"] = b2_ex1["txid"]
    if b2_u_off["txid"] in rb12_b2["chain"]["txs"] and rb12_b2["chain"]["txs"][b2_u_off["txid"]].get("inputs"):
        rb12_b2["chain"]["txs"][b2_u_off["txid"]]["inputs"][0]["prev_txid"] = b2_ex1["txid"]
        rb12_b2["chain"]["txs"][b2_u_off["txid"]]["inputs"][0]["prev_vout"] = 0
    rm.normalize_chain_fixture(rb12_b2["chain"])
    add("d26m-s12b-rebind-b2-over-cap-inert-admit", ["SL-ORIG-014"], "origin_status", {"chain": copy.deepcopy(rb12_b2["chain"]), "expect_active_name": "id/alice-v1", "max_history_steps": 3, "origin_bundle": copy.deepcopy(rb12_b2["origin_bundle"]), "trusted_origin_issuer_pins": rb12_b2["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-10: Rebind with b2 updates <= h_13 exceeding max_history_steps-1 MUST skip inertly (kills L8620/L8622).")
    add("d26m-s12b-rebind-b2-postact-over-cap-abort-admit", ["SL-ORIG-014"], "origin_status", {"chain": copy.deepcopy(rb12_b2["chain"]), "expect_active_name": "id/alice-v1", "max_history_steps": 4, "origin_bundle": copy.deepcopy(rb12_b2["origin_bundle"]), "trusted_origin_issuer_pins": rb12_b2["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-10: Rebind passing h_13 cap (3<=3) but exceeding post-activation b2 step cap MUST abort cleanly on id/alice-v1 (kills L8990).")
    add("d26m-s12b-rebind-b2-exact-cap-admit", ["SL-ORIG-014"], "origin_status", {"chain": copy.deepcopy(rb12_b2["chain"]), "expect_active_name": "id/alice-v2", "max_history_steps": 5, "origin_bundle": copy.deepcopy(rb12_b2["origin_bundle"]), "trusted_origin_issuer_pins": rb12_b2["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-10: Rebind with b2 within max_history_steps=5 MUST ADMIT_AUTONOMOUS on id/alice-v2 (kills L8622/L8990 > -> >=).")

    # 3) Path-1 post-h_bind capacity/1 emancipation handover operator_min_depth=3 at est_h_p1 (shallow vs exact -> kills L9134, L9135 x2!)
    of_p1 = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_p1["origin_bundle"], of_p1["chain"])
    ch_p1 = copy.deepcopy(of_p1["chain"])
    orig_p_p1 = of_p1["origin_bundle"]["origin"]["payload"]
    ss_p1 = orig_p_p1["status_seal"]
    k_p1_ns = _kp("d26m-s12b-p1-ns")
    pol_p1_ns = {"kind": "key", "pk": k_p1_ns["comp"]}
    k_p1_ad = _kp("d26m-s12b-p1-ad")
    pol_p1_ad = {"kind": "key", "pk": k_p1_ad["comp"]}
    cap_e_p1 = sl.sign_envelope({"basis_sha256": _h32("d26m-s12b-p1-b"), "genesis": GENESIS_MAIN, "issued_at": int(ch_p1["now"]) - 100, "issuer": copy.deepcopy(orig_p_p1["issuer"]), "network": "main", "next_status_policy": pol_p1_ns, "next_status_vout": 1, "origin_id": sl.object_id(orig_p_p1), "status_prev_outpoint": {"txid": ss_p1["txid"], "vout": ss_p1["vout"]}, "subject_new_owner_policy": pol_p1_ad, "type": "seallink-capacity/1"}, [of_p1["_keys"]["reg_cred"]["sk"]])
    cap_tx_p1 = _h32("d26m-s12b-p1-captx")
    ch_p1["txs"][ss_p1["txid"]]["outputs"][str(ss_p1["vout"])]["spent_by_txid"] = cap_tx_p1
    ch_p1["txs"][cap_tx_p1] = {"confirmed_height": 750050, "inputs": [rm.make_policy_input(ss_p1["txid"], ss_p1["vout"], ss_p1["script_policy"])], "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_e_p1)).hex(), "outputs": {"1": {"script_pubkey_hex": _spk_hex(pol_p1_ns), "value_sat": 1000}}}
    u1_p1 = ch_p1["names"]["id/child-leo"]["updates"][-1]
    u2_p1 = _name_upd("id/child-leo", pol_p1_ad, {"link": {"origin": sl.object_id(orig_p_p1)}}, txid=_h32("d26m-s12b-p1-ho1"), height=750060, prev_txid=u1_p1["txid"], prev_pol=u1_p1["owner_policy"])
    u3_p1 = _name_upd("id/child-leo", pol_p1_ad, {"link": {"origin": sl.object_id(orig_p_p1)}}, txid=_h32("d26m-s12b-p1-ho2"), height=750070, prev_txid=u2_p1["txid"], prev_pol=pol_p1_ad)
    ch_p1["names"]["id/child-leo"]["updates"].extend([u2_p1, u3_p1])
    rm.normalize_chain_fixture(ch_p1)
    ob_p1 = {**copy.deepcopy(of_p1["origin_bundle"]), "capacity_record": cap_e_p1}
    # Shallow depth==1 (tip 750070) -> CHAIN_DEPTH_INSUFFICIENT; exact depth==3 (tip 750072) -> ADMIT_AUTONOMOUS!
    for tag_p1, tip_p1, want_v_p1, want_c_p1 in [("shallow-depth-refuse", 750070, "REFUSE", "CHAIN_DEPTH_INSUFFICIENT"), ("exact-depth3-admit", 750072, "ADMIT_AUTONOMOUS", None)]:
        ch_x = copy.deepcopy(ch_p1)
        ch_x["tip_height"] = tip_p1
        ch_x["best_header_height"] = tip_p1
        ch_x["blocks"] = {bh: hh for bh, hh in ch_x["blocks"].items() if hh <= tip_p1}
        ch_x["block_times"] = {hk: hv for hk, hv in ch_x.get("block_times", {}).items() if int(hk) <= tip_p1}
        if tip_p1 == 750070:
            bt_p1_70 = int(ch_x["names"]["id/child-leo"]["updates"][-1]["block_time"])
            ch_x["block_times"]["750070"] = bt_p1_70
            ch_x["tip_median_time_past"] = bt_p1_70
        elif str(tip_p1) in ch_x["block_times"]:
            ch_x["tip_median_time_past"] = int(ch_x["block_times"][str(tip_p1)])
        th_x = next((bh for bh, hh in ch_x["blocks"].items() if hh == tip_p1), _h32(f"d26m-s12b-ep1-{tip_p1}"))
        ch_x["blocks"][th_x] = tip_p1
        ch_x["tip_hash"] = th_x
        ch_x["observation_bracket"] = {"consistent": True, "end": {"hash": th_x, "height": tip_p1}, "start": {"hash": th_x, "height": tip_p1}}
        ch_x["comparison_peers"] = [{"hash_at_tip": th_x, "healthy": True, "height": tip_p1, "id": "peer-1"}]
        add(f"d26m-s12b-ward-p1-est-{tag_p1}", ["SL-ORIG-011", "SL-LDGR-015"], "origin_status", {"chain": ch_x, "operator_min_depth": 3, "origin_bundle": copy.deepcopy(ob_p1), "trusted_origin_issuer_pins": of_p1["trusted_origin_issuer_pins"]}, want_v_p1, want_c_p1, f"D26-FIX-10: Path-1 post-h_bind emancipation handover at tip={tip_p1} (est_h=750070, min_depth=3) MUST return {want_v_p1}/{want_c_p1}.", normalize_chain=False)

    # 4) Pending 0x0c recovery cancelled by 0x10 at shallow depth < operator_min_depth=3 -> CHAIN_DEPTH_INSUFFICIENT (kills L8781 x2!)
    of_rc10 = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_rc10["origin_bundle"], of_rc10["chain"])
    ch_rc10 = copy.deepcopy(of_rc10["chain"])
    op_rc10 = of_rc10["origin_bundle"]["origin"]["payload"]
    oid_rc10 = sl.object_id(op_rc10)
    rpol_rc10 = op_rc10["name_recovery"]["recovery_seal"]["script_policy"]
    rseal_rc10 = op_rc10["name_recovery"]["recovery_seal"]["txid"]
    k_rc10_ad = _kp("d26m-s12b-rc10-ad")
    pol_rc10_ad = {"kind": "key", "pk": k_rc10_ad["comp"]}
    rec_reg_rc10 = {"txid": _h32("d26m-s12b-rc10-reg"), "vout": 0}
    rec_obj_rc10 = {"binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/leo-rc10", "network": "main", "next_recovery_policy": rpol_rc10, "next_recovery_vout": 1, "origin_id": oid_rc10, "owner_policy": pol_rc10_ad, "registration": rec_reg_rc10, "seq": 2, "supersedes_binding_id": sl.object_id(of_rc10["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1"}
    rec_tx_rc10 = _h32("d26m-s12b-rc10-tx")
    ch_rc10["txs"][rseal_rc10]["outputs"]["0"]["spent_by_txid"] = rec_tx_rc10
    ch_rc10["txs"][rec_tx_rc10] = {"confirmed_height": 750000, "inputs": [rm.make_policy_input(rseal_rc10, 0, rpol_rc10)], "opreturn_hex": rm.encode_0c(rec_obj_rc10).hex(), "outputs": {"0": {"script_pubkey_hex": rm.encode_0c(rec_obj_rc10).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(rpol_rc10), "value_sat": 1000}}}
    # Cancel 0x10 on id/child-leo at tip_height (750100 -> depth 1 < 3!)
    leo_last = ch_rc10["names"]["id/child-leo"]["updates"][-1]
    c10_rec_tx = _h32("d26m-s12b-rc10-c10")
    ch_rc10["names"]["id/child-leo"]["updates"].append({
        "confirmed_height": ch_rc10["tip_height"], "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x10, sl.object_id(rec_obj_rc10)).hex(),
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(leo_last["owner_policy"])), name=b"id/child-leo", value=sl.jcs_encode({"link": {"origin": oid_rc10}})).hex(),
        "owner_policy": leo_last["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": leo_last["txid"], "vout": 0, "witness_policy": leo_last["owner_policy"]},
        "txid": c10_rec_tx, "vout": 0,
    })
    ch_rc10["txs"][c10_rec_tx] = {"confirmed_height": ch_rc10["tip_height"], "inputs": [rm.make_policy_input(leo_last["txid"], 0, leo_last["owner_policy"])], "opreturn_hex": sl.encode_opreturn(0x10, sl.object_id(rec_obj_rc10)).hex(), "outputs": {}}
    ob_rc10 = {**copy.deepcopy(of_rc10["origin_bundle"]), "recovery_bindings": [rec_obj_rc10]}
    rm.normalize_chain_fixture(ch_rc10)
    add("d26m-s12b-rec-0x10-cancel-shallow-depth-refuse", ["SL-ORIG-014", "SL-LDGR-015"], "origin_status", {"chain": ch_rc10, "operator_min_depth": 3, "origin_bundle": ob_rc10, "trusted_origin_issuer_pins": of_rc10["trusted_origin_issuer_pins"]}, "REFUSE", "CHAIN_DEPTH_INSUFFICIENT", "D26-FIX-10: 0x10 cancel of pending 0x0c recovery below operator_min_depth MUST refuse CHAIN_DEPTH_INSUFFICIENT.", normalize_chain=False)


def _add_sec12c_sessions_fed_mig_spv(add: Callable[..., None]) -> None:
    """Section 12c: Transport canonicalization (L494, L522-529), zero-debit halt multi-quota & bearer_session same-window/extra_sess_qs (L1902-2054, L20019, L21920, L22961-23053), preauth closure suppression (L19234-19317), federation (L23779-23932), migration p_sp_h==p_cre_h (L23437-23438), Tier-2 SPV P2WSH & snap (L222-223, L16908-17508), & 65536B disclosed clause (L20495)."""
    import build_draft13_suite as bd13

    # =========================================================================
    # 12c-1: Transport Canonicalization via statement-head replay collision (L494, L521-529!)
    # =========================================================================
    fx_tr12 = rm._base_invocation_fixture()
    tr_iss_pin = {"name": "id/alice", "owner_policy": fx_tr12["_alice_owner_pol"], "registration": fx_tr12["_alice_reg"]}
    tr_epol = {"m": 1, "pks": [fx_tr12["_keys"]["alice_gr"]["xonly"]]}
    for tag_tc, tr_k, ep_a, ep_b in [
        ("ipv6-slash", "https-tls-spki", "https://[2606:2800:220:1::1]", "https://[2606:2800:0220:0001::1]:443/"),
        ("hostport-slash", "example.org/smtp", "[2606:2800:220:1::1]:993/inbox", "[2606:2800:0220:0001::1]:993/inbox"),
        ("opaque-colon", "example.org/signal", "signal:alice.42", "SIGNAL:alice.42"),
    ]:
        spki_tc = _h32(f"d26m-s12c-spki-{tag_tc}")
        st_a_p = {"genesis": GENESIS_MAIN, "issuer": tr_iss_pin, "network": "main", "not_after": fx_tr12["chain"]["now"] + 3600, "not_before": fx_tr12["chain"]["now"] - 60, "seq": 1, "statement_kind": "transport-binding", "subject": {"endpoint": ep_a, "key_alg": "sha256-spki", "key_hex": spki_tc, "transport": tr_k}, "type": "seallink-statement/1"}
        st_b_p = {**st_a_p, "subject": {"endpoint": ep_b, "key_alg": "sha256-spki", "key_hex": spki_tc, "transport": tr_k}}
        st_b = sl.sign_envelope(st_b_p, [fx_tr12["_keys"]["alice_gr"]["sk"]])
        sk_a = sv._statement_subject_scope_key(st_a_p)
        j_tc = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {"issuer_name": "id/alice", "issuer_registration": fx_tr12["_alice_reg"], "scope_key": sk_a, "seq": 1, "signer_class": "role", "statement_id": sl.object_id(st_a_p), "statement_kind": "transport-binding"}, "kind": "statement-head"}], "journal_id": _h32(f"d26m-s12c-jtc-{tag_tc}")}
        add(f"d26m-s12c-transport-canon-{tag_tc}-replay-refuse", ["SL-IDEN-005"], "statement", {"chain": copy.deepcopy(fx_tr12["chain"]), "expected_policy": tr_epol, "journal": j_tc, "statement": st_b}, "REFUSE", "MANIFEST_ROLLBACK", f"D26-FIX-03: TransportBindingSubject canonicalization ({ep_a} == {ep_b}) MUST collide as MANIFEST_ROLLBACK.")

    # =========================================================================
    # 12c-2: Bearer session exact same-window seconds:3600 (L21920), extra_sess_qs global seallink/count sole discriminator (L22955),
    #        and zero-debit halt followed by op=checkpoint(max_wall_sec="0") ADMIT (kills L22991 & L23045 and->or!)
    # =========================================================================
    def _mk_s12c_sess(tag: str, grant_qs: list[dict[str, Any]], sess_qs: list[dict[str, Any]]) -> dict[str, Any]:
        fx_s = rm._contract_fx()
        c_s = copy.deepcopy(fx_s["bundle"]["contract"])
        cl0 = copy.deepcopy(fx_s["bundle"]["disclosed_clauses"]["0"]["clause"])
        cl0["machine_terms"]["capabilities"][0]["quotas"] = copy.deepcopy(grant_qs)
        salt0 = _h32(f"d26m-s12c-bs-csalt-{tag}")
        c_s["clause_commitments"] = [sl.clause_commit(salt0, cl0)]
        cid_s = sl.object_id(c_s)
        now_s = int(fx_s["chain"]["now"])
        a0 = sl.sign_envelope({"expires_at": now_s + 3600, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32(f"d26m-s12c-bs-a0-{tag}"), "party_id": c_s["parties"][0]["party_id"], "party_role": c_s["parties"][0]["role"], "target_id": cid_s, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_s["_keys"]["alice_gr"]["sk"]])
        a1 = sl.sign_envelope({"expires_at": now_s + 3600, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32(f"d26m-s12c-bs-a1-{tag}"), "party_id": c_s["parties"][1]["party_id"], "party_role": c_s["parties"][1]["role"], "target_id": cid_s, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_s["_keys"]["agent_req"]["sk"]])
        gp_s = copy.deepcopy(fx_s["bundle"]["grants"][0]["payload"])
        gp_s["contract_id"] = cid_s
        gp_s["capabilities"][0]["quotas"] = copy.deepcopy(grant_qs)
        rm._reanchor_grant(fx_s, gp_s)
        g_s = fx_s["bundle"]["grants"][0]
        gid_s = sl.object_id(gp_s)
        itx_s = fx_s["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        bundle = {"contract": c_s, "contract_assents": [a0, a1], "disclosed_clauses": {"0": {"clause": cl0, "salt_hex": salt0}}, "grants": [g_s]}
        rm.attach_assent_anchors(fx_s["chain"], bundle, [a0, a1], anchor_height=749500, tag=f"d26m-s12c-bs-{tag}")
        rm.normalize_chain_fixture(fx_s["chain"])
        so_env = sl.sign_envelope({
            "exp": now_s + 300, "executor": {"key": fx_s["executor_cfg"]["key"], "name": fx_s["executor_cfg"]["name"]},
            "genesis": GENESIS_MAIN, "iat": now_s - 10, "network": "main", "nonce": _h32(f"d26m-s12c-son-{tag}"),
            "op": "open", "proof_path": [{"grant_id": gid_s, "issuance_txid": itx_s}],
            "quotas": copy.deepcopy(sess_qs), "slot_binding": "station:id/station-a:slot1", "type": "seallink-session-open/1",
        }, [fx_s["_keys"]["agent_req"]["sk"]])
        return {"bundle": bundle, "chain": fx_s["chain"], "contract": c_s, "disclosed_clauses": bundle["disclosed_clauses"], "executor_cfg": fx_s["executor_cfg"], "fx": fx_s, "gid": gid_s, "grant": g_s, "so_env": so_env}

    q_st_blk100 = {"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "blocks:100"}
    sfx_eqw = _mk_s12c_sess("eq-win-blk100", [q_st_blk100], [q_st_blk100])
    add(
        "d26m-s12c-bs-same-window-3600-admit", ["SL-GRNT-013"], "session_lifecycle",
        {
            "executor_cfg": sfx_eqw["executor_cfg"],
            "journal": {"journal_id": _h32("d26m-s12c-jbs1")},
            "steps": [{"bundle": sfx_eqw["bundle"], "chain": sfx_eqw["chain"], "kind": "session_open", "label": "open-eq-blk100", "session_open": sfx_eqw["so_env"], "want_verdict": "ADMIT"}],
        },
        "ADMIT", None, "D26-FIX-16: session_open with exact same blocks:100 window on grant and session MUST ADMIT (kills L21913 <= -> <).", module="bearer-sessions",
    )

    # Sole-discriminator extra_sess_qs global seallink/count (WITHOUT prefix quota masking!) -> 2nd use QUOTA_EXCEEDED (kills L22955 or->and!)
    fx_gc12 = rm._base_invocation_fixture()
    gp_gc12 = copy.deepcopy(fx_gc12["bundle"]["grants"][0]["payload"])
    q_mail_r12 = {"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "reads", "window": "term"}
    q_glob_1 = {"kind": "seallink/count", "max": "1", "resource": "global:reads", "unit": "reads", "window": "term"}
    gp_gc12["capabilities"] = [{"action": "mail/read", "quotas": [q_mail_r12, q_glob_1], "target": "mailbox:id/alice:work"}]
    rm._reanchor_grant(fx_gc12, gp_gc12)
    g_gc12 = fx_gc12["bundle"]["grants"][0]
    gid_gc12 = sl.object_id(gp_gc12)
    itx_gc12 = fx_gc12["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    now_gc12 = int(fx_gc12["chain"]["now"])
    sid_gc12 = _h32("d26m-s12c-gc-sid")
    tok_gc12 = "cd" * 32
    j_gc12 = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [{
            "body": {
                "expires_at": now_gc12 + 300, "grant_id": gid_gc12, "nonce": _h32("d26m-s12c-gc-sn"),
                "op": "open", "proof_path": [{"grant_id": gid_gc12, "issuance_txid": itx_gc12}],
                "quotas": [{**q_glob_1, "window": "seconds:1800"}],
                "recorded_at": now_gc12 - 10, "request_id": sid_gc12, "root_recent_height": 749990,
                "session_id": sid_gc12, "slot_binding": "slot:gc12", "token_sha256": sl.sha256(tok_gc12.encode()).hex(),
            },
            "kind": "session-state",
        }],
        "journal_id": _h32("d26m-s12c-jgc12"),
    }
    add(
        "d26m-s12c-bs-extra-sess-global-count-sole-cap", ["SL-GRNT-013"], "session_lifecycle",
        {
            "executor_cfg": fx_gc12["executor_cfg"],
            "journal": j_gc12,
            "manifests": fx_gc12["bundle"]["manifests"],
            "steps": [
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "msg-1"}, "chain": fx_gc12["chain"], "grant_env": g_gc12, "kind": "bearer_session", "label": "use-1-ok", "slot_binding": "slot:gc12", "target": "mailbox:id/alice:work", "token": tok_gc12, "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "msg-2"}, "chain": fx_gc12["chain"], "grant_env": g_gc12, "kind": "bearer_session", "label": "use-2-cap", "slot_binding": "slot:gc12", "target": "mailbox:id/alice:work", "token": tok_gc12, "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None, "D26-FIX-16: Sole-discriminator narrowed global seallink/count extra_sess_qs (max=1) MUST enforce QUOTA_EXCEEDED on 2nd use (kills L22955 or->and).", module="bearer-sessions",
    )

    # =========================================================================
    # 12c-3: _grant_targets_this_executor & _backing_grant_preauth_ok closure suppression (L19249, L19292, L19300, L19311!)
    #        Step 5.5 _verify_named_recipient_auth buffers SEAL_SPENT on recipient.mode="name" auth seal and invokes _backing_grant_preauth_ok!
    # =========================================================================
    # Helper: spend recipient_auth_proof's auth seal on id/agent-1 so Step 5.5 _verify_named_recipient_auth buffers SEAL_SPENT & calls _backing_grant_preauth_ok!
    def _spend_rcpt_auth_seal(fx_t: dict[str, Any], tag_s: str) -> None:
        raseal = fx_t["bundle"]["recipient_auth_proof"]["entry"]["seal"]
        rsp_tx = _h32(f"d26m-s12c-rasp-{tag_s}")
        fx_t["chain"]["txs"][raseal["txid"]]["outputs"][str(raseal["vout"])]["spent_by_txid"] = rsp_tx
        fx_t["chain"]["txs"][rsp_tx] = {"confirmed_height": 749999, "inputs": [rm.make_policy_input(raseal["txid"], raseal["vout"], raseal["script_policy"])], "outputs": {}}
        rm.normalize_chain_fixture(fx_t["chain"])

    # 1) Named recipient spent auth seal + executor_ref targeting id/mail-host-a while invocation + executor_cfg are id/wrong-executor -> SEAL_SPENT with 0 writes (kills L19249 & L19311!)
    fx_pa = rm._base_invocation_fixture()
    gp_pa = copy.deepcopy(fx_pa["bundle"]["grants"][0]["payload"])
    gp_pa.pop("executor", None)
    gp_pa["executor_ref"] = {"label": "work", "provider_of": "id/alice", "service_type": "mail"}
    ag_nm_pa = fx_pa["bundle"]["recipient_manifest"]["owner"]
    ag_nh_pa = fx_pa["chain"]["names"][ag_nm_pa]
    gp_pa["recipient"] = {"mode": "name", "name": ag_nm_pa, "owner_policy": ag_nh_pa["updates"][-1]["owner_policy"], "registration": ag_nh_pa["registration"]}
    rm._reanchor_grant(fx_pa, gp_pa)
    ecfg_pa_bad = {**copy.deepcopy(fx_pa["executor_cfg"]), "name": "id/wrong-executor"}
    ecfg_pa_bad.pop("pin", None)
    fx_pa["invocation"] = sl.sign_envelope({**fx_pa["invocation"]["payload"], "executor": {"key": ecfg_pa_bad["key"], "name": "id/wrong-executor"}, "nonce": _h32("d26m-s12c-pa-n"), "proof_path": [{"grant_id": sl.object_id(gp_pa), "issuance_txid": fx_pa["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}]}, [fx_pa["_keys"]["agent_req"]["sk"]])
    _spend_rcpt_auth_seal(fx_pa, "pa-eref")
    add("d26m-s12c-preauth-wrong-exec-spent-seal-zero-mut", ["SL-SERV-001"], "invocation", {"actual_message_meta": fx_pa["actual_message_meta"], "bundle": fx_pa["bundle"], "chain": fx_pa["chain"], "executor_cfg": ecfg_pa_bad, "expect_zero_writes": True, "invocation": fx_pa["invocation"], "journal": {"journal_id": _h32("d26m-s12c-jpa1")}}, "REFUSE", "SEAL_SPENT", "D26-FIX-15: Named-recipient spent auth seal with executor_ref targeting wrong executor MUST refuse SEAL_SPENT with 0 journal writes (kills L19249 & L19311).", normalize_chain=False)

    # 2) Depth-2 grant with named recipient spent auth seal + wrong-key delegate sig (passes wire Step 9b.4, fails L19300!) & wrong parent.grant_id (L19292!)
    def _mk_d2_named_rcpt_spent(tag_d: str, *, leaf_sk: bytes | None = None, bad_parent: bool = False) -> dict[str, Any]:
        fx_d = rm._delegation_fx()
        lgp_d = copy.deepcopy(fx_d["bundle"]["grants"][1]["payload"])
        ag_nm_d = fx_d["bundle"]["recipient_manifest"]["owner"]
        ag_nh_d = fx_d["chain"]["names"][ag_nm_d]
        lgp_d["recipient"] = {"mode": "name", "name": ag_nm_d, "owner_policy": ag_nh_d["updates"][-1]["owner_policy"], "registration": ag_nh_d["registration"]}
        if bad_parent:
            lgp_d["parent"]["grant_id"] = _h32("d26m-s12c-wrong-parent")
        lg_d = sl.sign_envelope(lgp_d, [leaf_sk if leaf_sk is not None else rm._kp("del-key")["sk"]])
        fx_d["bundle"]["grants"][1] = lg_d
        inv_dp = copy.deepcopy(fx_d["invocation"]["payload"])
        inv_dp["proof_path"][1]["grant_id"] = sl.object_id(lgp_d)
        fx_d["invocation"] = sl.sign_envelope(inv_dp, [fx_d["_keys"]["agent_req"]["sk"]])
        _spend_rcpt_auth_seal(fx_d, f"d2-{tag_d}")
        return fx_d

    fx_d2_fs = _mk_d2_named_rcpt_spent("fsig", leaf_sk=_kp("d26m-s12c-wrong-del-key")["sk"])
    add("d26m-s12c-preauth-d2-forged-del-sig-zero-mut", ["SL-SERV-001"], "invocation", {"actual_message_meta": fx_d2_fs["actual_message_meta"], "bundle": fx_d2_fs["bundle"], "chain": fx_d2_fs["chain"], "executor_cfg": fx_d2_fs["executor_cfg"], "expect_zero_writes": True, "invocation": fx_d2_fs["invocation"], "journal": {"journal_id": _h32("d26m-s12c-jd2a")}}, "REFUSE", "SEAL_SPENT", "D26-FIX-15: Depth-2 named-recipient spent auth seal with wrong delegate signer key MUST refuse SEAL_SPENT with 0 writes (kills L19300).", normalize_chain=False)

    fx_d2_pg = _mk_d2_named_rcpt_spent("badpg", bad_parent=True)
    add("d26m-s12c-preauth-d2-bad-parent-gid-zero-mut", ["SL-SERV-001"], "invocation", {"actual_message_meta": fx_d2_pg["actual_message_meta"], "bundle": fx_d2_pg["bundle"], "chain": fx_d2_pg["chain"], "executor_cfg": fx_d2_pg["executor_cfg"], "expect_zero_writes": True, "invocation": fx_d2_pg["invocation"], "journal": {"journal_id": _h32("d26m-s12c-jd2b")}}, "REFUSE", "SEAL_SPENT", "D26-FIX-15: Depth-2 named-recipient spent auth seal with mismatched parent.grant_id MUST refuse SEAL_SPENT with 0 writes (kills L19292).", normalize_chain=False)

    # =========================================================================
    # 12c-4: Federation Phase-2 spent-seal preauth without trusted_peers (L23777) & executor key/name checks (L23921, L23932)!
    # =========================================================================
    fb_12 = mc6._mk_fed_fx("d26m-s12c-fed")
    # 1) Missing local_executor_key in policy -> FEDERATION_POLICY_DENIED (kills L23921!)
    pol_nokey = copy.deepcopy(fb_12["policy"])
    pol_nokey.pop("local_executor_key", None)
    pol_nokey.pop("local_executor", None)
    pol_nokey.pop("executor_cfg", None)
    add("d26m-s12c-fed-missing-le-key-refuse", ["SL-SERV-001"], "federation", {"chain": copy.deepcopy(fb_12["chain"]), "grant": fb_12["grant"], "journal": {"journal_id": _h32("d26m-s12c-jf1")}, "peer_ctx": fb_12["peer_ctx"], "policy": pol_nokey}, "REFUSE", "FEDERATION_POLICY_DENIED", "D26-FIX-16: Federation policy missing local_executor_key MUST refuse FEDERATION_POLICY_DENIED.", module="federated-screening")
    # 2) Matching local_executor_name, wrong local_executor_key -> GRANT_EXECUTOR_MISMATCH (kills L23932!)
    pol_badkey = {**copy.deepcopy(fb_12["policy"]), "local_executor_key": _kp("d26m-s12c-bad-lek")["xonly"]}
    pol_badkey.pop("local_executor", None)
    pol_badkey.pop("executor_cfg", None)
    add("d26m-s12c-fed-wrong-le-key-refuse", ["SL-SERV-001"], "federation", {"chain": copy.deepcopy(fb_12["chain"]), "grant": fb_12["grant"], "journal": {"journal_id": _h32("d26m-s12c-jf2")}, "peer_ctx": fb_12["peer_ctx"], "policy": pol_badkey}, "REFUSE", "GRANT_EXECUTOR_MISMATCH", "D26-FIX-16: Federation policy with matching local_executor_name but wrong local_executor_key MUST refuse GRANT_EXECUTOR_MISMATCH.", module="federated-screening")
    # 3) Phase-2 spent-seal auth fenced WITHOUT trusted_peers in policy -> JOURNAL_FENCED (kills L23777 and->or!)
    fx_p2n = mc6._mk_fed_fx("d26m-s12c-p2notp")
    l2_dev_n = _kp("d26m-s12c-p2dev")
    l2_spol_n = {"kind": "key", "pk": _kp("d26m-s12c-p2dseal")["comp"]}
    l2_stx_n = _h32("d26m-s12c-p2dseal-tx")
    fx_p2n["chain"]["txs"][l2_stx_n] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(l2_spol_n)}}}
    dh_n, dp_n = rm.make_salted_device_set("id/alice", [{"alg": "bip340", "ceiling": 2, "key": l2_dev_n["xonly"], "label": "dev-l2", "presence": True, "seal": {"script_policy": l2_spol_n, "txid": l2_stx_n, "vout": 0}}])
    am_n = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"devices": {"seq": 1, "sha256": sl.content_addr(dh_n)}}, "type": "seallink-manifest/1"}
    am_nh = sl.content_addr(am_n)
    fx_p2n["chain"]["names"]["id/alice"] = sv.make_name_history("id/alice", fx_p2n["_alice_reg"], fx_p2n["_alice_pol"], {"link": {"grant": fx_p2n["_alice_gr"]["xonly"]}, "m": {"h": am_nh, "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    fx_p2n["chain"].setdefault("manifests", {})[am_nh] = am_n
    le_n = fx_p2n["policy"]["local_executor_name"]
    pii_n = {"email": _h32("d26m-s12c-p2em")}
    fsha_n = sl.pii_disclosure_digest("id/alice", "id/peer-b", le_n, pii_n)
    now_p2n = int(fx_p2n["chain"]["now"])
    l2_cmd_n = sl.sign_envelope({"arguments": {"fields_sha256": fsha_n, "grant_id": sl.object_id(fx_p2n["_gp"]), "recipient_name": "id/peer-b", "route_mode": "direct"}, "command": "approve-pii-disclosure", "exp": now_p2n + 300, "genesis": GENESIS_MAIN, "iat": now_p2n - 10, "level": 2, "network": "main", "nonce": _h32("d26m-s12c-p2n"), "owner": "id/alice", "target_executor": le_n, "type": "seallink-owner-command/1"}, [l2_dev_n["sk"]])
    sp_p2n = fx_p2n["_gp"]["revocation"]["seal"]
    sp_p2n_tx = _h32("d26m-s12c-p2sp")
    fx_p2n["chain"]["txs"][sp_p2n["txid"]]["outputs"][str(sp_p2n["vout"])]["spent_by_txid"] = sp_p2n_tx
    fx_p2n["chain"]["txs"][sp_p2n_tx] = {"confirmed_height": 749999, "inputs": [rm.make_policy_input(sp_p2n["txid"], sp_p2n["vout"], sp_p2n["script_policy"])], "outputs": {}}
    rm.normalize_chain_fixture(fx_p2n["chain"])
    pol_p2n = {**copy.deepcopy(fx_p2n["policy"]), "disclosure_fields": pii_n}
    pol_p2n.pop("trusted_peers", None)
    pctx_p2n = {"approval_command": l2_cmd_n, "device_proof": dp_n[0], "disclosure_fields": pii_n, "fields_sha256": fsha_n, "issuance_txid": fx_p2n["peer_ctx"]["issuance_txid"], "manifests": {am_nh: am_n}, "peer_id": "id/peer-b", "phase": "pii_disclosure", "route_hops": [{"actor": "id/peer-b", "role": "counterparty"}]}
    add(
        "d26m-s12c-fed-p2-no-trusted-peers-fenced-refuse", ["SL-SERV-004", "SL-GRNT-008"], "multi_step_journal",
        {
            "journal": {"journal_id": _h32("d26m-s12c-jp2notp")},
            "steps": [{"chain": fx_p2n["chain"], "expect_closures_delta": 1, "grant": fx_p2n["grant"], "kind": "federation", "label": "p2-no-tp-persists-closure", "peer_ctx": pctx_p2n, "policy": pol_p2n, "want_refusal": "SEAL_SPENT", "want_verdict": "REFUSE"}],
        },
        "ADMIT", None, "D26-FIX-15: Phase-2 spent-seal auth when policy omits trusted_peers MUST persist closure (closures_delta==1, kills L23772 and->or).", module="federated-screening", normalize_chain=False,
    )

    # =========================================================================
    # 12c-5: Migration from_hint=True p_sp_h == p_cre_h passes pred check -> downstream holder_assent WIRE_SIGNATURE (kills L23431 < -> <=) vs p_sp_h < p_cre_h -> SERVICE_MIGRATION_INVALID (kills L23430 and->or!)
    # =========================================================================
    for tag_mh, sp_h_m, want_v_m, want_c_m, bad_ha_gen, allow_mal_m in [
        ("eq-cre-h-fenced", 749990, "REFUSE", "CHAIN_MISMATCH", True, False),
        ("lt-cre-h-refuse", 749989, "REFUSE", "SERVICE_MIGRATION_INVALID", False, True),
    ]:
        mx_h12 = mc6._mk_mig_fx(f"d26m-s12c-mh-{tag_mh}", now_base=1795220010)
        k_ps12 = _kp(f"d26m-s12c-ps-{tag_mh}")
        ps_pol12 = {"kind": "key", "pk": k_ps12["comp"]}
        ps_tx12 = _h32(f"d26m-s12c-pstx-{tag_mh}")
        sp_tx12 = _h32(f"d26m-s12c-sptx-{tag_mh}")
        p_seal12 = {"script_policy": ps_pol12, "txid": ps_tx12, "vout": 0}
        mx_h12["chain"]["txs"][ps_tx12] = {"confirmed_height": 749990, "inputs": [sv.make_segwit_input(_h32(f"d26m-s12c-fnd-{tag_mh}"), 0)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(ps_pol12)}}}
        mx_h12["chain"]["txs"][sp_tx12] = {"confirmed_height": sp_h_m, "inputs": [rm.make_policy_input(ps_tx12, 0, ps_pol12)], "outputs": {}}
        rm.normalize_chain_fixture(mx_h12["chain"])
        mx_h12["chain"]["txs"][ps_tx12]["outputs"]["0"].pop("spent_by_txid", None)
        fp12 = copy.deepcopy(mx_h12["_f_stmt_p"])
        fp12["subject"]["predecessor_grant_seals"] = [p_seal12]
        mx_h12["export_bundle"]["fencing_statement"] = sl.sign_envelope(fp12, [mx_h12["_src_rk"]["sk"]])
        dp12 = copy.deepcopy(mx_h12["dest_accept_stmt"]["payload"])
        dp12["subject"]["fencing_statement_id"] = sl.object_id(fp12)
        mx_h12["dest_accept_stmt"] = sl.sign_envelope(dp12, [mx_h12["_dst_rk"]["sk"]])
        ha_12 = copy.deepcopy(mx_h12["holder_assent"])
        if bad_ha_gen:
            # Tamper holder_assent genesis so predecessor seal check runs FIRST, then holder_assent fails CHAIN_MISMATCH (distinct from SERVICE_MIGRATION_INVALID)!
            ha_12 = sl.sign_envelope({**ha_12["payload"], "genesis": _h32("d26m-s12c-wrong-gen")}, [mx_h12["_alice_gr"]["sk"]])
        add(
            f"d26m-s12c-mig-pred-hint-sp-{tag_mh}", ["SL-SERV-005"], "migration",
            {
                "chain": mx_h12["chain"], "dest_accept_stmt": mx_h12["dest_accept_stmt"],
                "export_bundle": mx_h12["export_bundle"], "holder_assent": ha_12,
                "journal": mx_h12["journal"],
                "local_executor_pin": mx_h12["local_executor_pin"],
                "manifests": mx_h12["manifests"], "migration": mx_h12["migration"], "mode": "activate",
                "predecessor_seal_spend_hints": {f"{ps_tx12}:0": sp_tx12},
            },
            want_v_m, want_c_m, f"D26-FORK-8(3): Migration predecessor_seal_spend_hints with p_sp_h={sp_h_m} vs p_cre_h=749990 MUST return {want_v_m}/{want_c_m}.",
            normalize_chain=False, module="service-migration", allow_malformed_chain=allow_mal_m,
        )

    # =========================================================================
    # 12c-6: Disclosed Machine Clause: exact 65536B ADMIT vs 65537B CONTRACT_TERMS_MISMATCH!
    # =========================================================================
    for tag_cl, target_len_cl, want_v_cl, want_c_cl in [("exact-65536-admit", 65536, "ADMIT", None), ("over-65537-refuse", 65537, "REFUSE", "CONTRACT_TERMS_MISMATCH")]:
        fx_cl = rm._contract_fx()
        c_cl = copy.deepcopy(fx_cl["bundle"]["contract"])
        cl0_orig = copy.deepcopy(fx_cl["bundle"]["disclosed_clauses"]["0"]["clause"])
        cl_salt = _h32(f"d26m-s12c-cl-{tag_cl}")
        caps_pad: list[dict[str, Any]] = [
            copy.deepcopy(cl0_orig["machine_terms"]["capabilities"][0]),
            *[
                {"action": "agent/session", "quotas": copy.deepcopy(cl0_orig["machine_terms"]["capabilities"][0]["quotas"]), "target": "station:id/station-a:slot1", "where": {"session_slot": {"in": sorted(["slot1", *[f"s{ci}_{j}_" + ("a" * 100) for j in range(31)]])}}}
                for ci in range(18)
            ],
        ]
        cl_obj: dict[str, Any] = {"machine_terms": {**copy.deepcopy(cl0_orig["machine_terms"]), "capabilities": caps_pad}, "text": "x" * 100, "title": "t"}
        pad_needed = target_len_cl - len(sl.jcs_encode(cl_obj))
        assert 0 <= pad_needed <= 15000, f"unexpected pad_needed={pad_needed}"
        cl_obj["text"] = "x" * (100 + pad_needed)
        assert len(sl.jcs_encode(cl_obj)) == target_len_cl
        c_cl["clause_commitments"] = [sl.clause_commit(cl_salt, cl_obj)]
        c_cl["machine_clause_indices"] = [0]
        cid_cl = sl.object_id(c_cl)
        now_cl = int(fx_cl["chain"]["now"])
        a0_cl = sl.sign_envelope({"expires_at": now_cl + 3600, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32(f"d26m-s12c-cla0-{tag_cl}"), "party_id": c_cl["parties"][0]["party_id"], "party_role": c_cl["parties"][0]["role"], "target_id": cid_cl, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_cl["_keys"]["alice_gr"]["sk"]])
        a1_cl = sl.sign_envelope({"expires_at": now_cl + 3600, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32(f"d26m-s12c-cla1-{tag_cl}"), "party_id": c_cl["parties"][1]["party_id"], "party_role": c_cl["parties"][1]["role"], "target_id": cid_cl, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_cl["_keys"]["agent_req"]["sk"]])
        gp_cl = copy.deepcopy(fx_cl["bundle"]["grants"][0]["payload"])
        gp_cl["contract_id"] = cid_cl
        rm._reanchor_grant(fx_cl, gp_cl)
        fx_cl["bundle"]["contract"] = c_cl
        fx_cl["bundle"]["contract_assents"] = [a0_cl, a1_cl]
        fx_cl["bundle"]["disclosed_clauses"] = {"0": {"clause": cl_obj, "salt_hex": cl_salt}}
        rm.attach_assent_anchors(fx_cl["chain"], fx_cl["bundle"], [a0_cl, a1_cl], anchor_height=749500, tag=f"d26m-s12c-cl-{tag_cl}")
        add(f"d26m-s12c-disclosed-clause-{tag_cl}", ["SL-CONT-002"], "invocation", {"actual_message_meta": fx_cl["actual_message_meta"], "bundle": fx_cl["bundle"], "chain": copy.deepcopy(fx_cl["chain"]), "executor_cfg": fx_cl["executor_cfg"], "invocation": fx_cl["invocation"], "journal": {"journal_id": _h32(f"d26m-s12c-jcl-{tag_cl}")}}, want_v_cl, want_c_cl, f"D26-FIX-02: Disclosed machine ClauseObject at exact {target_len_cl} JCS bytes MUST return {want_v_cl}/{want_c_cl}.")


def _add_sec12d_t2_clock_fraud_origin_topup(add: Callable[..., None]) -> None:
    """Section 12d: Provisional auth clock (L5701/5721), _extract_unspent_pkh20 P2PKH/P2WPKH (L6627/6629), Tier-2 SPV P2WSH & bad SPK & checkpoint height (L16908-17191), 0x13 h_b2tx==h_13 & bad version (L8468/8505/8709), & Mode 4 raw terminal L1 zombie checks (L15261-15267)."""
    import build_draft11_suite as bd11
    import build_draft13_suite as bd13

    # =========================================================================
    # 12d-1: _check_provisional_auth_clock (L5701 & L5721 — 4 touched kills: 2 refusal-return + 2 wrong-code!)
    # =========================================================================
    fx_ac12 = rm._base_invocation_fixture()
    k_ac12 = _kp("d26m-s12d-ac")
    ac_now = int(fx_ac12["chain"]["now"])
    ac_ch_p = {"auth_alg": "bip340", "auth_pubkey": k_ac12["xonly"], "expires_at": ac_now + 300, "genesis": GENESIS_MAIN, "issued_at": ac_now - 10, "network": "main", "nonce": _h32("d26m-s12d-acn"), "service_id": "https://example.org", "type": "seallink-auth-challenge/1"}
    ac_env12 = sl.sign_envelope(ac_ch_p, [k_ac12["sk"]])
    # 1) chain.now < chain.clock_watermark -> CHAIN_CLOCK_ERROR (kills L5701 x2!)
    ch_ac_wm = copy.deepcopy(fx_ac12["chain"])
    ch_ac_wm["clock_watermark"] = ac_now + 10
    add("d26m-s12d-auth-now-lt-wm-clock-err", ["SL-IDEN-005", "SL-LDGR-015"], "auth_challenge", {"chain": ch_ac_wm, "challenge": ac_env12, "journal": {"journal_id": _h32("d26m-s12d-jac1")}, "service_id": "https://example.org"}, "REFUSE", "CHAIN_CLOCK_ERROR", "D26-FIX-11: auth_challenge with chain.now < clock_watermark MUST refuse CHAIN_CLOCK_ERROR (kills L5701).", normalize_chain=False, allow_malformed_chain=True)
    # 2) rebracket_tip.now < chain.now -> CHAIN_CLOCK_ERROR (kills L5721 x2!)
    ch_ac_rb = copy.deepcopy(fx_ac12["chain"])
    ch_ac_rb["rebracket_tip"] = {"hash": _h32("d26m-s12d-rbh"), "height": int(ch_ac_rb["tip_height"]) + 1, "now": ac_now - 1}
    add("d26m-s12d-auth-rb-now-lt-now-clock-err", ["SL-IDEN-005", "SL-LDGR-015"], "auth_challenge", {"chain": ch_ac_rb, "challenge": ac_env12, "journal": {"journal_id": _h32("d26m-s12d-jac2")}, "service_id": "https://example.org"}, "REFUSE", "CHAIN_CLOCK_ERROR", "D26-FIX-11: auth_challenge with rebracket_tip.now < chain.now MUST refuse CHAIN_CLOCK_ERROR (kills L5721).", normalize_chain=False, allow_malformed_chain=True)

    # =========================================================================
    # 12d-2: _extract_unspent_pkh20 P2PKH & P2WPKH pre-trigger key-reuse detection during ward emancipation (L6627, L6629 x2!)
    # =========================================================================
    def _mk_emancip_pretrig_spk(tag_pt: str, pre_pol: dict[str, Any], raw_spk_hex: str) -> dict[str, Any]:
        of_pt = rm._base_origin_fixture()
        rm.ensure_guardian_assent_anchors(of_pt["origin_bundle"], of_pt["chain"])
        ch_pt = copy.deepcopy(of_pt["chain"])
        orig_pt = of_pt["origin_bundle"]["origin"]["payload"]
        ss_pt = orig_pt["status_seal"]
        k_pt_ns = _kp(f"d26m-s12d-ptns-{tag_pt}")
        pol_pt_ns = {"kind": "key", "pk": k_pt_ns["comp"]}
        k_pt_ad = _kp(f"d26m-s12d-ptad-{tag_pt}")
        pol_pt_ad = {"kind": "key", "pk": k_pt_ad["comp"]}
        cap_e_pt = sl.sign_envelope({"basis_sha256": _h32(f"d26m-s12d-ptb-{tag_pt}"), "genesis": GENESIS_MAIN, "issued_at": int(ch_pt["now"]) - 100, "issuer": copy.deepcopy(orig_pt["issuer"]), "network": "main", "next_status_policy": pol_pt_ns, "next_status_vout": 1, "origin_id": sl.object_id(orig_pt), "status_prev_outpoint": {"txid": ss_pt["txid"], "vout": ss_pt["vout"]}, "subject_new_owner_policy": pol_pt_ad, "type": "seallink-capacity/1"}, [of_pt["_keys"]["reg_cred"]["sk"]])
        cap_tx_pt = _h32(f"d26m-s12d-ptcap-{tag_pt}")
        ch_pt["txs"][ss_pt["txid"]]["outputs"][str(ss_pt["vout"])]["spent_by_txid"] = cap_tx_pt
        ch_pt["txs"][cap_tx_pt] = {"confirmed_height": 750050, "inputs": [rm.make_policy_input(ss_pt["txid"], ss_pt["vout"], ss_pt["script_policy"])], "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_e_pt)).hex(), "outputs": {"1": {"script_pubkey_hex": _spk_hex(pol_pt_ns), "value_sat": 1000}}}
        # Insert a pre-trigger P2PKH update at h=750030, restore ward policy at h=750040 (so handover at 750060 is SegWit-intact!), then handover to pol_pt_ad at 750060/750070!
        u1_pt = ch_pt["names"]["id/child-leo"]["updates"][-1]
        u_pre_tx = _h32(f"d26m-s12d-ptpre-{tag_pt}")
        u_pre = {
            "confirmed_height": 750030, "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(raw_spk_hex), name=b"id/child-leo", value=sl.jcs_encode({"link": {"origin": sl.object_id(orig_pt)}})).hex(),
            "owner_policy": pre_pol,
            "prev_input": {"sighash_bytes": [1], "txid": u1_pt["txid"], "vout": 0, "witness_policy": u1_pt["owner_policy"]},
            "txid": u_pre_tx, "vout": 0,
        }
        u_back = _name_upd("id/child-leo", u1_pt["owner_policy"], {"link": {"origin": sl.object_id(orig_pt)}}, txid=_h32(f"d26m-s12d-ptbk-{tag_pt}"), height=750040, prev_txid=u_pre_tx, prev_pol=pre_pol)
        u_ho1 = _name_upd("id/child-leo", pol_pt_ad, {"link": {"origin": sl.object_id(orig_pt)}}, txid=_h32(f"d26m-s12d-ptho1-{tag_pt}"), height=750060, prev_txid=u_back["txid"], prev_pol=u1_pt["owner_policy"])
        u_ho2 = _name_upd("id/child-leo", pol_pt_ad, {"link": {"origin": sl.object_id(orig_pt)}}, txid=_h32(f"d26m-s12d-ptho2-{tag_pt}"), height=750070, prev_txid=u_ho1["txid"], prev_pol=pol_pt_ad)
        ch_pt["names"]["id/child-leo"]["updates"].extend([u_pre, u_back, u_ho1, u_ho2])
        rm.normalize_chain_fixture(ch_pt)
        return {"chain": ch_pt, "origin_bundle": {**copy.deepcopy(of_pt["origin_bundle"]), "capacity_record": cap_e_pt}, "trusted_origin_issuer_pins": of_pt["trusted_origin_issuer_pins"]}

    k_ad_p2pkh = _kp("d26m-s12d-ptad-p2pkh-col")
    h20_ad_p2pkh = sl.hash160(bytes.fromhex(k_ad_p2pkh["comp"])).hex()
    pt_p2pkh_col = _mk_emancip_pretrig_spk("p2pkh-col", {"kind": "unsupported_script"}, "76a914" + h20_ad_p2pkh + "88ac")
    add("d26m-s12d-emancip-pretrig-p2pkh-reuse-refuse", ["SL-ORIG-004"], "origin_status", pt_p2pkh_col, "REFUSE", "GUARDIAN_TRANSFER_PENDING", "D26-FORK-1: Pre-trigger legacy P2PKH whose HASH160 collides with adult key MUST refuse GUARDIAN_TRANSFER_PENDING (kills L6629).", normalize_chain=False)
    other_h20 = sl.hash160(bytes.fromhex(_kp("d26m-s12d-other-p2pkh")["comp"])).hex()
    pt_p2pkh_ok = _mk_emancip_pretrig_spk("p2pkh-ok", {"kind": "unsupported_script"}, "76a914" + other_h20 + "88ac")
    add("d26m-s12d-emancip-pretrig-p2pkh-disjoint-custody-refuse", ["SL-ORIG-004"], "origin_status", pt_p2pkh_ok, "REFUSE", "ORIGIN_BINDING_INVALID", "D26-FORK-1: Pre-trigger legacy P2PKH disjoint from adult key passes key-reuse check and reaches ORIGIN_BINDING_INVALID (kills L6629).", normalize_chain=False)
    # Non-P2PKH / non-P2WPKH malformed trailing scripts fail _extract_unspent_pkh20 -> unknown_pre_trigger_p2wsh -> ORIGIN_STATUS_INCOMPLETE (kills L6627 & L6629 x2!)
    for tag_np, bad_spk_np in [
        ("bad-p2pkh-end", "76a914" + other_h20 + "88ad"),
        ("bad-p2pkh-pfx", "76a915" + other_h20 + "88ac"),
        ("bad-p2wpkh-pfx", "0015" + other_h20),
    ]:
        pt_np = _mk_emancip_pretrig_spk(tag_np, {"kind": "unsupported_script"}, bad_spk_np)
        add(f"d26m-s12d-emancip-pretrig-{tag_np}-refuse", ["SL-ORIG-004"], "origin_status", pt_np, "REFUSE", "ORIGIN_STATUS_INCOMPLETE", f"D26-FORK-1: Pre-trigger non-standard trailing script ({tag_np}) MUST fail _extract_unspent_pkh20 -> ORIGIN_STATUS_INCOMPLETE (kills L6627/L6629).", normalize_chain=False)

    # =========================================================================
    # 12d-3: Tier-2 SPV _compile_t2_owner_spk_or_unk P2WSH ADMIT (L16909 x2, L17191!)
    # =========================================================================
    k_t12 = _kp("d26m-s12d-t2")
    pol_t12 = {"kind": "key", "pk": k_t12["comp"]}
    hdr0_12 = bd13._mine_regtest_hdr(1, b"\x00" * 32, bytes.fromhex(GENESIS_REGTEST)[::-1], 1795219900)
    h0_12 = sl.sha256(sl.sha256(hdr0_12))
    # Valid P2WSH unknown_unspent_spk on 1-of-2 multisig update -> ADMIT (kills L16909 x2, L17191!)
    k_t12_b = _kp("d26m-s12d-t2b")
    pol_t12_ms = {"kind": "multisig", "m": 1, "pks": sorted([k_t12["comp"], k_t12_b["comp"]])}
    pr_ms1, hdr_ms1 = bd11._build_synthetic_spv_proof("d26m-s12d-t2ms1", pol_t12_ms, [k_t12["sk"]], "id/d26m-s12d-t2ms", "{}", block_height=1, op_kind="NAME_UPDATE", new_owner_pol=pol_t12_ms, prev_block_hash_le=h0_12, block_time=1795220000, sighash_byte=0x01)
    h_ms1 = sl.sha256(sl.sha256(hdr_ms1))
    pr_ms2, hdr_ms2 = bd11._build_synthetic_spv_proof("d26m-s12d-t2ms2", pol_t12_ms, [k_t12["sk"]], "id/d26m-s12d-t2ms", "{}", block_height=2, op_kind="NAME_UPDATE", new_owner_pol=pol_t12, prev_raw_override=bytes.fromhex(pr_ms1["tx_hex"]), prev_vout=0, prev_block_hash_le=h_ms1, block_time=1795220060, sighash_byte=0x01)
    u1_ms = sl.parse_raw_tx(bytes.fromhex(pr_ms1["tx_hex"]))["txid"]
    unk_p2wsh = {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex(pol_t12_ms)}
    cur_ms = {"at_height_snapshot": {"at_height": 0, "custody_broken": False, "height": 0, "owner_policy": pol_t12, "tip_value_validated": True, "writer_verified": True}, "custody_broken": False, "entries_seen": 1, "h_seg": 0, "height": 1, "last_block_hash": h_ms1[::-1].hex(), "last_tx_index": 1, "name": "id/d26m-s12d-t2ms", "owner_policy": unk_p2wsh, "registration": {"txid": u1_ms, "vout": 0}, "registration_height": 0, "tip_value_validated": True, "txid": u1_ms, "vout": 0, "writer_verified": True}
    pg_ms = {**bd13._mk_t2_page("id/d26m-s12d-t2ms", [pr_ms2], headers=[{"header_hex": hdr_ms1.hex(), "height": 1}, {"header_hex": hdr_ms2.hex(), "height": 2}], cursor_height=1, cursor_txid=u1_ms, cursor_vout=0, cursor_owner_policy=unk_p2wsh, has_more=False), "final_owner_policy": pol_t12, "genesis": GENESIS_REGTEST}
    add("d26m-s12d-t2-unk-p2wsh-admit", ["SL-ARTF-005"], "tier2_name_history", {"at_height": 0, "current_time": 1795220120, "expected_cursor": cur_ms, "expected_owner_policy": pol_t12, "page": pg_ms, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": {"block_hash": h_ms1[::-1].hex(), "epoch_start_time": 1795219900, "height": 1, "nbits_hex": "207fffff", "recent_11_times": [1795219900, 1795220000]}}, "ADMIT", None, "D26-FIX-12: Tier-2 cursor unknown_unspent_spk P2WSH (0020<32B>) MUST ADMIT (kills L16909).", module="artifact-notarization")

    # =========================================================================
    # 12d-4: _validate_0x13_onchain: h_b2tx == h_13 (L8505 >= -> >), tx13 version != 0x7100 (L8468), offer_tx version != 0x7100 (L8709)!
    # =========================================================================
    # 1) b2 registration confirmed at exact h_b2tx == h_13 (with offer also at 749600 so heights are monotonic!) -> skipped inertly on id/alice-v1 (kills L8505!)
    rb_eq13 = bd11._build_autonomous_origin_rebind_fixture("d26m-s12d-rbeq13", h_offer=749600, h_13=749600, h_act=749744, tip_h=749800)
    b2_reg_tx = rb_eq13["chain"]["names"]["id/alice-v2"]["registration"]["txid"]
    rb_eq13["chain"]["names"]["id/alice-v2"]["updates"][0]["confirmed_height"] = 749600
    rb_eq13["chain"]["txs"][b2_reg_tx]["confirmed_height"] = 749600
    rb_eq13["chain"]["txs"][b2_reg_tx].pop("block_hash", None); rb_eq13["chain"]["txs"][b2_reg_tx].pop("block_time", None)
    rm.normalize_chain_fixture(rb_eq13["chain"])
    add("d26m-s12d-rebind-b2-at-h13-inert-admit", ["SL-ORIG-014"], "origin_status", {"chain": rb_eq13["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_eq13["origin_bundle"], "trusted_origin_issuer_pins": rb_eq13["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-10: 0x13 rebind with b2 registration at exact h_b2tx == h_13 MUST skip inertly (kills L8505 >= -> >).", normalize_chain=False)
    # 2) tx13 version != 0x7100 (L8468) & offer_tx version != 0x7100 (L8709) -> skipped inertly!
    for tag_v13, target_u_key in [("tx13-bad-ver", "tx13"), ("offer-bad-ver", "offer")]:
        rb_v13 = bd11._build_autonomous_origin_rebind_fixture(f"d26m-s12d-rbv-{tag_v13}", h_offer=749500, h_13=749600, h_act=749744, tip_h=749800)
        rm.normalize_chain_fixture(rb_v13["chain"])
        if target_u_key == "tx13":
            tx13_id = rb_v13["chain"]["names"]["id/alice-v1"]["updates"][-1]["txid"]
            rb_v13["chain"]["txs"][tx13_id]["version"] = 2
        else:
            off_id = rb_v13["chain"]["names"]["id/alice-v2"]["updates"][1]["txid"]
            rb_v13["chain"]["txs"][off_id]["version"] = 2
        add(f"d26m-s12d-rebind-{tag_v13}-inert-admit", ["SL-ORIG-014"], "origin_status", {"chain": rb_v13["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_v13["origin_bundle"], "trusted_origin_issuer_pins": rb_v13["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, f"D26-FIX-10: 0x13 rebind with {target_u_key}.version != 0x7100 MUST skip inertly (kills L8468/L8709).", normalize_chain=False)

    # =========================================================================
    # 12d-5: Mode 4 raw terminal L1 zombie checks (L15261-15267 — 1 boundary + 7 logic kills!)
    # =========================================================================
    def _mk_raw_term_zombie(tag_z: str, patch_np: Callable[[dict[str, Any]], None] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        eco_z = bd11._build_log_ecosystem(f"d26m-s12d-rz-{tag_z}", role="notary", with_4_checkpoints=False)
        ch_z = copy.deepcopy(eco_z["chain_at_cp2"])
        rm.normalize_chain_fixture(ch_z)
        # Make cp1 terminal with handover_next_policy=pol_l2 so cp_prev is terminal with handover (vout=1 handover!)
        k_l2_z = _kp(f"d26m-s12d-rz-l2-{tag_z}")
        pol_l2_z = {"kind": "key", "pk": k_l2_z["comp"]}
        cp1_zp = {**copy.deepcopy(eco_z["cp1_env"]["payload"]), "handover_next_policy": pol_l2_z, "handover_next_vout": 1, "terminal": True}
        cp1_zp.pop("next_log_policy", None)
        cp1_zp.pop("next_log_vout", None)
        cp1_z = sl.sign_envelope(cp1_zp, [eco_z["iss_role"]["sk"]])
        ch_z["txs"][eco_z["cp1_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_z)).hex()
        ch_z["txs"][eco_z["cp1_tx"]]["outputs"]["1"]["script_pubkey_hex"] = _spk_hex(pol_l2_z)
        # Zombie cp2 spending cp1:1, signed by L1 issuer role key (same log_id, seq=2 > 1!)
        cp2_zp = {**copy.deepcopy(eco_z["cp2_env"]["payload"]), "prev_checkpoint_id": sl.checkpoint_state_id(cp1_zp), "prev_log_outpoint": {"txid": eco_z["cp1_tx"], "vout": 1}}
        if patch_np is not None:
            patch_np(cp2_zp)
        cp2_z = sl.sign_envelope(cp2_zp, [eco_z["iss_role"]["sk"]])
        raw_z = sl.jcs_encode(cp2_z)
        ch_z["txs"][eco_z["cp2_tx"]]["inputs"] = [rm.make_policy_input(eco_z["cp1_tx"], 1, pol_l2_z)]
        ch_z["txs"][eco_z["cp2_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.sha256(raw_z).hex()).hex()
        fraud_z = {"cp_next_raw_hex": raw_z.hex(), "cp_next_txid": eco_z["cp2_tx"], "cp_prev": cp1_z, "cp_prev_txid": eco_z["cp1_tx"], "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_z["gen_op"], "log_id": eco_z["log_id"], "network": "main", "role": "notary", "type": "seallink-log-fraud/1"}
        return ch_z, fraud_z

    ch_z0, f_z0 = _mk_raw_term_zombie("base")
    add("d26m-s12d-fraud-m4-raw-term-zombie-admit", ["SL-CONT-013"], "log_fraud", {"chain": ch_z0, "fraud": f_z0, "journal": {"journal_id": _h32("d26m-s12d-jz0")}}, "ADMIT", None, "D24-FIX-04: Mode 4 raw post-terminal L1 zombie checkpoint MUST convict (ADMIT).", normalize_chain=False)
    for tag_zm, patch_zm in [
        ("bad-net", lambda p: p.__setitem__("network", "testnet")),
        ("bad-gen", lambda p: p.__setitem__("genesis", _h32("d26m-s12d-wrong-gen"))),
        ("bad-role", lambda p: p.__setitem__("role", "cred")),
        ("bad-lid", lambda p: p.__setitem__("log_id", _h32("d26m-s12d-wrong-lid"))),
        ("bad-genop", lambda p: p.__setitem__("genesis_seal_outpoint", {"txid": _h32("d26m-s12d-wgo"), "vout": 0})),
        ("bad-prevop", lambda p: p.__setitem__("prev_log_outpoint", {"txid": _h32("d26m-s12d-wpo"), "vout": 1})),
        ("seq-eq", lambda p: (p.__setitem__("seq", 1), p.pop("prev_checkpoint_id", None))),
    ]:
        ch_zm, f_zm = _mk_raw_term_zombie(tag_zm, patch_zm)
        add(f"d26m-s12d-fraud-m4-raw-term-zombie-{tag_zm}-refuse", ["SL-CONT-013"], "log_fraud", {"chain": ch_zm, "fraud": f_zm, "journal": {"journal_id": _h32(f"d26m-s12d-jzm-{tag_zm}")}}, "REFUSE", "CHAIN_FRAME_INVALID", f"D24-FIX-04: Mode 4 raw terminal L1 zombie with {tag_zm} MUST refuse CHAIN_FRAME_INVALID (kills L15261-15267).", normalize_chain=False)


def _add_sec12e_r4_boundary_logic_closure(add: Callable[..., None]) -> None:
    """Section 12e: R4 targeted closure of remaining touched & high-ROI untouched boundary, logic, refusal-return, and wrong-code survivors across auth, SMT denial, fraud Mode 3, logs/TEA, statements, federation, artifact tickets, and origin/ward automaton."""
    import build_d19_mut_c6 as mc6
    import build_draft11_suite as bd11
    import build_draft22_suite as bd22
    import build_draft24_suite as bd24

    # =========================================================================
    # 12e-1: _parse_service_origin ASCII boundary 0x21 '!' & 0x7E '~' (L291 x2 boundary!)
    # =========================================================================
    fx_ao12 = rm._base_invocation_fixture()
    f2_sk_ao = sl.deterministic_p256_privkey("d26m-s12e-ao-f2")
    f2_pk_ao = sl.p256_compressed_pubkey(f2_sk_ao)
    now_ao = int(fx_ao12["chain"]["now"])
    for tag_ao, sid_ao in [("0x21-bang", "https://example.org/!"), ("0x7e-tilde", "https://example.org/~")]:
        n_ao = _h32(f"d26m-s12e-aon-{tag_ao}")
        ch_ao = sl.sign_envelope({"auth_alg": "fido2-es256", "auth_pubkey": f2_pk_ao, "expires_at": now_ao + 50, "genesis": GENESIS_MAIN, "issued_at": now_ao - 5, "network": "main", "nonce": n_ao, "rp_id": "example.org", "service_id": sid_ao, "type": "seallink-auth-challenge/1"}, [f2_sk_ao], alg="fido2-es256", rp_id="example.org", origin="https://example.org")
        j_ao = {"auth_nonces": {n_ao: {"expires_at": now_ao + 50, "issued_at": now_ao - 5, "purpose": "auth-challenge", "service_id": sid_ao}}, "journal_id": _h32(f"d26m-s12e-jao-{tag_ao}")}
        add(f"d26m-s12e-auth-service-id-{tag_ao}-admit", ["SL-IDEN-005"], "auth_challenge", {"chain": copy.deepcopy(fx_ao12["chain"]), "challenge": ch_ao, "expected_rp_id": "example.org", "journal": j_ao, "service_id": sid_ao}, "ADMIT", None, f"D26-FIX-19: FIDO2 auth_challenge service_id containing boundary printable ASCII '{tag_ao}' MUST ADMIT (kills L291).", module="webauthn-fido2")

    # =========================================================================
    # 12e-2: _check_smt_denial 7 single-field mismatches (L12925-12931 — 7 logic kills!)
    # =========================================================================
    for tag_sd, mut_sd in [
        ("bad-ca", None),
        ("bad-net", lambda p: p.__setitem__("network", "regtest")),
        ("bad-gen", lambda p: p.__setitem__("genesis", _h32("d26m-s12e-sd-wgen"))),
        ("bad-lid", lambda p: p.__setitem__("log_id", _h32("d26m-s12e-sd-wlid"))),
        ("bad-dk", lambda p: p.__setitem__("denial_key", f"cred:{_h32('d26m-s12e-sd-wdk')}|*")),
        ("bad-iss", lambda p: p.__setitem__("issuer", {**copy.deepcopy(p["issuer"]), "name": "id/other-iss", "registration": {"txid": _h32("d26m-s12e-sd-wiss"), "vout": 0}})),
    ]:
        eco_sd = bd11._build_log_ecosystem(f"d26m-s12e-sd-{tag_sd}", role="cred", with_4_checkpoints=False)
        ch_sd = copy.deepcopy(eco_sd["chain_at_cp1"])
        rm.normalize_chain_fixture(ch_sd)
        rec_p_sd = {"denial_key": eco_sd["denial_key"], "genesis": GENESIS_MAIN, "issued_at": 1795219000, "issuer": copy.deepcopy(eco_sd["iss_role_pin"]), "log_id": eco_sd["log_id"], "network": "main", "reason_code": "compromised", "role": "cred", "state_seq": 1, "type": "seallink-log-revocation/1"}
        if mut_sd is not None:
            mut_sd(rec_p_sd)
        rec_env_sd = sl.sign_envelope(rec_p_sd, [eco_sd["iss_role"]["sk"]])
        rec_ca_sd = _h32("d26m-s12e-sd-wrong-ca") if tag_sd == "bad-ca" else sl.content_addr(rec_env_sd)
        smt_map_sd = {eco_sd["denial_key"]: rec_ca_sd}
        smt_pf_sd = sl.smt_prove(smt_map_sd, eco_sd["denial_key"])
        cp1_sd_p = {**copy.deepcopy(eco_sd["cp1_env"]["payload"]), "denials_root": sl.smt_root(smt_map_sd)}
        cp1_sd = sl.sign_envelope(cp1_sd_p, [eco_sd["iss_role"]["sk"]])
        ch_sd["txs"][eco_sd["cp1_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_sd)).hex()
        lctx_sd = {"batch_proof": eco_sd["b1_proof"], "checkpoint": cp1_sd, "checkpoint_txid": eco_sd["cp1_tx"], "smt_proof": smt_pf_sd, "state_record": rec_env_sd}
        add(f"d26m-s12e-smt-denial-{tag_sd}-refuse", ["SL-CONT-012"], "credential", {"chain": ch_sd, "credential": eco_sd["item_env"], "log_ctx": lctx_sd}, "REFUSE", "CHAIN_FRAME_INVALID", f"D26-FIX-19: Present SMT state_record failing {tag_sd} MUST refuse CHAIN_FRAME_INVALID (kills L12925-12931).", normalize_chain=False)

    # =========================================================================
    # 12e-3: Mode 3 illegal_reversion rec_b struct_bad 5 single-field checks (L14901-14905 — 5 logic kills!)
    # =========================================================================
    for tag_rb, mut_rb in [
        ("bad-gen", lambda p: p.__setitem__("genesis", _h32("d26m-s12e-rb-wgen"))),
        ("bad-role", lambda p: p.__setitem__("role", "cred")),
        ("bad-lid", lambda p: p.__setitem__("log_id", _h32("d26m-s12e-rb-wlid"))),
        ("bad-dk", lambda p: p.__setitem__("denial_key", f"act:{_h32('d26m-s12e-rb-wdk')}|*")),
        ("bad-iss", lambda p: p.__setitem__("issuer", {**copy.deepcopy(p["issuer"]), "name": "id/other-rb", "registration": {"txid": _h32("d26m-s12e-rb-wiss"), "vout": 0}})),
    ]:
        eco_rb = bd11._build_log_ecosystem(f"d26m-s12e-rb-{tag_rb}", role="notary", with_4_checkpoints=False)
        ch_rb = copy.deepcopy(eco_rb["chain_at_cp2"])
        rm.normalize_chain_fixture(ch_rb)
        dk_rb = f"act:{_h32(f'd26m-s12e-rb-dk-{tag_rb}')}|*"
        iss_rb = copy.deepcopy(eco_rb["iss_role_pin"])
        rec_a_rb = sl.sign_envelope({"denial_key": dk_rb, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "issuer": iss_rb, "log_id": eco_rb["log_id"], "network": "main", "reason_code": "compromised", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1"}, [eco_rb["iss_role"]["sk"]])
        rec_b_p = {"denial_key": dk_rb, "genesis": GENESIS_MAIN, "issued_at": 1795219010, "issuer": copy.deepcopy(iss_rb), "log_id": eco_rb["log_id"], "network": "main", "prev_record_id": sl.content_addr(rec_a_rb), "reason_code": "compromised", "role": "notary", "state_seq": 2, "type": "seallink-log-revocation/1"}
        mut_rb(rec_b_p)
        rec_b_rb = sl.sign_envelope(rec_b_p, [eco_rb["iss_role"]["sk"]])
        leaf_a_rb = sl.log_entry_digest(0x02, sl.content_addr(rec_a_rb))
        br_a_rb, bps_a_rb = sl.build_merkle_tree([leaf_a_rb])
        smt_a_rb = {dk_rb: sl.content_addr(rec_a_rb)}
        cp1_rb_p = {**copy.deepcopy(eco_rb["cp1_env"]["payload"]), "batch_count": 1, "batch_root": br_a_rb, "cumulative_entries_count": 1, "denials_root": sl.smt_root(smt_a_rb)}
        cp1_rb = sl.sign_envelope(cp1_rb_p, [eco_rb["iss_role"]["sk"]])
        cp1_rb_sid = sl.checkpoint_state_id(cp1_rb_p)
        leaf_b_rb = sl.log_entry_digest(0x02, sl.content_addr(rec_b_rb))
        br_b_rb, bps_b_rb = sl.build_merkle_tree([leaf_b_rb])
        smt_b_rb = {dk_rb: sl.content_addr(rec_b_rb)}
        ck_leaves_rb = [sl.ckpt_leaf(1, cp1_rb_sid)]
        cp2_rb_p = {**copy.deepcopy(eco_rb["cp2_env"]["payload"]), "batch_count": 1, "batch_root": br_b_rb, "checkpoints_root": sl.rfc9162_mth(ck_leaves_rb).hex(), "cumulative_entries_count": 2, "denials_root": sl.smt_root(smt_b_rb), "prev_checkpoint_id": cp1_rb_sid}
        cp2_rb = sl.sign_envelope(cp2_rb_p, [eco_rb["iss_role"]["sk"]])
        ch_rb["txs"][eco_rb["cp1_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_rb)).hex()
        ch_rb["txs"][eco_rb["cp2_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_rb)).hex()
        fp_rb = {
            "checkpoints_proof": sl.rfc9162_inclusion_proof(ck_leaves_rb, 0),
            "cp_a": cp1_rb, "cp_a_txid": eco_rb["cp1_tx"], "cp_b": cp2_rb, "cp_b_txid": eco_rb["cp2_tx"],
            "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_rb["gen_op"],
            "log_id": eco_rb["log_id"], "network": "main",
            "rec_a": rec_a_rb,
            ("rec_b_raw_hex" if tag_rb == "bad-role" else "rec_b"): (sl.jcs_encode(rec_b_rb).hex() if tag_rb == "bad-role" else rec_b_rb),
            "rec_b_inclusion": {"batch_proof": bps_b_rb[leaf_b_rb], "checkpoint": cp2_rb, "checkpoint_txid": eco_rb["cp2_tx"]},
            "role": "notary", "smt_proof_a": sl.smt_prove(smt_a_rb, dk_rb), "smt_proof_b": sl.smt_prove(smt_b_rb, dk_rb),
            "type": "seallink-log-fraud/1",
        }
        add(f"d26m-s12e-fraud-m3-recb-{tag_rb}-admit", ["SL-CONT-013"], "log_fraud", {"chain": ch_rb, "fraud": fp_rb, "journal": {"journal_id": _h32(f"d26m-s12e-jrb-{tag_rb}")}}, "ADMIT", None, f"D26-FIX-19: Mode 3 illegal_reversion with rec_b failing {tag_rb} proves struct_bad fraud -> ADMIT (kills L14901-14905).", normalize_chain=False)

    # =========================================================================
    # 12e-4: Logs/TEA boundaries (L11716, L12465, L12553, L13382 x2, L13580, L14239, L14246, L14269, L4937, L4970/4971/4989!)
    # =========================================================================
    eco_lg = bd11._build_log_ecosystem("d26m-s12e-lg", role="notary", with_4_checkpoints=True)
    ch_lg1 = copy.deepcopy(eco_lg["chain_at_cp1"])
    rm.normalize_chain_fixture(ch_lg1)
    cp1_lg_p = eco_lg["cp1_env"]["payload"]
    cp1_lg_h = int(ch_lg1["txs"][eco_lg["cp1_tx"]]["confirmed_height"])
    tea_lg1 = {"checkpoint_state_id": eco_lg["cp1_sid"], "checkpoint_txid": eco_lg["cp1_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": eco_lg["gen_op"], "issuer_name": eco_lg["iss_name"], "issuer_registration": eco_lg["iss_reg"], "log_id": eco_lg["log_id"], "log_root_height": cp1_lg_h, "next_log_policy": eco_lg["seal_pol"], "next_log_vout": 1, "root_log_id": eco_lg["log_id"], "seq": 1, "terminal": False}
    # 1) TEA issuer_name mismatch (same registration!) -> CHAIN_FRAME_INVALID (kills L11716 or->and!)
    add("d26m-s12e-tea-wrong-issuer-name-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_lg1), "checkpoint": eco_lg["cp1_env"], "checkpoint_txid": eco_lg["cp1_tx"], "trusted_epoch_anchor": {**tea_lg1, "issuer_name": "id/wrong-name"}}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-19: TEA with mismatched issuer_name (same registration) MUST refuse CHAIN_FRAME_INVALID (kills L11716).", normalize_chain=False)
    # 2) Non-terminal TEA with cp.seq == tea.seq (is_head=True) -> ADMIT (kills L13580 <= -> <!)
    add("d26m-s12e-nonterm-tea-cp-seq-eq-tea-admit", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_lg1), "checkpoint": eco_lg["cp1_env"], "checkpoint_txid": eco_lg["cp1_tx"], "is_head": True, "trusted_epoch_anchor": tea_lg1}, "ADMIT", None, "D26-FIX-19: Non-terminal TEA verifying checkpoint at exact seq == TEA.seq MUST ADMIT (kills L13580 <= -> <).", normalize_chain=False)
    # 3) tea_verified_at persistence at exact p.seq == tea.seq (L14229 >= -> >) & at exact p.seq == ex_head.max_seq (L14236 >= -> >) & L13615!
    ch_lg2 = copy.deepcopy(eco_lg["chain_at_cp2"])
    rm.normalize_chain_fixture(ch_lg2)
    ch_lg3 = copy.deepcopy(eco_lg["chain_at_cp3"])
    rm.normalize_chain_fixture(ch_lg3)
    # Build ch_lg3_pruned omitting cp1_tx (and cp2_tx vout1 still intact via cp2_tx only? Wait: cp3 spends cp2 vout1, so prune cp1_tx so cp3 CANNOT walk on-chain to cp1; it MUST trust ex_head(cp2)["tea_verified_at"] == cp1_sid!)
    ch_lg3_pruned = copy.deepcopy(ch_lg3)
    ch_lg3_pruned["txs"].pop(eco_lg["cp1_tx"], None)
    ck_l3_hi = [sl.ckpt_leaf(1, eco_lg["cp1_sid"]), sl.ckpt_leaf(2, eco_lg["cp2_sid"])]
    hip_cp2_in_cp3 = sl.rfc9162_inclusion_proof(ck_l3_hi, 1)
    # 3a) Step 1: verify cp1 (seq=1 == tea.seq) WITH tea_lg1 -> writes tea_verified_at (L14229 >= -> >); Step 2: verify cp2 (seq=2) WITHOUT tea -> propagates tea_verified_at; Step 3: verify cp3 WITH tea_lg1 & ch_lg3_pruned (cp1 pruned, ex_head.max_seq=2 != tea.seq=1 so L13615 is False!) -> ADMIT iff tea_verified_at persisted!
    add(
        "d26m-s12e-vout1-spent-eq-tea-seq-refuse", ["SL-CONT-012"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d26m-s12e-jtv1")},
            "steps": [
                {"chain": copy.deepcopy(ch_lg1), "checkpoint": eco_lg["cp1_env"], "checkpoint_txid": eco_lg["cp1_tx"], "is_head": True, "kind": "log_checkpoint", "label": "persist-tea-at-seq1", "trusted_epoch_anchor": tea_lg1, "want_verdict": "ADMIT"},
                {"chain": copy.deepcopy(ch_lg2), "checkpoint": eco_lg["cp2_env"], "checkpoint_txid": eco_lg["cp2_tx"], "is_head": True, "kind": "log_checkpoint", "label": "advance-cp2-carry-tea-va", "want_verdict": "ADMIT"},
                {"chain": copy.deepcopy(ch_lg3_pruned), "checkpoint": eco_lg["cp3_env"], "checkpoint_txid": eco_lg["cp3_tx"], "head_inclusion_proof": hip_cp2_in_cp3, "is_head": True, "kind": "log_checkpoint", "label": "advance-cp3-needs-tea-va", "trusted_epoch_anchor": tea_lg1, "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT", None, "D26-FIX-05: Verifying cp1 at exact p.seq == tea.seq MUST persist tea_verified_at so cp3 (with cp1 pruned) advances from cp2 (kills L14229 >= -> >).", normalize_chain=False,
    )
    # 3b) Same-seq re-verify cp2 (seq=2 == ex_head.max_seq=2) WITHOUT TEA -> preserves tea_verified_at (L14236 >= -> >!) -> Step 2 advances cp3 with cp1 pruned!
    cp2_lg_h0 = int(ch_lg2["txs"][eco_lg["cp2_tx"]]["confirmed_height"])
    val_hc = {"link": {"notary": eco_lg["iss_role"]["xonly"]}}
    nh_lg0 = sv.make_name_history(eco_lg["iss_name"], eco_lg["iss_reg"], eco_lg["iss_pol"], val_hc, first_height=749000, update_height=749100, firstupdate_self_funded=True)
    ch_lg2_frz = copy.deepcopy(ch_lg2)
    cp2_lg_p0 = eco_lg["cp2_env"]["payload"]
    lh_lg2_tv = {"block_hash": _h32("d26m-s12e-tv2-old-blk"), "checkpoint_id": sl.content_addr(eco_lg["cp2_env"]), "checkpoint_object_id": sl.object_id(cp2_lg_p0), "checkpoint_state_id": eco_lg["cp2_sid"], "checkpoint_txid": eco_lg["cp2_tx"], "checkpoints_peaks": [sl.ckpt_leaf(1, eco_lg["cp1_sid"]).hex()], "checkpoints_root": cp2_lg_p0["checkpoints_root"], "confirmed_height": cp2_lg_h0 + 5, "cumulative_entries_count": cp2_lg_p0["cumulative_entries_count"], "denials_root": sl.SMT_EMPTY_ROOT, "issuer_name": eco_lg["iss_name"], "issuer_registration": eco_lg["iss_reg"], "log_id": eco_lg["log_id"], "log_root_height": cp1_lg_h, "max_seq": 2, "next_log_outpoint": {"txid": eco_lg["cp2_tx"], "vout": 1}, "next_log_policy": eco_lg["seal_pol"], "role": "notary", "root_log_id": eco_lg["log_id"], "tea_verified_at": eco_lg["cp1_sid"], "terminal": False}
    brk_tv2 = {"genesis": GENESIS_MAIN, "h_c": cp2_lg_h0 + 5, "issuer": {"name": eco_lg["iss_name"], "registration": eco_lg["iss_reg"]}, "name_input": {"txid": nh_lg0["updates"][-1]["txid"], "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    ch_lg2_frz["names"][eco_lg["iss_name"]] = sv.make_name_history(eco_lg["iss_name"], eco_lg["iss_reg"], eco_lg["iss_pol"], val_hc, first_height=749000, update_height=749100, firstupdate_self_funded=True, extra_updates=[{"confirmed_height": cp2_lg_h0 + 6, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_tv2).hex(), 0x00, h_c=cp2_lg_h0 + 5).hex(), "txid": _h32("d26m-s12e-tv2-brk"), "value": val_hc}])
    rm.normalize_chain_fixture(ch_lg2_frz)
    add(
        "d26m-s12e-vout1-spent-eq-exhead-seq-refuse", ["SL-CONT-012"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_lg2_tv, "kind": "log-head"}], "journal_id": _h32("d26m-s12e-jtv2")},
            "steps": [
                {"chain": ch_lg2_frz, "checkpoint": eco_lg["cp2_env"], "checkpoint_txid": eco_lg["cp2_tx"], "is_head": True, "kind": "log_checkpoint", "label": "ratchet-preserve-tea-at-seq2", "want_verdict": "ADMIT"},
                {"chain": copy.deepcopy(ch_lg3_pruned), "checkpoint": eco_lg["cp3_env"], "checkpoint_txid": eco_lg["cp3_tx"], "head_inclusion_proof": hip_cp2_in_cp3, "is_head": True, "kind": "log_checkpoint", "label": "advance-cp3-via-preserved-tea", "trusted_epoch_anchor": tea_lg1, "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT", None, "D26-FIX-05: Freeze-ratchet at exact p.seq == ex_head.max_seq (2) without TEA MUST preserve tea_verified_at so cp3 advances with cp1 pruned (kills L14236 >= -> >).", normalize_chain=False,
    )
    cp2_lg_h = cp2_lg_h0
    # 6) _log_seal_freeze_cutoff: pre-break unscoped 0x0b(h_c=cp1_h) followed by post-break unscoped 0x0b(h_c=cp1_h) -> CRED_ISSUER_CLOSED (kills L4937 < -> <=!)
    ch_lsc = copy.deepcopy(ch_lg1)
    k_lsc_alt = _kp("d26m-s12e-lsc-alt")
    nh_lsc0 = sv.make_name_history(eco_lg["iss_name"], eco_lg["iss_reg"], eco_lg["iss_pol"], val_hc, first_height=749000, update_height=749100, firstupdate_self_funded=True)
    u0_lsc = nh_lsc0["updates"][-1]["txid"]
    u1_lsc, u2_lsc, u3_lsc, u4_lsc = _h32("d26m-s12e-lsc1"), _h32("d26m-s12e-lsc2"), _h32("d26m-s12e-lsc3"), _h32("d26m-s12e-lsc4")
    brk_pre_lsc = {"genesis": GENESIS_MAIN, "h_c": cp1_lg_h, "issuer": {"name": eco_lg["iss_name"], "registration": eco_lg["iss_reg"]}, "name_input": {"txid": u0_lsc, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    brk_post_lsc = {"genesis": GENESIS_MAIN, "h_c": cp1_lg_h, "issuer": {"name": eco_lg["iss_name"], "registration": eco_lg["iss_reg"]}, "name_input": {"txid": u3_lsc, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    ch_lsc["names"][eco_lg["iss_name"]] = sv.make_name_history(
        eco_lg["iss_name"], eco_lg["iss_reg"], eco_lg["iss_pol"], val_hc,
        first_height=749000, update_height=749100, firstupdate_self_funded=True,
        extra_updates=[
            {"confirmed_height": cp1_lg_h + 2, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_pre_lsc).hex(), 0x00, h_c=cp1_lg_h).hex(), "txid": u1_lsc, "value": val_hc},
            {"confirmed_height": cp1_lg_h + 3, "owner_policy": {"kind": "key", "pk": k_lsc_alt["comp"]}, "sighash_bytes": [2], "txid": u2_lsc, "value": val_hc},
            {"confirmed_height": cp1_lg_h + 4, "owner_policy": {"kind": "key", "pk": k_lsc_alt["comp"]}, "txid": u3_lsc, "value": val_hc},
            {"confirmed_height": cp1_lg_h + 5, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_post_lsc).hex(), 0x00, h_c=cp1_lg_h).hex(), "owner_policy": {"kind": "key", "pk": k_lsc_alt["comp"]}, "txid": u4_lsc, "value": val_hc},
        ],
    )
    rm.normalize_chain_fixture(ch_lsc)
    # Wait: pre-break unbounded 0x0b(h_c=cp1_h) freezes cp1 (h=cp1_h <= h_seg=cp1_h+3)! If L4937 (< -> <=) overwrote matched_pb_h_seg = cp1_h+3, then cp1 (h < h_seg) would be UNEXEMPT? Wait: post-break 0x0b ONLY covers h >= h_seg! So pre-break covers cp1 (CRED_ISSUER_CLOSED) whereas post-break does NOT cover cp1 (ADMIT!) -> INSTANT KILL of L4937!
    add("d26m-s12e-logseal-prebrk-then-postbrk-eq-hc-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": ch_lsc, "checkpoint": eco_lg["cp1_env"], "checkpoint_txid": eco_lg["cp1_tx"], "is_head": True}, "REFUSE", "CRED_ISSUER_CLOSED", "D26-FIX-07: Later post-break unscoped 0x0b at equal h_c MUST NOT overwrite earlier pre-break unbounded 0x0b -> CRED_ISSUER_CLOSED (kills L4937 < -> <=).", normalize_chain=False)
    # 7) _should_persist_lh rollback ratchet at exact cur_ex.confirmed_height == freeze_hc (L14269 >= -> >!)
    ch_rat = copy.deepcopy(eco_lg["chain_at_cp2"])
    rm.normalize_chain_fixture(ch_rat)
    brk_rat = {"genesis": GENESIS_MAIN, "h_c": cp2_lg_h, "issuer": {"name": eco_lg["iss_name"], "registration": eco_lg["iss_reg"]}, "name_input": {"txid": u0_lsc, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    ch_rat["names"][eco_lg["iss_name"]] = sv.make_name_history(
        eco_lg["iss_name"], eco_lg["iss_reg"], eco_lg["iss_pol"], val_hc,
        first_height=749000, update_height=749100, firstupdate_self_funded=True,
        extra_updates=[{"confirmed_height": cp2_lg_h + 2, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_rat).hex(), 0x00, h_c=cp2_lg_h).hex(), "txid": _h32("d26m-s12e-rat-brk"), "value": val_hc}],
    )
    rm.normalize_chain_fixture(ch_rat)
    cp2_lg_p = eco_lg["cp2_env"]["payload"]
    lh_lg2_rat = {"block_hash": ch_rat["txs"][eco_lg["cp2_tx"]]["block_hash"], "checkpoint_id": sl.content_addr(eco_lg["cp2_env"]), "checkpoint_object_id": sl.object_id(cp2_lg_p), "checkpoint_state_id": eco_lg["cp2_sid"], "checkpoint_txid": eco_lg["cp2_tx"], "checkpoints_peaks": [sl.ckpt_leaf(1, eco_lg["cp1_sid"]).hex()], "checkpoints_root": cp2_lg_p["checkpoints_root"], "confirmed_height": cp2_lg_h, "cumulative_entries_count": cp2_lg_p["cumulative_entries_count"], "denials_root": sl.SMT_EMPTY_ROOT, "issuer_name": eco_lg["iss_name"], "issuer_registration": eco_lg["iss_reg"], "log_id": eco_lg["log_id"], "log_root_height": cp1_lg_h, "max_seq": 2, "next_log_outpoint": {"txid": eco_lg["cp2_tx"], "vout": 1}, "next_log_policy": eco_lg["seal_pol"], "role": "notary", "root_log_id": eco_lg["log_id"], "terminal": False}
    # Step 1: verify cp1 (h < freeze_hc=cp2_lg_h) ratchets journal head from cp2 (cur_ex.h == freeze_hc!) down to cp1; Step 2: verify cp1 again with expect_max_seq or verify cp1 doesn't lose ratchet!
    add(
        "d26m-s12e-ratchet-curex-eq-freeze-hc-step", ["SL-CONT-012"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_lg2_rat, "kind": "log-head"}], "journal_id": _h32("d26m-s12e-jrat")},
            "steps": [
                {"chain": copy.deepcopy(ch_rat), "checkpoint": eco_lg["cp1_env"], "checkpoint_txid": eco_lg["cp1_tx"], "is_head": True, "kind": "log_checkpoint", "label": "ratchet-down-to-cp1", "want_verdict": "ADMIT"},
                {"chain": copy.deepcopy(ch_lg2), "checkpoint": eco_lg["cp1_env"], "checkpoint_txid": eco_lg["cp1_tx"], "is_head": True, "kind": "log_checkpoint", "label": "cp1-now-head-no-rollback", "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT", None, "D26-FIX-07: Freeze at freeze_hc == cur_ex.confirmed_height MUST ratchet journal log-head down to cp1 so cp1 stays valid head without rollback (kills L14269 >= -> >).", normalize_chain=False,
    )
    # 8) _join_warm_tea: warm journal ancestor with wrong role (L12465) & anc confirmed_height == anc_f_hc (L12553 >= -> >)!
    ho12 = bd22._mk_6epoch_log_chain("d26m-s12e-ho")
    ch_ho12 = copy.deepcopy(ho12["chain"])
    rm.normalize_chain_fixture(ch_ho12)
    ep0_ho, ep1_ho = ho12["epochs"][0], ho12["epochs"][1]
    l0_h_ho = int(ch_ho12["txs"][ep0_ho["cp_tx"]]["confirmed_height"])
    tea_ho12 = {"ancestor_log_ids": [ep0_ho["log_id"]], "checkpoint_state_id": ep1_ho["sid"], "checkpoint_txid": ep1_ho["cp_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": ep1_ho["gen_op"], "issuer_name": ho12["iss_name"], "issuer_registration": ho12["iss_reg"], "log_id": ep1_ho["log_id"], "log_root_height": l0_h_ho, "handover_next_policy": ho12["seal_pol"], "handover_next_vout": 1, "predecessor_log_id": ep0_ho["log_id"], "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "root_log_id": ep0_ho["log_id"], "seq": 1, "terminal": True}
    l0_cp_p = ep0_ho["cp_env"]["payload"]
    lh_l0_ho = {"block_hash": ch_ho12["txs"][ep0_ho["cp_tx"]]["block_hash"], "checkpoint_id": sl.content_addr(ep0_ho["cp_env"]), "checkpoint_object_id": sl.object_id(l0_cp_p), "checkpoint_state_id": ep0_ho["sid"], "checkpoint_txid": ep0_ho["cp_tx"], "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": l0_h_ho, "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "handover_next_outpoint": {"txid": ep0_ho["cp_tx"], "vout": 1}, "handover_next_policy": ho12["seal_pol"], "issuer_name": ho12["iss_name"], "issuer_registration": ho12["iss_reg"], "log_id": ep0_ho["log_id"], "log_root_height": l0_h_ho, "max_seq": 1, "role": "notary", "root_log_id": ep0_ho["log_id"], "terminal": True}
    # Ancestor L0 frozen at exact anc_f_hc == l0_h_ho (warm journal head!) -> CRED_ISSUER_CLOSED (kills L12553 >= -> >!)
    ch_ho_frz = copy.deepcopy(ch_ho12)
    u_ho_last = ch_ho_frz["names"][ho12["iss_name"]]["updates"][-1]["txid"]
    val_ho = {"link": {"notary": ho12["iss_role"]["xonly"]}}
    brk_ho_anc = {"genesis": GENESIS_MAIN, "h_c": l0_h_ho, "issuer": {"name": ho12["iss_name"], "registration": ho12["iss_reg"]}, "log_id": ep0_ho["log_id"], "name_input": {"txid": u_ho_last, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    ch_ho_frz["names"][ho12["iss_name"]] = sv.make_name_history(ho12["iss_name"], ho12["iss_reg"], ho12["iss_pol"], val_ho, first_height=748000, update_height=749000, firstupdate_self_funded=True, extra_updates=[{"confirmed_height": l0_h_ho + 5, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_ho_anc).hex(), 0x00, h_c=l0_h_ho).hex(), "txid": _h32("d26m-s12e-ho-frz"), "value": val_ho}])
    rm.normalize_chain_fixture(ch_ho_frz)
    j_ho_w = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_l0_ho, "kind": "log-head"}], "journal_id": _h32("d26m-s12e-jho1")}
    add("d26m-s12e-warm-tea-anc-ah-eq-freeze-hc-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": ch_ho_frz, "checkpoint": ep1_ho["cp_env"], "checkpoint_txid": ep1_ho["cp_tx"], "journal": j_ho_w, "trusted_epoch_anchor": tea_ho12}, "REFUSE", "CRED_ISSUER_CLOSED", "D26-FIX-07: Warm TEA ancestor confirmed_height == anc_f_hc MUST refuse CRED_ISSUER_CLOSED (kills L12553 >= -> >).", normalize_chain=False)
    # Warm journal head for L0 with WRONG role="cred" while verifying L1 role="notary" -> L12465 skips mismatched-role journal entry, refuses without pred_chain!
    j_ho_wr = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {**lh_l0_ho, "role": "cred"}, "kind": "log-head"}], "journal_id": _h32("d26m-s12e-jho2")}
    add("d26m-s12e-warm-tea-anc-wrong-role-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_ho12), "checkpoint": ep1_ho["cp_env"], "checkpoint_txid": ep1_ho["cp_tx"], "journal": j_ho_wr, "trusted_epoch_anchor": tea_ho12}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Warm TEA join MUST ignore ancestor log-head with mismatched role (kills L12465 or->and).", normalize_chain=False)

    # =========================================================================
    # 12e-5: verify_statement (L18551, L18577, L18630, L18631, L18685) & Federation missing local_executor_name (L23917)!
    # =========================================================================
    # 1) Ward statement using origin_bundles_by_oid (origin_bundle omitted -> kills L18551!) & wrong issuer.registration (kills L18577!)
    of_st12 = rm._base_origin_fixture()
    _activate_slot2(of_st12)
    rm.ensure_guardian_assent_anchors(of_st12["origin_bundle"], of_st12["chain"])
    rm.normalize_chain_fixture(of_st12["chain"])
    oid_st12 = sl.object_id(of_st12["origin_bundle"]["origin"]["payload"])
    w_nm_st = of_st12["origin_bundle"]["name_binding"]["name"]
    w_reg_st = of_st12["origin_bundle"]["name_binding"]["registration"]
    w_opol_st = of_st12["origin_bundle"]["name_binding"]["owner_policy"]
    gr0_st = of_st12["origin_bundle"]["guardian_records"][0]["payload"]
    gr1_st = of_st12["origin_bundle"]["guardian_records"][1]["payload"]
    w_id_subj = {"peer": {"name": "id/d26m-s12e-peer", "owner_policy": w_opol_st, "registration": {"txid": _h32("d26m-s12e-peerreg"), "vout": 0}}, "relation": "contact"}
    st_w_p = {"genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": oid_st12, "revision": 1, "ward_name": w_nm_st}, "issuer": {"name": w_nm_st, "owner_policy": w_opol_st, "registration": w_reg_st}, "network": "main", "not_after": int(of_st12["chain"]["now"]) + 3600, "not_before": int(of_st12["chain"]["now"]) - 60, "seq": 1, "statement_kind": "identity-link", "subject": w_id_subj, "type": "seallink-statement/1"}
    st_w_env = {"guardian_approvals": [
        {"guardian_name": gr0_st["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(st_w_p, 1, gr0_st["guardian"]["name"]), of_st12["_keys"]["g1_gr"]), "slot": 1},
        {"guardian_name": gr1_st["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(st_w_p, 2, gr1_st["guardian"]["name"]), of_st12["_keys"]["g2_gr"]), "slot": 2},
    ], "payload": st_w_p}
    add("d26m-s12e-stmt-ward-by-oid-map-admit", ["SL-ORIG-005"], "statement", {"chain": copy.deepcopy(of_st12["chain"]), "journal": {"journal_id": _h32("d26m-s12e-jwst1")}, "origin_bundles_by_oid": {oid_st12: copy.deepcopy(of_st12["origin_bundle"])}, "statement": st_w_env, "trusted_origin_issuer_pins": of_st12["trusted_origin_issuer_pins"]}, "ADMIT", None, "D26-FIX-19: Ward statement resolved solely via origin_bundles_by_oid (origin_bundle omitted) MUST ADMIT (kills L18551).", normalize_chain=False)
    # Use another validly-registered name id/other-ward matching gc["ward_name"] == iss["name"] != wb["name"] so resolve_name & verify_origin_and_status both pass and L18574 catches pin mismatch -> ORIGIN_UNVERIFIED!
    w_reg_other = {"txid": _h32("d26m-s12e-wreg"), "vout": 0}
    ch_wreg = copy.deepcopy(of_st12["chain"])
    ch_wreg["names"]["id/other-ward"] = sv.make_name_history("id/other-ward", w_reg_other, w_opol_st, {}, first_height=749900, update_height=749950, firstupdate_self_funded=True)
    rm.normalize_chain_fixture(ch_wreg)
    st_w_breg_p = {**copy.deepcopy(st_w_p), "guardian_context": {**st_w_p["guardian_context"], "ward_name": "id/other-ward"}, "issuer": {"name": "id/other-ward", "owner_policy": w_opol_st, "registration": w_reg_other}}
    st_w_breg = {"guardian_approvals": [
        {"guardian_name": gr0_st["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(st_w_breg_p, 1, gr0_st["guardian"]["name"]), of_st12["_keys"]["g1_gr"]), "slot": 1},
        {"guardian_name": gr1_st["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(st_w_breg_p, 2, gr1_st["guardian"]["name"]), of_st12["_keys"]["g2_gr"]), "slot": 2},
    ], "payload": st_w_breg_p}
    add("d26m-s12e-stmt-ward-wrong-iss-reg-refuse", ["SL-ORIG-005"], "statement", {"chain": ch_wreg, "journal": {"journal_id": _h32("d26m-s12e-jwst2")}, "origin_bundle": copy.deepcopy(of_st12["origin_bundle"]), "statement": st_w_breg, "trusted_origin_issuer_pins": of_st12["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_UNVERIFIED", "D26-FIX-19: Ward statement matching ward_name==issuer.name but mismatched origin binding MUST refuse ORIGIN_UNVERIFIED (kills L18577).", normalize_chain=False)
    # 2) transport-binding statement (NOT root-rotate/root-cancel) signed by 0x0b-broken key (h_c <= tip) -> CRED_ISSUER_CLOSED (kills L18630!)
    fx_sb12 = rm._base_invocation_fixture()
    k_sb_old = fx_sb12["_keys"]["alice_gr"]
    k_sb_new = _kp("d26m-s12e-sbnew")
    ch_sb12 = copy.deepcopy(fx_sb12["chain"])
    old_pol_sb = {"m": 1, "pks": [k_sb_old["xonly"]]}
    nh_sb0 = sv.make_name_history("id/alice", fx_sb12["_alice_reg"], fx_sb12["_alice_owner_pol"], {"link": {"grant": k_sb_old["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    brk_sb = {"compromised_policy": old_pol_sb, "genesis": GENESIS_MAIN, "h_c": ch_sb12["tip_height"], "issuer": {"name": "id/alice", "registration": fx_sb12["_alice_reg"]}, "name_input": {"txid": nh_sb0["updates"][-1]["txid"], "vout": 0}, "role": "grant", "type": "seallink-credential-break/1"}
    ch_sb12["names"]["id/alice"] = sv.make_name_history("id/alice", fx_sb12["_alice_reg"], fx_sb12["_alice_owner_pol"], {"link": {"grant": k_sb_old["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True, extra_updates=[{"confirmed_height": ch_sb12["tip_height"], "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_sb).hex(), 0x00, h_c=ch_sb12["tip_height"]).hex(), "txid": _h32("d26m-s12e-sb-brk"), "value": {"link": {"grant": k_sb_new["xonly"]}}}])
    rm.normalize_chain_fixture(ch_sb12)
    stmt_tb_brk = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": {"name": "id/alice", "owner_policy": fx_sb12["_alice_owner_pol"], "registration": fx_sb12["_alice_reg"]}, "network": "main", "not_after": ch_sb12["now"] + 3600, "not_before": ch_sb12["now"] - 60, "seq": 1, "statement_kind": "transport-binding", "subject": {"endpoint": "https://tb.example.org", "key_alg": "sha256-spki", "key_hex": _h32("d26m-s12e-tb-spki"), "transport": "https-tls-spki"}, "type": "seallink-statement/1"}, [k_sb_new["sk"]])
    add("d26m-s12e-stmt-tb-0b-broken-refuse", ["SL-IDEN-005"], "statement", {"chain": ch_sb12, "expected_policy": old_pol_sb, "journal": {"journal_id": _h32("d26m-s12e-jsb1")}, "statement": stmt_tb_brk}, "REFUSE", "WIRE_SIGNATURE", "D26-FIX-15: Non-root-rotate transport-binding statement signed by rotated key on 0x0b-broken expected_policy MUST refuse WIRE_SIGNATURE (kills L18627).", normalize_chain=False)
    # 3) Federation policy with local_executor_key present and local_executor_name MISSING -> FEDERATION_POLICY_DENIED (kills L23917 or->and!)
    fb_nle = mc6._mk_fed_fx("d26m-s12e-nle")
    pol_nle = copy.deepcopy(fb_nle["policy"])
    pol_nle.pop("local_executor_name", None)
    pol_nle.pop("local_executor", None)
    pol_nle.pop("executor_cfg", None)
    add("d26m-s12e-fed-missing-le-name-refuse", ["SL-SERV-001"], "federation", {"chain": copy.deepcopy(fb_nle["chain"]), "grant": fb_nle["grant"], "journal": {"journal_id": _h32("d26m-s12e-jnle")}, "peer_ctx": fb_nle["peer_ctx"], "policy": pol_nle}, "REFUSE", "FEDERATION_POLICY_DENIED", "D26-FIX-16: Federation policy omitting local_executor_name while keeping local_executor_key MUST refuse FEDERATION_POLICY_DENIED (kills L23917).", module="federated-screening")

    # =========================================================================
    # 12e-6: Origin Automaton (pre-h_bind cap==h_bind & maj, Path-1 s3 depth, Path-2 cap/maj/depth, F-15 unk_spk, 0x0d/0x0e@h_origin, ward cal mtp=0 & missing interval, role @ eq rb_h, ga anc_bt==exp!)
    # =========================================================================
    # 1) Pre-h_bind capacity/1 at exact cap_confirmed_height == h_bind (kills L8835 <= -> < & L8845!) + depth=2 vs depth=3 (kills L8873/L8874!)
    of_cb = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_cb["origin_bundle"], of_cb["chain"])
    ch_cb = copy.deepcopy(of_cb["chain"])
    op_cb = of_cb["origin_bundle"]["origin"]["payload"]
    h_bind_cb = int(ch_cb["txs"][of_cb["origin_bundle"]["name_binding_txid"]]["confirmed_height"])
    ss_cb = op_cb["status_seal"]
    pol_cb_ns = {"kind": "key", "pk": _kp("d26m-s12e-cbns")["comp"]}
    pol_cb_ad = {"kind": "key", "pk": _kp("d26m-s12e-cbad")["comp"]}
    cap_cb = sl.sign_envelope({"basis_sha256": _h32("d26m-s12e-cbb"), "genesis": GENESIS_MAIN, "issued_at": int(ch_cb["now"]) - 100, "issuer": copy.deepcopy(op_cb["issuer"]), "network": "main", "next_status_policy": pol_cb_ns, "next_status_vout": 1, "origin_id": sl.object_id(op_cb), "status_prev_outpoint": {"txid": ss_cb["txid"], "vout": ss_cb["vout"]}, "subject_new_owner_policy": pol_cb_ad, "type": "seallink-capacity/1"}, [of_cb["_keys"]["reg_cred"]["sk"]])
    cap_cb_tx = _h32("d26m-s12e-cbtx")
    ch_cb["txs"][ss_cb["txid"]]["outputs"][str(ss_cb["vout"])]["spent_by_txid"] = cap_cb_tx
    ch_cb["txs"][cap_cb_tx] = {"confirmed_height": h_bind_cb, "inputs": [rm.make_policy_input(ss_cb["txid"], ss_cb["vout"], ss_cb["script_policy"])], "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_cb)).hex(), "outputs": {"1": {"script_pubkey_hex": _spk_hex(pol_cb_ns), "value_sat": 1000}}}
    u0_cb = ch_cb["names"]["id/child-leo"]["updates"][0]
    u2_cb = _name_upd("id/child-leo", pol_cb_ad, {"link": {"origin": sl.object_id(op_cb)}}, txid=_h32("d26m-s12e-cbho1"), height=h_bind_cb, prev_txid=u0_cb["txid"], prev_pol=u0_cb["owner_policy"])
    u3_cb = _name_upd("id/child-leo", pol_cb_ad, {"link": {"origin": sl.object_id(op_cb)}}, txid=_h32("d26m-s12e-cbho2"), height=h_bind_cb, prev_txid=u2_cb["txid"], prev_pol=pol_cb_ad)
    ch_cb["names"]["id/child-leo"]["updates"] = [u0_cb, u2_cb, u3_cb]
    rm.normalize_chain_fixture(ch_cb)
    ob_cb = {**copy.deepcopy(of_cb["origin_bundle"]), "capacity_record": cap_cb}
    add("d26m-s12e-cap-at-exact-hbind-admit", ["SL-ORIG-011"], "origin_status", {"chain": copy.deepcopy(ch_cb), "origin_bundle": copy.deepcopy(ob_cb), "trusted_origin_issuer_pins": of_cb["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-10: capacity/1 at exact cap_confirmed_height == h_bind with pre-h_bind handover MUST ADMIT_AUTONOMOUS (kills L8835 <= -> <).", normalize_chain=False)
    # Exact operator_min_depth == 3 at tip = h_bind_cb + 2 -> ADMIT_AUTONOMOUS (kills L8873 < -> <=!)
    ch_cb_d3 = copy.deepcopy(ch_cb)
    tip_d3 = h_bind_cb + 2
    ch_cb_d3["tip_height"] = tip_d3; ch_cb_d3["best_header_height"] = tip_d3
    ch_cb_d3["blocks"] = {bh: hh for bh, hh in ch_cb_d3["blocks"].items() if hh <= tip_d3}
    ch_cb_d3["txs"] = {tk: tv for tk, tv in ch_cb_d3["txs"].items() if int(tv.get("confirmed_height", 0)) <= tip_d3}
    ch_cb_d3["block_times"] = {hk: hv for hk, hv in ch_cb_d3.get("block_times", {}).items() if int(hk) <= tip_d3}
    bt_d3 = int(ch_cb_d3["txs"][of_cb["origin_bundle"]["name_binding_txid"]]["block_time"]) + 1200
    ch_cb_d3["block_times"][str(tip_d3)] = bt_d3; ch_cb_d3["tip_median_time_past"] = bt_d3
    ch_cb_d3["tip_header_time"] = max(int(ch_cb_d3.get("tip_header_time", 0)), bt_d3 + 60)
    ch_cb_d3["now"] = max(int(ch_cb_d3["now"]), bt_d3 + 10)
    th_d3 = _h32("d26m-s12e-cbd3"); ch_cb_d3["blocks"][th_d3] = tip_d3; ch_cb_d3["tip_hash"] = th_d3
    ch_cb_d3["observation_bracket"] = {"consistent": True, "end": {"hash": th_d3, "height": tip_d3}, "start": {"hash": th_d3, "height": tip_d3}}
    ch_cb_d3["comparison_peers"] = [{"hash_at_tip": th_d3, "healthy": True, "height": tip_d3, "id": "peer-1"}]
    ob_cb_ng = {**copy.deepcopy(ob_cb), "guardian_records": [], "guardian_assents": []}
    ob_cb_ng.pop("guardian_assent_anchors", None)
    # Pre-h_bind emancipation shallow depth (depth 2 < 3 -> CHAIN_DEPTH_INSUFFICIENT, kills L8868 x2!)
    ch_cb_d2 = copy.deepcopy(ch_cb)
    tip_d2 = h_bind_cb + 1
    ch_cb_d2["tip_height"] = tip_d2; ch_cb_d2["best_header_height"] = tip_d2
    ch_cb_d2["blocks"] = {bh: hh for bh, hh in ch_cb_d2["blocks"].items() if hh <= tip_d2}
    ch_cb_d2["txs"] = {tk: tv for tk, tv in ch_cb_d2["txs"].items() if int(tv.get("confirmed_height", 0)) <= tip_d2}
    ch_cb_d2["block_times"] = {hk: hv for hk, hv in ch_cb_d2.get("block_times", {}).items() if int(hk) <= tip_d2}
    bt_d2 = int(ch_cb_d2["txs"][of_cb["origin_bundle"]["name_binding_txid"]]["block_time"]) + 600
    ch_cb_d2["block_times"][str(tip_d2)] = bt_d2; ch_cb_d2["tip_median_time_past"] = bt_d2
    ch_cb_d2["tip_header_time"] = max(int(ch_cb_d2.get("tip_header_time", 0)), bt_d2 + 60)
    ch_cb_d2["now"] = max(int(ch_cb_d2["now"]), bt_d2 + 10)
    th_d2 = _h32("d26m-s12e-cbd2"); ch_cb_d2["blocks"][th_d2] = tip_d2; ch_cb_d2["tip_hash"] = th_d2
    ch_cb_d2["observation_bracket"] = {"consistent": True, "end": {"hash": th_d2, "height": tip_d2}, "start": {"hash": th_d2, "height": tip_d2}}
    ch_cb_d2["comparison_peers"] = [{"hash_at_tip": th_d2, "healthy": True, "height": tip_d2, "id": "peer-1"}]
    add("d26m-s12e-pre-hbind-emancip-shallow-d2-refuse", ["SL-ORIG-011", "SL-LDGR-015"], "origin_status", {"chain": ch_cb_d2, "operator_min_depth": 3, "origin_bundle": copy.deepcopy(ob_cb_ng), "trusted_origin_issuer_pins": of_cb["trusted_origin_issuer_pins"]}, "REFUSE", "CHAIN_DEPTH_INSUFFICIENT", "D26-FIX-10: Pre-h_bind emancipation handover at depth 2 < operator_min_depth (3) MUST refuse CHAIN_DEPTH_INSUFFICIENT (kills L8868 x2).", normalize_chain=False)
    add("d26m-s12e-pre-hbind-emancip-exact-depth3-admit", ["SL-ORIG-011", "SL-LDGR-015"], "origin_status", {"chain": ch_cb_d3, "operator_min_depth": 3, "origin_bundle": ob_cb_ng, "trusted_origin_issuer_pins": of_cb["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-10: Pre-h_bind emancipation handover at exact depth == operator_min_depth (3) MUST ADMIT_AUTONOMOUS (kills L8873 < -> <=).", normalize_chain=False)

    # 2) Pre-h_bind MAJORITY latch (bt_bind == opened_majority, NO capacity_record, later 0x0c maturity block omits block_time!) -> ADMIT_AUTONOMOUS (kills L8837 >= -> > & or->and!)
    of_mb = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_mb["origin_bundle"], of_mb["chain"])
    rm.normalize_chain_fixture(of_mb["chain"])
    ch_mb = copy.deepcopy(of_mb["chain"])
    op_mb = copy.deepcopy(of_mb["origin_bundle"]["origin"]["payload"])
    h_bind_mb = int(ch_mb["txs"][of_mb["origin_bundle"]["name_binding_txid"]]["confirmed_height"])
    bt_bind_mb = int(ch_mb["txs"][of_mb["origin_bundle"]["name_binding_txid"]]["block_time"])
    msalt_mb = _h32("d26m-s12e-msalt")
    op_mb["claims"]["majority_commitment"] = sl.clause_commit(msalt_mb, {"majority_unix": bt_bind_mb})
    orig_mb_env = sl.sign_envelope(op_mb, [of_mb["_keys"]["reg_cred"]["sk"]])
    oid_mb = sl.object_id(op_mb)
    ch_mb["txs"][of_mb["origin_bundle"]["origin_anchor_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(orig_mb_env)).hex()
    nb_mb = {**copy.deepcopy(of_mb["origin_bundle"]["name_binding"]), "origin_id": oid_mb}
    ch_mb["txs"][of_mb["origin_bundle"]["name_binding_txid"]]["opreturn_hex"] = rm.encode_0c(nb_mb).hex()
    of_mb["chain"] = ch_mb
    rm.sync_ward_origin_link(of_mb, oid_mb)
    for _u_m in ch_mb["names"]["id/child-leo"]["updates"]:
        if _u_m["txid"] in ch_mb["txs"] and "0" in ch_mb["txs"][_u_m["txid"]].get("outputs", {}):
            ch_mb["txs"][_u_m["txid"]]["outputs"]["0"]["script_pubkey_hex"] = _u_m["output_script_hex"]
    # Open Path-2 0x0c recovery at 749100 -> matures at 749244; omit block_time at 749244 (so ONLY pre-h_bind maj_reached latch allows ADMIT_AUTONOMOUS!)
    pol_mb_ad = {"kind": "key", "pk": _kp("d26m-s12e-mbad")["comp"]}
    rec_reg_mb = {"txid": _h32("d26m-s12e-mb-rreg"), "vout": 0}
    rec_pol_mb = op_mb["name_recovery"]["recovery_seal"]["script_policy"]
    rec_obj_mb = {"binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/leo-s12e-mb", "network": "main", "next_recovery_policy": rec_pol_mb, "next_recovery_vout": 1, "origin_id": oid_mb, "owner_policy": pol_mb_ad, "registration": rec_reg_mb, "seq": 2, "supersedes_binding_id": sl.object_id(nb_mb), "type": "seallink-name-binding/1"}
    rec_tx_mb = _h32("d26m-s12e-mb-rtx")
    rseal_mb = op_mb["name_recovery"]["recovery_seal"]["txid"]
    ch_mb["txs"][rseal_mb]["outputs"]["0"]["spent_by_txid"] = rec_tx_mb
    ch_mb["txs"][rec_tx_mb] = {"confirmed_height": 749100, "inputs": [rm.make_policy_input(rseal_mb, 0, rec_pol_mb)], "opreturn_hex": rm.encode_0c(rec_obj_mb).hex(), "outputs": {"0": {"script_pubkey_hex": rm.encode_0c(rec_obj_mb).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(rec_pol_mb), "value_sat": 1000}}}
    ch_mb["names"]["id/leo-s12e-mb"] = sv.make_name_history("id/leo-s12e-mb", rec_reg_mb, pol_mb_ad, {"link": {"origin": oid_mb}}, first_height=749050, update_height=749244, firstupdate_self_funded=True)
    rm.normalize_chain_fixture(ch_mb)
    # Set block_time ONLY for h_bind_mb (== opened_majority) and omit block_time on 749244 & all heights > h_bind_mb!
    ch_mb["block_times"] = {str(h_bind_mb): bt_bind_mb}
    for _tx_m in ch_mb["txs"].values():
        if int(_tx_m.get("confirmed_height", 0)) > h_bind_mb:
            _tx_m.pop("block_time", None)
    for _nh_m in ch_mb["names"].values():
        for _um in _nh_m.get("updates", []):
            if int(_um.get("confirmed_height", 0)) > h_bind_mb:
                _um.pop("block_time", None)
    ob_mb = {"guardian_assents": [], "guardian_records": [], "majority_salt_hex": msalt_mb, "name_binding": nb_mb, "name_binding_txid": of_mb["origin_bundle"]["name_binding_txid"], "opened_majority_unix": bt_bind_mb, "origin": orig_mb_env, "origin_anchor_txid": of_mb["origin_bundle"]["origin_anchor_txid"], "recovery_bindings": [rec_obj_mb]}
    add("d26m-s12e-maj-at-exact-hbind-admit", ["SL-ORIG-011"], "origin_status", {"chain": ch_mb, "origin_bundle": ob_mb, "trusted_origin_issuer_pins": of_mb["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D26-FIX-10: Pre-h_bind majority latch at exact bt_bind == opened_majority (omitted block_time at later 0x0c promo) MUST ADMIT_AUTONOMOUS (kills L8837 >= -> >).", normalize_chain=False)

    # 3) Path-1 step-3 (s3_h_p1) depth shallow (2 < 3 -> CHAIN_DEPTH_INSUFFICIENT) vs exact (3 == 3 -> ADMIT_AUTONOMOUS) (kills L9160/L9161 x2!)
    of_s3 = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_s3["origin_bundle"], of_s3["chain"])
    ch_s3 = copy.deepcopy(of_s3["chain"])
    op_s3 = of_s3["origin_bundle"]["origin"]["payload"]
    ss_s3 = op_s3["status_seal"]
    pol_s3_ns = {"kind": "key", "pk": _kp("d26m-s12e-s3ns")["comp"]}
    pol_s3_ad = {"kind": "key", "pk": _kp("d26m-s12e-s3ad")["comp"]}
    cap_s3 = sl.sign_envelope({"basis_sha256": _h32("d26m-s12e-s3b"), "genesis": GENESIS_MAIN, "issued_at": int(ch_s3["now"]) - 100, "issuer": copy.deepcopy(op_s3["issuer"]), "network": "main", "next_status_policy": pol_s3_ns, "next_status_vout": 1, "origin_id": sl.object_id(op_s3), "status_prev_outpoint": {"txid": ss_s3["txid"], "vout": ss_s3["vout"]}, "subject_new_owner_policy": pol_s3_ad, "type": "seallink-capacity/1"}, [of_s3["_keys"]["reg_cred"]["sk"]])
    cap_s3_tx = _h32("d26m-s12e-s3cap")
    ch_s3["txs"][ss_s3["txid"]]["outputs"][str(ss_s3["vout"])]["spent_by_txid"] = cap_s3_tx
    ch_s3["txs"][cap_s3_tx] = {"confirmed_height": 750050, "inputs": [rm.make_policy_input(ss_s3["txid"], ss_s3["vout"], ss_s3["script_policy"])], "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_s3)).hex(), "outputs": {"1": {"script_pubkey_hex": _spk_hex(pol_s3_ns), "value_sat": 1000}}}
    # Put handover u2 at 750060 (deep), self-renewal u3 at 750070 (s3_h_p1=750070!), tip=750071 (depth 2 < 3) vs tip=750072 (depth 3 == 3)!
    # Note: u2 already sets adult policy at 750060 (est_h_p1 = 750060 is deep >= 3!), while u3 at 750070 is s3_h_p1!
    u1_s3 = ch_s3["names"]["id/child-leo"]["updates"][-1]
    u2_s3 = _name_upd("id/child-leo", pol_s3_ad, {"link": {"origin": sl.object_id(op_s3)}}, txid=_h32("d26m-s12e-s3ho1"), height=750060, prev_txid=u1_s3["txid"], prev_pol=u1_s3["owner_policy"])
    u3_s3 = _name_upd("id/child-leo", pol_s3_ad, {"link": {"origin": sl.object_id(op_s3)}}, txid=_h32("d26m-s12e-s3ho2"), height=750070, prev_txid=u2_s3["txid"], prev_pol=pol_s3_ad)
    ch_s3["names"]["id/child-leo"]["updates"].extend([u2_s3, u3_s3])
    rm.normalize_chain_fixture(ch_s3)
    ob_s3 = {**copy.deepcopy(of_s3["origin_bundle"]), "capacity_record": cap_s3}
    for tag_s3d, tip_s3, want_v_s3, want_c_s3 in [("shallow-d2-refuse", 750071, "REFUSE", "CHAIN_DEPTH_INSUFFICIENT"), ("exact-d3-admit", 750072, "ADMIT_AUTONOMOUS", None)]:
        ch_s3x = copy.deepcopy(ch_s3)
        ch_s3x["tip_height"] = tip_s3; ch_s3x["best_header_height"] = tip_s3
        ch_s3x["blocks"] = {bh: hh for bh, hh in ch_s3x["blocks"].items() if hh <= tip_s3}
        ch_s3x["block_times"] = {hk: hv for hk, hv in ch_s3x.get("block_times", {}).items() if int(hk) <= tip_s3}
        bt_s3x = int(ch_s3x["names"]["id/child-leo"]["updates"][-1]["block_time"]) + 600 * (tip_s3 - 750070)
        ch_s3x["block_times"][str(tip_s3)] = bt_s3x; ch_s3x["tip_median_time_past"] = bt_s3x
        ch_s3x["tip_header_time"] = max(int(ch_s3x.get("tip_header_time", 0)), bt_s3x + 60)
        ch_s3x["now"] = max(int(ch_s3x["now"]), bt_s3x + 10)
        th_s3x = next((bh for bh, hh in ch_s3x["blocks"].items() if hh == tip_s3), _h32(f"d26m-s12e-s3t-{tip_s3}"))
        ch_s3x["blocks"][th_s3x] = tip_s3; ch_s3x["tip_hash"] = th_s3x
        ch_s3x["observation_bracket"] = {"consistent": True, "end": {"hash": th_s3x, "height": tip_s3}, "start": {"hash": th_s3x, "height": tip_s3}}
        ch_s3x["comparison_peers"] = [{"hash_at_tip": th_s3x, "healthy": True, "height": tip_s3, "id": "peer-1"}]
        add(f"d26m-s12e-p1-s3-{tag_s3d}", ["SL-ORIG-011", "SL-LDGR-015"], "origin_status", {"chain": ch_s3x, "operator_min_depth": 3, "origin_bundle": copy.deepcopy(ob_s3), "trusted_origin_issuer_pins": of_s3["trusted_origin_issuer_pins"]}, want_v_s3, want_c_s3, f"D26-FIX-10: Path-1 s3_h_p1 at tip={tip_s3} (s3=750070, min_depth=3) MUST return {want_v_s3}/{want_c_s3} (kills L9160/L9161).", normalize_chain=False)

    # (4a/4b F-15 provably-dead mismatch checks removed in R5; L9597/9638/10414 simplified cleanly)

    # 5) verify_ward_approvals calendar-term: tip_median_time_past == 0 -> ADMIT (kills L10579 < -> <=) & missing credible_utc_interval -> GUARDIAN_TIME_BOUNDARY (kills L10581 x2!)
    of_cal = rm._base_origin_fixture()
    _activate_slot2(of_cal)
    rm.ensure_guardian_assent_anchors(of_cal["origin_bundle"], of_cal["chain"])
    rm.normalize_chain_fixture(of_cal["chain"])
    gr0_cal_p = of_cal["origin_bundle"]["guardian_records"][0]["payload"]
    gr1_cal_p = of_cal["origin_bundle"]["guardian_records"][1]["payload"]
    ga0_cal_p = of_cal["origin_bundle"]["guardian_assents"][0]["payload"]
    ga1_cal_p = of_cal["origin_bundle"]["guardian_assents"][1]["payload"]
    oid_cal = sl.object_id(of_cal["origin_bundle"]["origin"]["payload"])
    w_nm_cal = of_cal["origin_bundle"]["name_binding"]["name"]
    w_reg_cal = of_cal["origin_bundle"]["name_binding"]["registration"]
    w_opol_cal = of_cal["origin_bundle"]["name_binding"]["owner_policy"]
    st_cal_p = {"genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": oid_cal, "revision": 1, "ward_name": w_nm_cal}, "issuer": {"name": w_nm_cal, "owner_policy": w_opol_cal, "registration": w_reg_cal}, "network": "main", "not_after": int(of_cal["chain"]["now"]) + 3600, "not_before": int(of_cal["chain"]["now"]) - 60, "seq": 1, "statement_kind": "identity-link", "subject": w_id_subj, "type": "seallink-statement/1"}
    st_cal = {"guardian_approvals": [
        {"guardian_name": gr0_cal_p["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(st_cal_p, 1, gr0_cal_p["guardian"]["name"]), of_cal["_keys"]["g1_gr"]), "slot": 1},
        {"guardian_name": gr1_cal_p["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(st_cal_p, 2, gr1_cal_p["guardian"]["name"]), of_cal["_keys"]["g2_gr"]), "slot": 2},
    ], "payload": st_cal_p}
    # Missing credible_utc_interval (with opened_majority_unix omitted & majority_commitment removed from origin so verify_origin_and_status ADMITS and verify_ward_approvals hits L10573!) -> GUARDIAN_TIME_BOUNDARY (kills L10573 x2!)
    of_cal_noi = rm._base_origin_fixture()
    _activate_slot2(of_cal_noi)
    orig_noi_p = copy.deepcopy(of_cal_noi["origin_bundle"]["origin"]["payload"])
    orig_noi_p["origin_class"] = "agent"
    orig_noi_p["claims"].pop("majority_commitment", None)
    orig_noi_e = sl.sign_envelope(orig_noi_p, [of_cal_noi["_keys"]["reg_cred"]["sk"]])
    oid_noi = sl.object_id(orig_noi_p)
    of_cal_noi["origin_bundle"]["origin"] = orig_noi_e
    of_cal_noi["origin_bundle"].pop("opened_majority_unix", None)
    of_cal_noi["origin_bundle"].pop("majority_salt_hex", None)
    oa_tx_noi = of_cal_noi["origin_bundle"]["origin_anchor_txid"]
    of_cal_noi["chain"]["txs"][oa_tx_noi]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(orig_noi_e)).hex()
    nb_noi = {**copy.deepcopy(of_cal_noi["origin_bundle"]["name_binding"]), "origin_id": oid_noi}
    of_cal_noi["origin_bundle"]["name_binding"] = nb_noi
    of_cal_noi["chain"]["txs"][of_cal_noi["origin_bundle"]["name_binding_txid"]]["opreturn_hex"] = rm.encode_0c(nb_noi).hex()
    for _u_noi in of_cal_noi["chain"]["names"][w_nm_cal]["updates"]:
        _spk_n = sl.compile_script_policy(_u_noi["owner_policy"])[0]
        _u_noi["output_script_hex"] = sl.encode_name_output(_u_noi["op"], _spk_n, name=w_nm_cal.encode("utf-8"), rand=(sl.sha256(b"d26m-s12e-noi-rand")[:20] if _u_noi["op"] == "NAME_FIRSTUPDATE" else None), value=sl.jcs_encode({"link": {"origin": oid_noi}})).hex()
    for _gi_n, (_gr_n, _ga_n, _gk_n) in enumerate([(of_cal_noi["origin_bundle"]["guardian_records"][0], of_cal_noi["origin_bundle"]["guardian_assents"][0], "g1_gr"), (of_cal_noi["origin_bundle"]["guardian_records"][1], of_cal_noi["origin_bundle"]["guardian_assents"][1], "g2_gr")]):
        _grp_n = {**copy.deepcopy(_gr_n["payload"]), "origin_id": oid_noi}
        _gre_n = sl.sign_envelope(_grp_n, [of_cal_noi["_keys"]["reg_cred"]["sk"]])
        _gap_n = {**copy.deepcopy(_ga_n["payload"]), "target_id": sl.object_id(_grp_n)}
        _gae_n = sl.sign_envelope(_gap_n, [of_cal_noi["_keys"][_gk_n]["sk"]])
        of_cal_noi["origin_bundle"]["guardian_records"][_gi_n] = _gre_n
        of_cal_noi["origin_bundle"]["guardian_assents"][_gi_n] = _gae_n
        for _tx_gn in of_cal_noi["chain"]["txs"].values():
            if _tx_gn.get("opreturn_hex") == sl.encode_opreturn(0x12, sl.content_addr(_gr_n)).hex():
                _tx_gn["opreturn_hex"] = sl.encode_opreturn(0x12, sl.content_addr(_gre_n)).hex()
    of_cal_noi["origin_bundle"].pop("guardian_assent_anchors", None)
    rm.ensure_guardian_assent_anchors(of_cal_noi["origin_bundle"], of_cal_noi["chain"])
    rm.normalize_chain_fixture(of_cal_noi["chain"])
    ch_cal_noi = copy.deepcopy(of_cal_noi["chain"])
    ch_cal_noi.pop("credible_utc_interval", None)
    st_cal_noi_p = {**copy.deepcopy(st_cal_p), "guardian_context": {"event_class": "contract_assent", "origin_id": oid_noi, "revision": 1, "ward_name": w_nm_cal}}
    st_cal_noi = {"guardian_approvals": [
        {"guardian_name": gr0_cal_p["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(st_cal_noi_p, 1, gr0_cal_p["guardian"]["name"]), of_cal_noi["_keys"]["g1_gr"]), "slot": 1},
        {"guardian_name": gr1_cal_p["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(st_cal_noi_p, 2, gr1_cal_p["guardian"]["name"]), of_cal_noi["_keys"]["g2_gr"]), "slot": 2},
    ], "payload": st_cal_noi_p}
    add("d26m-s12e-ward-cal-missing-interval-refuse", ["SL-ORIG-005"], "statement", {"chain": ch_cal_noi, "journal": {"journal_id": _h32("d26m-s12e-jcal1")}, "origin_bundle": of_cal_noi["origin_bundle"], "statement": st_cal_noi, "trusted_origin_issuer_pins": of_cal_noi["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_TIME_BOUNDARY", "D26-FIX-10: Live calendar-term guardian (no majority_commitment) missing credible_utc_interval MUST refuse GUARDIAN_TIME_BOUNDARY in verify_ward_approvals (kills L10573 x2).", normalize_chain=False)
    # mtp_g == 0 with credible_utc_interval valid -> ADMIT (kills L10571 < -> <=!)
    ch_cal_mtp0 = copy.deepcopy(of_cal["chain"])
    ch_cal_mtp0["credible_utc_interval"] = [int(ch_cal_mtp0["now"]) - 60, int(ch_cal_mtp0["now"]) + 60]
    ga0_m0_e = sl.sign_envelope({**copy.deepcopy(ga0_cal_p), "expires_at": 3600, "issued_at": 0}, [of_cal["_keys"]["g1_gr"]["sk"]])
    ga1_m0_e = sl.sign_envelope({**copy.deepcopy(ga1_cal_p), "expires_at": 3600, "issued_at": 0}, [of_cal["_keys"]["g2_gr"]["sk"]])
    ob_cal_m0 = {**copy.deepcopy(of_cal["origin_bundle"]), "guardian_assents": [ga0_m0_e, ga1_m0_e]}
    ob_cal_m0.pop("guardian_assent_anchors", None)
    rm.ensure_guardian_assent_anchors(ob_cal_m0, ch_cal_mtp0)
    # Put tip_height within <= 4 blocks of ga anchors so (tip_h - min_ga_h) // 6 == 0 satisfies D21-FIX-20 MTP(11) physical consistency!
    ga_hs_m0 = [int(ch_cal_mtp0["txs"][txid]["confirmed_height"]) for txid in ob_cal_m0["guardian_assent_anchors"].values()]
    new_tip_m0 = max(ga_hs_m0) + 2
    ch_cal_mtp0["tip_height"] = new_tip_m0; ch_cal_mtp0["best_header_height"] = new_tip_m0
    ch_cal_mtp0["blocks"] = {bh: hh for bh, hh in ch_cal_mtp0["blocks"].items() if hh < new_tip_m0}
    ch_cal_mtp0["txs"] = {tk: tv for tk, tv in ch_cal_mtp0["txs"].items() if int(tv.get("confirmed_height", 0)) <= new_tip_m0}
    th_m0 = _h32("d26m-s12e-mtp0-tip"); ch_cal_mtp0["blocks"][th_m0] = new_tip_m0; ch_cal_mtp0["tip_hash"] = th_m0
    ch_cal_mtp0["observation_bracket"] = {"consistent": True, "end": {"hash": th_m0, "height": new_tip_m0}, "start": {"hash": th_m0, "height": new_tip_m0}}
    ch_cal_mtp0["comparison_peers"] = [{"hash_at_tip": th_m0, "healthy": True, "height": new_tip_m0, "id": "peer-1"}]
    for _txv2 in ch_cal_mtp0["txs"].values():
        _txv2.pop("block_time", None)
    for _nhv2 in ch_cal_mtp0["names"].values():
        for _uv2 in _nhv2.get("updates", []):
            _uv2.pop("block_time", None)
    for txid in ob_cal_m0["guardian_assent_anchors"].values():
        ch_cal_mtp0["txs"][txid]["block_time"] = 0
    ch_cal_mtp0["block_times"] = {str(h): 0 for h in set(ga_hs_m0) | {new_tip_m0}}
    ch_cal_mtp0["tip_median_time_past"] = 0
    add("d26m-s12e-ward-cal-mtp0-admit", ["SL-ORIG-005"], "statement", {"chain": ch_cal_mtp0, "journal": {"journal_id": _h32("d26m-s12e-jcal2")}, "origin_bundle": ob_cal_m0, "statement": st_cal, "trusted_origin_issuer_pins": of_cal["trusted_origin_issuer_pins"]}, "ADMIT", None, "D26-FIX-10: Live calendar-term guardian with tip_median_time_past == 0 MUST ADMIT (kills L10571 < -> <=).", normalize_chain=False)

    # 6) _first_role_change_height: 2-step multi_step_journal verifying retired_before_height == rb_h (NOT tip+1!) for BOTH owner-authored (L4711) AND non-owner-authored (L4698)!
    for tag_frc, is_non_own_frc in [("owner-eq-rbh", False), ("non-owner-eq-rbh", True)]:
        fx_frc = rm._base_invocation_fixture()
        ch_frc = copy.deepcopy(fx_frc["chain"])
        rb_h_frc = int(ch_frc["blocks"][fx_frc["bundle"]["grants"][0]["payload"]["recent_block"]])
        k_frc_new = _kp(f"d26m-s12e-frc-{tag_frc}")
        man_h_frc = sl.content_addr(fx_frc["_alice_man"])
        al_val_frc = {"link": {"grant": fx_frc["_keys"]["alice_gr"]["xonly"]}, "m": {"h": man_h_frc, "s": 1}}
        if is_non_own_frc:
            ex_u_frc = [
                {"confirmed_height": rb_h_frc, "txid": _h32(f"d26m-s12e-frc1-{tag_frc}"), "value": al_val_frc},
                {"confirmed_height": rb_h_frc, "sighash_bytes": [2], "txid": _h32(f"d26m-s12e-frc2-{tag_frc}"), "value": {"link": {"grant": k_frc_new["xonly"]}, "m": {"h": man_h_frc, "s": 1}}},
                {"confirmed_height": rb_h_frc + 1, "txid": _h32(f"d26m-s12e-frc3-{tag_frc}"), "value": al_val_frc},
            ]
        else:
            ex_u_frc = [
                {"confirmed_height": rb_h_frc, "txid": _h32(f"d26m-s12e-frc1-{tag_frc}"), "value": {"link": {"grant": k_frc_new["xonly"]}, "m": {"h": man_h_frc, "s": 1}}},
                {"confirmed_height": rb_h_frc, "txid": _h32(f"d26m-s12e-frc2-{tag_frc}"), "value": al_val_frc},
            ]
        ch_frc["names"]["id/alice"] = sv.make_name_history("id/alice", fx_frc["_alice_reg"], fx_frc["_alice_owner_pol"], al_val_frc, first_height=748000, update_height=rb_h_frc - 5, firstupdate_self_funded=True, extra_updates=ex_u_frc)
        if is_non_own_frc:
            ch_frc["names"]["id/alice"]["updates"][-2]["prev_input"]["sighash_bytes"] = [2]
        # Ensure a block hash exists at rb_h_frc + 1 for Step 2 fresh grant (kills L4696 < -> <= where mutant returns rb_h_frc + 1 instead of rb_h_frc!)
        bh_post_frc = next((bh for bh, hh in ch_frc["blocks"].items() if hh == rb_h_frc + 1), _h32(f"d26m-s12e-frcb-{tag_frc}"))
        ch_frc["blocks"][bh_post_frc] = rb_h_frc + 1
        rm.normalize_chain_fixture(ch_frc)
        # Step 1 grant has recent_block at rb_h_frc (refuses NAME_ROLE_CHANGED -> records retired_before_height = rb_h_frc, NOT tip+1!); Step 2 grant has recent_block at rb_h_frc + 1 -> ADMIT!
        g1_p_frc = copy.deepcopy(fx_frc["bundle"]["grants"][0]["payload"])
        g2_p_frc = {**copy.deepcopy(g1_p_frc), "not_before_height": rb_h_frc + 1, "recent_block": bh_post_frc}
        fx_frc2 = {"bundle": copy.deepcopy(fx_frc["bundle"]), "chain": copy.deepcopy(ch_frc), "invocation": copy.deepcopy(fx_frc["invocation"]), "_keys": fx_frc["_keys"]}
        rm._reanchor_grant(fx_frc2, g2_p_frc, signer_sk=fx_frc["_keys"]["alice_gr"]["sk"])
        _itx_f2 = fx_frc2["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        if "0" in fx_frc2["chain"]["txs"][_itx_f2].get("outputs", {}):
            fx_frc2["chain"]["txs"][_itx_f2]["outputs"]["0"]["script_pubkey_hex"] = fx_frc2["chain"]["txs"][_itx_f2].pop("opreturn_hex")
        else:
            fx_frc2["chain"]["txs"][_itx_f2].setdefault("outputs", {})["0"] = {"script_pubkey_hex": fx_frc2["chain"]["txs"][_itx_f2].pop("opreturn_hex"), "value_sat": 0}
        inv2_p_frc = {**copy.deepcopy(fx_frc2["invocation"]["payload"]), "nonce": _h32(f"d26m-s12e-frcr2-{tag_frc}")}
        inv2_e_frc = sl.sign_envelope(inv2_p_frc, [fx_frc["_keys"]["agent_req"]["sk"]])
        add(
            f"d26m-s12e-role-change-at-{tag_frc}-step", ["SL-IDEN-002"], "multi_step_journal",
            {
                "journal": {"journal_id": _h32(f"d26m-s12e-jfrc-{tag_frc}")},
                "steps": [
                    {"actual_message_meta": fx_frc["actual_message_meta"], "bundle": copy.deepcopy(fx_frc["bundle"]), "chain": copy.deepcopy(ch_frc), "executor_cfg": fx_frc["executor_cfg"], "invocation": fx_frc["invocation"], "kind": "invocation", "label": "record-rbh-eq", "want_refusal": "NAME_ROLE_CHANGED", "want_verdict": "REFUSE"},
                    {"actual_message_meta": fx_frc["actual_message_meta"], "bundle": fx_frc2["bundle"], "chain": fx_frc2["chain"], "executor_cfg": fx_frc["executor_cfg"], "invocation": inv2_e_frc, "kind": "invocation", "label": "post-rbh-grant-admits", "want_verdict": "ADMIT"},
                ],
            },
            "ADMIT", None, f"D26-FIX-19: _first_role_change_height ({tag_frc}) at exact uh == recent_block_height MUST record retired_before_height == rb_h so post-rbh grant ADMITS (kills L4698/L4711).", normalize_chain=False,
        )

    # 7) _verify_guardian_incoming_assent: explicit anc_bt == ap.expires_at (while ref_time < ap.expires_at! h_assent=749019 <= h_init=749020 with bt(749019) = bt_gr0 + 50!) -> kills L6539 x2 & L6540; AND ref_time == ap.expires_at (while anc_bt < ap.expires_at!) -> kills L6487 x2!
    for tag_ga, anc_is_eq_exp in [("anc-bt-eq-exp", True), ("reftime-eq-exp", False)]:
        of_ga12 = rm._base_origin_fixture()
        rm.ensure_guardian_assent_anchors(of_ga12["origin_bundle"], of_ga12["chain"])
        rm.normalize_chain_fixture(of_ga12["chain"])
        ch_ga12 = copy.deepcopy(of_ga12["chain"])
        ga_orig = of_ga12["origin_bundle"]["guardian_assents"][0]["payload"]
        ga_txid = of_ga12["origin_bundle"]["guardian_assent_anchors"][ga_orig["target_id"]]
        gr0_h_ga = int(ch_ga12["txs"][ga_txid]["confirmed_height"])  # 749020
        new_ga_h = gr0_h_ga - 1  # 749019 <= h_init (passes L6511!)
        ch_ga12["txs"][ga_txid]["confirmed_height"] = new_ga_h
        ch_ga12["txs"][ga_txid].pop("block_hash", None); ch_ga12["txs"][ga_txid].pop("block_time", None)
        rm.normalize_chain_fixture(ch_ga12)
        bt_gr0 = next((int(tv["block_time"]) for tv in ch_ga12["txs"].values() if tv.get("confirmed_height") == gr0_h_ga and isinstance(tv.get("block_time"), int)), int(ch_ga12["txs"][ga_txid]["block_time"]) + 10)
        lag_ga12 = sv.Tier1Verifier().binding_profile.block_time_lag_slack_seconds
        bt_ga_anc = int(ch_ga12["txs"][ga_txid]["block_time"])
        if anc_is_eq_exp:
            # 100% monotonic MTP(11) (bt_ga_anc = bt_gr0 - 1): issued_at == bt_ga_anc + lag_slack + 1 == bt_gr0 + lag_slack -> passes L6485 (exact <=!), fails L6537 (issued_at > anc_bt + lag_slack)!
            iss_ga12 = bt_ga_anc + lag_ga12 + 1
            exp_ga12 = iss_ga12 + 1000
        else:
            iss_ga12 = min(bt_gr0, bt_ga_anc) - 100
            exp_ga12 = bt_gr0
        ga_new_p = {**copy.deepcopy(ga_orig), "expires_at": exp_ga12, "issued_at": iss_ga12}
        ga_new_e = sl.sign_envelope(ga_new_p, [of_ga12["_keys"]["g1_gr"]["sk"]])
        ob_ga12 = copy.deepcopy(of_ga12["origin_bundle"])
        ob_ga12["guardian_assents"][0] = ga_new_e
        _ga12_opr = sl.encode_opreturn(0x01, sl.content_addr(ga_new_e)).hex()
        ch_ga12["txs"][ga_txid].pop("opreturn_hex", None)
        ch_ga12["txs"][ga_txid].setdefault("outputs", {})["0"] = {"script_pubkey_hex": _ga12_opr, "value_sat": 0}
        oid_ga12 = sl.object_id(ob_ga12["origin"]["payload"])
        w_nm_ga = ob_ga12["name_binding"]["name"]
        st_ga12_p = {"genesis": GENESIS_MAIN, "guardian_context": {"event_class": "routine_read", "origin_id": oid_ga12, "revision": 1, "ward_name": w_nm_ga}, "issuer": {"name": w_nm_ga, "owner_policy": ob_ga12["name_binding"]["owner_policy"], "registration": ob_ga12["name_binding"]["registration"]}, "network": "main", "not_after": int(ch_ga12["now"]) + 3600, "not_before": int(ch_ga12["now"]) - 60, "seq": 1, "statement_kind": "identity-link", "subject": w_id_subj, "type": "seallink-statement/1"}
        st_ga12 = {"guardian_approvals": [{"guardian_name": ob_ga12["guardian_records"][0]["payload"]["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(st_ga12_p, 1, ob_ga12["guardian_records"][0]["payload"]["guardian"]["name"]), of_ga12["_keys"]["g1_gr"]), "slot": 1}], "payload": st_ga12_p}
        add(f"d26m-s12e-ga-{tag_ga}-pending-refuse", ["SL-ORIG-005"], "statement", {"chain": ch_ga12, "journal": {"journal_id": _h32(f"d26m-s12e-jga12-{tag_ga}")}, "origin_bundle": ob_ga12, "statement": st_ga12, "trusted_origin_issuer_pins": of_ga12["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_INACTIVE", f"D26-FORK-5: Guardian incoming assent ({tag_ga}) MUST stay pending -> GUARDIAN_INACTIVE (kills L6537/L6538 & L6485).", normalize_chain=False)
        if anc_is_eq_exp:
            # Exact boundary ADMIT: issued_at == bt_ga_anc + lag_slack -> kills L6537 boundary (<= -> <) with 100% monotonic MTP(11)!
            ch_ga_ok = copy.deepcopy(ch_ga12)
            ga_ok_p = {**copy.deepcopy(ga_orig), "expires_at": bt_ga_anc + lag_ga12 + 1000, "issued_at": bt_ga_anc + lag_ga12}
            ga_ok_e = sl.sign_envelope(ga_ok_p, [of_ga12["_keys"]["g1_gr"]["sk"]])
            ob_ga_ok = copy.deepcopy(of_ga12["origin_bundle"])
            ob_ga_ok["guardian_assents"][0] = ga_ok_e
            ch_ga_ok["txs"][ga_txid]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x01, sl.content_addr(ga_ok_e)).hex()
            add("d26m-s12e-ga-anc-issued-eq-slack-admit", ["SL-ORIG-005"], "multi_step_journal", {"journal": {"journal_id": _h32("d26m-s12e-jga12-ok")}, "steps": [{"chain": ch_ga_ok, "expect_slot_states": {"1": "active"}, "kind": "origin_status", "label": "ga-eq-slack-active", "origin_bundle": ob_ga_ok, "want_verdict": "ADMIT_WARD"}], "trusted_origin_issuer_pins": of_ga12["trusted_origin_issuer_pins"]}, "ADMIT", None, "D26-FORK-5: Guardian incoming assent with exact issued_at == anc_bt + lag_slack MUST activate slot 1 (kills L6537 <= -> <).", normalize_chain=False)

    # =========================================================================
    # 12e-7: Statements (L18541, L18628, L18682) + Fed & Mig preauth closure guards (L23789, L23799, L23819, L23165, L23184)
    # =========================================================================
    # 1) Ward statement carrying device_proof + matching trust_root_pin -> DEVICE_UNAUTHORIZED (kills L18541 or->and!)
    dev_st12 = _kp("d26m-s12e-wdev")
    dev_sp12 = {"kind": "key", "pk": _kp("d26m-s12e-wdseal")["comp"]}
    _, dp_st12 = rm.make_salted_device_set(w_nm_st, [{"alg": "bip340", "ceiling": 1, "key": dev_st12["xonly"], "label": "d1", "presence": False, "seal": {"script_policy": dev_sp12, "txid": _h32("d26m-s12e-wdstx"), "vout": 0}}])
    add("d26m-s12e-stmt-ward-with-device-proof-refuse", ["SL-IDEN-005"], "statement", {"chain": copy.deepcopy(of_st12["chain"]), "device_proof": dp_st12[0], "journal": {"journal_id": _h32("d26m-s12e-jwdp")}, "origin_bundle": copy.deepcopy(of_st12["origin_bundle"]), "statement": st_w_env, "trust_root_pin": {"name": w_nm_st, "owner_policy": w_opol_st, "registration": w_reg_st}, "trusted_origin_issuer_pins": of_st12["trusted_origin_issuer_pins"]}, "REFUSE", "DEVICE_UNAUTHORIZED", "D26-FIX-04: Ward statement (guardian_approvals) combined with device_proof MUST refuse DEVICE_UNAUTHORIZED (kills L18541).", normalize_chain=False)
    # 2) Ed25519 expected_policy on 0x0b(role="grant")-broken name: root-rotate signed by rotated BIP-340 key -> WIRE_SIGNATURE (kills L18628); transport-binding signed by ed25519 key -> ADMIT (kills L18682)!
    ed_seed_st = sl.deterministic_ed25519_seed("d26m-s12e-edst")
    pol_ed_st = {"alg": "ed25519", "m": 1, "pks": [sl.ed25519_pubkey(ed_seed_st)]}
    ch_sbu = copy.deepcopy(fx_sb12["chain"])
    brk_sbu = {"genesis": GENESIS_MAIN, "h_c": ch_sbu["tip_height"], "issuer": {"name": "id/alice", "registration": fx_sb12["_alice_reg"]}, "name_input": {"txid": nh_sb0["updates"][-1]["txid"], "vout": 0}, "role": "grant", "type": "seallink-credential-break/1"}
    ch_sbu["names"]["id/alice"] = sv.make_name_history("id/alice", fx_sb12["_alice_reg"], fx_sb12["_alice_owner_pol"], {"link": {"grant": k_sb_old["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True, extra_updates=[{"confirmed_height": ch_sbu["tip_height"], "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_sbu).hex(), 0x00, h_c=ch_sbu["tip_height"]).hex(), "txid": _h32("d26m-s12e-sbu-brk"), "value": {"link": {"grant": k_sb_new["xonly"]}}}])
    rm.normalize_chain_fixture(ch_sbu)
    stmt_rr_ed_bad = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": {"name": "id/alice", "owner_policy": fx_sb12["_alice_owner_pol"], "registration": fx_sb12["_alice_reg"]}, "network": "main", "not_after": ch_sbu["now"] + 3600, "not_before": ch_sbu["now"] - 60, "seq": 1, "statement_kind": "root-rotate", "subject": {"host_id": "id/mail-host-a", "new_role_policy": {"m": 1, "pks": [k_sb_new["xonly"]]}}, "type": "seallink-statement/1"}, [k_sb_new["sk"]])
    add("d26m-s12e-stmt-rr-ed25519-0b-fallback-refuse", ["SL-IDEN-005"], "statement", {"chain": copy.deepcopy(ch_sbu), "expected_policy": pol_ed_st, "journal": {"journal_id": _h32("d26m-s12e-jsbu1")}, "local_host_id": "id/mail-host-a", "statement": stmt_rr_ed_bad}, "REFUSE", "WIRE_SIGNATURE", "D26-FIX-16: root-rotate against ed25519 expected_policy MUST NOT fall back to rotated BIP-340 link.grant on 0x0b break (kills L18628).", normalize_chain=False)
    stmt_tb_ed_ok_p = {"genesis": GENESIS_MAIN, "issuer": {"name": "id/alice", "owner_policy": fx_sb12["_alice_owner_pol"], "registration": fx_sb12["_alice_reg"]}, "network": "main", "not_after": ch_sbu["now"] + 3600, "not_before": ch_sbu["now"] - 60, "seq": 1, "statement_kind": "transport-binding", "subject": {"endpoint": "https://ed.example.org", "key_alg": "sha256-spki", "key_hex": _h32("d26m-s12e-ed-spki"), "transport": "https-tls-spki"}, "type": "seallink-statement/1"}
    stmt_tb_ed_ok = sl.sign_envelope(stmt_tb_ed_ok_p, [ed_seed_st], alg="ed25519")
    add("d26m-s12e-stmt-tb-ed25519-unscoped-0b-admit", ["SL-IDEN-005"], "statement", {"chain": copy.deepcopy(ch_sbu), "expected_policy": pol_ed_st, "journal": {"journal_id": _h32("d26m-s12e-jsbu2")}, "statement": stmt_tb_ed_ok}, "ADMIT", None, "D26-FIX-16: transport-binding against ed25519 expected_policy skips BIP-340 link.grant 0x0b check -> ADMIT (kills L18682).", normalize_chain=False)
    # 3) _fed_caller_preauth_ok negative closure-suppression checks (L23789, L23799, L23819!)
    fx_fp12 = mc6._mk_fed_fx("d26m-s12e-fpre")
    l2_dev_f = _kp("d26m-s12e-fpdev")
    l2_sp_f = {"kind": "key", "pk": _kp("d26m-s12e-fpdseal")["comp"]}
    l2_stx_f = _h32("d26m-s12e-fpdseal-tx")
    fx_fp12["chain"]["txs"][l2_stx_f] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(l2_sp_f)}}}
    dh_f, dp_f = rm.make_salted_device_set("id/alice", [{"alg": "bip340", "ceiling": 2, "key": l2_dev_f["xonly"], "label": "dev-l2", "presence": True, "seal": {"script_policy": l2_sp_f, "txid": l2_stx_f, "vout": 0}}])
    am_f = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"devices": {"seq": 1, "sha256": sl.content_addr(dh_f)}}, "type": "seallink-manifest/1"}
    am_fh = sl.content_addr(am_f)
    fx_fp12["chain"]["names"]["id/alice"] = sv.make_name_history("id/alice", fx_fp12["_alice_reg"], fx_fp12["_alice_pol"], {"link": {"grant": fx_fp12["_alice_gr"]["xonly"]}, "m": {"h": am_fh, "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    le_f = fx_fp12["policy"]["local_executor_name"]
    pii_f = {"email": _h32("d26m-s12e-fpem")}
    fsha_f = sl.pii_disclosure_digest("id/alice", "id/peer-b", le_f, pii_f)
    now_fp = int(fx_fp12["chain"]["now"])
    cmd_l2_f = sl.sign_envelope({"arguments": {"fields_sha256": fsha_f, "grant_id": sl.object_id(fx_fp12["_gp"]), "recipient_name": "id/peer-b", "route_mode": "direct"}, "command": "approve-pii-disclosure", "exp": now_fp + 300, "genesis": GENESIS_MAIN, "iat": now_fp - 10, "level": 2, "network": "main", "nonce": _h32("d26m-s12e-fpn2"), "owner": "id/alice", "target_executor": le_f, "type": "seallink-owner-command/1"}, [l2_dev_f["sk"]])
    cmd_l1_f = sl.sign_envelope({"arguments": {"brief_sha256": _h32("d26m-s12e-fpbr"), "run_id": "run-1"}, "command": "agent-dispatch", "exp": now_fp + 300, "genesis": GENESIS_MAIN, "iat": now_fp - 10, "level": 2, "network": "main", "nonce": _h32("d26m-s12e-fpn1"), "owner": "id/alice", "target_executor": le_f, "type": "seallink-owner-command/1"}, [l2_dev_f["sk"]])
    sp_fp = fx_fp12["_gp"]["revocation"]["seal"]
    sp_fp_tx = _h32("d26m-s12e-fpsp")
    fx_fp12["chain"]["txs"][sp_fp["txid"]]["outputs"][str(sp_fp["vout"])]["spent_by_txid"] = sp_fp_tx
    fx_fp12["chain"]["txs"][sp_fp_tx] = {"confirmed_height": 749999, "inputs": [rm.make_policy_input(sp_fp["txid"], sp_fp["vout"], sp_fp["script_policy"])], "outputs": {}}
    rm.normalize_chain_fixture(fx_fp12["chain"])
    pol_fp = {**copy.deepcopy(fx_fp12["policy"]), "disclosure_fields": pii_f}
    base_pctx_fp = {"approval_command": cmd_l2_f, "device_proof": dp_f[0], "disclosure_fields": pii_f, "fields_sha256": fsha_f, "issuance_txid": fx_fp12["peer_ctx"]["issuance_txid"], "manifests": {am_fh: am_f}, "peer_id": "id/peer-b", "phase": "pii_disclosure", "route_hops": [{"actor": "id/peer-b", "role": "counterparty"}]}
    for tag_fp, patch_fp in [
        ("bad-fsha", lambda pc: pc.__setitem__("fields_sha256", _h32("d26m-s12e-wrong-fsha"))),
        ("no-man", lambda pc: pc.pop("manifests", None)),
        ("cmd-level1", lambda pc: pc.__setitem__("approval_command", cmd_l1_f)),
    ]:
        pctx_fx = copy.deepcopy(base_pctx_fp)
        patch_fp(pctx_fx)
        add(
            f"d26m-s12e-fed-preauth-{tag_fp}-no-poison", ["SL-SERV-004", "SL-GRNT-008"], "multi_step_journal",
            {
                "journal": {"journal_id": _h32(f"d26m-s12e-jfp-{tag_fp}")},
                "steps": [{"chain": copy.deepcopy(fx_fp12["chain"]), "expect_closures_delta": 0, "grant": fx_fp12["grant"], "kind": "federation", "label": f"preauth-deny-{tag_fp}", "peer_ctx": pctx_fx, "policy": copy.deepcopy(pol_fp), "want_refusal": "SEAL_SPENT", "want_verdict": "REFUSE"}],
            },
            "ADMIT", None, f"D26-FIX-15: Phase-2 spent-seal refusal failing _fed_caller_preauth_ok ({tag_fp}) MUST NOT persist closure (closures_delta==0).", module="federated-screening", normalize_chain=False,
        )
    # 4) _dest_accept_preauth_ok_mig negative closure-suppression checks (L23165, L23184!)
    for tag_mp, patch_mp in [("bad-dest-kind", "kind"), ("missing-dest-man", "man")]:
        mx_p12 = mc6._mk_mig_fx(f"d26m-s12e-mpre-{tag_mp}", now_base=1795220010)
        al_val_mp = {"link": {"grant": mx_p12["_alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(mx_p12["_al_man"]), "s": 1}}
        nh_mp0 = sv.make_name_history("id/alice", mx_p12["_alice_reg"], mx_p12["_alice_pol"], al_val_mp, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        brk_mp = {"compromised_policy": {"m": 1, "pks": [mx_p12["_alice_gr"]["xonly"]]}, "genesis": GENESIS_MAIN, "h_c": 749000, "issuer": {"name": "id/alice", "registration": mx_p12["_alice_reg"]}, "name_input": {"txid": nh_mp0["updates"][-1]["txid"], "vout": 0}, "role": "grant", "type": "seallink-credential-break/1"}
        mx_p12["chain"]["names"]["id/alice"] = sv.make_name_history("id/alice", mx_p12["_alice_reg"], mx_p12["_alice_pol"], al_val_mp, first_height=748000, update_height=749000, firstupdate_self_funded=True, extra_updates=[{"confirmed_height": 749950, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_mp).hex(), 0x00, h_c=749000).hex(), "txid": _h32(f"d26m-s12e-mbrk-{tag_mp}"), "value": al_val_mp}])
        rm.normalize_chain_fixture(mx_p12["chain"])
        da_mp = copy.deepcopy(mx_p12["dest_accept_stmt"])
        mans_mp = copy.deepcopy(mx_p12["manifests"])
        if patch_mp == "kind":
            da_mp = sl.sign_envelope({**da_mp["payload"], "statement_kind": "transport-binding", "subject": {"endpoint": "https://dst.example.org", "key_alg": "sha256-spki", "key_hex": _h32("d26m-s12e-dst-spki"), "transport": "https-tls-spki"}}, [mx_p12["_dst_rk"]["sk"]])
        else:
            mans_mp.pop(sl.content_addr(mx_p12["_dst_man"]), None)
        add(
            f"d26m-s12e-mig-preauth-{tag_mp}-no-poison", ["SL-SERV-005"], "multi_step_journal",
            {
                "journal": {"journal_id": _h32(f"d26m-s12e-jmp-{tag_mp}")},
                "steps": [{"chain": mx_p12["chain"], "dest_accept_stmt": da_mp, "expect_closures_delta": 0, "export_bundle": mx_p12["export_bundle"], "holder_assent": mx_p12["holder_assent"], "kind": "migration", "label": f"mig-preauth-{tag_mp}", "local_executor_pin": mx_p12["local_executor_pin"], "manifests": mans_mp, "migration": mx_p12["migration"], "mode": "activate", "want_refusal": "CRED_ISSUER_CLOSED", "want_verdict": "REFUSE"}],
            },
            "ADMIT", None, f"D26-FIX-15: Migration activate refusal failing _dest_accept_preauth_ok_mig ({tag_mp}) MUST NOT persist closure (closures_delta==0).", module="service-migration", normalize_chain=False,
        )

    # =========================================================================
    # 12e-8: Origin Automaton Path-2 unknown_pre_trigger_p2wsh (L9557-9559, L8084-8109), est_h_fin (L9585-9586), L8390, F-15 auto (L9649), b2_cnt_h13 (L8618/8620), L9282, L9536, trace_slot (L10049/10125)
    # =========================================================================
    def _mk_p2_unk_fx(tag_u: str, *, use_cap: bool = True, cap_h: int = 750044, use_maj: bool = False, reuse_key: bool = True, add_0x10: bool = False, add_0x10_at: int = 750045, tip_h: int = 750060, rotate_guard_at: int | None = None) -> dict[str, Any]:
        of_u = rm._base_origin_fixture()
        rm.ensure_guardian_assent_anchors(of_u["origin_bundle"], of_u["chain"])
        ch_u = copy.deepcopy(of_u["chain"])
        orig_u = copy.deepcopy(of_u["origin_bundle"]["origin"]["payload"])
        ch_u["tip_height"] = tip_h
        ch_u["best_header_height"] = tip_h
        ch_u["blocks"] = {bh: hh for bh, hh in ch_u["blocks"].items() if hh < tip_h}
        th_u = _h32(f"d26m-s12e-p2th-{tag_u}")
        ch_u["tip_hash"] = th_u
        ch_u["blocks"][th_u] = tip_h
        ch_u["observation_bracket"] = {"consistent": True, "end": {"hash": th_u, "height": tip_h}, "start": {"hash": th_u, "height": tip_h}}
        ch_u["comparison_peers"] = [{"hash_at_tip": th_u, "healthy": True, "height": tip_h, "id": "peer-1"}]
        rm.normalize_chain_fixture(ch_u)
        mtp_u = int(ch_u["tip_median_time_past"])
        ch_u["block_times"] = {str(hh): mtp_u - (tip_h - hh) for hh in range(749850, tip_h + 1)}
        maj_salt_u = _h32(f"d26m-s12e-p2ms-{tag_u}")
        maj_u_val = int(ch_u["block_times"]["750044"]) if use_maj else (mtp_u + 100000)
        orig_u["claims"]["majority_commitment"] = sl.clause_commit(maj_salt_u, {"majority_unix": maj_u_val})
        orig_eu = sl.sign_envelope(orig_u, [of_u["_keys"]["reg_cred"]["sk"]])
        oid_u = sl.object_id(orig_u)
        of_u["origin_bundle"]["origin"] = orig_eu
        of_u["origin_bundle"]["majority_salt_hex"] = maj_salt_u
        of_u["origin_bundle"]["opened_majority_unix"] = maj_u_val
        of_u["origin_bundle"]["name_binding"]["origin_id"] = oid_u
        of_u["origin_bundle"]["guardian_records"] = []
        of_u["origin_bundle"]["guardian_assents"] = []
        of_u["origin_bundle"].pop("guardian_assent_anchors", None)
        ch_u["txs"][of_u["origin_bundle"]["origin_anchor_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(orig_eu)).hex()
        ch_u["txs"][of_u["origin_bundle"]["name_binding_txid"]]["opreturn_hex"] = rm.encode_0c(of_u["origin_bundle"]["name_binding"]).hex()
        of_u["chain"] = ch_u
        rm.sync_ward_origin_link(of_u, oid_u)
        for _uu in ch_u["names"]["id/child-leo"]["updates"]:
            if _uu["txid"] in ch_u["txs"] and "0" in ch_u["txs"][_uu["txid"]].get("outputs", {}):
                ch_u["txs"][_uu["txid"]]["outputs"]["0"]["script_pubkey_hex"] = _uu["output_script_hex"]
        # Insert pre-trigger non-P2PKH/P2WPKH unknown script on id/child-leo so unknown_pre_trigger_p2wsh == True!
        u1_u = ch_u["names"]["id/child-leo"]["updates"][-1]
        u_unk_tx = _h32(f"d26m-s12e-p2unk-{tag_u}")
        u_unk_spk = "0015" + sl.hash160(bytes.fromhex(_kp(f"d26m-s12e-p2uk-{tag_u}")["comp"])).hex()
        u_unk = {"confirmed_height": 749860, "op": "NAME_UPDATE", "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(u_unk_spk), name=b"id/child-leo", value=sl.jcs_encode({"link": {"origin": oid_u}})).hex(), "owner_policy": {"kind": "unsupported_script"}, "prev_input": {"sighash_bytes": [1], "txid": u1_u["txid"], "vout": 0, "witness_policy": u1_u["owner_policy"]}, "txid": u_unk_tx, "vout": 0}
        u_bk = _name_upd("id/child-leo", u1_u["owner_policy"], {"link": {"origin": oid_u}}, txid=_h32(f"d26m-s12e-p2bk-{tag_u}"), height=749870, prev_txid=u_unk_tx, prev_pol={"kind": "unsupported_script"})
        ch_u["names"]["id/child-leo"]["updates"].extend([u_unk, u_bk])
        # Recovery binding #1: 0x0c at 749900 -> promotes at 750044 (active_seq=2)!
        pol_ad_u = copy.deepcopy(u1_u["owner_policy"]) if reuse_key else {"kind": "key", "pk": _kp(f"d26m-s12e-p2ad-{tag_u}")["comp"]}
        rec_reg_u = {"txid": _h32(f"d26m-s12e-p2rr-{tag_u}"), "vout": 0}
        rec_pol_u = orig_u["name_recovery"]["recovery_seal"]["script_policy"]
        rec_obj_u = {"binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": f"id/leo-p2-{tag_u}", "network": "main", "next_recovery_policy": rec_pol_u, "next_recovery_vout": 1, "origin_id": oid_u, "owner_policy": pol_ad_u, "registration": rec_reg_u, "seq": 2, "supersedes_binding_id": sl.object_id(of_u["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1"}
        rec_tx_u = _h32(f"d26m-s12e-p2rt-{tag_u}")
        rseal_u = orig_u["name_recovery"]["recovery_seal"]["txid"]
        ch_u["txs"][rseal_u]["outputs"]["0"]["spent_by_txid"] = rec_tx_u
        ch_u["txs"][rec_tx_u] = {"confirmed_height": 749900, "inputs": [rm.make_policy_input(rseal_u, 0, rec_pol_u)], "opreturn_hex": rm.encode_0c(rec_obj_u).hex(), "outputs": {"0": {"script_pubkey_hex": rm.encode_0c(rec_obj_u).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(rec_pol_u), "value_sat": 1000}}}
        extra_rec_upds: list[dict[str, Any]] = []
        rec_bindings = [rec_obj_u]
        if add_0x10:
            # Open 2nd 0x0c recovery at 750044 (matures 750188 > tip) and post 0x10 cancel on id/leo-p2 at add_0x10_at!
            rec2_reg = {"txid": _h32(f"d26m-s12e-p2r2r-{tag_u}"), "vout": 0}
            pol_ad2_u = {"kind": "key", "pk": _kp(f"d26m-s12e-p2ad2-{tag_u}")["comp"]}
            rec2_obj = {"binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": f"id/leo-p2b-{tag_u}", "network": "main", "next_recovery_policy": rec_pol_u, "next_recovery_vout": 1, "origin_id": oid_u, "owner_policy": pol_ad2_u, "registration": rec2_reg, "seq": 3, "supersedes_binding_id": sl.object_id(rec_obj_u), "type": "seallink-name-binding/1"}
            rec2_tx = _h32(f"d26m-s12e-p2r2t-{tag_u}")
            ch_u["txs"][rec_tx_u]["outputs"]["1"]["spent_by_txid"] = rec2_tx
            ch_u["txs"][rec2_tx] = {"confirmed_height": 750044, "inputs": [rm.make_policy_input(rec_tx_u, 1, rec_pol_u)], "opreturn_hex": rm.encode_0c(rec2_obj).hex(), "outputs": {"0": {"script_pubkey_hex": rm.encode_0c(rec2_obj).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(rec_pol_u), "value_sat": 1000}}}
            ch_u["names"][f"id/leo-p2b-{tag_u}"] = sv.make_name_history(f"id/leo-p2b-{tag_u}", rec2_reg, pol_ad2_u, {"link": {"origin": oid_u}}, first_height=749850, update_height=750044, firstupdate_self_funded=True)
            rec_bindings.append(rec2_obj)
            extra_rec_upds.append({"confirmed_height": add_0x10_at, "opreturn_hex": sl.encode_opreturn(0x10, sl.object_id(rec2_obj)).hex(), "txid": _h32(f"d26m-s12e-p2c10-{tag_u}"), "value": {"link": {"origin": oid_u}}})
        if rotate_guard_at is not None:
            extra_rec_upds.append({"confirmed_height": rotate_guard_at, "owner_policy": copy.deepcopy(u1_u["owner_policy"]), "txid": _h32(f"d26m-s12e-p2rg-{tag_u}"), "value": {"link": {"origin": oid_u}}})
        ch_u["names"][f"id/leo-p2-{tag_u}"] = sv.make_name_history(f"id/leo-p2-{tag_u}", rec_reg_u, pol_ad_u, {"link": {"origin": oid_u}}, first_height=749850, update_height=750044, firstupdate_self_funded=True, extra_updates=extra_rec_upds)
        ob_u = {**copy.deepcopy(of_u["origin_bundle"]), "recovery_bindings": rec_bindings}
        if use_cap:
            ss_u = orig_u["status_seal"]
            pol_ns_u = {"kind": "key", "pk": _kp(f"d26m-s12e-p2ns-{tag_u}")["comp"]}
            cap_u = sl.sign_envelope({"basis_sha256": _h32(f"d26m-s12e-p2cb-{tag_u}"), "genesis": GENESIS_MAIN, "issued_at": int(ch_u["now"]) - 100, "issuer": copy.deepcopy(orig_u["issuer"]), "network": "main", "next_status_policy": pol_ns_u, "next_status_vout": 1, "origin_id": oid_u, "status_prev_outpoint": {"txid": ss_u["txid"], "vout": ss_u["vout"]}, "subject_new_owner_policy": {"kind": "key", "pk": _kp(f"d26m-s12e-p2sn-{tag_u}")["comp"]}, "type": "seallink-capacity/1"}, [of_u["_keys"]["reg_cred"]["sk"]])
            cap_tx_u = _h32(f"d26m-s12e-p2cap-{tag_u}")
            ch_u["txs"][ss_u["txid"]]["outputs"][str(ss_u["vout"])]["spent_by_txid"] = cap_tx_u
            ch_u["txs"][cap_tx_u] = {"confirmed_height": cap_h, "inputs": [rm.make_policy_input(ss_u["txid"], ss_u["vout"], ss_u["script_policy"])], "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_u)).hex(), "outputs": {"1": {"script_pubkey_hex": _spk_hex(pol_ns_u), "value_sat": 1000}}}
            ob_u["capacity_record"] = cap_u
        rm.normalize_chain_fixture(ch_u)
        # Re-sync exact block_times (1s/block) & tip_median_time_past after normalize!
        ch_u["block_times"] = {str(hh): mtp_u - (tip_h - hh) for hh in range(749850, tip_h + 1)}
        ch_u["tip_median_time_past"] = mtp_u
        for _tx_u in ch_u["txs"].values():
            _hu = _tx_u.get("confirmed_height")
            if isinstance(_hu, int) and str(_hu) in ch_u["block_times"]:
                _tx_u["block_time"] = ch_u["block_times"][str(_hu)]
        for _nh_u in ch_u["names"].values():
            for _uu2 in _nh_u.get("updates", []):
                _hu2 = _uu2.get("confirmed_height")
                if isinstance(_hu2, int) and str(_hu2) in ch_u["block_times"]:
                    _uu2["block_time"] = ch_u["block_times"][str(_hu2)]
        return {"chain": ch_u, "origin_bundle": ob_u, "trusted_origin_issuer_pins": of_u["trusted_origin_issuer_pins"]}

    # 1) is_path2_elig_fin (L9557 x2, L9558, L9559 x2 — 5 touched kills!)
    add("d26m-s12e-p2fin-unk-cap-eq-reuse-pend", ["SL-ORIG-011"], "origin_status", _mk_p2_unk_fx("fin-capeq", use_cap=True, cap_h=750044, use_maj=False, reuse_key=True), "REFUSE", "GUARDIAN_TRANSFER_PENDING", "D26-FORK-1: Path-2 eligible (seq==2, h_promo==cap_h) with unknown_pre_trigger_p2wsh and reused key skips INCOMPLETE -> GUARDIAN_TRANSFER_PENDING (kills L9557/9558/9559).", normalize_chain=False)
    add("d26m-s12e-p2fin-unk-maj-eq-reuse-pend", ["SL-ORIG-011"], "origin_status", _mk_p2_unk_fx("fin-majeq", use_cap=False, use_maj=True, reuse_key=True), "REFUSE", "GUARDIAN_TRANSFER_PENDING", "D26-FORK-1: Path-2 eligible via majority (promo_bt==opened_majority) with unknown_pre_trigger_p2wsh skips INCOMPLETE -> GUARDIAN_TRANSFER_PENDING (kills L9559 >= -> >).", normalize_chain=False)
    add("d26m-s12e-p2fin-unk-cap-after-promo-incomp", ["SL-ORIG-011"], "origin_status", _mk_p2_unk_fx("fin-capgt", use_cap=True, cap_h=750050, use_maj=False, reuse_key=True), "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "D26-FORK-1: seq==2 with h_promo < cap_h and unknown_pre_trigger_p2wsh is NOT Path-2 eligible -> ORIGIN_STATUS_INCOMPLETE (kills L9557 and->or).", normalize_chain=False)
    # 2) _check_0x10_at_h is_path2_elig_10 (L8084 x2, L8085, L8086 x2, L8109 — 6 touched kills!)
    add("d26m-s12e-p2c10-unk-cap-eq-pend", ["SL-ORIG-011"], "origin_status", _mk_p2_unk_fx("c10-capeq", use_cap=True, cap_h=750044, use_maj=False, reuse_key=True, add_0x10=True, add_0x10_at=750045), "REFUSE", "RECOVERY_FORBIDDEN", "D26-FORK-1: 0x10 cancel during Path-2 eligible (h_promo==cap_h) with unknown_pre_trigger_p2wsh locks out without INCOMPLETE -> RECOVERY_FORBIDDEN (kills L8084/8085/8086).", normalize_chain=False)
    add("d26m-s12e-p2c10-unk-maj-eq-pend", ["SL-ORIG-011"], "origin_status", _mk_p2_unk_fx("c10-majeq", use_cap=False, use_maj=True, reuse_key=True, add_0x10=True, add_0x10_at=750045), "REFUSE", "RECOVERY_FORBIDDEN", "D26-FORK-1: 0x10 cancel during Path-2 eligible via majority (promo_bt==opened_majority) locks out without INCOMPLETE -> RECOVERY_FORBIDDEN (kills L8086 >= -> >).", normalize_chain=False)
    add("d26m-s12e-p2c10-unk-cap-after-incomp", ["SL-ORIG-011"], "origin_status", _mk_p2_unk_fx("c10-capgt", use_cap=True, cap_h=750045, use_maj=False, reuse_key=True, add_0x10=True, add_0x10_at=750045), "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "D26-FORK-1: 0x10 cancel with seq==2 and h_promo < cap_h under unknown_pre_trigger_p2wsh MUST fail INCOMPLETE (kills L8084 and->or & L8109).", normalize_chain=False)
    # 3) _promote_pending_rec L8390 unmasked: Path-2 promotes at 750044 (valid adult key!), tip=750045 (depth 2 < 3), rotates back to guardian key at 750045 -> CHAIN_DEPTH_INSUFFICIENT (kills L8390!)
    add("d26m-s12e-promo-shallow-d2-rot-guard-refuse", ["SL-ORIG-011", "SL-LDGR-015"], "origin_status", {**_mk_p2_unk_fx("l8390", use_cap=True, cap_h=750044, use_maj=False, reuse_key=False, tip_h=750045, rotate_guard_at=750045), "operator_min_depth": 3}, "REFUSE", "CHAIN_DEPTH_INSUFFICIENT", "D26-FIX-10: Path-2 promotion at shallow depth (2 < 3) followed by guardian rotation at tip MUST refuse CHAIN_DEPTH_INSUFFICIENT at promotion (kills L8390).", normalize_chain=False)
    # (5) F-15 provably-dead mismatch check removed in R5!
    # 6) b2_cnt_h13 exact boundary (max_history_steps=5: 4 updates <= h_13 + Step-3@749745 -> promotes id/alice-v2 kills L8620 > -> >=; 5 updates with 5th at == h_13 -> inert id/alice-v1 kills L8618 <= -> <!)
    for tag_bc, n_extra_bc, at_h13_bc, want_nm_bc in [("4-at-cap-minus1-admit", 2, False, "id/alice-v2"), ("5-with-5th-eq-h13-inert", 3, True, "id/alice-v1")]:
        rb_bc = bd11._build_autonomous_origin_rebind_fixture(f"d26m-s12e-b2c-{tag_bc}", h_offer=749500, h_13=749600, h_act=749745, tip_h=749800)
        b2_u_orig = rb_bc["chain"]["names"]["id/alice-v2"]["updates"]
        # b2_u_orig has [FIRSTUPDATE@749400, T_offer@749500, Step3@749745]. Insert n_extra_bc clean renewals between 749500 and 749600!
        b2_new_u = [b2_u_orig[0], b2_u_orig[1]]
        prev_u_bc = b2_u_orig[1]
        for j_bc in range(n_extra_bc):
            h_j_bc = 749600 if (at_h13_bc and j_bc == n_extra_bc - 1) else (749510 + j_bc * 10)
            u_j_bc = _name_upd("id/alice-v2", prev_u_bc["owner_policy"], {}, txid=_h32(f"d26m-s12e-b2c-{tag_bc}-{j_bc}"), height=h_j_bc, prev_txid=prev_u_bc["txid"], prev_pol=prev_u_bc["owner_policy"])
            b2_new_u.append(u_j_bc)
            prev_u_bc = u_j_bc
        # Re-link Step-3 update prev_input to prev_u_bc!
        u_s3_bc = copy.deepcopy(b2_u_orig[2])
        u_s3_bc["prev_input"] = {"sighash_bytes": [1], "txid": prev_u_bc["txid"], "vout": 0, "witness_policy": prev_u_bc["owner_policy"]}
        b2_new_u.append(u_s3_bc)
        rb_bc["chain"]["names"]["id/alice-v2"]["updates"] = b2_new_u
        rm.normalize_chain_fixture(rb_bc["chain"])
        add(f"d26m-s12e-rebind-b2-cnt-{tag_bc}", ["SL-ORIG-014"], "origin_status", {"chain": rb_bc["chain"], "expect_active_name": want_nm_bc, "max_history_steps": 5, "origin_bundle": rb_bc["origin_bundle"], "trusted_origin_issuer_pins": rb_bc["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, f"D26-FIX-09: b2_cnt_h13={2 + n_extra_bc} vs max_history_steps-1=4 -> active={want_nm_bc} (kills L8618/L8620).", normalize_chain=False)
    # 7) Phase 2b L9282 unmasked: voluntary Step-3 at h_act=749744, tip=749745 (depth 2 < 3), custody break on b2 at 749745 -> CHAIN_DEPTH_INSUFFICIENT (kills L9282!)
    rb_l92 = bd11._build_autonomous_origin_rebind_fixture("d26m-s12e-l9282", h_offer=749500, h_13=749600, h_act=749744, tip_h=749745)
    u_s3_l92 = rb_l92["chain"]["names"]["id/alice-v2"]["updates"][-1]
    u_brk_l92 = _name_upd("id/alice-v2", {"kind": "key", "pk": _kp("d26m-s12e-l92-brk")["comp"]}, {"link": {"origin": sl.object_id(rb_l92["origin_bundle"]["origin"]["payload"])}}, txid=_h32("d26m-s12e-l92-brku"), height=749745, prev_txid=u_s3_l92["txid"], prev_pol=u_s3_l92["owner_policy"])
    u_brk_l92["prev_input"]["sighash_bytes"] = [2]
    rb_l92["chain"]["names"]["id/alice-v2"]["updates"].append(u_brk_l92)
    rm.normalize_chain_fixture(rb_l92["chain"])
    add("d26m-s12e-rebind-p2b-shallow-d2-custody-brk-refuse", ["SL-ORIG-014", "SL-LDGR-015"], "origin_status", {"chain": rb_l92["chain"], "operator_min_depth": 3, "origin_bundle": rb_l92["origin_bundle"], "trusted_origin_issuer_pins": rb_l92["trusted_origin_issuer_pins"]}, "REFUSE", "CHAIN_DEPTH_INSUFFICIENT", "D26-FIX-10: Phase 2b same-height Step-3 at shallow depth (2 < 3) followed by custody break MUST refuse CHAIN_DEPTH_INSUFFICIENT in Phase 2b (kills L9282).", normalize_chain=False)
    # 8) Post-loop s3_h_fin L9536 x2: b2 promotes at 749744, pending_rec opens at 749745 (aborts aborted_rec_invalid at deadline 749889 == tip_h!) blocking Phase 1 Step-3@749888; post-loop checks shallow depth (2 < 3) -> CHAIN_DEPTH_INSUFFICIENT (kills L9536 x2!)
    rb_l95 = bd11._build_autonomous_origin_rebind_fixture("d26m-s12e-l9536", h_offer=749500, h_13=749600, h_act=749888, tip_h=749889)
    op_l95 = rb_l95["origin_bundle"]["origin"]["payload"]
    rseal_l95 = op_l95["name_recovery"]["recovery_seal"]
    rec_pol_l95 = rseal_l95["script_policy"]
    rec_reg_l95 = {"txid": _h32("d26m-s12e-l95-rr-abs"), "vout": 0}
    rec_obj_l95 = {"binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/alice-v3-l95", "network": "main", "next_recovery_policy": rec_pol_l95, "next_recovery_vout": 1, "origin_id": sl.object_id(op_l95), "owner_policy": {"kind": "key", "pk": _kp("d26m-s12e-l95-rpk")["comp"]}, "registration": rec_reg_l95, "seq": 3, "supersedes_binding_id": sl.object_id(rb_l95["origin_bundle"]["voluntary_rebind_bindings"][0]), "type": "seallink-name-binding/1"}
    rec_tx_l95 = _h32("d26m-s12e-l95-rt")
    rb_l95["chain"]["txs"][rseal_l95["txid"]]["outputs"][str(rseal_l95["vout"])]["spent_by_txid"] = rec_tx_l95
    rb_l95["chain"]["txs"][rec_tx_l95] = {"confirmed_height": 749745, "inputs": [rm.make_policy_input(rseal_l95["txid"], rseal_l95["vout"], rec_pol_l95)], "opreturn_hex": rm.encode_0c(rec_obj_l95).hex(), "outputs": {"0": {"script_pubkey_hex": rm.encode_0c(rec_obj_l95).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(rec_pol_l95), "value_sat": 1000}}}
    rb_l95["chain"].setdefault("absent_txids", []).append(rec_reg_l95["txid"])
    rb_l95["origin_bundle"]["recovery_bindings"].append(rec_obj_l95)
    rm.normalize_chain_fixture(rb_l95["chain"])
    add("d26m-s12e-rebind-postloop-s3-shallow-d2-refuse", ["SL-ORIG-014", "SL-LDGR-015"], "origin_status", {"chain": rb_l95["chain"], "operator_min_depth": 3, "origin_bundle": rb_l95["origin_bundle"], "trusted_origin_issuer_pins": rb_l95["trusted_origin_issuer_pins"]}, "REFUSE", "CHAIN_DEPTH_INSUFFICIENT", "D26-FIX-10: Voluntary binding with pending_rec blocking Phase 1/2b Step-3 checks shallow depth in post-loop -> CHAIN_DEPTH_INSUFFICIENT (kills L9536 x2).", normalize_chain=False)
    # 9) trace_slot: pending_delay challenge-to-vacant at exact h_stx_p == h_origin (L10049 < -> <=) & active clean vacant spend at exact h_stx_a == h_origin (L10125 < -> <=)!
    of_ts1 = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_ts1["origin_bundle"], of_ts1["chain"])
    ch_ts1 = copy.deepcopy(of_ts1["chain"])
    op_ts1 = of_ts1["origin_bundle"]["origin"]["payload"]
    h_orig_ts = int(ch_ts1["txs"][of_ts1["origin_bundle"]["origin_anchor_txid"]]["confirmed_height"])
    gp_ts1 = op_ts1["guardian_policy"]
    slot2_vu = gp_ts1["slots"][1]["vacant_utxo"]
    vac_spk_ts = ch_ts1["txs"][slot2_vu["txid"]]["outputs"][str(slot2_vu["vout"])]["script_pubkey_hex"]
    vac_pol_ts = {"kind": "multisig", "m": 2, "pks": sorted([gp_ts1["disposer_pk"], gp_ts1["arbiter_pk"]])}
    k_g2_ts = _kp("d26m-s12e-ts-g2")
    pol_g2_ts = {"kind": "key", "pk": k_g2_ts["comp"]}
    pend_pol_ts = {"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": gp_ts1["appointment_delay_blocks"], "keys": {"challenger": gp_ts1["challenger_pk"], "disposer": gp_ts1["disposer_pk"], "guardian": k_g2_ts["comp"]}}
    reg_g2_ts = {"txid": _h32("d26m-s12e-ts-g2reg"), "vout": 0}
    ch_ts1["names"]["id/d26m-s12e-g2"] = sv.make_name_history("id/d26m-s12e-g2", reg_g2_ts, pol_g2_ts, {"link": {"grant": k_g2_ts["xonly"]}}, first_height=748000, update_height=748500, firstupdate_self_funded=True)
    act_pol_g2 = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(k_g2_ts["comp"], gp_ts1["disposer_pk"])}
    gr2_ts_p = {"active_policy": act_pol_g2, "activation_mode": "appointed", "effective_delay_blocks": gp_ts1["appointment_delay_blocks"], "genesis": GENESIS_MAIN, "guardian": {"name": "id/d26m-s12e-g2", "owner_policy": pol_g2_ts, "registration": reg_g2_ts}, "issuer": copy.deepcopy(op_ts1["issuer"]), "network": "main", "origin_id": sl.object_id(op_ts1), "pending_policy": pend_pol_ts, "pending_vout": 0, "prev_outpoint": slot2_vu, "revision": 1, "slot": 2, "term": {"ceiling_height": 1750000, "mode": "calendar", "not_after_unix": 2000000000}, "type": "seallink-guardian/1"}
    gr2_ts_e = sl.sign_envelope(gr2_ts_p, [of_ts1["_keys"]["reg_cred"]["sk"]])
    tx_0d_ts = _h32("d26m-s12e-ts-0d")
    tx_chal_ts = _h32("d26m-s12e-ts-chal")
    ch_ts1["txs"][slot2_vu["txid"]]["outputs"][str(slot2_vu["vout"])]["spent_by_txid"] = tx_0d_ts
    ch_ts1["txs"][tx_0d_ts] = {"confirmed_height": h_orig_ts, "inputs": [rm.make_policy_input(slot2_vu["txid"], slot2_vu["vout"], vac_pol_ts)], "opreturn_hex": sl.encode_opreturn(0x0D, sl.content_addr(gr2_ts_e)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(pend_pol_ts), "spent_by_txid": tx_chal_ts, "value_sat": 1000}}}
    ch_ts1["txs"][tx_chal_ts] = {"confirmed_height": h_orig_ts, "inputs": [rm.make_policy_input(tx_0d_ts, 0, pend_pol_ts)], "outputs": {"0": {"script_pubkey_hex": vac_spk_ts, "value_sat": 1000}}}
    of_ts1["origin_bundle"]["guardian_records"].append(gr2_ts_e)
    rm.normalize_chain_fixture(ch_ts1)
    add(
        "d26m-s12e-trace-slot-pending-vac-eq-horigin-vacant", ["SL-ORIG-005"], "multi_step_journal",
        {"journal": {"journal_id": _h32("d26m-s12e-jts1")}, "steps": [{"chain": ch_ts1, "expect_slot_states": {"2": "vacant"}, "kind": "origin_status", "label": "pending-chal-at-horigin", "origin_bundle": of_ts1["origin_bundle"], "want_verdict": "ADMIT_WARD"}], "trusted_origin_issuer_pins": of_ts1["trusted_origin_issuer_pins"]},
        "ADMIT", None, "D26-FIX-10: pending_delay challenge-to-vacant spend at exact h_stx_p == h_origin MUST transition to vacant (kills L10049 < -> <=).", normalize_chain=False,
    )
    # Active slot 1 clean vacant spend at exact h_stx_a == h_origin (move 0x12 activation tx to h_orig_ts and spend its vout 0 to vac_spk_ts at exact h_orig_ts -> slot 1 == vacant, kills L10125 < -> <=!)
    of_ts2 = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_ts2["origin_bundle"], of_ts2["chain"])
    ch_ts2 = copy.deepcopy(of_ts2["chain"])
    h_orig_ts2 = int(ch_ts2["txs"][of_ts2["origin_bundle"]["origin_anchor_txid"]]["confirmed_height"])
    slot1_vu2 = of_ts2["origin_bundle"]["origin"]["payload"]["guardian_policy"]["slots"][0]["vacant_utxo"]
    act_tx_ts2 = ch_ts2["txs"][slot1_vu2["txid"]]["outputs"][str(slot1_vu2["vout"])]["spent_by_txid"]
    ch_ts2["txs"][act_tx_ts2]["confirmed_height"] = h_orig_ts2
    ch_ts2["txs"][act_tx_ts2].pop("block_hash", None); ch_ts2["txs"][act_tx_ts2].pop("block_time", None)
    vac_tx_ts2 = _h32("d26m-s12e-ts-actvac")
    ch_ts2["txs"][act_tx_ts2]["outputs"]["0"]["spent_by_txid"] = vac_tx_ts2
    ch_ts2["txs"][vac_tx_ts2] = {"confirmed_height": h_orig_ts2, "inputs": [rm.make_policy_input(act_tx_ts2, 0, of_ts2["origin_bundle"]["guardian_records"][0]["payload"]["active_policy"])], "outputs": {"0": {"script_pubkey_hex": vac_spk_ts, "value_sat": 1000}}}
    rm.normalize_chain_fixture(ch_ts2)
    add(
        "d26m-s12e-trace-slot-active-vac-eq-horigin-vacant", ["SL-ORIG-005"], "multi_step_journal",
        {"journal": {"journal_id": _h32("d26m-s12e-jts2")}, "steps": [{"chain": ch_ts2, "expect_slot_states": {"1": "vacant"}, "kind": "origin_status", "label": "active-vac-at-horigin", "origin_bundle": of_ts2["origin_bundle"], "want_verdict": "ADMIT_WARD"}], "trusted_origin_issuer_pins": of_ts2["trusted_origin_issuer_pins"]},
        "ADMIT", None, "D26-FIX-10: active guardian clean vacant spend at exact h_stx_a == h_origin MUST transition to vacant (kills L10125 < -> <=).", normalize_chain=False,
    )

    # =========================================================================
    # 12e-9: artifact_ticket (L16368, L16600, L16654 x2, L16665, L16703, L16749, L16800) + Pre-TEA L12036-12039 & L13382 + Fraud Mode 3 L14974/15050/15111
    # =========================================================================
    # 1) artifact_ticket: release eternal with log_id pin (L16368), absent dup seen_lid / dup anc_lid (L16654 x2), dup actor other lid (L16665), wrong issuer (L16703), stale EOL head ADMIT (L16749)!
    eco_tk_r = bd11._build_log_ecosystem("d26m-s12e-tkr", role="release", with_4_checkpoints=False)
    eco_tk_n1 = bd11._build_log_ecosystem("d26m-s12e-tkn1", role="notary", with_4_checkpoints=False)
    eco_tk_n2 = bd11._build_log_ecosystem("d26m-s12e-tkn2", role="notary", with_4_checkpoints=False)
    art_tk = {"digest": _h32("d26m-s12e-art"), "params": {"block_size": 4096, "hash_alg": "sha256", "salt_hex": "", "version": 1}, "scheme": "fsverity-sha256"}
    tid_tk = sl.artifact_target_id(art_tk)
    ch_tk = copy.deepcopy(eco_tk_r["chain_at_cp1"])
    for _ec in (eco_tk_n1, eco_tk_n2):
        ch_tk["txs"].update(copy.deepcopy(_ec["chain_at_cp1"]["txs"]))
        ch_tk["names"].update(copy.deepcopy(_ec["chain_at_cp1"]["names"]))
        ch_tk["blocks"].update(copy.deepcopy(_ec["chain_at_cp1"]["blocks"]))
    rm.normalize_chain_fixture(ch_tk)
    # Build valid eternal release (+ 0x09 anchor tx!) + log_tracked notarization for n1!
    rel_et_tk = sl.sign_envelope({"artifact_identity": art_tk, "genesis": GENESIS_MAIN, "issuer": eco_tk_r["iss_role_pin"], "lifecycle": "eternal", "network": "main", "product_id": "org/demo-app", "release_seq": 1, "released_at": 1795219000, "target_sha256": tid_tk, "type": "seallink-release/1", "version_str": "1.0.0"}, [eco_tk_r["iss_role"]["sk"]])
    rel_anc_tx = _h32("d26m-s12e-rel-anc")
    ch_tk["txs"][rel_anc_tx] = {"confirmed_height": 749200, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(rel_et_tk)).hex(), "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(rel_et_tk)).hex(), "value_sat": 0}}}
    rm.normalize_chain_fixture(ch_tk)
    na_n1_p = {"act_kind": "artifact-notarization", "attested_at": 1795219500, "details": {"artifact_identity": art_tk, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"}, "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": eco_tk_n1["log_id"], "network": "main", "notary": eco_tk_n1["iss_role_pin"], "target_sha256": tid_tk, "tip_hash": ch_tk["tip_hash"], "tip_height": ch_tk["tip_height"], "type": "seallink-notary/1"}
    na_n1 = sl.sign_envelope(na_n1_p, [eco_tk_n1["iss_role"]["sk"]])
    na_n1_leaf = sl.log_entry_digest(0x01, sl.content_addr(na_n1))
    br_n1, bps_n1 = sl.build_merkle_tree([na_n1_leaf])
    cp1_n1_p = {**copy.deepcopy(eco_tk_n1["cp1_env"]["payload"]), "batch_count": 1, "batch_root": br_n1, "cumulative_entries_count": 1}
    cp1_n1 = sl.sign_envelope(cp1_n1_p, [eco_tk_n1["iss_role"]["sk"]])
    ch_tk["txs"][eco_tk_n1["cp1_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_n1)).hex()
    dk_n1_item = f"act:{sl.object_id(na_n1_p)}|*"
    dk_tgt = f"target:{tid_tk}|*"
    n1_ent_tk = {"act_smt_proof": sl.smt_prove({}, dk_n1_item), "batch_proof": bps_n1[na_n1_leaf], "checkpoint": cp1_n1, "checkpoint_txid": eco_tk_n1["cp1_tx"], "notary_act": na_n1, "target_smt_proof": sl.smt_prove({}, dk_tgt)}
    # 1a) Release eternal while policy pins log_id -> ARTIFACT_POLICY_DENIED (kills L16368!)
    rel_pin_a = {"name": eco_tk_r["iss_name"], "registration": eco_tk_r["iss_reg"]}
    n1_pin_a = {"name": eco_tk_n1["iss_name"], "registration": eco_tk_n1["iss_reg"]}
    n2_pin_a = {"name": eco_tk_n2["iss_name"], "registration": eco_tk_n2["iss_reg"]}
    pol_tk_rpin = {"allow_reinstatement": False, "mode": "standard", "quorum_m": 1, "required_claims": ["seallink.org/build-repro"], "trusted_notaries": [{"log_id": eco_tk_n1["log_id"], "notary_pin": n1_pin_a}], "trusted_release_issuers": [{"allowed_product_prefixes": ["org/"], "issuer_pin": rel_pin_a, "log_id": eco_tk_r["log_id"]}]}
    tkt_tk_base = {"artifact_identity": art_tk, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [n1_ent_tk], "release": rel_et_tk, "release_anchor_txid": rel_anc_tx, "target_sha256": tid_tk, "type": "seallink-ticket/1"}
    add("d26m-s12e-ticket-rel-eternal-with-logpin-refuse", ["SL-ARTF-003"], "artifact_ticket", {"chain": copy.deepcopy(ch_tk), "policy": pol_tk_rpin, "ticket": copy.deepcopy(tkt_tk_base)}, "REFUSE", "ARTIFACT_POLICY_DENIED", "D26-FIX-19: Eternal release presented against log_id-pinned trusted_release_issuers policy MUST refuse ARTIFACT_POLICY_DENIED (kills L16368).", module="artifact-notarization", normalize_chain=False)
    # 1b) Absent notary proof colliding with seen_trusted_log_ids (L16654 #1) -> TICKET_PROOF_INVALID!
    pol_tk_etrel = {**copy.deepcopy(pol_tk_rpin), "trusted_release_issuers": [{"allowed_product_prefixes": ["org/"], "issuer_pin": rel_pin_a}]}
    ap_n1_dup = {"head_checkpoint": cp1_n1, "head_checkpoint_txid": eco_tk_n1["cp1_tx"], "log_id": eco_tk_n1["log_id"], "target_smt_proof": sl.smt_prove({}, dk_tgt)}
    add("d26m-s12e-ticket-abs-dup-seen-lid-refuse", ["SL-ARTF-003"], "artifact_ticket", {"chain": copy.deepcopy(ch_tk), "policy": copy.deepcopy(pol_tk_etrel), "ticket": {**copy.deepcopy(tkt_tk_base), "absent_notary_proofs": [ap_n1_dup]}}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-19: absent_notary_proofs duplicating a verified log_tracked notary log_id MUST refuse TICKET_PROOF_INVALID (kills L16654).", module="artifact-notarization", normalize_chain=False)
    # 1c) Absent notary proof with DIFFERENT log_id but SAME actor as verified log_tracked notary n1 (L16665!) -> TICKET_PROOF_INVALID!
    ap_n1_actor = {"head_checkpoint": cp1_n1, "head_checkpoint_txid": eco_tk_n1["cp1_tx"], "log_id": _h32("d26m-s12e-alt-lid"), "target_smt_proof": sl.smt_prove({}, dk_tgt)}
    add("d26m-s12e-ticket-abs-dup-actor-refuse", ["SL-ARTF-003"], "artifact_ticket", {"chain": copy.deepcopy(ch_tk), "policy": copy.deepcopy(pol_tk_etrel), "ticket": {**copy.deepcopy(tkt_tk_base), "absent_notary_proofs": [ap_n1_actor]}}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-19: absent_notary_proofs for same notary actor on distinct log_id MUST refuse TICKET_PROOF_INVALID (kills L16665).", module="artifact-notarization", normalize_chain=False)
    # 1d) Absent notary proof for n2 with WRONG issuer (signed by n3!) while ap_item.log_id == n2.log_id (L16703!) -> TICKET_PROOF_INVALID!
    eco_tk_n3 = bd11._build_log_ecosystem("d26m-s12e-tkn3", role="notary", with_4_checkpoints=False)
    ch_tk3 = copy.deepcopy(ch_tk)
    ch_tk3["txs"].update(copy.deepcopy(eco_tk_n3["chain_at_cp1"]["txs"]))
    ch_tk3["names"].update(copy.deepcopy(eco_tk_n3["chain_at_cp1"]["names"]))
    ch_tk3["blocks"].update(copy.deepcopy(eco_tk_n3["chain_at_cp1"]["blocks"]))
    rm.normalize_chain_fixture(ch_tk3)
    pol_tk_2n = {**copy.deepcopy(pol_tk_etrel), "mode": "hardened", "trusted_notaries": [{"log_id": eco_tk_n1["log_id"], "notary_pin": n1_pin_a}, {"log_id": eco_tk_n2["log_id"], "notary_pin": n2_pin_a}]}
    ap_wrong_iss = {"head_checkpoint": eco_tk_n3["cp1_env"], "head_checkpoint_txid": eco_tk_n3["cp1_tx"], "log_id": eco_tk_n2["log_id"], "target_smt_proof": sl.smt_prove({}, dk_tgt)}
    add("d26m-s12e-ticket-abs-wrong-issuer-refuse", ["SL-ARTF-003"], "artifact_ticket", {"chain": copy.deepcopy(ch_tk3), "policy": copy.deepcopy(pol_tk_2n), "ticket": {**copy.deepcopy(tkt_tk_base), "absent_notary_proofs": [ap_wrong_iss]}}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-19: absent_notary_proofs whose head_checkpoint issuer mismatches trusted notary MUST refuse TICKET_PROOF_INVALID (kills L16703).", module="artifact-notarization", normalize_chain=False)
    # 1e) Absent notary proof with stale EOL terminal head (no handover, tip - h > heartbeat_max_blocks=1) -> ADMIT (kills L16749 or->and!)
    ch_tk_eol = copy.deepcopy(ch_tk)
    cp1_n2_eol_p = {**copy.deepcopy(eco_tk_n2["cp1_env"]["payload"]), "terminal": True}
    cp1_n2_eol_p.pop("next_log_policy", None); cp1_n2_eol_p.pop("next_log_vout", None)
    cp1_n2_eol = sl.sign_envelope(cp1_n2_eol_p, [eco_tk_n2["iss_role"]["sk"]])
    ch_tk_eol["txs"][eco_tk_n2["cp1_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_n2_eol)).hex()
    ch_tk_eol["txs"][eco_tk_n2["cp1_tx"]]["outputs"].pop("1", None)
    pol_tk_hb = {**copy.deepcopy(pol_tk_2n), "trusted_notaries": [{"log_id": eco_tk_n1["log_id"], "notary_pin": n1_pin_a}, {"heartbeat_max_blocks": 1, "log_id": eco_tk_n2["log_id"], "notary_pin": n2_pin_a}]}
    ap_n2_eol = {"head_checkpoint": cp1_n2_eol, "head_checkpoint_txid": eco_tk_n2["cp1_tx"], "log_id": eco_tk_n2["log_id"], "target_smt_proof": sl.smt_prove({}, dk_tgt)}
    add("d26m-s12e-ticket-abs-stale-eol-admit", ["SL-ARTF-003"], "artifact_ticket", {"chain": ch_tk_eol, "policy": pol_tk_hb, "ticket": {**copy.deepcopy(tkt_tk_base), "absent_notary_proofs": [ap_n2_eol]}}, "ADMIT", None, "D26-FIX-19: Stale absent-notary EOL terminal head (no handover) exempt from heartbeat_max_blocks MUST ADMIT (kills L16749 or->and).", module="artifact-notarization", normalize_chain=False)
    # 1f) Handover L0 -> L1 on n1: absent_notary_proofs duplicates ancestor log_id L0 (seen_present_all_lids -> kills L16654 #2!) + trailing pre_tea_pred_chain on notarizations[] (L16600!) & absent_notary_proofs[] (L16800!)
    ep_tk = bd22._mk_6epoch_log_chain("d26m-s12e-tkep")
    ch_tkep = copy.deepcopy(ep_tk["chain"])
    ch_tkep["txs"].update(copy.deepcopy(eco_tk_r["chain_at_cp1"]["txs"]))
    ch_tkep["names"].update(copy.deepcopy(eco_tk_r["chain_at_cp1"]["names"]))
    ch_tkep["blocks"].update(copy.deepcopy(eco_tk_r["chain_at_cp1"]["blocks"]))
    ch_tkep["txs"][rel_anc_tx] = copy.deepcopy(ch_tk["txs"][rel_anc_tx])
    rm.normalize_chain_fixture(ch_tkep)
    # Put notarization into epoch 1 (L1), head at epoch 2 (L2) with TEA at L2, and predecessor_chain=[L1, L0] (L0 is trailing beyond L1!)
    ep0_t, ep1_t, ep2_t = ep_tk["epochs"][0], ep_tk["epochs"][1], ep_tk["epochs"][2]
    na_ep_p = {**copy.deepcopy(na_n1_p), "log_id": ep1_t["log_id"], "notary": ep_tk["iss_role_pin"]}
    na_ep = sl.sign_envelope(na_ep_p, [ep_tk["iss_role"]["sk"]])
    na_ep_leaf = sl.log_entry_digest(0x01, sl.content_addr(na_ep))
    br_ep, bps_ep = sl.build_merkle_tree([na_ep_leaf])
    cp1_ep_p = {**copy.deepcopy(ep1_t["cp_env"]["payload"]), "batch_count": 1, "batch_root": br_ep, "cumulative_entries_count": 1}
    cp1_ep = sl.sign_envelope(cp1_ep_p, [ep_tk["iss_role"]["sk"]])
    ch_tkep["txs"][ep1_t["cp_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_ep)).hex()
    # Make L2 non-terminal head (pop handover, add next_log_policy, unspend vout 1)
    cp2_ep_p = {**copy.deepcopy(ep2_t["cp_env"]["payload"]), "next_log_policy": ep_tk["seal_pol"], "next_log_vout": 1, "terminal": False}
    cp2_ep_p.pop("handover_next_policy", None); cp2_ep_p.pop("handover_next_vout", None)
    cp2_ep = sl.sign_envelope(cp2_ep_p, [ep_tk["iss_role"]["sk"]])
    ch_tkep["txs"][ep2_t["cp_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_ep)).hex()
    ch_tkep["txs"][ep2_t["cp_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
    tea_ep2 = {"ancestor_log_ids": [ep0_t["log_id"], ep1_t["log_id"]], "checkpoint_state_id": sl.checkpoint_state_id(cp2_ep_p), "checkpoint_txid": ep2_t["cp_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": ep2_t["gen_op"], "issuer_name": ep_tk["iss_name"], "issuer_registration": ep_tk["iss_reg"], "log_id": ep2_t["log_id"], "log_root_height": ep0_t["h"], "next_log_policy": ep_tk["seal_pol"], "next_log_vout": 1, "predecessor_log_id": ep1_t["log_id"], "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "root_log_id": ep0_t["log_id"], "seq": 1, "terminal": False}
    pol_ep2 = {"allow_reinstatement": False, "mode": "standard", "quorum_m": 1, "required_claims": ["seallink.org/build-repro"], "trusted_notaries": [{"log_id": ep2_t["log_id"], "notary_pin": {"name": ep_tk["iss_name"], "registration": ep_tk["iss_reg"]}, "trusted_epoch_anchor": tea_ep2}], "trusted_release_issuers": [{"allowed_product_prefixes": ["org/"], "issuer_pin": rel_pin_a}]}
    ne_ep_trail = {"act_smt_proof": sl.smt_prove({}, f"act:{sl.object_id(na_ep_p)}|*"), "batch_proof": bps_ep[na_ep_leaf], "checkpoint": cp1_ep, "checkpoint_txid": ep1_t["cp_tx"], "head_checkpoint": cp2_ep, "head_checkpoint_txid": ep2_t["cp_tx"], "notary_act": na_ep, "predecessor_chain": [{"checkpoint": cp1_ep, "checkpoint_txid": ep1_t["cp_tx"]}, {"checkpoint": ep0_t["cp_env"], "checkpoint_txid": ep0_t["cp_tx"]}], "target_smt_proof": sl.smt_prove({}, dk_tgt)}
    add("d26m-s12e-ticket-notary-trailing-pretea-refuse", ["SL-ARTF-003", "SL-CONT-012"], "artifact_ticket", {"chain": copy.deepcopy(ch_tkep), "policy": copy.deepcopy(pol_ep2), "ticket": {"artifact_identity": art_tk, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [ne_ep_trail], "release": rel_et_tk, "release_anchor_txid": rel_anc_tx, "target_sha256": tid_tk, "type": "seallink-ticket/1"}}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-05: Notarization predecessor_chain with trailing unconsumed pre-TEA hop MUST refuse TICKET_PROOF_INVALID (kills L16600).", module="artifact-notarization", normalize_chain=False)
    # Valid 1-hop notarization on L1->L2 with absent_notary_proofs duplicating ancestor L0 (kills L16654 #2!)
    ne_ep_ok = {**copy.deepcopy(ne_ep_trail), "predecessor_chain": [{"checkpoint": cp1_ep, "checkpoint_txid": ep1_t["cp_tx"]}]}
    ap_ep_anc = {"head_checkpoint": ep0_t["cp_env"], "head_checkpoint_txid": ep0_t["cp_tx"], "log_id": ep0_t["log_id"], "target_smt_proof": sl.smt_prove({}, dk_tgt)}
    add("d26m-s12e-ticket-abs-dup-anc-lid-refuse", ["SL-ARTF-003"], "artifact_ticket", {"chain": copy.deepcopy(ch_tkep), "policy": copy.deepcopy(pol_ep2), "ticket": {"absent_notary_proofs": [ap_ep_anc], "artifact_identity": art_tk, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [ne_ep_ok], "release": rel_et_tk, "release_anchor_txid": rel_anc_tx, "target_sha256": tid_tk, "type": "seallink-ticket/1"}}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-19: absent_notary_proofs duplicating verified notarization ancestor log_id MUST refuse TICKET_PROOF_INVALID (kills L16654 #2).", module="artifact-notarization", normalize_chain=False)
    # 2) Pre-TEA hop single-field mismatches (L12036-12039 — 4 touched logic kills!) & L13382 forbidden prev_op txid (2 touched kills!)
    # Use ep_tk (ep0 -> ep1 -> ep2(TEA)) verifying a credential/notary_act in ep1 with tampered ep1 hop in predecessor_chain!
    for tag_ph, mut_ph in [
        ("wrong-lid", lambda p: p.__setitem__("log_id", _h32("d26m-s12e-ph-wlid"))),
        ("wrong-role", lambda p: p.__setitem__("role", "cred")),
        ("non-term", lambda p: (p.__setitem__("terminal", False), p.pop("handover_next_policy", None), p.pop("handover_next_vout", None), p.__setitem__("next_log_policy", ep_tk["seal_pol"]), p.__setitem__("next_log_vout", 1))),
        ("no-ho-pol", lambda p: (p.pop("handover_next_policy", None), p.pop("handover_next_vout", None))),
    ]:
        bad_hop_p = copy.deepcopy(cp1_ep_p)
        mut_ph(bad_hop_p)
        bad_hop_e = sl.sign_envelope(bad_hop_p, [ep_tk["iss_role"]["sk"]])
        lctx_ph = {"batch_proof": bps_ep[na_ep_leaf], "checkpoint": cp1_ep, "checkpoint_txid": ep1_t["cp_tx"], "head_checkpoint": cp2_ep, "head_checkpoint_txid": ep2_t["cp_tx"], "predecessor_chain": [{"checkpoint": bad_hop_e, "checkpoint_txid": ep1_t["cp_tx"]}], "smt_proof": sl.smt_prove({}, f"act:{sl.object_id(na_ep_p)}|*")}
        add(f"d26m-s12e-pretea-hop-{tag_ph}-refuse", ["SL-CONT-012"], "notary_act", {"chain": copy.deepcopy(ch_tkep), "log_ctx": lctx_ph, "notary": na_ep, "trusted_epoch_anchor": tea_ep2}, "REFUSE", "CHAIN_FRAME_INVALID", f"D26-FIX-05: Pre-TEA predecessor_chain hop failing {tag_ph} MUST refuse CHAIN_FRAME_INVALID (kills L12036-12039).", normalize_chain=False)
    # 3) Fraud Mode 3 illegal_reversion: rec_a omitted + rec_b reinstatement (L14974) & rec_b rev state_seq=2 (L15050) & same-cp delta_inc==0 over_jump_inc (L15111 & L15113!)
    for tag_m3x, mode_m3x in [("omitted-reinst", "reinst"), ("omitted-seq2", "seq2"), ("samecp-jump3", "jump3")]:
        eco_m3x = bd11._build_log_ecosystem(f"d26m-s12e-m3x-{tag_m3x}", role="notary", with_4_checkpoints=False)
        ch_m3x = copy.deepcopy(eco_m3x["chain_at_cp2"])
        rm.normalize_chain_fixture(ch_m3x)
        dk_m3x = f"act:{_h32(f'd26m-s12e-m3x-dk-{tag_m3x}')}|*"
        iss_m3x = copy.deepcopy(eco_m3x["iss_role_pin"])
        if mode_m3x in ("reinst", "seq2"):
            rec_b_m3p = {"denial_key": dk_m3x, "genesis": GENESIS_MAIN, "issued_at": 1795219010, "issuer": iss_m3x, "log_id": eco_m3x["log_id"], "network": "main", "prev_record_id": _h32(f"d26m-s12e-m3x-prev-{tag_m3x}"), "reason_code": "error_corrected" if mode_m3x == "reinst" else "compromised", "role": "notary", "state_seq": 2, "type": "seallink-log-reinstatement/1" if mode_m3x == "reinst" else "seallink-log-revocation/1"}
            rec_b_m3 = sl.sign_envelope(rec_b_m3p, [eco_m3x["iss_role"]["sk"]])
            lf_b3 = sl.log_entry_digest(0x03 if mode_m3x == "reinst" else 0x02, sl.content_addr(rec_b_m3))
            br_b3, bps_b3 = sl.build_merkle_tree([lf_b3])
            smt_b3 = {dk_m3x: sl.content_addr(rec_b_m3)}
            cp1_m3 = eco_m3x["cp1_env"]
            ck_l3 = [sl.ckpt_leaf(1, eco_m3x["cp1_sid"])]
            cp2_m3p = {**copy.deepcopy(eco_m3x["cp2_env"]["payload"]), "batch_count": 1, "batch_root": br_b3, "checkpoints_root": sl.rfc9162_mth(ck_l3).hex(), "cumulative_entries_count": 1, "denials_root": sl.smt_root(smt_b3), "prev_checkpoint_id": eco_m3x["cp1_sid"]}
            cp2_m3 = sl.sign_envelope(cp2_m3p, [eco_m3x["iss_role"]["sk"]])
            ch_m3x["txs"][eco_m3x["cp2_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_m3)).hex()
            fp_m3x = {"checkpoints_proof": sl.rfc9162_inclusion_proof(ck_l3, 0), "cp_a": cp1_m3, "cp_a_txid": eco_m3x["cp1_tx"], "cp_b": cp2_m3, "cp_b_txid": eco_m3x["cp2_tx"], "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_m3x["gen_op"], "log_id": eco_m3x["log_id"], "network": "main", "rec_b": rec_b_m3, "rec_b_inclusion": {"batch_proof": bps_b3[lf_b3], "checkpoint": cp2_m3, "checkpoint_txid": eco_m3x["cp2_tx"]}, "role": "notary", "smt_proof_a": sl.smt_prove({}, dk_m3x), "smt_proof_b": sl.smt_prove(smt_b3, dk_m3x), "type": "seallink-log-fraud/1"}
        else:
            # Over-jump in cp2 (delta_inc == 1, state_seq 1 -> 3 > 1 + 1 -> over_jump_inc True -> ADMIT, kills L15110 or->and!)
            rec_a_m3 = sl.sign_envelope({"denial_key": dk_m3x, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "issuer": iss_m3x, "log_id": eco_m3x["log_id"], "network": "main", "reason_code": "compromised", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1"}, [eco_m3x["iss_role"]["sk"]])
            rec_b_m3 = sl.sign_envelope({"denial_key": dk_m3x, "genesis": GENESIS_MAIN, "issued_at": 1795219010, "issuer": iss_m3x, "log_id": eco_m3x["log_id"], "network": "main", "prev_record_id": sl.content_addr(rec_a_m3), "reason_code": "compromised", "role": "notary", "state_seq": 3, "type": "seallink-log-revocation/1"}, [eco_m3x["iss_role"]["sk"]])
            lf_a3 = sl.log_entry_digest(0x02, sl.content_addr(rec_a_m3))
            lf_b3 = sl.log_entry_digest(0x02, sl.content_addr(rec_b_m3))
            br_a3, bps_a3 = sl.build_merkle_tree([lf_a3])
            br_c2, bps_c2 = sl.build_merkle_tree([lf_b3])
            smt_a3 = {dk_m3x: sl.content_addr(rec_a_m3)}
            smt_b3 = {dk_m3x: sl.content_addr(rec_b_m3)}
            cp1_m3p = {**copy.deepcopy(eco_m3x["cp1_env"]["payload"]), "batch_count": 1, "batch_root": br_a3, "cumulative_entries_count": 1, "denials_root": sl.smt_root(smt_a3)}
            cp1_m3 = sl.sign_envelope(cp1_m3p, [eco_m3x["iss_role"]["sk"]])
            cp1_m3_sid = sl.checkpoint_state_id(cp1_m3p)
            ck_l3 = [sl.ckpt_leaf(1, cp1_m3_sid)]
            cp2_m3p = {**copy.deepcopy(eco_m3x["cp2_env"]["payload"]), "batch_count": 1, "batch_root": br_c2, "checkpoints_root": sl.rfc9162_mth(ck_l3).hex(), "cumulative_entries_count": 2, "denials_root": sl.smt_root(smt_b3), "prev_checkpoint_id": cp1_m3_sid}
            cp2_m3 = sl.sign_envelope(cp2_m3p, [eco_m3x["iss_role"]["sk"]])
            ch_m3x["txs"][eco_m3x["cp1_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_m3)).hex()
            ch_m3x["txs"][eco_m3x["cp2_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_m3)).hex()
            fp_m3x = {"checkpoints_proof": sl.rfc9162_inclusion_proof(ck_l3, 0), "cp_a": cp1_m3, "cp_a_txid": eco_m3x["cp1_tx"], "cp_b": cp2_m3, "cp_b_txid": eco_m3x["cp2_tx"], "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_m3x["gen_op"], "log_id": eco_m3x["log_id"], "network": "main", "rec_a": rec_a_m3, "rec_b": rec_b_m3, "rec_b_inclusion": {"batch_proof": bps_c2[lf_b3], "checkpoint": cp2_m3, "checkpoint_txid": eco_m3x["cp2_tx"]}, "role": "notary", "smt_proof_a": sl.smt_prove(smt_a3, dk_m3x), "smt_proof_b": sl.smt_prove(smt_b3, dk_m3x), "type": "seallink-log-fraud/1"}
        add(f"d26m-s12e-fraud-m3-{tag_m3x}-admit", ["SL-CONT-013"], "log_fraud", {"chain": ch_m3x, "fraud": fp_m3x, "journal": {"journal_id": _h32(f"d26m-s12e-jm3x-{tag_m3x}")}}, "ADMIT", None, f"D26-FIX-19: Mode 3 illegal_reversion ({tag_m3x}) proves fraud -> ADMIT (kills L14974/15050/15111/15113).", normalize_chain=False)

    # =========================================================================
    # 12e-10: Quick high-ROI verify_log_checkpoint & TEA / predecessor_chain closure (+18 kills: L11695/11705, L12229/12252, L13444/13480/13570-13571/13598!)
    # =========================================================================
    # 1) TEA matching head ep1_ho WITH superfluous predecessor_chain=[ep0_ho] -> CHAIN_FRAME_INVALID (kills L13444 x2!)
    add("d26m-s12e-cp-tea-match-extra-predchain-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_ho12), "checkpoint": ep1_ho["cp_env"], "checkpoint_txid": ep1_ho["cp_tx"], "predecessor_chain": [{"checkpoint": ep0_ho["cp_env"], "checkpoint_txid": ep0_ho["cp_tx"]}], "trusted_epoch_anchor": tea_ho12}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-19: Checkpoint matching TEA with non-empty predecessor_chain MUST refuse CHAIN_FRAME_INVALID (kills L13444).", normalize_chain=False)
    # 2) Root log L0 (no predecessor_log_id) WITH superfluous predecessor_chain -> CHAIN_FRAME_INVALID (kills L13480 x2!)
    add("d26m-s12e-cp-root-extra-predchain-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_lg1), "checkpoint": eco_lg["cp1_env"], "checkpoint_txid": eco_lg["cp1_tx"], "predecessor_chain": [{"checkpoint": eco_lg["cp1_env"], "checkpoint_txid": eco_lg["cp1_tx"]}]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-19: Root log checkpoint carrying predecessor_chain MUST refuse CHAIN_FRAME_INVALID (kills L13480).", normalize_chain=False)
    # 3) Continuation cp2 (seq=2) above TERMINAL TEA at seq=1 (kills L13570 or->and & L13571 x2!)
    tea_lg1_term = {**{k: v for k, v in tea_lg1.items() if k not in ("next_log_policy", "next_log_vout")}, "terminal": True}
    add("d26m-s12e-cp2-above-terminal-tea-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_lg2), "checkpoint": eco_lg["cp2_env"], "checkpoint_txid": eco_lg["cp2_tx"], "trusted_epoch_anchor": tea_lg1_term}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-19: Same-log continuation above terminal TEA MUST refuse CHAIN_FRAME_INVALID (kills L13570/L13571).", normalize_chain=False)
    # 4) Root cp1 with TEA at seq=1 having mismatched log_root_height != h_cp (kills L13598 x2!)
    add("d26m-s12e-cp1-tea-bad-lrh-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_lg1), "checkpoint": eco_lg["cp1_env"], "checkpoint_txid": eco_lg["cp1_tx"], "trusted_epoch_anchor": {**tea_lg1, "log_root_height": cp1_lg_h - 1, "checkpoint_txid": _h32("d26m-s12e-other-tx")}}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-19: Root seq=1 checkpoint whose TEA log_root_height != h_cp MUST refuse CHAIN_FRAME_INVALID (kills L13598).", normalize_chain=False)
    # 5) Terminal TEA at root L0 (seq=1) with wrong log_root_height verifying L1 handover (kills L12229 x2!)
    tea_l0_bad_lrh = {"checkpoint_state_id": ep0_ho["sid"], "checkpoint_txid": ep0_ho["cp_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": ep0_ho["gen_op"], "handover_next_policy": ho12["seal_pol"], "handover_next_vout": 1, "issuer_name": ho12["iss_name"], "issuer_registration": ho12["iss_reg"], "log_id": ep0_ho["log_id"], "log_root_height": l0_h_ho - 1, "root_log_id": ep0_ho["log_id"], "seq": 1, "terminal": True}
    add("d26m-s12e-pred-term-tea-l0-bad-lrh-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_ho12), "checkpoint": ep1_ho["cp_env"], "checkpoint_txid": ep1_ho["cp_tx"], "trusted_epoch_anchor": tea_l0_bad_lrh}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-19: Predecessor terminal root L0 TEA with log_root_height != anc_h MUST refuse CHAIN_FRAME_INVALID (kills L12229).", normalize_chain=False)
    # 6) Terminal TEA at L0 (omitting handover_next_policy) with predecessor_chain=[L0_eol] missing handover_next_policy (kills L12252 x2!)
    l0_eol_p = {k: v for k, v in ep0_ho["cp_env"]["payload"].items() if k not in ("handover_next_policy", "handover_next_vout")}
    l0_eol_e = sl.sign_envelope(l0_eol_p, [ho12["iss_role"]["sk"]])
    tea_l0_nohnp = {"checkpoint_state_id": sl.checkpoint_state_id(l0_eol_p), "checkpoint_txid": ep0_ho["cp_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": ep0_ho["gen_op"], "issuer_name": ho12["iss_name"], "issuer_registration": ho12["iss_reg"], "log_id": ep0_ho["log_id"], "log_root_height": l0_h_ho, "root_log_id": ep0_ho["log_id"], "seq": 1, "terminal": True}
    add("d26m-s12e-pred-term-tea-l0-eol-no-hnp-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_ho12), "checkpoint": ep1_ho["cp_env"], "checkpoint_txid": ep1_ho["cp_tx"], "predecessor_chain": [{"checkpoint": l0_eol_e, "checkpoint_txid": ep0_ho["cp_tx"]}], "trusted_epoch_anchor": tea_l0_nohnp}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-19: Predecessor terminal checkpoint matching TEA without handover_next_policy MUST refuse CHAIN_FRAME_INVALID (kills L12252).", normalize_chain=False)
    # 7) TEA with off-curve pubkey in next_log_policy (kills L11695) & handover_next_policy (kills L11705) -> CHAIN_FRAME_INVALID!
    bad_pk_tea = "02" + "ff" * 32
    add("d26m-s12e-tea-bad-next-pol-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_lg1), "checkpoint": eco_lg["cp1_env"], "checkpoint_txid": eco_lg["cp1_tx"], "trusted_epoch_anchor": {**tea_lg1, "next_log_policy": {"kind": "key", "pk": bad_pk_tea}}}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-19: TEA with off-curve next_log_policy MUST fail compile_script_policy -> CHAIN_FRAME_INVALID (kills L11695).", normalize_chain=False)
    add("d26m-s12e-tea-bad-handover-pol-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_ho12), "checkpoint": ep1_ho["cp_env"], "checkpoint_txid": ep1_ho["cp_tx"], "trusted_epoch_anchor": {**tea_ho12, "handover_next_policy": {"kind": "key", "pk": bad_pk_tea}}}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-19: Terminal TEA with off-curve handover_next_policy MUST fail compile_script_policy -> CHAIN_FRAME_INVALID (kills L11705).", normalize_chain=False)


def _add_sec12f_r5_portable_closure(add: Callable[..., None]) -> None:
    """Section 12f: R5 sniper closure of remaining touched & high-ROI 2-for-1 untouched sites to clear >=84.5% overall, >=80% touched, and all 4 per-mode floors."""
    import build_d19_mut_c6 as mc6
    import build_draft11_suite as bd11
    import build_draft13_suite as bd13
    import build_draft22_suite as bd22
    import build_draft24_suite as bd24

    # =========================================================================
    # 12f-1: check_chain_observation (L3382 x2, L3450 x2), _check_group (L4067), _check_name_value_disjointness (L4117), _verify_guardian_incoming_assent depth (L6514)
    # =========================================================================
    # (Note: L3382 confirmed_height+in_mempool & L3450 negative block_times are forbidden by runner-contract.schema.json -> covered in self_test Suite 32!)
    fx_o1 = rm._base_invocation_fixture()

    # 2-of-2 owner policy + unrelated dormant {"p": H} -> ADMIT (kills L4067 return False -> True!)
    k_d1, k_d2, k_d3 = _kp("d26m-s12f-d1"), _kp("d26m-s12f-d2"), _kp("d26m-s12f-d3")
    pol_2o2 = {"kind": "multisig", "m": 2, "pks": sorted([k_d1["comp"], k_d2["comp"]])}
    ch_d2 = copy.deepcopy(fx_o1["chain"])
    ch_d2["names"]["id/d26m-s12f-d2"] = sv.make_name_history("id/d26m-s12f-d2", {"txid": _h32("d26m-s12f-d2r"), "vout": 0}, pol_2o2, {"link": {"grant": {"p": sl.sha256(sl.jcs_encode({"m": 1, "pks": [k_d3["xonly"]]})).hex()}}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    rm.normalize_chain_fixture(ch_d2)
    add("d26m-s12f-disjoint-2of2-dormant-unrelated-admit", ["SL-IDEN-003"], "name_resolve", {"chain": ch_d2, "name": "id/d26m-s12f-d2"}, "ADMIT", None, "D26-FIX-04: 2-of-2 owner policy with disjoint dormant policy hash MUST ADMIT (kills L4067).", normalize_chain=False)

    # nostr.relays with schema-valid hex64 off-curve x-only key (+ required nostr.names!) -> NAME_VALUE_INVALID (kills L4117!)
    ch_nr = copy.deepcopy(fx_o1["chain"])
    ch_nr["names"]["id/d26m-s12f-nr"] = sv.make_name_history("id/d26m-s12f-nr", {"txid": _h32("d26m-s12f-nrr"), "vout": 0}, {"kind": "key", "pk": k_d1["comp"]}, {"nostr": {"names": {"_": k_d2["xonly"]}, "relays": {"ff" * 32: ["wss://relay.example.org"]}}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    rm.normalize_chain_fixture(ch_nr)
    add("d26m-s12f-nostr-relays-offcurve-key-refuse", ["SL-IDEN-003"], "name_resolve", {"chain": ch_nr, "name": "id/d26m-s12f-nr"}, "REFUSE", "NAME_VALUE_INVALID", "D26-FIX-04: nostr.relays map key failing on-curve BIP-340 check MUST refuse NAME_VALUE_INVALID (kills L4117).", normalize_chain=False)

    # =========================================================================
    # 12f-2: Pre-TEA & Log-Tracked Items (+20 touched kills: L11964, L12017 x2, L12028, L12081, L12138, L12143, L12145, L13370 x2, L13372 x2, L15627, L15693, L15722, L15820, L15824, L15897, L15906, L15908!)
    # =========================================================================
    ho_f = bd22._mk_6epoch_log_chain("d26m-s12f-pt")
    ch_ho_f = copy.deepcopy(ho_f["chain"])
    rm.normalize_chain_fixture(ch_ho_f)
    ep0_f, ep1_f, ep2_f, ep3_f = ho_f["epochs"][0], ho_f["epochs"][1], ho_f["epochs"][2], ho_f["epochs"][3]
    l0_h_f = int(ch_ho_f["txs"][ep0_f["cp_tx"]]["confirmed_height"])
    l1_h_f = int(ch_ho_f["txs"][ep1_f["cp_tx"]]["confirmed_height"])
    l2_h_f = int(ch_ho_f["txs"][ep2_f["cp_tx"]]["confirmed_height"])

    # Helper to build a valid notary_act + batch inclusion in ep_x (updating ep_x checkpoint + chain OP_RETURN) and TEA at ep2_f (unspent head at head_ep_idx!)
    def _mk_pt_notary_fx(tag_pt: str, item_ep_idx: int = 0, *, add_rev_in_ep0: bool = False, head_ep_idx: int = 2) -> dict[str, Any]:
        ho_x = bd22._mk_6epoch_log_chain(f"d26m-s12f-pt-{tag_pt}")
        ch_x = copy.deepcopy(ho_x["chain"])
        rm.normalize_chain_fixture(ch_x)
        eps = ho_x["epochs"]
        # First compute denials_root and recompute epoch log_ids forward (since log_id commits to predecessor_log_id + predecessor_terminal_denials_root!)
        art_id_pt = {"digest": _h32(f"d26m-s12f-art-{tag_pt}"), "scheme": "sha256"}
        smt_cur: dict[str, str] = {}
        rev_env_pt = None
        rev_bp_pt = None
        # Compute item_ep log_id FIRST when add_rev_in_ep0 is False; when True, compute ep0..ep3 log_ids with smt_cur!
        # Notice: na_id = object_id(na_p) depends on na_p["log_id"], which depends on smt_cur if item_ep_idx > 0 and add_rev_in_ep0 is True!
        # Break the cycle cleanly: revoke target:<target_id>|* (target_id depends ONLY on art_id_pt, NOT log_id!) so rev_env_pt & smt_cur are fixed BEFORE computing ep1..ep3 log_ids!!
        tid_pt = sl.artifact_target_id(art_id_pt)
        dk_tgt_pt = f"target:{tid_pt}|*"
        if add_rev_in_ep0:
            rev_p_pt = {"denial_key": dk_tgt_pt, "genesis": GENESIS_MAIN, "issued_at": 1795219005, "issuer": copy.deepcopy(ho_x["iss_role_pin"]), "log_id": eps[0]["log_id"], "network": "main", "reason_code": "compromised", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1"}
            rev_env_pt = sl.sign_envelope(rev_p_pt, [ho_x["iss_role"]["sk"]])
            lf_rv = sl.log_entry_digest(0x02, sl.content_addr(rev_env_pt))
            br_rv, bps_rv = sl.build_merkle_tree([lf_rv])
            rev_bp_pt = bps_rv[lf_rv]
            smt_cur[dk_tgt_pt] = sl.content_addr(rev_env_pt)
            ep0_new_p = {**copy.deepcopy(eps[0]["cp_env"]["payload"]), "batch_count": 1, "batch_root": br_rv, "cumulative_entries_count": 1, "denials_root": sl.smt_root(smt_cur)}
            ep0_new_e = sl.sign_envelope(ep0_new_p, [ho_x["iss_role"]["sk"]])
            eps[0]["cp_env"] = ep0_new_e
            eps[0]["sid"] = sl.checkpoint_state_id(ep0_new_p)
            _opr_0 = sl.encode_opreturn(0x14, sl.content_addr(ep0_new_e)).hex()
            if "opreturn_hex" in ch_x["txs"][eps[0]["cp_tx"]]:
                ch_x["txs"][eps[0]["cp_tx"]]["opreturn_hex"] = _opr_0
            if "0" in ch_x["txs"][eps[0]["cp_tx"]].get("outputs", {}):
                ch_x["txs"][eps[0]["cp_tx"]]["outputs"]["0"]["script_pubkey_hex"] = _opr_0
            _dr_cur = sl.smt_root(smt_cur)
            for ei_l in range(1, 4):
                pred_l = eps[ei_l - 1]["log_id"]
                eps[ei_l]["log_id"] = sl.compute_log_id("main", GENESIS_MAIN, "notary", ho_x["iss_name"], ho_x["iss_reg"], eps[ei_l]["gen_op"], predecessor_log_id=pred_l, predecessor_terminal_denials_root=_dr_cur)
        item_ep = eps[item_ep_idx]
        na_p = {"act_kind": "artifact-notarization", "attested_at": 1795219000, "details": {"artifact_identity": art_id_pt, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"}, "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": item_ep["log_id"], "network": "main", "notary": copy.deepcopy(ho_x["iss_role_pin"]), "target_sha256": tid_pt, "tip_hash": ch_x["tip_hash"], "tip_height": int(ch_x["tip_height"]), "type": "seallink-notary/1"}
        na_env = sl.sign_envelope(na_p, [ho_x["iss_role"]["sk"]])
        na_id = sl.object_id(na_p)
        dk_na = dk_tgt_pt if add_rev_in_ep0 else f"act:{na_id}|*"
        lf_na = sl.log_entry_digest(0x01, sl.content_addr(na_env))
        br_na, bps_na = sl.build_merkle_tree([lf_na])
        # Update item_ep checkpoint and propagate log_id + denials_root forward through eps[0..3]!
        for ei in range(4):
            ep_i = eps[ei]
            p_i = copy.deepcopy(ep_i["cp_env"]["payload"])
            p_i["log_id"] = ep_i["log_id"]
            if ei == item_ep_idx:
                p_i["batch_count"] = 1
                p_i["batch_root"] = br_na
                p_i["cumulative_entries_count"] = 1
            if ei > 0:
                p_i["predecessor_log_id"] = eps[ei - 1]["log_id"]
                p_i["predecessor_terminal_denials_root"] = eps[ei - 1]["cp_env"]["payload"]["denials_root"]
            if add_rev_in_ep0:
                p_i["denials_root"] = sl.smt_root(smt_cur)
            e_i = sl.sign_envelope(p_i, [ho_x["iss_role"]["sk"]])
            ep_i["cp_env"] = e_i
            ep_i["sid"] = sl.checkpoint_state_id(p_i)
            _opr_i = sl.encode_opreturn(0x14, sl.content_addr(e_i)).hex()
            if "opreturn_hex" in ch_x["txs"][ep_i["cp_tx"]]:
                ch_x["txs"][ep_i["cp_tx"]]["opreturn_hex"] = _opr_i
            if "0" in ch_x["txs"][ep_i["cp_tx"]].get("outputs", {}):
                ch_x["txs"][ep_i["cp_tx"]]["outputs"]["0"]["script_pubkey_hex"] = _opr_i
        l0_hx = int(ch_x["txs"][eps[0]["cp_tx"]]["confirmed_height"])
        for ei_pop_h in range(head_ep_idx + 1, len(eps)):
            ch_x["txs"].pop(eps[ei_pop_h]["cp_tx"], None)
        ch_x["txs"][eps[head_ep_idx]["cp_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
        tea_ep2 = {
            "ancestor_log_ids": [eps[0]["log_id"], eps[1]["log_id"]],
            "checkpoint_state_id": eps[2]["sid"],
            "checkpoint_txid": eps[2]["cp_tx"],
            "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "denials_root": eps[2]["cp_env"]["payload"]["denials_root"],
            "genesis_seal_outpoint": eps[2]["gen_op"],
            "handover_next_policy": ho_x["seal_pol"],
            "handover_next_vout": 1,
            "issuer_name": ho_x["iss_name"],
            "issuer_registration": ho_x["iss_reg"],
            "log_id": eps[2]["log_id"],
            "log_root_height": l0_hx,
            "predecessor_log_id": eps[1]["log_id"],
            "predecessor_terminal_denials_root": eps[1]["cp_env"]["payload"]["denials_root"],
            "root_log_id": eps[0]["log_id"],
            "seq": 1,
            "terminal": True,
        }
        return {"ho": ho_x, "ch": ch_x, "eps": eps, "na_env": na_env, "dk_na": dk_na, "bp_na": bps_na[lf_na], "smt_cur": smt_cur, "tea_ep2": tea_ep2, "rev_env": rev_env_pt, "rev_bp": rev_bp_pt, "l0_h": l0_hx}

    # 1) L12008 x2: Pre-TEA item in ep0, TEA at ep3 (with ancestor_log_ids omitting intermediate ep1 so head_cp passes _check_closures_behind_anchor!), journal closure on ep1 (LOG_COMPROMISED) -> LOG_COMPROMISED inside _resolve_pre_tea_terminal_for_epoch!
    pt1 = _mk_pt_notary_fx("l12017", item_ep_idx=0, head_ep_idx=3)
    tea_ep3_pt1 = {
        "ancestor_log_ids": [pt1["eps"][0]["log_id"], pt1["eps"][2]["log_id"]],
        "checkpoint_state_id": pt1["eps"][3]["sid"],
        "checkpoint_txid": pt1["eps"][3]["cp_tx"],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": pt1["eps"][3]["cp_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": pt1["eps"][3]["gen_op"],
        "handover_next_policy": pt1["ho"]["seal_pol"],
        "handover_next_vout": 1,
        "issuer_name": pt1["ho"]["iss_name"],
        "issuer_registration": pt1["ho"]["iss_reg"],
        "log_id": pt1["eps"][3]["log_id"],
        "log_root_height": pt1["l0_h"],
        "predecessor_log_id": pt1["eps"][2]["log_id"],
        "predecessor_terminal_denials_root": pt1["eps"][2]["cp_env"]["payload"]["denials_root"],
        "root_log_id": pt1["eps"][0]["log_id"],
        "seq": 1,
        "terminal": True,
    }
    cl_ep1 = {"cause": "LOG_COMPROMISED", "observed_at": int(pt1["ch"]["now"]) - 10, "observed_height": int(pt1["ch"]["tip_height"]), "subject": {"log_id": pt1["eps"][1]["log_id"], "role": "notary", "subject_kind": "log"}}
    lctx_pt1 = {"batch_proof": pt1["bp_na"], "checkpoint": pt1["eps"][0]["cp_env"], "checkpoint_txid": pt1["eps"][0]["cp_tx"], "head_checkpoint": pt1["eps"][3]["cp_env"], "head_checkpoint_txid": pt1["eps"][3]["cp_tx"], "predecessor_chain": [{"checkpoint": pt1["eps"][2]["cp_env"], "checkpoint_txid": pt1["eps"][2]["cp_tx"]}, {"checkpoint": pt1["eps"][1]["cp_env"], "checkpoint_txid": pt1["eps"][1]["cp_tx"]}, {"checkpoint": pt1["eps"][0]["cp_env"], "checkpoint_txid": pt1["eps"][0]["cp_tx"]}], "smt_proof": sl.smt_prove({}, pt1["dk_na"])}
    add("d26m-s12f-pt-mid-epoch-log-compromised-refuse", ["SL-CONT-012"], "notary_act", {"chain": pt1["ch"], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": cl_ep1, "kind": "closure"}], "journal_id": _h32("d26m-s12f-jpt1")}, "log_ctx": lctx_pt1, "notary": pt1["na_env"], "trusted_epoch_anchor": tea_ep3_pt1}, "REFUSE", "LOG_COMPROMISED", "D26-FIX-05: Pre-TEA walk encountering closed intermediate epoch ep1 MUST refuse LOG_COMPROMISED (kills L12008 x2).", normalize_chain=False)

    # 2) L12028: Pre-TEA hop re-anchored onto ep1_tx with different log_id (listed in tea.ancestor_log_ids!) -> CHAIN_FRAME_INVALID!
    pt2 = _mk_pt_notary_fx("l12028", item_ep_idx=0)
    alt_lid_pt2 = _h32("d26m-s12f-altlid")
    bad_ep1_p = {**copy.deepcopy(pt2["eps"][1]["cp_env"]["payload"]), "log_id": alt_lid_pt2}
    bad_ep1_e = sl.sign_envelope(bad_ep1_p, [pt2["ho"]["iss_role"]["sk"]])
    pt2["ch"]["txs"][pt2["eps"][1]["cp_tx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(bad_ep1_e)).hex()
    tea_pt2 = {**copy.deepcopy(pt2["tea_ep2"]), "ancestor_log_ids": [pt2["eps"][0]["log_id"], alt_lid_pt2, pt2["eps"][1]["log_id"]]}
    lctx_pt2 = {"batch_proof": pt2["bp_na"], "checkpoint": pt2["eps"][0]["cp_env"], "checkpoint_txid": pt2["eps"][0]["cp_tx"], "head_checkpoint": pt2["eps"][2]["cp_env"], "head_checkpoint_txid": pt2["eps"][2]["cp_tx"], "predecessor_chain": [{"checkpoint": bad_ep1_e, "checkpoint_txid": pt2["eps"][1]["cp_tx"]}, {"checkpoint": pt2["eps"][0]["cp_env"], "checkpoint_txid": pt2["eps"][0]["cp_tx"]}], "smt_proof": sl.smt_prove({}, pt2["dk_na"])}
    add("d26m-s12f-pt-hop-wrong-lid-reanchored-refuse", ["SL-CONT-012"], "notary_act", {"chain": pt2["ch"], "log_ctx": lctx_pt2, "notary": pt2["na_env"], "trusted_epoch_anchor": tea_pt2}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA hop re-anchored with mismatched log_id MUST refuse CHAIN_FRAME_INVALID (kills L12028 or->and).", normalize_chain=False)

    # 3) L12070: Pre-TEA hop failing verify_log_checkpoint with propagatable CHAIN_TX_CONSTRUCTION -> propagates CHAIN_TX_CONSTRUCTION!
    pt3 = _mk_pt_notary_fx("l12081", item_ep_idx=0, head_ep_idx=3)
    pt3["ch"]["txs"][pt3["eps"][1]["cp_tx"]]["inputs"] = [{"prev_txid": pt3["eps"][0]["cp_tx"], "prev_vout": 1, "script_sig_hex": "00", "witness": []}]
    ep2_p3 = pt3["eps"][2]["cp_env"]["payload"]
    lh_ep2_pt3 = {"block_hash": pt3["ch"]["txs"][pt3["eps"][2]["cp_tx"]]["block_hash"], "checkpoint_id": sl.content_addr(pt3["eps"][2]["cp_env"]), "checkpoint_object_id": sl.object_id(ep2_p3), "checkpoint_state_id": pt3["eps"][2]["sid"], "checkpoint_txid": pt3["eps"][2]["cp_tx"], "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": int(pt3["ch"]["txs"][pt3["eps"][2]["cp_tx"]]["confirmed_height"]), "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "handover_next_outpoint": {"txid": pt3["eps"][2]["cp_tx"], "vout": 1}, "handover_next_policy": pt3["ho"]["seal_pol"], "issuer_name": pt3["ho"]["iss_name"], "issuer_registration": pt3["ho"]["iss_reg"], "log_id": pt3["eps"][2]["log_id"], "log_root_height": pt3["l0_h"], "max_seq": 1, "predecessor_log_id": pt3["eps"][1]["log_id"], "role": "notary", "root_log_id": pt3["eps"][0]["log_id"], "tea_verified_at": pt3["eps"][2]["sid"], "terminal": True}
    lctx_pt3 = {"batch_proof": pt3["bp_na"], "checkpoint": pt3["eps"][0]["cp_env"], "checkpoint_txid": pt3["eps"][0]["cp_tx"], "head_checkpoint": pt3["eps"][3]["cp_env"], "head_checkpoint_txid": pt3["eps"][3]["cp_tx"], "predecessor_chain": [{"checkpoint": pt3["eps"][1]["cp_env"], "checkpoint_txid": pt3["eps"][1]["cp_tx"]}, {"checkpoint": pt3["eps"][0]["cp_env"], "checkpoint_txid": pt3["eps"][0]["cp_tx"]}], "smt_proof": sl.smt_prove({}, pt3["dk_na"])}
    add("d26m-s12f-pt-hop-tx-construction-propagate-refuse", ["SL-CONT-012"], "notary_act", {"chain": pt3["ch"], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_ep2_pt3, "kind": "log-head"}], "journal_id": _h32("d26m-s12f-jpt3")}, "log_ctx": lctx_pt3, "notary": pt3["na_env"], "trusted_epoch_anchor": pt3["tea_ep2"]}, "REFUSE", "CHAIN_TX_CONSTRUCTION", "D26-FIX-05: Pre-TEA hop failing verify_log_checkpoint with CHAIN_TX_CONSTRUCTION MUST propagate refusal (kills L12070).", normalize_chain=False)

    # 4) L12143 (cold empty pred_chain), L12138 (warm ep1 in journal, ep0 missing), L12145 (trailing extra ep0 hop for ep1 item) -> CHAIN_FRAME_INVALID!
    pt4 = _mk_pt_notary_fx("l12143", item_ep_idx=0)
    lctx_pt4 = {"batch_proof": pt4["bp_na"], "checkpoint": pt4["eps"][0]["cp_env"], "checkpoint_txid": pt4["eps"][0]["cp_tx"], "head_checkpoint": pt4["eps"][2]["cp_env"], "head_checkpoint_txid": pt4["eps"][2]["cp_tx"], "smt_proof": sl.smt_prove({}, pt4["dk_na"])}
    add("d26m-s12f-pt-cold-empty-predchain-refuse", ["SL-CONT-012"], "notary_act", {"chain": copy.deepcopy(pt4["ch"]), "log_ctx": lctx_pt4, "notary": pt4["na_env"], "trusted_epoch_anchor": pt4["tea_ep2"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA item in ep0 with empty predecessor_chain and cold journal MUST refuse CHAIN_FRAME_INVALID (kills L12143).", normalize_chain=False)

    ep1_p4 = pt4["eps"][1]["cp_env"]["payload"]
    lh_ep1_pt4 = {"block_hash": pt4["ch"]["txs"][pt4["eps"][1]["cp_tx"]]["block_hash"], "checkpoint_id": sl.content_addr(pt4["eps"][1]["cp_env"]), "checkpoint_object_id": sl.object_id(ep1_p4), "checkpoint_state_id": pt4["eps"][1]["sid"], "checkpoint_txid": pt4["eps"][1]["cp_tx"], "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": int(pt4["ch"]["txs"][pt4["eps"][1]["cp_tx"]]["confirmed_height"]), "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "handover_next_outpoint": {"txid": pt4["eps"][1]["cp_tx"], "vout": 1}, "handover_next_policy": pt4["ho"]["seal_pol"], "issuer_name": pt4["ho"]["iss_name"], "issuer_registration": pt4["ho"]["iss_reg"], "log_id": pt4["eps"][1]["log_id"], "log_root_height": pt4["l0_h"], "max_seq": 1, "predecessor_log_id": pt4["eps"][0]["log_id"], "role": "notary", "root_log_id": pt4["eps"][0]["log_id"], "terminal": True}
    add("d26m-s12f-pt-warm-missing-prev-jhead-refuse", ["SL-CONT-012"], "notary_act", {"chain": copy.deepcopy(pt4["ch"]), "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_ep1_pt4, "kind": "log-head"}], "journal_id": _h32("d26m-s12f-jpt4w")}, "log_ctx": lctx_pt4, "notary": pt4["na_env"], "trusted_epoch_anchor": pt4["tea_ep2"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Warm-journal pre-TEA walk with ep1 in journal but missing ep0 head MUST refuse CHAIN_FRAME_INVALID (kills L12138).", normalize_chain=False)

    pt5 = _mk_pt_notary_fx("l12145", item_ep_idx=1)
    lctx_pt5 = {"batch_proof": pt5["bp_na"], "checkpoint": pt5["eps"][1]["cp_env"], "checkpoint_txid": pt5["eps"][1]["cp_tx"], "head_checkpoint": pt5["eps"][2]["cp_env"], "head_checkpoint_txid": pt5["eps"][2]["cp_tx"], "predecessor_chain": [{"checkpoint": pt5["eps"][1]["cp_env"], "checkpoint_txid": pt5["eps"][1]["cp_tx"]}, {"checkpoint": pt5["eps"][0]["cp_env"], "checkpoint_txid": pt5["eps"][0]["cp_tx"]}], "smt_proof": sl.smt_prove({}, pt5["dk_na"])}
    add("d26m-s12f-pt-trailing-extra-hop-refuse", ["SL-CONT-012"], "notary_act", {"chain": pt5["ch"], "log_ctx": lctx_pt5, "notary": pt5["na_env"], "trusted_epoch_anchor": pt5["tea_ep2"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA item in ep1 with unconsumed trailing ep0 hop (no SRI) MUST refuse CHAIN_FRAME_INVALID (kills L12145).", normalize_chain=False)

    # 5) L11953: Pre-TEA item where head_cp (ep4) verifies via ep3 in journal.log_heads (so ep4's prev_tx ep3 is present, while tea_tx ep2 is missing from chain["txs"]!) -> CHAIN_FRAME_INVALID!
    pt6 = _mk_pt_notary_fx("l11964", item_ep_idx=0, head_ep_idx=4)
    ep3_p6 = pt6["eps"][3]["cp_env"]["payload"]
    lh_ep3_pt6 = {"block_hash": pt6["ch"]["txs"][pt6["eps"][3]["cp_tx"]]["block_hash"], "checkpoint_id": sl.content_addr(pt6["eps"][3]["cp_env"]), "checkpoint_object_id": sl.object_id(ep3_p6), "checkpoint_state_id": pt6["eps"][3]["sid"], "checkpoint_txid": pt6["eps"][3]["cp_tx"], "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": int(pt6["ch"]["txs"][pt6["eps"][3]["cp_tx"]]["confirmed_height"]), "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "handover_next_outpoint": {"txid": pt6["eps"][3]["cp_tx"], "vout": 1}, "handover_next_policy": pt6["ho"]["seal_pol"], "issuer_name": pt6["ho"]["iss_name"], "issuer_registration": pt6["ho"]["iss_reg"], "log_id": pt6["eps"][3]["log_id"], "log_root_height": pt6["l0_h"], "max_seq": 1, "predecessor_log_id": pt6["eps"][2]["log_id"], "role": "notary", "root_log_id": pt6["eps"][0]["log_id"], "terminal": True}
    ch_pt6_miss = copy.deepcopy(pt6["ch"])
    ch_pt6_miss["txs"].pop(pt6["eps"][2]["cp_tx"], None)
    lctx_pt6 = {"batch_proof": pt6["bp_na"], "checkpoint": pt6["eps"][0]["cp_env"], "checkpoint_txid": pt6["eps"][0]["cp_tx"], "head_checkpoint": pt6["eps"][4]["cp_env"], "head_checkpoint_txid": pt6["eps"][4]["cp_tx"], "predecessor_chain": [{"checkpoint": pt6["eps"][1]["cp_env"], "checkpoint_txid": pt6["eps"][1]["cp_tx"]}, {"checkpoint": pt6["eps"][0]["cp_env"], "checkpoint_txid": pt6["eps"][0]["cp_tx"]}], "smt_proof": sl.smt_prove({}, pt6["dk_na"])}
    add("d26m-s12f-pt-tea-tx-missing-jhead-refuse", ["SL-CONT-012"], "notary_act", {"chain": ch_pt6_miss, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_ep3_pt6, "kind": "log-head"}], "journal_id": _h32("d26m-s12f-jpt6")}, "log_ctx": lctx_pt6, "notary": pt6["na_env"], "trusted_epoch_anchor": pt6["tea_ep2"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Pre-TEA resolution when TEA checkpoint_txid is missing from chain txs MUST refuse CHAIN_FRAME_INVALID (kills L11953).", normalize_chain=False)

    # 6) L13370 x2 & L15820: Same-epoch cp at exact cp.seq == tea.seq == 1 confirmed at h_cp > h_tea (duplicate txid at higher height, head_cp at seq=2!) -> CHAIN_FRAME_INVALID!
    eco_m1 = bd11._build_log_ecosystem("d26m-s12f-l13370", role="notary", with_4_checkpoints=False)
    ch_m1 = copy.deepcopy(eco_m1["chain_at_cp2"])
    rm.normalize_chain_fixture(ch_m1)
    cp1_m1_h = int(ch_m1["txs"][eco_m1["cp1_tx"]]["confirmed_height"])
    cp2_m1_h = int(ch_m1["txs"][eco_m1["cp2_tx"]]["confirmed_height"])
    tea_m1 = {"checkpoint_state_id": eco_m1["cp1_sid"], "checkpoint_txid": eco_m1["cp1_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": eco_m1["gen_op"], "issuer_name": eco_m1["iss_name"], "issuer_registration": eco_m1["iss_reg"], "log_id": eco_m1["log_id"], "log_root_height": cp1_m1_h, "next_log_policy": eco_m1["seal_pol"], "next_log_vout": 1, "root_log_id": eco_m1["log_id"], "seq": 1, "terminal": False}
    # Create duplicate cp1 tx at height cp2_m1_h > cp1_m1_h (using a separate valid gen_op? No, copy cp1_tx at height cp2_m1_h with distinct txid and keep cp1_tx at cp1_m1_h!)
    dup_cp1_tx = _h32("d26m-s12f-dup-cp1")
    ch_m1["txs"][dup_cp1_tx] = {**copy.deepcopy(ch_m1["txs"][eco_m1["cp1_tx"]]), "block_hash": ch_m1["txs"][eco_m1["cp2_tx"]]["block_hash"], "block_time": ch_m1["txs"][eco_m1["cp2_tx"]]["block_time"], "confirmed_height": cp2_m1_h}
    # Clear inputs on dup_cp1_tx? No, avoid double-spend lint error by NOT reusing gen_op! Instead, put dup_cp1_tx at cp2_m1_h and remove cp1_tx? No, cp1_tx MUST exist for h_tea! Put cp1 at seq=2 and TEA at seq=2, wait: to avoid double-spend on gen_op, make cp_m1_hi spend a fresh prev_out? No, verify_log_checkpoint checks prev_log_outpoint == gen_op!
    # Cleanest zero-double-spend way: put cp1_tx at h=749200 and cp2_tx at h=749210, AND set a SECOND valid checkpoint in a DIFFERENT tx? No, seq=2 spends cp1 vout1! Set TEA at seq=2 (h_tea=749210), head_cp at seq=3 (h=749220), and verify a pre-TEA item in ep0 whose cp_tx is moved to h > h_ep0_term (Wait: no double-spend if ep0 has seq=1 at h_cp > h_ep0_term? No, ep0_term IS seq=1). Use 2-checkpoint ep0 (seq=1, seq=2) OR use same-epoch cp2 (seq=2 == tea.seq) where cp2 is at h=749210 and TEA points to a separate tx at h=749205? Wait: tea.checkpoint_txid is at 749205! Let's just use a separate non-conflicting dummy tx at 749205 for tea.checkpoint_txid? No, cp2's head_cp walks to tea_tx!
    # Actually: if head_cp is cp2 (seq=2, at 749210) AND journal already has cp2 with tea_verified_at=cp1_sid (so head_cp doesn't walk to cp1!), AND cp1 is at 749200, while TEA.checkpoint_txid is at 749195 (fresh txid in ch["txs"] with NO inputs -> ZERO double-spend!!):
    fake_tea_tx = _h32("d26m-s12f-ftea")
    ch_m1["txs"].pop(dup_cp1_tx, None)
    ch_m1["txs"][fake_tea_tx] = {"block_hash": ch_m1["txs"][eco_m1["cp1_tx"]]["block_hash"], "confirmed_height": cp1_m1_h - 1, "outputs": {}}
    ch_m1["txs"][fake_tea_tx]["block_hash"] = next((bh for bh, hh in ch_m1["blocks"].items() if hh == cp1_m1_h - 1), _h32("d26m-s12f-bh-m1"))
    ch_m1["blocks"][ch_m1["txs"][fake_tea_tx]["block_hash"]] = cp1_m1_h - 1
    tea_m1_lo = {**tea_m1, "checkpoint_txid": fake_tea_tx}
    cp2_m1_p = eco_m1["cp2_env"]["payload"]
    lh_cp2_m1 = {"block_hash": ch_m1["txs"][eco_m1["cp2_tx"]]["block_hash"], "checkpoint_id": sl.content_addr(eco_m1["cp2_env"]), "checkpoint_object_id": sl.object_id(cp2_m1_p), "checkpoint_state_id": eco_m1["cp2_sid"], "checkpoint_txid": eco_m1["cp2_tx"], "checkpoints_peaks": [sl.ckpt_leaf(1, eco_m1["cp1_sid"]).hex()], "checkpoints_root": cp2_m1_p["checkpoints_root"], "confirmed_height": cp2_m1_h, "cumulative_entries_count": cp2_m1_p["cumulative_entries_count"], "denials_root": sl.SMT_EMPTY_ROOT, "issuer_name": eco_m1["iss_name"], "issuer_registration": eco_m1["iss_reg"], "log_id": eco_m1["log_id"], "log_root_height": cp1_m1_h, "max_seq": 2, "next_log_outpoint": {"txid": eco_m1["cp2_tx"], "vout": 1}, "next_log_policy": eco_m1["seal_pol"], "role": "notary", "root_log_id": eco_m1["log_id"], "tea_verified_at": eco_m1["cp1_sid"], "terminal": False}
    lctx_m1 = {"batch_proof": eco_m1["b1_proof"], "checkpoint": eco_m1["cp1_env"], "checkpoint_txid": eco_m1["cp1_tx"], "checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, eco_m1["cp1_sid"])], 0), "head_checkpoint": eco_m1["cp2_env"], "head_checkpoint_txid": eco_m1["cp2_tx"], "smt_proof": sl.smt_prove({}, eco_m1["denial_key"])}
    add("d26m-s12f-same-epoch-cp-eq-tea-seq-above-htea-refuse", ["SL-CONT-012"], "notary_act", {"chain": copy.deepcopy(ch_m1), "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_cp2_m1, "kind": "log-head"}], "journal_id": _h32("d26m-s12f-jm1")}, "log_ctx": copy.deepcopy(lctx_m1), "notary": eco_m1["item_env"], "trusted_epoch_anchor": tea_m1_lo}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-08: Same-epoch item checkpoint at cp.seq == tea.seq confirmed above h_tea MUST refuse CHAIN_FRAME_INVALID (kills L15820 & L13370 x2).", normalize_chain=False)

    # 7) L15824: Same-epoch item cp.seq <= tea.seq when tea.checkpoint_txid is NOT in chain["txs"] (head verified via journal!) -> CHAIN_FRAME_INVALID!
    ch_m1_no_tea = copy.deepcopy(ch_m1)
    ch_m1_no_tea["txs"].pop(fake_tea_tx, None)
    add("d26m-s12f-lt-same-epoch-tea-tx-missing-refuse", ["SL-CONT-012"], "notary_act", {"chain": ch_m1_no_tea, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_cp2_m1, "kind": "log-head"}], "journal_id": _h32("d26m-s12f-jm1n")}, "log_ctx": lctx_m1, "notary": eco_m1["item_env"], "trusted_epoch_anchor": tea_m1_lo}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-08: Same-epoch item checkpoint at cp.seq <= tea.seq with missing TEA tx MUST refuse CHAIN_FRAME_INVALID (kills L15824).", normalize_chain=False)

    # 8) L13361 x2: Pre-TEA item cp whose prev_log_outpoint spends vout 2 of forbidden tea.checkpoint_txid (keeping ep2:1 unspent so head_cp passes _check_vout1_liveness, zero double-spend!) -> CHAIN_FRAME_INVALID!
    pt8 = _mk_pt_notary_fx("l13372", item_ep_idx=0)
    cp_forb_p = {**copy.deepcopy(pt8["eps"][0]["cp_env"]["payload"]), "prev_log_outpoint": {"txid": pt8["eps"][2]["cp_tx"], "vout": 2}, "seq": 1}
    cp_forb_e = sl.sign_envelope(cp_forb_p, [pt8["ho"]["iss_role"]["sk"]])
    cp_forb_tx = _h32("d26m-s12f-forb-tx")
    bh_l0_pt8 = pt8["ch"]["txs"][pt8["eps"][0]["cp_tx"]]["block_hash"]
    bt_l0_pt8 = pt8["ch"]["txs"][pt8["eps"][0]["cp_tx"]]["block_time"]
    for ei_eq in (1, 2):
        _tx_eq = pt8["ch"]["txs"][pt8["eps"][ei_eq]["cp_tx"]]
        _tx_eq["confirmed_height"] = pt8["l0_h"]
        _tx_eq["block_hash"] = bh_l0_pt8
        _tx_eq["block_time"] = bt_l0_pt8
    pt8["ch"]["txs"][pt8["eps"][2]["cp_tx"]]["outputs"]["2"] = {"script_pubkey_hex": _spk_hex(pt8["ho"]["seal_pol"]), "spent_by_txid": cp_forb_tx, "value_sat": 1000}
    pt8["ch"]["txs"][cp_forb_tx] = {"block_hash": bh_l0_pt8, "block_time": bt_l0_pt8, "confirmed_height": pt8["l0_h"], "inputs": [rm.make_policy_input(pt8["eps"][2]["cp_tx"], 2, pt8["ho"]["seal_pol"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_forb_e)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(pt8["ho"]["seal_pol"]), "value_sat": 1000}}}
    lctx_pt8 = {"batch_proof": pt8["bp_na"], "checkpoint": cp_forb_e, "checkpoint_txid": cp_forb_tx, "head_checkpoint": pt8["eps"][2]["cp_env"], "head_checkpoint_txid": pt8["eps"][2]["cp_tx"], "predecessor_chain": [{"checkpoint": pt8["eps"][1]["cp_env"], "checkpoint_txid": pt8["eps"][1]["cp_tx"]}, {"checkpoint": pt8["eps"][0]["cp_env"], "checkpoint_txid": pt8["eps"][0]["cp_tx"]}], "smt_proof": sl.smt_prove({}, pt8["dk_na"])}
    add("d26m-s12f-pt-cp-reuses-forbidden-tea-txid-refuse", ["SL-CONT-012"], "notary_act", {"chain": pt8["ch"], "log_ctx": lctx_pt8, "notary": pt8["na_env"], "trusted_epoch_anchor": pt8["tea_ep2"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-08: Pre-TEA item checkpoint spending forbidden TEA spine txid MUST refuse CHAIN_FRAME_INVALID (kills L13372 x2).", normalize_chain=False)

    # 9) L15627 (is_cp_head=True at ep2 with pre-TEA SRI in ep0!) -> ARTIFACT_POLICY_DENIED
    pt9 = _mk_pt_notary_fx("l15627", item_ep_idx=2, add_rev_in_ep0=True, head_ep_idx=3)
    ch_pt9_h2 = copy.deepcopy(pt9["ch"])
    ch_pt9_h2["txs"].pop(pt9["eps"][3]["cp_tx"], None)
    ch_pt9_h2["txs"][pt9["eps"][2]["cp_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
    art_pt9 = pt9["na_env"]["payload"]["details"]["artifact_identity"]
    tid_pt9 = sl.artifact_target_id(art_pt9)
    n1_ent_pt9 = {"act_smt_proof": sl.smt_prove(pt9["smt_cur"], f"act:{sl.object_id(pt9['na_env']['payload'])}|*"), "batch_proof": pt9["bp_na"], "checkpoint": pt9["eps"][2]["cp_env"], "checkpoint_txid": pt9["eps"][2]["cp_tx"], "notary_act": pt9["na_env"], "predecessor_chain": [{"checkpoint": pt9["eps"][1]["cp_env"], "checkpoint_txid": pt9["eps"][1]["cp_tx"]}, {"checkpoint": pt9["eps"][0]["cp_env"], "checkpoint_txid": pt9["eps"][0]["cp_tx"]}], "target_smt_proof": sl.smt_prove(pt9["smt_cur"], pt9["dk_na"]), "target_state_inclusion": {"batch_proof": pt9["rev_bp"], "checkpoint": pt9["eps"][0]["cp_env"], "checkpoint_txid": pt9["eps"][0]["cp_tx"]}, "target_state_record": pt9["rev_env"]}
    tkt_pt9 = {"artifact_identity": art_pt9, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [n1_ent_pt9], "target_sha256": tid_pt9, "type": "seallink-ticket/1"}
    pol_pt9 = {"allow_reinstatement": False, "mode": "standard", "quorum_m": 1, "required_claims": ["seallink.org/build-repro"], "trusted_notaries": [{"log_id": pt9["eps"][0]["log_id"], "notary_pin": {"name": pt9["ho"]["iss_name"], "registration": pt9["ho"]["iss_reg"]}, "trusted_epoch_anchor": pt9["tea_ep2"]}]}
    add("d26m-s12f-lt-is-head-pretea-sri-revoked-refuse", ["SL-CONT-012", "SL-ARTF-003"], "artifact_ticket", {"chain": ch_pt9_h2, "policy": copy.deepcopy(pol_pt9), "ticket": tkt_pt9}, "REFUSE", "ARTIFACT_POLICY_DENIED", "D26-FIX-05: is_cp_head=True at TEA epoch ep2 with pre-TEA target_state_inclusion in ep0 MUST split predecessor_chain -> revoked -> ARTIFACT_POLICY_DENIED (kills L15627).", module="artifact-notarization", normalize_chain=False)

    # 10) L15722 (cp != head_cp, cp at ep2 NOT pre-TEA, head_cp at ep3, TEA at ep2, SRI in pre-TEA ep0!) -> ARTIFACT_QUORUM_UNMET!
    ch_pt10_h3 = copy.deepcopy(pt9["ch"])
    for ei_p10 in (4, 5):
        ch_pt10_h3["txs"].pop(pt9["eps"][ei_p10]["cp_tx"], None)
    ch_pt10_h3["txs"][pt9["eps"][3]["cp_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
    n1_ent_pt10 = {**copy.deepcopy(n1_ent_pt9), "head_checkpoint": pt9["eps"][3]["cp_env"], "head_checkpoint_txid": pt9["eps"][3]["cp_tx"], "predecessor_chain": [{"checkpoint": pt9["eps"][2]["cp_env"], "checkpoint_txid": pt9["eps"][2]["cp_tx"]}, {"checkpoint": pt9["eps"][1]["cp_env"], "checkpoint_txid": pt9["eps"][1]["cp_tx"]}, {"checkpoint": pt9["eps"][0]["cp_env"], "checkpoint_txid": pt9["eps"][0]["cp_tx"]}]}
    tkt_pt10 = {**copy.deepcopy(tkt_pt9), "notarizations": [n1_ent_pt10]}
    add("d26m-s12f-lt-nonhead-pretea-sri-revoked-refuse", ["SL-CONT-012", "SL-ARTF-003"], "artifact_ticket", {"chain": ch_pt10_h3, "policy": copy.deepcopy(pol_pt9), "ticket": tkt_pt10}, "REFUSE", "ARTIFACT_POLICY_DENIED", "D26-FIX-05: Non-head post-TEA item at ep2 with pre-TEA target_state_inclusion in ep0 MUST split predecessor_chain -> revoked -> ARTIFACT_POLICY_DENIED (kills L15722).", module="artifact-notarization", normalize_chain=False)

    # 11) L15693 (head_cp has wrong issuer when cp != head_cp -> CHAIN_FRAME_INVALID), L15906 (cp.seq > head.seq -> CHAIN_FRAME_INVALID), L15897 (cp in terminal TEA ep1, head at ep2, ep1 NOT in journal -> CHAIN_FRAME_INVALID), L15908 (pre-TEA cp same seq & sid as pred_term, different txid -> CHAIN_FRAME_INVALID)!
    eco_m2 = bd11._build_log_ecosystem("d26m-s12f-ltm2", role="notary", with_4_checkpoints=False)
    ch_m2 = copy.deepcopy(eco_m2["chain_at_cp2"])
    rm.normalize_chain_fixture(ch_m2)
    other_iss_p = {**copy.deepcopy(eco_m2["cp2_env"]["payload"]), "issuer": {**copy.deepcopy(eco_m2["iss_role_pin"]), "name": "id/wrong-head-iss"}}
    other_iss_e = sl.sign_envelope(other_iss_p, [eco_m2["iss_role"]["sk"]])
    add("d26m-s12f-lt-head-wrong-issuer-refuse", ["SL-CONT-012"], "notary_act", {"chain": copy.deepcopy(ch_m2), "log_ctx": {"batch_proof": eco_m2["b1_proof"], "checkpoint": eco_m2["cp1_env"], "checkpoint_txid": eco_m2["cp1_tx"], "head_checkpoint": other_iss_e, "head_checkpoint_txid": eco_m2["cp2_tx"], "smt_proof": sl.smt_prove({}, eco_m2["denial_key"])}, "notary": eco_m2["item_env"]}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-08: Non-head log_ctx whose head_checkpoint issuer mismatches item issuer MUST refuse CHAIN_FRAME_INVALID before journal mutation (kills L15693).", normalize_chain=False)

    # L15886/L15895: (cp_seq > head_seq fork is covered in Suite 32; keep positive terminal TEA anchor ADMIT case here)
    pt11 = _mk_pt_notary_fx("l15897", item_ep_idx=1)
    tea_ep1_term = {"ancestor_log_ids": [pt11["eps"][0]["log_id"]], "checkpoint_state_id": pt11["eps"][1]["sid"], "checkpoint_txid": pt11["eps"][1]["cp_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": pt11["eps"][1]["gen_op"], "handover_next_policy": pt11["ho"]["seal_pol"], "handover_next_vout": 1, "issuer_name": pt11["ho"]["iss_name"], "issuer_registration": pt11["ho"]["iss_reg"], "log_id": pt11["eps"][1]["log_id"], "log_root_height": pt11["l0_h"], "predecessor_log_id": pt11["eps"][0]["log_id"], "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "root_log_id": pt11["eps"][0]["log_id"], "seq": 1, "terminal": True}
    add("d26m-s12f-lt-term-tea-epoch-cp-admit", ["SL-CONT-012"], "notary_act", {"chain": pt11["ch"], "log_ctx": {"batch_proof": pt11["bp_na"], "checkpoint": pt11["eps"][1]["cp_env"], "checkpoint_txid": pt11["eps"][1]["cp_tx"], "head_checkpoint": pt11["eps"][2]["cp_env"], "head_checkpoint_txid": pt11["eps"][2]["cp_tx"], "smt_proof": sl.smt_prove({}, pt11["dk_na"])}, "notary": pt11["na_env"], "trusted_epoch_anchor": tea_ep1_term}, "ADMIT", None, "D26-FIX-05: Item checkpoint matching terminal TEA epoch anchor MUST ADMIT via eff_anchor.", normalize_chain=False)

    # =========================================================================
    # 12f-3: Fed/Grant preauth (L23779, L23906, L19218, L19272)
    # (Note: Fraud Mode 2/3 L14882/L15074 & Mig bad-dest-wire L23155 are schema-shadowed -> covered in self_test Suite 32!)
    # =========================================================================

    # Fed preauth missing disclosure_fields (L23779) & empty local_executor_name (L23906)
    fx_ff1 = mc6._mk_fed_fx("d26m-s12f-ff1")
    sp_ff1 = fx_ff1["_gp"]["revocation"]["seal"]
    sp_ff1_tx = _h32("d26m-s12f-ff1sp")
    fx_ff1["chain"]["txs"][sp_ff1["txid"]]["outputs"][str(sp_ff1["vout"])]["spent_by_txid"] = sp_ff1_tx
    fx_ff1["chain"]["txs"][sp_ff1_tx] = {"confirmed_height": 749999, "inputs": [rm.make_policy_input(sp_ff1["txid"], sp_ff1["vout"], sp_ff1["script_policy"])], "outputs": {}}
    rm.normalize_chain_fixture(fx_ff1["chain"])
    # Missing disclosure_fields in policy -> pii_disclosure_digest raises ValueError/TypeError -> L23779 -> closures_delta == 0!
    pol_ff1_nodf = {k: v for k, v in fx_ff1["policy"].items() if k != "disclosure_fields"}
    pctx_ff1 = {**copy.deepcopy(fx_ff1["peer_ctx"]), "approval_command": sl.sign_envelope({"arguments": {"brief_sha256": _h32("d26m-s12f-br"), "run_id": "r1"}, "command": "agent-dispatch", "exp": int(fx_ff1["chain"]["now"]) + 300, "genesis": GENESIS_MAIN, "iat": int(fx_ff1["chain"]["now"]) - 10, "level": 2, "network": "main", "nonce": _h32("d26m-s12f-ffn"), "owner": "id/alice", "target_executor": fx_ff1["policy"]["local_executor_name"], "type": "seallink-owner-command/1"}, [fx_ff1["_alice_gr"]["sk"]]), "phase": "pii_disclosure", "route_hops": [{"actor": "id/peer-b", "role": "counterparty"}]}
    add("d26m-s12f-fed-preauth-no-df-no-poison", ["SL-SERV-004", "SL-GRNT-008"], "multi_step_journal", {"journal": {"journal_id": _h32("d26m-s12f-jff1")}, "steps": [{"chain": copy.deepcopy(fx_ff1["chain"]), "expect_closures_delta": 0, "grant": fx_ff1["grant"], "kind": "federation", "label": "no-df", "peer_ctx": pctx_ff1, "policy": pol_ff1_nodf, "want_refusal": "SEAL_SPENT", "want_verdict": "REFUSE"}]}, "ADMIT", None, "D26-FIX-15: Fed Phase-2 spent-seal refusal with missing policy.disclosure_fields MUST NOT persist closure (kills L23779).", module="federated-screening", normalize_chain=False)

    pol_ff_emp = {**copy.deepcopy(fx_ff1["policy"]), "local_executor_name": ""}
    add("d26m-s12f-fed-empty-le-name-refuse", ["SL-SERV-004"], "federation", {"chain": copy.deepcopy(fx_ff1["chain"]), "grant": fx_ff1["grant"], "journal": {"journal_id": _h32("d26m-s12f-jffe")}, "peer_ctx": fx_ff1["peer_ctx"], "policy": pol_ff_emp}, "REFUSE", "FEDERATION_POLICY_DENIED", "D26-FIX-16: Federation policy with empty string local_executor_name MUST refuse FEDERATION_POLICY_DENIED (kills L23906 or->and).", module="federated-screening", normalize_chain=False)

    # Grant preauth: executor_ref with missing provider_of name (L19218) & depth-2 [root, leaf_without_parent] (L19272) -> closures_delta == 0!
    fx_gp1 = rm._base_invocation_fixture()
    gp_sp1 = fx_gp1["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
    gp_sp1_tx = _h32("d26m-s12f-gp1sp")
    ch_gp1 = copy.deepcopy(fx_gp1["chain"])
    ch_gp1["txs"][gp_sp1["txid"]]["outputs"][str(gp_sp1["vout"])]["spent_by_txid"] = gp_sp1_tx
    ch_gp1["txs"][gp_sp1_tx] = {"confirmed_height": 749999, "inputs": [rm.make_policy_input(gp_sp1["txid"], gp_sp1["vout"], gp_sp1["script_policy"])], "outputs": {}}
    rm.normalize_chain_fixture(ch_gp1)
    # 1) executor_ref provider_of="id/missing-host" (different from iss_pin -> calls resolve_name("id/missing-host") -> fails -> L19218!)
    gp_er_p = {k: v for k, v in copy.deepcopy(fx_gp1["bundle"]["grants"][0]["payload"]).items() if k != "executor"}
    gp_er_p["executor_ref"] = {"label": "primary", "provider_of": "id/missing-host", "service_type": "mail"}
    fx_gp1_er = {"bundle": copy.deepcopy(fx_gp1["bundle"]), "chain": copy.deepcopy(ch_gp1), "invocation": copy.deepcopy(fx_gp1["invocation"]), "_keys": fx_gp1["_keys"]}
    rm._reanchor_grant(fx_gp1_er, gp_er_p, signer_sk=fx_gp1["_keys"]["alice_gr"]["sk"])
    _itx_er = fx_gp1_er["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    if "0" in fx_gp1_er["chain"]["txs"][_itx_er].get("outputs", {}):
        fx_gp1_er["chain"]["txs"][_itx_er]["outputs"]["0"]["script_pubkey_hex"] = fx_gp1_er["chain"]["txs"][_itx_er]["opreturn_hex"]
    inv_er = sl.sign_envelope({**copy.deepcopy(fx_gp1_er["invocation"]["payload"]), "nonce": _h32("d26m-s12f-errq")}, [fx_gp1["_keys"]["agent_req"]["sk"]])
    add("d26m-s12f-grant-eref-missing-provof-no-poison", ["SL-GRNT-008"], "multi_step_journal", {"journal": {"journal_id": _h32("d26m-s12f-jger")}, "steps": [{"actual_message_meta": fx_gp1["actual_message_meta"], "bundle": fx_gp1_er["bundle"], "chain": fx_gp1_er["chain"], "executor_cfg": fx_gp1["executor_cfg"], "expect_closures_delta": 0, "invocation": inv_er, "kind": "invocation", "label": "eref-missing", "want_refusal": "SEAL_SPENT", "want_verdict": "REFUSE"}]}, "ADMIT", None, "D26-FIX-15: Grant with unresolvable executor_ref.provider_of MUST NOT persist spent-seal closure (kills L19218).", normalize_chain=False)
    # 2) Depth-2 bundle [root_grant_with_delegate_and_0x0b, second_depth1_grant_without_parent] -> hits CRED_ISSUER_CLOSED (Step 5.5) while leaf_grant is not root_grant AND "parent" not in leaf_gp -> _backing_grant_preauth_ok returns False (closures_delta == 0, kills L19272 or->and!)
    del_k_g2, del_cs_g2 = _kp("d26m-s12f-d2k"), _kp("d26m-s12f-d2cs")
    rrule_g2 = {"mode": "exact_name", "name": "id/alice", "owner_policy": copy.deepcopy(fx_gp1["_alice_owner_pol"]), "registration": copy.deepcopy(fx_gp1["_alice_reg"])}
    gp_r2_p = {**copy.deepcopy(fx_gp1["bundle"]["grants"][0]["payload"]), "delegate": {"child_seal_key": del_cs_g2["comp"], "groups": [{"ranges": [{"count": 1, "first": 0, "script_policy": {"kind": "key", "pk": del_cs_g2["comp"]}, "txid": _h32("d26m-s12f-d2rng")}], "template": {"capabilities": copy.deepcopy(fx_gp1["bundle"]["grants"][0]["payload"]["capabilities"]), "executor": copy.deepcopy(fx_gp1["bundle"]["grants"][0]["payload"]["executor"]), "notary_mode": "none", "recipient_rule": rrule_g2}}], "key": del_k_g2["xonly"], "pools": []}}
    ch_g2_0b = copy.deepcopy(fx_gp1["chain"])
    man_h_g2 = sl.content_addr(fx_gp1["_alice_man"])
    al_val_g2 = {"link": {"grant": fx_gp1["_keys"]["alice_gr"]["xonly"]}, "m": {"h": man_h_g2, "s": 1}}
    nh_g2_0 = sv.make_name_history("id/alice", fx_gp1["_alice_reg"], fx_gp1["_alice_owner_pol"], al_val_g2, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    brk_g2 = {"compromised_policy": {"m": 1, "pks": [fx_gp1["_keys"]["alice_gr"]["xonly"]]}, "genesis": GENESIS_MAIN, "h_c": 749000, "issuer": {"name": "id/alice", "registration": fx_gp1["_alice_reg"]}, "name_input": {"txid": nh_g2_0["updates"][-1]["txid"], "vout": 0}, "role": "grant", "type": "seallink-credential-break/1"}
    ch_g2_0b["names"]["id/alice"] = sv.make_name_history("id/alice", fx_gp1["_alice_reg"], fx_gp1["_alice_owner_pol"], al_val_g2, first_height=748000, update_height=749000, firstupdate_self_funded=True, extra_updates=[{"confirmed_height": 749995, "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_g2).hex(), 0x00, h_c=749000).hex(), "txid": _h32("d26m-s12f-d2brk"), "value": al_val_g2}])
    rm.normalize_chain_fixture(ch_g2_0b)
    fx_gp1_r2 = {"bundle": copy.deepcopy(fx_gp1["bundle"]), "chain": ch_g2_0b, "invocation": copy.deepcopy(fx_gp1["invocation"]), "_keys": fx_gp1["_keys"]}
    rm._reanchor_grant(fx_gp1_r2, gp_r2_p, signer_sk=fx_gp1["_keys"]["alice_gr"]["sk"])
    itx_r2 = fx_gp1_r2["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    if "0" in fx_gp1_r2["chain"]["txs"][itx_r2].get("outputs", {}):
        fx_gp1_r2["chain"]["txs"][itx_r2]["outputs"]["0"]["script_pubkey_hex"] = fx_gp1_r2["chain"]["txs"][itx_r2]["opreturn_hex"]
    gp_l2_p = {**copy.deepcopy(fx_gp1["bundle"]["grants"][0]["payload"]), "not_before_height": int(fx_gp1["bundle"]["grants"][0]["payload"]["not_before_height"]) + 1}
    gp_l2_e = sl.sign_envelope(gp_l2_p, [fx_gp1["_keys"]["alice_gr"]["sk"]])
    b_d2x = {**copy.deepcopy(fx_gp1_r2["bundle"]), "grants": [fx_gp1_r2["bundle"]["grants"][0], gp_l2_e]}
    inv_d2x = sl.sign_envelope({**copy.deepcopy(fx_gp1_r2["invocation"]["payload"]), "nonce": _h32("d26m-s12f-d2xrq"), "proof_path": [{"grant_id": sl.object_id(gp_r2_p), "issuance_txid": itx_r2}, {"grant_id": sl.object_id(gp_l2_p), "issuance_txid": itx_r2}]}, [fx_gp1["_keys"]["agent_req"]["sk"]])
    add("d26m-s12f-grant-depth2-leaf-no-parent-no-poison", ["SL-GRNT-008"], "multi_step_journal", {"journal": {"journal_id": _h32("d26m-s12f-jd2x")}, "steps": [{"actual_message_meta": fx_gp1["actual_message_meta"], "bundle": b_d2x, "chain": fx_gp1_r2["chain"], "executor_cfg": fx_gp1["executor_cfg"], "expect_closures_delta": 0, "invocation": inv_d2x, "kind": "invocation", "label": "d2-no-parent", "want_refusal": "CRED_ISSUER_CLOSED", "want_verdict": "REFUSE"}]}, "ADMIT", None, "D26-FIX-15: 2-grant bundle whose leaf omits parent MUST fail _backing_grant_preauth_ok without poisoning journal on 0x0b closure (kills L19272 or->and).", normalize_chain=False)

    # =========================================================================
    # 12f-4: High-ROI 2-for-1 Untouched + Tier-2 SPV Jackpots
    # =========================================================================
    # 1) Artifact ticket: dotdot prefix (L16144 x2), duplicate (issuer_pin, prefix) (L16146), & dotdot release_floor (L16150 x2) -> ARTIFACT_POLICY_DENIED!
    eco_tkf = bd11._build_log_ecosystem("d26m-s12f-tk", role="notary", with_4_checkpoints=False)
    ch_tkf = copy.deepcopy(eco_tkf["chain_at_cp1"])
    rm.normalize_chain_fixture(ch_tkf)
    art_tkf = eco_tkf["item_env"]["payload"]["details"]["artifact_identity"]
    tid_tkf = sl.artifact_target_id(art_tkf)
    tk_f_env = {"artifact_identity": art_tkf, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"act_smt_proof": sl.smt_prove({}, eco_tkf["denial_key"]), "batch_proof": eco_tkf["b1_proof"], "checkpoint": eco_tkf["cp1_env"], "checkpoint_txid": eco_tkf["cp1_tx"], "notary_act": eco_tkf["item_env"], "target_smt_proof": sl.smt_prove({}, f"target:{tid_tkf}|*")}], "target_sha256": tid_tkf, "type": "seallink-ticket/1"}
    tri_pin_f = {"name": eco_tkf["iss_name"], "registration": eco_tkf["iss_reg"]}
    base_gp_tkf = {"allow_reinstatement": False, "mode": "standard", "quorum_m": 1, "required_claims": ["seallink.org/build-repro"], "trusted_notaries": [{"notary_pin": tri_pin_f}], "trusted_release_issuers": [{"allowed_product_prefixes": ["org/app/"], "issuer_pin": tri_pin_f}]}
    add("d26m-s12f-ticket-dup-rel-issuer-prefix-refuse", ["SL-ARTF-004"], "artifact_ticket", {"chain": copy.deepcopy(ch_tkf), "policy": {**copy.deepcopy(base_gp_tkf), "trusted_release_issuers": [{"allowed_product_prefixes": ["org/app/"], "issuer_pin": tri_pin_f}, {"allowed_product_prefixes": ["org/app/"], "issuer_pin": tri_pin_f}]}, "ticket": copy.deepcopy(tk_f_env)}, "REFUSE", "ARTIFACT_POLICY_DENIED", "D26-FIX-19: Duplicate (issuer_pin, prefix) across trusted_release_issuers MUST refuse ARTIFACT_POLICY_DENIED (kills L16146).", module="artifact-notarization", normalize_chain=False)

    # 2) Tier-2 SPV: next_cursor mismatched owner_policy SPK (heights 1, 2 with matching trusted_checkpoint at height 1!) -> TICKET_PROOF_INVALID (kills L17482 T + L17483 x2!)
    k_tf1, k_tf2 = _kp("d26m-s12f-t1"), _kp("d26m-s12f-t2")
    pol_tf1, pol_tf2 = {"kind": "key", "pk": k_tf1["comp"]}, {"kind": "key", "pk": k_tf2["comp"]}
    hdr0_f = bd13._mine_regtest_hdr(1, b"\x00" * 32, bytes.fromhex(GENESIS_REGTEST)[::-1], 1795219900)
    h0_f = sl.sha256(sl.sha256(hdr0_f))
    pr_tf1, hdr_tf1 = bd11._build_synthetic_spv_proof("d26m-s12f-tf1", pol_tf1, [k_tf1["sk"]], "id/d26m-s12f-t", "{}", block_height=1, op_kind="NAME_FIRSTUPDATE", new_owner_pol=pol_tf1, prev_block_hash_le=h0_f, block_time=1795220000, sighash_byte=0x01)
    h_tf1 = sl.sha256(sl.sha256(hdr_tf1))
    pr_tf2, hdr_tf2 = bd11._build_synthetic_spv_proof("d26m-s12f-tf2", pol_tf1, [k_tf1["sk"]], "id/d26m-s12f-t", "{}", block_height=2, op_kind="NAME_UPDATE", new_owner_pol=pol_tf1, prev_raw_override=bytes.fromhex(pr_tf1["tx_hex"]), prev_vout=0, prev_block_hash_le=h_tf1, block_time=1795220060, sighash_byte=0x01)
    h_tf2 = sl.sha256(sl.sha256(hdr_tf2))
    tx1_tf = sl.parse_raw_tx(bytes.fromhex(pr_tf1["tx_hex"]))["txid"]
    tx2_tf = sl.parse_raw_tx(bytes.fromhex(pr_tf2["tx_hex"]))["txid"]
    pg_bad_nc = {**bd13._mk_t2_page("id/d26m-s12f-t", [pr_tf1, pr_tf2], headers=[{"header_hex": hdr_tf1.hex(), "height": 1}, {"header_hex": hdr_tf2.hex(), "height": 2}], has_more=True), "genesis": GENESIS_REGTEST, "next_cursor": {"custody_broken": False, "entries_seen": 2, "h_seg": 1, "height": 2, "last_block_hash": h_tf2[::-1].hex(), "last_tx_index": 1, "name": "id/d26m-s12f-t", "owner_policy": pol_tf2, "registration": {"txid": tx1_tf, "vout": 0}, "registration_height": 1, "tip_value_validated": True, "txid": tx2_tf, "vout": 0, "writer_verified": True}}
    add("d26m-s12f-t2-next-cursor-wrong-spk-refuse", ["SL-ARTF-005"], "tier2_name_history", {"current_time": 1795220120, "expected_owner_policy": pol_tf1, "page": pg_bad_nc, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": {"block_hash": h_tf1[::-1].hex(), "epoch_start_time": 1795220000, "height": 1, "nbits_hex": "207fffff", "recent_11_times": [1795219900, 1795220000]}}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-12: Tier-2 next_cursor.owner_policy SPK mismatching verified_updates[-1] MUST refuse TICKET_PROOF_INVALID (kills L17482 & L17483 x2).", module="artifact-notarization")

    # 3) Root grant delegate template/R-85 exceeding contract machine_terms (L20558 x2, L20561 x2 -> CONTRACT_TERMS_MISMATCH)!
    for tag_dc, bad_kind_dc in [("tmpl-cap", "tmpl"), ("r85-pool", "r85")]:
        fx_dc = rm._contract_fx()
        del_k_dc = _kp(f"d26m-s12f-dk-{tag_dc}")
        del_cs_dc = _kp(f"d26m-s12f-dcs-k-{tag_dc}")
        gp_dc = copy.deepcopy(fx_dc["bundle"]["grants"][0]["payload"])
        base_rng_dc = [{"count": 1, "first": 0, "script_policy": {"kind": "key", "pk": del_cs_dc["comp"]}, "txid": _h32(f"d26m-s12f-drng-{tag_dc}")}]
        if bad_kind_dc == "tmpl":
            tmpl_caps_dc = [{"action": "mail/list", "quotas": [{"kind": "seallink/count", "max": "1", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}], "target": "station:id/station-a:slot1"}]
            pools_dc = [{"kind": "seallink/count", "max": "1", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}]
        else:
            tmpl_caps_dc = [{"action": "agent/session", "quotas": [{"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}], "target": "station:id/station-a:slot1"}]
            pools_dc = [{"kind": "seallink/count", "max": "10", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}]
        rrule_dc = {"mode": "exact_name", "name": "id/alice", "owner_policy": copy.deepcopy(fx_dc["_alice_owner_pol"]), "registration": copy.deepcopy(fx_dc["_alice_reg"])}
        gp_dc["delegate"] = {"child_seal_key": del_cs_dc["comp"], "groups": [{"ranges": base_rng_dc, "template": {"capabilities": tmpl_caps_dc, "executor": copy.deepcopy(gp_dc["executor"]), "notary_mode": "none", "recipient_rule": rrule_dc}}], "key": del_k_dc["xonly"], "pools": pools_dc}
        rm._reanchor_grant(fx_dc, gp_dc, signer_sk=fx_dc["_keys"]["alice_gr"]["sk"])
        _itx_dc = fx_dc["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        if "0" in fx_dc["chain"]["txs"][_itx_dc].get("outputs", {}):
            fx_dc["chain"]["txs"][_itx_dc]["outputs"]["0"]["script_pubkey_hex"] = fx_dc["chain"]["txs"][_itx_dc]["opreturn_hex"]
        inv_dc_e = sl.sign_envelope({**copy.deepcopy(fx_dc["invocation"]["payload"]), "nonce": _h32(f"d26m-s12f-dcr-{tag_dc}")}, [fx_dc["_keys"]["agent_req"]["sk"]])
        rm.normalize_chain_fixture(fx_dc["chain"])
        add(f"d26m-s12f-contract-del-{tag_dc}-exceeds-refuse", ["SL-CONT-003"], "invocation", {"actual_message_meta": fx_dc["actual_message_meta"], "bundle": fx_dc["bundle"], "chain": fx_dc["chain"], "executor_cfg": fx_dc["executor_cfg"], "invocation": inv_dc_e, "journal": {"journal_id": _h32(f"d26m-s12f-jdc-{tag_dc}")}}, "REFUSE", "CONTRACT_TERMS_MISMATCH", f"D26-FIX-19: Root grant delegate ({tag_dc}) exceeding contract machine_terms MUST refuse CONTRACT_TERMS_MISMATCH (kills L20558/L20561 x2).", normalize_chain=False)

    # 4) (Note: _verify_issuance_anchor_live L22130/L22144 temporal future-spend / pre-firstupdate checks are covered cleanly in self_test Suite 32!)

    # 5) Federation 2-for-1s: L24051 x2 (bad sig + unrelated origin_bundle -> WIRE_SIGNATURE), L24126 x2 (missing link.grant -> NAME_ROLE_CHANGED), L24127 x2 (rotated grant + 3rd-key sig -> WIRE_SIGNATURE), L24215 x2 (external_mutation cap -> FEDERATION_POLICY_DENIED)!
    fx_fe1 = mc6._mk_fed_fx("d26m-s12f-fe1")
    rm.normalize_chain_fixture(fx_fe1["chain"])
    k_fe_bad = _kp("d26m-s12f-febad")
    g_fe1_bad = sl.sign_envelope(fx_fe1["_gp"], [k_fe_bad["sk"]])
    of_fe1 = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_fe1["origin_bundle"], of_fe1["chain"])
    add("d26m-s12f-fed-badsig-unrelated-ob-refuse", ["SL-SERV-004"], "federation", {"chain": copy.deepcopy(fx_fe1["chain"]), "grant": g_fe1_bad, "journal": {"journal_id": _h32("d26m-s12f-jfe1")}, "peer_ctx": {**copy.deepcopy(fx_fe1["peer_ctx"]), "issuer_origin_bundle": of_fe1["origin_bundle"]}, "policy": fx_fe1["policy"]}, "REFUSE", "WIRE_SIGNATURE", "D26-FIX-19: Unauthenticated federation grant with unrelated issuer_origin_bundle MUST refuse WIRE_SIGNATURE (kills L24021 x2).", module="federated-screening", normalize_chain=False)

    fx_fe2 = mc6._mk_fed_fx("d26m-s12f-fe2")
    ch_fe2 = copy.deepcopy(fx_fe2["chain"])
    ch_fe2["names"]["id/alice"] = sv.make_name_history("id/alice", fx_fe2["_alice_reg"], fx_fe2["_alice_pol"], {}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    rm.normalize_chain_fixture(ch_fe2)
    add("d26m-s12f-fed-missing-link-grant-refuse", ["SL-SERV-004"], "federation", {"chain": ch_fe2, "grant": fx_fe2["grant"], "journal": {"journal_id": _h32("d26m-s12f-jfe2")}, "peer_ctx": fx_fe2["peer_ctx"], "policy": fx_fe2["policy"]}, "REFUSE", "NAME_ROLE_CHANGED", "D26-FIX-19: Federation grant whose issuer removed link.grant at both recent_block and tip MUST refuse NAME_ROLE_CHANGED (kills L24126 x2).", module="federated-screening", normalize_chain=False)

    fx_fe3 = mc6._mk_fed_fx("d26m-s12f-fe3")
    ch_fe3 = copy.deepcopy(fx_fe3["chain"])
    k_fe3_rot, k_fe3_3rd = _kp("d26m-s12f-fe3r"), _kp("d26m-s12f-fe3t")
    rb_fe3 = int(ch_fe3["blocks"][fx_fe3["_gp"]["recent_block"]])
    ch_fe3["names"]["id/alice"] = sv.make_name_history("id/alice", fx_fe3["_alice_reg"], fx_fe3["_alice_pol"], {"link": {"grant": fx_fe3["_alice_gr"]["xonly"]}}, first_height=748000, update_height=rb_fe3 - 5, firstupdate_self_funded=True, extra_updates=[{"confirmed_height": rb_fe3 + 2, "txid": _h32("d26m-s12f-fe3-u"), "value": {"link": {"grant": k_fe3_rot["xonly"]}}}])
    rm.normalize_chain_fixture(ch_fe3)
    g_fe3_3rd = sl.sign_envelope(fx_fe3["_gp"], [k_fe3_3rd["sk"]])
    add("d26m-s12f-fed-rotated-grant-third-key-refuse", ["SL-SERV-004"], "federation", {"chain": ch_fe3, "grant": g_fe3_3rd, "journal": {"journal_id": _h32("d26m-s12f-jfe3")}, "peer_ctx": fx_fe3["peer_ctx"], "policy": fx_fe3["policy"]}, "REFUSE", "WIRE_SIGNATURE", "D26-FIX-19: Federation grant signed by unknown 3rd key after link.grant rotation MUST refuse WIRE_SIGNATURE (kills L24127 x2).", module="federated-screening", normalize_chain=False)

    fx_fe4 = mc6._mk_fed_fx("d26m-s12f-fe4")
    gp_fe4 = {**copy.deepcopy(fx_fe4["_gp"]), "capabilities": [{"action": "mail/send", "quotas": [{"kind": "seallink/count", "max": "1", "resource": "mail/messages", "unit": "messages", "window": "term"}], "target": "mailbox:id/alice:work"}]}
    g_fe4 = sl.sign_envelope(gp_fe4, [fx_fe4["_alice_gr"]["sk"]])
    ch_fe4 = copy.deepcopy(fx_fe4["chain"])
    itx_fe4 = fx_fe4["peer_ctx"]["issuance_txid"]
    ch_fe4["txs"][itx_fe4]["opreturn_hex"] = sl.encode_opreturn(0x01, mc6._iss_digest(g_fe4)).hex()
    rm.normalize_chain_fixture(ch_fe4)
    add("d26m-s12f-fed-external-mut-cap-refuse", ["SL-SERV-004"], "federation", {"chain": ch_fe4, "grant": g_fe4, "journal": {"journal_id": _h32("d26m-s12f-jfe4")}, "peer_ctx": fx_fe4["peer_ctx"], "policy": fx_fe4["policy"]}, "REFUSE", "FEDERATION_POLICY_DENIED", "D26-FIX-19: Federation grant carrying external_mutation capability (mail/send) MUST refuse FEDERATION_POLICY_DENIED (kills L24215 x2).", module="federated-screening", normalize_chain=False)

    # =========================================================================
    # 12f-5: Ultra-compact logic + RR + WC cushion (+16 kills: L4323/4324, L4360, L4364, L18541, L18567, L18675, L19577, L24326!)
    # =========================================================================
    # 1) resolve_name L4323 (logic) + L4324 (RR+WC): matching name_bytes but mismatched trailing_script_pubkey -> CHAIN_SCRIPT_UNSUPPORTED!
    ch_rn1 = copy.deepcopy(fx_o1["chain"])
    k_rn_a, k_rn_b = _kp("d26m-s12f-rna"), _kp("d26m-s12f-rnb")
    nh_rn1 = sv.make_name_history("id/d26m-s12f-rn1", {"txid": _h32("d26m-s12f-rn1r"), "vout": 0}, {"kind": "key", "pk": k_rn_a["comp"]}, {}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    nh_rn1["updates"][-1]["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy({"kind": "key", "pk": k_rn_b["comp"]})[0], name=b"id/d26m-s12f-rn1", value=b"{}").hex()
    ch_rn1["names"]["id/d26m-s12f-rn1"] = nh_rn1
    rm.normalize_chain_fixture(ch_rn1)
    add("d26m-s12f-rn-mismatched-trailing-spk-refuse", ["SL-IDEN-001"], "name_resolve", {"chain": ch_rn1, "name": "id/d26m-s12f-rn1"}, "REFUSE", "CHAIN_SCRIPT_UNSUPPORTED", "D26-FIX-19: Name update whose output_script_hex trailing SPK mismatches owner_policy MUST refuse CHAIN_SCRIPT_UNSUPPORTED (kills L4323/L4324).", normalize_chain=False)

    # 2) resolve_name L4360 (duplicate JSON key -> WIRE_DUPLICATE) & L4364 (case-colliding "Link" key -> WIRE_DUPLICATE)!
    for tag_dup, raw_v_dup in [("dup-key", b'{"link":{},"link":{}}'), ("casefold-link", b'{"Link":{}}')]:
        ch_dup = copy.deepcopy(fx_o1["chain"])
        nm_dup = f"id/d26m-s12f-{tag_dup}"
        nh_dup = sv.make_name_history(nm_dup, {"txid": _h32(f"d26m-s12f-r-{tag_dup}"), "vout": 0}, {"kind": "key", "pk": k_rn_a["comp"]}, {}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        nh_dup["updates"][-1]["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy({"kind": "key", "pk": k_rn_a["comp"]})[0], name=nm_dup.encode("utf-8"), value=raw_v_dup).hex()
        ch_dup["names"][nm_dup] = nh_dup
        rm.normalize_chain_fixture(ch_dup)
        add(f"d26m-s12f-rn-{tag_dup}-refuse", ["SL-IDEN-001"], "name_resolve", {"chain": ch_dup, "name": nm_dup}, "REFUSE", "WIRE_DUPLICATE", f"D26-FIX-19: Name update value with {tag_dup} MUST refuse WIRE_DUPLICATE (kills L4360/L4364).", normalize_chain=False)

    # 3) verify_statement L18541 (origin_bundles_by_oid only -> ADMIT)!
    of_stf = rm._base_origin_fixture()
    _activate_slot2(of_stf)
    rm.ensure_guardian_assent_anchors(of_stf["origin_bundle"], of_stf["chain"])
    rm.normalize_chain_fixture(of_stf["chain"])
    oid_stf = sl.object_id(of_stf["origin_bundle"]["origin"]["payload"])
    w_nm_f = of_stf["origin_bundle"]["name_binding"]["name"]
    w_op_f = of_stf["origin_bundle"]["name_binding"]["owner_policy"]
    w_rg_f = of_stf["origin_bundle"]["name_binding"]["registration"]
    w_sub_stf = {"peer": {"name": "id/peer-stf", "owner_policy": {"kind": "key", "pk": k_d2["comp"]}, "registration": {"txid": _h32("d26m-s12f-stfp"), "vout": 0}}, "relation": "contact"}
    stf_p = {"genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": oid_stf, "revision": 1, "ward_name": w_nm_f}, "issuer": {"name": w_nm_f, "owner_policy": w_op_f, "registration": w_rg_f}, "network": "main", "not_after": int(of_stf["chain"]["now"]) + 3600, "not_before": int(of_stf["chain"]["now"]) - 60, "seq": 1, "statement_kind": "identity-link", "subject": w_sub_stf, "type": "seallink-statement/1"}
    stf_ok = {"guardian_approvals": [
        {"guardian_name": of_stf["origin_bundle"]["guardian_records"][0]["payload"]["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(stf_p, 1, of_stf["origin_bundle"]["guardian_records"][0]["payload"]["guardian"]["name"]), of_stf["_keys"]["g1_gr"]), "slot": 1},
        {"guardian_name": of_stf["origin_bundle"]["guardian_records"][1]["payload"]["guardian"]["name"], "revision": 1, "signatures": _sig_set(sl.guardian_approval_digest(stf_p, 2, of_stf["origin_bundle"]["guardian_records"][1]["payload"]["guardian"]["name"]), of_stf["_keys"]["g2_gr"]), "slot": 2},
    ], "payload": stf_p}
    add("d26m-s12f-stmt-ward-by-oid-map-admit", ["SL-ORIG-005"], "statement", {"chain": copy.deepcopy(of_stf["chain"]), "journal": {"journal_id": _h32("d26m-s12f-jst1")}, "origin_bundles_by_oid": {oid_stf: copy.deepcopy(of_stf["origin_bundle"])}, "statement": stf_ok, "trusted_origin_issuer_pins": of_stf["trusted_origin_issuer_pins"]}, "ADMIT", None, "D26-FIX-19: Ward statement resolved exclusively via origin_bundles_by_oid (no top-level origin_bundle) MUST ADMIT (kills L18541 or->and).", normalize_chain=False)

    # 4) verify_statement L18675: explicit expected_policy={"alg": "bip340", ...} on 0x0b(role="grant")-broken name -> CRED_ISSUER_CLOSED!
    ch_st0b = copy.deepcopy(fx_o1["chain"])
    k_st0b_n = _kp("d26m-s12f-st0b-n")
    nh_st0b0 = sv.make_name_history("id/alice", fx_o1["_alice_reg"], fx_o1["_alice_owner_pol"], {"link": {"grant": fx_o1["_keys"]["alice_gr"]["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    brk_st0b = {"compromised_policy": {"m": 1, "pks": [fx_o1["_keys"]["alice_gr"]["xonly"]]}, "genesis": GENESIS_MAIN, "h_c": 749000, "issuer": {"name": "id/alice", "registration": fx_o1["_alice_reg"]}, "name_input": {"txid": nh_st0b0["updates"][-1]["txid"], "vout": 0}, "role": "grant", "type": "seallink-credential-break/1"}
    ch_st0b["names"]["id/alice"] = sv.make_name_history("id/alice", fx_o1["_alice_reg"], fx_o1["_alice_owner_pol"], {"link": {"grant": fx_o1["_keys"]["alice_gr"]["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True, extra_updates=[{"confirmed_height": ch_st0b["tip_height"], "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_st0b).hex(), 0x00, h_c=749000).hex(), "txid": _h32("d26m-s12f-st0b-u"), "value": {"link": {"grant": k_st0b_n["xonly"]}}}])
    rm.normalize_chain_fixture(ch_st0b)
    stmt_tb_b340 = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": {"name": "id/alice", "owner_policy": fx_o1["_alice_owner_pol"], "registration": fx_o1["_alice_reg"]}, "network": "main", "not_after": int(ch_st0b["now"]) + 3600, "not_before": int(ch_st0b["now"]) - 60, "seq": 1, "statement_kind": "transport-binding", "subject": {"endpoint": "https://b340.example.org", "key_alg": "sha256-spki", "key_hex": _h32("d26m-s12f-b340-spki"), "transport": "https-tls-spki"}, "type": "seallink-statement/1"}, [fx_o1["_keys"]["alice_gr"]["sk"]])
    add("d26m-s12f-stmt-explicit-bip340-alg-0b-refuse", ["SL-IDEN-005"], "statement", {"chain": ch_st0b, "expected_policy": {"alg": "bip340", "m": 1, "pks": [fx_o1["_keys"]["alice_gr"]["xonly"]]}, "journal": {"journal_id": _h32("d26m-s12f-jst3")}, "statement": stmt_tb_b340}, "REFUSE", "CRED_ISSUER_CLOSED", "D26-FIX-19: Statement with explicit expected_policy.alg='bip340' on 0x0b(role='grant')-broken name MUST refuse CRED_ISSUER_CLOSED (kills L18675).", normalize_chain=False)

    # 5) admit_and_reserve L19577 (matching network='main', wrong genesis -> CHAIN_MISMATCH) & Fed Phase-2 L24326 (peer_id != rcpt_f.name -> FEDERATION_POLICY_DENIED)!
    inv_wgen = sl.sign_envelope({**copy.deepcopy(fx_o1["invocation"]["payload"]), "genesis": _h32("d26m-s12f-wrong-gen"), "nonce": _h32("d26m-s12f-wgn")}, [fx_o1["_keys"]["agent_req"]["sk"]])
    add("d26m-s12f-inv-wrong-genesis-same-net-refuse", ["SL-LDGR-001"], "invocation", {"actual_message_meta": fx_o1["actual_message_meta"], "bundle": copy.deepcopy(fx_o1["bundle"]), "chain": copy.deepcopy(fx_o1["chain"]), "executor_cfg": fx_o1["executor_cfg"], "invocation": inv_wgen, "journal": {"journal_id": _h32("d26m-s12f-jwgn")}}, "REFUSE", "CHAIN_MISMATCH", "D26-FIX-19: Invocation matching network='main' with wrong genesis MUST refuse CHAIN_MISMATCH (kills L19577 or->and).")

    fx_fp2 = mc6._mk_fed_fx("d26m-s12f-fp2")
    rm.normalize_chain_fixture(fx_fp2["chain"])
    pctx_fp2_bad = {**copy.deepcopy(fx_fp2["peer_ctx"]), "peer_id": "id/other-peer-p2", "phase": "pii_disclosure", "route_hops": [{"actor": "id/peer-b", "role": "counterparty"}]}
    add("d26m-s12f-fed-p2-peer-id-mismatch-refuse", ["SL-SERV-004"], "federation", {"chain": fx_fp2["chain"], "grant": fx_fp2["grant"], "journal": {"journal_id": _h32("d26m-s12f-jfp2")}, "peer_ctx": pctx_fp2_bad, "policy": {**copy.deepcopy(fx_fp2["policy"]), "trusted_peers": ["id/peer-b", "id/other-peer-p2"]}}, "REFUSE", "FEDERATION_POLICY_DENIED", "D26-FIX-19: Fed Phase-2 peer_id mismatching grant recipient.name MUST refuse FEDERATION_POLICY_DENIED (kills L24326 or->and).", module="federated-screening", normalize_chain=False)


def _add_sec12g_r6_touched_closure(add: Callable[..., None]) -> None:
    """R6 targeted portable closure: duration-only agent/session halt quotas (L1901-1912, L2051-2053, L22950-23012),
    bearer-session extra count & notary error propagation (L22914, L22299), journal peaks & EW stale2 (L1157, L1745),
    credential custody-broken no-poison (L11258), warm TEA wrong role & pre-TEA SRI txid & ticket dup actor (L12446, L12824, L16646),
    and Tier-2 SPV logic/boundary (L17167 x2, L17257, L17340)."""
    import build_draft11_suite as bd11
    import build_draft13_suite as bd13
    import build_draft22_suite as bd22

    # =========================================================================
    # 12g-1: Agent/session zero-debit halt & op='checkpoint' quota boundaries (+7 touched kills: L1899, L1900, L2049, L2051, L22948, L23002!)
    # =========================================================================
    def _mk_agent_halt_fx(tag_d: str, *, grant_win: str = "term", extra_sess_qs: list[dict[str, Any]] | None = None, starts_max: str = "1", include_dur: bool = True) -> dict[str, Any]:
        fx_d = rm._contract_fx()
        starts_q = {"kind": "seallink/count", "max": starts_max, "resource": "station:id/station-a:slot1", "unit": "starts", "window": grant_win}
        dur_q = {"kind": "seallink/duration", "max": "100", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": grant_win}
        qs_d = [starts_q, dur_q] if include_dur else [starts_q]
        c_obj_d = copy.deepcopy(fx_d["bundle"]["contract"])
        cl0_d = copy.deepcopy(fx_d["bundle"]["disclosed_clauses"]["0"]["clause"])
        cl0_d["machine_terms"]["capabilities"][0]["quotas"] = copy.deepcopy(qs_d)
        salt0_d = _h32(f"d26m-s12g-csalt-{tag_d}")
        c_obj_d["clause_commitments"] = [sl.clause_commit(salt0_d, cl0_d)]
        cid_d = sl.object_id(c_obj_d)
        now_d = int(fx_d["chain"]["now"])
        a0_d = sl.sign_envelope({"expires_at": now_d + 3600, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32(f"d26m-s12g-a0-{tag_d}"), "party_id": c_obj_d["parties"][0]["party_id"], "party_role": c_obj_d["parties"][0]["role"], "target_id": cid_d, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_d["_keys"]["alice_gr"]["sk"]])
        a1_d = sl.sign_envelope({"expires_at": now_d + 3600, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32(f"d26m-s12g-a1-{tag_d}"), "party_id": c_obj_d["parties"][1]["party_id"], "party_role": c_obj_d["parties"][1]["role"], "target_id": cid_d, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_d["_keys"]["agent_req"]["sk"]])
        gp_d = copy.deepcopy(fx_d["bundle"]["grants"][0]["payload"])
        gp_d["contract_id"] = cid_d
        gp_d["capabilities"][0]["quotas"] = copy.deepcopy(qs_d)
        rm._reanchor_grant(fx_d, gp_d, signer_sk=fx_d["_keys"]["alice_gr"]["sk"])
        itx_d = fx_d["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        if "0" in fx_d["chain"]["txs"][itx_d].get("outputs", {}):
            fx_d["chain"]["txs"][itx_d]["outputs"]["0"]["script_pubkey_hex"] = fx_d["chain"]["txs"][itx_d].pop("opreturn_hex")
        else:
            fx_d["chain"]["txs"][itx_d].setdefault("outputs", {})["0"] = {"script_pubkey_hex": fx_d["chain"]["txs"][itx_d].pop("opreturn_hex"), "value_sat": 0}
        g_env_d = fx_d["bundle"]["grants"][0]
        gid_d = sl.object_id(g_env_d["payload"])
        bundle_d = {"contract": c_obj_d, "contract_assents": [a0_d, a1_d], "disclosed_clauses": {"0": {"clause": cl0_d, "salt_hex": salt0_d}}, "grants": [g_env_d], "manifests": fx_d["bundle"].get("manifests", {})}
        rm.attach_assent_anchors(fx_d["chain"], bundle_d, [a0_d, a1_d], anchor_height=749500, tag=f"d26m-s12g-{tag_d}")
        rm.normalize_chain_fixture(fx_d["chain"])
        sess_qs_d = copy.deepcopy(qs_d) + copy.deepcopy(extra_sess_qs or [])
        so_d = sl.sign_envelope({"executor": {"key": fx_d["executor_cfg"]["key"], "name": fx_d["executor_cfg"]["name"]}, "exp": now_d + 300, "genesis": GENESIS_MAIN, "iat": now_d - 10, "network": "main", "nonce": _h32(f"d26m-s12g-son-{tag_d}"), "op": "open", "proof_path": [{"grant_id": gid_d, "issuance_txid": itx_d}], "quotas": sess_qs_d, "slot_binding": "station:id/station-a:slot1", "type": "seallink-session-open/1"}, [fx_d["_keys"]["agent_req"]["sk"]])
        return {"fx": fx_d, "bundle": bundle_d, "c_obj": c_obj_d, "ecfg": copy.deepcopy(fx_d["executor_cfg"]), "gid": gid_d, "itx": itx_d, "starts_q": starts_q, "dur_q": dur_q, "so_env": so_d, "cfg_sha": c_obj_d["config_sha256"]}

    # (a) Bearer session agent/session: 2x op="halt" with starts max="1" -> 1st ADMIT, 2nd QUOTA_EXCEEDED (kills L2049, L2051!)
    d_a = _mk_agent_halt_fx("bs-halt", starts_max="1")
    add(
        "d26m-s12g-bs-dur-only-halt-twice-refuse", ["SL-SERV-004", "SL-GRNT-005"], "session_lifecycle",
        {
            "executor_cfg": d_a["ecfg"], "journal": {"journal_id": _h32("d26m-s12g-jda")}, "manifests": d_a["bundle"]["manifests"],
            "steps": [
                {"bundle": d_a["bundle"], "chain": copy.deepcopy(d_a["fx"]["chain"]), "kind": "session_open", "label": "open-dur", "session_open": d_a["so_env"], "want_verdict": "ADMIT"},
                {"action": "agent/session", "arguments": {"config_sha256": d_a["cfg_sha"], "op": "halt", "session_slot": "slot1"}, "chain": copy.deepcopy(d_a["fx"]["chain"]), "contract_env": d_a["c_obj"], "disclosed_clauses": d_a["bundle"]["disclosed_clauses"], "grant_env": d_a["bundle"]["grants"][0], "kind": "bearer_session", "label": "halt-1", "slot_binding": "station:id/station-a:slot1", "target": "station:id/station-a:slot1", "token": "__FROM_OPEN__", "want_verdict": "ADMIT"},
                {"action": "agent/session", "arguments": {"config_sha256": d_a["cfg_sha"], "op": "halt", "session_slot": "slot1"}, "chain": copy.deepcopy(d_a["fx"]["chain"]), "contract_env": d_a["c_obj"], "disclosed_clauses": d_a["bundle"]["disclosed_clauses"], "grant_env": d_a["bundle"]["grants"][0], "kind": "bearer_session", "label": "halt-2-refuse", "slot_binding": "station:id/station-a:slot1", "target": "station:id/station-a:slot1", "token": "__FROM_OPEN__", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None, "D26-FIX-16: Bearer-session agent/session op='halt' MUST allow 1st halt and refuse 2nd with QUOTA_EXCEEDED (kills L2049/L2051).", module="bearer-sessions", normalize_chain=False,
    )

    # (b) Journal.append settlement outcome='refused' on agent/session op='halt' (seeded reservation + refused settlement in initial_entries -> refund zero_debit_halt_counts -> live halt ADMITs, kills L1899/L1900!)
    d_d = _mk_agent_halt_fx("inv-halt-ref", starts_max="1")
    now_dd = int(d_d["fx"]["chain"]["now"])
    inv_dd1_id = _h32("d26m-s12g-dd-inv1")
    inv_dd2_p = {**copy.deepcopy(d_d["fx"]["invocation"]["payload"]), "action": "agent/session", "arguments": {"config_sha256": d_d["cfg_sha"], "op": "halt", "session_slot": "slot1"}, "nonce": _h32("d26m-s12g-dd-n2"), "target": "station:id/station-a:slot1"}
    inv_dd2_e = sl.sign_envelope(inv_dd2_p, [d_d["fx"]["_keys"]["agent_req"]["sk"]])
    seed_res_dd = {"action": "agent/session", "expires_at": now_dd + 600, "grant_id": d_d["gid"], "invocation_id": inv_dd1_id, "nonce": _h32("d26m-s12g-dd-n1"), "op": "halt", "recorded_at": now_dd - 20, "reservations": [{"account": "own", "amount": "0", "bucket_id": "term", "grant_id": d_d["gid"], "quota_kind": "seallink/count", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}, {"account": "own", "amount": "0", "bucket_id": "term", "grant_id": d_d["gid"], "quota_kind": "seallink/duration", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"}]}
    seed_set_dd = {"grant_id": d_d["gid"], "invocation_id": inv_dd1_id, "outcome": "refused", "receipt_sha256": _h32("d26m-s12g-dd-rsha"), "recorded_at": now_dd - 10, "settlements": [{"account": "own", "bucket_id": "term", "grant_id": d_d["gid"], "quota_kind": "seallink/count", "released": "0", "resource": "station:id/station-a:slot1", "settled": "0", "unit": "starts", "window": "term"}, {"account": "own", "bucket_id": "term", "grant_id": d_d["gid"], "quota_kind": "seallink/duration", "released": "0", "resource": "station:id/station-a:slot1", "settled": "0", "unit": "seconds", "window": "term"}]}
    add(
        "d26m-s12g-inv-dur-halt-refused-refund-admit", ["SL-GRNT-005"], "invocation",
        {"bundle": copy.deepcopy(d_d["bundle"]), "chain": copy.deepcopy(d_d["fx"]["chain"]), "executor_cfg": d_d["ecfg"], "invocation": inv_dd2_e, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": seed_res_dd, "kind": "reservation"}, {"body": seed_set_dd, "kind": "settlement"}], "journal_id": _h32("d26m-s12g-jdd1")}},
        "ADMIT", None, "D26-FIX-16: Refused settlement of agent/session op='halt' MUST refund zero_debit_halt_counts so retry ADMITs (kills L1899/L1900).", normalize_chain=False,
    )

    # =========================================================================
    # 12g-2: Bearer session extra count same_action_3tuples (L22912!) & delegated notary SEAL_SPENT propagation (L22297!)
    # =========================================================================
    fx_sc = rm._base_invocation_fixture()
    gp_sc = copy.deepcopy(fx_sc["bundle"]["grants"][0]["payload"])
    gp_sc["capabilities"] = [
        {"action": "mail/read", "target": "mailbox:id/alice:work", "where": {"folder": {"in": ["Invoices"]}}},
        {"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mail/messages", "unit": "messages", "window": "term"}], "target": "mailbox:id/alice:work", "where": {"folder": {"in": ["Other"]}}},
    ]
    rm._reanchor_grant(fx_sc, gp_sc, signer_sk=fx_sc["_keys"]["alice_gr"]["sk"])
    itx_sc = fx_sc["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    if "0" in fx_sc["chain"]["txs"][itx_sc].get("outputs", {}):
        fx_sc["chain"]["txs"][itx_sc]["outputs"]["0"]["script_pubkey_hex"] = fx_sc["chain"]["txs"][itx_sc].pop("opreturn_hex")
    rm.normalize_chain_fixture(fx_sc["chain"])
    gid_sc = sl.object_id(fx_sc["bundle"]["grants"][0]["payload"])
    now_sc = int(fx_sc["chain"]["now"])
    q_sc_term = {"kind": "seallink/count", "max": "5", "resource": "mail/messages", "unit": "messages", "window": "term"}
    q_sc_blk = {"kind": "seallink/count", "max": "1", "resource": "mail/messages", "unit": "messages", "window": "blocks:10"}
    so_sc = sl.sign_envelope({"executor": {"key": fx_sc["executor_cfg"]["key"], "name": fx_sc["executor_cfg"]["name"]}, "exp": now_sc + 300, "genesis": GENESIS_MAIN, "iat": now_sc - 10, "network": "main", "nonce": _h32("d26m-s12g-sc-n"), "op": "open", "proof_path": [{"grant_id": gid_sc, "issuance_txid": itx_sc}], "quotas": [q_sc_term, q_sc_blk], "slot_binding": "mailbox:id/alice:work", "type": "seallink-session-open/1"}, [fx_sc["_keys"]["agent_req"]["sk"]])
    fx_sc["executor_cfg"].setdefault("mailbox_bindings", {})["mailbox:id/alice:other"] = copy.deepcopy(fx_sc["executor_cfg"]["mailbox_bindings"]["mailbox:id/alice:work"])
    add(
        "d26m-s12g-bs-extra-sess-count-same-action-refuse", ["SL-SERV-004", "SL-GRNT-005"], "session_lifecycle",
        {
            "executor_cfg": fx_sc["executor_cfg"], "journal": {"journal_id": _h32("d26m-s12g-jsc")}, "manifests": fx_sc["bundle"]["manifests"],
            "steps": [
                {"bundle": fx_sc["bundle"], "chain": copy.deepcopy(fx_sc["chain"]), "kind": "session_open", "label": "open-sc", "session_open": so_sc, "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": fx_sc["actual_message_meta"], "arguments": {"folder": "Invoices", "message_id": "m1"}, "chain": copy.deepcopy(fx_sc["chain"]), "grant_env": fx_sc["bundle"]["grants"][0], "kind": "bearer_session", "label": "read-1-admit", "slot_binding": "mailbox:id/alice:work", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": fx_sc["actual_message_meta"], "arguments": {"folder": "Invoices", "message_id": "m2"}, "chain": copy.deepcopy(fx_sc["chain"]), "grant_env": fx_sc["bundle"]["grants"][0], "kind": "bearer_session", "label": "read-2-extra-count-refuse", "slot_binding": "mailbox:id/alice:work", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None, "D26-FIX-16: Bearer-session extra session-level seallink/count quota on same_action_3tuples MUST enforce cap on 2nd use (kills L22912 or->and).", module="bearer-sessions", normalize_chain=False,
    )

    # Delegated child grant with notary_mode="required_act" + spent notary revocable seal -> bearer_session MUST propagate SEAL_SPENT (kills L22297 or->and!)
    fx_ns = rm._base_invocation_fixture()
    k_ns_del, k_ns_cs, k_ns_not, k_ns_not_o, k_ns_nseal = _kp("d26m-s12g-nsd"), _kp("d26m-s12g-nscs"), _kp("d26m-s12g-nsn"), _kp("d26m-s12g-nsno"), _kp("d26m-s12g-nssl")
    not_reg_ns = {"txid": _h32("d26m-s12g-nsnr"), "vout": 0}
    not_pol_ns = {"kind": "key", "pk": k_ns_not_o["comp"]}
    fx_ns["chain"]["names"]["id/notary-bs"] = sv.make_name_history("id/notary-bs", not_reg_ns, not_pol_ns, {"link": {"notary": k_ns_not["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    not_pin_ns = {"name": "id/notary-bs", "owner_policy": not_pol_ns, "registration": not_reg_ns}
    row_tx_ns = _h32("d26m-s12g-nsrow")
    row_pol_ns = {"kind": "key", "pk": k_ns_cs["comp"]}
    fx_ns["chain"]["txs"][row_tx_ns] = {"confirmed_height": 749985, "outputs": {"0": {"script_pubkey_hex": _spk_hex(row_pol_ns), "value_sat": 1000}}}
    gp_ns_r = copy.deepcopy(fx_ns["bundle"]["grants"][0]["payload"])
    rrule_ns = {**copy.deepcopy(gp_ns_r["recipient"]), "mode": "exact_key"}
    gp_ns_r["delegate"] = {"child_seal_key": k_ns_cs["comp"], "groups": [{"ranges": [{"count": 1, "first": 0, "script_policy": row_pol_ns, "txid": row_tx_ns}], "template": {"capabilities": copy.deepcopy(gp_ns_r["capabilities"]), "executor": copy.deepcopy(gp_ns_r["executor"]), "notary_mode": "required_act", "notary_name": "id/notary-bs", "recipient_rule": rrule_ns}}], "key": k_ns_del["xonly"], "notaries": [not_pin_ns], "pools": copy.deepcopy(gp_ns_r["capabilities"][0].get("quotas", []))}
    rm._reanchor_grant(fx_ns, gp_ns_r, signer_sk=fx_ns["_keys"]["alice_gr"]["sk"])
    itx_ns_r = fx_ns["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    if "0" in fx_ns["chain"]["txs"][itx_ns_r].get("outputs", {}):
        fx_ns["chain"]["txs"][itx_ns_r]["outputs"]["0"]["script_pubkey_hex"] = fx_ns["chain"]["txs"][itx_ns_r].pop("opreturn_hex")
    rg_ns = fx_ns["bundle"]["grants"][0]
    rg_ns_id = sl.object_id(rg_ns["payload"])
    c_seal_tx_ns = _h32("d26m-s12g-nscsl")
    fx_ns["chain"]["txs"][c_seal_tx_ns] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(row_pol_ns), "value_sat": 1000}}}
    cg_ns_p = {**copy.deepcopy(rg_ns["payload"]), "parent": {"grant_id": rg_ns_id, "ordinal": 1}, "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": row_pol_ns, "txid": c_seal_tx_ns, "vout": 0}}}
    cg_ns_p.pop("delegate", None); cg_ns_p.pop("issuer", None)
    cg_ns = sl.sign_envelope(cg_ns_p, [k_ns_del["sk"]])
    cg_ns_id = sl.object_id(cg_ns_p)
    itx_ns_c = _h32("d26m-s12g-nscitx")
    c_iss_dig = sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(cg_ns), "grant_id": cg_ns_id, "type": "seallink-issuance/1"}).hex()
    fx_ns["chain"]["txs"][itx_ns_c] = {"confirmed_height": 749992, "inputs": [rm.make_policy_input(row_tx_ns, 0, row_pol_ns)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, c_iss_dig).hex(), "value_sat": 0}}}
    fx_ns["chain"]["txs"][row_tx_ns]["outputs"]["0"]["spent_by_txid"] = itx_ns_c
    nseal_tx_ns, nseal_sp_ns = _h32("d26m-s12g-nsnsl"), _h32("d26m-s12g-nsnsp")
    nseal_pol_ns = {"kind": "key", "pk": k_ns_nseal["comp"]}
    fx_ns["chain"]["txs"][nseal_tx_ns] = {"confirmed_height": 749985, "outputs": {"0": {"script_pubkey_hex": _spk_hex(nseal_pol_ns), "spent_by_txid": nseal_sp_ns, "value_sat": 1000}}}
    fx_ns["chain"]["txs"][nseal_sp_ns] = {"confirmed_height": 749996, "inputs": [rm.make_policy_input(nseal_tx_ns, 0, nseal_pol_ns)], "outputs": {}}
    not_role_pin_ns = {**not_pin_ns, "role_policy": {"m": 1, "pks": [k_ns_not["xonly"]]}}
    na_ns_p = {"act_kind": "child-within-parent", "attested_at": int(fx_ns["chain"]["now"]) - 30, "details": {"child_grant_id": cg_ns_id, "kind": "child-within-parent", "ordinal": 1, "parent_grant_id": rg_ns_id}, "genesis": GENESIS_MAIN, "lifecycle": "revocable", "network": "main", "notary": not_role_pin_ns, "notary_seal": {"script_policy": nseal_pol_ns, "txid": nseal_tx_ns, "vout": 0}, "target_sha256": cg_ns_id, "tip_hash": fx_ns["chain"]["tip_hash"], "tip_height": int(fx_ns["chain"]["tip_height"]), "type": "seallink-notary/1"}
    na_ns_e = sl.sign_envelope(na_ns_p, [k_ns_not["sk"]])
    na_anc_ns = _h32("d26m-s12g-nsnanc")
    na_win_ns = _h32("d26m-s12g-nsnwin")
    fx_ns["chain"]["txs"][na_win_ns] = {"confirmed_height": 749980, "outputs": {"0": {"script_pubkey_hex": _spk_hex(nseal_pol_ns), "spent_by_txid": na_anc_ns, "value_sat": 1000}}}
    fx_ns["chain"]["txs"][na_anc_ns] = {"confirmed_height": 749994, "inputs": [rm.make_policy_input(na_win_ns, 0, nseal_pol_ns)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x04, sl.content_addr(na_ns_e)).hex(), "value_sat": 0}}}
    rm.normalize_chain_fixture(fx_ns["chain"])
    now_ns = int(fx_ns["chain"]["now"])
    tok_ns = _h32("d26m-s12g-nstok")
    thash_ns = sl.sha256(tok_ns.encode("utf-8")).hex()
    sid_ns = _h32("d26m-s12g-nssid")
    ss_ns_open = {"expires_at": now_ns + 1200, "grant_id": cg_ns_id, "nonce": _h32("d26m-s12g-nsnnc"), "op": "open", "proof_path": [{"grant_id": rg_ns_id, "issuance_txid": itx_ns_r}, {"grant_id": cg_ns_id, "issuance_txid": itx_ns_c}], "quotas": copy.deepcopy(cg_ns_p["capabilities"][0].get("quotas", [])), "recorded_at": now_ns - 5, "request_id": sid_ns, "root_recent_height": int(fx_ns["chain"]["blocks"][rg_ns["payload"]["recent_block"]]), "session_id": sid_ns, "slot_binding": "mailbox:id/alice:work", "token_sha256": thash_ns}
    add(
        "d26m-s12g-bs-notary-seal-spent-propagate-refuse", ["SL-SERV-004"], "bearer_session",
        {"action": "mail/read", "arguments": {"folder": "Invoices", "message_id": "m1"}, "chain": fx_ns["chain"], "executor_cfg": fx_ns["executor_cfg"], "grant_env": cg_ns, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": ss_ns_open, "kind": "session-state"}], "journal_id": _h32("d26m-s12g-jns")}, "manifests": fx_ns["bundle"]["manifests"], "notary_act": na_ns_e, "notary_anchor_txid": na_anc_ns, "parent_grant_env": rg_ns, "slot_binding": "mailbox:id/alice:work", "target": "mailbox:id/alice:work", "token": tok_ns},
        "REFUSE", "SEAL_SPENT", "D26-FIX-16: Bearer-session delegated child grant whose required notary fails with SEAL_SPENT MUST propagate SEAL_SPENT (kills L22297 or->and).", module="bearer-sessions", normalize_chain=False,
    )

    # =========================================================================
    # 12g-3: Journal peaks mismatch (L1155), EW stale2 recovery guard (L1743), Credential custody-broken no-poison (L11256)
    # =========================================================================
    eco_pk = bd11._build_log_ecosystem("d26m-s12g-pk", role="notary", with_4_checkpoints=False)
    ch_pk = copy.deepcopy(eco_pk["chain_at_cp2"])
    rm.normalize_chain_fixture(ch_pk)
    cp2_pk_p = eco_pk["cp2_env"]["payload"]
    lh_bad_pk = {"block_hash": ch_pk["txs"][eco_pk["cp2_tx"]]["block_hash"], "checkpoint_id": sl.content_addr(eco_pk["cp2_env"]), "checkpoint_object_id": sl.object_id(cp2_pk_p), "checkpoint_state_id": eco_pk["cp2_sid"], "checkpoint_txid": eco_pk["cp2_tx"], "checkpoints_peaks": [_h32("d26m-s12g-bad-pk")], "checkpoints_root": _h32("d26m-s12g-bad-cr"), "confirmed_height": int(ch_pk["txs"][eco_pk["cp2_tx"]]["confirmed_height"]), "cumulative_entries_count": cp2_pk_p["cumulative_entries_count"], "denials_root": sl.SMT_EMPTY_ROOT, "issuer_name": eco_pk["iss_name"], "issuer_registration": eco_pk["iss_reg"], "log_id": eco_pk["log_id"], "log_root_height": int(ch_pk["txs"][eco_pk["cp1_tx"]]["confirmed_height"]), "max_seq": 4, "next_log_outpoint": {"txid": eco_pk["cp2_tx"], "vout": 1}, "next_log_policy": eco_pk["seal_pol"], "role": "notary", "root_log_id": eco_pk["log_id"], "terminal": False}
    add("d26m-s12g-jhead-peaks-mismatch-corrupt-refuse", ["SL-CONT-012"], "journal_cas_fence", {"append_body": lh_bad_pk, "append_kind": "log-head", "chain": ch_pk, "journal_id": _h32("d26m-s12g-jpk")}, "REFUSE", "WIRE_MEMBER", "D26-FIX-15: Appending log-head with non-empty checkpoints_peaks mismatching checkpoints_root at max_seq=4 (tree_sz=3 non-pow2) MUST refuse WIRE_MEMBER (kills L1155 1st or->and).", normalize_chain=False)
    lh_emp_pk = {**copy.deepcopy(lh_bad_pk), "checkpoints_peaks": [], "max_seq": 3}
    add("d26m-s12g-jhead-empty-peaks-pow2-refuse", ["SL-CONT-012"], "journal_cas_fence", {"append_body": lh_emp_pk, "append_kind": "log-head", "chain": ch_pk, "journal_id": _h32("d26m-s12g-jpk2")}, "REFUSE", "WIRE_MEMBER", "D26-FIX-15: Appending log-head with empty checkpoints_peaks at max_seq=3 (tree_sz=2 pow2) and non-empty checkpoints_root MUST refuse WIRE_MEMBER (kills L1155 2nd or->and).", normalize_chain=False)

    # L11256 (verify_credential: if cls_cp["status"] != "ok" or cls_cp["custody_broken"]:): custody-broken issuer + ended ward subject -> expect_closures_delta == 0!
    of_cr = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_cr["origin_bundle"], of_cr["chain"])
    ch_cr = copy.deepcopy(of_cr["chain"])
    orig_cr = of_cr["origin_bundle"]["origin"]["payload"]
    tseal_cr = orig_cr["status_seal"]
    end_env_cr = sl.sign_envelope({"basis_sha256": _h32("d26m-s12g-endb"), "genesis": GENESIS_MAIN, "issued_at": 1795219010, "issuer": copy.deepcopy(orig_cr["issuer"]), "network": "main", "origin_id": sl.object_id(orig_cr), "reason": "dematerialization", "status_prev_outpoint": {"txid": tseal_cr["txid"], "vout": tseal_cr["vout"]}, "type": "seallink-end/1"}, [of_cr["_keys"]["reg_cred"]["sk"]])
    of_cr["origin_bundle"]["end_record"] = end_env_cr
    end_tx_cr = _h32("d26m-s12g-crend")
    ch_cr["txs"][tseal_cr["txid"]]["outputs"][str(tseal_cr["vout"])]["spent_by_txid"] = end_tx_cr
    ch_cr["txs"][end_tx_cr] = {"confirmed_height": 749050, "inputs": [rm.make_policy_input(tseal_cr["txid"], tseal_cr["vout"], tseal_cr["script_policy"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(end_env_cr)).hex(), "value_sat": 0}}}
    # Separate credential issuer id/cred-iss-cb with custody break at k=1 (owner rotation with sighash_bytes=[2]) and clean writer-verified tip at k=2!
    k_ciss_o0, k_ciss_o, k_ciss_cr = _kp("d26m-s12g-cio0"), _kp("d26m-s12g-cio"), _kp("d26m-s12g-cic")
    ciss_reg = {"txid": _h32("d26m-s12g-cir"), "vout": 0}
    ciss_opol0 = {"kind": "key", "pk": k_ciss_o0["comp"]}
    ciss_opol = {"kind": "key", "pk": k_ciss_o["comp"]}
    nh_cb = sv.make_name_history("id/cred-iss-cb", ciss_reg, ciss_opol0, {"link": {"cred": k_ciss_cr["xonly"]}}, first_height=748000, update_height=748500, firstupdate_self_funded=True)
    # k=1 rotates owner ciss_opol0 -> ciss_opol with sighash_bytes=[2] (status=="ok", custody_broken==True)
    spk0_cb = _spk_hex(ciss_opol0)
    spk1_cb = _spk_hex(ciss_opol)
    nh_cb["updates"][1]["owner_policy"] = ciss_opol
    nh_cb["updates"][1]["output_script_hex"] = nh_cb["updates"][1]["output_script_hex"][:-len(spk0_cb)] + spk1_cb
    nh_cb["updates"][1]["prev_input"]["sighash_bytes"] = [2]
    # k=2 clean tip update by ciss_opol with sighash_bytes=[1] so resolve_name(require_writer=True) succeeds!
    u2_cb_tx = _h32("d26m-s12g-ciu2")
    u2_cb = copy.deepcopy(nh_cb["updates"][1])
    u2_cb["txid"] = u2_cb_tx
    u2_cb["confirmed_height"] = 749000
    u2_cb["prev_input"] = {"sighash_bytes": [1], "txid": nh_cb["updates"][1]["txid"], "vout": 0, "witness_policy": ciss_opol}
    u2_cb.pop("spent_by_txid", None)
    nh_cb["updates"].append(u2_cb)
    ch_cr["names"]["id/cred-iss-cb"] = nh_cb
    rm.normalize_chain_fixture(ch_cr)
    k_cseal = _kp("d26m-s12g-csl")
    cseal_tx = _h32("d26m-s12g-csltx")
    ch_cr["txs"][cseal_tx] = {"confirmed_height": 749030, "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": k_cseal["comp"]}), "value_sat": 1000}}}
    rm.normalize_chain_fixture(ch_cr)
    cred_cb_p = {"claims": {"age_over": 18}, "credential_kind": "seallink/age-over", "genesis": GENESIS_MAIN, "issued_at": 1795219000, "issuer": {"name": "id/cred-iss-cb", "owner_policy": ciss_opol, "registration": ciss_reg, "role_policy": {"m": 1, "pks": [k_ciss_cr["xonly"]]}}, "lifecycle": "revocable", "network": "main", "not_after_height": 760000, "not_before_height": 749000, "revocation_seal": {"script_policy": {"kind": "key", "pk": k_cseal["comp"]}, "txid": cseal_tx, "vout": 0}, "subject": {"mode": "name", "name_pin": {"name": of_cr["origin_bundle"]["name_binding"]["name"], "owner_policy": of_cr["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_cr["origin_bundle"]["name_binding"]["registration"]}}, "type": "seallink-credential/1"}
    cred_cb_e = sl.sign_envelope(cred_cb_p, [k_ciss_cr["sk"]])
    cred_anc_tx = _h32("d26m-s12g-canc")
    ch_cr["txs"][cred_anc_tx] = {"confirmed_height": 749040, "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(cred_cb_e)).hex(), "value_sat": 0}}}
    rm.normalize_chain_fixture(ch_cr)
    add("d26m-s12g-cred-custody-broken-issuer-no-poison", ["SL-CONT-012"], "multi_step_journal", {"journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d26m-s12g-jcr")}, "steps": [{"anchor_txid": cred_anc_tx, "chain": ch_cr, "credential": cred_cb_e, "expect_closures_delta": 0, "kind": "credential", "label": "cb-iss-no-poison", "origin_bundle": of_cr["origin_bundle"], "want_refusal": "SUBJECT_ENDED", "want_verdict": "REFUSE"}], "trusted_origin_issuer_pins": of_cr["trusted_origin_issuer_pins"]}, "ADMIT", None, "D26-FIX-15: Credential from custody-broken issuer (status=='ok', custody_broken==True) MUST NOT persist subject closures (kills L11256 or->and).", normalize_chain=False)

    # =========================================================================
    # 12g-4: Warm TEA wrong role (L12444), Pre-TEA SRI eq-seq wrong txid (L12822), Ticket absent dup present actor (L16644)
    # =========================================================================
    # (a) L12444: _authenticate_predecessor_chain warm journal lookup after predecessor_chain=[ep3] (head=ep4, TEA=ep1, ep2 in journal.log_heads with WRONG role="cred"!) -> CHAIN_FRAME_INVALID!
    ho_wr = bd22._mk_6epoch_log_chain("d26m-s12g-wr")
    ch_wr = copy.deepcopy(ho_wr["chain"])
    rm.normalize_chain_fixture(ch_wr)
    ch_wr["txs"].pop(ho_wr["epochs"][5]["cp_tx"], None)
    ch_wr["txs"][ho_wr["epochs"][4]["cp_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
    ep1_wr, ep2_wr, ep3_wr, ep4_wr = ho_wr["epochs"][1], ho_wr["epochs"][2], ho_wr["epochs"][3], ho_wr["epochs"][4]
    l0_wr_h = int(ch_wr["txs"][ho_wr["epochs"][0]["cp_tx"]]["confirmed_height"])
    tea_wr = {"ancestor_log_ids": [ho_wr["epochs"][0]["log_id"]], "checkpoint_state_id": ep1_wr["sid"], "checkpoint_txid": ep1_wr["cp_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": ep1_wr["gen_op"], "handover_next_policy": ho_wr["seal_pol"], "handover_next_vout": 1, "issuer_name": ho_wr["iss_name"], "issuer_registration": ho_wr["iss_reg"], "log_id": ep1_wr["log_id"], "log_root_height": l0_wr_h, "predecessor_log_id": ho_wr["epochs"][0]["log_id"], "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "root_log_id": ho_wr["epochs"][0]["log_id"], "seq": 1, "terminal": True}
    ep2_wr_p = ep2_wr["cp_env"]["payload"]
    ep3_wr_p = ep3_wr["cp_env"]["payload"]
    lh_wr_ep3_ok = {"block_hash": ch_wr["txs"][ep3_wr["cp_tx"]]["block_hash"], "checkpoint_id": sl.content_addr(ep3_wr["cp_env"]), "checkpoint_object_id": sl.object_id(ep3_wr_p), "checkpoint_state_id": ep3_wr["sid"], "checkpoint_txid": ep3_wr["cp_tx"], "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": int(ch_wr["txs"][ep3_wr["cp_tx"]]["confirmed_height"]), "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "handover_next_outpoint": {"txid": ep3_wr["cp_tx"], "vout": 1}, "handover_next_policy": ho_wr["seal_pol"], "issuer_name": ho_wr["iss_name"], "issuer_registration": ho_wr["iss_reg"], "log_id": ep3_wr["log_id"], "log_root_height": l0_wr_h, "max_seq": 1, "predecessor_log_id": ep2_wr["log_id"], "role": "notary", "root_log_id": ho_wr["epochs"][0]["log_id"], "terminal": True}
    lh_wr_bad_role = {"block_hash": ch_wr["txs"][ep2_wr["cp_tx"]]["block_hash"], "checkpoint_id": sl.content_addr(ep2_wr["cp_env"]), "checkpoint_object_id": sl.object_id(ep2_wr_p), "checkpoint_state_id": ep2_wr["sid"], "checkpoint_txid": ep2_wr["cp_tx"], "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": int(ch_wr["txs"][ep2_wr["cp_tx"]]["confirmed_height"]), "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "handover_next_outpoint": {"txid": ep2_wr["cp_tx"], "vout": 1}, "handover_next_policy": ho_wr["seal_pol"], "issuer_name": ho_wr["iss_name"], "issuer_registration": ho_wr["iss_reg"], "log_id": ep2_wr["log_id"], "log_root_height": l0_wr_h, "max_seq": 1, "predecessor_log_id": ep1_wr["log_id"], "role": "cred", "root_log_id": ho_wr["epochs"][0]["log_id"], "terminal": True}
    add("d26m-s12g-warm-tea-wrong-role-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": ch_wr, "checkpoint": ep4_wr["cp_env"], "checkpoint_txid": ep4_wr["cp_tx"], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_wr_ep3_ok, "kind": "log-head"}, {"body": lh_wr_bad_role, "kind": "log-head"}], "journal_id": _h32("d26m-s12g-jwr")}, "trusted_epoch_anchor": tea_wr}, "REFUSE", "CHAIN_FRAME_INVALID", "D26-FIX-05: Warm-journal predecessor tail walk whose persisted log-head role mismatches checkpoint role MUST refuse CHAIN_FRAME_INVALID (kills L12444 or->and).", normalize_chain=False)

    # (b) L12822: Pre-TEA target_state_inclusion with warm journal ep0/ep1 heads (so pred_term_ent._checkpoint_txid == ep0_tx) and decoy_ep0_tx (sole spender of ep0.gen_op on chain!) -> verify_log_checkpoint passes, L12822 inc_txid != pred_term_ent._checkpoint_txid refuses TICKET_PROOF_INVALID!
    ho_sr = bd22._mk_6epoch_log_chain("d26m-s12g-sri")
    ch_sr = copy.deepcopy(ho_sr["chain"])
    rm.normalize_chain_fixture(ch_sr)
    eps_sr = ho_sr["epochs"]
    art_sr = {"digest": _h32("d26m-s12g-artsr"), "scheme": "sha256"}
    tid_sr = sl.artifact_target_id(art_sr)
    dk_sr = f"target:{tid_sr}|*"
    rev_sr_p = {"denial_key": dk_sr, "genesis": GENESIS_MAIN, "issued_at": 1795219005, "issuer": copy.deepcopy(ho_sr["iss_role_pin"]), "log_id": eps_sr[0]["log_id"], "network": "main", "reason_code": "compromised", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1"}
    rev_sr_e = sl.sign_envelope(rev_sr_p, [ho_sr["iss_role"]["sk"]])
    lf_sr = sl.log_entry_digest(0x02, sl.content_addr(rev_sr_e))
    br_sr, bps_sr = sl.build_merkle_tree([lf_sr])
    smt_sr = {dk_sr: sl.content_addr(rev_sr_e)}
    dr_sr = sl.smt_root(smt_sr)
    for ei_s in range(1, 3):
        eps_sr[ei_s]["log_id"] = sl.compute_log_id("main", GENESIS_MAIN, "notary", ho_sr["iss_name"], ho_sr["iss_reg"], eps_sr[ei_s]["gen_op"], predecessor_log_id=eps_sr[ei_s - 1]["log_id"], predecessor_terminal_denials_root=dr_sr)
    na_sr_p = {"act_kind": "artifact-notarization", "attested_at": 1795219000, "details": {"artifact_identity": art_sr, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"}, "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": eps_sr[2]["log_id"], "network": "main", "notary": copy.deepcopy(ho_sr["iss_role_pin"]), "target_sha256": tid_sr, "tip_hash": ch_sr["tip_hash"], "tip_height": int(ch_sr["tip_height"]), "type": "seallink-notary/1"}
    na_sr_e = sl.sign_envelope(na_sr_p, [ho_sr["iss_role"]["sk"]])
    lf_na_sr = sl.log_entry_digest(0x01, sl.content_addr(na_sr_e))
    br_na_sr, bps_na_sr = sl.build_merkle_tree([lf_na_sr])
    for ei_s in range(3):
        p_s = copy.deepcopy(eps_sr[ei_s]["cp_env"]["payload"])
        p_s["log_id"] = eps_sr[ei_s]["log_id"]
        p_s["denials_root"] = dr_sr
        if ei_s == 0:
            p_s["batch_count"] = 1; p_s["batch_root"] = br_sr; p_s["cumulative_entries_count"] = 1
        elif ei_s == 2:
            p_s["batch_count"] = 1; p_s["batch_root"] = br_na_sr; p_s["cumulative_entries_count"] = 1
        if ei_s > 0:
            p_s["predecessor_log_id"] = eps_sr[ei_s - 1]["log_id"]
            p_s["predecessor_terminal_denials_root"] = dr_sr
        e_s = sl.sign_envelope(p_s, [ho_sr["iss_role"]["sk"]])
        eps_sr[ei_s]["cp_env"] = e_s; eps_sr[ei_s]["sid"] = sl.checkpoint_state_id(p_s)
        _opr_s = sl.encode_opreturn(0x14, sl.content_addr(e_s)).hex()
        if "opreturn_hex" in ch_sr["txs"][eps_sr[ei_s]["cp_tx"]]:
            ch_sr["txs"][eps_sr[ei_s]["cp_tx"]]["opreturn_hex"] = _opr_s
        if "0" in ch_sr["txs"][eps_sr[ei_s]["cp_tx"]].get("outputs", {}):
            ch_sr["txs"][eps_sr[ei_s]["cp_tx"]]["outputs"]["0"]["script_pubkey_hex"] = _opr_s
    for ei_s in (3, 4, 5):
        ch_sr["txs"].pop(eps_sr[ei_s]["cp_tx"], None)
    ch_sr["txs"][eps_sr[2]["cp_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
    l0_sr_h = int(ch_sr["txs"][eps_sr[0]["cp_tx"]]["confirmed_height"])
    ep0_sr_bh = ch_sr["txs"][eps_sr[0]["cp_tx"]]["block_hash"]
    ep1_sr_h = int(ch_sr["txs"][eps_sr[1]["cp_tx"]]["confirmed_height"])
    ep1_sr_bh = ch_sr["txs"][eps_sr[1]["cp_tx"]]["block_hash"]
    lh_sr_ep0 = {"block_hash": ep0_sr_bh, "checkpoint_id": sl.content_addr(eps_sr[0]["cp_env"]), "checkpoint_object_id": sl.object_id(eps_sr[0]["cp_env"]["payload"]), "checkpoint_state_id": eps_sr[0]["sid"], "checkpoint_txid": eps_sr[0]["cp_tx"], "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": l0_sr_h, "cumulative_entries_count": 1, "denials_root": dr_sr, "handover_next_outpoint": {"txid": eps_sr[0]["cp_tx"], "vout": 1}, "handover_next_policy": ho_sr["seal_pol"], "issuer_name": ho_sr["iss_name"], "issuer_registration": ho_sr["iss_reg"], "log_id": eps_sr[0]["log_id"], "log_root_height": l0_sr_h, "max_seq": 1, "role": "notary", "root_log_id": eps_sr[0]["log_id"], "terminal": True}
    lh_sr_ep1 = {"block_hash": ep1_sr_bh, "checkpoint_id": sl.content_addr(eps_sr[1]["cp_env"]), "checkpoint_object_id": sl.object_id(eps_sr[1]["cp_env"]["payload"]), "checkpoint_state_id": eps_sr[1]["sid"], "checkpoint_txid": eps_sr[1]["cp_tx"], "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": ep1_sr_h, "cumulative_entries_count": 0, "denials_root": dr_sr, "handover_next_outpoint": {"txid": eps_sr[1]["cp_tx"], "vout": 1}, "handover_next_policy": ho_sr["seal_pol"], "issuer_name": ho_sr["iss_name"], "issuer_registration": ho_sr["iss_reg"], "log_id": eps_sr[1]["log_id"], "log_root_height": l0_sr_h, "max_seq": 1, "predecessor_log_id": eps_sr[0]["log_id"], "role": "notary", "root_log_id": eps_sr[0]["log_id"], "terminal": True}
    # Replace ep0_tx in ch_sr["txs"] with decoy_ep0_tx (sole spender of ep0.gen_op -> ZERO double-spend!), while warm journal records ep0_tx!
    decoy_ep0_tx = _h32("d26m-s12g-decoy-ep0")
    ch_sr["txs"][decoy_ep0_tx] = copy.deepcopy(ch_sr["txs"].pop(eps_sr[0]["cp_tx"]))
    ch_sr["txs"][decoy_ep0_tx]["outputs"]["1"].pop("spent_by_txid", None)
    ch_sr["txs"][eps_sr[0]["gen_op"]["txid"]]["outputs"][str(eps_sr[0]["gen_op"]["vout"])]["spent_by_txid"] = decoy_ep0_tx
    rm.normalize_chain_fixture(ch_sr)
    ch_sr["txs"].pop(eps_sr[0]["cp_tx"], None)
    tea_sr = {"ancestor_log_ids": [eps_sr[0]["log_id"], eps_sr[1]["log_id"]], "checkpoint_state_id": eps_sr[2]["sid"], "checkpoint_txid": eps_sr[2]["cp_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": dr_sr, "genesis_seal_outpoint": eps_sr[2]["gen_op"], "handover_next_policy": ho_sr["seal_pol"], "handover_next_vout": 1, "issuer_name": ho_sr["iss_name"], "issuer_registration": ho_sr["iss_reg"], "log_id": eps_sr[2]["log_id"], "log_root_height": l0_sr_h, "predecessor_log_id": eps_sr[1]["log_id"], "predecessor_terminal_denials_root": dr_sr, "root_log_id": eps_sr[0]["log_id"], "seq": 1, "terminal": True}
    tkt_sr_decoy = {"artifact_identity": art_sr, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"act_smt_proof": sl.smt_prove(smt_sr, f"act:{sl.object_id(na_sr_p)}|*"), "batch_proof": bps_na_sr[lf_na_sr], "checkpoint": eps_sr[2]["cp_env"], "checkpoint_txid": eps_sr[2]["cp_tx"], "notary_act": na_sr_e, "target_smt_proof": sl.smt_prove(smt_sr, dk_sr), "target_state_inclusion": {"batch_proof": bps_sr[lf_sr], "checkpoint": eps_sr[0]["cp_env"], "checkpoint_txid": decoy_ep0_tx}, "target_state_record": rev_sr_e}], "target_sha256": tid_sr, "type": "seallink-ticket/1"}
    pol_sr = {"allow_reinstatement": False, "mode": "standard", "quorum_m": 1, "required_claims": ["seallink.org/build-repro"], "trusted_notaries": [{"log_id": eps_sr[0]["log_id"], "notary_pin": {"name": ho_sr["iss_name"], "registration": ho_sr["iss_reg"]}, "trusted_epoch_anchor": tea_sr}]}
    add("d26m-s12g-sri-pretea-eq-seq-wrong-txid-refuse", ["SL-CONT-012", "SL-ARTF-003"], "artifact_ticket", {"chain": ch_sr, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_sr_ep0, "kind": "log-head"}, {"body": lh_sr_ep1, "kind": "log-head"}], "journal_id": _h32("d26m-s12g-jsr")}, "policy": pol_sr, "ticket": tkt_sr_decoy}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-05: Pre-TEA state_record_inclusion matching warm pred_term seq & sid with decoy checkpoint_txid MUST refuse TICKET_PROOF_INVALID (kills L12822 and->or).", module="artifact-notarization", normalize_chain=False)

    # (c) L16646: Artifact ticket with absent_notary_proofs naming the SAME actor already verified in log_tracked notarizations[] (distinct log_id!) -> TICKET_PROOF_INVALID!
    eco_da1 = bd11._build_log_ecosystem("d26m-s12g-da1", role="notary", with_4_checkpoints=False)
    ch_da1 = copy.deepcopy(eco_da1["chain_at_cp1"])
    rm.normalize_chain_fixture(ch_da1)
    # Create a 2nd distinct log_id under the SAME notary actor!
    gen2_tx_da = _h32("d26m-s12g-da1-g2")
    cp_da2_tx = _h32("d26m-s12g-da1-cp2")
    lid_da2 = sl.compute_log_id("main", GENESIS_MAIN, "notary", eco_da1["iss_name"], eco_da1["iss_reg"], {"txid": gen2_tx_da, "vout": 0})
    cp_da2_p = {**copy.deepcopy(eco_da1["cp1_env"]["payload"]), "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "cumulative_entries_count": 0, "genesis_seal_outpoint": {"txid": gen2_tx_da, "vout": 0}, "log_id": lid_da2, "prev_log_outpoint": {"txid": gen2_tx_da, "vout": 0}}
    cp_da2_e = sl.sign_envelope(cp_da2_p, [eco_da1["iss_role"]["sk"]])
    ch_da1["txs"][gen2_tx_da] = {"confirmed_height": 749190, "outputs": {"0": {"script_pubkey_hex": _spk_hex(eco_da1["seal_pol"]), "spent_by_txid": cp_da2_tx, "value_sat": 1000}}}
    ch_da1["txs"][cp_da2_tx] = {"confirmed_height": 749200, "inputs": [rm.make_policy_input(gen2_tx_da, 0, eco_da1["seal_pol"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_da2_e)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(eco_da1["seal_pol"]), "value_sat": 1000}}}
    rm.normalize_chain_fixture(ch_da1)
    art_da1 = eco_da1["item_env"]["payload"]["details"]["artifact_identity"]
    tid_da1 = sl.artifact_target_id(art_da1)
    tkt_da1 = {"absent_notary_proofs": [{"head_checkpoint": cp_da2_e, "head_checkpoint_txid": cp_da2_tx, "log_id": lid_da2, "target_smt_proof": sl.smt_prove({}, f"target:{tid_da1}|*")}], "artifact_identity": art_da1, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"act_smt_proof": sl.smt_prove({}, eco_da1["denial_key"]), "batch_proof": eco_da1["b1_proof"], "checkpoint": eco_da1["cp1_env"], "checkpoint_txid": eco_da1["cp1_tx"], "notary_act": eco_da1["item_env"], "target_smt_proof": sl.smt_prove({}, f"target:{tid_da1}|*")}], "target_sha256": tid_da1, "type": "seallink-ticket/1"}
    pol_da1 = {"allow_reinstatement": False, "mode": "standard", "quorum_m": 1, "required_claims": ["seallink.org/build-repro"], "trusted_notaries": [{"log_id": eco_da1["log_id"], "notary_pin": {"name": eco_da1["iss_name"], "registration": eco_da1["iss_reg"]}}]}
    add("d26m-s12g-ticket-absent-dup-present-actor-refuse", ["SL-ARTF-004"], "artifact_ticket", {"chain": ch_da1, "policy": pol_da1, "ticket": tkt_da1}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-07: absent_notary_proofs naming an actor already verified in notarizations[] MUST refuse TICKET_PROOF_INVALID.", module="artifact-notarization", normalize_chain=False)

    # =========================================================================
    # 12g-5: Tier-2 SPV (L17167 x2, L17257, L17340!)
    # =========================================================================
    k_g5a, k_g5b = _kp("d26m-s12g-t2a"), _kp("d26m-s12g-t2b")
    pol_g5a, pol_g5b = {"kind": "key", "pk": k_g5a["comp"]}, {"kind": "key", "pk": k_g5b["comp"]}
    hdr0_g5 = bd13._mine_regtest_hdr(1, b"\x00" * 32, bytes.fromhex(GENESIS_REGTEST)[::-1], 1795219900)
    h0_g5 = sl.sha256(sl.sha256(hdr0_g5))
    # (a) L17167 (boundary >= -> > & logic or -> and): seeded continuation with prev_h_u == headers[0]["height"] == 1 and WRONG expected_cursor.last_block_hash -> TICKET_PROOF_INVALID!
    pr_g5_1, hdr_g5_1 = bd11._build_synthetic_spv_proof("d26m-s12g-u1", pol_g5a, [k_g5a["sk"]], "id/d26m-s12g-t2", "{}", block_height=1, op_kind="NAME_FIRSTUPDATE", new_owner_pol=pol_g5a, prev_block_hash_le=h0_g5, block_time=1795220000, sighash_byte=0x01)
    h_g5_1 = sl.sha256(sl.sha256(hdr_g5_1))
    pr_g5_2, hdr_g5_2 = bd11._build_synthetic_spv_proof("d26m-s12g-u2", pol_g5a, [k_g5a["sk"]], "id/d26m-s12g-t2", "{}", block_height=2, op_kind="NAME_UPDATE", new_owner_pol=pol_g5a, prev_raw_override=bytes.fromhex(pr_g5_1["tx_hex"]), prev_vout=0, prev_block_hash_le=h_g5_1, block_time=1795220060, sighash_byte=0x02)
    h_g5_2 = sl.sha256(sl.sha256(hdr_g5_2))
    tx1_g5 = sl.parse_raw_tx(bytes.fromhex(pr_g5_1["tx_hex"]))["txid"]
    cur_g5_bad = {"custody_broken": False, "entries_seen": 1, "h_seg": 1, "height": 1, "last_block_hash": _h32("d26m-s12g-wrong-bh"), "last_tx_index": 1, "name": "id/d26m-s12g-t2", "owner_policy": pol_g5a, "registration": {"txid": tx1_g5, "vout": 0}, "registration_height": 1, "tip_value_validated": True, "txid": tx1_g5, "vout": 0, "writer_verified": True}
    pg_g5_cont = {**bd13._mk_t2_page("id/d26m-s12g-t2", [pr_g5_2], headers=[{"header_hex": hdr_g5_1.hex(), "height": 1}, {"header_hex": hdr_g5_2.hex(), "height": 2}], cursor_height=1, cursor_txid=tx1_g5, cursor_vout=0, cursor_owner_policy=pol_g5a, has_more=False), "final_owner_policy": pol_g5a, "genesis": GENESIS_REGTEST}
    tc_g5_1 = {"block_hash": h_g5_1[::-1].hex(), "epoch_start_time": 1795220000, "height": 1, "nbits_hex": "207fffff", "recent_11_times": [1795219900, 1795220000]}
    add("d26m-s12g-t2-cursor-eq-hdr0-wrong-bhash-refuse", ["SL-ARTF-005"], "tier2_name_history", {"current_time": 1795220120, "expected_cursor": cur_g5_bad, "expected_owner_policy": pol_g5a, "page": pg_g5_cont, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": tc_g5_1}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-12: Seeded Tier-2 continuation with cursor.height == headers[0].height and wrong last_block_hash MUST refuse TICKET_PROOF_INVALID (kills L17167 boundary + logic).", module="artifact-notarization")

    # (b) L17257 (is_cur_custody_break = (owner_rotated and not prev_owner_sighash_all) or ...): SAME SPK (owner_rotated=False) with sighash_byte=0x02 (prev_owner_sighash_all=False) -> require_custody_chain=True MUST STILL ADMIT (kills L17257 and->or!)
    pg_g5_same_s02 = {**bd13._mk_t2_page("id/d26m-s12g-t2", [pr_g5_1, pr_g5_2], headers=[{"header_hex": hdr_g5_1.hex(), "height": 1}, {"header_hex": hdr_g5_2.hex(), "height": 2}], has_more=False), "final_owner_policy": pol_g5a, "genesis": GENESIS_REGTEST}
    add("d26m-s12g-t2-same-spk-sighash02-admit", ["SL-ARTF-005"], "tier2_name_history", {"current_time": 1795220120, "expected_owner_policy": pol_g5a, "page": pg_g5_same_s02, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "require_custody_chain": True, "trusted_checkpoint": tc_g5_1}, "ADMIT", None, "D26-FIX-12: Same-SPK Tier-2 update (owner_rotated=False) with sighash 0x02 MUST NOT set custody_broken under require_custody_chain=True (kills L17257 and->or).", module="artifact-notarization")


def _add_sec12h_r6_margin_closure(add: Callable[..., None]) -> None:
    """Section 12h: High-ROI touched (L1587, L1622, L4934, L9150-9151, L9575-9576, L16579, L16779) + untouched logic (L96, L291, L651, L2816, L6487, L10881/10883, L11538/11539, L11629/11682/11693/11699, L11821/11823, L16633/16682, L18511/18537, L19547, L21818/21819, L23098, L23332) margin closure."""
    import build_d19_mut_c6 as mc6
    import build_draft11_suite as bd11
    import build_draft22_suite as bd22
    import build_draft24_suite as bd24

    # =========================================================================
    # 12h-1: TOUCHED Journal guards: L1587 (migration-applied without service-migration module -> ACTION_UNSUPPORTED) & L1622 (bucket_id > MAX_UINT53 -> WIRE_MEMBER)
    # =========================================================================
    fx_jh = rm._base_invocation_fixture()
    ch_jh = copy.deepcopy(fx_jh["chain"])
    _materialize_opreturn_outputs(ch_jh)
    now_jh = int(ch_jh["now"])
    mig_app_body = {
        "holder_name": "id/alice", "holder_registration": fx_jh["_alice_reg"], "label": "work",
        "migration_id": _h32("d26m-s12h-mid"), "recorded_at": now_jh - 5, "service_type": "mailbox",
        "source_journal_pos": 1, "source_name": "id/src-exec", "source_registration": {"txid": _h32("d26m-s12h-sreg"), "vout": 0},
    }
    add("d26m-s12h-jappend-mig-module-disabled-refuse", ["SL-SERV-005"], "journal_cas_fence", {"append_body": mig_app_body, "append_kind": "migration-applied", "chain": ch_jh, "journal_id": _h32("d26m-s12h-jm1")}, "REFUSE", "ACTION_UNSUPPORTED", "D26-FIX-15: Appending migration-applied journal entry without service-migration module enabled MUST refuse ACTION_UNSUPPORTED (kills L1587 RR+WC).", normalize_chain=False)
    res_bkt_hi = {
        "action": "mail/read", "expires_at": now_jh + 600, "grant_id": sl.object_id(fx_jh["bundle"]["grants"][0]["payload"]),
        "invocation_id": _h32("d26m-s12h-invb"), "nonce": _h32("d26m-s12h-nb"), "recorded_at": now_jh - 5,
        "reservations": [{"account": "own", "amount": "1", "bucket_id": "blk:9007199254740992", "grant_id": sl.object_id(fx_jh["bundle"]["grants"][0]["payload"]), "quota_kind": "seallink/count", "resource": "mail/messages", "unit": "messages", "window": "blocks:10"}],
    }
    add("d26m-s12h-jappend-bucket-gt-uint53-refuse", ["SL-GRNT-005"], "journal_cas_fence", {"append_body": res_bkt_hi, "append_kind": "reservation", "chain": ch_jh, "journal_id": _h32("d26m-s12h-jb1")}, "REFUSE", "WIRE_MEMBER", "D26-FIX-16: Reservation bucket_id blk:9007199254740992 (> 2^53-1) MUST refuse WIRE_MEMBER (kills L1622 RR+WC).", normalize_chain=False)

    # =========================================================================
    # 12h-3: TOUCHED L4934 (_log_seal_freeze_cutoff equal-h_c pre-break unbounded vs post-break bounded 0x0b)
    # =========================================================================
    eco_0b = bd11._build_log_ecosystem("d26m-s12h-0beq", role="notary", with_4_checkpoints=False)
    ch_0b = copy.deepcopy(eco_0b["chain_at_cp1"])
    rm.normalize_chain_fixture(ch_0b)
    iss_nm_0b = eco_0b["iss_name"]
    iss_reg_0b = eco_0b["iss_reg"]
    iss_pol_0b = eco_0b["iss_pol"]
    u_0b_prev = ch_0b["names"][iss_nm_0b]["updates"][-1]
    u_0b_h1 = int(ch_0b["txs"][eco_0b["cp1_tx"]]["confirmed_height"])
    # 1st break: pre-break (no custody break before it -> pb_h_seg=None, unbounded!) at h_c = u_0b_h1 - 2
    hc_0b = u_0b_h1 - 2
    brk_obj_1 = {"genesis": GENESIS_MAIN, "h_c": hc_0b, "issuer": {"name": iss_nm_0b, "registration": iss_reg_0b}, "name_input": {"txid": u_0b_prev["txid"], "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    k_0b_o2 = _kp("d26m-s12h-0bo2")
    pol_0b_o2 = {"kind": "key", "pk": k_0b_o2["comp"]}
    tx_0b_1, tx_0b_cb, tx_0b_2 = _h32("d26m-s12h-0b1"), _h32("d26m-s12h-0bcb"), _h32("d26m-s12h-0b2")
    brk_obj_2 = {"genesis": GENESIS_MAIN, "h_c": hc_0b, "issuer": {"name": iss_nm_0b, "registration": iss_reg_0b}, "name_input": {"txid": tx_0b_cb, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    opr_0b_1 = sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj_1).hex(), 0x00, h_c=hc_0b).hex()
    opr_0b_2 = sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj_2).hex(), 0x00, h_c=hc_0b).hex()
    u_0b_1 = _name_upd(iss_nm_0b, iss_pol_0b, {"link": {"notary": eco_0b["iss_role"]["xonly"]}}, txid=tx_0b_1, height=u_0b_h1 - 1, prev_txid=u_0b_prev["txid"], prev_pol=iss_pol_0b)
    u_0b_1["opreturn_hex"] = opr_0b_1
    u_0b_cb = _name_upd(iss_nm_0b, pol_0b_o2, {"link": {"notary": eco_0b["iss_role"]["xonly"]}}, txid=tx_0b_cb, height=u_0b_h1 + 5, prev_txid=tx_0b_1, prev_pol=iss_pol_0b)
    u_0b_cb["prev_input"]["sighash_bytes"] = [2]
    u_0b_2 = _name_upd(iss_nm_0b, pol_0b_o2, {"link": {"notary": eco_0b["iss_role"]["xonly"]}}, txid=tx_0b_2, height=u_0b_h1 + 6, prev_txid=tx_0b_cb, prev_pol=pol_0b_o2)
    u_0b_2["opreturn_hex"] = opr_0b_2
    ch_0b["names"][iss_nm_0b]["updates"].extend([u_0b_1, u_0b_cb, u_0b_2])
    ch_0b["txs"][tx_0b_1] = {"confirmed_height": u_0b_h1 - 1, "inputs": [rm.make_policy_input(u_0b_prev["txid"], 0, iss_pol_0b)], "outputs": {"0": {"script_pubkey_hex": opr_0b_1, "value_sat": 0}}}
    ch_0b["txs"][tx_0b_2] = {"confirmed_height": u_0b_h1 + 6, "inputs": [rm.make_policy_input(tx_0b_cb, 0, pol_0b_o2)], "outputs": {"0": {"script_pubkey_hex": opr_0b_2, "value_sat": 0}}}
    # Checkpoint at height u_0b_h1 + 10 (> pb_h_seg == u_0b_h1 + 5!): unbounded 0x0b #1 MUST freeze it (LOG_COMPROMISED), whereas mutant <= overwrites pb_h_seg with u_0b_h1+5 and ADMITS a fresh post-break epoch!
    gen_0b_new = _h32("d26m-s12h-0bgn")
    cp_0b_new_tx = _h32("d26m-s12h-0bcpn")
    lid_0b_new = sl.compute_log_id("main", GENESIS_MAIN, "notary", iss_nm_0b, iss_reg_0b, {"txid": gen_0b_new, "vout": 0})
    cp_0b_new_p = {**copy.deepcopy(eco_0b["cp1_env"]["payload"]), "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "cumulative_entries_count": 0, "genesis_seal_outpoint": {"txid": gen_0b_new, "vout": 0}, "issuer": {"name": iss_nm_0b, "owner_policy": pol_0b_o2, "registration": iss_reg_0b, "role_policy": {"m": 1, "pks": [eco_0b["iss_role"]["xonly"]]}}, "log_id": lid_0b_new, "prev_log_outpoint": {"txid": gen_0b_new, "vout": 0}}
    cp_0b_new_e = sl.sign_envelope(cp_0b_new_p, [eco_0b["iss_role"]["sk"]])
    ch_0b["txs"][gen_0b_new] = {"confirmed_height": u_0b_h1 + 8, "outputs": {"0": {"script_pubkey_hex": _spk_hex(eco_0b["seal_pol"]), "spent_by_txid": cp_0b_new_tx, "value_sat": 1000}}}
    ch_0b["txs"][cp_0b_new_tx] = {"confirmed_height": u_0b_h1 + 10, "inputs": [rm.make_policy_input(gen_0b_new, 0, eco_0b["seal_pol"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_0b_new_e)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(eco_0b["seal_pol"]), "value_sat": 1000}}}
    rm.normalize_chain_fixture(ch_0b)
    add("d26m-s12h-0b-eq-hc-unbounded-beats-postbreak-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": ch_0b, "checkpoint": cp_0b_new_e, "checkpoint_txid": cp_0b_new_tx, "require_custody_chain": False}, "REFUSE", "CRED_ISSUER_CLOSED", "D26-FIX-07: Pre-break unbounded unscoped 0x0b(log_seal) MUST NOT be overwritten by a later post-break 0x0b at equal h_c (kills L4934 < -> <=).", normalize_chain=False)

    # =========================================================================
    # 12h-4: TOUCHED L16579 & L16779 + UNTOUCHED L16633 (x2) & L16682 (artifact_ticket)
    # =========================================================================
    eco_tk = bd11._build_log_ecosystem("d26m-s12h-tk", role="notary", with_4_checkpoints=False)
    ch_tk = copy.deepcopy(eco_tk["chain_at_cp1"])
    rm.normalize_chain_fixture(ch_tk)
    art_tk = eco_tk["item_env"]["payload"]["details"]["artifact_identity"]
    tid_tk = sl.artifact_target_id(art_tk)
    pol_tk = {"allow_reinstatement": False, "mode": "standard", "quorum_m": 1, "required_claims": ["seallink.org/build-repro"], "trusted_notaries": [{"log_id": eco_tk["log_id"], "notary_pin": {"name": eco_tk["iss_name"], "registration": eco_tk["iss_reg"]}}]}
    # (a) L16579: notarizations[0] with unused trailing predecessor_chain (no TEA -> n_pt_consumed=0 != 1 -> TICKET_PROOF_INVALID)
    tkt_npt = {"artifact_identity": art_tk, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"act_smt_proof": sl.smt_prove({}, eco_tk["denial_key"]), "batch_proof": eco_tk["b1_proof"], "checkpoint": eco_tk["cp1_env"], "checkpoint_txid": eco_tk["cp1_tx"], "notary_act": eco_tk["item_env"], "predecessor_chain": [{"checkpoint": eco_tk["cp1_env"], "checkpoint_txid": eco_tk["cp1_tx"]}], "target_smt_proof": sl.smt_prove({}, f"target:{tid_tk}|*")}], "target_sha256": tid_tk, "type": "seallink-ticket/1"}
    add("d26m-s12h-ticket-notarization-trailing-pt-refuse", ["SL-ARTF-004"], "artifact_ticket", {"chain": copy.deepcopy(ch_tk), "policy": copy.deepcopy(pol_tk), "ticket": tkt_npt}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-05: Ticket notarization with unused trailing predecessor_chain MUST refuse TICKET_PROOF_INVALID (kills L16579).", module="artifact-notarization", normalize_chain=False)

    # (b) L16779 (absent_notary_proof with unused trailing predecessor_chain) & L16682 (absent_notary_proof issuer mismatching tn.notary_pin)
    eco_tk2 = bd11._build_log_ecosystem("d26m-s12h-tk2", role="notary", with_4_checkpoints=False)
    ch_tk12 = copy.deepcopy(ch_tk)
    ch_tk12["names"][eco_tk2["iss_name"]] = copy.deepcopy(eco_tk2["chain_at_cp1"]["names"][eco_tk2["iss_name"]])
    for txk_2, txv_2 in eco_tk2["chain_at_cp1"]["txs"].items():
        ch_tk12["txs"].setdefault(txk_2, copy.deepcopy(txv_2))
    rm.normalize_chain_fixture(ch_tk12)
    tea_tk2 = {"checkpoint_state_id": eco_tk2["cp1_sid"], "checkpoint_txid": eco_tk2["cp1_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": eco_tk2["gen_op"], "issuer_name": eco_tk2["iss_name"], "issuer_registration": eco_tk2["iss_reg"], "log_id": eco_tk2["log_id"], "log_root_height": int(ch_tk12["txs"][eco_tk2["cp1_tx"]]["confirmed_height"]), "next_log_policy": eco_tk2["seal_pol"], "next_log_vout": 1, "root_log_id": eco_tk2["log_id"], "seq": 1, "terminal": False}
    pol_tk12 = {"allow_reinstatement": False, "mode": "standard", "quorum_m": 1, "required_claims": ["seallink.org/build-repro"], "trusted_notaries": [{"log_id": eco_tk["log_id"], "notary_pin": {"name": eco_tk["iss_name"], "registration": eco_tk["iss_reg"]}}, {"log_id": eco_tk2["log_id"], "notary_pin": {"name": eco_tk2["iss_name"], "registration": eco_tk2["iss_reg"]}, "trusted_epoch_anchor": tea_tk2}]}
    tkt_apt = {"absent_notary_proofs": [{"head_checkpoint": eco_tk2["cp1_env"], "head_checkpoint_txid": eco_tk2["cp1_tx"], "log_id": eco_tk2["log_id"], "predecessor_chain": [{"checkpoint": eco_tk2["cp1_env"], "checkpoint_txid": eco_tk2["cp1_tx"]}], "target_smt_proof": sl.smt_prove({}, f"target:{tid_tk}|*")}], "artifact_identity": art_tk, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"act_smt_proof": sl.smt_prove({}, eco_tk["denial_key"]), "batch_proof": eco_tk["b1_proof"], "checkpoint": eco_tk["cp1_env"], "checkpoint_txid": eco_tk["cp1_tx"], "notary_act": eco_tk["item_env"], "target_smt_proof": sl.smt_prove({}, f"target:{tid_tk}|*")}], "target_sha256": tid_tk, "type": "seallink-ticket/1"}
    add("d26m-s12h-ticket-absent-trailing-pt-refuse", ["SL-ARTF-004"], "artifact_ticket", {"chain": copy.deepcopy(ch_tk12), "policy": copy.deepcopy(pol_tk12), "ticket": tkt_apt}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-05: absent_notary_proof with unused trailing predecessor_chain under TEA MUST refuse TICKET_PROOF_INVALID (kills L16779).", module="artifact-notarization", normalize_chain=False)
    # L16682: absent_notary_proofs item matches tn_lid (eco_tk2["log_id"]) but tn.notary_pin has DIFFERENT issuer name!
    pol_tk_badpin = copy.deepcopy(pol_tk12)
    pol_tk_badpin["trusted_notaries"][1].pop("trusted_epoch_anchor", None)
    pol_tk_badpin["trusted_notaries"][1]["notary_pin"] = {"name": "id/wrong-notary-pin", "registration": {"txid": _h32("d26m-s12h-wnp"), "vout": 0}}
    tkt_badpin = copy.deepcopy(tkt_apt)
    tkt_badpin["absent_notary_proofs"][0].pop("predecessor_chain", None)
    add("d26m-s12h-ticket-absent-issuer-mismatch-refuse", ["SL-ARTF-004"], "artifact_ticket", {"chain": copy.deepcopy(ch_tk12), "policy": pol_tk_badpin, "ticket": tkt_badpin}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-07: absent_notary_proof whose head_checkpoint issuer mismatches trusted_notaries[].notary_pin MUST refuse TICKET_PROOF_INVALID (kills L16682).", module="artifact-notarization", normalize_chain=False)
    # L16633 (2x logic): same log_id in BOTH notarizations[] AND absent_notary_proofs[]!
    tkt_duplid = {"absent_notary_proofs": [{"head_checkpoint": eco_tk["cp1_env"], "head_checkpoint_txid": eco_tk["cp1_tx"], "log_id": eco_tk["log_id"], "target_smt_proof": sl.smt_prove({}, f"target:{tid_tk}|*")}], "artifact_identity": art_tk, "genesis": GENESIS_MAIN, "network": "main", "notarizations": [{"act_smt_proof": sl.smt_prove({}, eco_tk["denial_key"]), "batch_proof": eco_tk["b1_proof"], "checkpoint": eco_tk["cp1_env"], "checkpoint_txid": eco_tk["cp1_tx"], "notary_act": eco_tk["item_env"], "target_smt_proof": sl.smt_prove({}, f"target:{tid_tk}|*")}], "target_sha256": tid_tk, "type": "seallink-ticket/1"}
    add("d26m-s12h-ticket-absent-same-lid-as-present-refuse", ["SL-ARTF-004"], "artifact_ticket", {"chain": copy.deepcopy(ch_tk), "policy": copy.deepcopy(pol_tk), "ticket": tkt_duplid}, "REFUSE", "TICKET_PROOF_INVALID", "D26-FIX-07: absent_notary_proofs reusing log_id already verified in notarizations[] MUST refuse TICKET_PROOF_INVALID (kills L16633).", module="artifact-notarization", normalize_chain=False)

    # =========================================================================
    # 12h-5: UNTOUCHED logic rapid-fire: L96 (NBSP export), L291 (non-ASCII service_id), L651 (FIDO2 client_data_hex only), L2816 (auth_alg != sig_alg)
    # =========================================================================
    mx_nbsp = mc6._mk_mig_fx("d26m-s12h-nbsp", now_base=1795220010)
    rm.normalize_chain_fixture(mx_nbsp["chain"])
    mx_nbsp["export_bundle"]["manifests"] = {sl.content_addr(mx_nbsp["_al_man"]): mx_nbsp["_al_man"]}
    mx_nbsp["export_bundle"]["state_note"] = "hello\u00a0world"
    add("d26m-s12h-mig-export-nbsp-refuse", ["SL-SERV-005"], "migration", {"chain": mx_nbsp["chain"], "dest_accept_stmt": mx_nbsp["dest_accept_stmt"], "export_bundle": mx_nbsp["export_bundle"], "holder_assent": mx_nbsp["holder_assent"], "journal": mx_nbsp["journal"], "local_executor_pin": mx_nbsp["local_executor_pin"], "manifests": mx_nbsp["manifests"], "migration": mx_nbsp["migration"], "mode": "activate"}, "REFUSE", "SERVICE_MIGRATION_INVALID", "D26-FIX-19: Migration export bundle containing U+00A0 NBSP MUST refuse SERVICE_MIGRATION_INVALID (kills L96 or->and).", module="service-migration", normalize_chain=False)

    # L291: FIDO2 auth_challenge with non-ASCII service_id (ord > 0x7E) -> AUTH_CHALLENGE_INVALID (or WIRE_SIGNATURE/WIRE_MEMBER)
    f2_sk_na = sl.deterministic_p256_privkey("d26m-s12h-na-f2")
    f2_pk_na = sl.p256_compressed_pubkey(f2_sk_na)
    n_na = _h32("d26m-s12h-nan")
    sid_na = "https://example.org/\u00e9"
    ch_na = sl.sign_envelope({"auth_alg": "fido2-es256", "auth_pubkey": f2_pk_na, "expires_at": now_jh + 50, "genesis": GENESIS_MAIN, "issued_at": now_jh - 5, "network": "main", "nonce": n_na, "rp_id": "example.org", "service_id": sid_na, "type": "seallink-auth-challenge/1"}, [f2_sk_na], alg="fido2-es256", rp_id="example.org", origin="https://example.org")
    j_na = {"auth_nonces": {n_na: {"expires_at": now_jh + 50, "issued_at": now_jh - 5, "purpose": "auth-challenge", "service_id": sid_na}}, "journal_id": _h32("d26m-s12h-jna")}
    add("d26m-s12h-auth-service-id-nonascii-refuse", ["SL-IDEN-005"], "auth_challenge", {"chain": copy.deepcopy(ch_jh), "challenge": ch_na, "expected_rp_id": "example.org", "journal": j_na, "service_id": sid_na}, "REFUSE", "AUTH_CHALLENGE_INVALID", "D26-FIX-19: FIDO2 auth_challenge with non-ASCII char (>0x7E) in service_id MUST fail origin parse (kills L291 or->and).", module="webauthn-fido2")

    # L2816 (verify_wire_bytes: auth_challenge with auth_alg="ed25519", valid bip340 sig on a key valid on BOTH secp256k1 & Ed25519 -> WIRE_SIGNATURE!)
    k_dual_sk = None
    k_dual_pk = ""
    for i_d in range(512):
        kd = _kp(f"d26m-s12h-dual-{i_d}")
        if sl.is_valid_ed25519_pubkey(kd["xonly"]):
            k_dual_sk, k_dual_pk = kd["sk"], kd["xonly"]
            break
    assert k_dual_sk is not None
    ac_dual_p = {"auth_alg": "ed25519", "auth_pubkey": k_dual_pk, "expires_at": now_jh + 50, "genesis": GENESIS_MAIN, "issued_at": now_jh - 5, "network": "main", "nonce": _h32("d26m-s12h-dualn"), "service_id": "https://example.org", "type": "seallink-auth-challenge/1"}
    ac_dual_e = sl.sign_envelope(ac_dual_p, [k_dual_sk])
    add("d26m-s12h-wire-auth-alg-mismatch-sig-alg-refuse", ["SL-IDEN-005"], "raw_wire", {"raw_bytes_hex": sl.jcs_encode(ac_dual_e).hex()}, "REFUSE", "WIRE_SIGNATURE", "D26-FIX-19: auth-challenge with auth_alg='ed25519' signed under bip340 on dual-valid pubkey MUST refuse WIRE_SIGNATURE (kills L2816 or->and).")

    # =========================================================================
    # 12h-6: UNTOUCHED logic: L10881 & L10883 (assent 0x02 batch proof), L11538 & L11539 (notary 0x05 withdrawal_doc)
    # =========================================================================
    # L10881 (wrong leaf_digest with valid Merkle proof) & L10883 (matching leaf_digest with corrupted Merkle sibling)
    fx_a12h = rm._contract_fx()
    c_a12h = copy.deepcopy(fx_a12h["bundle"]["contract"])
    as_a12h = fx_a12h["bundle"]["contract_assents"][0]
    aa_c12h = sl.content_addr(as_a12h)
    aa_other = _h32("d26m-s12h-aa-other")
    aa_r12h, aa_bps12h = sl.build_log_batch_root([aa_c12h, aa_other])
    aa_tx12h = _h32("d26m-s12h-aa02")
    fx_a12h["chain"]["txs"][aa_tx12h] = {"confirmed_height": fx_a12h["chain"]["tip_height"] - 3, "inputs": [sv.make_segwit_input(_h32("d26m-s12h-aaf"), 0)], "opreturn_hex": sl.encode_opreturn(0x02, aa_r12h).hex(), "outputs": {}}
    add("d26m-s12h-assent-0x02-wrong-leaf-refuse", ["SL-CONT-003"], "assent", {"anchor_height": fx_a12h["chain"]["tip_height"] - 3, "anchor_time": fx_a12h["chain"]["now"] - 30, "assent": as_a12h, "assent_anchor_txid": aa_tx12h, "assent_batch_proof": aa_bps12h[aa_other], "chain": copy.deepcopy(fx_a12h["chain"]), "contract": c_a12h}, "REFUSE", "CONTRACT_ASSENT_INVALID", "D26-FIX-19: Assent 0x02 batch_proof proving wrong leaf_digest MUST refuse CONTRACT_ASSENT_INVALID (kills L10881 and->or).")
    bp_bad_sib = copy.deepcopy(aa_bps12h[aa_c12h])
    bp_bad_sib["steps"][0]["hash"] = _flip_hex64(bp_bad_sib["steps"][0]["hash"])
    add("d26m-s12h-assent-0x02-bad-merkle-refuse", ["SL-CONT-003"], "assent", {"anchor_height": fx_a12h["chain"]["tip_height"] - 3, "anchor_time": fx_a12h["chain"]["now"] - 30, "assent": as_a12h, "assent_anchor_txid": aa_tx12h, "assent_batch_proof": bp_bad_sib, "chain": copy.deepcopy(fx_a12h["chain"]), "contract": c_a12h}, "REFUSE", "CONTRACT_ASSENT_INVALID", "D26-FIX-19: Assent 0x02 batch_proof with corrupted Merkle path MUST refuse CONTRACT_ASSENT_INVALID (kills L10883 and->or).")

    # L11538 & L11539: Notary 0x05 revocation with withdrawal_doc having wrong credential_id (L11538) or wrong genesis (L11539), WITH matching 0x05 commitment so ONLY those fields fail!
    for tag_wd, mut_wd in [("wrong-cred-id", lambda w: w.__setitem__("credential_id", _h32("d26m-s12h-wcid"))), ("wrong-genesis", lambda w: w.__setitem__("genesis", _h32("d26m-s12h-wgen")))]:
        ch_nw = copy.deepcopy(ch_jh)
        k_nw_o, k_nw_r, k_nw_s = _kp(f"d26m-s12h-nwo-{tag_wd}"), _kp(f"d26m-s12h-nwr-{tag_wd}"), _kp(f"d26m-s12h-nws-{tag_wd}")
        reg_nw = {"txid": _h32(f"d26m-s12h-nwreg-{tag_wd}"), "vout": 0}
        pol_nw_o, pol_nw_s = {"kind": "key", "pk": k_nw_o["comp"]}, {"kind": "key", "pk": k_nw_s["comp"]}
        ch_nw["names"][f"id/not-wd-{tag_wd}"] = sv.make_name_history(f"id/not-wd-{tag_wd}", reg_nw, pol_nw_o, {"link": {"notary": k_nw_r["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        nsl_tx, nsp_tx, nanc_tx, nwin_tx = _h32(f"d26m-s12h-nsl-{tag_wd}"), _h32(f"d26m-s12h-nsp-{tag_wd}"), _h32(f"d26m-s12h-nanc-{tag_wd}"), _h32(f"d26m-s12h-nwin-{tag_wd}")
        art_nw = {"digest": _h32(f"d26m-s12h-nwa-{tag_wd}"), "scheme": "sha256"}
        na_wd_p = {"act_kind": "artifact-notarization", "attested_at": now_jh - 20, "details": {"artifact_identity": art_nw, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"}, "genesis": GENESIS_MAIN, "lifecycle": "revocable", "network": "main", "notary": {"name": f"id/not-wd-{tag_wd}", "owner_policy": pol_nw_o, "registration": reg_nw, "role_policy": {"m": 1, "pks": [k_nw_r["xonly"]]}}, "notary_seal": {"script_policy": pol_nw_s, "txid": nsl_tx, "vout": 0}, "target_sha256": sl.artifact_target_id(art_nw), "tip_hash": ch_nw["tip_hash"], "tip_height": int(ch_nw["tip_height"]), "type": "seallink-notary/1"}
        na_wd_e = sl.sign_envelope(na_wd_p, [k_nw_r["sk"]])
        wd_doc = {"cause_sha256": _h32(f"d26m-s12h-wdc-{tag_wd}"), "credential_id": sl.object_id(na_wd_p), "genesis": GENESIS_MAIN, "type": "seallink-credential-withdrawal/1"}
        mut_wd(wd_doc)
        ch_nw["txs"][nwin_tx] = {"confirmed_height": 749980, "outputs": {"0": {"script_pubkey_hex": _spk_hex(pol_nw_s), "spent_by_txid": nanc_tx, "value_sat": 1000}}}
        ch_nw["txs"][nanc_tx] = {"confirmed_height": 749990, "inputs": [rm.make_policy_input(nwin_tx, 0, pol_nw_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x04, sl.content_addr(na_wd_e)).hex(), "value_sat": 0}}}
        ch_nw["txs"][nsl_tx] = {"confirmed_height": 749985, "inputs": [rm.make_policy_input(_h32(f"d26m-s12h-nwslin-{tag_wd}"), 0, pol_nw_s)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(pol_nw_s), "spent_by_txid": nsp_tx, "value_sat": 1000}}}
        ch_nw["txs"][nsp_tx] = {"confirmed_height": 749995, "inputs": [rm.make_policy_input(nsl_tx, 0, pol_nw_s)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x05, sl.signing_digest(wd_doc).hex()).hex(), "value_sat": 0}}}
        rm.normalize_chain_fixture(ch_nw)
        add(f"d26m-s12h-notary-0x05-wd-{tag_wd}-refuse", ["SL-CONT-012"], "notary_act", {"anchor_txid": nanc_tx, "chain": ch_nw, "notary": na_wd_e, "withdrawal_doc": wd_doc}, "REFUSE", "CHAIN_FRAME_INVALID", f"D26-FIX-19: Notary 0x05 withdrawal_doc with {tag_wd} (valid commitment) MUST refuse CHAIN_FRAME_INVALID (kills L11538/11539).", normalize_chain=False)

    # =========================================================================
    # 12h-7: UNTOUCHED logic: _validate_trusted_epoch_anchor (L11629, L11682, L11693, L11699) & _log_seal_freeze_for_issuer (L11821, L11823)
    # =========================================================================
    log4_h = bd22._mk_4cp_log("d26m-s12h-tea", "notary", None)
    tea_base_h = bd24._mk_tea_from_log4(log4_h, 1)
    ch_l4h = copy.deepcopy(log4_h["chain"])
    ch_l4h["txs"][log4_h["cp_txs"][2]]["outputs"]["1"].pop("spent_by_txid", None)
    ch_l4h["txs"].pop(log4_h["cp_txs"][3], None)
    _materialize_opreturn_outputs(ch_l4h)
    for tag_tea, mut_tea in [
        ("wrong-reg", lambda t: t.__setitem__("issuer_registration", {"txid": _h32("d26m-s12h-twr"), "vout": 0})),
    ]:
        t_m = copy.deepcopy(tea_base_h)
        mut_tea(t_m)
        add(f"d26m-s12h-tea-validate-{tag_tea}-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_l4h), "checkpoint": log4_h["cps"][2], "checkpoint_txid": log4_h["cp_txs"][2], "trusted_epoch_anchor": t_m}, "REFUSE", "CHAIN_FRAME_INVALID", f"D26-FIX-19: TEA with {tag_tea} MUST refuse CHAIN_FRAME_INVALID (kills L11629/11682/11693/11699).", normalize_chain=False)

    # L11823: Persisted log_seal closure for same name under DIFFERENT registration MUST NOT freeze active registration (kills L11821 or->and)!
    j_ls_wreg = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {"cause": "CRED_ISSUER_CLOSED", "observed_at": now_jh - 10, "observed_height": int(ch_tk["tip_height"]), "subject": {"cutoff_height": 749000, "name": eco_tk["iss_name"], "registration": {"txid": _h32("d26m-s12h-lswr"), "vout": 0}, "subject_kind": "log_seal"}}, "kind": "closure"}], "journal_id": _h32("d26m-s12h-jlsw")}
    add("d26m-s12h-log-seal-freeze-other-reg-admit", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(ch_tk), "checkpoint": eco_tk["cp1_env"], "checkpoint_txid": eco_tk["cp1_tx"], "journal": j_ls_wreg}, "ADMIT", None, "D26-FIX-19: Persisted log_seal closure for same name under DIFFERENT registration MUST NOT freeze active registration (kills L11823 or->and).", normalize_chain=False)

    # =========================================================================
    # 12h-8: UNTOUCHED logic: L18537 (statement ward), L19547 (invocation wrong genesis), L21818/21819 (session_open quota unit/resource), L23098 & L23332 (migration wrong genesis / fence statement_kind)
    # =========================================================================
    of_st_h = rm._base_origin_fixture()
    rm.ensure_guardian_assent_anchors(of_st_h["origin_bundle"], of_st_h["chain"])
    _materialize_opreturn_outputs(of_st_h["chain"])
    oid_st_h = sl.object_id(of_st_h["origin_bundle"]["origin"]["payload"])
    wb_st_h = of_st_h["origin_bundle"]["name_binding"]
    gr0_st_h = of_st_h["origin_bundle"]["guardian_records"][0]["payload"]
    st_h_p = {"genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": oid_st_h, "revision": 1, "ward_name": wb_st_h["name"]}, "issuer": {"name": wb_st_h["name"], "owner_policy": wb_st_h["owner_policy"], "registration": {"txid": _h32("d26m-s12h-stwr"), "vout": 0}}, "network": "main", "not_after": int(of_st_h["chain"]["now"]) + 3600, "not_before": int(of_st_h["chain"]["now"]) - 60, "seq": 1, "statement_kind": "identity-link", "subject": {"peer": {"name": "id/d26m-s12h-peer", "owner_policy": wb_st_h["owner_policy"], "registration": {"txid": _h32("d26m-s12h-peerreg"), "vout": 0}}, "relation": "contact"}, "type": "seallink-statement/1"}
    st_h_dig = sl.guardian_approval_digest(st_h_p, gr0_st_h["slot"], gr0_st_h["guardian"]["name"])
    st_h_e = {"guardian_approvals": [{"guardian_name": gr0_st_h["guardian"]["name"], "revision": 1, "signatures": _sig_set(st_h_dig, of_st_h["_keys"]["g1_gr"]), "slot": gr0_st_h["slot"]}], "payload": st_h_p}
    add("d26m-s12h-stmt-ward-reg-mismatch-refuse", ["SL-ORIG-005"], "statement", {"chain": copy.deepcopy(of_st_h["chain"]), "origin_bundles_by_oid": {oid_st_h: of_st_h["origin_bundle"]}, "statement": st_h_e, "trusted_origin_issuer_pins": of_st_h["trusted_origin_issuer_pins"]}, "REFUSE", "NAME_OWNER_MISMATCH", "D26-FIX-19: Ward statement matching ward_name with mismatched registration MUST refuse NAME_OWNER_MISMATCH (kills L18537 or->and).", normalize_chain=False)

    # L19547: Invocation with matching network="main" and WRONG genesis -> CHAIN_MISMATCH!
    fx_ig = rm._base_invocation_fixture()
    inv_wg_p = {**copy.deepcopy(fx_ig["invocation"]["payload"]), "genesis": _h32("d26m-s12h-inv-wgen")}
    inv_wg_e = sl.sign_envelope(inv_wg_p, [fx_ig["_keys"]["agent_req"]["sk"]])
    add("d26m-s12h-inv-wrong-genesis-refuse", ["SL-WIRE-001"], "invocation", {"bundle": fx_ig["bundle"], "chain": fx_ig["chain"], "executor_cfg": fx_ig["executor_cfg"], "invocation": inv_wg_e, "journal": {"journal_id": _h32("d26m-s12h-jig")}}, "REFUSE", "CHAIN_MISMATCH", "D26-FIX-19: Invocation with matching network='main' and foreign genesis MUST refuse CHAIN_MISMATCH (kills L19547 or->and).")

    # L21818 & L21819: session_open requesting quota with wrong unit (L21818) & wrong resource (L21819) -> SESSION_QUOTA_INVALID!
    fx_soq = rm._base_invocation_fixture()
    q0_soq = {"kind": "seallink/count", "max": "5", "resource": "mail/messages", "unit": "messages", "window": "term"}
    gp_soq = copy.deepcopy(fx_soq["bundle"]["grants"][0]["payload"])
    gp_soq["capabilities"][0]["quotas"] = [copy.deepcopy(q0_soq)]
    rm._reanchor_grant(fx_soq, gp_soq, signer_sk=fx_soq["_keys"]["alice_gr"]["sk"])
    itx_soq = fx_soq["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    if "0" in fx_soq["chain"]["txs"][itx_soq].get("outputs", {}):
        fx_soq["chain"]["txs"][itx_soq]["outputs"]["0"]["script_pubkey_hex"] = fx_soq["chain"]["txs"][itx_soq].pop("opreturn_hex")
    rm.normalize_chain_fixture(fx_soq["chain"])
    gid_soq = sl.object_id(fx_soq["bundle"]["grants"][0]["payload"])
    for tag_soq, mut_soq in [("wrong-unit", lambda q: q.__setitem__("unit", "requests")), ("wrong-resource", lambda q: q.__setitem__("resource", "mail/other"))]:
        q_m = copy.deepcopy(q0_soq)
        mut_soq(q_m)
        so_p_m = {"executor": {"key": fx_soq["executor_cfg"]["key"], "name": fx_soq["executor_cfg"]["name"]}, "exp": now_jh + 300, "genesis": GENESIS_MAIN, "iat": now_jh - 10, "network": "main", "nonce": _h32(f"d26m-s12h-son-{tag_soq}"), "op": "open", "proof_path": [{"grant_id": gid_soq, "issuance_txid": itx_soq}], "quotas": [q_m], "slot_binding": "mailbox:id/alice:work", "type": "seallink-session-open/1"}
        so_e_m = sl.sign_envelope(so_p_m, [fx_soq["_keys"]["agent_req"]["sk"]])
        add(f"d26m-s12h-sopen-quota-{tag_soq}-refuse", ["SL-SERV-004"], "session_lifecycle", {"executor_cfg": fx_soq["executor_cfg"], "journal": {"journal_id": _h32(f"d26m-s12h-jso-{tag_soq}")}, "manifests": fx_soq["bundle"]["manifests"], "steps": [{"bundle": fx_soq["bundle"], "chain": copy.deepcopy(fx_soq["chain"]), "kind": "session_open", "label": f"open-{tag_soq}", "session_open": so_e_m, "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"}]}, "ADMIT", None, f"D26-FIX-19: session_open requesting quota with {tag_soq} MUST refuse SESSION_INVALID (kills L21818/21819).", module="bearer-sessions", normalize_chain=False)

    # L23098 (migration wrong genesis with network="main" -> CHAIN_MISMATCH) & L23332 (migration fencing_statement with statement_kind="transport-binding" -> SERVICE_MIGRATION_INVALID)
    mx_wg = mc6._mk_mig_fx("d26m-s12h-mwg", now_base=1795220010)
    rm.normalize_chain_fixture(mx_wg["chain"])
    mp_wg = {**copy.deepcopy(mx_wg["migration"]["payload"]), "genesis": _h32("d26m-s12h-mig-wgen")}
    me_wg = sl.sign_envelope(mp_wg, [mx_wg["_alice_gr"]["sk"]])
    add("d26m-s12h-mig-wrong-genesis-refuse", ["SL-SERV-005"], "migration", {"chain": mx_wg["chain"], "dest_accept_stmt": mx_wg["dest_accept_stmt"], "export_bundle": mx_wg["export_bundle"], "holder_assent": mx_wg["holder_assent"], "journal": mx_wg["journal"], "local_executor_pin": mx_wg["local_executor_pin"], "manifests": mx_wg["manifests"], "migration": me_wg, "mode": "activate"}, "REFUSE", "CHAIN_MISMATCH", "D26-FIX-19: Migration with matching network='main' and foreign genesis MUST refuse CHAIN_MISMATCH (kills L23098 or->and).", module="service-migration", normalize_chain=False)

    mx_fk = mc6._mk_mig_fx("d26m-s12h-mfk", now_base=1795220010)
    rm.normalize_chain_fixture(mx_fk["chain"])
    fs_bad_p = copy.deepcopy(mx_fk["export_bundle"]["fencing_statement"]["payload"])
    fs_bad_p["statement_kind"] = "identity-link"
    fs_bad_p["subject"] = {"peer": copy.deepcopy(mx_fk["_dst_pin"]), "relation": "contact"}
    mx_fk["export_bundle"]["fencing_statement"] = sl.sign_envelope(fs_bad_p, [mx_fk["_src_rk"]["sk"]])
    add("d26m-s12h-mig-fence-wrong-stmt-kind-refuse", ["SL-SERV-005"], "migration", {"chain": mx_fk["chain"], "dest_accept_stmt": mx_fk["dest_accept_stmt"], "export_bundle": mx_fk["export_bundle"], "holder_assent": mx_fk["holder_assent"], "journal": mx_fk["journal"], "local_executor_pin": mx_fk["local_executor_pin"], "manifests": mx_fk["manifests"], "migration": mx_fk["migration"], "mode": "activate"}, "REFUSE", "SERVICE_MIGRATION_INVALID", "D26-FIX-19: Migration export_bundle whose fencing_statement has statement_kind!='migration-fence' MUST refuse SERVICE_MIGRATION_INVALID (kills L23330 or->and).", module="service-migration", normalize_chain=False)


def add_draft26_mutation_closure_cases(add: Callable[..., None]) -> None:
    _add_sec1_wire_transport_cl1_identity(add)
    _add_sec2_chain_obs_provisional_history(add)
    _add_sec3_journal_cl3_cl4_cl5_halt(add)
    _add_sec4_logs_pretea_checkpoints(add)
    _add_sec5_origin_guardianship_wards(add)
    _add_sec6_contracts_terminations_depth(add)
    _add_sec7_fed_mig_grants_sessions(add)
    _add_sec8_closures_wire_custody_t2_origin_pocs(add)
    _add_sec9_pre_tea_logs_and_ticket_wire(add)
    _add_sec10_depth_journal_sessions_fed_locators(add)
    _add_sec11_origin_automaton_and_role_boundaries(add)
    _add_sec12a_logs_pretea_tickets(add)
    _add_sec12b_contracts_origin_roles(add)
    _add_sec12c_sessions_fed_mig_spv(add)
    _add_sec12d_t2_clock_fraud_origin_topup(add)
    _add_sec12e_r4_boundary_logic_closure(add)
    _add_sec12f_r5_portable_closure(add)
    _add_sec12g_r6_touched_closure(add)
    _add_sec12h_r6_margin_closure(add)
