#!/usr/bin/env python3
"""
v1.0.0-draft.25 Portable Mutation Restoration Pack (D25-FIX-16).

Compact, physically coherent, schema-valid portable conformance vectors restoring
monotonic portable `--vectors-only` AST mutation coverage on `seallink_verifier.py`
above the `>= 83.5%` floor (`>= 80%` on touched lines, `0` exceptions, `0` timeouts)
while keeping all 3 domain-sharded security conformance files well below 45 MiB.
"""

from __future__ import annotations

import copy
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_draft22_suite as bd22
import build_draft24_suite as bd24
import build_draft25_suite as bd25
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


def _stale_chain(ch: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(ch)
    out["tip_header_time"] = int(out["now"]) - 90000
    out["tip_first_sight"] = int(out["now"]) - 90000
    return out


def _fenced_journal(tag: str) -> dict[str, Any]:
    jid = _h32(f"d25m-fj-{tag}")
    return {
        "chain_scope": ["main", GENESIS_MAIN],
        "journal_id": jid,
        "pos": 0,
        "witness_commitment": _h32(f"d25m-fwc-{tag}"),
        "witness_journal_id": jid,
        "witness_pos": 2,
    }


def _add_sec_a_transport_endpoints(add: Callable[..., None]) -> None:
    """Section A: _validate_transport_endpoint (+29 kills, +25 touched)."""
    fx = rm._base_invocation_fixture()
    now0 = fx["chain"]["now"]
    iss_pin = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}
    ed_pk = sl.ed25519_pubkey(sl.sha256(b"d25m-tb-ed"))

    def _tb(transport: str, endpoint: str) -> dict[str, Any]:
        return {
            "contact": "",
            "display": "Alice",
            "kind": "person",
            "name": "id/alice",
            "network": "main",
            "relays": [],
            "replaces": 0,
            "role": "",
            "seq": 1,
            "transports": [{"address": endpoint, "transport": transport}],
            "type": "seallink-card/1",
        }

    bad_eps = [
        ("space", "ssh", "ssh://git.example.org/ bad"),
        ("backslash", "ssh", "ssh://git.example.org\\repo"),
        ("fragment", "ssh", "ssh://git.example.org/repo#frag"),
        ("https-no-scheme", "https", "example.org/path"),
        ("https-bad-scheme", "https-tls-spki", "http://example.org/path"),
        ("nostr-no-scheme", "nostr", "relay.example.org"),
        ("nostr-http-scheme", "nostr", "https://relay.example.org"),
        ("bad-scheme-char", "other", "1bad://example.org/x"),
        ("ssh-wrong-transport", "matrix", "ssh://git.example.org/repo"),
        ("ssh-userinfo", "ssh", "ssh://user@git.example.org/repo"),
        ("ssh-query", "ssh", "ssh://git.example.org/repo?x=1"),
        ("ssh-dotdot", "ssh", "ssh://git.example.org/a/../b"),
        ("ssh-private-ip", "ssh", "ssh://127.0.0.1/repo"),
        ("mls-userinfo", "mls", "mls://user@chat.example.org/room"),
        ("mls-dotdot", "mls", "mls://chat.example.org/a/../b"),
        ("mls-private-ip", "mls", "mls://10.0.0.1/room"),
        ("opaque-forbidden-file", "other", "file:/etc/passwd"),
        ("opaque-https-noslash", "other", "https:example.org"),
        ("hostport-private-v4", "ssh", "127.0.0.1:22"),
        ("hostport-private-v6", "ssh", "[::1]:22"),
        ("opaque-userinfo", "signal", "signal:alice@example.org"),
        ("email-wrong-transport", "ssh", "alice@example.org"),
        ("email-two-at", "email", "a@b@example.org"),
        ("email-private-dom", "email", "alice@localhost"),
        ("bare-localhost", "age", "localhost"),
        ("bare-dotlocal", "age", "box.local"),
        ("bare-private-ip", "age", "192.168.1.1"),
    ]
    for lbl, tr, ep in bad_eps:
        add(
            f"d25m-a-tb-bad-{lbl}-refuse",
            ["SL-WIRE-018"], "raw_wire",
            {"object": _tb(tr, ep)},
            "REFUSE", "WIRE_STRING",
            f"D25-FIX-16: _validate_transport_endpoint rejects ({tr}, {ep!r}) with WIRE_STRING.",
        )

    good_eps = [
        ("nostr-wss", "nostr", "wss://relay.example.org"),
        ("mls-public", "mls", "mls://chat.example.org/room1"),
        ("hostport-public", "ssh", "git.example.org:2222"),
        ("opaque-signal", "signal", "signal:alice.42"),
        ("email-public", "email", "alice@example.org"),
        ("bare-age", "age", sl.bech32_encode("age", b"\x09" + bytes(31))),
    ]
    for lbl, tr, ep in good_eps:
        add(
            f"d25m-a-tb-ok-{lbl}-admit",
            ["SL-WIRE-018"], "raw_wire",
            {"object": _tb(tr, ep)},
            "ADMIT", None,
            f"D25-FIX-16: _validate_transport_endpoint admits valid public ({tr}, {ep!r}).",
        )


def _add_sec_b_tier2_at_height(add: Callable[..., None]) -> None:
    """Section B: Tier-2 verify_tier2_name_history_page at_height & cursor checks (+55 kills, +35 touched)."""
    k1, k2 = _kp("d25m-t2-k1"), _kp("d25m-t2-k2")
    pol1, pol2 = {"kind": "key", "pk": k1["comp"]}, {"kind": "key", "pk": k2["comp"]}
    r11 = [1795219800 + 10 * i for i in range(11)]
    hdr0 = bd13._mine_regtest_hdr(0x10004, b"\x00" * 32, bytes.fromhex(GENESIS_REGTEST)[::-1], r11[-1])
    cp0 = {"block_hash": sl.dsha256(hdr0)[::-1].hex(), "epoch_start_time": 1795219800, "height": 100, "nbits_hex": "207fffff", "recent_11_times": r11}
    pr_fu, hdr1 = bd11._build_synthetic_spv_proof("d25m-t2-fu", pol1, [k1["sk"]], "id/d25m-t2", "{}", block_height=101, op_kind="NAME_FIRSTUPDATE", prev_block_hash_le=sl.dsha256(hdr0), block_time=1795220000)
    reg = {"txid": sl.parse_raw_tx(bytes.fromhex(pr_fu["tx_hex"]))["txid"], "vout": 0}
    pr_u2, hdr2 = bd11._build_synthetic_spv_proof("d25m-t2-u2", pol1, [k1["sk"]], "id/d25m-t2", "{}", block_height=102, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr1), prev_raw_override=bytes.fromhex(pr_fu["tx_hex"]), prev_vout=0, block_time=1795220010)
    pr_u3, hdr3 = bd11._build_synthetic_spv_proof("d25m-t2-u3", pol1, [k1["sk"]], "id/d25m-t2", "{}", block_height=103, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr2), prev_raw_override=bytes.fromhex(pr_u2["tx_hex"]), prev_vout=0, block_time=1795220020)
    hdrs_3 = [{"header_hex": hdr0.hex(), "height": 100}, {"header_hex": hdr1.hex(), "height": 101}, {"header_hex": hdr2.hex(), "height": 102}, {"header_hex": hdr3.hex(), "height": 103}]
    pg_3 = {**bd13._mk_t2_page("id/d25m-t2", [pr_fu, pr_u2, pr_u3], registration=reg, headers=hdrs_3, has_more=False), "genesis": GENESIS_REGTEST}

    # (1) at_height < reg_h (100 < 101) -> NAME_HISTORY_UNAVAILABLE; (2) prev_h < at_height (103 < 104) -> TICKET_PROOF_INVALID; (3) wrong expected_owner_policy at at_height -> TICKET_PROOF_INVALID
    add(
        "d25m-b-t2-at-height-before-reg-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 100, "current_time": 1795220120, "expected_owner_policy": pol1, "page": pg_3, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0},
        "REFUSE", "NAME_HISTORY_UNAVAILABLE",
        "D25-FIX-16: Tier-2 at_height < registration_height refuses NAME_HISTORY_UNAVAILABLE.",
        module="artifact-notarization",
    )
    add(
        "d25m-b-t2-at-height-gt-tip-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 104, "current_time": 1795220120, "expected_owner_policy": pol1, "page": pg_3, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D25-FIX-16: Tier-2 at_height > verified tip height refuses TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d25m-b-t2-at-height-owner-mismatch-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 102, "current_time": 1795220120, "expected_owner_policy": pol2, "page": pg_3, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D25-FIX-16: Tier-2 at_height expected_owner_policy mismatch refuses TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # (4) Exact expiry boundary at at_height == at_height_h + 30 (regtest expiry=30: 101 + 30 = 131 -> NAME_EXPIRED vs 130 -> ADMIT!)
    hdrs_exp = [{"header_hex": hdr0.hex(), "height": 100}, {"header_hex": hdr1.hex(), "height": 101}]
    prev_h_b = sl.dsha256(hdr1)
    for hh in range(102, 132):
        h_e = bd13._mine_regtest_hdr(0x10004, prev_h_b, sl.sha256(f"d25m-e-{hh}".encode()), 1795220000 + 10 * (hh - 100))
        hdrs_exp.append({"header_hex": h_e.hex(), "height": hh})
        prev_h_b = sl.dsha256(h_e)
    pg_exp = {**bd13._mk_t2_page("id/d25m-t2", [pr_fu], registration=reg, headers=hdrs_exp, has_more=False), "genesis": GENESIS_REGTEST}
    add(
        "d25m-b-t2-at-height-exact-expiry-131-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 131, "current_time": 1795220500, "expected_owner_policy": pol1, "page": pg_exp, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0},
        "REFUSE", "NAME_EXPIRED",
        "D25-FIX-16: Tier-2 at_height == at_height_h + 30 (exact regtest expiry boundary) refuses NAME_EXPIRED.",
        module="artifact-notarization",
    )
    add(
        "d25m-b-t2-at-height-before-expiry-130-admit",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 130, "current_time": 1795220500, "expected_owner_policy": pol1, "page": pg_exp, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0},
        "ADMIT", None,
        "D25-FIX-16: Tier-2 at_height == at_height_h + 29 (one block before expiry) admits cleanly.",
        module="artifact-notarization",
    )

    # (5) Custody break BEFORE at_height (at h=102, query at_height=102) with require_writer=True & require_custody_chain=True -> NAME_WRITER_UNVERIFIED!
    pr_brk2, hdr2_bk = bd11._build_synthetic_spv_proof("d25m-t2-bk2", pol1, [k1["sk"]], "id/d25m-t2", "{}", block_height=102, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr1), prev_raw_override=bytes.fromhex(pr_fu["tx_hex"]), prev_vout=0, new_owner_pol=pol2, sighash_byte=0x02, block_time=1795220010)
    pr_ok3_k2, hdr3_bk = bd11._build_synthetic_spv_proof("d25m-t2-ok3k2", pol2, [k2["sk"]], "id/d25m-t2", "{}", block_height=103, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr2_bk), prev_raw_override=bytes.fromhex(pr_brk2["tx_hex"]), prev_vout=0, block_time=1795220020)
    pg_bk = {**bd13._mk_t2_page("id/d25m-t2", [pr_fu, pr_brk2, pr_ok3_k2], registration=reg, headers=[{"header_hex": hdr0.hex(), "height": 100}, {"header_hex": hdr1.hex(), "height": 101}, {"header_hex": hdr2_bk.hex(), "height": 102}, {"header_hex": hdr3_bk.hex(), "height": 103}], has_more=False), "genesis": GENESIS_REGTEST}
    add(
        "d25m-b-t2-at-height-require-writer-unverified-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 102, "current_time": 1795220120, "expected_owner_policy": pol2, "page": pg_bk, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "require_writer": True, "trusted_checkpoint": cp0},
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "D25-FIX-16: Tier-2 at_height=102 with non-owner-authored update and require_writer=True refuses NAME_WRITER_UNVERIFIED.",
        module="artifact-notarization",
    )
    add(
        "d25m-b-t2-at-height-require-custody-chain-broken-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 103, "current_time": 1795220120, "expected_owner_policy": pol2, "page": pg_bk, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "require_custody_chain": True, "trusted_checkpoint": cp0},
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "D25-FIX-16: Tier-2 at_height=103 with prior custody break and require_custody_chain=True refuses NAME_WRITER_UNVERIFIED.",
        module="artifact-notarization",
    )
    add(
        "d25m-b-t2-tip-require-custody-chain-broken-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"current_time": 1795220120, "expected_owner_policy": pol2, "page": pg_bk, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "require_custody_chain": True, "trusted_checkpoint": cp0},
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "D25-FIX-16: Tier-2 tip query with prior custody break and require_custody_chain=True refuses NAME_WRITER_UNVERIFIED.",
        module="artifact-notarization",
    )

    # (6) Page-2 continuation with at_height_snapshot (valid + invalid snapshot mutations: wrong at_height, height < reg_h, height > at_height, height > prev_h, bad next_cursor.last_block_hash)
    cur_p2_base = {
        "at_height_snapshot": {"at_height": 101, "custody_broken": False, "height": 101, "owner_policy": pol1, "tip_value_validated": True, "writer_verified": True},
        "custody_broken": False, "entries_seen": 1, "h_seg": 101, "height": 102,
        "last_block_hash": pr_u2["block_hash"], "last_tx_index": int(pr_u2["tx_index"]), "name": "id/d25m-t2",
        "owner_policy": pol1, "registration": reg, "registration_height": 101,
        "tip_value_validated": False, "txid": sl.parse_raw_tx(bytes.fromhex(pr_u2["tx_hex"]))["txid"], "vout": 0, "writer_verified": True,
    }
    cp2 = {"block_hash": sl.dsha256(hdr2)[::-1].hex(), "epoch_start_time": 1795219800, "height": 102, "nbits_hex": "207fffff", "recent_11_times": r11[2:] + [1795220000, 1795220010]}
    pg_p2_term = {**bd13._mk_t2_page("id/d25m-t2", [pr_u3], registration=reg, headers=[{"header_hex": hdr2.hex(), "height": 102}, {"header_hex": hdr3.hex(), "height": 103}], cursor_height=102, cursor_txid=cur_p2_base["txid"], cursor_vout=0, cursor_owner_policy=pol1, has_more=False), "genesis": GENESIS_REGTEST}
    add(
        "d25m-b-t2-p2-at-height-snapshot-valid-admit",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 101, "current_time": 1795220120, "expected_cursor": copy.deepcopy(cur_p2_base), "expected_owner_policy": pol1, "page": pg_p2_term, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp2},
        "ADMIT", None,
        "D25-FIX-16: Tier-2 Page-2 continuation carrying valid at_height_snapshot admits at_height=101.",
        module="artifact-notarization",
    )
    for lbl_s, mut_s in [
        ("wrong-at-height", {"at_height": 102}),
        ("height-lt-reg", {"height": 100}),
        ("height-gt-at", {"height": 102}),
    ]:
        bad_cur = copy.deepcopy(cur_p2_base)
        bad_cur["at_height_snapshot"].update(mut_s)
        add(
            f"d25m-b-t2-p2-snap-{lbl_s}-refuse",
            ["SL-ARTF-005"], "tier2_name_history",
            {"at_height": 101, "current_time": 1795220120, "expected_cursor": bad_cur, "expected_owner_policy": pol1, "page": pg_p2_term, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp2},
            "REFUSE", "TICKET_PROOF_INVALID",
            f"D25-FIX-16: Tier-2 Page-2 invalid at_height_snapshot ({lbl_s}) refuses TICKET_PROOF_INVALID.",
            module="artifact-notarization",
        )
    # Page-2 continuation with prev_h_u <= at_height (at_height=102 == prev_h_u=102 -> boundary <=)
    # At at_height=102 the update at 102 counts and its value was validated.
    cur_p2_nosnap = {**{k: v for k, v in cur_p2_base.items() if k != "at_height_snapshot"}, "entries_seen": 2, "tip_value_validated": True}
    add(
        "d25m-b-t2-p2-prev-h-eq-at-height-admit",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 102, "current_time": 1795220120, "expected_cursor": cur_p2_nosnap, "expected_owner_policy": pol1, "page": pg_p2_term, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp2},
        "ADMIT", None,
        "D25-FIX-16: Tier-2 Page-2 continuation with prev_h_u == at_height (102 <= 102) captures cursor state and admits.",
        module="artifact-notarization",
    )
    # next_cursor.last_block_hash mismatch on has_more=True page -> TICKET_PROOF_INVALID!
    nc_bad = {
        "custody_broken": False, "entries_seen": 2, "h_seg": 101, "height": 102,
        "last_block_hash": _flip_hex64(pr_u2["block_hash"]), "last_tx_index": int(pr_u2["tx_index"]),
        "name": "id/d25m-t2", "owner_policy": pol1, "registration": reg, "registration_height": 101,
        "tip_value_validated": True, "txid": cur_p2_base["txid"], "vout": 0, "writer_verified": True,
    }
    pg_nc_bad = {**bd13._mk_t2_page("id/d25m-t2", [pr_fu, pr_u2], registration=reg, headers=hdrs_3[:3], has_more=True), "genesis": GENESIS_REGTEST, "next_cursor": nc_bad}
    add(
        "d25m-b-t2-next-cursor-bad-last-block-hash-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"current_time": 1795220120, "expected_owner_policy": pol1, "page": pg_nc_bad, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D25-FIX-16: Tier-2 continuation page with tampered next_cursor.last_block_hash refuses TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )


def _add_sec_c_names_and_0x0b(add: Callable[..., None]) -> None:
    """Section C: resolve_name, resolve_role_policy, _scan_confirmed_0x0b_breaks (+48 kills, +25 touched)."""
    fx = rm._base_invocation_fixture()
    al_pol = fx["_alice_owner_pol"]
    al_reg = fx["_alice_reg"]
    al_gr = fx["_keys"]["alice_gr"]["xonly"]

    # (1) resolve_name at_height boundary: upds_le_at == max_history_steps (ADMIT) vs max_history_steps + 1 (NAME_HISTORY_UNAVAILABLE)
    ch_cap = copy.deepcopy(fx["chain"])
    upds_c = ch_cap["names"]["id/alice"]["updates"]
    h_q = int(upds_c[-1]["confirmed_height"])
    add(
        "d25m-c-rn-at-height-exact-cap-admit",
        ["SL-LDGR-005"], "name_resolve",
        {"at_height": h_q, "chain": copy.deepcopy(ch_cap), "max_history_steps": len(upds_c), "name": "id/alice"},
        "ADMIT", None,
        "D25-FIX-16: Historical resolve_name at exact confirmed_height == at_height with upds_le_at == max_history_steps admits.",
    )
    add(
        "d25m-c-rn-at-height-over-cap-refuse",
        ["SL-LDGR-005"], "name_resolve",
        {"at_height": h_q, "chain": copy.deepcopy(ch_cap), "max_history_steps": len(upds_c) - 1, "name": "id/alice"},
        "REFUSE", "NAME_HISTORY_UNAVAILABLE",
        "D25-FIX-16: Historical resolve_name with upds_le_at > max_history_steps refuses NAME_HISTORY_UNAVAILABLE.",
    )
    # (2) resolve_name: history_truncated=True with updates=[] -> NAME_HISTORY_UNAVAILABLE
    ch_tr0 = copy.deepcopy(fx["chain"])
    ch_tr0["names"]["id/alice"]["updates"] = []
    ch_tr0["names"]["id/alice"]["history_truncated"] = True
    add(
        "d25m-c-rn-empty-truncated-updates-refuse",
        ["SL-LDGR-005"], "name_resolve",
        {"chain": ch_tr0, "name": "id/alice", "require_history": True},
        "REFUSE", "NAME_HISTORY_UNAVAILABLE",
        "D25-FIX-16: resolve_name with empty updates[] and history_truncated=true refuses NAME_HISTORY_UNAVAILABLE.",
        allow_malformed_chain=True,
    )
    # (3) resolve_name: broken prev_input linkage -> NAME_HISTORY_UNAVAILABLE
    ch_brk = copy.deepcopy(fx["chain"])
    ch_brk["names"]["id/alice"]["updates"][-1]["prev_input"]["txid"] = _h32("d25m-wrong-prev")
    add(
        "d25m-c-rn-broken-prev-input-link-refuse",
        ["SL-LDGR-005"], "name_resolve",
        {"chain": ch_brk, "name": "id/alice", "require_history": True},
        "REFUSE", "NAME_HISTORY_UNAVAILABLE",
        "D25-FIX-16: resolve_name with mismatched prev_input.txid linkage refuses NAME_HISTORY_UNAVAILABLE.",
        allow_malformed_chain=True,
    )
    # (4) resolve_name: casefold alias key "Link" in name value -> WIRE_DUPLICATE
    ch_cf = copy.deepcopy(fx["chain"])
    u_cf = ch_cf["names"]["id/alice"]["updates"]
    u_cf.append(_name_upd("id/alice", al_pol, {"Link": {}}, txid=_h32("d25m-cf-u"), height=h_q + 5, prev_txid=u_cf[-1]["txid"], prev_pol=al_pol))
    add(
        "d25m-c-rn-casefold-alias-wire-duplicate-refuse",
        ["SL-IDEN-002"], "name_resolve",
        {"chain": ch_cf, "name": "id/alice"},
        "REFUSE", "WIRE_DUPLICATE",
        "D25-FIX-16: Name value containing casefold-colliding key 'Link' refuses WIRE_DUPLICATE.",
    )
    # (5) resolve_name: 0x0b with h_c < reg_h at uh_conf == at_height -> CHAIN_FRAME_INVALID, vs post-at_height -> ADMIT!
    ch_0b_at = copy.deepcopy(fx["chain"])
    u_0b = ch_0b_at["names"]["id/alice"]["updates"]
    op_0b_low = bd13._mk_0b_opret("id/alice", al_reg, "grant", {"m": 1, "pks": [al_gr]}, u_0b[-1]["txid"], 740000)
    u_0b.append(_name_upd("id/alice", al_pol, {"link": {"grant": al_gr}}, txid=_h32("d25m-0b-low"), height=h_q + 10, prev_txid=u_0b[-1]["txid"], prev_pol=al_pol, opreturn_hex=op_0b_low))
    add(
        "d25m-c-rn-0x0b-hc-lt-reg-at-height-refuse",
        ["SL-LDGR-014"], "name_resolve",
        {"at_height": h_q + 10, "chain": copy.deepcopy(ch_0b_at), "name": "id/alice"},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16: Out-of-range 0x0b (h_c < reg_h) at confirmed_height == at_height refuses CHAIN_FRAME_INVALID.",
    )
    add(
        "d25m-c-rn-0x0b-hc-lt-reg-post-at-height-admit",
        ["SL-LDGR-014"], "name_resolve",
        {"at_height": h_q + 5, "chain": copy.deepcopy(ch_0b_at), "name": "id/alice"},
        "ADMIT", None,
        "D25-FIX-16: Out-of-range 0x0b (h_c < reg_h) strictly after at_height does not poison historical query -> ADMIT.",
    )
    # (6) resolve_role_policy: non-owner update at uh == recent_block_height (establishes baseline -> ADMIT) vs uh == recent_block_height + 1 (owner_changed -> NAME_OWNER_MISMATCH)
    k_o2 = _kp("d25m-rrp-o2")
    pol_o2 = {"kind": "key", "pk": k_o2["comp"]}
    ch_rrp = copy.deepcopy(fx["chain"])
    u_rrp = ch_rrp["names"]["id/alice"]["updates"]
    u_rrp.append(_name_upd("id/alice", pol_o2, {"link": {"grant": al_gr}}, txid=_h32("d25m-rrp-nonown"), height=749500, prev_txid=u_rrp[-1]["txid"], prev_pol=al_pol, sighash=[0x02]))
    u_rrp.append(_name_upd("id/alice", pol_o2, {"link": {"grant": al_gr}}, txid=_h32("d25m-rrp-self-rb"), height=749500, prev_txid=_h32("d25m-rrp-nonown"), prev_pol=pol_o2))
    u_rrp.append(_name_upd("id/alice", pol_o2, {"link": {"grant": al_gr}}, txid=_h32("d25m-rrp-self"), height=749510, prev_txid=_h32("d25m-rrp-self-rb"), prev_pol=pol_o2))
    add(
        "d25m-c-rrp-nonowner-at-recent-height-baseline-admit",
        ["SL-IDEN-003"], "name_resolve",
        {"chain": copy.deepcopy(ch_rrp), "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [al_gr]}, "recent_block_height": 749500},
        "ADMIT", None,
        "D25-FIX-16: Non-owner update at uh == recent_block_height establishes baseline owner_spk cleanly -> ADMIT.",
    )
    add(
        "d25m-c-rrp-nonowner-after-recent-height-refuse",
        ["SL-IDEN-003"], "name_resolve",
        {"chain": copy.deepcopy(ch_rrp), "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [al_gr]}, "recent_block_height": 749499},
        "REFUSE", "NAME_OWNER_MISMATCH",
        "D25-FIX-16: Non-owner transfer at uh == recent_block_height + 1 flags owner_changed -> NAME_OWNER_MISMATCH.",
    )
    # (7) resolve_role_policy: live mempool non-SIGHASH_ALL transfer -> NAME_OWNER_MISMATCH, mempool casefold key -> WIRE_DUPLICATE, mempool bad script -> CHAIN_SCRIPT_UNSUPPORTED
    ch_mp1 = copy.deepcopy(fx["chain"])
    last_al = ch_mp1["names"]["id/alice"]["updates"][-1]
    ch_mp1["names"]["id/alice"]["mempool_updates"] = [{
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(pol_o2)), name=b"id/alice", value=b"{}").hex(),
        "owner_policy": pol_o2,
        "prev_input": {"sighash_bytes": [0x81], "txid": last_al["txid"], "vout": 0, "witness_policy": al_pol},
        "txid": _h32("d25m-mp1"), "vout": 0,
    }]
    add(
        "d25m-c-rrp-mempool-sighash81-transfer-refuse",
        ["SL-IDEN-003"], "name_resolve",
        {"chain": ch_mp1, "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [al_gr]}},
        "REFUSE", "NAME_OWNER_MISMATCH",
        "D25-FIX-16: Live mempool non-SIGHASH_ALL (0x81) owner transfer immediately accelerates NAME_OWNER_MISMATCH.",
    )
    ch_mp2 = copy.deepcopy(fx["chain"])
    ch_mp2["names"]["id/alice"]["mempool_updates"] = [{
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(al_pol)), name=b"id/alice", value=b'{"Link":{}}').hex(),
        "owner_policy": al_pol,
        "prev_input": {"sighash_bytes": [0x01], "txid": last_al["txid"], "vout": 0, "witness_policy": al_pol},
        "txid": _h32("d25m-mp2"), "vout": 0,
    }]
    add(
        "d25m-c-rrp-mempool-casefold-wire-duplicate-refuse",
        ["SL-IDEN-003"], "name_resolve",
        {"chain": ch_mp2, "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [al_gr]}},
        "REFUSE", "WIRE_DUPLICATE",
        "D25-FIX-16: Live mempool owner update carrying casefold key 'Link' refuses WIRE_DUPLICATE.",
    )
    ch_mp3 = copy.deepcopy(fx["chain"])
    ch_mp3["names"]["id/alice"]["mempool_updates"] = [{
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(al_pol)), name=b"id/wrong", value=b"{}").hex(),
        "owner_policy": al_pol,
        "prev_input": {"sighash_bytes": [0x01], "txid": last_al["txid"], "vout": 0, "witness_policy": al_pol},
        "txid": _h32("d25m-mp3"), "vout": 0,
    }]
    add(
        "d25m-c-rrp-mempool-wrong-name-script-refuse",
        ["SL-IDEN-003"], "name_resolve",
        {"chain": ch_mp3, "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [al_gr]}},
        "REFUSE", "CHAIN_SCRIPT_UNSUPPORTED",
        "D25-FIX-16: Live mempool update for wrong name refuses CHAIN_SCRIPT_UNSUPPORTED.",
    )
    # (8) _scan_confirmed_0x0b_breaks via log_checkpoint (history_truncated=True on issuer name, broken prev_input, unconfirmed block_hash on issuer update, stop-at-h_seg on post-theft truncation!)
    log4 = bd22._mk_4cp_log("d25m-0bscan", "notary", None)
    iss_n = log4["iss_name"]
    ch_s1 = copy.deepcopy(log4["chain"])
    ch_s1["names"][iss_n]["history_truncated"] = True
    ch_s1["names"][iss_n]["first_error_height"] = 748100
    add(
        "d25m-c-0bscan-truncated-issuer-history-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": ch_s1, "checkpoint": log4["cps"][0], "checkpoint_txid": log4["cp_txs"][0], "is_head": False},
        "REFUSE", "NAME_HISTORY_UNAVAILABLE",
        "D25-FIX-16: _scan_confirmed_0x0b_breaks refuses NAME_HISTORY_UNAVAILABLE on truncated issuer history.",
    )
    ch_s2 = copy.deepcopy(log4["chain"])
    ch_s2["names"][iss_n]["updates"][-1]["prev_input"]["txid"] = _h32("d25m-0b-badprev")
    add(
        "d25m-c-0bscan-broken-prev-input-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": ch_s2, "checkpoint": log4["cps"][0], "checkpoint_txid": log4["cp_txs"][0], "is_head": False},
        "REFUSE", "NAME_HISTORY_UNAVAILABLE",
        "D25-FIX-16: _scan_confirmed_0x0b_breaks refuses NAME_HISTORY_UNAVAILABLE on broken prev_input linkage.",
        allow_malformed_chain=True,
    )
    ch_s3 = copy.deepcopy(log4["chain"])
    rm.normalize_chain_fixture(ch_s3, upgrade_witness_w=True)
    ch_s3["names"][iss_n]["updates"][-1]["block_hash"] = _h32("d25m-0b-orphan-bh")
    add(
        "d25m-c-0bscan-orphan-block-hash-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": ch_s3, "checkpoint": log4["cps"][0], "checkpoint_txid": log4["cp_txs"][0], "is_head": False},
        "REFUSE", "NAME_HISTORY_UNAVAILABLE",
        "D25-FIX-16: _scan_confirmed_0x0b_breaks refuses NAME_HISTORY_UNAVAILABLE when issuer update block_hash is off-chain.",
        normalize_chain=False,
        allow_malformed_chain=True,
    )
    # Post-theft truncation at feh_r >= h_seg on pre-theft log_checkpoint -> stop-at-h_seg survives -> ADMIT!
    pt_st = bd24._mk_pre_theft_log_fixture("d25m-0b-stop", log_root_height=749000, h_seg=749200, h_c=749250, h_cp=749000)
    ch_st = copy.deepcopy(pt_st["chain"])
    ch_st["names"][pt_st["iss_name"]]["history_truncated"] = True
    ch_st["names"][pt_st["iss_name"]]["first_error_height"] = 749200
    add(
        "d25m-c-0bscan-post-theft-trunc-feh-eq-hseg-admit",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": ch_st, "checkpoint": pt_st["checkpoint"], "checkpoint_txid": pt_st["checkpoint_txid"], "genesis_seal": pt_st["genesis_seal"]},
        "ADMIT", None,
        "D25-FIX-16 (F-09B): _scan_confirmed_0x0b_breaks mirrors stop-at-h_seg with exact feh_r == h_seg -> pre-theft log ADMITS.",
    )


def _add_sec_d_entrypoint_guards_and_auth(add: Callable[..., None]) -> None:
    """Section D: Entrypoint obs_err/j_err/nerr/merr + auth_challenge/auth_upgrade/owner_command/statement/notary/verdict (+85 kills)."""
    fx = rm._base_invocation_fixture()
    now0 = fx["chain"]["now"]
    al_pin = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}
    k_a = _kp("d25m-d-auth")
    k_d = _kp("d25m-d-dev")
    k_s = _kp("d25m-d-seal")
    stx = _h32("d25m-d-stx")
    spol = {"kind": "key", "pk": k_s["comp"]}
    ah, ap = rm.make_salted_auth_set("id/alice", [{"alg": "bip340", "key": k_a["xonly"], "label": "a1", "owner": "id/alice", "seal": {"script_policy": spol, "txid": stx, "vout": 0}}])
    dh, dp = rm.make_salted_device_set("id/alice", [{"alg": "bip340", "ceiling": 2, "key": k_d["xonly"], "label": "d1", "owner": "id/alice", "presence": "declared", "seal": {"script_policy": spol, "txid": stx, "vout": 0}}])
    man = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(ah)}, "devices": {"seq": 1, "sha256": sl.content_addr(dh)}}, "type": "seallink-manifest/1"}
    ch_d = copy.deepcopy(fx["chain"])
    ch_d["txs"][stx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(spol), "value_sat": 10000}}}
    ch_d["names"]["id/alice"] = sv.make_name_history("id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], {"link": {"grant": fx["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(man), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    mans = {sl.content_addr(man): man}

    # --- auth_challenge guards ---
    n_ac = _h32("d25m-ac-n")
    ac_env = sl.sign_envelope({"auth_alg": "bip340", "auth_pubkey": k_a["xonly"], "expires_at": now0 + 60, "genesis": GENESIS_MAIN, "issued_at": now0 - 5, "name": "id/alice", "network": "main", "nonce": n_ac, "service_id": "https://app.example.org", "type": "seallink-auth-challenge/1"}, [k_a["sk"]])
    j_ac_ok = {"auth_nonces": {n_ac: {"expires_at": now0 + 60, "issued_at": now0 - 5, "purpose": "auth-challenge", "service_id": "https://app.example.org", "used": False}}, "journal_id": _h32("d25m-ac-j")}
    add("d25m-d-ac-fenced-journal-refuse", ["SL-GRNT-009"], "auth_challenge", {"auth_proof": ap[0], "chain": copy.deepcopy(ch_d), "challenge": ac_env, "journal": {**_fenced_journal("ac"), "auth_nonces": j_ac_ok["auth_nonces"]}, "manifests": mans, "service_id": "https://app.example.org"}, "REFUSE", "JOURNAL_FENCED", "D25-FIX-16: auth_challenge checks journal continuity.")
    add("d25m-d-ac-stale-chain-refuse", ["SL-LDGR-008"], "auth_challenge", {"auth_proof": ap[0], "chain": _stale_chain(ch_d), "challenge": ac_env, "journal": j_ac_ok, "manifests": mans, "service_id": "https://app.example.org"}, "REFUSE", "CHAIN_TIP_STALE", "D25-FIX-16: auth_challenge checks chain observation.")
    ch_no_al = copy.deepcopy(ch_d)
    ch_no_al["names"].pop("id/alice", None)
    add("d25m-d-ac-name-not-found-refuse", ["SL-IDEN-005"], "auth_challenge", {"auth_proof": ap[0], "chain": ch_no_al, "challenge": ac_env, "journal": j_ac_ok, "manifests": mans, "service_id": "https://app.example.org"}, "REFUSE", "NAME_NOT_FOUND", "D25-FIX-16: auth_challenge propagates resolve_name error.")
    add("d25m-d-ac-manifest-unavailable-refuse", ["SL-IDEN-005"], "auth_challenge", {"auth_proof": ap[0], "chain": copy.deepcopy(ch_d), "challenge": ac_env, "journal": j_ac_ok, "manifests": {}, "service_id": "https://app.example.org"}, "REFUSE", "MANIFEST_UNAVAILABLE", "D25-FIX-16: auth_challenge propagates resolve_manifest error.")
    add("d25m-d-ac-nonce-in-journal-nonces-refuse", ["SL-IDEN-005"], "auth_challenge", {"auth_proof": ap[0], "chain": copy.deepcopy(ch_d), "challenge": ac_env, "journal": {**j_ac_ok, "nonces": {"auth": n_ac}}, "manifests": mans, "service_id": "https://app.example.org"}, "REFUSE", "AUTH_CHALLENGE_INVALID", "D25-FIX-16 / CL-5: auth_challenge rejects nonce already recorded in journal.nonces under ('auth', nonce).")

    # --- auth_upgrade guards ---
    n_au = _h32("d25m-au-n")
    au_p = {"account_id": "acct-1", "auth_alg": "bip340", "auth_pubkey": k_a["xonly"], "expires_at": now0 + 60, "firstupdate_txid": fx["_alice_reg"]["txid"], "genesis": GENESIS_MAIN, "issued_at": now0 - 5, "name": "id/alice", "network": "main", "nonce": n_au, "service_id": "https://app.example.org", "type": "seallink-auth-upgrade/1"}
    au_env = sl.sign_envelope(au_p, [k_a["sk"]])
    j_au_ok = {"auth_nonces": {n_au: {"expires_at": now0 + 60, "issued_at": now0 - 5, "purpose": "auth-upgrade", "service_id": "https://app.example.org", "used": False}}, "journal_id": _h32("d25m-au-j")}
    au_base = {"auth_proof": ap[0], "chain": copy.deepcopy(ch_d), "expected_account_id": "acct-1", "expected_provisional_auth_pubkey": k_a["xonly"], "expected_service_id": "https://app.example.org", "journal": j_au_ok, "manifests": mans, "upgrade": au_env}
    add("d25m-d-au-fenced-journal-refuse", ["SL-GRNT-009"], "auth_upgrade", {**au_base, "journal": {**_fenced_journal("au"), "auth_nonces": j_au_ok["auth_nonces"]}}, "REFUSE", "JOURNAL_FENCED", "D25-FIX-16: auth_upgrade checks journal continuity.")
    add("d25m-d-au-stale-chain-refuse", ["SL-LDGR-008"], "auth_upgrade", {**au_base, "chain": _stale_chain(ch_d)}, "REFUSE", "CHAIN_TIP_STALE", "D25-FIX-16: auth_upgrade checks chain observation.")
    add("d25m-d-au-account-id-mismatch-refuse", ["SL-IDEN-005"], "auth_upgrade", {**au_base, "expected_account_id": "acct-other"}, "REFUSE", "AUTH_CHALLENGE_INVALID", "D25-FIX-16: auth_upgrade rejects mismatched expected_account_id.")
    add("d25m-d-au-nonce-in-journal-refuse", ["SL-IDEN-005"], "auth_upgrade", {**au_base, "journal": {**j_au_ok, "nonces": {"auth": n_au}}}, "REFUSE", "AUTH_CHALLENGE_INVALID", "D25-FIX-16 / CL-5: auth_upgrade rejects replayed auth nonce under ('auth', nonce).")
    add("d25m-d-au-name-not-found-refuse", ["SL-IDEN-005"], "auth_upgrade", {**au_base, "chain": ch_no_al}, "REFUSE", "NAME_NOT_FOUND", "D25-FIX-16: auth_upgrade propagates resolve_name error.")
    add("d25m-d-au-manifest-unavailable-refuse", ["SL-IDEN-005"], "auth_upgrade", {**au_base, "manifests": {}}, "REFUSE", "MANIFEST_UNAVAILABLE", "D25-FIX-16: auth_upgrade propagates resolve_manifest error.")
    ch_au_sp = copy.deepcopy(ch_d)
    sp_au_tx = _h32("d25m-au-sp")
    ch_au_sp["txs"][stx]["outputs"]["0"]["spent_by_txid"] = sp_au_tx
    ch_au_sp["txs"][sp_au_tx] = {"confirmed_height": 749900, "inputs": [rm.make_policy_input(stx, 0, spol)], "outputs": {}}
    add("d25m-d-au-spent-seal-refuse", ["SL-IDEN-005"], "auth_upgrade", {**au_base, "chain": ch_au_sp}, "REFUSE", "SEAL_SPENT", "D25-FIX-16: auth_upgrade rejects spent auth entry seal.")
    # auth_upgrade persisted seal closure -> SEAL_SPENT!
    add("d25m-d-au-persisted-seal-closure-refuse", ["SL-IDEN-005"], "auth_upgrade", {**au_base, "journal": {**j_au_ok, "closures": {f"seal:{stx}:0": {"cause": "SEAL_SPENT", "observed_at": now0 - 5, "observed_height": 749990, "subject": {"outpoint": {"txid": stx, "vout": 0}, "subject_kind": "seal"}}}}}, "REFUSE", "SEAL_SPENT", "D25-FIX-16: auth_upgrade rejects persisted auth seal closure.")
    # auth_upgrade FIDO2 bare-host service_id -> AUTH_CHALLENGE_INVALID (H04 touched line L5238/L5241!)
    f2_seed = sl.sha256(b"d25m-au-f2")
    f2_pk = sl.ed25519_pubkey(f2_seed)
    ah_f2, ap_f2 = rm.make_salted_auth_set("id/alice", [{"alg": "fido2-eddsa", "key": f2_pk, "label": "af2", "owner": "id/alice", "presence": "up", "rp_id": "example.org", "seal": {"script_policy": spol, "txid": stx, "vout": 0}}])
    man_f2 = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(ah_f2)}}, "type": "seallink-manifest/1"}
    ch_f2 = copy.deepcopy(ch_d)
    ch_f2["names"]["id/alice"] = sv.make_name_history("id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], {"link": {"grant": fx["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(man_f2), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    n_auf2 = _h32("d25m-auf2-n")
    au_f2_env = sl.sign_envelope({"account_id": "acct-1", "auth_alg": "fido2-eddsa", "auth_pubkey": f2_pk, "expires_at": now0 + 60, "firstupdate_txid": fx["_alice_reg"]["txid"], "genesis": GENESIS_MAIN, "issued_at": now0 - 5, "name": "id/alice", "network": "main", "nonce": n_auf2, "rp_id": "example.org", "service_id": "login.example.com", "type": "seallink-auth-upgrade/1"}, [f2_seed], alg="fido2-eddsa", rp_id="example.org", origin="https://example.org", fido2_flags=0x01)
    add(
        "d25m-d-au-fido2-bare-host-service-id-refuse",
        ["SL-IDEN-005", "SL-WIRE-012"], "auth_upgrade",
        {
            "auth_proof": ap_f2[0], "chain": ch_f2, "expected_account_id": "acct-1",
            "expected_provisional_auth_alg": "fido2-eddsa", "expected_provisional_auth_pubkey": f2_pk,
            "expected_provisional_rp_id": "example.org", "expected_rp_id": "example.org", "expected_service_id": "login.example.com",
            "journal": {"auth_nonces": {n_auf2: {"expires_at": now0 + 60, "issued_at": now0 - 5, "purpose": "auth-upgrade", "service_id": "login.example.com", "used": False}}, "journal_id": _h32("d25m-auf2-j")},
            "manifests": {sl.content_addr(man_f2): man_f2}, "upgrade": au_f2_env,
        },
        "REFUSE", "AUTH_CHALLENGE_INVALID",
        "D25-FIX-16 (H04): auth_upgrade FIDO2 with bare-host service_id refuses AUTH_CHALLENGE_INVALID.",
        module="webauthn-fido2",
    )

    # --- owner_command & statement guards ---
    oc_env = sl.sign_envelope({"arguments": {"scope": "all"}, "command": "keyholder-halt", "exp": now0 + 300, "genesis": GENESIS_MAIN, "iat": now0 - 10, "level": 2, "network": "main", "nonce": _h32("d25m-oc-n"), "owner": "id/alice", "target_executor": "id/host-a", "type": "seallink-owner-command/1"}, [k_d["sk"]])
    oc_base = {"chain": copy.deepcopy(ch_d), "command": oc_env, "device_proof": dp[0], "expected_target_executor": "id/host-a", "is_foreign_service": False, "journal": {"journal_id": _h32("d25m-oc-j")}, "manifests": mans, "owner_manifest": man, "trust_root_pin": al_pin}
    add("d25m-d-oc-fenced-journal-refuse", ["SL-GRNT-009"], "owner_command", {**oc_base, "journal": _fenced_journal("oc")}, "REFUSE", "JOURNAL_FENCED", "D25-FIX-16: owner_command checks journal continuity.")
    add("d25m-d-oc-name-not-found-refuse", ["SL-IDEN-005"], "owner_command", {**oc_base, "chain": ch_no_al}, "REFUSE", "NAME_NOT_FOUND", "D25-FIX-16: owner_command propagates resolve_name error.")

    st_cfg = sl.sign_envelope({"body_sha256": _h32("d25m-st-b"), "genesis": GENESIS_MAIN, "issuer": al_pin, "network": "main", "not_after": now0 + 3600, "not_before": now0 - 10, "seq": 1, "statement_kind": "config-section", "subject": {"host_id": "id/host-a", "section": "policy"}, "type": "seallink-statement/1"}, [k_d["sk"]])
    add("d25m-d-st-fenced-journal-refuse", ["SL-GRNT-009"], "statement", {"chain": copy.deepcopy(ch_d), "device_proof": dp[0], "journal": _fenced_journal("st"), "manifests": mans, "statement": st_cfg, "trust_root_pin": al_pin}, "REFUSE", "JOURNAL_FENCED", "D25-FIX-16: verify_statement checks journal continuity.")
    add("d25m-d-st-name-not-found-refuse", ["SL-IDEN-005"], "statement", {"chain": ch_no_al, "device_proof": dp[0], "local_host_id": "id/host-a", "manifests": mans, "statement": st_cfg, "trust_root_pin": al_pin}, "REFUSE", "NAME_NOT_FOUND", "D25-FIX-16: verify_statement propagates resolve_name error.")
    add("d25m-d-st-device-with-nonfido-exp-policy-refuse", ["SL-IDEN-005"], "statement", {"chain": copy.deepcopy(ch_d), "device_proof": dp[0], "expected_policy": {"m": 1, "pks": [k_d["xonly"]]}, "manifests": mans, "statement": st_cfg, "trust_root_pin": al_pin}, "REFUSE", "DEVICE_UNAUTHORIZED", "D25-FIX-16: verify_statement refuses device_proof paired with non-FIDO2 expected_policy.")
    st_rr = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": al_pin, "network": "main", "not_after": now0 + 3600, "not_before": now0 - 10, "seq": 1, "statement_kind": "root-rotate", "subject": {"host_id": "id/host-a", "new_role_policy": {"m": 1, "pks": [fx["_keys"]["alice_gr"]["xonly"]]}}, "type": "seallink-statement/1"}, [k_d["sk"]])
    add("d25m-d-st-device-on-root-rotate-refuse", ["SL-IDEN-012"], "statement", {"chain": copy.deepcopy(ch_d), "device_proof": dp[0], "local_host_id": "id/host-a", "manifests": mans, "statement": st_rr, "trust_root_pin": al_pin}, "REFUSE", "DEVICE_UNAUTHORIZED", "D25-FIX-16: verify_statement refuses device_proof on privileged root-rotate.")

    # --- notary_act & verdict & termination & neutral disjointness ---
    log_n = bd22._mk_4cp_log("d25m-not", "notary", None)
    na_env = sl.sign_envelope({"act_kind": "fact-attestation", "attested_at": now0 - 100, "details": {"fact_schema": "seallink/test-fact/1", "fact_sha256": _h32("d25m-na-f"), "kind": "fact-attestation"}, "genesis": GENESIS_MAIN, "lifecycle": "eternal", "network": "main", "notary": log_n["iss_role_pin"], "target_sha256": _h32("d25m-na-f"), "tip_hash": log_n["chain"]["tip_hash"], "tip_height": 749900, "type": "seallink-notary/1"}, [log_n["iss_role"]["sk"]])
    na_atx = _h32("d25m-na-atx")
    ch_na = copy.deepcopy(log_n["chain"])
    ch_na["txs"][na_atx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x04, sl.content_addr(na_env)).hex(), "value_sat": 0}}}
    add("d25m-d-na-stale-chain-refuse", ["SL-LDGR-008"], "notary_act", {"anchor_txid": na_atx, "chain": _stale_chain(ch_na), "notary": na_env}, "REFUSE", "CHAIN_TIP_STALE", "D25-FIX-16: verify_notary_act checks chain observation.")
    add("d25m-d-na-fenced-journal-refuse", ["SL-GRNT-009"], "notary_act", {"anchor_txid": na_atx, "chain": copy.deepcopy(ch_na), "journal": _fenced_journal("na"), "notary": na_env}, "REFUSE", "JOURNAL_FENCED", "D25-FIX-16: verify_notary_act checks journal continuity.")

    cfx = rm._contract_fx()
    k_mod = _kp("d25m-v-mod")
    c_v = copy.deepcopy(cfx["bundle"]["contract"])
    c_v["moderation"] = {"moderator_key": k_mod["xonly"], "moderator_kind": "agent", "rules_sha256": _h32("d25m-v-r")}
    v_ok = sl.sign_envelope({"contract_id": sl.object_id(c_v), "genesis": GENESIS_MAIN, "grant_id": _h32("d25m-v-g"), "network": "main", "ordinal": 1, "request_salted_sha256": _h32("d25m-v-rq"), "response_salted_sha256": _h32("d25m-v-rs"), "rules_sha256": _h32("d25m-v-r"), "tip_height": 749900, "type": "seallink-verdict/1", "violated_rule": "rule-1"}, [k_mod["sk"]])
    add("d25m-d-verdict-stale-chain-refuse", ["SL-CONT-006"], "verdict", {"chain": _stale_chain(cfx["chain"]), "contract": c_v, "verdict": v_ok}, "REFUSE", "CHAIN_TIP_STALE", "D25-FIX-16: verify_verdict checks Risk Class 2 chain observation.")
    c_nomod = copy.deepcopy(cfx["bundle"]["contract"])
    c_nomod.pop("moderation", None)
    add("d25m-d-verdict-no-moderation-refuse", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(cfx["chain"]), "contract": c_nomod, "verdict": v_ok}, "REFUSE", "CONTRACT_TERMS_MISMATCH", "D25-FIX-16: verify_verdict refuses contract without moderation block.")
    # Overlapping party signing_policy on verdict -> CONTRACT_TERMS_MISMATCH (L15372 touched!)
    c_dup_pt = copy.deepcopy(c_v)
    c_dup_pt["parties"][1]["signing_policy"] = copy.deepcopy(c_dup_pt["parties"][0]["signing_policy"])
    v_dup_pt = sl.sign_envelope({**v_ok["payload"], "contract_id": sl.object_id(c_dup_pt)}, [k_mod["sk"]])
    add("d25m-d-verdict-overlapping-parties-refuse", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(cfx["chain"]), "contract": c_dup_pt, "verdict": v_dup_pt}, "REFUSE", "CONTRACT_TERMS_MISMATCH", "D25-FIX-16: _check_neutral_policy_disjoint_from_parties refuses overlapping party signing_policy.")
    # Moderator key == party signing_policy -> WIRE_SIGNATURE (L15377 touched!)
    c_mod_pt = copy.deepcopy(c_v)
    c_mod_pt["moderation"]["moderator_key"] = c_mod_pt["parties"][0]["signing_policy"]["pks"][0]
    v_mod_pt = sl.sign_envelope({**v_ok["payload"], "contract_id": sl.object_id(c_mod_pt)}, [cfx["_keys"]["alice_gr"]["sk"]])
    add("d25m-d-verdict-mod-eq-party-sigpol-refuse", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(cfx["chain"]), "contract": c_mod_pt, "verdict": v_mod_pt}, "REFUSE", "WIRE_SIGNATURE", "D25-FIX-16: Moderator overlapping party signing_policy refuses WIRE_SIGNATURE.")
    # Moderator key == party owner_policy xonly -> WIRE_SIGNATURE (L15398 touched!)
    c_mod_op = copy.deepcopy(c_v)
    c_mod_op["parties"][0]["name_pin"] = al_pin
    c_mod_op["moderation"]["moderator_key"] = cfx["_alice_owner_pol"]["pk"][2:]
    v_mod_op = sl.sign_envelope({**v_ok["payload"], "contract_id": sl.object_id(c_mod_op)}, [cfx["_keys"]["alice_own"]["sk"]])
    add("d25m-d-verdict-mod-eq-party-ownerpol-refuse", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(cfx["chain"]), "contract": c_mod_op, "verdict": v_mod_op}, "REFUSE", "WIRE_SIGNATURE", "D25-FIX-16: Moderator overlapping party owner_policy x-only refuses WIRE_SIGNATURE.")
    # Party dormant {"p": H(2-of-2 incl mod)} WITHOUT manifest disclosure (L15427) AND WITH manifest disclosure (L15429) -> WIRE_SIGNATURE!
    k_other_g = _kp("d25m-v-otherg")
    dorm_pol_ov = {"m": 1, "pks": sorted([k_mod["xonly"], k_other_g["xonly"]])}
    dorm_h = sl.sha256(sl.jcs_encode(dorm_pol_ov)).hex()
    man_dorm = {"network": "main", "owner": "id/alice", "role_policies": {"grant": dorm_pol_ov}, "seq": 1, "type": "seallink-manifest/1"}
    ch_dorm = copy.deepcopy(cfx["chain"])
    ch_dorm["names"]["id/alice"] = sv.make_name_history("id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], {"link": {"grant": {"p": dorm_h}}, "m": {"h": sl.content_addr(man_dorm), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    c_dorm = copy.deepcopy(c_v)
    c_dorm["parties"][0]["name_pin"] = al_pin
    v_dorm = sl.sign_envelope({**v_ok["payload"], "contract_id": sl.object_id(c_dorm)}, [k_mod["sk"]])
    add("d25m-d-verdict-dormant-undisclosed-refuse", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(ch_dorm), "contract": c_dorm, "verdict": v_dorm}, "REFUSE", "WIRE_SIGNATURE", "D25-FIX-16: Party dormant link.grant without manifest disclosure fails closed WIRE_SIGNATURE.")
    add("d25m-d-verdict-dormant-disclosed-overlap-refuse", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(ch_dorm), "contract": c_dorm, "manifests": {sl.content_addr(man_dorm): man_dorm}, "verdict": v_dorm}, "REFUSE", "WIRE_SIGNATURE", "D25-FIX-16: Party dormant link.grant disclosed via manifest overlapping moderator refuses WIRE_SIGNATURE.")
    # Verdict confirmed 0x03 anchor failing Witness Profile W -> CHAIN_TX_CONSTRUCTION (L15555 touched!)
    ch_vw = copy.deepcopy(cfx["chain"])
    v_wtx = _h32("d25m-v-badw")
    ch_vw["txs"][v_wtx] = {
        "confirmed_height": 749950,
        "inputs": [{"prev_txid": _h32("d25m-v-prev"), "prev_vout": 0, "prevout_script_pubkey_hex": "51024e73", "script_sig_hex": "00", "witness": []}],
        "opreturn_hex": sl.encode_opreturn(0x03, sl.signing_digest(v_ok["payload"]).hex()).hex(),
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x03, sl.signing_digest(v_ok["payload"]).hex()).hex(), "value_sat": 0}},
    }
    add("d25m-d-verdict-anchor-bad-witness-w-refuse", ["SL-CONT-006"], "verdict", {"_preserve_bad_witness_txids": (v_wtx,), "anchor_txid": v_wtx, "chain": ch_vw, "contract": c_v, "verdict": v_ok}, "REFUSE", "CHAIN_TX_CONSTRUCTION", "D25-FIX-16: verify_verdict confirmed 0x03 anchor violating Witness Profile W refuses CHAIN_TX_CONSTRUCTION.", allow_malformed_chain=True)

    # --- Journal append guards (recovery fenced_at regression) ---
    # A live recovery names a recent block of the bound chain: here the tip itself.
    ch_rec = rm._base_invocation_fixture()["chain"]
    rec_tip = {"block_hash": ch_rec["tip_hash"], "boundary_header_time": ch_rec["tip_median_time_past"], "boundary_height": ch_rec["tip_height"]}
    ch_rec["block_times"] = {str(ch_rec["tip_height"]): ch_rec["tip_median_time_past"]}
    add(
        "d25m-d-journal-recovery-fenced-at-regression-refuse",
        ["SL-GRNT-009"], "journal_cas_fence",
        {
            "append_body": {**rec_tip, "fenced_at": 1795220005, "new_write_token": 2, "prev_write_token": 1},
            "append_kind": "recovery",
            "chain": copy.deepcopy(ch_rec),
            "chain_scope": ["main", GENESIS_MAIN],
            "initial_entries": [{"body": {**rec_tip, "fenced_at": 1795220010, "new_write_token": 1, "prev_write_token": 0}, "kind": "recovery"}],
            "journal_id": _h32("d25m-rec-j"),
        },
        "REFUSE", "WIRE_INTEGER",
        "D25-FIX-16: FencedJournal.append refuses recovery fenced_at regression with WIRE_INTEGER.",
    )


def _add_sec_e_grants_mig_fed_sessions(add: Callable[..., None]) -> None:
    """Section E: Backing grant chain, mail/read where, migration, federation, sessions (+100 kills, +20 touched)."""
    # (1) _verify_backing_grant_chain: window_only with issuance_txid -> WIRE_MEMBER; depth-2 non-delegable root / wrong parent.grant_id -> GRANT_NOT_DELEGABLE!
    fx_wo = rm._base_invocation_fixture()
    gp_wo = copy.deepcopy(fx_wo["bundle"]["grants"][0]["payload"])
    gp_wo["capabilities"] = [{"action": "agent/brief", "target": "agent:id/alice:brief1"}]
    gp_wo["not_before_height"] = 749995
    gp_wo["not_after_height"] = 750005
    gp_wo["revocation"] = {"kind": "non_revocable", "mode": "window_only"}
    g_wo = sl.sign_envelope(gp_wo, [fx_wo["_keys"]["alice_gr"]["sk"]])
    gid_wo = sl.object_id(gp_wo)
    fx_wo["bundle"]["grants"] = [g_wo]
    br_bytes = b"brief payload"
    inv_wo = sl.sign_envelope(
        {**fx_wo["invocation"]["payload"], "action": "agent/brief", "arguments": {"brief_sha256": sl.sha256(br_bytes).hex()}, "proof_path": [{"grant_id": gid_wo, "issuance_txid": _h32("d25m-wo-itx")}], "target": "agent:id/alice:brief1"},
        [fx_wo["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d25m-e-window-only-with-issuance-txid-refuse",
        ["SL-GRNT-004"], "invocation",
        {"allow_window_only": True, "bundle": fx_wo["bundle"], "chain": fx_wo["chain"], "executor_cfg": fx_wo["executor_cfg"], "invocation": inv_wo, "journal": {"journal_id": _h32("d25m-wo-j")}, "raw_brief_hex": br_bytes.hex()},
        "REFUSE", "WIRE_MEMBER",
        "D25-FIX-16: window_only grant supplying issuance_txid in proof_path refuses WIRE_MEMBER.",
    )
    fx_nd = rm._delegation_fx()
    # Strip delegate from root grant -> GRANT_NOT_DELEGABLE (L18371/L18375 touched!)
    gp_nd_r = copy.deepcopy(fx_nd["bundle"]["grants"][0]["payload"])
    gp_nd_r.pop("delegate", None)
    g_nd_r = sl.sign_envelope(gp_nd_r, [fx_nd["_keys"]["alice_gr"]["sk"]])
    gid_nd_r = sl.object_id(gp_nd_r)
    gp_nd_c = copy.deepcopy(fx_nd["bundle"]["grants"][1]["payload"])
    gp_nd_c["parent"]["grant_id"] = gid_nd_r
    g_nd_c = sl.sign_envelope(gp_nd_c, [fx_nd["_del_k"]["sk"]])
    gid_nd_c = sl.object_id(gp_nd_c)
    p_itx = fx_nd["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    c_itx = fx_nd["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    fx_nd["chain"]["txs"][p_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_nd_r)).hex()
    fx_nd["chain"]["txs"][c_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_nd_c)).hex()
    fx_nd["bundle"]["grants"] = [g_nd_r, g_nd_c]
    inv_nd = sl.sign_envelope({**fx_nd["invocation"]["payload"], "proof_path": [{"grant_id": gid_nd_r, "issuance_txid": p_itx}, {"grant_id": gid_nd_c, "issuance_txid": c_itx}]}, [fx_nd["_keys"]["agent_req"]["sk"]])
    add(
        "d25m-e-depth2-root-without-delegate-refuse",
        ["SL-GRNT-003"], "invocation",
        {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_nd["bundle"], "chain": fx_nd["chain"], "executor_cfg": fx_nd["executor_cfg"], "invocation": inv_nd, "journal": {"journal_id": _h32("d25m-nd-j")}},
        "REFUSE", "GRANT_NOT_DELEGABLE",
        "D25-FIX-16: Depth-2 invocation whose root grant lacks delegate refuses GRANT_NOT_DELEGABLE.",
    )
    # Depth-2 child whose parent.grant_id != root_gid -> GRANT_NOT_DELEGABLE (L18371!)
    fx_pg = rm._delegation_fx()
    gp_pg_c = copy.deepcopy(fx_pg["bundle"]["grants"][1]["payload"])
    gp_pg_c["parent"]["grant_id"] = _h32("d25m-wrong-pgid")
    g_pg_c = sl.sign_envelope(gp_pg_c, [fx_pg["_del_k"]["sk"]])
    gid_pg_c = sl.object_id(gp_pg_c)
    c_itx2 = fx_pg["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    fx_pg["chain"]["txs"][c_itx2]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_pg_c)).hex()
    fx_pg["bundle"]["grants"][1] = g_pg_c
    inv_pg = sl.sign_envelope({**fx_pg["invocation"]["payload"], "proof_path": [fx_pg["invocation"]["payload"]["proof_path"][0], {"grant_id": gid_pg_c, "issuance_txid": c_itx2}]}, [fx_pg["_keys"]["agent_req"]["sk"]])
    add(
        "d25m-e-depth2-parent-grant-id-mismatch-refuse",
        ["SL-GRNT-003"], "invocation",
        {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_pg["bundle"], "chain": fx_pg["chain"], "executor_cfg": fx_pg["executor_cfg"], "invocation": inv_pg, "journal": {"journal_id": _h32("d25m-pg-j")}},
        "REFUSE", "GRANT_NOT_DELEGABLE",
        "D25-FIX-16: Depth-2 child with mismatched parent.grant_id refuses GRANT_NOT_DELEGABLE.",
    )

    # (2) _match_capability_where: mail/read with actual_message_meta omitted / missing size_bytes / missing sender_domain (L17616/17625/17630 touched!)
    fx_mw = rm._base_invocation_fixture()
    gp_mw = copy.deepcopy(fx_mw["bundle"]["grants"][0]["payload"])
    gp_mw["capabilities"] = [{"action": "mail/read", "target": "mailbox:id/alice:work"}]
    rm._reanchor_grant(fx_mw, gp_mw)
    inv_mw_b = fx_mw["invocation"]["payload"]
    add(
        "d25m-e-mail-read-missing-actual-meta-refuse",
        ["SL-GRNT-006"], "invocation",
        {"bundle": fx_mw["bundle"], "chain": copy.deepcopy(fx_mw["chain"]), "executor_cfg": fx_mw["executor_cfg"], "invocation": sl.sign_envelope({**inv_mw_b, "arguments": {"folder": "Invoices", "max_bytes": "1024", "message_id": "m1"}, "nonce": _h32("d25m-mw1")}, [fx_mw["_keys"]["agent_req"]["sk"]]), "journal": {"journal_id": _h32("d25m-mw1-j")}},
        "REFUSE", "INVOKE_CONSTRAINT_FAILED",
        "D25-FIX-16: mail/read with arguments.max_bytes and omitted actual_message_meta refuses INVOKE_CONSTRAINT_FAILED.",
    )
    add(
        "d25m-e-mail-read-missing-size-bytes-meta-refuse",
        ["SL-GRNT-006"], "invocation",
        {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_mw["bundle"], "chain": copy.deepcopy(fx_mw["chain"]), "executor_cfg": fx_mw["executor_cfg"], "invocation": sl.sign_envelope({**inv_mw_b, "arguments": {"folder": "Invoices", "max_bytes": "1024", "message_id": "m1"}, "nonce": _h32("d25m-mw2")}, [fx_mw["_keys"]["agent_req"]["sk"]]), "journal": {"journal_id": _h32("d25m-mw2-j")}},
        "REFUSE", "INVOKE_CONSTRAINT_FAILED",
        "D25-FIX-16: mail/read with arguments.max_bytes and missing actual_message_meta.size_bytes refuses INVOKE_CONSTRAINT_FAILED.",
    )
    add(
        "d25m-e-mail-read-missing-sender-domain-meta-refuse",
        ["SL-GRNT-006"], "invocation",
        {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_mw["bundle"], "chain": copy.deepcopy(fx_mw["chain"]), "executor_cfg": fx_mw["executor_cfg"], "invocation": sl.sign_envelope({**inv_mw_b, "arguments": {"folder": "Invoices", "message_id": "m1", "sender_domain": "trusted.example"}, "nonce": _h32("d25m-mw3")}, [fx_mw["_keys"]["agent_req"]["sk"]]), "journal": {"journal_id": _h32("d25m-mw3-j")}},
        "REFUSE", "INVOKE_CONSTRAINT_FAILED",
        "D25-FIX-16: mail/read with arguments.sender_domain and missing actual_message_meta.sender_domain refuses INVOKE_CONSTRAINT_FAILED.",
    )

    # (3) verify_migration + _is_mig_propagate_err (+25 kills!)
    def _mk_mig_base(tag: str) -> dict[str, Any]:
        fx_m = rm._base_invocation_fixture()
        now_m = fx_m["chain"]["now"]
        src_o, dst_o = _kp(f"d25mm-so-{tag}"), _kp(f"d25mm-do-{tag}")
        src_p, dst_p = {"kind": "key", "pk": src_o["comp"]}, {"kind": "key", "pk": dst_o["comp"]}
        src_r, dst_r = {"txid": _h32(f"d25mm-sr-{tag}"), "vout": 0}, {"txid": _h32(f"d25mm-dr-{tag}"), "vout": 0}
        src_rk, dst_rk = _kp(f"d25mm-srk-{tag}"), _kp(f"d25mm-drk-{tag}")
        h_pin = {"name": "id/alice", "owner_policy": fx_m["_alice_owner_pol"], "registration": fx_m["_alice_reg"]}
        s_pin = {"name": f"id/d25ms-{tag}", "owner_policy": src_p, "registration": src_r}
        d_pin = {"name": f"id/d25md-{tag}", "owner_policy": dst_p, "registration": dst_r}
        d_man = {"network": "main", "owner": d_pin["name"], "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dest.example.org", "receipt_key": dst_rk["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
        s_man = {"network": "main", "owner": s_pin["name"], "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example.org", "receipt_key": src_rk["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
        a_man = {"network": "main", "owner": "id/alice", "providers": [{"label": "work", "provider": d_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
        fx_m["chain"]["names"][s_pin["name"]] = sv.make_name_history(s_pin["name"], src_r, src_p, {"m": {"h": sl.content_addr(s_man), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        fx_m["chain"]["names"][d_pin["name"]] = sv.make_name_history(d_pin["name"], dst_r, dst_p, {"m": {"h": sl.content_addr(d_man), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        fx_m["chain"]["names"]["id/alice"] = sv.make_name_history("id/alice", fx_m["_alice_reg"], fx_m["_alice_owner_pol"], {"link": {"grant": fx_m["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(a_man), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        mid = _h32(f"d25mm-id-{tag}")
        inv_obj = {"holder_name": "id/alice", "items": [{"media_type": "text/plain", "path": "mail/m1.txt", "sha256": _h32(f"d25mm-it-{tag}"), "size_bytes": "12"}], "label": "work", "migration_id": mid, "service_type": "mail"}
        inv_sha = sl.sha256(sl.jcs_encode(inv_obj)).hex()
        jc = _h32(f"d25mm-jc-{tag}")
        m_p = {"dest_executor": d_pin, "genesis": GENESIS_MAIN, "holder": h_pin, "inventory_sha256": inv_sha, "issued_at": now_m - 10, "journal_commitment": jc, "journal_pos": 5, "label": "work", "migration_id": mid, "network": "main", "outstanding_exposure": [], "service_type": "mail", "source_executor": s_pin, "type": "seallink-migration/1"}
        m_env = sl.sign_envelope(m_p, [src_rk["sk"]])
        p_seal = fx_m["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
        sp_tx = _h32(f"d25mm-sp-{tag}")
        fx_m["chain"]["txs"][p_seal["txid"]]["outputs"]["0"]["spent_by_txid"] = sp_tx
        fx_m["chain"]["txs"][sp_tx] = {"confirmed_height": 749995, "inputs": [rm.make_policy_input(p_seal["txid"], 0, p_seal["script_policy"])], "outputs": {}}
        f_p = {"genesis": GENESIS_MAIN, "issuer": s_pin, "network": "main", "not_after": now_m + 3600, "not_before": now_m - 10, "seq": 1, "statement_kind": "migration-fence", "subject": {"dest_executor": d_pin, "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "predecessor_grant_seals": [p_seal], "source_journal_commitment": jc, "source_journal_pos": 5}, "type": "seallink-statement/1"}
        f_env = sl.sign_envelope(f_p, [src_rk["sk"]])
        acc_p = {"genesis": GENESIS_MAIN, "issuer": d_pin, "network": "main", "not_after": now_m + 3600, "not_before": now_m - 10, "seq": 1, "statement_kind": "migration-accept", "subject": {"fencing_statement_id": sl.object_id(f_p), "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": s_pin}, "type": "seallink-statement/1"}
        acc_env = sl.sign_envelope(acc_p, [dst_rk["sk"]])
        ha_env = sl.sign_envelope({"expires_at": now_m + 3600, "genesis": GENESIS_MAIN, "issued_at": now_m - 10, "network": "main", "nonce": _h32(f"d25mm-ha-{tag}"), "party_id": "h", "party_name": "id/alice", "party_role": "holder", "target_id": sl.object_id(m_p), "target_type": "seallink-migration/1", "type": "seallink-assent/1"}, [fx_m["_keys"]["alice_gr"]["sk"]])
        mans = {sl.content_addr(d_man): d_man, sl.content_addr(s_man): s_man, sl.content_addr(a_man): a_man}
        return {"chain": fx_m["chain"], "dest_accept_stmt": acc_env, "export_bundle": {"fencing_statement": f_env, "inventory": inv_obj, "source_journal_commitment": jc, "source_journal_pos": 5}, "holder_assent": ha_env, "journal": {"journal_id": _h32(f"d25mm-j-{tag}")}, "local_executor_pin": d_pin, "manifests": mans, "migration": m_env, "mode": "activate", "_src_rk": src_rk, "_dst_rk": dst_rk, "_f_p": f_p, "_acc_p": acc_p, "_s_pin": s_pin, "_d_pin": d_pin, "_h_pin": h_pin, "_al_gr": fx_m["_keys"]["alice_gr"]}

    m_ok = _mk_mig_base("base")
    def _clean_m(d: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in d.items() if not k.startswith("_")}

    add("d25m-e-mig-stale-chain-refuse", ["SL-SERV-003"], "migration", {**_clean_m(m_ok), "chain": _stale_chain(m_ok["chain"])}, "REFUSE", "CHAIN_TIP_STALE", "D25-FIX-16: verify_migration checks chain observation.", module="service-migration")
    add("d25m-e-mig-fenced-journal-refuse", ["SL-SERV-003"], "migration", {**_clean_m(m_ok), "journal": _fenced_journal("mig")}, "REFUSE", "JOURNAL_FENCED", "D25-FIX-16: verify_migration checks journal continuity.", module="service-migration")
    # Fence field mismatches (all 8 _is_mig_propagate_err / L20635..20658 checks!)
    for lbl_fm, mut_fn in [
        ("wrong-kind", lambda fp: {**fp, "statement_kind": "config-section", "subject": {"host_id": "id/h", "section": "s"}, "body_sha256": _h32("b")}),
        ("wrong-issuer", lambda fp: {**fp, "issuer": m_ok["_d_pin"]}),
        ("wrong-mid", lambda fp: {**fp, "subject": {**fp["subject"], "migration_id": _h32("bad-mid")}}),
        ("wrong-holder", lambda fp: {**fp, "subject": {**fp["subject"], "holder": m_ok["_d_pin"]}}),
        ("wrong-dest", lambda fp: {**fp, "subject": {**fp["subject"], "dest_executor": m_ok["_s_pin"]}}),
        ("wrong-pos", lambda fp: {**fp, "subject": {**fp["subject"], "source_journal_pos": 99}}),
        ("wrong-jc", lambda fp: {**fp, "subject": {**fp["subject"], "source_journal_commitment": _h32("bad-jc")}}),
        ("wrong-invsha", lambda fp: {**fp, "subject": {**fp["subject"], "inventory_sha256": _h32("bad-inv")}}),
    ]:
        mx = copy.deepcopy(m_ok)
        fp_bad = mut_fn(copy.deepcopy(mx["_f_p"]))
        mx["export_bundle"]["fencing_statement"] = sl.sign_envelope(fp_bad, [mx["_src_rk"]["sk"]])
        acc_re = copy.deepcopy(mx["_acc_p"])
        acc_re["subject"]["fencing_statement_id"] = sl.object_id(fp_bad)
        mx["dest_accept_stmt"] = sl.sign_envelope(acc_re, [mx["_dst_rk"]["sk"]])
        add(f"d25m-e-mig-fence-{lbl_fm}-refuse", ["SL-SERV-003"], "migration", _clean_m(mx), "REFUSE", "SERVICE_MIGRATION_INVALID", f"D25-FIX-16: migration-fence mismatch ({lbl_fm}) refuses SERVICE_MIGRATION_INVALID.", module="service-migration")
    # dest_accept_stmt wrong statement_kind -> SERVICE_MIGRATION_INVALID (L20844!)
    mx_da = copy.deepcopy(m_ok)
    acc_bad_k = {**mx_da["_acc_p"], "statement_kind": "config-section", "subject": {"host_id": "id/h", "section": "s"}, "body_sha256": _h32("b2")}
    mx_da["dest_accept_stmt"] = sl.sign_envelope(acc_bad_k, [mx_da["_dst_rk"]["sk"]])
    add("d25m-e-mig-accept-wrong-kind-refuse", ["SL-SERV-003"], "migration", _clean_m(mx_da), "REFUSE", "SERVICE_MIGRATION_INVALID", "D25-FIX-16: migration dest_accept_stmt with wrong statement_kind refuses SERVICE_MIGRATION_INVALID.", module="service-migration")
    # Holder 0x0b compromised + forged dest_accept_stmt -> CRED_ISSUER_CLOSED with 0 closures (B02 Vector B, L20791/20792!)
    mx_0b = _mk_mig_base("h0b")
    u_al_0b = mx_0b["chain"]["names"]["id/alice"]["updates"]
    op0b_h = bd13._mk_0b_opret("id/alice", mx_0b["_h_pin"]["registration"], "grant", {"m": 1, "pks": [mx_0b["_al_gr"]["xonly"]]}, u_al_0b[-1]["txid"], 749100)
    u_al_0b.append(_name_upd("id/alice", mx_0b["_h_pin"]["owner_policy"], {"link": {"grant": mx_0b["_al_gr"]["xonly"]}}, txid=_h32("d25mm-h0b-tx"), height=749200, prev_txid=u_al_0b[-1]["txid"], prev_pol=mx_0b["_h_pin"]["owner_policy"], opreturn_hex=op0b_h))
    mx_0b["dest_accept_stmt"] = sl.sign_envelope(mx_0b["_acc_p"], [_kp("d25mm-stranger-dst")["sk"]])
    add("d25m-e-mig-holder-0x0b-unauth-dest-zero-closure-refuse", ["SL-SERV-003"], "migration", {**_clean_m(mx_0b), "expect_zero_closures": True, "expect_zero_writes": True}, "REFUSE", "CRED_ISSUER_CLOSED", "D25-FIX-16 (B02): migration holder 0x0b with unauthenticated dest_accept_stmt refuses CRED_ISSUER_CLOSED with 0 closures.", module="service-migration")

    # (4) verify_federation_disclosure (+40 kills!)
    def _mk_fed(tag: str, *, exec_name_ov: str | None = None, bad_sig: bool = False, phase: str = "screening", ward: bool = False) -> dict[str, Any]:
        fx_f = rm._base_invocation_fixture()
        pb_own = _kp(f"d25mf-pbo-{tag}")
        pb_pol = {"kind": "key", "pk": pb_own["comp"]}
        pb_reg = {"txid": _h32(f"d25mf-pbr-{tag}"), "vout": 0}
        fx_f["chain"]["names"]["id/peer-b"] = sv.make_name_history("id/peer-b", pb_reg, pb_pol, {"link": {"grant": _kp(f"d25mf-pbg-{tag}")["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        gp_f = copy.deepcopy(fx_f["bundle"]["grants"][0]["payload"])
        gp_f["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mail/read", "unit": "count", "window": "term"}]
        gp_f["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": pb_pol, "registration": pb_reg}
        if exec_name_ov is not None:
            gp_f["executor"]["name"] = exec_name_ov
        sk_use = _kp(f"d25mf-badsk-{tag}")["sk"] if bad_sig else fx_f["_keys"]["alice_gr"]["sk"]
        g_f = sl.sign_envelope(gp_f, [sk_use])
        itx_f = fx_f["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        fx_f["chain"]["txs"][itx_f]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_f)).hex()
        pol_f: dict[str, Any] = {
            "local_executor": {"key": fx_f["_keys"]["host_rcpt"]["xonly"], "name": fx_f["bundle"]["grants"][0]["payload"]["executor"]["name"]},
            "local_executor_name": fx_f["bundle"]["grants"][0]["payload"]["executor"]["name"],
            "max_screening_cap": 10,
            "trust_root_pin": {"name": "id/alice", "owner_policy": fx_f["_alice_owner_pol"], "registration": fx_f["_alice_reg"]},
            "trusted_peers": ["id/peer-b"],
        }
        return {"chain": fx_f["chain"], "grant": g_f, "journal": {"journal_id": _h32(f"d25mf-j-{tag}")}, "peer_ctx": {"issuance_txid": itx_f, "peer_id": "id/peer-b", "phase": phase}, "policy": pol_f}

    add("d25m-e-fed-stale-chain-refuse", ["SL-SERV-004"], "federation", {**_mk_fed("stale"), "chain": _stale_chain(_mk_fed("stale")["chain"])}, "REFUSE", "CHAIN_TIP_STALE", "D25-FIX-16: verify_federation_disclosure checks chain observation.", module="federated-screening")
    f_bad_gen = _mk_fed("gen")
    f_bad_gen["grant"] = sl.sign_envelope({**f_bad_gen["grant"]["payload"], "genesis": _h32("other-gen")}, [rm._base_invocation_fixture()["_keys"]["alice_gr"]["sk"]])
    add("d25m-e-fed-wrong-genesis-refuse", ["SL-SERV-004"], "federation", f_bad_gen, "REFUSE", "CHAIN_MISMATCH", "D25-FIX-16: verify_federation_disclosure checks chain binding.", module="federated-screening")
    add("d25m-e-fed-exec-name-mismatch-refuse", ["SL-SERV-004"], "federation", _mk_fed("exn", exec_name_ov="id/other-exec"), "REFUSE", "GRANT_EXECUTOR_MISMATCH", "D25-FIX-16: federation grant executor.name mismatch refuses GRANT_EXECUTOR_MISMATCH.", module="federated-screening")
    add("d25m-e-fed-bad-grant-sig-refuse", ["SL-SERV-004"], "federation", _mk_fed("bsig", bad_sig=True), "REFUSE", "WIRE_SIGNATURE", "D25-FIX-16: federation unauthorized grant signature refuses WIRE_SIGNATURE.", module="federated-screening")
    f_le_empty = _mk_fed("leemp")
    f_le_empty["policy"]["local_executor_name"] = ""
    f_le_empty["peer_ctx"]["phase"] = "disclosure"
    add("d25m-e-fed-phase2-empty-local-exec-name-refuse", ["SL-SERV-004"], "federation", f_le_empty, "REFUSE", "FEDERATION_POLICY_DENIED", "D25-FIX-16: federation Phase-2 empty local_executor_name refuses FEDERATION_POLICY_DENIED.", module="federated-screening")
    # Ward federation grant: autonomous ward -> WARD_AUTONOMOUS_FORBIDDEN; alien link.origin -> ORIGIN_BINDING_INVALID!
    of_fw = rm._base_origin_fixture()
    fw_base = _mk_fed("ward")
    ch_fw = copy.deepcopy(of_fw["chain"])
    ch_fw["txs"].update(copy.deepcopy(fw_base["chain"]["txs"]))
    ch_fw["names"]["id/peer-b"] = fw_base["chain"]["names"]["id/peer-b"]
    leo_pin_fw = {"name": "id/child-leo", "owner_policy": of_fw["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_fw["origin_bundle"]["name_binding"]["registration"]}
    k_leo_fake = _kp("d25mf-leofake")
    ch_fw["names"]["id/child-leo"]["updates"].append(_name_upd("id/child-leo", leo_pin_fw["owner_policy"], {"link": {"grant": k_leo_fake["xonly"], "origin": of_fw["_origin_id"]}}, txid=_h32("d25mf-leo-gr"), height=749500, prev_txid=ch_fw["names"]["id/child-leo"]["updates"][-1]["txid"], prev_pol=leo_pin_fw["owner_policy"]))
    gp_fw = copy.deepcopy(fw_base["grant"]["payload"])
    gp_fw["issuer"] = {**leo_pin_fw, "role_policy": {"m": 1, "pks": [k_leo_fake["xonly"]]}}
    gp_fw["not_before_height"] = ch_fw["tip_height"]
    gp_fw["not_after_height"] = ch_fw["tip_height"] + 100
    gp_fw["recent_block"] = ch_fw["tip_hash"]
    g_fw_auto = sl.sign_envelope(gp_fw, [k_leo_fake["sk"]])
    itx_fw = fw_base["peer_ctx"]["issuance_txid"]
    ch_fw["txs"][itx_fw]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_fw_auto)).hex()
    add(
        "d25m-e-fed-ward-autonomous-forbidden-refuse",
        ["SL-SERV-004", "SL-ORIG-005"], "federation",
        {
            "chain": copy.deepcopy(ch_fw), "grant": g_fw_auto, "journal": {"journal_id": _h32("d25mf-w1-j")},
            "peer_ctx": {**fw_base["peer_ctx"], "origin_bundle": of_fw["origin_bundle"], "phase": "pii_disclosure"},
            "policy": {**fw_base["policy"], "trust_root_pin": leo_pin_fw},
            "trusted_origin_issuer_pins": of_fw["trusted_origin_issuer_pins"],
        },
        "REFUSE", "WARD_AUTONOMOUS_FORBIDDEN",
        "D25-FIX-16: Ward autonomous grant in federation pii_disclosure refuses WARD_AUTONOMOUS_FORBIDDEN.",
        module="federated-screening",
    )

    # (5) verify_session_open & verify_bearer_session obs_err / j_err
    fx_so = rm._base_invocation_fixture()
    now_so = fx_so["chain"]["now"]
    g_so = fx_so["bundle"]["grants"][0]
    so_env = sl.sign_envelope({"executor": fx_so["invocation"]["payload"]["executor"], "exp": now_so + 1200, "genesis": GENESIS_MAIN, "iat": now_so, "network": "main", "nonce": _h32("d25m-so-n"), "op": "open", "proof_path": [{"grant_id": sl.object_id(g_so["payload"]), "issuance_txid": fx_so["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}], "quotas": [], "slot_binding": "s1", "type": "seallink-session-open/1"}, [fx_so["_keys"]["agent_req"]["sk"]])
    add(
        "d25m-e-session-open-stale-chain-refuse",
        ["SL-GRNT-013"], "session_lifecycle",
        {"executor_cfg": fx_so["executor_cfg"], "journal": {"journal_id": _h32("d25m-so-j1")}, "steps": [{"bundle": fx_so["bundle"], "chain": _stale_chain(fx_so["chain"]), "kind": "session_open", "label": "stale", "session_open": so_env, "want_refusal": "CHAIN_TIP_STALE", "want_verdict": "REFUSE"}]},
        "ADMIT", None,
        "D25-FIX-16: verify_session_open checks chain observation.",
        module="bearer-sessions",
    )
    add(
        "d25m-e-session-open-fenced-journal-refuse",
        ["SL-GRNT-013"], "session_lifecycle",
        {"executor_cfg": fx_so["executor_cfg"], "journal": _fenced_journal("so"), "steps": [{"bundle": fx_so["bundle"], "chain": copy.deepcopy(fx_so["chain"]), "kind": "session_open", "label": "fenced", "session_open": so_env, "want_refusal": "JOURNAL_FENCED", "want_verdict": "REFUSE"}]},
        "ADMIT", None,
        "D25-FIX-16: verify_session_open checks journal continuity.",
        module="bearer-sessions",
    )
    add(
        "d25m-e-bearer-session-fenced-journal-refuse",
        ["SL-GRNT-013"], "bearer_session",
        {"action": "mail/read", "arguments": {"folder": "Invoices", "message_id": "m1"}, "chain": copy.deepcopy(fx_so["chain"]), "executor_cfg": fx_so["executor_cfg"], "journal": _fenced_journal("bs"), "slot_binding": "s1", "target": "mailbox:id/alice:work", "token": _h32("d25m-bs-tok")},
        "REFUSE", "JOURNAL_FENCED",
        "D25-FIX-16: verify_bearer_session checks journal continuity.",
        module="bearer-sessions",
    )


def _add_sec_f_logs_tea_handover_and_fraud(add: Callable[..., None]) -> None:
    """Section F: 0x14 logs, TEA, pre-TEA FORK #1, warm handover, consistency, fraud (+100 kills, +65 touched)."""
    pt = bd25._build_3epoch_pre_tea_fixture("d25m-pt")
    log4 = bd22._mk_4cp_log("d25m-l4", "notary", None)
    tea_s2 = bd24._mk_tea_from_log4(log4, 1)  # non-terminal seq=2

    # (1) log_checkpoint & log_fraud obs_err / j_err
    add("d25m-f-lc-stale-chain-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": _stale_chain(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3]}, "REFUSE", "CHAIN_TIP_STALE", "D25-FIX-16: verify_log_checkpoint checks chain observation.")
    add("d25m-f-lc-fenced-journal-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3], "journal": _fenced_journal("lc")}, "REFUSE", "JOURNAL_FENCED", "D25-FIX-16: verify_log_checkpoint checks journal continuity.")

    # (2) verify_log_checkpoint TEA mismatches (L11656, L11657, L11791, L11794, L12222, L12223, L12228, L12247, L12250!)
    # (a) TEA.terminal == True while verifying same-epoch seq > TEA.seq -> CHAIN_FRAME_INVALID (L11791/11794!)
    tea_term_bad = copy.deepcopy(tea_s2)
    tea_term_bad["terminal"] = True
    tea_term_bad.pop("next_log_vout", None)
    tea_term_bad.pop("next_log_policy", None)
    add(
        "d25m-f-lc-tea-terminal-same-epoch-advance-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3], "trusted_epoch_anchor": tea_term_bad},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16: Same-epoch checkpoint seq > TEA.seq against terminal TEA refuses CHAIN_FRAME_INVALID.",
    )
    # (b) p.seq == TEA.seq with mismatched checkpoint_state_id -> CHAIN_FRAME_INVALID (L11791 boundary <=!)
    tea_bad_sid = copy.deepcopy(tea_s2)
    tea_bad_sid["checkpoint_state_id"] = _flip_hex64(tea_bad_sid["checkpoint_state_id"])
    add(
        "d25m-f-lc-tea-eq-seq-bad-sid-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][1], "checkpoint_txid": log4["cp_txs"][1], "is_head": False, "trusted_epoch_anchor": tea_bad_sid},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16: Checkpoint at seq == TEA.seq with mismatched checkpoint_state_id refuses CHAIN_FRAME_INVALID.",
    )
    # (c) TEA from unrelated log_id -> CHAIN_FRAME_INVALID (L11656/L11657!)
    tea_other_log = copy.deepcopy(pt["tea_l2"])
    add(
        "d25m-f-lc-tea-unrelated-log-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3], "trusted_epoch_anchor": tea_other_log},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16: Checkpoint whose log_id is not governed by TEA refuses CHAIN_FRAME_INVALID.",
    )
    # (d) Warm ex_head at seq=1 < TEA.seq=2 advancing to seq=4 with valid proofs -> ADMIT (kills L12120/L12222/L12223 boundaries!)
    lh_cp1_l4 = {
        "block_hash": log4["chain"]["txs"][log4["cp_txs"][0]]["block_hash"],
        "checkpoint_id": sl.content_addr(log4["cps"][0]),
        "checkpoint_object_id": sl.object_id(log4["cps"][0]["payload"]),
        "checkpoint_state_id": sl.checkpoint_state_id(log4["cps"][0]["payload"]),
        "checkpoint_txid": log4["cp_txs"][0],
        "checkpoints_peaks": [],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "confirmed_height": log4["cp_hs"][0],
        "cumulative_entries_count": log4["cps"][0]["payload"]["cumulative_entries_count"],
        "denials_root": log4["cps"][0]["payload"]["denials_root"],
        "issuer_name": log4["iss_name"],
        "issuer_registration": log4["iss_reg"],
        "log_id": log4["log_id"],
        "log_root_height": log4["cp_hs"][0],
        "max_seq": 1,
        "next_log_outpoint": {"txid": log4["cp_txs"][0], "vout": 1},
        "next_log_policy": log4["seal_pol"],
        "role": "notary",
        "root_log_id": log4["log_id"],
        "terminal": False,
    }
    # (d) Cold seq=3 advancing from power-of-2 non-terminal TEA(seq=2) WITH superfluous valid head_inclusion_proof(2 in 3) -> ADMIT (kills L12222/L12223/L12239!)
    leaves_3 = [sl.ckpt_leaf(i + 1, sl.checkpoint_state_id(log4["cps"][i]["payload"])) for i in range(2)]
    inc_2_in_3 = sl.rfc9162_inclusion_proof(leaves_3, 1)
    cons_2_to_3 = sl.rfc9162_consistency_proof(leaves_3, 1, 2)
    add(
        "d25m-f-lc-cold-tea-seq3-superfluous-proofs-admit",
        ["SL-CONT-011"], "log_checkpoint",
        {
            "chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][2], "checkpoint_txid": log4["cp_txs"][2],
            "head_consistency_proof": cons_2_to_3, "head_inclusion_proof": inc_2_in_3,
            "is_head": False, "trusted_epoch_anchor": tea_s2,
        },
        "ADMIT", None,
        "D25-FIX-16: Cold seq=3 advancing from power-of-2 non-terminal TEA(seq=2) with valid superfluous inclusion+consistency proofs admits cleanly.",
    )
    # (e) Cold log_checkpoint with superfluous tampered head_inclusion_proof -> CHAIN_FRAME_INVALID (L12247/12250!)
    bad_inc = copy.deepcopy(log4["inc_2_in_4"])
    bad_inc["hashes"] = [_flip_hex64(bad_inc["hashes"][0])] + list(bad_inc["hashes"][1:])
    add(
        "d25m-f-lc-superfluous-bad-head-inclusion-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3], "head_inclusion_proof": bad_inc},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16 (C-08): Superfluous tampered head_inclusion_proof on cold log_checkpoint refuses CHAIN_FRAME_INVALID.",
    )

    # (3) _authenticate_predecessor_chain: warm persisted predecessor log_root_height mismatch vs TEA (L10719/10720, L10766/10767, L10826/10827!)
    lh_l1_bad_lrh = {
        "block_hash": pt["chain"]["txs"][pt["l1_cp2_tx"]]["block_hash"],
        "checkpoint_id": sl.content_addr(pt["l1_cp2"]),
        "checkpoint_object_id": sl.object_id(pt["l1_cp2"]["payload"]),
        "checkpoint_state_id": sl.checkpoint_state_id(pt["l1_cp2"]["payload"]),
        "checkpoint_txid": pt["l1_cp2_tx"],
        "checkpoints_peaks": [sl.ckpt_leaf(1, sl.checkpoint_state_id(pt["l1_cp1"]["payload"])).hex()],
        "checkpoints_root": pt["l1_cp2"]["payload"]["checkpoints_root"],
        "confirmed_height": 749260,
        "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "handover_next_outpoint": {"txid": pt["l1_cp2_tx"], "vout": 1},
        "handover_next_policy": pt["seal_pol"],
        "issuer_name": pt["iss_name"],
        "issuer_registration": pt["iss_reg"],
        "log_id": pt["l1_id"],
        "log_root_height": 749111,  # WRONG vs L0=749000!
        "max_seq": 2,
        "predecessor_log_id": pt["l0_id"],
        "role": "cred",
        "root_log_id": pt["l0_id"],
        "terminal": True,
    }
    lh_l0_ok = {
        "block_hash": pt["chain"]["txs"][pt["l0_cp1_tx"]]["block_hash"],
        "checkpoint_id": sl.content_addr(pt["l0_cp1"]),
        "checkpoint_object_id": sl.object_id(pt["l0_cp1"]["payload"]),
        "checkpoint_state_id": sl.checkpoint_state_id(pt["l0_cp1"]["payload"]),
        "checkpoint_txid": pt["l0_cp1_tx"],
        "checkpoints_peaks": [],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "confirmed_height": 749000,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "handover_next_outpoint": {"txid": pt["l0_cp1_tx"], "vout": 1},
        "handover_next_policy": pt["seal_pol"],
        "issuer_name": pt["iss_name"],
        "issuer_registration": pt["iss_reg"],
        "log_id": pt["l0_id"],
        "log_root_height": 749000,
        "max_seq": 1,
        "role": "cred",
        "root_log_id": pt["l0_id"],
        "terminal": True,
    }
    add(
        "d25m-f-pred-warm-lrh-mismatch-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {
            "chain": copy.deepcopy(pt["chain"]), "checkpoint": pt["l2_cp1"], "checkpoint_txid": pt["l2_cp1_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": lh_l0_ok}, {"kind": "log-head", "body": lh_l1_bad_lrh}], "journal_id": _h32("d25m-f-wlrh")},
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16 (C-02): Warm predecessor handover with inconsistent log_root_height (749111 != 749000) refuses CHAIN_FRAME_INVALID.",
    )
    # Cold predecessor_chain with TEA.log_root_height mismatch -> CHAIN_FRAME_INVALID!
    tea_l1_badlrh = {
        "ancestor_log_ids": [pt["l0_id"]],
        "checkpoint_state_id": sl.checkpoint_state_id(pt["l1_cp2"]["payload"]),
        "checkpoint_txid": pt["l1_cp2_tx"],
        "checkpoints_root": pt["l1_cp2"]["payload"]["checkpoints_root"],
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": pt["l1_gen"],
        "handover_next_policy": pt["seal_pol"],
        "handover_next_vout": 1,
        "issuer_name": pt["iss_name"],
        "issuer_registration": pt["iss_reg"],
        "log_id": pt["l1_id"],
        "log_root_height": 749001,  # WRONG vs L0=749000!
        "predecessor_log_id": pt["l0_id"],
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": pt["l0_id"],
        "seq": 2,
        "terminal": True,
    }
    add(
        "d25m-f-pred-cold-tea-lrh-mismatch-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {
            "chain": copy.deepcopy(pt["chain"]), "checkpoint": pt["l2_cp1"], "checkpoint_txid": pt["l2_cp1_tx"],
            "predecessor_chain": [{"checkpoint": pt["l1_cp2"], "checkpoint_txid": pt["l1_cp2_tx"]}, {"checkpoint": pt["l0_cp1"], "checkpoint_txid": pt["l0_cp1_tx"]}],
            "trusted_epoch_anchor": tea_l1_badlrh,
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16 (C-02): Cold predecessor_chain whose root height disagrees with TEA.log_root_height refuses CHAIN_FRAME_INVALID.",
    )

    # (4) _verify_log_tracked_item (FORK #1 pre-TEA checks: L13545, L13671, L13697, L13706, L13711, L13713, L13715, L13791!)
    # (a) Pre-TEA wrong predecessor_terminal_denials_root (wrong 64-hex -> recomputed log_id != cp.log_id -> CHAIN_FRAME_INVALID!)
    ctx_bad_pdr = copy.deepcopy(pt["log_ctx"])
    ctx_bad_pdr["predecessor_terminal_denials_root"] = _flip_hex64(sl.SMT_EMPTY_ROOT)
    add(
        "d25m-f-pretea-wrong-pred-dr-refuse",
        ["SL-CONT-011", "SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(pt["chain"]), "credential": pt["cred"], "log_ctx": ctx_bad_pdr, "trusted_epoch_anchor": copy.deepcopy(pt["tea_l2"])},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16 (FORK #1): Pre-TEA non-root epoch with wrong predecessor_terminal_denials_root fails log_id recomputation -> CHAIN_FRAME_INVALID.",
    )
    # (b) Pre-TEA log_id NOT in TEA.ancestor_log_ids -> CHAIN_FRAME_INVALID!
    tea_no_l1 = copy.deepcopy(pt["tea_l2"])
    tea_no_l1["ancestor_log_ids"] = [pt["l0_id"], pt["l1_id"]]
    # Supply a bogus unrelated predecessor_terminal_denials_root on a root epoch (non-pre-TEA) -> WIRE_MEMBER (L13545/L13715)!
    add(
        "d25m-f-non-pretea-forbids-pred-dr-refuse",
        ["SL-CONT-011"], "credential",
        {
            "chain": copy.deepcopy(pt["chain"]), "credential": pt["cred"],
            "log_ctx": {**copy.deepcopy(pt["log_ctx"]), "predecessor_chain": [{"checkpoint": pt["l1_cp2"], "checkpoint_txid": pt["l1_cp2_tx"]}, {"checkpoint": pt["l0_cp1"], "checkpoint_txid": pt["l0_cp1_tx"]}]},
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16 (FORK #1): Supplying predecessor_terminal_denials_root when not verifying a pre-TEA non-root seq>=2 epoch refuses CHAIN_FRAME_INVALID.",
    )
    # (c) Credential log_ctx with head_checkpoint having wrong role ("notary" instead of "cred") -> CHAIN_FRAME_INVALID (L13671/13672!)
    ctx_bad_role = copy.deepcopy(pt["log_ctx"])
    ctx_bad_role["head_checkpoint"] = log4["cps"][3]
    ctx_bad_role["head_checkpoint_txid"] = log4["cp_txs"][3]
    ch_mix = copy.deepcopy(pt["chain"])
    ch_mix["txs"].update(copy.deepcopy(log4["chain"]["txs"]))
    ch_mix["names"].update(copy.deepcopy(log4["chain"]["names"]))
    bd22._populate_blocks(ch_mix)
    add(
        "d25m-f-log-tracked-head-wrong-role-refuse",
        ["SL-CONT-011"], "credential",
        {"chain": ch_mix, "credential": pt["cred"], "log_ctx": ctx_bad_role},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16: log_tracked head_checkpoint with mismatched role refuses CHAIN_FRAME_INVALID.",
    )

    # (5) verify_log_fraud + _auth_cp + _cp_vout1_lawful (L12473, L12476, L12678, L12679, L12681, L12759, L12787, L13456, L13457, L13468, L13469!)
    eco_f = bd11._build_log_ecosystem("d25m-frd", role="notary", with_4_checkpoints=True)
    ch_f_mode4 = copy.deepcopy(eco_f["chain"])
    # Make a valid Mode 4 fraud proof (bad vout=1 SPK on cp2) to test obs_err, j_err, ex_head issuer mismatch, same-seq equivocation!
    ch_f_m4_ok = copy.deepcopy(ch_f_mode4)
    ch_f_m4_ok["txs"][eco_f["cp2_tx"]]["outputs"]["1"]["script_pubkey_hex"] = _spk_hex({"kind": "key", "pk": _kp("d25m-badv1")["comp"]})
    fp_m4 = {
        "cp_next": eco_f["cp2_env"], "cp_next_txid": eco_f["cp2_tx"],
        "cp_prev": eco_f["cp1_env"], "cp_prev_txid": eco_f["cp1_tx"],
        "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco_f["gen_op"], "log_id": eco_f["log_id"],
        "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
    }
    add("d25m-f-fraud-stale-chain-refuse", ["SL-CONT-013"], "log_fraud", {"chain": _stale_chain(ch_f_m4_ok), "fraud": fp_m4, "journal": {"journal_id": _h32("d25m-fr1")}}, "REFUSE", "CHAIN_TIP_STALE", "D25-FIX-16: verify_log_fraud checks chain observation.")
    add("d25m-f-fraud-fenced-journal-refuse", ["SL-CONT-013"], "log_fraud", {"chain": copy.deepcopy(ch_f_m4_ok), "fraud": fp_m4, "journal": _fenced_journal("frd")}, "REFUSE", "JOURNAL_FENCED", "D25-FIX-16: verify_log_fraud checks journal continuity.")
    # Persisted log-head with mismatched issuer_name -> CHAIN_FRAME_INVALID (L12678/12681!)
    lh_frd_badiss = {
        "block_hash": ch_f_m4_ok["txs"][eco_f["cp1_tx"]]["block_hash"],
        "checkpoint_id": sl.content_addr(eco_f["cp1_env"]),
        "checkpoint_object_id": sl.object_id(eco_f["cp1_env"]["payload"]),
        "checkpoint_state_id": sl.checkpoint_state_id(eco_f["cp1_env"]["payload"]),
        "checkpoint_txid": eco_f["cp1_tx"], "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "confirmed_height": ch_f_m4_ok["txs"][eco_f["cp1_tx"]]["confirmed_height"], "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT, "issuer_name": "id/wrong-issuer",
        "issuer_registration": eco_f["iss_role_pin"]["registration"], "log_id": eco_f["log_id"],
        "log_root_height": ch_f_m4_ok["txs"][eco_f["cp1_tx"]]["confirmed_height"], "max_seq": 1,
        "next_log_outpoint": {"txid": eco_f["cp1_tx"], "vout": 1}, "next_log_policy": eco_f["seal_pol"],
        "role": "notary", "root_log_id": eco_f["log_id"], "terminal": False,
    }
    add(
        "d25m-f-fraud-exhead-issuer-mismatch-refuse",
        ["SL-CONT-013"], "log_fraud",
        {"chain": copy.deepcopy(ch_f_m4_ok), "fraud": fp_m4, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": lh_frd_badiss}], "journal_id": _h32("d25m-fr2")}},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16: verify_log_fraud _auth_cp refuses persisted log-head with mismatched issuer_name.",
    )
    # Persisted log-head with same-seq equivocation on cp_prev -> LOG_COMPROMISED (L12759/12787!)
    lh_frd_eq = {**lh_frd_badiss, "issuer_name": eco_f["iss_role_pin"]["name"], "checkpoint_state_id": _flip_hex64(lh_frd_badiss["checkpoint_state_id"])}
    add(
        "d25m-f-fraud-exhead-same-seq-equivocation-refuse",
        ["SL-CONT-013"], "log_fraud",
        {"chain": copy.deepcopy(ch_f_m4_ok), "fraud": fp_m4, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": lh_frd_eq}], "journal_id": _h32("d25m-fr3")}},
        "REFUSE", "LOG_COMPROMISED",
        "D25-FIX-16 (C-03): verify_log_fraud _auth_cp detects same-seq equivocation against persisted log-head -> LOG_COMPROMISED.",
    )
    # Mode 4 structured cp_next with cp_prev terminal=True (with handover) and np.seq <= cp_prev.seq -> CHAIN_FRAME_INVALID (L13468/13469!)
    ch_l1z = copy.deepcopy(pt["chain"])
    # Make l2_cp1 claim l1_id with seq=2 == cp_prev.seq (2 <= 2!) on handover output!
    bad_l1_next_p = copy.deepcopy(pt["l1_cp2"]["payload"])
    bad_l1_next_p["prev_log_outpoint"] = {"txid": pt["l1_cp2_tx"], "vout": 1}
    bad_l1_next_env = sl.sign_envelope(bad_l1_next_p, [pt["k_role"]["sk"]])
    bad_l1_tx = _h32("d25m-l1z-seq2")
    ch_l1z["txs"][pt["l1_cp2_tx"]]["outputs"]["1"]["spent_by_txid"] = bad_l1_tx
    ch_l1z["txs"][bad_l1_tx] = {
        "confirmed_height": 749300,
        "inputs": [rm.make_policy_input(pt["l1_cp2_tx"], 1, pt["seal_pol"])],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(bad_l1_next_env)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": pt["seal_spk"], "value_sat": 10000}},
    }
    ch_l1z["txs"].pop(pt["l2_cp1_tx"], None)
    bd22._populate_blocks(ch_l1z)
    add(
        "d25m-f-fraud-mode4-structured-terminal-seq-le-prev-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_l1z,
            "fraud": {
                "cp_next": bad_l1_next_env, "cp_next_txid": bad_l1_tx,
                "cp_prev": pt["l1_cp2"], "cp_prev_txid": pt["l1_cp2_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": pt["l1_gen"], "log_id": pt["l1_id"],
                "network": "main",
                "predecessor_chain": [{"checkpoint": pt["l0_cp1"], "checkpoint_txid": pt["l0_cp1_tx"]}],
                "predecessor_log_id": pt["l0_id"], "role": "cred", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d25m-fr4")},
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16 (C-05): Mode 4 structured cp_next after terminal cp_prev with np.seq <= cp_prev.seq refuses CHAIN_FRAME_INVALID.",
    )
    # Mode 4 structured cp_next with cp_prev permanent EOL (terminal=True, no handover_next_*) -> CHAIN_FRAME_INVALID (L13456/13457!)
    eco_eol = bd11._build_log_ecosystem("d25m-eol-s", role="notary", with_4_checkpoints=False)
    ch_eol = copy.deepcopy(eco_eol["chain_at_cp1"])
    cp1_e_p = copy.deepcopy(eco_eol["cp1_env"]["payload"])
    cp1_e_p["terminal"] = True
    cp1_e_p.pop("next_log_policy", None)
    cp1_e_p.pop("next_log_vout", None)
    cp1_e_env = sl.sign_envelope(cp1_e_p, [eco_eol["iss_role"]["sk"]])
    cp2_e_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, sl.checkpoint_state_id(cp1_e_p))]).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco_eol["gen_op"], "issuer": eco_eol["iss_role_pin"], "log_id": eco_eol["log_id"],
        "network": "main", "next_log_policy": eco_eol["seal_pol"], "next_log_vout": 1,
        "prev_checkpoint_id": sl.checkpoint_state_id(cp1_e_p), "prev_log_outpoint": {"txid": eco_eol["cp1_tx"], "vout": 1},
        "role": "notary", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp2_e_env = sl.sign_envelope(cp2_e_p, [eco_eol["iss_role"]["sk"]])
    cp2_e_tx = _h32("d25m-eol-cp2")
    ch_eol["txs"][eco_eol["cp1_tx"]].pop("opreturn_hex", None)
    ch_eol["txs"][eco_eol["cp1_tx"]]["outputs"] = {
        "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_e_env)).hex(), "value_sat": 0},
        "1": {"script_pubkey_hex": "51024e73", "spent_by_txid": cp2_e_tx, "value_sat": 240},
    }
    ch_eol["txs"][cp2_e_tx] = {
        "confirmed_height": 749920,
        "inputs": [{"prev_txid": eco_eol["cp1_tx"], "prev_vout": 1, "prevout_script_pubkey_hex": "51024e73", "script_sig_hex": "00", "witness": []}],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_e_env)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(eco_eol["seal_pol"]), "value_sat": 10000}},
    }
    bd22._populate_blocks(ch_eol)
    add(
        "d25m-f-fraud-mode4-structured-permanent-eol-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "_preserve_bad_witness_txids": (cp2_e_tx,),
            "chain": ch_eol, "expect_zero_closures": True,
            "fraud": {
                "cp_next": cp2_e_env, "cp_next_txid": cp2_e_tx,
                "cp_prev": cp1_e_env, "cp_prev_txid": eco_eol["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_eol["gen_op"], "log_id": eco_eol["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d25m-fr5")},
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-16 (C-04): Mode 4 structured cp_next after permanent-EOL cp_prev checks handover_next_* before Witness Profile W -> CHAIN_FRAME_INVALID.",
    )


def _add_sec_g_wire_journal_name_tier2(add: Callable[..., None]) -> None:
    """Section G: Transport/wire boundaries, FencedJournal.append, FORK #4 duration-only anti-flood, post-h_cp 0x0b scan, resolve_name/role, Tier-2 SPV (+120 kills, +45 touched)."""
    # --- G1: _validate_transport_endpoint + verify_wire_bytes boundaries ---
    def _card(tr: str, addr: str) -> dict[str, Any]:
        return {
            "contact": "", "display": "Alice", "kind": "person", "name": "id/alice", "network": "main",
            "relays": [], "replaces": 0, "role": "", "seq": 1,
            "transports": [{"address": addr, "transport": tr}], "type": "seallink-card/1",
        }

    add("d25m-g-tb-len512-admit", ["SL-WIRE-018"], "raw_wire", {"object": _card("custom", "signal:" + "a" * 505)}, "ADMIT", None, "D25-FIX-16 / D26-FIX-03: _validate_transport_endpoint admits exact 512-char opaque endpoint (kills len > 512 boundary).")
    add("d25m-g-tb-ascii-21-7e-admit", ["SL-WIRE-018"], "raw_wire", {"object": _card("custom", "signal:!~")}, "ADMIT", None, "D25-FIX-16 / D26-FIX-03: _validate_transport_endpoint admits 0x21 '!' and 0x7E '~' in opaque endpoint (kills 0x21<=ord<=0x7E boundaries).")
    add("d25m-g-tb-del-7f-refuse", ["SL-WIRE-018"], "raw_wire", {"object": _card("custom", "a\x7fb")}, "REFUSE", "WIRE_STRING", "D25-FIX-16: _validate_transport_endpoint rejects 0x7F DEL control char.")
    add("d25m-g-tb-js-scheme-refuse", ["SL-WIRE-018"], "raw_wire", {"object": _card("custom", "javascript:alert(1)")}, "REFUSE", "WIRE_STRING", "D25-FIX-16: _validate_transport_endpoint rejects forbidden javascript: scheme.")
    add("d25m-g-tb-ssh-non-rfc3986-refuse", ["SL-WIRE-018"], "raw_wire", {"object": _card("ssh", "ssh://git.example.org/a<b")}, "REFUSE", "WIRE_STRING", "D25-FIX-16: _validate_transport_endpoint rejects non-RFC3986 '<' in ssh:// path.")
    add("d25m-g-tb-hostport-ipv6-public-admit", ["SL-WIRE-018"], "raw_wire", {"object": _card("ssh", "[2606:4700:4700::1111]:22")}, "ADMIT", None, "D25-FIX-16: _validate_transport_endpoint admits public bracketed IPv6 host:port.")
    add("d25m-g-tb-signal-non-rfc3986-refuse", ["SL-WIRE-018"], "raw_wire", {"object": _card("signal", "signal:alice<1>")}, "REFUSE", "WIRE_STRING", "D25-FIX-16: _validate_transport_endpoint rejects non-RFC3986 '<' in opaque signal: endpoint.")
    add("d25m-g-wire-untyped-clause-exact3-admit", ["SL-WIRE-001"], "raw_wire", {"allow_untyped": True, "raw_bytes_utf8": '{"machine_terms":{"capabilities":[{"action":"mail/send","target":"mailbox:id/alice"}]},"text":"a\\nb","title":"T"}'}, "ADMIT", None, "D25-FIX-16 / D26-FIX-02 (D26-FORK-6(2)): verify_wire_bytes(allow_untyped=True) admits schema-valid exact 3-key ClauseObject with LF in text.")
    add("d25m-g-wire-untyped-noncanon-refuse", ["SL-WIRE-001"], "raw_wire", {"allow_untyped": True, "raw_bytes_utf8": '{"title":"T","text":"a\\nb","machine_terms":{"capabilities":[{"action":"mail/send","target":"mailbox:id/alice"}]}}'}, "REFUSE", "WIRE_NOT_CANONICAL", "D25-FIX-16 / D26-FIX-02: verify_wire_bytes(allow_untyped=True) preserves WIRE_NOT_CANONICAL on unsorted 3-key ClauseObject with LF.")
    add("d25m-g-wire-typed-lf-clause-disallowed-refuse", ["SL-WIRE-001"], "raw_wire", {"allow_untyped": False, "raw_bytes_utf8": '{"text":"a\\nb"}'}, "REFUSE", "WIRE_STRING", "D25-FIX-16: verify_wire_bytes(allow_untyped=False) refuses untyped LF clause object with WIRE_STRING (kills L2265 and->or).")

    # --- G2: FencedJournal.append boundaries + session-state + statement-head + closure monotonicity + FORK #4 duration-only anti-flood ---
    # One writer records at most one recovery (its new_write_token is the token it holds),
    # so the equal-time bound is the latest recorded_at already in the journal.
    ch_rq = rm._base_invocation_fixture()["chain"]
    ch_rq["block_times"] = {str(ch_rq["tip_height"]): ch_rq["tip_median_time_past"]}
    res_init = {"body": {"action": "mail/read", "expires_at": 1795220610, "grant_id": _h32("d25mg-g1"), "invocation_id": _h32("d25mg-i1"), "nonce": _h32("d25mg-n1"), "recorded_at": 1795220010, "reservations": []}, "kind": "reservation"}
    add("d25m-g-j-rec-equal-fenced-at-admit", ["SL-GRNT-009"], "journal_cas_fence", {"append_body": {"block_hash": ch_rq["tip_hash"], "boundary_header_time": ch_rq["tip_median_time_past"], "boundary_height": ch_rq["tip_height"], "fenced_at": 1795220010, "new_write_token": 1, "prev_write_token": 0}, "append_kind": "recovery", "chain": ch_rq, "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [res_init], "journal_id": _h32("d25mg-j1")}, "ADMIT", None, "D25-FIX-16: FencedJournal.append admits a recovery whose fenced_at equals the latest recorded_at (kills < boundary).")
    sid_j = _h32("d25mg-sid")
    sid_j2 = _h32("d25mg-sid2")
    gid_j = _h32("d25mg-gid")
    tok_j1 = _h32("d25mg-tok1")
    ss_open = {"body": {"expires_at": 1795221200, "grant_id": gid_j, "nonce": _h32("d25mg-sn1"), "op": "open", "recorded_at": 1795220000, "request_id": sid_j, "session_id": sid_j, "slot_binding": "s1", "token_sha256": tok_j1}, "kind": "session-state"}
    ss_open2 = {"body": {"expires_at": 1795221200, "grant_id": gid_j, "nonce": _h32("d25mg-sn1d"), "op": "open", "recorded_at": 1795220001, "request_id": sid_j2, "session_id": sid_j2, "slot_binding": "s2", "token_sha256": _h32("d25mg-tok2b")}, "kind": "session-state"}
    ss_close = {"body": {"expires_at": 1795221200, "grant_id": gid_j, "nonce": _h32("d25mg-sn2"), "op": "close", "recorded_at": 1795220005, "request_id": _h32("d25mg-rq2"), "session_id": sid_j, "slot_binding": "s1"}, "kind": "session-state"}
    add("d25m-g-j-ss-dup-open-refuse", ["SL-GRNT-013"], "journal_cas_fence", {"append_body": {**ss_open["body"], "nonce": _h32("d25mg-sn1b"), "request_id": sid_j, "token_sha256": _h32("d25mg-tok2")}, "append_kind": "session-state", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [ss_open], "journal_id": _h32("d25mg-j2")}, "REFUSE", "SESSION_INVALID", "D25-FIX-16 / CL-3 / CL-4: FencedJournal.append refuses duplicate session-open with SESSION_INVALID.", module="bearer-sessions")
    add("d25m-g-j-ss-open-reused-tok-refuse", ["SL-GRNT-013"], "journal_cas_fence", {"append_body": {**ss_open["body"], "nonce": _h32("d25mg-sn1c"), "request_id": sid_j2, "session_id": sid_j2}, "append_kind": "session-state", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [ss_open], "journal_id": _h32("d25mg-j3")}, "REFUSE", "SESSION_INVALID", "D25-FIX-16 / CL-3 / CL-4: FencedJournal.append refuses op=open reusing previously seen token_sha256.", module="bearer-sessions")
    add("d25m-g-j-ss-extend-closed-refuse", ["SL-GRNT-013"], "journal_cas_fence", {"append_body": {**ss_open["body"], "nonce": _h32("d25mg-sn3"), "op": "extend", "recorded_at": 1795220010, "request_id": _h32("d25mg-rq3"), "token_sha256": _h32("d25mg-tok3")}, "append_kind": "session-state", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [ss_open, ss_close], "journal_id": _h32("d25mg-j4")}, "REFUSE", "SESSION_INVALID", "D25-FIX-16 / CL-3 / CL-4: FencedJournal.append refuses session-extend on closed session_id with SESSION_INVALID.", module="bearer-sessions")
    add("d25m-g-j-ss-extend-reused-tok-refuse", ["SL-GRNT-013"], "journal_cas_fence", {"append_body": {**ss_open2["body"], "nonce": _h32("d25mg-sn4"), "op": "extend", "recorded_at": 1795220010, "request_id": _h32("d25mg-rq4"), "session_id": sid_j2, "token_sha256": tok_j1}, "append_kind": "session-state", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [ss_open, ss_open2], "journal_id": _h32("d25mg-j5")}, "REFUSE", "SESSION_INVALID", "D25-FIX-16 / CL-3 / CL-4: FencedJournal.append refuses op=extend reusing another session's token_sha256.", module="bearer-sessions")
    reg_j = {"txid": _h32("d25mg-reg"), "vout": 0}
    sh_dev2 = {"body": {"issuer_name": "id/alice", "issuer_registration": reg_j, "scope_key": "sc1", "seq": 2, "signer_class": "device", "statement_id": _h32("d25mg-st-d2"), "statement_kind": "config-section"}, "kind": "statement-head"}
    sh_role2 = {"body": {**sh_dev2["body"], "signer_class": "role", "statement_id": _h32("d25mg-st-r2")}, "kind": "statement-head"}
    add("d25m-g-j-sh-dev-seq-lt-refuse", ["SL-IDEN-012"], "journal_cas_fence", {"append_body": {**sh_dev2["body"], "seq": 1, "statement_id": _h32("d25mg-st-d1")}, "append_kind": "statement-head", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [sh_dev2], "journal_id": _h32("d25mg-j6")}, "REFUSE", "MANIFEST_ROLLBACK", "D25-FIX-16: FencedJournal.append refuses device statement-head seq regression with MANIFEST_ROLLBACK.")
    add("d25m-g-j-sh-dev-sameseq-diffid-refuse", ["SL-IDEN-012"], "journal_cas_fence", {"append_body": {**sh_dev2["body"], "statement_id": _h32("d25mg-st-d2b")}, "append_kind": "statement-head", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [sh_dev2], "journal_id": _h32("d25mg-j7")}, "REFUSE", "MANIFEST_ROLLBACK", "D25-FIX-16: FencedJournal.append refuses device statement-head same-seq different statement_id with MANIFEST_ROLLBACK.")
    add("d25m-g-j-sh-dev-sameseq-sameid-admit", ["SL-IDEN-012"], "journal_cas_fence", {"append_body": sh_dev2["body"], "append_kind": "statement-head", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [sh_dev2], "journal_id": _h32("d25mg-j7b")}, "ADMIT", None, "D25-FIX-16: FencedJournal.append admits idempotent device statement-head replay at exact seq == floor.")
    add("d25m-g-j-sh-role-seq-lt-refuse", ["SL-IDEN-012"], "journal_cas_fence", {"append_body": {**sh_role2["body"], "seq": 1, "statement_id": _h32("d25mg-st-r1")}, "append_kind": "statement-head", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [sh_role2], "journal_id": _h32("d25mg-j8")}, "REFUSE", "MANIFEST_ROLLBACK", "D25-FIX-16: FencedJournal.append refuses role statement-head seq regression with MANIFEST_ROLLBACK.")
    add("d25m-g-j-sh-role-sameseq-diffid-refuse", ["SL-IDEN-012"], "journal_cas_fence", {"append_body": {**sh_role2["body"], "statement_id": _h32("d25mg-st-r2b")}, "append_kind": "statement-head", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [sh_role2], "journal_id": _h32("d25mg-j9")}, "REFUSE", "MANIFEST_ROLLBACK", "D25-FIX-16: FencedJournal.append refuses role statement-head same-seq different statement_id with MANIFEST_ROLLBACK.")
    add("d25m-g-j-sh-role-sameseq-sameid-admit", ["SL-IDEN-012"], "journal_cas_fence", {"append_body": sh_role2["body"], "append_kind": "statement-head", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [sh_role2], "journal_id": _h32("d25mg-j9b")}, "ADMIT", None, "D25-FIX-16: FencedJournal.append admits idempotent role statement-head replay at exact seq == prev_role.seq.")
    # Closure cutoff_height & retired_before_height exact-equality boundaries -> ADMIT (kills L1573, L1589, L1594!)
    cl_ls1 = {"body": {"cause": "CRED_ISSUER_CLOSED", "observed_at": 1795220000, "observed_height": 750000, "subject": {"cutoff_height": 749000, "name": "id/alice", "registration": reg_j, "subject_kind": "log_seal"}}, "kind": "closure"}
    add("d25m-g-j-cl-logseal-equal-hc-admit", ["SL-GRNT-009"], "journal_cas_fence", {"append_body": {**cl_ls1["body"], "observed_at": 1795220005}, "append_kind": "closure", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [cl_ls1], "journal_id": _h32("d25mg-j10")}, "ADMIT", None, "D25-FIX-16: Closure log_seal with equal cutoff_height admits cleanly (kills L1573 < boundary).")
    cl_r0b = {"body": {"cause": "CRED_ISSUER_CLOSED", "observed_at": 1795220000, "observed_height": 750000, "subject": {"cutoff_height": 749000, "name": "id/alice", "policy_sha256": _h32("d25mg-rp"), "registration": reg_j, "role": "grant", "subject_kind": "role"}}, "kind": "closure"}
    add("d25m-g-j-cl-role-0b-equal-hc-admit", ["SL-GRNT-009"], "journal_cas_fence", {"append_body": {**cl_r0b["body"], "observed_at": 1795220005}, "append_kind": "closure", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [cl_r0b], "journal_id": _h32("d25mg-j11")}, "ADMIT", None, "D25-FIX-16: Closure role 0x0b with equal cutoff_height admits cleanly (kills L1589 < boundary).")
    cl_rrc = {"body": {"cause": "NAME_ROLE_CHANGED", "observed_at": 1795220000, "observed_height": 750000, "subject": {"name": "id/alice", "policy_sha256": _h32("d25mg-rp2"), "registration": reg_j, "retired_before_height": 749500, "role": "grant", "subject_kind": "role"}}, "kind": "closure"}
    add("d25m-g-j-cl-role-rbh-equal-admit", ["SL-GRNT-009"], "journal_cas_fence", {"append_body": {**cl_rrc["body"], "observed_at": 1795220005}, "append_kind": "closure", "chain_scope": ["main", GENESIS_MAIN], "initial_entries": [cl_rrc], "journal_id": _h32("d25mg-j12")}, "ADMIT", None, "D25-FIX-16: Closure role NAME_ROLE_CHANGED with equal retired_before_height admits cleanly (kills L1594 > boundary).")

    # FORK #4: Non-zero start (amount=1) MUST NOT consume zero-debit halt budget (start -> halt ADMIT -> 2nd halt REFUSE QUOTA_EXCEEDED) -> kills append L1632/L1633!
    fx_hd = rm._contract_fx()
    cfg_hd = fx_hd["bundle"]["contract"]["config_sha256"]
    fx_hd["executor_cfg"]["runtime_config_sha256"] = cfg_hd
    fx_hd["executor_cfg"]["actions"] = ["agent/session"]
    cap_hd = {
        "action": "agent/session",
        "quotas": [
            {"kind": "seallink/count", "max": "1", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"},
            {"kind": "seallink/duration", "max": "86400", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"},
        ],
        "target": "station:id/station-a:slot1",
    }
    cl_hd = {"machine_terms": {"capabilities": [cap_hd]}, "text": "Session terms start-then-halt"}
    cl_hd_salt = _h32("d25mg-hd-salt")
    c_hd = copy.deepcopy(fx_hd["bundle"]["contract"])
    c_hd["clause_commitments"] = [sl.clause_commit(cl_hd_salt, cl_hd)]
    c_hd["machine_clause_indices"] = [0]
    cid_hd = sl.object_id(c_hd)
    a1_hd = sl.sign_envelope({**fx_hd["bundle"]["contract_assents"][0]["payload"], "nonce": _h32("d25mg-hd-a1"), "target_id": cid_hd}, [fx_hd["_keys"]["alice_gr"]["sk"]])
    a2_hd = sl.sign_envelope({**fx_hd["bundle"]["contract_assents"][1]["payload"], "nonce": _h32("d25mg-hd-a2"), "target_id": cid_hd}, [fx_hd["_keys"]["agent_req"]["sk"]])
    fx_hd["bundle"]["contract"] = c_hd
    fx_hd["bundle"]["contract_assents"] = [a1_hd, a2_hd]
    fx_hd["bundle"]["disclosed_clauses"] = {"0": {"clause": cl_hd, "salt_hex": cl_hd_salt}}
    rm.attach_assent_anchors(fx_hd["chain"], fx_hd["bundle"], [a1_hd, a2_hd], anchor_height=749500, tag="d25mg-hd")
    gp_hd = copy.deepcopy(fx_hd["bundle"]["grants"][0]["payload"])
    gp_hd["capabilities"] = [cap_hd]
    gp_hd["contract_id"] = cid_hd
    rm._reanchor_grant(fx_hd, gp_hd)
    rm.normalize_chain_fixture(fx_hd["chain"], upgrade_witness_w=True)
    inv_hd_start = sl.sign_envelope({**fx_hd["invocation"]["payload"], "action": "agent/session", "arguments": {"config_sha256": cfg_hd, "max_wall_sec": "10", "op": "start", "session_slot": "slot1"}, "nonce": _h32("d25mg-hn0"), "target": "station:id/station-a:slot1"}, [fx_hd["_keys"]["agent_req"]["sk"]])
    inv_hd1 = sl.sign_envelope({**fx_hd["invocation"]["payload"], "action": "agent/session", "arguments": {"config_sha256": cfg_hd, "op": "halt", "session_slot": "slot1"}, "nonce": _h32("d25mg-hn1"), "target": "station:id/station-a:slot1"}, [fx_hd["_keys"]["agent_req"]["sk"]])
    inv_hd2 = sl.sign_envelope({**fx_hd["invocation"]["payload"], "action": "agent/session", "arguments": {"config_sha256": cfg_hd, "op": "halt", "session_slot": "slot1"}, "nonce": _h32("d25mg-hn2"), "target": "station:id/station-a:slot1"}, [fx_hd["_keys"]["agent_req"]["sk"]])
    add(
        "d25m-g-fork4-start-then-halt-antiflood-independent-admit",
        ["SL-GRNT-006", "SL-GRNT-008"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d25mg-hd-j")},
            "steps": [
                {"bundle": fx_hd["bundle"], "chain": copy.deepcopy(fx_hd["chain"]), "executor_cfg": fx_hd["executor_cfg"], "invocation": inv_hd_start, "kind": "invocation", "label": "start-1-admit", "want_verdict": "ADMIT"},
                {"bundle": fx_hd["bundle"], "chain": copy.deepcopy(fx_hd["chain"]), "executor_cfg": fx_hd["executor_cfg"], "invocation": inv_hd1, "kind": "invocation", "label": "halt-1-after-start-admit", "want_verdict": "ADMIT"},
                {"bundle": fx_hd["bundle"], "chain": copy.deepcopy(fx_hd["chain"]), "executor_cfg": fx_hd["executor_cfg"], "invocation": inv_hd2, "kind": "invocation", "label": "halt-2-flood-refuse", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D25-FIX-16 (FORK #4): Non-zero agent/session start (amount=1) does NOT consume zero-debit halt anti-flood budget; 1st halt ADMITs and 2nd halt REFUSEs QUOTA_EXCEEDED.",
    )

    # --- G3: _scan_confirmed_0x0b_breaks post-h_cp updates + resolve_name + resolve_role_policy ---
    # Key insight: when broken/truncated update is at 749500 > h_cp=749000, resolve_name(at_height=h_cp) PASSES and _scan_confirmed_0x0b_breaks executes directly!
    log4_s = bd22._mk_4cp_log("d25mg-0bs", "notary", None)
    iss_s = log4_s["iss_name"]
    h_cp1_s = log4_s["cp_hs"][0]
    u_last_s = log4_s["chain"]["names"][iss_s]["updates"][-1]
    u_post_ok = _name_upd(iss_s, log4_s["iss_pol"], {"link": {"notary": log4_s["iss_role"]["xonly"]}}, txid=_h32("d25mg-0b-post"), height=h_cp1_s + 20, prev_txid=u_last_s["txid"], prev_pol=log4_s["iss_pol"])
    # (a) Truncated history strictly AFTER h_cp1 (first_error_height = h_cp1 + 25 > h_cp1) -> L4059/4130/4136!
    ch_0b_tr = copy.deepcopy(log4_s["chain"])
    ch_0b_tr["names"][iss_s]["history_truncated"] = True
    ch_0b_tr["names"][iss_s]["first_error_height"] = h_cp1_s + 25
    add("d25m-g-0bscan-post-hcp-truncated-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": ch_0b_tr, "checkpoint": log4_s["cps"][0], "checkpoint_txid": log4_s["cp_txs"][0], "is_head": False}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D25-FIX-16: _scan_confirmed_0x0b_breaks refuses NAME_HISTORY_UNAVAILABLE on post-h_cp history truncation.")
    # (b) Broken prev_input at post-h_cp update (idx >= 1, uh > h_cp1) -> L4076/4079!
    ch_0b_bp = copy.deepcopy(log4_s["chain"])
    u_post_bp = copy.deepcopy(u_post_ok)
    u_post_bp["prev_input"]["txid"] = _h32("d25mg-0b-badprev")
    ch_0b_bp["names"][iss_s]["updates"].append(u_post_bp)
    add("d25m-g-0bscan-post-hcp-broken-prev-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": ch_0b_bp, "checkpoint": log4_s["cps"][0], "checkpoint_txid": log4_s["cp_txs"][0], "is_head": False}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D25-FIX-16: _scan_confirmed_0x0b_breaks refuses NAME_HISTORY_UNAVAILABLE on post-h_cp broken prev_input.", allow_malformed_chain=True)
    # (c) Orphan block_hash at post-h_cp update -> L4082!
    ch_0b_ob = copy.deepcopy(log4_s["chain"])
    ch_0b_ob["names"][iss_s]["updates"].append(copy.deepcopy(u_post_ok))
    rm.normalize_chain_fixture(ch_0b_ob, upgrade_witness_w=True)
    ch_0b_ob["names"][iss_s]["updates"][-1]["block_hash"] = _h32("d25mg-0b-orphan")
    add("d25m-g-0bscan-post-hcp-orphan-bh-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": ch_0b_ob, "checkpoint": log4_s["cps"][0], "checkpoint_txid": log4_s["cp_txs"][0], "is_head": False}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D25-FIX-16: _scan_confirmed_0x0b_breaks refuses NAME_HISTORY_UNAVAILABLE on post-h_cp orphan block_hash.", normalize_chain=False, allow_malformed_chain=True)
    # (d) Pre-theft truncation at first_error_height=749199 < h_seg=749200 -> refuses NAME_HISTORY_UNAVAILABLE!
    pt_s2 = bd24._mk_pre_theft_log_fixture("d25mg-0b-nofeh", log_root_height=749000, h_seg=749200, h_c=749250, h_cp=749000)
    ch_0b_nf = copy.deepcopy(pt_s2["chain"])
    ch_0b_nf["names"][pt_s2["iss_name"]]["history_truncated"] = True
    ch_0b_nf["names"][pt_s2["iss_name"]]["first_error_height"] = 749199
    add("d25m-g-0bscan-pre-theft-trunc-feh-lt-hseg-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": ch_0b_nf, "checkpoint": pt_s2["checkpoint"], "checkpoint_txid": pt_s2["checkpoint_txid"], "genesis_seal": pt_s2["genesis_seal"]}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D25-FIX-16 (F-09B): _scan_confirmed_0x0b_breaks refuses NAME_HISTORY_UNAVAILABLE when first_error_height < h_seg.")

    # resolve_name + resolve_role_policy + _first_role_change_height boundaries
    fx_n = rm._base_invocation_fixture()
    al_pol = fx_n["_alice_owner_pol"]
    al_gr = fx_n["_keys"]["alice_gr"]["xonly"]
    k_gr2 = _kp("d25mg-nr-gr2")
    ch_n_dup = copy.deepcopy(fx_n["chain"])
    u_n_last = ch_n_dup["names"]["id/alice"]["updates"][-1]
    ch_n_dup["names"]["id/alice"]["updates"].append({
        "confirmed_height": 749500, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(al_pol)), name=b"id/alice", value=b'{"Link":{}}').hex(),
        "owner_policy": al_pol, "prev_input": {"sighash_bytes": [0x01], "txid": u_n_last["txid"], "vout": 0, "witness_policy": al_pol},
        "txid": _h32("d25mg-nr-dup"), "vout": 0,
    })
    add("d25m-g-rn-casefold-wire-dup-refuse", ["SL-IDEN-003"], "name_resolve", {"chain": ch_n_dup, "name": "id/alice"}, "REFUSE", "WIRE_DUPLICATE", "D25-FIX-16: resolve_name refuses confirmed owner update with casefold 'Link' -> WIRE_DUPLICATE.")
    ch_n_bname = copy.deepcopy(fx_n["chain"])
    ch_n_bname["names"]["id/alice"]["updates"].append({
        "confirmed_height": 749500, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(al_pol)), name=b"id/wrong", value=b"{}").hex(),
        "owner_policy": al_pol, "prev_input": {"sighash_bytes": [0x01], "txid": u_n_last["txid"], "vout": 0, "witness_policy": al_pol},
        "txid": _h32("d25mg-nr-bn"), "vout": 0,
    })
    add("d25m-g-rn-wrong-name-script-refuse", ["SL-IDEN-003"], "name_resolve", {"chain": ch_n_bname, "name": "id/alice"}, "REFUSE", "CHAIN_SCRIPT_UNSUPPORTED", "D25-FIX-16: resolve_name refuses confirmed update whose script name mismatches target -> CHAIN_SCRIPT_UNSUPPORTED.")
    # resolve_role_policy exact uh == recent_block_height WITH owner rotation (kills L3784 & L3948 <= -> <!)
    k_o2_rrp = _kp("d25mg-rrp-o2"); pol_o2_rrp = {"kind": "key", "pk": k_o2_rrp["comp"]}
    ch_rrp_eq = copy.deepcopy(fx_n["chain"])
    u_rot_rrp = _name_upd("id/alice", pol_o2_rrp, {"link": {"grant": k_gr2["xonly"]}}, txid=_h32("d25mg-rrp-eq"), height=749500, prev_txid=u_n_last["txid"], prev_pol=al_pol)
    u_conf_rrp = _name_upd("id/alice", pol_o2_rrp, {"link": {"grant": k_gr2["xonly"]}}, txid=_h32("d25mg-rrp-eq2"), height=749500, prev_txid=u_rot_rrp["txid"], prev_pol=pol_o2_rrp)
    ch_rrp_eq["names"]["id/alice"]["updates"].extend([u_rot_rrp, u_conf_rrp])
    add("d25m-g-rrp-exact-recent-eq-uh-admit", ["SL-IDEN-003"], "name_resolve", {"chain": copy.deepcopy(ch_rrp_eq), "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [k_gr2["xonly"]]}, "recent_block_height": 749500}, "ADMIT", None, "D25-FIX-16: resolve_role_policy admits owner+role update established at exact uh == recent_block_height (kills L3784 & L3948 <=).")
    # resolve_role_policy recent_block_height BEFORE firstupdate (no baseline -> has_baseline=False -> NAME_OWNER_MISMATCH, kills L3798/L3815!)
    add("d25m-g-rrp-recent-before-reg-no-baseline-refuse", ["SL-IDEN-003"], "name_resolve", {"chain": copy.deepcopy(ch_rrp_eq), "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [al_gr]}, "recent_block_height": 747999}, "REFUSE", "NAME_OWNER_MISMATCH", "D25-FIX-16: resolve_role_policy with recent_block_height before registration (no baseline) refuses NAME_OWNER_MISMATCH.")

    # --- G4: Tier-2 SPV _compile_t2_owner_spk / _validate_at_height_snap + _binding_history_over_cap exact boundary ---
    k1, k2 = _kp("d25mg-t2-k1"), _kp("d25mg-t2-k2")
    pol1, pol2 = {"kind": "key", "pk": k1["comp"]}, {"kind": "key", "pk": k2["comp"]}
    r11 = [1795219800 + 10 * i for i in range(11)]
    hdr0 = bd13._mine_regtest_hdr(0x10004, b"\x00" * 32, bytes.fromhex(GENESIS_REGTEST)[::-1], r11[-1])
    cp0 = {"block_hash": sl.dsha256(hdr0)[::-1].hex(), "epoch_start_time": 1795219800, "height": 100, "nbits_hex": "207fffff", "recent_11_times": r11}
    pr_fu, hdr1 = bd11._build_synthetic_spv_proof("d25mg-t2-fu", pol1, [k1["sk"]], "id/d25mg-t2", "{}", block_height=101, op_kind="NAME_FIRSTUPDATE", prev_block_hash_le=sl.dsha256(hdr0), block_time=1795220000)
    reg_t2 = {"txid": sl.parse_raw_tx(bytes.fromhex(pr_fu["tx_hex"]))["txid"], "vout": 0}
    # (a) 0x15 forward-only at exact uh == at_height=102 -> ORIGIN_STATUS_INCOMPLETE (kills L15085 > -> >= & L15097!)
    op15 = b"\x6a\x05SLNK\x15\x20" + bytes.fromhex(_h32("d25mg-op15"))
    pr_u2_15, hdr2_15 = bd11._build_synthetic_spv_proof("d25mg-t2-u15", pol1, [k1["sk"]], "id/d25mg-t2", "{}", block_height=102, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr1), prev_raw_override=bytes.fromhex(pr_fu["tx_hex"]), prev_vout=0, opreturns=[op15], block_time=1795220010)
    pg_15 = {**bd13._mk_t2_page("id/d25mg-t2", [pr_fu, pr_u2_15], registration=reg_t2, headers=[{"header_hex": hdr0.hex(), "height": 100}, {"header_hex": hdr1.hex(), "height": 101}, {"header_hex": hdr2_15.hex(), "height": 102}], has_more=False), "genesis": GENESIS_REGTEST}
    add("d25m-g-t2-0x15-at-exact-at-height-refuse", ["SL-ARTF-005"], "tier2_name_history", {"at_height": 102, "current_time": 1795220120, "expected_owner_policy": pol1, "page": pg_15, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0}, "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "D25-FIX-16: Tier-2 forward-only 0x15 at exact uh == at_height refuses ORIGIN_STATUS_INCOMPLETE (kills uh > at_height boundary).", module="artifact-notarization")
    # (b) 0x13 at exact uh == at_height=102 (refuse) AND 0x13 strictly AFTER at_height=101 (admit!) -> kills L15116!
    op13 = sl.encode_opreturn(0x13, _h32("d25mg-op13"), b2_reg_txid_hex=_h32("d25mg-b2r"), b2_reg_vout=0, delay_blocks=144)
    pr_u2_13, hdr2_13 = bd11._build_synthetic_spv_proof("d25mg-t2-u13", pol1, [k1["sk"]], "id/d25mg-t2", "{}", block_height=102, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr1), prev_raw_override=bytes.fromhex(pr_fu["tx_hex"]), prev_vout=0, opreturns=[op13], block_time=1795220010)
    pg_13 = {**bd13._mk_t2_page("id/d25mg-t2", [pr_fu, pr_u2_13], registration=reg_t2, headers=[{"header_hex": hdr0.hex(), "height": 100}, {"header_hex": hdr1.hex(), "height": 101}, {"header_hex": hdr2_13.hex(), "height": 102}], has_more=False), "genesis": GENESIS_REGTEST}
    add("d25m-g-t2-0x13-at-exact-at-height-refuse", ["SL-ARTF-005"], "tier2_name_history", {"at_height": 102, "current_time": 1795220120, "expected_owner_policy": pol1, "page": copy.deepcopy(pg_13), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0}, "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "D25-FIX-16: Tier-2 0x13 at exact uh == at_height with allow_unresolved_voluntary_rebind=False refuses ORIGIN_STATUS_INCOMPLETE.", module="artifact-notarization")
    add("d25m-g-t2-0x13-post-at-height-admit", ["SL-ARTF-005"], "tier2_name_history", {"at_height": 101, "current_time": 1795220120, "expected_owner_policy": pol1, "page": copy.deepcopy(pg_13), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0}, "ADMIT", None, "D25-FIX-16: Tier-2 0x13 confirmed strictly after at_height=101 admits cleanly.", module="artifact-notarization")
    # (c) Custody break with require_custody_chain=False at at_height AND at tip -> ADMIT (kills L15185 & L15311!)
    pr_bk2, hdr2_bk = bd11._build_synthetic_spv_proof("d25mg-t2-bk2", pol1, [k1["sk"]], "id/d25mg-t2", "{}", block_height=102, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr1), prev_raw_override=bytes.fromhex(pr_fu["tx_hex"]), prev_vout=0, new_owner_pol=pol2, sighash_byte=0x02, block_time=1795220010)
    pr_ok3, hdr3_bk = bd11._build_synthetic_spv_proof("d25mg-t2-ok3", pol2, [k2["sk"]], "id/d25mg-t2", "{}", block_height=103, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr2_bk), prev_raw_override=bytes.fromhex(pr_bk2["tx_hex"]), prev_vout=0, block_time=1795220020)
    pg_bk = {**bd13._mk_t2_page("id/d25mg-t2", [pr_fu, pr_bk2, pr_ok3], registration=reg_t2, headers=[{"header_hex": hdr0.hex(), "height": 100}, {"header_hex": hdr1.hex(), "height": 101}, {"header_hex": hdr2_bk.hex(), "height": 102}, {"header_hex": hdr3_bk.hex(), "height": 103}], has_more=False), "genesis": GENESIS_REGTEST}
    add("d25m-g-t2-at-height-custody-broken-no-require-admit", ["SL-ARTF-005"], "tier2_name_history", {"at_height": 103, "current_time": 1795220120, "expected_owner_policy": pol2, "page": copy.deepcopy(pg_bk), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "require_custody_chain": False, "trusted_checkpoint": cp0}, "ADMIT", None, "D25-FIX-16: Tier-2 at_height=103 with prior custody break and require_custody_chain=False admits (kills L15185).", module="artifact-notarization")
    add("d25m-g-t2-tip-custody-broken-no-require-admit", ["SL-ARTF-005"], "tier2_name_history", {"current_time": 1795220120, "expected_owner_policy": pol2, "page": copy.deepcopy(pg_bk), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "require_custody_chain": False, "trusted_checkpoint": cp0}, "ADMIT", None, "D25-FIX-16: Tier-2 tip with prior custody break and require_custody_chain=False admits (kills L15311).", module="artifact-notarization")
    # (d) Tier-2 owner-authored bad JCS / casefold 'Link' -> TICKET_PROOF_INVALID (kills L15067 & L15069!)
    pr_u2_nj, hdr2_nj = bd11._build_synthetic_spv_proof("d25mg-t2-nj", pol1, [k1["sk"]], "id/d25mg-t2", "{not-json", block_height=102, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr1), prev_raw_override=bytes.fromhex(pr_fu["tx_hex"]), prev_vout=0, block_time=1795220010)
    pg_nj = {**bd13._mk_t2_page("id/d25mg-t2", [pr_fu, pr_u2_nj], registration=reg_t2, headers=[{"header_hex": hdr0.hex(), "height": 100}, {"header_hex": hdr1.hex(), "height": 101}, {"header_hex": hdr2_nj.hex(), "height": 102}], has_more=False), "genesis": GENESIS_REGTEST}
    add("d25m-g-t2-owner-non-jcs-refuse", ["SL-ARTF-005"], "tier2_name_history", {"current_time": 1795220120, "expected_owner_policy": pol1, "page": pg_nj, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0}, "REFUSE", "TICKET_PROOF_INVALID", "D25-FIX-16: Tier-2 owner-authored non-JCS value refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    pr_u2_cf, hdr2_cf = bd11._build_synthetic_spv_proof("d25mg-t2-cf", pol1, [k1["sk"]], "id/d25mg-t2", '{"Link":{}}', block_height=102, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr1), prev_raw_override=bytes.fromhex(pr_fu["tx_hex"]), prev_vout=0, block_time=1795220010)
    pg_cf = {**bd13._mk_t2_page("id/d25mg-t2", [pr_fu, pr_u2_cf], registration=reg_t2, headers=[{"header_hex": hdr0.hex(), "height": 100}, {"header_hex": hdr1.hex(), "height": 101}, {"header_hex": hdr2_cf.hex(), "height": 102}], has_more=False), "genesis": GENESIS_REGTEST}
    add("d25m-g-t2-owner-casefold-link-refuse", ["SL-ARTF-005"], "tier2_name_history", {"current_time": 1795220120, "expected_owner_policy": pol1, "page": pg_cf, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0}, "REFUSE", "TICKET_PROOF_INVALID", "D25-FIX-16: Tier-2 owner-authored casefold 'Link' value refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (e) Tier-2 at_height_snapshot on a cursor that has not passed at_height -> REFUSE (draft.28 BUG-005)
    pr_u2_ok, hdr2_ok = bd11._build_synthetic_spv_proof("d25mg-t2-u2ok", pol1, [k1["sk"]], "id/d25mg-t2", "{}", block_height=102, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr1), prev_raw_override=bytes.fromhex(pr_fu["tx_hex"]), prev_vout=0, block_time=1795220010)
    pr_u3_ok, hdr3_ok = bd11._build_synthetic_spv_proof("d25mg-t2-u3ok", pol1, [k1["sk"]], "id/d25mg-t2", "{}", block_height=103, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr2_ok), prev_raw_override=bytes.fromhex(pr_u2_ok["tx_hex"]), prev_vout=0, block_time=1795220020)
    u2_txid = sl.parse_raw_tx(bytes.fromhex(pr_u2_ok["tx_hex"]))["txid"]
    cur_snap_eq = {
        "at_height_snapshot": {"at_height": 102, "custody_broken": False, "height": 102, "owner_policy": pol1, "tip_value_validated": True, "writer_verified": True},
        "custody_broken": False, "entries_seen": 2, "h_seg": 101, "height": 102,
        "last_block_hash": sl.dsha256(hdr2_ok)[::-1].hex(), "last_tx_index": 1,
        "name": "id/d25mg-t2", "owner_policy": pol1, "registration": reg_t2, "registration_height": 101,
        "tip_value_validated": True, "txid": u2_txid, "vout": 0, "writer_verified": True,
    }
    pg_p2_eq = {
        **bd13._mk_t2_page("id/d25mg-t2", [pr_u3_ok], registration=reg_t2, headers=[{"header_hex": hdr0.hex(), "height": 100}, {"header_hex": hdr1.hex(), "height": 101}, {"header_hex": hdr2_ok.hex(), "height": 102}, {"header_hex": hdr3_ok.hex(), "height": 103}], has_more=False, cursor_txid=u2_txid, cursor_vout=0, cursor_height=102),
        "genesis": GENESIS_REGTEST,
    }
    add("d25m-g-t2-cursor-snap-eq-prevh-refuse", ["SL-ARTF-005"], "tier2_name_history", {"at_height": 102, "current_time": 1795220120, "expected_cursor": cur_snap_eq, "expected_owner_policy": pol1, "page": pg_p2_eq, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0}, "REFUSE", "TICKET_PROOF_INVALID", "D25-FIX-16, revised in draft.28: a page-2 expected_cursor at height == at_height has not passed at_height, so its at_height_snapshot refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (f) _binding_history_over_cap exact boundary len == max_history_steps -> ADMIT! (kills L5957 > -> >=!)
    of_cap = rm._base_origin_fixture()
    n_upds_cap = len(of_cap["chain"]["names"]["id/child-leo"]["updates"])
    add("d25m-g-origin-exact-cap-eq-admit", ["SL-ORIG-006"], "origin_status", {"chain": of_cap["chain"], "max_history_steps": n_upds_cap, "origin_bundle": of_cap["origin_bundle"], "trusted_origin_issuer_pins": of_cap["trusted_origin_issuer_pins"]}, "ADMIT_WARD", None, "D25-FIX-16 (FORK #3): origin_status with confirmed updates == exact max_history_steps admits cleanly (kills > boundary).")


def _add_sec_h_logs_tea_fed_grants_stmt(add: Callable[..., None]) -> None:
    """Section H: Logs/TEA/fraud log_root_height, superfluous proofs, pre-TEA FORK #1, federation, backing grants, statements, 0x08 (+140 kills, +48 touched)."""
    # --- H1: Root epoch log_root_height cross-checks + TEA semantic invariants + superfluous proof boundaries ---
    log4 = bd22._mk_4cp_log("d25mh-l4", "notary", None)
    tea_s2 = bd24._mk_tea_from_log4(log4, 1)  # seq=2, non-terminal, log_root_height=log4["cp_hs"][0]
    tea_s1_bad_lrh_4 = {**bd24._mk_tea_from_log4(log4, 0), "log_root_height": log4["cp_hs"][0] + 1}
    # Root log seq=4 under TEA(seq=1, wrong log_root_height): UTXO walk reaches cp1 and sees u_lrh != TEA.log_root_height -> L11876/L11877!
    add("d25m-h-lc-root-seq4-tea-wrong-lrh-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3], "head_inclusion_proof": log4["inc_1_in_4"], "trusted_epoch_anchor": tea_s1_bad_lrh_4}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (B07): Root epoch seq=4 whose UTXO cp1 height != TEA(seq=1).log_root_height refuses CHAIN_FRAME_INVALID (L11877).")
    # Root log seq=1 under TEA(seq=1) with wrong log_root_height -> hits verify_log_checkpoint L11815/L11816!
    tea_s1_bad_lrh = {**bd24._mk_tea_from_log4(log4, 0), "log_root_height": log4["cp_hs"][0] + 1, "checkpoint_txid": _flip_hex64(log4["cp_txs"][0])}
    # Better: use cp1 with a non-matching seq=2 TEA? Wait: seq=1 has p["seq"] <= TEA.seq unless _allow_historical_below_head;
    # instead verify exact seq=1 TEA where is_exact_epoch_anchor is True? No, L11815 runs on p["seq"]==1! So pass TEA(seq=1, terminal=False) with wrong log_root_height and same txid/state_id -> L11815 runs BEFORE elif not is_exact_epoch_anchor!!
    tea_s1_exact_bad_lrh = {**bd24._mk_tea_from_log4(log4, 0), "log_root_height": log4["cp_hs"][0] + 1}
    add("d25m-h-lc-root-seq1-tea-wrong-lrh-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][0], "checkpoint_txid": log4["cp_txs"][0], "is_head": False, "trusted_epoch_anchor": tea_s1_exact_bad_lrh}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (B07): Root epoch seq=1 whose confirmed height != TEA.log_root_height refuses CHAIN_FRAME_INVALID (L11816).")
    # Superfluous proofs on cold seq=3 under power-of-2 TEA(seq=2): bad inclusion (L12247!) & bad consistency (L12250!)
    leaves_3 = [sl.ckpt_leaf(i + 1, sl.checkpoint_state_id(log4["cps"][i]["payload"])) for i in range(2)]
    inc_2_in_3 = sl.rfc9162_inclusion_proof(leaves_3, 1)
    cons_2_to_3 = sl.rfc9162_consistency_proof(leaves_3, 1, 2)
    inc_2_in_3_bad = {**inc_2_in_3, "hashes": [_flip_hex64(inc_2_in_3["hashes"][0])]}
    cons_2_to_3_bad = {**cons_2_to_3, "hashes": [_flip_hex64(cons_2_to_3["hashes"][0])]}
    add("d25m-h-lc-cold-tea-seq3-bad-superfluous-inc-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][2], "checkpoint_txid": log4["cp_txs"][2], "head_consistency_proof": cons_2_to_3, "head_inclusion_proof": inc_2_in_3_bad, "is_head": False, "trusted_epoch_anchor": tea_s2}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (C-08): Tampered superfluous head_inclusion_proof on cold seq=3 under TEA(seq=2) refuses CHAIN_FRAME_INVALID (L12247).")
    add("d25m-h-lc-cold-tea-seq3-bad-superfluous-cons-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][2], "checkpoint_txid": log4["cp_txs"][2], "head_consistency_proof": cons_2_to_3_bad, "head_inclusion_proof": inc_2_in_3, "is_head": False, "trusted_epoch_anchor": tea_s2}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (C-08): Tampered superfluous head_consistency_proof on cold seq=3 under TEA(seq=2) refuses CHAIN_FRAME_INVALID (L12250).")
    # Warm ex_head at seq=2 advancing to seq=3 (consecutive, so main path doesn't need inclusion proof) WITH superfluous valid inc_2_in_3 -> ADMIT (kills L12228!)
    add("d25m-h-lc-warm-seq2-to-3-superfluous-proofs-admit", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][2], "checkpoint_txid": log4["cp_txs"][2], "head_consistency_proof": cons_2_to_3, "head_inclusion_proof": inc_2_in_3, "is_head": False, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": copy.deepcopy(log4["lh_cp2"]), "kind": "log-head"}], "journal_id": _h32("d25mh-w23")}}, "ADMIT", None, "D25-FIX-16 (C-08): Warm ex_head(seq=2) advancing to seq=3 with valid superfluous inclusion+consistency proofs admits (kills L12228).")
    # Semantic _validate_trusted_epoch_anchor checks passing schema (with valid proofs so ONLY TEA validation causes refusal!):
    add("d25m-h-tea-seq1-nonempty-croot-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3], "head_inclusion_proof": log4["inc_1_in_4"], "trusted_epoch_anchor": {**bd24._mk_tea_from_log4(log4, 0), "checkpoints_root": _h32("d25mh-badcr")}}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16: TEA with seq=1 and non-empty checkpoints_root refuses CHAIN_FRAME_INVALID (L10215).")
    add("d25m-h-tea-root-ne-lid-no-pred-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3], "head_consistency_proof": log4["cons_2_to_4"], "head_inclusion_proof": log4["inc_2_in_4"], "trusted_epoch_anchor": {**tea_s2, "root_log_id": _flip_hex64(tea_s2["root_log_id"])}}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16: Root TEA with root_log_id != log_id refuses CHAIN_FRAME_INVALID (L10251).")
    add("d25m-h-tea-issuer-name-mismatch-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3], "head_consistency_proof": log4["cons_2_to_4"], "head_inclusion_proof": log4["inc_2_in_4"], "trusted_epoch_anchor": {**tea_s2, "issuer_name": "id/wrong-tea-iss"}}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16: TEA with mismatched issuer_name refuses CHAIN_FRAME_INVALID (L10291/10292).")
    add("d25m-h-tea-issuer-reg-mismatch-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3], "head_consistency_proof": log4["cons_2_to_4"], "head_inclusion_proof": log4["inc_2_in_4"], "trusted_epoch_anchor": {**tea_s2, "issuer_registration": {"txid": _flip_hex64(tea_s2["issuer_registration"]["txid"]), "vout": 0}}}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16: TEA with mismatched issuer_registration refuses CHAIN_FRAME_INVALID (L10291/10292).")

    # --- H2: Warm predecessor handover log_root_height + pre-TEA FORK #1 + verify_log_fraud _auth_cp log_root_height ---
    pt = bd25._build_3epoch_pre_tea_fixture("d25mh-pt")
    # (a) Warm ex_pred(L1, log_root_height=749111) joined against TEA(L1, log_root_height=749000) -> hits _join_warm_tea() L10719/10720!
    lh_l1_tea_badlrh = {
        "block_hash": pt["chain"]["txs"][pt["l1_cp2_tx"]]["block_hash"],
        "checkpoint_id": sl.content_addr(pt["l1_cp2"]), "checkpoint_object_id": sl.object_id(pt["l1_cp2"]["payload"]),
        "checkpoint_state_id": sl.checkpoint_state_id(pt["l1_cp2"]["payload"]), "checkpoint_txid": pt["l1_cp2_tx"],
        "checkpoints_peaks": [sl.ckpt_leaf(1, sl.checkpoint_state_id(pt["l1_cp1"]["payload"])).hex()],
        "checkpoints_root": pt["l1_cp2"]["payload"]["checkpoints_root"], "confirmed_height": pt["chain"]["txs"][pt["l1_cp2_tx"]]["confirmed_height"],
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
        "handover_next_outpoint": {"txid": pt["l1_cp2_tx"], "vout": 1}, "handover_next_policy": pt["seal_pol"],
        "issuer_name": pt["iss_name"], "issuer_registration": pt["iss_reg"],
        "log_id": pt["l1_id"], "log_root_height": 749111, "max_seq": 2,
        "predecessor_log_id": pt["l0_id"], "role": "cred", "root_log_id": pt["l0_id"], "terminal": True,
    }
    tea_l0_ok = {
        "checkpoint_state_id": sl.checkpoint_state_id(pt["l0_cp1"]["payload"]),
        "checkpoint_txid": pt["l0_cp1_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": pt["l0_cp1"]["payload"]["genesis_seal_outpoint"],
        "handover_next_policy": pt["seal_pol"], "handover_next_vout": 1,
        "issuer_name": pt["iss_name"], "issuer_registration": pt["iss_reg"],
        "log_id": pt["l0_id"], "log_root_height": 749000, "root_log_id": pt["l0_id"], "seq": 1, "terminal": True,
    }
    add("d25m-h-pred-warm-l1-vs-tea-lrh-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(pt["chain"]), "checkpoint": pt["l2_cp1"], "checkpoint_txid": pt["l2_cp1_tx"], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_l1_tea_badlrh, "kind": "log-head"}], "journal_id": _h32("d25mh-pwt1")}, "trusted_epoch_anchor": tea_l0_ok}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (C-02): Warm predecessor L1 with log_root_height=749111 walking to TEA(L0, 749000) refuses CHAIN_FRAME_INVALID.")
    # (b) Warm L0 root ex_pred (1-hop, max_seq=1, confirmed_height=749000) with bogus log_root_height=749111 -> hits L10692!
    lh_l0_badlrh = {
        "block_hash": pt["chain"]["txs"][pt["l0_cp1_tx"]]["block_hash"],
        "checkpoint_id": sl.content_addr(pt["l0_cp1"]), "checkpoint_object_id": sl.object_id(pt["l0_cp1"]["payload"]),
        "checkpoint_state_id": sl.checkpoint_state_id(pt["l0_cp1"]["payload"]), "checkpoint_txid": pt["l0_cp1_tx"],
        "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": 749000,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
        "handover_next_outpoint": {"txid": pt["l0_cp1_tx"], "vout": 1}, "handover_next_policy": pt["seal_pol"],
        "issuer_name": pt["iss_name"], "issuer_registration": pt["iss_reg"],
        "log_id": pt["l0_id"], "log_root_height": 749111, "max_seq": 1,
        "role": "cred", "root_log_id": pt["l0_id"], "terminal": True,
    }
    add("d25m-h-pred-warm-l0-bad-root-lrh-1hop-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(pt["chain"]), "checkpoint": pt["l1_cp1"], "checkpoint_txid": pt["l1_cp1_tx"], "is_head": False, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_l0_badlrh, "kind": "log-head"}], "journal_id": _h32("d25mh-pwt2")}}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (C-02): 1-hop warm L0 root ex_pred with log_root_height != confirmed_height refuses CHAIN_FRAME_INVALID (L10692).")
    # (c) 2-hop warm L1(ok) -> L0(bad log_root_height=749111) -> hits L10797!
    lh_l1_ok_lrh = {**lh_l1_tea_badlrh, "log_root_height": 749000}
    add("d25m-h-pred-warm-l0-bad-root-lrh-2hop-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(pt["chain"]), "checkpoint": pt["l2_cp1"], "checkpoint_txid": pt["l2_cp1_tx"], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_l0_badlrh, "kind": "log-head"}, {"body": lh_l1_ok_lrh, "kind": "log-head"}], "journal_id": _h32("d25mh-pwt3")}}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (C-02): 2-hop warm ancestor L0 with log_root_height != confirmed_height refuses CHAIN_FRAME_INVALID (L10797).")
    # (d) Pre-TEA credential log_ctx missing predecessor_terminal_denials_root on L1 seq=2 -> hits L11662/L13713!
    ctx_no_pdr = copy.deepcopy(pt["log_ctx"])
    ctx_no_pdr.pop("predecessor_terminal_denials_root", None)
    add("d25m-h-pretea-missing-pred-dr-refuse", ["SL-CONT-011", "SL-CONT-012"], "credential", {"chain": copy.deepcopy(pt["chain"]), "credential": pt["cred"], "log_ctx": ctx_no_pdr, "trusted_epoch_anchor": copy.deepcopy(pt["tea_l2"])}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (FORK #1): Pre-TEA non-root seq=2 credential omitting predecessor_terminal_denials_root refuses CHAIN_FRAME_INVALID.")
    # (e) verify_log_fraud _auth_cp log_root_height checks (L12714, L12749, L12754, L12761!)
    eco_f = bd11._build_log_ecosystem("d25mh-frd", role="notary", with_4_checkpoints=True)
    ch_f_ok = copy.deepcopy(eco_f["chain"])
    ch_f_ok["txs"][eco_f["cp2_tx"]]["outputs"]["1"]["script_pubkey_hex"] = _spk_hex({"kind": "key", "pk": _kp("d25mh-badv1")["comp"]})
    fp_m4 = {"cp_next": eco_f["cp2_env"], "cp_next_txid": eco_f["cp2_tx"], "cp_prev": eco_f["cp1_env"], "cp_prev_txid": eco_f["cp1_tx"], "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_f["gen_op"], "log_id": eco_f["log_id"], "network": "main", "role": "notary", "type": "seallink-log-fraud/1"}
    h_cp1_ef = ch_f_ok["txs"][eco_f["cp1_tx"]]["confirmed_height"]
    tea_ef_badlrh = {
        "checkpoint_state_id": sl.checkpoint_state_id(eco_f["cp1_env"]["payload"]), "checkpoint_txid": eco_f["cp1_tx"],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": eco_f["gen_op"], "issuer_name": eco_f["iss_role_pin"]["name"],
        "issuer_registration": eco_f["iss_role_pin"]["registration"], "log_id": eco_f["log_id"],
        "log_root_height": h_cp1_ef + 1, "next_log_policy": eco_f["seal_pol"], "next_log_vout": 1,
        "root_log_id": eco_f["log_id"], "seq": 1, "terminal": False,
    }
    add("d25m-h-fraud-tea-wrong-lrh-cp1-refuse", ["SL-CONT-013"], "log_fraud", {"chain": copy.deepcopy(ch_f_ok), "fraud": fp_m4, "journal": {"journal_id": _h32("d25mh-fr1")}, "trusted_epoch_anchor": tea_ef_badlrh}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (F-14): verify_log_fraud _auth_cp refuses cp_prev(seq=1) whose confirmed height != TEA.log_root_height (L12749).")
    # Mode 4 on cp2->cp3 (seq=2->3) with TEA(seq=2, wrong log_root_height) -> hits L12754!
    ch_f_ok23 = copy.deepcopy(eco_f["chain"])
    ch_f_ok23["txs"][eco_f["cp3_tx"]]["outputs"]["1"]["script_pubkey_hex"] = _spk_hex({"kind": "key", "pk": _kp("d25mh-badv1-3")["comp"]})
    fp_m4_23 = {**fp_m4, "cp_prev": eco_f["cp2_env"], "cp_prev_txid": eco_f["cp2_tx"], "cp_next": eco_f["cp3_env"], "cp_next_txid": eco_f["cp3_tx"]}
    tea_ef_s2_badlrh = {
        **tea_ef_badlrh,
        "checkpoint_state_id": sl.checkpoint_state_id(eco_f["cp2_env"]["payload"]),
        "checkpoint_txid": eco_f["cp2_tx"],
        "checkpoints_root": eco_f["cp2_env"]["payload"]["checkpoints_root"],
        "seq": 2,
    }
    # Wait: if cp_prev IS exact anchor at seq=2, UTXO walk is skipped; so pass TEA at seq=3? No, pass TEA at seq=1 with wrong lrh on cp2->cp3 so UTXO walk hits cp1 and checks uf_lrh != cp_f_root_h -> L12754!!
    add("d25m-h-fraud-tea-wrong-lrh-cp2-utxo-refuse", ["SL-CONT-013"], "log_fraud", {"chain": copy.deepcopy(ch_f_ok23), "fraud": fp_m4_23, "journal": {"journal_id": _h32("d25mh-fr2")}, "trusted_epoch_anchor": tea_ef_badlrh}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (F-14): verify_log_fraud _auth_cp refuses cp_prev(seq=2) whose UTXO cp1 height != TEA.log_root_height (L12754).")
    # Persisted ex_head(seq=1, non-orphaned, matching state_id, wrong log_root_height=h_cp1_ef+1) -> hits L12761!
    lh_ef_badlrh = {
        "block_hash": ch_f_ok["txs"][eco_f["cp1_tx"]]["block_hash"], "checkpoint_id": sl.content_addr(eco_f["cp1_env"]),
        "checkpoint_object_id": sl.object_id(eco_f["cp1_env"]["payload"]), "checkpoint_state_id": sl.checkpoint_state_id(eco_f["cp1_env"]["payload"]),
        "checkpoint_txid": eco_f["cp1_tx"], "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "confirmed_height": h_cp1_ef, "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
        "issuer_name": eco_f["iss_role_pin"]["name"], "issuer_registration": eco_f["iss_role_pin"]["registration"],
        "log_id": eco_f["log_id"], "log_root_height": h_cp1_ef + 1, "max_seq": 1,
        "next_log_outpoint": {"txid": eco_f["cp1_tx"], "vout": 1}, "next_log_policy": eco_f["seal_pol"],
        "role": "notary", "root_log_id": eco_f["log_id"], "terminal": False,
    }
    add("d25m-h-fraud-exhead-wrong-lrh-refuse", ["SL-CONT-013"], "log_fraud", {"chain": copy.deepcopy(ch_f_ok), "fraud": fp_m4, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_ef_badlrh, "kind": "log-head"}], "journal_id": _h32("d25mh-fr3")}}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (F-14): verify_log_fraud _auth_cp refuses persisted log-head with inconsistent log_root_height (L12761).")
    # Persisted ex_head(seq=1, valid log_root_height) on cp2->cp3 valid fraud -> ADMIT (hits L12714!)
    lh_ef_ok = {**lh_ef_badlrh, "log_root_height": h_cp1_ef}
    add("d25m-h-fraud-warm-exhead-cp23-admit", ["SL-CONT-013"], "log_fraud", {"chain": copy.deepcopy(ch_f_ok23), "fraud": fp_m4_23, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_ef_ok, "kind": "log-head"}], "journal_id": _h32("d25mh-fr4")}}, "ADMIT", None, "D25-FIX-16: verify_log_fraud Mode 4 on cp2->cp3 with warm persisted ex_head(seq=1) admits cleanly (kills L12714).")

    # --- H3: verify_federation_disclosure (+32 kills, +3 touched) ---
    def _mk_fed_h(tag: str) -> dict[str, Any]:
        fx_f = rm._base_invocation_fixture()
        pb_own = _kp(f"d25mhf-pbo-{tag}")
        pb_pol = {"kind": "key", "pk": pb_own["comp"]}
        pb_reg = {"txid": _h32(f"d25mhf-pbr-{tag}"), "vout": 0}
        fx_f["chain"]["names"]["id/peer-b"] = sv.make_name_history("id/peer-b", pb_reg, pb_pol, {"link": {"grant": _kp(f"d25mhf-pbg-{tag}")["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        gp_f = copy.deepcopy(fx_f["bundle"]["grants"][0]["payload"])
        gp_f["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "10", "resource": "mail/read", "unit": "count", "window": "term"}]
        gp_f["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": pb_pol, "registration": pb_reg}
        g_f = sl.sign_envelope(gp_f, [fx_f["_keys"]["alice_gr"]["sk"]])
        itx_f = fx_f["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        fx_f["chain"]["txs"][itx_f]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_f)).hex()
        pol_f: dict[str, Any] = {
            "executor_cfg": {"key": fx_f["_keys"]["host_rcpt"]["xonly"], "name": gp_f["executor"]["name"]},
            "local_executor": {"key": fx_f["_keys"]["host_rcpt"]["xonly"], "name": gp_f["executor"]["name"]},
            "local_executor_name": gp_f["executor"]["name"],
            "max_screening_cap": 10,
            "trust_root_pin": {"name": "id/alice", "owner_policy": fx_f["_alice_owner_pol"], "registration": fx_f["_alice_reg"]},
            "trusted_peers": ["id/peer-b"],
        }
        return {"_fx": fx_f, "_gp": gp_f, "_itx": itx_f, "chain": fx_f["chain"], "grant": g_f, "journal": {"journal_id": _h32(f"d25mhf-j-{tag}")}, "peer_ctx": {"issuance_txid": itx_f, "peer_id": "id/peer-b", "phase": "screening"}, "policy": pol_f}

    def _cfed(d: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in d.items() if not k.startswith("_")}

    # Exact cap == max_screening_cap (10 <= 10 -> ADMIT, kills L21326!)
    fh_ok = _mk_fed_h("cap10")
    add("d25m-h-fed-exact-cap10-admit", ["SL-SERV-004"], "federation", _cfed(fh_ok), "ADMIT", None, "D25-FIX-16: verify_federation_disclosure admits exact quota max == max_screening_cap (kills L21326 <=).", module="federated-screening")
    # executor_cfg wrong name & wrong key separately (with local_executor omitted so executor_cfg fires -> L21011/21012/21014!)
    fh_ecn = _mk_fed_h("ecn")
    fh_ecn["policy"].pop("local_executor", None); fh_ecn["policy"].pop("local_executor_name", None)
    fh_ecn["policy"]["executor_cfg"]["name"] = "id/wrong-ecfg"
    add("d25m-h-fed-ecfg-wrong-name-refuse", ["SL-SERV-004"], "federation", _cfed(fh_ecn), "REFUSE", "GRANT_EXECUTOR_MISMATCH", "D25-FIX-16: federation executor_cfg.name mismatch refuses GRANT_EXECUTOR_MISMATCH (L21011/21014).", module="federated-screening")
    fh_eck = _mk_fed_h("eck")
    fh_eck["policy"].pop("local_executor", None); fh_eck["policy"].pop("local_executor_name", None)
    fh_eck["policy"]["executor_cfg"]["key"] = _kp("d25mhf-wkey")["xonly"]
    add("d25m-h-fed-ecfg-wrong-key-refuse", ["SL-SERV-004"], "federation", _cfed(fh_eck), "REFUSE", "GRANT_EXECUTOR_MISMATCH", "D25-FIX-16: federation executor_cfg.key mismatch refuses GRANT_EXECUTOR_MISMATCH (L21012/21014).", module="federated-screening")
    # Grant with delegate -> FEDERATION_POLICY_DENIED (L21301/21302!)
    fh_del = _mk_fed_h("del")
    fx_d2 = rm._delegation_fx()
    gp_fdel = copy.deepcopy(fh_del["_gp"])
    d_tpl = copy.deepcopy(fx_d2["bundle"]["grants"][0]["payload"]["delegate"]["groups"][0]["template"])
    d_tpl["capabilities"] = gp_fdel["capabilities"]
    d_tpl["executor"] = gp_fdel["executor"]
    gp_fdel["delegate"] = {**copy.deepcopy(fx_d2["bundle"]["grants"][0]["payload"]["delegate"]), "groups": [{"ranges": copy.deepcopy(fx_d2["bundle"]["grants"][0]["payload"]["delegate"]["groups"][0]["ranges"]), "template": d_tpl}], "pools": gp_fdel["capabilities"][0]["quotas"]}
    g_fdel = sl.sign_envelope(gp_fdel, [fh_del["_fx"]["_keys"]["alice_gr"]["sk"]])
    fh_del["grant"] = g_fdel
    fh_del["chain"]["txs"][fh_del["_itx"]]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_fdel)).hex()
    add("d25m-h-fed-delegate-grant-refuse", ["SL-SERV-004"], "federation", _cfed(fh_del), "REFUSE", "FEDERATION_POLICY_DENIED", "D25-FIX-16: federation screening grant carrying delegate block refuses FEDERATION_POLICY_DENIED (L21301/21302).", module="federated-screening")
    # Grant with terms_text -> GRANT_TEXT_FORBIDDEN (L21306!)
    fh_txt = _mk_fed_h("txt")
    gp_ftxt = copy.deepcopy(fh_txt["_gp"])
    gp_ftxt["terms_text"] = "freeform note"
    g_ftxt = sl.sign_envelope(gp_ftxt, [fh_txt["_fx"]["_keys"]["alice_gr"]["sk"]])
    fh_txt["grant"] = g_ftxt
    fh_txt["chain"]["txs"][fh_txt["_itx"]]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_ftxt)).hex()
    add("d25m-h-fed-text-forbidden-refuse", ["SL-SERV-004"], "federation", _cfed(fh_txt), "REFUSE", "GRANT_TEXT_FORBIDDEN", "D25-FIX-16: federation grant carrying terms_text field refuses GRANT_TEXT_FORBIDDEN (L21306).", module="federated-screening")
    # peer_id != recipient.name in pii_disclosure -> FEDERATION_POLICY_DENIED (L21340/21364!)
    fh_p2mm = _mk_fed_h("p2mm")
    fh_p2mm["peer_ctx"]["phase"] = "pii_disclosure"
    fh_p2mm["peer_ctx"]["peer_id"] = "id/peer-other"
    fh_p2mm["policy"]["trusted_peers"] = ["id/peer-b", "id/peer-other"]
    add("d25m-h-fed-p2-peer-id-mismatch-refuse", ["SL-SERV-004"], "federation", _cfed(fh_p2mm), "REFUSE", "FEDERATION_POLICY_DENIED", "D25-FIX-16: federation Phase-2 peer_id != recipient.name refuses FEDERATION_POLICY_DENIED (L21340/21364).", module="federated-screening")
    # Phase-2 pii_disclosure with wrong approval_command command (L21370!) AND malformed approval_command (L21365!)
    fh_p2ac = _mk_fed_h("p2ac")
    df_p2 = {"email": _h32("d25mhf-ev")}
    fh_p2ac["policy"]["disclosure_fields"] = df_p2
    fh_p2ac["peer_ctx"]["phase"] = "pii_disclosure"
    fh_p2ac["peer_ctx"]["route_hops"] = [{"actor": "id/peer-b", "role": "direct_recipient"}]
    fh_p2ac["peer_ctx"]["fields_sha256"] = sl.pii_disclosure_digest("id/alice", "id/peer-b", fh_p2ac["_gp"]["executor"]["name"], df_p2)
    fh_p2ac["manifests"] = {sl.content_addr(fh_p2ac["_fx"]["_alice_man"]): fh_p2ac["_fx"]["_alice_man"]}
    now_f2 = fh_p2ac["chain"]["now"]
    fh_p2ac["peer_ctx"]["approval_command"] = sl.sign_envelope({"arguments": {"scope": "all"}, "command": "keyholder-halt", "exp": now_f2 + 300, "genesis": GENESIS_MAIN, "iat": now_f2 - 10, "level": 2, "network": "main", "nonce": _h32("d25mhf-acn"), "owner": "id/alice", "target_executor": fh_p2ac["_gp"]["executor"]["name"], "type": "seallink-owner-command/1"}, [fh_p2ac["_fx"]["_keys"]["alice_gr"]["sk"]])
    add("d25m-h-fed-p2-approval-wrong-cmd-refuse", ["SL-SERV-004"], "federation", _cfed(fh_p2ac), "REFUSE", "FEDERATION_POLICY_DENIED", "D25-FIX-16: federation Phase-2 approval_command with wrong command refuses FEDERATION_POLICY_DENIED (L21370).", module="federated-screening")
    fh_p2bad = copy.deepcopy(fh_p2ac)
    fh_p2bad["peer_ctx"]["approval_command"] = {"payload": {"extra": 1, "type": "seallink-owner-command/1"}, "signatures": {}}
    add("d25m-h-fed-p2-approval-malformed-refuse", ["SL-SERV-004"], "federation", _cfed(fh_p2bad), "REFUSE", "WIRE_MEMBER", "D25-FIX-16: federation Phase-2 malformed approval_command refuses WIRE_MEMBER (L21365).", module="federated-screening")
    # Rotated issuer grant key -> NAME_ROLE_CHANGED (L21215!)
    fh_rot = _mk_fed_h("rot")
    k_new_gr_f = _kp("d25mhf-newgr")
    u_al_f = fh_rot["chain"]["names"]["id/alice"]["updates"]
    u_al_f.append(_name_upd("id/alice", fh_rot["_fx"]["_alice_owner_pol"], {"link": {"grant": k_new_gr_f["xonly"]}}, txid=_h32("d25mhf-rot-tx"), height=749999, prev_txid=u_al_f[-1]["txid"], prev_pol=fh_rot["_fx"]["_alice_owner_pol"]))
    add("d25m-h-fed-role-rotated-refuse", ["SL-SERV-004"], "federation", _cfed(fh_rot), "REFUSE", "NAME_ROLE_CHANGED", "D25-FIX-16: federation grant signed by retired grant key after rotation refuses NAME_ROLE_CHANGED (L21215).", module="federated-screening")

    # --- H4: _verify_backing_grant_chain + verify_statement + _verify_0x08_spend ---
    # Invocation executor.key mismatch (inv.executor matches executor_cfg, ONLY grant.executor.key is wrong!) -> hits _verify_backing_grant_chain L18666/L18768/L18769!
    fx_ek = rm._base_invocation_fixture()
    gp_ek = copy.deepcopy(fx_ek["bundle"]["grants"][0]["payload"])
    gp_ek["executor"]["key"] = _kp("d25mh-wrong-exk")["xonly"]
    rm._reanchor_grant(fx_ek, gp_ek)
    inv_ek = sl.sign_envelope({**fx_ek["invocation"]["payload"], "nonce": _h32("d25mh-ek-n")}, [fx_ek["_keys"]["agent_req"]["sk"]])
    add("d25m-h-inv-exec-key-mismatch-refuse", ["SL-GRNT-002"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_ek["bundle"], "chain": fx_ek["chain"], "executor_cfg": fx_ek["executor_cfg"], "invocation": inv_ek, "journal": {"journal_id": _h32("d25mh-ek-j")}}, "REFUSE", "GRANT_EXECUTOR_MISMATCH", "D25-FIX-16: invocation grant with matching executor.name but wrong executor.key refuses GRANT_EXECUTOR_MISMATCH (L18666/L18769).")
    # verify_statement: is_foreign_service=True + device_proof -> DEVICE_UNAUTHORIZED (L16338/16339), spent device seal -> SEAL_SPENT (L16406), statement-head same-seq different id -> MANIFEST_ROLLBACK (L16583)!
    fx_st = rm._base_invocation_fixture()
    now_st = fx_st["chain"]["now"]
    al_pin_st = {"name": "id/alice", "owner_policy": fx_st["_alice_owner_pol"], "registration": fx_st["_alice_reg"]}
    k_ds = _kp("d25mh-st-dev"); k_ss = _kp("d25mh-st-seal")
    stx_st = _h32("d25mh-st-stx"); spol_st = {"kind": "key", "pk": k_ss["comp"]}
    dh_st, dp_st = rm.make_salted_device_set("id/alice", [{"alg": "bip340", "ceiling": 2, "key": k_ds["xonly"], "label": "d1", "owner": "id/alice", "presence": "declared", "seal": {"script_policy": spol_st, "txid": stx_st, "vout": 0}}])
    man_st = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"devices": {"seq": 1, "sha256": sl.content_addr(dh_st)}}, "type": "seallink-manifest/1"}
    ch_st = copy.deepcopy(fx_st["chain"])
    ch_st["txs"][stx_st] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(spol_st), "value_sat": 10000}}}
    ch_st["names"]["id/alice"] = sv.make_name_history("id/alice", fx_st["_alice_reg"], fx_st["_alice_owner_pol"], {"link": {"grant": fx_st["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(man_st), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    st_cfg_h = sl.sign_envelope({"body_sha256": _h32("d25mh-stb"), "genesis": GENESIS_MAIN, "issuer": al_pin_st, "network": "main", "not_after": now_st + 3600, "not_before": now_st - 10, "seq": 1, "statement_kind": "config-section", "subject": {"host_id": "id/host-a", "section": "policy"}, "type": "seallink-statement/1"}, [k_ds["sk"]])
    mans_st = {sl.content_addr(man_st): man_st}
    add("d25m-h-st-foreign-service-device-refuse", ["SL-IDEN-012"], "statement", {"chain": copy.deepcopy(ch_st), "device_proof": dp_st[0], "is_foreign_service": True, "manifests": mans_st, "statement": st_cfg_h, "trust_root_pin": al_pin_st}, "REFUSE", "DEVICE_UNAUTHORIZED", "D25-FIX-16: verify_statement refuses device_proof on foreign service (L16338/16339).")
    ch_st_sp = copy.deepcopy(ch_st)
    sp_st_tx = _h32("d25mh-st-sptx")
    ch_st_sp["txs"][stx_st]["outputs"]["0"]["spent_by_txid"] = sp_st_tx
    ch_st_sp["txs"][sp_st_tx] = {"confirmed_height": 749950, "inputs": [rm.make_policy_input(stx_st, 0, spol_st)], "outputs": {}}
    add("d25m-h-st-device-spent-seal-refuse", ["SL-IDEN-012"], "statement", {"chain": ch_st_sp, "device_proof": dp_st[0], "local_host_id": "id/host-a", "manifests": mans_st, "statement": st_cfg_h, "trust_root_pin": al_pin_st}, "REFUSE", "SEAL_SPENT", "D25-FIX-16: verify_statement refuses device_proof whose seal is spent (L16406).")
    scope_k_st = sv._statement_subject_scope_key(st_cfg_h["payload"])
    add("d25m-h-st-sameseq-diffid-rollback-refuse", ["SL-IDEN-012"], "statement", {"chain": copy.deepcopy(ch_st), "device_proof": dp_st[0], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {"issuer_name": "id/alice", "issuer_registration": fx_st["_alice_reg"], "scope_key": scope_k_st, "seq": 1, "signer_class": "device", "devices_set_head_seq": 1, "statement_id": _flip_hex64(sl.object_id(st_cfg_h["payload"])), "statement_kind": "config-section"}, "kind": "statement-head"}], "journal_id": _h32("d25mh-st-j")}, "local_host_id": "id/host-a", "manifests": mans_st, "statement": st_cfg_h, "trust_root_pin": al_pin_st}, "REFUSE", "MANIFEST_ROLLBACK", "D25-FIX-16: verify_statement refuses same-seq different statement_id with MANIFEST_ROLLBACK (L16583).")


def _add_sec_i_extra_closure(add: Callable[..., None]) -> None:
    """Section I: Chain obs/rebracket, auth_upgrade Namecoin FIDO2, verdict, issuance anchor, Mode-4 raw cp_next, origin custody, fed/inv SUBJECT_ENDED & adult guardian_approvals (+75 kills)."""
    # (1) check_chain_observation & check_rebracket boundaries (L2790, L2811, L2837, L2860!)
    fx_c = rm._base_invocation_fixture()
    ch_b = copy.deepcopy(fx_c["chain"])
    now_c = ch_b["now"]
    ch_fut_ok = copy.deepcopy(ch_b)
    ch_fut_ok["tip_header_time"] = now_c + 600
    ch_fut_ok["tip_first_sight"] = now_c + 600
    add("d25m-i-chainobs-exact-future-600-admit", ["SL-LDGR-008"], "chain_obs", {"chain": ch_fut_ok, "risk_class": 1}, "ADMIT", None, "D25-FIX-16: check_chain_observation admits exact hdr_time-now == first_sight-now == 600 (kills L2811 > boundary).")
    ch_rb_ok = copy.deepcopy(ch_b)
    ch_rb_ok["tip_first_sight"] = now_c + 600
    ch_rb_ok["tip_header_time"] = now_c + 600
    ch_rb_ok["rebracket_tip"] = {"clock_watermark": ch_b["clock_watermark"], "first_sight": now_c + 600, "hash": ch_b["tip_hash"], "header_time": now_c + 600, "height": ch_b["tip_height"], "now": now_c}
    add("d25m-i-rebracket-exact-future-600-admit", ["SL-LDGR-008"], "chain_obs", {"chain": ch_rb_ok, "rebracket": True, "risk_class": 1}, "ADMIT", None, "D25-FIX-16: check_rebracket admits exact first_sight-now == 600 (kills L2860 > boundary).")
    ch_rb_void = copy.deepcopy(ch_b)
    ch_rb_void["observation_bracket"] = {"consistent": False, "end": {"hash": _flip_hex64(ch_b["tip_hash"]), "height": ch_b["tip_height"]}, "start": {"hash": ch_b["tip_hash"], "height": ch_b["tip_height"]}}
    add("d25m-i-rebracket-bracket-void-refuse", ["SL-LDGR-008"], "chain_obs", {"chain": ch_rb_void, "rebracket": True, "risk_class": 1}, "REFUSE", "CHAIN_OBSERVATION_VOID", "D25-FIX-16: check_rebracket refuses inconsistent observation_bracket with CHAIN_OBSERVATION_VOID (L2837).", allow_malformed_chain=True)

    # (2) verify_auth_upgrade FIDO2 with Namecoin service_id ("id/svc") -> AUTH_CHALLENGE_INVALID (kills L5238/L5241 TOUCHED!)
    f2_seed = sl.sha256(b"d25mi-au-f2-nc")
    f2_pk = sl.ed25519_pubkey(f2_seed)
    k_sf2 = _kp("d25mi-au-sf2")
    stx_f2 = _h32("d25mi-au-stx2")
    spol_f2 = {"kind": "key", "pk": k_sf2["comp"]}
    ah_f2, ap_f2 = rm.make_salted_auth_set("id/alice", [{"alg": "fido2-eddsa", "key": f2_pk, "label": "af2n", "owner": "id/alice", "presence": "up", "rp_id": "example.org", "seal": {"script_policy": spol_f2, "txid": stx_f2, "vout": 0}}])
    man_f2 = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(ah_f2)}}, "type": "seallink-manifest/1"}
    ch_f2 = copy.deepcopy(fx_c["chain"])
    ch_f2["txs"][stx_f2] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(spol_f2), "value_sat": 10000}}}
    ch_f2["names"]["id/alice"] = sv.make_name_history("id/alice", fx_c["_alice_reg"], fx_c["_alice_owner_pol"], {"link": {"grant": fx_c["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(man_f2), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    n_auf2 = _h32("d25mi-auf2-n")
    au_f2_nc = sl.sign_envelope({"account_id": "acct-1", "auth_alg": "fido2-eddsa", "auth_pubkey": f2_pk, "expires_at": now_c + 60, "firstupdate_txid": fx_c["_alice_reg"]["txid"], "genesis": GENESIS_MAIN, "issued_at": now_c - 5, "name": "id/alice", "network": "main", "nonce": n_auf2, "rp_id": "example.org", "service_id": "id/svc-fido", "type": "seallink-auth-upgrade/1"}, [f2_seed], alg="fido2-eddsa", rp_id="example.org", origin="https://example.org", fido2_flags=0x01)
    add(
        "d25m-i-au-fido2-namecoin-service-id-admit",
        ["SL-IDEN-005", "SL-WIRE-012"], "auth_upgrade",
        {
            "auth_proof": ap_f2[0], "chain": ch_f2, "expected_account_id": "acct-1",
            "expected_provisional_auth_alg": "fido2-eddsa", "expected_provisional_auth_pubkey": f2_pk,
            "expected_provisional_rp_id": "example.org", "expected_rp_id": "example.org", "expected_service_id": "id/svc-fido",
            "journal": {"auth_nonces": {n_auf2: {"expires_at": now_c + 60, "issued_at": now_c - 5, "purpose": "auth-upgrade", "service_id": "id/svc-fido", "used": False}}, "journal_id": _h32("d25mi-auf2-j")},
            "manifests": {sl.content_addr(man_f2): man_f2}, "upgrade": au_f2_nc,
        },
        "ADMIT", None,
        "D25-FIX-16 (H04): auth_upgrade FIDO2 with Namecoin service_id ('id/svc-fido') and pinned expected_rp_id admits cleanly (kills L5238).",
        module="webauthn-fido2",
    )

    # (3) verify_verdict guards (L15476, L15480, L15493, L15545!)
    cfx_v = rm._contract_fx()
    k_mod_v = _kp("d25mi-v-mod")
    c_v = copy.deepcopy(cfx_v["bundle"]["contract"])
    c_v["moderation"] = {"moderator_key": k_mod_v["xonly"], "moderator_kind": "agent", "rules_sha256": _h32("d25mi-v-r")}
    v_p = {"contract_id": sl.object_id(c_v), "genesis": GENESIS_MAIN, "grant_id": _h32("d25mi-v-g"), "network": "main", "ordinal": 1, "request_salted_sha256": _h32("d25mi-v-rq"), "response_salted_sha256": _h32("d25mi-v-rs"), "rules_sha256": _h32("d25mi-v-r"), "tip_height": 749900, "type": "seallink-verdict/1", "violated_rule": "rule-1"}
    v_ok = sl.sign_envelope(v_p, [k_mod_v["sk"]])
    add("d25m-i-verdict-malformed-verdict-refuse", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(cfx_v["chain"]), "contract": c_v, "verdict": {"payload": {**v_p, "extra_bad": 1}, "signatures": v_ok["signatures"]}}, "REFUSE", "WIRE_MEMBER", "D25-FIX-16: verify_verdict refuses malformed verdict wire (L15476).")
    add("d25m-i-verdict-malformed-contract-refuse", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(cfx_v["chain"]), "contract": {**c_v, "extra_bad": 1}, "verdict": v_ok}, "REFUSE", "WIRE_MEMBER", "D25-FIX-16: verify_verdict refuses malformed contract wire (L15480).")
    add("d25m-i-verdict-fenced-journal-refuse", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(cfx_v["chain"]), "contract": c_v, "journal": _fenced_journal("verd"), "verdict": v_ok}, "REFUSE", "JOURNAL_FENCED", "D25-FIX-16: verify_verdict refuses fenced journal (L15493).")
    v_badsig = sl.sign_envelope(v_p, [_kp("d25mi-v-wrong")["sk"]])
    add("d25m-i-verdict-bad-sig-refuse", ["SL-CONT-006"], "verdict", {"chain": copy.deepcopy(cfx_v["chain"]), "contract": c_v, "verdict": v_badsig}, "REFUSE", "WIRE_SIGNATURE", "D25-FIX-16: verify_verdict refuses unauthorized verdict signature (L15545).")

    # (4) _verify_issuance_anchor_live (L19580 Witness W, L19594 pre-reg, L19605 spends own seal!)
    fx_ia1 = rm._base_invocation_fixture()
    itx_ia1 = fx_ia1["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_ia1["chain"]["txs"][itx_ia1]["inputs"] = [{"prev_txid": _h32("d25mi-ia-p1"), "prev_vout": 0, "prevout_script_pubkey_hex": "51024e73", "script_sig_hex": "00", "witness": []}]
    add("d25m-i-iss-anchor-bad-witness-w-refuse", ["SL-GRNT-004"], "invocation", {"_preserve_bad_witness_txids": (itx_ia1,), "actual_message_meta": {"folder": "Invoices"}, "bundle": fx_ia1["bundle"], "chain": fx_ia1["chain"], "executor_cfg": fx_ia1["executor_cfg"], "invocation": fx_ia1["invocation"], "journal": {"journal_id": _h32("d25mi-ia1-j")}}, "REFUSE", "CHAIN_TX_CONSTRUCTION", "D25-FIX-16: issuance 0x01 anchor failing Witness Profile W refuses CHAIN_TX_CONSTRUCTION (L19580).", allow_malformed_chain=True)
    fx_ia2 = rm._base_invocation_fixture()
    itx_ia2 = fx_ia2["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    g_seal_ia2 = fx_ia2["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
    fx_ia2["chain"]["txs"][itx_ia2]["inputs"] = [rm.make_policy_input(g_seal_ia2["txid"], g_seal_ia2["vout"], g_seal_ia2["script_policy"])]
    add("d25m-i-iss-anchor-spends-own-seal-refuse", ["SL-GRNT-004"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_ia2["bundle"], "chain": fx_ia2["chain"], "executor_cfg": fx_ia2["executor_cfg"], "invocation": fx_ia2["invocation"], "journal": {"journal_id": _h32("d25mi-ia2-j")}}, "REFUSE", "CHAIN_TX_CONSTRUCTION", "D25-FIX-16: issuance 0x01 anchor spending the grant's own revocation seal refuses CHAIN_TX_CONSTRUCTION (L19605).", allow_malformed_chain=True)

    # (5) _cp_vout1_lawful: Mode-4 raw cp_next_raw_hex field mismatches (L13367..L13373!)
    eco_r = bd11._build_log_ecosystem("d25mi-m4raw", role="notary", with_4_checkpoints=True)
    base_np = copy.deepcopy(eco_r["cp2_env"]["payload"])
    for lbl_r, mut_r in [
        ("wrong-net", lambda p: {**p, "network": "regtest"}),
        ("wrong-gen", lambda p: {**p, "genesis": _h32("d25mi-badgen")}),
        ("wrong-role", lambda p: {**p, "role": "cred"}),
        ("wrong-lid", lambda p: {**p, "log_id": _flip_hex64(p["log_id"])}),
        ("wrong-genop", lambda p: {**p, "genesis_seal_outpoint": {"txid": _h32("d25mi-bgenop"), "vout": 0}}),
        ("wrong-prevop", lambda p: {**p, "prev_log_outpoint": {"txid": _h32("d25mi-bprevop"), "vout": 1}}),
        ("seq-le-prev", lambda p: {**p, "seq": 1}),
    ]:
        bad_np = mut_r(copy.deepcopy(base_np))
        bad_env = sl.sign_envelope(bad_np, [eco_r["iss_role"]["sk"]])
        bad_raw = sl.jcs_encode(bad_env)
        bad_caddr = sl.sha256(bad_raw).hex()
        ch_r = copy.deepcopy(eco_r["chain"])
        ch_r["txs"][eco_r["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, bad_caddr).hex()
        fp_r = {
            "cp_next_raw_hex": bad_raw.hex(), "cp_next_txid": eco_r["cp2_tx"],
            "cp_prev": eco_r["cp1_env"], "cp_prev_txid": eco_r["cp1_tx"],
            "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": eco_r["gen_op"], "log_id": eco_r["log_id"],
            "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
        }
        add(f"d25m-i-fraud-mode4-raw-{lbl_r}-admit", ["SL-CONT-013"], "log_fraud", {"chain": ch_r, "fraud": fp_r, "journal": {"journal_id": _h32(f"d25mi-fr-{lbl_r}")}}, "ADMIT", None, f"D25-FIX-16: Mode 4 raw cp_next violating {lbl_r} convicts log (kills L13367..L13373).")

    # (6) _verify_active_binding_custody_and_owner (L6119, L6121, L6126, L6154..L6161!)
    of_c = rm._base_origin_fixture()
    ch_o_miss = copy.deepcopy(of_c["chain"])
    ch_o_miss["names"].pop("id/child-leo", None)
    add("d25m-i-origin-missing-name-refuse", ["SL-ORIG-005"], "origin_status", {"chain": ch_o_miss, "origin_bundle": of_c["origin_bundle"], "trusted_origin_issuer_pins": of_c["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_BINDING_INVALID", "D25-FIX-16: origin_status with missing binding name refuses ORIGIN_BINDING_INVALID (L6119).")
    ch_o_tr = copy.deepcopy(of_c["chain"])
    ch_o_tr["names"]["id/child-leo"]["history_truncated"] = True
    ch_o_tr["names"]["id/child-leo"]["first_error_height"] = 749000
    add("d25m-i-origin-trunc-history-refuse", ["SL-ORIG-005"], "origin_status", {"chain": ch_o_tr, "origin_bundle": of_c["origin_bundle"], "trusted_origin_issuer_pins": of_c["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "D25-FIX-16: origin_status with truncated binding history refuses ORIGIN_STATUS_INCOMPLETE (L6121).")
    ch_o_reg = copy.deepcopy(of_c["chain"])
    ch_o_reg["names"]["id/child-leo"]["registration"] = {"txid": _h32("d25mi-oreg-bad"), "vout": 0}
    add("d25m-i-origin-reg-mismatch-refuse", ["SL-ORIG-005"], "origin_status", {"chain": ch_o_reg, "origin_bundle": of_c["origin_bundle"], "trusted_origin_issuer_pins": of_c["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_BINDING_INVALID", "D25-FIX-16: origin_status with mismatched name registration refuses ORIGIN_BINDING_INVALID (L6126).", allow_malformed_chain=True)
    ch_o_nosf = copy.deepcopy(of_c["chain"])
    u0_leo = copy.deepcopy(ch_o_nosf["names"]["id/child-leo"]["updates"][0])
    leo_pol_c = of_c["origin_bundle"]["name_binding"]["owner_policy"]
    u0_leo["output_script_hex"] = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(leo_pol_c)), name=b"id/child-leo", rand=b"\x11" * 20, value=sl.jcs_encode({"link": {"origin": of_c["_origin_id"]}})).hex()
    u0_leo["firstupdate_self_funded"] = False
    ch_o_nosf["names"]["id/child-leo"]["updates"] = [u0_leo]
    add("d25m-i-origin-fu-not-self-funded-refuse", ["SL-ORIG-005"], "origin_status", {"chain": ch_o_nosf, "origin_bundle": of_c["origin_bundle"], "trusted_origin_issuer_pins": of_c["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_BINDING_INVALID", "D25-FIX-16: origin_status with single non-self-funded NAME_FIRSTUPDATE refuses ORIGIN_BINDING_INVALID (L6163).")
    ch_o_unk = copy.deepcopy(of_c["chain"])
    u_last_o = ch_o_unk["names"]["id/child-leo"]["updates"][-1]
    ch_o_unk["names"]["id/child-leo"]["updates"].append({"confirmed_height": 749600, "op": "NAME_UPDATE", "output_script_hex": u_last_o["output_script_hex"], "owner_policy": leo_pol_c, "prev_input": {"sighash_bytes": [1], "txid": u_last_o["txid"], "vout": 0, "witness_policy": {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex(leo_pol_c)}}, "txid": _h32("d25mi-ounk-tx"), "vout": 0})
    add("d25m-i-origin-update-unknown-spk-refuse", ["SL-ORIG-005"], "origin_status", {"chain": ch_o_unk, "origin_bundle": of_c["origin_bundle"], "trusted_origin_issuer_pins": of_c["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "D25-FIX-16: origin_status with unknown_unspent_spk witness on binding update refuses ORIGIN_STATUS_INCOMPLETE (L6135/L6161).")

    # (7) verify_federation_disclosure + _verify_backing_grant_chain: SUBJECT_ENDED unauth->WIRE_SIGNATURE vs auth->SUBJECT_ENDED (L18304/18305, L21142/21143/21144!)
    of_end = rm._base_origin_fixture()
    k_end_gr = _kp("d25mi-end-gr"); k_end_fake = _kp("d25mi-end-fake")
    ch_end = copy.deepcopy(of_end["chain"])
    leo_pin_e = {"name": "id/child-leo", "owner_policy": of_end["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_end["origin_bundle"]["name_binding"]["registration"]}
    ch_end["names"]["id/child-leo"]["updates"].append(_name_upd("id/child-leo", leo_pin_e["owner_policy"], {"link": {"grant": k_end_gr["xonly"], "origin": of_end["_origin_id"]}}, txid=_h32("d25mi-leo-g"), height=749500, prev_txid=ch_end["names"]["id/child-leo"]["updates"][-1]["txid"], prev_pol=leo_pin_e["owner_policy"]))
    ss_e = of_end["origin_bundle"]["origin"]["payload"]["status_seal"]
    end_env = sl.sign_envelope({"basis_sha256": _h32("d25mi-end-b"), "genesis": GENESIS_MAIN, "issued_at": ch_end["now"] - 100, "issuer": of_end["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main", "origin_id": of_end["_origin_id"], "reason": "dematerialization", "status_prev_outpoint": {"txid": ss_e["txid"], "vout": ss_e["vout"]}, "type": "seallink-end/1"}, [of_end["_keys"]["reg_cred"]["sk"]])
    end_tx = _h32("d25mi-end-tx")
    ch_end["txs"][ss_e["txid"]]["outputs"][str(ss_e["vout"])]["spent_by_txid"] = end_tx
    ch_end["txs"][end_tx] = {"confirmed_height": 749900, "inputs": [rm.make_policy_input(ss_e["txid"], ss_e["vout"], ss_e["script_policy"])], "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex(), "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex(), "value_sat": 0}}}
    ob_ended = {**copy.deepcopy(of_end["origin_bundle"]), "end_record": end_env}
    fx_end = rm._base_invocation_fixture()
    ch_end["txs"].update(copy.deepcopy(fx_end["chain"]["txs"]))
    pb_o_e = _kp("d25mi-epb-o"); pb_p_e = {"kind": "key", "pk": pb_o_e["comp"]}; pb_r_e = {"txid": _h32("d25mi-epb-r"), "vout": 0}
    ch_end["names"]["id/peer-b"] = sv.make_name_history("id/peer-b", pb_r_e, pb_p_e, {"link": {"grant": _kp("d25mi-epb-g")["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    gp_e = copy.deepcopy(fx_end["bundle"]["grants"][0]["payload"])
    gp_e["issuer"] = {**leo_pin_e, "role_policy": {"m": 1, "pks": [k_end_gr["xonly"]]}}
    gp_e["not_before_height"] = ch_end["tip_height"]
    gp_e["not_after_height"] = ch_end["tip_height"] + 100
    gp_e["recent_block"] = ch_end["tip_hash"]
    gp_e["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mail/read", "unit": "count", "window": "term"}]
    gp_e["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": pb_p_e, "registration": pb_r_e}
    g_e_auth = sl.sign_envelope(gp_e, [k_end_gr["sk"]])
    g_e_unauth = sl.sign_envelope(gp_e, [k_end_fake["sk"]])
    itx_e = fx_end["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    ch_end_a = copy.deepcopy(ch_end); ch_end_a["txs"][itx_e]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_e_auth)).hex()
    ch_end_u = copy.deepcopy(ch_end); ch_end_u["txs"][itx_e]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_e_unauth)).hex()
    pol_e = {"local_executor_key": gp_e["executor"]["key"], "local_executor_name": gp_e["executor"]["name"], "max_screening_cap": 10, "trust_root_pin": leo_pin_e, "trusted_peers": ["id/peer-b"]}
    add("d25m-i-fed-ended-origin-unauth-wire-sig-refuse", ["SL-SERV-004", "SL-ORIG-005"], "federation", {"chain": ch_end_u, "grant": g_e_unauth, "journal": {"journal_id": _h32("d25mi-fe1")}, "peer_ctx": {"issuance_txid": itx_e, "origin_bundle": ob_ended, "peer_id": "id/peer-b", "phase": "screening"}, "policy": pol_e, "trusted_origin_issuer_pins": of_end["trusted_origin_issuer_pins"]}, "REFUSE", "WIRE_SIGNATURE", "D25-FIX-16: Federation grant on ended origin with unauthorized signature refuses WIRE_SIGNATURE (L21142/21143).", module="federated-screening")
    add("d25m-i-fed-ended-origin-auth-subject-ended-refuse", ["SL-SERV-004", "SL-ORIG-005"], "federation", {"chain": ch_end_a, "grant": g_e_auth, "journal": {"journal_id": _h32("d25mi-fe2")}, "peer_ctx": {"issuance_txid": itx_e, "origin_bundle": ob_ended, "peer_id": "id/peer-b", "phase": "screening"}, "policy": pol_e, "trusted_origin_issuer_pins": of_end["trusted_origin_issuer_pins"]}, "REFUSE", "SUBJECT_ENDED", "D25-FIX-16: Federation grant on ended origin with authentic signature refuses SUBJECT_ENDED (L21144).", module="federated-screening")
    # Invocation on ended origin with unauthorized sig -> WIRE_SIGNATURE (L18304/18305!)
    gp_ei = copy.deepcopy(gp_e)
    gp_ei["recipient"] = copy.deepcopy(fx_end["bundle"]["grants"][0]["payload"]["recipient"])
    g_ei_u = sl.sign_envelope(gp_ei, [k_end_fake["sk"]])
    gid_ei_u = sl.object_id(gp_ei)
    ch_end_iu = copy.deepcopy(ch_end); ch_end_iu["txs"][itx_e]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_ei_u)).hex()
    inv_ei_u = sl.sign_envelope({**fx_end["invocation"]["payload"], "nonce": _h32("d25mi-inv-eu"), "proof_path": [{"grant_id": gid_ei_u, "issuance_txid": itx_e}]}, [fx_end["_keys"]["agent_req"]["sk"]])
    add("d25m-i-inv-ended-origin-unauth-wire-sig-refuse", ["SL-ORIG-005"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": {**fx_end["bundle"], "grants": [g_ei_u], "origin_bundle": ob_ended}, "chain": ch_end_iu, "executor_cfg": fx_end["executor_cfg"], "invocation": inv_ei_u, "journal": {"journal_id": _h32("d25mi-ie1")}, "trusted_origin_issuer_pins": of_end["trusted_origin_issuer_pins"]}, "REFUSE", "WIRE_SIGNATURE", "D25-FIX-16: Invocation grant on ended origin with unauthorized signature refuses WIRE_SIGNATURE (L18304/18305).")


def _add_sec_j_final_precision_closure(add: Callable[..., None]) -> None:
    """Section J: Laser-targeted final push to >=84.5% overall & >=82% touched (0 exceptions)."""
    # --- J1: _validate_transport_endpoint remaining 4 TOUCHED sites (L358 or->and x2, L387 or->and, L390 or->and) ---
    def _card_j(tr: str, addr: str) -> dict[str, Any]:
        return {
            "contact": "", "display": "Alice", "kind": "person", "name": "id/alice", "network": "main",
            "relays": [], "replaces": 0, "role": "", "seq": 1,
            "transports": [{"address": addr, "transport": tr}], "type": "seallink-card/1",
        }

    for lbl_j, addr_j in [
        ("custom-backslash", "a\\b"),
        ("custom-hash", "a#b"),
        ("custom-space", "a b"),
        ("custom-file-slash", "file://example.org/etc/passwd"),
        ("custom-foo-userinfo", "foo://user@example.org"),
        ("custom-foo-nonrfc", "foo://example.org/a<b"),
    ]:
        add(f"d25m-j-tb-{lbl_j}-refuse", ["SL-WIRE-018"], "raw_wire", {"object": _card_j("custom", addr_j)}, "REFUSE", "WIRE_STRING", f"D25-FIX-16: _validate_transport_endpoint rejects ('custom', {addr_j!r}) directly (kills L358/L387/L390 or->and).")

    # --- J2: _scan_confirmed_0x0b_breaks DIRECTLY via log_fraud (_auth_cp skips resolve_name!) -> +12 kills (+8 TOUCHED!) ---
    eco_0b = bd11._build_log_ecosystem("d25mj-0bf", role="notary", with_4_checkpoints=True)
    iss_0b = eco_0b["iss_role_pin"]["name"]
    ch_0b_base = copy.deepcopy(eco_0b["chain"])
    ch_0b_base["txs"][eco_0b["cp2_tx"]]["outputs"]["1"]["script_pubkey_hex"] = _spk_hex({"kind": "key", "pk": _kp("d25mj-badv1")["comp"]})
    fp_0b = {
        "cp_next": eco_0b["cp2_env"], "cp_next_txid": eco_0b["cp2_tx"],
        "cp_prev": eco_0b["cp1_env"], "cp_prev_txid": eco_0b["cp1_tx"],
        "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco_0b["gen_op"], "log_id": eco_0b["log_id"],
        "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
    }
    # (a) Broken prev_input on updates[1] -> kills L4076 & L4079 (rr+wc)!
    ch_f0b_1 = copy.deepcopy(ch_0b_base)
    ch_f0b_1["names"][iss_0b]["updates"][1]["prev_input"]["txid"] = _h32("d25mj-0b-bp")
    add("d25m-j-0bscan-fraud-broken-prev-refuse", ["SL-CONT-011"], "log_fraud", {"chain": ch_f0b_1, "fraud": fp_0b, "journal": {"journal_id": _h32("d25mj-0b1")}}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D25-FIX-16: log_fraud _auth_cp -> _scan_confirmed_0x0b_breaks refuses broken prev_input (L4076/L4079).", allow_malformed_chain=True)
    # (b) Orphan block_hash on updates[1] -> kills L4082 (rr+wc)!
    ch_f0b_2 = copy.deepcopy(ch_0b_base)
    rm.normalize_chain_fixture(ch_f0b_2, upgrade_witness_w=True)
    ch_f0b_2["names"][iss_0b]["updates"][1]["block_hash"] = _h32("d25mj-0b-obh")
    add("d25m-j-0bscan-fraud-orphan-bh-refuse", ["SL-CONT-011"], "log_fraud", {"chain": ch_f0b_2, "fraud": fp_0b, "journal": {"journal_id": _h32("d25mj-0b2")}}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D25-FIX-16: log_fraud _auth_cp -> _scan_confirmed_0x0b_breaks refuses orphan block_hash (L4082).", normalize_chain=False, allow_malformed_chain=True)
    # (c) history_truncated=True on issuer -> kills L4130!
    ch_f0b_3 = copy.deepcopy(ch_0b_base)
    ch_f0b_3["names"][iss_0b]["history_truncated"] = True
    ch_f0b_3["names"][iss_0b]["first_error_height"] = 749500
    add("d25m-j-0bscan-fraud-truncated-refuse", ["SL-CONT-011"], "log_fraud", {"chain": ch_f0b_3, "fraud": fp_0b, "journal": {"journal_id": _h32("d25mj-0b3")}}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D25-FIX-16: log_fraud _auth_cp -> _scan_confirmed_0x0b_breaks refuses truncated issuer history (L4130).")
    # (d) updates[0].op != NAME_FIRSTUPDATE -> kills L4068!
    ch_f0b_4 = copy.deepcopy(ch_0b_base)
    ch_f0b_4["names"][iss_0b]["updates"][0]["op"] = "NAME_UPDATE"
    add("d25m-j-0bscan-fraud-bad-u0-op-refuse", ["SL-CONT-011"], "log_fraud", {"chain": ch_f0b_4, "fraud": fp_0b, "journal": {"journal_id": _h32("d25mj-0b4")}}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D25-FIX-16: log_fraud _auth_cp -> _scan_confirmed_0x0b_breaks refuses non-FIRSTUPDATE updates[0] (L4068).", allow_malformed_chain=True)

    # --- J3: _join_warm_tea L10718/L10823 + _valid_consistency_proof L12196/L12212/L12218 ---
    pt_j = bd25._build_3epoch_pre_tea_fixture("d25mj-pt")
    lh_l1_j = {
        "block_hash": pt_j["chain"]["txs"][pt_j["l1_cp2_tx"]]["block_hash"],
        "checkpoint_id": sl.content_addr(pt_j["l1_cp2"]), "checkpoint_object_id": sl.object_id(pt_j["l1_cp2"]["payload"]),
        "checkpoint_state_id": sl.checkpoint_state_id(pt_j["l1_cp2"]["payload"]), "checkpoint_txid": pt_j["l1_cp2_tx"],
        "checkpoints_peaks": [sl.ckpt_leaf(1, sl.checkpoint_state_id(pt_j["l1_cp1"]["payload"])).hex()],
        "checkpoints_root": pt_j["l1_cp2"]["payload"]["checkpoints_root"], "confirmed_height": 749260,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
        "handover_next_outpoint": {"txid": pt_j["l1_cp2_tx"], "vout": 1}, "handover_next_policy": pt_j["seal_pol"],
        "issuer_name": pt_j["iss_name"], "issuer_registration": pt_j["iss_reg"],
        "log_id": pt_j["l1_id"], "log_root_height": 749000, "max_seq": 2,
        "predecessor_log_id": pt_j["l0_id"], "role": "cred", "root_log_id": pt_j["l0_id"], "terminal": True,
    }
    lh_l0_j = {
        "block_hash": pt_j["chain"]["txs"][pt_j["l0_cp1_tx"]]["block_hash"],
        "checkpoint_id": sl.content_addr(pt_j["l0_cp1"]), "checkpoint_object_id": sl.object_id(pt_j["l0_cp1"]["payload"]),
        "checkpoint_state_id": sl.checkpoint_state_id(pt_j["l0_cp1"]["payload"]), "checkpoint_txid": pt_j["l0_cp1_tx"],
        "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": 749000,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
        "handover_next_outpoint": {"txid": pt_j["l0_cp1_tx"], "vout": 1}, "handover_next_policy": pt_j["seal_pol"],
        "issuer_name": pt_j["iss_name"], "issuer_registration": pt_j["iss_reg"],
        "log_id": pt_j["l0_id"], "log_root_height": 749000, "max_seq": 1,
        "role": "cred", "root_log_id": pt_j["l0_id"], "terminal": True,
    }
    tea_l0_j = {
        "checkpoint_state_id": sl.checkpoint_state_id(pt_j["l0_cp1"]["payload"]),
        "checkpoint_txid": pt_j["l0_cp1_tx"], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": pt_j["l0_cp1"]["payload"]["genesis_seal_outpoint"],
        "handover_next_policy": pt_j["seal_pol"], "handover_next_vout": 1,
        "issuer_name": pt_j["iss_name"], "issuer_registration": pt_j["iss_reg"],
        "log_id": pt_j["l0_id"], "log_root_height": 749000, "root_log_id": pt_j["l0_id"], "seq": 1, "terminal": True,
    }
    # (a) _join_warm_tea L10823: 2-hop warm L1 -> L0 (both in journal) joining TEA(L0) with mismatched TEA.log_root_height=749111 -> CHAIN_FRAME_INVALID!
    add("d25m-j-pred-2hop-warm-tea-lrh-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(pt_j["chain"]), "checkpoint": pt_j["l2_cp1"], "checkpoint_txid": pt_j["l2_cp1_tx"], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_l0_j, "kind": "log-head"}, {"body": lh_l1_j, "kind": "log-head"}], "journal_id": _h32("d25mj-wt3")}, "trusted_epoch_anchor": {**tea_l0_j, "log_root_height": 749111}}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (C-02): 2-hop warm L1->L0 joining TEA(L0) with mismatched log_root_height refuses CHAIN_FRAME_INVALID (L10823).")
    # (b) _valid_consistency_proof L12196 (bad cons_2_to_4 under TEA(seq=2) on cold seq=4), L12212 (ex_head(seq=1)+TEA(seq=2) at seq=2 with superfluous inc_1_in_2 -> ADMIT!), L12218 (ex_head(seq=2) at seq=2 with superfluous proof -> REFUSE!)
    log4_j = bd22._mk_4cp_log("d25mj-l4", "notary", None)
    tea_s2_j = bd24._mk_tea_from_log4(log4_j, 1)
    add("d25m-j-lc-cold-tea-seq4-bad-cons-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4_j["chain"]), "checkpoint": log4_j["cps"][3], "checkpoint_txid": log4_j["cp_txs"][3], "head_consistency_proof": log4_j["cons_2_to_4_bad"], "head_inclusion_proof": log4_j["inc_2_in_4"], "trusted_epoch_anchor": tea_s2_j}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16: Cold seq=4 under non-terminal TEA(seq=2) with tampered head_consistency_proof refuses CHAIN_FRAME_INVALID (L12196).")
    lh_cp1_j = {
        "block_hash": log4_j["chain"]["txs"][log4_j["cp_txs"][0]]["block_hash"],
        "checkpoint_id": sl.content_addr(log4_j["cps"][0]), "checkpoint_object_id": sl.object_id(log4_j["cps"][0]["payload"]),
        "checkpoint_state_id": sl.checkpoint_state_id(log4_j["cps"][0]["payload"]), "checkpoint_txid": log4_j["cp_txs"][0],
        "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": log4_j["cp_hs"][0],
        "cumulative_entries_count": log4_j["cps"][0]["payload"]["cumulative_entries_count"], "denials_root": log4_j["cps"][0]["payload"]["denials_root"],
        "issuer_name": log4_j["iss_name"], "issuer_registration": log4_j["iss_reg"], "log_id": log4_j["log_id"],
        "log_root_height": log4_j["cp_hs"][0], "max_seq": 1, "next_log_outpoint": {"txid": log4_j["cp_txs"][0], "vout": 1},
        "next_log_policy": log4_j["seal_pol"], "role": "notary", "root_log_id": log4_j["log_id"], "terminal": False,
    }
    inc_1_in_2 = sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, sl.checkpoint_state_id(log4_j["cps"][0]["payload"]))], 0)
    add("d25m-j-lc-exhead1-tea2-at-seq2-superfluous-inc12-admit", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4_j["chain"]), "checkpoint": log4_j["cps"][1], "checkpoint_txid": log4_j["cp_txs"][1], "head_inclusion_proof": inc_1_in_2, "is_head": False, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_cp1_j, "kind": "log-head"}], "journal_id": _h32("d25mj-sp1")}, "trusted_epoch_anchor": tea_s2_j}, "ADMIT", None, "D25-FIX-16 (C-08): Warm ex_head(seq=1) advancing to exact TEA(seq=2) with valid superfluous inc_1_in_2 admits cleanly (kills L12212 > boundary).")
    add("d25m-j-lc-exhead2-at-seq2-superfluous-proof-refuse", ["SL-CONT-011"], "log_checkpoint", {"chain": copy.deepcopy(log4_j["chain"]), "checkpoint": log4_j["cps"][1], "checkpoint_txid": log4_j["cp_txs"][1], "head_inclusion_proof": inc_1_in_2, "is_head": False, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": copy.deepcopy(log4_j["lh_cp2"]), "kind": "log-head"}], "journal_id": _h32("d25mj-sp2")}}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (C-08): Same-seq replay at ex_head(seq=2) carrying superfluous head_inclusion_proof refuses CHAIN_FRAME_INVALID (kills L12218 > boundary).")

    # --- J4: _verify_active_binding_custody_and_owner via 0x13 voluntary rebind B_2 (id/alice-v2) -> +14 kills! ---
    # (a) B_2 truncated history -> ORIGIN_STATUS_INCOMPLETE (L6121/6124!)
    fx13_tr = bd11._build_autonomous_origin_rebind_fixture("d25mj13-tr")
    fx13_tr["chain"]["names"]["id/alice-v2"]["history_truncated"] = True
    fx13_tr["chain"]["names"]["id/alice-v2"]["first_error_height"] = 749600
    add("d25m-j-0x13-b2-truncated-refuse", ["SL-ORIG-006"], "origin_status", {"chain": fx13_tr["chain"], "origin_bundle": fx13_tr["origin_bundle"], "trusted_origin_issuer_pins": fx13_tr["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "D25-FIX-16: 0x13 candidate B_2 with truncated history refuses ORIGIN_STATUS_INCOMPLETE (L6121/6124).")
    # (b) B_2 unknown_unspent_spk on update -> ORIGIN_STATUS_INCOMPLETE (L6135!)
    fx13_uk = bd11._build_autonomous_origin_rebind_fixture("d25mj13-uk")
    u_b2_uk = fx13_uk["chain"]["names"]["id/alice-v2"]["updates"][-1]
    fx13_uk["chain"]["names"]["id/alice-v2"]["updates"].append({"confirmed_height": u_b2_uk["confirmed_height"] + 5, "op": "NAME_UPDATE", "output_script_hex": u_b2_uk["output_script_hex"], "owner_policy": fx13_uk["_b2_pol"], "prev_input": {"sighash_bytes": [1], "txid": u_b2_uk["txid"], "vout": 0, "witness_policy": {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex(fx13_uk["_b2_pol"])}}, "txid": _h32("d25mj13-uk-tx"), "vout": 0})
    add("d25m-j-0x13-b2-unknown-spk-refuse", ["SL-ORIG-006"], "origin_status", {"chain": fx13_uk["chain"], "origin_bundle": fx13_uk["origin_bundle"], "trusted_origin_issuer_pins": fx13_uk["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "D25-FIX-16: 0x13 candidate B_2 with unknown_unspent_spk witness refuses ORIGIN_STATUS_INCOMPLETE (L6135).")
    # (c) B_2 bad JCS value -> aborted_b2_invalid (B_1 remains active -> ADMIT_AUTONOMOUS, kills L6144!)
    fx13_bj = bd11._build_autonomous_origin_rebind_fixture("d25mj13-bj")
    u_b2_bj = fx13_bj["chain"]["names"]["id/alice-v2"]["updates"][-1]
    fx13_bj["chain"]["names"]["id/alice-v2"]["updates"].append({"confirmed_height": u_b2_bj["confirmed_height"] + 5, "op": "NAME_UPDATE", "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(fx13_bj["_b2_pol"])), name=b"id/alice-v2", value=b"{bad-jcs").hex(), "owner_policy": fx13_bj["_b2_pol"], "prev_input": {"sighash_bytes": [1], "txid": u_b2_bj["txid"], "vout": 0, "witness_policy": fx13_bj["_b2_pol"]}, "txid": _h32("d25mj13-bj-tx"), "vout": 0})
    add("d25m-j-0x13-b2-bad-jcs-invalid-refuse", ["SL-ORIG-006"], "origin_status", {"chain": fx13_bj["chain"], "origin_bundle": fx13_bj["origin_bundle"], "trusted_origin_issuer_pins": fx13_bj["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_BINDING_INVALID", "D25-FIX-16: 0x13 matured B_2 with invalid JCS update refuses ORIGIN_BINDING_INVALID (kills L6144).")

    # --- J5: Tier-2 SPV L15087 (0x15 on owner-rotating update at at_height -> ADMIT!) + L14964 (at_height_snapshot missing key -> TICKET_PROOF_INVALID!) ---
    k1j, k2j = _kp("d25mj-t2-k1"), _kp("d25mj-t2-k2")
    pol1j, pol2j = {"kind": "key", "pk": k1j["comp"]}, {"kind": "key", "pk": k2j["comp"]}
    r11j = [1795219800 + 10 * i for i in range(11)]
    hdr0j = bd13._mine_regtest_hdr(0x10004, b"\x00" * 32, bytes.fromhex(GENESIS_REGTEST)[::-1], r11j[-1])
    cp0j = {"block_hash": sl.dsha256(hdr0j)[::-1].hex(), "epoch_start_time": 1795219800, "height": 100, "nbits_hex": "207fffff", "recent_11_times": r11j}
    pr_fuj, hdr1j = bd11._build_synthetic_spv_proof("d25mj-t2-fu", pol1j, [k1j["sk"]], "id/d25mj-t2", "{}", block_height=101, op_kind="NAME_FIRSTUPDATE", prev_block_hash_le=sl.dsha256(hdr0j), block_time=1795220000)
    reg_t2j = {"txid": sl.parse_raw_tx(bytes.fromhex(pr_fuj["tx_hex"]))["txid"], "vout": 0}
    op15j = bytes([0x6A, 38]) + b"SLNK\x15\x20" + bytes.fromhex(_h32("d25mj-op15"))
    pr_u2_rot15, hdr2_rot15 = bd11._build_synthetic_spv_proof("d25mj-t2-r15", pol1j, [k1j["sk"]], "id/d25mj-t2", "{}", block_height=102, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr1j), prev_raw_override=bytes.fromhex(pr_fuj["tx_hex"]), prev_vout=0, new_owner_pol=pol2j, opreturns=[op15j], block_time=1795220010)
    pr_u3_k2j, hdr3_rot15 = bd11._build_synthetic_spv_proof("d25mj-t2-k2j", pol2j, [k2j["sk"]], "id/d25mj-t2", "{}", block_height=103, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr2_rot15), prev_raw_override=bytes.fromhex(pr_u2_rot15["tx_hex"]), prev_vout=0, block_time=1795220020)
    pg_rot15 = {**bd13._mk_t2_page("id/d25mj-t2", [pr_fuj, pr_u2_rot15, pr_u3_k2j], registration=reg_t2j, headers=[{"header_hex": hdr0j.hex(), "height": 100}, {"header_hex": hdr1j.hex(), "height": 101}, {"header_hex": hdr2_rot15.hex(), "height": 102}, {"header_hex": hdr3_rot15.hex(), "height": 103}], has_more=False), "genesis": GENESIS_REGTEST}
    add("d25m-j-t2-0x15-on-owner-rotation-at-height-admit", ["SL-ARTF-005"], "tier2_name_history", {"at_height": 102, "current_time": 1795220120, "expected_owner_policy": pol2j, "page": pg_rot15, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0j}, "ADMIT", None, "D25-FIX-16: Tier-2 forward-only 0x15 on owner-rotating update at exact at_height admits cleanly (kills L15087 and->or).", module="artifact-notarization")

    # --- J6: append L1634 + admit_and_reserve L17501 + resolve_name + termination _verify_0x08_spend + adult guardian_approvals ---
    # (a) agent/session with extra seallink/count(unit='messages') quota -> kills append L1634 & admit_and_reserve L17501!
    fx_mc = rm._contract_fx()
    cfg_mc = fx_mc["bundle"]["contract"]["config_sha256"]
    fx_mc["executor_cfg"]["runtime_config_sha256"] = cfg_mc
    fx_mc["executor_cfg"]["actions"] = ["agent/session"]
    cap_mc = {
        "action": "agent/session",
        "quotas": [
            {"kind": "seallink/count", "max": "1", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"},
            {"kind": "seallink/count", "max": "10", "resource": "station:id/station-a:slot1", "unit": "messages", "window": "term"},
            {"kind": "seallink/duration", "max": "86400", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"},
        ],
        "target": "station:id/station-a:slot1",
    }
    cl_mc = {"machine_terms": {"capabilities": [cap_mc]}, "text": "Session terms extra count unit"}
    cl_mc_s = _h32("d25mj-mc-s")
    c_mc = copy.deepcopy(fx_mc["bundle"]["contract"])
    c_mc["clause_commitments"] = [sl.clause_commit(cl_mc_s, cl_mc)]
    c_mc["machine_clause_indices"] = [0]
    cid_mc = sl.object_id(c_mc)
    a1_mc = sl.sign_envelope({**fx_mc["bundle"]["contract_assents"][0]["payload"], "nonce": _h32("d25mj-mc-a1"), "target_id": cid_mc}, [fx_mc["_keys"]["alice_gr"]["sk"]])
    a2_mc = sl.sign_envelope({**fx_mc["bundle"]["contract_assents"][1]["payload"], "nonce": _h32("d25mj-mc-a2"), "target_id": cid_mc}, [fx_mc["_keys"]["agent_req"]["sk"]])
    fx_mc["bundle"]["contract"] = c_mc; fx_mc["bundle"]["contract_assents"] = [a1_mc, a2_mc]
    fx_mc["bundle"]["disclosed_clauses"] = {"0": {"clause": cl_mc, "salt_hex": cl_mc_s}}
    rm.attach_assent_anchors(fx_mc["chain"], fx_mc["bundle"], [a1_mc, a2_mc], anchor_height=749500, tag="d25mj-mc")
    gp_mc = copy.deepcopy(fx_mc["bundle"]["grants"][0]["payload"]); gp_mc["capabilities"] = [cap_mc]; gp_mc["contract_id"] = cid_mc
    rm._reanchor_grant(fx_mc, gp_mc); rm.normalize_chain_fixture(fx_mc["chain"], upgrade_witness_w=True)
    inv_mc1 = sl.sign_envelope({**fx_mc["invocation"]["payload"], "action": "agent/session", "arguments": {"config_sha256": cfg_mc, "op": "halt", "session_slot": "slot1"}, "nonce": _h32("d25mj-mc-n1"), "target": "station:id/station-a:slot1"}, [fx_mc["_keys"]["agent_req"]["sk"]])
    inv_mc2 = sl.sign_envelope({**fx_mc["invocation"]["payload"], "action": "agent/session", "arguments": {"config_sha256": cfg_mc, "op": "halt", "session_slot": "slot1"}, "nonce": _h32("d25mj-mc-n2"), "target": "station:id/station-a:slot1"}, [fx_mc["_keys"]["agent_req"]["sk"]])
    add(
        "d25m-j-fork4-halt-extra-count-unit-admit",
        ["SL-GRNT-006"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d25mj-mc-j")},
            "steps": [
                {"bundle": fx_mc["bundle"], "chain": copy.deepcopy(fx_mc["chain"]), "executor_cfg": fx_mc["executor_cfg"], "invocation": inv_mc1, "kind": "invocation", "label": "halt-1-admit", "want_verdict": "ADMIT"},
                {"bundle": fx_mc["bundle"], "chain": copy.deepcopy(fx_mc["chain"]), "executor_cfg": fx_mc["executor_cfg"], "invocation": inv_mc2, "kind": "invocation", "label": "halt-2-refuse", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D25-FIX-16 (FORK #4): agent/session halt with extra count(messages, max=10) quota still caps zero-debit halts at starts max=1 (kills L1635 & L17501).",
    )

    # (b) resolve_name: history_truncated (L3487), broken prev_input idx=1 (L3537/3540/3544), update after at_height (L3545/3557), 0x0b h_c == h_seg (L3698)
    fx_rn = rm._base_invocation_fixture()
    ch_rn_tr = copy.deepcopy(fx_rn["chain"])
    ch_rn_tr["names"]["id/alice"]["history_truncated"] = True
    ch_rn_tr["names"]["id/alice"]["first_error_height"] = 749000
    add("d25m-j-rn-truncated-refuse", ["SL-LDGR-007"], "name_resolve", {"chain": ch_rn_tr, "name": "id/alice"}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D25-FIX-16: resolve_name refuses truncated history (L3487).")
    ch_rn_bp = copy.deepcopy(fx_rn["chain"])
    ch_rn_bp["names"]["id/alice"]["updates"][1]["prev_input"]["txid"] = _h32("d25mj-rn-bp")
    add("d25m-j-rn-broken-prev-idx1-refuse", ["SL-LDGR-007"], "name_resolve", {"chain": ch_rn_bp, "name": "id/alice"}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D25-FIX-16: resolve_name refuses broken prev_input at idx==1 (L3537/3540/3544).", allow_malformed_chain=True)
    # (c) termination _verify_0x08_spend: wrong termination_branch -> CONTRACT_TERMS_MISMATCH (L15742!)
    cfx_t = rm._contract_fx()
    c_t = cfx_t["bundle"]["contract"]
    t_bad_br = sl.sign_envelope({"contract_id": sl.object_id(c_t), "genesis": GENESIS_MAIN, "issued_at": cfx_t["chain"]["now"] - 10, "network": "main", "reason": "mutual", "termination_branch": "arbiter", "type": "seallink-termination/1"}, [cfx_t["_keys"]["alice_gr"]["sk"]])
    add("d25m-j-term-wrong-branch-refuse", ["SL-CONT-005"], "termination", {"chain": copy.deepcopy(cfx_t["chain"]), "contract": c_t, "termination": t_bad_br}, "REFUSE", "CONTRACT_TERMS_MISMATCH", "D25-FIX-16: verify_termination with termination_branch disallowed by contract.seal refuses CONTRACT_TERMS_MISMATCH (L15742).")
    # (d) verify_statement: ward statement with mismatched guardian_context.ward_name -> GUARDIAN_QUORUM_UNMET (L16173/L16199!)
    of_ws = rm._base_origin_fixture()
    leo_pin_ws = {"name": "id/child-leo", "owner_policy": of_ws["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_ws["origin_bundle"]["name_binding"]["registration"]}
    st_w_p = {"genesis": GENESIS_MAIN, "guardian_context": {"event_class": "custody_change", "origin_id": of_ws["_origin_id"], "revision": 1, "ward_name": "id/wrong-ward"}, "issuer": leo_pin_ws, "network": "main", "not_after": of_ws["chain"]["now"] + 3600, "not_before": of_ws["chain"]["now"] - 10, "seq": 1, "statement_kind": "identity-link", "subject": {"peer": leo_pin_ws, "relation": "contact"}, "type": "seallink-statement/1"}
    def _mk_ga(p_ga: dict[str, Any], gname: str, k_ga: dict[str, Any]) -> list[dict[str, Any]]:
        return [{"guardian_name": gname, "revision": 1, "signatures": {"policy": {"m": 1, "pks": [k_ga["xonly"]]}, "sigs": [{"pk": k_ga["xonly"], "sig": sl.schnorr_sign(sl.guardian_approval_digest(p_ga, 1, gname), k_ga["sk"])}]}, "slot": 1}]

    st_w_bad = {"guardian_approvals": _mk_ga(st_w_p, "id/guardian-1", of_ws["_keys"]["g1_gr"]), "payload": st_w_p}
    add("d25m-j-st-ward-name-mismatch-refuse", ["SL-ORIG-005"], "statement", {"chain": copy.deepcopy(of_ws["chain"]), "origin_bundles_by_oid": {of_ws["_origin_id"]: of_ws["origin_bundle"]}, "statement": st_w_bad, "trust_root_pin": leo_pin_ws, "trusted_origin_issuer_pins": of_ws["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_UNVERIFIED", "D25-FIX-16: verify_statement with mismatched guardian_context.ward_name and origin_bundles_by_oid refuses ORIGIN_UNVERIFIED (L16189).")


    # (e) _verify_log_tracked_item L13701/13703: Pre-TEA credential with L0 in journal (cp_preverified_dr != None) AND mismatched ctx_pred_dr -> CHAIN_FRAME_INVALID!
    ctx_j_pdr = copy.deepcopy(pt_j["log_ctx"])
    ctx_j_pdr["predecessor_terminal_denials_root"] = _flip_hex64(sl.SMT_EMPTY_ROOT)
    add("d25m-j-pretea-journal-l0-bad-ctx-pdr-refuse", ["SL-CONT-011", "SL-CONT-012"], "credential", {"chain": copy.deepcopy(pt_j["chain"]), "credential": pt_j["cred"], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_l0_j, "kind": "log-head"}], "journal_id": _h32("d25mj-pdrj")}, "log_ctx": ctx_j_pdr, "trusted_epoch_anchor": copy.deepcopy(pt_j["tea_l2"])}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (FORK #1): Pre-TEA credential with journal-verified L0 denials_root rejects mismatched ctx predecessor_terminal_denials_root (L13701/13703).")
    # (f) _verify_backing_grant_chain L18363/L18367: depth-2 root missing 'delegate' AND depth-2 child missing 'parent' -> GRANT_NOT_DELEGABLE!
    fx_d2a = rm._delegation_fx()
    gp_r_nodel = copy.deepcopy(fx_d2a["bundle"]["grants"][0]["payload"])
    gp_r_nodel.pop("delegate", None)
    g_r_nodel = sl.sign_envelope(gp_r_nodel, [fx_d2a["_keys"]["alice_gr"]["sk"]])
    gid_r_nodel = sl.object_id(gp_r_nodel)
    itx_r_nodel = fx_d2a["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_d2a["chain"]["txs"][itx_r_nodel]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_r_nodel)).hex()
    gp_c_nodel = copy.deepcopy(fx_d2a["bundle"]["grants"][1]["payload"])
    gp_c_nodel["parent"]["grant_id"] = gid_r_nodel
    g_c_nodel = sl.sign_envelope(gp_c_nodel, [fx_d2a["_del_k"]["sk"]])
    gid_c_nodel = sl.object_id(gp_c_nodel)
    itx_c_nodel = fx_d2a["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    fx_d2a["chain"]["txs"][itx_c_nodel]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_c_nodel)).hex()
    fx_d2a["bundle"]["grants"] = [g_r_nodel, g_c_nodel]
    inv_d2a = sl.sign_envelope({**fx_d2a["invocation"]["payload"], "nonce": _h32("d25mj-d2a-n"), "proof_path": [{"grant_id": gid_r_nodel, "issuance_txid": itx_r_nodel}, {"grant_id": gid_c_nodel, "issuance_txid": itx_c_nodel}]}, [fx_d2a["_keys"]["agent_req"]["sk"]])
    add("d25m-j-depth2-root-no-delegate-refuse", ["SL-GRNT-003"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_d2a["bundle"], "chain": fx_d2a["chain"], "executor_cfg": fx_d2a["executor_cfg"], "invocation": inv_d2a, "journal": {"journal_id": _h32("d25mj-d2a-j")}}, "REFUSE", "GRANT_NOT_DELEGABLE", "D25-FIX-16: Depth-2 invocation whose root grant lacks delegate block refuses GRANT_NOT_DELEGABLE (L18363/18367).")
    fx_d2b = rm._delegation_fx()
    gp_c_nopar = copy.deepcopy(fx_d2b["bundle"]["grants"][0]["payload"])
    gp_c_nopar.pop("delegate", None)
    gp_c_nopar["not_after_height"] = gp_c_nopar["not_after_height"] - 1
    g_c_nopar = sl.sign_envelope(gp_c_nopar, [fx_d2b["_keys"]["alice_gr"]["sk"]])
    gid_c_nopar = sl.object_id(gp_c_nopar)
    itx_c_nopar = fx_d2b["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    fx_d2b["chain"]["txs"][itx_c_nopar]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_c_nopar)).hex()
    fx_d2b["bundle"]["grants"][1] = g_c_nopar
    inv_d2b = sl.sign_envelope({**fx_d2b["invocation"]["payload"], "nonce": _h32("d25mj-d2b-n"), "proof_path": [fx_d2b["invocation"]["payload"]["proof_path"][0], {"grant_id": gid_c_nopar, "issuance_txid": itx_c_nopar}]}, [fx_d2b["_keys"]["agent_req"]["sk"]])
    add("d25m-j-depth2-child-no-parent-refuse", ["SL-GRNT-003"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_d2b["bundle"], "chain": fx_d2b["chain"], "executor_cfg": fx_d2b["executor_cfg"], "invocation": inv_d2b, "journal": {"journal_id": _h32("d25mj-d2b-j")}}, "REFUSE", "GRANT_NOT_DELEGABLE", "D25-FIX-16: Depth-2 invocation whose child grant lacks parent block refuses GRANT_NOT_DELEGABLE (L18363/18367).")
    # (g) _verify_backing_grant_chain L18227 + verify_federation_disclosure L21067: guardian_approvals on autonomous (non-ward) origin -> GUARDIAN_QUORUM_UNMET!
    of_aut = bd11._build_autonomous_origin_rebind_fixture("d25mj-aut")
    ch_aut = copy.deepcopy(of_aut["chain"])
    fx_ag = rm._base_invocation_fixture()
    b1_pin_a = {"name": "id/alice-v1", "owner_policy": of_aut["_b1_pol"], "registration": of_aut["origin_bundle"]["name_binding"]["registration"]}
    # Use active binding (b2) for clean non-ward origin check!
    b2_pin_a = {"name": "id/alice-v2", "owner_policy": of_aut["_b2_pol"], "registration": of_aut["chain"]["names"]["id/alice-v2"]["registration"]}
    pb_ao = _kp("d25mj-apbo"); pb_ap = {"kind": "key", "pk": pb_ao["comp"]}; pb_ar = {"txid": _h32("d25mj-apbr"), "vout": 0}
    ch_aut["names"]["id/peer-b"] = sv.make_name_history("id/peer-b", pb_ar, pb_ap, {"link": {"grant": _kp("d25mj-apbg")["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    gp_ag = copy.deepcopy(fx_ag["bundle"]["grants"][0]["payload"])
    gp_ag["issuer"] = b2_pin_a
    gp_ag["guardian_context"] = {"event_class": "effect_grant", "origin_id": of_aut["_oid"], "revision": 1, "ward_name": "id/alice-v2"}
    gp_ag["not_before_height"] = ch_aut["tip_height"]
    gp_ag["not_after_height"] = ch_aut["tip_height"] + 100
    gp_ag["recent_block"] = ch_aut["tip_hash"]
    g_ag_env = {"guardian_approvals": _mk_ga(gp_ag, "id/alice-v1", of_aut["_b1_gr"]), "payload": gp_ag}
    gid_ag = sl.object_id(gp_ag)
    itx_ag = fx_ag["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    tx_ag_base = copy.deepcopy(fx_ag["chain"]["txs"][itx_ag])
    tx_ag_base["confirmed_height"] = ch_aut["tip_height"] - 5
    tx_ag_base.pop("block_hash", None)
    ch_aut_inv = copy.deepcopy(ch_aut)
    ch_aut_inv["txs"][itx_ag] = {**tx_ag_base, "opreturn_hex": sl.encode_opreturn(0x01, _issuance_digest(g_ag_env)).hex()}
    inv_ag = sl.sign_envelope({**fx_ag["invocation"]["payload"], "nonce": _h32("d25mj-ag-n"), "proof_path": [{"grant_id": gid_ag, "issuance_txid": itx_ag}]}, [fx_ag["_keys"]["agent_req"]["sk"]])
    add("d25m-j-inv-guardian-approvals-on-adult-refuse", ["SL-ORIG-005"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": {**fx_ag["bundle"], "grants": [g_ag_env], "origin_bundle": of_aut["origin_bundle"]}, "chain": ch_aut_inv, "executor_cfg": fx_ag["executor_cfg"], "invocation": inv_ag, "journal": {"journal_id": _h32("d25mj-ag-j")}, "trusted_origin_issuer_pins": of_aut["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_QUORUM_UNMET", "D25-FIX-16: Invocation grant with guardian_approvals on autonomous (non-ward) origin refuses GUARDIAN_QUORUM_UNMET (L18227).")
    gp_ag_f = copy.deepcopy(gp_ag)
    gp_ag_f["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mail/read", "unit": "count", "window": "term"}]
    gp_ag_f["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": pb_ap, "registration": pb_ar}
    g_ag_f = {"guardian_approvals": _mk_ga(gp_ag_f, "id/alice-v1", of_aut["_b1_gr"]), "payload": gp_ag_f}
    ch_aut_fed = copy.deepcopy(ch_aut)
    ch_aut_fed["txs"][itx_ag] = {**tx_ag_base, "opreturn_hex": sl.encode_opreturn(0x01, _issuance_digest(g_ag_f)).hex()}
    add("d25m-j-fed-guardian-approvals-on-adult-refuse", ["SL-SERV-004", "SL-ORIG-005"], "federation", {"chain": ch_aut_fed, "grant": g_ag_f, "journal": {"journal_id": _h32("d25mj-agf-j")}, "peer_ctx": {"issuance_txid": itx_ag, "origin_bundle": of_aut["origin_bundle"], "peer_id": "id/peer-b", "phase": "screening"}, "policy": {"local_executor_key": gp_ag_f["executor"]["key"], "local_executor_name": gp_ag_f["executor"]["name"], "max_screening_cap": 10, "trust_root_pin": b2_pin_a, "trusted_peers": ["id/peer-b"]}, "trusted_origin_issuer_pins": of_aut["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_QUORUM_UNMET", "D25-FIX-16: Federation grant with guardian_approvals on autonomous (non-ward) origin refuses GUARDIAN_QUORUM_UNMET (L21067).", module="federated-screening")
    st_aut_p = {"genesis": GENESIS_MAIN, "guardian_context": {"event_class": "custody_change", "origin_id": of_aut["_oid"], "revision": 1, "ward_name": "id/alice-v2"}, "issuer": b2_pin_a, "network": "main", "not_after": ch_aut["now"] + 3600, "not_before": ch_aut["now"] - 10, "seq": 1, "statement_kind": "identity-link", "subject": {"peer": b2_pin_a, "relation": "contact"}, "type": "seallink-statement/1"}
    st_aut_env = {"guardian_approvals": _mk_ga(st_aut_p, "id/alice-v1", of_aut["_b1_gr"]), "payload": st_aut_p}
    add("d25m-j-st-guardian-approvals-on-adult-refuse", ["SL-ORIG-005"], "statement", {"chain": copy.deepcopy(ch_aut), "origin_bundles_by_oid": {of_aut["_oid"]: of_aut["origin_bundle"]}, "statement": st_aut_env, "trust_root_pin": b2_pin_a, "trusted_origin_issuer_pins": of_aut["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_QUORUM_UNMET", "D25-FIX-16: Statement with guardian_approvals on autonomous (non-ward) origin refuses GUARDIAN_QUORUM_UNMET (L16191).")
    # (h) _tx_satisfies_witness_w L2949/L2952/L2955: single_use_1_of_2 bad stack length & either_of_2 short/bad-selector witness!
    k_su_a = _kp("d25mj-sua"); k_su_b = _kp("d25mj-sub")
    su_pol = {"keys": {"grantee": k_su_b["comp"], "issuer": k_su_a["comp"]}, "kind": "branch", "template": "single_use_1_of_2"}
    su_tx = _h32("d25mj-sutx"); su_use = _h32("d25mj-suuse"); su_ic = _h32("d25mj-suic")
    ch_su1 = copy.deepcopy(fx_rn["chain"])
    ch_su1["txs"][su_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(su_pol), "spent_by_txid": su_use, "value_sat": 1000}}}
    ch_su1["txs"][su_use] = {"confirmed_height": 749950, "inputs": [{"prev_txid": su_tx, "prev_vout": 0, "prevout_script_pubkey_hex": _spk_hex(su_pol), "script_sig_hex": "", "witness": ["01", sl.compile_script_policy(su_pol)[1].hex()]}], "opreturn_hex": sl.encode_opreturn(0x02, su_ic).hex(), "outputs": {}}
    add("d25m-j-witw-single-use-short-stack-refuse", ["SL-GRNT-004"], "single_use_seal", {"_preserve_bad_witness_txids": (su_use,), "chain": ch_su1, "invocation_content_addr": su_ic, "required_depth": 1, "seal": {"script_policy": su_pol, "txid": su_tx, "vout": 0}, "use_txid": su_use}, "REFUSE", "CHAIN_TX_CONSTRUCTION", "D25-FIX-16: single_use_1_of_2 spend with witness len != 2 refuses CHAIN_TX_CONSTRUCTION (L2949).", allow_malformed_chain=True)
    # either_of_2 termination spend with short witness stack (L2952) and invalid selector (L2955)!
    c_e2 = cfx_t["bundle"]["contract"]
    t_e2 = sl.sign_envelope({"contract_id": sl.object_id(c_e2), "genesis": GENESIS_MAIN, "issued_at": cfx_t["chain"]["now"] - 10, "network": "main", "reason": "mutual", "termination_branch": "either_party", "type": "seallink-termination/1"}, [cfx_t["_keys"]["alice_gr"]["sk"]])
    c_e2_seal = c_e2["seal"]
    e2_ws = sl.compile_script_policy(c_e2_seal["script_policy"])[1].hex()
    e2_spk = _spk_hex(c_e2_seal["script_policy"])
    for lbl_e2, wit_e2 in [("short-stack", ["01", e2_ws]), ("bad-sel", ["30440220" + "11" * 32 + "0220" + "22" * 32 + "01", "02", e2_ws])]:
        ch_e2 = copy.deepcopy(cfx_t["chain"])
        sp_e2 = _h32(f"d25mj-e2-{lbl_e2}")
        ch_e2["txs"][c_e2_seal["txid"]]["outputs"][str(c_e2_seal["vout"])]["spent_by_txid"] = sp_e2
        ch_e2["txs"][sp_e2] = {"confirmed_height": 749950, "inputs": [{"prev_txid": c_e2_seal["txid"], "prev_vout": c_e2_seal["vout"], "prevout_script_pubkey_hex": e2_spk, "script_sig_hex": "", "witness": wit_e2}], "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(t_e2["payload"]).hex()).hex(), "outputs": {}}
        add(f"d25m-j-witw-either-of-2-{lbl_e2}-refuse", ["SL-CONT-005"], "termination", {"_preserve_bad_witness_txids": (sp_e2,), "chain": ch_e2, "contract": c_e2, "spend_txid": sp_e2, "termination": t_e2}, "REFUSE", "CHAIN_TX_CONSTRUCTION", f"D25-FIX-16: either_of_2 0x08 termination spend with {lbl_e2} refuses CHAIN_TX_CONSTRUCTION (L2952/L2955).", allow_malformed_chain=True)
    # (i) _verify_0x08_spend L15865/L15866/L15869: termination signer role compromised via 0x0b at h_c == tip_height -> CRED_ISSUER_CLOSED!
    ch_t0b = copy.deepcopy(cfx_t["chain"])
    u_al_t = ch_t0b["names"]["id/alice"]["updates"]
    op0b_t = bd13._mk_0b_opret("id/alice", cfx_t["_alice_reg"], "grant", {"m": 1, "pks": [cfx_t["_keys"]["alice_gr"]["xonly"]]}, u_al_t[-1]["txid"], ch_t0b["tip_height"])
    u_al_t.append(_name_upd("id/alice", cfx_t["_alice_owner_pol"], {"link": {"grant": cfx_t["_keys"]["alice_gr"]["xonly"]}}, txid=_h32("d25mj-t0b-tx"), height=ch_t0b["tip_height"], prev_txid=u_al_t[-1]["txid"], prev_pol=cfx_t["_alice_owner_pol"], opreturn_hex=op0b_t))
    c_t0b = copy.deepcopy(c_e2)
    c_t0b["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": cfx_t["_alice_owner_pol"], "registration": cfx_t["_alice_reg"]}
    t_t0b = sl.sign_envelope({"contract_id": sl.object_id(c_t0b), "genesis": GENESIS_MAIN, "issued_at": ch_t0b["now"] - 10, "network": "main", "reason": "mutual", "termination_branch": "either_party", "type": "seallink-termination/1"}, [cfx_t["_keys"]["alice_gr"]["sk"]])
    add("d25m-j-term-0x0b-hc-eq-tip-refuse", ["SL-CONT-005"], "termination", {"chain": ch_t0b, "contract": c_t0b, "termination": t_t0b}, "REFUSE", "CRED_ISSUER_CLOSED", "D25-FIX-16: verify_termination refuses party signing_policy compromised by 0x0b at exact h_c == tip_height (L15865/15866).")


def _add_sec_k_final_85pct_closure(add: Callable[..., None]) -> None:
    """Section K: Final laser-targeted closure pushing portable verifier >=84.5% overall & >=83% touched (0 exceptions)."""
    # --- K1: _validate_transport_endpoint L358 ('#' in email local-part -> only caught by L358!) ---
    add(
        "d25m-k-tb-email-hash-refuse",
        ["SL-WIRE-018"], "raw_wire",
        {"object": {"contact": "", "display": "Alice", "kind": "person", "name": "id/alice", "network": "main", "relays": [], "replaces": 0, "role": "", "seq": 1, "transports": [{"address": "alice#tag@example.org", "transport": "email"}], "type": "seallink-card/1"}},
        "REFUSE", "WIRE_STRING",
        "D25-FIX-16: _validate_transport_endpoint rejects '#' in email address at L358 even though RFC5322 email local-part allows '#' (kills L358).",
    )

    # --- K2: _cp_vout1_lawful L13355..L13365 (terminal L_1 zombie candidate raw cp_next_raw_hex 7-field loop -> +8 kills!) ---
    pt_k = bd25._build_3epoch_pre_tea_fixture("d25mk-log")
    # l1_cp2 is terminal=True with handover_next_vout=1; l2_cp1_tx spends (l1_cp2_tx, 1)!
    base_znp = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": pt_k["l1_cp2"]["payload"]["checkpoints_root"],
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN, "genesis_seal_outpoint": copy.deepcopy(pt_k["l1_cp2"]["payload"]["genesis_seal_outpoint"]),
        "issuer": copy.deepcopy(pt_k["l1_cp2"]["payload"]["issuer"]),
        "log_id": pt_k["l1_id"], "network": "main",
        "predecessor_log_id": pt_k["l0_id"],
        "prev_checkpoint_id": sl.checkpoint_state_id(pt_k["l1_cp2"]["payload"]),
        "prev_log_outpoint": {"txid": pt_k["l1_cp2_tx"], "vout": 1},
        "role": "cred", "seq": 3, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    tea_l1_term = {
        "ancestor_log_ids": [pt_k["l0_id"]],
        "checkpoint_state_id": sl.checkpoint_state_id(pt_k["l1_cp2"]["payload"]),
        "checkpoint_txid": pt_k["l1_cp2_tx"],
        "checkpoints_root": pt_k["l1_cp2"]["payload"]["checkpoints_root"],
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": copy.deepcopy(pt_k["l1_cp2"]["payload"]["genesis_seal_outpoint"]),
        "handover_next_policy": pt_k["seal_pol"], "handover_next_vout": 1,
        "issuer_name": pt_k["iss_name"], "issuer_registration": pt_k["iss_reg"],
        "log_id": pt_k["l1_id"], "log_root_height": 749000,
        "predecessor_log_id": pt_k["l0_id"], "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": pt_k["l0_id"], "seq": 2, "terminal": True,
    }
    for lbl_z, mut_z in [
        ("wrong-net", lambda p: {**p, "network": "regtest"}),
        ("wrong-gen", lambda p: {**p, "genesis": _h32("d25mk-zgen")}),
        ("wrong-role", lambda p: {**p, "role": "notary"}),
        ("wrong-lid", lambda p: {**p, "log_id": _flip_hex64(p["log_id"])}),
        ("wrong-genop", lambda p: {**p, "genesis_seal_outpoint": {"txid": _h32("d25mk-zgo"), "vout": 0}}),
        ("wrong-prevop", lambda p: {**p, "prev_log_outpoint": {"txid": _h32("d25mk-zpo"), "vout": 1}}),
        ("seq-eq-prev", lambda p: {**p, "seq": 2}),
    ]:
        bad_zp = mut_z(copy.deepcopy(base_znp))
        bad_zenv = sl.sign_envelope(bad_zp, [pt_k["k_role"]["sk"]])
        bad_zraw = sl.jcs_encode(bad_zenv)
        bad_zca = sl.sha256(bad_zraw).hex()
        ch_z = copy.deepcopy(pt_k["chain"])
        ch_z["txs"][pt_k["l2_cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, bad_zca).hex()
        fp_z = {
            "cp_next_raw_hex": bad_zraw.hex(), "cp_next_txid": pt_k["l2_cp1_tx"],
            "cp_prev": pt_k["l1_cp2"], "cp_prev_txid": pt_k["l1_cp2_tx"],
            "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": copy.deepcopy(pt_k["l1_cp2"]["payload"]["genesis_seal_outpoint"]),
            "log_id": pt_k["l1_id"], "network": "main",
            "role": "cred", "type": "seallink-log-fraud/1",
        }
        add(f"d25m-k-fraud-zombie-raw-{lbl_z}-refuse", ["SL-CONT-013"], "log_fraud", {"chain": ch_z, "fraud": fp_z, "journal": {"journal_id": _h32(f"d25mk-z-{lbl_z}")}, "trusted_epoch_anchor": copy.deepcopy(tea_l1_term)}, "REFUSE", "CHAIN_FRAME_INVALID", f"D25-FIX-16: Terminal L1 Mode-4 zombie raw cp_next violating {lbl_z} refuses CHAIN_FRAME_INVALID (kills L13357..L13363).")

    # --- K3: verify_log_checkpoint L11658, L11741, L11781, L11784 (+10 kills!) ---
    # (a) L11658: anchor_matches_this_log with superfluous predecessor_chain -> CHAIN_FRAME_INVALID!
    add("d25m-k-cp-tea-match-extra-predchain-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(pt_k["chain"]), "checkpoint": pt_k["l1_cp2"], "checkpoint_txid": pt_k["l1_cp2_tx"], "predecessor_chain": [{"checkpoint": pt_k["l0_cp1"], "txid": pt_k["l0_cp1_tx"]}], "trusted_epoch_anchor": copy.deepcopy(tea_l1_term)}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16: log_checkpoint matching TEA with superfluous predecessor_chain refuses CHAIN_FRAME_INVALID (L11658).")
    # (b) L11741: L_0 checkpoint with TEA on L_2 (TEA not in L_0 lineage!) -> CHAIN_FRAME_INVALID!
    add("d25m-k-cp-tea-not-in-lineage-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(pt_k["chain"]), "checkpoint": pt_k["l0_cp1"], "checkpoint_txid": pt_k["l0_cp1_tx"], "trusted_epoch_anchor": copy.deepcopy(pt_k["tea_l2"])}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16: log_checkpoint whose lineage does not include pinned TEA refuses CHAIN_FRAME_INVALID (L11741).")
    # (c) L11781 (<=->< & or->and) + L11784: same-log TEA at seq=2 with different cp at seq=2 (non-terminal TEA) & seq=3 (terminal TEA) + historical credential at seq=2!
    log4_k = bd22._mk_4cp_log("d25mk-l4", "notary", None)
    tea_nt_s2 = {
        "checkpoint_state_id": sl.checkpoint_state_id(log4_k["cps"][1]["payload"]),
        "checkpoint_txid": log4_k["cp_txs"][1],
        "checkpoints_root": log4_k["cps"][1]["payload"]["checkpoints_root"],
        "denials_root": log4_k["cps"][1]["payload"]["denials_root"],
        "genesis_seal_outpoint": copy.deepcopy(log4_k["cps"][1]["payload"]["genesis_seal_outpoint"]),
        "issuer_name": log4_k["iss_name"], "issuer_registration": log4_k["iss_reg"],
        "log_id": log4_k["log_id"], "log_root_height": log4_k["cp_hs"][0],
        "root_log_id": log4_k["log_id"], "seq": 2, "terminal": False,
    }
    cp2_diff_p = {**log4_k["cps"][1]["payload"], "denials_root": _flip_hex64(log4_k["cps"][1]["payload"]["denials_root"])}
    cp2_diff = sl.sign_envelope(cp2_diff_p, [log4_k["iss_role"]["sk"]])
    ch_l4_eq = copy.deepcopy(log4_k["chain"])
    ch_l4_eq["txs"][log4_k["cp_txs"][1]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_diff)).hex()
    add("d25m-k-cp-same-seq-diff-state-nonterm-tea-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": ch_l4_eq, "checkpoint": cp2_diff, "checkpoint_txid": log4_k["cp_txs"][1], "trusted_epoch_anchor": copy.deepcopy(tea_nt_s2)}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16: log_checkpoint at seq == non-terminal TEA.seq with different state refuses CHAIN_FRAME_INVALID (L11781 <= boundary).")
    tea_t_s2 = {**tea_nt_s2, "handover_next_policy": log4_k["seal_pol"], "handover_next_vout": 1, "terminal": True}
    add("d25m-k-cp-seq-gt-term-tea-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(log4_k["chain"]), "checkpoint": log4_k["cps"][2], "checkpoint_txid": log4_k["cp_txs"][2], "trusted_epoch_anchor": tea_t_s2}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16: log_checkpoint at seq > terminal TEA.seq refuses CHAIN_FRAME_INVALID (L11781 or->and).")
    # (d) L11784: historical below-head credential with TEA at seq=2 and cp_item at exact seq=2 with different state -> CHAIN_FRAME_INVALID!
    eco_c2 = bd11._build_log_ecosystem("d25mk-hc2", role="cred", with_4_checkpoints=True)
    tea_c2 = {
        "checkpoint_state_id": sl.checkpoint_state_id(eco_c2["cp2_env"]["payload"]),
        "checkpoint_txid": eco_c2["cp2_tx"],
        "checkpoints_root": eco_c2["cp2_env"]["payload"]["checkpoints_root"],
        "denials_root": eco_c2["cp2_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": copy.deepcopy(eco_c2["gen_op"]),
        "issuer_name": eco_c2["iss_role_pin"]["name"], "issuer_registration": eco_c2["iss_role_pin"]["registration"],
        "log_id": eco_c2["log_id"], "log_root_height": eco_c2["chain"]["txs"][eco_c2["cp1_tx"]]["confirmed_height"],
        "root_log_id": eco_c2["log_id"], "seq": 2, "terminal": False,
    }
    cp2c_alt_p = {**eco_c2["cp2_env"]["payload"], "denials_root": _flip_hex64(eco_c2["cp2_env"]["payload"]["denials_root"])}
    cp2c_alt = sl.sign_envelope(cp2c_alt_p, [eco_c2["iss_role"]["sk"]])
    ch_c2_alt = copy.deepcopy(eco_c2["chain"])
    ch_c2_alt["txs"][eco_c2["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2c_alt)).hex()
    cred_c2 = sl.sign_envelope({"claims": {"level": "v1"}, "credential_kind": "membership", "genesis": GENESIS_MAIN, "issued_at": ch_c2_alt["now"] - 10, "issuer": eco_c2["iss_role_pin"], "lifecycle": "log_tracked", "log_id": eco_c2["log_id"], "network": "main", "not_before_height": 749000, "subject": {"key": _kp("d25mk-c2s")["xonly"], "mode": "key"}, "type": "seallink-credential/1"}, [eco_c2["iss_role"]["sk"]])
    c2_ca = sl.content_addr(cred_c2)
    add("d25m-k-cred-hist-same-seq-diff-tea-refuse", ["SL-CONT-012"], "credential", {"chain": ch_c2_alt, "credential": cred_c2, "log_ctx": {"batch_proof": {"leaf_digest": c2_ca, "root": c2_ca, "steps": []}, "checkpoint": cp2c_alt, "checkpoint_txid": eco_c2["cp2_tx"], "head_checkpoint": eco_c2["cp3_env"], "head_checkpoint_txid": eco_c2["cp3_tx"], "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(cred_c2['payload'])}|*")}, "trusted_epoch_anchor": tea_c2}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16: Historical credential checkpoint at seq == TEA.seq with differing state refuses CHAIN_FRAME_INVALID (kills L11784).")

    # --- K4: Tier-2 SPV _compile_t2_owner_spk & _validate_at_height_snap (+16 kills, +6 TOUCHED!) ---
    k1k, k2k = _kp("d25mk-t2-k1"), _kp("d25mk-t2-k2")
    pol1k, pol2k = {"kind": "key", "pk": k1k["comp"]}, {"kind": "key", "pk": k2k["comp"]}
    r11k = [1795219800 + 10 * i for i in range(11)]
    hdr0k = bd13._mine_regtest_hdr(0x10004, b"\x00" * 32, bytes.fromhex(GENESIS_REGTEST)[::-1], r11k[-1])
    cp0k = {"block_hash": sl.dsha256(hdr0k)[::-1].hex(), "epoch_start_time": 1795219800, "height": 100, "nbits_hex": "207fffff", "recent_11_times": r11k}
    pr_fuk, hdr1k = bd11._build_synthetic_spv_proof("d25mk-t2-fu", pol1k, [k1k["sk"]], "id/d25mk-t2", "{}", block_height=101, op_kind="NAME_FIRSTUPDATE", prev_block_hash_le=sl.dsha256(hdr0k), block_time=1795220000)
    reg_t2k = {"txid": sl.parse_raw_tx(bytes.fromhex(pr_fuk["tx_hex"]))["txid"], "vout": 0}
    pr_u2k, hdr2k = bd11._build_synthetic_spv_proof("d25mk-t2-u2", pol1k, [k1k["sk"]], "id/d25mk-t2", "{}", block_height=102, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr1k), prev_raw_override=bytes.fromhex(pr_fuk["tx_hex"]), prev_vout=0, block_time=1795220010)
    pr_u3k, hdr3k = bd11._build_synthetic_spv_proof("d25mk-t2-u3", pol1k, [k1k["sk"]], "id/d25mk-t2", "{}", block_height=103, op_kind="NAME_UPDATE", prev_block_hash_le=sl.dsha256(hdr2k), prev_raw_override=bytes.fromhex(pr_u2k["tx_hex"]), prev_vout=0, block_time=1795220020)
    u2k_txid = sl.parse_raw_tx(bytes.fromhex(pr_u2k["tx_hex"]))["txid"]
    hdrs_k = [{"header_hex": hdr0k.hex(), "height": 100}, {"header_hex": hdr1k.hex(), "height": 101}, {"header_hex": hdr2k.hex(), "height": 102}, {"header_hex": hdr3k.hex(), "height": 103}]
    cur_p2_base = {
        "at_height_snapshot": {"at_height": 101, "custody_broken": False, "height": 101, "owner_policy": pol1k, "tip_value_validated": True, "writer_verified": True},
        "custody_broken": False, "entries_seen": 2, "h_seg": 101, "height": 102,
        "last_block_hash": sl.dsha256(hdr2k)[::-1].hex(), "last_tx_index": 1,
        "name": "id/d25mk-t2", "owner_policy": pol1k, "registration": reg_t2k, "registration_height": 101,
        "tip_value_validated": True, "txid": u2k_txid, "vout": 0, "writer_verified": True,
    }
    pg_p2_k = {**bd13._mk_t2_page("id/d25mk-t2", [pr_u3k], registration=reg_t2k, headers=hdrs_k, has_more=False, cursor_txid=u2k_txid, cursor_vout=0, cursor_height=102), "genesis": GENESIS_REGTEST}
    # At at_height=101 the cursor counts only the update at 101 and leaves the 102 value unvalidated.
    cur_p2_hist = {**cur_p2_base, "entries_seen": 1, "tip_value_validated": False}
    # (a) prev_h_u=102 > at_height=101 with schema-valid at_height_snapshot violating snap_ah["height"] > at_height -> kills L14983!
    add("d25m-k-t2-p2-bad-snap-height-refuse", ["SL-ARTF-005"], "tier2_name_history", {"at_height": 101, "current_time": 1795220120, "expected_cursor": {**cur_p2_hist, "at_height_snapshot": {**cur_p2_base["at_height_snapshot"], "height": 102}}, "expected_owner_policy": pol1k, "page": pg_p2_k, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0k}, "REFUSE", "TICKET_PROOF_INVALID", "D25-FIX-16: Tier-2 page-2 (prev_h_u > at_height) with at_height_snapshot.height > at_height refuses TICKET_PROOF_INVALID (L14983).", module="artifact-notarization")
    # (b) custody_broken=False with h_seg != registration_height (L14920), bad snap owner_policy mismatch + tip-mode owner_policy mismatch (L15299 TOUCHED!)
    add("d25m-k-t2-p2-bad-hseg-refuse", ["SL-ARTF-005"], "tier2_name_history", {"at_height": 101, "current_time": 1795220120, "expected_cursor": {**cur_p2_hist, "h_seg": 102}, "expected_owner_policy": pol1k, "page": pg_p2_k, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0k}, "REFUSE", "TICKET_PROOF_INVALID", "D25-FIX-16: Tier-2 page-2 expected_cursor with custody_broken=False and h_seg != registration_height refuses TICKET_PROOF_INVALID (L14920).", module="artifact-notarization")
    add("d25m-k-t2-p2-snap-owner-mismatch-refuse", ["SL-ARTF-005"], "tier2_name_history", {"at_height": 101, "current_time": 1795220120, "expected_cursor": cur_p2_hist, "expected_owner_policy": pol2k, "page": pg_p2_k, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0k}, "REFUSE", "TICKET_PROOF_INVALID", "D25-FIX-16: Tier-2 page-2 at_height_snapshot owner_policy mismatch against expected_owner_policy refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    add("d25m-k-t2-tip-owner-mismatch-refuse", ["SL-ARTF-005"], "tier2_name_history", {"current_time": 1795220120, "expected_cursor": {k: v for k, v in cur_p2_base.items() if k != "at_height_snapshot"}, "expected_owner_policy": pol2k, "page": pg_p2_k, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0k}, "REFUSE", "TICKET_PROOF_INVALID", "D25-FIX-16: Tier-2 terminal tip page with mismatched expected_owner_policy refuses TICKET_PROOF_INVALID (kills L15299).", module="artifact-notarization")
    # (c) Page-1 with has_more=True + next_cursor mismatches (kills _validate_at_height_snap L15226, L15241..L15255!)
    pg_p1_base = {**bd13._mk_t2_page("id/d25mk-t2", [pr_fuk, pr_u2k], registration=reg_t2k, headers=hdrs_k[:3], has_more=True), "genesis": GENESIS_REGTEST}
    nc_ok = {
        "custody_broken": False, "entries_seen": 2, "h_seg": 101, "height": 102,
        "last_block_hash": sl.dsha256(hdr2k)[::-1].hex(), "last_tx_index": 1,
        "name": "id/d25mk-t2", "owner_policy": pol1k, "registration": reg_t2k, "registration_height": 101,
        "tip_value_validated": True, "txid": u2k_txid, "vout": 0, "writer_verified": True,
    }
    for lbl_nc, nc_mut in [
        ("bad-hseg", {**nc_ok, "h_seg": 102}),
        ("bad-height", {**nc_ok, "height": 101}),
        ("bad-txid", {**nc_ok, "txid": _flip_hex64(u2k_txid)}),
        ("bad-vout", {**nc_ok, "vout": 1}),
    ]:
        pg_nc = copy.deepcopy(pg_p1_base)
        pg_nc["next_cursor"] = nc_mut
        add(f"d25m-k-t2-p1-nc-{lbl_nc}-refuse", ["SL-ARTF-005"], "tier2_name_history", {"current_time": 1795220120, "expected_owner_policy": pol1k, "page": pg_nc, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0k}, "REFUSE", "TICKET_PROOF_INVALID", f"D25-FIX-16: Tier-2 page-1 next_cursor mismatch ({lbl_nc}) refuses TICKET_PROOF_INVALID (L15226..L15242).", module="artifact-notarization")
    # Empty-tail page (updates=[], has_more=True) with mismatched next_cursor -> kills L15249..L15255!
    pg_emp_nc = {**bd13._mk_t2_page("id/d25mk-t2", [], registration=reg_t2k, headers=hdrs_k[:3], has_more=True, cursor_txid=u2k_txid, cursor_vout=0, cursor_height=102), "genesis": GENESIS_REGTEST}
    for lbl_en, nc_em in [("bad-height", {**nc_ok, "height": 101}), ("bad-txid", {**nc_ok, "txid": _flip_hex64(u2k_txid)}), ("bad-vout", {**nc_ok, "vout": 1})]:
        pg_e1 = copy.deepcopy(pg_emp_nc); pg_e1["next_cursor"] = nc_em
        add(f"d25m-k-t2-empty-nc-{lbl_en}-refuse", ["SL-ARTF-005"], "tier2_name_history", {"current_time": 1795220120, "expected_cursor": {k: v for k, v in cur_p2_base.items() if k != "at_height_snapshot"}, "expected_owner_policy": pol1k, "page": pg_e1, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": cp0k}, "REFUSE", "TICKET_PROOF_INVALID", f"D25-FIX-16: Tier-2 empty-tail page next_cursor mismatch ({lbl_en}) refuses TICKET_PROOF_INVALID (L15249..L15255).", module="artifact-notarization")

    # --- K5: resolve_role_policy (L3785, L3799, L3816) + _first_role_change_height (L3949) + resolve_name (L3538, L3546, L3596..3598, L3699) (+14 kills, +4 TOUCHED!) ---
    # (a) Invocation where alice's link.grant update is confirmed at exact uh == recent_block_height -> ADMIT (kills L3785 & L3949 TOUCHED!)
    fx_rr1 = rm._base_invocation_fixture()
    rb_rr1 = fx_rr1["bundle"]["grants"][0]["payload"]["recent_block"]
    rb_h1 = fx_rr1["chain"]["blocks"][rb_rr1]
    u_al_rr1 = fx_rr1["chain"]["names"]["id/alice"]["updates"]
    u_al_rr1.append({"block_hash": rb_rr1, "confirmed_height": rb_h1, "op": "NAME_UPDATE", "output_script_hex": u_al_rr1[-1]["output_script_hex"], "owner_policy": fx_rr1["_alice_owner_pol"], "prev_input": {"sighash_bytes": [1], "txid": u_al_rr1[-1]["txid"], "vout": 0, "witness_policy": fx_rr1["_alice_owner_pol"]}, "txid": _h32("d25mk-rr1-u"), "vout": 0})
    add("d25m-k-inv-role-upd-eq-recent-block-admit", ["SL-IDEN-008"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_rr1["bundle"], "chain": fx_rr1["chain"], "executor_cfg": fx_rr1["executor_cfg"], "invocation": fx_rr1["invocation"], "journal": {"journal_id": _h32("d25mk-rr1-j")}}, "ADMIT", None, "D25-FIX-16: Invocation whose issuer link.grant update sits at exact uh == recent_block_height admits cleanly (kills L3785 & L3949).")
    # (b) Invocation where alice rotates owner_policy AFTER recent_block_height + follows up with owner-authored update -> NAME_ROLE_CHANGED (kills L3799 & L3816 TOUCHED!)
    fx_rr2 = rm._base_invocation_fixture()
    k_al_o2 = _kp("d25mk-rr2-o2")
    pol_al_o2 = {"kind": "key", "pk": k_al_o2["comp"]}
    u_al_rr2 = fx_rr2["chain"]["names"]["id/alice"]["updates"]
    rb_rr2 = _h32("d25mk-rr2-rb")
    rb_h2 = 749600
    fx_rr2["chain"]["blocks"][rb_rr2] = rb_h2
    u_rot2 = _name_upd("id/alice", pol_al_o2, {"link": {"grant": fx_rr2["_keys"]["alice_gr"]["xonly"]}}, txid=_h32("d25mk-rr2-rot"), height=rb_h2 + 5, prev_txid=u_al_rr2[-1]["txid"], prev_pol=fx_rr2["_alice_owner_pol"])
    u_al_rr2.append(u_rot2)
    u_al_rr2.append(_name_upd("id/alice", pol_al_o2, {"link": {"grant": fx_rr2["_keys"]["alice_gr"]["xonly"]}}, txid=_h32("d25mk-rr2-fup"), height=rb_h2 + 6, prev_txid=u_rot2["txid"], prev_pol=pol_al_o2))
    gp_rr2 = copy.deepcopy(fx_rr2["bundle"]["grants"][0]["payload"])
    gp_rr2["recent_block"] = rb_rr2
    gp_rr2["issuer"]["owner_policy"] = pol_al_o2
    fx_rr2["executor_cfg"]["mailbox_bindings"]["mailbox:id/alice:work"]["owner_policy"] = pol_al_o2
    rm._reanchor_grant(fx_rr2, gp_rr2)
    inv_rr2 = sl.sign_envelope({**fx_rr2["invocation"]["payload"], "nonce": _h32("d25mk-rr2-n")}, [fx_rr2["_keys"]["agent_req"]["sk"]])
    add("d25m-k-inv-owner-rot-after-recent-block-refuse", ["SL-IDEN-008"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_rr2["bundle"], "chain": fx_rr2["chain"], "executor_cfg": fx_rr2["executor_cfg"], "invocation": inv_rr2, "journal": {"journal_id": _h32("d25mk-rr2-j")}}, "REFUSE", "NAME_OWNER_MISMATCH", "D25-FIX-16: Invocation whose issuer rotates owner_policy after recent_block refuses NAME_OWNER_MISMATCH (kills L3799/L3816).")
    # (c) resolve_name L3538/3541 (at_height broken prev_input idx=1), L3546 (at_height custody break AT exact target_idx!), L3596 (bad output_script_hex), L3597/3598 (wrong name bytes in output_script_hex)
    fx_rnk = rm._base_invocation_fixture()
    ch_rnk1 = copy.deepcopy(fx_rnk["chain"])
    ch_rnk1["names"]["id/alice"]["updates"][1]["prev_input"]["txid"] = _h32("d25mk-rn-bp")
    add("d25m-k-rn-at-height-broken-prev-refuse", ["SL-LDGR-007"], "name_resolve", {"at_height": 749000, "chain": ch_rnk1, "name": "id/alice"}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D25-FIX-16: resolve_name(at_height) refuses broken prev_input at idx==1 (L3538/L3541).", allow_malformed_chain=True)
    ch_rnk2 = copy.deepcopy(fx_rnk["chain"])
    k_thf_k = _kp("d25mk-rn-thf")
    pol_thf_k = {"kind": "key", "pk": k_thf_k["comp"]}
    ch_rnk2["names"]["id/alice"]["updates"][1]["owner_policy"] = pol_thf_k
    ch_rnk2["names"]["id/alice"]["updates"][1]["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(pol_thf_k)), name=b"id/alice", value=b"{}").hex()
    ch_rnk2["names"]["id/alice"]["updates"][1]["prev_input"]["witness_policy"] = pol_thf_k
    ch_rnk2["names"]["id/alice"]["history_truncated"] = True
    ch_rnk2["names"]["id/alice"]["first_error_height"] = 749500
    add("d25m-k-rn-at-height-break-at-target-idx-refuse", ["SL-LDGR-007"], "name_resolve", {"at_height": 749000, "chain": ch_rnk2, "name": "id/alice"}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "D25-FIX-16: resolve_name(at_height) MUST NOT stop-at-h_seg when custody break is at idx == target_idx (kills L3546 >->>>=).", allow_malformed_chain=True)
    ch_rnk3 = copy.deepcopy(fx_rnk["chain"])
    ch_rnk3["names"]["id/alice"]["updates"][-1]["output_script_hex"] = "51"
    add("d25m-k-rn-bad-output-script-refuse", ["SL-LDGR-002"], "name_resolve", {"chain": ch_rnk3, "name": "id/alice"}, "REFUSE", "CHAIN_SCRIPT_UNSUPPORTED", "D25-FIX-16: resolve_name refuses non-name output_script_hex (L3596).", allow_malformed_chain=True)
    ch_rnk4 = copy.deepcopy(fx_rnk["chain"])
    ch_rnk4["names"]["id/alice"]["updates"][-1]["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(fx_rnk["_alice_owner_pol"])), name=b"id/wrong-name", value=b"{}").hex()
    add("d25m-k-rn-wrong-name-bytes-refuse", ["SL-LDGR-002"], "name_resolve", {"chain": ch_rnk4, "name": "id/alice"}, "REFUSE", "CHAIN_SCRIPT_UNSUPPORTED", "D25-FIX-16: resolve_name refuses output_script_hex encoding mismatched name bytes (L3597/L3598).", allow_malformed_chain=True)

    # --- K6: verify_statement (L16331, L16399, L16573) + _verify_0x08_spend (L15742, L15782, L15865..15869, L15881, L15916) (+17 kills!) ---
    fx_stk = rm._base_invocation_fixture()
    now_stk = fx_stk["chain"]["now"]
    al_pin_stk = {"name": "id/alice", "owner_policy": fx_stk["_alice_owner_pol"], "registration": fx_stk["_alice_reg"]}
    k_dsk = _kp("d25mk-st-dev"); k_ssk = _kp("d25mk-st-seal")
    stx_stk = _h32("d25mk-st-stx"); spol_stk = {"kind": "key", "pk": k_ssk["comp"]}
    dh_stk, dp_stk = rm.make_salted_device_set("id/alice", [{"alg": "bip340", "ceiling": 2, "key": k_dsk["xonly"], "label": "d1", "owner": "id/alice", "presence": "declared", "seal": {"script_policy": spol_stk, "txid": stx_stk, "vout": 0}}])
    man_stk = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"devices": {"seq": 1, "sha256": sl.content_addr(dh_stk)}}, "type": "seallink-manifest/1"}
    ch_stk = copy.deepcopy(fx_stk["chain"])
    ch_stk["txs"][stx_stk] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(spol_stk), "value_sat": 10000}}}
    ch_stk["names"]["id/alice"] = sv.make_name_history("id/alice", fx_stk["_alice_reg"], fx_stk["_alice_owner_pol"], {"link": {"grant": fx_stk["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(man_stk), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    mans_stk = {sl.content_addr(man_stk): man_stk}
    # (a) identity-link (NOT own-host-only!) + device_proof + is_foreign_service=True -> hits L16331/L16332 directly!
    st_il_k = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": al_pin_stk, "network": "main", "not_after": now_stk + 3600, "not_before": now_stk - 10, "seq": 1, "statement_kind": "identity-link", "subject": {"peer": al_pin_stk, "relation": "contact"}, "type": "seallink-statement/1"}, [k_dsk["sk"]])
    add("d25m-k-st-foreign-idlink-device-refuse", ["SL-IDEN-012"], "statement", {"chain": copy.deepcopy(ch_stk), "device_proof": dp_stk[0], "is_foreign_service": True, "manifests": mans_stk, "statement": st_il_k, "trust_root_pin": al_pin_stk}, "REFUSE", "DEVICE_UNAUTHORIZED", "D25-FIX-16: verify_statement refuses non-own-host identity-link with device_proof on foreign service directly at L16332.")
    # (b) device_proof with UNSPENT on-chain seal + JOURNAL closure SEAL_SPENT -> hits L16399 directly!
    add("d25m-k-st-device-journal-closure-seal-spent-refuse", ["SL-IDEN-012"], "statement", {"chain": copy.deepcopy(ch_stk), "device_proof": dp_stk[0], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {"cause": "SEAL_SPENT", "observed_at": now_stk - 5, "observed_height": 749990, "subject": {"outpoint": {"txid": stx_stk, "vout": 0}, "subject_kind": "seal"}}, "kind": "closure"}], "journal_id": _h32("d25mk-st-jc")}, "manifests": mans_stk, "statement": st_il_k, "trust_root_pin": al_pin_stk}, "REFUSE", "SEAL_SPENT", "D25-FIX-16: verify_statement refuses device_proof with journal SEAL_SPENT closure even when chain seal unspent (L16399).")
    # (c) statement-head exact seq == floor_v with SAME statement_id -> ADMIT (kills L16573 <-><=!)
    scope_il_k = sv._statement_subject_scope_key(st_il_k["payload"])
    add("d25m-k-st-sameseq-sameid-admit", ["SL-IDEN-012"], "statement", {"chain": copy.deepcopy(ch_stk), "device_proof": dp_stk[0], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {"issuer_name": "id/alice", "issuer_registration": fx_stk["_alice_reg"], "scope_key": scope_il_k, "seq": 1, "devices_set_head_seq": dh_stk["seq"], "not_before": st_il_k["payload"]["not_before"], "signer_class": "device", "statement_id": sl.object_id(st_il_k["payload"]), "statement_kind": "identity-link"}, "kind": "statement-head"}], "journal_id": _h32("d25mk-st-idemp")}, "manifests": mans_stk, "statement": st_il_k, "trust_root_pin": al_pin_stk}, "ADMIT", None, "D25-FIX-16: verify_statement admits idempotent statement replay at exact seq == floor_v (kills L16573 <-><=).")
    # (d) termination _verify_0x08_spend: duplicate party pubkeys (L15742), arbiter unmatched sig + ward missing origin_bundle (L15782 TOUCHED!), emancipated ward journal 0x0b & on-chain 0x0b (L15865..15869), expired named party (L15881), rotated grant key (L15916)!
    cfx_tk = rm._contract_fx()
    c_dup_p = copy.deepcopy(cfx_tk["bundle"]["contract"])
    c_dup_p["parties"][1]["signing_policy"] = copy.deepcopy(c_dup_p["parties"][0]["signing_policy"])
    t_dup_p = sl.sign_envelope({"contract_id": sl.object_id(c_dup_p), "genesis": GENESIS_MAIN, "issued_at": cfx_tk["chain"]["now"] - 10, "network": "main", "reason": "mutual", "termination_branch": "either_party", "type": "seallink-termination/1"}, [cfx_tk["_keys"]["alice_gr"]["sk"]])
    add("d25m-k-term-dup-party-pk-refuse", ["SL-CONT-005"], "termination", {"chain": copy.deepcopy(cfx_tk["chain"]), "contract": c_dup_p, "termination": t_dup_p}, "REFUSE", "CONTRACT_TERMS_MISMATCH", "D25-FIX-16: verify_termination refuses contract with overlapping party signing pubkeys (L15742).")
    of_tk = rm._base_origin_fixture()
    c_wa = copy.deepcopy(cfx_tk["bundle"]["contract"])
    # D26-FIX-18 (R25-2 S2:1146-1151): Attach compatible confirmed arbiter_or_both contract seal so
    # termination_branch="arbiter" isolates the ward origin check cleanly per SPEC-05 §2.3:69.
    k_wa_sa = _kp("d25mk-wa-seal-a"); k_wa_sb = _kp("d25mk-wa-seal-b"); k_wa_sarb = _kp("d25mk-wa-seal-arb")
    wa_seal_pol = {
        "kind": "branch",
        "template": "arbiter_or_both",
        "keys": {**sl.canonical_branch_pair(k_wa_sa["comp"], k_wa_sb["comp"]), "arbiter": k_wa_sarb["comp"]},
    }
    wa_seal_tx = _h32("d25mk-wa-seal-tx")
    c_wa["seal"] = {"script_policy": wa_seal_pol, "txid": wa_seal_tx, "vout": 0}
    c_wa["parties"][0] = {"name_pin": {"name": "id/child-leo", "owner_policy": of_tk["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_tk["origin_bundle"]["name_binding"]["registration"]}, "party_id": "p0", "role": "principal", "ward_origin_id": of_tk["_origin_id"]}
    ch_wa = copy.deepcopy(cfx_tk["chain"])
    ch_wa["txs"][wa_seal_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(wa_seal_pol), "value_sat": 10000}}}
    t_wa = sl.sign_envelope({"contract_id": sl.object_id(c_wa), "genesis": GENESIS_MAIN, "issued_at": ch_wa["now"] - 10, "network": "main", "reason": "dispute", "termination_branch": "arbiter", "type": "seallink-termination/1"}, [_kp("d25mk-arb-stranger")["sk"]])
    add("d25m-k-term-arbiter-ward-no-ob-refuse", ["SL-CONT-005"], "termination", {"chain": ch_wa, "contract": c_wa, "termination": t_wa}, "REFUSE", "ORIGIN_UNVERIFIED", "D25-FIX-16/D26-FIX-18: verify_termination arbiter branch with compatible arbiter_or_both seal and unmatched sig enforces ward origin verification (kills L15782).")
    # Emancipated ward (autonomous origin_bundle from bd11) terminating pre-emancipation contract naming ward_origin_id!
    of_emk = bd11._build_autonomous_origin_rebind_fixture("d25mk-em")
    ch_emk = copy.deepcopy(of_emk["chain"])
    b1_pin_em = {"name": "id/alice-v1", "owner_policy": of_emk["_b1_pol"], "registration": of_emk["origin_bundle"]["name_binding"]["registration"]}
    b2_pol_e = of_emk["_b2_pol"]
    b2_reg_e = ch_emk["names"]["id/alice-v2"]["registration"]
    k_em_gr = _kp("d25mk-em-gr")
    u_em2 = ch_emk["names"]["id/alice-v2"]["updates"]
    u_em2.append(_name_upd("id/alice-v2", b2_pol_e, {"link": {"grant": k_em_gr["xonly"], "origin": of_emk["_oid"]}}, txid=_h32("d25mk-em-grtx"), height=u_em2[-1]["confirmed_height"] + 5, prev_txid=u_em2[-1]["txid"], prev_pol=b2_pol_e))
    c_em = copy.deepcopy(cfx_tk["bundle"]["contract"])
    # D26-FIX-18 (R25-2 S2:1146-1151): Attach compatible confirmed either_of_2 contract seal at h=749020
    # (after id/alice-v1 reg 749005/749015 and before emancipation 749600, clean under D26-FORK-2 h_formation).
    k_em_sa = _kp("d25mk-em-seal-a"); k_em_sb = _kp("d25mk-em-seal-b")
    em_seal_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(k_em_sa["comp"], k_em_sb["comp"])}
    em_seal_tx = _h32("d25mk-em-seal-tx")
    c_em["seal"] = {"script_policy": em_seal_pol, "txid": em_seal_tx, "vout": 0}
    ch_emk["txs"][em_seal_tx] = {"confirmed_height": 749020, "outputs": {"0": {"script_pubkey_hex": _spk_hex(em_seal_pol), "value_sat": 10000}}}
    c_em["parties"][0] = {"name_pin": b1_pin_em, "party_id": "p0", "role": "principal", "ward_origin_id": of_emk["_oid"]}
    t_em = sl.sign_envelope({"contract_id": sl.object_id(c_em), "genesis": GENESIS_MAIN, "issued_at": ch_emk["now"] - 10, "network": "main", "reason": "mutual", "termination_branch": "either_party", "type": "seallink-termination/1"}, [k_em_gr["sk"]])
    role_em_subj = {"cutoff_height": ch_emk["tip_height"], "name": "id/alice-v2", "policy_sha256": sv._policy_sha256({"m": 1, "pks": [k_em_gr["xonly"]]}), "registration": b2_reg_e, "role": "grant", "subject_kind": "role"}
    add("d25m-k-term-emanc-journal-0x0b-eq-tip-refuse", ["SL-CONT-005"], "termination", {"chain": copy.deepcopy(ch_emk), "contract": c_em, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": {"cause": "CRED_ISSUER_CLOSED", "observed_at": ch_emk["now"] - 5, "observed_height": ch_emk["tip_height"], "subject": role_em_subj}, "kind": "closure"}], "journal_id": _h32("d25mk-em-j1")}, "origin_bundles_by_oid": {of_emk["_oid"]: of_emk["origin_bundle"]}, "termination": t_em, "trusted_origin_issuer_pins": of_emk["trusted_origin_issuer_pins"]}, "REFUSE", "CRED_ISSUER_CLOSED", "D25-FIX-16: Emancipated ward termination with journal CRED_ISSUER_CLOSED at cutoff_height == tip_height refuses (kills L15865/L15866).")
    ch_emk_0b = copy.deepcopy(ch_emk)
    u_em2_0b = ch_emk_0b["names"]["id/alice-v2"]["updates"]
    op0b_em = bd13._mk_0b_opret("id/alice-v2", b2_reg_e, "grant", {"m": 1, "pks": [k_em_gr["xonly"]]}, u_em2_0b[-1]["txid"], ch_emk_0b["tip_height"])
    u_em2_0b.append(_name_upd("id/alice-v2", b2_pol_e, {"link": {"grant": k_em_gr["xonly"], "origin": of_emk["_oid"]}}, txid=_h32("d25mk-em-0btx"), height=ch_emk_0b["tip_height"], prev_txid=u_em2_0b[-1]["txid"], prev_pol=b2_pol_e, opreturn_hex=op0b_em))
    add("d25m-k-term-emanc-onchain-0x0b-refuse", ["SL-CONT-005"], "termination", {"chain": ch_emk_0b, "contract": c_em, "origin_bundles_by_oid": {of_emk["_oid"]: of_emk["origin_bundle"]}, "termination": t_em, "trusted_origin_issuer_pins": of_emk["trusted_origin_issuer_pins"]}, "REFUSE", "CRED_ISSUER_CLOSED", "D25-FIX-16: Emancipated ward termination with on-chain 0x0b on effective_binding link.grant refuses CRED_ISSUER_CLOSED (L15869).")
    # Autonomous named party: expired (L15881) & rotated link.grant (L15916)!
    c_np_k = copy.deepcopy(cfx_tk["bundle"]["contract"])
    c_np_k["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": cfx_tk["_alice_owner_pol"], "registration": cfx_tk["_alice_reg"]}
    t_np_k = sl.sign_envelope({"contract_id": sl.object_id(c_np_k), "genesis": GENESIS_MAIN, "issued_at": cfx_tk["chain"]["now"] - 10, "network": "main", "reason": "mutual", "termination_branch": "either_party", "type": "seallink-termination/1"}, [cfx_tk["_keys"]["alice_gr"]["sk"]])
    ch_np_exp = copy.deepcopy(cfx_tk["chain"])
    ch_np_exp["tip_height"] = 790000; ch_np_exp["tip_hash"] = _h32("d25mk-npexp"); ch_np_exp["blocks"][ch_np_exp["tip_hash"]] = 790000
    ch_np_exp["best_header_height"] = 790000
    for _cp_e in ch_np_exp.get("comparison_peers", []):
        _cp_e["height"] = 790000; _cp_e["hash_at_tip"] = ch_np_exp["tip_hash"]
    ch_np_exp["observation_bracket"] = {"consistent": True, "end": {"hash": ch_np_exp["tip_hash"], "height": 790000}, "start": {"hash": ch_np_exp["tip_hash"], "height": 790000}}
    add("d25m-k-term-named-party-expired-refuse", ["SL-CONT-005"], "termination", {"chain": ch_np_exp, "contract": c_np_k, "termination": t_np_k}, "REFUSE", "NAME_EXPIRED", "D25-FIX-16: Autonomous named party termination with expired name refuses NAME_EXPIRED (L15881).")
    ch_np_rot = copy.deepcopy(cfx_tk["chain"])
    u_npr = ch_np_rot["names"]["id/alice"]["updates"]
    u_npr.append(_name_upd("id/alice", cfx_tk["_alice_owner_pol"], {"link": {"grant": _kp("d25mk-np-newgr")["xonly"]}}, txid=_h32("d25mk-nprot"), height=u_npr[-1]["confirmed_height"] + 5, prev_txid=u_npr[-1]["txid"], prev_pol=cfx_tk["_alice_owner_pol"]))
    add("d25m-k-term-named-party-role-changed-refuse", ["SL-CONT-005"], "termination", {"chain": ch_np_rot, "contract": c_np_k, "termination": t_np_k}, "REFUSE", "WIRE_SIGNATURE", "D25-FIX-16: Autonomous named party termination after link.grant rotation propagates resolve_role_policy error (L15916).")

    # --- K7: _verify_backing_grant_chain (L18118/18119, L18227, L18363, L18644/18646, L18652, L18768/18769) + verify_federation_disclosure (L21065, L21120, L21290, L21326, L21350) (+22 kills!) ---
    # (a) depth-2 parent.grant_id != root_gid -> kills TOUCHED L18363!
    fx_d2c = rm._delegation_fx()
    gp_c_bgid = copy.deepcopy(fx_d2c["bundle"]["grants"][1]["payload"])
    gp_c_bgid["parent"]["grant_id"] = _flip_hex64(gp_c_bgid["parent"]["grant_id"])
    g_c_bgid = sl.sign_envelope(gp_c_bgid, [fx_d2c["_del_k"]["sk"]])
    gid_c_bgid = sl.object_id(gp_c_bgid)
    itx_c_bgid = fx_d2c["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    fx_d2c["chain"]["txs"][itx_c_bgid]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_c_bgid)).hex()
    fx_d2c["bundle"]["grants"][1] = g_c_bgid
    inv_d2c = sl.sign_envelope({**fx_d2c["invocation"]["payload"], "nonce": _h32("d25mk-d2c-n"), "proof_path": [fx_d2c["invocation"]["payload"]["proof_path"][0], {"grant_id": gid_c_bgid, "issuance_txid": itx_c_bgid}]}, [fx_d2c["_keys"]["agent_req"]["sk"]])
    add("d25m-k-depth2-parent-gid-mismatch-refuse", ["SL-GRNT-003"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_d2c["bundle"], "chain": fx_d2c["chain"], "executor_cfg": fx_d2c["executor_cfg"], "invocation": inv_d2c, "journal": {"journal_id": _h32("d25mk-d2c-j")}}, "REFUSE", "GRANT_NOT_DELEGABLE", "D25-FIX-16: Depth-2 child grant with parent.grant_id != root_gid refuses GRANT_NOT_DELEGABLE (kills L18363).")
    # (b) window_only grant (using agent/brief where require_seal=False!): proof_path with issuance_txid (L18118/18119), exact recency & expiry boundaries (L18644/18646), executor name & key mismatch (L18768/18769)!
    fx_wo = rm._base_invocation_fixture()
    wo_tgt = f"station:{fx_wo['executor_cfg']['name']}:slot1"
    wo_cap = {"action": "agent/brief", "quotas": [{"kind": "seallink/count", "max": "5", "resource": wo_tgt, "unit": "starts", "window": "term"}], "target": wo_tgt}
    wo_args = {"brief_sha256": sl.sha256(b"d25mk-wo-br").hex(), "max_duration_sec": "60", "task_id": "t1"}
    gp_wo = copy.deepcopy(fx_wo["bundle"]["grants"][0]["payload"])
    gp_wo["capabilities"] = [wo_cap]
    gp_wo["revocation"] = {"mode": "window_only"}
    gp_wo["not_after_height"] = gp_wo["not_before_height"] + 12
    g_wo = sl.sign_envelope(gp_wo, [fx_wo["_keys"]["alice_gr"]["sk"]])
    gid_wo = sl.object_id(gp_wo)
    inv_wo_extra = sl.sign_envelope({**fx_wo["invocation"]["payload"], "action": "agent/brief", "arguments": wo_args, "nonce": _h32("d25mk-wo-ex"), "proof_path": [{"grant_id": gid_wo, "issuance_txid": _h32("d25mk-wo-itx")}], "target": wo_tgt}, [fx_wo["_keys"]["agent_req"]["sk"]])
    add("d25m-k-wo-extra-issuance-txid-refuse", ["SL-GRNT-004"], "invocation", {"allow_window_only": True, "bundle": {**fx_wo["bundle"], "grants": [g_wo]}, "chain": copy.deepcopy(fx_wo["chain"]), "executor_cfg": fx_wo["executor_cfg"], "invocation": inv_wo_extra, "journal": {"journal_id": _h32("d25mk-wo1")}}, "REFUSE", "WIRE_MEMBER", "D25-FIX-16: window_only grant with issuance_txid in proof_path refuses WIRE_MEMBER (L18118/18119).")
    inv_wo_ok = sl.sign_envelope({**fx_wo["invocation"]["payload"], "action": "agent/brief", "arguments": wo_args, "nonce": _h32("d25mk-wo-ok"), "proof_path": [{"grant_id": gid_wo}], "target": wo_tgt}, [fx_wo["_keys"]["agent_req"]["sk"]])
    add("d25m-k-wo-bad-exec-name-refuse", ["SL-GRNT-002"], "invocation", {"allow_window_only": True, "bundle": {**fx_wo["bundle"], "grants": [g_wo]}, "chain": copy.deepcopy(fx_wo["chain"]), "executor_cfg": {**fx_wo["executor_cfg"], "name": "id/wrong-exec"}, "invocation": inv_wo_ok, "journal": {"journal_id": _h32("d25mk-wo2")}}, "REFUSE", "GRANT_EXECUTOR_MISMATCH", "D25-FIX-16: window_only grant with mismatched executor.name refuses GRANT_EXECUTOR_MISMATCH at L18768/18769.")
    add("d25m-k-wo-bad-exec-key-refuse", ["SL-GRNT-002"], "invocation", {"allow_window_only": True, "bundle": {**fx_wo["bundle"], "grants": [g_wo]}, "chain": copy.deepcopy(fx_wo["chain"]), "executor_cfg": {**fx_wo["executor_cfg"], "key": _kp("d25mk-wobadk")["xonly"]}, "invocation": inv_wo_ok, "journal": {"journal_id": _h32("d25mk-wo3")}}, "REFUSE", "GRANT_EXECUTOR_MISMATCH", "D25-FIX-16: window_only grant with mismatched executor.key refuses GRANT_EXECUTOR_MISMATCH at L18768/18769.")
    # Exact recency_k=432 AND exact expiry target_h + 36000 on window_only -> ADMIT (kills L18644 & L18646!)
    fx_wob = rm._base_invocation_fixture()
    al_th_b = fx_wob["chain"]["names"]["id/alice"]["updates"][-1]["confirmed_height"]
    na_wob = al_th_b + 36000
    nb_wob = na_wob - 12
    rb_hb = nb_wob - 432
    rb_b = _h32("d25mk-wob-rb")
    fx_wob["chain"]["tip_height"] = nb_wob + 2
    fx_wob["chain"]["tip_hash"] = _h32("d25mk-wob-tip")
    fx_wob["chain"]["best_header_height"] = nb_wob + 2
    for _cp_w in fx_wob["chain"].get("comparison_peers", []):
        _cp_w["height"] = nb_wob + 2; _cp_w["hash_at_tip"] = fx_wob["chain"]["tip_hash"]
    fx_wob["chain"]["blocks"][fx_wob["chain"]["tip_hash"]] = nb_wob + 2
    fx_wob["chain"]["observation_bracket"] = {"consistent": True, "end": {"hash": fx_wob["chain"]["tip_hash"], "height": nb_wob + 2}, "start": {"hash": fx_wob["chain"]["tip_hash"], "height": nb_wob + 2}}
    fx_wob["chain"]["blocks"][rb_b] = rb_hb
    # Keep agent & mail-host-a unexpired at nb_wob + 2!
    for nm_keep in ("id/agent-bob", "id/mail-host-a"):
        if nm_keep in fx_wob["chain"]["names"]:
            u_kp = fx_wob["chain"]["names"][nm_keep]["updates"]
            pol_keep = u_kp[-1]["owner_policy"]
            u_kp.append({"confirmed_height": nb_wob - 100, "op": "NAME_UPDATE", "output_script_hex": u_kp[-1]["output_script_hex"], "owner_policy": pol_keep, "prev_input": {"sighash_bytes": [1], "txid": u_kp[-1]["txid"], "vout": 0, "witness_policy": pol_keep}, "txid": _h32(f"d25mk-wob-{nm_keep}"), "vout": 0})
    gp_wob = copy.deepcopy(fx_wob["bundle"]["grants"][0]["payload"])
    gp_wob["capabilities"] = [wo_cap]
    gp_wob["revocation"] = {"mode": "window_only"}
    gp_wob["recent_block"] = rb_b
    gp_wob["not_before_height"] = nb_wob
    gp_wob["not_after_height"] = na_wob
    g_wob = sl.sign_envelope(gp_wob, [fx_wob["_keys"]["alice_gr"]["sk"]])
    inv_wob = sl.sign_envelope({**fx_wob["invocation"]["payload"], "action": "agent/brief", "arguments": wo_args, "nonce": _h32("d25mk-wob-n"), "proof_path": [{"grant_id": sl.object_id(gp_wob)}], "target": wo_tgt}, [fx_wob["_keys"]["agent_req"]["sk"]])
    ecfg_wob = {**fx_wob["executor_cfg"], "station_slot_bindings": {wo_tgt: [{"name": "id/alice", "owner_policy": fx_wob["_alice_owner_pol"], "registration": fx_wob["_alice_reg"]}]}}
    add("d25m-k-wo-exact-recency-and-expiry-admit", ["SL-GRNT-004"], "invocation", {"allow_window_only": True, "bundle": {**fx_wob["bundle"], "grants": [g_wob]}, "chain": fx_wob["chain"], "executor_cfg": ecfg_wob, "invocation": inv_wob, "journal": {"journal_id": _h32("d25mk-wob-j")}, "raw_brief_hex": b"d25mk-wo-br".hex()}, "ADMIT", None, "D25-FIX-16: window_only grant at exact recency_k=432 and exact name-expiry ceiling admits (kills L18644 & L18646).")
    # (c) L18652 (or->and): revocable grant with SPENT seal + matching executor.name + WRONG executor.key -> GRANT_EXECUTOR_MISMATCH (NOT SEAL_SPENT!)
    fx_eksp = rm._base_invocation_fixture()
    s_ek = fx_eksp["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
    sp_ek = _h32("d25mk-eksp-tx")
    fx_eksp["chain"]["txs"][s_ek["txid"]]["outputs"]["0"]["spent_by_txid"] = sp_ek
    fx_eksp["chain"]["txs"][sp_ek] = {"confirmed_height": 749995, "inputs": [rm.make_policy_input(s_ek["txid"], 0, s_ek["script_policy"])], "outputs": {}}
    add("d25m-k-revoc-spent-seal-wrong-exec-key-refuse", ["SL-GRNT-002"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_eksp["bundle"], "chain": fx_eksp["chain"], "executor_cfg": {**fx_eksp["executor_cfg"], "key": _kp("d25mk-eksp-badk")["xonly"]}, "expect_zero_closures": True, "invocation": fx_eksp["invocation"], "journal": {"journal_id": _h32("d25mk-eksp-j")}}, "REFUSE", "GRANT_EXECUTOR_MISMATCH", "D25-FIX-16: revocable grant with spent seal and wrong executor.key refuses GRANT_EXECUTOR_MISMATCH before seal evaluation (kills L18652).")
    # (d) L18227 & L21065: guardian_approvals grant with iss_pin == superseded B_1 (id/alice-v1) when effective_binding is B_2 (id/alice-v2) -> ORIGIN_BINDING_INVALID!
    of_wk = bd11._build_autonomous_origin_rebind_fixture("d25mk-b1mis")
    ch_wk = copy.deepcopy(of_wk["chain"])
    fx_wk = rm._base_invocation_fixture()
    b1_pin_k = {"name": "id/alice-v1", "owner_policy": of_wk["_b1_pol"], "registration": of_wk["origin_bundle"]["name_binding"]["registration"]}
    pb_wo = _kp("d25mk-wpbo"); pb_wp = {"kind": "key", "pk": pb_wo["comp"]}; pb_wr = {"txid": _h32("d25mk-wpbr"), "vout": 0}
    ch_wk["names"]["id/peer-b"] = sv.make_name_history("id/peer-b", pb_wr, pb_wp, {"link": {"grant": _kp("d25mk-wpbg")["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    gp_wk = copy.deepcopy(fx_wk["bundle"]["grants"][0]["payload"])
    gp_wk["issuer"] = b1_pin_k
    gp_wk["guardian_context"] = {"event_class": "effect_grant", "origin_id": of_wk["_oid"], "revision": 1, "ward_name": "id/alice-v1"}
    gp_wk["not_before_height"] = ch_wk["tip_height"]
    gp_wk["not_after_height"] = ch_wk["tip_height"] + 100
    gp_wk["recent_block"] = ch_wk["tip_hash"]
    def _mk_ga_k(p_ga: dict[str, Any], gname: str, k_ga: dict[str, Any]) -> list[dict[str, Any]]:
        return [{"guardian_name": gname, "revision": 1, "signatures": {"policy": {"m": 1, "pks": [k_ga["xonly"]]}, "sigs": [{"pk": k_ga["xonly"], "sig": sl.schnorr_sign(sl.guardian_approval_digest(p_ga, 1, gname), k_ga["sk"])}]}, "slot": 1}]
    g_wk = {"guardian_approvals": _mk_ga_k(gp_wk, "id/alice-v1", of_wk["_b1_gr"]), "payload": gp_wk}
    itx_wk = fx_wk["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    tx_wk_b = copy.deepcopy(fx_wk["chain"]["txs"][itx_wk])
    tx_wk_b["confirmed_height"] = ch_wk["tip_height"] - 5; tx_wk_b.pop("block_hash", None)
    ch_wk_i = copy.deepcopy(ch_wk); ch_wk_i["txs"][itx_wk] = {**tx_wk_b, "opreturn_hex": sl.encode_opreturn(0x01, _issuance_digest(g_wk)).hex()}
    inv_wk = sl.sign_envelope({**fx_wk["invocation"]["payload"], "nonce": _h32("d25mk-wkn"), "proof_path": [{"grant_id": sl.object_id(gp_wk), "issuance_txid": itx_wk}]}, [fx_wk["_keys"]["agent_req"]["sk"]])
    add("d25m-k-inv-ward-name-mismatch-refuse", ["SL-ORIG-005"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": {**fx_wk["bundle"], "grants": [g_wk], "origin_bundle": of_wk["origin_bundle"]}, "chain": ch_wk_i, "executor_cfg": fx_wk["executor_cfg"], "invocation": inv_wk, "journal": {"journal_id": _h32("d25mk-wkj")}, "trusted_origin_issuer_pins": of_wk["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_BINDING_INVALID", "D25-FIX-16: Invocation guardian_approvals grant citing superseded B_1 when effective_binding is B_2 refuses ORIGIN_BINDING_INVALID (L18227).")
    gp_wkf = copy.deepcopy(gp_wk)
    gp_wkf["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mail/read", "unit": "count", "window": "term"}]
    gp_wkf["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": pb_wp, "registration": pb_wr}
    g_wkf = {"guardian_approvals": _mk_ga_k(gp_wkf, "id/alice-v1", of_wk["_b1_gr"]), "payload": gp_wkf}
    ch_wk_f = copy.deepcopy(ch_wk); ch_wk_f["txs"][itx_wk] = {**tx_wk_b, "opreturn_hex": sl.encode_opreturn(0x01, _issuance_digest(g_wkf)).hex()}
    add("d25m-k-fed-ward-name-mismatch-refuse", ["SL-SERV-004", "SL-ORIG-005"], "federation", {"chain": ch_wk_f, "grant": g_wkf, "journal": {"journal_id": _h32("d25mk-wkfj")}, "peer_ctx": {"issuance_txid": itx_wk, "origin_bundle": of_wk["origin_bundle"], "peer_id": "id/peer-b", "phase": "screening"}, "policy": {"local_executor_key": gp_wkf["executor"]["key"], "local_executor_name": gp_wkf["executor"]["name"], "max_screening_cap": 10, "trust_root_pin": b1_pin_k, "trusted_peers": ["id/peer-b"]}, "trusted_origin_issuer_pins": of_wk["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_BINDING_INVALID", "D25-FIX-16: Federation guardian_approvals grant citing superseded B_1 when effective_binding is B_2 refuses ORIGIN_BINDING_INVALID (L21065).", module="federated-screening")
    # (e) Federation L21120 (bad sig on non-ward), L21290/L21326/L21350 (peer_id != recipient.name, untrusted peer, excess cap)!
    fx_fk = rm._base_invocation_fixture()
    al_pin_fk = {"name": "id/alice", "owner_policy": fx_fk["_alice_owner_pol"], "registration": fx_fk["_alice_reg"]}
    fx_fk["chain"]["names"]["id/peer-b"] = sv.make_name_history("id/peer-b", pb_wr, pb_wp, {"link": {"grant": _kp("d25mk-fpbg")["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    gp_fk = copy.deepcopy(fx_fk["bundle"]["grants"][0]["payload"])
    gp_fk["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mail/read", "unit": "count", "window": "term"}]
    gp_fk["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": pb_wp, "registration": pb_wr}
    g_fk_ok = sl.sign_envelope(gp_fk, [fx_fk["_keys"]["alice_gr"]["sk"]])
    g_fk_bad = sl.sign_envelope(gp_fk, [_kp("d25mk-fbad")["sk"]])
    itx_fk = fx_fk["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    ch_fk_ok = copy.deepcopy(fx_fk["chain"]); ch_fk_ok["txs"][itx_fk]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_fk_ok)).hex()
    ch_fk_bad = copy.deepcopy(fx_fk["chain"]); ch_fk_bad["txs"][itx_fk]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_fk_bad)).hex()
    pol_fk = {"local_executor_key": gp_fk["executor"]["key"], "local_executor_name": gp_fk["executor"]["name"], "max_screening_cap": 10, "trust_root_pin": al_pin_fk, "trusted_peers": ["id/peer-b"]}
    add("d25m-k-fed-badsig-refuse", ["SL-SERV-004"], "federation", {"chain": ch_fk_bad, "grant": g_fk_bad, "journal": {"journal_id": _h32("d25mk-fk1")}, "peer_ctx": {"issuance_txid": itx_fk, "peer_id": "id/peer-b", "phase": "screening"}, "policy": pol_fk}, "REFUSE", "WIRE_SIGNATURE", "D25-FIX-16: Federation grant signed by unauthorized key refuses WIRE_SIGNATURE (L21120).", module="federated-screening")
    add("d25m-k-fed-peer-rcpt-mismatch-refuse", ["SL-SERV-004"], "federation", {"chain": copy.deepcopy(ch_fk_ok), "grant": g_fk_ok, "journal": {"journal_id": _h32("d25mk-fk2")}, "peer_ctx": {"issuance_txid": itx_fk, "peer_id": "id/peer-c", "phase": "screening"}, "policy": {**pol_fk, "trusted_peers": ["id/peer-b", "id/peer-c"]}, }, "REFUSE", "FEDERATION_POLICY_DENIED", "D25-FIX-16: Federation grant where peer_id != recipient.name refuses FEDERATION_POLICY_DENIED (L21326/L21350).", module="federated-screening")
    add("d25m-k-fed-excess-cap-refuse", ["SL-SERV-004"], "federation", {"chain": copy.deepcopy(ch_fk_ok), "grant": g_fk_ok, "journal": {"journal_id": _h32("d25mk-fk3")}, "peer_ctx": {"issuance_txid": itx_fk, "peer_id": "id/peer-b", "phase": "screening"}, "policy": {**pol_fk, "max_screening_cap": 2}}, "REFUSE", "FEDERATION_POLICY_DENIED", "D25-FIX-16: Federation screening grant exceeding max_screening_cap refuses FEDERATION_POLICY_DENIED (L21290/L21350).", module="federated-screening")


def _add_sec_l_touched_closure(add: Callable[..., None]) -> None:
    """Section L: 13 ultra-compact vectors closing >=82% touched-line mutation coverage vs 58ab5b5."""
    # L1: verify_wire_bytes L2277 (untyped ClauseObject with LF in text + forbidden control char '\t' in title -> WIRE_STRING, kills and->or!)
    add(
        "d25m-l-wire-clause-lf-plus-tab-refuse",
        ["SL-WIRE-001", "SL-CONT-002"], "raw_wire",
        {"allow_untyped": True, "raw_bytes_hex": b'{"text":"a\\nb","title":"c\\td"}'.hex()},
        "REFUSE", "WIRE_STRING",
        "D25-FIX-16: Untyped ClauseObject with LF in text and forbidden tab in title refuses WIRE_STRING (kills L2277 and->or).",
    )

    # L2: verify_auth_upgrade L5239 (FIDO2 with non-Namecoin, non-origin expected_service_id + expected_rp_id -> AUTH_CHALLENGE_INVALID!)
    fx_l2 = rm._base_invocation_fixture()
    now_l2 = fx_l2["chain"]["now"]
    al_pin_l2 = {"name": "id/alice", "owner_policy": fx_l2["_alice_owner_pol"], "registration": fx_l2["_alice_reg"]}
    f2_sk_l2 = sl.sha256(b"d25ml-f2-sk")
    f2_pk_l2 = sl.ed25519_pubkey(f2_sk_l2)
    f2_seal_tx = _h32("d25ml-f2-stx")
    f2_spol = {"kind": "key", "pk": _kp("d25ml-f2-sp")["comp"]}
    ah_l2, ap_l2 = rm.make_salted_auth_set("id/alice", [{"alg": "fido2-eddsa", "key": f2_pk_l2, "label": "k1", "owner": "id/alice", "presence": "up", "rp_id": "example.org", "seal": {"script_policy": f2_spol, "txid": f2_seal_tx, "vout": 0}}])
    man_l2 = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(ah_l2)}}, "type": "seallink-manifest/1"}
    ch_l2 = copy.deepcopy(fx_l2["chain"])
    ch_l2["txs"][f2_seal_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(f2_spol), "value_sat": 10000}}}
    ch_l2["names"]["id/alice"] = sv.make_name_history("id/alice", fx_l2["_alice_reg"], fx_l2["_alice_owner_pol"], {"link": {"grant": fx_l2["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(man_l2), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    n_l2 = _h32("d25ml-au-n")
    au_l2_p = {"account_id": "acct-1", "auth_alg": "fido2-eddsa", "auth_pubkey": f2_pk_l2, "expires_at": now_l2 + 60, "firstupdate_txid": fx_l2["_alice_reg"]["txid"], "genesis": GENESIS_MAIN, "issued_at": now_l2 - 5, "name": "id/alice", "network": "main", "nonce": n_l2, "rp_id": "example.org", "service_id": "svc-bad", "type": "seallink-auth-upgrade/1"}
    au_l2 = sl.sign_envelope(au_l2_p, [f2_sk_l2], alg="fido2-eddsa", rp_id="example.org", origin="https://example.org", fido2_flags=0x01)
    add(
        "d25m-l-au-fido2-non-namecoin-service-id-refuse",
        ["SL-IDEN-005", "SL-WIRE-012"], "auth_upgrade",
        {
            "auth_proof": ap_l2[0], "chain": ch_l2, "expected_account_id": "acct-1",
            "expected_provisional_auth_alg": "fido2-eddsa", "expected_provisional_auth_pubkey": f2_pk_l2,
            "expected_provisional_rp_id": "example.org", "expected_rp_id": "example.org", "expected_service_id": "svc-bad",
            "journal": {"auth_nonces": {n_l2: {"expires_at": now_l2 + 60, "issued_at": now_l2 - 5, "purpose": "auth-upgrade", "service_id": "svc-bad", "used": False}}, "journal_id": _h32("d25ml-au-j")},
            "manifests": {sl.content_addr(man_l2): man_l2}, "upgrade": au_l2,
        },
        "REFUSE", "AUTH_CHALLENGE_INVALID",
        "D25-FIX-16 (H04): auth_upgrade FIDO2 with non-origin, non-Namecoin service_id refuses AUTH_CHALLENGE_INVALID even when expected_rp_id is pinned (kills L5239).",
        module="webauthn-fido2",
    )

    # L3: _first_role_change_height L3949 (k_old_gr -> alice_gr at EXACT uh == recent_block_height -> ADMIT!)
    fx_l3 = rm._base_invocation_fixture()
    k_old_gr = _kp("d25ml-oldgr")
    rb_l3 = fx_l3["bundle"]["grants"][0]["payload"]["recent_block"]
    rb_h3 = fx_l3["chain"]["blocks"][rb_l3]
    u_al_l3 = fx_l3["chain"]["names"]["id/alice"]["updates"]
    orig_osh_l3 = u_al_l3[-1]["output_script_hex"]
    # Replace updates[1] (h=749000) with k_old_gr, then rotate to alice_gr at EXACT uh == rb_h3!
    u_al_l3[1]["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(fx_l3["_alice_owner_pol"])), name=b"id/alice", value=sl.jcs_encode({"link": {"grant": k_old_gr["xonly"]}})).hex()
    u_al_l3.append({"block_hash": rb_l3, "confirmed_height": rb_h3, "op": "NAME_UPDATE", "output_script_hex": orig_osh_l3, "owner_policy": fx_l3["_alice_owner_pol"], "prev_input": {"sighash_bytes": [1], "txid": u_al_l3[1]["txid"], "vout": 0, "witness_policy": fx_l3["_alice_owner_pol"]}, "txid": _h32("d25ml-rrot-eq"), "vout": 0})
    add("d25m-l-inv-role-rotate-at-exact-recent-block-admit", ["SL-IDEN-008"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_l3["bundle"], "chain": fx_l3["chain"], "executor_cfg": fx_l3["executor_cfg"], "invocation": fx_l3["invocation"], "journal": {"journal_id": _h32("d25ml-rrot-j")}}, "ADMIT", None, "D25-FIX-16: Invocation whose issuer rotated link.grant to grant signer at exact uh == recent_block_height admits cleanly (kills L3949).")

    # L4: _join_warm_tea L10720, L10722, L10828 (L_2 verified with warm journal head on L_1 == TEA(L_1) + closure on ancestor L_0 behind TEA!)
    pt_l = bd25._build_3epoch_pre_tea_fixture("d25ml-wt")
    tea_l1_l = {
        "ancestor_log_ids": [pt_l["l0_id"]],
        "checkpoint_state_id": sl.checkpoint_state_id(pt_l["l1_cp2"]["payload"]),
        "checkpoint_txid": pt_l["l1_cp2_tx"],
        "checkpoints_root": pt_l["l1_cp2"]["payload"]["checkpoints_root"],
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": copy.deepcopy(pt_l["l1_cp2"]["payload"]["genesis_seal_outpoint"]),
        "handover_next_policy": pt_l["seal_pol"], "handover_next_vout": 1,
        "issuer_name": pt_l["iss_name"], "issuer_registration": pt_l["iss_reg"],
        "log_id": pt_l["l1_id"], "log_root_height": 749000,
        "predecessor_log_id": pt_l["l0_id"], "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": pt_l["l0_id"], "seq": 2, "terminal": True,
    }
    lh_l1_l = {
        "block_hash": pt_l["chain"]["txs"][pt_l["l1_cp2_tx"]]["block_hash"],
        "checkpoint_id": sl.content_addr(pt_l["l1_cp2"]), "checkpoint_object_id": sl.object_id(pt_l["l1_cp2"]["payload"]),
        "checkpoint_state_id": sl.checkpoint_state_id(pt_l["l1_cp2"]["payload"]), "checkpoint_txid": pt_l["l1_cp2_tx"],
        "checkpoints_peaks": [sl.ckpt_leaf(1, sl.checkpoint_state_id(pt_l["l1_cp1"]["payload"])).hex()],
        "checkpoints_root": pt_l["l1_cp2"]["payload"]["checkpoints_root"], "confirmed_height": 749260,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
        "handover_next_outpoint": {"txid": pt_l["l1_cp2_tx"], "vout": 1}, "handover_next_policy": pt_l["seal_pol"],
        "issuer_name": pt_l["iss_name"], "issuer_registration": pt_l["iss_reg"],
        "log_id": pt_l["l1_id"], "log_root_height": 749000, "max_seq": 2,
        "predecessor_log_id": pt_l["l0_id"], "role": "cred", "root_log_id": pt_l["l0_id"], "terminal": True,
    }
    add("d25m-l-warm-tea-matching-lrh-admit", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(pt_l["chain"]), "checkpoint": pt_l["l2_cp1"], "checkpoint_txid": pt_l["l2_cp1_tx"], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_l1_l, "kind": "log-head"}], "journal_id": _h32("d25ml-wt1")}, "trusted_epoch_anchor": copy.deepcopy(tea_l1_l)}, "ADMIT", None, "D25-FIX-16: Warm journal head on L1 matching TEA(L1) with equal log_root_height admits L2 cleanly (kills L10722 and->or).")
    add("d25m-l-warm-tea-closure-behind-tea-refuse", ["SL-CONT-012", "SL-CONT-013"], "log_checkpoint", {"chain": copy.deepcopy(pt_l["chain"]), "checkpoint": pt_l["l2_cp1"], "checkpoint_txid": pt_l["l2_cp1_tx"], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_l1_l, "kind": "log-head"}, {"body": {"cause": "LOG_COMPROMISED", "observed_at": pt_l["chain"]["now"] - 5, "observed_height": 749990, "subject": {"log_id": pt_l["l0_id"], "role": "cred", "subject_kind": "log"}}, "kind": "closure"}], "journal_id": _h32("d25ml-wt2")}, "trusted_epoch_anchor": copy.deepcopy(tea_l1_l)}, "REFUSE", "LOG_COMPROMISED", "D25-FIX-16: Warm journal head on L1 matching TEA(L1) enforces LOG_COMPROMISED closure on ancestor L0 behind TEA (kills L10720 & L10828).")

    # L5: _valid_consistency_proof L12221 (same-seq cp2 == ex_max_seq=2 with superfluous identity head_consistency_proof -> CHAIN_FRAME_INVALID!)
    log4_l = bd22._mk_4cp_log("d25ml-sp", "notary", None)
    lh_cp2_l = {
        "block_hash": log4_l["chain"]["txs"][log4_l["cp_txs"][1]]["block_hash"],
        "checkpoint_id": sl.content_addr(log4_l["cps"][1]), "checkpoint_object_id": sl.object_id(log4_l["cps"][1]["payload"]),
        "checkpoint_state_id": sl.checkpoint_state_id(log4_l["cps"][1]["payload"]), "checkpoint_txid": log4_l["cp_txs"][1],
        "checkpoints_peaks": [sl.ckpt_leaf(1, sl.checkpoint_state_id(log4_l["cps"][0]["payload"])).hex()],
        "checkpoints_root": log4_l["cps"][1]["payload"]["checkpoints_root"], "confirmed_height": log4_l["cp_hs"][1],
        "cumulative_entries_count": log4_l["cps"][1]["payload"]["cumulative_entries_count"],
        "denials_root": log4_l["cps"][1]["payload"]["denials_root"],
        "issuer_name": log4_l["iss_name"], "issuer_registration": log4_l["iss_reg"],
        "log_id": log4_l["log_id"], "log_root_height": log4_l["cp_hs"][0], "max_seq": 2,
        "next_log_outpoint": {"txid": log4_l["cp_txs"][1], "vout": 1}, "next_log_policy": log4_l["seal_pol"], "role": "notary", "root_log_id": log4_l["log_id"], "terminal": False,
    }
    add("d25m-l-cp-superfluous-cons-same-seq-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": copy.deepcopy(log4_l["chain"]), "checkpoint": log4_l["cps"][1], "checkpoint_txid": log4_l["cp_txs"][1], "head_consistency_proof": {"first": 1, "hashes": [], "second": 1}, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"body": lh_cp2_l, "kind": "log-head"}], "journal_id": _h32("d25ml-sp-j")}}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (C-08): Superfluous identity head_consistency_proof on same-seq replay (p.seq == ex_max_seq) refuses CHAIN_FRAME_INVALID (kills L12221 >->>>=).")

    # L6: _verify_log_tracked_item L13586 (is_cp_head with ctx_pred_dr), L13679 (cp_p_pre role mismatch), L13690 (same-TEA-epoch non-head item without ctx_pred_dr -> ADMIT!)
    ctx_l_head = {
        "batch_proof": pt_l["bproof"], "checkpoint": pt_l["l1_cp2"], "checkpoint_txid": pt_l["l1_cp2_tx"],
        "predecessor_chain": [{"checkpoint": pt_l["l0_cp1"], "checkpoint_txid": pt_l["l0_cp1_tx"]}],
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "smt_proof": pt_l["log_ctx"]["smt_proof"],
    }
    add("d25m-l-cred-head-with-ctx-pdr-refuse", ["SL-CONT-012"], "credential", {"chain": copy.deepcopy(pt_l["chain"]), "credential": pt_l["cred"], "log_ctx": ctx_l_head}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (FORK #1): Head-checkpoint credential carrying forbidden predecessor_terminal_denials_root refuses CHAIN_FRAME_INVALID (kills L13586).")
    cp_bad_role_p = {**pt_l["l1_cp2"]["payload"], "role": "notary"}
    cp_bad_role = sl.sign_envelope(cp_bad_role_p, [pt_l["k_role"]["sk"]])
    add("d25m-l-cred-cp-role-mismatch-refuse", ["SL-CONT-012"], "credential", {"chain": copy.deepcopy(pt_l["chain"]), "credential": pt_l["cred"], "log_ctx": {**pt_l["log_ctx"], "checkpoint": cp_bad_role}, "trusted_epoch_anchor": copy.deepcopy(pt_l["tea_l2"])}, "REFUSE", "CHAIN_FRAME_INVALID", "D25-FIX-16 (FORK #1): Non-head credential whose checkpoint carries wrong role refuses CHAIN_FRAME_INVALID before pre-TEA branch (kills L13679).")
    # Same-TEA-epoch (L_2 seq=2 item under TEA=L_2 seq=1, head=L_2 seq=3) -> is_pre_tea_item MUST be False (kills L13690 and->or!)
    ch_l2e = copy.deepcopy(pt_l["chain"])
    cred_l2e = sl.sign_envelope({**pt_l["cred"]["payload"], "log_id": pt_l["l2_id"], "issued_at": ch_l2e["now"] - 5}, [pt_l["k_role"]["sk"]])
    edig_l2e = sl.log_entry_digest(0x01, sl.content_addr(cred_l2e))
    broot_l2e, bpfs_l2e = sl.build_merkle_tree([edig_l2e])
    l2_cp1_sid = sl.checkpoint_state_id(pt_l["l2_cp1"]["payload"])
    l2_cp2_tx = _h32("d25ml-l2-cp2")
    l2_cp2_p = {
        "batch_count": 1, "batch_root": broot_l2e, "checkpoints_root": sl.ckpt_leaf(1, l2_cp1_sid).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": copy.deepcopy(pt_l["l2_cp1"]["payload"]["genesis_seal_outpoint"]),
        "issuer": copy.deepcopy(pt_l["l2_cp1"]["payload"]["issuer"]), "log_id": pt_l["l2_id"], "network": "main",
        "next_log_policy": pt_l["seal_pol"], "next_log_vout": 1,
        "predecessor_log_id": pt_l["l1_id"], "prev_checkpoint_id": l2_cp1_sid,
        "prev_log_outpoint": {"txid": pt_l["l2_cp1_tx"], "vout": 1}, "role": "cred", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    l2_cp2 = sl.sign_envelope(l2_cp2_p, [pt_l["k_role"]["sk"]])
    l2_cp2_sid = sl.checkpoint_state_id(l2_cp2_p)
    l2_cp3_tx = _h32("d25ml-l2-cp3")
    l2_cr3 = sl.rfc9162_mth([sl.ckpt_leaf(1, l2_cp1_sid), sl.ckpt_leaf(2, l2_cp2_sid)]).hex()
    l2_cp3_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": l2_cr3,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": copy.deepcopy(pt_l["l2_cp1"]["payload"]["genesis_seal_outpoint"]),
        "issuer": copy.deepcopy(pt_l["l2_cp1"]["payload"]["issuer"]), "log_id": pt_l["l2_id"], "network": "main",
        "next_log_policy": pt_l["seal_pol"], "next_log_vout": 1,
        "predecessor_log_id": pt_l["l1_id"], "prev_checkpoint_id": l2_cp2_sid,
        "prev_log_outpoint": {"txid": l2_cp2_tx, "vout": 1}, "role": "cred", "seq": 3, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    l2_cp3 = sl.sign_envelope(l2_cp3_p, [pt_l["k_role"]["sk"]])
    ch_l2e["txs"][pt_l["l2_cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = l2_cp2_tx
    ch_l2e["txs"][l2_cp2_tx] = {"confirmed_height": 749310, "inputs": [rm.make_policy_input(pt_l["l2_cp1_tx"], 1, pt_l["seal_pol"])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_cp2)).hex(), "outputs": {"1": {"script_pubkey_hex": pt_l["seal_spk"], "spent_by_txid": l2_cp3_tx, "value_sat": 1000}}}
    ch_l2e["txs"][l2_cp3_tx] = {"confirmed_height": 749320, "inputs": [rm.make_policy_input(l2_cp2_tx, 1, pt_l["seal_pol"])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_cp3)).hex(), "outputs": {"1": {"script_pubkey_hex": pt_l["seal_spk"], "value_sat": 1000}}}
    l2_leaves = [sl.ckpt_leaf(1, l2_cp1_sid), sl.ckpt_leaf(2, l2_cp2_sid)]
    add(
        "d25m-l-cred-same-tea-epoch-seq2-under-seq3-admit",
        ["SL-CONT-012"], "credential",
        {
            "chain": ch_l2e, "credential": cred_l2e,
            "log_ctx": {
                "batch_proof": bpfs_l2e[edig_l2e], "checkpoint": l2_cp2, "checkpoint_txid": l2_cp2_tx,
                "checkpoints_proof": sl.rfc9162_inclusion_proof(l2_leaves, 1),
                "head_checkpoint": l2_cp3, "head_checkpoint_txid": l2_cp3_tx,
                "head_inclusion_proof": sl.rfc9162_inclusion_proof(l2_leaves, 0),
                "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(cred_l2e['payload'])}|*"),
            },
            "trusted_epoch_anchor": copy.deepcopy(pt_l["tea_l2"]),
        },
        "ADMIT", None,
        "D25-FIX-16 (FORK #1): Same-TEA-epoch credential at seq=2 under head seq=3 admits without predecessor_terminal_denials_root (kills L13690 and->or).",
    )

    # L7: FORK #4 admit_and_reserve L17503 & append L1635 (starts max=2 + messages max=0 -> 2 halts BOTH ADMIT!)
    fx_l7 = rm._contract_fx()
    cfg_l7 = fx_l7["bundle"]["contract"]["config_sha256"]
    fx_l7["executor_cfg"]["runtime_config_sha256"] = cfg_l7
    fx_l7["executor_cfg"]["actions"] = ["agent/session"]
    cap_l7 = {
        "action": "agent/session",
        "quotas": [
            {"kind": "seallink/count", "max": "2", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"},
            {"kind": "seallink/duration", "max": "0", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"},
        ],
        "target": "station:id/station-a:slot1",
    }
    cl_l7 = {"machine_terms": {"capabilities": [cap_l7]}, "text": "Session terms starts=2 messages=0"}
    cl_l7_s = _h32("d25ml-f4-s")
    c_l7 = copy.deepcopy(fx_l7["bundle"]["contract"])
    c_l7["clause_commitments"] = [sl.clause_commit(cl_l7_s, cl_l7)]
    c_l7["machine_clause_indices"] = [0]
    cid_l7 = sl.object_id(c_l7)
    a1_l7 = sl.sign_envelope({**fx_l7["bundle"]["contract_assents"][0]["payload"], "nonce": _h32("d25ml-f4-a1"), "target_id": cid_l7}, [fx_l7["_keys"]["alice_gr"]["sk"]])
    a2_l7 = sl.sign_envelope({**fx_l7["bundle"]["contract_assents"][1]["payload"], "nonce": _h32("d25ml-f4-a2"), "target_id": cid_l7}, [fx_l7["_keys"]["agent_req"]["sk"]])
    fx_l7["bundle"]["contract"] = c_l7; fx_l7["bundle"]["contract_assents"] = [a1_l7, a2_l7]
    fx_l7["bundle"]["disclosed_clauses"] = {"0": {"clause": cl_l7, "salt_hex": cl_l7_s}}
    rm.attach_assent_anchors(fx_l7["chain"], fx_l7["bundle"], [a1_l7, a2_l7], anchor_height=749500, tag="d25ml-f4")
    gp_l7 = copy.deepcopy(fx_l7["bundle"]["grants"][0]["payload"]); gp_l7["capabilities"] = [cap_l7]; gp_l7["contract_id"] = cid_l7
    rm._reanchor_grant(fx_l7, gp_l7); rm.normalize_chain_fixture(fx_l7["chain"], upgrade_witness_w=True)
    inv_l7_1 = sl.sign_envelope({**fx_l7["invocation"]["payload"], "action": "agent/session", "arguments": {"config_sha256": cfg_l7, "op": "halt", "session_slot": "slot1"}, "nonce": _h32("d25ml-f4-n1"), "target": "station:id/station-a:slot1"}, [fx_l7["_keys"]["agent_req"]["sk"]])
    inv_l7_2 = sl.sign_envelope({**fx_l7["invocation"]["payload"], "action": "agent/session", "arguments": {"config_sha256": cfg_l7, "op": "halt", "session_slot": "slot1"}, "nonce": _h32("d25ml-f4-n2"), "target": "station:id/station-a:slot1"}, [fx_l7["_keys"]["agent_req"]["sk"]])
    add(
        "d25m-l-fork4-starts2-msgs0-two-halts-admit",
        ["SL-GRNT-006", "SL-GRNT-008"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d25ml-f4-j")},
            "steps": [
                {"bundle": fx_l7["bundle"], "chain": copy.deepcopy(fx_l7["chain"]), "executor_cfg": fx_l7["executor_cfg"], "invocation": inv_l7_1, "kind": "invocation", "label": "halt-1-admit", "want_verdict": "ADMIT"},
                {"bundle": fx_l7["bundle"], "chain": copy.deepcopy(fx_l7["chain"]), "executor_cfg": fx_l7["executor_cfg"], "invocation": inv_l7_2, "kind": "invocation", "label": "halt-2-admit", "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT", None,
        "D25-FIX-16 (FORK #4): agent/session with starts max=2 and messages max=0 admits 2 halts cleanly (kills L1635 & L17503 and->or).",
    )

    # L8: _match_capability_where L17619 (mail/read arguments.max_bytes with non-uint64 actual_message_meta.size_bytes -> INVOKE_CONSTRAINT_FAILED!)
    fx_l8 = rm._base_invocation_fixture()
    inv_l8 = sl.sign_envelope({**fx_l8["invocation"]["payload"], "arguments": {**fx_l8["invocation"]["payload"]["arguments"], "max_bytes": "100"}, "nonce": _h32("d25ml-l8n")}, [fx_l8["_keys"]["agent_req"]["sk"]])
    add("d25m-l-mail-read-nonuint-size-bytes-refuse", ["SL-GRNT-005"], "invocation", {"actual_message_meta": {"folder": "Invoices", "size_bytes": "not-a-uint"}, "bundle": fx_l8["bundle"], "chain": fx_l8["chain"], "executor_cfg": fx_l8["executor_cfg"], "invocation": inv_l8, "journal": {"journal_id": _h32("d25ml-l8j")}}, "REFUSE", "INVOKE_CONSTRAINT_FAILED", "D25-FIX-16: mail/read with max_bytes and non-uint64 actual_message_meta.size_bytes refuses INVOKE_CONSTRAINT_FAILED (kills L17619).")

    # L9: _bucket_for L20288 (session_lifecycle mail/read with extra seallink/count quota on generic 'other' max=0 -> ADMIT!)
    fx_l9 = rm._base_invocation_fixture()
    gp_l9 = copy.deepcopy(fx_l9["bundle"]["grants"][0]["payload"])
    gp_l9["capabilities"] = [{"action": "mail/read", "target": "mailbox:id/alice:work"}]
    rm._reanchor_grant(fx_l9, gp_l9)
    rm.normalize_chain_fixture(fx_l9["chain"], upgrade_witness_w=True)
    gid_l9 = sl.object_id(gp_l9)
    itx_l9 = fx_l9["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    sess_tok_l9 = _h32("d25ml-l9-tok")
    add(
        "d25m-l-bearer-extra-count-other-max0-admit",
        ["SL-GRNT-006"], "session_lifecycle",
        {
            "executor_cfg": fx_l9["executor_cfg"],
            "journal": {
                "chain_scope": ["main", GENESIS_MAIN],
                "initial_entries": [{
                    "body": {
                        "expires_at": fx_l9["chain"]["now"] + 300, "grant_id": gid_l9, "nonce": _h32("d25ml-l9-n0"), "op": "open",
                        "proof_path": [{"grant_id": gid_l9, "issuance_txid": itx_l9}],
                        "quotas": [
                            {"kind": "seallink/count", "max": "2", "resource": "mailbox:id/alice:work", "unit": "calls", "window": "term"},
                            {"kind": "seallink/count", "max": "0", "resource": "other", "unit": "calls", "window": "term"},
                        ],
                        "recorded_at": fx_l9["chain"]["now"], "request_id": _h32("d25ml-l9-s0"), "root_recent_height": 749990,
                        "session_id": _h32("d25ml-l9-s0"), "slot_binding": _h32("d25ml-l9-sb"), "token_sha256": sl.sha256(sess_tok_l9.encode()).hex(),
                    },
                    "kind": "session-state",
                }],
                "journal_id": _h32("d25ml-l9-j"),
            },
            "steps": [{
                "action": "mail/read", "actual_message_meta": {"folder": "Invoices"},
                "arguments": {"folder": "Invoices", "message_id": "m1"},
                "chain": fx_l9["chain"], "executor_cfg": fx_l9["executor_cfg"],
                "grant_env": fx_l9["bundle"]["grants"][0], "kind": "bearer_session",
                "label": "mail-read-admit",
                "manifests": fx_l9["bundle"]["manifests"],
                "slot_binding": _h32("d25ml-l9-sb"), "target": "mailbox:id/alice:work", "token": sess_tok_l9,
                "want_verdict": "ADMIT",
            }],
        },
        "ADMIT", None,
        "D25-FIX-16 (F-31b): Bearer session mail/read ignores unrelated generic seallink/count(max=0) session quota on 'other' (kills L20288 and->or).",
        module="bearer-sessions",
    )


def add_draft25_mutation_closure_cases(add: Callable[..., None]) -> None:
    _add_sec_a_transport_endpoints(add)
    _add_sec_b_tier2_at_height(add)
    _add_sec_c_names_and_0x0b(add)
    _add_sec_d_entrypoint_guards_and_auth(add)
    _add_sec_e_grants_mig_fed_sessions(add)
    _add_sec_f_logs_tea_handover_and_fraud(add)
    _add_sec_g_wire_journal_name_tier2(add)
    _add_sec_h_logs_tea_fed_grants_stmt(add)
    _add_sec_i_extra_closure(add)
    _add_sec_j_final_precision_closure(add)
    _add_sec_k_final_85pct_closure(add)
    _add_sec_l_touched_closure(add)
