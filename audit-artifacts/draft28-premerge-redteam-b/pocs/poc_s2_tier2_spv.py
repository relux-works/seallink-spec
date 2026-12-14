#!/usr/bin/env python3
"""Phase-2 Empirical Verification — Tier-2 SPV (H-S2-01, H-S2-02, H-S2-03, H-S2-09[T2], H-S2-10, H-S2-13[T2], H-S2-14)."""
from __future__ import annotations

import copy
import struct
from typing import Any

from lib_s2_common import (
    build_regtest_block_with_tx,
    ecdsa_sign_bip66,
    enc_varint,
    make_arbiter_or_both_policy,
    make_base_chainview,
    make_empty_regtest_block,
    make_key_policy,
    make_multisig_policy,
    mine_regtest_header,
    serialize_tx,
    sign_p2wpkh_input,
    sign_p2wsh_witness,
    validate_chainview_schema,
)
import seallink_ref as sl
import seallink_verifier as sv


def _make_regtest_chain_base(t0: int = 1700000000) -> tuple[dict[str, Any], sv.Tier1Verifier]:
    b0 = make_empty_regtest_block(0, "00" * 32, t0)
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=b0["block_hash"],
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )
    return b0, v


def _make_name_new_tx(name: str, rand_b: bytes, spk: bytes, seed_txid: str = "11" * 32) -> tuple[bytes, dict[str, Any]]:
    h20 = sl.hash160(rand_b + name.encode("utf-8"))
    nn_spk = sl.encode_name_output("NAME_NEW", spk, hash20=h20)
    raw = serialize_tx(
        0x7100,
        [{"prev_txid": seed_txid, "prev_vout": 0, "script_sig": b"\x01\x01"}],
        [(1_000_000, nn_spk)],
    )
    return raw, sl.parse_raw_tx(raw)


def _make_firstupdate_tx(
    name: str,
    rand_b: bytes,
    val_b: bytes,
    new_spk: bytes,
    prev_tx_raw: bytes,
    prev_vout: int,
    prev_val_sat: int,
    *,
    sign_priv: bytes | None = None,
    custom_witness: list[bytes] | None = None,
    legacy_scriptsig: bytes | None = None,
    sighash_type: int = 0x01,
    opreturns: list[tuple[int, bytes]] | None = None,
    extra_vouts: list[tuple[int, bytes]] | None = None,
    raw_name_spk: bytes | None = None,
) -> tuple[bytes, dict[str, Any]]:
    prev_p = sl.parse_raw_tx(prev_tx_raw)
    name_spk = raw_name_spk if raw_name_spk is not None else sl.encode_name_output(
        "NAME_FIRSTUPDATE", new_spk, name=name.encode("utf-8"), rand=rand_b, value=val_b
    )
    vouts = [(1_000_000, name_spk)] + list(opreturns or []) + list(extra_vouts or [])
    if legacy_scriptsig is not None:
        raw = serialize_tx(
            0x7100,
            [{"prev_txid": prev_p["txid"], "prev_vout": prev_vout, "script_sig": legacy_scriptsig}],
            vouts,
        )
        return raw, sl.parse_raw_tx(raw)
    vin_u = {"prev_txid": prev_p["txid"], "prev_vout": prev_vout, "script_sig": b""}
    unsigned = serialize_tx(0x7100, [vin_u], vouts)
    if custom_witness is not None:
        wit = custom_witness
    else:
        assert sign_priv is not None
        wit = sign_p2wpkh_input(unsigned, 0, prev_val_sat, sign_priv, sighash_type=sighash_type)
    raw = serialize_tx(0x7100, [{**vin_u, "witness": wit}], vouts)
    return raw, sl.parse_raw_tx(raw)


def _make_name_update_tx(
    name: str,
    val_b: bytes,
    new_spk: bytes,
    prev_tx_raw: bytes,
    prev_vout: int,
    prev_val_sat: int,
    *,
    sign_priv: bytes | None = None,
    custom_witness_fn=None,
    sighash_type: int = 0x01,
    opreturns: list[tuple[int, bytes]] | None = None,
    extra_vouts: list[tuple[int, bytes]] | None = None,
    raw_name_spk: bytes | None = None,
) -> tuple[bytes, dict[str, Any]]:
    prev_p = sl.parse_raw_tx(prev_tx_raw)
    name_spk = raw_name_spk if raw_name_spk is not None else sl.encode_name_output(
        "NAME_UPDATE", new_spk, name=name.encode("utf-8"), value=val_b
    )
    vouts = [(1_000_000, name_spk)] + list(opreturns or []) + list(extra_vouts or [])
    vin_u = {"prev_txid": prev_p["txid"], "prev_vout": prev_vout, "script_sig": b""}
    unsigned = serialize_tx(0x7100, [vin_u], vouts)
    if custom_witness_fn is not None:
        wit = custom_witness_fn(unsigned)
    else:
        assert sign_priv is not None
        wit = sign_p2wpkh_input(unsigned, 0, prev_val_sat, sign_priv, sighash_type=sighash_type)
    raw = serialize_tx(0x7100, [{**vin_u, "witness": wit}], vouts)
    return raw, sl.parse_raw_tx(raw)


def _proof_from_blk(blk: dict[str, Any], prev_tx_raw: bytes, *, legacy: bool = False) -> dict[str, Any]:
    if legacy:
        return {
            "proof_kind": "legacy_firstupdate",
            "block_height": blk["height"],
            "block_hash": blk["block_hash"],
            "block_header_hex": blk["header_hex"],
            "tx_index": blk["tx_index"],
            "tx_hex": blk["tx_raw"].hex(),
            "prevout_tx_hex": prev_tx_raw.hex(),
            "coinbase_tx_hex": blk["coinbase_tx_hex"],
            "coinbase_merkle_branch": blk["coinbase_merkle_branch"],
            "txid_branch": blk["txid_branch"],
        }
    return {
        "block_height": blk["height"],
        "block_hash": blk["block_hash"],
        "block_header_hex": blk["header_hex"],
        "tx_index": blk["tx_index"],
        "tx_hex": blk["tx_raw"].hex(),
        "prevout_tx_hex": prev_tx_raw.hex(),
        "coinbase_tx_hex": blk["coinbase_tx_hex"],
        "coinbase_merkle_branch": blk["coinbase_merkle_branch"],
        "txid_branch": blk["txid_branch"],
        "wtxid_branch": blk["wtxid_branch"],
        "wtxid_coinbase_branch": blk["wtxid_coinbase_branch"],
    }


def _hdr_ent(blk: dict[str, Any]) -> dict[str, Any]:
    return {"height": blk["height"], "header_hex": blk["header_hex"]}


# ============================================================================
# H-S2-01: Multi-page last_block_hash immediate-successor rule bricks bridges
# ============================================================================
def test_h_s2_01() -> None:
    print("\n--- H-S2-01: Tier-2 SPV multi-page last_block_hash bridge bricking ---")
    b0, v = _make_regtest_chain_base(t0=1700000000)
    priv1, pol1, spk1 = make_key_policy("h-s2-01-owner")
    name = "id/s201"
    rand_b = b"\xaa" * 16
    nn_raw, _ = _make_name_new_tx(name, rand_b, spk1)
    fu_raw, fu_p = _make_firstupdate_tx(name, rand_b, b"{}", spk1, nn_raw, 0, 1_000_000, sign_priv=priv1)
    reg = {"txid": fu_p["txid"], "vout": 0}

    # Build chain: b0 (h=0), b1 (h=1, FIRSTUPDATE), b2..b9 (empty headers, simulating idle mainnet gap!)
    b1 = build_regtest_block_with_tx(1, b0["block_hash"], 1700000010, fu_raw)
    blks = [b0, b1]
    for h in range(2, 10):
        blks.append(make_empty_regtest_block(h, blks[-1]["block_hash"], 1700000000 + h * 10))
    now_t = 1700000200

    # --- Positive Defect Test A: Page 1 has trailing headers [0..5] after update at h=1, Page 2 continues [5..9] ---
    nc1 = {
        "name": name,
        "registration": reg,
        "height": 1,
        "txid": fu_p["txid"],
        "vout": 0,
        "owner_policy": pol1,
        "registration_height": 1,
        "h_seg": 1,
        "last_block_hash": b1["block_hash"],
        "last_tx_index": 1,
        "entries_seen": 1,
        "writer_verified": True,
        "tip_value_validated": True,
        "custody_broken": False,
    }
    page1_trail = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": name,
        "registration": reg,
        "limit": 64,
        "headers": [_hdr_ent(b) for b in blks[0:6]],  # heights 0..5
        "updates": [_proof_from_blk(b1, nn_raw)],
        "has_more": True,
        "next_cursor": nc1,
    }
    r1 = v.verify_tier2_name_history_page(page1_trail, pol1, expected_registration=reg, current_time=now_t)
    assert r1.verdict == "ADMIT", f"Page 1 should ADMIT, got {r1}"
    nhc1 = r1.details["next_header_checkpoint"]
    cur1 = r1.details["next_cursor"]
    assert nhc1["height"] == 5 and cur1["height"] == 1

    # Now build honest Page 2 starting at nhc1 (height 5) -> height 9, carrying verifier's own cur1!
    page2_trail = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": name,
        "registration": reg,
        "cursor_height": cur1["height"],
        "cursor_txid": cur1["txid"],
        "cursor_vout": cur1["vout"],
        "cursor_owner_policy": cur1["owner_policy"],
        "limit": 64,
        "headers": [_hdr_ent(b) for b in blks[5:10]],  # heights 5..9
        "updates": [],
        "has_more": False,
    }
    r2 = v.verify_tier2_name_history_page(
        page2_trail, pol1, trusted_checkpoint=nhc1, expected_cursor=cur1, expected_registration=reg, current_time=now_t
    )
    print(f"  [Defect A] Page1[0..5, upd@1] -> Page2[5..9, upd=[]]: {r2.verdict} {r2.refusal_code}")
    assert r2.verdict == "REFUSE" and r2.refusal_code == "TICKET_PROOF_INVALID", (
        f"Expected TICKET_PROOF_INVALID bricking, got {r2}"
    )

    # --- Positive Defect Test B: 2-hop post-registration header bridge (Page1[0..1], Page2[1..5, upd=[], has_more=True], Page3[5..9, upd=[], has_more=False]) ---
    page1_exact = copy.deepcopy(page1_trail)
    page1_exact["headers"] = [_hdr_ent(blks[0]), _hdr_ent(blks[1])]
    r_p1 = v.verify_tier2_name_history_page(page1_exact, pol1, expected_registration=reg, current_time=now_t)
    assert r_p1.verdict == "ADMIT"
    page2_bridge = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": name,
        "registration": reg,
        "cursor_height": r_p1.details["next_cursor"]["height"],
        "cursor_txid": r_p1.details["next_cursor"]["txid"],
        "cursor_vout": r_p1.details["next_cursor"]["vout"],
        "cursor_owner_policy": pol1,
        "limit": 64,
        "headers": [_hdr_ent(b) for b in blks[1:6]],  # heights 1..5
        "updates": [],
        "has_more": True,
        "next_cursor": r_p1.details["next_cursor"],
        "next_header_checkpoint": {
            "height": 5,
            "block_hash": blks[5]["block_hash"],
            "nbits_hex": "207fffff",
            "epoch_start_time": blks[0]["ntime"],
            "recent_11_times": [b["ntime"] for b in blks[0:6]],
        },
    }
    r_p2 = v.verify_tier2_name_history_page(
        page2_bridge,
        pol1,
        trusted_checkpoint=r_p1.details["next_header_checkpoint"],
        expected_cursor=r_p1.details["next_cursor"],
        expected_registration=reg,
        current_time=now_t,
    )
    assert r_p2.verdict == "ADMIT", f"First post-reg bridge hop should ADMIT, got {r_p2}"
    # Second bridge hop Page 3: starts at height 5, cursor still at height 1!
    page3_bridge = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": name,
        "registration": reg,
        "cursor_height": r_p2.details["next_cursor"]["height"],
        "cursor_txid": r_p2.details["next_cursor"]["txid"],
        "cursor_vout": r_p2.details["next_cursor"]["vout"],
        "cursor_owner_policy": pol1,
        "limit": 64,
        "headers": [_hdr_ent(b) for b in blks[5:10]],  # heights 5..9
        "updates": [],
        "has_more": False,
    }
    r_p3 = v.verify_tier2_name_history_page(
        page3_bridge,
        pol1,
        trusted_checkpoint=r_p2.details["next_header_checkpoint"],
        expected_cursor=r_p2.details["next_cursor"],
        expected_registration=reg,
        current_time=now_t,
    )
    print(f"  [Defect B] 2-hop post-reg header bridge Page3[5..9, cursor@1]: {r_p3.verdict} {r_p3.refusal_code}")
    assert r_p3.verdict == "REFUSE" and r_p3.refusal_code == "TICKET_PROOF_INVALID"

    # --- Honest Control: Single-hop continuation starting at cursor.height (1..9) ADMITS ---
    page2_ctrl = copy.deepcopy(page2_bridge)
    page2_ctrl["headers"] = [_hdr_ent(b) for b in blks[1:10]]
    page2_ctrl["has_more"] = False
    page2_ctrl.pop("next_cursor")
    page2_ctrl.pop("next_header_checkpoint")
    r_ctrl = v.verify_tier2_name_history_page(
        page2_ctrl,
        pol1,
        trusted_checkpoint=r_p1.details["next_header_checkpoint"],
        expected_cursor=r_p1.details["next_cursor"],
        expected_registration=reg,
        current_time=now_t,
    )
    print(f"  [Honest Control] Single-hop continuation starting at cursor.height=1: {r_ctrl.verdict}")
    assert r_ctrl.verdict == "ADMIT"

    # --- Negative Control: Fork-A cursor at h=1 spliced onto Fork-B checkpoint at h=2 refused ---
    b1_fork = make_empty_regtest_block(1, b0["block_hash"], 1700000015)
    b2_fork = make_empty_regtest_block(2, b1_fork["block_hash"], 1700000025)
    assert b1_fork["block_hash"] != b1["block_hash"]
    fork_ckpt = {
        "height": 2,
        "block_hash": b2_fork["block_hash"],
        "nbits_hex": "207fffff",
        "epoch_start_time": b0["ntime"],
        "recent_11_times": [b0["ntime"], b1_fork["ntime"], b2_fork["ntime"]],
    }
    page_fork = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": name,
        "registration": reg,
        "cursor_height": 1,
        "cursor_txid": cur1["txid"],
        "cursor_vout": 0,
        "cursor_owner_policy": pol1,
        "limit": 64,
        "headers": [_hdr_ent(b2_fork)],
        "updates": [],
        "has_more": False,
    }
    r_fork = v.verify_tier2_name_history_page(
        page_fork, pol1, trusted_checkpoint=fork_ckpt, expected_cursor=cur1, expected_registration=reg, current_time=now_t
    )
    print(f"  [Fork Splice Control] Fork-A cursor@1 onto Fork-B ckpt@2: {r_fork.verdict} {r_fork.refusal_code}")
    assert r_fork.verdict == "REFUSE" and r_fork.refusal_code == "TICKET_PROOF_INVALID"


# ============================================================================
# H-S2-02: Tier-2 Check-7 Post-at_height P2WSH:
#   Side A (BLOCKER): 0x0b revocation erasure on valid branch OwnerScriptPolicy!
#   Side B (Class II): 2-item custom P2WSH accepted despite spec "single-item witness"
# ============================================================================
def test_h_s2_02() -> None:
    print("\n--- H-S2-02: Tier-2 Check-7 Post-at_height P2WSH (Side A 0x0b Erasure & Side B Spec Divergence) ---")
    b0, v = _make_regtest_chain_base(t0=1700000000)
    priv1, pol1, spk1 = make_key_policy("h-s2-02-owner-k1")
    priv2, pol2, spk2 = make_key_policy("h-s2-02-owner-k2")
    arb_keys, branch_pol, branch_spk, branch_ws = make_arbiter_or_both_policy("s202-a", "s202-b", "s202-arb")
    notary_priv = sl.deterministic_privkey("h-s2-02-notary")
    notary_pk = sl.xonly_pubkey(notary_priv)
    notary_rpol = {"m": 1, "pks": [notary_pk]}

    name = "id/s202"
    rand_b = b"\xbb" * 16
    val_bytes = sl.jcs_encode({"link": {"notary": notary_pk}})
    nn_raw, _ = _make_name_new_tx(name, rand_b, spk1)

    # u0 @ h=1: self-funded FIRSTUPDATE with pol1 & link.notary = notary_pk
    u0_raw, u0_p = _make_firstupdate_tx(name, rand_b, val_bytes, spk1, nn_raw, 0, 1_000_000, sign_priv=priv1)
    reg = {"txid": u0_p["txid"], "vout": 0}
    b1 = build_regtest_block_with_tx(1, b0["block_hash"], 1700000010, u0_raw)

    # h=2 (at_height = 2): empty block (notary signed act at h=2 under notary_pk)
    b2 = make_empty_regtest_block(2, b1["block_hash"], 1700000020)

    # u1 @ h=3 (> at_height=2): VALID SIGHASH_ALL cold rotation key(pol1) -> branch(arbiter_or_both)
    u1_raw, u1_p = _make_name_update_tx(name, b"{}", branch_spk, u0_raw, 0, 1_000_000, sign_priv=priv1)
    b3 = build_regtest_block_with_tx(3, b2["block_hash"], 1700000030, u1_raw)

    # u2 @ h=4 (> at_height=2): VALID SIGHASH_ALL self-update under branch(arbiter_or_both, arbiter branch)
    # carrying VALID 0x0b(role="notary", h_c=2) revoking notary_pk at h=2!
    brk_obj = {
        "compromised_policy": notary_rpol,
        "genesis": b0["block_hash"],
        "h_c": 2,
        "issuer": {"name": name, "registration": reg},
        "name_input": {"txid": u1_p["txid"], "vout": 0},
        "role": "notary",
        "type": "seallink-credential-break/1",
    }
    brk_opret = sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj).hex(), loc_type=0x00, h_c=2)
    arb_pk = branch_pol["keys"]["arbiter"]
    u2_raw, u2_p = _make_name_update_tx(
        name,
        b"{}",
        branch_spk,
        u1_raw,
        0,
        1_000_000,
        custom_witness_fn=lambda uns: sign_p2wsh_witness(
            uns, 0, 1_000_000, branch_ws, [arb_keys[arb_pk]], sighash_type=0x01, suffix_items=[b""]
        ),
        opreturns=[(0, brk_opret)],
    )
    b4 = build_regtest_block_with_tx(4, b3["block_hash"], 1700000040, u2_raw)
    now_t = 1700000100

    # --- Positive Exploit (Side A): Tier-2 returns ADMIT with stopped_at_h_seg=4 & ZERO 0x0b! ---
    page_branch_0x0b = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": name,
        "registration": reg,
        "limit": 64,
        "headers": [_hdr_ent(b) for b in (b0, b1, b2, b3, b4)],
        "updates": [
            _proof_from_blk(b1, nn_raw),
            _proof_from_blk(b3, u0_raw),
            _proof_from_blk(b4, u1_raw),
        ],
        "has_more": False,
    }
    r_t2_exploit = v.verify_tier2_name_history_page(
        page_branch_0x0b, pol1, expected_registration=reg, current_time=now_t, at_height=2
    )
    slnk_frames_found = [u.get("slnk_frame") for u in r_t2_exploit.details.get("verified_updates", []) if "slnk_frame" in u]
    print(
        f"  [Side A EXPLOIT] Tier-2 key->branch + 0x0b(h_c=2) at at_height=2: "
        f"{r_t2_exploit.verdict}, stopped_at_h_seg={r_t2_exploit.details.get('stopped_at_h_seg')}, "
        f"slnk_frames={slnk_frames_found}"
    )
    assert r_t2_exploit.verdict == "ADMIT", f"Expected ADMIT erasing 0x0b, got {r_t2_exploit}"
    assert r_t2_exploit.details.get("stopped_at_h_seg") == 4
    assert slnk_frames_found == [], f"0x0b was ERASED! slnk_frames={slnk_frames_found}"

    # --- Paired Honest Control 1: Tier-1 resolve_name + verify_issuer_role_at_height catches 0x0b -> CRED_ISSUER_CLOSED! ---
    cv = make_base_chainview(network="regtest", genesis=b0["block_hash"], tip_height=4, now=now_t)
    cv["blocks"] = {b["block_hash"]: b["height"] for b in (b0, b1, b2, b3, b4)}
    cv["tip_hash"] = b4["block_hash"]
    cv["observation_bracket"]["start"] = {"hash": b4["block_hash"], "height": 4}
    cv["observation_bracket"]["end"] = {"hash": b4["block_hash"], "height": 4}
    cv["comparison_peers"][0]["hash_at_tip"] = b4["block_hash"]
    cv["names"][name] = {
        "registration": reg,
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE",
                "txid": u0_p["txid"],
                "vout": 0,
                "confirmed_height": 1,
                "block_hash": b1["block_hash"],
                "output_script_hex": u0_p["vout"][0]["script_pubkey"].hex(),
                "owner_policy": pol1,
                "firstupdate_self_funded": True,
            },
            {
                "op": "NAME_UPDATE",
                "txid": u1_p["txid"],
                "vout": 0,
                "confirmed_height": 3,
                "block_hash": b3["block_hash"],
                "output_script_hex": u1_p["vout"][0]["script_pubkey"].hex(),
                "owner_policy": branch_pol,
                "prev_input": {
                    "txid": u0_p["txid"],
                    "vout": 0,
                    "sighash_bytes": [0x01],
                    "witness_policy": pol1,
                },
            },
            {
                "op": "NAME_UPDATE",
                "txid": u2_p["txid"],
                "vout": 0,
                "confirmed_height": 4,
                "block_hash": b4["block_hash"],
                "output_script_hex": u2_p["vout"][0]["script_pubkey"].hex(),
                "owner_policy": branch_pol,
                "prev_input": {
                    "txid": u1_p["txid"],
                    "vout": 0,
                    "sighash_bytes": [0x01],
                    "witness_policy": branch_pol,
                },
                "opreturns": [{"vout": 1, "script_pubkey_hex": brk_opret.hex(), "value_sat": 0}],
            },
        ],
    }
    validate_chainview_schema(cv)
    dummy_act_payload = {
        "type": "seallink-notary/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "lifecycle": "eternal",
        "act_kind": "fact",
        "target_sha256": "22" * 32,
        "notary": {"name": name, "registration": reg, "owner_policy": pol1, "role_policy": notary_rpol},
        "issued_at": now_t - 50,
        "details": {"statement": "ok"},
    }
    dummy_act_env = sl.sign_envelope(dummy_act_payload, [notary_priv])
    t1_err = v.verify_issuer_role_at_height(
        dummy_act_payload["notary"], dummy_act_env, "notary", 2, sv.ChainView(cv), require_custody_chain=True
    )
    print(f"  [Honest Control — Tier-1] Same exact chain at at_height=2: {t1_err}")
    assert t1_err == "CRED_ISSUER_CLOSED", f"Tier-1 MUST reject via 0x0b CRED_ISSUER_CLOSED, got {t1_err}"

    # --- Paired Honest Control 2: Tier-2 key(pol1)->key(pol2) + 0x0b(h_c=2) DOES collect 0x0b! ---
    u1_k2_raw, u1_k2_p = _make_name_update_tx(name, b"{}", spk2, u0_raw, 0, 1_000_000, sign_priv=priv1)
    b3_k2 = build_regtest_block_with_tx(3, b2["block_hash"], 1700000030, u1_k2_raw)
    brk_obj_k2 = {**brk_obj, "name_input": {"txid": u1_k2_p["txid"], "vout": 0}}
    brk_opret_k2 = sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj_k2).hex(), loc_type=0x00, h_c=2)
    u2_k2_raw, _ = _make_name_update_tx(
        name, b"{}", spk2, u1_k2_raw, 0, 1_000_000, sign_priv=priv2, opreturns=[(0, brk_opret_k2)]
    )
    b4_k2 = build_regtest_block_with_tx(4, b3_k2["block_hash"], 1700000040, u2_k2_raw)
    page_k2_0x0b = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": name,
        "registration": reg,
        "limit": 64,
        "headers": [_hdr_ent(b) for b in (b0, b1, b2, b3_k2, b4_k2)],
        "updates": [
            _proof_from_blk(b1, nn_raw),
            _proof_from_blk(b3_k2, u0_raw),
            _proof_from_blk(b4_k2, u1_k2_raw),
        ],
        "has_more": False,
    }
    r_t2_ctrl = v.verify_tier2_name_history_page(
        page_k2_0x0b, pol1, expected_registration=reg, current_time=now_t, at_height=2
    )
    slnk_ctrl = [u.get("slnk_frame") for u in r_t2_ctrl.details.get("verified_updates", []) if "slnk_frame" in u]
    print(f"  [Honest Control — Tier-2 key->key] slnk_frames={slnk_ctrl}")
    assert r_t2_ctrl.verdict == "ADMIT" and len(slnk_ctrl) == 1 and slnk_ctrl[0]["action"] == "0x0b"

    # --- Side B (Class II Spec Divergence): 2-item custom P2WSH (OP_DROP OP_TRUE) post-at_height AND on registrar OP_NAME_NEW ---
    # PROFILE-artifact-v1:84 says "a single-item witness may reveal a non-template script",
    # yet code (seallink_ref.py:5077, 5102) accepts 2+-item witnesses!
    custom_ws = b"\x75\x51"  # OP_DROP OP_TRUE
    custom_spk = b"\x00\x20" + sl.sha256(custom_ws)
    u1_c_raw, _ = _make_name_update_tx(name, b"{}", custom_spk, u0_raw, 0, 1_000_000, sign_priv=priv1)
    b3_c = build_regtest_block_with_tx(3, b2["block_hash"], 1700000030, u1_c_raw)
    u2_c_raw, _ = _make_name_update_tx(
        name, b"{}", custom_spk, u1_c_raw, 0, 1_000_000, custom_witness_fn=lambda _: [b"\x00", custom_ws]
    )
    b4_c = build_regtest_block_with_tx(4, b3_c["block_hash"], 1700000040, u2_c_raw)
    page_2item = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": name,
        "registration": reg,
        "limit": 64,
        "headers": [_hdr_ent(b) for b in (b0, b1, b2, b3_c, b4_c)],
        "updates": [_proof_from_blk(b1, nn_raw), _proof_from_blk(b3_c, u0_raw), _proof_from_blk(b4_c, u1_c_raw)],
        "has_more": False,
    }
    r_2item = v.verify_tier2_name_history_page(page_2item, pol1, expected_registration=reg, current_time=now_t, at_height=2)
    print(f"  [Side B Post-at_height 2-item custom P2WSH] {r_2item.verdict}, stopped_at_h_seg={r_2item.details.get('stopped_at_h_seg')}")
    assert r_2item.verdict == "ADMIT" and r_2item.details.get("stopped_at_h_seg") == 4

    # Registrar 2-item custom P2WSH OP_NAME_NEW with require_custody_chain=True!
    nn_reg_raw, _ = _make_name_new_tx("id/s202reg", rand_b, custom_spk)
    fu_reg_raw, fu_reg_p = _make_firstupdate_tx(
        "id/s202reg", rand_b, b"{}", spk1, nn_reg_raw, 0, 1_000_000, custom_witness=[b"\x00", custom_ws]
    )
    reg2 = {"txid": fu_reg_p["txid"], "vout": 0}
    b1_reg = build_regtest_block_with_tx(1, b0["block_hash"], 1700000010, fu_reg_raw)
    page_reg2 = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": "id/s202reg",
        "registration": reg2,
        "limit": 64,
        "headers": [_hdr_ent(b0), _hdr_ent(b1_reg)],
        "updates": [_proof_from_blk(b1_reg, nn_reg_raw)],
        "has_more": False,
    }
    r_reg2 = v.verify_tier2_name_history_page(
        page_reg2, pol1, expected_registration=reg2, current_time=now_t, require_custody_chain=True
    )
    print(f"  [Side B Registrar 2-item custom P2WSH w/ require_custody_chain=True] {r_reg2.verdict}, custody_broken={r_reg2.details.get('custody_broken')}")
    assert r_reg2.verdict == "ADMIT" and r_reg2.details.get("custody_broken") is False


# ============================================================================
# H-S2-03: Multi-page at_height_snapshot boundary checks (a)-(e)
# ============================================================================
def test_h_s2_03() -> None:
    print("\n--- H-S2-03: Tier-2 at_height_snapshot boundary checks ---")
    b0, v = _make_regtest_chain_base(t0=1700000000)
    priv1, pol1, spk1 = make_key_policy("h-s2-03-k1")
    priv2, pol2, spk2 = make_key_policy("h-s2-03-k2")
    name = "id/s203"
    rand_b = b"\xcc" * 16
    nn_raw, _ = _make_name_new_tx(name, rand_b, spk1)
    u0_raw, u0_p = _make_firstupdate_tx(name, rand_b, b"{}", spk1, nn_raw, 0, 1_000_000, sign_priv=priv1)
    reg = {"txid": u0_p["txid"], "vout": 0}
    b1 = build_regtest_block_with_tx(1, b0["block_hash"], 1700000010, u0_raw)
    b2 = make_empty_regtest_block(2, b1["block_hash"], 1700000020)
    u1_raw, u1_p = _make_name_update_tx(name, b"{}", spk1, u0_raw, 0, 1_000_000, sign_priv=priv1)
    b3 = build_regtest_block_with_tx(3, b2["block_hash"], 1700000030, u1_raw)
    b4 = make_empty_regtest_block(4, b3["block_hash"], 1700000040)
    now_t = 1700000100

    ckpt3 = {
        "height": 3,
        "block_hash": b3["block_hash"],
        "nbits_hex": "207fffff",
        "epoch_start_time": b0["ntime"],
        "recent_11_times": [b["ntime"] for b in (b0, b1, b2, b3)],
    }
    base_cursor = {
        "name": name,
        "registration": reg,
        "height": 3,
        "txid": u1_p["txid"],
        "vout": 0,
        "owner_policy": pol1,
        "registration_height": 1,
        "h_seg": 1,
        "last_block_hash": b3["block_hash"],
        "last_tx_index": 1,
        "entries_seen": 1,
        "writer_verified": True,
        "tip_value_validated": False,
        "custody_broken": False,
    }
    term_page = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": name,
        "registration": reg,
        "cursor_height": 3,
        "cursor_txid": u1_p["txid"],
        "cursor_vout": 0,
        "cursor_owner_policy": pol1,
        "limit": 64,
        "headers": [_hdr_ent(b3), _hdr_ent(b4)],
        "updates": [],
        "has_more": False,
    }

    # (a) cursor.height (3) > at_height (2) >= reg_h (1), omitted at_height_snapshot
    r_a = v.verify_tier2_name_history_page(
        term_page, pol1, trusted_checkpoint=ckpt3, expected_cursor=base_cursor, current_time=now_t, at_height=2
    )
    print(f"  (a) Terminal missing snapshot when cursor.h(3)>at_h(2)>=reg(1): {r_a.verdict} {r_a.refusal_code}")
    assert r_a.verdict == "REFUSE" and r_a.refusal_code == "NAME_HISTORY_UNAVAILABLE"

    # (a2) Non-terminal bridge with missing snapshot when cursor.h(3) > at_h(2) >= reg_h(1)!
    nonterm_page = copy.deepcopy(term_page)
    nonterm_page["has_more"] = True
    nonterm_page["next_cursor"] = copy.deepcopy(base_cursor)
    r_a2 = v.verify_tier2_name_history_page(
        nonterm_page, pol1, trusted_checkpoint=ckpt3, expected_cursor=base_cursor, current_time=now_t, at_height=2
    )
    print(f"  (a2) Non-terminal missing snapshot when cursor.h(3)>at_h(2)>=reg(1): {r_a2.verdict} {r_a2.refusal_code}")

    # (b) Mismatched at_height_snapshot.at_height (1 != caller at_height=2)
    cur_b = {
        **base_cursor,
        "at_height_snapshot": {
            "at_height": 1,
            "height": 1,
            "owner_policy": pol1,
            "writer_verified": True,
            "tip_value_validated": True,
            "custody_broken": False,
        },
    }
    r_b = v.verify_tier2_name_history_page(
        term_page, pol1, trusted_checkpoint=ckpt3, expected_cursor=cur_b, current_time=now_t, at_height=2
    )
    print(f"  (b) Mismatched snapshot.at_height: {r_b.verdict} {r_b.refusal_code}")
    assert r_b.verdict == "REFUSE" and r_b.refusal_code == "TICKET_PROOF_INVALID"

    # (c) Smuggled at_height_snapshot when caller at_height is None + unknown_unspent_spk
    cur_c = {
        **base_cursor,
        "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk2.hex()},
        "at_height_snapshot": {
            "at_height": 2,
            "height": 1,
            "owner_policy": pol1,
            "writer_verified": True,
            "tip_value_validated": True,
            "custody_broken": False,
        },
    }
    page_c = copy.deepcopy(term_page)
    page_c["cursor_owner_policy"] = cur_c["owner_policy"]
    r_c = v.verify_tier2_name_history_page(
        page_c, pol1, trusted_checkpoint=ckpt3, expected_cursor=cur_c, current_time=now_t, at_height=None
    )
    print(f"  (c) Smuggled snapshot when at_height=None: {r_c.verdict} {r_c.refusal_code}")
    assert r_c.verdict == "REFUSE" and r_c.refusal_code == "TICKET_PROOF_INVALID"

    # (d) Contradictory snapshot.custody_broken=True with cursor.custody_broken=False!
    cur_d = {
        **base_cursor,
        "custody_broken": False,
        "at_height_snapshot": {
            "at_height": 2,
            "height": 1,
            "owner_policy": pol1,
            "writer_verified": True,
            "tip_value_validated": True,
            "custody_broken": True,
        },
    }
    r_d = v.verify_tier2_name_history_page(
        term_page, pol1, trusted_checkpoint=ckpt3, expected_cursor=cur_d, current_time=now_t, at_height=2
    )
    print(f"  (d) snapshot.custody_broken=True with cursor.custody_broken=False: {r_d.verdict} {r_d.refusal_code}")

    # (e) Honest valid continuation with snapshot (paired control) & post-at_height tip_value_validated reset
    cur_ok = {
        **base_cursor,
        "at_height_snapshot": {
            "at_height": 2,
            "height": 1,
            "owner_policy": pol1,
            "writer_verified": True,
            "tip_value_validated": True,
            "custody_broken": False,
        },
    }
    r_ok = v.verify_tier2_name_history_page(
        term_page, pol1, trusted_checkpoint=ckpt3, expected_cursor=cur_ok, current_time=now_t, at_height=2
    )
    print(f"  (e) Honest continuation with valid snapshot: {r_ok.verdict}")
    assert r_ok.verdict == "ADMIT" and r_ok.details["tip_value_validated"] is True


# ============================================================================
# H-S2-09 (Tier-2), H-S2-10, H-S2-13 (Tier-2), H-S2-14
# ============================================================================
def test_h_s2_09_10_13_14_tier2() -> None:
    print("\n--- H-S2-09(T2), H-S2-10, H-S2-13(T2), H-S2-14 ---")
    b0, v = _make_regtest_chain_base(t0=1700000000)
    priv1, pol1, spk1 = make_key_policy("h-s2-10-k1")
    priv2, pol2, spk2 = make_key_policy("h-s2-10-k2")
    name = "id/s210"
    rand_b = b"\xdd" * 16
    nn_raw, _ = _make_name_new_tx(name, rand_b, spk1)
    u0_raw, u0_p = _make_firstupdate_tx(name, rand_b, b"{}", spk1, nn_raw, 0, 1_000_000, sign_priv=priv1)
    reg = {"txid": u0_p["txid"], "vout": 0}
    b1 = build_regtest_block_with_tx(1, b0["block_hash"], 1700000010, u0_raw)
    b2 = make_empty_regtest_block(2, b1["block_hash"], 1700000020)
    now_t = 1700000100

    # H-S2-14(1): regtest genesis height==0 nVersion==1 (chain_id==0) accepted by verify_namecoin_header_pow
    assert sl.verify_namecoin_header_pow(b0["header_hex"], network="regtest", height=0) is True
    # And height==0 with chain_id==1 is REJECTED (contradicting PROFILE-artifact-v1:96 literal reading!)
    bad_g0_hdr, _ = mine_regtest_header(1, "00" * 32, b"\x00" * 32, 1700000000)  # nver has chain_id=1
    assert sl.verify_namecoin_header_pow(bad_g0_hdr, network="regtest", height=0) is False
    print("  [H-S2-14(1)] regtest h=0: nVersion=1(chain_id=0) -> True; chain_id=1 -> False (contradicts line 96)")

    # H-S2-14(2): Historical terminal page with mismatched final_owner_policy
    page_fp_bad = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": name,
        "registration": reg,
        "limit": 64,
        "headers": [_hdr_ent(b0), _hdr_ent(b1), _hdr_ent(b2)],
        "updates": [_proof_from_blk(b1, nn_raw)],
        "has_more": False,
        "final_owner_policy": pol2,  # Mismatched!
    }
    r_fp = v.verify_tier2_name_history_page(page_fp_bad, pol1, expected_registration=reg, current_time=now_t, at_height=1)
    print(f"  [H-S2-14(2)] Historical terminal page mismatched final_owner_policy: {r_fp.verdict} {r_fp.refusal_code}")
    assert r_fp.verdict == "REFUSE" and r_fp.refusal_code == "TICKET_PROOF_INVALID"

    # H-S2-09(T2): at_height boundary matrix: -1, 0, reg_h-1(0), reg_h(1), tip(2), tip+1(3)
    page_base = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": name,
        "registration": reg,
        "limit": 64,
        "headers": [_hdr_ent(b0), _hdr_ent(b1), _hdr_ent(b2)],
        "updates": [_proof_from_blk(b1, nn_raw)],
        "has_more": False,
    }
    for ah, exp_v, exp_c in [
        (-1, "REFUSE", "NAME_HISTORY_UNAVAILABLE"),
        (0, "REFUSE", "NAME_HISTORY_UNAVAILABLE"),
        (1, "ADMIT", None),
        (2, "ADMIT", None),
        (3, "REFUSE", "TICKET_PROOF_INVALID"),
    ]:
        r = v.verify_tier2_name_history_page(page_base, pol1, expected_registration=reg, current_time=now_t, at_height=ah)
        print(f"  [H-S2-09(T2)] at_height={ah}: {r.verdict} {r.refusal_code}")
        assert r.verdict == exp_v and r.refusal_code == exp_c, f"at_height={ah} got {r}"

    # H-S2-10(1): Page 1 with reg_h(1) > at_height(0) and has_more=True -> entries_seen=0 (contradicts line 67's entries_seen=1!)
    page_p1_after_ah = copy.deepcopy(page_base)
    page_p1_after_ah["has_more"] = True
    page_p1_after_ah["next_cursor"] = {
        "name": name,
        "registration": reg,
        "height": 1,
        "txid": u0_p["txid"],
        "vout": 0,
        "owner_policy": pol1,
        "registration_height": 1,
        "h_seg": 1,
        "last_block_hash": b1["block_hash"],
        "last_tx_index": 1,
        "entries_seen": 0,
        "writer_verified": True,
        "tip_value_validated": False,
        "custody_broken": False,
    }
    r_es0 = v.verify_tier2_name_history_page(page_p1_after_ah, pol1, expected_registration=reg, current_time=now_t, at_height=0)
    page_p1_es1 = copy.deepcopy(page_p1_after_ah)
    page_p1_es1["next_cursor"]["entries_seen"] = 1
    r_es1 = v.verify_tier2_name_history_page(page_p1_es1, pol1, expected_registration=reg, current_time=now_t, at_height=0)
    print(f"  [H-S2-10(1)] Page1 reg_h(1)>at_h(0): entries_seen=0 -> {r_es0.verdict}, entries_seen=1 -> {r_es1.verdict} {r_es1.refusal_code}")
    assert r_es0.verdict == "ADMIT" and r_es1.verdict == "REFUSE"

    # H-S2-10(2): Multi-output 0x7100 tx carrying BOTH OP_NAME_NEW (vout 1) and OP_NAME_UPDATE (vout 0)
    other_nn = sl.encode_name_output("NAME_NEW", spk2, hash20=b"\x33" * 20)
    u1_multi_raw, _ = _make_name_update_tx(
        name, b"{}", spk1, u0_raw, 0, 1_000_000, sign_priv=priv1, extra_vouts=[(1_000_000, other_nn)]
    )
    b2_multi = build_regtest_block_with_tx(2, b1["block_hash"], 1700000020, u1_multi_raw)
    page_multi = {
        "type": "seallink-tier2-name-history/1",
        "network": "regtest",
        "genesis": b0["block_hash"],
        "name": name,
        "registration": reg,
        "limit": 64,
        "headers": [_hdr_ent(b0), _hdr_ent(b1), _hdr_ent(b2_multi)],
        "updates": [_proof_from_blk(b1, nn_raw), _proof_from_blk(b2_multi, u0_raw)],
        "has_more": False,
    }
    r_multi = v.verify_tier2_name_history_page(page_multi, pol1, expected_registration=reg, current_time=now_t)
    print(f"  [H-S2-10(2)] Consensus-valid 0x7100 with NAME_UPDATE + NAME_NEW: {r_multi.verdict} {r_multi.refusal_code}")
    assert r_multi.verdict == "REFUSE" and r_multi.refusal_code == "TICKET_PROOF_INVALID"

    # H-S2-10(3): Owner-authored non-minimal CNameScript push (OP_PUSHDATA1 0x02 "{}")
    nonmin_spk = b"\x53" + bytes([len(name)]) + name.encode("utf-8") + b"\x4c\x02{}" + b"\x6d\x75" + spk1
    u1_nm_raw, _ = _make_name_update_tx(name, b"{}", spk1, u0_raw, 0, 1_000_000, sign_priv=priv1, raw_name_spk=nonmin_spk)
    b2_nm = build_regtest_block_with_tx(2, b1["block_hash"], 1700000020, u1_nm_raw)
    page_nm = {**page_multi, "headers": [_hdr_ent(b0), _hdr_ent(b1), _hdr_ent(b2_nm)], "updates": [_proof_from_blk(b1, nn_raw), _proof_from_blk(b2_nm, u0_raw)]}
    r_nm = v.verify_tier2_name_history_page(page_nm, pol1, expected_registration=reg, current_time=now_t)
    print(f"  [H-S2-10(3)] Owner-authored non-minimal CNameScript push: {r_nm.verdict} {r_nm.refusal_code}")
    assert r_nm.verdict == "REFUSE" and r_nm.refusal_code == "TICKET_PROOF_INVALID"

    # H-S2-10(3b): SLNK value_sat=546, duplicate SLNK, 0x06, 0x20(loc=0x02)
    valid_0b = sl.encode_opreturn(0x0B, "11" * 32, loc_type=0x00, h_c=1)
    bad_06 = b"\x6a\x05SLNK\x06\x22\x01" + b"\x11" * 32 + b"\x00"
    bad_20_loc2 = b"\x6a\x05SLNK\x20\x42\x01" + b"\x11" * 32 + b"\x02" + b"\x22" * 32
    for lbl, oprets in [
        ("value_sat=546", [(546, valid_0b)]),
        ("duplicate_SLNK", [(0, valid_0b), (0, valid_0b)]),
        ("action_0x06", [(0, bad_06)]),
        ("0x20_loc_0x02", [(0, bad_20_loc2)]),
    ]:
        u_raw, _ = _make_name_update_tx(name, b"{}", spk1, u0_raw, 0, 1_000_000, sign_priv=priv1, opreturns=oprets)
        bx = build_regtest_block_with_tx(2, b1["block_hash"], 1700000020, u_raw)
        pg = {**page_multi, "headers": [_hdr_ent(b0), _hdr_ent(b1), _hdr_ent(bx)], "updates": [_proof_from_blk(b1, nn_raw), _proof_from_blk(bx, u0_raw)]}
        rx = v.verify_tier2_name_history_page(pg, pol1, expected_registration=reg, current_time=now_t)
        print(f"  [H-S2-10(3b)] Tier-2 SLNK {lbl}: {rx.verdict} {rx.refusal_code}")
        assert rx.verdict == "REFUSE" and rx.refusal_code == "TICKET_PROOF_INVALID"

    # H-S2-10(4): headers[-1].nTime > current_time (+300s valid, +7201s refused, incl. len==1)
    r_t300 = v.verify_tier2_name_history_page(page_base, pol1, expected_registration=reg, current_time=b2["ntime"] - 300)
    r_t7201 = v.verify_tier2_name_history_page(page_base, pol1, expected_registration=reg, current_time=b2["ntime"] - 7201)
    print(f"  [H-S2-10(4)] nTime-current_time=+300: {r_t300.verdict}; +7201: {r_t7201.verdict} {r_t7201.refusal_code}")
    assert r_t300.verdict == "ADMIT" and r_t7201.verdict == "REFUSE" and r_t7201.refusal_code == "TICKET_PROOF_INVALID"

    # H-S2-13(T2): h_c_le64 high-bit overflow & post-at_height [valid 0x0b, second SLNK]
    for hc_val in [(1 << 53) + 1, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF]:
        op_hi = sl.encode_opreturn(0x0B, "11" * 32, loc_type=0x00, h_c=hc_val)
        u_hi, _ = _make_name_update_tx(name, b"{}", spk1, u0_raw, 0, 1_000_000, sign_priv=priv1, opreturns=[(0, op_hi)])
        b2_hi = build_regtest_block_with_tx(2, b1["block_hash"], 1700000020, u_hi)
        pg_hi = {**page_multi, "headers": [_hdr_ent(b0), _hdr_ent(b1), _hdr_ent(b2_hi)], "updates": [_proof_from_blk(b1, nn_raw), _proof_from_blk(b2_hi, u0_raw)]}
        r_hi = v.verify_tier2_name_history_page(pg_hi, pol1, expected_registration=reg, current_time=now_t)
        assert r_hi.verdict == "REFUSE" and r_hi.refusal_code == "TICKET_PROOF_INVALID"
    # Post-at_height mixed [valid 0x0b, second SLNK] -> ignored without poisoning at_height=1
    u_mix, _ = _make_name_update_tx(name, b"{}", spk1, u0_raw, 0, 1_000_000, sign_priv=priv1, opreturns=[(0, valid_0b), (0, valid_0b)])
    b2_mix = build_regtest_block_with_tx(2, b1["block_hash"], 1700000020, u_mix)
    pg_mix = {**page_multi, "headers": [_hdr_ent(b0), _hdr_ent(b1), _hdr_ent(b2_mix)], "updates": [_proof_from_blk(b1, nn_raw), _proof_from_blk(b2_mix, u0_raw)]}
    r_mix_ah1 = v.verify_tier2_name_history_page(pg_mix, pol1, expected_registration=reg, current_time=now_t, at_height=1)
    print(f"  [H-S2-13(T2)] High-bit h_c refused; post-at_height dup SLNK at at_height=1: {r_mix_ah1.verdict}")
    assert r_mix_ah1.verdict == "ADMIT" and "slnk_frame" not in r_mix_ah1.details["verified_updates"][-1]


if __name__ == "__main__":
    test_h_s2_01()
    test_h_s2_02()
    test_h_s2_03()
    test_h_s2_09_10_13_14_tier2()
    print("\nALL s2_t1_tier2_spv.py assertions PASSED!")
