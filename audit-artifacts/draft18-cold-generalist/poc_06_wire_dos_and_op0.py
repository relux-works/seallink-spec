#!/usr/bin/env python3
"""
PoC 06: Wire Parser Unhandled Crash DoS, Hex Whitespace Truncation, Tier-1 OP_0
Empty-Value Rejection, 0x13 uint16 vout Wire Limit, P2WSH Script Collision, and
Name-Value / Locator Validation Gaps.

Targets:
  1. tools/seallink_ref.py:493 (`_sanitize_malformed_numbers_for_scan` bare `json.loads(tok)`
     without `parse_int` hook -> unhandled `ValueError: Exceeds the limit (4300 digits)` on 4,314B!)
  2. tools/seallink_ref.py:3541,3569,3371,3791,3925,4289 (`bytes.fromhex` strips whitespace:
     unhandled `IndexError` in `smt_verify_proof`, silent hash truncation in Merkle/SPV/AuxPoW!)
  3. tools/seallink_verifier.py:2482-2485,2780,2838 vs spec/SPEC-02-ledger-and-names.md:50
     (Tier-1 `_parse_update_value` & `resolve_role_policy` reject OP_0 empty name values
     as `NAME_VALUE_INVALID` instead of treating them as `{}`)
  4. tools/seallink_ref.py:2534,2541,2578 & spec/SPEC-02-ledger-and-names.md:223-226
     (`0x13 VOLUNTARY_REBIND` encodes `b2_reg_vout` as `uint16_le` (max 65535) while
     `Outpoint.vout` is `uint32` (0..4294967295); widening to `uint32_le` yields an 82B script <= 83B)
  5. tools/seallink_ref.py:2174-2222,2283-2313 (`either_of_2(2-of-2, BranchKeySpec)` compiles
     byte-for-byte identically to `arbiter_or_both`, causing `parse_p2wsh_owner_policy` to
     misclassify `either_of_2` as `arbiter_or_both`)
  6. tools/seallink_verifier.py:2457-2494 (`name-value` `nostr.relays` skips `validate_relay_uri`
     SSRF check; `nostr.names` non-"_" keys skip curve validity & SL-IDEN-003 disjointness) and
     tools/seallink_ref.py:4475-4608 vs schemas/common.schema.json:209-224 (`validate_locator_uri`
     accepts invalid schemes `":foo"`/`"123:foo"`, `seallink://` `%2e%2e`, uppercase inconsistency,
     RFC 7526 `192.88.99.1`, and `HttpsUri` schema vs `validate_https_uri` mismatch on `?query`)
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ALL_OPTIONAL_MODULES,
    ChainView,
    Tier1Verifier,
    validate_against_schema,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc06:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    owner_pol = {"kind": "key", "pk": pk33}
    return {"sk": sk, "pk33": pk33, "xonly": xonly, "owner_pol": owner_pol}


def make_chain(tip_h: int = 750000, now: int = 1750000000) -> dict[str, Any]:
    tip_hash = bh(tip_h)
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": now - 60,
        "tip_median_time_past": now - 120,
        "tip_first_sight": now - 30,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now,
        "clock_watermark": now - 100,
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": tip_hash, "height": tip_h},
            "end": {"hash": tip_hash, "height": tip_h},
        },
        "comparison_peers": [
            {"id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}
        ],
        "blocks": {bh(h): h for h in range(tip_h - 3000, tip_h + 1)},
        "block_times": {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)},
        "names": {},
        "name_registrations": {},
        "txs": {},
    }


def main() -> None:
    v = Tier1Verifier(enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)

    # ------------------------------------------------------------------
    # 1. Unhandled ValueError crash DoS in jcs_validate / verify_wire_bytes
    # ------------------------------------------------------------------
    print("=== 1. Unhandled ValueError crash DoS in jcs_validate / verify_wire_bytes ===")
    payload_dos = b'{"a":01,"b":' + b"1" * 4301 + b"}"
    assert len(payload_dos) == 4314
    crashed_jcs = None
    try:
        sl.jcs_validate(payload_dos)
    except ValueError as exc:
        crashed_jcs = str(exc)
    print(f"jcs_validate({len(payload_dos)}B) -> UNHANDLED ValueError: {crashed_jcs}")
    assert crashed_jcs is not None and "4300" in crashed_jcs

    crashed_wire = None
    try:
        v.verify_wire_bytes(payload_dos)
    except ValueError as exc:
        crashed_wire = str(exc)
    print(f"verify_wire_bytes({len(payload_dos)}B) -> UNHANDLED ValueError: {crashed_wire}")
    assert crashed_wire is not None and "4300" in crashed_wire

    # ------------------------------------------------------------------
    # 2. bytes.fromhex whitespace stripping -> IndexError crash & silent truncation
    # ------------------------------------------------------------------
    print("\n=== 2. bytes.fromhex whitespace stripping: IndexError crash & silent truncation ===")
    bad_smt_proof = {
        "root": "00" * 32,
        "key_str": "target:" + "00" * 32 + "|*",
        "state": "absent",
        "bitmap_hex": "  " + "00" * 31,  # len == 64, decodes to 31 bytes!
        "siblings": [],
    }
    crashed_smt = None
    try:
        sl.smt_verify_proof(bad_smt_proof)
    except IndexError as exc:
        crashed_smt = repr(exc)
    print(f"smt_verify_proof(bitmap_hex='  '+'00'*31) -> UNHANDLED IndexError: {crashed_smt}")
    assert crashed_smt is not None

    # Silent truncation in verify_btc_merkle_branch & rfc9162_verify_inclusion:
    # bytes.fromhex("  " + "aa"*31) silently produces 31-byte sibling hash instead of rejecting!
    leaf_le = b"\x11" * 32
    trunc_sib_hex = "  " + "aa" * 31
    assert len(trunc_sib_hex) == 64 and len(bytes.fromhex(trunc_sib_hex)) == 31
    forged_btc_root = sl.dsha256(leaf_le + bytes.fromhex(trunc_sib_hex)[::-1])
    btc_ok = sl.verify_btc_merkle_branch(leaf_le, 0, [trunc_sib_hex], forged_btc_root)
    print(f"verify_btc_merkle_branch with 31-byte whitespace-padded sibling: returned {btc_ok}")
    assert btc_ok is True

    rfc_leaf = sl.ckpt_leaf(1, "11" * 32)
    forged_rfc_root = sl.ckpt_node(rfc_leaf, bytes.fromhex(trunc_sib_hex)).hex()
    rfc_ok = sl.rfc9162_verify_inclusion(rfc_leaf, 0, 2, [trunc_sib_hex], forged_rfc_root)
    print(f"rfc9162_verify_inclusion with 31-byte whitespace-padded sibling: returned {rfc_ok}")
    assert rfc_ok is True

    # ------------------------------------------------------------------
    # 3. Tier-1 rejects OP_0 (0x00) empty name values (violates SPEC-02:50)
    # ------------------------------------------------------------------
    print("\n=== 3. Tier-1 OP_0 empty name value rejection vs SPEC-02:50 ===")
    ch = make_chain()
    k_o = kp("op0-owner")
    k_g = kp("op0-grant")
    spk = sl.compile_script_policy(k_o["owner_pol"])[0]
    reg = {"txid": h32("op0-fu"), "vout": 0}
    # OP_NAME_FIRSTUPDATE with empty OP_0 value (Namecoin Core default!), followed by OP_NAME_UPDATE with link.grant
    fu_empty_hex = sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=b"id/op0", rand=b"\x22" * 20, value=b"").hex()
    assert sl.parse_name_output(bytes.fromhex(fu_empty_hex))["value"] == ""
    upd_val_hex = sl.encode_name_output("NAME_UPDATE", spk, name=b"id/op0", value=sl.jcs_encode({"link": {"grant": k_g["xonly"]}})).hex()
    upd_txid = h32("op0-upd1")
    rec_op0 = {
        "registration": reg,
        "history_truncated": False,
        "updates": [
            {
                "txid": reg["txid"],
                "vout": 0,
                "op": "NAME_FIRSTUPDATE",
                "confirmed_height": 749000,
                "block_hash": bh(749000),
                "block_time": ch["block_times"]["749000"],
                "output_script_hex": fu_empty_hex,
                "owner_policy": k_o["owner_pol"],
                "firstupdate_self_funded": True,
            },
            {
                "txid": upd_txid,
                "vout": 0,
                "op": "NAME_UPDATE",
                "confirmed_height": 749100,
                "block_hash": bh(749100),
                "block_time": ch["block_times"]["749100"],
                "output_script_hex": upd_val_hex,
                "owner_policy": k_o["owner_pol"],
                "prev_input": {
                    "txid": reg["txid"],
                    "vout": 0,
                    "witness_policy": k_o["owner_pol"],
                    "sighash_bytes": [0x01],
                },
            },
        ],
    }
    ch["names"]["id/op0"] = rec_op0
    ch["name_registrations"]["id/op0"] = [rec_op0]

    # Case 3a: Direct _parse_update_value on OP_0 update -> NAME_VALUE_INVALID!
    parsed_v, parsed_err = v._parse_update_value(rec_op0["updates"][0], "id/op0")
    print(f"3a. _parse_update_value(OP_0 empty value): val={parsed_v}, err={parsed_err}")
    assert parsed_err == "NAME_VALUE_INVALID"

    # Case 3b: resolve_name at_height=749000 (initial OP_0 state) -> NAME_VALUE_INVALID!
    n_at_fu, err_at_fu = v.resolve_name("id/op0", ChainView(ch), at_height=749000)
    print(f"3b. resolve_name(id/op0, at_height=749000 [OP_0]): err={err_at_fu}")
    assert err_at_fu == "NAME_VALUE_INVALID"

    # Case 3c: resolve_role_policy with recent_block_height=749100 walks updates[0] (OP_0) -> NAME_VALUE_INVALID!
    n_tip, err_tip = v.resolve_name("id/op0", ChainView(ch))
    assert err_tip is None and n_tip is not None
    rp_res, rp_err = v.resolve_role_policy(n_tip, "grant", recent_block_height=749100)
    print(f"3c. resolve_role_policy(id/op0, 'grant', recent_block_height=749100): err={rp_err}")
    assert rp_err == "NAME_VALUE_INVALID"

    # Case 3d: Mempool OP_NAME_UPDATE clearing value back to OP_0 -> NAME_VALUE_INVALID instead of NAME_ROLE_CHANGED!
    ch_mp = copy.deepcopy(ch)
    mp_empty_hex = sl.encode_name_output("NAME_UPDATE", spk, name=b"id/op0", value=b"").hex()
    ch_mp["names"]["id/op0"]["mempool_updates"] = [
        {
            "txid": h32("op0-mp-clear"),
            "vout": 0,
            "op": "NAME_UPDATE",
            "output_script_hex": mp_empty_hex,
            "owner_policy": k_o["owner_pol"],
            "prev_input": {
                "txid": upd_txid,
                "vout": 0,
                "witness_policy": k_o["owner_pol"],
                "sighash_bytes": [0x01],
            },
        }
    ]
    n_mp, err_mp = v.resolve_name("id/op0", ChainView(ch_mp))
    assert err_mp is None and n_mp is not None
    _, rp_mp_err = v.resolve_role_policy(n_mp, "grant")
    print(f"3d. resolve_role_policy with mempool OP_0 clear: err={rp_mp_err} (expected NAME_ROLE_CHANGED)")
    assert rp_mp_err == "NAME_VALUE_INVALID"

    # ------------------------------------------------------------------
    # 4. 0x13 VOLUNTARY_REBIND uint16 b2_reg_vout vs Outpoint.vout uint32
    # ------------------------------------------------------------------
    print("\n=== 4. 0x13 VOLUNTARY_REBIND uint16 b2_reg_vout vs Outpoint.vout uint32 ===")
    op_vout_65536 = {"txid": "11" * 32, "vout": 65536}
    sch_op_err = validate_against_schema("schemas/common.schema.json#/$defs/Outpoint", op_vout_65536, require_jsonschema=True)
    enc_err = None
    try:
        sl.encode_opreturn(0x13, "22" * 32, b2_reg_txid_hex="11" * 32, b2_reg_vout=65536, delay_blocks=144)
    except ValueError as exc:
        enc_err = str(exc)
    cur_len = len(sl.encode_opreturn(0x13, "22" * 32, b2_reg_txid_hex="11" * 32, b2_reg_vout=65535, delay_blocks=144))
    widened_len = cur_len + 2  # uint16 (2B) -> uint32 (4B) => 74B payload (direct push 0x4a) => 82B script <= 83B!
    print(f"Outpoint(vout=65536) schema_err={sch_op_err}, encode_opreturn(0x13, vout=65536) -> ValueError({enc_err})")
    print(f"Current 0x13 script size={cur_len}B; widened uint32_le vout script size={widened_len}B (<= 83B Namecoin relay limit)")
    assert sch_op_err is None and enc_err == "CHAIN_FRAME_INVALID" and cur_len == 80 and widened_len == 82

    # ------------------------------------------------------------------
    # 5. either_of_2(2-of-2, BranchKeySpec) vs arbiter_or_both script collision
    # ------------------------------------------------------------------
    print("\n=== 5. either_of_2(2-of-2, BranchKeySpec) vs arbiter_or_both script collision ===")
    pks = sorted([kp(f"col-{i}")["pk33"] for i in range(4)])
    # Ensure canonical_branch_pair ordering: dict sorts BEFORE str or after? Let's check exact sort order!
    m22 = {"m": 2, "pks": [pks[0], pks[1]]}
    arb = {"m": 2, "pks": [pks[2], pks[3]]}
    # Force a < b where a is m22 (2-of-2) and b is arb (another BranchKeySpec with lexicographically larger JCS)
    assert sl._branch_spec_sort_key(m22) < sl._branch_spec_sort_key(arb)
    pol_either = {"kind": "branch", "template": "either_of_2", "keys": {"a": m22, "b": arb}}
    pol_arbiter = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": pks[0], "b": pks[1], "arbiter": arb}}
    spk_e, ws_e = sl.compile_script_policy(pol_either)
    spk_a, ws_a = sl.compile_script_policy(pol_arbiter)
    assert ws_e is not None and ws_a is not None
    parsed_back = sl.parse_p2wsh_owner_policy(ws_e)
    print(f"either_of_2 spk == arbiter_or_both spk: {spk_e == spk_a}")
    print(f"either_of_2 ws  == arbiter_or_both ws : {ws_e == ws_a} ({len(ws_e)} bytes)")
    print(f"parse_p2wsh_owner_policy(either_of_2.ws) returned template={parsed_back['template'] if parsed_back else None}")
    assert spk_e == spk_a and ws_e == ws_a and parsed_back == pol_arbiter

    # ------------------------------------------------------------------
    # 6. name-value nostr SSRF/disjointness gaps & LocatorUri/HttpsUri drift
    # ------------------------------------------------------------------
    print("\n=== 6. name-value nostr SSRF/disjointness & LocatorUri/HttpsUri drift ===")
    k_no = kp("nostr-owner")
    spk_no = sl.compile_script_policy(k_no["owner_pol"])[0]
    # Value with SSRF private IP relay AND non-"_" nostr key colliding with owner_policy x-coord!
    nv_bad = {
        "nostr": {
            "names": {
                "_": kp("nostr-root")["xonly"],
                "alice": k_no["xonly"],  # REUSES owner_policy x-coordinate!
            },
            "relays": {
                kp("nostr-root")["xonly"]: ["wss://169.254.169.254/latest", "wss://127.0.0.1/relay"],
            },
        }
    }
    nv_upd = {
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_no, name=b"id/nvbad", value=sl.jcs_encode(nv_bad)).hex(),
        "owner_policy": k_no["owner_pol"],
    }
    nv_parsed, nv_err = v._parse_update_value(nv_upd, "id/nvbad")
    print(f"6a. _parse_update_value(SSRF relays + owner-key reuse in nostr.names.alice): err={nv_err}")
    assert nv_err is None and nv_parsed is not None
    assert sl.validate_relay_uri("wss://169.254.169.254/latest") is False

    # LocatorUri bugs
    loc_empty_scheme = sl.validate_locator_uri(":foo")
    loc_digit_scheme = sl.validate_locator_uri("123:foo")
    loc_seallink_pct = sl.validate_locator_uri("seallink://id/alice/%2e%2e/secret")
    loc_upper_https = sl.validate_locator_uri("HTTPS://example.com/a")
    loc_upper_blossom = sl.validate_locator_uri("BLOSSOM://example.com/" + "a" * 64)
    loc_6to4 = sl.validate_https_uri("https://192.88.99.1/x")
    https_q_fn = sl.validate_https_uri("https://example.com?foo=bar")
    https_q_schema = validate_against_schema("schemas/common.schema.json#/$defs/HttpsUri", "https://example.com?foo=bar", require_jsonschema=True)
    print(f"6b. validate_locator_uri(':foo')={loc_empty_scheme}, validate_locator_uri('123:foo')={loc_digit_scheme}")
    print(f"6c. validate_locator_uri('seallink://id/alice/%2e%2e/secret')={loc_seallink_pct}")
    print(f"6d. uppercase scheme asymmetry: HTTPS={loc_upper_https}, BLOSSOM={loc_upper_blossom}")
    print(f"6e. RFC 7526 6to4 anycast validate_https_uri('https://192.88.99.1/x')={loc_6to4}")
    print(f"6f. HttpsUri('https://example.com?foo=bar'): validate_https_uri={https_q_fn}, schema_err={https_q_schema}")
    assert loc_empty_scheme is True and loc_digit_scheme is True
    assert loc_seallink_pct is True
    assert loc_upper_https is True and loc_upper_blossom is False
    assert https_q_fn is True and https_q_schema == "WIRE_MEMBER"

    print("\nPOC 06 CONFIRMED: all 6 wire/script/parser/name-value defects reproduced!")


if __name__ == "__main__":
    main()
