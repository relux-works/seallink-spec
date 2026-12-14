#!/usr/bin/env python3
"""Phase-2 Empirical Verification — OP_RETURN Merge, Merkle 0x02/0x04/0x09, & 0x0b h_c (H-S2-04, H-S2-12, H-S2-13[T1])."""
from __future__ import annotations

import copy
from typing import Any

from lib_s2_common import (
    dummy_der_sig_hex,
    make_base_chainview,
    make_funding_tx,
    make_key_policy,
    validate_chainview_schema,
)
import seallink_ref as sl
import seallink_verifier as sv


def _setup_name_with_0x0b(
    *,
    u1_extra: dict[str, Any],
    tx_entry: dict[str, Any] | None = None,
    at_height: int | None = None,
    check_schema: bool = True,
) -> tuple[dict[str, Any] | None, str | None, dict[str, Any]]:
    cv = make_base_chainview(network="regtest", tip_height=20, now=1700001000)
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=cv["genesis"],
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )
    _, pol, spk = make_key_policy("s204-owner")
    name = "id/s204"
    u0_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=name.encode(), rand=b"\x01" * 16, value=b"{}").hex()
    u1_spk = sl.encode_name_output("NAME_UPDATE", spk, name=name.encode(), value=b"{}").hex()
    tx0 = "10" * 32
    tx1 = "20" * 32
    u1: dict[str, Any] = {
        "op": "NAME_UPDATE",
        "txid": tx1,
        "vout": 0,
        "confirmed_height": 12,
        "block_hash": f"{12:064x}",
        "output_script_hex": u1_spk,
        "owner_policy": pol,
        "prev_input": {"txid": tx0, "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol},
    }
    u1.update(u1_extra)
    cv["names"][name] = {
        "registration": {"txid": tx0, "vout": 0},
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE",
                "txid": tx0,
                "vout": 0,
                "confirmed_height": 10,
                "block_hash": f"{10:064x}",
                "output_script_hex": u0_spk,
                "owner_policy": pol,
                "firstupdate_self_funded": True,
            },
            u1,
        ],
    }
    if tx_entry is not None:
        cv["txs"][tx1] = tx_entry
    if check_schema:
        validate_chainview_schema(cv)
    rec, err = v.resolve_name(name, sv.ChainView(cv), expected_owner_policy=pol, at_height=at_height)
    return rec, err, cv


def test_h_s2_04() -> None:
    print("\n--- H-S2-04: OP_RETURN Merge-All Dedup, opreturn_hex Paradox, outputs{} Aliasing, Non-Minimal Push ---")
    valid_0b = sl.encode_opreturn(0x0B, "aa" * 32, loc_type=0x00, h_c=11).hex()

    # 1. Two identical unindexed SLNK entries in opreturns[] -> MUST detect duplicate (CHAIN_FRAME_INVALID)!
    _, err_dup_unidx, _ = _setup_name_with_0x0b(
        u1_extra={
            "opreturns": [
                {"script_pubkey_hex": valid_0b, "value_sat": 0},
                {"script_pubkey_hex": valid_0b, "value_sat": 0},
            ]
        }
    )
    print(f"  [1] Two identical unindexed SLNK in opreturns[]: {err_dup_unidx}")
    assert err_dup_unidx == "CHAIN_FRAME_INVALID"

    # 2a. outputs["1"] omitting value_sat + opreturns supplying (vout:1, value_sat:0) -> fails closed CHAIN_FRAME_INVALID!
    _, err_omit_vs, _ = _setup_name_with_0x0b(
        u1_extra={"opreturns": [{"vout": 1, "script_pubkey_hex": valid_0b, "value_sat": 0}]},
        tx_entry={
            "confirmed_height": 12,
            "block_hash": f"{12:064x}",
            "outputs": {"1": {"script_pubkey_hex": valid_0b}},  # omitted value_sat!
        },
    )
    print(f"  [2a] outputs['1'] omitted value_sat + opreturns(vout=1, value_sat=0): {err_omit_vs}")
    assert err_omit_vs == "CHAIN_FRAME_INVALID"

    # 2b. Non-canonical outputs{"1": ..., "01": ...} key aliasing!
    # Two DISTINCT physical keys in outputs map ("1" and "01") with identical (spk, value_sat=0)
    # collapse to identical vout=1 via int("01") == int("1") == 1!
    # PASSES strict chainview.schema.json (outputs has no propertyNames pattern!).
    rec_alias, err_alias, _ = _setup_name_with_0x0b(
        u1_extra={},
        tx_entry={
            "confirmed_height": 12,
            "block_hash": f"{12:064x}",
            "outputs": {
                "1": {"script_pubkey_hex": valid_0b, "value_sat": 0},
                "01": {"script_pubkey_hex": valid_0b, "value_sat": 0},
            },
        },
        check_schema=True,
    )
    print(f"  [2b] outputs['1'] + outputs['01'] key aliasing (passes chainview.schema.json!): err={err_alias}, breaks={len((rec_alias or {}).get('_compromised_breaks', []))}")
    assert err_alias is None and rec_alias is not None and len(rec_alias["_compromised_breaks"]) == 1

    # Paired Honest Control for 2b: canonical distinct keys "1" and "2" with identical SLNK -> refused CHAIN_FRAME_INVALID!
    _, err_two_vouts, _ = _setup_name_with_0x0b(
        u1_extra={},
        tx_entry={
            "confirmed_height": 12,
            "block_hash": f"{12:064x}",
            "outputs": {
                "1": {"script_pubkey_hex": valid_0b, "value_sat": 0},
                "2": {"script_pubkey_hex": valid_0b, "value_sat": 0},
            },
        },
    )
    print(f"  [2b Control] outputs['1'] + outputs['2'] identical SLNK: {err_two_vouts}")
    assert err_two_vouts == "CHAIN_FRAME_INVALID"

    # 2c. Python value_sat: False (isinstance(False, int) == True, type(False) is int == False)
    _, err_bool_vs, _ = _setup_name_with_0x0b(
        u1_extra={"opreturns": [{"vout": 1, "script_pubkey_hex": valid_0b, "value_sat": False}]},
        check_schema=False,  # JSON Schema rejects boolean for integer; test verifier runtime guard too!
    )
    print(f"  [2c] value_sat=False runtime guard: {err_bool_vs}")
    assert err_bool_vs == "CHAIN_FRAME_INVALID"

    # 3a. opreturn_hex alone on ChainViewTx with outputs: {} -> silently ignored (returns None/0 breaks) vs outputs omitted -> accepted!
    rec_empty_outs, err_empty_outs, _ = _setup_name_with_0x0b(
        u1_extra={},
        tx_entry={
            "confirmed_height": 12,
            "block_hash": f"{12:064x}",
            "outputs": {},
            "opreturn_hex": valid_0b,
        },
    )
    rec_no_outs, err_no_outs, _ = _setup_name_with_0x0b(
        u1_extra={},
        tx_entry={
            "confirmed_height": 12,
            "block_hash": f"{12:064x}",
            "opreturn_hex": valid_0b,
        },
    )
    print(
        f"  [3a] ChainViewTx opreturn_hex with outputs={{}}: breaks={len((rec_empty_outs or {}).get('_compromised_breaks', []))}; "
        f"with outputs omitted: breaks={len((rec_no_outs or {}).get('_compromised_breaks', []))}"
    )
    assert err_empty_outs is None and len(rec_empty_outs["_compromised_breaks"]) == 0
    assert err_no_outs is None and len(rec_no_outs["_compromised_breaks"]) == 1

    # 3b. Does resolve_name merge chain.txs[u.txid].opreturns[]?
    rec_tx_oprets, err_tx_oprets, _ = _setup_name_with_0x0b(
        u1_extra={"opreturns": []},
        tx_entry={
            "confirmed_height": 12,
            "block_hash": f"{12:064x}",
            "opreturns": [{"vout": 1, "script_pubkey_hex": valid_0b, "value_sat": 0}],
        },
    )
    print(f"  [3b] u.opreturns=[] + chain.txs[u.txid].opreturns=[0x0b]: err={err_tx_oprets}, breaks={len((rec_tx_oprets or {}).get('_compromised_breaks', []))}")
    assert err_tx_oprets is None and len(rec_tx_oprets["_compromised_breaks"]) == 1

    # 4. Non-minimal OP_PUSHDATA1/2/4 vs 4-byte 'SLNK' / combined push
    nonmin_pd1 = (b"\x6a\x4c\x05SLNK\x0b\x2a\x01" + b"\xaa" * 32 + b"\x0b\x00\x00\x00\x00\x00\x00\x00\x00").hex()
    nonmin_pd2 = (b"\x6a\x4d\x05\x00SLNK\x0b\x2a\x01" + b"\xaa" * 32 + b"\x0b\x00\x00\x00\x00\x00\x00\x00\x00").hex()
    nonmin_pd4 = (b"\x6a\x4e\x05\x00\x00\x00SLNK\x0b\x2a\x01" + b"\xaa" * 32 + b"\x0b\x00\x00\x00\x00\x00\x00\x00\x00").hex()
    push4_slnk = b"\x6a\x04SLNK".hex()
    combined_slnk = (b"\x6a\x2fSLNK\x0b\x01" + b"\xaa" * 32 + b"\x0b\x00\x00\x00\x00\x00\x00\x00\x00").hex()
    for lbl, hx, exp_is_slnk in [
        ("OP_PUSHDATA1 05 SLNK", nonmin_pd1, True),
        ("OP_PUSHDATA2 0500 SLNK", nonmin_pd2, True),
        ("OP_PUSHDATA4 05000000 SLNK", nonmin_pd4, True),
        ("PUSH4 SLNK", push4_slnk, False),
        ("combined PUSH47 SLNK...", combined_slnk, False),
    ]:
        got_s = sl.is_slnk_opreturn(bytes.fromhex(hx))
        _, err_p, _ = _setup_name_with_0x0b(u1_extra={"opreturns": [{"vout": 1, "script_pubkey_hex": hx, "value_sat": 0}]})
        print(f"  [4] {lbl}: is_slnk={got_s}, resolve_name err={err_p}")
        assert got_s is exp_is_slnk
        assert (err_p == "CHAIN_FRAME_INVALID") if exp_is_slnk else (err_p is None)


def test_h_s2_12() -> None:
    print("\n--- H-S2-12: SPEC-02:292 0x04/0x09 'batch anchors' contradicts registry/opreturn-actions.json & code ---")
    cv = make_base_chainview(network="regtest", tip_height=20, now=1700001000)
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=cv["genesis"],
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )
    # Build a minimal contract + autonomous assent + MerkleProof whose root is committed in 0x02 vs 0x04 vs 0x09
    _, pol_a, spk_a = make_key_policy("s212-a-owner")
    _, pol_b, spk_b = make_key_policy("s212-b-owner")
    priv_ga = sl.deterministic_privkey("s212-a-grant")
    pk_ga = sl.xonly_pubkey(priv_ga)
    priv_gb = sl.deterministic_privkey("s212-b-grant")
    pk_gb = sl.xonly_pubkey(priv_gb)
    reg_a = {"txid": "a1" * 32, "vout": 0}
    reg_b = {"txid": "b1" * 32, "vout": 0}
    for nm, reg, pol, spk, gk in [
        ("id/s212a", reg_a, pol_a, spk_a, pk_ga),
        ("id/s212b", reg_b, pol_b, spk_b, pk_gb),
    ]:
        val = sl.jcs_encode({"link": {"grant": gk}})
        cv["names"][nm] = {
            "registration": reg,
            "updates": [{
                "op": "NAME_FIRSTUPDATE",
                "txid": reg["txid"],
                "vout": 0,
                "confirmed_height": 10,
                "block_hash": f"{10:064x}",
                "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=nm.encode(), rand=b"\x01" * 16, value=val).hex(),
                "owner_policy": pol,
                "firstupdate_self_funded": True,
            }],
        }
    _, seal_pol, seal_spk = make_key_policy("s212-contract-seal")
    make_funding_tx(cv, "c0" * 32, 10, {"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000}})
    contract = {
        "type": "seallink-contract/1",
        "network": "regtest",
        "genesis": cv["genesis"],
        "profile": "test/simple",
        "contract_salt": "55" * 32,
        "parties": [
            {
                "party_id": "p1",
                "role": "client",
                "name_pin": {"name": "id/s212a", "registration": reg_a, "owner_policy": pol_a},
                "signing_policy": {"m": 1, "pks": [pk_ga]},
            },
            {
                "party_id": "p2",
                "role": "vendor",
                "name_pin": {"name": "id/s212b", "registration": reg_b, "owner_policy": pol_b},
                "signing_policy": {"m": 1, "pks": [pk_gb]},
            },
        ],
        "window": {"not_before_height": 10, "not_after_height": 30},
        "seal": {"txid": "c0" * 32, "vout": 0, "script_policy": seal_pol},
        "clause_commitments": ["11" * 32],
    }
    cid = sl.object_id(contract)
    assent_payload = {
        "type": "seallink-assent/1",
        "network": "regtest",
        "genesis": cv["genesis"],
        "target_type": "seallink-contract/1",
        "target_id": cid,
        "party_id": "p1",
        "party_role": "client",
        "party_name": "id/s212a",
        "issued_at": cv["block_times"]["12"] - 10,
        "expires_at": cv["block_times"]["12"] + 3600,
        "nonce": "77" * 32,
    }
    assent_env = sl.sign_envelope(assent_payload, [priv_ga])
    acaddr = sl.content_addr(assent_env)
    mroot, proofs = sl.build_merkle_tree([acaddr, "99" * 32])
    mproof = proofs[acaddr]

    for action_code, txid in [(0x02, "d2" * 32), (0x04, "d4" * 32), (0x09, "d9" * 32)]:
        opret = sl.encode_opreturn(action_code, mroot, loc_type=0x00).hex()
        make_funding_tx(cv, txid, 12, {"0": {"script_pubkey_hex": opret, "value_sat": 0}})
        validate_chainview_schema(cv)
        res = v.verify_assent(
            assent_env,
            contract,
            None,
            sv.ChainView(cv),
            anchor_height=12,
            anchor_time=cv["block_times"]["12"],
            assent_anchor_txid=txid,
            assent_batch_proof=mproof,
        )
        print(f"  MerkleProof anchored under 0x{action_code:02x}: {res.verdict} {res.refusal_code}")
        if action_code == 0x02:
            assert res.verdict == "ADMIT", f"Honest 0x02 control failed: {res}"
        else:
            assert res.verdict == "REFUSE" and res.refusal_code == "CONTRACT_ASSENT_INVALID"


def test_h_s2_13_tier1() -> None:
    print("\n--- H-S2-13 (Tier-1): 0x0b h_c_le64 high-bit overflow & post-at_height mixed [valid 0x0b, 2nd SLNK] ---")
    for hc_val in [(1 << 53) + 1, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF]:
        op_hi = sl.encode_opreturn(0x0B, "aa" * 32, loc_type=0x00, h_c=hc_val).hex()
        _, err_live, _ = _setup_name_with_0x0b(u1_extra={"opreturns": [{"vout": 1, "script_pubkey_hex": op_hi, "value_sat": 0}]})
        rec_ah11, err_ah11, _ = _setup_name_with_0x0b(
            u1_extra={"opreturns": [{"vout": 1, "script_pubkey_hex": op_hi, "value_sat": 0}]},
            at_height=11,
        )
        print(f"  h_c={hex(hc_val)}: live={err_live}, at_height=11={err_ah11} (breaks={len((rec_ah11 or {}).get('_compromised_breaks', []))})")
        assert err_live == "CHAIN_FRAME_INVALID"
        assert err_ah11 is None and len(rec_ah11["_compromised_breaks"]) == 0

    # Also test under had_custody_break=True (u1 breaks custody at 11, u2 emits high-bit h_c at 12)!
    cv = make_base_chainview(network="regtest", tip_height=20, now=1700001000)
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cv["genesis"], enforce_schemas=True, require_jsonschema=True)
    _, pol1, spk1 = make_key_policy("s213-k1")
    _, pol2, spk2 = make_key_policy("s213-k2")
    name = "id/s213"
    op_max = sl.encode_opreturn(0x0B, "aa" * 32, loc_type=0x00, h_c=0xFFFFFFFFFFFFFFFF).hex()
    cv["names"][name] = {
        "registration": {"txid": "10" * 32, "vout": 0},
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE", "txid": "10" * 32, "vout": 0, "confirmed_height": 10, "block_hash": f"{10:064x}",
                "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=name.encode(), rand=b"\x01" * 16, value=b"{}").hex(),
                "owner_policy": pol1, "firstupdate_self_funded": True,
            },
            {
                "op": "NAME_UPDATE", "txid": "11" * 32, "vout": 0, "confirmed_height": 11, "block_hash": f"{11:064x}",
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk2, name=name.encode(), value=b"{}").hex(),
                "owner_policy": pol2,
                "prev_input": {"txid": "10" * 32, "vout": 0, "sighash_bytes": [0x81], "witness_policy": pol1},  # Custody break!
            },
            {
                "op": "NAME_UPDATE", "txid": "12" * 32, "vout": 0, "confirmed_height": 12, "block_hash": f"{12:064x}",
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk2, name=name.encode(), value=b"{}").hex(),
                "owner_policy": pol2,
                "prev_input": {"txid": "11" * 32, "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol2},
                "opreturns": [{"vout": 1, "script_pubkey_hex": op_max, "value_sat": 0}],
            },
        ],
    }
    validate_chainview_schema(cv)
    _, err_brk_hi = v.resolve_name(name, sv.ChainView(cv), expected_owner_policy=pol2)
    print(f"  had_custody_break=True + h_c=0xffffffffffffffff: {err_brk_hi}")
    assert err_brk_hi == "CHAIN_FRAME_INVALID"

    # Post-at_height mixed [valid 0x0b, second SLNK]
    valid_0b = sl.encode_opreturn(0x0B, "aa" * 32, loc_type=0x00, h_c=11).hex()
    rec_mix, err_mix, _ = _setup_name_with_0x0b(
        u1_extra={
            "opreturns": [
                {"vout": 1, "script_pubkey_hex": valid_0b, "value_sat": 0},
                {"vout": 2, "script_pubkey_hex": valid_0b, "value_sat": 0},
            ]
        },
        at_height=11,
    )
    print(f"  Post-at_height mixed [valid 0x0b, 2nd SLNK] at at_height=11: err={err_mix}, breaks={len((rec_mix or {}).get('_compromised_breaks', []))}")
    assert err_mix is None and len(rec_mix["_compromised_breaks"]) == 0


if __name__ == "__main__":
    test_h_s2_04()
    test_h_s2_12()
    test_h_s2_13_tier1()
    print("\nALL s2_t2_opreturn_and_merkle.py assertions PASSED!")
