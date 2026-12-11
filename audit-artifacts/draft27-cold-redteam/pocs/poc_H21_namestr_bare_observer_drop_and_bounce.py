#!/usr/bin/env python3
"""PoC H-21 [Class I — MEDIUM (+ Class II on H-21(1))]: NameStr schema permits bare/malformed names that ColdNamecoinObserver silently drops (+ P1->P2->P1 bounce & standalone BranchKeySpec controls).

Citations:
  - Spec: schemas/common.schema.json NameStr (L186-192), BranchKeySpec (L255-275);
          spec/SPEC-03-identity-and-custody.md §1.2 (L44)
  - Impl: tools/nc_rpc_adapter.py:418 (_collect_wire_hints filters `if isinstance(nv, str) and "/" in nv:` -> silently drops schema-valid bare NameStr!),
          tools/seallink_verifier.py:4563 (H-21(1) P1->P2->P1 bounce refused NAME_OWNER_MISMATCH -> Class II spec gap),
          tools/seallink_verifier.py:671,726 (standalone BranchKeySpec challenger_pk m>len(pks) & duplicate x-coords refused CHAIN_SCRIPT_UNSUPPORTED -> Class III)

Demonstrates:
  - Positive (Class I live split-brain):
    schemas/common.schema.json#/$defs/NameStr accepts bare names ("alice", "bob") and path-malformed
    names ("id/", "id//a", "id/../b"). Yet ColdNamecoinObserver._collect_wire_hints (nc_rpc_adapter.py:418)
    requires `"/" in nv`, silently dropping schema-valid bare names ("alice", "bob") from wire-object
    name discovery so ColdNamecoinObserver never queries name_history for them -> NAME_NOT_FOUND!
  - Negative controls:
    1. Namespaced "id/carol" IS collected by _collect_wire_hints; invalid empty/oversized/non-ASCII
       strings are rejected by NameStr schema (WIRE_MEMBER).
    2. H-21(1) (Class II spec gap, defended in tools/): P1 -> P2 -> P1 bounce with recent_block_height=110
       returns (None, "NAME_OWNER_MISMATCH") in resolve_role_policy.
    3. Standalone BranchKeySpec (challenger_pk) invalid multisig m=3 over 2 pks and duplicate x-coord
       [02X, 03X] return bad_script=True (CHAIN_SCRIPT_UNSUPPORTED) in _collect_curve_key_errors.
"""
from __future__ import annotations

import sys

import nc_rpc_adapter as nc
import seallink_ref as sl
import seallink_verifier as sv


def main() -> int:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema required"

    # --- Positive (Class I): NameStr schema accepts bare & malformed names, but ColdNamecoinObserver drops bare names ---
    for valid_by_schema in ("alice", "bob", "id/", "id//a", "id/../b"):
        assert sv.validate_against_schema("common.schema.json#/$defs/NameStr", valid_by_schema) is None, valid_by_schema

    wire_objs = [
        {"name": "alice", "ward_name": "bob", "guardian_name": "id/carol"},
    ]
    hint_names: set[str] = set()
    nc._collect_wire_hints(
        wire_objs,
        names=hint_names,
        policies_by_spk={},
        outpoints=set(),
        txids=set(),
        block_hashes=set(),
        continuation_vouts_by_frame={},
    )
    assert "alice" not in hint_names and "bob" not in hint_names, f"expected bare names dropped, got {hint_names}"
    assert "id/carol" in hint_names, f"expected namespaced id/carol collected, got {hint_names}"

    # End-to-end public ColdNamecoinObserver.build_chain_view check: bare "alice"/"bob" exist in name_history but are NEVER queried!
    _obs_bh = lambda h: sl.sha256(f"h21-obs-blk-{h}".encode()).hex()
    obs_now, obs_tip = 1770000000, 100
    obs_pk = sl.compressed_pubkey(sl.deterministic_privkey("h21-obs"))
    obs_spk, _ = sl.compile_script_policy({"kind": "key", "pk": obs_pk})
    tx_alice, tx_carol = sl.sha256(b"h21-tx-alice").hex(), sl.sha256(b"h21-tx-carol").hex()
    obs_txs = {
        tx_alice: {"txid": tx_alice, "version": 0x7100, "blockhash": _obs_bh(90), "confirmations": 11, "vin": [], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", obs_spk, name=b"alice", rand=b"\x01" * 8, value=b"{}").hex()}}]},
        tx_carol: {"txid": tx_carol, "version": 0x7100, "blockhash": _obs_bh(90), "confirmations": 11, "vin": [], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", obs_spk, name=b"id/carol", rand=b"\x02" * 8, value=b"{}").hex()}}]},
    }
    obs_nh = {"alice": [{"txid": tx_alice, "vout": 0, "height": 90}], "id/carol": [{"txid": tx_carol, "vout": 0, "height": 90}]}

    def obs_rpc(method: str, *args):
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": obs_tip, "headers": obs_tip, "bestblockhash": _obs_bh(obs_tip), "initialblockdownload": False, "mediantime": obs_now - 120}
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": obs_tip}}
        if method == "getblockhash":
            return _obs_bh(int(args[0]))
        if method == "getblockheader":
            h = next(i for i in range(obs_tip + 1) if _obs_bh(i) == args[0])
            return {"hash": args[0], "height": h, "time": obs_now - 60 - (obs_tip - h) * 10, "mediantime": obs_now - 120 - (obs_tip - h) * 10, "confirmations": obs_tip - h + 1}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            return dict(obs_txs[args[0]])
        if method == "name_history":
            return list(obs_nh[args[0]])
        raise RuntimeError(f"unexpected rpc {method}")

    obs = nc.ColdNamecoinObserver(obs_rpc, [("p1", obs_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_obs = obs.build_chain_view(wire_objects=wire_objs)
    assert "alice" not in cv_obs["names"] and "id/carol" in cv_obs["names"], sorted(cv_obs["names"].keys())

    # --- Negative Control 1: NameStr schema rejects empty string & non-ASCII ---
    assert sv.validate_against_schema("common.schema.json#/$defs/NameStr", "") == "WIRE_MEMBER"
    assert sv.validate_against_schema("common.schema.json#/$defs/NameStr", "id/al\u00e9") == "WIRE_MEMBER"

    # --- Negative Control 2 (H-21(1) Class II spec gap — defended in tools/ at L4563) ---
    v = sv.Tier1Verifier("regtest", "00" * 32)
    sk1, sk2 = sl.deterministic_privkey("h21-p1"), sl.deterministic_privkey("h21-p2")
    pk1, pk2 = sl.compressed_pubkey(sk1), sl.compressed_pubkey(sk2)
    pol1, pol2 = {"kind": "key", "pk": pk1}, {"kind": "key", "pk": pk2}
    spk1, _ = sl.compile_script_policy(pol1)
    spk2, _ = sl.compile_script_policy(pol2)
    k1 = sl.xonly_pubkey(sl.deterministic_privkey("h21-rk1"))
    now = 1770000000
    tip_h = 150
    _bh = lambda h: sl.sha256(f"h21-blk-{h}".encode()).hex()
    tip_hash = _bh(tip_h)
    u0_tx, u1_tx, u2_tx, u3_tx = [sl.sha256(f"h21-u{i}".encode()).hex() for i in range(4)]
    reg = {"txid": u0_tx, "vout": 0}
    val_k1 = sl.jcs_encode({"link": {"grant": k1}})
    updates_bounce = [
        {"txid": u0_tx, "vout": 0, "op": "NAME_FIRSTUPDATE", "confirmed_height": 100, "block_hash": _bh(100), "owner_policy": pol1, "firstupdate_self_funded": True, "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/bounce", rand=b"\x01" * 8, value=val_k1).hex()},
        {"txid": u1_tx, "vout": 0, "op": "NAME_UPDATE", "confirmed_height": 120, "block_hash": _bh(120), "owner_policy": pol2, "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/bounce", value=b"").hex(), "prev_input": {"txid": u0_tx, "vout": 0, "witness_policy": pol1, "sighash_bytes": [0x01]}},
        {"txid": u2_tx, "vout": 0, "op": "NAME_UPDATE", "confirmed_height": 125, "block_hash": _bh(125), "owner_policy": pol1, "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/bounce", value=b"").hex(), "prev_input": {"txid": u1_tx, "vout": 0, "witness_policy": pol2, "sighash_bytes": [0x01]}},
        {"txid": u3_tx, "vout": 0, "op": "NAME_UPDATE", "confirmed_height": 130, "block_hash": _bh(130), "owner_policy": pol1, "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/bounce", value=val_k1).hex(), "prev_input": {"txid": u2_tx, "vout": 0, "witness_policy": pol1, "sighash_bytes": [0x01]}},
    ]
    n_entry = {"registration": reg, "updates": updates_bounce}
    chain_b = sv.ChainView(
        {
            "network": "regtest",
            "genesis": "00" * 32,
            "node_reachable": True,
            "txindex": True,
            "in_ibd": False,
            "tip_height": tip_h,
            "tip_hash": tip_hash,
            "tip_header_time": now - 60,
            "tip_first_sight": now - 60,
            "tip_median_time_past": now - 120,
            "best_header_height": tip_h,
            "now": now,
            "clock_watermark": now - 10,
            "clock_source": "regtest_deterministic",
            "observation_bracket": {
                "consistent": True,
                "start": {"height": tip_h, "hash": tip_hash, "header_time": now - 60, "now": now},
                "end": {"height": tip_h, "hash": tip_hash, "header_time": now - 60, "now": now},
            },
            "rebracket_tip": {"height": tip_h, "hash": tip_hash, "header_time": now - 60, "now": now},
            "comparison_peers": [{"healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
            "blocks": {_bh(h): h for h in range(0, tip_h + 1)},
            "block_times": {str(h): now - 120 - (tip_h - h) * 60 for h in range(0, tip_h + 1)},
            "txs": {},
            "names": {"id/bounce": n_entry},
            "name_registrations": {"id/bounce": [n_entry]},
            "mempool": [],
        }
    )
    nrec_b, nerr_b = v.resolve_name("id/bounce", chain_b, expected_owner_policy=pol1, expected_registration=reg)
    assert nrec_b is not None and nerr_b is None, (nrec_b, nerr_b)
    res_b, err_b = v.resolve_role_policy(nrec_b, "grant", None, recent_block_height=110)
    assert res_b is None and err_b == "NAME_OWNER_MISMATCH", (res_b, err_b)

    # --- Negative Control 3: Standalone BranchKeySpec (challenger_pk) rejects m>len(pks) & duplicate x-coords ---
    pk_even = "02" + pk1[2:]
    pk_odd = "03" + pk1[2:]
    bk_m3, bsig_m3, bscr_m3 = sv._collect_curve_key_errors({"challenger_pk": {"m": 3, "pks": [pk1, pk2]}}, root_type="seallink-origin/1")
    assert bscr_m3 is True and bk_m3 is False and bsig_m3 is False
    bk_dx, bsig_dx, bscr_dx = sv._collect_curve_key_errors({"challenger_pk": {"m": 2, "pks": [pk_even, pk_odd]}}, root_type="seallink-origin/1")
    assert bscr_dx is True and bk_dx is False and bsig_dx is False

    print("PASS [positive/Class I]: NameStr schema admits bare 'alice'/'bob' (and 'id/', 'id//a', 'id/../b'), while nc_rpc_adapter._collect_wire_hints silently drops bare 'alice'/'bob'")
    print("PASS [negative control]: 'id/carol' is collected, H-21(1) P1->P2->P1 bounce refuses NAME_OWNER_MISMATCH, and standalone BranchKeySpec challenger_pk m=3/dup-x refuses CHAIN_SCRIPT_UNSUPPORTED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
