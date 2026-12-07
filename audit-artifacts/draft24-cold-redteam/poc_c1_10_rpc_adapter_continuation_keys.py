#!/usr/bin/env python3
"""PoC C1-10 (F-11, HIGH, Class I): nc_rpc_adapter.py _CONTINUATION_SEAL_KEYS
Typo ("roster_prev_outpoint" vs "prev_roster_outpoint") & Missing "prev_outpoint"
Causes False absent_from_utxo=True (Silent Guardian Slot Burn / Origin Fault).

Proves against unmodified SealLink v1.0.0-draft.24 (58ab5b5af4d1a8c1):
  In schemas/guardian.schema.json:
    - RosterRecord uses "prev_roster_outpoint" (line 197), NOT "roster_prev_outpoint".
    - GuardianRecord (initial/appointed) uses "prev_outpoint" (lines 119, 149).
  In tools/nc_rpc_adapter.py:207-221:
    - _CONTINUATION_SEAL_KEYS contains the typo "roster_prev_outpoint" and omits
      "prev_outpoint" completely!
  When ColdNamecoinObserver.build_chain_view inspects an unhinted spent outpoint
  from RosterRecord.payload.prev_roster_outpoint or GuardianRecord.payload.prev_outpoint
  whose spend happened > max_spender_scan_blocks ago:
    1. Because neither key is in _CONTINUATION_SEAL_KEYS, line 2241 sets
       require_spender_tx=False!
    2. _find_spender_cold returns (None, absent=True) instead of raising
       SPENDER_SCAN_LIMIT_EXCEEDED, so build_chain_view emits
       node_reachable=True AND outputs["0"]["absent_from_utxo"]=True (causing
       downstream origin/guardian verification to misclassify a scan-bounded
       honest spend as a missing/contested spend instead of retryable
       CHAIN_UNHEALTHY)!
  Negative Control:
    - An identical spent outpoint under "status_prev_outpoint" (which IS in
      _CONTINUATION_SEAL_KEYS) sets require_spender_tx=True, hits
      SPENDER_SCAN_LIMIT_EXCEEDED, and cleanly sets node_reachable=False
      (CHAIN_UNHEALTHY) with NO false absent_from_utxo!
"""
import hashlib
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import nc_rpc_adapter as nc
import seallink_ref as sl
import seallink_verifier as sv


def _h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def main() -> int:
    assert sv.jsonschema_available(), "jsonschema Draft 2020-12 MUST be installed"

    # Confirm exact schema vs _CONTINUATION_SEAL_KEYS mismatch statically as well
    assert "roster_prev_outpoint" in nc._CONTINUATION_SEAL_KEYS
    assert "prev_roster_outpoint" not in nc._CONTINUATION_SEAL_KEYS
    assert "prev_outpoint" not in nc._CONTINUATION_SEAL_KEYS
    assert "status_prev_outpoint" in nc._CONTINUATION_SEAL_KEYS

    # Mock RPC environment: tip=20, seal tx created at h=2, spent at h=3 (not in UTXO set),
    # scanned with max_spender_scan_blocks=2 so scan window [2..4] vs tip=20 exceeds scan cap!
    # Wait: _find_spender_cold scans forward from created_h up to tip_height; when tip_height - created_h + 1 > max_spender_scan_blocks:
    # if require_spender_tx=True -> raises RuntimeError("SPENDER_SCAN_LIMIT_EXCEEDED") -> node_reachable=False!
    # if require_spender_tx=False -> returns (None, True) -> absent_from_utxo=True, node_reachable=True!
    k1 = sl.compressed_pubkey(sl.deterministic_privkey("c1-10-k1"))
    spk_hex = sl.compile_script_policy({"kind": "key", "pk": k1})[0].hex()

    tip_h = 20
    blk_hashes = {h: _h(f"rt-blk-{h}") for h in range(0, tip_h + 1)}
    base_t = 1_760_000_000

    tx_prev_roster = _h("tx-prev-roster")
    tx_prev_guard = _h("tx-prev-guard")
    tx_prev_status = _h("tx-prev-status")

    raw_txs = {}
    for tid in (tx_prev_roster, tx_prev_guard, tx_prev_status):
        raw_txs[tid] = {
            "blockhash": blk_hashes[2],
            "blocktime": base_t + 2 * 600,
            "confirmations": tip_h - 2 + 1,
            "txid": tid,
            "version": 2,
            "vin": [],
            "vout": [{"n": 0, "scriptPubKey": {"hex": spk_hex}, "value": 0.0001}],
        }

    def mock_rpc(method: str, *params):
        if method == "getblockchaininfo":
            return {
                "bestblockhash": blk_hashes[tip_h],
                "blocks": tip_h,
                "chain": "regtest",
                "headers": tip_h,
                "initialblockdownload": False,
            }
        if method == "getindexinfo":
            return {"txindex": {"best_block_height": tip_h, "synced": True}}
        if method == "getblockhash":
            return blk_hashes[int(params[0])]
        if method == "getblockheader":
            bh = params[0]
            h = next(k for k, v in blk_hashes.items() if v == bh)
            return {
                "confirmations": tip_h - h + 1,
                "hash": bh,
                "height": h,
                "mediantime": base_t + h * 600,
                "time": base_t + h * 600,
            }
        if method == "getblock":
            bh = params[0]
            h = next(k for k, v in blk_hashes.items() if v == bh)
            return {"hash": bh, "height": h, "time": base_t + h * 600, "tx": []}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            tid = params[0]
            if tid in raw_txs:
                return raw_txs[tid]
            raise RuntimeError("error code: -5 No such mempool or blockchain transaction")
        if method == "gettxout":
            # All 3 outpoints were spent > max_spender_scan_blocks ago -> absent from live UTXO set!
            return None
        raise RuntimeError(f"unexpected rpc {method} {params}")

    def run_case(wire_obj: dict, txid: str) -> dict:
        obs = nc.ColdNamecoinObserver(
            mock_rpc,
            [("peer1", mock_rpc)],
            network="regtest",
            clock_now_fn=lambda: base_t + tip_h * 600 + 10,
            allow_local_clock_for_testing=True,
        )
        return obs.build_chain_view(wire_objects=[wire_obj], max_spender_scan_blocks=2)

    # Vector 1: RosterRecord with canonical schema field "prev_roster_outpoint"
    cv_roster = run_case(
        {"payload": {"prev_roster_outpoint": {"txid": tx_prev_roster, "vout": 0}, "type": "seallink-roster/1"}},
        tx_prev_roster,
    )
    out_roster = cv_roster["txs"][tx_prev_roster]["outputs"]["0"]
    assert cv_roster["node_reachable"] is True, f"Vector 1 expected node_reachable=True, got {cv_roster['node_reachable']}"
    assert out_roster.get("absent_from_utxo") is True, f"Vector 1 expected absent_from_utxo=True, got {out_roster}"
    assert "spent_by_txid" not in out_roster

    # Vector 2: GuardianRecord with canonical schema field "prev_outpoint"
    cv_guard = run_case(
        {"payload": {"prev_outpoint": {"txid": tx_prev_guard, "vout": 0}, "type": "seallink-guardian/1"}},
        tx_prev_guard,
    )
    out_guard = cv_guard["txs"][tx_prev_guard]["outputs"]["0"]
    assert cv_guard["node_reachable"] is True, f"Vector 2 expected node_reachable=True, got {cv_guard['node_reachable']}"
    assert out_guard.get("absent_from_utxo") is True, f"Vector 2 expected absent_from_utxo=True, got {out_guard}"
    assert "spent_by_txid" not in out_guard

    # Negative Control: CapacityRecord/EndRecord with "status_prev_outpoint" (present in _CONTINUATION_SEAL_KEYS)
    # MUST fail closed node_reachable=False (CHAIN_UNHEALTHY) with NO false absent_from_utxo!
    cv_nc = run_case(
        {"payload": {"status_prev_outpoint": {"txid": tx_prev_status, "vout": 0}, "type": "seallink-capacity/1"}},
        tx_prev_status,
    )
    out_nc = cv_nc["txs"][tx_prev_status]["outputs"]["0"]
    assert cv_nc["node_reachable"] is False, f"NC expected node_reachable=False (CHAIN_UNHEALTHY), got {cv_nc['node_reachable']}"
    assert out_nc.get("absent_from_utxo") is not True, f"NC must NOT mark absent_from_utxo=True: {out_nc}"

    print("[PASS] poc_c1_10_rpc_adapter_continuation_keys:")
    print(f"  Vector 1 (RosterRecord.prev_roster_outpoint):  node_reachable={cv_roster['node_reachable']}, absent_from_utxo={out_roster.get('absent_from_utxo')}")
    print(f"  Vector 2 (GuardianRecord.prev_outpoint):       node_reachable={cv_guard['node_reachable']}, absent_from_utxo={out_guard.get('absent_from_utxo')}")
    print(f"  Negative Control (status_prev_outpoint):       node_reachable={cv_nc['node_reachable']}, absent_from_utxo={out_nc.get('absent_from_utxo')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
