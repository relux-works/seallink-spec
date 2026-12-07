#!/usr/bin/env python3
"""
PoC for F-12 (H2-05, Class I HIGH):
ColdNamecoinObserver `<= 256`-block spender scan cliff (`nc_rpc_adapter.py:1170-1185,2200,2607`)
breaks SPEC-02:297 (`SL-LDGR-011` `absent_from_utxo -> SEAL_SPENT`) for every unhinted
revocable seal spent >256 blocks (~42h) after creation.

Demonstrates:
  - Unhinted revocable seal created at block 10, `tip = 400`, spent at block 300
    (span `400 - 10 + 1 = 391 > 256`):
      * `_find_spender_cold` raises `SPENDER_SCAN_LIMIT_EXCEEDED: 391 > 256`
      * `build_chain_view` poisons `node_reachable = False` and leaves `absent_from_utxo = None`
      * `Tier1Verifier.evaluate_seal` returns `('unavailable', 'CHAIN_UNHEALTHY', None)`
      * `0` closures written to `FencedJournal`
  - Negative controls:
      1. Spend within 256-block scan window (`created=10, spend_height=200, tip=250`, span `241 <= 256`):
         `node_reachable = True`, `evaluate_seal -> ('revoked', 'SEAL_SPENT')`, durable closure written!
      2. Spend at block `200` with `tip=400` (found inside first 256 scanned blocks `10..265`):
         `node_reachable = True`, `evaluate_seal -> ('revoked', 'SEAL_SPENT')`, durable closure written!
      3. Hinted spend (`extra_txids=[spend_txid]`) at block `300`, `tip=400`:
         bypasses block scan, `node_reachable = True`, `evaluate_seal -> ('revoked', 'SEAL_SPENT')`,
         durable closure written!
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import nc_rpc_adapter as nca
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"

GENESIS_RT = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
FAKE_SIG_ALL = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def h32(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def main() -> None:
    sk_own = sl.deterministic_privkey("poc12-own")
    pk_own = sl.compressed_pubkey(sk_own)
    pol_own = {"kind": "key", "pk": pk_own}
    spk_own, _ = sl.compile_script_policy(pol_own)

    sk_dst = sl.deterministic_privkey("poc12-dst")
    pk_dst = sl.compressed_pubkey(sk_dst)
    spk_dst, _ = sl.compile_script_policy({"kind": "key", "pk": pk_dst})

    seal_txid = h32("poc12-seal")
    spend_txid = h32("poc12-spend")
    fund_txid = h32("poc12-fund")
    now = 1750000000

    def make_mock_rpc(spend_height: int, tip_h: int, *, expose_spend_via_getrawtx: bool = False):
        blk_hashes = {h: h32(f"poc12-blk-{h}") for h in range(0, tip_h + 1)}
        blk_hashes[0] = GENESIS_RT

        def _rpc(method: str, *args):
            if method == "getblockchaininfo":
                return {
                    "chain": "regtest",
                    "blocks": tip_h,
                    "headers": tip_h,
                    "bestblockhash": blk_hashes[tip_h],
                    "initialblockdownload": False,
                    "mediantime": now - 120,
                }
            if method == "getindexinfo":
                return {"txindex": {"synced": True, "best_block_height": tip_h}}
            if method == "getblockhash":
                return blk_hashes[int(args[0])]
            if method == "getblockheader":
                bh = args[0]
                h = next(k for k, v in blk_hashes.items() if v == bh)
                return {
                    "height": h,
                    "hash": bh,
                    "confirmations": tip_h - h + 1,
                    "time": now - 60 - (tip_h - h),
                    "mediantime": now - 120 - (tip_h - h),
                }
            if method == "getrawmempool":
                return []
            if method == "gettxout":
                return None  # Seal UTXO is spent!
            if method == "gettxspendingprevout":
                return [{}]
            if method == "getrawtransaction":
                tid = args[0]
                if tid == fund_txid:
                    return {
                        "txid": fund_txid,
                        "blockhash": blk_hashes[1],
                        "confirmations": tip_h,
                        "vin": [],
                        "vout": [{"n": 0, "value_sat": 100000, "scriptPubKey": {"hex": spk_own.hex()}}],
                    }
                if tid == seal_txid:
                    return {
                        "txid": seal_txid,
                        "blockhash": blk_hashes[10],
                        "confirmations": tip_h - 10 + 1,
                        "vin": [{"txid": fund_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [FAKE_SIG_ALL, pk_own]}],
                        "vout": [{"n": 0, "value_sat": 50000, "scriptPubKey": {"hex": spk_own.hex()}}],
                    }
                if expose_spend_via_getrawtx and tid == spend_txid:
                    return {
                        "txid": spend_txid,
                        "blockhash": blk_hashes[spend_height],
                        "confirmations": tip_h - spend_height + 1,
                        "vin": [{"txid": seal_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [FAKE_SIG_ALL, pk_own]}],
                        "vout": [{"n": 0, "value_sat": 40000, "scriptPubKey": {"hex": spk_dst.hex()}}],
                    }
                raise RuntimeError("error code: -5 No such mempool or blockchain transaction")
            if method == "getblock":
                bh = args[0]
                h = next(k for k, v in blk_hashes.items() if v == bh)
                txs_in_blk = []
                if h == spend_height:
                    txs_in_blk.append({
                        "txid": spend_txid,
                        "vin": [{"txid": seal_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [FAKE_SIG_ALL, pk_own]}],
                        "vout": [{"n": 0, "value_sat": 40000, "scriptPubKey": {"hex": spk_dst.hex()}}],
                    })
                return {"hash": bh, "height": h, "tx": txs_in_blk}
            raise RuntimeError(f"unexpected rpc {method} {args}")

        return _rpc

    v_rt = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_RT, operator_min_depth=1)
    seal_obj = {"txid": seal_txid, "vout": 0, "script_policy": pol_own}
    grant_id = h32("poc12-grant-1")

    # ==========================================================================
    # POSITIVE EXPLOIT: created@10, spent@300, tip=400 (span 391 > 256), unhinted
    # ==========================================================================
    rpc_ex = make_mock_rpc(spend_height=300, tip_h=400)
    obs_ex = nca.ColdNamecoinObserver(
        rpc_ex, [("p1", rpc_ex)], network="regtest", allow_local_clock_for_testing=True, clock_now_fn=lambda: now
    )

    # Confirm _find_spender_cold directly raises SPENDER_SCAN_LIMIT_EXCEEDED: 391 > 256
    scan_exc: str | None = None
    try:
        obs_ex._find_spender_cold(seal_txid, 0, created_height=10, tip_height=400, mempool_txs={})
    except RuntimeError as e:
        scan_exc = str(e)
    print(f"[EXPLOIT] _find_spender_cold(created=10, spent=300, tip=400): raised={scan_exc!r}")
    assert scan_exc is not None and "SPENDER_SCAN_LIMIT_EXCEEDED" in scan_exc and "391 > 256" in scan_exc

    # Run full build_chain_view + Tier1Verifier.evaluate_seal + FencedJournal
    obs_ex2 = nca.ColdNamecoinObserver(
        rpc_ex, [("p1", rpc_ex)], network="regtest", allow_local_clock_for_testing=True, clock_now_fn=lambda: now
    )
    cv_ex = obs_ex2.build_chain_view(extra_outpoints=[(seal_txid, 0)])
    j_ex = sv.FencedJournal(h32("poc12-j-ex"), chain_scope=("regtest", GENESIS_RT))
    st_ex, err_ex, jw_ex = v_rt.evaluate_seal(seal_obj, sv.ChainView(cv_ex), journal=j_ex, subject_id=grant_id)
    absent_ex = cv_ex["txs"][seal_txid]["outputs"]["0"].get("absent_from_utxo")
    print(
        f"[EXPLOIT] unhinted span 391>256: node_reachable={cv_ex['node_reachable']}, "
        f"absent_from_utxo={absent_ex}, eval={(st_ex, err_ex)}, closure_written={jw_ex is not None}, journal_pos={j_ex.pos}"
    )
    assert cv_ex["node_reachable"] is False
    assert absent_ex is None
    assert (st_ex, err_ex) == ("unavailable", "CHAIN_UNHEALTHY")
    assert jw_ex is None and j_ex.pos == 0

    # ==========================================================================
    # NEGATIVE CONTROL 1: span <= 256 (created=10, spent=200, tip=250 -> span 241 <= 256)
    # ==========================================================================
    rpc_neg1 = make_mock_rpc(spend_height=200, tip_h=250)
    obs_neg1 = nca.ColdNamecoinObserver(
        rpc_neg1, [("p1", rpc_neg1)], network="regtest", allow_local_clock_for_testing=True, clock_now_fn=lambda: now
    )
    cv_neg1 = obs_neg1.build_chain_view(extra_outpoints=[(seal_txid, 0)])
    j_neg1 = sv.FencedJournal(h32("poc12-j-neg1"), chain_scope=("regtest", GENESIS_RT))
    st_n1, err_n1, jw_n1 = v_rt.evaluate_seal(seal_obj, sv.ChainView(cv_neg1), journal=j_neg1, subject_id=grant_id)
    print(
        f"[NEG-CTRL-1] span 241<=256 (spent@200, tip=250): node_reachable={cv_neg1['node_reachable']}, "
        f"eval={(st_n1, err_n1)}, closure_written={jw_n1 is not None}, journal_pos={j_neg1.pos}"
    )
    assert cv_neg1["node_reachable"] is True
    assert (st_n1, err_n1) == ("revoked", "SEAL_SPENT")
    assert jw_n1 is not None and j_neg1.pos == 1

    # ==========================================================================
    # NEGATIVE CONTROL 2: spend within first 256 scanned blocks (spent@200, tip=400)
    # ==========================================================================
    rpc_neg2 = make_mock_rpc(spend_height=200, tip_h=400)
    obs_neg2 = nca.ColdNamecoinObserver(
        rpc_neg2, [("p1", rpc_neg2)], network="regtest", allow_local_clock_for_testing=True, clock_now_fn=lambda: now
    )
    cv_neg2 = obs_neg2.build_chain_view(extra_outpoints=[(seal_txid, 0)])
    j_neg2 = sv.FencedJournal(h32("poc12-j-neg2"), chain_scope=("regtest", GENESIS_RT))
    st_n2, err_n2, jw_n2 = v_rt.evaluate_seal(seal_obj, sv.ChainView(cv_neg2), journal=j_neg2, subject_id=grant_id)
    print(
        f"[NEG-CTRL-2] spent@200 <= 10+255 (tip=400): node_reachable={cv_neg2['node_reachable']}, "
        f"eval={(st_n2, err_n2)}, closure_written={jw_n2 is not None}, journal_pos={j_neg2.pos}"
    )
    assert cv_neg2["node_reachable"] is True
    assert (st_n2, err_n2) == ("revoked", "SEAL_SPENT")
    assert jw_n2 is not None and j_neg2.pos == 1

    # ==========================================================================
    # NEGATIVE CONTROL 3: hinted spend (extra_txids=[spend_txid]) at spent@300, tip=400
    # ==========================================================================
    rpc_neg3 = make_mock_rpc(spend_height=300, tip_h=400, expose_spend_via_getrawtx=True)
    obs_neg3 = nca.ColdNamecoinObserver(
        rpc_neg3, [("p1", rpc_neg3)], network="regtest", allow_local_clock_for_testing=True, clock_now_fn=lambda: now
    )
    cv_neg3 = obs_neg3.build_chain_view(extra_outpoints=[(seal_txid, 0)], extra_txids=[spend_txid])
    j_neg3 = sv.FencedJournal(h32("poc12-j-neg3"), chain_scope=("regtest", GENESIS_RT))
    st_n3, err_n3, jw_n3 = v_rt.evaluate_seal(seal_obj, sv.ChainView(cv_neg3), journal=j_neg3, subject_id=grant_id)
    print(
        f"[NEG-CTRL-3] hinted spend@300 (tip=400): node_reachable={cv_neg3['node_reachable']}, "
        f"eval={(st_n3, err_n3)}, closure_written={jw_n3 is not None}, journal_pos={j_neg3.pos}"
    )
    assert cv_neg3["node_reachable"] is True
    assert (st_n3, err_n3) == ("revoked", "SEAL_SPENT")
    assert jw_n3 is not None and j_neg3.pos == 1

    print("PASS: poc_12_cold_spend_scan_256_cliff")


if __name__ == "__main__":
    main()
