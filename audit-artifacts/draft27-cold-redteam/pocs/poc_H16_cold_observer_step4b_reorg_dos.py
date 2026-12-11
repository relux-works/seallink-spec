#!/usr/bin/env python3
"""PoC H-16 [Class I — HIGH]: ColdNamecoinObserver >256-block state-seal DoS, A->B->A double-reorg bracket bypass, & orphaned b2_reg_txid DoS.

Citations:
  - Spec: spec/SPEC-02-ledger-and-names.md §2.2 (L66, L68-69), §4 (L182-198); CONFORMANCE.md §3 (L53)
  - Impl: tools/nc_rpc_adapter.py:1222-1225,2290 (SPENDER_SCAN_LIMIT_EXCEEDED -> node_reachable=False on uncited guardian slot & single_use_1_of_2),
          tools/nc_rpc_adapter.py:871,966,2843 (A->B->A 2-block double-reorg passes observation_bracket.consistent=True & poisons _active_hash_by_height[99]),
          tools/nc_rpc_adapter.py:1055,2517 (orphaned b2_reg_txid confirmations=-1 omitted from both txs & absent_txids)

Demonstrates ALL THREE live Class I ColdNamecoinObserver exploits + negative controls:
  1. H-16(1a) & (1b): Uncited guardian Slot 1 halted >256 blocks after creation sets node_reachable=False
     (CHAIN_UNHEALTHY globally bricking healthy Slots 2 & 3!); issuer-revoked single_use_1_of_2 spent
     >256 blocks after creation ALSO sets node_reachable=False (zero SEAL_SPENT closure).
     Control: Passing spend_txid_hint restores node_reachable=True.
  2. H-16(3a) A->B->A 2-block double-reorg: Mid-query reorg to Fork B at h=99 and back to Fork A at
     tip=100 passes observation_bracket.consistent=True while injecting orphaned Fork-B tx & bh99B
     into the verified ChainView AND permanently poisoning _active_hash_by_height[99]!
  3. H-16(3b) Orphaned b2_reg_txid (confirmations=-1): A confirmed 0x13 pointing b2_reg_txid to a
     reorged-out txid leaves b2_reg_txid absent from BOTH txs AND absent_txids (enabling ORIGIN_STATUS_INCOMPLETE DoS).
     Control: A non-existent txid (RPC -5) IS recorded in absent_txids!
"""
from __future__ import annotations

import copy
import sys

import nc_rpc_adapter as nc
import seallink_ref as sl
import seallink_verifier as sv


def _mk_mock(tip_h: int = 400, txs=None, utxos=None, name_hist=None):
    txs = dict(txs or {})
    utxos = dict(utxos or {})
    name_hist = dict(name_hist or {})

    def _bh(h: int) -> str:
        return sl.sha256(f"h16-blk-{h}".encode()).hex()

    hash_to_h = {_bh(h): h for h in range(0, tip_h + 1)}
    now = 1770000000

    def rpc(method: str, *args):
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": tip_h, "headers": tip_h, "bestblockhash": _bh(tip_h), "initialblockdownload": False, "mediantime": now - 120}
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": tip_h}}
        if method == "getblockhash":
            h = int(args[0])
            if 0 <= h <= tip_h:
                return _bh(h)
            raise RuntimeError("error code: -8 Block height out of range")
        if method == "getblockheader":
            bh = args[0]
            h = hash_to_h.get(bh)
            if h is None:
                raise RuntimeError("error code: -5 Block not found")
            return {"hash": bh, "height": h, "time": now - 60 - (tip_h - h) * 10, "mediantime": now - 120 - (tip_h - h) * 10, "confirmations": tip_h - h + 1}
        if method == "getblock":
            bh = args[0]
            h = hash_to_h[bh]
            return {"hash": bh, "height": h, "tx": [t for t in txs.values() if t.get("blockhash") == bh]}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            tid = args[0]
            if tid in txs:
                return copy.deepcopy(txs[tid])
            raise RuntimeError("error code: -5 No such mempool or blockchain transaction")
        if method == "gettxout":
            val = utxos.get((args[0], int(args[1])))
            if val is None:
                return None
            return {"scriptPubKey": {"hex": val["spk"]}, "confirmations": val.get("confirmations", 1)}
        if method == "gettxspendingprevout":
            return [{"txid": it["txid"], "vout": it["vout"]} for it in args[0]]
        if method == "name_history":
            if args[0] in name_hist:
                return copy.deepcopy(name_hist[args[0]])
            raise RuntimeError("error code: -4 name not found")
        raise RuntimeError(f"unexpected rpc {method} {args}")

    return rpc, _bh


def main() -> int:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema required"

    sk_g1 = sl.deterministic_privkey("h16-g1")
    pk_g1 = sl.compressed_pubkey(sk_g1)
    spk_g1, _ = sl.compile_script_policy({"kind": "key", "pk": pk_g1})
    bh100 = sl.sha256(b"h16-blk-100").hex()
    bh380 = sl.sha256(b"h16-blk-380").hex()

    # --- H-16(1a): Uncited guardian Slot 1 halted 280 blocks after creation bricks healthy Slots 2 & 3 ---
    s1_tx, s2_tx, s3_tx, h1_tx = [sl.sha256(f"h16-{x}".encode()).hex() for x in ("s1", "s2", "s3", "h1")]
    txs_1a = {
        s1_tx: {"txid": s1_tx, "version": 2, "blockhash": bh100, "confirmations": 301, "vin": [], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": spk_g1.hex()}}]},
        s2_tx: {"txid": s2_tx, "version": 2, "blockhash": bh100, "confirmations": 301, "vin": [], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": spk_g1.hex()}}]},
        s3_tx: {"txid": s3_tx, "version": 2, "blockhash": bh100, "confirmations": 301, "vin": [], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": spk_g1.hex()}}]},
        h1_tx: {"txid": h1_tx, "version": 2, "blockhash": bh380, "confirmations": 21, "vin": [{"txid": s1_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": []}], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": spk_g1.hex()}}]},
    }
    utxos_1a = {(s2_tx, 0): {"spk": spk_g1.hex(), "confirmations": 301}, (s3_tx, 0): {"spk": spk_g1.hex(), "confirmations": 301}}
    rpc_1a, _ = _mk_mock(tip_h=400, txs=txs_1a, utxos=utxos_1a)
    obs_1a = nc.ColdNamecoinObserver(rpc_1a, [("p1", rpc_1a)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    wire_1a = [{"guardian_policy": {"slots": [{"slot": 1, "vacant_utxo": {"txid": s1_tx, "vout": 0}}, {"slot": 2, "vacant_utxo": {"txid": s2_tx, "vout": 0}}, {"slot": 3, "vacant_utxo": {"txid": s3_tx, "vout": 0}}]}}]
    cv_1a = obs_1a.build_chain_view(wire_objects=wire_1a)
    assert cv_1a["node_reachable"] is False, "expected node_reachable=False (CHAIN_UNHEALTHY DoS on uncited >256-blk Slot 1)"
    # Negative control: with explicit spend hint for Slot 1, node_reachable=True!
    cv_1a_ctrl = obs_1a.build_chain_view(wire_objects=wire_1a, extra_spend_hints={(s1_tx, 0): h1_tx})
    assert cv_1a_ctrl["node_reachable"] is True

    # --- H-16(1b): Issuer-revoked single_use_1_of_2 spent >256 blocks after creation -> CHAIN_UNHEALTHY, no SEAL_SPENT ---
    su_pol = {
        "kind": "branch",
        "template": "single_use_1_of_2",
        "keys": {"issuer": sl.compressed_pubkey(sl.deterministic_privkey("h16-sui")), "grantee": sl.compressed_pubkey(sl.deterministic_privkey("h16-sug"))},
    }
    su_spk, _ = sl.compile_script_policy(su_pol)
    su_tx, su_rev_tx = sl.sha256(b"h16-su").hex(), sl.sha256(b"h16-su-rev").hex()
    txs_1b = {
        su_tx: {"txid": su_tx, "version": 2, "blockhash": bh100, "confirmations": 301, "vin": [], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": su_spk.hex()}}]},
        su_rev_tx: {"txid": su_rev_tx, "version": 2, "blockhash": bh380, "confirmations": 21, "vin": [{"txid": su_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": []}], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": spk_g1.hex()}}]},
    }
    rpc_1b, _ = _mk_mock(tip_h=400, txs=txs_1b, utxos={})
    obs_1b = nc.ColdNamecoinObserver(rpc_1b, [("p1", rpc_1b)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_1b = obs_1b.build_chain_view(wire_objects=[{"revocation": {"mode": "seal", "kind": "single_use", "seal": {"txid": su_tx, "vout": 0, "script_policy": su_pol}}}])
    assert cv_1b["node_reachable"] is False and "spent_by_txid" not in cv_1b["txs"][su_tx]["outputs"]["0"] and "absent_from_utxo" not in cv_1b["txs"][su_tx]["outputs"]["0"]

    # --- H-16(3a): A -> B -> A 2-block double-reorg bypasses observation_bracket & poisons cache ---
    bh99A, bh99B, bh100A = sl.sha256(b"blk-99-A").hex(), sl.sha256(b"blk-99-B").hex(), sl.sha256(b"blk-100-A").hex()
    tx_orphanB = sl.sha256(b"tx-forkB-h99").hex()
    reorg_state = {"phase": "A"}

    def rpc_reorg(method: str, *args):
        now = 1770000000
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": 100, "headers": 100, "bestblockhash": bh100A, "initialblockdownload": False, "mediantime": now - 120}
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": 100}}
        if method == "getrawmempool":
            reorg_state["phase"] = "B"
            return []
        if method == "getrawtransaction":
            if args[0] == tx_orphanB:
                return {"txid": tx_orphanB, "version": 2, "blockhash": bh99B, "confirmations": 2, "vin": [], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": spk_g1.hex()}}]}
            raise RuntimeError("error code: -5 not found")
        if method == "getblockheader":
            bh = args[0]
            if bh == bh100A:
                return {"hash": bh100A, "height": 100, "time": now - 60, "mediantime": now - 120, "confirmations": 1}
            if bh == bh99B and reorg_state["phase"] == "B":
                return {"hash": bh99B, "height": 99, "time": now - 70, "mediantime": now - 130, "confirmations": 2}
            if bh == bh99A:
                return {"hash": bh99A, "height": 99, "time": now - 70, "mediantime": now - 130, "confirmations": 2}
            raise RuntimeError("error code: -5 Block not found")
        if method == "getblockhash":
            h = int(args[0])
            if h == 0:
                return sl.sha256(b"blk-0").hex()
            if h == 100:
                return bh100A
            if h == 99:
                res = bh99B if reorg_state["phase"] == "B" else bh99A
                reorg_state["phase"] = "A"  # reorg back to Fork A before closing bracket!
                return res
            return sl.sha256(f"blk-{h}".encode()).hex()
        if method == "gettxout":
            return {"scriptPubKey": {"hex": spk_g1.hex()}, "confirmations": 2}
        raise RuntimeError(f"unexpected {method}")

    obs_r = nc.ColdNamecoinObserver(rpc_reorg, [("p1", rpc_reorg)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_r = obs_r.build_chain_view(extra_txids=[tx_orphanB])
    assert cv_r["observation_bracket"]["consistent"] is True
    assert cv_r["txs"][tx_orphanB]["confirmed_height"] == 99 and bh99B in cv_r["blocks"]
    assert obs_r._active_hash_by_height[99] == bh99B

    # --- H-16(3b): Orphaned b2_reg_txid (confirmations=-1) omitted from BOTH txs AND absent_txids ---
    sig01 = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"
    b1_fu, b2_fu, tx_orph_b2, tx_missing_b2, reb_orph, reb_miss = [
        sl.sha256(f"h16-3b-{x}".encode()).hex() for x in ("b1", "b2", "orph", "miss", "ro", "rm")
    ]
    b1_fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk_g1, name=b"id/b1", rand=b"\x01" * 8, value=b"{}").hex()
    b2_fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk_g1, name=b"id/b2", rand=b"\x02" * 8, value=b"{}").hex()
    b1_u_spk = sl.encode_name_output("NAME_UPDATE", spk_g1, name=b"id/b1", value=b"{}").hex()
    txs_3b = {
        b1_fu: {"txid": b1_fu, "version": 0x7100, "blockhash": sl.sha256(b"h16-blk-50").hex(), "confirmations": 351, "vin": [], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": b1_fu_spk}}]},
        b2_fu: {"txid": b2_fu, "version": 0x7100, "blockhash": sl.sha256(b"h16-blk-60").hex(), "confirmations": 341, "vin": [], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": b2_fu_spk}}, {"n": 1, "value_sat": 546, "scriptPubKey": {"hex": spk_g1.hex()}}]},
        tx_orph_b2: {"txid": tx_orph_b2, "version": 0x7100, "blockhash": sl.sha256(b"orph-blk").hex(), "confirmations": -1, "vin": [], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": b2_fu_spk}}]},
        reb_orph: {"txid": reb_orph, "version": 0x7100, "blockhash": bh100, "confirmations": 301, "vin": [{"txid": b1_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig01, pk_g1]}, {"txid": b2_fu, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [sig01, pk_g1]}], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": b1_u_spk}}, {"n": 1, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, sl.sha256(b"c1").hex(), b2_reg_txid_hex=tx_orph_b2, b2_reg_vout=0, delay_blocks=144).hex()}}]},
        reb_miss: {"txid": reb_miss, "version": 0x7100, "blockhash": bh100, "confirmations": 301, "vin": [{"txid": b1_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig01, pk_g1]}, {"txid": b2_fu, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [sig01, pk_g1]}], "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": b1_u_spk}}, {"n": 1, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, sl.sha256(b"c2").hex(), b2_reg_txid_hex=tx_missing_b2, b2_reg_vout=0, delay_blocks=144).hex()}}]},
    }
    rpc_3b_o, _ = _mk_mock(tip_h=400, txs=txs_3b, name_hist={"id/b1": [{"txid": b1_fu, "vout": 0, "height": 50}, {"txid": reb_orph, "vout": 0, "height": 100}]})
    cv_3b_o = nc.ColdNamecoinObserver(rpc_3b_o, [("p1", rpc_3b_o)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_names=["id/b1"])
    assert tx_orph_b2 not in cv_3b_o["txs"] and tx_orph_b2 not in cv_3b_o.get("absent_txids", [])

    # Negative control: genuinely non-existent b2_reg_txid (RPC -5) IS recorded in absent_txids!
    rpc_3b_m, _ = _mk_mock(tip_h=400, txs=txs_3b, name_hist={"id/b1": [{"txid": b1_fu, "vout": 0, "height": 50}, {"txid": reb_miss, "vout": 0, "height": 100}]})
    cv_3b_m = nc.ColdNamecoinObserver(rpc_3b_m, [("p1", rpc_3b_m)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_names=["id/b1"])
    assert tx_missing_b2 in cv_3b_m.get("absent_txids", [])

    print("PASS [positive/Class I]: confirmed H-16(1) >256-blk uncited Slot 1 & single_use_1_of_2 DoS, H-16(3a) A->B->A double-reorg bracket bypass & cache poison, and H-16(3b) orphaned b2_reg_txid missing from both txs & absent_txids")
    print("PASS [negative control]: explicit spend_txid_hint restores node_reachable=True, and RPC -5 non-existent b2_reg_txid is properly recorded in absent_txids")
    return 0


if __name__ == "__main__":
    sys.exit(main())
