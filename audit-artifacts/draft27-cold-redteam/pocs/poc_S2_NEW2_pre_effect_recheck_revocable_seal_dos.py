#!/usr/bin/env python3
"""PoC S2-NEW2 [Class I — HIGH]: ColdNamecoinObserver.pre_effect_recheck hardcodes require_spender_tx=True on ALL seals, breaking SL-LDGR-011 & turning simple revocable seal revocations (>256 blocks old) into CHAIN_UNHEALTHY DoS with zero SEAL_SPENT closure.

Citations:
  - Spec: spec/SPEC-02-ledger-and-names.md §4 item 5, §6.1 (SL-LDGR-011: simple revocable seal absence
          from UTXO set suffices for SEAL_SPENT without requiring spender tx scan)
  - Impl: tools/nc_rpc_adapter.py:2989 (`pre_effect_recheck` passes `require_spender_tx=True` unconditionally!),
          contrasting with `tools/nc_rpc_adapter.py:2290` (`build_chain_view` passes `require_spender_tx=False`
          for simple revocable seals).

Demonstrates:
  - Positive (Class I live exploit):
    A simple revocable grant seal (P2WPKH key policy) created at h=100 (tip=400, age=301 > 256 blocks)
    is observed unspent in build_chain_view, then revoked (spent at h=380, absent from UTXO set and
    confirmed out of mempool) before pre_effect_recheck runs. Because pre_effect_recheck hardcodes
    require_spender_tx=True at L2989, _find_spender_cold raises SPENDER_SCAN_LIMIT_EXCEEDED ->
    pre_effect_recheck returns node_reachable=False with NEITHER absent_from_utxo NOR spent_by_txid!
    Tier1Verifier.evaluate_seal returns ("unavailable", "CHAIN_UNHEALTHY", None) and records ZERO
    SEAL_SPENT closure in the journal!
  - Negative control:
    On the EXACT same spent simple revocable seal (created h=100, spent h=380, tip=400),
    build_chain_view (L2290, require_spender_tx=False) returns node_reachable=True and stamps
    absent_from_utxo=True -> Tier1Verifier.evaluate_seal returns ("revoked", "SEAL_SPENT", jw)
    and records a permanent SEAL_SPENT closure in the journal!
"""
from __future__ import annotations

import copy
import sys

import nc_rpc_adapter as nc
import seallink_ref as sl
import seallink_verifier as sv


def main() -> int:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema required"

    tip_h = 400
    now = 1770000000

    def _bh(h: int) -> str:
        return sl.sha256(f"s2new2-blk-{h}".encode()).hex()

    hash_to_h = {_bh(h): h for h in range(0, tip_h + 1)}
    sk_iss = sl.deterministic_privkey("s2new2-issuer")
    pk_iss = sl.compressed_pubkey(sk_iss)
    pol_iss = {"kind": "key", "pk": pk_iss}
    spk_iss, _ = sl.compile_script_policy(pol_iss)

    # Funding tx (v2 SegWit) -> simple revocable seal creation tx at h=100
    fund_tx = sl.sha256(b"s2new2-fund").hex()
    seal_tx = sl.sha256(b"s2new2-seal").hex()
    rev_tx = sl.sha256(b"s2new2-revoke").hex()
    sig01 = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"

    txs = {
        fund_tx: {
            "txid": fund_tx,
            "version": 2,
            "blockhash": _bh(90),
            "confirmations": tip_h - 90 + 1,
            "vin": [{"coinbase": "0101"}],
            "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk_iss.hex()}}],
        },
        seal_tx: {
            "txid": seal_tx,
            "version": 2,
            "blockhash": _bh(100),
            "confirmations": tip_h - 100 + 1,
            "vin": [{"txid": fund_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig01, pk_iss]}],
            "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": spk_iss.hex()}}],
        },
        rev_tx: {
            "txid": rev_tx,
            "version": 2,
            "blockhash": _bh(380),
            "confirmations": tip_h - 380 + 1,
            "vin": [{"txid": seal_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig01, pk_iss]}],
            "vout": [{"n": 0, "value_sat": 546, "scriptPubKey": {"hex": spk_iss.hex()}}],
        },
    }
    state = {"seal_unspent": True}

    def rpc(method: str, *args):
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": tip_h, "headers": tip_h, "bestblockhash": _bh(tip_h), "initialblockdownload": False, "mediantime": now - 120}
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": tip_h}}
        if method == "getblockhash":
            return _bh(int(args[0]))
        if method == "getblockheader":
            bh = args[0]
            h = hash_to_h[bh]
            return {"hash": bh, "height": h, "time": now - 60 - (tip_h - h) * 10, "mediantime": now - 120 - (tip_h - h) * 10, "confirmations": tip_h - h + 1}
        if method == "getblock":
            bh = args[0]
            h = hash_to_h[bh]
            return {"hash": bh, "height": h, "tx": [copy.deepcopy(t) for t in txs.values() if t.get("blockhash") == bh]}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            tid = args[0]
            if tid in txs:
                return copy.deepcopy(txs[tid])
            raise RuntimeError("error code: -5 not found")
        if method == "gettxout":
            if state["seal_unspent"] and args[0] == seal_tx and int(args[1]) == 0:
                return {"scriptPubKey": {"hex": spk_iss.hex()}, "confirmations": tip_h - 100 + 1}
            return None
        if method == "gettxspendingprevout":
            return [{"txid": it["txid"], "vout": it["vout"]} for it in args[0]]
        raise RuntimeError(f"unexpected rpc {method}")

    obs = nc.ColdNamecoinObserver(rpc, [("p1", rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    seal_obj = {"txid": seal_tx, "vout": 0, "script_policy": pol_iss}
    wire = [{"revocation": {"mode": "seal", "kind": "revocable", "seal": seal_obj}}]

    # Initial observation while seal is still unspent
    cv_init = obs.build_chain_view(wire_objects=wire)
    assert cv_init["node_reachable"] is True

    # Seal is now spent (confirmed at h=380, absent from UTXO set and mempool)
    state["seal_unspent"] = False

    # --- Positive exploit: pre_effect_recheck hardcodes require_spender_tx=True -> CHAIN_UNHEALTHY & 0 SEAL_SPENT! ---
    cv_recheck = obs.pre_effect_recheck(cv_init, [(seal_tx, 0)])
    recheck_out = cv_recheck["txs"][seal_tx]["outputs"]["0"]
    assert cv_recheck["node_reachable"] is False, f"expected node_reachable=False, got {cv_recheck['node_reachable']}"
    assert "absent_from_utxo" not in recheck_out and "spent_by_txid" not in recheck_out, recheck_out

    genesis = _bh(0)
    gid = sl.sha256(b"grant-1").hex()
    v = sv.Tier1Verifier("regtest", genesis)
    j_pos = sv.FencedJournal(sl.sha256(b"j-pos").hex(), chain_scope=("regtest", genesis))
    st_pos, err_pos, jw_pos = v.evaluate_seal(seal_obj, sv.ChainView(cv_recheck), journal=j_pos, subject_id=gid)
    assert st_pos == "unavailable" and err_pos == "CHAIN_UNHEALTHY" and jw_pos is None
    assert not j_pos.closures

    # --- Negative control: build_chain_view (require_spender_tx=False) on the EXACT same spent seal records SEAL_SPENT! ---
    cv_build = obs.build_chain_view(wire_objects=wire)
    build_out = cv_build["txs"][seal_tx]["outputs"]["0"]
    assert cv_build["node_reachable"] is True and build_out.get("absent_from_utxo") is True, build_out

    j_ctrl = sv.FencedJournal(sl.sha256(b"j-ctrl").hex(), chain_scope=("regtest", genesis))
    st_ctrl, err_ctrl, jw_ctrl = v.evaluate_seal(seal_obj, sv.ChainView(cv_build), journal=j_ctrl, subject_id=gid)
    assert st_ctrl == "revoked" and err_ctrl == "SEAL_SPENT" and jw_ctrl is not None
    assert len(j_ctrl.closures) == 1

    print("PASS [positive/Class I]: pre_effect_recheck on spent >256-blk simple revocable seal returns node_reachable=False -> evaluate_seal=('unavailable', 'CHAIN_UNHEALTHY', None) with 0 SEAL_SPENT closures")
    print("PASS [negative control]: build_chain_view on identical spent seal returns node_reachable=True, absent_from_utxo=True -> evaluate_seal=('revoked', 'SEAL_SPENT') with permanent journal closure")
    return 0


if __name__ == "__main__":
    sys.exit(main())
