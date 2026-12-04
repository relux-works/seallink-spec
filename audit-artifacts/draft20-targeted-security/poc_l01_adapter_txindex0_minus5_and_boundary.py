#!/usr/bin/env python3
"""
PoC S4-05: ColdNamecoinObserver `_is_rpc_not_found` & `_get_active_blockhash`
Misclassify Real Namecoin Core (`nc28.0`) `-txindex=0` `error code: -5` Stderr
(and `-50`/`-80` Substring Collisions) as Genuine Object-Not-Found
(`tools/nc_rpc_adapter.py:203-225, 863-871, 1029-1037`).

Note: This tests the internal RPC error classifier contract (defense-in-depth
and `getindexinfo` -> `getrawtransaction` race window when `build_chain_view`
already passed `_check_txindex`). Runs against unmodified v1.0.0-draft.20 (e28f381).
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

WORKTREE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WORKTREE / "tools"))

import nc_rpc_adapter as nca

TXID_A = "aa" * 32


def main() -> None:
    print("=== PART A: Real Namecoin Core (nc28.0) -txindex=0 stderr on _is_rpc_not_found & _get_raw_tx ===")
    # Negative Control 1: Bare text without error code -5 (what unit tests tested) -> returns False
    bare_txindex0 = RuntimeError("No such mempool transaction. Use -txindex or provide a block hash.")
    assert nca._is_rpc_not_found(bare_txindex0) is False

    # Negative Control 2: Real nc28.0 -txindex=1 genuinely absent tx -> returns True
    real_absent = RuntimeError(
        "error code: -5\nerror message:\n"
        "No such mempool or blockchain transaction. Use gettransaction for wallet transactions."
    )
    assert nca._is_rpc_not_found(real_absent) is True

    # Positive Exploit 1: Real nc28.0 namecoin-cli -txindex=0 stderr (Bitcoin/Namecoin Core emits RPC_INVALID_ADDRESS_OR_KEY = -5!)
    real_nc28_txindex0 = RuntimeError(
        "error code: -5\nerror message:\n"
        "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries."
    )
    res_cli = nca._is_rpc_not_found(real_nc28_txindex0)
    # Also JSON-RPC format from bitcoind/namecoind HTTP RPC:
    real_jsonrpc_txindex0 = RuntimeError(
        '{"result":null,"error":{"code":-5,"message":"No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries."}}'
    )
    res_json = nca._is_rpc_not_found(real_jsonrpc_txindex0)

    assert res_cli is True, f"expected True (bug), got {res_cli}"
    assert res_json is True, f"expected True (bug), got {res_json}"

    # Verify end-to-end impact in ColdNamecoinObserver._get_raw_tx:
    # When getrawtransaction raises real_nc28_txindex0, _get_raw_tx FAILS TO SET _tx_rpc_failed=True
    # and FALSELY records TXID_A in absent_txids_out!
    def rpc_txindex0(method: str, *args: Any) -> Any:
        if method == "getrawtransaction":
            raise real_nc28_txindex0
        raise RuntimeError(f"unexpected {method}")

    obs = nca.ColdNamecoinObserver(
        rpc_txindex0, [], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True
    )
    absent: set[str] = set()
    got = obs._get_raw_tx(TXID_A, allow_mempool=True, mempool_set=set(), absent_txids_out=absent)
    assert got is None
    assert obs._tx_rpc_failed is False, f"expected _tx_rpc_failed=False (bug), got {obs._tx_rpc_failed}"
    assert TXID_A in absent, f"expected {TXID_A} falsely marked absent!"

    # Negative Control 3: Same call with bare message sets _tx_rpc_failed=True and does NOT mark absent
    def rpc_bare(method: str, *args: Any) -> Any:
        raise bare_txindex0

    obs_ctrl = nca.ColdNamecoinObserver(
        rpc_bare, [], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True
    )
    absent_ctrl: set[str] = set()
    obs_ctrl._get_raw_tx(TXID_A, allow_mempool=True, mempool_set=set(), absent_txids_out=absent_ctrl)
    assert obs_ctrl._tx_rpc_failed is True and TXID_A not in absent_ctrl

    print(f"  NEG_CTRL (bare '-txindex=0' msg):             _is_rpc_not_found={nca._is_rpc_not_found(bare_txindex0)}, _tx_rpc_failed={obs_ctrl._tx_rpc_failed}, marked_absent={TXID_A in absent_ctrl}")
    print(f"  EXPLOIT_1a (real nc28 CLI '-txindex=0' -5):   _is_rpc_not_found={res_cli}, _tx_rpc_failed={obs._tx_rpc_failed}, marked_absent={TXID_A in absent}")
    print(f"  EXPLOIT_1b (real JSON-RPC '-txindex=0' -5):   _is_rpc_not_found={res_json}")

    print("\n=== PART B: Missing Non-Digit Boundary on -5 and -8 Substring Checks ===")
    # Negative Control: error code -1 (general error) -> False
    assert nca._is_rpc_not_found(RuntimeError("error code: -1\nGeneral failure")) is False
    # Positive Exploit 2: error code -50 matches "error code: -5" substring -> True!
    err_minus50 = RuntimeError("error code: -50\nUnexpected custom RPC error")
    assert nca._is_rpc_not_found(err_minus50) is True

    # Positive Exploit 3: error code -80 matches "error code: -8" in _get_active_blockhash -> leaves _hdr_rpc_failed=False!
    def rpc_minus80(method: str, *args: Any) -> Any:
        raise RuntimeError("error code: -80\nUnexpected custom RPC error")

    obs_h = nca.ColdNamecoinObserver(
        rpc_minus80, [], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True
    )
    obs_h._hdr_rpc_failed = False
    bh = obs_h._get_active_blockhash(100)
    assert bh is None and obs_h._hdr_rpc_failed is False

    # Negative Control: error code -1 sets _hdr_rpc_failed=True
    def rpc_minus1(method: str, *args: Any) -> Any:
        raise RuntimeError("error code: -1\nGeneral failure")

    obs_h_ctrl = nca.ColdNamecoinObserver(
        rpc_minus1, [], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True
    )
    obs_h_ctrl._hdr_rpc_failed = False
    obs_h_ctrl._get_active_blockhash(100)
    assert obs_h_ctrl._hdr_rpc_failed is True

    print(f"  NEG_CTRL (-1 in _is_rpc_not_found):           {nca._is_rpc_not_found(RuntimeError('error code: -1'))}")
    print(f"  EXPLOIT_2 (-50 in _is_rpc_not_found):         {nca._is_rpc_not_found(err_minus50)} (matched '-5' prefix!)")
    print(f"  NEG_CTRL (-1 in _get_active_blockhash):       _hdr_rpc_failed={obs_h_ctrl._hdr_rpc_failed}")
    print(f"  EXPLOIT_3 (-80 in _get_active_blockhash):     _hdr_rpc_failed={obs_h._hdr_rpc_failed} (matched '-8' prefix!)")
    print("\nALL S4-05 ASSERTIONS PASSED!")


if __name__ == "__main__":
    main()
