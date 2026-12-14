#!/usr/bin/env python3
"""Phase 2 Surface S6 Part 3 — Public-API empirical tests for H-S6-11..H-S6-15 & NB-S6 (nc_rpc_adapter.py & seallink_verifier.py)."""
from __future__ import annotations

import copy
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

WT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(WT / "tools"))

import nc_rpc_adapter as nca  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv
assert sv.jsonschema_available() is True, 'Draft 2020-12 jsonschema MUST be active'  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402

MAIN_GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
REGTEST_GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"


def bhash(h: int, prefix: str = "a") -> str:
    if h == 0:
        return REGTEST_GENESIS
    return f"{prefix}{h:063x}"


class MockNodeRPC:
    """In-memory deterministic Namecoin Core JSON-RPC responder (public `read_rpc` callable)."""

    def __init__(
        self,
        *,
        chain: str = "regtest",
        genesis: str = REGTEST_GENESIS,
        tip_height: int = 300,
        base_time: int = 1700000000,
        txindex_synced: bool = True,
        txindex_best_height: int | None = None,
        support_spending_prevout: bool = True,
    ) -> None:
        self.chain = chain
        self.genesis = genesis
        self.tip_height = tip_height
        self.base_time = base_time
        self.txindex_synced = txindex_synced
        self.txindex_best_height = tip_height if txindex_best_height is None else txindex_best_height
        self.support_spending_prevout = support_spending_prevout
        self.blocks: dict[int, list[dict[str, Any]]] = {}
        self.txs: dict[str, dict[str, Any]] = {}
        self.utxos: dict[tuple[str, int], dict[str, Any]] = {}
        self.confirmed_utxos_override: dict[tuple[str, int], dict[str, Any] | None] = {}
        self.mempool: dict[str, dict[str, Any]] = {}
        self.names: dict[str, list[dict[str, Any]]] = {}
        self.tx_errors: dict[str, RuntimeError] = {}
        self.call_counts: dict[str, int] = {}

    def block_hash(self, h: int) -> str:
        if h == 0:
            return self.genesis
        return bhash(h, "a" if self.chain == "regtest" else "b")

    def add_confirmed_tx(self, height: int, tx: dict[str, Any], *, spent_vouts: set[int] | None = None) -> None:
        txid = tx["txid"]
        bh = self.block_hash(height)
        tx_full = copy.deepcopy(tx)
        tx_full["blockhash"] = bh
        tx_full["confirmations"] = max(1, self.tip_height - height + 1)
        tx_full.setdefault("version", 2)
        self.txs[txid] = tx_full
        self.blocks.setdefault(height, []).append(tx_full)
        spent_set = spent_vouts or set()
        for out in tx_full.get("vout", []):
            n = int(out["n"])
            if n not in spent_set:
                self.utxos[(txid, n)] = {
                    "confirmations": tx_full["confirmations"],
                    "scriptPubKey": out["scriptPubKey"],
                    "value": out.get("value", 0.0001),
                }
            else:
                self.utxos.pop((txid, n), None)
        # Mark any prevouts spent by this tx as spent in UTXO set
        for vin in tx_full.get("vin", []):
            if "txid" in vin:
                self.utxos.pop((vin["txid"], int(vin["vout"])), None)

    def __call__(self, method: str, *args: Any) -> Any:
        self.call_counts[method] = self.call_counts.get(method, 0) + 1
        if method == "getblockchaininfo":
            return {
                "chain": self.chain,
                "blocks": self.tip_height,
                "headers": self.tip_height,
                "bestblockhash": self.block_hash(self.tip_height),
                "initialblockdownload": False,
                "mediantime": self.base_time + self.tip_height * 60,
            }
        if method == "getblockhash":
            h = int(args[0])
            if h < 0 or h > self.tip_height:
                raise RuntimeError("RPC error -8: Block height out of range")
            return self.block_hash(h)
        if method == "getblockheader":
            bh = str(args[0])
            for h in range(0, self.tip_height + 1):
                if self.block_hash(h) == bh:
                    t = self.base_time + h * 60
                    return {
                        "hash": bh,
                        "height": h,
                        "time": t,
                        "mediantime": t,
                        "confirmations": self.tip_height - h + 1,
                    }
            raise RuntimeError("RPC error -5: Block not found")
        if method == "getblock":
            bh = str(args[0])
            for h in range(0, self.tip_height + 1):
                if self.block_hash(h) == bh:
                    return {
                        "hash": bh,
                        "height": h,
                        "tx": list(self.blocks.get(h, [])),
                    }
            raise RuntimeError("RPC error -5: Block not found")
        if method == "getindexinfo":
            return {
                "txindex": {
                    "synced": self.txindex_synced,
                    "best_block_height": self.txindex_best_height,
                }
            }
        if method == "getrawmempool":
            return list(self.mempool.keys())
        if method == "getrawtransaction":
            txid = str(args[0])
            if txid in self.tx_errors:
                raise self.tx_errors[txid]
            if txid in self.mempool:
                return copy.deepcopy(self.mempool[txid])
            if txid in self.txs:
                return copy.deepcopy(self.txs[txid])
            raise RuntimeError("RPC error -5: No such mempool or blockchain transaction. Use gettransaction for wallet transactions.")
        if method == "gettxout":
            txid, vout = str(args[0]), int(args[1])
            include_mempool = bool(args[2]) if len(args) > 2 else True
            if not include_mempool and (txid, vout) in self.confirmed_utxos_override:
                return copy.deepcopy(self.confirmed_utxos_override[(txid, vout)])
            return copy.deepcopy(self.utxos.get((txid, vout)))
        if method == "gettxspendingprevout":
            if not self.support_spending_prevout:
                raise RuntimeError("RPC error -32601: Method not found")
            out_list = []
            for req in args[0]:
                t_r, v_r = req["txid"], int(req["vout"])
                sp = None
                for mtx in self.mempool.values():
                    for vin in mtx.get("vin", []):
                        if vin.get("txid") == t_r and int(vin.get("vout", -1)) == v_r:
                            sp = mtx["txid"]
                            break
                ent: dict[str, Any] = {"txid": t_r, "vout": v_r}
                if sp:
                    ent["spendingtxid"] = sp
                out_list.append(ent)
            return out_list
        if method == "name_history":
            nm = str(args[0])
            if nm not in self.names:
                raise RuntimeError("RPC error -4: name not found")
            return copy.deepcopy(self.names[nm])
        raise RuntimeError(f"Unsupported mock RPC method: {method}")


def make_chainview_validator() -> Draft202012Validator:
    resources = []
    for sp in sorted((WT / "schemas").glob("*.schema.json")) + sorted((WT / "conformance/schemas").glob("*.schema.json")):
        sd = json.loads(sp.read_text(encoding="utf-8"))
        resources.append((sd["$id"], Resource.from_contents(sd, default_specification=DRAFT202012)))
    reg = Registry().with_resources(resources)
    cv_sch = json.loads((WT / "conformance/schemas/chainview.schema.json").read_text(encoding="utf-8"))
    return Draft202012Validator({"$ref": cv_sch["$id"]}, registry=reg)


def run_all() -> None:
    cv_val = make_chainview_validator()

    # ========================================================================
    # H-S6-11: Step 4b 256-block LRU cache thrashing + seal-kind misclassification
    # ========================================================================
    print("=== H-S6-11: LRU block-cache thrashing & seal-kind misclassification ===")
    sk_a = sl.deterministic_privkey("h-s6-11-alice")
    pk_a = sl.compressed_pubkey(sk_a)
    sk_b = sl.deterministic_privkey("h-s6-11-bob")
    pk_b = sl.compressed_pubkey(sk_b)
    spk_a = sl.compile_script_policy({"kind": "key", "pk": pk_a})[0].hex()
    su_pol = {
        "kind": "branch",
        "template": "single_use_1_of_2",
        "keys": {"issuer": pk_a, "grantee": pk_b},
    }
    spk_su = sl.compile_script_policy(su_pol)[0].hex()
    spk_fresh = sl.compile_script_policy({"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("fresh-11"))})[0].hex()

    # 11a. LRU cache thrashing: _max_block_cache = 128 < max_spender_scan_blocks = 256 -> 0% hit rate!
    node_lru = MockNodeRPC(tip_height=300)
    peer_lru = MockNodeRPC(tip_height=300)
    spent_ops: list[tuple[str, int]] = []
    for i in range(4):
        tx_id = f"{i+1:064x}"
        node_lru.add_confirmed_tx(
            10,
            {"txid": tx_id, "vin": [], "vout": [{"n": 0, "value": 0.0001, "scriptPubKey": {"hex": spk_a}}]},
            spent_vouts={0},
        )
        # Spent at block 290 (outside 256-block scan window 10..265)
        node_lru.add_confirmed_tx(
            290,
            {
                "txid": f"{100+i:064x}",
                "vin": [{"txid": tx_id, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": []}],
                "vout": [{"n": 0, "value": 0.00009, "scriptPubKey": {"hex": spk_fresh}}],
            },
        )
        spent_ops.append((tx_id, 0))

    # Control: 1 spent outpoint -> exactly 256 getblock calls
    obs_lru1 = nca.ColdNamecoinObserver(node_lru, [("p1", peer_lru)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    node_lru.call_counts.clear()
    cv_lru1 = obs_lru1.build_chain_view(extra_outpoints=[spent_ops[0]])
    calls_1 = node_lru.call_counts.get("getblock", 0)
    assert cv_lru1["node_reachable"] is True and calls_1 == 256, (cv_lru1["node_reachable"], calls_1)

    # Positive defect: 4 spent outpoints at the EXACT SAME created_height=10 -> 4 * 256 = 1024 getblock calls (0% LRU hit rate!)
    obs_lru4 = nca.ColdNamecoinObserver(node_lru, [("p1", peer_lru)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    node_lru.call_counts.clear()
    cv_lru4 = obs_lru4.build_chain_view(extra_outpoints=spent_ops)
    calls_4 = node_lru.call_counts.get("getblock", 0)
    assert cv_lru4["node_reachable"] is True and calls_4 == 1024, (cv_lru4["node_reachable"], calls_4)
    print(f"  [CONFIRMED CLASS I H-S6-11(a)] LRU cache thrashing (_max_block_cache=128 < max_spender_scan_blocks=256): 1 outpoint -> {calls_1} getblock RPCs, 4 outpoints at same height -> {calls_4} getblock RPCs (0% hit rate; 4096 outpoints = 1,048,576 RPCs)!")

    # 11b. Seal-kind misclassification in pre_effect_recheck (and build_chain_view) when extra_policies omitted!
    node_su = MockNodeRPC(tip_height=300)
    peer_su = MockNodeRPC(tip_height=300)
    su_txid = "3" * 64
    node_su.add_confirmed_tx(
        10,
        {"txid": su_txid, "vin": [], "vout": [{"n": 0, "value": 0.0001, "scriptPubKey": {"hex": spk_su}}]},
        spent_vouts={0},
    )
    node_su.add_confirmed_tx(
        290,
        {
            "txid": "4" * 64,
            "vin": [{"txid": su_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": []}],
            "vout": [{"n": 0, "value": 0.00009, "scriptPubKey": {"hex": spk_fresh}}],
        },
    )
    # Initial snapshot before spend or with single-use tx materialized in ChainView
    obs_su = nca.ColdNamecoinObserver(node_su, [("p1", peer_su)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    # Honest control: passing extra_policies=[su_pol] to build_chain_view fails closed with node_reachable=False (SPENDER_SCAN_LIMIT_EXCEEDED)!
    cv_su_honest = obs_su.build_chain_view(extra_outpoints=[(su_txid, 0)], extra_policies=[su_pol])
    assert cv_su_honest["node_reachable"] is False
    # Positive defect 1: build_chain_view(extra_outpoints=[(su_txid, 0)]) WITHOUT extra_policies silently emits absent_from_utxo=True with node_reachable=True!
    cv_su_bug1 = obs_su.build_chain_view(extra_outpoints=[(su_txid, 0)])
    assert cv_su_bug1["node_reachable"] is True and cv_su_bug1["txs"][su_txid]["outputs"]["0"].get("absent_from_utxo") is True

    # Positive defect 2: pre_effect_recheck on an initially-unspent snapshot where single_use_1_of_2 seal was spent >256 blocks later:
    base_cv_for_recheck = obs_su.build_chain_view(extra_txids=[su_txid])
    assert base_cv_for_recheck["node_reachable"] is True
    # Honest control: pre_effect_recheck WITH extra_policies=[su_pol] fails closed -> node_reachable=False!
    re_honest = obs_su.pre_effect_recheck(base_cv_for_recheck, [(su_txid, 0)], extra_policies=[su_pol])
    assert re_honest["node_reachable"] is False
    # Positive defect: pre_effect_recheck WITHOUT extra_policies silently returns node_reachable=True + absent_from_utxo=True!
    re_bug = obs_su.pre_effect_recheck(base_cv_for_recheck, [(su_txid, 0)])
    assert re_bug["node_reachable"] is True and re_bug["txs"][su_txid]["outputs"]["0"].get("absent_from_utxo") is True
    print("  [CONFIRMED CLASS I H-S6-11(b)] pre_effect_recheck & build_chain_view without extra_policies misclassify single_use_1_of_2 / state-carrying seals spent >256 blocks ago as absent_from_utxo=True (node_reachable=True) instead of CHAIN_UNHEALTHY!")

    # ========================================================================
    # H-S6-12 + NB-S6: Wallet change-reuse BFS self-bricking + RBF race check
    # ========================================================================
    print("\n=== H-S6-12 & NB-S6: Wallet change-reuse BFS self-bricking & RBF race defense ===")
    # Build a valid simple revocable Grant whose seal_policy is Alice's standard key P_alice!
    node_chg = MockNodeRPC(tip_height=300)
    peer_chg = MockNodeRPC(tip_height=300)
    pol_alice = {"kind": "key", "pk": pk_a}
    grant_seal_tx = "5" * 64
    rev_tx_self_chg = "6" * 64
    unrelated_spend_tx = "7" * 64
    node_chg.add_confirmed_tx(
        10,
        {"txid": grant_seal_tx, "vin": [], "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": spk_a}}]},
    )
    # Alice revokes grant at h=10, sending ordinary wallet change back to her own address P_alice!
    node_chg.add_confirmed_tx(
        10,
        {
            "txid": rev_tx_self_chg,
            "vin": [{"txid": grant_seal_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": []}],
            "vout": [{"n": 0, "value": 0.0099, "scriptPubKey": {"hex": spk_a}}],
        },
    )
    # 270 blocks later (h=280), Alice spends her wallet change UTXO in an unrelated tx!
    node_chg.add_confirmed_tx(
        280,
        {
            "txid": unrelated_spend_tx,
            "vin": [{"txid": rev_tx_self_chg, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": []}],
            "vout": [{"n": 0, "value": 0.0098, "scriptPubKey": {"hex": spk_fresh}}],
        },
    )
    grant_wire_obj = {
        "type": "seallink-grant/1",
        "seal_outpoint": {"txid": grant_seal_tx, "vout": 0},
        "seal_policy": pol_alice,
    }
    obs_chg = nca.ColdNamecoinObserver(node_chg, [("p1", peer_chg)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_chg_brick = obs_chg.build_chain_view(wire_objects=[grant_wire_obj])
    v_reg = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=REGTEST_GENESIS, require_jsonschema=True)
    # Positive exploit (NB-S6): _continuation_vouts_for_spender follows P_alice change at hop=1 with require_spender_tx=True -> SPENDER_SCAN_LIMIT_EXCEEDED -> node_reachable=False -> CHAIN_UNHEALTHY!
    assert cv_chg_brick["node_reachable"] is False
    assert v_reg.check_chain_observation(sv.ChainView(cv_chg_brick)) == "CHAIN_UNHEALTHY"

    # Paired honest control: revoke sending change to fresh non-policy address P_fresh -> node_reachable=True, check_chain_observation=None, spent_by_txid observed cleanly!
    node_fresh = MockNodeRPC(tip_height=300)
    peer_fresh = MockNodeRPC(tip_height=300)
    node_fresh.add_confirmed_tx(
        10,
        {"txid": grant_seal_tx, "vin": [], "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": spk_a}}]},
    )
    node_fresh.add_confirmed_tx(
        10,
        {
            "txid": rev_tx_self_chg,
            "vin": [{"txid": grant_seal_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": []}],
            "vout": [{"n": 0, "value": 0.0099, "scriptPubKey": {"hex": spk_fresh}}],
        },
    )
    obs_fresh = nca.ColdNamecoinObserver(node_fresh, [("p1", peer_fresh)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_fresh_ok = obs_fresh.build_chain_view(wire_objects=[grant_wire_obj])
    assert cv_fresh_ok["node_reachable"] is True
    assert v_reg.check_chain_observation(sv.ChainView(cv_fresh_ok)) is None
    assert cv_fresh_ok["txs"][grant_seal_tx]["outputs"]["0"]["spent_by_txid"] == rev_tx_self_chg
    print("  [CONFIRMED CLASS I NB-S6 / H-S6-12] Wallet change-reuse to issuer seal_policy key bricks ChainView with CHAIN_UNHEALTHY (hop=1 require_spender_tx=True -> SPENDER_SCAN_LIMIT_EXCEEDED); fresh change address cleanly observes spent_by_txid!")

    # H-S6-12 dual-gettxout RBF/eviction race defense check:
    node_rbf = MockNodeRPC(tip_height=50)
    peer_rbf = MockNodeRPC(tip_height=50)
    rbf_tx = "8" * 64
    node_rbf.add_confirmed_tx(
        10,
        {"txid": rbf_tx, "vin": [], "vout": [{"n": 0, "value": 0.001, "scriptPubKey": {"hex": spk_a}}]},
        spent_vouts={0},  # simulate include_mempool=True returning None (mempool spend raced!)
    )
    # ...while confirmed chainstate (include_mempool=False) STILL has the UTXO!
    node_rbf.confirmed_utxos_override[(rbf_tx, 0)] = {
        "confirmations": 41,
        "scriptPubKey": {"hex": spk_a},
        "value": 0.001,
    }
    obs_rbf = nca.ColdNamecoinObserver(node_rbf, [("p1", peer_rbf)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_rbf = obs_rbf.build_chain_view(extra_outpoints=[(rbf_tx, 0)])
    assert cv_rbf["node_reachable"] is False
    assert "absent_from_utxo" not in cv_rbf["txs"][rbf_tx]["outputs"]["0"]
    print("  [DEFENDED H-S6-12] Dual-gettxout RBF/eviction race fails closed with node_reachable=False (CHAIN_UNHEALTHY) and NEVER emits false absent_from_utxo!")

    # ========================================================================
    # H-S6-13: absent_txids false-positive guards (non--5 errors & lagging txindex)
    # ========================================================================
    print("\n=== H-S6-13: absent_txids false-positive guards ===")
    missing_tx = "9" * 64
    # Honest control: synced txindex + genuine -5 -> emits absent_txids=[missing_tx], node_reachable=True
    node_abs = MockNodeRPC(tip_height=50, txindex_synced=True, txindex_best_height=50)
    peer_abs = MockNodeRPC(tip_height=50)
    obs_abs = nca.ColdNamecoinObserver(node_abs, [("p1", peer_abs)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_abs_ok = obs_abs.build_chain_view(extra_txids=[missing_tx])
    assert cv_abs_ok["node_reachable"] is True and cv_abs_ok.get("absent_txids") == [missing_tx]

    # Defense 1: non--5 errors (-28, HTTP 500, timeout) + -5 txindex=0 wording -> NO absent_txids & node_reachable=False
    for err_label, err_msg in [
        ("rpc_-28", "RPC error -28: Loading block index..."),
        ("http_500", "HTTP Error 500: Internal Server Error"),
        ("timeout", "timed out waiting for RPC response"),
        ("minus5_no_txindex", "RPC error -5: No such mempool transaction. Use -txindex or provide a block hash"),
    ]:
        node_e = MockNodeRPC(tip_height=50, txindex_synced=True, txindex_best_height=50)
        node_e.tx_errors[missing_tx] = RuntimeError(err_msg)
        obs_e = nca.ColdNamecoinObserver(node_e, [("p1", peer_abs)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
        cv_e = obs_e.build_chain_view(extra_txids=[missing_tx])
        assert "absent_txids" not in cv_e, f"{err_label} emitted absent_txids!"
        assert cv_e["node_reachable"] is False, f"{err_label} left node_reachable=True!"

    # Defense 2: lagging txindex (best_block_height=49 < tip_height=50) -> txindex=False & NO absent_txids
    node_lag = MockNodeRPC(tip_height=50, txindex_synced=True, txindex_best_height=49)
    obs_lag = nca.ColdNamecoinObserver(node_lag, [("p1", peer_abs)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_lag = obs_lag.build_chain_view(extra_txids=[missing_tx])
    assert cv_lag["txindex"] is False and "absent_txids" not in cv_lag
    print("  [DEFENDED H-S6-13] All non--5 errors, txindex=0 -5 wording, and lagging txindex block absent_txids emission & fail closed!")

    # ========================================================================
    # H-S6-14: IEEE-754 float satoshi precision, non-UTF-8 name_history, & ChainView schema bypass
    # ========================================================================
    print("\n=== H-S6-14: Float satoshi conversion, non-UTF-8 name_history, & ChainView schema validation ===")
    # 14a. IEEE-754 float satoshi rounding/precision/NaN bug
    node_flt = MockNodeRPC(tip_height=20)
    peer_flt = MockNodeRPC(tip_height=20)
    flt_tx = "c" * 64
    node_flt.add_confirmed_tx(
        10,
        {
            "txid": flt_tx,
            "vin": [],
            "vout": [
                {"n": 0, "value": 4e-9, "scriptPubKey": {"hex": spk_a}},                  # sub-satoshi rounds to 0!
                {"n": 1, "value": 90071992.54740993, "scriptPubKey": {"hex": spk_a}},     # >2^53 satoshis loses 1 sat!
                {"n": 2, "value_sat": 9007199254740993, "scriptPubKey": {"hex": spk_a}},  # honest control: exact int!
            ],
        },
    )
    obs_flt = nca.ColdNamecoinObserver(node_flt, [("p1", peer_flt)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_flt = obs_flt.build_chain_view(extra_txids=[flt_tx])
    assert cv_flt["txs"][flt_tx]["outputs"]["0"]["value_sat"] == 0  # silent loss of 4e-9 NMC!
    assert cv_flt["txs"][flt_tx]["outputs"]["1"]["value_sat"] == 9007199254740994  # off-by-1 float64 precision loss (!= 9007199254740993)!
    assert cv_flt["txs"][flt_tx]["outputs"]["2"]["value_sat"] == 9007199254740993  # honest control exact int
    # NaN crashes build_chain_view() with unhandled ValueError!
    nan_tx = "d" * 64
    node_flt.add_confirmed_tx(
        10,
        {"txid": nan_tx, "vin": [], "vout": [{"n": 0, "value": float("nan"), "scriptPubKey": {"hex": spk_a}}]},
    )
    try:
        obs_flt.build_chain_view(extra_txids=[nan_tx])
        raise AssertionError("Expected ValueError crash on NaN value!")
    except ValueError as exc:
        assert "NaN" in str(exc) or "integer" in str(exc)
    print("  [CONFIRMED CLASS I H-S6-14(a)] nc_rpc_adapter uses IEEE-754 float satoshi conversion: 4e-9 -> 0, 90071992.54740993 -> 9007199254740994 (off-by-1), NaN -> unhandled ValueError crash!")

    # 14b. Non-UTF-8 raw bytes in name_history OP_NAME_UPDATE (DEFENDED!)
    node_bin = MockNodeRPC(tip_height=20)
    peer_bin = MockNodeRPC(tip_height=20)
    bin_tx = "e" * 64
    raw_non_utf8_spk = sl.encode_name_output(
        "NAME_FIRSTUPDATE",
        bytes.fromhex(spk_a),
        name=b"id/bin",
        rand=b"\x22" * 20,
        value=b"\xff\xfe\x80not-utf8",
    ).hex()
    node_bin.add_confirmed_tx(
        10,
        {"txid": bin_tx, "version": 0x7100, "vin": [], "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": raw_non_utf8_spk}}]},
    )
    node_bin.names["id/bin"] = [{"txid": bin_tx, "vout": 0, "height": 10, "name": "id/bin", "value": "\ufffd"}]
    obs_bin = nca.ColdNamecoinObserver(node_bin, [("p1", peer_bin)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_bin = obs_bin.build_chain_view(extra_names=["id/bin"])
    assert cv_bin["names"]["id/bin"].get("history_truncated", False) is False
    assert cv_bin["names"]["id/bin"]["updates"][0]["output_script_hex"] == raw_non_utf8_spk
    print("  [DEFENDED H-S6-14(b)] Non-UTF-8 name_history OP_NAME_UPDATE parsed cleanly via binary script parser (history_truncated=False)!")

    # 14c. Tier1Verifier.check_chain_observation accepts malformed ChainViews that chainview.schema.json REJECTS (+ Unicode '²' crash!)
    valid_cv_base = {
        "network": "main",
        "genesis": MAIN_GENESIS,
        "tip_height": 100,
        "tip_hash": "a" * 64,
        "tip_header_time": 1700000000,
        "tip_first_sight": 1700000000,
        "now": 1700000030,
        "clock_watermark": 1700000000,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "best_header_height": 100,
        "comparison_peers": [{"id": "p1", "healthy": True, "height": 100, "hash_at_tip": "a" * 64}],
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": "a" * 64, "height": 100},
            "end": {"hash": "a" * 64, "height": 100},
        },
        "blocks": {"a" * 64: 100},
        "block_times": {"100": 1700000000},
        "txs": {
            "1" * 64: {
                "in_mempool": False,
                "confirmed_height": 100,
                "block_hash": "a" * 64,
                "inputs": [],
                "outputs": {"0": {"script_pubkey_hex": spk_a}},
            }
        },
        "names": {},
    }
    v_main = sv.Tier1Verifier(require_jsonschema=True)
    # Honest control: valid_cv_base passes BOTH Draft 2020-12 chainview.schema.json AND Tier1Verifier.check_chain_observation!
    assert list(cv_val.iter_errors(valid_cv_base)) == []
    assert v_main.check_chain_observation(sv.ChainView(valid_cv_base)) is None

    # Positive defects 1: Schema-INVALID ChainViews ACCEPTED by Tier1Verifier.check_chain_observation!
    schema_rejected_runtime_accepted = {
        "non_hex_blockhash": {
            **valid_cv_base,
            "tip_hash": "z" * 64,
            "blocks": {"z" * 64: 100},
            "comparison_peers": [{"id": "p1", "healthy": True, "height": 100, "hash_at_tip": "z" * 64}],
            "observation_bracket": {"consistent": True, "start": {"hash": "z" * 64, "height": 100}, "end": {"hash": "z" * 64, "height": 100}},
        },
        "confirmed_without_block_hash": {
            **valid_cv_base,
            "txs": {"1" * 64: {"in_mempool": False, "confirmed_height": 100, "inputs": [], "outputs": {"0": {"script_pubkey_hex": spk_a}}}},
        },
        "anonymous_negative_height_peer": {
            **valid_cv_base,
            "comparison_peers": [{"healthy": True, "height": -5, "hash_at_tip": "a" * 64}],
        },
    }
    for m_name, m_cv in schema_rejected_runtime_accepted.items():
        sch_errs = list(cv_val.iter_errors(m_cv))
        assert sch_errs, f"chainview.schema.json unexpectedly accepted {m_name}!"
        obs_res = v_main.check_chain_observation(sv.ChainView(m_cv))
        assert obs_res is None, f"Expected check_chain_observation to accept {m_name}, got {obs_res}"

    # Positive defects 2 (NB-S6): Missing propertyNames in chainview.schema.json allows uppercase txid, "00" vout, Arabic-Indic block_times, AND '²' which PASSES schema then CRASHES Tier1Verifier!
    schema_and_runtime_accepted = {
        "uppercase_txid_and_00_vout": {
            **valid_cv_base,
            "txs": {"A" * 64: {"in_mempool": False, "confirmed_height": 100, "block_hash": "a" * 64, "inputs": [], "outputs": {"00": {"script_pubkey_hex": spk_a}}}},
        },
        "arabic_indic_block_times": {
            **valid_cv_base,
            "block_times": {"١٠": 1699999000, "100": 1700000000},
        },
    }
    for m_name, m_cv in schema_and_runtime_accepted.items():
        assert list(cv_val.iter_errors(m_cv)) == [], f"Expected schema to accept missing-propertyNames {m_name}"
        assert v_main.check_chain_observation(sv.ChainView(m_cv)) is None
    # Schema-VALID block_times key '²' CRASHES Tier1Verifier.check_chain_observation with unhandled ValueError!
    cv_sup2 = {**valid_cv_base, "block_times": {"²": 1700000000}}
    assert list(cv_val.iter_errors(cv_sup2)) == []
    try:
        v_main.check_chain_observation(sv.ChainView(cv_sup2))
        raise AssertionError("Expected ValueError crash on block_times key '²'!")
    except ValueError:
        pass
    print(f"  [CONFIRMED CLASS I H-S6-14(c) & NB-S6] check_chain_observation ACCEPTED 3 schema-invalid ChainViews ({list(schema_rejected_runtime_accepted.keys())}); missing propertyNames in chainview.schema.json lets uppercase txid / '00' vout / '١٠' pass BOTH schema & verifier AND lets schema-valid block_times={{'²': ...}} CRASH Tier1Verifier with ValueError!")

    # ========================================================================
    # H-S6-15 & NB-S6: Comparison peer validation, clock persistence, & _harvest_pred_hints crash
    # ========================================================================
    print("\n=== H-S6-15 & NB-S6: Comparison peers, clock guards, & _harvest_pred_hints crash ===")
    # 15a. Wrong-network / wrong-genesis comparison peer + self-aliasing read_rpc + duplicate peer_id!
    node_m = MockNodeRPC(chain="main", genesis=MAIN_GENESIS, tip_height=100)
    wrong_net_peer = MockNodeRPC(chain="test", genesis="f" * 64, tip_height=100)
    # Make wrong_net_peer return the same tip_hash at height 100 (but different chain="test" & genesis="f"*64!)
    orig_call = wrong_net_peer.__call__
    def wrong_net_rpc(method: str, *args: Any) -> Any:
        if method == "getblockhash" and int(args[0]) == 100:
            return node_m.block_hash(100)
        return orig_call(method, *args)

    # Exploit 1: wrong-network / wrong-genesis peer marked healthy=True and passes Tier1Verifier!
    obs_wrong_peer = nca.ColdNamecoinObserver(
        node_m,
        [("testnet-peer", wrong_net_rpc)],
        network="main",
        clock_now_fn=lambda: 1700006030,
        credible_utc_interval_fn=lambda: (1700006000, 1700006060),
    )
    cv_wp = obs_wrong_peer.build_chain_view()
    assert cv_wp["comparison_peers"][0]["healthy"] is True
    assert v_main.check_chain_observation(sv.ChainView(cv_wp)) is None

    # Exploit 2: self-aliasing read_rpc as its own comparison peer + duplicate peer_id!
    obs_self = nca.ColdNamecoinObserver(
        node_m,
        [("p1", node_m), ("p1", node_m)],
        network="main",
        clock_now_fn=lambda: 1700006030,
        credible_utc_interval_fn=lambda: (1700006000, 1700006060),
    )
    cv_self = obs_self.build_chain_view()
    assert len(cv_self["comparison_peers"]) == 2
    assert cv_self["comparison_peers"][0]["id"] == cv_self["comparison_peers"][1]["id"] == "p1"
    assert v_main.check_chain_observation(sv.ChainView(cv_self)) is None

    # Paired honest control: disagreeing peer (different hash_at_tip) rejected with CHAIN_NODE_DISAGREEMENT!
    disagree_peer = MockNodeRPC(chain="main", genesis=MAIN_GENESIS, tip_height=100)
    obs_dis = nca.ColdNamecoinObserver(
        node_m,
        [("p-bad", lambda m, *a: ("f" * 64) if (m == "getblockhash" and int(a[0]) == 100) else disagree_peer(m, *a))],
        network="main",
        clock_now_fn=lambda: 1700006030,
        credible_utc_interval_fn=lambda: (1700006000, 1700006060),
    )
    cv_dis = obs_dis.build_chain_view()
    assert v_main.check_chain_observation(sv.ChainView(cv_dis)) == "CHAIN_NODE_DISAGREEMENT"
    print("  [CONFIRMED CLASS I H-S6-15(a)] _poll_comparison_peers accepts wrong-network/wrong-genesis peer, read_rpc self-aliasing, AND duplicate peer_ids (all pass Tier1Verifier); disagreeing peer cleanly rejected CHAIN_NODE_DISAGREEMENT!")

    # 15b. clock_mode & allow_local_clock_for_testing mainnet guards + state_path persistence (DEFENDED!)
    for kw in ({"clock_mode": "regtest_deterministic"}, {"allow_local_clock_for_testing": True}):
        try:
            nca.ColdNamecoinObserver(node_m, [("p1", node_m)], network="main", **kw)
            raise AssertionError(f"Expected mainnet guard to reject {kw}!")
        except ValueError:
            pass
    with tempfile.TemporaryDirectory(prefix="p2-s6-clk-") as clk_td:
        st_p = Path(clk_td) / "obs_state.json"
        obs_s1 = nca.ColdNamecoinObserver(
            node_m, [("p1", node_m)], network="main", state_path=st_p,
            clock_now_fn=lambda: 1700006100, credible_utc_interval_fn=lambda: (1700006050, 1700006150),
        )
        cv_s1 = obs_s1.build_chain_view()
        assert cv_s1["clock_watermark"] == 1700006100 and st_p.is_file()
        # Restart with regressed clock (1700006050 < persisted 1700006100) -> watermark preserved -> CHAIN_CLOCK_ERROR!
        obs_s2 = nca.ColdNamecoinObserver(
            node_m, [("p1", node_m)], network="main", state_path=st_p,
            clock_now_fn=lambda: 1700006050, credible_utc_interval_fn=lambda: (1700006000, 1700006100),
        )
        cv_s2 = obs_s2.build_chain_view()
        assert cv_s2["clock_watermark"] == 1700006100 and cv_s2["now"] == 1700006050
        assert v_main.check_chain_observation(sv.ChainView(cv_s2)) == "CHAIN_CLOCK_ERROR"
    print("  [DEFENDED H-S6-15(b)] Mainnet rejects regtest_deterministic & allow_local_clock_for_testing; state_path atomically persists clock_watermark and detects clock regression as CHAIN_CLOCK_ERROR!")

    # NB-S6: _harvest_pred_hints unhandled ValueError crash on Unicode digit '²' in untrusted wire_objects!
    # Honest control: ASCII "0" succeeds
    cv_hint_ok = obs_bin.build_chain_view(wire_objects=[{"predecessor_seal_spend_hints": {("1" * 64) + ":0": "2" * 64}}])
    assert cv_hint_ok["node_reachable"] is True
    # Positive exploit: Unicode superscript '²' passes .isdigit() then crashes int('²')!
    try:
        obs_bin.build_chain_view(wire_objects=[{"predecessor_seal_spend_hints": {("1" * 64) + ":²": "2" * 64}}])
        raise AssertionError("Expected ValueError crash in build_chain_view on Unicode digit '²'!")
    except ValueError as exc:
        assert "invalid literal for int()" in str(exc)
    print("  [CONFIRMED CLASS I NB-S6] Untrusted wire object with predecessor_seal_spend_hints key '<txid>:²' CRASHES ColdNamecoinObserver.build_chain_view() with unhandled ValueError!")

    # NB-S6 (Low hygiene): make_cli_rpc passes -rpcpassword=<pw> in subprocess argv
    with tempfile.TemporaryDirectory(prefix="p2-s6-cli-") as cli_td:
        fake_cli = Path(cli_td) / "namecoin-cli"
        fake_cli.write_text("#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
        fake_cli.chmod(0o755)
        rpc_cli = nca.make_cli_rpc(Path(cli_td), Path(cli_td), 18336, rpcuser="u", rpcpassword="SUPER_SECRET_PASSWORD")
        seen_argv = rpc_cli("getblockchaininfo")
        assert "-rpcpassword=SUPER_SECRET_PASSWORD" in seen_argv
    print(f"  [CONFIRMED CLASS I NB-S6 (LOW)] make_cli_rpc exposes -rpcpassword in process argv: {seen_argv}")


if __name__ == "__main__":
    run_all()
