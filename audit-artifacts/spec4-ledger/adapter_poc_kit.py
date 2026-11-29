#!/usr/bin/env python3
"""Shared mock-node kit for the `poc_adapter_*.py` PoCs (audit of SealLink v1.0.0-draft.16, slice
`tools/nc_rpc_adapter.py`).

`MockNode` is a small in-memory stand-in for a read-only Namecoin Core nc28.0 node
(`-txindex=1 -namehistory=1`). It answers exactly the nine RPCs the adapter is whitelisted for
(`getblockchaininfo`, `getindexinfo`, `getblockhash`, `getblockheader`, `getblock <hash> 2`,
`getrawmempool`, `getrawtransaction <txid> true`, `gettxout <txid> <n> <include_mempool>`,
`name_history`) and is driven by REAL raw transactions (built with `spv_kit`, decoded with the
unmodified `tools/seallink_ref.parse_raw_tx`), so every txid / scriptPubKey / witness in a transcript
is what a real node would return for those bytes.

Fidelity notes (each mirrors nc28.0 / Bitcoin Core 28 behaviour the PoCs rely on):
  * `gettxout(.., include_mempool=true)` is `null` for an output that is spent by a confirmed tx,
    spent by a mempool tx, unspendable (`OP_RETURN`), or simply non-existent (bad vout index).
  * `getrawtransaction <txid> true` omits `blockhash` for mempool txs; for a tx whose only block is
    stale it returns `blockhash=<stale>` with `confirmations: 0` (txindex is not rewound on reorg).
  * `getblockheader <unknown>` / `getrawtransaction <unknown>` / `getblockhash <out of range>` are
    RPC errors (surfaced as `RuntimeError`, exactly like `make_cli_rpc`), stale headers report
    `confirmations: -1`, and `getblock <hash> 2` returns tx objects without `blockhash`.
  * `name_history` lists confirmed `OP_NAME_FIRSTUPDATE` / `OP_NAME_UPDATE` outputs only.

Nothing here patches the code under audit.
"""
from __future__ import annotations

import hashlib
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "tools", Path(__file__).resolve().parent):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import nc_rpc_adapter as nca  # noqa: E402
import spv_kit as k  # noqa: E402

REGTEST_GENESIS = k.REGTEST_GENESIS


def tx_json(raw: bytes) -> dict[str, Any]:
    """Verbose `getrawtransaction`-style JSON for raw tx bytes (no block fields)."""
    p = sl.parse_raw_tx(raw)
    vin: list[dict[str, Any]] = []
    for i in p["vin"]:
        if i["prev_txid_le"] == b"\x00" * 32 and i["prev_vout"] == 0xFFFFFFFF:
            vin.append({"coinbase": i["script_sig"].hex(), "sequence": i["sequence"]})
            continue
        e: dict[str, Any] = {
            "txid": i["prev_txid"],
            "vout": i["prev_vout"],
            "scriptSig": {"asm": "", "hex": i["script_sig"].hex()},
            "sequence": i["sequence"],
        }
        if i["witness"]:
            e["txinwitness"] = [w.hex() for w in i["witness"]]
        vin.append(e)
    vout = [
        {"value": o["value_sat"] / 1e8, "n": o["n"], "scriptPubKey": {"hex": o["script_pubkey"].hex()}}
        for o in p["vout"]
    ]
    return {"txid": p["txid"], "hash": p["wtxid_le"][::-1].hex(), "version": p["version"], "vin": vin, "vout": vout}


def txid_of(raw: bytes) -> str:
    return sl.parse_raw_tx(raw)["txid"]


def coin_tx(spk: bytes, value: int = 5_000_000, tag: bytes = b"\x33", n_out: int = 1, version: int = 2) -> bytes:
    """A coin paying `spk` (its own funding ancestry is irrelevant to every check under audit)."""
    return k.raw_tx(version, [(tag * 32, 0, b"", 0xFFFFFFFF, [])], [(value, spk)] * n_out)


def spend_p2wpkh(prev_raw: bytes, prev_vout: int, sk: bytes, pk_hex: str, vouts: list[tuple[int, bytes]],
                 version: int = 2) -> bytes:
    """Spend a P2WPKH output with a real BIP-143 SIGHASH_ALL signature."""
    prev = sl.parse_raw_tx(prev_raw)
    vins: list[k.Vin] = [(prev["txid_le"], prev_vout, b"", 0xFFFFFFFF, [])]
    wit = k.sign_p2wpkh_input(version, vins, vouts, 0, sk, pk_hex, prev["vout"][prev_vout]["value_sat"])
    return k.raw_tx(version, [(prev["txid_le"], prev_vout, b"", 0xFFFFFFFF, wit)], vouts)


class MockNode:
    def __init__(self, *, chain: str = "regtest", genesis: str = REGTEST_GENESIS, start_height: int = 100,
                 t0: int = 1_800_000_000, spacing: int = 600) -> None:
        self.chain = chain
        self.genesis = genesis
        self.spacing = spacing
        self.blocks: list[dict[str, Any]] = []      # active chain, index == height
        self.stale: dict[str, dict[str, Any]] = {}  # hash -> disconnected block
        self.txs: dict[str, dict[str, Any]] = {}    # txid -> {"json", "blockhash"}
        self.utxo: dict[tuple[str, int], dict[str, Any]] = {}
        self.mempool: list[str] = []
        self.names: dict[str, list[dict[str, Any]]] = {}
        self.calls: Counter[str] = Counter()
        self.hooks: dict[str, Any] = {}
        self.blocks.append({"hash": genesis, "height": 0, "time": t0 - spacing * (start_height + 1), "txids": [], "undo": None})
        for _ in range(start_height):
            self.mine([])

    # ---------------------------------------------------------------- chain construction
    @property
    def tip(self) -> dict[str, Any]:
        return self.blocks[-1]

    def _mtp(self, height: int) -> int:
        ts = sorted(b["time"] for b in self.blocks[max(0, height - 10): height + 1])
        return ts[len(ts) // 2]

    def mine(self, raws: list[bytes], *, time: int | None = None, salt: str = "") -> dict[str, Any]:
        h = len(self.blocks)
        t = time if time is not None else self.tip["time"] + self.spacing
        js = [tx_json(r) for r in raws]
        txids = [j["txid"] for j in js]
        bh = hashlib.sha256(f"blk:{self.genesis}:{h}:{self.tip['hash']}:{','.join(txids)}:{salt}".encode()).hexdigest()
        undo: dict[str, Any] = {"spent": {}, "created": [], "names": [], "prev_rec": {}}
        for j in js:
            tid = j["txid"]
            if tid in self.mempool:
                self.mempool.remove(tid)
            undo["prev_rec"][tid] = self.txs.get(tid)
            self.txs[tid] = {"json": j, "blockhash": bh}
            for vi in j["vin"]:
                if "txid" in vi:
                    old = self.utxo.pop((vi["txid"], vi["vout"]), None)
                    if old is not None:
                        undo["spent"][(vi["txid"], vi["vout"])] = old
            for o in j["vout"]:
                spk = o["scriptPubKey"]["hex"]
                if spk.startswith("6a"):
                    continue  # unspendable outputs never enter the UTXO set
                self.utxo[(tid, o["n"])] = {"spk": spk, "value": o["value"], "height": h}
                undo["created"].append((tid, o["n"]))
                try:
                    spk_b = bytes.fromhex(spk)
                    if not sl.is_witness_program_script(spk_b):
                        pn = sl.parse_name_output(spk_b)
                        if pn["op"] in ("NAME_FIRSTUPDATE", "NAME_UPDATE"):
                            self.names.setdefault(pn["name"], []).append({"txid": tid, "vout": o["n"], "height": h})
                            undo["names"].append(pn["name"])
                except ValueError:
                    pass
        blk = {"hash": bh, "height": h, "time": t, "txids": txids, "undo": undo}
        self.blocks.append(blk)
        return blk

    def broadcast(self, raw: bytes) -> str:
        j = tx_json(raw)
        self.txs[j["txid"]] = {"json": j, "blockhash": None}
        self.mempool.append(j["txid"])
        return j["txid"]

    def disconnect_tip(self, *, back_to_mempool: bool = False) -> dict[str, Any]:
        """Disconnect the tip block (reorg). txindex keeps pointing at the stale block, as in Core."""
        blk = self.blocks.pop()
        undo = blk["undo"]
        for key in undo["created"]:
            self.utxo.pop(key, None)
        self.utxo.update(undo["spent"])
        for nm in undo["names"]:
            self.names[nm].pop()
            if not self.names[nm]:
                del self.names[nm]
        if back_to_mempool:
            for tid in blk["txids"]:
                self.txs[tid]["blockhash"] = None
                self.mempool.append(tid)
        self.stale[blk["hash"]] = blk
        return blk

    # ---------------------------------------------------------------- RPC surface
    def _mempool_spent(self) -> dict[tuple[str, int], str]:
        out: dict[tuple[str, int], str] = {}
        for tid in self.mempool:
            for vi in self.txs[tid]["json"]["vin"]:
                if "txid" in vi:
                    out[(vi["txid"], vi["vout"])] = tid
        return out

    def _height_of(self, bh: str) -> int | None:
        for b in reversed(self.blocks):
            if b["hash"] == bh:
                return b["height"]
        return None

    def rpc(self, method: str, *args: Any, **_kw: Any) -> Any:
        self.calls[method] += 1
        hk = self.hooks.get(method)
        if hk is not None:
            r = hk(self, *args)
            if r is not NotImplemented:
                return r
        return self._rpc(method, *args)

    def _rpc(self, method: str, *args: Any) -> Any:
        tip_h = self.tip["height"]
        if method == "getblockchaininfo":
            return {"chain": self.chain, "blocks": tip_h, "headers": tip_h, "bestblockhash": self.tip["hash"],
                    "mediantime": self._mtp(tip_h), "initialblockdownload": False}
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": tip_h}}
        if method == "getblockhash":
            h = args[0]
            if not isinstance(h, int) or isinstance(h, bool) or h < 0 or h >= len(self.blocks):
                raise RuntimeError("namecoin-cli getblockhash failed: error code: -8\nerror message:\nBlock height out of range")
            return self.blocks[h]["hash"]
        if method == "getblockheader":
            bh = args[0]
            h = self._height_of(bh)
            if h is not None:
                return {"hash": bh, "confirmations": tip_h - h + 1, "height": h, "time": self.blocks[h]["time"],
                        "mediantime": self._mtp(h)}
            if bh in self.stale:
                b = self.stale[bh]
                return {"hash": bh, "confirmations": -1, "height": b["height"], "time": b["time"], "mediantime": b["time"]}
            raise RuntimeError("namecoin-cli getblockheader failed: error code: -5\nerror message:\nBlock not found")
        if method == "getblock":
            bh = args[0]
            h = self._height_of(bh)
            b = self.blocks[h] if h is not None else self.stale.get(bh)
            if b is None:
                raise RuntimeError("namecoin-cli getblock failed: error code: -5\nerror message:\nBlock not found")
            return {"hash": bh, "height": b["height"], "confirmations": (tip_h - h + 1) if h is not None else -1,
                    "tx": [dict(self.txs[t]["json"]) for t in b["txids"]]}
        if method == "getrawmempool":
            return list(self.mempool)
        if method == "getrawtransaction":
            rec = self.txs.get(args[0])
            if rec is None:
                raise RuntimeError("namecoin-cli getrawtransaction failed: error code: -5\nerror message:\n"
                                   "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.")
            j = dict(rec["json"])
            if rec["blockhash"] is not None:
                h = self._height_of(rec["blockhash"])
                j["blockhash"] = rec["blockhash"]
                if h is not None:
                    j["confirmations"] = tip_h - h + 1
                    j["time"] = j["blocktime"] = self.blocks[h]["time"]
                else:
                    j["confirmations"] = 0
            return j
        if method == "gettxout":
            tid, n = args[0], args[1]
            inc_mp = args[2] if len(args) > 2 else True
            if inc_mp and (tid, n) in self._mempool_spent():
                return None
            u = self.utxo.get((tid, n))
            if u is not None:
                return {"bestblock": self.tip["hash"], "confirmations": tip_h - u["height"] + 1, "value": u["value"],
                        "scriptPubKey": {"hex": u["spk"]}, "coinbase": False}
            if inc_mp and tid in self.mempool:
                for o in self.txs[tid]["json"]["vout"]:
                    if o["n"] == n and not o["scriptPubKey"]["hex"].startswith("6a"):
                        return {"bestblock": self.tip["hash"], "confirmations": 0, "value": o["value"],
                                "scriptPubKey": {"hex": o["scriptPubKey"]["hex"]}, "coinbase": False}
            return None
        if method == "name_history":
            nm = args[0]
            if nm not in self.names:
                raise RuntimeError("namecoin-cli name_history failed: error code: -4\nerror message:\nname not found: '" + str(nm) + "'")
            return [dict(e, name=nm) for e in self.names[nm]]
        raise RuntimeError(f"namecoin-cli {method} failed: error code: -32601\nerror message:\nMethod not found")


def observer(node: MockNode, *, peer: MockNode | None = None, **kw: Any) -> "nca.ColdNamecoinObserver":
    """Unmodified ColdNamecoinObserver wired exactly like the adapter's own self_test()."""
    kw.setdefault("network", "regtest")
    kw.setdefault("clock_mode", "regtest_deterministic")
    # The comparison peer reads the same chain state (like mock_compare_rpc in the adapter self_test) but is
    # neither counted in node.calls nor subject to node.hooks.
    return nca.ColdNamecoinObserver(node.rpc, [("peer-a", peer.rpc if peer is not None else node._rpc)], **kw)


def verifier(**kw: Any) -> "sv.Tier1Verifier":
    kw.setdefault("pinned_network", "regtest")
    kw.setdefault("pinned_genesis", REGTEST_GENESIS)
    return sv.Tier1Verifier(**kw)


def banner(title: str) -> None:
    print("=" * 100)
    print(title)
    print("=" * 100)
