#!/usr/bin/env python3
"""
LEDGER-05 — The reference cold observer cannot see a confirmed spend that happened more than 255 blocks after the
spent output was created: instead of SEAL_SPENT (or `absent_from_utxo = true`) it marks the WHOLE ChainView
`node_reachable = false` (CHAIN_UNHEALTHY, zero closures, forever).  It even does that for a seal whose revocation
it DID find, when the unrelated wallet "return output" (vout 0) of the frameless revocation tx is spent later.

PROSE
  * spec/SPEC-02-ledger-and-names.md:281  seal state `revoked`: "(b) confirmed output is absent from node's UTXO
    set (gettxout == null -> adapter MUST report absent_from_utxo = true, NEVER silent unspent)" -> SEAL_SPENT with
    a durable closure written BEFORE returning the refusal.
  * spec/SPEC-02-ledger-and-names.md:68   adapters "bound forward spend walks to max_spend_hops = 257 (... failing
    closed CHAIN_UNHEALTHY via live gettxout if a truncated leaf is not provably unspent)" — the 257-HOP bound is
    specified; a 256-BLOCK scan bound that turns `gettxout == null` into CHAIN_UNHEALTHY is not.
REFERENCE
  * tools/nc_rpc_adapter.py:917,1039-1055  `max_spender_scan_blocks = 256`; `raise RuntimeError("SPENDER_SCAN_LIMIT_EXCEEDED")`
  * tools/nc_rpc_adapter.py:1952-1954      `except RuntimeError: utxo_rpc_failed = True`
  * tools/nc_rpc_adapter.py:2152-2156      `node_reachable = ... and not utxo_rpc_failed`
  * tools/nc_rpc_adapter.py:1635-1638      frameless spender: continuation `selected.add(0)` (vout 0 is followed)
  * tools/seallink_verifier.py:2616-2617   evaluate_seal: node_reachable False -> ("unavailable", "CHAIN_UNHEALTHY")
  * Namecoin Core has no confirmed outpoint-spend index (`gettxspendingprevout` is mempool-only), and the
    presentation bundles carry spend-txid hints only for `issuance_txid`, `origin_anchor_txid`, `name_binding_txid`,
    `anchor_txid`, `use_txid` and log checkpoints (tools/nc_rpc_adapter.py:405-410) — not for seal revocations nor
    for 0x0d/0x0e/0x0f/0x09-capacity spine transitions.

SCENARIO (reference adapter driven by a deterministic mock read-only RPC; seal = P2WPKH `key` policy created at h=100)
  The seal is revoked by a frameless spend (vout 0 = ordinary P2WPKH return output of the issuer's wallet).
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=None)
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("NOT REPRODUCED: repo root not found (pass --repo)")


ROOT = _repo_root()
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import nc_rpc_adapter as nca  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def h32(s: str) -> str:
    return hashlib.sha256(("ledger-poc:" + s).encode()).hexdigest()


class MockNode:
    """Tiny deterministic read-only Namecoin RPC mock (only the calls ColdNamecoinObserver issues)."""

    def __init__(self, tip: int) -> None:
        self.tip = tip
        self.bh = {h: h32(f"blk-{h}") for h in range(tip + 1)}
        self.h_of = {v: k for k, v in self.bh.items()}
        self.txs: dict[str, dict] = {}
        self.h_tx: dict[str, int] = {}
        self.spent: dict[tuple[str, int], str] = {}
        self.n_getblock = 0

    def add(self, txid, vin, vout, height):
        self.txs[txid] = {"txid": txid, "version": 2, "vin": vin, "vout": [dict(o, n=i) for i, o in enumerate(vout)]}
        self.h_tx[txid] = height
        for i in vin:
            self.spent[(i["txid"], i["vout"])] = txid

    def _hdr(self, bh):
        h = self.h_of[bh]
        t = 1795200000 + 600 * h
        return {"hash": bh, "height": h, "time": t, "mediantime": t - 3000, "confirmations": self.tip - h + 1}

    def _tx(self, txid):
        t = dict(self.txs[txid])
        t["blockhash"] = self.bh[self.h_tx[txid]]
        t["confirmations"] = self.tip - self.h_tx[txid] + 1
        return t

    def rpc(self, m, *a):
        if m == "getblockchaininfo":
            bh = self.bh[self.tip]
            return {"chain": "regtest", "blocks": self.tip, "headers": self.tip, "bestblockhash": bh, "initialblockdownload": False, "mediantime": self._hdr(bh)["mediantime"]}
        if m == "getblockhash":
            if a[0] not in self.bh:
                raise RuntimeError("error code: -8: Block height out of range")
            return self.bh[a[0]]
        if m == "getblockheader":
            return self._hdr(a[0])
        if m == "getblock":
            self.n_getblock += 1
            h = self.h_of[a[0]]
            return {"hash": a[0], "height": h, "tx": [self._tx(t) for t, th in self.h_tx.items() if th == h]}
        if m == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": self.tip}}
        if m == "getrawmempool":
            return []
        if m == "getrawtransaction":
            if a[0] not in self.txs:
                raise RuntimeError("error code: -5: No such mempool or blockchain transaction.")
            return self._tx(a[0])
        if m == "gettxout":
            if a[0] not in self.txs or (a[0], a[1]) in self.spent or a[1] >= len(self.txs[a[0]]["vout"]):
                return None                                    # exactly what a real node answers for a spent output
            return {"confirmations": self.tip - self.h_tx[a[0]] + 1, "scriptPubKey": {"hex": self.txs[a[0]]["vout"][a[1]]["scriptPubKey"]["hex"]}}
        if m == "gettxspendingprevout":
            return [{"txid": q["txid"], "vout": q["vout"]} for q in a[0]]      # mempool-only RPC: nothing for confirmed spends
        raise RuntimeError(f"unexpected mock RPC {m}")

    def peer(self, m, *a):
        if m == "getblockchaininfo":
            return {"chain": "regtest", "blocks": self.tip, "headers": self.tip, "bestblockhash": self.bh[self.tip], "initialblockdownload": False}
        if m == "getblockhash":
            return self.bh[a[0]]
        raise RuntimeError(f"unexpected mock peer RPC {m}")


def _der(tag: str) -> str:
    def part(x: str) -> str:
        b = bytearray(hashlib.sha256((tag + x).encode()).digest())
        b[0] = (b[0] & 0x7F) | 0x01
        return bytes(b).hex()
    return "30440220" + part("r") + "0220" + part("s") + "01"


PK_SEAL = sl.compressed_pubkey(sl.deterministic_privkey("ledger-poc:scan-seal"))
PK_WAL = sl.compressed_pubkey(sl.deterministic_privkey("ledger-poc:scan-wallet"))
POL = {"kind": "key", "pk": PK_SEAL}
SPK = sl.compile_script_policy(POL)[0]
SPK_W = sl.compile_script_policy({"kind": "key", "pk": PK_WAL})[0]


def run(revoke_h: int | None, sweep_h: int | None, tip: int = 1000):
    n = MockNode(tip)
    fund, seal, rev, sweep = (h32(x) for x in ("scan-fund", "scan-seal", "scan-rev", "scan-sweep"))
    vin = lambda prev, tag, pk: {"txid": prev, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_der(tag), pk], "sequence": 0xFFFFFFFF}  # noqa: E731
    n.add(fund, [], [{"scriptPubKey": {"hex": SPK_W.hex()}, "value": 1.0}], 90)
    n.add(seal, [vin(fund, "seal", PK_WAL)], [{"scriptPubKey": {"hex": SPK.hex()}, "value": 0.01}], 100)
    if revoke_h is not None:
        n.add(rev, [vin(seal, "rev", PK_SEAL)], [{"scriptPubKey": {"hex": SPK_W.hex()}, "value": 0.009}], revoke_h)       # frameless revocation
        if sweep_h is not None:
            n.add(sweep, [vin(rev, "sweep", PK_WAL)], [{"scriptPubKey": {"hex": SPK_W.hex()}, "value": 0.008}], sweep_h)  # ordinary later wallet spend
    obs = nca.ColdNamecoinObserver(n.rpc, [("peer-a", n.peer)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    cv = obs.build_chain_view(extra_outpoints=[(seal, 0)], extra_policies=[POL])
    ch = sv.ChainView(cv)
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=h32("blk-0"))
    out = cv["txs"].get(seal, {}).get("outputs", {}).get("0", {})
    st, code, _ = v.evaluate_seal({"txid": seal, "vout": 0, "script_policy": POL}, ch)
    return {"node_reachable": cv["node_reachable"], "spent_by_txid": bool(out.get("spent_by_txid")), "absent_from_utxo": out.get("absent_from_utxo"),
            "obs": v.check_chain_observation(ch), "seal": (st, code), "getblock": n.n_getblock}


def main() -> int:
    rows = {}
    for label, rh, sh in (
        ("unspent seal (control)", None, None),
        ("revoked 255 blocks after creation", 355, None),
        ("revoked 256 blocks after creation", 356, None),
        ("revoked 600 blocks after creation", 700, None),
        ("revoked at +100, wallet return output (vout 0 of revoke tx) spent 300 blocks later", 200, 500),
    ):
        r = rows[label] = run(rh, sh)
        print(f"  {label:84s} node_reachable={r['node_reachable']!s:5} spent_by_txid={r['spent_by_txid']!s:5} absent_from_utxo={r['absent_from_utxo']} | check_chain_observation={r['obs']} | evaluate_seal={r['seal']} | getblock RPCs={r['getblock']}")
    ok = (
        rows["unspent seal (control)"]["seal"] == ("unspent", None)
        and rows["revoked 255 blocks after creation"]["seal"] == ("revoked", "SEAL_SPENT")
        and rows["revoked 256 blocks after creation"]["seal"] == ("unavailable", "CHAIN_UNHEALTHY")
        and rows["revoked 256 blocks after creation"]["absent_from_utxo"] is None
        and rows["revoked 600 blocks after creation"]["obs"] == "CHAIN_UNHEALTHY"
        and rows["revoked at +100, wallet return output (vout 0 of revoke tx) spent 300 blocks later"]["spent_by_txid"] is True
        and rows["revoked at +100, wallet return output (vout 0 of revoke tx) spent 300 blocks later"]["seal"] == ("unavailable", "CHAIN_UNHEALTHY")
    )
    if ok:
        print("CONFIRMED: for a seal whose spend lies >255 blocks after its creation the reference cold observer never reports SEAL_SPENT/absent_from_utxo (SPEC-02 §6.1 MUST) but poisons the whole ChainView with node_reachable=false -> CHAIN_UNHEALTHY; the same happens when the unrelated vout-0 return output of a found revocation tx is spent later")
        return 0
    print("NOT REPRODUCED: adapter behaviour differs from the claim (see rows above)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
