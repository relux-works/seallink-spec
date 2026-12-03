#!/usr/bin/env python3
"""CUSTODY-12 — no wire carrier for seal-spend txids: the reference cold observer cannot find a `recovery_seal`
spend that confirmed more than 256 blocks after the seal was created, and fails closed `CHAIN_UNHEALTHY`.

Claim
-----
SPEC-02 §2.2 says production adapters "SHOULD resolve spent seal UTXOs via a local outpoint-spend index or verify
presenter-supplied spend_txid hints". The `origin_bundle` key contract (SPEC-04 §2.1(1), RUNNERS.md §3.1) carries
`origin_anchor_txid` and `name_binding_txid` only: there is NO field for the T_rec txid of a 0x0c recovery (nor
for capacity/end, roster or slot spends). `ColdNamecoinObserver.build_chain_view` accepts hints only through the
out-of-band API argument `extra_spend_hints`; otherwise `_find_spender_cold` scans at most
`max_spender_scan_blocks = 256` blocks after the seal's creation and raises `SPENDER_SCAN_LIMIT_EXCEEDED`
-> `node_reachable = False`. A `recovery_seal` is created at origin issuance and is typically spent years later, so
every real recovery is invisible to a stock cold verifier that only has the presenter's bundle.

Citations (tag v1.0.0-draft.19)
--------------------------------
* spec/SPEC-02-ledger-and-names.md:68          "... or verify presenter-supplied spend_txid hints ..."
* spec/SPEC-04-origin-and-guardianship.md:35   origin_bundle keys (no recovery/status/roster spend txids)
* vectors/RUNNERS.md:88-97                      OriginBundle key contract
* tools/nc_rpc_adapter.py:1672,1677            `extra_spend_hints`, `max_spender_scan_blocks: int = 256`
* tools/nc_rpc_adapter.py:1039-1055            bounded block scan -> RuntimeError("SPENDER_SCAN_LIMIT_EXCEEDED")
* tools/nc_rpc_adapter.py:1952-1954,2152-2159  -> utxo_rpc_failed -> node_reachable False
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Any


def _find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root (tools/seallink_verifier.py) not found; pass --repo")


_ap = argparse.ArgumentParser()
_ap.add_argument("--repo")
_args = _ap.parse_args()
REPO = Path(_args.repo).resolve() if _args.repo else _find_repo(Path(__file__).resolve().parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import nc_rpc_adapter as nca  # noqa: E402

TIP = 300
FAKE_SIG = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"


def h32(label: str) -> str:
    return hashlib.sha256(("custody-12-" + label).encode()).hexdigest()


def scenario(h_spend: int, *, hint: bool = False) -> dict[str, Any]:
    blocks = {h: h32(f"blk-{h}") for h in range(TIP + 1)}
    by_hash = {v: k for k, v in blocks.items()}
    disp = sl.compressed_pubkey(sl.deterministic_privkey("custody-12:disposer"))
    arb = sl.compressed_pubkey(sl.deterministic_privkey("custody-12:arbiter"))
    rec_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(disp, arb)}
    spk, ws = sl.compile_script_policy(rec_pol)
    assert ws is not None
    seal, trec = h32("recovery-seal-tx"), h32("t-rec")
    txs = {
        seal: {"txid": seal, "version": 2, "blockhash": blocks[10], "confirmations": TIP - 10 + 1, "vin": [],
               "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": spk.hex()}}]},
        trec: {"txid": trec, "version": 2, "blockhash": blocks[h_spend], "confirmations": TIP - h_spend + 1,
               "vin": [{"txid": seal, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": ["", FAKE_SIG, FAKE_SIG, ws.hex()], "sequence": 0xFFFFFFFF}],
               "vout": [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": spk.hex()}},
                        {"n": 1, "value": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0C, h32("binding-id")).hex()}}]},
    }

    def rpc(method: str, *a: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": TIP, "headers": TIP, "bestblockhash": blocks[TIP], "initialblockdownload": False, "mediantime": 1700000000 + 600 * TIP - 3000}
        if method == "getblockheader":
            h = by_hash[a[0]]
            return {"hash": a[0], "height": h, "confirmations": TIP - h + 1, "time": 1700000000 + 600 * h, "mediantime": 1700000000 + 600 * h - 3000}
        if method == "getblockhash":
            if a[0] in blocks:
                return blocks[a[0]]
            raise RuntimeError("error code: -8 Block height out of range")
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": TIP}}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            if a[0] in txs:
                return txs[a[0]]
            raise RuntimeError("error code: -5 No such mempool or blockchain transaction")
        if method == "gettxout":
            if a[0] == trec and a[1] == 0:
                return {"scriptPubKey": {"hex": spk.hex()}, "confirmations": TIP - h_spend + 1}
            return None                                    # the original recovery_seal is spent
        if method == "gettxspendingprevout":
            return [{"txid": x["txid"], "vout": x["vout"]} for x in a[0]]   # nothing in the mempool spends it
        if method == "getblock":
            return {"hash": a[0], "height": by_hash[a[0]], "tx": [t for t in txs.values() if t.get("blockhash") == a[0]]}
        raise RuntimeError("unexpected RPC " + method)

    def peer(method: str, *a: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": TIP, "bestblockhash": blocks[TIP], "initialblockdownload": False}
        return blocks[a[0]]

    obs = nca.ColdNamecoinObserver(rpc, [("peer-a", peer)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    # what the adapter learns from a presented origin/1: the name_recovery object with its recovery_seal
    wire = {"mode": "dual_party_delayed", "disposer_pk": disp, "arbiter_pk": arb, "delay_blocks": 144,
            "recovery_seal": {"txid": seal, "vout": 0, "script_policy": rec_pol}}
    kw: dict[str, Any] = {"wire_objects": [wire]}
    if hint:
        kw["extra_spend_hints"] = {(seal, 0): trec}        # out-of-band API argument; no bundle field can carry it
    cv = obs.build_chain_view(**kw)
    out = cv["txs"].get(seal, {}).get("outputs", {}).get("0", {})
    ver = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=blocks[0])
    return {"node_reachable": cv["node_reachable"], "spend_found": out.get("spent_by_txid") == trec,
            "check_chain_observation": ver.check_chain_observation(sv.ChainView(cv))}


def main() -> int:
    r256 = scenario(265)            # 256-block span: last discoverable
    r257 = scenario(266)            # 257-block span
    r257_hint = scenario(266, hint=True)
    print("recovery_seal created @10, T_rec (0x0c) @265 (256-block span)            ->", r256)
    print("recovery_seal created @10, T_rec (0x0c) @266 (257-block span)            ->", r257)
    print("same, with out-of-band API hint extra_spend_hints={(seal,0): T_rec}      ->", r257_hint)
    spec04_35 = (REPO / "spec" / "SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8").splitlines()[34]
    runners = " ".join((REPO / "vectors" / "RUNNERS.md").read_text(encoding="utf-8").splitlines()[87:97])
    no_carrier = all(k not in spec04_35 and k not in runners for k in ("recovery_txid", "spend_txid", "recovery_spend", "spend_hints"))
    print("origin_bundle key lists (SPEC-04:35, RUNNERS.md §3.1) contain no recovery/spend txid field:", no_carrier)
    ok = (
        r256 == {"node_reachable": True, "spend_found": True, "check_chain_observation": None}
        and r257["node_reachable"] is False and r257["spend_found"] is False and r257["check_chain_observation"] == "CHAIN_UNHEALTHY"
        and r257_hint["node_reachable"] is True and r257_hint["spend_found"] is True and no_carrier
    )
    print()
    if ok:
        print("CONFIRMED: without an out-of-band spend hint the reference cold observer turns a recovery_seal spend 257+ blocks after seal creation into node_reachable=False (CHAIN_UNHEALTHY); the origin_bundle has no field to carry the T_rec txid")
        return 0
    print("NOT REPRODUCED: see output")
    return 1


if __name__ == "__main__":
    sys.exit(main())
