"""
ID(s): S6-H09 (= S6-C1; same contradiction as lead item PC-06)
Class: II (two normative texts contradict; the reference cold observer follows SPEC-02)
Severity: MEDIUM (different verdict/refusal/durable-closure tuple for the same chain state across
          conforming observers; SL-ARCH-002 determinism)

Claim:
  CONFORMANCE.md:53 (normative): the cold observer emits absent_from_utxo on SIMPLE seals after
  spend-scan exhaustion, "while state-carrying 0x09/0x0c/0x0d/0x0e/0x0f/0x12/0x14 seals exceeding
  the 256-block scan window fail closed CHAIN_UNHEALTHY per SPEC-02 sec. 2.2". SPEC-02:68 instead
  says a scan miss emits absent_from_utxo = true "including on state-carrying outputs. A bounded
  scan miss affects only that outpoint. It cannot ... set node_reachable = false" (and SPEC-04 maps
  absent_from_utxo to halted + durable SEAL_SPENT). Driving the reference
  tools/nc_rpc_adapter.ColdNamecoinObserver with a mock node where an origin `status_seal` (spent
  by 0x09, i.e. state-carrying) is spent 290 blocks after creation, with no spend hint, yields
  node_reachable = True, absent_from_utxo = True and a healthy chain observation - the SPEC-02
  behaviour. An observer written from CONFORMANCE.md:53 returns CHAIN_UNHEALTHY (no closure).

Spec anchors: CONFORMANCE.md:53; spec/SPEC-02-ledger-and-names.md:68 (and :305);
  spec/SPEC-04-origin-and-guardianship.md (status_seal spent with 0x09; absent_from_utxo -> halted/SEAL_SPENT)
Code anchors: tools/nc_rpc_adapter.py:1230-1252 (bounded scan; miss is local to the outpoint),
  tools/nc_rpc_adapter.py:207-219 (status_seal is a continuation/state seal key),
  tools/nc_rpc_adapter.py:4278-4285 (its own self-test asserts the SPEC-02 behaviour)

Paired controls (same mock, same observer): the spend inside the window is found
  (spent_by_txid), and a gettxout RPC error DOES produce node_reachable = False ->
  check_chain_observation == CHAIN_UNHEALTHY, so the harness can observe the
  CONFORMANCE.md:53 outcome when the code produces it.

Proposed minimal fix: delete or rewrite the "state-carrying ... fail closed CHAIN_UNHEALTHY"
  clause of CONFORMANCE.md:53 to match SPEC-02:68 (per-outpoint absence), or change SPEC-02 and the
  adapter; add a trace/vector for a state-carrying seal spent beyond the window.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import nc_rpc_adapter as nca  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S6-H09"
TIP = 400
BASE = 1795000000
CREATED = 10


def bh(h: int) -> str:
    return hashlib.sha256(f"poc-h09-blk-{h}".encode()).hexdigest()


def mock_node(spend_h: int, gettxout_error: bool = False):
    seal_txid = hashlib.sha256(b"poc-h09-status-seal").hexdigest()
    spend_txid = hashlib.sha256(b"poc-h09-0x09-spend").hexdigest()
    spk = (b"\x00\x14" + b"\x11" * 20).hex()
    seal_tx = {"txid": seal_txid, "blockhash": bh(CREATED), "confirmations": TIP - CREATED + 1, "vin": [],
               "vout": [{"n": 0, "scriptPubKey": {"hex": spk}}]}
    spend_tx = {"txid": spend_txid, "blockhash": bh(spend_h), "confirmations": TIP - spend_h + 1,
                "vin": [{"txid": seal_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": []}],
                "vout": [{"n": 0, "scriptPubKey": {"hex": spk}}]}
    txs = {seal_txid: seal_tx, spend_txid: spend_tx}
    height_of = {bh(h): h for h in range(TIP + 1)}

    def rpc(method, *args):
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": TIP, "headers": TIP, "bestblockhash": bh(TIP),
                    "initialblockdownload": False, "mediantime": BASE + 600 * TIP - 300}
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": TIP}}
        if method == "getblockhash":
            h = int(args[0])
            if 0 <= h <= TIP:
                return bh(h)
            raise RuntimeError("error code: -8\nerror message:\nBlock height out of range")
        if method == "getblockheader":
            h = height_of[args[0]]
            return {"hash": args[0], "height": h, "time": BASE + 600 * h, "mediantime": BASE + 600 * h - 300, "confirmations": TIP - h + 1}
        if method == "getblock":
            h = height_of[args[0]]
            return {"hash": args[0], "height": h, "tx": [spend_tx] if h == spend_h else ([seal_tx] if h == CREATED else [])}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            if args[0] in txs:
                return txs[args[0]]
            raise RuntimeError("error code: -5\nerror message:\nNo such mempool or blockchain transaction")
        if method == "gettxout":
            if gettxout_error:
                raise RuntimeError("namecoin-cli gettxout failed: RPC timeout")
            return None if (args[0], args[1]) == (seal_txid, 0) else {"confirmations": 1}
        if method == "gettxspendingprevout":
            raise RuntimeError("error code: -32601: Method not found")
        raise RuntimeError(f"unexpected RPC {method}")

    def peer(method, *args):
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": TIP, "headers": TIP, "bestblockhash": bh(TIP), "initialblockdownload": False}
        if method == "getblockhash":
            return bh(int(args[0]))
        raise RuntimeError(f"unexpected peer RPC {method}")

    return rpc, peer, seal_txid, spend_txid


def observe(spend_h: int, gettxout_error: bool = False):
    rpc, peer, seal_txid, spend_txid = mock_node(spend_h, gettxout_error)
    obs = nca.ColdNamecoinObserver(rpc, [("peer-a", peer)], network="regtest",
                                   allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    cv = obs.build_chain_view(wire_objects=[{"status_seal": {"txid": seal_txid, "vout": 0}}])
    out0 = cv["txs"].get(seal_txid, {}).get("outputs", {}).get("0", {})
    verdict = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=bh(0), require_jsonschema=True).check_chain_observation(sv.ChainView(cv))
    return cv["node_reachable"], out0.get("absent_from_utxo"), out0.get("spent_by_txid") == spend_txid, verdict


def main() -> int:
    conf = (ROOT / "CONFORMANCE.md").read_text(encoding="utf-8").splitlines()[52]
    spec02 = (ROOT / "spec/SPEC-02-ledger-and-names.md").read_text(encoding="utf-8").splitlines()[67]
    src = (ROOT / "tools/nc_rpc_adapter.py").read_text(encoding="utf-8")
    texts = ("exceeding the `256`-block scan window fail closed `CHAIN_UNHEALTHY`" in conf
             and "A bounded scan miss affects only that outpoint" in spec02
             and '"status_seal",' in src.split("_CONTINUATION_SEAL_KEYS = frozenset({", 1)[1].split("})", 1)[0])
    print(f"[defect] CONFORMANCE.md:53 vs SPEC-02:68 wording present; status_seal is a continuation (state) seal key: {texts}")

    nr, absent, found, verdict = observe(spend_h=CREATED + 290)
    defect = nr is True and absent is True and not found and verdict is None
    print(f"[defect] state-carrying status_seal spent {290} blocks after creation: node_reachable={nr} "
          f"absent_from_utxo={absent} check_chain_observation={verdict} (CONFORMANCE.md:53 expects CHAIN_UNHEALTHY)")

    nr2, absent2, found2, verdict2 = observe(spend_h=CREATED + 90)
    nr3, _, _, verdict3 = observe(spend_h=CREATED + 290, gettxout_error=True)
    control = (nr2 is True and found2 and absent2 is not True and verdict2 is None
               and nr3 is False and verdict3 == "CHAIN_UNHEALTHY")
    print(f"[control] spend inside window found: {found2}; gettxout RPC error -> node_reachable={nr3}, "
          f"check_chain_observation={verdict3}")
    if texts and defect and control:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
