#!/usr/bin/env python3
"""PC-06 (= C1 = S2-H09) -- state-carrying seals spent beyond the 256-block cold-scan window:
CONFORMANCE.md mandates CHAIN_UNHEALTHY, while SPEC-02/SPEC-04, the reference cold observer, the reference
verifier and the official vector corpus produce per-outpoint `absent_from_utxo` => `halted` + durable
SEAL_SPENT (ADMIT_WARD) or ORIGIN_STATUS_INCOMPLETE.

ID(s):     PC-06, C1, S2-H09
Class:     II (two normative texts contradict; the reference follows SPEC-02/SPEC-04)
Severity:  MEDIUM (cross-implementation determinism split on the guardianship state machine:
           ADMIT_WARD + durable closure vs. retryable REFUSE CHAIN_UNHEALTHY with zero closures; a clean-room
           observer following CONFORMANCE.md:53 can never evaluate a ward whose long-lived 0x0e/0x12 slot
           was later spent without a hint; no forgery / no fail-open in either reading)

Divergence
----------
- CONFORMANCE.md:53: "absent_from_utxo on simple seals ..., while state-carrying 0x09/0x0c/0x0d/0x0e/0x0f/0x12/0x14
  seals exceeding the 256-block scan window fail closed CHAIN_UNHEALTHY per SPEC-02 §2.2".
- spec/SPEC-02-ledger-and-names.md:68: "emitting absent_from_utxo = true when both gettxout modes return null and
  ... bounded cold spend scanning (<= 256 blocks) finds no spending tx ..., including on state-carrying outputs.
  A bounded scan miss affects only that outpoint. It cannot ... set node_reachable = false."
- spec/SPEC-02-ledger-and-names.md:305 (§6.1 row 2): for state-carrying continuation seals a scan miss records
  only per-outpoint absence; spec/SPEC-04-origin-and-guardianship.md:130,148: absent_from_utxo on the active
  slot seal => halted + durable SEAL_SPENT closure.
- Official vector d25-d05-absent-from-utxo-active-guardian-slot-halted-admit (slot created 1080 blocks before tip,
  0x12 frame) expects ADMIT_WARD with slot 1 halted.

Code anchors
------------
- tools/nc_rpc_adapter.py:1230-1254 (scan miss + dual gettxout null => (None, True), even with
  require_spender_tx), :2254-2324 (continuation hop > 0 => absent_outpoints; node_reachable untouched),
  :2953-2960 (node_reachable only from chain_match / RPC-failure flags)
- tools/seallink_verifier.py:10549-10565 (active slot absent => durable SEAL_SPENT + halted),
  :7827 (status seal), :8196 (recovery seal), :10602 (roster seal) => ORIGIN_STATUS_INCOMPLETE

Proposed minimal fix
--------------------
Edit CONFORMANCE.md:53 to match SPEC-02:68/§6.1 and SPEC-04:130/148 (per-outpoint absent_from_utxo; the consumer
fails closed per state: halted + durable closure for active slots, ORIGIN_STATUS_INCOMPLETE for status/roster/
recovery seals, CHAIN_FRAME_INVALID for frozen 0x14) -- or, if CHAIN_UNHEALTHY is intended, change SPEC-02:68,
SPEC-04:130/148, the adapter and vector d25-d05 together.

Run: <venv>/bin/python -I PC_06_state_carrying_scan_window.py   (offline, deterministic)
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import nc_rpc_adapter as nca  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

PID = "PC-06"
CV_SCHEMA = json.loads((ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
NOT_FOUND = "error code: -5\nerror message:\nNo such mempool or blockchain transaction. Use gettransaction for wallet transactions."


def h32(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def check_cv(cv: dict[str, Any], what: str) -> None:
    err = sv.validate_against_schema(CV_SCHEMA, cv)
    assert err is None, f"{what}: ChainView fails conformance/schemas/chainview.schema.json ({err})"


class FakeNode:
    """In-process nc28.0-shaped read-only node (dependency-injected as ColdNamecoinObserver.read_rpc)."""

    def __init__(self, tip_h: int, label: str, base_time: int = 1_800_000_000) -> None:
        self.tip_h = tip_h
        self.base_time = base_time
        self.hashes = {h: h32(f"{label}-blk-{h}") for h in range(tip_h + 1)}
        self.by_hash = {bh: h for h, bh in self.hashes.items()}
        self.txs: dict[str, dict[str, Any]] = {}
        self.tx_height: dict[str, int] = {}
        self.block_txs: dict[int, list[str]] = {}
        self.spent: dict[tuple[str, int], str] = {}
        self.gettxout_fail: set[tuple[str, int]] = set()

    def hdr_time(self, h: int) -> int:
        return self.base_time + 600 * h

    def mtp(self, h: int) -> int:
        ts = sorted(self.hdr_time(i) for i in range(max(0, h - 10), h + 1))
        return ts[len(ts) // 2]

    def add_tx(self, txid: str, height: int, vin: list[dict[str, Any]], vout: list[dict[str, Any]]) -> None:
        self.txs[txid] = {"txid": txid, "version": 2, "vin": vin, "vout": vout}
        self.tx_height[txid] = height
        self.block_txs.setdefault(height, []).append(txid)
        for i in vin:
            self.spent[(i["txid"], int(i["vout"]))] = txid

    def rpc(self, method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": self.tip_h, "headers": self.tip_h, "initialblockdownload": False,
                    "bestblockhash": self.hashes[self.tip_h], "mediantime": self.mtp(self.tip_h)}
        if method == "getblockhash":
            if args[0] in self.hashes:
                return self.hashes[args[0]]
            raise RuntimeError("error code: -8\nerror message:\nBlock height out of range")
        if method == "getblockheader":
            if args[0] not in self.by_hash:
                raise RuntimeError("error code: -5\nerror message:\nBlock not found")
            h = self.by_hash[args[0]]
            return {"hash": args[0], "height": h, "time": self.hdr_time(h), "mediantime": self.mtp(h),
                    "confirmations": self.tip_h - h + 1}
        if method == "getblock":
            h = self.by_hash[args[0]]
            return {"hash": args[0], "height": h, "tx": [copy.deepcopy(self.txs[t]) for t in self.block_txs.get(h, [])]}
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": self.tip_h}}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            if args[0] not in self.txs:
                raise RuntimeError(NOT_FOUND)
            t = copy.deepcopy(self.txs[args[0]])
            t["blockhash"] = self.hashes[self.tx_height[args[0]]]
            t["confirmations"] = self.tip_h - self.tx_height[args[0]] + 1
            return t
        if method == "gettxout":
            txid, vout = args[0], args[1]
            if (txid, vout) in self.gettxout_fail:
                raise RuntimeError("namecoin-cli gettxout failed: RPC timeout")
            if txid not in self.txs or (txid, vout) in self.spent:
                return None
            o = next((x for x in self.txs[txid]["vout"] if x["n"] == vout), None)
            if o is None:
                return None
            return {"bestblock": self.hashes[self.tip_h], "confirmations": self.tip_h - self.tx_height[txid] + 1,
                    "value": o["value_sat"] / 1e8, "scriptPubKey": {"hex": o["scriptPubKey"]["hex"]}}
        if method == "gettxspendingprevout":  # mempool-only on nc28.0; our mempool is empty
            return [{"txid": q["txid"], "vout": q["vout"]} for q in args[0]]
        raise RuntimeError(f"error code: -32601\nerror message:\nMethod not found ({method})")

    def compare_rpc(self, method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": self.tip_h, "headers": self.tip_h,
                    "bestblockhash": self.hashes[self.tip_h], "initialblockdownload": False}
        if method == "getblockhash":
            return self.hashes[args[0]]
        raise RuntimeError("error code: -32601\nerror message:\nMethod not found")


# ---------------------------------------------------------------------------------------------
# Part A: reference cold observer walks a 0x0e guardian activation and meets a late halt spend
# ---------------------------------------------------------------------------------------------
DISP = sl.compressed_pubkey(sl.deterministic_privkey("poc-pc06-disposer"))
ARB = sl.compressed_pubkey(sl.deterministic_privkey("poc-pc06-arbiter"))
GRD = sl.compressed_pubkey(sl.deterministic_privkey("poc-pc06-guardian"))
CHAL = sl.compressed_pubkey(sl.deterministic_privkey("poc-pc06-challenger"))
FUND = sl.compressed_pubkey(sl.deterministic_privkey("poc-pc06-funder"))
PEND_POL = {"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": 3,
            "keys": {"challenger": CHAL, "disposer": DISP, "guardian": GRD}}
ACT_POL = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(DISP, GRD)}
VAC_POL = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(DISP, ARB)}
SIG = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
ACT_H = 101


def guardian_chain(gap: int) -> tuple[FakeNode, str, str, str]:
    """pending slot P:0 --(0x0e activation T_act @101, active slot at fixed vout 0)--> halt H spends T_act:0 at 101+gap."""
    node = FakeNode(tip_h=ACT_H + gap + 9, label=f"poc-pc06-{gap}")
    f_tx, p_tx, act_tx, halt_tx = h32(f"F{gap}"), h32(f"P{gap}"), h32(f"ACT{gap}"), h32(f"HALT{gap}")
    node.add_tx(f_tx, 98, [], [{"n": 0, "value_sat": 90_000, "scriptPubKey": {"hex": sl.compile_script_policy({"kind": "key", "pk": FUND})[0].hex()}}])
    node.add_tx(p_tx, 99, [{"txid": f_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [SIG, FUND], "sequence": 0xFFFFFFFF}],
                [{"n": 0, "value_sat": 30_000, "scriptPubKey": {"hex": sl.compile_script_policy(PEND_POL)[0].hex()}}])
    node.add_tx(act_tx, ACT_H, [{"txid": p_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [SIG, "", "", sl.compile_script_policy(PEND_POL)[1].hex()], "sequence": 3}],
                [{"n": 0, "value_sat": 20_000, "scriptPubKey": {"hex": sl.compile_script_policy(ACT_POL)[0].hex()}},
                 {"n": 1, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0E, h32("poc-pc06-guardian-record-id")).hex()}}])
    node.add_tx(halt_tx, ACT_H + gap, [{"txid": act_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [SIG, "01", sl.compile_script_policy(ACT_POL)[1].hex()], "sequence": 0xFFFFFFFF}],
                [{"n": 0, "value_sat": 19_000, "scriptPubKey": {"hex": sl.compile_script_policy(VAC_POL)[0].hex()}}])
    return node, p_tx, act_tx, halt_tx


def observe(node: FakeNode, p_tx: str) -> dict[str, Any]:
    obs = nca.ColdNamecoinObserver(node.rpc, [("peer-a", node.compare_rpc)], network="regtest",
                                   clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    return obs.build_chain_view(extra_outpoints=[(p_tx, 0)], extra_policies=[PEND_POL, ACT_POL])


def obs_verdict(cv: dict[str, Any]) -> str | None:
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cv["genesis"], enforce_schemas=True, require_jsonschema=True)
    return v.check_chain_observation(sv.ChainView(cv))


def part_a() -> dict[str, bool]:
    out: dict[str, bool] = {}
    node, p_tx, act_tx, halt_tx = guardian_chain(300)
    cv = observe(node, p_tx)
    check_cv(cv, "A/late-halt")
    o = cv["txs"][act_tx]["outputs"]["0"]
    walked = cv["txs"][p_tx]["outputs"]["0"].get("spent_by_txid") == act_tx
    print(f"[A] 0x0e active slot spent 300 blocks after creation: walked P->T_act={walked} "
          f"active.absent_from_utxo={o.get('absent_from_utxo')} spent_by={o.get('spent_by_txid')} "
          f"node_reachable={cv['node_reachable']} observation={obs_verdict(cv)}")
    out["defect_absent_not_unhealthy"] = (walked and o.get("absent_from_utxo") is True and "spent_by_txid" not in o
                                         and halt_tx not in cv["txs"] and cv["node_reachable"] is True and obs_verdict(cv) is None)
    # Control A1: spend inside the window -> the spend body is discovered.
    node2, p2, act2, halt2 = guardian_chain(200)
    cv2 = observe(node2, p2)
    check_cv(cv2, "A/in-window")
    o2 = cv2["txs"][act2]["outputs"]["0"]
    print(f"[A] control: halt 200 blocks after creation -> spent_by==H: {o2.get('spent_by_txid') == halt2}, observation={obs_verdict(cv2)}")
    out["control_in_window"] = o2.get("spent_by_txid") == halt2 and cv2["node_reachable"] is True and obs_verdict(cv2) is None
    # Control A2: what the CONFORMANCE.md:53 outcome looks like in this harness (transient gettxout failure on the slot).
    node3, p3, act3, _ = guardian_chain(300)
    node3.gettxout_fail.add((act3, 0))
    cv3 = observe(node3, p3)
    check_cv(cv3, "A/rpc-failure")
    print(f"[A] control: gettxout transport failure on the slot -> node_reachable={cv3['node_reachable']} observation={obs_verdict(cv3)}")
    out["control_unhealthy_path"] = cv3["node_reachable"] is False and obs_verdict(cv3) == "CHAIN_UNHEALTHY"
    return out


# ---------------------------------------------------------------------------------------------
# Part B: reference verifier on the official fixtures (state-carrying seals absent, > 256 blocks old)
# ---------------------------------------------------------------------------------------------
def part_b() -> dict[str, bool]:
    out: dict[str, bool] = {}
    doc = json.loads((ROOT / "vectors" / "security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in doc["cases"]}

    def absent_age(case: dict[str, Any]) -> int:
        ch = case["inputs"]["chain"]
        ages = [ch["tip_height"] - tx["confirmed_height"] for tx in ch["txs"].values()
                for o in tx.get("outputs", {}).values() if o.get("absent_from_utxo")]
        assert len(ages) == 1
        return ages[0]

    slot_case = by_id["d25-d05-absent-from-utxo-active-guardian-slot-halted-admit"]
    inp = slot_case["inputs"]
    check_cv(inp["chain"], "B/slot")
    assert absent_age(slot_case) > 256
    official = bss.execute_security_case(slot_case)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=bss.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True,
                         trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"))

    def status(chain: dict[str, Any], label: str) -> tuple[Any, Any, Any]:
        j = sv.FencedJournal(h32(f"poc-pc06-{label}"), chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)
        st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(chain), journal=j)
        return st, err, j

    st, err, j = status(inp["chain"], "absent")
    slot1 = ((st or {}).get("slots") or {}).get(1, {}).get("state")
    closures = list(j.closures)
    print(f"[B] d25-d05 (0x12 active slot absent, age {absent_age(slot_case)}): runner={official} err={err} "
          f"slot1={slot1} durable_closures={closures}")
    out["defect_reference_reading"] = (official == ("ADMIT_WARD", None) and err is None and slot1 == "halted"
                                       and len(closures) == 1 and closures[0].startswith("guardian_slot:"))
    # The same physical state as CONFORMANCE.md:53 requires the observer to encode it (fail closed CHAIN_UNHEALTHY).
    conf = copy.deepcopy(inp["chain"])
    conf["node_reachable"] = False
    check_cv(conf, "B/conformance-encoding")
    _, err_c, j_c = status(conf, "conformance")
    print(f"[B] same state, CONFORMANCE.md:53 encoding (node_reachable=false): err={err_c} durable_closures={len(j_c.closures)}")
    out["control_conformance_reading"] = err_c == "CHAIN_UNHEALTHY" and len(j_c.closures) == 0
    # Control: slot unspent -> active, no closure (the absent flag alone drives halted + closure).
    unspent = copy.deepcopy(inp["chain"])
    for tx in unspent["txs"].values():
        for o in tx.get("outputs", {}).values():
            o.pop("absent_from_utxo", None)
    check_cv(unspent, "B/unspent")
    st_u, err_u, j_u = status(unspent, "unspent")
    slot1_u = ((st_u or {}).get("slots") or {}).get(1, {}).get("state")
    print(f"[B] control: slot unspent -> err={err_u} slot1={slot1_u} durable_closures={len(j_u.closures)}")
    out["control_unspent"] = err_u is None and slot1_u == "active" and len(j_u.closures) == 0
    # Other state-carrying seals (0x09 status / 0x0f roster / 0x0c recovery) absent beyond the window:
    for cid in ("d7-status-seal-absent-from-utxo-refuse", "d7-roster-seal-absent-from-utxo-refuse",
                "d8-mk-origin-recovery-seal-absent-from-utxo"):
        case = by_id[cid]
        check_cv(case["inputs"]["chain"], cid)
        res = bss.execute_security_case(case)
        print(f"[B] {cid} (age {absent_age(case)}): {res}  (CONFORMANCE.md:53 would give CHAIN_UNHEALTHY)")
        out[f"defect_{cid}"] = absent_age(case) > 256 and res == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
    return out


def main() -> int:
    try:
        a = part_a()
        b = part_b()
    except AssertionError as exc:
        print(f"harness assertion failed: {exc}")
        print(f"RESULT: NOT-REPRODUCED {PID}")
        return 1
    print("part A:", a)
    print("part B:", b)
    if all(a.values()) and all(b.values()):
        print(f"RESULT: CONFIRMED {PID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {PID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
