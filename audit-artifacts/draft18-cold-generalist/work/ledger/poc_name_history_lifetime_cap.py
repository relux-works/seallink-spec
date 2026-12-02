#!/usr/bin/env python3
"""PoC L-04: every name has a hard lifetime of 4096 updates — the 4097th owner-signed update (e.g. an ordinary
manifest-head or renewal update) permanently makes the registration unverifiable (NAME_HISTORY_UNAVAILABLE).

SPEC-02 §1.2: LedgerBindingProfile.max_name_history_entries "(default 4096, preventing unbounded history-walk DoS
while configurable per profile)"; SPEC-02 §7: "hitting the bound refuses NAME_HISTORY_UNAVAILABLE without closure".
Name histories never reset (renewals and `m` head updates extend the same lineage) and, unlike 0x14 logs
(ADR-035 stateful log-head resume), there is no compaction or stateful resume for name histories.

We take the shipped ADMIT vector `d7-b01-control-owner-mailbox-admit` and insert N-2 ordinary owner-authored
self-updates (identical value, one per block, heights 740001..) between the FIRSTUPDATE and the final update,
so the lineage has exactly N updates; nothing else about the grant/invocation changes.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # never write __pycache__ into the repo
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

CASE_ID = "d7-b01-control-owner-mailbox-admit"


def with_n_updates(base: dict, n_total: int) -> dict:
    c = copy.deepcopy(base)
    ch = c["inputs"]["chain"]
    lin = ch["names"]["id/alice"]
    fu, last = lin["updates"]
    pol = fu["owner_policy"]
    # move FIRSTUPDATE earlier so that one update per block fits below the grant's recent_block (749990)
    old_fu_bh = fu["block_hash"]
    fu["confirmed_height"] = 740000
    ch["blocks"][old_fu_bh] = 740000
    mids = []
    prev = fu
    for i in range(n_total - 2):
        h = 740001 + i
        txid = sl.sha256(f"lifetime-u{i}".encode()).hex()
        bh = sl.sha256(f"lifetime-b{i}".encode()).hex()
        ch["blocks"][bh] = h
        u = {"block_hash": bh, "block_time": fu["block_time"], "confirmed_height": h, "op": "NAME_UPDATE",
             "output_script_hex": last["output_script_hex"], "owner_policy": pol,
             "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": 0, "witness_policy": pol},
             "txid": txid, "vout": 0}
        mids.append(u)
        prev = u
    last["prev_input"] = {"sighash_bytes": [1], "txid": prev["txid"], "vout": 0, "witness_policy": pol}
    lin["updates"] = [fu] + mids + [last]
    assert len(lin["updates"]) == n_total and mids[-1]["confirmed_height"] < last["confirmed_height"] if mids else True
    return c


def main() -> int:
    d = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    base = next(x for x in d["cases"] if x["id"] == CASE_ID)
    r = {}
    for n in (2, 4096, 4097):
        r[n] = bss.execute_security_case(with_n_updates(base, n))
        print(f"issuer lineage with {n:5d} confirmed owner-authored updates -> {r[n]}")
    if r[2] == ("ADMIT", None) and r[4096] == ("ADMIT", None) and r[4097] == ("REFUSE", "NAME_HISTORY_UNAVAILABLE"):
        print("CONFIRMED: the 4097th ordinary owner-signed update of a name permanently disables it for every default "
              "verifier (NAME_HISTORY_UNAVAILABLE), with no compaction/resume path")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
