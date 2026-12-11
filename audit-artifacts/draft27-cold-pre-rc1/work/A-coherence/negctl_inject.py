#!/usr/bin/env python3
"""Minimal single-line fixture injections for D27-FIX-01 negative controls (slice A, task 3).

    python -I negctl_inject.py --list
    python -I negctl_inject.py --pretest ID      # run the edited row through execute_security_case (no file write)
    python -I negctl_inject.py --apply ID        # rewrite exactly one case line in the worktree vector file

Controls C1..C6 inject one violation of release invariant (1)..(6); E* controls inject a violation of the
*normative* rule that falls outside speclint's implemented scope (expected: speclint does NOT flag it).
Every edit is a JSON-level change of one case that is re-serialised byte-exactly (shard lines round-trip),
so `git diff` shows a single changed line.  Restore with `git -C <wt> checkout -- vectors/`.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-a")
SH = {"S1": "security-conformance-01-wire-identity-origin.json",
      "S2": "security-conformance-02-logs-contracts-spv.json",
      "S3": "security-conformance-03-grants-sessions-modules.json"}


def _tx(c, step, txid):
    ch = c["inputs"]["steps"][step]["chain"] if step is not None else c["inputs"]["chain"]
    return ch["txs"][txid]


def c1(c):  # INV1: bare opreturn_hex with outputs == {}
    t = _tx(c, 0, "33425504179ee36cecd2de7261e4951d1f7b208afc1f823237df169f15bbc193")
    assert t["outputs"]["0"]["script_pubkey_hex"] == t["opreturn_hex"]
    t["outputs"] = {}
    return "steps[0].chain.txs.33425504….outputs: {\"0\":{SLNK,0}} -> {}"


def c2(c):  # INV2: opreturn_hex conflicting with non-empty outputs{}
    t = _tx(c, 0, "33425504179ee36cecd2de7261e4951d1f7b208afc1f823237df169f15bbc193")
    oh = t["opreturn_hex"]
    t["opreturn_hex"] = oh[:-1] + ("0" if oh[-1] != "0" else "1")
    return "steps[0].chain.txs.33425504….opreturn_hex last nibble flipped (outputs[0] unchanged)"


def c3(c):  # INV3: seeded SessionSeed.root_recent_height != blocks[root.recent_block]
    (k, s), = c["inputs"]["journal"]["sessions"].items()
    s["root_recent_height"] += 1
    return f"journal.sessions[{k[:8]}…].root_recent_height {s['root_recent_height'] - 1} -> {s['root_recent_height']}"


def c4(c):  # INV4: zero-halt reservation settled with settlements: []
    e = c["inputs"]["journal"]["initial_entries"][1]
    assert e["kind"] == "settlement"
    e["body"]["settlements"] = []
    return "journal.initial_entries[1](settlement).body.settlements -> []"


def c5(c):  # INV5: spent_by_txid naming a materialized tx whose inputs[] lack the outpoint
    o = _tx(c, None, "e5007829fb2b07d41a0fc94914429addb4486a6735d2f78e4023a67d98b983c4")["outputs"]["0"]
    assert o["spent_by_txid"].startswith("6c17e696")
    o["spent_by_txid"] = "13902ac0b2167577b2f309def4d9611b2586d73dc84f996c8270bf172a46bdad"
    return "chain.txs.e5007829….outputs.0.spent_by_txid 6c17e696… -> 13902ac0… (materialized, inputs lack e500…:0)"


def c6(c):  # INV6: cached log-head height disagrees with active checkpoint tx (block_hash in blocks)
    b = c["inputs"]["journal"]["initial_entries"][0]["body"]
    assert b["confirmed_height"] == 749905
    b["confirmed_height"] = 749904
    return "journal.initial_entries[0](log-head).body.confirmed_height 749905 -> 749904"


def e1(c):  # gap: SLNK carried only in opreturns[] (not materialized in outputs{}) on a POSITIVE row
    t = _tx(c, None, "2d9b0aaf3deb1d11122ef2d093987b682510d6dd186342e06fab9288a79b7178")
    o0 = t["outputs"].pop("0")
    t["opreturns"] = [{"script_pubkey_hex": o0["script_pubkey_hex"], "value_sat": 0, "vout": 0}]
    return "chain.txs.2d9b0aaf….outputs.0 (SLNK) moved to opreturns[] (no zero-value outputs{} entry)"


def e6(c):  # gap: log-head block_hash IN blocks at a different height, checkpoint tx not materialized
    b = c["inputs"]["journal"]["initial_entries"][0]["body"]
    assert b["confirmed_height"] == 749906 and b["checkpoint_txid"] not in c["inputs"]["chain"]["txs"]
    assert c["inputs"]["chain"]["blocks"][b["block_hash"]] == 749906
    b["confirmed_height"] = 749907
    return "journal.initial_entries[0](log-head).body.confirmed_height 749906 -> 749907 (blocks[bh]=749906; cp tx absent)"


def e4(c):  # gap: orphan settlement (no prior reservation for its invocation_id)
    e = c["inputs"]["journal"]["initial_entries"][1]
    assert e["kind"] == "settlement"
    e["body"]["invocation_id"] = "ee" * 32
    return "journal.initial_entries[1](settlement).body.invocation_id -> ee…ee (orphan settlement; reservation left unsettled)"


def e4b(c):  # gap: orphan settlement in a REFUSE row
    es = c["inputs"]["journal"]["initial_entries"]
    i = next(k for k, e in enumerate(es) if e["kind"] == "settlement")
    es[i]["body"]["invocation_id"] = "ee" * 32
    return f"journal.initial_entries[{i}](settlement).body.invocation_id -> ee…ee (orphan settlement)"


CONTROLS = {
    "C1": ("S3", 1042, c1, "D27-FIX-01(1)"),
    "C2": ("S3", 1043, c2, "D27-FIX-01(2)"),
    "C3": ("S3", 57, c3, "D27-FIX-01(3)"),
    "C4": ("S3", 989, c4, "D27-FIX-01(4)"),
    "C5": ("S1", 793, c5, "D27-FIX-01(5)"),
    "C6": ("S2", 1229, c6, "D27-FIX-01(6)"),
    "E1": ("S1", 809, e1, "D27-FIX-01(1)"),
    "E6": ("S2", 1238, e6, "D27-FIX-01(6)"),
    "E4": ("S3", 989, e4, "D27-FIX-01(4)"),
    "E4b": ("S3", 563, e4b, "D27-FIX-01(4)"),
    "E4c": ("S3", 1053, e4b, "D27-FIX-01(4)"),
    "E4d": ("S3", 990, e4b, "D27-FIX-01(4)"),
}


def edited_line(cid: str) -> tuple[str, int, str, dict, str]:
    sh, line, fn, _ = CONTROLS[cid]
    path = os.path.join(WT, "vectors", SH[sh])
    lines = open(path, encoding="utf-8").read().split("\n")
    raw = lines[line - 1]
    indent = raw[: len(raw) - len(raw.lstrip())]
    body = raw.strip()
    trail = "," if body.endswith(",") else ""
    case = json.loads(body[:-1] if trail else body)
    assert json.dumps(case, sort_keys=True, separators=(",", ":"), ensure_ascii=False) == (body[:-1] if trail else body)
    new_case = copy.deepcopy(case)
    desc = fn(new_case)
    new_raw = indent + json.dumps(new_case, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + trail
    return path, line, new_raw, new_case, f"{sh}:{line} {case['id']} :: {desc}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--pretest")
    ap.add_argument("--apply")
    a = ap.parse_args()
    if a.list:
        for k, (sh, ln, fn, inv) in CONTROLS.items():
            print(k, sh, ln, inv, fn.__doc__ or "")
        return 0
    if a.pretest:
        import _poc_common as pc
        for cid in a.pretest.split(","):
            _, _, _, new_case, desc = edited_line(cid)
            rc = new_case
            if rc.get("module") == "core" and "enabled_modules" not in rc["inputs"]:
                rc = {**rc, "inputs": {**rc["inputs"], "enabled_modules": ["core"]}}
            got = pc.run(rc)
            print(f"{cid}: {desc}\n     expected={pc.expected(new_case)} edited-row-run={got} -> {'UNCHANGED' if got == pc.expected(new_case) else 'VERDICT CHANGES'}")
        return 0
    if a.apply:
        path, line, new_raw, _, desc = edited_line(a.apply)
        lines = open(path, encoding="utf-8").read().split("\n")
        lines[line - 1] = new_raw
        open(path, "w", encoding="utf-8").write("\n".join(lines))
        print(f"APPLIED {a.apply}: {desc}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
