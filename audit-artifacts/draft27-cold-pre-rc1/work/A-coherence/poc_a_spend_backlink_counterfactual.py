#!/usr/bin/env python3
"""PoC (slice A): do pinned rows depend on spend-graph incoherence that release invariant (5) does not police?

Invariant (5) is one-directional: spent_by_txid -> spender.inputs[] must contain the outpoint.  Its converse
(a materialized tx spending A:v while txs[A].outputs[v] carries no spent_by_txid / absent_from_utxo, i.e. the
snapshot simultaneously says "unspent" and "spent") and dangling spent_by_txid on POSITIVE rows (RUNNERS §2.3 only
lets *negative* fixtures omit txs[] entries) are not checked by speclint.

For every such non-exempt row found by check_coherence_d27.py (out/coherence_d27.json), build a coherent
counterfactual and re-run the row:
  5d  add the missing back-link  outputs[v].spent_by_txid = <materialized spender>
  5c  (positive rows) drop the dangling spent_by_txid (spender not materialized)
RESULT: CONFIRMED if any row changes outcome (its pinned meaning depends on the incoherent spend graph),
        REFUTED otherwise (incoherence is verdict-neutral; coverage gap only).
"""
from __future__ import annotations

import copy
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _poc_common as pc  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PAT = re.compile(r"^cases\[(\d+)\]\.inputs\.(?:(steps|pre_restart_steps|post_restart_steps)\[(\d+)\]\.)?chain\.txs\.([0-9a-f]{64})\.outputs\.(\w+)$")


def chain_of(case: dict, sk: str | None, si: str | None) -> dict:
    return case["inputs"][sk][int(si)]["chain"] if sk else case["inputs"]["chain"]


def main() -> int:
    data = json.load(open(os.path.join(HERE, "out", "coherence_d27.json")))
    todo: dict[tuple, list] = {}
    for v in data["violations"]:
        if v["exempt"] or v["suite"] not in ("S1", "S2", "S3"):
            continue
        if (v["inv"], v["sub"].split("-")[0]) == ("INV5-rev", "5d") or (v["inv"] == "INV5-info" and v["sub"].startswith("5c") and v["pos"]):
            m = PAT.match(v["path"])
            if not m:
                continue
            todo.setdefault((v["suite"], int(m.group(1)) + 7), []).append((v["sub"][:2], m.group(2), m.group(3), m.group(4), m.group(5), v["detail"]))
    changed = []
    for (short, line), edits in sorted(todo.items()):
        case = pc.case_at(short, line)
        rc = case
        if rc.get("module") == "core" and "enabled_modules" not in rc["inputs"]:
            rc = {**rc, "inputs": {**rc["inputs"], "enabled_modules": ["core"]}}
        base = pc.run(rc)
        var = copy.deepcopy(rc)
        applied = []
        for kind, sk, si, a, vout, detail in edits:
            ch = chain_of(var, sk, si)
            out = ch["txs"][a]["outputs"][vout]
            if kind == "5d":
                spender = next(t for t, tx in ch["txs"].items() if isinstance(tx, dict) and any(
                    isinstance(i, dict) and i.get("prev_txid") == a and i.get("prev_vout") == int(vout) for i in tx.get("inputs") or []))
                out["spent_by_txid"] = spender
                applied.append(f"5d {a[:8]}:{vout}.spent_by_txid:={spender[:8]}")
            else:
                applied.append(f"5c drop {a[:8]}:{vout}.spent_by_txid={out.pop('spent_by_txid')[:8]}")
        alt = pc.run(var)
        flag = "CHANGED" if alt != base else "same"
        print(f"{short}:{line:<5d} {case['id'][:66]:66s} pinned={pc.expected(case)} base={base} counterfactual={alt} [{flag}]")
        print(f"{'':12s}{applied}")
        if alt != base:
            changed.append((short, line, case["id"]))
    print(f"\nrows examined: {len(todo)}; rows whose outcome changes under the coherent counterfactual: {len(changed)}")
    for c in changed:
        print("   ", c)
    print("RESULT: CONFIRMED" if changed else "RESULT: REFUTED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
