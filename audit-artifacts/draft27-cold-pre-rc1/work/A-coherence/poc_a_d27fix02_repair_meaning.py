#!/usr/bin/env python3
"""PoC (slice A): did the D27-FIX-02 log-head "repairs" of S2:1238 and S2:1415 (checkpoint tx no longer materialized)
change what those rows test?

For each row, take the checkpoint tx the cached head points at from the draft.26 version of the same case
(git show v1.0.0-draft.26:vectors/...), move it into the head's own block (lh.block_hash / lh.confirmed_height, which
the draft.27 chain maps consistently), add it to the draft.27 chain, and re-run.  If the pinned code is reproduced the
repair is meaning-preserving (the refusal is not just "tx missing").
RESULT: CONFIRMED if any repaired row changes outcome once its checkpoint tx is restored coherently; REFUTED otherwise.
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _poc_common as pc  # noqa: E402

ROWS = ["d26m-s4-pretea-jh-h-gt-tea-refuse", "d26m-s12g-sri-pretea-eq-seq-wrong-txid-refuse"]


def d26_cases() -> dict:
    raw = subprocess.run(["git", "-C", pc.WT, "show", "v1.0.0-draft.26:vectors/" + pc.SHARDS["S2"]], capture_output=True, check=True).stdout
    return {c["id"]: c for c in json.loads(raw)["cases"]}


def heads(c: dict) -> list[dict]:
    j = c["inputs"].get("journal") or {}
    out = [e["body"] for e in j.get("initial_entries") or [] if isinstance(e, dict) and e.get("kind") == "log-head"]
    out += [v for v in (j.get("log_heads") or {}).values() if isinstance(v, dict)]
    return out


def main() -> int:
    old = d26_cases()
    changed = []
    for cid in ROWS:
        line, case = pc.case_by_id("S2", cid)
        base = pc.run(case)
        var = copy.deepcopy(case)
        ch = var["inputs"]["chain"]
        notes = []
        for lh in heads(var):
            cp = lh.get("checkpoint_txid")
            if cp in ch["txs"]:
                continue
            otx = (old[cid]["inputs"]["chain"]["txs"] or {}).get(cp)
            if otx is None:
                notes.append(f"{cp[:8]} absent in draft.26 too")
                continue
            t = copy.deepcopy(otx)
            assert ch["blocks"].get(lh["block_hash"]) == lh["confirmed_height"]
            t["confirmed_height"], t["block_hash"] = lh["confirmed_height"], lh["block_hash"]
            bt = ch.get("block_times", {}).get(str(lh["confirmed_height"]))
            if bt is not None:
                t["block_time"] = bt
            if "opreturn_hex" in t and isinstance(t.get("outputs"), dict) and "0" in t["outputs"]:
                t.pop("opreturn_hex")
            ch["txs"][cp] = t
            notes.append(f"restored {cp[:8]} at ({lh['confirmed_height']},{lh['block_hash'][:8]}) (draft.26 had it at ({otx.get('confirmed_height')},{str(otx.get('block_hash'))[:8]}))")
        alt = pc.run(var)
        flag = "CHANGED" if alt != base else "same"
        print(f"S2:{line} {cid} pinned={pc.expected(case)} d27-run={base} checkpoint-restored={alt} [{flag}]")
        for n in notes:
            print("    ", n)
        if alt != base:
            changed.append((line, cid, alt))
    print("RESULT: CONFIRMED" if changed else "RESULT: REFUTED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
