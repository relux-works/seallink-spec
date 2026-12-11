#!/usr/bin/env python3
"""PoC (slice A): pinned rows whose expected verdict silently depends on a cached log-head being ORPHANED
because its block_hash is absent from chain.blocks -- the exact carve-out of release invariant (6)
("... whenever lh.block_hash in chain.blocks").

For every security row carrying a cached log-head (journal.log_heads / initial_entries kind=log-head) whose
block_hash is NOT in the snapshot's blocks map, build a coherent counterfactual: re-point the cached head at the
active-chain confirmation of its own checkpoint_txid (or at the active block at its height; or, if the height is
not materialized at all, add blocks[bh] = confirmed_height).  Re-run the row through
build_security_suite.execute_security_case and compare with the pinned expectation.

RESULT: CONFIRMED if at least one row whose note/id does NOT describe a reorg/orphan/RBF scenario changes verdict
when its cached head is made non-orphaned (i.e. the row only passes through the orphaned-head path).
"""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _poc_common as pc  # noqa: E402

REORG_WORDS = re.compile(r"reorg|orphan|rbf|re-?confirm|re-?mine|winning-fork|winning fork", re.I)


def chains(inp: dict) -> list[dict]:
    out = []
    if isinstance(inp.get("chain"), dict):
        out.append(inp["chain"])
    for s in inp.get("steps") or []:
        if isinstance(s, dict) and isinstance(s.get("chain"), dict):
            out.append(s["chain"])
    return out


def heads(inp: dict) -> list[dict]:
    j = inp.get("journal") or {}
    out = [lh for lh in (j.get("log_heads") or {}).values() if isinstance(lh, dict)]
    for e in j.get("initial_entries") or []:
        if isinstance(e, dict) and e.get("kind") == "log-head" and isinstance(e.get("body"), dict):
            out.append(e["body"])
    return out


def make_coherent(case: dict) -> list[str]:
    """Mutate case in place; return list of edits applied."""
    edits = []
    inp = case["inputs"]
    chs = chains(inp)
    for lh in heads(inp):
        bh, h = lh.get("block_hash"), lh.get("confirmed_height")
        if not chs or not isinstance(bh, str):
            continue
        ch0 = chs[0]
        bl = ch0.get("blocks") or {}
        if bh in bl:
            continue
        tx = (ch0.get("txs") or {}).get(lh.get("checkpoint_txid"))
        if isinstance(tx, dict) and isinstance(tx.get("block_hash"), str) and tx.get("block_hash") in bl:
            lh["block_hash"], lh["confirmed_height"] = tx["block_hash"], tx["confirmed_height"]
            edits.append(f"lh->{(tx['confirmed_height'], tx['block_hash'][:8])} (checkpoint tx active confirmation)")
            continue
        at_h = [b for b, hh in bl.items() if hh == h]
        if at_h:
            lh["block_hash"] = at_h[0]
            edits.append(f"lh.block_hash->{at_h[0][:8]} (active block at h={h})")
            continue
        for c in chs:
            c.setdefault("blocks", {})[bh] = h
        edits.append(f"blocks[{bh[:8]}]={h} added (height not materialized)")
    return edits


def main() -> int:
    rows = []
    for short in ("S2", "S3"):
        doc = pc.load(short)
        for i, c in enumerate(doc["cases"]):
            inp = c.get("inputs") or {}
            hs = heads(inp)
            chs = chains(inp)
            if not hs or not chs:
                continue
            if not any(isinstance(lh.get("block_hash"), str) and lh["block_hash"] not in (chs[0].get("blocks") or {}) for lh in hs):
                continue
            rows.append((short, i + 7, c))
    confirmed = []
    print(f"{'row':10s} {'expected':34s} {'pinned-run':34s} {'coherent-head-run':48s} reorg-intent  id")
    for short, line, c in rows:
        exp = pc.expected(c)
        base = pc.run(c)
        v = pc.load(short)["cases"][line - 7]
        import copy
        var = copy.deepcopy(v)
        edits = make_coherent(var)
        alt = pc.run(var)
        intent = bool(REORG_WORDS.search(c["id"] + " " + c.get("note", "")))
        changed = alt != base
        print(f"{short}:{line:<6d} {str(exp):34s} {str(base):34s} {str(alt):48s} {str(intent):12s} {c['id']}")
        print(f"{'':10s} edits: {edits}")
        if changed and not intent:
            confirmed.append((short, line, c["id"], exp, alt))
    print()
    print(f"rows with orphaned cached heads: {len(rows)}; verdict changes when head made coherent: "
          f"{sum(1 for _ in confirmed)} without reorg/orphan/RBF intent in id/note")
    for r in confirmed:
        print("   ", r)
    print("RESULT: CONFIRMED" if confirmed else "RESULT: REFUTED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
