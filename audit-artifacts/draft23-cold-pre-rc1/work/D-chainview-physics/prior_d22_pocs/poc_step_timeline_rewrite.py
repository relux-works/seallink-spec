#!/usr/bin/env python3
"""PoC D-07 (slice D, clean-room; re-check of draft.21 L-8 / D-5): consecutive ChainView snapshots of ONE stateful
step-array timeline still rewrite already-observed history (same block hash at different heights, txs moved between
heights at an unchanged tip, retroactive name updates, changed output scripts). Traces trace-01/03/04 are now clean.

Anchors: spec/SPEC-02-ledger-and-names.md:68 ("`blocks` maps `block_hash -> height` (1-to-1 unique active-chain heights
`<= tip_height`)", "`blocks[tx.block_hash] == tx.confirmed_height` on **every** confirmed transaction");
vectors/RUNNERS.md:179 (step-array runners: "each sub-step asserts its own (want_verdict, want_refusal)"; one verifier,
one journal); CHANGELOG.md:7 ("closing **100%** of all confirmed findings across all 6 independent draft.21 ... tracks").
Prints one RESULT line; exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
from __future__ import annotations

import contextlib
import io
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def main() -> int:
    import timeline_checker as tl
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        hard = tl.main()
    trace_hits = {k for k in hard if not k[0].startswith("security")}
    sec_hits = {k for k in hard if k[0].startswith("security")}
    n_tr = sum(1 for k in sec_hits for x in hard[k] if x[1] != "R6")
    print(f"step-array cases with hard rewrites: {len(sec_hits)} ({n_tr} transitions); trace timelines with rewrites: {len(trace_hits)}")
    for k in sorted(sec_hits)[:6]:
        print(f"  {k[1]} (case verdict {k[2]}, allow_malformed_chain={k[3]}): {hard[k][0][0]} {hard[k][0][1]} {hard[k][0][2]}")
    if sec_hits:
        print(f"RESULT: CONFIRMED {len(sec_hits)} unflagged step-array cases ({n_tr} transitions) rewrite observed history; traces clean={not trace_hits}")
        return 0
    print("RESULT: NOT-CONFIRMED no step-array history rewrites")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
