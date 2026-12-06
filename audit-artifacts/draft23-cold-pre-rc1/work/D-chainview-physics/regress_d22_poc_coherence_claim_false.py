#!/usr/bin/env python3
# draft.23 regression re-run of the draft.22 slice-D PoC (copied unchanged except this line; imports this directory's draft.23 cvload/pc_prims/physical_checker).
"""PoC D-01 (slice D, clean-room): the draft.22 "global ChainView Physical-Coherence Gate" claim is false.

Claim anchors:
  vectors/RUNNERS.md:122  "Every positive, `UNCERTAIN`, and non-exempt (`allow_malformed_chain != true`) negative fixture
                           obeys global `ChainView` physical-coherence invariants (`D22-FIX-18`: zero competing confirmed
                           spends, valid `spent_by_txid`, zero `vout` name+`OP_RETURN` collisions, parent
                           `confirmed_height <= spender`, exact `NAME_NEW == FIRSTUPDATE` trailing SPK on
                           `firstupdate_self_funded == true`, zero bare `opreturn_hex` on positive snapshots,
                           contract/framework seal MTP `<=` assent `issued_at`, active `blocks[bh] <= tip_height`, and
                           tip-matched `observation_bracket`)."
  CHANGELOG.md:33         D22-FIX-18 "... across ALL positive and non-malformed-chain negative fixtures (zero competing
                           confirmed spends, ... contract-seal MTP `<= issued_at`, and bracket-tip equality incl. UNCERTAIN)"
Method: independent checker (physical_checker.py, built from chainview.schema.json, SPEC-02 §2.2/§3.2-3.3/§4/§5.2,
SPEC-05 §2.3(1), RUNNERS.md §2.3/§6; no tools/ code) over every ChainView snapshot of the 9 suites.
Prints exactly one RESULT line; exit 0 CONFIRMED, 1 NOT-CONFIRMED, 2 error."""
from __future__ import annotations

import collections
import contextlib
import io
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def main() -> int:
    runners = pathlib.Path("vectors/RUNNERS.md").read_text(encoding="utf-8").splitlines()
    chlog = pathlib.Path("CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    a1 = "obeys global `ChainView` physical-coherence invariants" in runners[121] and "allow_malformed_chain != true" in runners[121]
    a2 = "across ALL positive and non-malformed-chain negative fixtures" in chlog[32]
    print(f"anchor RUNNERS.md:122 present={a1}; CHANGELOG.md:33 present={a2}")
    import physical_checker as pc
    with contextlib.redirect_stdout(io.StringIO()):
        rows = pc.main(["x"])
    claimed = {
        "a competing confirmed spends": lambda r: r["cat"] == "a",
        "b spent_by_txid contradictions": lambda r: r["cat"] == "b",
        "c vout collisions": lambda r: r["cat"] == "c",
        "d parent height > spender height": lambda r: r["cat"] == "d",
        "e blocks/tx/name height > tip": lambda r: r["sub"] in ("blocks_height_gt_tip", "tx_confirmed_height_gt_tip", "name_update_height_gt_tip"),
        "f self_funded without matching NAME_NEW": lambda r: r["cat"] == "f",
        "g bare opreturn_hex (no outputs['0'])": lambda r: r["sub"] == "bare_opreturn_hex_without_outputs0",
        "h contract seal MTP > assent issued_at": lambda r: r["cat"] == "h",
        "i bracket tip != view tip": lambda r: r["cat"] == "i",
    }
    in_scope = lambda r: r["scope"] in ("positive", "uncertain", "negative")  # i.e. NOT allow_malformed_chain, NOT schema fixtures
    bad = 0
    union = set()
    for name, pred in claimed.items():
        ids = collections.defaultdict(set)
        for r in rows:
            if in_scope(r) and pred(r):
                ids[r["scope"]].add(r["id"])
        n = sum(len(v) for v in ids.values())
        bad += n
        for v in ids.values():
            union |= v
        ex = sorted(set().union(*ids.values()))[:3] if ids else []
        print(f"  {name:42s} " + ", ".join(f"{s}={len(v)}" for s, v in sorted(ids.items())) + (f"  e.g. {ex}" if ex else "  0"))
    print(f"distinct non-exempt fixtures violating >=1 claimed invariant: {len(union)}")
    if a1 and a2 and bad > 0:
        print(f"RESULT: CONFIRMED {len(union)} non-exempt fixtures (incl. 1 positive) violate invariants RUNNERS.md:122 / D22-FIX-18 claim they all obey")
        return 0
    print("RESULT: NOT-CONFIRMED no in-scope violation found (or claim anchors absent)")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
