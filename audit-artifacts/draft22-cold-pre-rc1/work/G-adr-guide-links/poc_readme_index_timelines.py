#!/usr/bin/env python3
"""Slice G PoC: decisions/README.md index "Timeline" column vs each ADR's own `- **History:**` line (draft.22).

D22-FIX-12 appended a `-> draft.22 (D22-FIX-..)` History entry to 23 ADRs but the README index rows still end at the
older draft (draft.21 audit: 38/38 rows matched). Also re-checks the rest of the index: 38 rows, ADR-001..038 in
order, link targets exist and match the row ID, first status badge appears in the ADR Status line.
Run from repo root: <venv-python> audit-artifacts/draft22-cold-pre-rc1/work/G-adr-guide-links/poc_readme_index_timelines.py
Ends with one RESULT line. Exit 0 if at least one stale timeline row is confirmed, 1 if none, 2 on error.
"""
import glob
import os
import re
import sys


def main():
    with open("decisions/README.md", encoding="utf-8") as f:
        rl = f.read().split("\n")
    rows = [(i, l) for i, l in enumerate(rl, 1) if re.match(r"\| \*\*\[ADR-\d{3}\]", l)]
    ids, stale, other = [], [], []
    for i, l in rows:
        cells = [c.strip() for c in l.strip().strip("|").split("|")]
        m = re.match(r"\*\*\[ADR-(\d{3})\]\(([^)]+)\)\*\*", cells[0])
        num, target = m.group(1), m.group(2)
        ids.append(int(num))
        p = os.path.join("decisions", target)
        if not os.path.isfile(p) or not os.path.basename(p).startswith(f"ADR-{num}-"):
            other.append(f"README:{i} ADR-{num} link `{target}` missing or mismatched")
            continue
        with open(p, encoding="utf-8") as f:
            al = f.read().split("\n")
        status = next((x for x in al if x.startswith("- **Status:**")), "")
        hist = next((x for x in al if x.startswith("- **History:**")), "")
        badges = re.findall(r"`([^`]+)`", cells[2])
        if badges and badges[0] not in status:
            other.append(f"README:{i} ADR-{num} badge `{badges[0]}` not in Status line")
        tl = [int(x) for x in re.findall(r"draft\.(\d+)", cells[3])]
        hd = [int(x) for x in re.findall(r"draft\.(\d+)", hist)]
        if tl and hd and tl[-1] != max(hd):
            hn = next(j for j, x in enumerate(al, 1) if x.startswith("- **History:**"))
            stale.append((i, num, tl[-1], max(hd), p, hn))
    adr_files = sorted(glob.glob("decisions/ADR-0*.md"))
    print(f"README rows: {len(rows)}; ADR files: {len(adr_files)}; rows in order 001..038: {ids == list(range(1, 39))}")
    for o in other:
        print("  OTHER", o)
    for i, num, t, h, p, hn in stale:
        print(f"  STALE decisions/README.md:{i} ADR-{num} timeline ends draft.{t}; {p}:{hn} History ends draft.{h}")
    if stale:
        print(f"RESULT: CONFIRMED {len(stale)}/38 README index Timeline cells end before the ADR's own History "
              f"(all at draft.22 after D22-FIX-12); other index checks: {len(other)} issue(s)")
        return 0
    print(f"RESULT: NOT-CONFIRMED all 38 README timelines match ADR History; other index issues: {len(other)}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
