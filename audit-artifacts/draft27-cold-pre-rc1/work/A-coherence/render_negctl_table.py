#!/usr/bin/env python3
"""Render the negative-control table (out/negctl/*) as plain text for FINDINGS.txt."""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
D = os.path.join(HERE, "out", "negctl")
ORDER = ["B0", "C1", "C2", "C3", "C4", "C5", "C6", "E1", "E6", "E4b"]
EXPECT = {"B0": "pass", "C1": "fail (1)", "C2": "fail (1)+(2)", "C3": "fail (3)", "C4": "fail (4)", "C5": "fail (5)",
          "C6": "fail (6)", "E1": "gap probe", "E6": "gap probe", "E4b": "gap probe"}
PRETEST = {"B0": "-", "C1": "verdict changes", "C2": "verdict unchanged", "C3": "verdict unchanged", "C4": "verdict changes",
           "C5": "verdict unchanged", "C6": "verdict changes", "E1": "verdict unchanged", "E6": "verdict unchanged",
           "E4b": "verdict unchanged"}


def main() -> int:
    summ = open(os.path.join(D, "SUMMARY.txt"), encoding="utf-8").read()
    out = []
    for c in ORDER:
        m = re.search(rf"^=== {re.escape(c)} rc=(\d+) secs=(\d+) D27-FIX-01-lines=(\d+)", summ, re.M)
        if not m:
            out.append(f"{c:4s} NOT RUN")
            continue
        rc, secs, nd27 = m.groups()
        inj = open(os.path.join(D, f"{c}.inject.txt"), encoding="utf-8").read().strip().splitlines()[0]
        inj = inj.replace(f"APPLIED {c}: ", "")
        stat = open(os.path.join(D, f"{c}.diffstat.txt"), encoding="utf-8").read().strip().splitlines()
        stat = stat[-1].strip() if stat else "no diff"
        log = open(os.path.join(D, f"{c}.speclint.log"), encoding="utf-8").read().splitlines()
        errs = [ln for ln in log if ln.startswith("ERROR:")]
        d27 = [ln for ln in errs if "D27-FIX-01" in ln]
        other = [ln for ln in errs if "D27-FIX-01" not in ln]
        last = log[-1] if log else ""
        out.append(f"{c} [{EXPECT[c]}; pretest: {PRETEST[c]}] rc={rc} ({secs}s) -- {inj}")
        out.append(f"     diff: {stat}")
        for ln in d27:
            out.append(f"     {ln[:330]}")
        for ln in other[:2]:
            out.append(f"     (execution) {ln[:250]}")
        if len(other) > 2:
            out.append(f"     (+{len(other) - 2} more non-D27 error lines: NDJSON-row schema echo of the mismatch)")
        out.append(f"     => {last.strip()[:120]}")
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
