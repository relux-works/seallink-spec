#!/usr/bin/env python3
"""Re-run every PoC of the draft.25 cold pre-rc1 audit (lead session 1fd89b) in one pass.

Usage:
    <venv-3.12 with tools/requirements-ci.txt>/bin/python -I audit-artifacts/draft25-cold-pre-rc1/run_all_pocs.py \
        <clean detached checkout of v1.0.0-draft.25> [--only P1,P2,...] [--skip-long] [--timeout 2400]

Each PoC receives the checkout as argv[1], prints a final `RESULT: CONFIRMED|NOT-CONFIRMED ...` line and exits
0 (confirmed), 1 (not confirmed) or 2 (error). Finding PoCs are expected to CONFIRM on draft.25; the few
"verified clean" PoCs listed in EXPECT_NOT_CONFIRMED are expected to print NOT-CONFIRMED (that is the clean result).
`poc_render_codespans_d25.py` (G) needs network (GitHub /markdown + seallink.org) and is excluded here; run it
separately as documented in work/G-governance-docs/FINDINGS.md §6.

PoCs never modify the checkout (they patch copies or memory); R-slice PoCs build scratch clones under $TMPDIR.
Writes run_all_pocs.log next to this file.
"""
from __future__ import annotations

import argparse
import glob
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(HERE, "work")
SLICES = {
    "P1": "P1-disputed-wire-auth",
    "P2": "P2-disputed-grants-sessions",
    "X1": "X1-logs-names-spv",
    "X2": "X2-grants-auth-origin",
    "D": "D-chainview-physics",
    "G": "G-governance-docs",
    "R": "R-rc1-gate",
}
SKIP = {"poc_render_codespans_d25.py"}  # network; see docstring
LONG = {"poc_d25_fixes_unpinned_by_vectors.py", "poc_d25_fixes_unpinned.py", "poc_old_deploy_site_origin_main_shadow.py",
        "poc_log_seal_freeze_dropped_real16k.py", "poc_r85_branch_pinning.py"}
# PoCs whose clean (expected) draft.25 outcome is NOT-CONFIRMED: they re-test a closed draft.24 issue or a golden.
EXPECT_NOT_CONFIRMED = {"poc_fork1_shadow_epoch_d25.py", "poc_goldens41_d25.py", "poc_d25_b08_full_revert.py"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("checkout")
    ap.add_argument("--only")
    ap.add_argument("--skip-long", action="store_true")
    ap.add_argument("--timeout", type=int, default=2400)
    a = ap.parse_args()
    py = sys.executable
    sel = set(a.only.split(",")) if a.only else None
    lines: list[str] = []
    tally = {"as-expected": 0, "UNEXPECTED": 0}
    for key, rel in SLICES.items():
        if sel and key not in sel:
            continue
        for p in sorted(glob.glob(os.path.join(WORK, rel, "poc_*.py"))):
            b = os.path.basename(p)
            if b in SKIP or (a.skip_long and b in LONG):
                continue
            t0 = time.time()
            try:
                r = subprocess.run([py, "-P", "-s", "-B", p, a.checkout], capture_output=True, text=True,
                                   timeout=a.timeout, cwd=os.path.dirname(p))
                res = [l for l in (r.stdout + "\n" + r.stderr).splitlines() if l.startswith("RESULT")]
                last = res[-1] if res else "(no RESULT line)"
                want = "NOT-CONFIRMED" if b in EXPECT_NOT_CONFIRMED else "CONFIRMED"
                ok = last.startswith(f"RESULT: {want}") and (r.returncode == (1 if want == "NOT-CONFIRMED" else 0))
                tag = "as-expected" if ok else "UNEXPECTED"
                line = f"{tag:11s} {key}/{b:52s} exit={r.returncode} {time.time() - t0:6.0f}s :: {last[:230]}"
            except subprocess.TimeoutExpired:
                tag = "UNEXPECTED"
                line = f"{tag:11s} {key}/{b:52s} TIMEOUT after {a.timeout}s"
            tally[tag] += 1
            print(line, flush=True)
            lines.append(line)
    summary = f"TOTAL: {sum(tally.values())} PoCs, as-expected={tally['as-expected']}, UNEXPECTED={tally['UNEXPECTED']}"
    print(summary)
    with open(os.path.join(HERE, "run_all_pocs.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines + [summary]) + "\n")
    return 0 if tally["UNEXPECTED"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
