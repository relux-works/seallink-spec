#!/usr/bin/env python3
"""Re-run every PoC of the draft.24 cold pre-rc1 audit (session 7a6ae2d2) from the repo root.

Usage (repo root = a checkout of the tag under audit that contains this audit-artifacts/ directory):
    <venv-3.12 with tools/requirements-ci.txt>/bin/python -I audit-artifacts/draft24-cold-pre-rc1/run_all_pocs.py \
        [--scratch-worktree <detached worktree of the same tag>] [--only A,C,...] [--timeout 1800]

Each PoC prints a final `RESULT: CONFIRMED|NOT-CONFIRMED ...` line and exits 0 (confirmed), 1 (not confirmed) or 2 (error).
On draft.25, a NOT-CONFIRMED on a finding PoC means the finding is fixed (read the PoC before trusting either line:
some PoCs encode the draft.24 text or fixture shape and may need adapting).

The two lead PoCs that patch tools/seallink_verifier.py need a SCRATCH worktree (they restore the file afterwards,
but never point them at a checkout you care about). Slice R PoCs build their own scratch clones under $TMPDIR.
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
    "A": "A-security-rows-cleanroom",
    "W": "W-direct-suites-cleanroom",
    "D": "D-chainview-physics",
    "C": "C-logs-tea-handover",
    "E": "E-grants-journal-contracts",
    "F": "F-identity-origin-names",
    "G": "G-governance-docs",
    "H": "H-wire-crypto-auth",
    "R": "R-rc1-gate",
    "lead": "lead/peer",
}
NEEDS_WORKTREE = {"poc_d24_hardening_unpinned_by_vectors.py": ["1"], "poc_mode4_bindings_unpinned.py": []}  # patch 1 = D24-FIX-12 F-27 (P0/P2 are caught by vectors, by design of the finding)
SKIP = {"poc_common.py"}  # library module, not a PoC
EXTRA = {"E": ["prior_d23_E/poc_session_close_clock_unvectored.py"]}  # L-16 evidence


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scratch-worktree")
    ap.add_argument("--only")
    ap.add_argument("--timeout", type=int, default=1800)
    a = ap.parse_args()
    py = sys.executable
    sel = set(a.only.split(",")) if a.only else None
    jobs: list[tuple[str, list[str]]] = []
    for key, rel in SLICES.items():
        if sel and key not in sel:
            continue
        paths = sorted(glob.glob(os.path.join(WORK, rel, "poc_*.py"))) + [os.path.join(WORK, rel, x) for x in EXTRA.get(key, [])]
        for p in paths:
            if os.path.basename(p) in SKIP:
                continue
            jobs.append((f"{key}/{os.path.relpath(p, os.path.join(WORK, rel))}", [py, "-P", "-s", p]))
    if (not sel or "lead" in sel) and a.scratch_worktree:
        for name, extra in sorted(NEEDS_WORKTREE.items()):
            jobs.append((f"lead/{name} {' '.join(extra)}".rstrip(), [py, "-I", os.path.join(WORK, "lead", name), a.scratch_worktree, py, *extra]))
    out = []
    for label, cmd in jobs:
        t0 = time.time()
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=a.timeout)
            res = [l for l in (p.stdout + "\n" + p.stderr).splitlines() if l.startswith("RESULT")]
            line = f"{label:70s} exit={p.returncode} {time.time() - t0:6.0f}s :: {res[-1][:220] if res else '(no RESULT line)'}"
        except subprocess.TimeoutExpired:
            line = f"{label:70s} TIMEOUT after {a.timeout}s"
        print(line, flush=True)
        out.append(line)
    with open(os.path.join(HERE, "run_all_pocs.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
