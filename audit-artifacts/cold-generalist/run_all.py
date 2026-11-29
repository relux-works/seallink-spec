#!/usr/bin/env python3
"""Run every `poc_*.py` in this directory, refresh its `<name>.out.txt`, and print a one-line verdict each.

Usage (from the repository root, Python >= 3.11 with `jsonschema>=4.23` installed):

    PYTHONDONTWRITEBYTECODE=1 python3 audit-artifacts/cold-generalist/run_all.py

Each PoC is self-contained, offline, read-only with respect to the repository (anything it mutates lives in
a temporary directory), prints `RESULT: CONFIRMED` and exits 0 when the flaw reproduces.
Exit status of this runner: 0 iff every PoC printed `RESULT: CONFIRMED`.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def main() -> int:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    only = set(sys.argv[1:])
    pocs = sorted(p for p in HERE.glob("poc_*.py") if not only or p.name in only or p.stem in only)
    bad = 0
    for poc in pocs:
        t0 = time.time()
        proc = subprocess.run([sys.executable, str(poc)], cwd=str(ROOT), env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (HERE / f"{poc.stem}.out.txt").write_text(proc.stdout, encoding="utf-8")
        confirmed = proc.returncode == 0 and "RESULT: CONFIRMED" in proc.stdout
        bad += 0 if confirmed else 1
        print(f"{'CONFIRMED' if confirmed else 'FAILED   '}  exit={proc.returncode}  {time.time() - t0:6.1f}s  {poc.name}")
    print(f"\n{len(pocs) - bad}/{len(pocs)} PoCs confirmed")
    return 0 if bad == 0 and pocs else 1


if __name__ == "__main__":
    raise SystemExit(main())
