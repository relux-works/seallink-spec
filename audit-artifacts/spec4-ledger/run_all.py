#!/usr/bin/env python3
"""Run every spec4-ledger PoC and the consensus-parity harness; print one row per script.

usage: python -B audit-artifacts/spec4-ledger/run_all.py [--write-outputs]

Exit code 0 iff every script exits 0 (PoC: the issue reproduced; parity harness: no divergence).
`--write-outputs` refreshes the `*.out.txt` files next to the scripts, with the absolute checkout path replaced by
`<repo>` so recorded outputs are machine-independent. The interpreter must have `jsonschema>=4.23` installed.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
write = "--write-outputs" in sys.argv[1:]
scripts = sorted(HERE.glob("poc_*.py")) + [HERE / "verify_consensus_parity.py"]
env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
bad = 0
print(f"{'script':58s} {'exit':>4s}  last line")
for s in scripts:
    p = subprocess.run([sys.executable, "-B", str(s)], capture_output=True, text=True, env=env, cwd=str(ROOT), timeout=1800)
    out = (p.stdout + (("\n[stderr]\n" + p.stderr) if p.stderr.strip() else ""))
    for needle in (str(ROOT), str(Path(sys.executable).parent), str(Path(sys.executable).resolve().parent)):
        out = out.replace(needle, "<repo>" if needle == str(ROOT) else "<python-bin>")
    last = next((ln for ln in reversed(out.splitlines()) if ln.strip()), "")
    print(f"{s.name:58s} {p.returncode:4d}  {last[:150]}")
    bad += p.returncode != 0
    if write:
        s.with_suffix(".out.txt").write_text(out)
print()
print(f"{len(scripts) - bad}/{len(scripts)} scripts exited 0")
sys.exit(1 if bad else 0)
