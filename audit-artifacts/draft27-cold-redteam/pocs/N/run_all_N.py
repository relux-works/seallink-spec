#!/usr/bin/env python3
"""Run every surface-N PoC / check in this directory and print their RESULT lines (exit 0 iff all reproduce)."""
from __future__ import annotations

import glob
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
fails = 0
for path in sorted(glob.glob(os.path.join(HERE, "poc_*.py")) + glob.glob(os.path.join(HERE, "check_*.py"))):
    p = subprocess.run([sys.executable, path], capture_output=True, text=True, cwd=HERE)
    res = [ln for ln in p.stdout.splitlines() if ln.startswith("RESULT ")]
    status = "ok " if p.returncode == 0 else "FAIL"
    fails += p.returncode != 0
    print(f"[{status}] {os.path.basename(path):55s} {res[-1] if res else (p.stderr.strip().splitlines() or ['<no output>'])[-1]}")
sys.exit(1 if fails else 0)
