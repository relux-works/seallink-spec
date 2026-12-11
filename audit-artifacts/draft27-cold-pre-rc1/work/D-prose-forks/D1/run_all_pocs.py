"""Run every D1 PoC sequentially (one process at a time) and summarise RESULT lines.

Usage: /home/agent/seallink-spec-d27-cold-ced2a8-env/v312/bin/python -I run_all_pocs.py
"""
import glob
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
pocs = sorted(glob.glob(os.path.join(here, "poc_*.py")))
pocs = [p for p in pocs if os.path.basename(p) != "poc_common.py"]
summary = []
for p in pocs:
    out = subprocess.run([sys.executable, "-I", p], capture_output=True, text=True, timeout=1800)
    res = [ln for ln in out.stdout.splitlines() if ln.startswith("RESULT:")]
    line = res[-1] if res else f"NO RESULT (rc={out.returncode}) {out.stderr.strip()[-300:]}"
    summary.append((os.path.basename(p), line))
    print(f"{os.path.basename(p)}: {line}", flush=True)
