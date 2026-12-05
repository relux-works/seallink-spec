#!/usr/bin/env python3
"""Run every poc_*.py of slice A from the repo root and summarise the RESULT lines.
Usage (repo root): <venv-python> audit-artifacts/draft21-cold-pre-rc1/work/A-runners-ndjson/run_all_pocs.py
"""
import glob
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
rows = []
for p in sorted(glob.glob(os.path.join(HERE, "poc_*.py"))):
    r = subprocess.run([sys.executable, "-B", p], capture_output=True, text=True)
    last = [l for l in r.stdout.splitlines() if l.startswith("RESULT:")]
    rows.append((os.path.basename(p), r.returncode, last[-1] if last else "NO RESULT LINE"))
for name, rc, res in rows:
    print("%-40s exit=%d  %s" % (name, rc, res[:160]))
print("confirmed: %d/%d" % (sum(1 for _, rc, _ in rows if rc == 0), len(rows)))
