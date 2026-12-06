#!/usr/bin/env python3
"""Run every slice-B PoC sequentially (one heavy process at a time) from the repo root and summarise RESULT lines.
Usage (repo root): <venv python> audit-artifacts/draft22-cold-pre-rc1/work/B-runner-contract/run_all_pocs.py
"""
import glob
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    pocs = sorted(glob.glob(os.path.join(HERE, "poc_*.py")))
    summary = []
    for p in pocs:
        t0 = time.time()
        r = subprocess.run([sys.executable, p], capture_output=True, text=True)
        out = r.stdout.strip().splitlines()
        res = [ln for ln in out if ln.startswith("RESULT:")]
        log = os.path.splitext(p)[0] + ".log"
        with open(log, "w", encoding="utf-8") as f:
            f.write(r.stdout + (("\n[stderr]\n" + r.stderr) if r.stderr else ""))
        summary.append((os.path.basename(p), r.returncode, round(time.time() - t0, 1), res[-1] if res else "<no RESULT line>"))
    ok = True
    for name, rc, dt, res in summary:
        print("%-46s exit=%d %5.1fs  %s" % (name, rc, dt, res[:220]))
        ok &= rc == 0
    print("ALL CONFIRMED" if ok else "SOME NOT CONFIRMED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
