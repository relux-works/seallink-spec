"""Re-run every X2 PoC sequentially (one Python process at a time) and save poc_<name>.log next to each script.
Usage: <venv-python> -P -s run_all_x2.py [checkout]   (default checkout: x2lib.DEFAULT_CK)"""
import os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
CK = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-x2"
POCS = sorted(f for f in os.listdir(HERE) if f.startswith("poc_") and f.endswith(".py"))
only = set(sys.argv[2:])
for p in POCS:
    if only and p[:-3] not in only:
        continue
    t0 = time.time()
    r = subprocess.run([sys.executable, "-P", "-s", os.path.join(HERE, p), CK], capture_output=True, text=True, timeout=7200)
    log = os.path.join(HERE, p[:-3] + ".log")
    with open(log, "w") as fh:
        fh.write(r.stdout + (("\n[stderr]\n" + r.stderr) if r.stderr.strip() else ""))
    last = (r.stdout.strip().splitlines() or ["<no output>"])[-1]
    print(f"{p:50s} exit={r.returncode} {time.time()-t0:5.0f}s  {last[:200]}", flush=True)
