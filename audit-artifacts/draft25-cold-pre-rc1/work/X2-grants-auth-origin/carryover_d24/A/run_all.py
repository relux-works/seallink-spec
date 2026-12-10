#!/usr/bin/env python3
"""Run every slice-A PoC and verified-clean check sequentially (repo root, venv python -P -s); record exit code and final line."""
import subprocess, sys, os, glob, time
W = os.path.dirname(os.path.abspath(__file__))
py = sys.executable
scripts = sorted(glob.glob(os.path.join(W, 'poc_*.py'))) + [os.path.join(W, s) for s in ('check_row_order.py', 'check_host_payload_zero_default.py', 'check_changed_and_gone_rows.py', 'scan_mail_read_folder.py')]
out = []
for s in scripts:
    t = time.time()
    p = subprocess.run([py, '-P', '-s', s], capture_output=True, text=True, timeout=1800)
    last = [l for l in p.stdout.strip().splitlines() if l.startswith('RESULT:')]
    line = f'{os.path.basename(s)} exit={p.returncode} {time.time()-t:.0f}s :: {last[-1] if last else "(no RESULT line)"}'
    print(line, flush=True); out.append(line)
open(os.path.join(W, 'run_all.log'), 'w').write('\n'.join(out) + '\n')
