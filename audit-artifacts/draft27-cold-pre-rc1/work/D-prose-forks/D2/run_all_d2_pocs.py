"""Run every D2 PoC sequentially (one process at a time) and print its RESULT line.

Usage: /home/agent/seallink-spec-d27-cold-ced2a8-env/v312/bin/python -I run_all_d2_pocs.py
Expected (v1.0.0-draft.27 @ bff3788): CONFIRMED for the 12 findings' PoCs, REFUTED for the verified-clean PoCs.
"""
import glob
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
EXPECT = {
    # findings
    "poc_s6_sbug027_uncertain_settlement.py": "CONFIRMED",       # D2-01
    "poc_s6_fix08_gatekeeper_order.py": "CONFIRMED",             # D2-02
    "poc_sbug016_aggregate_assent_chain_binding.py": "CONFIRMED",  # D2-03
    "poc_cov_fork3_sbug016_undiscriminated.py": "CONFIRMED",     # D2-04
    "poc_cov_sbug034_fix08_undiscriminated.py": "CONFIRMED",     # D2-04
    "poc_s6_sbug030_append_order.py": "CONFIRMED",               # D2-05
    "poc_spec05_43_half_anchor_with_0x07.py": "CONFIRMED",       # D2-06
    "poc_log_sbug032.py": "CONFIRMED",                           # D2-07
    "poc_log_sbug019_exactdef.py": "CONFIRMED",                  # D2-08, D2-09
    "poc_s6_runners269_hidden_takeover.py": "CONFIRMED",         # D2-10
    "poc_s6_sbug033_close_exemptions.py": "CONFIRMED",           # D2-11
    "poc_s6_sbug025_editorial.py": "CONFIRMED",                  # D2-12
    # verified clean (hypothesis 'divergence' refuted)
    "poc_fork3_revocable_cutoff.py": "REFUTED",
    "poc_log_sbug018.py": "REFUTED",
    "poc_log_sbug019.py": "REFUTED",
    "poc_log_sbug020.py": "REFUTED",
    "poc_log_sbug022.py": "REFUTED",
    "poc_log_sbug023.py": "REFUTED",
    "poc_log_sbug032_scans.py": "REFUTED",
    "poc_s6_sbug025_executor_order.py": "REFUTED",
    "poc_s6_sbug034_cutoff_order.py": "REFUTED",
    "poc_s6_fix08_device_proof_fido2.py": "REFUTED",
}
bad = 0
for name in sorted(glob.glob(os.path.join(HERE, "poc_*.py"))):
    base = os.path.basename(name)
    t0 = time.time()
    out = subprocess.run([PY, "-I", name], capture_output=True, text=True, cwd=HERE, timeout=3600)
    lines = [ln for ln in out.stdout.splitlines() if ln.startswith("RESULT:")]
    res = lines[-1] if lines else f"NO RESULT (exit {out.returncode}): {out.stderr.strip().splitlines()[-1:] }"
    want = EXPECT.get(base)
    ok = want is not None and res.startswith(f"RESULT: {want}")
    bad += not ok
    print(f"[{'ok' if ok else 'XX'}] {base} ({time.time() - t0:.0f}s): {res[:220]}")
print(f"{len(glob.glob(os.path.join(HERE, 'poc_*.py')))} PoCs, {bad} unexpected")
sys.exit(1 if bad else 0)
