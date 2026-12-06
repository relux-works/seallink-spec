#!/usr/bin/env python3
"""Slice T: re-run every clean-room check and PoC sequentially (1 process at a time) from the repo root and
collect the RESULT line + exit code of each into run_all.log.  Usage (repo root):
  /tmp/claude-1001/s/276296953222/scratchpad/venv312/bin/python -P -s audit-artifacts/draft23-cold-pre-rc1/work/T-names-tier2-artifact/run_all.py"""
import os, sys, subprocess, time
W = os.path.dirname(os.path.abspath(__file__)); PY = sys.executable
order = ["extract_cases.py", "extract_cases2.py", "extract_cases3.py", "scan_custody.py", "scan_name_scripts.py", "run_t2.py",
         "check_blk3_regression.py", "check_cursor_custody_multipage.py", "check_prefix_vectors.py",
         "poc_b1_postbreak_hc_below_reg.py", "poc_hseg_multibreak_ambiguity.py", "poc_legacy_proof_witness_strip_downgrade.py",
         "poc_release_issuer_duplicate_pin.py", "poc_gatekeeper_custody_unvectored.py", "poc_cnamescript_nc28_differential.py",
         "poc_prefix_scripts_parse_mode.py", "poc_final_owner_policy_isolation.py", "poc_low_doc_drift.py",
         "poc_hseg_logseal_root_rule_unisolated.py"]
out = []
for f in order:
    t = time.time()
    p = subprocess.run([PY, "-P", "-s", os.path.join(W, f)], capture_output=True, text=True)
    lines = (p.stdout + p.stderr).strip().splitlines()
    res = [l for l in lines if l.startswith("RESULT:") or "rows:" in l or "text-derived matches" in l]
    tail = res[-1] if res else (lines[-1] if lines else "")
    log = os.path.join(W, f.replace(".py", ".log"))
    open(log, "w").write(p.stdout + p.stderr)
    out.append("%-48s exit=%d %5.1fs  %s" % (f, p.returncode, time.time() - t, tail[:220]))
    print(out[-1], flush=True)
open(os.path.join(W, "run_all.log"), "w").write("\n".join(out) + "\n")
