#!/usr/bin/env python3
"""Run every slice-B PoC sequentially (one heavy process at a time) and print one RESULT line per PoC.
Run from repo root with the venv python (-P -s). Exit 0 iff every PoC exits 0 (CONFIRMED)."""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
POCS = ["poc_cas_null_chain_scope", "poc_trace02_majority_path", "poc_s5_expectation_fields",
        "poc_omission_defaults_inventory", "poc_h10_residual", "poc_default_journal_ids", "poc_type_drift",
        "poc_runners_text_drift", "poc_coverage_residuals", "poc_traceability_ids"]


def main():
    rc = 0
    for p in POCS:
        r = subprocess.run([sys.executable, "-P", "-s", os.path.join(HERE, p + ".py")], capture_output=True, text=True)
        last = [ln for ln in r.stdout.splitlines() if ln.startswith("RESULT:")]
        print("%-36s exit=%d %s" % (p, r.returncode, (last[-1] if last else r.stderr.strip()[-200:])[:260]))
        rc |= (r.returncode != 0)
    return rc


if __name__ == "__main__":
    sys.exit(main())
