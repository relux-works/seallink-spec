#!/usr/bin/env python3
"""Run every slice-A script sequentially (one Python process at a time) from the repo root, write <script>.log for each,
and summarise exit codes and RESULT lines into run_all.log.  Usage: PY run_all.py"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
SCRIPTS = [
    ("derive_ndjson.py", 0), ("diff_vs_reference.py", 0), ("check_row_schema.py", 0), ("check_jcs_samples.py", 0),
    ("check_rfc9162_d23fix08.py", 1), ("derive_wire_goldens.py", 0), ("derive_ledger_goldens.py", 0),
    ("derive_constraints_goldens.py", 0), ("check_sshsig_ssh_keygen.py", 0), ("check_crypto_selftest.py", 0), ("alt_readings.py", 0), ("check_prior_regressions.py", 0),
    ("poc_namecoin_prefix_parse_mode.py", 0), ("poc_either_of_2_rule_not_isolated.py", 0),
    ("poc_runners_section_vocab_drift.py", 0), ("poc_step11c_citation.py", 0),
]


def main():
    summary = []
    for name, want in SCRIPTS:
        t0 = time.time()
        p = subprocess.run([PY, "-P", "-s", os.path.join(HERE, name)], capture_output=True, text=True)
        log = os.path.join(HERE, name.replace(".py", ".log"))
        with open(log, "w", encoding="utf-8") as f:
            f.write(p.stdout + p.stderr)
        res = [l for l in p.stdout.splitlines() if l.startswith("RESULT:")]
        last = res[-1] if res else (p.stdout.strip().splitlines() or [""])[-1]
        summary.append("%-40s exit=%d (expected %d) %5.1fs  %s" % (name, p.returncode, want, time.time() - t0, last[:220]))
        print(summary[-1], flush=True)
    ok = all(("exit=%d (expected %d)" % (w, w)) in s for s, (_, w) in zip(summary, SCRIPTS))
    summary.append("ALL AS EXPECTED: %s" % ok)
    print(summary[-1])
    open(os.path.join(HERE, "run_all.log"), "w", encoding="utf-8").write("\n".join(summary) + "\n")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
