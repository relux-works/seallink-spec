#!/usr/bin/env python3
"""Run every slice-A script sequentially (one process at a time) from the repo root and write run_all.log.
Usage (repo root): PY run_all.py
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ORDER = [
    ("derive_ndjson.py", None), ("diff_vs_reference.py", 0), ("check_row_schema.py", None), ("check_jcs_samples.py", None),
    ("check_specific.py", None), ("spot_check_goldens.py", None), ("check_constraints_schema_fixtures.py", None),
    ("check_predicates.py", None), ("alt_readings.py", None),
    ("poc_rfc9162_spec05_paraphrase.py", 0), ("poc_ed25519_identity_pk_code.py", 0), ("poc_row_schema_allow_malformed_chain.py", 0),
    ("poc_alp_section_drift.py", 0), ("poc_merkle_batch_row_order.py", 0), ("poc_decoded_vocab_undefined.py", 0),
    ("poc_guardian_fixture_scope.py", 0),
]


def main():
    lines = []
    for name, want in ORDER:
        t = time.time()
        p = subprocess.run([sys.executable, "-I", os.path.join(HERE, name)], capture_output=True, text=True)
        out = (p.stdout + p.stderr).strip().splitlines()
        res = next((l for l in reversed(out) if l.startswith("RESULT:")), out[-1] if out else "")
        tag = "OK " if (want is None or p.returncode == want) else "BAD"
        lines.append("[%s] %-42s exit=%d %5.1fs :: %s" % (tag, name, p.returncode, time.time() - t, res[:220]))
        print(lines[-1], flush=True)
    open(os.path.join(HERE, "run_all.log"), "w", encoding="utf-8").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
