#!/usr/bin/env python3
"""Run tools/mutation_audit.py unchanged, except that the UNMUTATED baseline subprocess timeout goes from a hard-coded
300 s to SEALLINK_BASELINE_TIMEOUT (default 1800 s).

Why: on an oversubscribed shared audit host (load ~25-30 on 12 cores) the vectors-only speclint baseline can exceed
300 s, and `_run_baseline` then dies with an uncaught `subprocess.TimeoutExpired` before any mutant is evaluated.
Every other code path, every operator and every kill criterion is untouched. The per-mutant timeout
`max(300, 6 * baseline_s)` still derives from the measured baseline, as in the tool itself.

Usage: mutation_audit_patient.py <repo_root> <mutation_audit.py args...>
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
sys.argv = [str(ROOT / "tools" / "mutation_audit.py")] + sys.argv[2:]
sys.path.insert(0, str(ROOT / "tools"))
os.chdir(ROOT)
import mutation_audit as MA  # noqa: E402

_BASE_TIMEOUT = float(os.environ.get("SEALLINK_BASELINE_TIMEOUT", "1800"))
_orig_run = subprocess.run


def _patient_run(*args, **kwargs):
    # Only the unmutated baseline uses timeout=300 together with cwd=ROOT; widen exactly that call.
    if kwargs.get("timeout") == 300 and str(kwargs.get("cwd", "")) == str(MA.ROOT):
        kwargs["timeout"] = _BASE_TIMEOUT
    return _orig_run(*args, **kwargs)


MA.subprocess.run = _patient_run
sys.exit(MA.main())
