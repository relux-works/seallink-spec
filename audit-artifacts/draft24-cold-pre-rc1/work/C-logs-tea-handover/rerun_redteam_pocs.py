#!/usr/bin/env python3
"""Re-run the draft.23 red-team PoCs F-01 / F-22 / F-36 (origin/audit/draft23-cold-redteam, copied read-only into
prior_redteam/) against three references and print their observed outcome lines:
  d23  = tools/schemas/registry of 945e99c materialized via `git show` (the vulnerable baseline),
  d24  = this checkout (58ab5b5),
  Mx   = scratch copies of the d24 tools with ONE fix reverted (built by poc_d24_fix_mutants_survive.py).
The PoCs' own assert statements encode the draft.23 (vulnerable) expectations, so each copy runs under `python -O`
(asserts stripped) and only the printed outcome lines are compared.  Run from repo root with the venv python.
argv[1] = d23 tree dir (default scratch c-slice/d23tree)."""
from __future__ import annotations

import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
SCR = "/tmp/claude-1001/s/511564478008/scratchpad/c-slice"
D23 = sys.argv[1] if len(sys.argv) > 1 else os.path.join(SCR, "d23tree")
MUT = os.path.join(SCR, "mutants")
PLAN = {
    "poc_01_mode4_handover_frameup.py": ["M6-F01-binding"],
    "poc_22_log_fraud_0x0b_smuggle_and_false_convict.py": ["M1-F22-same-block", "M2-F22-K1-window"],
    "poc_36_log_peaks_rewrite_and_seq_monotonicity.py": ["M3-F36-peaks-rewrite", "M4-F36-is_head-gating"],
}


def patched_copy(name: str) -> str:
    src = open(os.path.join(HERE, "prior_redteam", name)).read()
    src = re.sub(r"REPO_ROOT = Path\(__file__\)\.resolve\(\)\.parents\[\d\]", 'REPO_ROOT = Path(__import__("os").environ["C24_ROOT"])', src)
    out = os.path.join(SCR, "rt_" + name)
    open(out, "w").write(src)
    return out


def run(poc: str, root: str) -> list[str]:
    env = dict(os.environ, C24_ROOT=root, SEALLINK_ROOT=root)
    r = subprocess.run([sys.executable, "-O", "-P", "-s", poc], capture_output=True, text=True, env=env, cwd=root)
    lines = [ln for ln in r.stdout.splitlines() if ln.startswith("H4-")]
    if r.returncode != 0:
        lines.append("EXIT %d: %s" % (r.returncode, (r.stderr.strip().splitlines() or [""])[-1][:200]))
    return lines


def main() -> int:
    for name, muts in PLAN.items():
        poc = patched_copy(name)
        print("=" * 100)
        print(name)
        for label, root in [("d23", D23), ("d24", REPO)] + [(m, os.path.join(MUT, m)) for m in muts]:
            if not os.path.isdir(os.path.join(root, "tools")):
                print(f"  [{label}] missing tree {root} (run poc_d24_fix_mutants_survive.py first)")
                continue
            for ln in run(poc, root):
                print(f"  [{label:22s}] {ln}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
