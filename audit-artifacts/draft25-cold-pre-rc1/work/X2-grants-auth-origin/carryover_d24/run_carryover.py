#!/usr/bin/env python3
"""Re-run the draft.24 slice E/H/A/W finding PoCs (poc_*.py) against a draft.25 checkout, one process at a time.

usage: <venv3.12-python> -P -s -B run_carryover.py [CHECKOUT_OR_COMPAT_DIR] [slice ...]
(a plain draft.25 checkout is accepted: a temporary compat symlink farm with the merged shard file is built automatically)

REPO must contain vectors/security-conformance.json (draft.25 splits it into 3 shards; the compat dir built by
X2 symlinks the checkout and adds the merged file). Every PoC runs with cwd = REPO and argv[1] = REPO; output is
saved next to the PoC as <poc>.log; one summary line per PoC is printed.
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = sys.argv[1] if len(sys.argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat"
SLICES = sys.argv[2:] or ["E", "H", "A", "W"]


def build_compat(checkout: str) -> str:
    """draft.24 PoCs read vectors/security-conformance.json; draft.25 split it into 3 shards. Build a temp symlink farm of the
    checkout whose vectors/ adds the merged file (the checkout itself is never modified)."""
    import glob
    import json
    import tempfile
    root = tempfile.mkdtemp(prefix="x2compat-")
    for e in os.listdir(checkout):
        if e != "vectors":
            os.symlink(os.path.join(checkout, e), os.path.join(root, e))
    os.mkdir(os.path.join(root, "vectors"))
    for f in glob.glob(os.path.join(checkout, "vectors", "*")):
        os.symlink(f, os.path.join(root, "vectors", os.path.basename(f)))
    cases, ver = [], None
    for f in sorted(glob.glob(os.path.join(checkout, "vectors", "security-conformance-0*.json"))):
        with open(f, encoding="utf-8") as fh:
            d = json.load(fh)
        cases += d["cases"]
        ver = d.get("version")
    with open(os.path.join(root, "vectors", "security-conformance.json"), "w", encoding="utf-8") as fh:
        json.dump({"description": "X2 merged shards", "suite": "security-conformance", "total_cases": len(cases), "version": ver,
                   "cases": cases}, fh, indent=2)
    return root


if not os.path.isfile(os.path.join(REPO, "vectors", "security-conformance.json")):
    if not os.path.isfile(os.path.join(REPO, "vectors", "security-conformance-01-wire-identity-origin.json")):
        print(f"ERROR: {REPO} is neither a draft.25 checkout nor an X2 compat dir")
        sys.exit(2)
    REPO = build_compat(os.path.abspath(REPO))
    print(f"# built compat dir {REPO}", flush=True)
EXTRA = {"E": ["prior_d23_E/poc_session_close_clock_unvectored.py"]}  # draft.24 L-16 (E-09) PoC lives in the prior dir
for s in SLICES:
    d = os.path.join(HERE, s)
    for f in sorted(x for x in os.listdir(d) if x.startswith("poc_") and x.endswith(".py")) + EXTRA.get(s, []):
        t0 = time.time()
        try:
            p = subprocess.run([sys.executable, "-P", "-s", "-B", os.path.join(d, f), REPO], cwd=REPO,
                               capture_output=True, text=True, timeout=1200)
            out, rc = p.stdout + p.stderr, p.returncode
        except subprocess.TimeoutExpired:
            out, rc = "TIMEOUT\n", 124
        with open(os.path.join(d, f[:-3] + ".log"), "w") as fh:  # noqa: SIM115
            fh.write(out)
        last = [l for l in out.splitlines() if l.strip()]
        res = next((l for l in reversed(last) if l.startswith("RESULT:")), last[-1] if last else "")
        print(f"{s}\t{f[:-3]}\texit={rc}\t{time.time()-t0:.0f}s\t{res[:300]}", flush=True)
