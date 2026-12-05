#!/usr/bin/env python3
"""Re-run every PoC of the draft.21 cold pre-rc1 audit and tabulate the outcome.

Usage (from the repository root, ideally under the hash-pinned CI venv):
    python3 audit-artifacts/draft21-cold-pre-rc1/run_all_pocs.py [--offline] [--json out.json]

- Discovers `work/*/poc_*.py` plus the lead PoCs that take positional arguments (configured below).
- Runs each PoC sequentially from the repo root (one at a time, so a shared host is not overloaded) and captures its
  final `RESULT:` line and exit code. By convention: exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
- `--offline` skips PoCs that need network access (live seallink.org / GitHub API).
- A PoC that is *expected* to be NOT-CONFIRMED (a "clean" check, e.g. claim 4 or the floor/reference probes) is
  listed in EXPECT_NOT_CONFIRMED and counts as a pass when it prints NOT-CONFIRMED.
Prints one line per PoC and a final summary; exits 0 iff every PoC produced its expected outcome.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
PY = sys.executable
NETWORK = {
    "work/F-live-site/poc_archived_html_not_verbatim.py",
    "work/F-live-site/poc_release_not_immutable.py",
}
EXPECT_NOT_CONFIRMED = {
    "work/B-wire-maxima/poc_cap_citations.py",                 # V12: all 58 type->byte cap citations agree with the registry
    "work/D-vector-physics/poc_chain_obs_positive_waiver.py",   # claim 4 holds (0/13 waivers)
    "work/lead/poc_floor_json_fail_closed.py",                 # floor.json fails closed (no fail-open variant)
    "work/lead/poc_ref_reorg_prev_honest_cp.py",               # reference is NOT exploitable (BLK-5 is a text defect)
}
LEAD_ARGS = {
    "work/lead/poc_floor_json_fail_closed.py": ["."],
    "work/lead/poc_ref_reorg_prev_honest_cp.py": [],
    "work/lead/triangulate_dsa_order.py": ["audit-artifacts/draft21-cold-pre-rc1/work/A-runners-ndjson/reference_full.ndjson"],
}
SKIP = {
    # Long-running harnesses that are reported separately (see REPORT.md §3.2 / §4):
    "work/lead/poc_mutation_unit_baseline.py",
}


def main() -> int:
    offline = "--offline" in sys.argv
    out_json = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
    pocs = sorted(p for p in HERE.glob("work/*/poc_*.py"))
    # Key non-`poc_` checks that also follow the RESULT/exit convention:
    for extra in ("work/C-adr-coherence/check_adr_claims.py", "work/lead/triangulate_dsa_order.py"):
        pocs.append(HERE / extra)
    rows = []
    ok_all = True
    for p in pocs:
        rel = p.relative_to(HERE).as_posix()
        if rel in SKIP or (offline and rel in NETWORK):
            rows.append({"poc": rel, "status": "SKIPPED"})
            print(f"[SKIP] {rel}")
            continue
        args = LEAD_ARGS.get(rel, [])
        t0 = time.monotonic()
        try:
            proc = subprocess.run([PY, "-B", str(p), *args], cwd=str(REPO), capture_output=True, text=True, timeout=3600)
            out = (proc.stdout + proc.stderr).strip().splitlines()
            result = next((ln for ln in reversed(out) if ln.startswith("RESULT:")), out[-1] if out else "")
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            result, rc = "RESULT: ERROR timeout", 2
        expected_nc = rel in EXPECT_NOT_CONFIRMED
        confirmed = rc == 0 and "NOT-CONFIRMED" not in result
        good = (not confirmed and "NOT-CONFIRMED" in result) if expected_nc else confirmed
        ok_all &= good
        rows.append({"poc": rel, "exit": rc, "result": result[:300], "expected": "NOT-CONFIRMED" if expected_nc else "CONFIRMED",
                     "as_expected": good, "secs": round(time.monotonic() - t0, 1)})
        print(f"[{'OK ' if good else 'BAD'}] {rel:72s} exit={rc} {round(time.monotonic() - t0, 1):7.1f}s :: {result[:150]}")
    n = sum(1 for r in rows if r.get("status") != "SKIPPED")
    n_ok = sum(1 for r in rows if r.get("as_expected"))
    print(f"SUMMARY: {n_ok}/{n} PoCs produced their expected outcome ({sum(1 for r in rows if r.get('status') == 'SKIPPED')} skipped)")
    if out_json:
        Path(out_json).write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
