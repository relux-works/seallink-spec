#!/usr/bin/env python3
"""Run every PoC of the draft.20 cold pre-rc1 review and record its verdict.

Usage (from anywhere; the repo root is located from this file):
    python3 audit-artifacts/draft20-cold-pre-rc1/run_all_pocs.py [--jobs 3] [--only SUBSTR] [--timeout 1800]

Every `work/<slice>/poc_*.py` is executed with `-B` (no bytecode) from the repo root; stdout+stderr go to
`logs/pocs/<slice>__<name>.log` and a table to `logs/pocs/SUMMARY.md`.
Convention: a PoC prints `CONFIRMED: ...` and exits 0 when the defect reproduces on the checked-out tree, prints
`NOT REPRODUCED ...` and exits 1 otherwise. Re-running this on a later tag shows which findings were fixed.
The PoCs are offline and read-only with respect to the repository, except: `lead/poc_release_gate_lives_only_in_tagged_workflow.py`
reads captured GitHub evidence from `logs/github/` (pass `--online` to that script to re-query), and PoCs that say so in
their docstring need a local Namecoin Core `nc28.0` binary.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def discover() -> list[Path]:
    return sorted(HERE.glob("work/*/poc_*.py"))


def run(p: Path, out_dir: Path, timeout: int) -> tuple[str, str, float, str]:
    rel = p.relative_to(HERE / "work").as_posix()
    t0 = time.monotonic()
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        cp = subprocess.run([sys.executable, "-B", str(p)], cwd=ROOT, capture_output=True, text=True, timeout=timeout, env=env)
        out, rc = cp.stdout + cp.stderr, cp.returncode
    except subprocess.TimeoutExpired as exc:
        out = f"{exc.stdout or ''}{exc.stderr or ''}\nTIMEOUT after {timeout}s"
        rc = -1
    dt = time.monotonic() - t0
    (out_dir / (rel.replace("/", "__") + ".log")).write_text(out if isinstance(out, str) else str(out), encoding="utf-8")
    conf = [ln for ln in str(out).splitlines() if ln.startswith("CONFIRMED")]
    verdict = "CONFIRMED" if (rc == 0 and conf) else ("NOT REPRODUCED" if rc == 1 else f"ERROR rc={rc}")
    last = conf[-1] if conf else (str(out).strip().splitlines()[-1] if str(out).strip() else "")
    return rel, verdict, dt, last[:240]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--only", default="")
    ap.add_argument("--timeout", type=int, default=1800)
    a = ap.parse_args()
    out_dir = HERE / "logs" / "pocs"
    out_dir.mkdir(parents=True, exist_ok=True)
    pocs = [p for p in discover() if a.only in p.as_posix()]
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        rows = list(ex.map(lambda p: run(p, out_dir, a.timeout), pocs))
    rows.sort()
    lines = ["| PoC | verdict | s | last line |", "| --- | --- | ---: | --- |"]
    for rel, verdict, dt, last in rows:
        print(f"{verdict:16s} {dt:6.0f}s  {rel}")
        lines.append(f"| `{rel}` | {verdict} | {dt:.0f} | {last.replace('|', '/')} |")
    n_conf = sum(1 for r in rows if r[1] == "CONFIRMED")
    lines.append("")
    lines.append(f"{n_conf}/{len(rows)} PoCs CONFIRMED on this tree.")
    if not a.only:
        (out_dir / "SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n{n_conf}/{len(rows)} PoCs CONFIRMED" + ("" if a.only else f"; summary -> {out_dir / 'SUMMARY.md'}"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
