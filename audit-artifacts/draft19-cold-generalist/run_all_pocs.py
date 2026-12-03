#!/usr/bin/env python3
"""Run every PoC of the draft.19 cold-generalist audit and record its verdict.

Usage (from anywhere; the repo root is located from this file):
    python3 audit-artifacts/draft19-cold-generalist/run_all_pocs.py [--jobs 3] [--only SUBSTR] [--timeout 900]

Every `work/<slice>/poc_*.py` is executed with `-B` (no bytecode) from the repo root. stdout+stderr are written to
`logs/pocs/<slice>__<name>.log` and a table to `logs/pocs/SUMMARY.md`.
Convention: a PoC prints `CONFIRMED: ...` as its last line and exits 0 when the defect reproduces on the checked-out
tree, `NOT REPRODUCED ...` + exit 1 otherwise. Re-running this on a later draft shows which findings were fixed.
All PoCs are offline and read-only with respect to the repository, except that the `tooling` PoCs marked
"evidence" read captured GitHub evidence from `logs/` (pass `--online` to those scripts individually to re-query).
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
    (out_dir / (rel.replace("/", "__") + ".log")).write_text(out, encoding="utf-8")
    conf = [ln for ln in out.splitlines() if ln.startswith("CONFIRMED")]
    verdict = "CONFIRMED" if (rc == 0 and conf) else ("NOT REPRODUCED" if rc == 1 else f"ERROR rc={rc}")
    last = conf[-1] if conf else (out.strip().splitlines()[-1] if out.strip() else "")
    return rel, verdict, dt, last[:220]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--only", default="")
    ap.add_argument("--timeout", type=int, default=900)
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
