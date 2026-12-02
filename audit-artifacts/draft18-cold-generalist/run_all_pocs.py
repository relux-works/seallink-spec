#!/usr/bin/env python3
"""Run every PoC of the draft.18 cold-generalist audit and record its verdict.

Usage (from the repository root):
    python3 audit-artifacts/draft18-cold-generalist/run_all_pocs.py [--jobs 4] [--only SUBSTR]

Each `poc_*.py` (top level and `work/<domain>/`) is executed from the repo root with a timeout; stdout+stderr go to
`logs/pocs/<relative-name>.log`, and a summary table is written to `logs/pocs/SUMMARY.md`.
A PoC prints `CONFIRMED: ...` and exits 0 when its defect reproduces, `NOT REPRODUCED` + exit 1 otherwise.
`verify_regtest_live_action_census.py` (a live check, not a defect PoC: it exits 1 when the 19/19 claim holds) needs
Namecoin Core 28 binaries and ~20 minutes; it is skipped unless `--bin-dir` is given.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LIVE = "verify_regtest_live_action_census.py"


def discover() -> list[Path]:
    return sorted(list(HERE.glob("poc_*.py")) + list(HERE.glob("work/*/poc_*.py")) + list(HERE.glob(LIVE)))


def run(p: Path, bin_dir: str | None, out_dir: Path, timeout: int) -> tuple[str, str, float, str]:
    rel = p.relative_to(HERE).as_posix()
    cmd = [sys.executable, "-B", str(p)]
    if p.name == LIVE:
        cmd += ["--bin-dir", bin_dir or "", "--out-dir", str(out_dir / "live-census")]
    t0 = time.monotonic()
    try:
        cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
        out, rc = cp.stdout + cp.stderr, cp.returncode
    except subprocess.TimeoutExpired as exc:
        out, rc = f"{exc.stdout or ''}{exc.stderr or ''}\nTIMEOUT after {timeout}s", -1
    dt = time.monotonic() - t0
    log = out_dir / (rel.replace("/", "__") + ".log")
    log.write_text(out, encoding="utf-8")
    conf = [l for l in out.splitlines() if l.startswith("CONFIRMED")]
    verdict = "CONFIRMED" if (rc == 0 and conf) else ("NOT REPRODUCED" if rc == 1 else f"ERROR rc={rc}")
    return rel, verdict, dt, (conf[-1][:160] if conf else out.strip().splitlines()[-1][:160] if out.strip() else "")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--only", default="")
    ap.add_argument("--bin-dir", default=None, help="Namecoin Core 28 bin dir (enables the live census PoC)")
    ap.add_argument("--timeout", type=int, default=1800)
    a = ap.parse_args()
    out_dir = HERE / "logs" / "pocs"
    out_dir.mkdir(parents=True, exist_ok=True)
    pocs = [p for p in discover() if a.only in p.name and (p.name != LIVE or a.bin_dir)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        rows = list(ex.map(lambda p: run(p, a.bin_dir, out_dir, a.timeout), pocs))
    lines = ["| PoC | Verdict | Seconds | Last line |", "| --- | --- | ---: | --- |"]
    for rel, verdict, dt, last in rows:
        lines.append(f"| `{rel}` | {verdict} | {dt:.0f} | {last.replace('|', '/')} |")
        print(f"{verdict:16s} {dt:6.0f}s  {rel}")
    (out_dir / "SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    bad = [r for r in rows if r[1] != "CONFIRMED"]
    print(f"\n{len(rows) - len(bad)}/{len(rows)} PoCs CONFIRMED; summary -> {out_dir / 'SUMMARY.md'}")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
