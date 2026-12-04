#!/usr/bin/env python3
"""Empirical check of the gate logic of `tools/mutation_audit.py` + `conformance/floor.json` (brief item 2d).

Runs the real `mutation_audit.py` from throw-away copies of the repository in which only `conformance/floor.json`
is altered (or, for the timeout test, the oracle is stubbed), and records the exit status:

  T1  site floor          `mutation_min_sites.adapter.logic` raised by one          -> must exit 1
  T2  kill-rate floor     `mutation_min_kill_pct.vectors_only.ref.wrong-code` = 99  -> must exit 1   (vectors-only run)
  T3  timeout hard-fail   every mutant reports `timeout`                            -> must exit 1 ("timeout(s) persisted")
  T4  control             pristine copy, `--target adapter --mode refusal-return`   -> must exit 0
  T5  missing sub-key     `mutation_min_kill_pct.vectors_only.ref` deleted           -> exit status recorded:
                          0 means the vectors-only floor is silently OFF when its sub-key is absent (fail-open)
  T6  missing whole key   `mutation_min_kill_pct` deleted                            -> exit status recorded (expected 1: fail-closed)

Usage: python3 check_mutation_gate_enforcement.py [--repo PATH] [--workers 4] [--skip-slow]
Prints one line per test and ends with `GATE-CHECK: ...`. Exit 0 when T1-T4 behave as required (T5/T6 are reported).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")


def make_copy(repo: Path, base: Path, name: str, floor_edit=None) -> Path:
    d = base / name
    d.mkdir(parents=True)
    for entry in repo.iterdir():
        if entry.name in (".git", "site", "dist", "__pycache__", ".temp", "audit-artifacts"):
            continue
        if entry.name == "tools":
            shutil.copytree(entry, d / "tools", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        elif entry.name == "conformance":
            (d / "conformance").mkdir()
            for sub in entry.iterdir():
                if sub.name == "floor.json":
                    cfg = json.loads(sub.read_text())
                    if floor_edit:
                        floor_edit(cfg)
                    (d / "conformance" / "floor.json").write_text(json.dumps(cfg, indent=2) + "\n")
                else:
                    os.symlink(sub, d / "conformance" / sub.name)
        else:
            os.symlink(entry, d / entry.name)
    return d


def run(d: Path, args: list[str], stub_timeout: bool = False, timeout: int = 3600):
    if stub_timeout:
        code = ("import sys, runpy; sys.argv = ['tools/mutation_audit.py'] + %r; sys.path.insert(0, 'tools'); import mutation_audit as ma; "
                "ma._run_forked_oracle = lambda *a, **k: ('timeout', 'timeout'); sys.exit(ma.main())" % (args,))
        cmd = [sys.executable, "-B", "-c", code]
    else:
        cmd = [sys.executable, "-B", "tools/mutation_audit.py", *args]
    t0 = time.time()
    cp = subprocess.run(cmd, cwd=d, capture_output=True, text=True, timeout=timeout, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    lines = [ln for ln in (cp.stdout + "\n" + cp.stderr).splitlines() if ln.strip()]
    key = [ln for ln in lines if ln.startswith(("ERROR", "Mutation audit"))]
    return cp.returncode, (key or lines[-1:]), time.time() - t0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--skip-slow", action="store_true")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(Path(__file__).resolve().parent)
    base = Path(tempfile.mkdtemp(prefix="gate-check-"))
    floor = json.loads((repo / "conformance" / "floor.json").read_text())
    w = ["--workers", str(a.workers)]
    results = {}
    try:
        def t1(cfg):
            cfg["mutation_min_sites"]["adapter"]["logic"] += 1
        rc, msg, dt = run(make_copy(repo, base, "t1", t1), ["--target", "adapter", "--mode", "logic", "--list-sites"])
        results["T1"] = rc == 1 and any("site floor violated" in m for m in msg)
        print(f"T1 site floor raised by one (adapter/logic {floor['mutation_min_sites']['adapter']['logic']} -> +1): exit {rc} | {msg[0][:200]}")

        rc, msg, dt = run(make_copy(repo, base, "t4"), ["--target", "adapter", "--mode", "refusal-return", "--strict-semantic", "--min-kill-pct", "100", *w])
        results["T4"] = rc == 0
        print(f"T4 control, pristine copy (adapter/refusal-return): exit {rc} in {dt:.0f}s | {msg[0][:200]}")

        rc, msg, dt = run(make_copy(repo, base, "t3"), ["--target", "adapter", "--mode", "refusal-return", "--strict-semantic", "--min-kill-pct", "0", *w], stub_timeout=True)
        results["T3"] = rc == 1 and any("timeout(s) persisted" in m for m in msg)
        print(f"T3 every mutant times out (oracle stubbed), --min-kill-pct 0: exit {rc} | {' | '.join(m[:160] for m in msg[:2])}")

        if not a.skip_slow:
            def t2(cfg):
                cfg["mutation_min_kill_pct"]["vectors_only"]["ref"]["wrong-code"] = 99.0
            rc, msg, dt = run(make_copy(repo, base, "t2", t2), ["--target", "ref", "--mode", "wrong-code", "--strict-semantic", "--vectors-only", *w])
            results["T2"] = rc == 1 and any("mutation_min_kill_pct violated" in m for m in msg)
            print(f"T2 vectors-only kill floor ref/wrong-code raised to 99 (published actual 19.2%): exit {rc} in {dt:.0f}s | {' | '.join(m[:170] for m in msg[:2])}")

            def t5(cfg):
                del cfg["mutation_min_kill_pct"]["vectors_only"]["ref"]
            rc, msg, dt = run(make_copy(repo, base, "t5", t5), ["--target", "ref", "--mode", "wrong-code", "--strict-semantic", "--vectors-only", *w])
            results["T5_fail_open"] = rc == 0
            print(f"T5 sub-key `mutation_min_kill_pct.vectors_only.ref` deleted: exit {rc} in {dt:.0f}s | {' | '.join(m[:170] for m in msg[:2])}"
                  f"  => {'FAIL-OPEN: no floor is applied when the sub-key is missing' if rc == 0 else 'fail-closed'}")

            def t6(cfg):
                del cfg["mutation_min_kill_pct"]
            rc, msg, dt = run(make_copy(repo, base, "t6", t6), ["--target", "ref", "--mode", "wrong-code", "--strict-semantic", "--vectors-only", *w])
            results["T6_fail_closed"] = rc == 1
            print(f"T6 whole key `mutation_min_kill_pct` deleted: exit {rc} in {dt:.0f}s | {' | '.join(m[:170] for m in msg[:2])}"
                  f"  => {'fail-closed (falls back to 100%)' if rc == 1 else 'FAIL-OPEN'}")
    finally:
        shutil.rmtree(base, ignore_errors=True)
    need = ["T1", "T3", "T4"] + ([] if a.skip_slow else ["T2"])
    ok = all(results.get(k) for k in need)
    print(f"\nGATE-CHECK: required behaviours {'all hold' if ok else 'VIOLATED'} ({ {k: results.get(k) for k in need} }); "
          f"missing vectors_only sub-key fail-open={results.get('T5_fail_open')}, missing whole key fail-closed={results.get('T6_fail_closed')}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
