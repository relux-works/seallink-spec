#!/usr/bin/env python3
"""
PoC (CI/tooling slice): exhaustive sweep of the ONE operator that tools/mutation_audit.py applies to
seallink_ref.py but withholds from seallink_verifier.py: deletion of a bare `return False`.

mutation_audit.py:118  `elif target_key == "ref" and "refusal-return" in modes and s == "return False":`
  -> all 118 non-self-test `return False` rejections of seallink_ref.py are in the claimed population
     ("268/268 refusal-return"), while 0 of the 90 `return False` rejections inside the boolean
     security predicates of seallink_verifier.py are (Witness W, SIGHASH_ALL owner authorship, guardian
     CSV branch, capability `where` matching, issuance-anchor re-verification, locator validation, ...).

This script applies the auditor's own operator and the auditor's own worker/oracle
(`mutation_audit._worker_run`: temp copy -> `speclint.py --require-jsonschema --fail-fast` -> classify)
to every one of those 90 sites, plus a positive control of 12 evenly spaced `return False` sites in
seallink_ref.py (already in the population, expected: all killed), so a broken driver cannot fake the result.

LONG RUNNING: ~5 min with 10 workers on an idle 12-core machine (each survivor costs one full ~25 s
speclint run). Options: --workers N (default 10), --limit N (first N verifier sites only, for a quick look).
Nothing in the repo is modified (the auditor copies the tree into tempfile.mkdtemp() per worker).
Exit 0 + "RESULT: CONFIRMED" when the control is fully killed and at least one verifier mutant survives.
"""
from __future__ import annotations

import argparse
import ast
import collections
import concurrent.futures
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.dont_write_bytecode = True
import mutation_audit as ma  # noqa: E402  (shipped auditor, used unmodified)


def return_false_sites(target_key: str) -> list[dict]:
    rel = ma.TARGET_FILES[target_key]
    text = (ROOT / rel).read_text(encoding="utf-8")
    lines = text.splitlines()
    skip: set[int] = set()
    fn_of: dict[int, str] = {}
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            rng = range(node.lineno, (node.end_lineno or node.lineno) + 1)
            if node.name in ma.SKIP_FUNCTIONS:
                skip.update(rng)
    cur = "<module>"
    for i, ln in enumerate(lines, 1):
        s = ln.lstrip()
        if s.startswith("def "):
            cur = s.split("(")[0][4:]
        fn_of[i] = cur
    return [
        {"target": target_key, "file": rel, "op": "refusal-return", "line": i, "function": fn_of[i], "code": "return False",
         "prev": lines[i - 2].strip()[:120], "text": "return False"}
        for i, ln in enumerate(lines, 1) if ln.strip() == "return False" and i not in skip
    ]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    ver_sites = return_false_sites("verifier")
    ref_sites = return_false_sites("ref")
    pop_ver = {s["line"] for m in ("refusal-return", "wrong-code", "boundary") for s in ma.enumerate_sites(ROOT / ma.TARGET_FILES["verifier"], mode=m, target_key="verifier")}
    pop_ref = {s["line"] for s in ma.enumerate_sites(ROOT / ma.TARGET_FILES["ref"], mode="refusal-return", target_key="ref")}
    in_pop_ver = sum(1 for s in ver_sites if s["line"] in pop_ver)
    in_pop_ref = sum(1 for s in ref_sites if s["line"] in pop_ref)
    print(f"`return False` sites outside self-test code: seallink_verifier.py={len(ver_sites)} (in audit population: {in_pop_ver}) | "
          f"seallink_ref.py={len(ref_sites)} (in audit population: {in_pop_ref})")
    if args.limit:
        ver_sites = ver_sites[: args.limit]
    control = ref_sites[:: max(1, len(ref_sites) // 12)][:12]
    work = ver_sites + control
    print(f"running {len(ver_sites)} verifier mutants + {len(control)} ref control mutants with {args.workers} workers ...", flush=True)

    t0 = time.monotonic()
    chunks = [work[i:: args.workers] for i in range(args.workers)]
    results: list[dict] = []
    with concurrent.futures.ProcessPoolExecutor(max_workers=args.workers) as pool:
        futs = [pool.submit(ma._worker_run, (wid, ch, sys.executable)) for wid, ch in enumerate(chunks) if ch]
        for f in concurrent.futures.as_completed(futs):
            results.extend(f.result())
    results.sort(key=lambda r: (r["target"], r["line"]))
    ver = [r for r in results if r["target"] == "verifier"]
    ctl = [r for r in results if r["target"] == "ref"]
    v_out = collections.Counter(r["outcome"] for r in ver)
    c_out = collections.Counter(r["outcome"] for r in ctl)
    surv = [r for r in ver if r["outcome"] == "survived"]
    print(f"done in {time.monotonic() - t0:.0f}s")
    print(f"CONTROL  seallink_ref.py      `return False` deletions (in population): {dict(c_out)}  -> all killed: {c_out.get('survived', 0) == 0}")
    print(f"SWEEP    seallink_verifier.py `return False` deletions (NOT in population): {dict(v_out)}")
    print(f"         survivors: {len(surv)}/{len(ver)} ({100.0 * len(surv) / max(1, len(ver)):.1f}%) -- each one is a deleted rejection that the full speclint gate accepts")
    by_fn = collections.Counter(r["function"] for r in surv)
    print(f"         by function: {dict(by_fn.most_common())}")
    print("\nSurviving sites (line, function, guard on the previous line):")
    for r in surv:
        print(f"  L{r['line']:5d} [{r['function']}] {r['prev']}")
    ok = bool(surv) and c_out.get("survived", 0) == 0 and len(ctl) > 0
    print()
    print("RESULT: CONFIRMED" if ok else "RESULT: NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
