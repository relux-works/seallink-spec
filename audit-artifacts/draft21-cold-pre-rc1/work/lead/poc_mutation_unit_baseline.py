#!/usr/bin/env python3
"""Probe the D21-FIX-28 claim "unmodified-baseline zero-error guard eliminates false-positive kills".

`_verify_worker_units_baseline()` in tools/mutation_audit.py only executes ALL trace units and ALL csem units, but
just the FIRST refusal-coverage-matrix case and the FIRST security-conformance case, on unmodified code.
A mutant is "killed" whenever ANY of its covering units fails in the forked oracle. So a unit that fails on
UNMODIFIED code would produce false-positive kills for every mutant whose statement it covers.

This probe runs EVERY unit (every matrix case, every security case, every csem fixture, every trace) on UNMODIFIED code.
Each unit goes through the tool's own `_run_forked_oracle()` exactly as a mutant would. Units are run one by one,
exact_units_only=True, in both vectors-only mode and (for --full-sample N) full mode, and must report outcome "survived".
Any unit that does not survive is a false-kill source.

Usage: poc_mutation_unit_baseline.py <repo_root> <out_json> [--workers N] [--full-sample N]
RESULT: CONFIRMED  = at least one unit fails on unmodified code (false-kill source exists)
RESULT: NOT-CONFIRMED = every unit passes in isolation (guard claim holds empirically)
"""
from __future__ import annotations

import concurrent.futures
import json
import multiprocessing
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
OUT = Path(sys.argv[2]).resolve()
WORKERS = int(sys.argv[sys.argv.index("--workers") + 1]) if "--workers" in sys.argv else 3
FULL_SAMPLE = int(sys.argv[sys.argv.index("--full-sample") + 1]) if "--full-sample" in sys.argv else 0
sys.path.insert(0, str(ROOT / "tools"))
import mutation_audit as MA  # noqa: E402

MA.ROOT = ROOT
reg_codes = MA._load_registered_refusal_codes()
pre_vecs = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((ROOT / "vectors").glob("*.json"))}
pre_store = MA._preload_schema_store(ROOT)
MA._SHARED_FORK_STATE["self_test_ranges"] = MA._collect_self_test_line_ranges(ROOT)
MA._SHARED_FORK_STATE["reg_codes"] = reg_codes
MA._SHARED_FORK_STATE["preloaded_vectors"] = pre_vecs
MA._SHARED_FORK_STATE["preloaded_schema_store"] = pre_store

units = []
for t in sorted(k for k in pre_vecs if k.startswith("trace-")):
    units.append(("trace", t, t))
for c in pre_vecs["constraints-and-schemas.json"].get("negative_semantic_fixtures", []):
    units.append(("csem", c, c.get("id")))
for c in pre_vecs["refusal-coverage-matrix.json"]["cases"]:
    units.append(("mat", c, c.get("code")))
for c in pre_vecs["security-conformance.json"]["cases"]:
    units.append(("sec", c, c.get("id")))

# parent pre-imports like main() does for the verifier pool (COW-inherited by forks)
sys.dont_write_bytecode = True
import seallink_ref  # noqa: E402,F401
import seallink_verifier  # noqa: E402,F401
# Pre-import the (unmodified) harness modules too, so each forked unit does not re-parse ~480 KB of harness code.
# Semantics are unchanged for a baseline probe: the real oracle imports the very same unmodified files in each child.
import build_refusal_matrix  # noqa: E402,F401
import build_security_suite  # noqa: E402,F401
import speclint  # noqa: E402,F401

_CTX: dict = {}


def _init(repo_copy: str, worker_tmp: str):
    _CTX["repo_copy"] = Path(repo_copy)
    _CTX["worker_tmp"] = Path(worker_tmp)


def _one(args):
    idx, vectors_only = args
    kind, val, uid = units[idx]
    t0 = time.monotonic()
    outcome, tail = MA._run_forked_oracle(
        _CTX["repo_copy"], "verifier", pre_vecs, reg_codes, pre_store, [(kind, val)],
        timeout_s=900.0, vectors_only=vectors_only, exact_units_only=True, run_extra_ref_golden=False,
        worker_tmp=_CTX["worker_tmp"],
    )
    return {"idx": idx, "kind": kind, "id": uid, "vectors_only": vectors_only, "outcome": outcome, "tail": tail,
            "secs": round(time.monotonic() - t0, 3)}


tmp_dir = Path(tempfile.mkdtemp(prefix="seallink-unitprobe-"))
try:
    repo_copy = MA._make_worker_repo_copy(tmp_dir)
    worker_tmp = tmp_dir / "tmp"
    worker_tmp.mkdir()
    jobs = [(i, True) for i in range(len(units))]
    if FULL_SAMPLE:
        step = max(1, len(units) // FULL_SAMPLE)
        jobs += [(i, False) for i in range(0, len(units), step)][:FULL_SAMPLE]
    results = []
    t0 = time.monotonic()
    with concurrent.futures.ProcessPoolExecutor(max_workers=WORKERS, mp_context=multiprocessing.get_context("fork"),
                                                initializer=_init, initargs=(str(repo_copy), str(worker_tmp))) as pool:
        for r in pool.map(_one, jobs, chunksize=8):
            results.append(r)
    # ref target: non-exec goldens unit (wire/ledger/constraints) on unmodified ref
    o_ref, t_ref = MA._run_forked_oracle(repo_copy, "ref", pre_vecs, reg_codes, pre_store, None, timeout_s=900.0,
                                         vectors_only=True, exact_units_only=True, run_extra_ref_golden=True,
                                         worker_tmp=worker_tmp)
    elapsed = time.monotonic() - t0
finally:
    shutil.rmtree(tmp_dir, ignore_errors=True)

bad = [r for r in results if r["outcome"] != "survived"]
by_kind: dict = {}
for r in results:
    k = (r["kind"], "vo" if r["vectors_only"] else "full")
    by_kind.setdefault(k, [0, 0])
    by_kind[k][0] += 1
    by_kind[k][1] += r["outcome"] == "survived"
summary = {f"{k[0]}/{k[1]}": {"units": v[0], "pass_on_unmodified": v[1]} for k, v in sorted(by_kind.items())}
OUT.write_text(json.dumps({"units_total": len(units), "jobs": len(jobs), "elapsed_s": round(elapsed, 1),
                           "summary": summary, "ref_non_exec_golden_unit": [o_ref, t_ref],
                           "failing_units": bad[:200]}, indent=2) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=1))
print(f"ref non-exec golden unit on unmodified code: {o_ref} {t_ref}")
print(f"{len(bad)} unit-runs fail on UNMODIFIED code (of {len(results)}); elapsed {elapsed:.0f}s")
for r in bad[:15]:
    print(f"  FAIL {r['kind']} {r['id']} vo={r['vectors_only']} -> {r['outcome']}: {r['tail']}")
conf = bool(bad) or o_ref != "survived"
print(f"RESULT: {'CONFIRMED' if conf else 'NOT-CONFIRMED'} ({'false-kill sources exist' if conf else 'every unit passes in isolation on unmodified code'})")
sys.exit(0 if conf else 1)
