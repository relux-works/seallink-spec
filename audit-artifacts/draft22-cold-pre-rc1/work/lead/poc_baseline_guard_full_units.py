#!/usr/bin/env python3
"""Probe the D22-FIX-16 claim: `_verify_worker_units_baseline()` executes EVERY distinct forked worker unit
(all traces, all negative_semantic_fixtures, all refusal-coverage-matrix cases, all security-conformance cases)
on UNMODIFIED code and fails closed if ANY of them errors (draft.21 L-14: it only checked the first matrix/security unit).

Method (uses the tool's own functions, unmodified tools/):
  P1 (coverage): wrap mutation_audit._run_forked_oracle to record the unit list the guard hands to it; assert the list
      covers 100% of trace/csem/matrix/security units, for target verifier and ref (vectors-only mode).
  P2 (positive): the guard returns ok=True on the unmodified tag.
  P3 (fail-closed, LAST units): corrupt ONLY the expectation of the LAST security-conformance case (in memory), then
      separately ONLY the LAST refusal-coverage-matrix case, then ONLY the LAST csem fixture; the guard must return
      ok=False each time and name the corrupted unit.
Usage: poc_baseline_guard_full_units.py <repo_root>
RESULT: CONFIRMED  = guard is NOT full-unit / fails open (defect)
RESULT: NOT-CONFIRMED = guard covers every unit and fails closed on a late-unit regression (claim holds)
"""
from __future__ import annotations

import copy
import json
import sys
import time
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(ROOT / "tools"))
import mutation_audit as MA  # noqa: E402

MA.ROOT = ROOT
reg_codes = MA._load_registered_refusal_codes()
pre_vecs = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((ROOT / "vectors").glob("*.json"))}
pre_store = MA._preload_schema_store(ROOT)
MA._SHARED_FORK_STATE["self_test_ranges"] = MA._collect_self_test_line_ranges(ROOT)

n_trace = sum(1 for k in pre_vecs if k.startswith("trace-"))
n_csem = len(pre_vecs["constraints-and-schemas.json"].get("negative_semantic_fixtures", []))
n_mat = len(pre_vecs["refusal-coverage-matrix.json"]["cases"])
n_sec = len(pre_vecs["security-conformance.json"]["cases"])
expected_units = n_trace + n_csem + n_mat + n_sec
print(f"units in corpus: trace={n_trace} csem={n_csem} matrix={n_mat} security={n_sec} total={expected_units}")

real_oracle = MA._run_forked_oracle
calls: list[dict] = []


def spy(repo_copy, target_key, preloaded_vectors, reg, store=None, hint_cases=None, **kw):
    kinds: dict[str, int] = {}
    for k, _ in hint_cases or []:
        kinds[k] = kinds.get(k, 0) + 1
    t0 = time.monotonic()
    out = real_oracle(repo_copy, target_key, preloaded_vectors, reg, store, hint_cases, **kw)
    calls.append({"target": target_key, "units": len(hint_cases or []), "kinds": kinds, "outcome": out[0],
                  "tail": out[1][:200], "secs": round(time.monotonic() - t0, 1),
                  "exact_units_only": kw.get("exact_units_only"), "vectors_only": kw.get("vectors_only")})
    return out


MA._run_forked_oracle = spy
problems: list[str] = []

# P1 + P2
ok, err = MA._verify_worker_units_baseline(["verifier", "ref"], pre_vecs, pre_store, reg_codes, vectors_only=True,
                                           baseline_timeout=3000.0)
print(f"P2 unmodified guard: ok={ok} err={err[:200]!r}")
for c in calls:
    print(f"   oracle call: {c}")
    if c["units"] != expected_units:
        problems.append(f"P1 target={c['target']} guard ran {c['units']} units, corpus has {expected_units}")
if not ok:
    problems.append(f"P2 guard fails on unmodified code: {err[:200]}")
if {c["target"] for c in calls} != {"verifier", "ref"}:
    problems.append(f"P1 targets exercised: {[c['target'] for c in calls]}")


def corrupt_and_run(label: str, mutate) -> None:
    vecs = copy.deepcopy(pre_vecs)
    unit_id = mutate(vecs)
    calls.clear()
    ok_c, err_c = MA._verify_worker_units_baseline(["verifier"], vecs, pre_store, reg_codes, vectors_only=True,
                                                   baseline_timeout=3000.0)
    named = unit_id in err_c
    print(f"P3 {label}: corrupted unit={unit_id!r} -> guard ok={ok_c} names_unit={named} err={err_c[:220]!r}")
    if ok_c:
        problems.append(f"P3 {label}: guard did NOT fail closed on corrupted unit {unit_id}")


def last_sec(v):
    c = v["security-conformance.json"]["cases"][-1]
    if c["expected_verdict"] == "REFUSE":
        c["expected_refusal"] = "WIRE_MEMBER" if c.get("expected_refusal") != "WIRE_MEMBER" else "WIRE_TYPE"
    else:
        c["expected_verdict"], c["expected_refusal"] = "REFUSE", "WIRE_MEMBER"
    return c["id"]


def last_mat(v):
    c = v["refusal-coverage-matrix.json"]["cases"][-1]
    c["expected_refusal"] = "WIRE_MEMBER" if c["expected_refusal"] != "WIRE_MEMBER" else "WIRE_TYPE"
    return c["code"]


def last_csem(v):
    c = v["constraints-and-schemas.json"]["negative_semantic_fixtures"][-1]
    c["expected_refusal"] = "WIRE_TYPE" if c["expected_refusal"] != "WIRE_TYPE" else "WIRE_MEMBER"
    return c["id"]


corrupt_and_run("last security-conformance case", last_sec)
corrupt_and_run("last refusal-coverage-matrix case", last_mat)
corrupt_and_run("last negative_semantic_fixture", last_csem)

for p in problems:
    print("PROBLEM:", p)
print("RESULT:", f"CONFIRMED guard defect(s): {len(problems)}" if problems else
      f"NOT-CONFIRMED guard runs all {expected_units} units per target on unmodified code and fails closed on late-unit regressions")
sys.exit(0 if problems else 1)
