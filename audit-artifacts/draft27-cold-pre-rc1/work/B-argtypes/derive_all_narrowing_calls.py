#!/usr/bin/env python3
"""Derivability sweep: run pinned suites through the reference harness, intercept EVERY
seallink_ref.narrows_predicate(child, parent, arg_type) call actually made while producing the pinned
verdicts, and re-decide each call with the blind prose-only algebra (blind_prose_algebra.narrows, written
from SPEC-01 §6.2 alone).  Also re-checks every case verdict against its pinned expectation.

Usage: derive_all_narrowing_calls.py [S3|S1|S2|MATRIX ...]   (default: S3 MATRIX)
RESULT: CONFIRMED when 0 call-level disagreements and 0 verdict mismatches.
"""
from __future__ import annotations

import collections
import copy
import importlib.util
import json
import os
import sys
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-b")
sys.path.insert(0, os.path.join(WT, "tools"))
os.chdir(WT)
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

spec = importlib.util.spec_from_file_location("blind", os.path.join(HERE, "blind_prose_algebra.py"))
blind = importlib.util.module_from_spec(spec)
_stdout = sys.stdout
sys.stdout = open(os.devnull, "w")
spec.loader.exec_module(blind)  # module prints its own row check; silence it
sys.stdout = _stdout

SUITES = {
    "S1": "vectors/security-conformance-01-wire-identity-origin.json",
    "S2": "vectors/security-conformance-02-logs-contracts-spv.json",
    "S3": "vectors/security-conformance-03-grants-sessions-modules.json",
    "MATRIX": "vectors/refusal-coverage-matrix.json",
}
orig = sl.narrows_predicate
calls = collections.Counter()
dis = []
cur = {"id": None}


def spy(child, parent, *, arg_type="string"):
    r = orig(child, parent, arg_type=arg_type)
    b = blind.narrows(child, parent, arg_type)
    key = (json.dumps(child, sort_keys=True), json.dumps(parent, sort_keys=True), arg_type)
    calls[key] += 1
    if r != b:
        dis.append((cur["id"], key, r, b))
    return r


sl.narrows_predicate = spy
sel = sys.argv[1:] or ["S3", "MATRIX"]
mism = []
ncases = 0
for s in sel:
    t = time.time()
    doc = json.load(open(os.path.join(WT, SUITES[s])))
    for c in doc["cases"]:
        cur["id"] = f"{s}:{c.get('id') or c.get('code')}"
        ncases += 1
        if s == "MATRIX":
            got = rm.execute_matrix_case(copy.deepcopy(c))
            exp = c.get("expected_refusal")
            if got != exp:
                mism.append((cur["id"], exp, got))
        else:
            got = bss.execute_security_case(copy.deepcopy(c))
            exp = (c["expected_verdict"], c["expected_refusal"])
            if tuple(got) != exp:
                mism.append((cur["id"], exp, got))
    print(f"{s}: {len(doc['cases'])} cases in {time.time() - t:.0f}s")
sl.narrows_predicate = orig
ops = collections.Counter()
for (c, p, at), n in calls.items():
    ops[(next(iter(json.loads(p))), next(iter(json.loads(c))), at)] += n
print("cases run:", ncases, "| distinct narrows_predicate calls:", len(calls), "| total calls:", sum(calls.values()))
print("(parent_op, child_op, arg_type) call histogram:", json.dumps(sorted([[*k, v] for k, v in ops.items()])))
print("call-level disagreements blind-prose vs reference:", len(dis))
for d in dis[:20]:
    print("  DIS", d)
print("case verdict mismatches vs pinned:", len(mism))
for m in mism[:20]:
    print("  MISMATCH", m)
print("RESULT: CONFIRMED" if (not dis and not mism) else "RESULT: REFUTED")
