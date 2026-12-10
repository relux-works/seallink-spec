"""X2 carry-over helper: in-process replacement for the draft.24 lead's portable-NDJSON neutralization runs.

`portable_exec_rows(repo)` executes, through tools/speclint.py's own executor (`execute_traces_and_matrix`, no mutation
tests, require_jsonschema=True), every row that depends on the reference verifier's admission logic: trace-01..04, the
refusal-coverage matrix and all S=3 security-conformance shards (speclint's core `enabled_modules` injection included).
It returns {row_id: (ok, verdict, refusal)}. Call it with and without an in-memory patch of the reference to see which
canonical rows (if any) a neutralized fix flips. It does not run the full speclint, mutation_audit or direct-suite rows.
"""
from __future__ import annotations

import glob
import json
import os
import sys


def portable_exec_rows(repo: str) -> dict[str, tuple[bool, str, str | None]]:
    tools = os.path.join(repo, "tools")
    if tools not in sys.path:
        sys.path.insert(0, tools)
    import speclint  # noqa: E402
    vectors = {}
    for p in sorted(glob.glob(os.path.join(repo, "vectors", "*.json"))):
        name = os.path.basename(p)
        if name == "security-conformance.json":  # X2 compat merged file: not a pinned suite
            continue
        if name.startswith("trace-") or name.startswith("security-conformance-0") or name == "refusal-coverage-matrix.json":
            with open(p, encoding="utf-8") as fh:
                vectors[name] = json.load(fh)
    rows: list[dict] = []
    errors: list[str] = []
    speclint.execute_traces_and_matrix(vectors, set(), True, errors, include_mutation_tests=False, ndjson_rows=rows,
                                       single_suite_mode=True)
    return {f"{r['suite']}#{r['id']}" if 'suite' in r else r['id']: (r["ok"], r.get("verdict"), r.get("refusal_code")) for r in rows}


def flipped(rows: dict) -> list[str]:
    return sorted(k for k, v in rows.items() if not v[0])
