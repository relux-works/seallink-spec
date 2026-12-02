#!/usr/bin/env python3
"""PoC: the normative runner contract (vectors/RUNNERS.md §6, "Status: decided") instructs clean-room
runners to assert trace fields that do not exist in the published trace vectors, and the reference oracle
(tools/speclint.py::execute_traces_and_matrix) never asserts them either.

Checks performed (all read-only):
  1. RUNNERS.md §6.1 requires asserting the resulting journal head commitment `expected_journal_commitment`
     for trace-01 -> count occurrences of that key in every trace vector.
  2. RUNNERS.md §6.2 requires asserting `expected_active_name` (and `expected_active_recovery_seal`) for
     trace-02 name_recovery_positive_traces[] -> count occurrences.
  3. RUNNERS.md header still declares `1.0.0-draft.17` while every other artifact is `1.0.0-draft.18`.
  4. RUNNERS.md §1 says security-conformance.json uses 42 runners; count the distinct runners actually used.
  5. The reference oracle never references `expected_journal_commitment` / `expected_active_name`.

Usage: python3 poc_runners_trace_contract_fields.py --repo <checkout of 4522c4b>
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


def count_key(node, key: str) -> int:
    if isinstance(node, dict):
        return sum((1 if k == key else 0) + count_key(v, key) for k, v in node.items())
    if isinstance(node, list):
        return sum(count_key(x, key) for x in node)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
    repo = Path(ap.parse_args().repo)
    runners = (repo / "vectors" / "RUNNERS.md").read_text(encoding="utf-8")
    speclint = (repo / "tools" / "speclint.py").read_text(encoding="utf-8")
    traces = sorted((repo / "vectors").glob("trace-0*.json"))
    problems = 0
    for key, section in (("expected_journal_commitment", "§6.1"), ("expected_active_name", "§6.2")):
        line_no = next((i for i, ln in enumerate(runners.splitlines(), 1) if key in ln), None)
        counts = {t.name: count_key(json.loads(t.read_text(encoding="utf-8")), key) for t in traces}
        in_oracle = key in speclint
        print(f"RUNNERS.md{section} line {line_no} requires asserting `{key}`; occurrences in vectors: {counts}; "
              f"referenced by speclint oracle: {in_oracle}")
        if line_no and sum(counts.values()) == 0:
            problems += 1
    hdr = re.search(r"Version:\*\* `([^`]+)`", runners)
    print(f"RUNNERS.md declared version: {hdr.group(1) if hdr else None} (spec/ and registry/ are 1.0.0-draft.18)")
    if hdr and hdr.group(1) != "1.0.0-draft.18":
        problems += 1
    sec = json.loads((repo / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    used = sorted({c["runner"] for c in sec["cases"]})
    m = re.search(r"\(`(\d+)` runners; validated by `schemas/runner-contract.schema.json#/\$defs/SecurityConformanceDocument", runners)
    print(f"RUNNERS.md §1 claims {m.group(1) if m else '?'} security runners; distinct runners used: {len(used)}")
    if m and int(m.group(1)) != len(used):
        problems += 1
    print(f"RESULT: {'CONFIRMED' if problems else 'NOT CONFIRMED'} {problems} runner-contract vs vector mismatches "
          "(contract fields absent from vectors / stale version / runner count)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
