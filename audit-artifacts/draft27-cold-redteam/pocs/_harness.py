"""Shared PoC harness for the draft.27 cold red-team audit (Phase 2).

Drives cases through the UNMODIFIED reference verifier at tools/ via
build_security_suite.execute_security_case (the same path speclint/CI use),
with strict Draft 2020-12 JSON Schema validation (require_jsonschema=True).
Never edits any repository file. Every PoC imports this module.
"""
from __future__ import annotations

import copy
import functools
import json
import os
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
TOOLS = os.path.join(REPO, "tools")
VECTORS = os.path.join(REPO, "vectors")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

SUITES = [
    "security-conformance-01-wire-identity-origin.json",
    "security-conformance-02-logs-contracts-spv.json",
    "security-conformance-03-grants-sessions-modules.json",
    "refusal-coverage-matrix.json",
]


@functools.lru_cache(maxsize=None)
def _suite(name: str) -> dict:
    with open(os.path.join(VECTORS, name), encoding="utf-8") as f:
        return json.load(f)


@functools.lru_cache(maxsize=None)
def _index() -> dict:
    idx = {}
    for s in SUITES:
        d = _suite(s)
        for c in d.get("cases") or d.get("vectors") or []:
            cid = c.get("id") or ("matrix:" + c.get("code", "?"))
            idx[cid] = (s, c)
    return idx


def case(case_id: str) -> dict:
    """Deep copy of a published vector case by id (fixture source)."""
    return copy.deepcopy(_index()[case_id][1])


def find(pred, limit: int = 50) -> list[dict]:
    out = []
    for _sid, (s, c) in _index().items():
        if pred(c):
            out.append(copy.deepcopy(c))
            if len(out) >= limit:
                break
    return out


def run(c: dict) -> tuple[str, str | None]:
    """Run one case through the unmodified reference Tier1Verifier (strict jsonschema)."""
    return bss.execute_security_case(c, require_jsonschema=True)


class Result:
    def __init__(self, poc_id: str):
        self.poc_id = poc_id
        self.ok = True
        self.lines = []

    def check(self, label: str, got, want) -> bool:
        good = got == want
        self.ok &= good
        self.lines.append(f"  [{'PASS' if good else 'FAIL'}] {label}: got={got} want={want}")
        return good

    def note(self, s: str) -> None:
        self.lines.append(f"  - {s}")

    def finish(self, verdict_if_ok: str) -> None:
        print(f"== {self.poc_id}")
        for l in self.lines:
            print(l)
        print(f"RESULT {self.poc_id}: {verdict_if_ok if self.ok else 'NOT REPRODUCED'}")
        sys.exit(0 if self.ok else 1)
