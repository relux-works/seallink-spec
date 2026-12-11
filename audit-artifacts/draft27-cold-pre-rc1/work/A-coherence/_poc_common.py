"""Shared helpers for slice-A PoCs (load pinned vectors once, run rows through the reference executor)."""
from __future__ import annotations

import copy
import json
import os
import sys

WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-a")
sys.path.insert(0, os.path.join(WT, "tools"))
os.chdir(WT)

import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402

SHARDS = {
    "S1": "security-conformance-01-wire-identity-origin.json",
    "S2": "security-conformance-02-logs-contracts-spv.json",
    "S3": "security-conformance-03-grants-sessions-modules.json",
    "MX": "refusal-coverage-matrix.json",
}
_docs: dict[str, dict] = {}


def load(short: str) -> dict:
    if short not in _docs:
        with open(os.path.join(os.environ.get("SEALLINK_VECTORS", os.path.join(WT, "vectors")), SHARDS[short]), "rb") as f:
            _docs[short] = json.load(f)
    return _docs[short]


def case_at(short: str, line: int) -> dict:
    """Shards hold one case per line starting at line 7."""
    c = load(short)["cases"][line - 7]
    return copy.deepcopy(c)


def case_by_id(short: str, cid: str) -> tuple[int, dict]:
    for i, c in enumerate(load(short)["cases"]):
        if c.get("id") == cid:
            return i + 7, copy.deepcopy(c)
    raise KeyError(cid)


def run(case: dict) -> tuple[str, str | None]:
    """Mirror speclint.verify_all_vectors: core rows without enabled_modules run with enabled_modules=["core"]."""
    if case.get("module") == "core" and "enabled_modules" not in case.get("inputs", {}):
        case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
    try:
        return bss.execute_security_case(copy.deepcopy(case))
    except Exception as e:  # pragma: no cover - surfaced as a distinct outcome
        return "EXCEPTION", f"{type(e).__name__}: {str(e)[:120]}"


def expected(case: dict) -> tuple[str, str | None]:
    return case.get("expected_verdict"), case.get("expected_refusal")
