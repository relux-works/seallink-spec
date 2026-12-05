#!/usr/bin/env python3
"""Slice D -- reference-verifier oracle used ONLY to judge whether a physical defect is load-bearing
(i.e. whether the published expected verdict depends on it). It imports tools/build_security_suite.py and
tools/build_refusal_matrix.py exactly the way speclint.py's verify_all_vectors() does (core cases get
enabled_modules=["core"]). It never reads or trusts speclint's Physical-Consistency Gate.
NOTE (clean-room gap marker): using the reference here is itself evidence that the corpus does not let a reader
decide these outcomes without code."""
from __future__ import annotations

import copy
import io
import contextlib
import pathlib
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools"))
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as sec  # noqa: E402


def run_sec(case: dict[str, Any]) -> tuple[str, str | None]:
    run_case = case
    if case.get("module") == "core" and "enabled_modules" not in case.get("inputs", {}):
        run_case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            return sec.execute_security_case(copy.deepcopy(run_case), require_jsonschema=True)
    except Exception as exc:  # report, never crash the experiment
        return "EXCEPTION", f"{type(exc).__name__}: {str(exc)[:120]}"


def run_mat(case: dict[str, Any]) -> tuple[str, str | None]:
    run_case = case
    if case.get("module") == "core" and "enabled_modules" not in case.get("inputs", {}):
        run_case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            got = rm.execute_matrix_case(copy.deepcopy(run_case), require_jsonschema=True)
        return ("REFUSE" if got else "ADMIT"), got
    except Exception as exc:
        return "EXCEPTION", f"{type(exc).__name__}: {str(exc)[:120]}"
