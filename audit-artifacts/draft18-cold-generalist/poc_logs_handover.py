#!/usr/bin/env python3
"""Inspect the cold trust-anchor contract and profile the published positive 65th rollover.

Run with Python 3.10+ and the repository's CI requirements installed.
No checkpoint, journal entry, chain, or policy in the case is changed.
"""
import ast
import inspect
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from build_security_suite import execute_security_case
from seallink_verifier import Tier1Verifier


def main():
    source = (ROOT / "tools/seallink_verifier.py").read_text()
    verifier = next(n for n in ast.parse(source).body if isinstance(n, ast.ClassDef)
                    and n.name == "Tier1Verifier")
    check = next(n for n in verifier.body if isinstance(n, ast.FunctionDef) and n.name == "verify_log_checkpoint")
    cold_call = next(n for n in ast.walk(check) if isinstance(n, ast.Call)
                     and isinstance(n.func, ast.Attribute)
                     and n.func.attr == "_authenticate_predecessor_chain")
    pin_uses = sorted(n.lineno for n in ast.walk(check) if isinstance(n, ast.Name)
                      and n.id == "expected_log_id")
    walker = Tier1Verifier._authenticate_predecessor_chain
    params = inspect.signature(walker).parameters
    print("cold walker accepts expected_log_id:", "expected_log_id" in params)
    print("predecessor authentication line:", cold_call.lineno)
    print("pin check lines:", sorted(set(pin_uses)))

    suite = json.loads((ROOT / "vectors/security-conformance.json").read_text())
    case = next(c for c in suite["cases"] if c["id"] == "d18-dec3-65th-stateful-handover-o1-admit")
    count = 0

    def profile(frame, event, method):
        nonlocal count
        if frame.f_code is walker.__code__ and event == "c_call":
            if method.__name__ == "get" and method.__self__ is frame.f_locals["journal"].log_heads:
                count += 1

    sys.setprofile(profile)
    try:
        verdict = execute_security_case(case)
    finally:
        sys.setprofile(None)
    print("case:", case["id"])
    print("expected:", (case["expected_verdict"], case["expected_refusal"]), "actual:", verdict)
    print("terminal entries supplied:", len(case["inputs"]["journal"]["initial_entries"]))
    print("persisted ancestor lookups in authentication:", count)
    assert verdict == (case["expected_verdict"], case["expected_refusal"])


if __name__ == "__main__":
    main()
