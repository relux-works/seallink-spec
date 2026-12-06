"""Shared helper: load security-conformance cases once and run them through the reference harness
(tools/build_security_suite.execute_security_case), exactly as speclint/mutation_audit do."""
from __future__ import annotations
import copy, json, sys
from pathlib import Path
ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402

_CASES = None
def cases() -> dict:
    global _CASES
    if _CASES is None:
        d = json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))
        _CASES = {c["id"]: c for c in d["cases"]}
    return _CASES

def run(case: dict) -> tuple:
    c = case
    if c.get("module") == "core" and "enabled_modules" not in c.get("inputs", {}):
        c = {**c, "inputs": {**c["inputs"], "enabled_modules": ["core"]}}
    return bss.execute_security_case(c, require_jsonschema=True)

def variant(cid: str, fn) -> tuple:
    c = copy.deepcopy(cases()[cid]); fn(c); return run(c)
