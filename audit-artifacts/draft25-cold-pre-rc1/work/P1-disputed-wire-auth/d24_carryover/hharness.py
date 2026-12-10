"""Shared helpers for slice-H PoCs: load selected security-conformance cases once, run them through the reference."""
from __future__ import annotations
import copy, json, os, sys
from pathlib import Path
ROOT = Path(os.environ.get("P1_CHECKOUT","/home/agent/seallink-spec-d25-cold-1fd89b-p1"))
HERE = Path(__file__).resolve().parent
os.chdir(ROOT)
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix  # noqa: E402,F401
import build_security_suite as bss  # noqa: E402

_CACHE: dict[str, dict] | None = None


def load_cases(ids: list[str]) -> dict[str, dict]:
    """Parse vectors/security-conformance.json once and return deep copies of the requested cases."""
    global _CACHE
    if _CACHE is None:
        _CACHE = {}
        for shp in sorted((ROOT / "vectors").glob("security-conformance-0*.json")):
            with open(shp, "rb") as f:
                data = json.load(f)
            _CACHE.update({c["id"]: c for c in data["cases"]})
    out = {}
    for i in ids:
        if i not in _CACHE:
            raise KeyError(i)
        out[i] = copy.deepcopy(_CACHE[i])
    return out


def run(case: dict) -> tuple[str, str | None]:
    c = copy.deepcopy(case)
    return bss.execute_security_case(c)


def expected(case: dict) -> tuple[str, str | None]:
    return case["expected_verdict"], case["expected_refusal"]
