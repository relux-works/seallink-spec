"""Shared helpers for slice-C PoCs (draft.27 cold pre-rc1 audit). Run every PoC with: <python3.12> -I <poc.py>.

Repo root defaults to the private detached worktree at tag v1.0.0-draft.27; override with SEALLINK_ROOT.
"""
from __future__ import annotations

import copy
import json
import os
import sys

ROOT = os.environ.get("SEALLINK_ROOT", "/home/agent/seallink-spec-d27-cold-ced2a8-c")
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)
os.chdir(ROOT)

SHARDS = {
    1: "vectors/security-conformance-01-wire-identity-origin.json",
    2: "vectors/security-conformance-02-logs-contracts-spv.json",
    3: "vectors/security-conformance-03-grants-sessions-modules.json",
}
_cache: dict[int, dict] = {}


def load_shard(n: int) -> dict:
    if n not in _cache:
        with open(os.path.join(ROOT, SHARDS[n]), encoding="utf-8") as fh:
            _cache[n] = json.load(fh)
    return _cache[n]


def load_case(case_id: str, shard: int | None = None) -> dict:
    for n in ([shard] if shard else [1, 2, 3]):
        for c in load_shard(n)["cases"]:
            if c.get("id") == case_id:
                return copy.deepcopy(c)
    raise KeyError(case_id)


def run(case: dict) -> tuple[str, str | None]:
    import build_security_suite as bss

    return tuple(bss.execute_security_case(case))  # type: ignore[return-value]


def result(confirmed: bool, msg: str = "") -> None:
    if msg:
        print(msg)
    print("RESULT: CONFIRMED" if confirmed else "RESULT: REFUTED")


def install_mutant(old, new=None) -> None:
    """Load tools/seallink_verifier.py with exact textual replacement(s) as module `seallink_verifier`.

    `old` is either one anchor string (with `new`) or a list of (old, new) pairs; every anchor must match exactly once.
    Must be called in a fresh interpreter BEFORE importing build_security_suite / seallink_verifier.
    """
    import types

    pairs = [(old, new)] if isinstance(old, str) else list(old)
    path = os.path.join(TOOLS, "seallink_verifier.py")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    for o, n in pairs:
        if src.count(o) != 1:
            raise SystemExit(f"mutation anchor not unique/found ({src.count(o)} hits): {o!r}")
        src = src.replace(o, n)
    mod = types.ModuleType("seallink_verifier")
    mod.__file__ = path
    sys.modules["seallink_verifier"] = mod
    exec(compile(src, path, "exec"), mod.__dict__)


def run_variants(script: str, variants: list[str]) -> dict[str, dict]:
    """Re-run `script --variant <v>` in fresh isolated interpreters; each prints one JSON line prefixed 'VARIANT_JSON '."""
    import subprocess

    out: dict[str, dict] = {}
    for v in variants:
        p = subprocess.run([sys.executable, "-I", script, "--variant", v], capture_output=True, text=True, check=False)
        line = next((ln for ln in p.stdout.splitlines() if ln.startswith("VARIANT_JSON ")), None)
        if line is None:
            raise SystemExit(f"variant {v} failed:\n{p.stdout}\n{p.stderr}")
        out[v] = json.loads(line[len("VARIANT_JSON "):])
    return out
