"""Shared helpers for slice P1 PoCs (SealLink v1.0.0-draft.25 @ 93eb597).

Checkout path: argv[1] if given, else $P1_CHECKOUT, else the slice's private worktree.
Cases are addressed as (shard, line) exactly like the peer reports (S1:1212 = line 1212 of shard 01).
"""
from __future__ import annotations

import copy
import json
import os
import sys
import types
from pathlib import Path

DEFAULT_CHECKOUT = "/home/agent/seallink-spec-d25-cold-1fd89b-p1"
SHARDS = {
    "S1": "security-conformance-01-wire-identity-origin.json",
    "S2": "security-conformance-02-logs-contracts-spv.json",
    "S3": "security-conformance-03-grants-sessions-modules.json",
}


def checkout() -> Path:
    if len(sys.argv) > 1 and sys.argv[1]:
        return Path(sys.argv[1]).resolve()
    return Path(os.environ.get("P1_CHECKOUT", DEFAULT_CHECKOUT)).resolve()


ROOT = checkout()
if not (ROOT / "tools" / "seallink_verifier.py").is_file():
    print(f"ERROR: {ROOT} is not a seallink-spec checkout")
    print("RESULT: ERROR bad checkout")
    sys.exit(2)
os.environ.setdefault("SEALLINK_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

_LINES: dict[str, list[str]] = {}


def shard_lines(tag: str) -> list[str]:
    if tag not in _LINES:
        _LINES[tag] = (ROOT / "vectors" / SHARDS[tag]).read_text(encoding="utf-8").split("\n")
    return _LINES[tag]


def case_at(tag: str, line: int, expect_id: str | None = None) -> dict:
    raw = shard_lines(tag)[line - 1].strip().rstrip(",")
    c = json.loads(raw)
    if expect_id is not None and c["id"] != expect_id:
        raise SystemExit(f"ERROR: {tag}:{line} is {c['id']!r}, expected {expect_id!r}")
    return c


def all_cases(tag: str) -> list[tuple[int, dict]]:
    out = []
    for i, l in enumerate(shard_lines(tag), 1):
        s = l.strip().rstrip(",")
        if s.startswith('{"') and '"id":' in s:
            try:
                out.append((i, json.loads(s)))
            except ValueError:
                pass
    return out


def text_line(rel: str, needle: str) -> tuple[int, str]:
    """Return (1-based line, line text) of the first line of `rel` containing `needle`; abort if absent."""
    for i, l in enumerate((ROOT / rel).read_text(encoding="utf-8").split("\n"), 1):
        if needle in l:
            return i, l
    raise SystemExit(f"ERROR: anchor not found in {rel}: {needle!r}")


def quote(rel: str, needle: str, width: int = 120) -> int:
    n, l = text_line(rel, needle)
    p = l.find(needle)
    lo = max(0, p - 20)
    print(f"  {rel}:{n}: ...{l[lo:p + len(needle) + width].strip()}...")
    return n


_BSS = None


def bss():
    global _BSS
    if _BSS is None:
        import build_security_suite as b  # noqa: E402
        _BSS = b
    return _BSS


def run_case(case: dict) -> tuple[str, str | None]:
    return bss().execute_security_case(copy.deepcopy(case))


def load_patched_reference(replacements: list[tuple[str, str]]):
    """Load tools/seallink_verifier.py with exact single-occurrence source replacements, in memory only.
    Must be called BEFORE bss()/run_case. Never touches the checkout."""
    if _BSS is not None or "seallink_verifier" in sys.modules:
        raise RuntimeError("patch must be applied before the reference is imported")
    path = ROOT / "tools" / "seallink_verifier.py"
    src = path.read_text(encoding="utf-8")
    for old, new in replacements:
        cnt = src.count(old)
        if cnt != 1:
            raise SystemExit(f"ERROR: patch anchor occurs {cnt}x (need 1): {old[:80]!r}")
        src = src.replace(old, new)
    mod = types.ModuleType("seallink_verifier")
    mod.__file__ = str(path)
    sys.modules["seallink_verifier"] = mod
    exec(compile(src, str(path), "exec"), mod.__dict__)
    return mod


def finish(confirmed: bool, msg: str) -> None:
    print(f"RESULT: {'CONFIRMED' if confirmed else 'NOT-CONFIRMED'} {msg}")
    sys.exit(0 if confirmed else 1)


def guard(fn):
    try:
        fn()
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: ERROR {type(exc).__name__}: {exc}")
        sys.exit(2)
