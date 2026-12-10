"""Shared helpers for slice X2 (draft.25 cold pre-rc1, white-box red team) PoCs.

Checkout path: sys.argv[1] if given, else env X2_CHECKOUT, else the slice's default worktree.
All PoCs: final stdout line `RESULT: CONFIRMED ...` (exit 0) / `RESULT: NOT-CONFIRMED ...` (exit 1); exit 2 on error.
"""
from __future__ import annotations

import contextlib
import copy
import glob
import json
import os
import sys
import traceback
from typing import Any

DEFAULT_CK = "/home/agent/seallink-spec-d25-cold-1fd89b-x2"
CK = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]) else os.environ.get("X2_CHECKOUT", DEFAULT_CK)
TOOLS = os.path.join(CK, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)
os.chdir(CK)

_CASES: dict[str, dict[str, Any]] | None = None
_SHARD: dict[str, str] = {}


def shard_files() -> list[str]:
    return sorted(glob.glob(os.path.join(CK, "vectors", "security-conformance-0*.json")))


def cases() -> dict[str, dict[str, Any]]:
    global _CASES
    if _CASES is None:
        _CASES = {}
        for f in shard_files():
            with open(f, "rb") as fh:
                d = json.load(fh)
            for c in d["cases"]:
                _CASES[c["id"]] = c
                _SHARD[c["id"]] = os.path.basename(f)
    return _CASES


def case(cid: str) -> dict[str, Any]:
    return copy.deepcopy(cases()[cid])


def shard_of(cid: str) -> str:
    cases()
    return _SHARD[cid]


_MODS = None


def mods():
    global _MODS
    if _MODS is None:
        import seallink_ref as sl  # noqa
        import seallink_verifier as sv  # noqa
        import build_refusal_matrix as rm  # noqa
        import build_security_suite as bss  # noqa
        _MODS = (bss, sv, sl, rm)
    return _MODS


def run(c: dict[str, Any]) -> tuple[str, str | None]:
    bss = mods()[0]
    try:
        return bss.execute_security_case(copy.deepcopy(c))
    except Exception as e:  # noqa
        return "EXC", f"{type(e).__name__}: {e}"[:200]


def text_line(rel: str, needle: str) -> int:
    with open(os.path.join(CK, rel), encoding="utf-8") as fh:
        for i, ln in enumerate(fh, 1):
            if needle in ln:
                return i
    return -1


def quote(rel: str, needle: str, ctx: int = 160) -> str:
    with open(os.path.join(CK, rel), encoding="utf-8") as fh:
        for i, ln in enumerate(fh, 1):
            j = ln.find(needle)
            if j >= 0:
                a = max(0, j - ctx // 4)
                return f"{rel}:{i}: …{ln[a:j + len(needle) + ctx].strip()}…"
    return f"{rel}: [ABSENT] {needle!r}"


@contextlib.contextmanager
def patched(obj: Any, name: str, new: Any):
    old = getattr(obj, name)
    setattr(obj, name, new)
    try:
        yield old
    finally:
        setattr(obj, name, old)


class AppendTap:
    """Record every FencedJournal.append made while active (kind + nearest verifier frame)."""

    def __init__(self):
        self.calls: list[tuple[str, str]] = []

    def __enter__(self):
        sv = mods()[1]
        self._orig = sv.FencedJournal.append
        tap = self

        def _app(jself, kind, body, **kw):
            st = traceback.extract_stack(limit=12)
            fr = [f"{s.name}:{s.lineno}" for s in st if s.filename.endswith("seallink_verifier.py") and s.name not in ("_app", "append", "_append_journal_checked", "_record_closure_checked", "record_closure")]
            tap.calls.append((kind, fr[-1] if fr else "?", tuple(fr[-4:])))
            return tap._orig(jself, kind, body, **kw)

        sv.FencedJournal.append = _app
        return self

    def __exit__(self, *a):
        mods()[1].FencedJournal.append = self._orig


def result(ok: bool, msg: str) -> None:
    print(("RESULT: CONFIRMED " if ok else "RESULT: NOT-CONFIRMED ") + msg)
    sys.exit(0 if ok else 1)


def main_guard(fn):
    try:
        fn()
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        print("RESULT: NOT-CONFIRMED error (exception)")
        sys.exit(2)
