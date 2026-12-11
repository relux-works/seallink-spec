"""Shared helpers for D2 PoCs (draft.27 cold pre-rc1 audit, slice D2).

Run every PoC with:
  /home/agent/seallink-spec-d27-cold-ced2a8-env/v312/bin/python -I <poc>.py
The worktree under audit is detached at v1.0.0-draft.27 (bff3788).
"""
from __future__ import annotations

import copy
import json
import os
import sys

WT = os.environ.get("D2_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-d2")
sys.path.insert(0, os.path.join(WT, "tools"))

SHARDS = {
    1: "security-conformance-01-wire-identity-origin.json",
    2: "security-conformance-02-logs-contracts-spv.json",
    3: "security-conformance-03-grants-sessions-modules.json",
}
_cache: dict[int, dict] = {}


def shard(n: int) -> dict:
    if n not in _cache:
        with open(os.path.join(WT, "vectors", SHARDS[n]), encoding="utf-8") as f:
            _cache[n] = json.load(f)
    return _cache[n]


def case(n: int, cid: str) -> dict:
    for c in shard(n)["cases"]:
        if c["id"] == cid:
            return c
    raise KeyError(cid)


def run(c: dict):
    import build_security_suite as bss  # noqa: E402

    return bss.execute_security_case(copy.deepcopy(c))


def pinned(c: dict):
    return c["expected_verdict"], c["expected_refusal"]


def text_line(rel: str, ln: int) -> str:
    with open(os.path.join(WT, rel), encoding="utf-8") as f:
        return f.read().split("\n")[ln - 1]


def assert_text(rel: str, ln: int, needle: str) -> None:
    t = text_line(rel, ln)
    if needle not in t:
        raise SystemExit(f"anchor drift: {rel}:{ln} lacks {needle!r}")


def verdict(confirmed: bool, msg: str = "") -> None:
    print(("RESULT: CONFIRMED" if confirmed else "RESULT: REFUTED") + (f" -- {msg}" if msg else ""))
