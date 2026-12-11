"""Shared helpers for D1 PoCs (draft.27 cold pre-rc1 audit, slice D1).

Run every PoC with the pinned interpreter in isolated mode, e.g.:
  /home/agent/seallink-spec-d27-cold-ced2a8-env/v312/bin/python -I poc_xxx.py
The worktree (detached at v1.0.0-draft.27 / bff3788) is put on sys.path explicitly.
"""
from __future__ import annotations

import copy
import json
import os
import sys

WT = os.environ.get("SL_WORKTREE", "/home/agent/seallink-spec-d27-cold-ced2a8-d")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(WT, "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402

SHARDS = {
    "S1": "vectors/security-conformance-01-wire-identity-origin.json",
    "S2": "vectors/security-conformance-02-logs-contracts-spv.json",
    "S3": "vectors/security-conformance-03-grants-sessions-modules.json",
}
_CACHE: dict[str, list] = {}


def load(shard: str) -> list:
    if shard not in _CACHE:
        with open(os.path.join(WT, SHARDS[shard]), encoding="utf-8") as fh:
            _CACHE[shard] = json.load(fh)["cases"]
    return _CACHE[shard]


def case(shard: str, cid: str) -> tuple[int, dict]:
    for i, c in enumerate(load(shard)):
        if c.get("id") == cid:
            return i, copy.deepcopy(c)
    raise KeyError(f"{shard}:{cid} not found")


def run(c: dict) -> tuple[str, str | None]:
    """Execute through the reference security-case executor (never reads expected_*)."""
    return bss.execute_security_case(copy.deepcopy(c))


def line_of(path: str, needle: str) -> int:
    with open(os.path.join(WT, path), encoding="utf-8") as fh:
        for n, ln in enumerate(fh, 1):
            if needle in ln:
                return n
    return -1


def text_has(path: str, needle: str, line: int | None = None) -> bool:
    with open(os.path.join(WT, path), encoding="utf-8") as fh:
        lines = fh.read().split("\n")
    if line is None:
        return any(needle in ln for ln in lines)
    return needle in lines[line - 1]


def verdict(confirmed: bool, why: str) -> None:
    print(("RESULT: CONFIRMED" if confirmed else "RESULT: REFUTED") + " -- " + why)


def _read_push(b: bytes, i: int) -> tuple[bytes, int]:
    op = b[i]
    if op < 0x4C:
        return b[i + 1:i + 1 + op], i + 1 + op
    if op == 0x4C:
        n = b[i + 1]
        return b[i + 2:i + 2 + n], i + 2 + n
    if op == 0x4D:
        n = int.from_bytes(b[i + 1:i + 3], "little")
        return b[i + 3:i + 3 + n], i + 3 + n
    raise ValueError("unsupported push")


def _push(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + n.to_bytes(2, "little") + data


def set_name_value(chain: dict, name: str, upd_index: int, mutate) -> None:
    """Rewrite the JSON value of names[name].updates[upd_index] (OP_NAME_UPDATE script) via mutate(dict)->dict.
    Patches the update's output_script_hex and any tx output / prevout carrying the same script."""
    u = chain["names"][name]["updates"][upd_index]
    old = u["output_script_hex"]
    b = bytes.fromhex(old)
    assert b[0] == 0x53, "only OP_NAME_UPDATE supported"
    nm, i = _read_push(b, 1)
    val, j = _read_push(b, i)
    new_val = json.dumps(mutate(json.loads(val.decode())), separators=(",", ":"), sort_keys=True).encode()
    new = (b[:1] + _push(nm) + _push(new_val) + b[j:]).hex()
    s = json.dumps(chain).replace(old, new)
    chain.clear()
    chain.update(json.loads(s))
