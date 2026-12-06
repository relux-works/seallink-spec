#!/usr/bin/env python3
"""Slice D (draft.23, clean-room; adapted from the draft.22 slice-D primitives) -- written strictly from the normative corpus:
  * SPEC-02 §3.1 ScriptPolicy compilation table (key / multisig / branch templates, BranchKeySpec, CScriptNum <D>)
  * SPEC-02 §3.2 nc28.0 CNameScript consensus prefix grammar (draft.23 D23-FIX-04: (OP_DROP|OP_2DROP|OP_NOP)+ = ANY
    non-empty run, OP_NOP-only accepted) + standard witness-program / bare-multisig exclusion
  * SPEC-02 §5.2 SLNK OP_RETURN outer envelope
  * vectors/RUNNERS.md §6 RFC 7396 chain_patch merge semantics
No import from tools/ and no reading of implementation code."""
from __future__ import annotations

import copy
import hashlib
from typing import Any, Optional

OP_NAME_NEW, OP_NAME_FIRSTUPDATE, OP_NAME_UPDATE = 0x51, 0x52, 0x53
OP_DROP, OP_2DROP, OP_NOP = 0x75, 0x6D, 0x61
NAME_OPS = {OP_NAME_NEW: ("NAME_NEW", 1), OP_NAME_FIRSTUPDATE: ("NAME_FIRSTUPDATE", 3), OP_NAME_UPDATE: ("NAME_UPDATE", 2)}
NAMECOIN_TX_VERSION = 0x7100


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hash160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


# ----------------------------------------------------------------------------- script helpers
def _read_push(s: bytes, i: int) -> Optional[tuple[bytes, int]]:
    """Consensus data push 0x00..0x4e at s[i]; returns (data, next_index) or None (truncated / not a push)."""
    if i >= len(s):
        return None
    op = s[i]
    if op == 0x00:
        return b"", i + 1
    if 0x01 <= op <= 0x4B:
        n, j = op, i + 1
    elif op == 0x4C:
        if i + 2 > len(s):
            return None
        n, j = s[i + 1], i + 2
    elif op == 0x4D:
        if i + 3 > len(s):
            return None
        n, j = int.from_bytes(s[i + 1:i + 3], "little"), i + 3
    elif op == 0x4E:
        if i + 5 > len(s):
            return None
        n, j = int.from_bytes(s[i + 1:i + 5], "little"), i + 5
    else:
        return None
    if j + n > len(s):
        return None
    return s[j:j + n], j + n


def is_std_witness_program(spk: bytes) -> bool:
    """SPEC-02 §3.2 exclusion: len == 2 + spk[1], spk[0] == 0x00 or 0x51..0x60, 2 <= spk[1] <= 40."""
    return (len(spk) >= 2 and (spk[0] == 0x00 or 0x51 <= spk[0] <= 0x60) and 2 <= spk[1] <= 40
            and len(spk) == 2 + spk[1])


def is_bare_multisig(spk: bytes) -> bool:
    """SPEC-02 §3.2 exclusion: OP_1..OP_3 <pks> OP_N OP_CHECKMULTISIG."""
    if len(spk) < 3 or not (0x51 <= spk[0] <= 0x53) or spk[-1] != 0xAE or not (0x51 <= spk[-2] <= 0x60):
        return False
    i, n = 1, 0
    while i < len(spk) - 2:
        if spk[i] not in (0x21, 0x41):
            return False
        i += 1 + spk[i]
        n += 1
    return i == len(spk) - 2 and n == spk[-2] - 0x50 and n >= spk[0] - 0x50


def parse_name_script(spk_hex: str) -> Optional[dict]:
    """nc28.0 CNameScript prefix grammar per SPEC-02 §3.2:
       <OP_NAME_*> <push>{N} (OP_DROP|OP_2DROP|OP_NOP)+ <trailing_script_pubkey> (any non-empty separator run).
       Returns {op, pushes, trailing(bytes), minimal(bool)} or None when not a name output."""
    try:
        s = bytes.fromhex(spk_hex)
    except (ValueError, TypeError):
        return None
    if not s or s[0] not in NAME_OPS:
        return None
    if is_std_witness_program(s) or is_bare_multisig(s):
        return None
    name, n = NAME_OPS[s[0]]
    i, pushes = 1, []
    for _ in range(n):
        r = _read_push(s, i)
        if r is None:
            return None
        pushes.append(r[0])
        i = r[1]
    j = i
    while j < len(s) and s[j] in (OP_DROP, OP_2DROP, OP_NOP):
        j += 1
    if j == i:  # SPEC-02:127 (draft.23): the separator run must contain >= 1 opcode of {75, 6d, 61}
        return None
    return {"op": name, "pushes": pushes, "trailing": s[j:], "sep": s[i:j]}


def is_opreturn(spk_hex: str) -> bool:
    return isinstance(spk_hex, str) and spk_hex.startswith("6a")


def is_slnk(spk_hex: str) -> bool:
    return isinstance(spk_hex, str) and spk_hex.startswith("6a05534c4e4b")


# ----------------------------------------------------------------------------- ScriptPolicy compilation (SPEC-02 §3.1)
def _push(b: bytes) -> bytes:
    if len(b) <= 75:
        return bytes([len(b)]) + b
    if len(b) <= 255:
        return b"\x4c" + bytes([len(b)]) + b
    return b"\x4d" + len(b).to_bytes(2, "little") + b


def _small(k: int) -> bytes:
    assert 1 <= k <= 16
    return bytes([0x50 + k])


def _scriptnum(d: int) -> bytes:
    if 1 <= d <= 16:
        return _small(d)
    out = bytearray()
    v = d
    while v:
        out.append(v & 0xFF)
        v >>= 8
    if out[-1] & 0x80:
        out.append(0)
    return _push(bytes(out))


def _pk(h: str) -> bytes:
    b = bytes.fromhex(h)
    if len(b) != 33:
        raise ValueError("pk len")
    return b


def _multisig(m: int, pks: list[str], verify: bool = False) -> bytes:
    return _small(m) + b"".join(_push(_pk(p)) for p in pks) + _small(len(pks)) + (b"\xaf" if verify else b"\xae")


def _clause(spec: Any, verify: bool = False) -> bytes:
    if isinstance(spec, str):
        return _push(_pk(spec)) + (b"\xad" if verify else b"\xac")
    return _multisig(spec["m"], spec["pks"], verify)


def witness_script(pol: dict) -> Optional[bytes]:
    k = pol.get("kind")
    if k == "multisig":
        return _multisig(pol["m"], pol["pks"])
    if k != "branch":
        return None
    t, keys = pol.get("template"), pol.get("keys") or {}
    if t in ("either_of_2", "both_of_2"):
        a, b = keys["a"], keys["b"]
        if isinstance(a, str) and isinstance(b, str):
            return _multisig(1 if t == "either_of_2" else 2, [a, b])
        if t == "either_of_2":
            return b"\x63" + _clause(a) + b"\x67" + _clause(b) + b"\x68"
        return _clause(a, True) + _clause(b)
    if t == "arbiter_or_both":
        return b"\x63" + _multisig(2, [keys["a"], keys["b"]]) + b"\x67" + _clause(keys["arbiter"]) + b"\x68"
    if t == "single_use_1_of_2":
        return (b"\x63" + _push(_pk(keys["issuer"])) + b"\xac" + b"\x67" + _push(_pk(keys["grantee"])) + b"\xac" + b"\x68")
    if t == "guardian_slot_pending":
        return (b"\x63" + _clause(keys["disposer"]) + b"\x67" + b"\x63" + _clause(keys["challenger"]) + b"\x67"
                + _scriptnum(pol["delay_blocks"]) + b"\xb2\x75" + _push(_pk(keys["guardian"])) + b"\xac" + b"\x68\x68")
    return None


def compile_policy(pol: Any) -> Optional[bytes]:
    """compile(ScriptPolicy) -> trailing scriptPubKey bytes; None for unknown_unspent_spk/unsupported_script/invalid."""
    if not isinstance(pol, dict):
        return None
    try:
        if pol.get("kind") == "key":
            return b"\x00\x14" + hash160(_pk(pol["pk"]))
        if pol.get("kind") in ("unknown_unspent_spk", "unsupported_script"):
            return None
        ws = witness_script(pol)
        return None if ws is None else b"\x00\x20" + sha256(ws)
    except (KeyError, ValueError, TypeError, AssertionError):
        return None


def policy_spk_hex(pol: Any) -> Optional[str]:
    """Trailing spk claimed by an owner/witness policy: compiled ScriptPolicy, or spk_hex for unknown/unsupported kinds."""
    if isinstance(pol, dict) and pol.get("kind") in ("unknown_unspent_spk", "unsupported_script"):
        return pol.get("spk_hex")
    b = compile_policy(pol)
    return None if b is None else b.hex()


# ----------------------------------------------------------------------------- RFC 7396 merge (RUNNERS.md §6)
def merge_patch(target: Any, patch: Any) -> Any:
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    out = dict(target) if isinstance(target, dict) else {}
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        elif isinstance(v, dict):
            out[k] = merge_patch(out.get(k) if isinstance(out.get(k), dict) else {}, v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _selftest() -> None:
    assert hash160(b"").hex() == "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb"
    # SPEC-02 §5.2 sample prefix
    assert is_slnk("6a05534c4e4b012201" + "00" * 32 + "00")
    # P2A / P2TR exclusion (SPEC-02 §3.2)
    assert parse_name_script("51024e73") is None
    assert parse_name_script("5120" + "11" * 32) is None
    p = parse_name_script("5114" + "11" * 20 + "6d" + "0014" + "22" * 20)
    assert p and p["op"] == "NAME_NEW" and p["trailing"].hex() == "0014" + "22" * 20
    # empty-tail consensus CNameScript (SPEC-02 §3.2, D22-FIX-06)
    p = parse_name_script("5300" + "00" + "6d75")
    assert p and p["op"] == "NAME_UPDATE" and p["trailing"] == b""
    # D23-FIX-04: OP_NOP-only separator accepted (SPEC-02:127 "any non-empty sequence (>= 1 opcode)")
    p = parse_name_script("5308" + "69642f616c696365" + "027b7d" + "61" + "0014" + "22" * 20)
    assert p and p["op"] == "NAME_UPDATE" and p["trailing"].hex() == "0014" + "22" * 20
    assert _scriptnum(16) == b"\x60" and _scriptnum(17) == b"\x01\x11" and _scriptnum(128) == b"\x02\x80\x00"


_selftest()
