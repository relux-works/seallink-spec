#!/usr/bin/env python3
"""Slice D (vector physics) -- independent primitives. Written from the normative corpus only:
  * SPEC-02 §3.2  Namecoin Core nc28.0 CNameScript grammar (<OP_NAME_*> <push>{N} (OP_DROP|OP_2DROP|OP_NOP)+ <trailing>)
  * SPEC-02 §5.2 + registry/opreturn-actions.json  SLNK OP_RETURN framing
  * vectors/RUNNERS.md §6  RFC 7396 JSON Merge Patch semantics for chain_patch
No import from tools/ (deliberately independent of the reference implementation)."""
from __future__ import annotations

import copy
import hashlib
import struct
from typing import Any

# ---------------------------------------------------------------- RIPEMD-160 (pure Python; OpenSSL 3 may lack it)
_RL = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
_RR = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
_SL = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
_SR = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
_KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
_KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def ripemd160(data: bytes) -> bytes:
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    ml = len(data) * 8
    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", ml)
    for off in range(0, len(msg), 64):
        x = list(struct.unpack("<16I", msg[off:off + 64]))
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            t = (_rol((al + (_f(j, bl, cl, dl) & 0xFFFFFFFF) + x[_RL[j]] + _KL[j // 16]) & 0xFFFFFFFF, _SL[j]) + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, _rol(cl, 10), bl, t
            t = (_rol((ar + (_f(79 - j, br, cr, dr) & 0xFFFFFFFF) + x[_RR[j]] + _KR[j // 16]) & 0xFFFFFFFF, _SR[j]) + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, _rol(cr, 10), br, t
        t = (h[1] + cl + dr) & 0xFFFFFFFF
        h[1] = (h[2] + dl + er) & 0xFFFFFFFF
        h[2] = (h[3] + el + ar) & 0xFFFFFFFF
        h[3] = (h[4] + al + br) & 0xFFFFFFFF
        h[4] = (h[0] + bl + cr) & 0xFFFFFFFF
        h[0] = t
    return struct.pack("<5I", *h)


assert ripemd160(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
assert ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"


def hash160(data: bytes) -> bytes:
    return ripemd160(hashlib.sha256(data).digest())


# ---------------------------------------------------------------- Script push parsing (consensus GetOp, pushes 0x00..0x4e)
def get_op(script: bytes, i: int) -> tuple[int, bytes | None, int] | None:
    if i >= len(script):
        return None
    op = script[i]
    i += 1
    if op == 0x00:
        return op, b"", i
    if 0x01 <= op <= 0x4B:
        n = op
    elif op == 0x4C:
        if i + 1 > len(script):
            return None
        n = script[i]
        i += 1
    elif op == 0x4D:
        if i + 2 > len(script):
            return None
        n = struct.unpack("<H", script[i:i + 2])[0]
        i += 2
    elif op == 0x4E:
        if i + 4 > len(script):
            return None
        n = struct.unpack("<I", script[i:i + 4])[0]
        i += 4
    else:
        return op, None, i
    if i + n > len(script):
        return None
    return op, script[i:i + n], i + n


NAME_OPS = {0x51: ("NAME_NEW", 1), 0x52: ("NAME_FIRSTUPDATE", 3), 0x53: ("NAME_UPDATE", 2)}
DROP_OPS = {0x75, 0x6D, 0x61}


def parse_name_script(spk_hex: str) -> dict[str, Any] | None:
    """SPEC-02 §3.2 CNameScript: <OP_NAME_*> <push>{N} (OP_DROP|OP_2DROP|OP_NOP)+ <trailing_script_pubkey (non-empty)>."""
    try:
        s = bytes.fromhex(spk_hex)
    except (ValueError, TypeError):
        return None
    if not s or s[0] not in NAME_OPS:
        return None
    op_name, n_args = NAME_OPS[s[0]]
    i = 1
    args: list[bytes] = []
    while True:
        r = get_op(s, i)
        if r is None:
            return None
        op, data, j = r
        if op in DROP_OPS:
            break
        if data is None:  # non-push, non-drop opcode before drops
            return None
        args.append(data)
        i = j
    # consume the (OP_DROP|OP_2DROP|OP_NOP)+ sequence
    while i < len(s) and s[i] in DROP_OPS:
        i += 1
    trailing = s[i:]
    if len(args) != n_args or not trailing:
        return None
    return {"op": op_name, "args": args, "trailing_hex": trailing.hex()}


def is_segwit_v0(spk_hex: str) -> bool:
    return (len(spk_hex) == 44 and spk_hex.startswith("0014")) or (len(spk_hex) == 68 and spk_hex.startswith("0020"))


# ---------------------------------------------------------------- SLNK OP_RETURN (SPEC-02 §5.2)
SLNK_PREFIX = "6a05534c4e4b"
STD_ALLOWED = {
    0x01: {0, 1, 3, 4, 5}, 0x02: {0, 1, 2, 3, 4, 5}, 0x03: {0, 1, 3, 4, 5}, 0x04: {0, 1, 3, 4, 5},
    0x05: {0, 1, 3, 4, 5}, 0x07: {0, 1, 3, 4, 5}, 0x08: {0, 1, 3, 4, 5}, 0x09: {0, 1, 3, 4, 5},
    0x0A: {0, 1, 3, 4, 5}, 0x0D: {0, 1, 3, 4, 5}, 0x0E: {0}, 0x0F: {0, 1, 3, 4, 5}, 0x10: {0},
    0x11: {0}, 0x12: {0, 1, 3, 4, 5}, 0x14: {0, 1, 3, 4, 5},
}
CUSTOM_LEN = {0x0B: 42, 0x0C: 70, 0x13: 74}


def is_slnk(spk_hex: Any) -> bool:
    return isinstance(spk_hex, str) and spk_hex.startswith(SLNK_PREFIX)


def decode_slnk(spk_hex: str) -> dict[str, Any]:
    """Return {'ok': bool, 'action': int|None, 'reason': str}. Structural decode only (§5.2 + registry)."""
    try:
        s = bytes.fromhex(spk_hex)
    except (ValueError, TypeError):
        return {"ok": False, "action": None, "reason": "hex"}
    if not s.startswith(bytes.fromhex(SLNK_PREFIX)):
        return {"ok": False, "action": None, "reason": "not_slnk"}
    if len(s) > 83:
        return {"ok": False, "action": None, "reason": "over_83B"}
    if len(s) < 8:
        return {"ok": False, "action": None, "reason": "truncated_header"}
    action = s[6]
    push = s[7]
    if not (0x01 <= push <= 0x4B):
        return {"ok": False, "action": action, "reason": "non_direct_push"}
    payload = s[8:]
    if len(payload) != push:
        return {"ok": False, "action": action, "reason": "push_len_mismatch"}
    if 0x20 <= action <= 0x2F:
        return {"ok": True, "action": action, "reason": "advisory_ignorable"}
    if 0x15 <= action <= 0x1F or action == 0x06 or action == 0x00 or action > 0x2F:
        return {"ok": False, "action": action, "reason": "reserved_or_unknown_action"}
    if not payload or payload[0] != 0x01:
        return {"ok": False, "action": action, "reason": "bad_version"}
    if action in CUSTOM_LEN:
        if len(payload) != CUSTOM_LEN[action] or payload[-1] != 0x00:
            return {"ok": False, "action": action, "reason": "custom_len_or_loc"}
        return {"ok": True, "action": action, "reason": "ok"}
    loc = payload[33] if len(payload) >= 34 else None
    if len(payload) == 34 and loc == 0x00 and 0 in STD_ALLOWED.get(action, set()):
        return {"ok": True, "action": action, "reason": "ok"}
    if len(payload) == 66 and loc in STD_ALLOWED.get(action, set()) and loc != 0:
        return {"ok": True, "action": action, "reason": "ok"}
    return {"ok": False, "action": action, "reason": "std_len_or_locator"}


# ---------------------------------------------------------------- RFC 7396 JSON Merge Patch (RUNNERS §6)
def merge_patch(target: Any, patch: Any) -> Any:
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    out = copy.deepcopy(target) if isinstance(target, dict) else {}
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        elif isinstance(v, dict):
            out[k] = merge_patch(out.get(k), v)
        else:
            out[k] = copy.deepcopy(v)
    return out


assert merge_patch({"a": {"b": 1, "c": 2}, "l": [1]}, {"a": {"b": None, "d": {"e": 1}}, "l": [2]}) == {"a": {"c": 2, "d": {"e": 1}}, "l": [2]}


def is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)
