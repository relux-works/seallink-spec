#!/usr/bin/env python3
"""
E2 clean-room ledger primitives (copied read-only from the draft.21 audit E2 slice; used by slice F draft.22 PoCs only for CNameScript parsing and SLNK frame decoding).

Written ONLY from the normative reader corpus (SPEC-02 §3.1/§3.2/§3.4/§5.2/§5.3,
PROFILE-artifact-v1 §3.1/§3.2, registry/opreturn-actions.json, schemas/common.schema.json,
RUNNERS.md §5.1/§5.2/§7). No tools/*.py or other implementation code was consulted.

Every rule below carries a short anchor comment to the clause it implements.
Where the corpus does not define something the vectors expect (e.g. JSON key names
of the "decoded" frame object), the gap is recorded in GAPS and the mapping used is
explicit (see DECODED_KEY_MAP).

Run from the repo root:
    python cleanroom_ledger.py            # prints per-row results + summary
    python cleanroom_ledger.py --ndjson   # also writes cleanroom_ledger.ndjson next to this file
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.getcwd()

GAPS: list[str] = []


class Refuse(Exception):
    def __init__(self, code: str, why: str = ""):
        super().__init__(f"{code}: {why}")
        self.code = code
        self.why = why


# ---------------------------------------------------------------------------
# Hash primitives (SPEC-01 SL-WIRE-011; SPEC-02 §3.1, §5.3)
# ---------------------------------------------------------------------------

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return sha256(sha256(b))


def _ripemd160_pure(msg: bytes) -> bytes:  # fallback if OpenSSL lacks ripemd160
    # Reference RIPEMD-160 (Dobbertin/Bosselaers/Preneel), compact implementation.
    def rol(x, n):
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF
    r1 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
          3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
          4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
    r2 = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
          15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
          12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
    s1 = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
          11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
          9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
    s2 = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
          9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
          8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
    K1 = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    K2 = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]

    def f(j, x, y, z):
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | (~x & z)
        if j < 48:
            return (x | ~y) ^ z
        if j < 64:
            return (x & z) | (y & ~z)
        return x ^ (y | ~z)
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    ml = len(msg) * 8
    msg = msg + b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + struct.pack("<Q", ml)
    for i in range(0, len(msg), 64):
        X = struct.unpack("<16I", msg[i:i + 64])
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            t = rol((al + (f(j, bl, cl, dl) & 0xFFFFFFFF) + X[r1[j]] + K1[j // 16]) & 0xFFFFFFFF, s1[j])
            t = (t + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, rol(cl, 10), bl, t
            t = rol((ar + (f(79 - j, br, cr, dr) & 0xFFFFFFFF) + X[r2[j]] + K2[j // 16]) & 0xFFFFFFFF, s2[j])
            t = (t + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, rol(cr, 10), br, t
        t = (h[1] + cl + dr) & 0xFFFFFFFF
        h[1] = (h[2] + dl + er) & 0xFFFFFFFF
        h[2] = (h[3] + el + ar) & 0xFFFFFFFF
        h[3] = (h[4] + al + br) & 0xFFFFFFFF
        h[4] = (h[0] + bl + cr) & 0xFFFFFFFF
        h[0] = t
    return struct.pack("<5I", *h)


def ripemd160(b: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", b).digest()
    except Exception:  # pragma: no cover
        return _ripemd160_pure(b)


def hash160(b: bytes) -> bytes:
    return ripemd160(sha256(b))


def h_tag(tag: str, msg: bytes) -> bytes:
    """SPEC-01 SL-WIRE-011: H_tag(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)."""
    t = sha256(tag.encode("ascii"))
    return sha256(t + t + msg)


def canonical_jcs(obj) -> bytes:
    """Restricted JCS subset sufficient for BranchKeySpec ordering (ints + lowercase hex strings)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# secp256k1 point validity (SPEC-02 §3.1: "All compressed secp256k1 keys MUST be valid points")
# ---------------------------------------------------------------------------
_P = 2 ** 256 - 2 ** 32 - 977


def compressed_point_valid(hex66: str) -> bool:
    if not isinstance(hex66, str) or len(hex66) != 66 or hex66[:2] not in ("02", "03"):
        return False
    try:
        x = int(hex66[2:], 16)
    except ValueError:
        return False
    if hex66 != hex66.lower() or x >= _P:
        return False
    y2 = (pow(x, 3, _P) + 7) % _P
    y = pow(y2, (_P + 1) // 4, _P)
    return (y * y) % _P == y2


# ---------------------------------------------------------------------------
# Generic script tokenizer (Bitcoin script push semantics, SPEC-02 §3.2/§3.4)
# ---------------------------------------------------------------------------
OP_0, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4 = 0x00, 0x4C, 0x4D, 0x4E
OP_NOP, OP_IF, OP_ELSE, OP_ENDIF = 0x61, 0x63, 0x67, 0x68
OP_RETURN, OP_2DROP, OP_DROP = 0x6A, 0x6D, 0x75
OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY = 0xAC, 0xAD, 0xAE, 0xAF
OP_CSV = 0xB2
NAME_OPS = {0x51: "NAME_NEW", 0x52: "NAME_FIRSTUPDATE", 0x53: "NAME_UPDATE"}
NAME_ARGC = {0x51: 1, 0x52: 3, 0x53: 2}
DROP_OPS = (OP_DROP, OP_2DROP, OP_NOP)


def read_op(script: bytes, pc: int):
    """Return (opcode, data|None, next_pc, minimal) or None if the push is truncated."""
    if pc >= len(script):
        return None
    op = script[pc]
    pc += 1
    if op > OP_PUSHDATA4:
        return op, None, pc, True
    if op < OP_PUSHDATA1:
        n = op
    elif op == OP_PUSHDATA1:
        if pc + 1 > len(script):
            return None
        n = script[pc]
        pc += 1
    elif op == OP_PUSHDATA2:
        if pc + 2 > len(script):
            return None
        n = struct.unpack_from("<H", script, pc)[0]
        pc += 2
    else:
        if pc + 4 > len(script):
            return None
        n = struct.unpack_from("<I", script, pc)[0]
        pc += 4
    if pc + n > len(script):
        return None
    data = script[pc:pc + n]
    pc += n
    return op, data, pc, _seallink_minimal(op, len(data))


def _seallink_minimal(op: int, n: int) -> bool:
    """SPEC-02 §3.2: `OP_0` for empty value, `0x01 <byte>` for 1-byte arguments,
    minimal `0x02..0x4b`/`0x4c`/`0x4d` (CNameScript cannot use OP_1..OP_16 as args)."""
    if n == 0:
        return op == OP_0
    if n <= 0x4B:
        return op == n
    if n <= 0xFF:
        return op == OP_PUSHDATA1
    if n <= 0xFFFF:
        return op == OP_PUSHDATA2
    return op == OP_PUSHDATA4


def push(data: bytes) -> bytes:
    """Minimal push for compilation (data never 1..16 single-byte numerics here)."""
    n = len(data)
    if n == 0:
        return b"\x00"
    if n <= 0x4B:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    return bytes([OP_PUSHDATA2]) + struct.pack("<H", n) + data


# ---------------------------------------------------------------------------
# 1. Consensus CNameScript parser (SPEC-02 §3.2 item 1 grammar)
#    <OP_NAME_*> <push>{N} (OP_DROP | OP_2DROP | OP_NOP)+ <trailing_script_pubkey>
#    push = any 0x00..0x4E data push (non-minimal allowed); trailing non-empty.
# ---------------------------------------------------------------------------

def parse_cnamescript(spk: bytes):
    """Return dict(op, opcode, args, pushes_minimal, drops, trailing) or None for non-name outputs."""
    if not spk or spk[0] not in NAME_OPS:
        return None
    opcode = spk[0]
    pc = 1
    args, minimal = [], []
    while True:
        r = read_op(spk, pc)
        if r is None:
            return None  # truncated push or script ended before a drop
        op, data, npc, mn = r
        if op in DROP_OPS:
            break
        if op > OP_PUSHDATA4:
            return None  # non-push, non-drop opcode inside the argument list
        args.append(data)
        minimal.append(mn)
        pc = npc
    drops = []
    while pc < len(spk) and spk[pc] in DROP_OPS:  # greedy (OP_DROP|OP_2DROP|OP_NOP)+
        drops.append(spk[pc])
        pc += 1
    trailing = spk[pc:]
    if len(args) != NAME_ARGC[opcode]:
        return None
    if len(trailing) == 0:
        return None  # spec: "<trailing_script_pubkey> is non-empty"
    return {"op": NAME_OPS[opcode], "opcode": opcode, "args": args, "pushes_minimal": all(minimal),
            "drops": bytes(drops), "trailing": trailing}


def is_p2wpkh(s: bytes) -> bool:
    return len(s) == 22 and s[0] == 0x00 and s[1] == 0x14


def is_p2wsh(s: bytes) -> bool:
    return len(s) == 34 and s[0] == 0x00 and s[1] == 0x20


STANDARD_DROPS = {0x51: bytes([OP_2DROP]), 0x52: bytes([OP_2DROP, OP_2DROP]), 0x53: bytes([OP_2DROP, OP_DROP])}


def parse_name_script_strict(spk: bytes) -> dict:
    """SealLink-authored name output (SPEC-02 §3.2 item 1 second sentence + table 'standard' column):
    native SegWit v0 trailing (P2WPKH 22B / P2WSH 34B), minimal pushes, standard wallet drop form.
    Any violation -> CHAIN_SCRIPT_UNSUPPORTED (SPEC-02 §3.2 item 2: 'unsupported name output script')."""
    p = parse_cnamescript(spk)
    if p is None:
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "not a CNameScript name output")
    if not p["pushes_minimal"]:
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "non-minimal push")
    if p["drops"] != STANDARD_DROPS[p["opcode"]]:
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "non-standard drop form %s" % p["drops"].hex())
    t = p["trailing"]
    if not (is_p2wpkh(t) or is_p2wsh(t)):
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "trailing script not native SegWit v0")
    if any(len(a) > 520 for a in p["args"]):
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "push > 520 bytes (SealLink protocol limit)")
    out = {"op": p["op"], "trailing_script_pubkey": t.hex()}
    if p["opcode"] == 0x51:
        if len(p["args"][0]) != 20:
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "NAME_NEW hash != 20 bytes")
        out["hash20"] = p["args"][0].hex()
    elif p["opcode"] == 0x52:
        out["name"] = p["args"][0].decode("utf-8")
        out["rand"] = p["args"][1].hex()
        out["value"] = p["args"][2].decode("utf-8")
    else:
        out["name"] = p["args"][0].decode("utf-8")
        out["value"] = p["args"][1].decode("utf-8")
    return out


# ---------------------------------------------------------------------------
# 2. SLNK OP_RETURN frame decoder (SPEC-02 §5.2 + registry/opreturn-actions.json)
# ---------------------------------------------------------------------------
_REG = None


def registry():
    global _REG
    if _REG is None:
        with open(os.path.join(ROOT, "registry/opreturn-actions.json"), "rb") as f:
            _REG = json.loads(f.read())
    return _REG


def action_table():
    return {int(a["code"], 16): a for a in registry()["actions"]}


SLNK = bytes.fromhex("534c4e4b")
SLSC = bytes.fromhex("534c5343")
CUSTOM_N = {0x0B: 42, 0x0C: 70, 0x13: 74}  # SPEC-02 §5.2 Exceptions 1-3


def classify_opreturn(spk: bytes) -> str:
    """'slnk' | 'slsc' | 'other'. SLSC MUST be ignored (neither counted nor CHAIN_FRAME_INVALID)."""
    if len(spk) >= 6 and spk[0] == OP_RETURN and spk[1] == 0x05:
        if spk[2:6] == SLNK:
            return "slnk"
        if spk[2:6] == SLSC:
            return "slsc"
    return "other"


def decode_slnk(spk: bytes, value_sat: int = 0) -> dict:
    """Decode one SLNK frame. Raises Refuse('CHAIN_FRAME_INVALID').
    Returns a dict using SPEC-02 field names (binding_id, target_reg_txid, ...)."""
    # Step 1 outer envelope (always FIRST)
    if value_sat != 0:
        raise Refuse("CHAIN_FRAME_INVALID", "non-zero value")
    if not (9 <= len(spk) <= 83):
        raise Refuse("CHAIN_FRAME_INVALID", "script length %d outside 9..83" % len(spk))
    if spk[0] != OP_RETURN or spk[1] != 0x05 or spk[2:6] != SLNK:
        raise Refuse("CHAIN_FRAME_INVALID", "bad SLNK header")
    action = spk[6]
    plen = spk[7]
    if not (0x01 <= plen <= 0x4B):
        raise Refuse("CHAIN_FRAME_INVALID", "length prefix 0x%02x not a direct push" % plen)
    payload = spk[8:]
    if len(payload) != plen:
        raise Refuse("CHAIN_FRAME_INVALID", "push length mismatch / does not reach end of script")
    acts = action_table()
    # Step 3: critical forward-only reserved range: do not parse internals
    if 0x15 <= action <= 0x1F:
        return {"action": action, "class": "critical_forward_only"}
    # Step 4: advisory range: standard 42B/74B v1 framing then ignore
    if 0x20 <= action <= 0x2F:
        d = _decode_standard(action, payload, allowed=None)
        d["class"] = "advisory_ignorable"
        return d
    # Step 5: reserved 0x06 or unknown outside 0x15..0x2f
    if action not in acts or acts[action].get("status") != "decided":
        raise Refuse("CHAIN_FRAME_INVALID", "reserved/unknown action 0x%02x" % action)
    allowed = [int(x, 16) for x in acts[action]["allowed_locators"]]
    # Step 2: known v1.0 actions, strict body decode
    if action in CUSTOM_N:
        if plen != CUSTOM_N[action]:
            raise Refuse("CHAIN_FRAME_INVALID", "action 0x%02x requires N=%d (got %d)" % (action, CUSTOM_N[action], plen))
        if payload[0] != 0x01:
            raise Refuse("CHAIN_FRAME_INVALID", "version != 0x01")
        loc = payload[-1]
        if loc not in allowed:
            raise Refuse("CHAIN_FRAME_INVALID", "loc_type 0x%02x not allowed" % loc)
        d = {"action": action, "version": 1, "loc_type": loc, "class": "known"}
        if action == 0x0B:
            d["typed_digest"] = payload[1:33].hex()
            d["h_c"] = struct.unpack("<Q", payload[33:41])[0]
        elif action == 0x0C:
            d["binding_id"] = payload[1:33].hex()
            d["target_reg_txid"] = payload[33:65].hex()  # display-order bytes.fromhex(txid_hex)
            d["target_reg_vout"] = struct.unpack("<I", payload[65:69])[0]
        else:  # 0x13
            d["cand_id"] = payload[1:33].hex()
            d["b2_reg_txid"] = payload[33:65].hex()
            d["b2_reg_vout"], d["delay_blocks"] = struct.unpack("<II", payload[65:73])
        return d
    d = _decode_standard(action, payload, allowed=allowed)
    d["class"] = "known"
    return d


def _decode_standard(action: int, payload: bytes, allowed):
    """<version:1B = 0x01> || <commitment:32B> || <loc_type:1B> || [pointer:0B|32B]; N=34 (loc 0x00) or 66."""
    n = len(payload)
    if n not in (34, 66):
        raise Refuse("CHAIN_FRAME_INVALID", "standard payload must be 34 or 66 bytes (got %d)" % n)
    if payload[0] != 0x01:
        raise Refuse("CHAIN_FRAME_INVALID", "version != 0x01")
    loc = payload[33]
    if loc > 0x05:
        raise Refuse("CHAIN_FRAME_INVALID", "unknown loc_type 0x%02x" % loc)
    if (loc == 0x00) != (n == 34):
        raise Refuse("CHAIN_FRAME_INVALID", "loc_type/pointer length mismatch")
    if allowed is not None and loc not in allowed:
        raise Refuse("CHAIN_FRAME_INVALID", "loc_type 0x%02x outside allowed_locators" % loc)
    d = {"action": action, "version": 1, "commitment": payload[1:33].hex(), "loc_type": loc}
    if n == 66:
        d["pointer"] = payload[34:66].hex()
    return d


# Vector 'decoded' objects use key names that the normative corpus never defines (GAP E2-G1).
DECODED_KEY_MAP = {"typed_digest": "commitment", "binding_id": "commitment", "cand_id": "commitment",
                   "target_reg_txid": "reg_txid", "target_reg_vout": "reg_vout"}


def to_vector_shape(d: dict) -> dict:
    out = {}
    for k, v in d.items():
        if k == "class":
            if v == "critical_forward_only":
                out["critical_scope"] = "forward_only"
            elif v == "advisory_ignorable":
                out["advisory"] = True
            continue
        k2 = DECODED_KEY_MAP.get(k, k)
        if k2 in ("action", "loc_type"):
            v = "0x%02x" % v
        out[k2] = v
    return out


# ---------------------------------------------------------------------------
# 3. CScriptNum (BIP-68 relative delay) and CastToBool (SPEC-02 §3.1, §5.1)
# ---------------------------------------------------------------------------

def csv_push(d: int) -> bytes:
    """SPEC-02 §3.1: 1 <= D <= 65535; 1..16 -> OP_1..OP_16 (0x51..0x60); D>=17 minimal LE signed push."""
    if not (1 <= d <= 65535):
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "delay out of range")
    if d <= 16:
        return bytes([0x50 + d])
    b = bytearray()
    v = d
    while v:
        b.append(v & 0xFF)
        v >>= 8
    if b[-1] & 0x80:
        b.append(0x00)
    return bytes([len(b)]) + bytes(b)


def cast_to_bool(item: bytes) -> bool:
    """SPEC-02 §5.1: false iff empty or all-zero bytes with optional final 0x80 sign byte."""
    for i, c in enumerate(item):
        if c != 0:
            if i == len(item) - 1 and c == 0x80:
                return False
            return True
    return False


# ---------------------------------------------------------------------------
# 4. ScriptPolicy compilation (SPEC-02 §3.1)
# ---------------------------------------------------------------------------

def _xonly(pk: str) -> str:
    return pk[2:]


def _check_key(pk) -> bytes:
    if not isinstance(pk, str) or not compressed_point_valid(pk):
        raise Refuse("WIRE_KEY", "invalid compressed secp256k1 key")
    return bytes.fromhex(pk)


def _is_spec(x) -> bool:
    return isinstance(x, dict)


def _check_branch_key_spec(spec):
    """BranchKeySpec: single key OR {"m":k,"pks":[..]} with 2<=n<=5, 1<=k<=n, strictly ascending."""
    if isinstance(spec, str):
        _check_key(spec)
        return [spec]
    if not isinstance(spec, dict) or set(spec) != {"m", "pks"}:
        raise Refuse("WIRE_MEMBER", "bad BranchKeySpec")
    m, pks = spec["m"], spec["pks"]
    if not (isinstance(m, int) and not isinstance(m, bool)) or not isinstance(pks, list):
        raise Refuse("WIRE_MEMBER", "bad BranchKeySpec types")
    if not (2 <= len(pks) <= 5 and 1 <= m <= len(pks)):
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "BranchKeySpec bounds")
    for p in pks:
        _check_key(p)
    if any(pks[i] >= pks[i + 1] for i in range(len(pks) - 1)):
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "BranchKeySpec pks not strictly ascending")
    return list(pks)


def _small(n: int) -> bytes:
    if not (1 <= n <= 16):
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "OP_n out of range")
    return bytes([0x50 + n])


def _clause(spec, verify=False) -> bytes:
    if isinstance(spec, str):
        return push(bytes.fromhex(spec)) + bytes([OP_CHECKSIGVERIFY if verify else OP_CHECKSIG])
    body = _small(spec["m"]) + b"".join(push(bytes.fromhex(p)) for p in spec["pks"]) + _small(len(spec["pks"]))
    return body + bytes([OP_CHECKMULTISIGVERIFY if verify else OP_CHECKMULTISIG])


def _ordered(a, b) -> bool:
    """SPEC-02 §3.1: a < b as lowercase hex for single keys, or canonical_JCS(a) < canonical_JCS(b)."""
    if isinstance(a, str) and isinstance(b, str):
        return a < b
    return canonical_jcs(a) < canonical_jcs(b)


def _distinct_x(keys):
    xs = [_xonly(k) for k in keys]
    if len(set(xs)) != len(xs):
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "duplicate x-coordinate across policy")


def compile_policy(pol: dict):
    """Return (witness_script_bytes_or_b'', script_pubkey_bytes)."""
    kind = pol.get("kind")
    if kind == "key":
        pk = _check_key(pol["pk"])
        return b"", b"\x00\x14" + hash160(pk)
    if kind == "multisig":
        m, pks = pol["m"], pol["pks"]
        for p in pks:
            _check_key(p)
        if not (1 <= m <= len(pks) <= 15):
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "multisig bounds")
        if any(pks[i] >= pks[i + 1] for i in range(len(pks) - 1)):
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "multisig pks not strictly ascending")
        _distinct_x(pks)
        ws = _small(m) + b"".join(push(bytes.fromhex(p)) for p in pks) + _small(len(pks)) + bytes([OP_CHECKMULTISIG])
        return ws, b"\x00\x20" + sha256(ws)
    if kind != "branch":
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "unknown kind")
    t, keys = pol.get("template"), pol.get("keys", {})
    if t in ("either_of_2", "both_of_2"):
        a, b = keys["a"], keys["b"]
        ka, kb = _check_branch_key_spec(a), _check_branch_key_spec(b)
        if not _ordered(a, b):
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "a >= b")
        _distinct_x(ka + kb)
        if t == "either_of_2" and _is_spec(a) and a["m"] == 2 and len(a["pks"]) == 2:
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "either_of_2 with 2-of-2 BranchKeySpec on branch a")
        if isinstance(a, str) and isinstance(b, str):
            ws = (b"\x51" if t == "either_of_2" else b"\x52") + push(bytes.fromhex(a)) + push(bytes.fromhex(b)) + b"\x52" + bytes([OP_CHECKMULTISIG])
        elif t == "either_of_2":
            ws = bytes([OP_IF]) + _clause(a) + bytes([OP_ELSE]) + _clause(b) + bytes([OP_ENDIF])
        else:
            ws = _clause(a, verify=True) + _clause(b)
    elif t == "arbiter_or_both":
        a, b, arb = keys["a"], keys["b"], keys["arbiter"]
        if not (isinstance(a, str) and isinstance(b, str)):
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "arbiter_or_both a/b must be single keys")
        _check_key(a), _check_key(b)
        karb = _check_branch_key_spec(arb)
        if not a < b:
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "a >= b")
        _distinct_x([a, b] + karb)
        ws = (bytes([OP_IF]) + b"\x52" + push(bytes.fromhex(a)) + push(bytes.fromhex(b)) + b"\x52" + bytes([OP_CHECKMULTISIG])
              + bytes([OP_ELSE]) + _clause(arb) + bytes([OP_ENDIF]))
    elif t == "single_use_1_of_2":
        iss, gr = keys["issuer"], keys["grantee"]
        _check_key(iss), _check_key(gr)
        _distinct_x([iss, gr])
        ws = (bytes([OP_IF]) + push(bytes.fromhex(iss)) + bytes([OP_CHECKSIG]) + bytes([OP_ELSE])
              + push(bytes.fromhex(gr)) + bytes([OP_CHECKSIG]) + bytes([OP_ENDIF]))
    elif t == "guardian_slot_pending":
        dsp, chl, gdn = keys["disposer"], keys["challenger"], keys["guardian"]
        kd, kc = _check_branch_key_spec(dsp), _check_branch_key_spec(chl)
        if not isinstance(gdn, str):
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "guardian must be a single key")
        _check_key(gdn)
        _distinct_x(kd + kc + [gdn])
        ws = (bytes([OP_IF]) + _clause(dsp) + bytes([OP_ELSE, OP_IF]) + _clause(chl) + bytes([OP_ELSE])
              + csv_push(pol["delay_blocks"]) + bytes([OP_CSV, OP_DROP]) + push(bytes.fromhex(gdn)) + bytes([OP_CHECKSIG])
              + bytes([OP_ENDIF, OP_ENDIF]))
    else:
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "unknown template")
    return ws, b"\x00\x20" + sha256(ws)


# ---------------------------------------------------------------------------
# 5. Merkle batch 0x02 (SPEC-02 §5.3)
# ---------------------------------------------------------------------------

def merkle_leaf(d: bytes) -> bytes:
    return h_tag("seallink-merkle-leaf/1", d)


def merkle_node(l: bytes, r: bytes) -> bytes:
    return h_tag("seallink-merkle-node/1", l + r)


def merkle_root(items) -> tuple[list[bytes], bytes]:
    ds = sorted(set(items))
    if not (1 <= len(ds) <= 65536):
        raise Refuse("CHAIN_FRAME_INVALID", "batch size")
    level = [merkle_leaf(d) for d in ds]
    while len(level) > 1:
        nxt = [merkle_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])  # odd-node promotion
        level = nxt
    return ds, level[0]


def verify_merkle_proof(proof: dict, op_return_commitment: bytes) -> None:
    steps = proof["steps"]
    if len(steps) > 16:
        raise Refuse("CHAIN_FRAME_INVALID", "too many steps")
    cur = merkle_leaf(bytes.fromhex(proof["leaf_digest"]))
    for st in steps:
        h = bytes.fromhex(st["hash"])
        if st["side"] == "L":
            cur = merkle_node(h, cur)
        elif st["side"] == "R":
            cur = merkle_node(cur, h)
        else:
            raise Refuse("CHAIN_FRAME_INVALID", "bad side")
    root = bytes.fromhex(proof["root"])
    if cur != root or root != op_return_commitment:
        raise Refuse("CHAIN_FRAME_INVALID", "proof does not reach committed root")


# ---------------------------------------------------------------------------
# 6. Namecoin retarget & AuxPoW (PROFILE-artifact-v1 §3.1, §3.2)
# ---------------------------------------------------------------------------
POW_LIMIT = {"main": int("00000000" + "f" * 56, 16), "regtest": int("7" + "f" * 63, 16)}
AUXPOW_START = {"main": 19200, "regtest": 0}
LEGACY_BEFORE = {"main": 19200, "regtest": 0}
TIMESPAN = 1209600


def compact_to_target(nbits: int):
    """Bitcoin SetCompact; returns (target, negative, overflow)."""
    size = nbits >> 24
    word = nbits & 0x007FFFFF
    if size <= 3:
        target = word >> (8 * (3 - size))
    else:
        target = word << (8 * (size - 3))
    negative = word != 0 and (nbits & 0x00800000) != 0
    overflow = word != 0 and (size > 34 or (word > 0xFF and size > 33) or (word > 0xFFFF and size > 32))
    return target, negative, overflow


def target_to_compact(target: int) -> int:
    """Bitcoin GetCompact."""
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        compact = (target & 0xFFFFFFFF) << (8 * (3 - size))
    else:
        compact = target >> (8 * (size - 3))
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    return (compact & 0x007FFFFF) | (size << 24)


def retarget_ancestor_height(h: int, network: str = "main") -> int:
    """nBlocksBack = 2016 if (H - 1) >= nAuxpowStartHeight and H > 2016, else 2015; nHeightFirst = (H-1) - nBlocksBack."""
    back = 2016 if (h - 1) >= AUXPOW_START[network] and h > 2016 else 2015
    return (h - 1) - back


def next_bits(prev_bits: int, prev_time: int, first_time: int, network="main") -> int:
    old, neg, ovf = compact_to_target(prev_bits)
    ts = prev_time - first_time
    ts = max(TIMESPAN // 4, min(TIMESPAN * 4, ts))
    new = min(POW_LIMIT[network], (old * ts) // TIMESPAN)
    return target_to_compact(new)


def get_expected_index(nonce: int, chain_id: int, merkle_size: int) -> int:
    """PROFILE-artifact-v1 §3.2 item 3 (32-bit LCG)."""
    r = nonce & 0xFFFFFFFF
    r = (r * 1103515245 + 12345) & 0xFFFFFFFF
    r = (r + chain_id) & 0xFFFFFFFF
    r = (r * 1103515245 + 12345) & 0xFFFFFFFF
    return r % merkle_size


def _varint(b: bytes, pc: int):
    v = b[pc]
    if v < 0xFD:
        return v, pc + 1
    if v == 0xFD:
        return struct.unpack_from("<H", b, pc + 1)[0], pc + 3
    if v == 0xFE:
        return struct.unpack_from("<I", b, pc + 1)[0], pc + 5
    return struct.unpack_from("<Q", b, pc + 1)[0], pc + 9


def parse_legacy_tx(raw: bytes) -> dict:
    """Minimal non-witness tx parser (coinbase for AuxPoW)."""
    pc = 4
    nin, pc = _varint(raw, pc)
    vin = []
    for _ in range(nin):
        prev = raw[pc:pc + 36]
        pc += 36
        sl, pc = _varint(raw, pc)
        ss = raw[pc:pc + sl]
        pc += sl
        seq = raw[pc:pc + 4]
        pc += 4
        vin.append({"prevout": prev, "script_sig": ss, "sequence": seq})
    nout, pc = _varint(raw, pc)
    vout = []
    for _ in range(nout):
        val = struct.unpack_from("<q", raw, pc)[0]
        pc += 8
        sl, pc = _varint(raw, pc)
        vout.append({"value": val, "spk": raw[pc:pc + sl]})
        pc += sl
    pc += 4
    if pc != len(raw):
        raise ValueError("trailing bytes in tx")
    return {"vin": vin, "vout": vout}


def fold_branch(leaf_le: bytes, branch_be: list[str], index: int, dup_guard: bool) -> bytes:
    """PROFILE-artifact-v1 §3.2 item 2 (dup guard) / item 4 (chain_branch fold, no guard)."""
    cur, idx = leaf_le, index
    for h in branch_be:
        sib = bytes.fromhex(h)[::-1]
        if idx & 1:
            if dup_guard and sib == cur:
                raise Refuse("TICKET_PROOF_INVALID", "CVE-2012-2459 duplicate sibling")
            cur = sha256d(sib + cur)
        else:
            cur = sha256d(cur + sib)
        idx >>= 1
    return cur


def check_header_auxpow(header_hex: str, height: int, network: str, auxpow: dict | None) -> list[str]:
    """Return the list of violated PROFILE-artifact-v1 §3.1/§3.2 header rules (empty == valid).
    (MTP/future-time/retarget/prev-hash linkage need neighbouring headers and are out of scope here.)"""
    errs = []
    hdr = bytes.fromhex(header_hex)
    if len(hdr) != 80:
        return ["header not 80 bytes"]
    ver = struct.unpack_from("<I", hdr, 0)[0]
    nbits = struct.unpack_from("<I", hdr, 72)[0]
    chain_id = ver >> 16
    tgt, neg, ovf = compact_to_target(nbits)
    if neg or ovf or not (1 <= tgt <= POW_LIMIT[network]):
        errs.append("target out of range")
    if height >= max(1, LEGACY_BEFORE[network]) and chain_id != 0x0001:
        errs.append("chain_id != 1")
    is_aux = bool(ver & 0x100)
    if not is_aux:
        if int.from_bytes(sha256d(hdr), "little") > tgt:
            errs.append("non-AuxPoW PoW fails")
        return errs
    if auxpow is None:
        return errs + ["AuxPoW header without auxpow"]
    if height < AUXPOW_START[network]:
        errs.append("auxpow before nAuxpowStartHeight")
    ph = bytes.fromhex(auxpow["parent_header_hex"])
    pver = struct.unpack_from("<I", ph, 0)[0]
    if pver & 0x100:
        errs.append("parent header has AuxPoW version bit (!parentBlock.IsAuxpow())")
    if (pver >> 16) == 1:
        errs.append("parent chain_id == 1 with fStrictChainId")
    chain_branch = auxpow["chain_branch"]
    if len(chain_branch) > 30:
        errs.append("chain_branch > 30")
    if int.from_bytes(sha256d(ph), "little") > tgt:
        errs.append("parent PoW fails")
    cb_raw = bytes.fromhex(auxpow["parent_coinbase_hex"])
    cb = parse_legacy_tx(cb_raw)
    if not cb["vin"]:
        errs.append("parent coinbase vin empty")
        return errs
    root_le = fold_branch(sha256d(cb_raw), auxpow["coinbase_branch"], 0, dup_guard=False)
    if root_le != ph[36:68]:
        errs.append("coinbase_branch does not reach parent hashMerkleRoot")
    msize = auxpow["chain_merkle_size"]
    if msize != (1 << len(chain_branch)):
        errs.append("merkle_size != 1 << len(chain_branch)")
    eidx = get_expected_index(auxpow["chain_merkle_nonce"], 1, 1 << len(chain_branch))
    aux_root_be = fold_branch(sha256d(hdr), chain_branch, eidx, dup_guard=False)[::-1]
    ss = cb["vin"][0]["script_sig"]
    pc = ss.find(aux_root_be)
    if pc < 0:
        errs.append("aux root not in parent coinbase scriptSig")
        return errs
    M = bytes.fromhex("fabe6d6d")
    mpos = ss.find(M)
    if mpos >= 0:
        if ss.find(M, mpos + 4) != -1:
            errs.append("duplicate merged-mining magic")
        if mpos + 4 != pc:
            errs.append("magic not immediately before aux root")
    elif pc > 20:
        errs.append("aux root beyond byte 20 without magic")
    if len(ss) < pc + 40:
        errs.append("scriptSig too short for size/nonce")
    else:
        got_size, got_nonce = struct.unpack("<II", ss[pc + 32:pc + 40])
        if got_size != msize or got_nonce != auxpow["chain_merkle_nonce"]:
            errs.append("size/nonce mismatch")
    return errs


# ---------------------------------------------------------------------------
# Runner over vectors/ledger-scripts-and-opreturn.json (+ wire auxpow items)
# ---------------------------------------------------------------------------

def run_ledger_suite():
    with open(os.path.join(ROOT, "vectors/ledger-scripts-and-opreturn.json"), "rb") as f:
        V = json.loads(f.read())
    rows = []  # (section, id, verdict, refusal, ok, note)

    def emit(section, rid, verdict, refusal, ok, note=""):
        rows.append((section, rid, verdict, refusal, ok, note))

    # cpfp_anchor: suite integrity (no row) — SPEC-02 §3.4 / §6.3
    ca = V["cpfp_anchor"]
    integrity = (ca["p2a_script_pubkey_hex"] == "51024e73" and ca["p2a_bytes"] == 4 and ca["p2a_dust_floor_base_units"] == 240
                 and ca["truc_version"] == 3 and ca["forbidden_bare_op_true_hex"] == "51"
                 and ca["nc28_minrelaytxfee_base_units_per_kvb"] == 100000)
    if not integrity:
        GAPS.append("cpfp_anchor integrity constants disagree with SPEC-02 §3.4/§6.3")

    for it in V["bip68_csv_golden"]:
        try:
            enc = csv_push(it["delay_blocks"])
            ws, spk = compile_policy(it["policy"])
            ok = (enc.hex() == it["script_int_hex"] and ws.hex() == it["witness_script_hex"]
                  and spk.hex() == it["script_pubkey_hex"] and it["policy"]["delay_blocks"] == it["delay_blocks"])
            emit("bip68_csv_golden", "bip68_csv_golden#" + it["id"], "PASS", "", ok, "" if ok else "mismatch")
        except Refuse as e:
            emit("bip68_csv_golden", "bip68_csv_golden#" + it["id"], "REFUSE", e.code, False, e.why)

    for it in V["cast_to_bool_checks"]:
        got = cast_to_bool(bytes.fromhex(it["item_hex"]))
        emit("cast_to_bool_checks", "cast_to_bool_checks#" + it["id"], "PASS", "", got == it["expected_bool"])

    mb = V["merkle_batch_0x02"]
    ds, root = merkle_root([bytes.fromhex(x) for x in mb["unsorted_input_digests"]])
    frame = decode_slnk(bytes.fromhex(mb["opreturn_hex"]))
    commit = bytes.fromhex(frame["commitment"])
    ok_root = (root.hex() == mb["merkle_root"] and [d.hex() for d in ds] == mb["sorted_digests"]
               and frame["action"] == 0x02 and commit == root)
    emit("merkle_batch_0x02", "merkle_batch_0x02#root", "PASS", "", ok_root)
    for i, pr in enumerate(mb["proofs"]):
        try:
            verify_merkle_proof(pr, commit)
            emit("merkle_batch_0x02", "merkle_batch_0x02#proof-%d" % i, "PASS", "", True)
        except Refuse as e:
            emit("merkle_batch_0x02", "merkle_batch_0x02#proof-%d" % i, "REFUSE", e.code, False, e.why)
    try:
        verify_merkle_proof(mb["negative_tampered_proof"], commit)
        emit("merkle_batch_0x02", "merkle_batch_0x02#negative_tampered_proof", "PASS", "", False, "tampered proof accepted")
    except Refuse as e:
        emit("merkle_batch_0x02", "merkle_batch_0x02#negative_tampered_proof", "REFUSE", e.code, e.code == "CHAIN_FRAME_INVALID")

    for it in V["namecoin_consensus_retargets"]["mainnet_archival"]:
        anc = retarget_ancestor_height(it["height"], "main")
        nb = next_bits(int(it["prev_bits_hex"], 16), it["prev_block_time"], it["epoch_start_time"], "main")
        ok = anc == it["ancestor_height"] and "%08x" % nb == it["expected_next_bits_hex"]
        emit("namecoin_consensus_retargets", "namecoin_consensus_retargets#%d" % it["height"], "PASS", "", ok,
             "anc=%d bits=%08x" % (anc, nb))
    for it in V["namecoin_consensus_retargets"].get("mainnet_auxpow_archival", []):
        GAPS.append("mainnet_auxpow_archival present but not implemented")

    nps = V["namecoin_prefix_scripts"]
    for it in nps["consensus_raw_positive"]:
        p = parse_cnamescript(bytes.fromhex(it["script_hex"]))
        ok = (p is not None and p["op"] == it["expected_op"] and p["args"][0].hex() == it["expected_name_hex"]
              and p["args"][-1].hex() == it["expected_value_hex"] and p["trailing"].hex() == it["expected_trailing_spk_hex"])
        emit("namecoin_prefix_scripts.consensus_raw_positive", "namecoin_prefix_scripts.consensus_raw_positive#" + it["id"],
             "PASS", "", ok)
    for it in nps["negative"]:
        rid = "namecoin_prefix_scripts.negative#" + it["id"]
        try:
            parse_name_script_strict(bytes.fromhex(it["script_hex"]))
            emit("namecoin_prefix_scripts.negative", rid, "PASS", "", False, "accepted")
        except Refuse as e:
            emit("namecoin_prefix_scripts.negative", rid, "REFUSE", e.code, e.code == it["expected_refusal"], e.why)
    for it in nps["positive"]:
        rid = "namecoin_prefix_scripts.positive#" + it["id"]
        try:
            got = parse_name_script_strict(bytes.fromhex(it["script_hex"]))
            emit("namecoin_prefix_scripts.positive", rid, "PASS", "", got == it["parsed"], "" if got == it["parsed"] else json.dumps(got))
        except Refuse as e:
            emit("namecoin_prefix_scripts.positive", rid, "REFUSE", e.code, False, e.why)

    for it in V["opreturn_criticality"]:
        rid = "opreturn_criticality#" + it["id"]
        try:
            d = to_vector_shape(decode_slnk(bytes.fromhex(it["script_hex"])))
            emit("opreturn_criticality", rid, "PASS", "", d == it["decoded"], "" if d == it["decoded"] else json.dumps(d))
        except Refuse as e:
            emit("opreturn_criticality", rid, "REFUSE", e.code, False, e.why)

    for it in V["opreturn_frames"]:
        rid = "opreturn_frames#" + it["id"]
        try:
            spk = bytes.fromhex(it["script_hex"])
            d = to_vector_shape(decode_slnk(spk))
            ok = d == it["decoded"] and len(spk) == it["script_bytes"] and d["action"] == it["action"]
            emit("opreturn_frames", rid, "PASS", "", ok, "" if ok else json.dumps(d))
        except Refuse as e:
            emit("opreturn_frames", rid, "REFUSE", e.code, False, e.why)

    for it in V["opreturn_ignored"]:
        rid = "opreturn_ignored#" + it["id"]
        cls = classify_opreturn(bytes.fromhex(it["script_hex"]))
        emit("opreturn_ignored", rid, "PASS", "", cls == "slsc", cls)

    for it in V["opreturn_negative"]:
        rid = "opreturn_negative#" + it["id"]
        try:
            decode_slnk(bytes.fromhex(it["script_hex"]))
            emit("opreturn_negative", rid, "PASS", "", False, "accepted")
        except Refuse as e:
            emit("opreturn_negative", rid, "REFUSE", e.code, e.code == it["expected_refusal"], e.why)

    for it in V["script_policies"]:
        rid = "script_policies#" + it["id"]
        try:
            ws, spk = compile_policy(it["policy"])
            ok = ws.hex() == it["witness_script_hex"] and spk.hex() == it["script_pubkey_hex"] and len(spk) == it["script_pubkey_bytes"]
            emit("script_policies", rid, "PASS", "", ok)
        except Refuse as e:
            emit("script_policies", rid, "REFUSE", e.code, False, e.why)
    for it in V["script_policies_negative"]:
        rid = "script_policies_negative#" + it["id"]
        try:
            compile_policy(it["policy"])
            emit("script_policies_negative", rid, "PASS", "", False, "accepted")
        except Refuse as e:
            emit("script_policies_negative", rid, "REFUSE", e.code, e.code == it["expected_refusal"], e.why)
    return rows


def run_wire_auxpow():
    with open(os.path.join(ROOT, "vectors/wire-jcs-and-hashes.json"), "rb") as f:
        W = json.loads(f.read())
    a = W["artifact_and_log_primitives"]
    rows = []
    for it in a["auxpow_expected_index_goldens"]:
        got = get_expected_index(it["nonce"], it["chain_id"], it["merkle_size"])
        rows.append(("artifact_and_log_primitives.auxpow_expected_index_goldens",
                     "artifact_and_log_primitives.auxpow_expected_index_goldens#" + it["id"], "PASS", "",
                     got == it["expected_index"], "got=%d" % got))
    r = a["auxpow_parent_is_auxpow_reject"]
    errs = check_header_auxpow(r["header_hex"], r["height"], r["network"], r["auxpow"])
    ok = errs == ["parent header has AuxPoW version bit (!parentBlock.IsAuxpow())"]
    rows.append(("artifact_and_log_primitives.auxpow_parent_is_auxpow_reject",
                 "artifact_and_log_primitives.auxpow_parent_is_auxpow_reject#0",
                 "REFUSE" if errs else "PASS", "TICKET_PROOF_INVALID" if errs else "", ok, "; ".join(errs)))
    return rows


def ndjson_line(suite, rid, verdict, refusal, ok):
    return json.dumps({"id": rid, "ok": ok, "refusal_code": refusal, "suite": suite, "verdict": verdict},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def main(argv):
    ledger = run_ledger_suite()
    # RUNNERS §7.2: direct suites sorted by section prefix before '#', preserving fixture order (stable sort)
    ledger_sorted = sorted(ledger, key=lambda r: r[1].split("#", 1)[0])
    wire = run_wire_auxpow()
    out_lines = []
    npass = 0
    print("== vectors/ledger-scripts-and-opreturn.json (%d rows) ==" % len(ledger_sorted))
    for sec, rid, verdict, refusal, ok, note in ledger_sorted:
        npass += ok
        print("%-4s %-90s %-6s %-26s %s" % ("OK" if ok else "FAIL", rid, verdict, refusal, note))
        out_lines.append(ndjson_line("ledger-scripts-and-opreturn.json", rid, verdict, refusal, ok))
    wpass = 0
    print("== vectors/wire-jcs-and-hashes.json AuxPoW items (%d rows) ==" % len(wire))
    for sec, rid, verdict, refusal, ok, note in wire:
        wpass += ok
        print("%-4s %-90s %-6s %-26s %s" % ("OK" if ok else "FAIL", rid, verdict, refusal, note))
    wire_lines = [ndjson_line("wire-jcs-and-hashes.json", r[1], r[2], r[3], r[4]) for r in wire]
    # Compare against canonical reference NDJSON when available (byte-level per row)
    ref_path = os.environ.get("REF_NDJSON", "/tmp/claude-1001/s/447856876254/scratchpad/runs/full.ndjson")
    cmp_note = "reference NDJSON not available"
    if os.path.exists(ref_path):
        with open(ref_path, "r", encoding="utf-8") as f:
            ref = [l.rstrip("\n") for l in f]
        ref_ledger = [l for l in ref if '"suite":"ledger-scripts-and-opreturn.json"' in l]
        ref_wire = [l for l in ref if '"suite":"wire-jcs-and-hashes.json"' in l and "auxpow" in l]
        same_l = ref_ledger == out_lines
        same_w = ref_wire == wire_lines
        diff = [(a, b) for a, b in zip(ref_ledger, out_lines) if a != b]
        cmp_note = ("ledger rows byte-identical to reference: %s (%d ref rows); auxpow wire rows identical: %s; first diffs: %s"
                    % (same_l, len(ref_ledger), same_w, diff[:3]))
    print("SUMMARY ledger %d/%d ok; auxpow wire %d/%d ok" % (npass, len(ledger_sorted), wpass, len(wire)))
    print("NDJSON-CMP", cmp_note)
    print("GAPS", json.dumps(GAPS))
    if "--ndjson" in argv:
        with open(os.path.join(HERE, "cleanroom_ledger.ndjson"), "w", encoding="utf-8") as f:
            for l in out_lines + wire_lines:
                f.write(l + "\n")
    return 0 if (npass == len(ledger_sorted) and wpass == len(wire)) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
