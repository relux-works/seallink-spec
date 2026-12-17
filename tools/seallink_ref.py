#!/usr/bin/env python3
"""
SealLink v1.0 Zero-Dependency Reference Primitives (Python 3.9+ stdlib).

Implements normative primitives from SPEC-01, SPEC-02, SPEC-04, SPEC-05, SPEC-06:
  - Restricted RFC 8785 JCS serializer & strict validator (SL-WIRE-001..008)
  - BIP-340 tagged hashes, object_id, signing_digest, content_addr, clause_commit
  - Pure-Python secp256k1 BIP-340 Schnorr signing & verification
  - Pure-Python RIPEMD-160 / HASH160 fallback (OpenSSL 3 safe)
  - Namecoin ScriptPolicy compiler & NAME_NEW / NAME_FIRSTUPDATE / NAME_UPDATE parser
  - SLNK OP_RETURN framing & 0x02 Merkle batch tree (sorted, tagged, odd-promotion)
  - 7-predicate Constraint Algebra, capability attenuation, R8.5 & R8.6 checks
  - Hash-chained journal commitments
"""

from __future__ import annotations

import base64
import decimal
import functools
import hashlib
import hmac
import ipaddress
import json
import math
from pathlib import Path
import re
import struct
from typing import Any
import urllib.parse

# ============================================================================
# 1. Pure-Python RIPEMD-160 (OpenSSL 3 safe) & HASH160
# ============================================================================

_R1 = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
]
_R2 = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
]
_S1 = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
]
_S2 = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
]


def _rol32(x: int, n: int) -> int:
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
    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    bit_len = len(data) * 8
    padded = data + b"\x80"
    padded += b"\x00" * ((56 - len(padded) % 64) % 64)
    padded += struct.pack("<Q", bit_len)

    k1 = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    k2 = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]

    for off in range(0, len(padded), 64):
        x = struct.unpack("<16I", padded[off : off + 64])
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            r = j // 16
            t = (_rol32((al + _f(j, bl, cl, dl) + x[_R1[j]] + k1[r]) & 0xFFFFFFFF, _S1[j]) + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, _rol32(cl, 10), bl, t
            t = (_rol32((ar + _f(79 - j, br, cr, dr) + x[_R2[j]] + k2[r]) & 0xFFFFFFFF, _S2[j]) + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, _rol32(cr, 10), br, t
        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


# ============================================================================
# 2. BIP-340 Tagged Hashes & SealLink Three Hashes (SPEC-01 §3, §5, SPEC-06 §6)
# ============================================================================

def tagged_hash(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode("ascii"))
    return sha256(t + t + msg)


def h_tag512(tag: str, msg: bytes) -> bytes:
    """PR1 digest prerequisite only: SHA512(SHA512(ASCII(tag)) twice || msg)."""
    t = hashlib.sha512(tag.encode("ascii")).digest()
    return hashlib.sha512(t + t + msg).digest()


# Qualified names select the v2 profile. RPC always reports the short chain name.
NAMECOIN_V2_NETWORKS = {"namecoin:main": "main", "namecoin:regtest": "regtest"}


def derive_actor_id_v2(genesis_preimage: dict[str, Any]) -> str:
    """Closed six-field genesis helper for canonical Namecoin v2 networks; this does not verify PQ authority."""
    fields = {"controller_policy_sha256", "created_at", "genesis", "genesis_nonce",
              "network", "recovery_policy_sha256"}
    if not isinstance(genesis_preimage, dict):
        raise ValueError("WIRE_VALUE")
    else:
        if any(v is None for v in genesis_preimage.values()):
            raise ValueError("WIRE_VALUE")
        if set(genesis_preimage) != fields:
            raise ValueError("WIRE_MEMBER")
        for key in fields - {"created_at", "network"}:
            if not isinstance(genesis_preimage[key], str) or not re.fullmatch(r"[0-9a-f]{64}", genesis_preimage[key]):
                raise ValueError("WIRE_VALUE")
        created_at = genesis_preimage["created_at"]
        if type(created_at) is not int or not 1 <= created_at <= 9007199254740991:
            raise ValueError("WIRE_VALUE")
        if genesis_preimage["network"] not in tuple(NAMECOIN_V2_NETWORKS):
            raise ValueError("WIRE_VALUE")
        return tagged_hash("seallink-actor-id/2", jcs_encode(genesis_preimage)).hex()


def seallink_v2_fips_context(alg_id: str) -> bytes:
    """Frozen pure-FIPS context; composites remain inactive pending component preimages."""
    if alg_id not in {"ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
                      "slh-dsa-sha2-128s", "slh-dsa-sha2-192s"}:
        raise ValueError("WIRE_VALUE")
    return ("seallink-v2:" + alg_id).encode("ascii")


def object_id(payload_obj: dict[str, Any]) -> str:
    return sha256(jcs_encode(payload_obj)).hex()


def signing_digest(payload_obj: dict[str, Any]) -> bytes:
    obj_type = payload_obj["type"]
    return tagged_hash(obj_type, jcs_encode(payload_obj))


def content_addr(full_obj: dict[str, Any]) -> str:
    return sha256(jcs_encode(full_obj)).hex()


def guardian_approval_digest(payload_obj: dict[str, Any], slot: int, guardian_name: str) -> bytes:
    """Per-slot domain-separated digest for ward guardian_approvals (SPEC-01 §4.2, SPEC-04 §3, D19-DEC-7A)."""
    if not isinstance(slot, int) or isinstance(slot, bool) or not (1 <= slot <= 8):
        raise ValueError("guardian approval slot must be in 1..8")
    if not isinstance(guardian_name, str) or not guardian_name:
        raise ValueError("guardian_name must be a non-empty string")
    return tagged_hash(
        "seallink-guardian-approval/1",
        signing_digest(payload_obj) + struct.pack(">I", slot) + guardian_name.encode("utf-8"),
    )


def checkpoint_state_id(cp_payload: dict[str, Any]) -> str:
    """Semantic checkpoint state digest excluding prev_log_outpoint so honest RBF shares state_id (SPEC-05 §6)."""
    reduced = {k: v for k, v in cp_payload.items() if k != "prev_log_outpoint"}
    return object_id(reduced)


def clause_commit(salt_hex: str, clause_obj: dict[str, Any]) -> str:
    if not isinstance(salt_hex, str) or not HEX64_RE.match(salt_hex):
        raise ValueError("salt must be 32 bytes")
    salt_bytes = bytes.fromhex(salt_hex)
    return tagged_hash("seallink-clause/1", salt_bytes + jcs_encode(clause_obj, allow_lf_paths=CLAUSE_LF_PATHS)).hex()


def pii_disclosure_digest(holder: str, recipient: str, vault: str, fields: dict[str, str]) -> str:
    """Normative Phase-2 federated PII disclosure fields_sha256 preimage (SPEC-07 §3, D19-DEC-6)."""
    if not (isinstance(holder, str) and holder and isinstance(recipient, str) and recipient and isinstance(vault, str) and vault):
        raise ValueError("holder, recipient, and vault must be non-empty strings")
    if not isinstance(fields, dict) or not fields:
        raise ValueError("fields must be a non-empty dict of {field_name: hex64}")
    for k, v in fields.items():
        if not isinstance(k, str) or not k or not isinstance(v, str) or not HEX64_RE.match(v):
            raise ValueError("fields entries must map non-empty strings to 64-hex digests")
    return tagged_hash(
        "seallink-pii-disclosure/1",
        jcs_encode({"fields": fields, "holder": holder, "recipient": recipient, "vault": vault}),
    ).hex()


def journal_commit_init(journal_id_hex: str, network: str, genesis_hex: str) -> str:
    """Symmetric BIP-340 tagged journal initial commitment c(0) (SPEC-06 §6, D18-DEC-1)."""
    if not isinstance(journal_id_hex, str) or not HEX64_RE.match(journal_id_hex):
        raise ValueError("journal_id must be 32 bytes")
    if not isinstance(genesis_hex, str) or not HEX64_RE.match(genesis_hex):
        raise ValueError("genesis must be 32 bytes")
    if not isinstance(network, str) or not network:
        raise ValueError("network must be a non-empty string")
    return tagged_hash(
        "seallink-journal-init/1",
        jcs_encode({"genesis": genesis_hex, "journal_id": journal_id_hex, "network": network}),
    ).hex()


def journal_commit_step(prev_commit_hex: str, entry_obj: dict[str, Any]) -> str:
    """Symmetric BIP-340 tagged journal step commitment c(n) (SPEC-06 §6, D18-DEC-1)."""
    if not isinstance(prev_commit_hex, str) or not HEX64_RE.match(prev_commit_hex):
        raise ValueError("prev_commit must be 32 bytes")
    prev_b = bytes.fromhex(prev_commit_hex)
    return tagged_hash("seallink-journal-step/1", prev_b + jcs_encode(entry_obj)).hex()


# ============================================================================
# 3. Restricted RFC 8785 JCS (SPEC-01 §1-2)
# ============================================================================

# Exact schema paths annotated with "x-seallink-allow-lf": true (SPEC-01 §1 SL-WIRE-005)
ALLOW_LF_ENVELOPE_BY_TYPE: dict[str, frozenset[tuple[str, ...]]] = {
    "seallink-grant/1": frozenset({("payload", "terms_text")}),
    "seallink-termination/1": frozenset({("payload", "reason")}),
}
ALLOW_LF_BARE_BY_TYPE: dict[str, frozenset[tuple[str, ...]]] = {
    "seallink-grant/1": frozenset({("terms_text",)}),
    "seallink-termination/1": frozenset({("reason",)}),
    "seallink-card/1": frozenset({("role",)}),
}
ALLOW_LF_BY_TYPE: dict[str, frozenset[tuple[str, ...]]] = {
    "seallink-grant/1": frozenset({("payload", "terms_text"), ("terms_text",)}),
    "seallink-termination/1": frozenset({("reason",), ("payload", "reason")}),
    "seallink-card/1": frozenset({("role",)}),
}
CLAUSE_LF_PATHS: frozenset[tuple[str, ...]] = frozenset({("text",)})
MAX_UINT53 = 9007199254740991
MAX_UINT53_STR = "9007199254740991"
MAX_UINT64 = 18446744073709551615
UINT64_STR_RE = re.compile(r"\A(0|[1-9][0-9]{0,19})\Z")
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
HEX66_COMPRESSED_RE = re.compile(r"\A0[23][0-9a-f]{64}\Z")
HEX128_RE = re.compile(r"\A[0-9a-f]{128}\Z")
HEX_EVEN_LOWER_RE = re.compile(r"\A(?:[0-9a-f]{2})+\Z")


def _extract_root_type_and_shape(obj: Any) -> tuple[str | None, bool]:
    """Extract canonical object type matching SPEC-01 Step 6 (payload.type with NO root fallback when payload present, D21-FIX-31) and envelope flag."""
    if not isinstance(obj, dict):
        return None, False
    if "payload" in obj:
        p = obj.get("payload")
        if isinstance(p, dict) and isinstance(p.get("type"), str):
            return p["type"], True
        return None, True
    t = obj.get("type")
    if isinstance(t, str):
        return t, False
    return None, False


def _extract_root_type(obj: Any) -> str | None:
    return _extract_root_type_and_shape(obj)[0]


def _path_allows_lf(
    root_type: str | None,
    path: tuple[str, ...],
    extra_allow_lf: frozenset[tuple[str, ...]] | None = None,
    *,
    is_envelope: bool | None = None,
) -> bool:
    if extra_allow_lf is not None and path in extra_allow_lf:
        return True
    if root_type is None:
        allowed = None
    elif is_envelope is True:
        allowed = ALLOW_LF_ENVELOPE_BY_TYPE.get(root_type)
    elif is_envelope is False:
        allowed = ALLOW_LF_BARE_BY_TYPE.get(root_type)
    else:
        allowed = ALLOW_LF_BY_TYPE.get(root_type)
    return bool(allowed and path in allowed)


def _utf16_sort_key(s: str) -> bytes:
    return s.encode("utf-16-be")


def _validate_string(s: str, allow_lf: bool) -> bool:
    for ch in s:
        cp = ord(ch)
        if cp < 0x20:
            if allow_lf and cp == 0x0A:
                continue
            return False
        if 0x7F <= cp <= 0x9F:
            return False
        if 0xD800 <= cp <= 0xDFFF:
            return False
        # SPEC-01 SL-WIRE-005 (D19-DEC-7B): forbid Unicode noncharacters U+FDD0..U+FDEF and U+xxFFFE/U+xxFFFF
        if 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE:
            return False
    return True


def _encode_jcs_str(s: str) -> str:
    out = ['"']
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_serialize(
    val: Any,
    root_type: str | None = None,
    path: tuple[str, ...] = (),
    depth: int = 0,
    allow_lf_paths: frozenset[tuple[str, ...]] | None = None,
    *,
    is_envelope: bool | None = None,
) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        if val < 0 or val > MAX_UINT53:
            raise ValueError("WIRE_NUMBER")
        return str(val)
    if isinstance(val, float):
        raise ValueError("WIRE_NUMBER")
    if isinstance(val, str):
        allow_lf = _path_allows_lf(root_type, path, allow_lf_paths, is_envelope=is_envelope)
        if not _validate_string(val, allow_lf):
            raise ValueError("WIRE_STRING")
        return _encode_jcs_str(val)
    if isinstance(val, list):
        next_depth = depth + 1
        if next_depth > 16:
            raise ValueError("WIRE_SIZE")
        return "[" + ",".join(
            _jcs_serialize(x, root_type, path + ("[]",), next_depth, allow_lf_paths, is_envelope=is_envelope)
            for x in val
        ) + "]"
    if isinstance(val, dict):
        next_depth = depth + 1
        if next_depth > 16:
            raise ValueError("WIRE_SIZE")
        # D24-FIX-13 (NEW-S1-07): validate all keys BEFORE UTF-16 sorting so lone surrogates emit WIRE_STRING (never raw UnicodeEncodeError)
        for k in val:
            if not isinstance(k, str) or not _validate_string(k, False):
                raise ValueError("WIRE_STRING")
        items = sorted(val.items(), key=lambda kv: _utf16_sort_key(kv[0]))
        parts = []
        for k, v in items:
            parts.append(
                f"{_encode_jcs_str(k)}:{_jcs_serialize(v, root_type, path + (k,), next_depth, allow_lf_paths, is_envelope=is_envelope)}"
            )
        return "{" + ",".join(parts) + "}"
    raise ValueError("WIRE_VALUE")


def jcs_encode(
    obj: dict[str, Any],
    *,
    allow_lf_paths: frozenset[tuple[str, ...]] | None = None,
    allow_typed_lf: bool = True,
) -> bytes:
    if not isinstance(obj, dict):
        raise ValueError("WIRE_JSON")
    root_type, is_env = _extract_root_type_and_shape(obj) if allow_typed_lf else (None, False)
    return _jcs_serialize(obj, root_type, (), 0, allow_lf_paths, is_envelope=is_env).encode("utf-8")


def _collect_depth_and_value_errors(
    val: Any,
    root_type: str | None,
    path: tuple[str, ...],
    depth: int,
    errs: set[str],
    allow_lf_paths: frozenset[tuple[str, ...]] | None = None,
    *,
    is_envelope: bool | None = None,
) -> None:
    if val is None:
        errs.add("WIRE_VALUE")
        return
    if isinstance(val, bool):
        return
    if isinstance(val, float):
        errs.add("WIRE_NUMBER")
        return
    if isinstance(val, int):
        return
    if isinstance(val, str):
        if not _validate_string(val, _path_allows_lf(root_type, path, allow_lf_paths, is_envelope=is_envelope)):
            errs.add("WIRE_STRING")
        return
    if isinstance(val, (list, dict)) and depth + 1 > 16:
        # Step 4a: the root object is container depth 1 (defence in depth behind the lexical scan).
        errs.add("WIRE_SIZE")
        return
    if isinstance(val, list):
        for item in val:
            _collect_depth_and_value_errors(item, root_type, path + ("[]",), depth + 1, errs, allow_lf_paths, is_envelope=is_envelope)
        return
    if isinstance(val, dict):
        for k, v in val.items():
            if not _validate_string(k, False):
                errs.add("WIRE_STRING")
            _collect_depth_and_value_errors(v, root_type, path + (k,), depth + 1, errs, allow_lf_paths, is_envelope=is_envelope)
        return
    errs.add("WIRE_VALUE")


def _scan_container_depth(text: str) -> tuple[int, bool]:
    """Iterative O(n) string-aware lexical container depth scan (guards json.loads against RecursionError)."""
    cur = 0
    best = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            cur += 1
            best = max(best, cur)
        elif ch in "}]":
            cur -= 1
            if cur < 0:
                return best, False
    return best, (not in_str and cur == 0)


_ASCII_DIGITS = frozenset("0123456789")
_VALUE_DELIMS = frozenset(("", ":", ",", "[", "{", " ", "\t", "\r", "\n"))
_END_DELIMS = frozenset((",", "}", "]", " ", "\t", "\r", "\n"))


class _JsonConstantError(ValueError):
    """Raised on non-RFC-8259 Python JSON extensions (NaN, Infinity, -Infinity) so they always map to WIRE_JSON."""


def _reject_json_constant(_tok: str) -> Any:
    raise _JsonConstantError("non-RFC8259 JSON constant")


def _is_malformed_number_error(text: str, pos: int) -> bool:
    """Detect malformed ASCII numeric tokens (`01`, `-01`, `+1`, `.5`, `-.5`, `1.`, `1e`) so they map deterministically to WIRE_NUMBER (SPEC-01 §7, M-2)."""
    if pos < 0 or pos >= len(text):
        return False
    prev = text[pos - 1] if pos >= 1 else ""
    prev2 = text[pos - 2] if pos >= 2 else ""
    ch = text[pos]
    nxt = text[pos + 1] if pos + 1 < len(text) else ""
    nxt2 = text[pos + 2] if pos + 2 < len(text) else ""
    # Leading zero like 01, 00, -01 (strictly ASCII digits)
    if prev == "0" and ch in _ASCII_DIGITS and (prev2 in _VALUE_DELIMS or prev2 == "-"):
        return True
    # Explicit plus sign like +1 or +.5
    if ch == "+" and (nxt in _ASCII_DIGITS or (nxt == "." and nxt2 in _ASCII_DIGITS)) and prev in _VALUE_DELIMS:
        return True
    # Leading decimal point like .5 or -.5
    if ch == "." and nxt in _ASCII_DIGITS and (prev in _VALUE_DELIMS or prev == "-"):
        return True
    if ch == "-" and nxt == "." and nxt2 in _ASCII_DIGITS and prev in _VALUE_DELIMS:
        return True
    # Extra decimal point like 1.2.3 or fractional exponent like 1e5.5
    if ch == "." and prev in _ASCII_DIGITS and nxt in _ASCII_DIGITS:
        return True
    # Trailing decimal point like 1. (JSONDecodeError may point at '.' OR at the delimiter after '.')
    if ch == "." and prev in _ASCII_DIGITS and (nxt == "" or nxt in _END_DELIMS):
        return True
    if prev == "." and prev2 in _ASCII_DIGITS and ch in _END_DELIMS:
        return True
    # Incomplete exponent like 1e, 1E, 1e+, 1e-
    if ch in ("e", "E") and prev in _ASCII_DIGITS and (nxt == "" or nxt in _END_DELIMS or (nxt in ("+", "-") and (nxt2 == "" or nxt2 in _END_DELIMS))):
        return True
    if prev in ("e", "E") and prev2 in _ASCII_DIGITS and ch in _END_DELIMS:
        return True
    return False


_NUM_TOKEN_CHARS = frozenset("0123456789+-eE.")


def _sanitize_malformed_numbers_for_scan(text: str) -> tuple[str, bool]:
    """Replace lexically malformed ASCII numeric value tokens outside strings with `0` so
    `jcs_validate` can still run Step 4a (`WIRE_DUPLICATE`) and Step 4b (`null -> WIRE_VALUE`)
    strictly before emitting `WIRE_NUMBER` (`SPEC-01 §7 Step 2 & 4b`, `WIRE-07`)."""
    out: list[str] = []
    i = 0
    n = len(text)
    replaced = False
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            esc = False
            while j < n:
                c = text[j]
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    j += 1
                    break
                j += 1
            out.append(text[i:j])
            i = j
            continue
        prev = text[i - 1] if i > 0 else ""
        if ch in _NUM_TOKEN_CHARS and prev in _VALUE_DELIMS:
            j = i
            while j < n and text[j] in _NUM_TOKEN_CHARS:
                j += 1
            tok = text[i:j]
            if tok:
                nxt = text[j] if j < n else ""
                # SPEC-01 §7 Step 2c (D21-FIX-31): ANY maximal [0-9+\-.eE]+ JSON value token containing at least
                # one ASCII digit that fails RFC 8259 number grammar maps deterministically to WIRE_NUMBER!
                if (nxt == "" or nxt in _END_DELIMS) and any(d in _ASCII_DIGITS for d in tok):
                    try:
                        # D19-FIX-09: avoid CPython 4300-digit int() ValueError DoS when scanning over-length numeric tokens
                        json.loads(tok, parse_int=lambda _s: 0, parse_float=lambda _s: 0.0)
                        out.append(tok)
                    except json.JSONDecodeError:
                        out.append("0")
                        replaced = True
                else:
                    out.append(tok)
                i = j
                continue
        out.append(ch)
        i += 1
    return "".join(out), replaced


def jcs_validate(
    raw: bytes,
    max_bytes: int = 1048576,
    *,
    allow_lf_paths: frozenset[tuple[str, ...]] | None = None,
    allow_typed_lf: bool = True,
) -> tuple[bool, Any]:
    """Validate raw bytes against SPEC-01 §1-2 pipeline steps 1..6 (whole-tree precedence: WIRE_SIZE -> WIRE_JSON -> WIRE_DUPLICATE -> WIRE_VALUE -> WIRE_NUMBER -> WIRE_STRING -> WIRE_NOT_CANONICAL)."""
    if len(raw) > max_bytes:
        return False, "WIRE_SIZE"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, "WIRE_JSON"

    # SL-WIRE-002: single RFC 8259 JSON object with no leading or trailing bytes (including whitespace or BOM)
    if raw.startswith(b"\xef\xbb\xbf") or not text or text[0] != "{" or text[-1] in " \t\r\n":
        return False, "WIRE_JSON"

    # Iterative depth guard enforcing SPEC-01 §7 Step 2 (lexical depth > 16 -> immediate WIRE_SIZE; H-20, F-19)
    lex_depth, _lex_balanced = _scan_container_depth(text)
    if lex_depth > 16:
        return False, "WIRE_SIZE"

    dup_found = False
    bad_num = False

    def pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal dup_found
        d: dict[str, Any] = {}
        for k, v in pairs:
            if k in d:
                dup_found = True
            d[k] = v
        return d

    def parse_float(_s: str) -> float:
        nonlocal bad_num
        bad_num = True
        return 0.0

    def parse_int(s: str) -> int:
        nonlocal bad_num
        if s.startswith("-"):
            bad_num = True
            return 0
        # Bounds check BEFORE int(s) so huge integers (>4300 digits on CPython >=3.11) deterministically return WIRE_NUMBER (M03 / R12-M6)!
        if len(s) > 16 or not all(c in _ASCII_DIGITS for c in s) or (len(s) == 16 and s > MAX_UINT53_STR):
            bad_num = True
            return 0
        return int(s)

    try:
        obj = json.loads(
            text,
            object_pairs_hook=pairs_hook,
            parse_float=parse_float,
            parse_int=parse_int,
            parse_constant=_reject_json_constant,
        )
    except _JsonConstantError:
        return False, "WIRE_JSON"
    except json.JSONDecodeError:
        sanitized, did_replace = _sanitize_malformed_numbers_for_scan(text)
        if did_replace:
            dup_found = False
            bad_num = True
            try:
                obj = json.loads(
                    sanitized,
                    object_pairs_hook=pairs_hook,
                    parse_float=parse_float,
                    parse_int=parse_int,
                    parse_constant=_reject_json_constant,
                )
            except (_JsonConstantError, json.JSONDecodeError):
                return False, "WIRE_JSON"
        else:
            return False, "WIRE_JSON"

    assert isinstance(obj, dict)
    if dup_found:
        return False, "WIRE_DUPLICATE"
    root_type, is_env = _extract_root_type_and_shape(obj) if allow_typed_lf else (None, False)
    val_errs: set[str] = set()
    _collect_depth_and_value_errors(obj, root_type, (), 0, val_errs, allow_lf_paths, is_envelope=is_env)
    if bad_num:
        val_errs.add("WIRE_NUMBER")
    # Strict whole-tree precedence (SPEC-01 §7, R3 Blocker #5): WIRE_VALUE before WIRE_NUMBER before WIRE_STRING!
    for code in ("WIRE_SIZE", "WIRE_VALUE", "WIRE_NUMBER", "WIRE_STRING"):
        if code in val_errs:
            return False, code

    reencoded = jcs_encode(obj, allow_lf_paths=allow_lf_paths, allow_typed_lf=allow_typed_lf)
    if reencoded != raw:
        return False, "WIRE_NOT_CANONICAL"
    return True, obj


# ============================================================================
# 4. Pure-Python secp256k1 & BIP-340 Schnorr
# ============================================================================

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _jac_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = pt
    if y1 == 0 or z1 == 0:
        return (0, 1, 0)
    xx = (x1 * x1) % _P
    yy = (y1 * y1) % _P
    yyyy = (yy * yy) % _P
    s = (4 * x1 * yy) % _P
    m = (3 * xx) % _P
    x3 = (m * m - 2 * s) % _P
    y3 = (m * (s - x3) - 8 * yyyy) % _P
    z3 = (2 * y1 * z1) % _P
    return (x3, y3, z3)


def _jac_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1z1 = (z1 * z1) % _P
    z2z2 = (z2 * z2) % _P
    u1 = (x1 * z2z2) % _P
    u2 = (x2 * z1z1) % _P
    s1 = (y1 * z2 * z2z2) % _P
    s2 = (y2 * z1 * z1z1) % _P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jac_double(p1)
    h = (u2 - u1) % _P
    hh = (h * h) % _P
    hhh = (h * hh) % _P
    r = (s2 - s1) % _P
    v = (u1 * hh) % _P
    x3 = (r * r - hhh - 2 * v) % _P
    y3 = (r * (v - x3) - s1 * hhh) % _P
    z3 = (h * z1 * z2) % _P
    return (x3, y3, z3)


def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _P - 2, _P)) % _P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _P - 2, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _point_mul(p: tuple[int, int] | None, n: int) -> tuple[int, int] | None:
    if p is None:
        return None
    k = n % _N
    if k == 0:
        return None
    r = (0, 1, 0)
    addend = (p[0], p[1], 1)
    while k:
        if k & 1:
            r = _jac_add(r, addend)
        addend = _jac_double(addend)
        k >>= 1
    rx, ry, rz = r
    if rz == 0:
        return None
    z_inv = pow(rz, _P - 2, _P)
    z_inv2 = (z_inv * z_inv) % _P
    return ((rx * z_inv2) % _P, (ry * z_inv2 * z_inv) % _P)


def _in_field(val: int, mod: int) -> bool:
    return 0 <= val < mod


def _in_scalar_range(val: int, lo: int, hi: int) -> bool:
    return lo <= val <= hi


@functools.lru_cache(maxsize=16384)
def _lift_x(x: int) -> tuple[int, int] | None:
    if not _in_field(x, _P):
        return None
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if (y * y) % _P != y_sq:
        return None
    return (x, y if y % 2 == 0 else _P - y)


def deterministic_privkey(label: str) -> bytes:
    """Derive a reproducible non-zero secp256k1 test secret key from an ASCII label (test vectors ONLY)."""
    h = sha256(b"seallink-test-vector-key:" + label.encode("utf-8"))
    d = int.from_bytes(h, "big") % (_N - 1) + 1
    return d.to_bytes(32, "big")


def xonly_pubkey(privkey: bytes) -> str:
    d0 = int.from_bytes(privkey, "big")
    pt = _point_mul(_G, d0)
    assert pt is not None
    return pt[0].to_bytes(32, "big").hex()


def compressed_pubkey(privkey: bytes) -> str:
    d0 = int.from_bytes(privkey, "big")
    pt = _point_mul(_G, d0)
    assert pt is not None
    prefix = b"\x02" if pt[1] % 2 == 0 else b"\x03"
    return (prefix + pt[0].to_bytes(32, "big")).hex()


def is_valid_xonly_pubkey(hex_pk: str) -> bool:
    if not isinstance(hex_pk, str) or not HEX64_RE.match(hex_pk):
        return False
    return _lift_x(int(hex_pk, 16)) is not None


def is_valid_compressed_pubkey(hex_pk: str) -> bool:
    if not isinstance(hex_pk, str) or not HEX66_COMPRESSED_RE.match(hex_pk):
        return False
    return _lift_x(int(hex_pk[2:], 16)) is not None


def schnorr_sign(msg32: bytes, privkey: bytes, aux_rand: bytes = b"\x00" * 32) -> str:
    if len(msg32) != 32 or len(privkey) != 32 or len(aux_rand) != 32:
        raise ValueError("BIP-340 requires 32-byte inputs")
    d0 = int.from_bytes(privkey, "big")
    if not (1 <= d0 <= _N - 1):
        raise ValueError("Invalid secret key")
    pt = _point_mul(_G, d0)
    assert pt is not None
    d = d0 if pt[1] % 2 == 0 else _N - d0
    px = pt[0].to_bytes(32, "big")
    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), tagged_hash("BIP0340/aux", aux_rand)))
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + px + msg32), "big") % _N
    assert k0 != 0, "Zero nonce"
    r_pt = _point_mul(_G, k0)
    assert r_pt is not None
    k = k0 if r_pt[1] % 2 == 0 else _N - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % _N
    s = (k + e * d) % _N
    sig = rx + s.to_bytes(32, "big")
    return sig.hex()


@functools.lru_cache(maxsize=16384)
def schnorr_verify(msg32: bytes, pubkey_hex: str, sig_hex: str) -> bool:
    if len(msg32) != 32 or not isinstance(pubkey_hex, str) or not isinstance(sig_hex, str):
        return False
    if not HEX64_RE.match(pubkey_hex) or not HEX128_RE.match(sig_hex):
        return False
    px_bytes = bytes.fromhex(pubkey_hex)
    sig_bytes = bytes.fromhex(sig_hex)
    pt = _lift_x(int.from_bytes(px_bytes, "big"))
    if pt is None:
        return False
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    if _in_field(s, _N):
        e = int.from_bytes(tagged_hash("BIP0340/challenge", sig_bytes[:32] + px_bytes + msg32), "big") % _N
        r_pt = _point_add(_point_mul(_G, s), _point_mul(pt, (_N - e) % _N))
        return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == r
    return False


# ============================================================================
# 4b. Pure-Python RFC 8032 Ed25519 & SEC 1 NIST P-256 ECDSA (Strict Low-S)
# ============================================================================

DEVICE_ALG_ALLOWED_TYPES = frozenset({
    "seallink-owner-command/1",
    "seallink-statement/1",
    "seallink-auth-challenge/1",
    "seallink-auth-upgrade/1",
    "seallink-invocation/1",
    "seallink-session-open/1",
})

ALL_DEVICE_ALGS = frozenset({
    "bip340",
    "p256",
    "ed25519",
    "ssh-ed25519",
    "fido2-es256",
    "fido2-eddsa",
})
FIDO2_ALGS = frozenset({"fido2-es256", "fido2-eddsa"})
RP_ID_RE = re.compile(
    r"\A(localhost|([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?)\Z"
)


def is_valid_rp_id(rp_id: Any) -> bool:
    """Validate strict RFC-1035 lowercase multi-label WebAuthn rp_id with alphabetic-leading final label or 'localhost' (SPEC-01 §4.1)."""
    # A subdomain of localhost is never a relying party ID (SPEC-01 §7, H-S1-10).
    if isinstance(rp_id, str) and rp_id.endswith(".localhost"):
        return False
    return isinstance(rp_id, str) and 3 <= len(rp_id) <= 253 and bool(RP_ID_RE.match(rp_id))

# --- RFC 8032 Ed25519 (Twisted Edwards: -x^2 + y^2 = 1 + d*x^2*y^2 mod p) ---
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED_P:
        return None
    x2 = ((y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P)) % _ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_recover_x(_ED_BY, 0)
assert _ED_BX is not None
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_ID = (0, 1, 1, 0)


def _ed_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * _ED_D * t1 * t2) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_mul(pt: tuple[int, int, int, int], s: int) -> tuple[int, int, int, int]:
    r = _ED_ID
    addend = pt
    k = s
    while k:
        if k & 1:
            r = _ed_add(r, addend)
        addend = _ed_add(addend, addend)
        k >>= 1
    return r


def _ed_encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _ED_P - 2, _ED_P)
    ax = (x * zi) % _ED_P
    ay = (y * zi) % _ED_P
    b = bytearray(ay.to_bytes(32, "little"))
    b[31] |= (ax & 1) << 7
    return bytes(b)


def _ed_is_identity(pt: tuple[int, int, int, int]) -> bool:
    x, y, z, _ = pt
    return x % _ED_P == 0 and (y - z) % _ED_P == 0


def _ed_is_small_order(pt: tuple[int, int, int, int]) -> bool:
    """Return True iff pt is one of the 8 Ed25519 small-order points (order dividing cofactor 8)."""
    p2 = _ed_add(pt, pt)
    p4 = _ed_add(p2, p2)
    p8 = _ed_add(p4, p4)
    return _ed_is_identity(p8)


def _ed_is_prime_order(pt: tuple[int, int, int, int]) -> bool:
    """Return True iff pt lies strictly in the prime-order Ed25519 subgroup (P != O and [L]P == O; D26-FIX-01 / H-S1-01)."""
    return not _ed_is_identity(pt) and _ed_is_identity(_ed_mul(pt, _ED_L))


def _ed_decode_point(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    sign = (b[31] >> 7) & 1
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED_P)


def deterministic_ed25519_seed(label: str) -> bytes:
    """Derive a reproducible 32-byte Ed25519 seed for test vectors ONLY."""
    return sha256(b"seallink-test-vector-ed25519:" + label.encode("utf-8"))


def ed25519_pubkey(seed32: bytes) -> str:
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_encode_point(_ed_mul(_ED_B, a)).hex()


@functools.lru_cache(maxsize=4096)
def _is_valid_ed25519_pubkey_hex(hex_pk: str) -> bool:
    raw = bytes.fromhex(hex_pk)
    pt = _ed_decode_point(raw)
    return pt is not None and _ed_is_prime_order(pt)


def is_valid_ed25519_pubkey(hex_pk: str) -> bool:
    """Strict canonical prime-order subgroup Ed25519 public key check (SPEC-01 §4.1: y < p, P != O, [L]P == O; D26-FIX-01)."""
    if not isinstance(hex_pk, str) or not HEX64_RE.match(hex_pk):
        return False
    return _is_valid_ed25519_pubkey_hex(hex_pk)


def has_distinct_canonical_device_pks(alg: str, pks: list[str]) -> bool:
    """Return True iff DeviceThresholdPolicy.pks[] has pairwise-distinct canonical point identity (SPEC-01 §4.2, D26-FIX-01 / H-S1-01):
    distinct Ed25519 255-bit y-coordinates (blocking +A/-A negation pairs) for ed25519/ssh-ed25519/fido2-eddsa,
    and distinct compressed P-256 32-byte x-coordinates (blocking 02X/03X negation pairs) for p256/fido2-es256."""
    seen: set[bytes] = set()
    if alg in ("ed25519", "ssh-ed25519", "fido2-eddsa"):
        for pk in pks:
            if not isinstance(pk, str) or len(pk) != 64:
                return False
            try:
                raw = bytes.fromhex(pk)
            except ValueError:
                return False
            key_id = raw[:31] + bytes([raw[31] & 0x7F])
            if key_id in seen:
                return False
            seen.add(key_id)
        return True
    if alg in ("p256", "fido2-es256"):
        for pk in pks:
            if not isinstance(pk, str) or len(pk) != 66:
                return False
            try:
                raw = bytes.fromhex(pk)
            except ValueError:
                return False
            key_id = raw[1:]
            if key_id in seen:
                return False
            seen.add(key_id)
        return True
    return len(set(pks)) == len(pks)


def ed25519_sign(msg: bytes, seed32: bytes) -> str:
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pub_b = _ed_encode_point(_ed_mul(_ED_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED_L
    r_b = _ed_encode_point(_ed_mul(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_b + pub_b + msg).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    sig = r_b + s.to_bytes(32, "little")
    assert ed25519_verify(msg, pub_b.hex(), sig.hex())
    return sig.hex()


@functools.lru_cache(maxsize=4096)
def ed25519_verify(msg: bytes, pubkey_hex: str, sig_hex: str) -> bool:
    """Strict canonical non-small-order cofactorless Ed25519 verification (SPEC-01 §4.1)."""
    if not isinstance(pubkey_hex, str) or not isinstance(sig_hex, str):
        return False
    if not HEX64_RE.match(pubkey_hex) or not HEX128_RE.match(sig_hex):
        return False
    pub_b = bytes.fromhex(pubkey_hex)
    sig_b = bytes.fromhex(sig_hex)
    a_pt = _ed_decode_point(pub_b)
    r_pt = _ed_decode_point(sig_b[:32])
    if a_pt is None or r_pt is None or not _ed_is_prime_order(a_pt) or not _ed_is_prime_order(r_pt):
        return False
    s = int.from_bytes(sig_b[32:], "little")
    if not _in_field(s, _ED_L):
        return False
    k = int.from_bytes(hashlib.sha512(sig_b[:32] + pub_b + msg).digest(), "little") % _ED_L
    lhs = _ed_mul(_ED_B, s)
    rhs = _ed_add(r_pt, _ed_mul(a_pt, k))
    # Strict un-cofactored comparison in projective coordinates: X1*Z2 == X2*Z1 and Y1*Z2 == Y2*Z1
    return (lhs[0] * rhs[2] - rhs[0] * lhs[2]) % _ED_P == 0 and (lhs[1] * rhs[2] - rhs[1] * lhs[2]) % _ED_P == 0


# RFC 7748 Curve25519 low-order u-coordinates modulo 2^255 - 19 (covers all 12 blacklisted 32-byte inputs after clearing bit 255)
_X25519_LOW_ORDER_U = frozenset({
    0,
    1,
    int.from_bytes(bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"), "little"),
    int.from_bytes(bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"), "little"),
    _ED_P - 1,
})


def is_valid_x25519_pubkey(hex_pk: str) -> bool:
    """Validate strictly canonical 32-byte X25519 public key (bit 255 == 0, u < 2^255 - 19, rejecting RFC 7748 low-order points)."""
    if not isinstance(hex_pk, str) or not HEX64_RE.match(hex_pk):
        return False
    raw = bytes.fromhex(hex_pk)
    u = int.from_bytes(raw, "little")
    if u >= _ED_P:
        return False
    return u not in _X25519_LOW_ORDER_U


# --- SEC 1 NIST P-256 (secp256r1) ECDSA with Strict Low-S (s <= n/2) ---
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_HALF_N = _P256_N // 2
_P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _p256_jac_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = pt
    if y1 == 0 or z1 == 0:
        return (0, 1, 0)
    z1z1 = (z1 * z1) % _P256_P
    # Shortcut for a = -3 mod p: 3*(x1 - z1^2)*(x1 + z1^2)
    m = (3 * (x1 - z1z1) * (x1 + z1z1)) % _P256_P
    yy = (y1 * y1) % _P256_P
    yyyy = (yy * yy) % _P256_P
    s = (4 * x1 * yy) % _P256_P
    x3 = (m * m - 2 * s) % _P256_P
    y3 = (m * (s - x3) - 8 * yyyy) % _P256_P
    z3 = (2 * y1 * z1) % _P256_P
    return (x3, y3, z3)


def _p256_jac_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1z1 = (z1 * z1) % _P256_P
    z2z2 = (z2 * z2) % _P256_P
    u1 = (x1 * z2z2) % _P256_P
    u2 = (x2 * z1z1) % _P256_P
    s1 = (y1 * z2 * z2z2) % _P256_P
    s2 = (y2 * z1 * z1z1) % _P256_P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _p256_jac_double(p1)
    h = (u2 - u1) % _P256_P
    hh = (h * h) % _P256_P
    hhh = (h * hh) % _P256_P
    r = (s2 - s1) % _P256_P
    v = (u1 * hh) % _P256_P
    x3 = (r * r - hhh - 2 * v) % _P256_P
    y3 = (r * (v - x3) - s1 * hhh) % _P256_P
    z3 = (h * z1 * z2) % _P256_P
    return (x3, y3, z3)


def _p256_point_mul(p: tuple[int, int] | None, n: int) -> tuple[int, int] | None:
    if p is None:
        return None
    k = n % _P256_N
    if k == 0:
        return None
    r = (0, 1, 0)
    addend = (p[0], p[1], 1)
    while k:
        if k & 1:
            r = _p256_jac_add(r, addend)
        addend = _p256_jac_double(addend)
        k >>= 1
    rx, ry, rz = r
    if rz == 0:
        return None
    z_inv = pow(rz, _P256_P - 2, _P256_P)
    z_inv2 = (z_inv * z_inv) % _P256_P
    return ((rx * z_inv2) % _P256_P, (ry * z_inv2 * z_inv) % _P256_P)


def _p256_point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    rx, ry, rz = _p256_jac_add((p1[0], p1[1], 1), (p2[0], p2[1], 1))
    if rz == 0:
        return None
    z_inv = pow(rz, _P256_P - 2, _P256_P)
    z_inv2 = (z_inv * z_inv) % _P256_P
    return ((rx * z_inv2) % _P256_P, (ry * z_inv2 * z_inv) % _P256_P)


def _p256_decompress(hex_pk: str) -> tuple[int, int] | None:
    if not isinstance(hex_pk, str) or not HEX66_COMPRESSED_RE.match(hex_pk):
        return None
    x = int(hex_pk[2:], 16)
    if x >= _P256_P:
        return None
    y_sq = (pow(x, 3, _P256_P) + _P256_A * x + _P256_B) % _P256_P
    # _P256_P % 4 == 3
    y = pow(y_sq, (_P256_P + 1) // 4, _P256_P)
    if (y * y) % _P256_P != y_sq:
        return None
    want_odd = hex_pk[:2] == "03"
    if (y & 1) != (1 if want_odd else 0):
        y = _P256_P - y
    return (x, y)


def deterministic_p256_privkey(label: str) -> bytes:
    """Derive a reproducible non-zero NIST P-256 test secret key from an ASCII label (test vectors ONLY)."""
    h = sha256(b"seallink-test-vector-p256:" + label.encode("utf-8"))
    d = int.from_bytes(h, "big") % (_P256_N - 1) + 1
    return d.to_bytes(32, "big")


def p256_compressed_pubkey(privkey: bytes) -> str:
    d = int.from_bytes(privkey, "big")
    if not (1 <= d <= _P256_N - 1):
        raise ValueError("Invalid P-256 secret key")
    pt = _p256_point_mul(_P256_G, d)
    assert pt is not None
    prefix = b"\x02" if pt[1] % 2 == 0 else b"\x03"
    return (prefix + pt[0].to_bytes(32, "big")).hex()


def is_valid_p256_compressed_pubkey(hex_pk: str) -> bool:
    return _p256_decompress(hex_pk) is not None


def _rfc6979_k_p256(priv32: bytes, digest32: bytes) -> int:
    """RFC 6979 deterministic nonce generation for NIST P-256 with SHA-256."""
    h1_int = int.from_bytes(digest32, "big") % _P256_N
    h1_octets = h1_int.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + priv32 + h1_octets, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + priv32 + h1_octets, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if _in_scalar_range(cand, 1, _P256_N - 1):
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _p256_normalize_low_s(s: int) -> int:
    return _P256_N - s if s > _P256_HALF_N else s


def p256_sign_low_s(msg32: bytes, privkey: bytes) -> str:
    """Sign 32-byte digest with NIST P-256 ECDSA returning 64-byte raw low-S r||s hex (SPEC-01 §4.1)."""
    if len(msg32) != 32 or len(privkey) != 32:
        raise ValueError("P-256 requires 32-byte digest and secret key")
    pub_hex = p256_compressed_pubkey(privkey)
    d = int.from_bytes(privkey, "big")
    e = int.from_bytes(msg32, "big")
    k = _rfc6979_k_p256(privkey, msg32)
    r_pt = _p256_point_mul(_P256_G, k)
    assert r_pt is not None
    r = r_pt[0] % _P256_N
    assert r != 0, "Zero r"
    s = (pow(k, _P256_N - 2, _P256_N) * (e + r * d)) % _P256_N
    assert s != 0, "Zero s"
    s = _p256_normalize_low_s(s)
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return sig.hex()


def p256_verify_low_s(msg32: bytes, pubkey_hex: str, sig_hex: str) -> bool:
    """Verify 64-byte raw low-S NIST P-256 ECDSA signature over 32-byte pre-hashed digest."""
    if len(msg32) != 32 or not isinstance(pubkey_hex, str) or not isinstance(sig_hex, str):
        return False
    if not HEX66_COMPRESSED_RE.match(pubkey_hex) or not HEX128_RE.match(sig_hex):
        return False
    q_pt = _p256_decompress(pubkey_hex)
    if q_pt is None:
        return False
    sig_b = bytes.fromhex(sig_hex)
    r = int.from_bytes(sig_b[:32], "big")
    s = int.from_bytes(sig_b[32:], "big")
    # Strict low-S enforcement: 1 <= r < n and 1 <= s <= n/2
    if not _in_scalar_range(r, 1, _P256_N - 1) or not _in_scalar_range(s, 1, _P256_HALF_N):
        return False
    e = int.from_bytes(msg32, "big")
    w = pow(s, _P256_N - 2, _P256_N)
    u1 = (e * w) % _P256_N
    u2 = (r * w) % _P256_N
    pt = _p256_point_add(_p256_point_mul(_P256_G, u1), _p256_point_mul(q_pt, u2))
    return pt is not None and (pt[0] % _P256_N) == r


def p256_der_to_raw_low_s(der_sig: bytes) -> str:
    """Normalize WebAuthn/CTAP2 ASN.1 DER P-256 ECDSA signature to canonical 64-byte raw low-S r||s hex (SPEC-01 §4.1)."""
    if len(der_sig) < 8 or der_sig[0] != 0x30 or der_sig[1] != len(der_sig) - 2:
        raise ValueError("Invalid DER ECDSA sequence")
    pos = 2
    vals: list[int] = []
    for _ in range(2):
        if pos + 3 > len(der_sig) or der_sig[pos] != 0x02:
            raise ValueError("Invalid DER INTEGER tag")
        ln = der_sig[pos + 1]
        pos += 2
        if ln == 0 or pos + ln > len(der_sig):
            raise ValueError("Invalid DER INTEGER length")
        b = der_sig[pos : pos + ln]
        pos += ln
        if (b[0] & 0x80) != 0 or (ln > 1 and b[0] == 0x00 and (b[1] & 0x80) == 0):
            raise ValueError("Non-canonical DER INTEGER")
        v = int.from_bytes(b, "big")
        if not (1 <= v < _P256_N):
            raise ValueError("DER ECDSA component out of range")
        vals.append(v)
    if pos != len(der_sig):
        raise ValueError("Trailing bytes in DER ECDSA signature")
    r, s = vals
    s = _p256_normalize_low_s(s)
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


def _ssh_string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def sshsig_preimage(digest32: bytes) -> bytes:
    """Canonical 103-byte OpenSSH PROTOCOL.sshsig preimage (namespace='seallink-v1', reserved='', hash_alg='sha512') over 32-byte signing_digest."""
    if len(digest32) != 32:
        raise ValueError("SSHSIG requires 32-byte signing_digest")
    return (
        b"SSHSIG"
        + _ssh_string(b"seallink-v1")
        + _ssh_string(b"")
        + _ssh_string(b"sha512")
        + _ssh_string(hashlib.sha512(digest32).digest())
    )


def ssh_ed25519_sign(msg32: bytes, seed32: bytes) -> str:
    """Sign 32-byte SealLink digest using canonical OpenSSH SSHSIG wrapper over strict RFC 8032 Ed25519."""
    return ed25519_sign(sshsig_preimage(msg32), seed32)


def ssh_ed25519_verify(msg32: bytes, pubkey_hex: str, sig_hex: str) -> bool:
    """Verify canonical OpenSSH SSHSIG wrapper over strict RFC 8032 Ed25519."""
    if len(msg32) != 32:
        return False
    return ed25519_verify(sshsig_preimage(msg32), pubkey_hex, sig_hex)


def base64url_nopad(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _cbor_head_size(ai: int) -> int:
    if ai <= 23:
        return 1
    if ai == 24:
        return 2
    if ai == 25:
        return 3
    if ai == 26:
        return 5
    return 9


def _cbor_numeric_int_key(k_raw: bytes) -> int | None:
    """Return exact integer value for a validated canonical CBOR integer, Tag 2/3 bignum, or finite integral float map key, else None (SPEC-01 §4.1, D18-M01)."""
    ib = k_raw[0]
    major = ib >> 5
    ai = ib & 0x1F
    if major in (0, 1):
        val = ai if ai <= 23 else int.from_bytes(k_raw[1:], "big")
        return val if major == 0 else -1 - val
    if major == 6 and ai in (2, 3):
        b_ai = k_raw[1] & 0x1F
        b_hdr = _cbor_head_size(b_ai)
        n = int.from_bytes(k_raw[1 + b_hdr :], "big")
        return n if ai == 2 else -1 - n
    if major == 7 and ai in (25, 26, 27):
        fmt = ">e" if ai == 25 else (">f" if ai == 26 else ">d")
        f = struct.unpack(fmt, k_raw[1:])[0]
        if math.isfinite(f) and f.is_integer():
            return int(f)
    return None


def _cbor_consume_item(data: bytes, pos: int, depth: int = 0) -> int | None:
    """Strict RFC 8949 §4.2.1 Core Deterministic CBOR item validator (definite lengths, shortest-form heads & floats, canonical bytewise map keys, no numeric int/float key duplicates, valid UTF-8, container depth <= 16)."""
    if pos >= len(data):
        return None
    ib = data[pos]
    major = ib >> 5
    ai = ib & 0x1F
    pos += 1
    if ai <= 23:
        val = ai
    elif ai == 24:
        if pos + 1 > len(data):
            return None
        val = data[pos]
        pos += 1
    elif ai == 25:
        if pos + 2 > len(data):
            return None
        val = int.from_bytes(data[pos : pos + 2], "big")
        pos += 2
    elif ai == 26:
        if pos + 4 > len(data):
            return None
        val = int.from_bytes(data[pos : pos + 4], "big")
        pos += 4
    elif ai == 27:
        if pos + 8 > len(data):
            return None
        val = int.from_bytes(data[pos : pos + 8], "big")
        pos += 8
    else:
        return None  # reject indefinite-length (31) and reserved (28..30)
    if major != 7:
        # RFC 8949 §4.2.1: shortest-form argument encoding for major types 0..6
        if (
            (ai == 24 and val < 24)
            or (ai == 25 and val < 256)
            or (ai == 26 and val < 65536)
            or (ai == 27 and val < 4294967296)
        ):
            return None
    if major in (0, 1):
        return pos
    if major == 2:
        if pos + val > len(data):
            return None
        return pos + val
    if major == 3:
        if pos + val > len(data):
            return None
        try:
            data[pos : pos + val].decode("utf-8")
        except UnicodeDecodeError:
            return None
        return pos + val
    if major in (4, 5, 6):
        # SPEC-01 §4.1: max container/tag nesting depth = 16 (root map = depth 1, checked on entry even for empty containers)
        next_depth = depth + 1
        if next_depth > 16:
            return None
        if major == 4:
            for _ in range(val):
                nxt = _cbor_consume_item(data, pos, next_depth)
                if nxt is None:
                    return None
                pos = nxt
            return pos
        if major == 5:
            prev_k_raw: bytes | None = None
            seen_int_keys: set[int] = set()
            for _ in range(val):
                k_start = pos
                k_end = _cbor_consume_item(data, pos, next_depth)
                if k_end is None:
                    return None
                k_raw = data[k_start:k_end]
                # RFC 8949 §4.2.1: strictly ascending bytewise lexicographic order (ensures uniqueness & canonical map keys)
                if prev_k_raw is not None and k_raw <= prev_k_raw:
                    return None
                prev_k_raw = k_raw
                # SPEC-01 §4.1: forbid numeric duplicates across integer and float encodings (e.g. 0 vs 0.0, -1 vs -1.0)
                k_int = _cbor_numeric_int_key(k_raw)
                if k_int is not None:
                    if k_int in seen_int_keys:
                        return None
                    seen_int_keys.add(k_int)
                v_end = _cbor_consume_item(data, k_end, next_depth)
                if v_end is None:
                    return None
                pos = v_end
            return pos
        # major == 6 (semantic tag): enforce RFC 8949 §4.2.1 canonical Tag 2/3 bignum rules (D18-M01)
        if val in (2, 3):
            if pos >= len(data) or (data[pos] >> 5) != 2:
                return None
            b_ai = data[pos] & 0x1F
            b_end = _cbor_consume_item(data, pos, next_depth)
            if b_end is None:
                return None
            b_hdr = _cbor_head_size(b_ai)
            b_payload = data[pos + b_hdr : b_end]
            if len(b_payload) < 9 or b_payload[0] == 0:
                return None
            return b_end
        return _cbor_consume_item(data, pos, next_depth)
    # major == 7 (simple value / RFC 8949 §4.2.1 preferred IEEE 754 float)
    if ai == 24 and val < 32:
        return None
    if ai == 25:
        raw_f = data[pos - 2 : pos]
        f16 = struct.unpack(">e", raw_f)[0]
        if math.isnan(f16) and raw_f != b"\x7e\x00":
            return None
    elif ai == 26:
        raw_f = data[pos - 4 : pos]
        f32 = struct.unpack(">f", raw_f)[0]
        if math.isnan(f32) or math.isinf(f32):
            return None
        try:
            f16_rt = struct.unpack(">e", struct.pack(">e", f32))[0]
            if f16_rt == f32:
                return None
        except OverflowError:
            pass
    elif ai == 27:
        raw_f = data[pos - 8 : pos]
        f64 = struct.unpack(">d", raw_f)[0]
        if math.isnan(f64) or math.isinf(f64):
            return None
        try:
            f32_rt = struct.unpack(">f", struct.pack(">f", f64))[0]
            if f32_rt == f64:
                return None
        except OverflowError:
            pass
    return pos


def _is_valid_cbor_map(ext: bytes) -> bool:
    """Validate that WebAuthn authenticatorData extension bytes are exactly one bounded-depth CBOR map with no trailing bytes."""
    if not ext or (ext[0] >> 5) != 5:
        return False
    return _cbor_consume_item(ext, 0, 0) == len(ext)


def fido2_make_authenticator_data(
    rp_id: str,
    flags: int = 0x05,
    sign_count: int = 1,
    *,
    extensions_cbor: bytes = b"",
) -> bytes:
    """Build WebAuthn/CTAP2 authenticatorData: rpIdHash(32) || flags(1) || signCount(4 BE) [|| extensionsCBOR]."""
    return sha256(rp_id.encode("utf-8")) + bytes([flags & 0xFF]) + struct.pack(">I", sign_count & 0xFFFFFFFF) + extensions_cbor


def fido2_make_client_data(digest32: bytes, origin: str) -> bytes:
    """Build WebAuthn clientDataJSON UTF-8 bytes committing base64url(signing_digest) as challenge."""
    if len(digest32) != 32:
        raise ValueError("FIDO2 requires 32-byte signing_digest")
    return json.dumps(
        {"type": "webauthn.get", "challenge": base64url_nopad(digest32), "origin": origin},
        separators=(",", ":"),
    ).encode("utf-8")


def _parse_webauthn_origin_tuple(
    origin: str,
    *,
    allow_http_localhost: bool = False,
) -> tuple[str, str, int] | None:
    """Parse a WebAuthn origin into canonical (scheme, host, effective_port) (SPEC-01 §4.1, D18-H01)."""
    if origin.startswith("https://"):
        scheme = "https"
        rest = origin[8:]
        default_port = 443
    elif allow_http_localhost and origin.startswith("http://"):
        scheme = "http"
        rest = origin[7:]
        default_port = 80
    else:
        return None
    if ":" in rest:
        parts = rest.split(":")
        if len(parts) != 2:
            return None
        host, port_s = parts
        if not port_s.isascii() or not port_s.isdigit() or port_s.startswith("0"):
            return None
        port = int(port_s)
        if not (1 <= port <= 65535):
            return None
    else:
        host = rest
        port = default_port
    if not is_valid_rp_id(host):
        return None
    if host.endswith(".localhost") or (host == "localhost" and not allow_http_localhost):
        return None
    if scheme == "http" and host != "localhost":
        return None
    return scheme, host, port


def _expected_host_matches_origin(
    entry: str,
    scheme: str,
    host: str,
    port: int,
    *,
    allow_http_localhost: bool = False,
) -> bool:
    """Compare an expected_hosts entry against WebAuthn origin (scheme, host, effective_port) (D18-H01, D19-FIX-11, D26-FIX-04 / H-S1-07)."""
    if entry.startswith("https://") or entry.startswith("http://"):
        parsed = _parse_webauthn_origin_tuple(entry, allow_http_localhost=allow_http_localhost)
        return parsed == (scheme, host, port)
    # D26-FIX-04 (H-S1-07): Scheme-less expected_hosts entries match `https://` ONLY (dev HTTP requires explicit `http://localhost[:port]`).
    if scheme != "https":
        return False
    if ":" in entry:
        parts = entry.split(":")
        if len(parts) != 2:
            return False
        eh_host, eh_port_s = parts
        if not eh_port_s.isascii() or not eh_port_s.isdigit() or eh_port_s.startswith("0"):
            return False
        eh_port = int(eh_port_s)
        if not (1 <= eh_port <= 65535):
            return False
    else:
        eh_host = entry
        eh_port = 443
    return is_valid_rp_id(eh_host) and eh_host == host and eh_port == port


_NATIVE_FIDO2_ALLOWED_PREFIXES = ("android:apk-key-hash:", "ios:bundle-id:")


def _is_valid_native_fido2_origin(origin: str) -> bool:
    """Validate non-web native app origin strictly against allowlisted native prefixes & reject C0/C1 controls/whitespace/noncharacters (D24-FIX-13 F-08 / NEW-S1-04)."""
    if not isinstance(origin, str):
        return False
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F or ch.isspace() for ch in origin) or not _ijson_str_ok(origin):
        return False
    return any(origin.startswith(pref) and len(origin) > len(pref) for pref in _NATIVE_FIDO2_ALLOWED_PREFIXES)


def _fido2_origin_matches_rp_id(
    origin: str,
    rp_id: str,
    *,
    allowed_origins: frozenset[str] | set[str] | tuple[str, ...] | None = None,
    expected_hosts: frozenset[str] | set[str] | tuple[str, ...] | None = None,
    allow_http_localhost: bool = False,
) -> bool:
    """Validate WebAuthn clientData.origin against rp_id, optional exact expected_hosts (with effective port), or explicit native-only allowed_origins (SPEC-01 §4.1, D18-H01, D19-FIX-11, D20-FIX-38)."""
    # R181 H-12A: ALWAYS validate rp_id FIRST before checking any allowlist!
    if not is_valid_rp_id(rp_id):
        return False
    if rp_id.endswith(".localhost") or (rp_id == "localhost" and not allow_http_localhost):
        return False
    # R181 H-12A / D20-FIX-38: allowed_origins is strictly safe native-client schemes only (forbid web/script/file schemes & whitespace!)
    if allowed_origins:
        if _is_valid_native_fido2_origin(origin) and origin in allowed_origins:
            return True
    parsed = _parse_webauthn_origin_tuple(origin, allow_http_localhost=(allow_http_localhost and rp_id == "localhost"))
    if parsed is None:
        return False
    scheme, host, port = parsed
    if not (host == rp_id or (rp_id != "localhost" and host.endswith("." + rp_id))):
        return False
    if expected_hosts is not None:
        if not any(
            _expected_host_matches_origin(eh, scheme, host, port, allow_http_localhost=(allow_http_localhost and rp_id == "localhost"))
            for eh in expected_hosts
        ):
            return False
    return True


def _ijson_str_ok(s: str) -> bool:
    for ch in s:
        cp = ord(ch)
        # D24-FIX-13 (NEW-S1-04): reject C1 controls U+0080..U+009F alongside surrogates and Unicode noncharacters
        if 0x80 <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF or 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE:
            return False
    return True


def _ijson_tree_ok(val: Any) -> bool:
    if isinstance(val, str):
        return _ijson_str_ok(val)
    if isinstance(val, list):
        return all(_ijson_tree_ok(item) for item in val)
    if isinstance(val, dict):
        return all(_ijson_str_ok(k) and _ijson_tree_ok(v) for k, v in val.items())
    return True


def _parse_fido2_client_data(cd: bytes) -> dict[str, Any] | None:
    """Strict RFC 8259 / I-JSON (RFC 7493) parser for WebAuthn clientDataJSON (depth <= 16, no BOM, no dup keys, safe ints [-(2^53-1), 2^53-1], no Inf/NaN, no surrogates/noncharacters)."""
    try:
        text = cd.decode("utf-8")
    except UnicodeDecodeError:
        return None
    lex_depth, lex_bal = _scan_container_depth(text)
    if lex_depth > 16 or not lex_bal:
        return None

    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate key in clientDataJSON")
            out[k] = v
        return out

    def _finite_float(s: str) -> float:
        exponent = re.split("[eE]", s)
        if len(exponent) == 2 and len(exponent[1].lstrip("+-0")) > 3:
            raise ValueError("unbounded exponent in clientDataJSON")
        v = float(s)
        # D24-FIX-13 (H1-09): reject float underflow of non-zero tokens (e.g. 1e-9999 -> Go ErrRange)
        if v == 0.0:
            mant = s.split("e", 1)[0].split("E", 1)[0]
            if any(ch in "123456789" for ch in mant):
                raise ValueError("underflowed float in clientDataJSON")
            return v
        # D26-FIX-02 (H-S1-09): Enforce exact decimal |d| <= 2^53 - 1 strictly BEFORE trusting float64 rounding!
        # Rejects both non-finite float overflow (e.g. 1e309 -> inf) and floats outside [-(2^53 - 1), 2^53 - 1]
        # (e.g. 9007199254740991.5, 9007199254740991.4999999999999999, 9007199254740992.0, 1e20) deterministically.
        with decimal.localcontext() as ctx:
            ctx.prec = max(64, len(s) + 16)
            if decimal.Decimal(s).copy_abs() > MAX_UINT53:
                raise ValueError("float out of I-JSON safe range in clientDataJSON")
        return v

    def _finite_int(s: str) -> int:
        # D19-FIX-11: enforce RFC 7493 I-JSON safe integer bounds [-(2^53 - 1), 2^53 - 1] (and avoid 4300-digit DoS)
        if len(s) > 17 or not (-MAX_UINT53 <= int(s) <= MAX_UINT53):
            raise ValueError("integer out of I-JSON safe range in clientDataJSON")
        return int(s)

    try:
        obj = json.loads(
            text,
            object_pairs_hook=_no_dup_pairs,
            parse_float=_finite_float,
            parse_int=_finite_int,
            parse_constant=_reject_json_constant,
        )
    except Exception:
        return None
    if not isinstance(obj, dict) or not _ijson_tree_ok(obj):
        return None
    return obj


def fido2_sign_entry(
    alg: str,
    digest32: bytes,
    priv: bytes,
    rp_id: str,
    *,
    origin: str | None = None,
    flags: int = 0x05,
    sign_count: int = 1,
    extensions_cbor: bytes = b"",
) -> dict[str, str]:
    """Build a canonical WebAuthn/CTAP2 DeviceSignatureEntry for fido2-es256 or fido2-eddsa."""
    if alg not in FIDO2_ALGS:
        raise ValueError(f"Unsupported FIDO2 alg: {alg}")
    ad = fido2_make_authenticator_data(rp_id, flags=flags, sign_count=sign_count, extensions_cbor=extensions_cbor)
    cd = fido2_make_client_data(digest32, origin if origin is not None else f"https://{rp_id}")
    signed_msg = ad + sha256(cd)
    if alg == "fido2-es256":
        pk = p256_compressed_pubkey(priv)
        sig = p256_sign_low_s(sha256(signed_msg), priv)
    else:
        pk = ed25519_pubkey(priv)
        sig = ed25519_sign(signed_msg, priv)
    return {
        "authenticator_data_hex": ad.hex(),
        "client_data_hex": cd.hex(),
        "pk": pk,
        "sig": sig,
    }


def fido2_verify_entry(
    alg: str,
    digest32: bytes,
    pubkey_hex: str,
    sig_hex: str,
    authenticator_data_hex: str,
    client_data_hex: str,
    rp_id: str,
    *,
    allowed_origins: frozenset[str] | set[str] | tuple[str, ...] | None = None,
    expected_hosts: frozenset[str] | set[str] | tuple[str, ...] | None = None,
    allow_http_localhost: bool = False,
) -> tuple[bool, int]:
    """Verify WebAuthn/CTAP2 fido2-es256 or fido2-eddsa signature entry (optional webauthn-fido2 module); returns (ok, flags_byte)."""
    if alg not in FIDO2_ALGS or len(digest32) != 32 or not is_valid_rp_id(rp_id):
        return False, 0
    if not (isinstance(authenticator_data_hex, str) and isinstance(client_data_hex, str)):
        return False, 0
    if (
        not (74 <= len(authenticator_data_hex) <= 2048)
        or len(client_data_hex) > 4096
        or not HEX_EVEN_LOWER_RE.match(authenticator_data_hex)
        or not HEX_EVEN_LOWER_RE.match(client_data_hex)
    ):
        return False, 0
    ad = bytes.fromhex(authenticator_data_hex)
    cd = bytes.fromhex(client_data_hex)
    if len(ad) < 37 or ad[:32] != sha256(rp_id.encode("utf-8")):
        return False, 0
    flags = ad[32]
    # Unconditional User Presence (UP = 0x01) and forbidden Attested Credential Data (AT = 0x40)
    if (flags & 0x01) == 0 or (flags & 0x40) != 0:
        return False, 0
    # Strict Extension Data (ED = 0x80) framing: exact 37B when ED==0, valid CBOR map with zero trailing bytes when ED==1
    if (flags & 0x80) == 0:
        if len(ad) != 37:
            return False, 0
    elif not _is_valid_cbor_map(ad[37:]):
        return False, 0
    cd_obj = _parse_fido2_client_data(cd)
    if cd_obj is None:
        return False, 0
    if cd_obj.get("type") != "webauthn.get" or cd_obj.get("challenge") != base64url_nopad(digest32):
        return False, 0
    if "topOrigin" in cd_obj:
        return False, 0
    if "crossOrigin" in cd_obj and cd_obj["crossOrigin"] is not False:
        return False, 0
    origin = cd_obj.get("origin")
    if not isinstance(origin, str) or not _fido2_origin_matches_rp_id(
        origin,
        rp_id,
        allowed_origins=allowed_origins,
        expected_hosts=expected_hosts,
        allow_http_localhost=allow_http_localhost,
    ):
        return False, 0
    signed_msg = ad + sha256(cd)
    if alg == "fido2-es256":
        ok = p256_verify_low_s(sha256(signed_msg), pubkey_hex, sig_hex)
    else:
        ok = ed25519_verify(signed_msg, pubkey_hex, sig_hex)
    return ok, flags


def check_signature_set_presence(sigset: dict[str, Any], required_presence: str | None) -> bool:
    """Verify authenticator-asserted FIDO2 presence flags (UP=0x01, UV=0x04) across all sigs[] for required_presence."""
    if required_presence in (None, "none", "declared"):
        return True
    if required_presence not in ("up", "uv") or not isinstance(sigset, dict):
        return False
    pol = sigset.get("policy")
    sigs = sigset.get("sigs")
    if not isinstance(pol, dict) or pol.get("alg") not in FIDO2_ALGS or not isinstance(sigs, list) or not sigs:
        return False
    need_mask = 0x05 if required_presence == "uv" else 0x01
    for entry in sigs:
        adh = entry.get("authenticator_data_hex") if isinstance(entry, dict) else None
        if not isinstance(adh, str) or len(adh) < 74 or not HEX_EVEN_LOWER_RE.match(adh):
            return False
        flags = bytes.fromhex(adh[64:66])[0]
        if (flags & need_mask) != need_mask:
            return False
    return True


def sign_envelope(
    payload: dict[str, Any],
    signers: list[bytes],
    policy_pks: list[str] | None = None,
    m: int | None = None,
    alg: str = "bip340",
    *,
    rp_id: str | None = None,
    origin: str | None = None,
    fido2_flags: int = 0x05,
    sign_count: int = 1,
    extensions_cbor: bytes = b"",
) -> dict[str, Any]:
    """Build a canonical signed SealLink envelope supporting bip340, ed25519, p256, ssh-ed25519, fido2-es256, and fido2-eddsa."""
    digest = signing_digest(payload)
    if alg == "bip340":
        pub_fn = xonly_pubkey
        sig_fn = schnorr_sign
    elif alg == "ed25519":
        pub_fn = ed25519_pubkey
        sig_fn = ed25519_sign
    elif alg == "p256":
        pub_fn = p256_compressed_pubkey
        sig_fn = p256_sign_low_s
    elif alg == "ssh-ed25519":
        pub_fn = ed25519_pubkey
        sig_fn = ssh_ed25519_sign
    elif alg in FIDO2_ALGS:
        if not is_valid_rp_id(rp_id):
            raise ValueError(f"FIDO2 alg '{alg}' requires valid rp_id")
        pub_fn = p256_compressed_pubkey if alg == "fido2-es256" else ed25519_pubkey
        sig_fn = None
    else:
        raise ValueError(f"Unsupported alg: {alg}")
    derived_pks = [pub_fn(sk) for sk in signers]
    pks = sorted(set(policy_pks if policy_pks is not None else derived_pks))
    threshold = m if m is not None else len(signers)
    sigs = []
    for sk in sorted(signers, key=pub_fn):
        if alg in FIDO2_ALGS:
            assert rp_id is not None
            sigs.append(
                fido2_sign_entry(
                    alg, digest, sk, rp_id, origin=origin, flags=fido2_flags, sign_count=sign_count, extensions_cbor=extensions_cbor
                )
            )
        else:
            assert sig_fn is not None
            pk = pub_fn(sk)
            sigs.append({"pk": pk, "sig": sig_fn(digest, sk)})
    policy: dict[str, Any] = {"m": threshold, "pks": pks}
    if alg != "bip340":
        policy["alg"] = alg
    if alg in FIDO2_ALGS:
        assert rp_id is not None
        policy["rp_id"] = rp_id
    return {"payload": payload, "signatures": {"policy": policy, "sigs": sigs}}


def sign_guardian_envelope(
    payload: dict[str, Any],
    approvals: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a canonical ward guardian-quorum envelope with slot-bound domain-separated per-slot SignatureSets (SPEC-04 §3).

    Each item in `approvals` has keys:
      slot (int), revision (int), guardian_name (str), signers (list[bytes]),
      optional policy_pks (list[str]), optional m (int).
    """
    out_approvals: list[dict[str, Any]] = []
    for item in sorted(approvals, key=lambda a: a["slot"]):
        slot_digest = guardian_approval_digest(payload, item["slot"], item["guardian_name"])
        signers = item["signers"]
        derived_pks = [xonly_pubkey(sk) for sk in signers]
        pks = sorted(set(item.get("policy_pks") or derived_pks))
        threshold = item.get("m") if item.get("m") is not None else len(signers)
        sigs = [{"pk": xonly_pubkey(sk), "sig": schnorr_sign(slot_digest, sk)} for sk in sorted(signers, key=xonly_pubkey)]
        out_approvals.append({
            "guardian_name": item["guardian_name"],
            "revision": item["revision"],
            "signatures": {"policy": {"m": threshold, "pks": pks}, "sigs": sigs},
            "slot": item["slot"],
        })
    return {"guardian_approvals": out_approvals, "payload": payload}


def verify_signature_set(
    digest: bytes,
    sigset: dict[str, Any],
    expected_policy: dict[str, Any] | None = None,
    obj_type: str | None = None,
    *,
    required_presence: str | None = None,
    allowed_origins: frozenset[str] | set[str] | tuple[str, ...] | None = None,
    expected_hosts: frozenset[str] | set[str] | tuple[str, ...] | None = None,
    allow_http_localhost: bool = False,
) -> tuple[bool, str]:
    """Verify a SignatureSet (bip340, p256, ed25519, ssh-ed25519, fido2-es256, fido2-eddsa) over `digest`, enforcing SL-WIRE-013."""
    if not isinstance(sigset, dict) or set(sigset.keys()) != {"policy", "sigs"}:
        return False, "WIRE_SIGNATURE"
    policy = sigset["policy"]
    if not isinstance(policy, dict):
        return False, "WIRE_SIGNATURE"
    if not set(policy.keys()).issubset({"m", "pks", "alg", "rp_id"}):
        return False, "WIRE_MEMBER"
    # Canonical single encoding: "alg": "bip340" MUST be omitted (S-1 / SPEC-01 §4.2)
    if "alg" in policy and policy["alg"] == "bip340":
        return False, "WIRE_MEMBER"
    alg = policy.get("alg", "bip340")
    if alg not in ALL_DEVICE_ALGS:
        return False, "WIRE_SIGNATURE"
    if alg != "bip340" and obj_type is not None and obj_type not in DEVICE_ALG_ALLOWED_TYPES:
        return False, "WIRE_MEMBER"
    is_fido2 = alg in FIDO2_ALGS
    rp_id = policy.get("rp_id")
    if is_fido2:
        if not is_valid_rp_id(rp_id):
            return False, "WIRE_MEMBER"
    elif "rp_id" in policy:
        return False, "WIRE_MEMBER"
    pks = policy.get("pks", [])
    m = policy.get("m", 0)
    if not isinstance(pks, list) or not isinstance(m, int) or isinstance(m, bool):
        return False, "WIRE_SIGNATURE"
    if not (1 <= m <= len(pks) <= 32):
        return False, "WIRE_SIGNATURE"
    if pks != sorted(set(pks)):
        return False, "WIRE_SIGNATURE"
    if alg == "bip340":
        pk_ok_fn = is_valid_xonly_pubkey
        ver_fn = schnorr_verify
    elif alg == "ed25519":
        pk_ok_fn = is_valid_ed25519_pubkey
        ver_fn = ed25519_verify
    elif alg == "p256":
        pk_ok_fn = is_valid_p256_compressed_pubkey
        ver_fn = p256_verify_low_s
    elif alg == "ssh-ed25519":
        pk_ok_fn = is_valid_ed25519_pubkey
        ver_fn = ssh_ed25519_verify
    elif alg == "fido2-es256":
        pk_ok_fn = is_valid_p256_compressed_pubkey
        ver_fn = None
    else:
        pk_ok_fn = is_valid_ed25519_pubkey
        ver_fn = None
    for pk in pks:
        if not isinstance(pk, str) or not pk_ok_fn(pk):
            return False, "WIRE_KEY"
    if not has_distinct_canonical_device_pks(alg, pks):
        return False, "WIRE_SIGNATURE"
    if expected_policy is not None:
        exp_alg = expected_policy.get("alg", "bip340")
        if (
            exp_alg != alg
            or expected_policy.get("m") != m
            or expected_policy.get("pks") != pks
            or (is_fido2 and expected_policy.get("rp_id") != rp_id)
        ):
            return False, "WIRE_SIGNATURE"
    sigs = sigset["sigs"]
    if not isinstance(sigs, list):
        return False, "WIRE_SIGNATURE"
    prev_pk: str = ""
    valid = 0
    expected_entry_keys = {"pk", "sig", "authenticator_data_hex", "client_data_hex"} if is_fido2 else {"pk", "sig"}
    if required_presence in ("up", "uv") and not is_fido2:
        return False, "WIRE_SIGNATURE"
    for entry in sigs:
        if not isinstance(entry, dict) or set(entry.keys()) != expected_entry_keys:
            return False, "WIRE_SIGNATURE"
        pk = entry["pk"]
        if not isinstance(pk, str) or not isinstance(entry["sig"], str) or pk not in pks or pk <= prev_pk:
            return False, "WIRE_SIGNATURE"
        prev_pk = pk
        if is_fido2:
            assert rp_id is not None
            ok_f, flags_f = fido2_verify_entry(
                alg,
                digest,
                pk,
                entry["sig"],
                entry["authenticator_data_hex"],
                entry["client_data_hex"],
                rp_id,
                allowed_origins=allowed_origins,
                expected_hosts=expected_hosts,
                allow_http_localhost=allow_http_localhost,
            )
            if not ok_f or (required_presence == "uv" and (flags_f & 0x04) == 0):
                return False, "WIRE_SIGNATURE"
        else:
            assert ver_fn is not None
            if not ver_fn(digest, pk, entry["sig"]):
                return False, "WIRE_SIGNATURE"
        valid += 1
    if valid < m:
        return False, "WIRE_SIGNATURE"
    return True, "OK"


def verify_envelope_signatures(
    env: dict[str, Any],
    expected_policy: dict[str, Any] | None = None,
    *,
    allowed_origins: frozenset[str] | set[str] | tuple[str, ...] | None = None,
    expected_hosts: frozenset[str] | set[str] | tuple[str, ...] | None = None,
    allow_http_localhost: bool = False,
) -> tuple[bool, str]:
    """Verify either an ordinary `signatures` envelope or a ward `guardian_approvals` envelope."""
    payload = env.get("payload")
    if not isinstance(payload, dict) or "type" not in payload or not isinstance(payload["type"], str):
        return False, "WIRE_MEMBER"
    obj_type = payload["type"]
    if "signatures" in env and "guardian_approvals" not in env:
        digest = signing_digest(payload)
        return verify_signature_set(
            digest,
            env.get("signatures"),  # type: ignore[arg-type]
            expected_policy=expected_policy,
            obj_type=obj_type,
            allowed_origins=allowed_origins,
            expected_hosts=expected_hosts,
            allow_http_localhost=allow_http_localhost,
        )
    if "guardian_approvals" in env and "signatures" not in env:
        if obj_type not in ("seallink-grant/1", "seallink-assent/1", "seallink-termination/1") and not (
            obj_type == "seallink-statement/1" and payload.get("statement_kind") == "identity-link"
        ):
            return False, "WIRE_MEMBER"
        approvals = env.get("guardian_approvals")
        if not isinstance(approvals, list) or not (1 <= len(approvals) <= 8):
            return False, "WIRE_SIGNATURE"
        prev_slot = 0
        for item in approvals:
            if not isinstance(item, dict):
                return False, "WIRE_SIGNATURE"
            slot = item.get("slot")
            gname = item.get("guardian_name")
            if not isinstance(slot, int) or isinstance(slot, bool) or not (1 <= slot <= 8) or slot <= prev_slot:
                return False, "WIRE_SIGNATURE"
            if not isinstance(gname, str) or not gname:
                return False, "WIRE_SIGNATURE"
            prev_slot = slot
            # guardian_approvals MUST strictly use bip340 over per-slot domain-separated digest (SPEC-01 §4.2, SPEC-04 §3)
            slot_digest = guardian_approval_digest(payload, slot, gname)
            ok, code = verify_signature_set(slot_digest, item.get("signatures", {}), obj_type="__guardian_approval__")
            if not ok:
                return False, code
        return True, "OK"
    return False, "WIRE_MEMBER"


# ============================================================================
# 4c. Explicit seallink_v2 PQ signed-wire primitives (SPEC-01 SL-WIRE-019..022)
# ============================================================================

@functools.lru_cache(maxsize=1)
def v2_algorithm_registry() -> dict[str, dict[str, Any]]:
    """Use the algorithm registry as the authority for sizes, categories and families."""
    registry = json.loads((Path(__file__).resolve().parent.parent / "registry/crypto-algorithms.json").read_text())
    return {entry["id"]: entry for entry in registry["algorithms"] if entry["family"] == "signature"}


def signing_digest_v2(payload: dict[str, Any]) -> bytes:
    """SL-WIRE-019: 64 raw bytes; the v1 signing_digest function is unchanged."""
    return h_tag512(payload["type"], jcs_encode(payload))


def v2_sshsig_preimage(digest: bytes) -> bytes:
    """The SSH composite signs a 103-byte SSHSIG message in the v2 namespace."""
    return b"SSHSIG" + _ssh_string(b"seallink-v2") + _ssh_string(b"") + _ssh_string(b"sha512") + _ssh_string(hashlib.sha512(digest).digest())


def v2_composite_preimage(digest: bytes) -> bytes:
    """The exact 127-byte CompositeAlgorithmSignatures2025 message."""
    return b"CompositeAlgorithmSignatures2025" + b"COMPSIG-MLDSA44-Ed25519-SHA512" + b"\x00" + hashlib.sha512(v2_sshsig_preimage(digest)).digest()


def _v2_decode_blob(value: str, size: int) -> bytes | None:
    """Round-trip equality rejects padding, alternate alphabets and nonzero pad bits."""
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except ValueError:
        raw = b""
    return raw if len(raw) == size and base64url_nopad(raw) == value else None


def _v2_key_components(alg: str, raw: bytes) -> list[tuple[str, bytes]] | None:
    """Validate hybrid curves and expose constituent identities for duplicate detection."""
    if alg in {"p256", "p256+ml-dsa-65"}:
        if not is_valid_p256_compressed_pubkey(raw[:33].hex()):
            return None
        return [("p256", raw)] if alg == "p256" else [("p256", raw[:33]), ("ml-dsa-65", raw[33:])]
    if alg in {"ed25519", "ssh-mldsa44-ed25519"}:
        point = _ed_decode_point(raw[-32:])
        if point is None or not _ed_is_prime_order(point):
            return None
        return [("ml-dsa-44", raw[:1312]), ("ed25519", raw[1312:])] if alg == "ssh-mldsa44-ed25519" else [("ed25519", raw)]
    return [(alg, raw)]


def _v2_crypto_policy_denied(alg: str, device: bool, cfg: Any) -> bool:
    """Local policy is checked before any key decoding or signature verification."""
    meta = v2_algorithm_registry()[alg]
    if meta["pq_category"] == 0:
        return True
    if cfg is None:
        return False
    allowed = {"min_role_pq_category", "min_device_pq_category", "allowed_role_crypto_families", "allowed_device_crypto_families", "algorithm_cutoff_heights", "observed_height"}
    if not isinstance(cfg, dict) or not set(cfg) <= allowed:
        return True
    for field in ("min_role_pq_category", "min_device_pq_category"):
        if field in cfg and (type(cfg[field]) is not int or cfg[field] not in {0, 1, 2, 3, 5}):
            return True
    for field in ("allowed_role_crypto_families", "allowed_device_crypto_families"):
        if field in cfg and (not isinstance(cfg[field], (list, tuple, set, frozenset)) or not all(isinstance(x, str) and x in {"lattice", "hash", "hybrid", "classical"} for x in cfg[field])):
            return True
    cutoffs = cfg.get("algorithm_cutoff_heights", {})
    if not isinstance(cutoffs, dict) or any(k not in v2_algorithm_registry() or type(v) is not int or not 0 <= v <= MAX_UINT53 for k, v in cutoffs.items()):
        return True
    height = cfg.get("observed_height")
    if "observed_height" in cfg and (type(height) is not int or not 0 <= height <= MAX_UINT53):
        return True
    if alg in cutoffs and (height is None or height >= cutoffs[alg]):
        return True
    scope = "device" if device else "role"
    return meta["pq_category"] < cfg.get("min_" + scope + "_pq_category", 1) or meta["crypto_family"] not in cfg.get("allowed_" + scope + "_crypto_families", {"lattice", "hash", "hybrid"})


def _v2_verify_signature(alg: str, pk: bytes, digest: bytes, sig: bytes) -> bool:
    """Both halves of each composite are mandatory and have frozen preimages."""
    import seallink_pqc as pqc
    if alg == "p256+ml-dsa-65":
        ctx = b"seallink-v2:p256+ml-dsa-65"
        return p256_verify_low_s(sha256(ctx + digest), pk[:33].hex(), sig[:64].hex()) and pqc.verify("ml-dsa-65", pk[33:], digest, ctx, sig[64:])
    if alg == "ssh-mldsa44-ed25519":
        msg = v2_composite_preimage(digest)
        return pqc.verify("ml-dsa-44", pk[:1312], msg, b"COMPSIG-MLDSA44-Ed25519-SHA512", sig[:2420]) and ed25519_verify(msg, pk[1312:].hex(), sig[2420:].hex())
    return pqc.verify(alg, pk, digest, seallink_v2_fips_context(alg), sig)


def journal_commit_init_v2(journal_id: str, network: str, genesis: str) -> str:
    """SL-GRNT-017 c(0). Neither v1 labels nor another chain's root can seed this journal."""
    if network not in tuple(NAMECOIN_V2_NETWORKS):
        raise ValueError("WIRE_VALUE")
    if not all(isinstance(v, str) and HEX64_RE.fullmatch(v) for v in (journal_id, genesis)):
        raise ValueError("WIRE_VALUE")
    seed = {"genesis": genesis, "journal_id": journal_id, "network": network}
    return tagged_hash("seallink-journal-init/2", jcs_encode(seed)).hex()


def journal_commit_step_v2(prev_hex: str, entry: dict[str, Any]) -> str:
    """SL-GRNT-017 c(n) absorbs the previous 32 raw bytes and the entire canonical entry."""
    if not isinstance(prev_hex, str) or not HEX64_RE.fullmatch(prev_hex):
        raise ValueError("WIRE_VALUE")
    if entry.get("type") != "seallink-journal-entry/2":
        raise ValueError("WIRE_TYPE")
    return tagged_hash("seallink-journal-step/2", bytes.fromhex(prev_hex) + jcs_encode(entry, allow_typed_lf=False)).hex()


def decode_grant_signer_payload_v2(encoded: str) -> bytes:
    """Custody signer's standard padded Base64 field, before signed wire construction."""
    if not isinstance(encoded, str):
        raise ValueError("WIRE_VALUE")
    elif len(encoded) > 262144:
        raise ValueError("WIRE_SIZE")
    else:
        try:
            payload = base64.b64decode(encoded, validate=True)
        except ValueError:
            payload = None
        if payload is None or base64.b64encode(payload).decode("ascii") != encoded:
            raise ValueError("WIRE_VALUE")
        return payload



def validate_v2_kem_pubkey(alg: str, key_b64url: str) -> bool:
    """SL-WIRE-023. Public encapsulation-key admission only, without a KDF or encapsulation."""
    sizes = {"ml-kem-768": 1184, "x25519+ml-kem-768": 1216}
    if alg not in sizes or not isinstance(key_b64url, str):
        return False
    raw = _v2_decode_blob(key_b64url, sizes[alg])
    if raw is None:
        return False
    if alg == "x25519+ml-kem-768":
        if not is_valid_x25519_pubkey(raw[:32].hex()):
            return False
        raw = raw[32:]
    # FIPS 203 §7.2. Every three bytes contain two little-endian 12-bit
    # coefficients. Check both before modular reduction. rho is opaque.
    for i in range(0, 1152, 3):
        pair = int.from_bytes(raw[i:i + 3], "little")
        if (pair & 0xfff) >= 3329 or (pair >> 12) >= 3329:
            return False
    return True


def _v2_transport_key(alg: str, value: str) -> bool:
    """Transport pins carry no signing authority, including the six classical encodings."""
    if alg in ("ml-kem-768", "x25519+ml-kem-768"):
        return validate_v2_kem_pubkey(alg, value)
    if alg in ("sha256-spki", "sha256-fingerprint"):
        return bool(HEX64_RE.fullmatch(value))
    classic = {"bip340": is_valid_xonly_pubkey, "p256": is_valid_p256_compressed_pubkey,
               "x25519": is_valid_x25519_pubkey, "ed25519": is_valid_ed25519_pubkey}
    if alg in classic:
        return classic[alg](value)
    raw = _v2_decode_blob(value, v2_algorithm_registry()[alg]["pubkey_bytes"])
    return raw is not None and _v2_key_components(alg, raw) is not None


def quota_key_v2(line: dict[str, Any]) -> tuple[str, str, str, str]:
    """Keep all four components separate even when a resource contains a delimiter."""
    return line["kind"], line["resource"], line["unit"], line["window"]


def _v2_core_payload_error(p: dict[str, Any]) -> str | None:
    """Ordered Step 9b checks for additive Core fields, after structural validation."""
    kind = p["type"]
    if kind == "seallink-credential/2":
        if p["not_before"] >= p["not_after"]:
            return "WIRE_INTEGER"
    if kind in ("seallink-statement/2", "seallink-transport-binding/2"):
        if p["not_before"] >= p["not_after"]:
            return "WIRE_INTEGER"
        if kind == "seallink-statement/2":
            if not all(validate_locator_uri(url) for url in p.get("locators", [])):
                return "WIRE_STRING"
            roles = p["subject"].get("roles", [])
            if roles != sorted(roles):
                return "WIRE_CONSTRAINT"
        elif not _v2_transport_key(p["key_alg"], p["key_data"]):
            return "WIRE_KEY"
    if kind == "seallink-invocation/2" and "expires_at" in p:
        if p["issued_at"] >= p["expires_at"]:
            return "WIRE_INTEGER"
    if kind == "seallink-grant/2":
        duration = p["not_after_height"] - p["not_before_height"]
        if p["revocation"].get("mode") == "window_only" and not 0 < duration <= 12:
            return "WIRE_INTEGER"
        roles = p.get("affiliation_ref", {}).get("required_roles", [])
        if roles != sorted(roles):
            return "WIRE_CONSTRAINT"
        for level in [p, *p["capabilities"]]:
            quotas = level.get("quotas", [])
            if len({quota_key_v2(q) for q in quotas}) != len(quotas):
                return "WIRE_CONSTRAINT"
            if not all(validate_predicate(pred) for pred in level.get("where", {}).values()):
                return "WIRE_CONSTRAINT"
    return None



def _verify_v2_crypto(envelope: dict[str, Any], policy_cfg: Any = None) -> tuple[bool, Any]:
    """Semantic stages of SL-WIRE-022, called only after the closed v2 schema."""
    payload, policy, sigs = envelope["payload"], envelope["policy"], envelope["sigs"]
    alg = policy["alg"]
    # A session can use either a grant authority or a direct caller key.
    # Migration statements carry provider evidence, never manifest authority.
    device = ("caller_policy_sha256" in payload or "executor_policy_sha256" in payload
              or payload.get("statement_kind") in ("migration-fence", "migration-accept"))
    if _v2_crypto_policy_denied(alg, device, policy_cfg):
        return False, "CRYPTO_POLICY_DENIED"
    if len(sigs) > 24:
        return False, "WIRE_SIGNATURE"
    pks = policy["pks"] if "pks" in policy else [policy["pk"]]
    threshold = policy.get("m", 1)
    indices = [entry["i"] for entry in sigs]
    if threshold > len(pks) or any(i >= len(pks) for i in indices) or any(a >= b for a, b in zip(indices, indices[1:])):
        return False, "WIRE_INTEGER"
    if payload["type"] == "seallink-grant/2":
        if payload["not_before_height"] > payload["not_after_height"]:
            return False, "WIRE_INTEGER"
    if payload["type"] == "seallink-controller-record/2" and "prev_ctrl_id" not in payload and payload["controller_epoch"] != 1:
        return False, "WIRE_INTEGER"
    core_error = _v2_core_payload_error(payload)
    if core_error:
        return False, core_error
    meta = v2_algorithm_registry()[alg]
    decoded = [_v2_decode_blob(pk, meta["pubkey_bytes"]) for pk in pks]
    seen: set[tuple[str, bytes]] = set()
    for key in decoded:
        if key is None:
            return False, "WIRE_KEY"
        components = _v2_key_components(alg, key)
        if components is None:
            return False, "WIRE_KEY"
        for component in components:
            if component in seen:
                return False, "WIRE_KEY"
            seen.add(component)
    binding_field = {
        "seallink-manifest/2": "role_policy_sha256",
        "seallink-statement/2": "role_policy_sha256",
        "seallink-transport-binding/2": "role_policy_sha256",
        "seallink-grant/2": "role_policy_sha256",
        "seallink-release/2": "role_policy_sha256",
        "seallink-notary/2": "role_policy_sha256",
        "seallink-credential/2": "role_policy_sha256",
        "seallink-credential-withdrawal/2": "role_policy_sha256",
        "seallink-log-checkpoint/2": "role_policy_sha256",
        "seallink-log-revocation/2": "role_policy_sha256",
        "seallink-log-reinstatement/2": "role_policy_sha256",
        "seallink-assent/2": "role_policy_sha256",
        "seallink-termination/2": "role_policy_sha256",
        "seallink-owner-command/2": "caller_policy_sha256",
        "seallink-auth-challenge/2": "caller_policy_sha256",
        "seallink-auth-upgrade/2": "caller_policy_sha256",
        "seallink-migration/2": "executor_policy_sha256",
        "seallink-session-open/2": "caller_policy_sha256" if device else "role_policy_sha256",
        "seallink-credential-break/2": "authorizing_policy_sha256",
        "seallink-invocation/2": "caller_policy_sha256",
        "seallink-receipt/2": "executor_policy_sha256",
    }.get(payload["type"])
    if payload["type"] == "seallink-controller-record/2" and "prev_ctrl_id" not in payload:
        binding_field = "controller_policy_sha256"
    if binding_field is not None and payload.get(binding_field) != object_id(policy):
        return False, "WIRE_SIGNATURE"
    if len(sigs) < threshold:
        return False, "WIRE_SIGNATURE"
    digest = signing_digest_v2(payload)
    # Index validation owns WIRE_INTEGER above. The lookup stays total even if
    # that invariant is accidentally weakened: an absent public key cannot verify.
    decoded_by_index = dict(enumerate(decoded))
    for entry in sigs:
        signature = _v2_decode_blob(entry["sig"], meta["sig_bytes"])
        if signature is None or not _v2_verify_signature(alg, decoded_by_index.get(entry["i"], b""), digest, signature):
            return False, "WIRE_SIGNATURE"
    return True, envelope


def validate_v2_key_set(keys: list[dict[str, str]]) -> tuple[bool, Any]:
    """Reject repeated constituent keys in a local mixed-algorithm signing inventory."""
    from seallink_verifier import validate_against_schema
    error = validate_against_schema("schemas/wire-v2.schema.json#/$defs/KeyInventoryV2", keys)
    if error is not None:
        return False, error
    seen: set[tuple[str, bytes]] = set()
    for key in keys:
        alg = key["alg"]
        raw = _v2_decode_blob(key["pk"], v2_algorithm_registry()[alg]["pubkey_bytes"])
        if raw is None:
            return False, "WIRE_KEY"
        components = _v2_key_components(alg, raw)
        if components is None:
            return False, "WIRE_KEY"
        for component in components:
            if component in seen:
                return False, "WIRE_KEY"
            seen.add(component)
    return True, keys


def sign_v2_envelope(payload: dict[str, Any], policy: dict[str, Any], signers: dict[int, Any]) -> dict[str, Any]:
    """Sign explicit indexed public test/custody inputs; hybrids take component SK tuples."""
    import seallink_pqc as pqc
    from seallink_verifier import validate_against_schema
    if validate_against_schema("schemas/wire-v2.schema.json#/$defs/SigningPolicyV2", policy) is not None:
        raise ValueError("WIRE_MEMBER")
    count = len(policy["pks"]) if "pks" in policy else 1
    if not isinstance(signers, dict) or any(type(i) is not int or not 0 <= i < count for i in signers):
        raise ValueError("WIRE_INTEGER")
    digest = signing_digest_v2(payload)
    alg = policy["alg"]
    if _v2_crypto_policy_denied(alg, False, None):
        raise ValueError("CRYPTO_POLICY_DENIED")
    sigs = []
    for index, sk in sorted(signers.items()):
        if alg == "p256+ml-dsa-65":
            ctx = b"seallink-v2:p256+ml-dsa-65"
            signature = bytes.fromhex(p256_sign_low_s(sha256(ctx + digest), sk[0])) + pqc.sign("ml-dsa-65", sk[1], digest, ctx)
        elif alg == "ssh-mldsa44-ed25519":
            msg = v2_composite_preimage(digest)
            signature = pqc.sign("ml-dsa-44", sk[0], msg, b"COMPSIG-MLDSA44-Ed25519-SHA512") + bytes.fromhex(ed25519_sign(msg, sk[1]))
        else:
            signature = pqc.sign(alg, sk, digest, seallink_v2_fips_context(alg))
        sigs.append({"i": index, "sig": base64url_nopad(signature)})
    return {"payload": payload, "policy": policy, "sigs": sigs}


def verify_v2_envelope(envelope: dict[str, Any], *, expected_type: str | None = None, policy_cfg: Any = None, enabled_modules: frozenset[str] = frozenset({"core"})) -> tuple[bool, Any]:
    """Full explicit-profile verification; success establishes signed wire validity only."""
    from seallink_verifier import Tier1Verifier
    return Tier1Verifier(enabled_profiles=frozenset({"seallink_v2"}), enabled_modules=enabled_modules).verify_wire_v2(envelope, expected_type=expected_type, policy_cfg=policy_cfg)


# ============================================================================
# 5. ScriptPolicy Compiler & Namecoin Prefix Parser (SPEC-02 §3)
# ============================================================================

OP_0 = 0x00
OP_1 = 0x51
OP_NAME_NEW = 0x51
OP_NAME_FIRSTUPDATE = 0x52
OP_NAME_UPDATE = 0x53
OP_NOP = 0x61
OP_IF = 0x63
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_2DROP = 0x6D
OP_DROP = 0x75
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKMULTISIG = 0xAE
OP_CHECKMULTISIGVERIFY = 0xAF
OP_CHECKSEQUENCEVERIFY = 0xB2

P2A_SCRIPTPUBKEY = bytes.fromhex("51024e73")


def cast_to_bool(elem: bytes) -> bool:
    """Exact Bitcoin Script CastToBool (SPEC-02 §3.1, L-12)."""
    for i, b in enumerate(elem):
        if b != 0:
            # Negative zero (0x80 in final byte with all preceding bytes 0) is FALSE
            if i == len(elem) - 1 and b == 0x80:
                return False
            return True
    return False


def _distinct_xcoords(pks: list[str]) -> bool:
    return len({pk[2:] for pk in pks}) == len(pks)


def is_valid_branch_key_spec(spec: Any) -> bool:
    """Validate BranchKeySpec: single CompressedPubkey66 OR compact m-of-n (2 <= n <= 5, 1 <= m <= n)."""
    if isinstance(spec, str):
        return is_valid_compressed_pubkey(spec)
    if isinstance(spec, dict) and set(spec.keys()) == {"m", "pks"}:
        m = spec["m"]
        pks = spec["pks"]
        if not isinstance(m, int) or isinstance(m, bool) or not isinstance(pks, list):
            return False
        if not (2 <= len(pks) <= 5 and 1 <= m <= len(pks)):
            return False
        if not all(isinstance(pk, str) and is_valid_compressed_pubkey(pk) for pk in pks):
            return False
        return pks == sorted(set(pks)) and _distinct_xcoords(pks)
    return False


def branch_key_spec_pks(spec: Any) -> list[str]:
    if isinstance(spec, str):
        return [spec]
    if isinstance(spec, dict) and isinstance(spec.get("pks"), list):
        return list(spec["pks"])
    return []


def branch_key_spec_xcoords(spec: Any) -> set[str]:
    return {pk[2:] for pk in branch_key_spec_pks(spec) if isinstance(pk, str) and len(pk) == 66}


def _branch_spec_sort_key(spec: Any) -> bytes:
    return _jcs_serialize(spec, None, (), 0).encode("utf-8")


def canonical_branch_pair(spec_a: Any, spec_b: Any) -> dict[str, Any]:
    """Return canonical sorted `{"a": lo, "b": hi}` pair for unordered ScriptPolicy pairs (SPEC-02 §3.1, Decision 4)."""
    lo, hi = sorted([spec_a, spec_b], key=_branch_spec_sort_key)
    return {"a": lo, "b": hi}


def _compile_branch_clause(spec: Any, verify: bool = False) -> bytes:
    if isinstance(spec, str):
        return _push_data(bytes.fromhex(spec)) + bytes([OP_CHECKSIGVERIFY if verify else OP_CHECKSIG])
    m = spec["m"]
    pks = spec["pks"]
    out = bytearray([0x50 + m])
    for pk_hex in pks:
        out.extend(_push_data(bytes.fromhex(pk_hex)))
    out.append(0x50 + len(pks))
    out.append(OP_CHECKMULTISIGVERIFY if verify else OP_CHECKMULTISIG)
    return bytes(out)


def _push_data(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([0x4C, n]) + data
    if n <= 0xFFFF:
        return bytes([0x4D]) + struct.pack("<H", n) + data
    raise ValueError("push too large")


def encode_script_int(n: int) -> bytes:
    if n == 0:
        return bytes([OP_0])
    if 1 <= n <= 16:
        return bytes([0x50 + n])
    neg = abs(n) != n
    abs_n = abs(n)
    res = bytearray()
    while abs_n:
        res.append(abs_n & 0xFF)
        abs_n >>= 8
    if res[-1] & 0x80:
        res.append(0x80 if neg else 0x00)
    elif neg:
        res[-1] |= 0x80
    return _push_data(bytes(res))


def is_witness_program_script(spk: bytes) -> bool:
    """Recognize BIP-141/BIP-341/P2A standard witness programs (v0..v16, incl. P2A 51024e73) so 0x51..0x60 is never misclassified as a Namecoin name op (H-4 / F-06)."""
    if len(spk) < 4:
        return False
    op0 = spk[0]
    if op0 != 0x00 and not (0x51 <= op0 <= 0x60):
        return False
    plen = spk[1]
    return 2 <= plen <= 40 and len(spk) == 2 + plen


def parse_p2wsh_multisig_script(ws: bytes) -> dict[str, Any] | None:
    """Decode canonical SealLink P2WSH m-of-n OP_CHECKMULTISIG witnessScript (1 <= m <= n <= 15, sorted unique compressed pubkeys) -> ScriptPolicy or None (BLK-8 / M-6)."""
    if len(ws) < 37 or ws[-1] != 0xAE:  # OP_CHECKMULTISIG
        return None
    m = ws[0] - 0x50
    n = ws[-2] - 0x50
    if len(ws) != 1 + n * 34 + 2:
        return None
    pks: list[str] = []
    pos = 1
    for _ in range(n):
        if ws[pos] != 33:
            return None
        pks.append(ws[pos + 1 : pos + 34].hex())
        pos += 34
    pol = {"kind": "multisig", "m": m, "pks": pks}
    try:
        _, check_ws = compile_script_policy(pol)
        assert check_ws == ws
    except ValueError:
        return None
    return pol


def _parse_branch_clause(ws: bytes, pos: int, verify: bool) -> tuple[Any, int] | None:
    """Parse one canonical BranchKeySpec clause (single pubkey or 2..5-key m-of-n multisig) at `pos`."""
    if pos >= len(ws):
        return None
    op_single = OP_CHECKSIGVERIFY if verify else OP_CHECKSIG
    op_multi = OP_CHECKMULTISIGVERIFY if verify else OP_CHECKMULTISIG
    b0 = ws[pos]
    if b0 == 33:
        if pos + 35 > len(ws) or ws[pos + 34] != op_single:
            return None
        pk_hex = ws[pos + 1 : pos + 34].hex()
        if not is_valid_compressed_pubkey(pk_hex):
            return None
        return pk_hex, pos + 35
    if 0x51 <= b0 <= 0x55:
        m = b0 - 0x50
        cur = pos + 1
        pks: list[str] = []
        while cur < len(ws) and ws[cur] == 33:
            pks.append(ws[cur + 1 : cur + 34].hex())
            cur += 34
        if cur + 2 > len(ws):
            return None
        n_op = ws[cur]
        if not (0x52 <= n_op <= 0x55) or (n_op - 0x50) != len(pks) or ws[cur + 1] != op_multi:
            return None
        spec = {"m": m, "pks": pks}
        if not is_valid_branch_key_spec(spec):
            return None
        return spec, cur + 2
    return None


def parse_p2wsh_branch_script(ws: bytes) -> dict[str, Any] | None:
    """Decode canonical SealLink P2WSH branch OwnerScriptPolicy witnessScript (`either_of_2`, `both_of_2`, `arbiter_or_both`) with round-trip verification (SPEC-02 §3.1, D17-B15)."""
    if not ws or len(ws) > 349:
        return None
    candidates: list[dict[str, Any]] = []
    if ws[0] == OP_IF:
        # Try arbiter_or_both: OP_IF OP_2 <a_pk> <b_pk> OP_2 OP_CHECKMULTISIG OP_ELSE <arb_clause> OP_ENDIF (min 109B)
        if len(ws) >= 109 and (ws[1], ws[2], ws[36], ws[70], ws[71], ws[72]) == (0x52, 33, 33, 0x52, OP_CHECKMULTISIG, OP_ELSE):
            a_pk = ws[3:36].hex()
            b_pk = ws[37:70].hex()
            parsed_arb = _parse_branch_clause(ws, 73, verify=False)
            if parsed_arb is not None:
                arb_spec, end_pos = parsed_arb
                if end_pos == len(ws) - 1 and ws[end_pos] == OP_ENDIF:
                    candidates.append(
                        {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": a_pk, "b": b_pk, "arbiter": arb_spec}}
                    )
        # Try either_of_2 (BranchKeySpec form): OP_IF <a_clause> OP_ELSE <b_clause> OP_ENDIF
        parsed_a = _parse_branch_clause(ws, 1, verify=False)
        if parsed_a is not None:
            a_spec, mid_pos = parsed_a
            if mid_pos < len(ws) and ws[mid_pos] == OP_ELSE:
                parsed_b = _parse_branch_clause(ws, mid_pos + 1, verify=False)
                if parsed_b is not None:
                    b_spec, end_pos = parsed_b
                    if end_pos == len(ws) - 1 and ws[end_pos] == OP_ENDIF:
                        candidates.append(
                            {"kind": "branch", "template": "either_of_2", "keys": {"a": a_spec, "b": b_spec}}
                        )
    else:
        # Try both_of_2 (BranchKeySpec form): <a_clause_verify> <b_clause>
        parsed_a = _parse_branch_clause(ws, 0, verify=True)
        if parsed_a is not None:
            a_spec, mid_pos = parsed_a
            parsed_b = _parse_branch_clause(ws, mid_pos, verify=False)
            if parsed_b is not None:
                b_spec, end_pos = parsed_b
                if end_pos == len(ws):
                    candidates.append(
                        {"kind": "branch", "template": "both_of_2", "keys": {"a": a_spec, "b": b_spec}}
                    )
    for pol in candidates:
        try:
            _, check_ws = compile_script_policy(pol)
            if check_ws == ws:
                return pol
        except ValueError:
            continue
    return None


def parse_p2wsh_owner_policy(ws: bytes) -> dict[str, Any] | None:
    """Decode any canonical SealLink P2WSH OwnerScriptPolicy witnessScript (`multisig`, `either_of_2`, `both_of_2`, `arbiter_or_both`)."""
    pol = parse_p2wsh_multisig_script(ws)
    if pol is not None:
        return pol
    return parse_p2wsh_branch_script(ws)


def parse_selector_bool(sel: Any) -> bool | None:
    """Parse a hex-encoded SegWit v0 OP_IF branch selector via consensus CastToBool (<= 520B stack limit, D20-DEC-4)."""
    if not isinstance(sel, str) or len(sel) > 1040:
        return None
    if sel == "":
        return False
    if not HEX_EVEN_LOWER_RE.match(sel):
        return None
    return cast_to_bool(bytes.fromhex(sel))


def bip68_height_lock_met(prev_height: int, spend_height: int, sequence: int) -> bool:
    """BIP-68 block-height relative lock: an input mined at `spend_height` spends an output mined
    at `prev_height` only once `spend_height - prev_height >= sequence & 0xffff` (H-S2-07)."""
    return spend_height - prev_height >= (sequence & 0xFFFF)


def parse_p2wsh_supported_template(ws: bytes) -> dict[str, Any] | None:
    """Strictly parse a P2WSH witnessScript into a canonical supported SealLink template (D19-FIX-05, D20-DEC-4).

    Supported templates ONLY (rejecting arbitrary/dead-branch opcodes):
    1. Single-key P2WSH: <33B compressed pk> OP_CHECKSIG
    2. Standard m-of-n multisig (1 <= m <= n <= 15)
    3. Canonical SealLink branch OwnerScriptPolicy: either_of_2, both_of_2, arbiter_or_both
    4. single_use_1_of_2
    5. guardian_slot_pending
    """
    if not ws:
        return None
    # 1. Single-key P2WSH: <33B_pk> OP_CHECKSIG
    if len(ws) == 35 and ws[0] == 33 and ws[34] == OP_CHECKSIG:
        pk_hex = ws[1:34].hex()
        if is_valid_compressed_pubkey(pk_hex):
            return {"kind": "single_key", "pk": pk_hex}
    # 2. Standard m-of-n multisig (covers single-key-pair either_of_2 and both_of_2 too)
    ms = parse_p2wsh_multisig_script(ws)
    if ms is not None:
        return ms
    # 3. Branch OwnerScriptPolicy: either_of_2, both_of_2, arbiter_or_both
    br = parse_p2wsh_branch_script(ws)
    if br is not None:
        return br
    # 4. single_use_1_of_2: OP_IF <33B_iss> OP_CHECKSIG OP_ELSE <33B_gr> OP_CHECKSIG OP_ENDIF (73B)
    if (
        len(ws) == 73
        and ws[0] == OP_IF
        and ws[1] == 33
        and ws[35] == OP_CHECKSIG
        and ws[36] == OP_ELSE
        and ws[37] == 33
        and ws[71] == OP_CHECKSIG
        and ws[72] == OP_ENDIF
    ):
        cand_su = {
            "kind": "branch",
            "template": "single_use_1_of_2",
            "keys": {"issuer": ws[2:35].hex(), "grantee": ws[38:71].hex()},
        }
        try:
            if compile_script_policy(cand_su)[1] == ws:
                return cand_su
        except ValueError:
            pass
    # 5. guardian_slot_pending: OP_IF <disp> OP_ELSE OP_IF <chal> OP_ELSE <delay> OP_CSV OP_DROP <33B_guard> OP_CHECKSIG OP_ENDIF OP_ENDIF
    if ws[0] == OP_IF:
        parsed_d = _parse_branch_clause(ws, 1, verify=False)
        if parsed_d is not None:
            disp_spec, pos1 = parsed_d
            if ws[pos1 : pos1 + 2] == bytes([OP_ELSE, OP_IF]):
                parsed_c = _parse_branch_clause(ws, pos1 + 2, verify=False)
                if parsed_c is not None:
                    chal_spec, pos2 = parsed_c
                    csv_pos = len(ws) - 39
                    delay_raw = ws[pos2 + 1 : csv_pos]
                    delay_val: int | None = None
                    if len(delay_raw) == 1 and 0x51 <= delay_raw[0] <= 0x60:
                        delay_val = delay_raw[0] - 0x50
                    elif len(delay_raw) == 2 and delay_raw[0] == 1:
                        delay_val = delay_raw[1]
                    elif len(delay_raw) == 3 and delay_raw[0] == 2:
                        delay_val = struct.unpack("<H", delay_raw[1:3])[0]
                    elif len(delay_raw) == 4 and delay_raw[0] == 3 and delay_raw[3] == 0:
                        delay_val = struct.unpack("<H", delay_raw[1:3])[0]
                    if delay_val is not None and 1 <= delay_val <= 65535:
                        guard_pk = ws[csv_pos + 3 : csv_pos + 36].hex()
                        cand_gsp = {
                            "kind": "branch",
                            "template": "guardian_slot_pending",
                            "delay_blocks": delay_val,
                            "keys": {"disposer": disp_spec, "challenger": chal_spec, "guardian": guard_pk},
                        }
                        try:
                            if compile_script_policy(cand_gsp)[1] == ws:
                                return cand_gsp
                        except ValueError:
                            pass
    return None


def _extract_clause_sig_hexes(spec: Any, items: list[str]) -> list[str] | None:
    if isinstance(spec, str):
        return [items[0]] if len(items) == 1 else None
    m = int(spec["m"])
    if len(items) != m + 1 or items[0] != "":
        return None
    return items[1:]


def extract_witness_signature_items(
    txinwitness: list[str],
    *,
    prevout_spk_hex: str | None = None,
) -> list[bytes] | None:
    """Extract ONLY signature stack items from a P2WPKH or canonical SealLink P2WSH witness (never scanning OP_IF selectors as DER signatures, D20-DEC-4)."""
    if not isinstance(txinwitness, list) or len(txinwitness) < 2:
        return None
    if not all(isinstance(it, str) and (it == "" or HEX_EVEN_LOWER_RE.match(it)) for it in txinwitness):
        return None
    # P2WPKH: [sig, compressed_pk]
    is_p2wsh_hint = isinstance(prevout_spk_hex, str) and len(prevout_spk_hex) == 68 and prevout_spk_hex.startswith("0020")
    if len(txinwitness) == 2 and not is_p2wsh_hint and is_valid_compressed_pubkey(txinwitness[1]):
        if not txinwitness[0]:
            return None
        return [bytes.fromhex(txinwitness[0])]
    ws_hex = txinwitness[-1]
    if not ws_hex:
        return None
    tpl = parse_p2wsh_supported_template(bytes.fromhex(ws_hex))
    if tpl is None:
        return None
    stack = txinwitness[:-1]
    kind = tpl["kind"]
    sig_hexes: list[str] | None = None
    if kind == "single_key":
        sig_hexes = [stack[0]] if len(stack) == 1 else None
    elif kind == "multisig":
        sig_hexes = _extract_clause_sig_hexes(tpl, stack)
    elif kind == "branch":
        tname = tpl["template"]
        keys = tpl["keys"]
        if tname == "single_use_1_of_2":
            if len(stack) == 2 and parse_selector_bool(stack[1]) is not None:
                sig_hexes = [stack[0]]
        elif tname == "either_of_2":
            if len(stack) >= 2:
                sel = parse_selector_bool(stack[-1])
                if sel is not None:
                    br = keys["a"] if sel else keys["b"]
                    sig_hexes = _extract_clause_sig_hexes(br, stack[:-1])
        elif tname == "arbiter_or_both":
            if len(stack) >= 2:
                sel = parse_selector_bool(stack[-1])
                if sel is not None:
                    if sel:
                        if len(stack) == 4 and stack[0] == "":
                            sig_hexes = stack[1:3]
                    else:
                        sig_hexes = _extract_clause_sig_hexes(keys["arbiter"], stack[:-1])
        elif tname == "both_of_2":
            n_b = 1 if isinstance(keys["b"], str) else int(keys["b"]["m"]) + 1
            if len(stack) >= n_b + 1:
                sb = _extract_clause_sig_hexes(keys["b"], stack[:n_b])
                sa = _extract_clause_sig_hexes(keys["a"], stack[n_b:])
                if sb is not None and sa is not None:
                    sig_hexes = sb + sa
        elif tname == "guardian_slot_pending":
            if len(stack) >= 2:
                s1 = parse_selector_bool(stack[-1])
                if s1 is not None:
                    if s1:
                        sig_hexes = _extract_clause_sig_hexes(keys["disposer"], stack[:-1])
                    elif len(stack) >= 3:
                        s2 = parse_selector_bool(stack[-2])
                        if s2 is not None:
                            if s2:
                                sig_hexes = _extract_clause_sig_hexes(keys["challenger"], stack[:-2])
                            elif len(stack) == 3:
                                sig_hexes = [stack[0]]
    if not sig_hexes or any(not s for s in sig_hexes):
        return None
    return [bytes.fromhex(s) for s in sig_hexes]


@functools.lru_cache(maxsize=128)
def _p2wpkh_output(pubkey: bytes) -> bytes:
    """Reuse the script of an already validated compressed public key across renewals."""
    return bytes([OP_0, 20]) + hash160(pubkey)


def compile_script_policy(policy: dict[str, Any]) -> tuple[bytes, bytes | None]:
    """Compile ScriptPolicy (incl. BranchKeySpec m-of-n) -> (scriptPubKey, witnessScript_or_None)."""
    if not isinstance(policy, dict):
        raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
    kind = policy.get("kind")
    if kind == "key":
        pk_hex = policy.get("pk")
        if not isinstance(pk_hex, str) or not is_valid_compressed_pubkey(pk_hex):
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
        return _p2wpkh_output(bytes.fromhex(pk_hex)), None

    if kind == "multisig":
        m = policy.get("m")
        pks = policy.get("pks")
        if not isinstance(m, int) or isinstance(m, bool) or not isinstance(pks, list):
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
        if not (1 <= m <= len(pks) <= 15) or pks != sorted(set(pks)):
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
        if not all(isinstance(pk_hex, str) and is_valid_compressed_pubkey(pk_hex) for pk_hex in pks):
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
        if not _distinct_xcoords(pks):
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
        ws = bytearray([0x50 + m])
        for pk_hex in pks:
            ws.extend(_push_data(bytes.fromhex(pk_hex)))
        ws.append(0x50 + len(pks))
        ws.append(OP_CHECKMULTISIG)
        ws_b = bytes(ws)
        return bytes([OP_0, 32]) + sha256(ws_b), ws_b

    if kind == "branch":
        tpl = policy.get("template")
        keys = policy.get("keys")
        if not isinstance(keys, dict):
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
        if tpl in ("either_of_2", "both_of_2"):
            a_spec, b_spec = keys.get("a"), keys.get("b")
            if not (is_valid_branch_key_spec(a_spec) and is_valid_branch_key_spec(b_spec)):
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            if not branch_key_spec_xcoords(a_spec).isdisjoint(branch_key_spec_xcoords(b_spec)):
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            # Decision 4 / R3 Blocker #4: strict canonical input order a < b eliminates dual JCS encodings!
            if [a_spec, b_spec] != sorted([a_spec, b_spec], key=_branch_spec_sort_key):
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            if isinstance(a_spec, str) and isinstance(b_spec, str):
                op_m = 0x51 if tpl == "either_of_2" else 0x52
                ws_b = bytes([op_m]) + _push_data(bytes.fromhex(a_spec)) + _push_data(bytes.fromhex(b_spec)) + bytes([0x52, OP_CHECKMULTISIG])
            else:
                if tpl == "either_of_2":
                    # D19-DEC-7D: forbid either_of_2 with 2-of-2 BranchKeySpec on branch a (canonical form is arbiter_or_both)
                    if isinstance(a_spec, dict) and a_spec.get("m") == 2 and len(a_spec.get("pks", [])) == 2:
                        raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
                    ws_b = (
                        bytes([OP_IF])
                        + _compile_branch_clause(a_spec, verify=False)
                        + bytes([OP_ELSE])
                        + _compile_branch_clause(b_spec, verify=False)
                        + bytes([OP_ENDIF])
                    )
                else:
                    ws_b = _compile_branch_clause(a_spec, verify=True) + _compile_branch_clause(b_spec, verify=False)
            return bytes([OP_0, 32]) + sha256(ws_b), ws_b
        if tpl == "arbiter_or_both":
            a_pk, b_pk, arb = keys.get("a"), keys.get("b"), keys.get("arbiter")
            if not (isinstance(a_pk, str) and is_valid_compressed_pubkey(a_pk)
                    and isinstance(b_pk, str) and is_valid_compressed_pubkey(b_pk)
                    and is_valid_branch_key_spec(arb)):
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            if [a_pk, b_pk] != sorted([a_pk, b_pk]) or a_pk[2:] == b_pk[2:]:
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            arb_xs = branch_key_spec_xcoords(arb)
            if a_pk[2:] in arb_xs or b_pk[2:] in arb_xs:
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            ws_b = (
                bytes([OP_IF, 0x52])
                + _push_data(bytes.fromhex(a_pk))
                + _push_data(bytes.fromhex(b_pk))
                + bytes([0x52, OP_CHECKMULTISIG, OP_ELSE])
                + _compile_branch_clause(arb, verify=False)
                + bytes([OP_ENDIF])
            )
            return bytes([OP_0, 32]) + sha256(ws_b), ws_b
        if tpl == "single_use_1_of_2":
            iss_pk, gr_pk = keys.get("issuer"), keys.get("grantee")
            if not (isinstance(iss_pk, str) and is_valid_compressed_pubkey(iss_pk)
                    and isinstance(gr_pk, str) and is_valid_compressed_pubkey(gr_pk)):
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            if iss_pk[2:] == gr_pk[2:]:
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            ws_b = (
                bytes([OP_IF])
                + _push_data(bytes.fromhex(iss_pk))
                + bytes([OP_CHECKSIG, OP_ELSE])
                + _push_data(bytes.fromhex(gr_pk))
                + bytes([OP_CHECKSIG, OP_ENDIF])
            )
            return bytes([OP_0, 32]) + sha256(ws_b), ws_b
        if tpl == "guardian_slot_pending":
            delay = policy.get("delay_blocks")
            disp, chal, guard = keys.get("disposer"), keys.get("challenger"), keys.get("guardian")
            if not isinstance(delay, int) or isinstance(delay, bool) or not (1 <= delay <= 65535):
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            if not (is_valid_branch_key_spec(disp) and is_valid_branch_key_spec(chal)
                    and isinstance(guard, str) and is_valid_compressed_pubkey(guard)):
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            disp_xs = branch_key_spec_xcoords(disp)
            chal_xs = branch_key_spec_xcoords(chal)
            if not disp_xs.isdisjoint(chal_xs) or guard[2:] in disp_xs or guard[2:] in chal_xs:
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            ws_b = (
                bytes([OP_IF])
                + _compile_branch_clause(disp, verify=False)
                + bytes([OP_ELSE, OP_IF])
                + _compile_branch_clause(chal, verify=False)
                + bytes([OP_ELSE])
                + encode_script_int(delay)
                + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP])
                + _push_data(bytes.fromhex(guard))
                + bytes([OP_CHECKSIG, OP_ENDIF, OP_ENDIF])
            )
            return bytes([OP_0, 32]) + sha256(ws_b), ws_b
    raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")


def encode_name_output(op: str, trailing_spk: bytes, **kwargs: bytes) -> bytes:
    """Encode exact Namecoin Core nc28.0 output script for NAME_NEW, NAME_FIRSTUPDATE, or NAME_UPDATE."""
    if op == "NAME_NEW":
        h20 = kwargs["hash20"]
        assert len(h20) == 20
        return bytes([OP_NAME_NEW]) + _push_data(h20) + bytes([OP_2DROP]) + trailing_spk
    if op == "NAME_FIRSTUPDATE":
        return (
            bytes([OP_NAME_FIRSTUPDATE])
            + _push_data(kwargs["name"])
            + _push_data(kwargs["rand"])
            + _push_data(kwargs["value"])
            + bytes([OP_2DROP, OP_2DROP])
            + trailing_spk
        )
    if op == "NAME_UPDATE":
        return (
            bytes([OP_NAME_UPDATE])
            + _push_data(kwargs["name"])
            + _push_data(kwargs["value"])
            + bytes([OP_2DROP, OP_DROP])
            + trailing_spk
        )
    raise ValueError(f"Unknown op {op}")


def _read_push(script: bytes, pos: int, allow_empty: bool = False) -> tuple[bytes, int]:
    if pos >= len(script):
        raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
    op = script[pos]
    pos += 1
    if op == 0x00 and allow_empty:
        return b"", pos
    if 1 <= op < 0x4C:
        end = pos + op
        if end > len(script):
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
        return script[pos:end], end
    if op == 0x4C:
        if pos >= len(script):
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
        n = script[pos]
        if n < 0x4C:
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")  # non-minimal
        pos += 1
        end = pos + n
        if end > len(script):
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
        return script[pos:end], end
    if op == 0x4D:
        if pos + 258 > len(script):
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
        n = struct.unpack("<H", script[pos : pos + 2])[0]
        if n <= 0xFF:
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")  # non-minimal
        pos += 2
        end = pos + n
        if end > len(script):
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
        return script[pos:end], end
    raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")


def _read_consensus_push_info(script: bytes, pos: int) -> tuple[bytes, int, bool] | None:
    """Read a Namecoin consensus script data push returning `(data, next_pos, is_minimal)` (D20-DEC-5, D22-FIX-06)."""
    if pos >= len(script):
        return None
    op = script[pos]
    pos += 1
    if op == 0x00:
        return b"", pos, True
    if 1 <= op < 0x4C:
        end = pos + op
        return (script[pos:end], end, True) if end <= len(script) else None
    if op == 0x4C:
        if pos >= len(script):
            return None
        n = script[pos]
        pos += 1
        end = pos + n
        return (script[pos:end], end, n >= 0x4C) if end <= len(script) else None
    if op == 0x4D:
        if pos + 2 > len(script):
            return None
        n = struct.unpack("<H", script[pos : pos + 2])[0]
        pos += 2
        end = pos + n
        return (script[pos:end], end, n > 0xFF) if end <= len(script) else None
    if op == 0x4E:
        if pos + 4 > len(script):
            return None
        n = struct.unpack("<I", script[pos : pos + 4])[0]
        pos += 4
        end = pos + n
        return (script[pos:end], end, n > 0xFFFF) if end <= len(script) else None
    return None


def _read_consensus_push(script: bytes, pos: int) -> tuple[bytes, int] | None:
    """Read a Namecoin consensus script data push (accepting OP_0, 0x01..0x4b, OP_PUSHDATA1/2/4 even if non-minimal, D20-DEC-5 / D20-FIX-17)."""
    r = _read_consensus_push_info(script, pos)
    return (r[0], r[1]) if r is not None else None


_NAME_DROP_OPS = frozenset({OP_DROP, OP_2DROP, OP_NOP})


def parse_name_output_raw(script: bytes) -> dict[str, Any] | None:
    """Binary-safe Namecoin Core nc28.0 exact CNameScript prefix parser (D20-DEC-5, D21-FIX-08, D22-FIX-06, D23-FIX-04).

    Accepts exact consensus grammar `<OP_NAME_*> <consensus_push>{N} (OP_DROP | OP_2DROP | OP_NOP)+ <tail>`
    where N = 1 (OP_NAME_NEW), 3 (OP_NAME_FIRSTUPDATE), or 2 (OP_NAME_UPDATE), handles non-UTF-8 values,
    non-minimal pushes (0x00..0x4E, surfaced via `minimal_pushes`), arbitrary consensus drop/nop sequences
    (including OP_NOP-only separator runs standard on nc28.0, while P2A/P2TR/bare-multisig stay excluded
    because they carry zero separator opcodes), legacy P2PKH/P2SH tails, AND consensus-valid empty `<tail>` (`b""`).
    """
    if not script:
        return None
    op = script[0]
    if op == OP_NAME_NEW:
        want_args = 1
    elif op == OP_NAME_FIRSTUPDATE:
        want_args = 3
    elif op == OP_NAME_UPDATE:
        want_args = 2
    else:
        return None
    pos = 1
    n = len(script)
    args: list[bytes] = []
    minimal_pushes = True
    while pos < n:
        if script[pos] in _NAME_DROP_OPS:
            break
        r = _read_consensus_push_info(script, pos)
        if r is None:
            return None
        data_b, pos, is_min = r
        if not is_min:
            minimal_pushes = False
        args.append(data_b)
    if len(args) != want_args:
        return None
    sep_count = 0
    while pos < n and script[pos] in _NAME_DROP_OPS:
        sep_count += 1
        pos += 1
    if sep_count == 0:
        return None
    tail = script[pos:]
    if op == OP_NAME_NEW:
        return {"op": "NAME_NEW", "hash20": args[0].hex(), "trailing_script_pubkey": tail.hex(), "minimal_pushes": minimal_pushes} if len(args) >= 1 else None
    if op == OP_NAME_FIRSTUPDATE:
        return (
            {
                "op": "NAME_FIRSTUPDATE",
                "name_bytes": args[0],
                "rand_bytes": args[1],
                "value_bytes": args[2],
                "trailing_script_pubkey": tail.hex(),
                "minimal_pushes": minimal_pushes,
            }
            if len(args) >= 3
            else None
        )
    return (
        {
            "op": "NAME_UPDATE",
            "name_bytes": args[0],
            "value_bytes": args[1],
            "trailing_script_pubkey": tail.hex(),
            "minimal_pushes": minimal_pushes,
        }
        if len(args) >= 2
        else None
    )


def is_name_op_script(script: bytes) -> bool:
    """Exact Namecoin CNameScript prefix detector (distinguishes OP_NAME_* from bare multisig OP_1..OP_3 and P2A, D20-FIX-17)."""
    return parse_name_output_raw(script) is not None


def parse_name_output(script: bytes) -> dict[str, Any]:
    """Parse Namecoin output script per SPEC-02 SL-LDGR-005 (supports OP_0 empty values & 01 xx data pushes)."""
    if not script:
        raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
    op = script[0]
    pos = 1
    try:
        if op == OP_NAME_NEW:
            h20, pos = _read_push(script, pos)
            if len(h20) != 20 or script[pos : pos + 1] != bytes([OP_2DROP]):
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            tail = script[pos + 1 :]
            result: dict[str, Any] = {"op": "NAME_NEW", "hash20": h20.hex()}
        elif op == OP_NAME_FIRSTUPDATE:
            name, pos = _read_push(script, pos)
            rand, pos = _read_push(script, pos, allow_empty=True)
            val, pos = _read_push(script, pos, allow_empty=True)
            if len(name) > 255 or len(rand) > 20 or len(val) > 1023:
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            if script[pos : pos + 2] != bytes([OP_2DROP, OP_2DROP]):
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            tail = script[pos + 2 :]
            result = {"op": "NAME_FIRSTUPDATE", "name": name.decode("utf-8"), "rand": rand.hex(), "value": val.decode("utf-8")}
        elif op == OP_NAME_UPDATE:
            name, pos = _read_push(script, pos)
            val, pos = _read_push(script, pos, allow_empty=True)
            if len(name) > 255 or len(val) > 1023:
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            if script[pos : pos + 2] != bytes([OP_2DROP, OP_DROP]):
                raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
            tail = script[pos + 2 :]
            result = {"op": "NAME_UPDATE", "name": name.decode("utf-8"), "value": val.decode("utf-8")}
        else:
            raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
    except UnicodeDecodeError as exc:
        raise ValueError("CHAIN_SCRIPT_UNSUPPORTED") from exc

    # Trailing scriptPubKey MUST be native SegWit v0 P2WPKH (22B) or P2WSH (34B)
    if not ((len(tail) == 22 and tail[:2] == b"\x00\x14") or (len(tail) == 34 and tail[:2] == b"\x00\x20")):
        raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
    result["trailing_script_pubkey"] = tail.hex()
    return result


def parse_name_new_prefix(script: bytes) -> dict[str, Any]:
    """Parse any consensus-valid OP_NAME_NEW script (including legacy non-SegWit registrar scripts, D19-DEC-9A)."""
    if not script or script[0] != OP_NAME_NEW:
        raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
    h20, pos = _read_push(script, 1)
    if len(h20) != 20 or script[pos : pos + 1] != bytes([OP_2DROP]):
        raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
    tail = script[pos + 1 :]
    if not tail:
        raise ValueError("CHAIN_SCRIPT_UNSUPPORTED")
    return {"op": "NAME_NEW", "hash20": h20.hex(), "trailing_script_pubkey": tail.hex()}


# ============================================================================
# 6. SLNK OP_RETURN Framing & Merkle Batch 0x02 (SPEC-02 §5.2-5.3)
# ============================================================================

SLNK_MAGIC = b"SLNK"

# Exact per-action allowed locators matching registry/opreturn-actions.json (H-23, R3 M2, draft.13 0x03/0x04)
_STD_LOCS = frozenset({0x00, 0x01, 0x03, 0x04, 0x05})
_BATCH_LOCS = frozenset({0x00, 0x01, 0x02, 0x03, 0x04, 0x05})
_ALL_32B_LOCS = frozenset({0x01, 0x02, 0x03, 0x04, 0x05})

ACTION_ALLOWED_LOCATORS: dict[int, frozenset[int]] = {
    0x01: _STD_LOCS,
    0x02: _BATCH_LOCS,
    0x03: _STD_LOCS,
    0x04: _STD_LOCS,
    0x05: _STD_LOCS,
    0x07: _STD_LOCS,
    0x08: _STD_LOCS,
    0x09: _STD_LOCS,
    0x0A: _STD_LOCS,
    0x0B: frozenset({0x00}),
    0x0C: frozenset({0x00}),
    0x0D: _STD_LOCS,
    0x0E: frozenset({0x00}),
    0x0F: _STD_LOCS,
    0x10: frozenset({0x00}),
    0x11: frozenset({0x00}),
    0x12: _STD_LOCS,
    0x13: frozenset({0x00}),
    0x14: _STD_LOCS,
}


def encode_opreturn(
    action: int,
    commitment_hex: str,
    loc_type: int = 0x00,
    pointer_hex: str | None = None,
    h_c: int | None = None,
    *,
    reg_txid_hex: str | None = None,
    reg_vout: int | None = None,
    b2_reg_txid_hex: str | None = None,
    b2_reg_vout: int | None = None,
    delay_blocks: int | None = None,
    version: int = 1,
) -> bytes:
    if type(version) is not int or version not in ((1, 2) if action == 0x0B else (1,)):
        raise ValueError("CHAIN_FRAME_INVALID")
    allowed = ACTION_ALLOWED_LOCATORS.get(action)
    if allowed is None or loc_type not in allowed:
        raise ValueError("CHAIN_FRAME_INVALID")
    if not isinstance(commitment_hex, str) or not HEX64_RE.match(commitment_hex):
        raise ValueError("CHAIN_FRAME_INVALID")
    comm = bytes.fromhex(commitment_hex)
    if action == 0x0B:
        if (
            h_c is None
            or isinstance(h_c, bool)
            or not isinstance(h_c, int)
            or not (0 <= h_c <= 0xFFFFFFFFFFFFFFFF)
            or loc_type != 0x00
            or pointer_hex is not None
            or reg_txid_hex is not None
            or reg_vout is not None
            or b2_reg_txid_hex is not None
            or b2_reg_vout is not None
            or delay_blocks is not None
        ):
            raise ValueError("CHAIN_FRAME_INVALID")
        payload = bytes([version]) + comm + struct.pack("<Q", h_c) + bytes([0x00])
    elif action == 0x0C:
        if (
            loc_type != 0x00
            or pointer_hex is not None
            or h_c is not None
            or b2_reg_txid_hex is not None
            or b2_reg_vout is not None
            or delay_blocks is not None
            or not isinstance(reg_txid_hex, str)
            or not HEX64_RE.match(reg_txid_hex)
            or not isinstance(reg_vout, int)
            or isinstance(reg_vout, bool)
            or not (0 <= reg_vout <= 0xFFFFFFFF)
        ):
            raise ValueError("CHAIN_FRAME_INVALID")
        reg_tx = bytes.fromhex(reg_txid_hex)
        payload = bytes([0x01]) + comm + reg_tx + struct.pack("<I", reg_vout) + bytes([0x00])
    elif action == 0x13:
        if (
            loc_type != 0x00
            or pointer_hex is not None
            or h_c is not None
            or reg_txid_hex is not None
            or reg_vout is not None
            or not isinstance(b2_reg_txid_hex, str)
            or not HEX64_RE.match(b2_reg_txid_hex)
            or not isinstance(b2_reg_vout, int)
            or isinstance(b2_reg_vout, bool)
            or not (0 <= b2_reg_vout <= 0xFFFFFFFF)
            or not isinstance(delay_blocks, int)
            or isinstance(delay_blocks, bool)
            or not (0 <= delay_blocks <= 0xFFFFFFFF)
        ):
            raise ValueError("CHAIN_FRAME_INVALID")
        b2_tx = bytes.fromhex(b2_reg_txid_hex)
        payload = bytes([0x01]) + comm + b2_tx + struct.pack("<II", b2_reg_vout, delay_blocks) + bytes([0x00])
    else:
        if (
            h_c is not None
            or reg_txid_hex is not None
            or reg_vout is not None
            or b2_reg_txid_hex is not None
            or b2_reg_vout is not None
            or delay_blocks is not None
        ):
            raise ValueError("CHAIN_FRAME_INVALID")
        if loc_type == 0x00:
            if pointer_hex is not None:
                raise ValueError("CHAIN_FRAME_INVALID")
            payload = bytes([0x01]) + comm + bytes([0x00])
        else:
            if not isinstance(pointer_hex, str) or not HEX64_RE.match(pointer_hex):
                raise ValueError("CHAIN_FRAME_INVALID")
            ptr = bytes.fromhex(pointer_hex)
            payload = bytes([0x01]) + comm + bytes([loc_type]) + ptr
    return bytes([0x6A, 0x05]) + SLNK_MAGIC + bytes([action]) + _push_data(payload)


def decode_opreturn(script: bytes, *, allow_v2: bool = False) -> dict[str, Any]:
    """Select the 0x0b layout by ledger segment. Other opcodes retain version 1."""
    if len(script) < 42 or script[0] != 0x6A or script[1] != 0x05 or script[2:6] != SLNK_MAGIC:
        raise ValueError("CHAIN_FRAME_INVALID")
    action = script[6]
    allowed = ACTION_ALLOWED_LOCATORS.get(action)
    if allowed is None:
        raise ValueError("CHAIN_FRAME_INVALID")
    try:
        payload, end = _read_push(script, 7)
    except ValueError as exc:
        raise ValueError("CHAIN_FRAME_INVALID") from exc
    expected_version = 2 if action == 0x0B and allow_v2 else 1
    if end != len(script) or len(payload) < 34 or payload[0] != expected_version:
        raise ValueError("CHAIN_FRAME_INVALID")
    comm = payload[1:33].hex()
    if action == 0x0B:
        if len(payload) != 42 or payload[41] != 0x00:
            raise ValueError("CHAIN_FRAME_INVALID")
        h_c = struct.unpack("<Q", payload[33:41])[0]
        return {"action": f"0x{action:02x}", "version": expected_version, "commitment": comm, "h_c": h_c, "loc_type": "0x00"}
    if action == 0x0C:
        if len(payload) != 70 or payload[69] != 0x00:
            raise ValueError("CHAIN_FRAME_INVALID")
        reg_txid = payload[33:65].hex()
        reg_vout = struct.unpack("<I", payload[65:69])[0]
        return {
            "action": "0x0c",
            "version": 1,
            "commitment": comm,
            "reg_txid": reg_txid,
            "reg_vout": reg_vout,
            "loc_type": "0x00",
        }
    if action == 0x13:
        if len(payload) != 74 or payload[73] != 0x00:
            raise ValueError("CHAIN_FRAME_INVALID")
        b2_reg_txid = payload[33:65].hex()
        b2_reg_vout, delay_blocks = struct.unpack("<II", payload[65:73])
        return {
            "action": "0x13",
            "version": 1,
            "commitment": comm,
            "b2_reg_txid": b2_reg_txid,
            "b2_reg_vout": b2_reg_vout,
            "delay_blocks": delay_blocks,
            "loc_type": "0x00",
        }
    loc = payload[33]
    if loc not in allowed:
        raise ValueError("CHAIN_FRAME_INVALID")
    if loc == 0x00 and len(payload) == 34:
        return {"action": f"0x{action:02x}", "version": 1, "commitment": comm, "loc_type": "0x00"}
    if loc in _ALL_32B_LOCS and len(payload) == 66:
        return {
            "action": f"0x{action:02x}",
            "version": 1,
            "commitment": comm,
            "loc_type": f"0x{loc:02x}",
            "pointer": payload[34:66].hex(),
        }
    raise ValueError("CHAIN_FRAME_INVALID")


def is_slnk_opreturn(script: bytes) -> bool:
    """Return True if script starts with OP_RETURN + canonical or non-minimal PUSH5 + 'SLNK' magic (H-S2-10)."""
    if len(script) < 6 or script[0] != 0x6A:
        return False
    # Canonical OP_RETURN PUSH5 'SLNK' [<action> ...]
    if script[1] == 0x05 and script[2:6] == SLNK_MAGIC:
        return True
    # Non-minimal OP_PUSHDATA1/2/4 pushing 5-byte 'SLNK<action>' (detected so duplicate-SLNK & framing checks catch it!)
    if len(script) >= 7 and script[1] == 0x4C and script[2] == 0x05 and script[3:7] == SLNK_MAGIC:
        return True
    if len(script) >= 8 and script[1] == 0x4D and script[2:4] == b"\x05\x00" and script[4:8] == SLNK_MAGIC:
        return True
    if len(script) >= 10 and script[1] == 0x4E and script[2:6] == b"\x05\x00\x00\x00" and script[6:10] == SLNK_MAGIC:
        return True
    return False


def decode_opreturn_with_criticality(script: bytes, *, allow_v2: bool = False) -> dict[str, Any]:
    """Decode an SLNK OP_RETURN frame in name history with outer-before-semantic criticality rules (SPEC-02 §5.2).

    1. Outer envelope checked FIRST on every SLNK output: 8 <= len <= 83, `6a 05 SLNK <action>`,
       valid minimal Bitcoin Script data push reaching end-of-script with non-empty payload -> else CHAIN_FRAME_INVALID.
    2. Known v1.0 actions (0x01..0x05, 0x07..0x14): strict `decode_opreturn` (malformed -> CHAIN_FRAME_INVALID).
    3. Critical forward-only reserved range (0x15..0x1f): returns {'action': ..., 'critical_scope': 'forward_only'}
       (strictly >= h_frame; no retroactive range exists).
    4. Advisory ignorable range (0x20..0x2f): validates standard 42B/74B v1 framing (malformed -> CHAIN_FRAME_INVALID)
       and returns {'advisory': True, ...} so v1.0 readers safely ignore non-critical future extensions.
    5. Reserved 0x06 or any other unknown action byte: raises ValueError('CHAIN_FRAME_INVALID').
    """
    if len(script) < 9 or len(script) > 83 or script[0] != 0x6A or script[1] != 0x05 or script[2:6] != SLNK_MAGIC:
        raise ValueError("CHAIN_FRAME_INVALID")
    action = script[6]
    try:
        payload, end = _read_push(script, 7)
    except ValueError as exc:
        raise ValueError("CHAIN_FRAME_INVALID") from exc
    if end != len(script) or not payload:
        raise ValueError("CHAIN_FRAME_INVALID")
    if action in ACTION_ALLOWED_LOCATORS:
        return decode_opreturn(script, allow_v2=allow_v2)
    if 0x15 <= action <= 0x1F:
        return {"action": f"0x{action:02x}", "critical_scope": "forward_only"}
    if 0x20 <= action <= 0x2F:
        if len(payload) < 34 or payload[0] != 0x01:
            raise ValueError("CHAIN_FRAME_INVALID")
        comm = payload[1:33].hex()
        loc = payload[33]
        if loc == 0x00 and len(payload) == 34:
            return {"action": f"0x{action:02x}", "advisory": True, "version": 1, "commitment": comm, "loc_type": "0x00"}
        # H-S2-10: loc_type=0x02 (batch_manifest_sha256) is strictly restricted to action 0x02 (BATCH_ANCHOR).
        if loc in (_ALL_32B_LOCS - {0x02}) and len(payload) == 66:
            return {
                "action": f"0x{action:02x}",
                "advisory": True,
                "version": 1,
                "commitment": comm,
                "loc_type": f"0x{loc:02x}",
                "pointer": payload[34:66].hex(),
            }
    raise ValueError("CHAIN_FRAME_INVALID")


def merkle_leaf(item_digest_hex: str) -> bytes:
    if not isinstance(item_digest_hex, str) or not HEX64_RE.match(item_digest_hex):
        raise ValueError("leaf digest must be 32 bytes")
    b = bytes.fromhex(item_digest_hex)
    return tagged_hash("seallink-merkle-leaf/1", b)


def merkle_node(left: bytes, right: bytes) -> bytes:
    return tagged_hash("seallink-merkle-node/1", left + right)


def build_merkle_tree(item_digests: list[str]) -> tuple[str, dict[str, dict[str, Any]]]:
    """Build SPEC-02 §5.3 Merkle tree (sorted unique digests, tagged leaves/nodes, odd-node promotion)."""
    leaf_by_hex = {d: merkle_leaf(d) for d in item_digests}
    ordered = sorted(leaf_by_hex.keys())
    if not _in_scalar_range(len(ordered), 1, 65536):
        raise ValueError("invalid batch size")
    levels: list[list[bytes]] = [[leaf_by_hex[d] for d in ordered]]
    while len(levels[-1]) not in (0, 1):
        cur = levels[-1]
        nxt: list[bytes] = []
        i = 0
        while i < len(cur):
            if i + 1 < len(cur):
                nxt.append(merkle_node(cur[i], cur[i + 1]))
            else:
                nxt.append(cur[i])  # odd-node promotion without duplication
            i += 2
        levels.append(nxt)
    root_hex = levels[-1][0].hex()

    proofs: dict[str, dict[str, Any]] = {}
    for idx, d in enumerate(ordered):
        steps = []
        pos = idx
        for lvl in levels[:-1]:
            if pos % 2 == 0:
                if pos + 1 < len(lvl):
                    steps.append({"side": "R", "hash": lvl[pos + 1].hex()})
            else:
                steps.append({"side": "L", "hash": lvl[pos - 1].hex()})
            pos //= 2
        proofs[d] = {"root": root_hex, "leaf_digest": d, "steps": steps}
    return root_hex, proofs


def verify_merkle_proof(
    proof: dict[str, Any], *, max_steps: int = 16, batch_count: int | None = None
) -> bool:
    if not isinstance(proof, dict):
        return False
    steps = proof.get("steps")
    leaf = proof.get("leaf_digest")
    root = proof.get("root")
    if (
        not isinstance(steps, list)
        or len(steps) > max_steps
        or not isinstance(leaf, str)
        or not isinstance(root, str)
        or not HEX64_RE.match(root)
    ):
        return False
    if batch_count is not None:
        if isinstance(batch_count, bool) or not isinstance(batch_count, int) or batch_count < 1 or batch_count > 65536:
            return False
        if len(steps) > (batch_count - 1).bit_length():
            return False
        lo = 0
        size = batch_count
        for step in reversed(steps):
            if size <= 1 or not isinstance(step, dict):
                return False
            left_size = 1 << ((size - 1).bit_length() - 1)
            side = step.get("side")
            if side == "R":
                size = left_size
            elif side == "L":
                lo += left_size
                size = size - left_size
            else:
                return False
        if size != 1:
            return False
    try:
        cur = merkle_leaf(leaf)
        for step in steps:
            if not isinstance(step, dict) or not isinstance(step.get("hash"), str) or not HEX64_RE.match(step["hash"]):
                return False
            sib = bytes.fromhex(step["hash"])
            if step.get("side") == "L":
                cur = merkle_node(sib, cur)
            elif step.get("side") == "R":
                cur = merkle_node(cur, sib)
            else:
                return False
    except ValueError:
        return False
    return cur.hex() == root


SALTED_SET_DEPTHS: dict[str, int] = {
    "auth": 16,
    "devices": 16,
    "certs": 20,
    "members": 34,
}
FIXED_SALTED_SET_PROOF_STEPS = 16
FIXED_CERT_SET_PROOF_STEPS = 20
FIXED_MEMBER_SET_PROOF_STEPS = 34


def salted_set_empty_mask(mask_seed: bytes, level: int, prefix: int) -> bytes:
    """Pseudorandomly mask an empty subtree at (level, prefix) so proofs leak zero count or occupancy information."""
    return tagged_hash("seallink-set-mask/1", mask_seed + bytes([level]) + struct.pack(">Q", prefix))


def build_salted_set_merkle(
    entries: list[dict[str, Any]],
    *,
    depth: int = FIXED_SALTED_SET_PROOF_STEPS,
    mask_seed: bytes,
) -> tuple[str, dict[str, dict[str, Any]]]:
    """Build O(N * depth) fixed-depth size-hiding salted sparse masked Merkle tree for
    sets.auth (depth=16, 65,536 slots), sets.devices (depth=16, 65,536 slots),
    sets.certs (depth=20, 1,048,576 slots), or sets.members (depth=34, 2^34 slots) (SPEC-03 §3.1).

    Each real leaf digest is domain-separated via BIP-340 double-tagged hash:
        leaf_digest = signing_digest(entry) = H_tag(entry['type'], JCS(entry))
    and committed as Merkle leaf H_tag('seallink-merkle-leaf/1', leaf_digest).
    Slot indices are derived via keyed PRF H_tag('seallink-set-slot/1', mask_seed || leaf_digest || uint32_be(ctr)) & mask
    (forbidding sequential [0, N-1] placement and preventing public slot-collision inference).
    Empty sibling subtrees are masked with H_tag('seallink-set-mask/1', mask_seed || uint8(level) || uint64_be(prefix)),
    and an empty tree has root M(depth, 0).
    Callers MUST supply a fresh 32-byte CSPRNG mask_seed per published set head.
    Returns (merkle_root_hex, proofs_by_real_leaf_digest).
    """
    if not isinstance(entries, list) or not (1 <= depth <= 60):
        raise ValueError("invalid salted set parameters")
    if not isinstance(mask_seed, (bytes, bytearray)) or len(mask_seed) != 32:
        raise ValueError("mask_seed must be exactly 32 bytes")
    seed = bytes(mask_seed)
    max_slots = 1 << depth
    if len(entries) > max_slots:
        raise ValueError(f"salted set exceeds 2^{depth} slots")
    real_digests = [signing_digest(e).hex() for e in entries]
    if len(set(real_digests)) != len(real_digests):
        raise ValueError("duplicate salted set entry digest")
    if not real_digests:
        return salted_set_empty_mask(seed, depth, 0).hex(), {}

    # Assign each real entry a secret keyed-PRF slot index in [0, 2^depth - 1]
    mask_bits = max_slots - 1
    slot_for_digest: dict[str, int] = {}
    occupied: set[int] = set()
    for d_hex in sorted(real_digests):
        if len(occupied) == max_slots:
            slot_for_digest[d_hex] = 0
            continue
        d_bytes = bytes.fromhex(d_hex)
        ctr = 0
        while True:
            slot_h = tagged_hash("seallink-set-slot/1", seed + d_bytes + struct.pack(">I", ctr))
            pos = int.from_bytes(slot_h[:8], "big") & mask_bits
            if pos not in occupied:
                occupied.add(pos)
                slot_for_digest[d_hex] = pos
                break
            ctr += 1

    # Build sparse levels bottom-up in O(N * depth) time and memory
    cur_level: dict[int, bytes] = {
        slot_for_digest[d_hex]: tagged_hash("seallink-merkle-leaf/1", bytes.fromhex(d_hex))
        for d_hex in real_digests
    }
    levels: list[dict[int, bytes]] = [cur_level]
    for lvl in range(depth):
        nxt_level: dict[int, bytes] = {}
        parents = {idx >> 1 for idx in cur_level}
        for p in parents:
            left_idx = p << 1
            right_idx = left_idx | 1
            left_h = cur_level.get(left_idx)
            if left_h is None:
                left_h = salted_set_empty_mask(seed, lvl, left_idx)
            right_h = cur_level.get(right_idx)
            if right_h is None:
                right_h = salted_set_empty_mask(seed, lvl, right_idx)
            nxt_level[p] = tagged_hash("seallink-merkle-node/1", left_h + right_h)
        cur_level = nxt_level
        levels.append(cur_level)

    root_hex = levels[depth][0].hex()
    proofs: dict[str, dict[str, Any]] = {}
    for d_hex in real_digests:
        idx = slot_for_digest[d_hex]
        steps: list[dict[str, str]] = []
        for lvl in range(depth):
            sib_idx = idx ^ 1
            sib_h = levels[lvl].get(sib_idx)
            if sib_h is None:
                sib_h = salted_set_empty_mask(seed, lvl, sib_idx)
            side = "R" if (idx & 1) == 0 else "L"
            steps.append({"hash": sib_h.hex(), "side": side})
            idx >>= 1
        proofs[d_hex] = {"leaf_digest": d_hex, "root": root_hex, "steps": steps}
    return root_hex, proofs


# ============================================================================
# 7. Constraint Algebra & R8.5 / R8.6 Checks (SPEC-01 §6, SPEC-06 §3)
# ============================================================================

def validate_predicate(pred: dict[str, Any]) -> bool:
    if not isinstance(pred, dict) or len(pred) != 1:
        return False
    op, val = next(iter(pred.items()))
    def valid_string(value: Any) -> bool:
        return isinstance(value, str) and len(value) <= 512 and "\n" not in value

    if op == "eq":
        return isinstance(val, bool) or valid_string(val)
    if op in ("in", "not_in"):
        if not isinstance(val, list) or not (1 <= len(val) <= 256):
            return False
        if not all(valid_string(x) for x in val):
            return False
        return val == sorted(set(val), key=_utf16_sort_key)
    if op in ("prefix", "suffix"):
        return valid_string(val) and bool(val)
    if op == "range":
        if not (isinstance(val, list) and len(val) == 2):
            return False
        if not all(isinstance(x, str) and UINT64_STR_RE.match(x) for x in val):
            return False
        lo, hi = int(val[0]), int(val[1])
        return 0 <= lo <= hi <= MAX_UINT64
    if op == "hash_eq":
        return isinstance(val, str) and bool(HEX64_RE.match(val))
    return False


def argument_type_matches(value: Any, arg_type: str | None) -> bool:
    """Check declared JSON types before applying any predicate conversions."""
    if arg_type is None:
        return True
    if arg_type == "uint53":
        return type(value) is int and 0 <= value <= MAX_UINT53
    return type(value) is {"string": str, "boolean": bool}.get(arg_type)


def match_predicate(pred: dict[str, Any], arg: Any, *, arg_type: str | None = None) -> bool:
    if not argument_type_matches(arg, arg_type):
        return False
    if not validate_predicate(pred):
        return False
    op, val = next(iter(pred.items()))
    if op == "eq":
        if type(arg) is type(val) and arg == val:
            return True
        if isinstance(arg, int) and not isinstance(arg, bool) and 0 <= arg <= MAX_UINT53 and isinstance(val, str) and UINT64_STR_RE.match(val):
            return arg == int(val)
        return False
    if op == "in":
        if isinstance(arg, str):
            return arg in val
        if isinstance(arg, int) and not isinstance(arg, bool) and 0 <= arg <= MAX_UINT53:
            return any(isinstance(v, str) and UINT64_STR_RE.match(v) and arg == int(v) for v in val)
        return False
    if op == "not_in":
        if isinstance(arg, str):
            return arg not in val
        if isinstance(arg, int) and not isinstance(arg, bool) and 0 <= arg <= MAX_UINT53:
            return not any(isinstance(v, str) and UINT64_STR_RE.match(v) and arg == int(v) for v in val)
        return False
    if op == "prefix":
        return isinstance(arg, str) and arg.startswith(val)
    if op == "suffix":
        return isinstance(arg, str) and arg.endswith(val)
    if op == "range":
        if isinstance(arg, int) and not isinstance(arg, bool) and 0 <= arg <= MAX_UINT53:
            v = arg
        elif isinstance(arg, str) and UINT64_STR_RE.match(arg):
            v = int(arg)
        else:
            return False
        return int(val[0]) <= v <= int(val[1])
    else:  # hash_eq
        if not isinstance(arg, str):
            return False
        return sha256(arg.encode("utf-8")).hex() == val


def narrows_predicate(child: dict[str, Any], parent: dict[str, Any], *, arg_type: str | None = None) -> bool:
    if not (validate_predicate(child) and validate_predicate(parent)):
        return False
    cop, cval = next(iter(child.items()))
    pop, pval = next(iter(parent.items()))
    if pop == "eq":
        return cop == "eq" and type(cval) is type(pval) and cval == pval
    elif pop == "in":
        pset = set(pval)
        if cop == "in":
            return set(cval).issubset(pset)
        if cop == "eq":
            return isinstance(cval, str) and cval in pset
        return False
    elif pop == "not_in":
        pset = set(pval)
        if cop == "not_in":
            return pset.issubset(set(cval))
        if cop == "in":
            return set(cval).isdisjoint(pset)
        if cop == "eq":
            return isinstance(cval, str) and cval not in pset
        return False
    elif pop == "prefix":
        if cop == "prefix":
            return cval.startswith(pval)
        if arg_type != "string":
            return False
        if cop == "eq":
            return isinstance(cval, str) and cval.startswith(pval)
        if cop == "in":
            return all(v.startswith(pval) for v in cval)
        return False
    elif pop == "suffix":
        if cop == "suffix":
            return cval.endswith(pval)
        if arg_type != "string":
            return False
        if cop == "eq":
            return isinstance(cval, str) and cval.endswith(pval)
        if cop == "in":
            return all(v.endswith(pval) for v in cval)
        return False
    elif pop == "range":
        plo, phi = int(pval[0]), int(pval[1])
        if cop == "range":
            clo, chi = int(cval[0]), int(cval[1])
            return plo <= clo <= chi <= phi
        if cop == "eq":
            return isinstance(cval, str) and bool(UINT64_STR_RE.match(cval)) and plo <= int(cval) <= phi
        if cop == "in":
            return all(bool(UINT64_STR_RE.match(v)) and plo <= int(v) <= phi for v in cval)
        return False
    else:
        return cop == "hash_eq" and cval == pval


def capability_narrows(
    ccap: dict[str, Any],
    pcap: dict[str, Any],
    *,
    arg_types: dict[str, str] | None = None,
) -> bool:
    """Check SL-WIRE-017 mechanical capability attenuation (ccap <= pcap)."""
    if ccap.get("action") != pcap.get("action") or ccap.get("target") != pcap.get("target"):
        return False
    for pk_name, ppred in pcap.get("where", {}).items():
        cpred = ccap.get("where", {}).get(pk_name)
        pk_arg_type = (arg_types or {}).get(pk_name)
        if cpred is None or not narrows_predicate(cpred, ppred, arg_type=pk_arg_type):
            return False
    p_qlist = pcap.get("quotas", [])
    c_qlist = ccap.get("quotas", [])
    p_quotas = {(q["kind"], q["resource"], q["unit"], q["window"]): int(q["max"]) for q in p_qlist}
    c_quotas = {(q["kind"], q["resource"], q["unit"], q["window"]): int(q["max"]) for q in c_qlist}
    # D24-FIX-11 (F-07): Reject duplicate 4-tuple quota keys (preventing ceiling overwrite e.g. [5, 100])!
    if len(p_quotas) != len(p_qlist) or len(c_quotas) != len(c_qlist):
        return False
    # A child predicate on an argument the parent leaves open is still a predicate (NB-S1-05).
    return all(k in c_quotas and c_quotas[k] <= v for k, v in p_quotas.items()) and all(
        validate_predicate(cpred) for cpred in ccap.get("where", {}).values())


MAX_R85_DP_STATES = 4096
# H-S5-10: terminal evaluations of item 3 use their own counter, bounding each search at 4096 + 4096 steps.
MAX_R85_TERMINAL_CHECKS = 4096


def _quota_key_label(key: tuple[str, ...]) -> str:
    """Join a quota key injectively: each part escapes the backslash and the `|` separator."""
    return "|".join(part.replace("\\", "\\\\").replace("|", "\\|") for part in key)


def check_whole_parent_budget_r85(
    delegate: dict[str, Any],
    parent_capabilities: list[dict[str, Any]] | None = None,
    *,
    arg_types_by_action: dict[str, dict[str, str]] | None = None,
) -> tuple[bool, dict[str, int]]:
    """Verify R8.5 aggregate budget with deterministic canonical-sorted DP, max pool cap, & orphan rejection (SPEC-06 §3, D26-FORK-3)."""
    pools: dict[tuple[str, str, str, str], int] = {}
    for q in delegate.get("pools", []):
        key = (q["kind"], q["resource"], q["unit"], q["window"])
        if key in pools:
            return False, {}
        limit = q.get("max")
        if not isinstance(limit, str) or not UINT64_STR_RE.fullmatch(limit) or int(limit) > MAX_UINT64:
            return False, {}
        pools[key] = int(limit)

    totals: dict[tuple[str, str, str, str], int] = {}
    tcap_items: list[tuple[int, dict[str, Any], dict[tuple[str, str, str, str], int]]] = []
    for g in delegate["groups"]:
        rows = sum(int(r["count"]) for r in g["ranges"])
        group_caps: dict[tuple[str, str, str, str], int] = {}
        for cap in g["template"]["capabilities"]:
            cap_qlist = cap.get("quotas", [])
            cap_qmap: dict[tuple[str, str, str, str], int] = {}
            for q in cap_qlist:
                key = (q["kind"], q["resource"], q["unit"], q["window"])
                if key in cap_qmap:
                    return False, {}
                qmax = int(q["max"])
                cap_qmap[key] = qmax
                group_caps[key] = group_caps.get(key, 0) + qmax
            tcap_items.append((rows, cap, cap_qmap))
        for key, gcap in group_caps.items():
            totals[key] = totals.get(key, 0) + rows * gcap
            if totals[key] > MAX_UINT64:
                return False, {}
    for key, needed in totals.items():
        if key not in pools or needed > pools[key]:
            return False, {_quota_key_label(k): v for k, v in totals.items()}
    # D26-FORK-3(1) / H-XM-10: Reject orphan & unmatched-window delegate.pools[] entries absent from all template capabilities!
    if any(qk not in totals for qk in pools):
        return False, {}

    if parent_capabilities is not None:
        n_pcaps = len(parent_capabilities)
        pcap_quotas: list[dict[tuple[str, str, str, str], int]] = []
        pcap_windows: list[dict[tuple[str, str, str], set[str]]] = []
        for pcap in parent_capabilities:
            pqlist = pcap.get("quotas", [])
            pqmap: dict[tuple[str, str, str, str], int] = {}
            pwmap: dict[tuple[str, str, str], set[str]] = {}
            for q in pqlist:
                key = (q["kind"], q["resource"], q["unit"], q["window"])
                if key in pqmap:
                    return False, {}
                pqmap[key] = int(q["max"])
                pwmap.setdefault((q["kind"], q["resource"], q["unit"]), set()).add(q["window"])
            pcap_quotas.append(pqmap)
            pcap_windows.append(pwmap)

        # D28-FORK-6. A parent lacking this window may leave it unbounded.
        for key, pool_max in pools.items():
            declared = [pq[key] for pq in pcap_quotas if key in pq]
            if len(declared) == len(pcap_quotas) and pool_max > sum(declared):
                return False, {}

        # D26-FORK-3(3): Compute candidate parent caps per template cap and collapse identical (tcap_qmap, cands) classes by summing rows!
        collapsed: dict[tuple[tuple[tuple[tuple[str, str, str, str], int], ...], tuple[int, ...]], int] = {}
        for rows, tcap, tcap_qmap in tcap_items:
            cands_l: list[int] = []
            t_arg_types = (
                arg_types_by_action.get(tcap.get("action", ""), {})
                if arg_types_by_action is not None
                else None
            )
            for j, pcap in enumerate(parent_capabilities):
                if not capability_narrows(tcap, pcap, arg_types=t_arg_types):
                    continue
                if all(
                    rows * tcap_qmap.get(qk, pmax + 1) <= pmax
                    for qk, pmax in pcap_quotas[j].items()
                ):
                    cands_l.append(j)
            if not cands_l:
                return False, {}
            qmap_key = tuple(sorted(tcap_qmap.items()))
            ckey = (qmap_key, tuple(cands_l))
            collapsed[ckey] = collapsed.get(ckey, 0) + rows

        rem_by_p: list[dict[tuple[str, str, str, str], int]] = [dict(pq) for pq in pcap_quotas]
        matched_mask = 0
        pending_multi: list[tuple[tuple[tuple[tuple[str, str, str, str], int], ...], dict[tuple[str, str, str, str], int], tuple[int, ...], int]] = []

        # Pass 1 (order-independent): Directly bind ALL initial |cands| == 1 classes first!
        for (qmap_tuple, cands), total_rows in collapsed.items():
            qmap_d = dict(qmap_tuple)
            if len(cands) == 1:
                j0 = cands[0]
                rem_j = rem_by_p[j0]
                for qk, rem_v in list(rem_j.items()):
                    need_v = total_rows * qmap_d[qk]
                    if need_v > rem_v:
                        return False, {}
                    rem_j[qk] = rem_v - need_v
                matched_mask |= 1 << j0
            else:
                pending_multi.append((qmap_tuple, qmap_d, cands, total_rows))

        # Pass 2 (order-independent confluent fixed-point unit propagation):
        # Filter every remaining class against the current rem_by_p snapshot, fail if any has 0
        # feasible candidates, bind all forced units (|feas_cands| == 1) in a round, and repeat
        # until no new forced unit appears. The fixed point is mathematically invariant under any
        # permutation of delegate["groups"] or template["capabilities"].
        while True:
            forced_units: list[tuple[dict[tuple[str, str, str, str], int], int, int]] = []
            still_multi: list[tuple[tuple[tuple[tuple[str, str, str, str], int], ...], dict[tuple[str, str, str, str], int], tuple[int, ...], int]] = []
            for qmap_tuple, qmap_d, cands, total_rows in pending_multi:
                feas_cands = tuple(
                    j for j in cands
                    if all(total_rows * qmap_d[qk] <= rem_by_p[j][qk] for qk in pcap_quotas[j])
                )
                if not feas_cands:
                    return False, {}
                if len(feas_cands) == 1:
                    forced_units.append((qmap_d, feas_cands[0], total_rows))
                else:
                    still_multi.append((qmap_tuple, qmap_d, feas_cands, total_rows))
            if not forced_units:
                ambig = still_multi
                break
            for qmap_d, j0, total_rows in forced_units:
                rem_j = rem_by_p[j0]
                for qk, rem_v in list(rem_j.items()):
                    need_v = total_rows * qmap_d[qk]
                    if need_v > rem_v:
                        return False, {}
                    rem_j[qk] = rem_v - need_v
                matched_mask |= 1 << j0
            pending_multi = still_multi

        # Canonical sort & normative structural cap <= 8 multi-candidate equivalence classes
        ambig.sort(key=lambda x: (len(x[2]), x[2], x[0], x[3]))
        if len(ambig) > 8:
            return False, {}

        sorted_pool_keys = sorted(pools.keys())

        # Precompute pool-cap signature per pcap j (immutable across DP)
        pcap_pool_sig: list[tuple[Any, ...]] = []
        for j in range(n_pcaps):
            pq = pcap_quotas[j]
            pw = pcap_windows[j]
            psig_parts: list[Any] = []
            for qk in sorted_pool_keys:
                if qk in pq:
                    psig_parts.append((1, pq[qk]))
                elif qk[:3] in pw:
                    psig_parts.append((2, tuple(sorted((w_r, pq[(qk[0], qk[1], qk[2], w_r)]) for w_r in pw[qk[:3]]))))
                else:
                    psig_parts.append((0,))
            pcap_pool_sig.append(tuple(psig_parts))

        # Precompute future maximum demand per quota key from idx..len(ambig)-1
        n_amb = len(ambig)
        future_need: list[dict[tuple[str, str, str, str], int]] = [{} for _ in range(n_amb + 1)]
        for i in range(n_amb - 1, -1, -1):
            fn = dict(future_need[i + 1])
            _, qmap_d, _, t_rows = ambig[i]
            for qk, qv in qmap_d.items():
                fn[qk] = fn.get(qk, 0) + t_rows * qv
            future_need[i] = fn

        # Precompute future candidate membership bitmask per pcap j at each idx
        future_cmask: list[list[int]] = [[0] * n_pcaps for _ in range(n_amb + 1)]
        for i in range(n_amb - 1, -1, -1):
            row_m = list(future_cmask[i + 1])
            for j in ambig[i][2]:
                row_m[j] |= 1 << i
            future_cmask[i] = row_m

        def _pools_valid_for_mask(mmask: int) -> bool:
            matched_js = [j for j in range(n_pcaps) if mmask & (1 << j)]
            for qk, pval in pools.items():
                kru = qk[:3]
                js_q = [j for j in matched_js if qk in pcap_quotas[j]]
                if js_q:
                    # D26-FORK-3(2) / H-S5-05(B): Strictly max (NEVER sum!) across matched pcaps carrying qk!
                    if pval > max(pcap_quotas[j][qk] for j in js_q):
                        return False
                else:
                    js_kru = [j for j in matched_js if kru in pcap_windows[j]]
                    if js_kru:
                        if not any(
                            all(
                                (kru[0], kru[1], kru[2], w_r) in pools
                                and pools[(kru[0], kru[1], kru[2], w_r)] <= pcap_quotas[j][(kru[0], kru[1], kru[2], w_r)]
                                for w_r in pcap_windows[j][kru]
                            )
                            for j in js_kru
                        ):
                            return False
                    # Else: D26-FORK-3(1) / CL-2 unbounded parent axis (no matched pcap constrains kru) -> allowed!
            return True

        seen_failed: set[tuple[int, tuple[Any, ...]]] = set()

        expansions = 0
        terminal_checks = 0

        def _dp(idx: int, mmask: int) -> bool | None:
            """Return None on overflow. A failed assignment alone permits backtracking."""
            nonlocal expansions, terminal_checks
            if idx == n_amb:
                # Terminal assignment 4097 exceeds the separate terminal limit (SPEC-06 §3 item 4).
                if terminal_checks == MAX_R85_TERMINAL_CHECKS:
                    return None
                terminal_checks += 1
                return _pools_valid_for_mask(mmask)
            active_descs: list[tuple[Any, ...]] = []
            desc_by_j: dict[int, tuple[Any, ...]] = {}
            fn = future_need[idx]
            for j in range(n_pcaps):
                mbit = 1 if (mmask & (1 << j)) else 0
                fmask = future_cmask[idx][j]
                if mbit or fmask:
                    if fmask:
                        rem_j = rem_by_p[j]
                        capped = tuple(
                            (qk, min(rem_j[qk], fn.get(qk, 0)))
                            for qk in sorted(rem_j.keys())
                        )
                    else:
                        capped = ()
                    d = (mbit, fmask, capped, pcap_pool_sig[j])
                    active_descs.append(d)
                    desc_by_j[j] = d
            active_descs.sort()
            state_key = (idx, tuple(active_descs))
            if state_key not in seen_failed:
                # A nonterminal cache miss expands exactly one canonical state.
                if expansions == MAX_R85_DP_STATES:
                    return None
                expansions += 1
                _, qmap_d, cands, t_rows = ambig[idx]
                tried_descs: set[tuple[Any, ...]] = set()
                for j in cands:
                    dj = desc_by_j.get(j)
                    if dj is not None:
                        if dj in tried_descs:
                            continue
                        tried_descs.add(dj)
                    pq = pcap_quotas[j]
                    rem_j = rem_by_p[j]
                    if all(t_rows * qmap_d[qk] <= rem_j[qk] for qk in pq):
                        for qk in pq:
                            rem_j[qk] -= t_rows * qmap_d[qk]
                        result = _dp(idx + 1, mmask | (1 << j))
                        if result is None:
                            return None
                        if result:
                            return True
                        for qk in pq:
                            rem_j[qk] += t_rows * qmap_d[qk]
                seen_failed.add(state_key)
            return False

        if not _dp(0, matched_mask):
            return False, {}

    return True, {_quota_key_label(k): v for k, v in totals.items()}


def check_disjoint_ranges_r86(parent_payload: dict[str, Any]) -> bool:
    """Verify R8.6 pairwise disjointness & bounds of all row coins, stop coins, parent seal, and linkage output."""
    seen: set[tuple[str, int]] = set()
    rev = parent_payload.get("revocation", {})
    if rev.get("mode") == "seal":
        seal = rev["seal"]
        svout = seal["vout"]
        # D24-FIX-11 (F-06): Enforce seal.vout < 0xFFFFFFFF so linkage output seal.vout + 1 stays within uint32!
        if not isinstance(svout, int) or isinstance(svout, bool) or not (0 <= svout < 0xFFFFFFFF):
            return False
        seen.add((seal["txid"], svout))
        seen.add((seal["txid"], svout + 1))  # linkage output
    for g in parent_payload["delegate"]["groups"]:
        for r in g["ranges"]:
            cnt = r["count"]
            if not isinstance(cnt, int) or isinstance(cnt, bool) or not (1 <= cnt <= 2048):
                return False
            if r["first"] < 0 or r["first"] + cnt > 0x100000000:
                return False
            for v in range(r["first"], r["first"] + cnt):
                op = (r["txid"], v)
                if op in seen:
                    return False
                seen.add(op)
            if "stop_txid" in r:
                if r["stop_first"] < 0 or r["stop_first"] + cnt > 0x100000000:
                    return False
                for v in range(r["stop_first"], r["stop_first"] + cnt):
                    op = (r["stop_txid"], v)
                    if op in seen:
                        return False
                    seen.add(op)
    return True


# ============================================================================
# 8. Guardianship Consistency (SL-ORIG-016) & Event Class Derivation (SPEC-04)
# ============================================================================

EVENT_CLASS_ORDER = {
    "routine_read": 0,
    "effect_grant": 1,
    "contract_assent": 2,
    "custody_change": 3,
}
EVENT_CLASS_BY_RANK = {v: k for k, v in EVENT_CLASS_ORDER.items()}

_ACTION_EVENT_CLASSES_CACHE: dict[str, str] | None = None


def _action_event_classes() -> dict[str, str]:
    global _ACTION_EVENT_CLASSES_CACHE
    if _ACTION_EVENT_CLASSES_CACHE is None:
        from pathlib import Path
        reg_path = Path(__file__).resolve().parent.parent / "registry" / "actions.json"
        raw = json.loads(reg_path.read_text(encoding="utf-8"))
        _ACTION_EVENT_CLASSES_CACHE = {
            e["action"]: e["guardian_event_class"]
            for e in raw.get("actions", [])
            if isinstance(e, dict) and "action" in e and "guardian_event_class" in e
        }
    return _ACTION_EVENT_CLASSES_CACHE


def required_guardian_slots(quorum: dict[str, int], revision_size: int) -> int:
    """Exact integer ceiling quorum formula SL-ORIG-005: max(min, ceil(num * revision_size / den))."""
    num, den, mn = quorum["num"], quorum["den"], quorum["min"]
    ceil_val = (num * revision_size + den - 1) // den
    return max(mn, ceil_val)


def check_guardian_policy_integers(policy: dict[str, Any]) -> tuple[bool, str]:
    """Validate Step 9b.1 WIRE_INTEGER / structural integer bounds on origin.guardian_policy or GuardianRoster.payload."""
    # H-S3-20: GuardianRoster MUST satisfy revision == prev_revision + 1 at Step 9b.1.
    if "prev_revision" in policy:
        prev_rev = policy.get("prev_revision")
        rev = policy.get("revision")
        if (
            not isinstance(prev_rev, int) or isinstance(prev_rev, bool)
            or not isinstance(rev, int) or isinstance(rev, bool)
            or rev != prev_rev + 1
        ):
            return False, "WIRE_INTEGER"
    rev_size = policy.get("revision_size", 0)
    if not isinstance(rev_size, int) or isinstance(rev_size, bool) or not (1 <= rev_size <= 8):
        return False, "WIRE_INTEGER"
    quorums = policy.get("quorums", {})
    if not isinstance(quorums, dict) or set(quorums.keys()) != set(EVENT_CLASS_ORDER.keys()):
        return False, "WIRE_MEMBER"
    for q in quorums.values():
        if not isinstance(q, dict):
            return False, "WIRE_MEMBER"
        num, den, mn = q.get("num", 0), q.get("den", 0), q.get("min", 0)
        if any(isinstance(v, bool) or not isinstance(v, int) for v in (num, den, mn)):
            return False, "WIRE_INTEGER"
        if not (1 <= num <= den <= 8) or not (1 <= mn <= rev_size):
            return False, "WIRE_INTEGER"
    # SL-ORIG-016 monotonic QuorumMap (H-7): required(routine_read) <= effect_grant <= contract_assent <= custody_change
    req_order = [
        required_guardian_slots(quorums[cname], rev_size)
        for cname in ("routine_read", "effect_grant", "contract_assent", "custody_change")
    ]
    if req_order != sorted(req_order):
        return False, "WIRE_INTEGER"
    slots = policy.get("slots", [])
    if not isinstance(slots, list) or len(slots) != rev_size:
        return False, "WIRE_INTEGER"
    slot_nums = [s.get("slot") for s in slots if isinstance(s, dict) and isinstance(s.get("slot"), int) and not isinstance(s.get("slot"), bool)]
    if set(slot_nums) != set(range(1, rev_size + 1)):
        return False, "WIRE_INTEGER"
    return True, "OK"


def check_guardian_policy_consistency(
    policy: dict[str, Any],
    prev_roster: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """Validate SL-ORIG-015 / SL-ORIG-016 mechanical consistency on origin.guardian_policy or GuardianRoster.payload."""
    ok_int, code_int = check_guardian_policy_integers(policy)
    if not ok_int:
        return False, code_int
    slots = policy["slots"]
    disp = policy.get("disposer_pk")
    arb = policy.get("arbiter_pk")
    chal = policy.get("challenger_pk")
    if not (disp and arb and chal):
        return False, "WIRE_MEMBER"
    if not (is_valid_branch_key_spec(disp) and is_valid_branch_key_spec(arb) and is_valid_branch_key_spec(chal)):
        return False, "WIRE_KEY"
    if not branch_key_spec_xcoords(disp).isdisjoint(branch_key_spec_xcoords(arb)):
        return False, "ORIGIN_UNVERIFIED"
    if not branch_key_spec_xcoords(disp).isdisjoint(branch_key_spec_xcoords(chal)):
        return False, "ORIGIN_UNVERIFIED"
    expected_both = {"kind": "branch", "template": "both_of_2", "keys": canonical_branch_pair(disp, arb)}
    exp_both_spk, _ = compile_script_policy(expected_both)
    seen_outpoints: set[tuple[str, int]] = set()
    seen_roster_vouts: set[int] = set()
    if "roster_seal" in policy:
        try:
            rs = policy["roster_seal"]
            got_spk, _ = compile_script_policy(rs["script_policy"])
            seen_outpoints.add((rs["txid"], rs["vout"]))
        except (ValueError, KeyError, TypeError):
            return False, "CHAIN_SCRIPT_UNSUPPORTED"
        if got_spk != exp_both_spk:
            return False, "CHAIN_SCRIPT_UNSUPPORTED"
    if "next_roster_vout" in policy:
        nrv = policy["next_roster_vout"]
        if not isinstance(nrv, int) or isinstance(nrv, bool) or nrv < 0:
            return False, "WIRE_INTEGER"
        seen_roster_vouts.add(nrv)
    if "next_roster_policy" in policy:
        try:
            got_spk, _ = compile_script_policy(policy["next_roster_policy"])
        except (ValueError, KeyError, TypeError):
            return False, "CHAIN_SCRIPT_UNSUPPORTED"
        if got_spk != exp_both_spk:
            return False, "CHAIN_SCRIPT_UNSUPPORTED"
    keys_rotated = (
        prev_roster is not None
        and (disp != prev_roster.get("disposer_pk") or arb != prev_roster.get("arbiter_pk"))
    )
    for s in slots:
        act = s.get("action")
        if act in ("retain_active", "retain_vacant") and keys_rotated:
            return False, "CHAIN_SCRIPT_UNSUPPORTED"
        if act == "new_vacant":
            if "new_vacant_vout" in s:
                nvv = s["new_vacant_vout"]
                if not isinstance(nvv, int) or isinstance(nvv, bool) or nvv < 0:
                    return False, "WIRE_INTEGER"
                if nvv in seen_roster_vouts:
                    return False, "ORIGIN_UNVERIFIED"
                seen_roster_vouts.add(nvv)
            try:
                got_vac_spk, _ = compile_script_policy(s["new_vacant_policy"])
            except (ValueError, KeyError, TypeError):
                return False, "CHAIN_SCRIPT_UNSUPPORTED"
            if got_vac_spk != exp_both_spk:
                return False, "CHAIN_SCRIPT_UNSUPPORTED"
        if "vacant_utxo" in s:
            vu = s["vacant_utxo"]
            if not isinstance(vu, dict) or "txid" not in vu or "vout" not in vu:
                return False, "WIRE_MEMBER"
            op_key = (vu["txid"], vu["vout"])
            if op_key in seen_outpoints:
                return False, "ORIGIN_UNVERIFIED"
            seen_outpoints.add(op_key)
            if "script_policy" in vu:
                try:
                    got_vu_spk, _ = compile_script_policy(vu["script_policy"])
                except (ValueError, KeyError, TypeError):
                    return False, "CHAIN_SCRIPT_UNSUPPORTED"
                if got_vu_spk != exp_both_spk:
                    return False, "CHAIN_SCRIPT_UNSUPPORTED"
    return True, "OK"


def derive_guardian_event_class(payload: dict[str, Any]) -> str:
    """Deterministically derive the required GuardianEventClass from registry/actions.json SSOT (SPEC-04 §3.1, G-2, R2G-11)."""
    obj_type = payload.get("type")
    if obj_type == "seallink-assent/1":
        target_type = payload.get("target_type")
        if target_type in ("seallink-migration/1", "seallink-guardian/1"):
            return "custody_change"
        return "contract_assent"
    if obj_type == "seallink-termination/1":
        return "contract_assent"
    if obj_type == "seallink-statement/1" and payload.get("statement_kind") == "identity-link":
        return "contract_assent"
    if obj_type == "seallink-grant/1":
        if "delegate" in payload:
            return "custody_change"
        rank = 2 if "contract_id" in payload else 0
        rev = payload.get("revocation", {})
        if rev.get("mode") == "seal" and rev.get("kind") == "single_use":
            rank = max(rank, 1)
        act_classes = _action_event_classes()
        for cap in payload.get("capabilities", []):
            act = cap.get("action")
            # Fail closed on unknown/unregistered action -> contract_assent (rank 2), never routine_read (G-2)!
            act_cls = act_classes.get(act, "contract_assent")
            rank = max(rank, EVENT_CLASS_ORDER.get(act_cls, 2))
            if cap.get("quotas"):
                rank = max(rank, 1)
        return EVENT_CLASS_BY_RANK[rank]
    raise ValueError(f"Unsupported guardian_context carrier: {obj_type}")


# ============================================================================
# 9. v1.0.0-draft.11 Primitives: Artifact ID, Transparency Logs (0x14),
#    Acyclic RFC 9162 checkpoints_root, Canonical Fixed-Depth-256 SMT,
#    Consensus-Exact SegWitNameUpdateProof & Namecoin AuxPoW / Retarget
# ============================================================================

EMPTY_BATCH_ROOT = tagged_hash("seallink-batch-empty/1", b"").hex()
EMPTY_CHECKPOINTS_ROOT = tagged_hash("seallink-log-ckpt-empty/1", b"").hex()
NAMECOIN_POW_LIMIT_MAIN = 0x00000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
NAMECOIN_POW_LIMIT_TESTNET = 0x0000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
NAMECOIN_POW_LIMIT_REGTEST = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
NAMECOIN_AUXPOW_START_MAIN = 19200
NAMECOIN_LEGACY_BEFORE_MAIN = 19200
NAMECOIN_LEGACY_BEFORE_TESTNET = -1
NAMECOIN_LEGACY_BEFORE_REGTEST = 0
NAMECOIN_BIP34_MAIN = 250000
NAMECOIN_BIP66_MAIN = 250000
NAMECOIN_BIP65_MAIN = 335000
NAMECOIN_TARGET_TIMESPAN = 1209600  # 14 days
NAMECOIN_MIN_TIMESPAN = 302400      # 1209600 // 4
NAMECOIN_MAX_TIMESPAN = 4838400     # 1209600 * 4
NAMECOIN_AUX_CHAIN_ID = 0x0001


def _popcount(n: int) -> int:
    """Python 3.9+ compatible popcount (avoids int.bit_count() added in 3.10)."""
    return bin(n).count("1")


def dsha256(data: bytes) -> bytes:
    return sha256(sha256(data))


def fsverity_sha256_digest(data: bytes) -> str:
    """Exact Linux kernel FS_IOC_MEASURE_VERITY (fsverity-sha256, 4096B blocks, salt_size=0)."""
    block_size = 4096
    if not data:
        root_hash = b"\x00" * 32
    else:
        chunks = [data[i : i + block_size].ljust(block_size, b"\x00") for i in range(0, len(data), block_size)]
        level = b"".join(sha256(c) for c in chunks)
        while len(level) != 32:
            p_chunks = [level[i : i + block_size].ljust(block_size, b"\x00") for i in range(0, len(level), block_size)]
            level = b"".join(sha256(c) for c in p_chunks)
        root_hash = level
    # struct fsverity_descriptor (256B LE): version=1, hash_algorithm=1 (SHA-256), log_blocksize=12 (4096),
    # salt_size=0, __reserved_0x04=0 (4B), data_size (8B LE), root_hash[64] (32B + 32B zero), salt[32], reserved[144]
    descriptor = struct.pack("<BBBBIQ", 1, 1, 12, 0, 0, len(data)) + root_hash + (b"\x00" * 208)
    assert len(descriptor) == 256
    return sha256(descriptor).hex()


def artifact_target_id(artifact_identity: dict[str, Any]) -> str:
    """Canonical artifact target_id = target_sha256 strictly over {'digest', 'scheme'} (EXCLUDING params, F1/P0-C)."""
    return tagged_hash(
        "seallink-artifact-id/1",
        jcs_encode({"digest": artifact_identity["digest"], "scheme": artifact_identity["scheme"]}),
    ).hex()


def compute_log_id(
    network: str,
    genesis: str,
    role: str,
    issuer_name: str,
    issuer_registration: dict[str, Any],
    genesis_seal_outpoint: dict[str, Any],
    predecessor_log_id: str | None = None,
    predecessor_terminal_denials_root: str | None = None,
) -> str:
    """Immutable log_id bound to (name, registration, genesis_seal_outpoint[, predecessor_log_id, predecessor_terminal_denials_root]) WITHOUT owner_policy (survives cold rotation, M-b, BLK-5, D14-B07)."""
    obj: dict[str, Any] = {
        "genesis": genesis,
        "genesis_seal_outpoint": {"txid": genesis_seal_outpoint["txid"], "vout": genesis_seal_outpoint["vout"]},
        "issuer_name": issuer_name,
        "issuer_registration": {"txid": issuer_registration["txid"], "vout": issuer_registration["vout"]},
        "network": network,
        "role": role,
    }
    if predecessor_log_id is not None:
        if predecessor_terminal_denials_root is None:
            raise ValueError("predecessor_terminal_denials_root is required when predecessor_log_id is set")
        obj["predecessor_log_id"] = predecessor_log_id
        obj["predecessor_terminal_denials_root"] = predecessor_terminal_denials_root
    elif predecessor_terminal_denials_root is not None:
        raise ValueError("predecessor_terminal_denials_root requires predecessor_log_id")
    return tagged_hash("seallink-log-id/1", jcs_encode(obj)).hex()


def log_entry_digest(kind_byte: int, content_addr_hex: str) -> str:
    """Tagged log batch leaf digest: 0x01=issue, 0x02=revocation, 0x03=reinstatement."""
    if kind_byte not in (0x01, 0x02, 0x03):
        raise ValueError("invalid log entry kind_byte")
    if not isinstance(content_addr_hex, str) or not HEX64_RE.match(content_addr_hex):
        raise ValueError("content_addr must be 32 bytes")
    b = bytes.fromhex(content_addr_hex)
    return tagged_hash("seallink-log-entry/1", bytes([kind_byte]) + b).hex()


def build_log_batch_root(entry_digests: list[str]) -> tuple[str, dict[str, dict[str, Any]]]:
    """Build SPEC-02 §5.3 batch root for a log checkpoint (EMPTY_BATCH_ROOT when empty)."""
    if not entry_digests:
        return EMPTY_BATCH_ROOT, {}
    return build_merkle_tree(entry_digests)


# --- Acyclic RFC 9162 §2.1.1 / §2.1.3 checkpoints_root (P0-CORE-1 & P0-CORE-2) ---

def ckpt_leaf(seq: int, checkpoint_id_hex: str) -> bytes:
    """RFC 9162 checkpoint leaf C_i = H_tag('seallink-log-ckpt-leaf/1', uint64_be(seq) || checkpoint_state_id(cp_payload))."""
    if seq < 1:
        raise ValueError("checkpoint seq must be >= 1")
    if not isinstance(checkpoint_id_hex, str) or not HEX64_RE.match(checkpoint_id_hex):
        raise ValueError("checkpoint_id must be 32 bytes")
    b = bytes.fromhex(checkpoint_id_hex)
    return tagged_hash("seallink-log-ckpt-leaf/1", struct.pack(">Q", seq) + b)


def ckpt_node(left: bytes, right: bytes) -> bytes:
    return tagged_hash("seallink-log-ckpt-node/1", left + right)


def _largest_pow2_lt(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def rfc9162_mth(leaves: list[bytes]) -> bytes:
    """RFC 9162 §2.1.1 Merkle Tree Hash over predecessor checkpoints 1..(k-1)."""
    n = len(leaves)
    if n == 0:
        return bytes.fromhex(EMPTY_CHECKPOINTS_ROOT)
    if n == 1:
        return leaves[0]
    p = _largest_pow2_lt(n)
    return ckpt_node(rfc9162_mth(leaves[:p]), rfc9162_mth(leaves[p:]))


def rfc9162_inclusion_proof(leaves: list[bytes], leaf_index: int) -> dict[str, Any]:
    """Build RFC 9162 §2.1.3 audit path proving leaf_index in MTH(leaves)."""
    n = len(leaves)
    if not (0 <= leaf_index < n):
        raise ValueError("leaf_index out of bounds")

    def _path(m: int, sub: list[bytes]) -> list[str]:
        sz = len(sub)
        if sz == 1:
            return []
        p = _largest_pow2_lt(sz)
        if m < p:
            return _path(m, sub[:p]) + [rfc9162_mth(sub[p:]).hex()]
        return _path(m - p, sub[p:]) + [rfc9162_mth(sub[:p]).hex()]

    return {
        "hashes": _path(leaf_index, leaves),
        "leaf_index": leaf_index,
        "tree_size": n,
    }


def rfc9162_verify_inclusion(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    hashes: list[str],
    expected_root_hex: str,
) -> bool:
    """Verify RFC 9162 §2.1.3.2 audit path of leaf_hash at leaf_index in tree of size tree_size."""
    if (
        not isinstance(leaf_hash, bytes)
        or isinstance(leaf_index, bool)
        or not isinstance(leaf_index, int)
        or isinstance(tree_size, bool)
        or not isinstance(tree_size, int)
        or not isinstance(hashes, list)
        or tree_size < 1
        or not (0 <= leaf_index < tree_size)
        or len(hashes) > 64
        or not isinstance(expected_root_hex, str)
        or not HEX64_RE.match(expected_root_hex)
    ):
        return False
    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash
    for h_hex in hashes:
        if sn == 0 or not isinstance(h_hex, str) or not HEX64_RE.match(h_hex):
            return False
        p = bytes.fromhex(h_hex)
        if (fn & 1) == 1 or fn == sn:
            r = ckpt_node(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = ckpt_node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == expected_root_hex


def rfc9162_peaks(leaves: list[bytes]) -> list[str]:
    """Decompose leaves[0..n] into exactly popcount(n) full-binary subtree peaks (left-to-right)."""
    n = len(leaves)
    peaks: list[str] = []
    pos = 0
    rem = n
    while rem:
        sz = 1 << (rem.bit_length() - 1)
        peaks.append(rfc9162_mth(leaves[pos : pos + sz]).hex())
        pos += sz
        rem -= sz
    return peaks


def rfc9162_root_from_peaks(peaks: list[str], tree_size: int) -> str | None:
    """Fold popcount(tree_size) peaks right-to-left into exact RFC 9162 MTH."""
    if tree_size < 0 or len(peaks) != _popcount(tree_size):
        return None
    if tree_size == 0:
        return EMPTY_CHECKPOINTS_ROOT
    if not all(isinstance(p, str) and HEX64_RE.match(p) for p in peaks):
        return None
    pbytes = [bytes.fromhex(p) for p in peaks]
    acc = pbytes[-1]
    for b in reversed(pbytes[:-1]):
        acc = ckpt_node(b, acc)
    return acc.hex()


def rfc9162_append_leaf_to_peaks(peaks: list[str], prev_tree_size: int, new_leaf: bytes) -> str | None:
    """Compute MTH(prev_tree_size + 1) by appending new_leaf onto popcount(prev_tree_size) peaks."""
    if prev_tree_size < 0 or len(peaks) != _popcount(prev_tree_size):
        return None
    if not all(isinstance(p, str) and HEX64_RE.match(p) for p in peaks):
        return None
    rem = [bytes.fromhex(p) for p in peaks]
    cur = new_leaf
    bit = 0
    while (prev_tree_size >> bit) & 1:
        cur = ckpt_node(rem.pop(), cur)
        bit += 1
    rem.append(cur)
    acc = rem[-1]
    for b in reversed(rem[:-1]):
        acc = ckpt_node(b, acc)
    return acc.hex()


def rfc9162_consistency_proof(leaves: list[bytes], first: int, second: int) -> dict[str, Any]:
    """Build RFC 9162 §2.1.4.1 consistency proof PROVING MTH(leaves[:first]) is a prefix of MTH(leaves[:second]) (D21-FIX-02)."""
    if (
        isinstance(first, bool)
        or not isinstance(first, int)
        or isinstance(second, bool)
        or not isinstance(second, int)
        or first < 0
        or second < first
        or second > len(leaves)
    ):
        raise ValueError("invalid consistency proof bounds")
    if first == 0 or first == second:
        return {"first": first, "hashes": [], "second": second}

    def _subproof(m: int, sub: list[bytes], start_from_old: bool) -> list[str]:
        n = len(sub)
        if m == n:
            return [] if start_from_old else [rfc9162_mth(sub).hex()]
        k = _largest_pow2_lt(n)
        if m <= k:
            return _subproof(m, sub[:k], start_from_old) + [rfc9162_mth(sub[k:]).hex()]
        return _subproof(m - k, sub[k:], False) + [rfc9162_mth(sub[:k]).hex()]

    return {
        "first": first,
        "hashes": _subproof(first, leaves[:second], True),
        "second": second,
    }


def rfc9162_verify_consistency(
    first: int,
    second: int,
    first_root_hex: str,
    second_root_hex: str,
    hashes: list[str],
) -> bool:
    """Verify RFC 9162 §2.1.4.2 consistency proof between first_root (size=first) and second_root (size=second) (D21-FIX-02, D23-FIX-07f)."""
    if (
        isinstance(first, bool)
        or not isinstance(first, int)
        or isinstance(second, bool)
        or not isinstance(second, int)
    ):
        return False
    if first < 1:
        return False
    if (
        not isinstance(first_root_hex, str)
        or not HEX64_RE.match(first_root_hex)
        or not isinstance(second_root_hex, str)
        or not HEX64_RE.match(second_root_hex)
    ):
        return False
    if not isinstance(hashes, list):
        return False
    if second < first or len(hashes) > 64:
        return False
    if first == second:
        return (not hashes) and (first_root_hex == second_root_hex)
    if not hashes:
        return False
    proof: list[bytes] = []
    for h_hex in hashes:
        if not isinstance(h_hex, str) or not HEX64_RE.match(h_hex):
            return False
        proof.append(bytes.fromhex(h_hex))
    first_root_b = bytes.fromhex(first_root_hex)
    second_root_b = bytes.fromhex(second_root_hex)
    if (first & (first - 1)) == 0:
        proof = [first_root_b] + proof
    fn = first - 1
    sn = second - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1
    fr = proof[0]
    sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = ckpt_node(c, fr)
            sr = ckpt_node(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = ckpt_node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root_b and sr == second_root_b


# --- Canonical Fixed-Depth-256 Logical Binary SMT (P0-B, P1) ---

def _build_smt_defaults() -> list[bytes]:
    d: list[bytes] = [tagged_hash("seallink-smt-empty/1", b"")]
    for _ in range(256):
        prev = d[-1]
        d.append(tagged_hash("seallink-smt-node/1", prev + prev))
    return d


SMT_DEFAULTS: list[bytes] = _build_smt_defaults()
SMT_EMPTY_ROOT: str = SMT_DEFAULTS[256].hex()


def smt_get_bit(buf32: bytes, depth: int) -> int:
    """MSB-first bit at depth d in [0..255] (d=0 is top bit near root, d=255 is leaf)."""
    return (buf32[depth >> 3] >> (7 - (depth & 7))) & 1


def smt_leaf_hash(key_hash32: bytes, value_hex: str) -> bytes:
    if not isinstance(value_hex, str) or not HEX64_RE.match(value_hex):
        raise ValueError("SMT value must be 32-byte hex")
    vb = bytes.fromhex(value_hex)
    return tagged_hash("seallink-smt-leaf/1", key_hash32 + vb)


def smt_node_hash(left: bytes, right: bytes) -> bytes:
    return tagged_hash("seallink-smt-node/1", left + right)


def _smt_subtree_hash(items: list[tuple[bytes, bytes]], depth: int) -> bytes:
    if not items:
        return SMT_DEFAULTS[256 - depth]
    if depth == 256:
        return items[0][1]
    left = [it for it in items if smt_get_bit(it[0], depth) == 0]
    right = [it for it in items if smt_get_bit(it[0], depth) == 1]
    return smt_node_hash(_smt_subtree_hash(left, depth + 1), _smt_subtree_hash(right, depth + 1))


def smt_root(kv_map: dict[str, str]) -> str:
    """Compute canonical Fixed-Depth-256 Logical Binary SMT root from {denial_key: content_addr_hex}."""
    items = [(sha256(k.encode("utf-8")), smt_leaf_hash(sha256(k.encode("utf-8")), v)) for k, v in kv_map.items()]
    return _smt_subtree_hash(items, 0).hex()


def smt_prove(kv_map: dict[str, str], key_str: str) -> dict[str, Any]:
    """Generate canonical Fixed-Depth-256 SmtProof (inclusion or absence) with MSB-first bitmap_hex & bottom-up siblings."""
    items = [(sha256(k.encode("utf-8")), smt_leaf_hash(sha256(k.encode("utf-8")), v)) for k, v in kv_map.items()]
    root_hex = _smt_subtree_hash(items, 0).hex()
    target_k = sha256(key_str.encode("utf-8"))
    sib_by_depth: list[bytes] = []
    cur_items = items
    for d in range(256):
        bit = smt_get_bit(target_k, d)
        left = [it for it in cur_items if smt_get_bit(it[0], d) == 0]
        right = [it for it in cur_items if smt_get_bit(it[0], d) == 1]
        if bit == 0:
            sib_by_depth.append(_smt_subtree_hash(right, d + 1))
            cur_items = left
        else:
            sib_by_depth.append(_smt_subtree_hash(left, d + 1))
            cur_items = right
    bitmap = bytearray(32)
    siblings: list[str] = []
    for h in range(1, 257):
        d = 256 - h
        sib = sib_by_depth[d]
        if sib != SMT_DEFAULTS[h - 1]:
            bitmap[d >> 3] |= 1 << (7 - (d & 7))
            siblings.append(sib.hex())
    out: dict[str, Any] = {
        "bitmap_hex": bytes(bitmap).hex(),
        "key_str": key_str,
        "root": root_hex,
        "siblings": siblings,
        "state": "included" if key_str in kv_map else "absent",
    }
    if key_str in kv_map:
        out["value"] = kv_map[key_str]
    return out


def smt_verify_proof(proof: dict[str, Any]) -> bool:
    """Verify canonical Fixed-Depth-256 Logical Binary SMT proof (enforces canonical sib != D[h-1], P0-B & P1)."""
    if not isinstance(proof, dict):
        return False
    root = proof.get("root")
    key_str = proof.get("key_str")
    state = proof.get("state")
    bitmap_hex = proof.get("bitmap_hex")
    siblings = proof.get("siblings")
    if (
        not isinstance(root, str) or not HEX64_RE.match(root)
        or not isinstance(key_str, str)
        or state not in ("included", "absent")
        or not isinstance(bitmap_hex, str) or not HEX64_RE.match(bitmap_hex)
        or not isinstance(siblings, list)
    ):
        return False
    bitmap = bytes.fromhex(bitmap_hex)
    popcnt = sum(_popcount(b) for b in bitmap)
    if len(siblings) != popcnt:
        return False
    k = sha256(key_str.encode("utf-8"))
    if state == "included":
        val = proof.get("value")
        if not isinstance(val, str) or not HEX64_RE.match(val):
            return False
        cur = smt_leaf_hash(k, val)
    else:
        if "value" in proof:
            return False
        cur = SMT_DEFAULTS[0]
    sib_idx = 0
    for h in range(1, 257):
        d = 256 - h
        if smt_get_bit(bitmap, d) == 1:
            s_hex = siblings[sib_idx]
            sib_idx += 1
            if not isinstance(s_hex, str) or not HEX64_RE.match(s_hex):
                return False
            sib = bytes.fromhex(s_hex)
            # P1 canonical check: a 1-bit in bitmap MUST NOT supply the empty subtree constant D[h-1]!
            if sib == SMT_DEFAULTS[h - 1]:
                return False
        else:
            sib = SMT_DEFAULTS[h - 1]
        cur = smt_node_hash(sib, cur) if smt_get_bit(k, d) == 1 else smt_node_hash(cur, sib)
    return sib_idx == len(siblings) and cur.hex() == root


# --- Strict BIP-66 DER ECDSA (accepting consensus-valid high-S, P0-CONS-1) ---

def parse_bip66_der_sig(sig_with_hashtype: bytes) -> tuple[int, int, int] | None:
    """Strict BIP-66 DER signature + sighash byte parser WITHOUT low-S rejection (Namecoin/Bitcoin consensus)."""
    n = len(sig_with_hashtype)
    if n < 9 or n > 73:
        return None
    if sig_with_hashtype[0] != 0x30 or sig_with_hashtype[1] != n - 3:
        return None
    if sig_with_hashtype[2] != 0x02:
        return None
    len_r = sig_with_hashtype[3]
    if len_r == 0 or 8 + len_r > n:
        return None
    r_bytes = sig_with_hashtype[4 : 4 + len_r]
    if r_bytes[0] & 0x80:
        return None
    if len_r > 1 and r_bytes[0] == 0x00 and not (r_bytes[1] & 0x80):
        return None
    pos_s = 4 + len_r
    if sig_with_hashtype[pos_s] != 0x02:
        return None
    len_s = sig_with_hashtype[pos_s + 1]
    if len_s == 0 or pos_s + 2 + len_s != n - 1:
        return None
    s_bytes = sig_with_hashtype[pos_s + 2 : pos_s + 2 + len_s]
    if s_bytes[0] & 0x80:
        return None
    if len_s > 1 and s_bytes[0] == 0x00 and not (s_bytes[1] & 0x80):
        return None
    r = int.from_bytes(r_bytes, "big")
    s = int.from_bytes(s_bytes, "big")
    if not (1 <= r < _N and 1 <= s < _N):
        return None
    return r, s, sig_with_hashtype[-1]


def _decode_secp256k1_compressed(comp_pk_hex: str) -> tuple[int, int] | None:
    if not is_valid_compressed_pubkey(comp_pk_hex):
        return None
    x = int(comp_pk_hex[2:], 16)
    pt = _lift_x(x)
    if pt is None:
        return None
    want_odd = comp_pk_hex[:2] == "03"
    y = pt[1] if (pt[1] % 2 == (1 if want_odd else 0)) else (_P - pt[1])
    return (x, y)


@functools.lru_cache(maxsize=4096)
def secp256k1_ecdsa_verify_bip66(msg32: bytes, comp_pk_hex: str, sig_with_hashtype: bytes) -> tuple[bool, int]:
    """Verify strict BIP-66 DER ECDSA signature (consensus-exact: accepts high-S!) over msg32."""
    if len(msg32) != 32:
        return False, -1
    parsed = parse_bip66_der_sig(sig_with_hashtype)
    if parsed is None:
        return False, -1
    r, s, sht = parsed
    q_pt = _decode_secp256k1_compressed(comp_pk_hex)
    if q_pt is None:
        return False, sht
    z = int.from_bytes(msg32, "big")
    w = pow(s, _N - 2, _N)
    u1 = (z * w) % _N
    u2 = (r * w) % _N
    p1 = _point_mul(_G, u1)
    p2 = _point_mul(q_pt, u2)
    pt = _point_add(p1, p2)
    if pt is None:
        return False, sht
    return (pt[0] % _N) == r, sht


# --- Consensus-Exact Raw SegWit TX, BIP-143, SegWitNameUpdateProof & Namecoin AuxPoW (P0-CONS-1) ---

def _read_varint(buf: bytes, off: int) -> tuple[int, int]:
    if off >= len(buf):
        raise ValueError("truncated varint")
    b0 = buf[off]
    if b0 < 0xFD:
        return b0, off + 1
    if b0 == 0xFD:
        if off + 3 > len(buf):
            raise ValueError("truncated varint 0xfd")
        val = struct.unpack("<H", buf[off + 1 : off + 3])[0]
        if val < 0xFD:
            raise ValueError("non-minimal varint")
        return val, off + 3
    if b0 == 0xFE:
        if off + 5 > len(buf):
            raise ValueError("truncated varint 0xfe")
        val = struct.unpack("<I", buf[off + 1 : off + 5])[0]
        if val <= 0xFFFF:
            raise ValueError("non-minimal varint")
        return val, off + 5
    if off + 9 > len(buf):
        raise ValueError("truncated varint 0xff")
    val = struct.unpack("<Q", buf[off + 1 : off + 9])[0]
    if val <= 0xFFFFFFFF:
        raise ValueError("non-minimal varint")
    return val, off + 9


def _encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def parse_raw_tx(raw: bytes, *, allow_empty_vout: bool = False) -> dict[str, Any]:
    """Strict BIP-141 raw Bitcoin/Namecoin transaction parser (enforces 00 01 marker/flag)."""
    if len(raw) < 51:
        raise ValueError("tx too short")
    version = struct.unpack("<I", raw[0:4])[0]
    off = 4
    has_witness = False
    if raw[off] == 0x00:
        if raw[off + 1] != 0x01:
            raise ValueError("invalid segwit marker/flag")
        has_witness = True
        off += 2
    vin_start = off
    vin_cnt, off = _read_varint(raw, off)
    if vin_cnt == 0:
        raise ValueError("zero inputs")
    vins: list[dict[str, Any]] = []
    for _ in range(vin_cnt):
        if off + 46 > len(raw):
            raise ValueError("truncated vin")
        prev_txid_le = raw[off : off + 32]
        prev_vout = struct.unpack("<I", raw[off + 32 : off + 36])[0]
        off += 36
        ss_len, off = _read_varint(raw, off)
        if off + ss_len + 9 > len(raw):
            raise ValueError("truncated scriptSig")
        script_sig = raw[off : off + ss_len]
        off += ss_len
        seq = struct.unpack("<I", raw[off : off + 4])[0]
        off += 4
        vins.append({
            "prev_txid": prev_txid_le[::-1].hex(),
            "prev_txid_le": prev_txid_le,
            "prev_vout": prev_vout,
            "script_sig": script_sig,
            "sequence": seq,
            "witness": [],
        })
    vout_cnt, off = _read_varint(raw, off)
    if vout_cnt == 0 and not allow_empty_vout:
        raise ValueError("zero outputs")
    vouts: list[dict[str, Any]] = []
    for n_idx in range(vout_cnt):
        if off + 13 > len(raw):
            raise ValueError("truncated vout value")
        val_sat = struct.unpack("<Q", raw[off : off + 8])[0]
        off += 8
        spk_len, off = _read_varint(raw, off)
        spk = raw[off : off + spk_len]
        off += spk_len
        vouts.append({"n": n_idx, "value_sat": val_sat, "script_pubkey": spk})
    body_end = off
    if has_witness:
        any_wit = False
        for vin in vins:
            w_cnt, off = _read_varint(raw, off)
            stack: list[bytes] = []
            for _ in range(w_cnt):
                item_len, off = _read_varint(raw, off)
                stack.append(raw[off : off + item_len])
                off += item_len
            if stack:
                any_wit = True
            vin["witness"] = stack
        if not any_wit:
            raise ValueError("empty segwit witness")
    if off + 4 != len(raw):
        raise ValueError("trailing or truncated locktime")
    locktime = struct.unpack("<I", raw[off : off + 4])[0]
    non_witness_bytes = raw[0:4] + raw[vin_start:body_end] + raw[off : off + 4]
    txid_le = dsha256(non_witness_bytes)
    wtxid_le = dsha256(raw) if has_witness else txid_le
    return {
        "version": version,
        "has_witness": has_witness,
        "vin": vins,
        "vout": vouts,
        "locktime": locktime,
        "non_witness_bytes": non_witness_bytes,
        "full_bytes": raw,
        "txid_le": txid_le,
        "txid": txid_le[::-1].hex(),
        "wtxid_le": wtxid_le,
        "wtxid": wtxid_le[::-1].hex(),
    }


def verify_btc_merkle_branch(leaf_le: bytes, index: int, branch_be: list[str], expected_root_le: bytes) -> bool:
    """Verify Bitcoin/Namecoin Merkle branch (32B LE hashes internally, BE hex on wire) with CVE-2012-2459 guard."""
    if len(leaf_le) != 32:
        return False
    cur = leaf_le
    idx = index
    for h_be in branch_be:
        if not isinstance(h_be, str) or not HEX64_RE.match(h_be):
            return False
        sib_le = bytes.fromhex(h_be)[::-1]
        if (idx & 1) == 1:
            if sib_le == cur:
                return False  # CVE-2012-2459 odd-position duplicate rejection
            cur = dsha256(sib_le + cur)
        else:
            cur = dsha256(cur + sib_le)
        idx >>= 1
    return idx == 0 and cur == expected_root_le


def compute_bip143_sighash(tx: dict[str, Any], in_idx: int, script_code: bytes, value_sat: int, sighash_type: int = 0x01) -> bytes:
    """Compute consensus-exact BIP-143 SegWit v0 sighash with CompactSize varint prefix on scriptCode (supports ALL, NONE, SINGLE, ANYONECANPAY)."""
    base_type = sighash_type & 0x1F
    anyone_can_pay = (sighash_type & 0x80) != 0
    if anyone_can_pay:
        hash_prevouts = b"\x00" * 32
    else:
        prevouts = b"".join(v["prev_txid_le"] + struct.pack("<I", v["prev_vout"]) for v in tx["vin"])
        hash_prevouts = dsha256(prevouts)
    if anyone_can_pay or base_type in (0x02, 0x03):
        hash_sequence = b"\x00" * 32
    else:
        seqs = b"".join(struct.pack("<I", v["sequence"]) for v in tx["vin"])
        hash_sequence = dsha256(seqs)
    if base_type not in (0x02, 0x03):
        outs = b"".join(struct.pack("<Q", o["value_sat"]) + _encode_varint(len(o["script_pubkey"])) + o["script_pubkey"] for o in tx["vout"])
        hash_outputs = dsha256(outs)
    elif base_type == 0x03 and in_idx < len(tx["vout"]):
        o = tx["vout"][in_idx]
        hash_outputs = dsha256(struct.pack("<Q", o["value_sat"]) + _encode_varint(len(o["script_pubkey"])) + o["script_pubkey"])
    else:
        hash_outputs = b"\x00" * 32
    inp = tx["vin"][in_idx]
    preimage = (
        struct.pack("<I", tx["version"])
        + hash_prevouts
        + hash_sequence
        + inp["prev_txid_le"]
        + struct.pack("<I", inp["prev_vout"])
        + _encode_varint(len(script_code))
        + script_code
        + struct.pack("<Q", value_sat)
        + struct.pack("<I", inp["sequence"])
        + hash_outputs
        + struct.pack("<I", tx["locktime"])
        + struct.pack("<I", sighash_type)
    )
    return dsha256(preimage)


def derive_tier2_owner_policy_from_witness(
    spending_tx_hex: str,
    spent_txid: str,
    spent_vout: int,
    expected_trailing_spk_hex: str,
) -> dict[str, Any] | None:
    """Derive a Tier-2 owner_policy (key, multisig or branch) from the native SegWit witness spending (spent_txid, spent_vout) (D19-DEC-9A).

    A branch policy is returned so the caller refuses CHAIN_SCRIPT_UNSUPPORTED for that hop.
    """
    if (
        not isinstance(spending_tx_hex, str)
        or not HEX_EVEN_LOWER_RE.match(spending_tx_hex)
        or not isinstance(spent_txid, str)
        or not HEX64_RE.match(spent_txid)
        or not isinstance(expected_trailing_spk_hex, str)
        or not HEX_EVEN_LOWER_RE.match(expected_trailing_spk_hex)
    ):
        return None
    try:
        nxt_tx = parse_raw_tx(bytes.fromhex(spending_tx_hex))
    except ValueError:
        return None
    for vin_n in nxt_tx["vin"]:
        if vin_n["prev_txid"] == spent_txid and vin_n["prev_vout"] == spent_vout:
            if vin_n["script_sig"] != b"":
                return None
            wit_n = vin_n["witness"]
            cand_pol: dict[str, Any] | None = None
            if len(wit_n) == 2 and len(wit_n[1]) == 33 and is_valid_compressed_pubkey(wit_n[1].hex()):
                cand_pol = {"kind": "key", "pk": wit_n[1].hex()}
            elif len(wit_n) >= 3:
                cand_pol = parse_p2wsh_owner_policy(wit_n[-1])
            if cand_pol is not None:
                try:
                    if compile_script_policy(cand_pol)[0].hex() == expected_trailing_spk_hex:
                        return cand_pol
                except ValueError:
                    return None
            return None
    return None


def verify_segwit_name_update_proof(
    proof: dict[str, Any],
    expected_owner_policy: dict[str, Any],
    expected_name: str,
    *,
    allow_unsupported_new_spk: bool = False,
    allow_unknown_prev_spk: bool = False,
) -> tuple[bool, dict[str, Any] | str]:
    """Verify all 7 consensus-exact P0-CONS-1 checks on a Tier-2 SegWitNameUpdateProof (OP_NAME_FIRSTUPDATE & OP_NAME_UPDATE, key/multisig, plus D19-DEC-9A legacy registrar OP_NAME_NEW parity, F-11/H-S2-06 post-at_height unsupported_script stop, and P2-S2-03 unknown_unspent_spk continuation)."""
    if not isinstance(expected_owner_policy, dict):
        return False, "TICKET_PROOF_INVALID"
    kind = expected_owner_policy.get("kind")
    if kind == "branch":
        return False, "CHAIN_SCRIPT_UNSUPPORTED"
    if kind == "unknown_unspent_spk":
        if not allow_unknown_prev_spk:
            return False, "TICKET_PROOF_INVALID"
        spk_hex_u = expected_owner_policy.get("spk_hex")
        if not isinstance(spk_hex_u, str) or not (
            (len(spk_hex_u) == 44 and spk_hex_u.startswith("0014") and HEX_EVEN_LOWER_RE.match(spk_hex_u))
            or (len(spk_hex_u) == 68 and spk_hex_u.startswith("0020") and HEX_EVEN_LOWER_RE.match(spk_hex_u))
        ):
            return False, "TICKET_PROOF_INVALID"
        exp_spk = bytes.fromhex(spk_hex_u)
        exp_ws = None
    else:
        try:
            exp_spk, exp_ws = compile_script_policy(expected_owner_policy)
        except (ValueError, KeyError, TypeError):
            return False, "TICKET_PROOF_INVALID"

    try:
        bh_hex = proof["block_header_hex"]
        bhash_hex = proof["block_hash"]
        tx_hex = proof["tx_hex"]
        prev_tx_hex = proof["prevout_tx_hex"]
        cb_tx_hex = proof["coinbase_tx_hex"]
        if (
            not isinstance(bh_hex, str) or len(bh_hex) != 160 or not HEX_EVEN_LOWER_RE.match(bh_hex)
            or not isinstance(bhash_hex, str) or not HEX64_RE.match(bhash_hex)
            or not isinstance(tx_hex, str) or len(tx_hex) > 2000070 or not HEX_EVEN_LOWER_RE.match(tx_hex)
            or not isinstance(prev_tx_hex, str) or len(prev_tx_hex) > 2000070 or not HEX_EVEN_LOWER_RE.match(prev_tx_hex)
            or not isinstance(cb_tx_hex, str) or len(cb_tx_hex) > 2000070 or not HEX_EVEN_LOWER_RE.match(cb_tx_hex)
        ):
            return False, "TICKET_PROOF_INVALID"
        hdr = bytes.fromhex(bh_hex)
        if dsha256(hdr)[::-1].hex() != bhash_hex:
            return False, "TICKET_PROOF_INVALID"
        merkle_root_le = hdr[36:68]
        tx = parse_raw_tx(bytes.fromhex(tx_hex))
        prev_tx = parse_raw_tx(bytes.fromhex(prev_tx_hex))
        cb_tx = parse_raw_tx(bytes.fromhex(cb_tx_hex))
    except (ValueError, KeyError, TypeError):
        return False, "TICKET_PROOF_INVALID"

    # Step 1: Reject 64-byte leaf forgery variants + require nVersion == 0x7100
    # (tx["has_witness"] is enforced in Step 6 for all native SegWit name inputs, while D19-DEC-9A allows
    # legacy non-SegWit registrar OP_NAME_NEW spends into a native SegWit OP_NAME_FIRSTUPDATE output!)
    if (
        64 in (
            len(cb_tx["non_witness_bytes"]),
            len(tx["non_witness_bytes"]),
            len(tx["full_bytes"]),
            len(prev_tx["non_witness_bytes"]),
        )
        or tx["version"] != 0x7100
    ):
        return False, "TICKET_PROOF_INVALID"

    # Step 2: Coinbase structural check (len(vin) == 1, null prevout) + index==0 Merkle branch -> exact D_tree
    if len(cb_tx["vin"]) != 1 or cb_tx["vin"][0]["prev_txid_le"] != (b"\x00" * 32) or cb_tx["vin"][0]["prev_vout"] != 0xFFFFFFFF:
        return False, "TICKET_PROOF_INVALID"
    cb_branch = proof.get("coinbase_merkle_branch", [])
    if not isinstance(cb_branch, list) or not (1 <= len(cb_branch) <= 32) or not verify_btc_merkle_branch(cb_tx["txid_le"], 0, cb_branch, merkle_root_le):
        return False, "TICKET_PROOF_INVALID"
    d_tree = len(cb_branch)

    # Step 3: Exact depth D_tree on txid_branch, wtxid_branch, wtxid_coinbase_branch + tx_index >= 1
    tx_index = proof.get("tx_index", 0)
    txid_branch = proof.get("txid_branch", [])
    wtxid_branch = proof.get("wtxid_branch", [])
    wtxid_cb_branch = proof.get("wtxid_coinbase_branch", [])
    if (
        not isinstance(tx_index, int) or isinstance(tx_index, bool) or tx_index < 1
        or len(txid_branch) != d_tree
        or len(wtxid_branch) != d_tree
        or len(wtxid_cb_branch) != d_tree
    ):
        return False, "TICKET_PROOF_INVALID"
    if not verify_btc_merkle_branch(tx["txid_le"], tx_index, txid_branch, merkle_root_le):
        return False, "TICKET_PROOF_INVALID"

    # Step 4: BIP-141 LAST coinbase output starting with 6a24aa21a9ed + 32B witness_reserved_value
    witness_commitment: bytes | None = None
    for vo in cb_tx["vout"]:
        spk = vo["script_pubkey"]
        if len(spk) >= 38 and spk[:6] == b"\x6a\x24\xaa\x21\xa9\xed":
            witness_commitment = spk[6:38]
    cb_wit = cb_tx["vin"][0]["witness"]
    if witness_commitment is None or len(cb_wit) != 1 or len(cb_wit[0]) != 32:
        return False, "TICKET_PROOF_INVALID"
    witness_reserved_value = cb_wit[0]

    # Step 5: wtxid tree binding (same tx_index, coinbase wtxid[0] == 00*32, SHA256d(wtxid_root || reserved) == commitment)
    cur_w = tx["wtxid_le"]
    idx_w = tx_index
    for h_be in wtxid_branch:
        if not isinstance(h_be, str) or not HEX64_RE.match(h_be):
            return False, "TICKET_PROOF_INVALID"
        sib_le = bytes.fromhex(h_be)[::-1]
        if (idx_w & 1) == 1:
            if sib_le == cur_w:
                return False, "TICKET_PROOF_INVALID"
            cur_w = dsha256(sib_le + cur_w)
        else:
            cur_w = dsha256(cur_w + sib_le)
        idx_w >>= 1
    wtxid_root_le = cur_w
    if not verify_btc_merkle_branch(b"\x00" * 32, 0, wtxid_cb_branch, wtxid_root_le):
        return False, "TICKET_PROOF_INVALID"
    if dsha256(wtxid_root_le + witness_reserved_value) != witness_commitment:
        return False, "TICKET_PROOF_INVALID"

    # Step 6: Locate unique name output in tx (OP_NAME_FIRSTUPDATE or OP_NAME_UPDATE) via binary-safe consensus CNameScript
    # (D21-FIX-08: accept non-canonical OP_DROP/OP_2DROP/OP_NOP, non-minimal pushes, and defer UTF-8 decoding so non-owner
    # non-UTF-8 updates remain inert instead of bricking Tier-2!), locate matching name input spending prev_tx, verify
    # expected_owner_policy & compute BIP-143 sighash.
    exp_name_bytes = expected_name.encode("utf-8")
    parsed_new: dict[str, Any] | None = None
    new_vout: int = -1
    opreturns: list[dict[str, Any]] = []
    name_out_count = 0
    for vo in tx["vout"]:
        spk = vo["script_pubkey"]
        if spk[:1] == b"\x6a":
            opreturns.append({"script_pubkey_hex": spk.hex(), "value_sat": vo["value_sat"]})
            continue
        if is_witness_program_script(spk):
            continue
        pn_raw = parse_name_output_raw(spk)
        if pn_raw is not None:
            name_out_count += 1
            op_n = pn_raw["op"]
            if op_n not in ("NAME_FIRSTUPDATE", "NAME_UPDATE"):
                return False, "TICKET_PROOF_INVALID"
            t_spk_hex = pn_raw["trailing_script_pubkey"]
            t_spk_is_sw_v0 = (len(t_spk_hex) == 44 and t_spk_hex.startswith("0014")) or (
                len(t_spk_hex) == 68 and t_spk_hex.startswith("0020")
            )
            if not t_spk_is_sw_v0 and not (allow_unsupported_new_spk and op_n == "NAME_UPDATE"):
                return False, "TICKET_PROOF_INVALID"
            nb_o = pn_raw["name_bytes"]
            vb_o = pn_raw["value_bytes"]
            if len(nb_o) > 255 or len(vb_o) > 1023:
                return False, "TICKET_PROOF_INVALID"
            if op_n == "NAME_FIRSTUPDATE" and len(pn_raw.get("rand_bytes", b"")) > 20:
                return False, "TICKET_PROOF_INVALID"
            if nb_o == exp_name_bytes:
                try:
                    val_str: str | None = vb_o.decode("utf-8")
                    val_utf8_ok = True
                except UnicodeDecodeError:
                    val_str = None
                    val_utf8_ok = False
                pn_norm: dict[str, Any] = {
                    "op": op_n,
                    "name": expected_name,
                    "name_bytes": nb_o,
                    "value": val_str,
                    "value_bytes": vb_o,
                    "value_utf8_valid": val_utf8_ok,
                    "trailing_script_pubkey": t_spk_hex,
                    "new_spk_unsupported": not t_spk_is_sw_v0,
                    "minimal_pushes": bool(pn_raw.get("minimal_pushes", True)),
                }
                if op_n == "NAME_FIRSTUPDATE":
                    pn_norm["rand"] = pn_raw["rand_bytes"].hex()
                parsed_new = pn_norm
                new_vout = int(vo["n"])
    if parsed_new is None:
        return False, "TICKET_PROOF_INVALID"
    if name_out_count != 1:
        return False, "TICKET_PROOF_INVALID"

    name_in_idx: int | None = None
    prev_out: dict[str, Any] | None = None
    prev_parsed: dict[str, Any] | None = None
    for i, vin in enumerate(tx["vin"]):
        if vin["prev_txid"] != prev_tx["txid"]:
            continue
        if vin["prev_vout"] >= len(prev_tx["vout"]):
            continue
        cand_out = prev_tx["vout"][vin["prev_vout"]]
        p_prev = parse_name_output_raw(cand_out["script_pubkey"])
        if p_prev is None:
            continue
        if parsed_new["op"] == "NAME_FIRSTUPDATE":
            if p_prev["op"] != "NAME_NEW":
                continue
            if hash160(bytes.fromhex(parsed_new["rand"]) + exp_name_bytes).hex() != p_prev.get("hash20"):
                return False, "TICKET_PROOF_INVALID"
            if parsed_new["trailing_script_pubkey"] != exp_spk.hex():
                return False, "TICKET_PROOF_INVALID"
            reg_spk_prev = p_prev["trailing_script_pubkey"]
            is_prev_native_sw = (len(reg_spk_prev) == 44 and reg_spk_prev.startswith("0014")) or (
                len(reg_spk_prev) == 68 and reg_spk_prev.startswith("0020")
            )
            if is_prev_native_sw and (not tx["has_witness"] or vin["script_sig"] != b""):
                return False, "TICKET_PROOF_INVALID"
        else:
            if not tx["has_witness"]:
                return False, "TICKET_PROOF_INVALID"
            if p_prev["op"] not in ("NAME_FIRSTUPDATE", "NAME_UPDATE") or p_prev.get("name_bytes") != exp_name_bytes:
                continue
            if vin["script_sig"] != b"" or p_prev["trailing_script_pubkey"] != exp_spk.hex():
                return False, "TICKET_PROOF_INVALID"
        name_in_idx = i
        prev_out = cand_out
        prev_parsed = p_prev
        break
    if name_in_idx is None or prev_out is None or prev_parsed is None:
        return False, "TICKET_PROOF_INVALID"

    # Step 7: Strict consensus BIP-66 DER verification WITHOUT rejecting consensus-valid high-S or historical non-SIGHASH_ALL!
    # Any non-0x01 sighash byte still validates under BIP-143 consensus rules (Tier-1 H-10 parity) while clearing
    # owner_authored and prev_owner_sighash_all so SealLink ignores non-SIGHASH_ALL name/SLNK payloads.
    # For registrar-funded OP_NAME_FIRSTUPDATE (NAME_NEW trailing script != expected_owner_policy):
    # - native SegWit v0 registrar scripts verify BIP-143 directly (marking owner_authored=False);
    # - D19-DEC-9A: any other consensus-valid registrar script (e.g. legacy P2PKH/P2SH) is already validated
    #   by block PoW/Merkle inclusion and sets owner_authored=False, prev_owner_sighash_all=False (100% Tier-1 parity).
    wit = tx["vin"][name_in_idx]["witness"]
    owner_authored = True
    prev_owner_sighash_all = True
    unsupported_prev_script = False

    def _verify_p2wpkh_witness(pk_hex_exp: str, w_items: list[bytes]) -> tuple[bool, bool]:
        if len(w_items) != 2 or w_items[1].hex() != pk_hex_exp or not w_items[0]:
            return False, False
        sht_cand = w_items[0][-1]
        sc = b"\x76\xa9\x14" + hash160(w_items[1]) + b"\x88\xac"
        sh = compute_bip143_sighash(tx, name_in_idx, sc, prev_out["value_sat"], sht_cand)
        ok_s, sht_p = secp256k1_ecdsa_verify_bip66(sh, pk_hex_exp, w_items[0])
        if not ok_s:
            return False, False
        return True, (sht_p == 0x01)

    def _verify_p2wsh_multisig_witness(ms_pol: dict[str, Any], ws_bytes: bytes, w_items: list[bytes]) -> tuple[bool, bool]:
        m_req = int(ms_pol["m"])
        pks_ms = list(ms_pol["pks"])
        if len(w_items) != m_req + 2 or w_items[0] != b"" or w_items[-1] != ws_bytes:
            return False, False
        sigs_ms = w_items[1:-1]
        pk_pos_ms = 0
        all_01 = True
        for sb in sigs_ms:
            if not sb:
                return False, False
            sht_cand = sb[-1]
            sh = compute_bip143_sighash(tx, name_in_idx, ws_bytes, prev_out["value_sat"], sht_cand)
            matched = False
            while pk_pos_ms < len(pks_ms):
                ok_s, sht_p = secp256k1_ecdsa_verify_bip66(sh, pks_ms[pk_pos_ms], sb)
                pk_pos_ms += 1
                if ok_s:
                    if sht_p != 0x01:
                        all_01 = False
                    matched = True
                    break
            if not matched:
                return False, False
        return True, all_01

    if parsed_new["op"] == "NAME_FIRSTUPDATE" and prev_parsed["trailing_script_pubkey"] != exp_spk.hex():
        owner_authored = False
        reg_spk = prev_parsed["trailing_script_pubkey"]
        if len(reg_spk) == 44 and reg_spk.startswith("0014"):
            if len(wit) != 2 or not is_valid_compressed_pubkey(wit[1].hex()) or hash160(wit[1]).hex() != reg_spk[4:]:
                return False, "TICKET_PROOF_INVALID"
            ok_w, is_all = _verify_p2wpkh_witness(wit[1].hex(), wit)
            if not ok_w:
                return False, "TICKET_PROOF_INVALID"
            prev_owner_sighash_all = is_all
        elif len(reg_spk) == 68 and reg_spk.startswith("0020"):
            if not wit or sha256(wit[-1]).hex() != reg_spk[4:]:
                return False, "TICKET_PROOF_INVALID"
            reg_ms = parse_p2wsh_multisig_script(wit[-1])
            if reg_ms is not None:
                ok_w, is_all = _verify_p2wsh_multisig_witness(reg_ms, wit[-1], wit)
                if not ok_w:
                    return False, "TICKET_PROOF_INVALID"
                prev_owner_sighash_all = is_all
            else:
                prev_owner_sighash_all = False
        else:
            # D19-DEC-9A: legacy / non-SegWit-v0 registrar OP_NAME_NEW input
            prev_owner_sighash_all = False
    elif kind == "unknown_unspent_spk":
        prev_spk_u = exp_spk.hex()
        if len(prev_spk_u) == 44:
            if len(wit) != 2 or not is_valid_compressed_pubkey(wit[1].hex()) or hash160(wit[1]).hex() != prev_spk_u[4:]:
                return False, "TICKET_PROOF_INVALID"
            ok_w, is_all = _verify_p2wpkh_witness(wit[1].hex(), wit)
            if not ok_w:
                return False, "TICKET_PROOF_INVALID"
            prev_owner_sighash_all = is_all
            if not is_all:
                owner_authored = False
        else:
            if not wit or sha256(wit[-1]).hex() != prev_spk_u[4:]:
                return False, "TICKET_PROOF_INVALID"
            prev_ms = parse_p2wsh_multisig_script(wit[-1])
            if prev_ms is not None:
                ok_w, is_all = _verify_p2wsh_multisig_witness(prev_ms, wit[-1], wit)
                if not ok_w:
                    return False, "TICKET_PROOF_INVALID"
                prev_owner_sighash_all = is_all
                if not is_all:
                    owner_authored = False
            elif parse_p2wsh_branch_script(wit[-1]) is not None:
                # A branch OwnerScriptPolicy may author SLNK frames under Tier-1.
                # Tier-2 cannot evaluate it, so it must not treat it as a break.
                return False, "CHAIN_SCRIPT_UNSUPPORTED"
            else:
                # A spent non-template witnessScript (including OP_TRUE)
                # breaks custody even when the new output repeats the script.
                owner_authored = False
                prev_owner_sighash_all = False
                unsupported_prev_script = True
    elif kind == "key":
        ok_w, is_all = _verify_p2wpkh_witness(expected_owner_policy["pk"], wit)
        if not ok_w:
            return False, "TICKET_PROOF_INVALID"
        prev_owner_sighash_all = is_all
        if not is_all:
            owner_authored = False
    else:  # multisig
        assert exp_ws is not None
        ok_w, is_all = _verify_p2wsh_multisig_witness(expected_owner_policy, exp_ws, wit)
        if not ok_w:
            return False, "TICKET_PROOF_INVALID"
        prev_owner_sighash_all = is_all
        if not is_all:
            owner_authored = False

    # For OP_NAME_UPDATE ownership transfer (new_trailing_script_pubkey != exp_spk), the departing previous owner
    # signed the spend — NOT the new owner — so owner_authored MUST be False (SL-LDGR-007, H-1a / H05).
    if parsed_new["op"] == "NAME_UPDATE" and parsed_new["trailing_script_pubkey"] != exp_spk.hex():
        owner_authored = False

    return True, {
        "txid": tx["txid"],
        "name_vout": new_vout,
        "spent_prev_txid": tx["vin"][name_in_idx]["prev_txid"],
        "spent_prev_vout": tx["vin"][name_in_idx]["prev_vout"],
        "new_trailing_script_pubkey": parsed_new["trailing_script_pubkey"],
        "new_spk_unsupported": bool(parsed_new.get("new_spk_unsupported", False)),
        "opreturns": opreturns,
        "owner_authored": owner_authored,
        "prev_owner_sighash_all": prev_owner_sighash_all,
        "unsupported_prev_script": unsupported_prev_script,
        "parsed_update": parsed_new,
    }


def verify_legacy_firstupdate_proof(
    proof: dict[str, Any],
    expected_owner_policy: dict[str, Any],
    expected_name: str,
) -> tuple[bool, dict[str, Any] | str]:
    """Verify closed Tier-2 LegacyFirstUpdateProof (witnessless non-self-funded legacy registrar OP_NAME_FIRSTUPDATE in blocks with or without a coinbase witness commitment, D20-DEC-9 / D20-FIX-17)."""
    if not isinstance(expected_owner_policy, dict):
        return False, "TICKET_PROOF_INVALID"
    if expected_owner_policy.get("kind") == "branch":
        return False, "CHAIN_SCRIPT_UNSUPPORTED"
    try:
        exp_spk, _ = compile_script_policy(expected_owner_policy)
    except (ValueError, KeyError, TypeError):
        return False, "TICKET_PROOF_INVALID"
    if not isinstance(proof, dict) or proof.get("proof_kind") != "legacy_firstupdate":
        return False, "TICKET_PROOF_INVALID"
    try:
        bh_hex = proof["block_header_hex"]
        bhash_hex = proof["block_hash"]
        tx_hex = proof["tx_hex"]
        prev_tx_hex = proof["prevout_tx_hex"]
        cb_tx_hex = proof["coinbase_tx_hex"]
        if (
            not isinstance(bh_hex, str) or len(bh_hex) != 160 or not HEX_EVEN_LOWER_RE.match(bh_hex)
            or not isinstance(bhash_hex, str) or not HEX64_RE.match(bhash_hex)
            or not isinstance(tx_hex, str) or len(tx_hex) > 2000070 or not HEX_EVEN_LOWER_RE.match(tx_hex)
            or not isinstance(prev_tx_hex, str) or len(prev_tx_hex) > 2000070 or not HEX_EVEN_LOWER_RE.match(prev_tx_hex)
            or not isinstance(cb_tx_hex, str) or len(cb_tx_hex) > 2000070 or not HEX_EVEN_LOWER_RE.match(cb_tx_hex)
        ):
            return False, "TICKET_PROOF_INVALID"
        hdr = bytes.fromhex(bh_hex)
        if dsha256(hdr)[::-1].hex() != bhash_hex:
            return False, "TICKET_PROOF_INVALID"
        merkle_root_le = hdr[36:68]
        tx = parse_raw_tx(bytes.fromhex(tx_hex))
        prev_tx = parse_raw_tx(bytes.fromhex(prev_tx_hex))
        cb_tx = parse_raw_tx(bytes.fromhex(cb_tx_hex))
    except (ValueError, KeyError, TypeError):
        return False, "TICKET_PROOF_INVALID"

    # LegacyFirstUpdateProof strictly requires a pure witnessless legacy tx (no 00 01 marker/flag) + anti-64B guard + nVersion == 0x7100
    if (
        tx["has_witness"]
        or 64 in (
            len(cb_tx["non_witness_bytes"]),
            len(tx["non_witness_bytes"]),
            len(tx["full_bytes"]),
            len(prev_tx["non_witness_bytes"]),
        )
        or tx["version"] != 0x7100
    ):
        return False, "TICKET_PROOF_INVALID"

    if len(cb_tx["vin"]) != 1 or cb_tx["vin"][0]["prev_txid_le"] != (b"\x00" * 32) or cb_tx["vin"][0]["prev_vout"] != 0xFFFFFFFF:
        return False, "TICKET_PROOF_INVALID"
    cb_branch = proof.get("coinbase_merkle_branch", [])
    if not isinstance(cb_branch, list) or not (1 <= len(cb_branch) <= 32) or not verify_btc_merkle_branch(cb_tx["txid_le"], 0, cb_branch, merkle_root_le):
        return False, "TICKET_PROOF_INVALID"
    d_tree = len(cb_branch)
    tx_index = proof.get("tx_index", 0)
    txid_branch = proof.get("txid_branch", [])
    if (
        not isinstance(tx_index, int) or isinstance(tx_index, bool) or tx_index < 1
        or not isinstance(txid_branch, list) or len(txid_branch) != d_tree
    ):
        return False, "TICKET_PROOF_INVALID"
    if not verify_btc_merkle_branch(tx["txid_le"], tx_index, txid_branch, merkle_root_le):
        return False, "TICKET_PROOF_INVALID"

    exp_name_bytes = expected_name.encode("utf-8")
    parsed_new: dict[str, Any] | None = None
    new_vout = -1
    opreturns: list[dict[str, Any]] = []
    name_out_count = 0
    for vo in tx["vout"]:
        spk = vo["script_pubkey"]
        if spk[:1] == b"\x6a":
            opreturns.append({"script_pubkey_hex": spk.hex(), "value_sat": vo["value_sat"]})
            continue
        if is_witness_program_script(spk):
            continue
        pn_raw = parse_name_output_raw(spk)
        if pn_raw is not None:
            name_out_count += 1
            if pn_raw["op"] != "NAME_FIRSTUPDATE":
                return False, "TICKET_PROOF_INVALID"
            t_spk_hex = pn_raw["trailing_script_pubkey"]
            nb_o = pn_raw["name_bytes"]
            vb_o = pn_raw["value_bytes"]
            if len(nb_o) > 255 or len(pn_raw["rand_bytes"]) > 20 or len(vb_o) > 1023:
                return False, "TICKET_PROOF_INVALID"
            if nb_o == exp_name_bytes:
                try:
                    val_str: str | None = vb_o.decode("utf-8")
                    val_utf8_ok = True
                except UnicodeDecodeError:
                    val_str = None
                    val_utf8_ok = False
                parsed_new = {
                    "op": "NAME_FIRSTUPDATE",
                    "name": expected_name,
                    "name_bytes": nb_o,
                    "rand": pn_raw["rand_bytes"].hex(),
                    "value": val_str,
                    "value_bytes": vb_o,
                    "value_utf8_valid": val_utf8_ok,
                    "trailing_script_pubkey": t_spk_hex,
                }
                new_vout = int(vo["n"])
    if parsed_new is None or name_out_count != 1 or parsed_new["op"] != "NAME_FIRSTUPDATE":
        return False, "TICKET_PROOF_INVALID"
    if parsed_new["trailing_script_pubkey"] != exp_spk.hex():
        return False, "TICKET_PROOF_INVALID"

    name_in_idx: int | None = None
    for i, vin in enumerate(tx["vin"]):
        if vin["prev_txid"] != prev_tx["txid"]:
            continue
        if vin["prev_vout"] >= len(prev_tx["vout"]):
            continue
        cand_out = prev_tx["vout"][vin["prev_vout"]]
        p_prev = parse_name_output_raw(cand_out["script_pubkey"])
        if p_prev is None or p_prev["op"] != "NAME_NEW" or len(p_prev["hash20"]) != 40:
            continue
        if hash160(bytes.fromhex(parsed_new["rand"]) + exp_name_bytes).hex() != p_prev.get("hash20"):
            return False, "TICKET_PROOF_INVALID"
        reg_spk_prev = p_prev["trailing_script_pubkey"]
        is_prev_native_sw = (len(reg_spk_prev) == 44 and reg_spk_prev.startswith("0014")) or (
            len(reg_spk_prev) == 68 and reg_spk_prev.startswith("0020")
        )
        if is_prev_native_sw:
            return False, "TICKET_PROOF_INVALID"  # native SegWit OP_NAME_NEW MUST use SegWitNameUpdateProof
        name_in_idx = i
        break
    if name_in_idx is None:
        return False, "TICKET_PROOF_INVALID"

    return True, {
        "txid": tx["txid"],
        "name_vout": new_vout,
        "spent_prev_txid": tx["vin"][name_in_idx]["prev_txid"],
        "spent_prev_vout": tx["vin"][name_in_idx]["prev_vout"],
        "new_trailing_script_pubkey": parsed_new["trailing_script_pubkey"],
        "opreturns": opreturns,
        "owner_authored": False,
        "prev_owner_sighash_all": False,
        "parsed_update": parsed_new,
    }


# --- Namecoin Difficulty Retarget & CAuxPow::check (P0-CONS-1, nc28.0 exact) ---

def _namecoin_pow_limit(network: str) -> int:
    if network == "main":
        return NAMECOIN_POW_LIMIT_MAIN
    if network == "regtest":
        return NAMECOIN_POW_LIMIT_REGTEST
    if network == "testnet":
        return NAMECOIN_POW_LIMIT_TESTNET
    raise ValueError(f"Unsupported Namecoin network: {network!r}")


def namecoin_retarget_ancestor_height(height: int, *, network: str = "main") -> int:
    """Exact Namecoin Core nc28.0 src/pow.cpp:47-55 retarget ancestor height (H - 2017 post-AuxPoW!)."""
    auxpow_start = NAMECOIN_AUXPOW_START_MAIN if network == "main" else 0
    n_blocks_back = 2016 if ((height - 1) >= auxpow_start and height > 2016) else 2015
    return (height - 1) - n_blocks_back


def bits_to_target(nbits: int) -> int:
    """Decode Bitcoin/Namecoin compact nBits matching arith_uint256::SetCompact (C2-04 256-bit overflow guard)."""
    exp = (nbits >> 24) & 0xFF
    mant = nbits & 0x007FFFFF
    if mant == 0 or (nbits & 0x00800000) != 0:
        return 0
    if exp > 34:
        return 0
    if exp in (0, 1, 2):
        return mant >> (8 * (3 - exp))
    target = mant << (8 * (exp - 3))
    if target >= (1 << 256):
        return 0
    return target


def target_to_bits(target: int) -> int:
    if target <= 0:
        return 0
    b = target.to_bytes((target.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    exp = len(b)
    if exp in (1, 2):
        mant = int.from_bytes(b, "big") << (8 * (3 - exp))
    else:
        mant = int.from_bytes(b[:3], "big")
    return (exp << 24) | (mant & 0x007FFFFF)


def compute_namecoin_next_bits(
    prev_bits: int,
    epoch_start_time: int,
    prev_block_time: int,
    *,
    network: str = "main",
) -> int:
    """Exact Namecoin Core nc28.0 retarget (actual_timespan = block[H-1].nTime - block[nHeightFirst].nTime clamped to [302400, 4838400], fPowNoRetargeting on regtest)."""
    if network == "regtest":
        return prev_bits
    actual = max(NAMECOIN_MIN_TIMESPAN, min(NAMECOIN_MAX_TIMESPAN, prev_block_time - epoch_start_time))
    old_t = bits_to_target(prev_bits)
    new_t = min(_namecoin_pow_limit(network), (old_t * actual) // NAMECOIN_TARGET_TIMESPAN)
    return target_to_bits(new_t)


def auxpow_expected_index(nonce: int, chain_id: int, merkle_size: int) -> int:
    """Exact Namecoin Core CAuxPow::getExpectedIndex."""
    rand = nonce & 0xFFFFFFFF
    rand = (rand * 1103515245 + 12345) & 0xFFFFFFFF
    rand = (rand + chain_id) & 0xFFFFFFFF
    rand = (rand * 1103515245 + 12345) & 0xFFFFFFFF
    return rand % merkle_size


def _check_namecoin_version_rules(n_ver: int, *, network: str, height: int | None, is_auxpow: bool) -> bool:
    """Exact Namecoin Core nc28.0 pureheader + ContextualCheckBlockHeader version & chain_id rules (R12-H2, M04, F-09d, D12-L1)."""
    if network not in ("main", "testnet", "regtest"):
        return False
    if is_auxpow:
        if (n_ver & 0x00000100) == 0:
            return False
    else:
        if (n_ver & 0x00000100) != 0:
            return False
    # Genesis block (height == 0) always has nVersion == 1 across main, testnet, and regtest (bit 0x100 already checked above)
    if height == 0:
        return n_ver == 1

    # IsLegacy() == (nVersion == 1), allowed below nLegacyBlocksBefore (-1 on testnet means legacy allowed at all heights)
    legacy_before = (
        NAMECOIN_LEGACY_BEFORE_MAIN
        if network == "main"
        else (NAMECOIN_LEGACY_BEFORE_TESTNET if network == "testnet" else NAMECOIN_LEGACY_BEFORE_REGTEST)
    )
    is_legacy = (n_ver == 1)
    if is_legacy:
        if legacy_before != -1 and (height is None or height >= legacy_before):
            return False
    else:
        # fStrictChainId is True on main & regtest, False on testnet (unless AuxPoW which always binds chain_id=1)
        strict_chain_id = (network != "testnet") or is_auxpow
        if strict_chain_id and (n_ver >> 16) != NAMECOIN_AUX_CHAIN_ID:
            return False

    # Base version activation thresholds (nc28.0 src/validation.cpp ContextualCheckBlockHeader)
    # Namecoin pureheader: bits 0..7 are base version (bit 8 = AuxPoW, bits 16..31 = chain_id).
    base_ver = n_ver & 0xFF
    if height is not None:
        if network == "main":
            if height >= NAMECOIN_BIP65_MAIN and base_ver < 4:
                return False
            # BIP34 and BIP66 both activated at height 250000 on Namecoin mainnet (base_ver >= 3)
            if height >= NAMECOIN_BIP66_MAIN and base_ver < 3:
                return False
        elif network == "regtest":
            if height >= 1 and base_ver < 4:
                return False
        elif network == "testnet":
            if height >= 1 and not is_legacy and base_ver < 1:
                return False
    return True


def _pow_meets_target(hash_int: int, target: int) -> bool:
    return hash_int <= target


def _height_allows_auxpow(height: int | None, network: str) -> bool:
    if network not in ("main", "testnet", "regtest"):
        return False
    auxpow_start = NAMECOIN_AUXPOW_START_MAIN if network == "main" else 0
    return height is None or height >= auxpow_start


BIP94_MAX_TIMEWARP_SECONDS = 600


def check_namecoin_bip94_timewarp(
    height: int,
    ntime: int,
    prev_ntime: int,
    *,
    network: str = "regtest",
) -> bool:
    """Verify Namecoin Core nc28.0 BIP94 timewarp check (enforce_BIP94 on regtest): at height > 0 and height % 2016 == 0, nTime >= prev_nTime - 600 (D19-FIX-18)."""
    if network == "regtest" and height > 0 and height % 2016 == 0:
        return ntime >= prev_ntime - BIP94_MAX_TIMEWARP_SECONDS
    return True


def verify_namecoin_header_pow(header_hex: str, *, network: str = "main", height: int | None = None) -> bool:
    """Verify non-AuxPoW Namecoin block header PoW & exact nc28.0 version/chain_id rules."""
    try:
        if not isinstance(header_hex, str) or len(header_hex) != 160 or not HEX_EVEN_LOWER_RE.match(header_hex):
            return False
        hdr = bytes.fromhex(header_hex)
        n_ver = struct.unpack("<I", hdr[0:4])[0]
        if not _check_namecoin_version_rules(n_ver, network=network, height=height, is_auxpow=False):
            return False
        nbits = struct.unpack("<I", hdr[72:76])[0]
        pow_limit = _namecoin_pow_limit(network)
        target = bits_to_target(nbits)
        if not _in_scalar_range(target, 1, pow_limit):
            return False
        return _pow_meets_target(int.from_bytes(dsha256(hdr), "little"), target)
    except Exception:
        return False


def verify_namecoin_auxpow(header_hex: str, auxpow: dict[str, Any], *, network: str = "main", height: int | None = None) -> bool:
    """Verify Namecoin Core nc28.0 CAuxPow::check (AuxPoW start height, chain_id=1, !parentBlock.IsAuxpow(), fStrictChainId on parentBlock.GetChainId(), len(chain_branch)<=30, parent PoW, !parent_coinbase.vin.empty(), coinbase branch, fabe6d6d, GetExpectedIndex; exact nc28.0 src/validation.cpp:1995-1998)."""
    try:
        if not isinstance(header_hex, str) or len(header_hex) != 160 or not HEX_EVEN_LOWER_RE.match(header_hex):
            return False
        hdr = bytes.fromhex(header_hex)
        if not _height_allows_auxpow(height, network):
            return False
        n_ver = struct.unpack("<I", hdr[0:4])[0]
        n_bits = struct.unpack("<I", hdr[72:76])[0]
        if not _check_namecoin_version_rules(n_ver, network=network, height=height, is_auxpow=True):
            return False
        pow_limit = _namecoin_pow_limit(network)
        target = bits_to_target(n_bits)
        if not _in_scalar_range(target, 1, pow_limit):
            return False
        ph_hex = auxpow["parent_header_hex"]
        pcb_hex = auxpow["parent_coinbase_hex"]
        if (
            not isinstance(ph_hex, str) or len(ph_hex) != 160 or not HEX_EVEN_LOWER_RE.match(ph_hex)
            or not isinstance(pcb_hex, str) or len(pcb_hex) > 2000070 or not HEX_EVEN_LOWER_RE.match(pcb_hex)
        ):
            return False
        parent_hdr = bytes.fromhex(ph_hex)
        parent_ver = struct.unpack("<I", parent_hdr[0:4])[0]
        if parent_ver & 0x00000100:
            return False  # !parentBlock.IsAuxpow() (nc28.0 src/validation.cpp:1995-1998)
        if network != "testnet" and (parent_ver >> 16) == NAMECOIN_AUX_CHAIN_ID:
            return False  # fStrictChainId: parent block cannot have Namecoin's own chain_id (nc28.0 src/auxpow.cpp)
        parent_hash_int = int.from_bytes(dsha256(parent_hdr), "little")
        if not _pow_meets_target(parent_hash_int, target):
            return False
        parent_merkle_le = parent_hdr[36:68]
        cb_tx = parse_raw_tx(bytes.fromhex(pcb_hex), allow_empty_vout=True)
        cb_br_ap = auxpow["coinbase_branch"]
        if not isinstance(cb_br_ap, list) or len(cb_br_ap) > 1024:
            return False
        if not verify_btc_merkle_branch(cb_tx["txid_le"], 0, cb_br_ap, parent_merkle_le):
            return False
        merkle_size = int(auxpow["chain_merkle_size"])
        merkle_nonce = int(auxpow["chain_merkle_nonce"])
        chain_branch = auxpow["chain_branch"]
        if not isinstance(chain_branch, list) or len(chain_branch) > 30 or merkle_size != (1 << len(chain_branch)):
            return False
        exp_idx = auxpow_expected_index(merkle_nonce, NAMECOIN_AUX_CHAIN_ID, merkle_size)
        aux_block_hash_le = dsha256(hdr)
        cur = aux_block_hash_le
        idx = exp_idx
        for h_be in chain_branch:
            if not isinstance(h_be, str) or not HEX64_RE.match(h_be):
                return False
            sib_le = bytes.fromhex(h_be)[::-1]
            cur = dsha256(sib_le + cur) if (idx & 1) else dsha256(cur + sib_le)
            idx >>= 1
        aux_root_be = cur[::-1]
        ss = cb_tx["vin"][0]["script_sig"]
        magic = b"\xfa\xbe\x6d\x6d"
        pc = ss.find(aux_root_be)
        if pc < 0:
            return False
        mpos = ss.find(magic)
        if mpos >= 0:
            # Namecoin Core CAuxPow::check: at most one fabe6d6d magic, immediately preceding aux_root_be
            if ss.find(magic, mpos + 4) != -1 or mpos + 4 != pc:
                return False
        elif pc > 20:
            # Namecoin Core CAuxPow::check: when fabe6d6d is omitted, aux_root_be MUST start within first 20 bytes
            return False
        # Followed immediately by 4B LE chain_merkle_size + 4B LE chain_merkle_nonce
        if len(ss) < pc + 40:
            return False
        got_sz, got_nonce = struct.unpack("<II", ss[pc + 32 : pc + 40])
        return got_sz == merkle_size and got_nonce == merkle_nonce
    except (ValueError, KeyError, TypeError):
        return False


# ============================================================================
# 10. Safe-by-Design LocatorUri, HttpsUri, RelayUri & NIP-19 TLV SSRF Guard
#     (SPEC-01 §7 Step 9b.2, SPEC-03 §4, registry/locator-schemes.json, D18-H07)
# ============================================================================

_LOCATOR_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]{1,15}$")
_IPFS_CIDV1_RE = re.compile(r"^(?:b[a-z2-7]{50,}|z[1-9A-HJ-NP-Za-km-z]{46,}|f[0-9a-f]{64,})$")
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}
_IPFS_PATH_RE = re.compile(r"^(?:/[A-Za-z0-9._~:@!$&'()*+,;=-]+)*$")
_NOSTR_LOCATOR_RE = re.compile(r"^nostr:(nevent|naddr|note|npub|nprofile)1([02-9ac-hj-np-z]{40,})$")
_MAGNET_XT_VAL_RE = re.compile(r"^urn:(?:btmh:1220[0-9a-f]{64}|btih:(?:[0-9a-fA-F]{40}|[A-Z2-7]{32}))$")
_MAGNET_PARAM_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
_MAGNET_FORBIDDEN_BASE_KEYS = frozenset({"tr", "ws", "xs", "as", "mt"})
_BLOSSOM_LOCATOR_RE = re.compile(r"^blossom://(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?/([0-9a-f]{64})$")
_NAME_STR_LOC_RE = re.compile(r"^[a-z0-9][a-z0-9./_-]{0,254}$")
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_CHARMAP = {ch: idx for idx, ch in enumerate(_BECH32_CHARSET)}
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


_AUTHORITY_URI_RE = re.compile(r"^(?:https|wss)://[A-Za-z0-9._~:\[\]-]+(?:/[A-Za-z0-9._~:/?\[\]@!$&'()*+,;=%-]*)?$")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_LOCATOR_BARE_IP_LIKE_RE = re.compile(
    r"^(?:[0-9]+|0[xX][0-9a-fA-F]+|(?:[0-9]+|0[xX][0-9a-fA-F]+)(?:\.(?:[0-9]+|0[xX][0-9a-fA-F]+)){1,3})$"
)



def _has_valid_percent_encoding(s: str) -> bool:
    """Return True iff every '%' in s is followed by two ASCII hex digits (%[0-9A-Fa-f]{2}; D26-FIX-03 / H-S1-10)."""
    idx = s.find("%")
    while idx != -1:
        sub = s[idx + 1 : idx + 3]
        if len(sub) != 2 or sub[0] not in _HEX_DIGITS or sub[1] not in _HEX_DIGITS:
            return False
        idx = s.find("%", idx + 3)
    return True


def _is_safe_authority_path(path_part: str) -> bool:
    """Reject malformed %XX, empty interior segments ('//'), and literal or percent-decoded dot-segments ('.', '..') (D26-FIX-03 / F-08 / H-S1-02)."""
    if not _has_valid_percent_encoding(path_part):
        return False
    if "//" in ("/" + path_part) or re.search(r"%(?:2f|5c|00)", path_part, re.I):
        return False
    if not path_part:
        return True
    for seg in path_part.split("/"):
        if urllib.parse.unquote(seg) in (".", ".."):
            return False
    return True


def _load_locator_schemes_registry() -> tuple[
    frozenset[str],
    frozenset[str],
    tuple[ipaddress.IPv4Network, ...],
    tuple[ipaddress.IPv6Network, ...],
    ipaddress.IPv6Network,
    frozenset[str],
    tuple[str, ...],
    int,
]:
    reg_path = Path(__file__).resolve().parent.parent / "registry" / "locator-schemes.json"
    raw = json.loads(reg_path.read_text(encoding="utf-8"))
    allowed = frozenset(entry["scheme"] for entry in raw.get("allowed_schemes", []))
    forbidden = frozenset(raw.get("forbidden_schemes", []))
    ssrf = raw.get("ssrf_protection_rules", {})
    v4_nets: list[ipaddress.IPv4Network] = []
    v6_nets: list[ipaddress.IPv6Network] = []
    v6_global = ipaddress.IPv6Network(str(ssrf.get("require_ipv6_global_unicast_cidr", "2000::/3")), strict=True)
    max_host_len = int(ssrf.get("max_host_length", 253))
    dns_names: set[str] = set()
    dns_suffixes: list[str] = []
    for k, v in ssrf.items():
        if k == "block_nonpublic_dns_names" and isinstance(v, list):
            dns_names.update(s.lower() for s in v if isinstance(s, str))
            continue
        if k == "block_nonpublic_dns_suffixes" and isinstance(v, list):
            dns_suffixes.extend(s.lower() for s in v if isinstance(s, str))
            continue
        if isinstance(v, list):
            for cidr in v:
                net = ipaddress.ip_network(cidr, strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    v4_nets.append(net)
                else:
                    v6_nets.append(net)
    return allowed, forbidden, tuple(v4_nets), tuple(v6_nets), v6_global, frozenset(dns_names), tuple(dns_suffixes), max_host_len


(
    LOCATOR_ALLOWED_SCHEMES,
    LOCATOR_FORBIDDEN_SCHEMES,
    LOCATOR_BLOCKED_V4_NETS,
    LOCATOR_BLOCKED_V6_NETS,
    LOCATOR_ALLOWED_V6_GLOBAL_NET,
    LOCATOR_NONPUBLIC_DNS_NAMES,
    LOCATOR_NONPUBLIC_DNS_SUFFIXES,
    LOCATOR_MAX_HOST_LENGTH,
) = _load_locator_schemes_registry()


def _bech32_polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def _bech32_convertbits(data: list[int] | bytes, frombits: int, tobits: int, *, pad: bool) -> list[int] | None:
    acc = 0
    bits = 0
    out: list[int] = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return out


def bech32_encode(hrp: str, payload_bytes: bytes) -> str:
    """Encode BIP-173 Bech32 string (for NIP-19 test vectors & tooling)."""
    data5 = _bech32_convertbits(payload_bytes, 8, 5, pad=True)
    assert data5 is not None
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    polymod = _bech32_polymod(hrp_exp + data5 + [0, 0, 0, 0, 0, 0]) ^ 1
    chk = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return f"{hrp}1" + "".join(_BECH32_CHARSET[d] for d in data5 + chk)


def decode_bip173_bech32(hrp: str, data_str: str) -> bytes | None:
    """Verify exact BIP-173 Bech32 checksum (polymod == 1) and decode 5-bit payload to bytes."""
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    data = [_BECH32_CHARMAP[c] for c in data_str]
    if _bech32_polymod(hrp_exp + data) != 1:
        return None
    raw = _bech32_convertbits(data[:-6], 5, 8, pad=False)
    return bytes(raw) if raw is not None else None


def is_public_locator_host(host: str) -> bool:
    """Validate public host strictly against sole-SSOT registry/locator-schemes.json CIDR & DNS tables (D18-H07 / D20-FIX-23 / D24-FIX-13 F-09 / NEW-S1-05)."""
    if not host or any(ch in host for ch in "@\\?#/%\x00 \t\r\n"):
        return False
    if host.startswith("["):
        if not host.endswith("]"):
            return False
        try:
            ip6 = ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            return False
        # D24-FIX-13 (F-09): Restrict IPv6 strictly to Global Unicast 2000::/3 minus blocked special-use CIDRs!
        if ip6 not in LOCATOR_ALLOWED_V6_GLOBAL_NET:
            return False
        return not any(ip6 in net for net in LOCATOR_BLOCKED_V6_NETS)
    # D24-FIX-13 (NEW-S1-05 / M-19): is_valid_rp_id(host) enforces strict lowercase ASCII hostname & <= 253-char cap matching registry SSOT!
    if host in LOCATOR_NONPUBLIC_DNS_NAMES or host.endswith(LOCATOR_NONPUBLIC_DNS_SUFFIXES):
        return False
    try:
        ip4 = ipaddress.IPv4Address(host)
    except ValueError:
        ip4 = None
    if ip4 is not None:
        return not any(ip4 in net for net in LOCATOR_BLOCKED_V4_NETS)
    return "." in host and is_valid_rp_id(host)


def split_authority_host_port(auth: str) -> tuple[str | None, int | None]:
    """Split authority into (host, optional_port 1..65535 without leading zero); returns (None, None) on any syntax violation."""
    if not auth or any(ch in auth for ch in "@\\?# \t\r\n"):
        return None, None
    if auth.startswith("["):
        rb = auth.find("]")
        if rb == -1:
            return None, None
        host = auth[: rb + 1]
        tail = auth[rb + 1 :]
        if not tail:
            return host, None
        if not tail.startswith(":"):
            return None, None
        port_s = tail[1:]
    elif ":" in auth:
        parts = auth.split(":")
        if len(parts) != 2:
            return None, None
        host, port_s = parts
    else:
        return auth, None
    if not port_s.isascii() or not port_s.isdigit() or port_s.startswith("0"):
        return None, None
    port_n = int(port_s)
    if not (1 <= port_n <= 65535):
        return None, None
    return host, port_n


def _validate_authority_uri(uri: str, prefix: str) -> bool:
    if (
        not isinstance(uri, str)
        or not uri.startswith(prefix)
        or len(uri) > 512
        or not _AUTHORITY_URI_RE.fullmatch(uri)
        or not _has_valid_percent_encoding(uri)
    ):
        return False
    after = uri[len(prefix) :]
    # D19-FIX-12 / D20-DEC-9 / D24-FIX-13 (NEW-S1-06) / D26-FIX-03 (F-08, H-S1-10): strict RFC 3986 HttpsUri/RelayUri syntax, public host, %XX, & path traversal ban
    auth, slash, rest = after.partition("/")
    host, _port = split_authority_host_port(auth)
    if host is None or not is_public_locator_host(host):
        return False
    if slash and not _is_safe_authority_path(rest.partition("?")[0]):
        return False
    return True


def validate_https_uri(uri: str) -> bool:
    """Strict HttpsUri syntax + RFC 6890 public-host SSRF validation (SPEC-01 §7, D18-H07)."""
    return _validate_authority_uri(uri, "https://")


def validate_relay_uri(uri: str) -> bool:
    """Strict RelayUri (wss://) syntax + RFC 6890 public-host SSRF validation (SPEC-01 §7, D18-H07)."""
    return _validate_authority_uri(uri, "wss://")


def _validate_nostr_nip19(hrp: str, data_str: str) -> bool:
    """Validate BIP-173 Bech32 checksum, strict NIP-19 TLV lengths & UTF-8, and every embedded TLV Type 1 relay hint via RelayUri SSRF guard (D18-H07, D19-FIX-12)."""
    raw = decode_bip173_bech32(hrp, data_str)
    if raw is None:
        return False
    if hrp in ("npub", "note"):
        return len(raw) == 32
    pos = 0
    seen_t0 = False
    seen_t2 = False
    seen_t3 = False
    while pos < len(raw):
        if pos + 2 > len(raw):
            return False
        tlv_t = raw[pos]
        tlv_l = raw[pos + 1]
        pos += 2
        if pos + tlv_l > len(raw):
            return False
        tlv_v = raw[pos : pos + tlv_l]
        pos += tlv_l
        if tlv_t == 0:
            if seen_t0:
                return False
            seen_t0 = True
            if hrp in ("nprofile", "nevent"):
                if tlv_l != 32:
                    return False
            elif hrp == "naddr":
                try:
                    tlv_v.decode("utf-8")
                except UnicodeDecodeError:
                    return False
        elif tlv_t == 1:
            try:
                relay_u = tlv_v.decode("utf-8")
            except UnicodeDecodeError:
                return False
            if not validate_relay_uri(relay_u):
                return False
        elif tlv_t == 2 and hrp in ("nevent", "naddr"):
            if seen_t2 or tlv_l != 32:
                return False
            seen_t2 = True
        elif tlv_t == 3 and hrp in ("nevent", "naddr"):
            if seen_t3 or tlv_l != 4:
                return False
            seen_t3 = True
    if hrp == "naddr":
        return seen_t0 and seen_t2 and seen_t3
    return seen_t0


def _decode_uvarint_minimal(buf: bytes, pos: int) -> tuple[int | None, int]:
    """Decode unsigned LEB128 minimal varint (<= 9 bytes, no trailing 0x00 on multi-byte varints)."""
    val = 0
    shift = 0
    start = pos
    while pos < len(buf) and (pos - start) < 9:
        b = buf[pos]
        pos += 1
        if pos - start > 1 and b == 0:
            return None, pos
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    return None, pos


def _validate_ipfs_cidv1(cid: str) -> bool:
    """Validate real CIDv1 multibase + unsigned-varint version==1 + multicodec + exact multihash length (SPEC-01 §7 Step 9b.2, D25-FIX-13 L11)."""
    if not _IPFS_CIDV1_RE.match(cid):
        return False
    prefix = cid[0]
    body = cid[1:]
    if prefix == "b":
        pad_rem = len(body) % 8
        if pad_rem in (1, 3, 6):
            return False
        raw = base64.b32decode(body.upper() + ("=" * ((8 - pad_rem) % 8)), casefold=False)
        if base64.b32encode(raw).decode("ascii").rstrip("=").lower() != body:
            return False
    elif prefix == "f":
        if len(body) % 2 != 0:
            return False
        raw = bytes.fromhex(body)
    else:
        num = 0
        for ch in body:
            num = num * 58 + _BASE58_MAP[ch]
        n_lead = 0
        for ch in body:
            if ch == "1":
                n_lead += 1
            else:
                break
        raw_be = num.to_bytes((num.bit_length() + 7) // 8, "big")
        raw = (b"\x00" * n_lead) + raw_be
    ver, pos = _decode_uvarint_minimal(raw, 0)
    if ver != 1:
        return False
    codec, pos = _decode_uvarint_minimal(raw, pos)
    if codec is None:
        return False
    mh_code, pos = _decode_uvarint_minimal(raw, pos)
    if mh_code is None:
        return False
    mh_len, pos = _decode_uvarint_minimal(raw, pos)
    if mh_len is None:
        return False
    return len(raw) - pos == mh_len


def validate_locator_uri(uri: str) -> bool:
    """Step 9b.2 runtime LocatorUri check strictly against SSOT registry/locator-schemes.json (SPEC-01 §7, SPEC-03 §4, D18-H07, D19-FIX-12)."""
    if not isinstance(uri, str) or ":" not in uri or len(uri) > 512 or any(not (0x21 <= ord(c) <= 0x7E) for c in uri):
        return False
    scheme, rest = uri.split(":", 1)
    if not _LOCATOR_SCHEME_RE.match(scheme):
        return False
    if scheme in LOCATOR_FORBIDDEN_SCHEMES:
        return False
    if scheme == "https":
        return validate_https_uri("https:" + rest)
    if scheme == "wss":
        # D24-FIX-13 (F-09 / NEW-S1-01): Validate wss:// via validate_relay_uri (NEVER fall through to future-scheme acceptance!)
        return validate_relay_uri("wss:" + rest)
    if scheme == "sftp":
        if not rest.startswith("//"):
            return False
        after = rest[2:]
        if any(ch in after for ch in "?#\\"):
            return False
        auth, _, path_rest = after.partition("/")
        if not path_rest:
            return False
        # D24-FIX-13 (NEW-S1-06): Forbid /../, /./, empty segments, and percent-encoded traversal on sftp:// paths!
        if not _IPFS_PATH_RE.match("/" + path_rest) or any(seg in ("", ".", "..") for seg in path_rest.split("/")):
            return False
        host, _port = split_authority_host_port(auth)
        return host is not None and is_public_locator_host(host)
    if scheme == "seallink":
        if not rest.startswith("//"):
            return False
        body = rest[2:]
        if not body or any(ch in body for ch in "@\\?#:%"):
            return False
        segs = body.split("/")
        if len(segs) < 2 or any(s in ("", ".", "..") for s in segs):
            return False
        return bool(_NAME_STR_LOC_RE.match("/".join(segs[:2])))
    if scheme == "blossom":
        m = _BLOSSOM_LOCATOR_RE.match(uri)
        if not m:
            return False
        host_b, port_s = m.group(1), m.group(2)
        if port_s is not None and not (1 <= int(port_s) <= 65535):
            return False
        return is_public_locator_host(host_b)
    if scheme == "ipfs":
        if not rest.startswith("//"):
            return False
        body = rest[2:]
        if not body or any(ch in body for ch in "@\\?#"):
            return False
        cid, slash, subpath = body.partition("/")
        if not _validate_ipfs_cidv1(cid):
            return False
        if slash:
            if not _IPFS_PATH_RE.match("/" + subpath) or any(seg in ("", ".", "..") for seg in subpath.split("/")):
                return False
        return True
    if scheme == "magnet":
        if not rest.startswith("?") or not _has_valid_percent_encoding(rest):
            return False
        query = rest[1:]
        if not query or ";" in query or "#" in query:
            return False
        seen_valid_xt = False
        for param in query.split("&"):
            if "=" not in param:
                return False
            k_raw, v_raw = param.split("=", 1)
            k_l = k_raw.lower()
            if not _MAGNET_PARAM_KEY_RE.match(k_l):
                return False
            base_k = k_l.split(".", 1)[0]
            if base_k in _MAGNET_FORBIDDEN_BASE_KEYS or k_l == "x.pe" or k_l.startswith("x.pe."):
                return False
            if base_k == "xt":
                if not _MAGNET_XT_VAL_RE.match(v_raw):
                    return False
                seen_valid_xt = True
        return seen_valid_xt
    if scheme == "nostr":
        m_n = _NOSTR_LOCATOR_RE.match(uri)
        if not m_n:
            return False
        return _validate_nostr_nip19(m_n.group(1), m_n.group(2))
    # Unrecognized non-forbidden future scheme: forbid '#', '\', '@', and invalid '%XX';
    # for authority-bearing <scheme>:// apply SSRF + path-traversal hygiene while preserving
    # single-label content-ID authorities such as ar://txid-example-future-scheme (D26-FIX-03 / H-S1-10).
    if not rest or any(ch in rest for ch in "#\\@") or not _has_valid_percent_encoding(rest):
        return False
    if rest.startswith("//"):
        after_u = rest[2:]
        if not after_u:
            return False
        auth_u, slash_u, tail_u = after_u.partition("/")
        if "?" in auth_u:
            return False
        host_u, port_u = split_authority_host_port(auth_u)
        if host_u is None:
            return False
        h_low = host_u.lower()
        if (
            host_u.startswith("[")
            or port_u is not None
            or "." in host_u
            or h_low in LOCATOR_NONPUBLIC_DNS_NAMES
            or _LOCATOR_BARE_IP_LIKE_RE.fullmatch(host_u)
        ):
            if not is_public_locator_host(host_u):
                return False
        if slash_u and not _is_safe_authority_path(tail_u.partition("?")[0]):
            return False
        return True
    # Non-authority unknown scheme: reject bare/compressed/uncompressed IPv6 literals, zone-IDs,
    # and private host:port authorities (e.g. fe80::1, fc00::1, fe80:0:0:0:0:0:0:a/admin, localhost:80/admin) (D26-FIX-03 / H-S1-10)
    cand_u = uri.split("/", 1)[0].split("?", 1)[0]
    if "::" in cand_u:
        return False
    cand_no_zone = cand_u.split("%", 1)[0]
    try:
        ipaddress.ip_address(cand_no_zone)
        return False
    except ValueError:
        pass
    return safe_opaque_address(uri)


def safe_opaque_address(uri: str) -> bool:
    """Reject local host aliases and non-public numeric authorities in opaque addresses."""
    if re.search(r"%(?:2f|5c|00)", uri, re.I):
        return False
    scheme, _, remainder = uri.partition(":")
    if scheme.lower() in LOCATOR_NONPUBLIC_DNS_NAMES or scheme.lower().endswith(LOCATOR_NONPUBLIC_DNS_SUFFIXES):
        return False
    # A dotted prefix followed by a colon is a host and port. It cannot
    # become a custom protocol merely because the port is malformed.
    if "." in scheme:
        host, port = split_authority_host_port(uri.partition("/")[0].partition("?")[0])
        return host is not None and port is not None and is_public_locator_host(host)
    opaque = remainder.partition("/")[0].partition("?")[0]
    # did:web:<host>[%3A<port>][:<path>...] names a fetched host before its path segments (H-S1-08).
    if scheme.lower() == "did" and opaque.lower().startswith("web:"):
        web_segments = opaque.split(":")[1:]
        host, _port = split_authority_host_port(urllib.parse.unquote(web_segments[0]))
        return host is not None and is_public_locator_host(host.rstrip(".")) and all(
            _opaque_segment_is_public(urllib.parse.unquote(seg)) for seg in web_segments[1:] if not seg.isdigit())
    candidate = urllib.parse.unquote(opaque)
    if candidate.startswith("[") or "." in candidate.partition(":")[0] or candidate.count(":") > 1:
        host, port = split_authority_host_port(candidate)
        if host is None:
            return False
        segments = [host]
    else:
        # A later segment may name a host too. An all-digit one is a port or a numeric identifier.
        first, *rest = candidate.split(":")
        segments = [first, *(seg for seg in rest if not seg.isdigit())]
    return all(_opaque_segment_is_public(seg) for seg in segments)


def _opaque_segment_is_public(segment: str) -> bool:
    """A host-like opaque segment must be public once its trailing root dots are removed (H-S1-08)."""
    host = segment.rstrip(".")
    if (host.lower() in LOCATOR_NONPUBLIC_DNS_NAMES or host.lower().endswith(LOCATOR_NONPUBLIC_DNS_SUFFIXES)
            or host.startswith("[") or _LOCATOR_BARE_IP_LIKE_RE.fullmatch(host)):
        return is_public_locator_host(host)
    return True


def self_test() -> None:
    """Run all reference primitive unit tests; fail semantically on any unexpected ValueError false-refusal."""
    try:
        _self_test_impl()
    except ValueError as exc:
        raise AssertionError(f"Unexpected ValueError in seallink_ref.self_test(): {exc}") from None


def _self_test_impl() -> None:
    """Verify pure-Python BIP-340, RIPEMD-160, RFC 8032 Ed25519, and low-S NIST P-256 against official vectors."""
    def _assert_raises(exc_cls: type[BaseException], fn: Any, *args: Any, match: str | None = None, **kwargs: Any) -> None:
        try:
            res = fn(*args, **kwargs)
        except exc_cls as exc:
            if match is not None and match not in str(exc):
                raise AssertionError(f"{getattr(fn, '__name__', fn)} raised {exc!r} not matching {match!r}") from None
            return
        except Exception as exc:
            raise AssertionError(f"{getattr(fn, '__name__', fn)} expected {exc_cls.__name__}, got {type(exc).__name__}: {exc}") from None
        raise AssertionError(f"{getattr(fn, '__name__', fn)} expected {exc_cls.__name__}, returned {res!r}")

    def _assert_returns(expected: Any, fn: Any, *args: Any, **kwargs: Any) -> None:
        try:
            got = fn(*args, **kwargs)
        except Exception as exc:
            raise AssertionError(f"{getattr(fn, '__name__', fn)} expected {expected!r}, raised {type(exc).__name__}: {exc}") from None
        assert got == expected, f"{getattr(fn, '__name__', fn)} expected {expected!r}, got {got!r}"

    def _assert_ok(fn: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            raise AssertionError(f"{getattr(fn, '__name__', fn)} unexpectedly raised {type(exc).__name__}: {exc}") from None

    # PR1 golden bytes prove digest/context separation and closed genesis inputs, not PQ verification.
    _g2 = {"controller_policy_sha256": "1" * 64, "created_at": 1765756800,
           "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
           "genesis_nonce": "4" * 64, "network": "namecoin:main", "recovery_policy_sha256": "2" * 64}
    _p2 = {**_g2, "controller_epoch": 1, "role_policies_sha256": "3" * 64,
           "type": "seallink-controller-record/2"}
    assert derive_actor_id_v2(_g2) == "e020d6cbb94e29d023b2874c0c5a934920a8caaf99f8436abdd02a606dd951d3"
    _d2 = h_tag512(_p2["type"], jcs_encode(_p2))
    assert _d2.hex() == "f72ddaa4c7ecbad931af0118823f29a9520c7e5c8a55e3e1838ee23821a552f7764d27ae5c1c6c5166d48fa1c89fa188e154f59c53f093e96d62d26eda0d143d"
    assert h_tag512("seallink-controller-record/1", jcs_encode(_p2)) != _d2
    assert seallink_v2_fips_context("ml-dsa-65").hex() == "7365616c6c696e6b2d76323a6d6c2d6473612d3635"
    assert seallink_v2_fips_context("slh-dsa-sha2-192s").hex() == "7365616c6c696e6b2d76323a736c682d6473612d736861322d31393273"
    for _bad_g2, _code_g2 in [({**_g2, "actor_id": "0" * 64}, "WIRE_MEMBER"),
                              ({**_g2, "network": "main"}, "WIRE_VALUE"),
                              ({**_g2, "created_at": None}, "WIRE_VALUE")]:
        try:
            derive_actor_id_v2(_bad_g2)
        except ValueError as _err_g2:
            assert str(_err_g2) == _code_g2
        else:
            assert False, "invalid genesis input accepted"
    for _bad_alg2 in ("bip340", "p256+ml-dsa-65", "ssh-mldsa44-ed25519", "unknown"):
        try:
            seallink_v2_fips_context(_bad_alg2)
        except ValueError as _err_alg2:
            assert str(_err_alg2) == "WIRE_VALUE"
        else:
            assert False, "inactive algorithm accepted"

    # 0. D18-M15 strict-semantic API contract, boundary & logic unit tests
    _sk_t0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
    _pk_c0 = compressed_pubkey(_sk_t0)
    _pk_c1 = compressed_pubkey(bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000005"))
    _pk_c2 = compressed_pubkey(bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000007"))
    _pks_s2 = sorted([_pk_c0, _pk_c1])
    _assert_raises(ValueError, clause_commit, "aa" * 31, {"a": 1})
    _assert_returns((False, "WIRE_JSON"), jcs_validate, b"")
    _assert_returns((False, "WIRE_JSON"), jcs_validate, b"\xef\xbb\xbf{}")
    _assert_returns((False, "WIRE_JSON"), jcs_validate, b"[]")
    _assert_returns((False, "WIRE_JSON"), jcs_validate, b"{} ")
    _assert_returns((False, "WIRE_NUMBER"), jcs_validate, b'{"a":+1}')
    _assert_returns((False, "WIRE_NUMBER"), jcs_validate, b'{"a":.5}')
    _assert_returns((False, "WIRE_NUMBER"), jcs_validate, b'{"a":-.5}')
    _assert_returns((False, "WIRE_NUMBER"), jcs_validate, b'{"a":1.}')
    _assert_returns((False, "WIRE_VALUE"), jcs_validate, b'{"a":+1,"b":null}')
    _assert_returns((False, "WIRE_JSON"), jcs_validate, b'{"a":+x}')
    _assert_returns((False, "WIRE_JSON"), jcs_validate, b'{"a":.x}')
    _assert_returns((False, "WIRE_JSON"), jcs_validate, b'{"a":-.x}')
    _assert_returns((False, "WIRE_JSON"), jcs_validate, b'{"a":+1x}')
    _assert_returns((False, "WIRE_JSON"), jcs_validate, b'{+1:2}')
    _assert_returns((False, "WIRE_JSON"), jcs_validate, b'{"a":1.x}')
    _assert_returns(False, _is_malformed_number_error, "abc", -1)
    _assert_returns(False, _is_malformed_number_error, "abc", 3)
    _assert_returns(False, _is_malformed_number_error, "+", 0)
    _assert_returns(False, _is_malformed_number_error, "-.", 0)
    _assert_returns(False, _is_malformed_number_error, "x+1", 1)
    _assert_returns(False, _is_malformed_number_error, "x.1", 1)
    _assert_returns(False, _is_malformed_number_error, "x-.1", 1)
    _assert_returns(False, _is_malformed_number_error, "a.}", 2)
    _assert_returns(True, _is_malformed_number_error, "1.}", 2)
    _assert_returns(False, _is_malformed_number_error, ":1a", 2)
    _assert_returns(('0', True), _sanitize_malformed_numbers_for_scan, '+1')
    assert _sanitize_malformed_numbers_for_scan('{"a":+1x}') == ('{"a":+1x}', False)
    assert _sanitize_malformed_numbers_for_scan('{"a":+}') == ('{"a":+}', False)
    assert _jac_double((1, 0, 1)) == (0, 1, 0)
    assert _p256_jac_double((1, 0, 1)) == (0, 1, 0)
    # BIP-340 schnorr_verify r/s field bounds (r >= _P with valid s, AND valid r with s >= _N)
    _xpk0 = xonly_pubkey(_sk_t0)
    assert schnorr_verify(b"\x00" * 32, _xpk0, _P.to_bytes(32, "big").hex() + (1).to_bytes(32, "big").hex()) is False
    assert schnorr_verify(b"\x00" * 32, _xpk0, (1).to_bytes(32, "big").hex() + _N.to_bytes(32, "big").hex()) is False
    # Ed25519 non-residue y, truncated decode, invalid seed, AND real algebraic small-order R forgery (s = k*a mod L)!
    _assert_returns(None, _ed_recover_x, 2, 0)
    _assert_returns(None, _ed_decode_point, b"\x00" * 31)
    _assert_raises(ValueError, ed25519_pubkey, b"\x00" * 31)
    _assert_raises(ValueError, ed25519_sign, b"m", b"\x00" * 31)
    _ed_s0 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    _ed_h0 = hashlib.sha512(_ed_s0).digest()
    _ed_a0 = (int.from_bytes(_ed_h0[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    _ed_pub0 = bytes.fromhex(ed25519_pubkey(_ed_s0))
    _ed_r_id = _ed_encode_point(_ED_ID)
    _ed_k_f = int.from_bytes(hashlib.sha512(_ed_r_id + _ed_pub0 + b"forged").digest(), "little") % _ED_L
    _ed_s_f = (_ed_k_f * _ed_a0) % _ED_L
    assert ed25519_verify(b"forged", _ed_pub0.hex(), (_ed_r_id + _ed_s_f.to_bytes(32, "little")).hex()) is False
    # P-256 verify hex guards & DER parser strict ValueError contract
    _assert_returns(False, p256_verify_low_s, b"\x00" * 32, "zz" * 33, "00" * 64)
    _assert_returns(False, p256_verify_low_s, b"\x00" * 32, _pk_c0, "zz" * 64)
    for _bad_der_p256 in (
        bytes.fromhex("3006030101020101"),  # bad tag 0x03
        bytes.fromhex("3006020002010100"),  # zero len
        bytes.fromhex("3006020901020101"),  # len exceeds buffer
        bytes.fromhex("3006020180020101"),  # negative high bit
        bytes.fromhex("300702020001020101"),  # non-canonical leading 0x00
        bytes.fromhex("300702010102010100"),  # trailing byte
        bytes.fromhex("3006020100020101"),  # r == 0
    ):
        _assert_raises(ValueError, p256_der_to_raw_low_s, _bad_der_p256)
    _assert_raises(ValueError, sshsig_preimage, b"\x00" * 31)
    # CBOR head size, numeric key, truncated/invalid items & WebAuthn origin/expected_hosts/clientDataJSON contracts
    assert _cbor_head_size(23) == 1 and _cbor_head_size(24) == 2
    assert _cbor_numeric_int_key(b"\xc2\x49\x01" + b"\x00" * 8) == (1 << 64)
    assert _cbor_numeric_int_key(b"\xc3\x49\x01" + b"\x00" * 8) == -(1 << 64) - 1
    assert _cbor_numeric_int_key(b"\xc4\x41\x01") is None
    assert _cbor_numeric_int_key(b"\xf9\x3c\x00") == 1
    _assert_returns(None, _cbor_numeric_int_key, b"\xf5")
    _assert_returns(None, _cbor_numeric_int_key, b"\x59\x01\x00" + b"\x00" * 256)
    for _bad_cbor in (
        b"", b"\x18", b"\x19\x01", b"\xf9\x01", b"\x1a\x01\x00\x00", b"\x1b\x01\x00\x00\x00\x00", b"\x9f",
        b"\x83\x01", b"\xa2\x01\x02", b"\xc2", b"\xc2\x01",
        b"\xfb\x7f\xf0\x00\x00\x00\x00\x00\x00", b"\xfb\x7f\xf8\x00\x00\x00\x00\x00\x00",
    ):
        _assert_returns(None, _cbor_consume_item, _bad_cbor, 0)
    _assert_raises(ValueError, fido2_make_client_data, b"\x00" * 31, "https://example.org")
    _f2_sk = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000009")
    _f2_pk = p256_compressed_pubkey(_f2_sk)
    _f2_d32 = b"\x22" * 32
    _f2_ad = fido2_make_authenticator_data("example.org")
    _f2_cd_big = json.dumps({"type": "webauthn.get", "challenge": base64url_nopad(_f2_d32), "origin": "https://example.org", "pad": "a" * 2000}, separators=(",", ":")).encode("utf-8")
    assert len(_f2_cd_big.hex()) > 4096
    _f2_sig_big = p256_sign_low_s(sha256(_f2_ad + sha256(_f2_cd_big)), _f2_sk)
    _assert_returns((False, 0), fido2_verify_entry, "fido2-es256", _f2_d32, _f2_pk, _f2_sig_big, _f2_ad.hex(), _f2_cd_big.hex(), "example.org")
    for _bad_orig in ("ftp://example.org", "https://a:b:c", "https://example.org:080", "https://example.org:abc", "https://example.org:\u0661\u0662"):
        _assert_returns(None, _parse_webauthn_origin_tuple, _bad_orig)
    _assert_returns(None, _parse_webauthn_origin_tuple, "http://example.org", allow_http_localhost=True)
    assert _expected_host_matches_origin("example.org:1", "https", "example.org", 1) is True
    assert _expected_host_matches_origin("example.org:65535", "https", "example.org", 65535) is True
    for _bad_eh in ("example.org:0", "example.org:65536", "example.org:080", "example.org:abc", "example.org:\u0661\u0662"):
        _assert_returns(False, _expected_host_matches_origin, _bad_eh, "https", "example.org", 443)
    for _bad_cd in (b"\xef\xbb\xbf{}", b"\xff", b"{" * 17 + b"}" * 17, b"{"):
        _assert_returns(None, _parse_fido2_client_data, _bad_cd)
    _assert_raises(ValueError, fido2_sign_entry, "bad-alg", b"\x00" * 32, b"\x01" * 32, "example.org")
    _assert_raises(ValueError, sign_envelope, {"type": "x"}, [b"\x01" * 32], alg="fido2-es256", rp_id="")
    _assert_raises(ValueError, sign_envelope, {"type": "x"}, [b"\x01" * 32], alg="unknown-alg")
    # verify_envelope_signatures guardian_approvals guards (L1971, L1983, L1992)
    _ga_bad_sig = {"payload": {"type": "seallink-grant/1"}, "guardian_approvals": [{"slot": 1, "guardian_name": "id/g1", "signatures": {"alg": "bip340", "sigs": []}}]}
    _assert_returns((False, "WIRE_SIGNATURE"), verify_envelope_signatures, _ga_bad_sig)
    _ga_bad_stmt = {"payload": {"type": "seallink-statement/1", "statement_kind": "endorsement"}, "guardian_approvals": [{"slot": 1, "guardian_name": "id/g1", "signatures": {"alg": "bip340", "sigs": []}}]}
    _assert_returns((False, "WIRE_MEMBER"), verify_envelope_signatures, _ga_bad_stmt)
    for _bad_slot in ("1", True, 0, 9):
        _assert_returns((False, "WIRE_SIGNATURE"), verify_envelope_signatures, {"payload": {"type": "seallink-grant/1"}, "guardian_approvals": [{"slot": _bad_slot, "guardian_name": "id/g1", "signatures": {}}]})
    # ScriptPolicy / P2WSH / Namecoin / OP_RETURN parsers strict contract
    for _bad_ms in (
        b"", b"\x51" + bytes([33]) + bytes.fromhex(_pk_c0) + b"\x51\xac",  # wrong tail
        b"\x50" + bytes([33]) + bytes.fromhex(_pk_c0) + b"\x51\xae",  # m_op < 0x51
        b"\x51" + bytes([33]) + bytes.fromhex(_pk_c0) + b"\x60\xae",  # n_op > 0x5f
        b"\x52" + bytes([33]) + bytes.fromhex(_pk_c0) + b"\x51\xae",  # m > n
        b"\x51" + bytes([33]) + bytes.fromhex(_pk_c0) + b"\x00\x51\xae",  # wrong len
        b"\x51" + bytes([32]) + bytes.fromhex(_pk_c0) + b"\x51\xae",  # ws[pos] != 33
        b"\x51" + bytes([33]) + b"\x04" + b"\x00" * 32 + b"\x51\xae",  # invalid pk
        b"\x51" + bytes([33]) + bytes.fromhex(_pks_s2[1]) + bytes([33]) + bytes.fromhex(_pks_s2[0]) + b"\x52\xae",  # unsorted
    ):
        _assert_returns(None, parse_p2wsh_multisig_script, _bad_ms)
    _assert_returns(None, _parse_branch_clause, b"", 0, False)
    _assert_returns(None, _parse_branch_clause, bytes([33]) + b"\x04" + b"\x00" * 32 + bytes([OP_CHECKSIG]), 0, False)
    _assert_returns(None, _parse_branch_clause, b"\x51" + bytes([33]) + b"\x02" * 10, 0, False)
    _assert_returns(None, _parse_branch_clause, b"\x51" + bytes([33]) + b"\x04" + b"\x00" * 32 + b"\x51\xae", 0, False)
    _assert_returns(None, _parse_branch_clause, b"\x51", 0, False)
    _assert_returns(None, _parse_branch_clause, b"\x51" + bytes([33]) + bytes.fromhex(_pk_c0) + b"\x51\xae", 0, False)
    _assert_returns(None, _parse_branch_clause, b"\x51" + bytes([33]) + bytes.fromhex(_pks_s2[0]) + bytes([33]) + bytes.fromhex(_pks_s2[1]) + b"\x53\xae", 0, False)
    _assert_returns(None, _parse_branch_clause, b"\x51" + bytes([33]) + bytes.fromhex(_pks_s2[0]) + bytes([33]) + bytes.fromhex(_pks_s2[1]) + b"\x52\xaf", 0, False)
    _assert_returns(None, _parse_branch_clause, b"\x53" + bytes([33]) + bytes.fromhex(_pks_s2[0]) + bytes([33]) + bytes.fromhex(_pks_s2[1]) + b"\x52\xae", 0, False)
    _assert_returns(None, parse_p2wsh_branch_script, b"")
    _assert_returns(None, parse_p2wsh_branch_script, b"\x63" + b"\x00" * 349)
    _assert_returns(None, parse_p2wsh_branch_script, bytes([OP_IF, 33]) + bytes.fromhex(_pk_c0) + bytes([OP_CHECKSIG]))  # mid_pos == len(ws)
    _assert_raises(ValueError, compile_script_policy, "not-a-dict")
    _assert_raises(ValueError, compile_script_policy, {"kind": "branch", "template": "unknown"})
    _assert_raises(ValueError, compile_script_policy, {"kind": "branch", "template": "either_of_2", "keys": None})
    _assert_raises(ValueError, encode_name_output, "BOGUS", b"\x00\x14" + b"\x11" * 20)
    for _bad_rp in (b"", b"\x4c", b"\x4d\x01", b"\x4e\x01\x00\x00\x00"):
        _assert_raises(ValueError, _read_push, _bad_rp, 0)
    _assert_raises(ValueError, parse_name_output, b"")
    _assert_raises(ValueError, parse_name_output, b"\x54" + b"\x00" * 22)
    _assert_raises(ValueError, parse_name_output, b"\x53\x01a\x01b\x00\x00\x14" + b"\x22" * 20)
    _assert_raises(ValueError, parse_name_output, b"\x53\x01\xff\x01b\x6d\x75\x00\x14" + b"\x22" * 20)
    _assert_raises(ValueError, encode_opreturn, 0x0B, "aa" * 32, h_c=1, loc_type=0x01)
    _assert_raises(ValueError, encode_opreturn, 0x0B, "aa" * 32, h_c=-1, loc_type=0x00)
    _assert_raises(ValueError, encode_opreturn, 0x13, "aa" * 32, b2_reg_txid_hex="bb" * 32, b2_reg_vout="0", delay_blocks=1)
    _assert_raises(ValueError, encode_opreturn, 0x13, "aa" * 32, b2_reg_txid_hex="bb" * 32, b2_reg_vout=0, delay_blocks="1")
    _assert_raises(ValueError, encode_opreturn, 0x13, "aa" * 32, b2_reg_txid_hex="bb" * 32, b2_reg_vout=-1, delay_blocks=1)
    _assert_raises(ValueError, encode_opreturn, 0x07, "aa" * 32, loc_type=0x01, pointer_hex=None)
    _assert_raises(ValueError, encode_opreturn, 0xFF, "aa" * 32)
    _assert_raises(ValueError, decode_opreturn, b"\x6a\x05SLNK\x06\x22\x01" + b"\x00" * 33)
    _assert_raises(ValueError, decode_opreturn, b"\x6a\x05SLNK\x13\x22\x01" + b"\x00" * 33)
    _assert_raises(ValueError, decode_opreturn, b"\x6a\x05SLNK\x01\x4c" + b"\x00" * 35)
    _assert_raises(ValueError, decode_opreturn, b"\x6a\x05SLNK\x01\x22\x02" + b"\x00" * 33)
    _assert_raises(ValueError, decode_opreturn, b"\x6a\x05SLNK\x01\x22\x01" + b"\x00" * 32 + b"\x05")  # bad loc_type
    _assert_raises(ValueError, decode_opreturn_with_criticality, b"\x6a\x05SLNK\x15\x4c\xff")
    _assert_raises(ValueError, decode_opreturn_with_criticality, b"\x6a\x05SLNK\x20\x02\x01\x00")
    _assert_raises(ValueError, decode_opreturn_with_criticality, b"\x6a\x05SLNK\x15\x4c\x4c" + b"\x00" * 76)  # 85B > 83B (minimal push)
    _assert_raises(ValueError, decode_opreturn_with_criticality, b"\x6b\x05SLNK\x15\x01\xaa")  # bad script[0]
    _assert_raises(ValueError, decode_opreturn_with_criticality, b"\x6a\x06SLNK\x15\x01\xaa")  # bad script[1]
    _assert_raises(ValueError, decode_opreturn_with_criticality, b"\x6a\x05XXXX\x15\x01\xaa")  # bad SLNK_MAGIC
    # Merkle, Salted Set, Log & SMT validation contracts
    _assert_raises(ValueError, merkle_leaf, "aa" * 31)
    _assert_raises(ValueError, build_merkle_tree, [])
    _assert_ok(build_merkle_tree, ["aa" * 32, "bb" * 32, "cc" * 32])
    _assert_raises(ValueError, build_salted_set_merkle, [{"type": "t/1", "a": 1}, {"type": "t/1", "a": 2}, {"type": "t/1", "a": 3}], depth=1, mask_seed=b"\x11" * 32)
    _assert_raises(ValueError, build_salted_set_merkle, [{"type": "t/1", "a": 1}, {"type": "t/1", "a": 1}], depth=2, mask_seed=b"\x11" * 32)
    _assert_raises(ValueError, compute_log_id, "regtest", "00" * 32, "revocation", "id/a", {"txid": "11" * 32, "vout": 0}, {"txid": "22" * 32, "vout": 0}, predecessor_log_id="33" * 32, match="predecessor_terminal_denials_root")
    _assert_raises(ValueError, compute_log_id, "regtest", "00" * 32, "revocation", "id/a", {"txid": "11" * 32, "vout": 0}, {"txid": "22" * 32, "vout": 0}, predecessor_terminal_denials_root="44" * 32, match="predecessor_log_id")
    _assert_raises(ValueError, log_entry_digest, 0x04, "aa" * 32)
    _assert_raises(ValueError, log_entry_digest, 0x01, "aa" * 31)
    _assert_raises(ValueError, ckpt_leaf, 1, "aa" * 31)
    _assert_returns(None, rfc9162_root_from_peaks, [], -1)
    _assert_returns(None, rfc9162_root_from_peaks, ["aa" * 31], 1)
    _assert_returns(None, rfc9162_append_leaf_to_peaks, [], -1, b"\x00" * 32)
    _assert_returns(None, rfc9162_append_leaf_to_peaks, ["aa" * 31], 1, b"\x00" * 32)
    _assert_raises(ValueError, smt_leaf_hash, b"\x00" * 32, "aa" * 31)
    # Guardian policy consistency bad specs (L3117)
    _gp_base = {
        "revision_size": 1,
        "quorums": {k: {"num": 1, "den": 1, "min": 1} for k in EVENT_CLASS_ORDER},
        "slots": [{"slot": 1}],
        "disposer_pk": _pk_c0, "arbiter_pk": _pk_c1, "challenger_pk": _pk_c2,
    }
    for _gk in ("disposer_pk", "arbiter_pk", "challenger_pk"):
        _assert_returns((False, "WIRE_KEY"), check_guardian_policy_consistency, {**_gp_base, _gk: "bad-key"})
    # BIP-66 DER ECDSA, _decode_secp256k1_compressed, secp256k1_ecdsa_verify_bip66 (incl. pt is None!), _read_varint & parse_raw_tx
    for _bad_b66 in (
        b"",  # empty -> n < 9
        b"\x30\x06\x02\x01\x01\x02\x01\x01",  # len 8 < 9
        b"\x30\x46" + b"\x00" * 72,  # len 74 > 73
        b"\x30\x06\x03\x01\x01\x02\x01\x01\x01",  # bad r tag
        b"\x30\x06\x02\x00\x02\x01\x01\x01\x01",  # len_r == 0
        b"\x30\x06\x02\x05\x01\x02\x01\x01\x01",  # 8 + len_r > n
        b"\x30\x06\x02\x01\x80\x02\x01\x01\x01",  # neg r
        b"\x30\x06\x02\x01\x00\x02\x01\x01\x01",  # r == 0 (len_r == 1 boundary)
        b"\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01",  # non-minimal r
        b"\x30\x06\x02\x01\x01\x03\x01\x01\x01",  # bad s tag
        b"\x30\x06\x02\x01\x01\x02\x01\x80\x01",  # neg s
        b"\x30\x06\x02\x01\x01\x02\x01\x00\x01",  # s == 0 (len_s == 1 boundary)
        b"\x30\x07\x02\x01\x01\x02\x02\x00\x01\x01",  # non-minimal s
    ):
        _assert_returns(None, parse_bip66_der_sig, _bad_b66)
    _assert_returns(None, _decode_secp256k1_compressed, "04" + _pk_c0[2:])
    _valid_b66_11 = bytes.fromhex("300602010102010101")
    _assert_returns((False, -1), secp256k1_ecdsa_verify_bip66, b"\x00" * 31, _pk_c0, _valid_b66_11)
    _assert_returns((False, -1), secp256k1_ecdsa_verify_bip66, b"\x00" * 32, _pk_c0, b"\x00")
    _assert_returns((False, 1), secp256k1_ecdsa_verify_bip66, b"\x00" * 32, "04" + "00" * 32, _valid_b66_11)
    _g_pk = compressed_pubkey((1).to_bytes(32, "big"))
    _assert_returns((False, 1), secp256k1_ecdsa_verify_bip66, (_N - 1).to_bytes(32, "big"), _g_pk, _valid_b66_11)  # u1*G + u2*G == O!
    for _bad_vi in (b"", b"\xfd\x01", b"\xfe\x01\x02", b"\xff\x01\x02\x03\x04"):
        _assert_raises(ValueError, _read_varint, _bad_vi, 0)
    _base_vin_b = b"\x11" * 32 + b"\x00\x00\x00\x00\x00\xff\xff\xff\xff"
    _base_vout_b = b"\x01\x00\x00\x00\x00\x00\x00\x00\x01\x51"
    for _bad_rawtx in (
        b"\x01\x00\x00\x00",  # 4B < 6B
        b"\x01\x00\x00\x00\x00\x02\x01" + _base_vin_b + b"\x01" + _base_vout_b + b"\x01\x01\x01\x00\x00\x00\x00",  # invalid segwit flag 0x02 on otherwise-valid tx!
        b"\x01\x00\x00\x00\x02" + _base_vin_b + b"\x00" * 20,  # truncated vin #2
        b"\x01\x00\x00\x00\x01" + b"\x11" * 32 + b"\x00\x00\x00\x00\x40" + b"\x00" * 20,  # truncated scriptSig
        b"\x01\x00\x00\x00\x01" + _base_vin_b + b"\x00\x00\x00\x00\x00",  # zero outputs on otherwise-valid tx!
        b"\x01\x00\x00\x00\x01" + _base_vin_b + b"\x02" + _base_vout_b + b"\x00" * 6,  # truncated vout value
        b"\x01\x00\x00\x00\x00\x01\x01" + _base_vin_b + b"\x01" + _base_vout_b + b"\x00\x00\x00\x00\x00",  # empty segwit witness
        b"\x01\x00\x00\x00\x01" + _base_vin_b + b"\x01" + _base_vout_b + b"\x00\x00\x00\x00\x99",  # trailing locktime byte
    ):
        _assert_raises(ValueError, parse_raw_tx, _bad_rawtx)
    _assert_raises(ValueError, parse_raw_tx, b"\x01\x00\x00\x00\x00\x01\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x28" + b"\x51" * 40 + b"\x00\x00\x00\x00", match="zero inputs")
    assert len(b"\x01\x00\x00\x00\x01" + _base_vin_b + b"\x00\x00\x00\x00\x00") == 51
    _assert_ok(parse_raw_tx, b"\x01\x00\x00\x00\x01" + _base_vin_b + b"\x00\x00\x00\x00\x00", allow_empty_vout=True)
    # BIP-143 SIGHASH_NONE vs SIGHASH_SINGLE (incl. in_idx == len(vout) -> 00*32 hash_outputs without IndexError!)
    _tx_sh = parse_raw_tx(b"\x01\x00\x00\x00\x02" + _base_vin_b + _base_vin_b + b"\x01" + _base_vout_b + b"\x00\x00\x00\x00")
    _sh_none = _assert_ok(compute_bip143_sighash, _tx_sh, 0, b"\x51", 1000, 0x02)
    _sh_sing0 = _assert_ok(compute_bip143_sighash, _tx_sh, 0, b"\x51", 1000, 0x03)
    _sh_sing1 = _assert_ok(compute_bip143_sighash, _tx_sh, 1, b"\x51", 1000, 0x03)
    assert _sh_none != _sh_sing0 and len(_sh_sing1) == 32
    _assert_returns(0, target_to_bits, 0)
    # Bech32 convertbits, locator host/port/URI exact boundaries & magnet x.pe / nostr TLV
    assert _bech32_convertbits([0x1F, 0x1C], 5, 8, pad=False) == [0xFF]  # bits=2 < 5, zero pad
    _assert_returns(None, _bech32_convertbits, [0x1F, 0x1D], 5, 8, pad=False)  # non-zero pad
    _assert_returns(None, _bech32_convertbits, [0], 5, 8, pad=False)  # bits==frombits (5>=5)
    assert _bech32_convertbits([0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], 5, 8, pad=False) == [0x08, 0, 0, 0, 0]  # exact bits==tobits
    assert is_public_locator_host("[::1") is False
    for _bad_auth in ("example.org:080", "example.org:abc", "example.org:\u0661\u0662"):
        _assert_returns((None, None), split_authority_host_port, _bad_auth)
    assert validate_https_uri("https://example.org/" + "a" * (512 - len("https://example.org/"))) is True
    assert validate_https_uri("https://example.org/" + "a" * (513 - len("https://example.org/"))) is False
    assert validate_locator_uri("future:" + "a" * (512 - len("future:"))) is True
    assert validate_locator_uri("future:" + "a" * (513 - len("future:"))) is False
    assert validate_locator_uri("sftp:no-slashes/path") is False
    assert validate_locator_uri("magnet:?xt=urn:btmh:1220" + "aa" * 32 + "&x.pe=1.2.3.4:80") is False
    assert validate_locator_uri("magnet:?xt=urn:btmh:1220" + "aa" * 32 + "&x.pe.1=1.2.3.4:80") is False
    assert validate_locator_uri("nostr:" + bech32_encode("nevent", b"\x00\x20" + b"\x11" * 32 + b"\x02")) is False
    assert validate_locator_uri("nostr:" + bech32_encode("nevent", b"\x00\x20" + b"\x11" * 32 + b"\x02\x00")) is False
    assert validate_locator_uri("nostr:" + bech32_encode("nevent", b"\x00\x20" + b"\x11" * 32 + b"\x02\x20" + b"\x22" * 32 + b"\x03\x04\x00\x00\x00\x01")) is True
    assert validate_locator_uri("nostr:" + bech32_encode("nevent", b"\x00\x20" + b"\x11" * 32 + b"\x04\x00")) is True

    # Official BIP-340 Test Vector 0
    sk0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
    pk0_exp = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    msg0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
    aux0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
    sig0_exp = (
        "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
        "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
    )
    assert xonly_pubkey(sk0) == pk0_exp, "BIP-340 pubkey mismatch"
    sig0 = schnorr_sign(msg0, sk0, aux0)
    assert sig0 == sig0_exp, f"BIP-340 sig mismatch: {sig0}"
    assert schnorr_verify(msg0, pk0_exp, sig0), "BIP-340 verify failed"

    # Official RFC 8032 §7.1 Ed25519 Test Vector 1 (empty message)
    ed_sk1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    ed_pk1_exp = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    ed_sig1_exp = (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed25519_pubkey(ed_sk1) == ed_pk1_exp, "RFC 8032 Ed25519 TV1 pubkey mismatch"
    assert ed25519_sign(b"", ed_sk1) == ed_sig1_exp, "RFC 8032 Ed25519 TV1 sig mismatch"
    assert ed25519_verify(b"", ed_pk1_exp, ed_sig1_exp), "RFC 8032 Ed25519 TV1 verify failed"

    # Official RFC 8032 §7.1 Ed25519 Test Vector 2 (message = 0x72)
    ed_sk2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    ed_pk2_exp = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    ed_sig2_exp = (
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert ed25519_pubkey(ed_sk2) == ed_pk2_exp, "RFC 8032 Ed25519 TV2 pubkey mismatch"
    assert ed25519_sign(b"\x72", ed_sk2) == ed_sig2_exp, "RFC 8032 Ed25519 TV2 sig mismatch"
    assert ed25519_verify(b"\x72", ed_pk2_exp, ed_sig2_exp), "RFC 8032 Ed25519 TV2 verify failed"

    # Strict Ed25519 negative checks (R3 B6 / W-11): all 8 small-order points & non-canonical encodings MUST reject
    small_order_hexes = [
        "0100000000000000000000000000000000000000000000000000000000000000",  # order 1 (identity)
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # order 2
        "0000000000000000000000000000000000000000000000000000000000000000",  # order 4
        "0000000000000000000000000000000000000000000000000000000000000080",  # order 4
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",  # order 8
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",  # order 8
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",  # order 8
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",  # order 8
    ]
    for spk in small_order_hexes:
        assert not is_valid_ed25519_pubkey(spk), f"Small-order Ed25519 key MUST reject: {spk}"
        # Classic forged signature with small-order A, small-order R, S = 0
        assert not ed25519_verify(b"test", spk, spk + "00" * 32), f"Small-order Ed25519 sig MUST reject: {spk}"
    # Non-canonical y >= p (y = p = 2^255 - 19 -> edff..7f)
    assert not is_valid_ed25519_pubkey("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")

    # BranchKeySpec m-of-n compilation self-test (Decision 6A-A2)
    p1 = compressed_pubkey(deterministic_privkey("bks-1"))
    p2 = compressed_pubkey(deterministic_privkey("bks-2"))
    p3 = compressed_pubkey(deterministic_privkey("bks-3"))
    p4 = compressed_pubkey(deterministic_privkey("bks-4"))
    p5 = compressed_pubkey(deterministic_privkey("bks-5"))
    bks_disp = {"m": 2, "pks": sorted([p1, p2, p3])}
    bks_arb = {"m": 2, "pks": sorted([p4, p5])}
    spk_e2, ws_e2 = compile_script_policy({"kind": "branch", "template": "either_of_2", "keys": canonical_branch_pair(bks_disp, p4)})
    assert len(spk_e2) == 34 and ws_e2 is not None and len(ws_e2) < 400
    spk_b2, ws_b2 = compile_script_policy({"kind": "branch", "template": "both_of_2", "keys": canonical_branch_pair(bks_disp, bks_arb)})
    assert len(spk_b2) == 34 and ws_b2 is not None and len(ws_b2) < 400
    # Unsorted pair MUST reject CHAIN_SCRIPT_UNSUPPORTED (Decision 4 / R3 Blocker #4)
    p_lo, p_hi = sorted([p1, p4])
    try:
        compile_script_policy({"kind": "branch", "template": "both_of_2", "keys": {"a": p_hi, "b": p_lo}})
        raise AssertionError("Unsorted both_of_2 MUST reject")
    except ValueError as exc:
        assert str(exc) == "CHAIN_SCRIPT_UNSUPPORTED"
    # Whole-tree WIRE_VALUE before WIRE_STRING (R3 Blocker #5)
    ok_vs, err_vs = jcs_validate(b'{"a":"\\t","b":null}')
    assert not ok_vs and err_vs == "WIRE_VALUE", f"Expected WIRE_VALUE before WIRE_STRING, got {err_vs}"
    spk_gp, ws_gp = compile_script_policy({
        "kind": "branch", "template": "guardian_slot_pending",
        "keys": {"disposer": bks_disp, "challenger": bks_arb, "guardian": compressed_pubkey(deterministic_privkey("bks-6"))},
        "delay_blocks": 16,
    })
    assert len(spk_gp) == 34 and ws_gp is not None and len(ws_gp) < 400
    # 1000-deep JSON MUST return WIRE_SIZE without RecursionError
    ok_d, err_d = jcs_validate((b'{"a":' * 1000) + b'1' + (b'}' * 1000))
    assert not ok_d and err_d == "WIRE_SIZE", f"Expected WIRE_SIZE on 1000-deep JSON, got {(ok_d, err_d)}"
    # Exact container depth 16 MUST pass; depth 17 MUST fail WIRE_SIZE
    ok_16, _ = jcs_validate((b'{"a":' * 16) + b'1' + (b'}' * 16))
    assert ok_16, "Container depth 16 MUST pass"
    ok_17, err_17 = jcs_validate((b'{"a":' * 17) + b'1' + (b'}' * 17))
    assert not ok_17 and err_17 == "WIRE_SIZE", f"Container depth 17 MUST fail WIRE_SIZE, got {(ok_17, err_17)}"
    # Leading-zero number MUST return WIRE_NUMBER; trailing whitespace MUST return WIRE_JSON
    ok_lz, err_lz = jcs_validate(b'{"a":01}')
    assert not ok_lz and err_lz == "WIRE_NUMBER", f"Leading zero expected WIRE_NUMBER, got {err_lz}"
    ok_tw, err_tw = jcs_validate(b'{"a":1}\n')
    assert not ok_tw and err_tw == "WIRE_JSON", f"Trailing newline expected WIRE_JSON, got {err_tw}"

    # Official RFC 6979 Appendix A.2.5 NIST P-256 SHA-256 test vector (low-S normalized + high-S rejected)
    rfc_p256_sk = bytes.fromhex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
    rfc_p256_pk_exp = "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    assert p256_compressed_pubkey(rfc_p256_sk) == rfc_p256_pk_exp, "RFC 6979 P-256 pubkey mismatch"
    rfc_h = sha256(b"sample")
    rfc_r = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
    rfc_high_s = "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
    rfc_low_s = f"{(_P256_N - int(rfc_high_s, 16)):064x}"
    assert p256_sign_low_s(rfc_h, rfc_p256_sk) == rfc_r + rfc_low_s, "RFC 6979 P-256 low-S sig mismatch"
    assert p256_verify_low_s(rfc_h, rfc_p256_pk_exp, rfc_r + rfc_low_s), "RFC 6979 P-256 low-S verify failed"
    assert not p256_verify_low_s(rfc_h, rfc_p256_pk_exp, rfc_r + rfc_high_s), "P-256 high-S signature MUST be rejected"

    # Official RIPEMD-160 test vector for "abc"
    assert ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", "RIPEMD-160 mismatch"

    # Clause commitment vector (SPEC-01 §5)
    salt = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    c_hash = clause_commit(salt, {"text": "Room inspection"})
    assert c_hash.startswith("b030a8a82ef79e9d"), f"clause_commit mismatch: {c_hash}"

    # v1.0.0-draft.11 primitives self-tests: target_id (excluding params), RFC 9162 checkpoints_root & peaks,
    # canonical Fixed-Depth-256 SMT (incl. sib != D[h-1]), consensus BIP-66 high-S ECDSA, and Namecoin retarget/AuxPoW
    tid1 = artifact_target_id({"scheme": "sha256", "digest": "11" * 32, "params": {"filename": "a.bin"}})
    tid2 = artifact_target_id({"scheme": "sha256", "digest": "11" * 32, "params": {"filename": "b.bin"}})
    assert tid1 == tid2, "target_id MUST ignore params"
    c_leaves = [ckpt_leaf(i + 1, sha256(f"cp-{i+1}".encode()).hex()) for i in range(7)]
    for sz in range(1, 8):
        sub = c_leaves[:sz]
        r_mth = rfc9162_mth(sub).hex()
        pks = rfc9162_peaks(sub)
        assert len(pks) == _popcount(sz) and rfc9162_root_from_peaks(pks, sz) == r_mth
        if sz < 7:
            assert rfc9162_append_leaf_to_peaks(pks, sz, c_leaves[sz]) == rfc9162_mth(c_leaves[: sz + 1]).hex()
        for m_i in range(sz):
            ip = rfc9162_inclusion_proof(sub, m_i)
            assert rfc9162_verify_inclusion(sub[m_i], m_i, sz, ip["hashes"], r_mth)
    kv_smt = {"act:" + ("aa" * 32) + "|*": "bb" * 32, "target:" + ("cc" * 32) + "|*": "dd" * 32}
    p_inc = smt_prove(kv_smt, "act:" + ("aa" * 32) + "|*")
    p_abs = smt_prove(kv_smt, "rel:" + ("ee" * 32) + "|*")
    assert smt_verify_proof(p_inc) and smt_verify_proof(p_abs)
    # Non-canonical SMT proof supplying D[h-1] for a 1-bit MUST reject (P1)!
    bad_bm = bytearray(bytes.fromhex(p_abs["bitmap_hex"]))
    for h_i in range(1, 257):
        d_i = 256 - h_i
        if smt_get_bit(bytes(bad_bm), d_i) == 0:
            bad_bm[d_i >> 3] |= 1 << (7 - (d_i & 7))
            # insert D[h_i - 1] at exact bottom-up position
            ins_at = sum(smt_get_bit(bytes(bad_bm), 256 - hh) for hh in range(1, h_i))
            bad_sibs = list(p_abs["siblings"])
            bad_sibs.insert(ins_at, SMT_DEFAULTS[h_i - 1].hex())
            assert not smt_verify_proof({**p_abs, "bitmap_hex": bytes(bad_bm).hex(), "siblings": bad_sibs})
            break
    # Consensus BIP-66 DER ECDSA MUST accept high-S (P0-CONS-1)
    sk_e = deterministic_privkey("bip66-high-s-test")
    pk_e = compressed_pubkey(sk_e)
    z_e = sha256(b"consensus-high-s")
    d_int = int.from_bytes(sk_e, "big")
    k_int = int.from_bytes(sha256(b"k-high-s"), "big") % (_N - 1) + 1
    pt_k = _point_mul(_G, k_int)
    assert pt_k is not None
    r_e = pt_k[0] % _N
    s_e = (pow(k_int, _N - 2, _N) * (int.from_bytes(z_e, "big") + r_e * d_int)) % _N
    if s_e <= _N // 2:
        s_e = _N - s_e  # force high-S
    def _der_u(v: int) -> bytes:
        b = v.to_bytes((v.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    der_body = _der_u(r_e) + _der_u(s_e)
    sig_high_s = b"\x30" + bytes([len(der_body)]) + der_body + b"\x01"
    ok_hs, sht_hs = secp256k1_ecdsa_verify_bip66(z_e, pk_e, sig_high_s)
    assert ok_hs and sht_hs == 0x01, "Consensus BIP-66 verifier MUST accept valid high-S ECDSA signature"
    assert compute_namecoin_next_bits(0x1D00FFFF, 1000, 1000 + 100, network="main") == target_to_bits(bits_to_target(0x1D00FFFF) // 4)
    assert compute_namecoin_next_bits(0x207FFFFF, 1000, 1000 + 100, network="regtest") == 0x207FFFFF
    # Real Namecoin Core nc28.0 mainnet archival retarget tuples (verified on synced mainnet node at height 853,134)
    assert namecoin_retarget_ancestor_height(18144, network="main") == 16128
    assert namecoin_retarget_ancestor_height(20160, network="main") == 18143
    assert namecoin_retarget_ancestor_height(733824, network="main") == 731807
    assert compute_namecoin_next_bits(0x1B00B269, 1318761208, 1319487998, network="main") == 0x1A6B32B1  # height 24192
    assert compute_namecoin_next_bits(0x1A385BFC, 1321247518, 1322148153, network="main") == 0x1A29F6AE  # height 30240
    assert compute_namecoin_next_bits(0x1705D999, 1723460218, 1724608760, network="main") == 0x17058E00  # height 733824
    # Linux FS_IOC_MEASURE_VERITY fsverity-sha256 exact empty-file digest
    assert fsverity_sha256_digest(b"") == "3d248ca542a24fc62d1c43b916eae5016878e2533c88238480b26128a1f1af95"
    # CAuxPow::check regtest parity: omitted fabe6d6d allowed iff root_offset <= 20, empty vout allowed in parent coinbase,
    # parent MUST NOT set IsAuxpow() and MUST NOT have chain_id == 1 under fStrictChainId
    _aux_hdr = struct.pack("<I", 0x00010104) + (b"\x00" * 32) + (b"\x11" * 32) + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    _aux_root_be = dsha256(_aux_hdr)[::-1]
    def _mk_cb_empty_vout(ss_b: bytes) -> bytes:
        return struct.pack("<I", 1) + b"\x01" + (b"\x00" * 32) + struct.pack("<I", 0xFFFFFFFF) + _encode_varint(len(ss_b)) + ss_b + struct.pack("<I", 0xFFFFFFFF) + b"\x00" + struct.pack("<I", 0)
    _cb_ok = _mk_cb_empty_vout(b"\x28" + _aux_root_be + struct.pack("<II", 1, 0))
    _cb_far = _mk_cb_empty_vout((b"\x00" * 21) + _aux_root_be + struct.pack("<II", 1, 0))
    def _mine_hdr(ver: int, mr_le: bytes) -> bytes:
        h = struct.pack("<I", ver) + (b"\x00" * 32) + mr_le + struct.pack("<III", 0, 0, 0)
        while int.from_bytes(dsha256(h), "little") > bits_to_target(0x207FFFFF):
            h = h[:-4] + struct.pack("<I", struct.unpack("<I", h[-4:])[0] + 1)
        return h
    _ph_ok = _mine_hdr(1, dsha256(_cb_ok))
    _ph_far = _mine_hdr(1, dsha256(_cb_far))
    _ph_bip320_bit8 = _mine_hdr(0x20000100, dsha256(_cb_ok))
    _ph_same_cid = _mine_hdr(0x00010002, dsha256(_cb_ok))
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {"chain_branch": [], "chain_merkle_nonce": 0, "chain_merkle_size": 1, "coinbase_branch": [], "parent_coinbase_hex": _cb_ok.hex(), "parent_header_hex": _ph_ok.hex()}, network="regtest")
    assert not verify_namecoin_auxpow(_aux_hdr.hex(), {"chain_branch": [], "chain_merkle_nonce": 0, "chain_merkle_size": 1, "coinbase_branch": [], "parent_coinbase_hex": _cb_far.hex(), "parent_header_hex": _ph_far.hex()}, network="regtest")
    assert not verify_namecoin_auxpow(_aux_hdr.hex(), {"chain_branch": [], "chain_merkle_nonce": 0, "chain_merkle_size": 1, "coinbase_branch": [], "parent_coinbase_hex": _cb_ok.hex(), "parent_header_hex": _ph_bip320_bit8.hex()}, network="regtest")
    assert not verify_namecoin_auxpow(_aux_hdr.hex(), {"chain_branch": [], "chain_merkle_nonce": 0, "chain_merkle_size": 1, "coinbase_branch": [], "parent_coinbase_hex": _cb_ok.hex(), "parent_header_hex": _ph_same_cid.hex()}, network="regtest")
    assert not verify_namecoin_header_pow(_ph_ok.hex(), network="regtest", height=10)  # missing chain_id=1 on non-legacy
    _hdr_badv2 = struct.pack("<I", 0x00010002) + (b"\x00" * 32) + dsha256(_cb_ok) + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    while int.from_bytes(dsha256(_hdr_badv2), "little") > bits_to_target(0x207FFFFF):
        _hdr_badv2 = _hdr_badv2[:-4] + struct.pack("<I", struct.unpack("<I", _hdr_badv2[-4:])[0] + 1)
    assert not verify_namecoin_header_pow(_hdr_badv2.hex(), network="regtest", height=10), "nc28.0 regtest rejects base version 2 (bad-version)"
    _hdr_nonaux = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + dsha256(_cb_ok) + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    while int.from_bytes(dsha256(_hdr_nonaux), "little") > bits_to_target(0x207FFFFF):
        _hdr_nonaux = _hdr_nonaux[:-4] + struct.pack("<I", struct.unpack("<I", _hdr_nonaux[-4:])[0] + 1)
    assert verify_namecoin_header_pow(_hdr_nonaux.hex(), network="regtest", height=10)
    # Genesis block (height=0, nVersion=1) MUST be accepted
    _hdr_gen = struct.pack("<I", 1) + (b"\x00" * 32) + dsha256(_cb_ok) + struct.pack("<III", 1296688602, 0x207FFFFF, 0)
    while int.from_bytes(dsha256(_hdr_gen), "little") > bits_to_target(0x207FFFFF):
        _hdr_gen = _hdr_gen[:-4] + struct.pack("<I", struct.unpack("<I", _hdr_gen[-4:])[0] + 1)
    assert verify_namecoin_header_pow(_hdr_gen.hex(), network="regtest", height=0)
    # P2A & witness v1 recognition + P2WSH multisig decoder + JCS edge cases
    assert is_witness_program_script(bytes.fromhex("51024e73"))
    assert is_witness_program_script(bytes.fromhex("5120" + "11" * 32))
    _ms_pol = {"kind": "multisig", "m": 2, "pks": sorted([p1, p2, p3])}
    _, _ms_ws = compile_script_policy(_ms_pol)
    assert _ms_ws is not None and parse_p2wsh_multisig_script(_ms_ws) == _ms_pol
    assert jcs_validate(b'{"a":1.}') == (False, "WIRE_NUMBER")
    assert jcs_validate(b'{"a":.5}') == (False, "WIRE_NUMBER")
    assert jcs_validate(b'{"a":-.5}') == (False, "WIRE_NUMBER")
    assert jcs_validate(b'{"a":NaN}') == (False, "WIRE_JSON")
    assert jcs_validate(b'{"a":Infinity}') == (False, "WIRE_JSON")
    assert jcs_validate(('{"a":0\u0661}').encode("utf-8")) == (False, "WIRE_JSON")
    assert jcs_validate(('{"a":' + "9" * 5000 + '}').encode("utf-8")) == (False, "WIRE_NUMBER")
    assert jcs_validate(b'{"text":"line1\\nline2"}') == (False, "WIRE_STRING")
    assert jcs_validate(b'{"text":"line1\\nline2"}', allow_lf_paths=CLAUSE_LF_PATHS)[0] is True
    # draft.13: loc_type 0x03 (ipfs_cidv1_dag_pb) & 0x04 (bt_v2_private) + SLSC ignored by SLNK + salted Merkle cross-set domain separation
    _ptr32 = sha256(b"d13-ptr").hex()
    _f03 = encode_opreturn(0x09, sha256(b"d13-c").hex(), 0x03, _ptr32)
    _f04 = encode_opreturn(0x14, sha256(b"d13-c").hex(), 0x04, _ptr32)
    assert len(_f03) == 74 and decode_opreturn(_f03)["loc_type"] == "0x03"
    assert len(_f04) == 74 and decode_opreturn(_f04)["loc_type"] == "0x04"
    assert not is_slnk_opreturn(b"\x6a\x05SLSC\x01\x01\x00"), "SLSC prefix MUST be ignored by SLNK verifiers"
    _ae = {"key": xonly_pubkey(sk0), "label": "k1", "network": "main", "owner": "id/a", "salt": _ptr32, "seal": {"script_policy": {"kind": "key", "pk": p1}, "txid": _ptr32, "vout": 0}, "type": "seallink-auth-entry/1"}
    _de = {**_ae, "ceiling": 1, "presence": "none", "type": "seallink-device-entry/1"}
    _ce = {"network": "main", "owner": "id/a", "salt": _ptr32, "seq": 1, "statement_content_addr": _ptr32, "statement_id": _ptr32, "statement_kind": "profile-section", "type": "seallink-cert-entry/1"}
    _me = {"name": "id/bob", "network": "main", "owner": "id/org", "owner_policy": {"kind": "key", "pk": p1}, "registration": {"txid": _ptr32, "vout": 0}, "salt": _ptr32, "seal": {"script_policy": {"kind": "key", "pk": p2}, "txid": _ptr32, "vout": 1}, "type": "seallink-member-entry/1"}
    _sm_seed = sha256(b"self-test-mask-seed")
    _mr_a, _pr_a = build_salted_set_merkle([_ae], depth=16, mask_seed=_sm_seed)
    _mr_d, _pr_d = build_salted_set_merkle([_de], depth=16, mask_seed=_sm_seed)
    _mr_c, _pr_c = build_salted_set_merkle([_ce], depth=20, mask_seed=_sm_seed)
    _mr_m, _pr_m = build_salted_set_merkle([_me], depth=34, mask_seed=_sm_seed)
    _mr_empty, _pr_empty = build_salted_set_merkle([], depth=16, mask_seed=_sm_seed)
    assert _mr_empty == salted_set_empty_mask(_sm_seed, 16, 0).hex() and _pr_empty == {}
    assert (
        _mr_a != _mr_d
        and len(_pr_a[signing_digest(_ae).hex()]["steps"]) == 16
        and len(_pr_d[signing_digest(_de).hex()]["steps"]) == 16
        and len(_pr_c[signing_digest(_ce).hex()]["steps"]) == 20
        and len(_pr_m[signing_digest(_me).hex()]["steps"]) == 34
        and verify_merkle_proof(_pr_a[signing_digest(_ae).hex()], max_steps=16)
        and verify_merkle_proof(_pr_d[signing_digest(_de).hex()], max_steps=16)
        and verify_merkle_proof(_pr_c[signing_digest(_ce).hex()], max_steps=20)
        and verify_merkle_proof(_pr_m[signing_digest(_me).hex()], max_steps=34)
    )
    # draft.16: 103B SSHSIG + strict webauthn-fido2 (UP=1/AT=0/ED CBOR/I-JSON/origin/rp_id/DER->low-S) + canonical x25519 + strict hash_eq + 0x15..0x1f forward_only
    _ed_s = deterministic_ed25519_seed("self-test-hw-ed")
    _p256_s = deterministic_p256_privkey("self-test-hw-p256")
    _hw_payload = {"arguments": {"scope": "all"}, "command": "keyholder-halt", "exp": 200, "genesis": _ptr32, "iat": 100, "level": 2, "network": "main", "nonce": _ptr32, "owner": "id/a", "target_executor": "id/h", "type": "seallink-owner-command/1"}
    assert len(sshsig_preimage(signing_digest(_hw_payload))) == 103
    _env_ssh = sign_envelope(_hw_payload, [_ed_s], alg="ssh-ed25519")
    assert verify_envelope_signatures(_env_ssh) == (True, "OK")
    assert not check_signature_set_presence(_env_ssh["signatures"], "up")
    _env_f2_es = sign_envelope(_hw_payload, [_p256_s], alg="fido2-es256", rp_id="seallink.local", fido2_flags=0x05)
    assert verify_envelope_signatures(_env_f2_es) == (True, "OK")
    assert check_signature_set_presence(_env_f2_es["signatures"], "uv")
    _env_f2_ed_up = sign_envelope(_hw_payload, [_ed_s], alg="fido2-eddsa", rp_id="seallink.local", fido2_flags=0x01)
    assert verify_envelope_signatures(_env_f2_ed_up) == (True, "OK")
    assert check_signature_set_presence(_env_f2_ed_up["signatures"], "up")
    assert not check_signature_set_presence(_env_f2_ed_up["signatures"], "uv")
    # Strict FIDO2 negative checks: UP=0, AT=1, ED=0 trailing bytes, ED=1 valid/bad CBOR, origin bypass
    _env_f2_up0 = sign_envelope(_hw_payload, [_ed_s], alg="fido2-eddsa", rp_id="seallink.local", fido2_flags=0x00)
    assert verify_envelope_signatures(_env_f2_up0) == (False, "WIRE_SIGNATURE")
    _env_f2_at1 = sign_envelope(_hw_payload, [_ed_s], alg="fido2-eddsa", rp_id="seallink.local", fido2_flags=0x41)
    assert verify_envelope_signatures(_env_f2_at1) == (False, "WIRE_SIGNATURE")
    _env_f2_trail = sign_envelope(_hw_payload, [_ed_s], alg="fido2-eddsa", rp_id="seallink.local", fido2_flags=0x01, extensions_cbor=b"\xa0")
    assert verify_envelope_signatures(_env_f2_trail) == (False, "WIRE_SIGNATURE")
    _env_f2_ed_ok = sign_envelope(_hw_payload, [_ed_s], alg="fido2-eddsa", rp_id="seallink.local", fido2_flags=0x81, extensions_cbor=b"\xa1\x64cred\xf5")
    assert verify_envelope_signatures(_env_f2_ed_ok) == (True, "OK")
    _env_f2_ed_bad = sign_envelope(_hw_payload, [_ed_s], alg="fido2-eddsa", rp_id="seallink.local", fido2_flags=0x81, extensions_cbor=b"\x01")
    assert verify_envelope_signatures(_env_f2_ed_bad) == (False, "WIRE_SIGNATURE")
    _env_f2_http = sign_envelope(_hw_payload, [_ed_s], alg="fido2-eddsa", rp_id="seallink.local", origin="http://evil.com", fido2_flags=0x01)
    assert verify_envelope_signatures(_env_f2_http) == (False, "WIRE_SIGNATURE")
    # WebAuthn P-256 DER -> raw low-S normalization
    _der_high_body = _der_u(int(rfc_r, 16)) + _der_u(int(rfc_high_s, 16))
    _der_high_sig = b"\x30" + bytes([len(_der_high_body)]) + _der_high_body
    assert p256_der_to_raw_low_s(_der_high_sig) == rfc_r + rfc_low_s
    # Strict X25519 canonical check (reject bit-255 set and u == 2^255 - 19)
    assert not is_valid_x25519_pubkey("00" * 32) and is_valid_x25519_pubkey("09" + "00" * 31)
    assert not is_valid_x25519_pubkey("09" + "00" * 30 + "80")
    assert not is_valid_x25519_pubkey("ed" + "ff" * 30 + "7f")
    # Strict hash_eq (preimage only, never literal hex)
    _h_hello = sha256(b"hello").hex()
    # Untyped legacy predicates can compare decimal strings to integers.
    # An explicit JSON type always takes precedence over that conversion.
    for typed_pred in ({"eq": "10"}, {"in": ["10", "11"]}, {"not_in": ["12"]}):
        assert match_predicate(typed_pred, "10", arg_type="string")
        assert not match_predicate(typed_pred, 10, arg_type="string")
        assert match_predicate(typed_pred, 10, arg_type="uint53")
    assert match_predicate({"eq": True}, True, arg_type="boolean")
    assert not match_predicate({"eq": "1"}, 1, arg_type="boolean")
    assert not match_predicate({"eq": True}, True, arg_type="uint53")
    assert not match_predicate({"eq": "1"}, "1", arg_type="uint53")
    assert not match_predicate({"eq": "1"}, "1", arg_type="other")
    for number in (0, MAX_UINT53):
        assert match_predicate({"eq": str(number)}, number, arg_type="uint53")
    for number in (-1, MAX_UINT53 + 1):
        assert not argument_type_matches(number, "uint53")
    assert match_predicate({"hash_eq": _h_hello}, "hello")
    assert not match_predicate({"hash_eq": _h_hello}, _h_hello)
    # 0x15..0x1f all forward_only (Q6)
    assert decode_opreturn_with_criticality(b"\x6a\x05SLNK\x1f\x01\x00")["critical_scope"] == "forward_only"

    # ========================================================================
    # Comprehensive negative-path, refusal-code & exact-boundary self-tests
    # ========================================================================
    def _expect_ve(code: str, fn: Any, *a: Any, **kw: Any) -> None:
        try:
            fn(*a, **kw)
            raise AssertionError(f"Expected ValueError({code!r})")
        except ValueError as exc:
            assert str(exc) == code, f"Expected ValueError({code!r}), got {exc!r}"

    def _expect_any_ve(fn: Any, *a: Any, **kw: Any) -> None:
        try:
            fn(*a, **kw)
            raise AssertionError("Expected ValueError")
        except ValueError:
            pass

    # 1. Pure-math range/PoW/low-S helpers + guardian_approval_digest bounds
    assert _in_field(0, 5) and _in_field(4, 5) and not _in_field(-1, 5) and not _in_field(5, 5)
    assert _in_scalar_range(1, 1, 5) and _in_scalar_range(5, 1, 5) and not _in_scalar_range(0, 1, 5) and not _in_scalar_range(6, 1, 5)
    assert _p256_normalize_low_s(_P256_HALF_N) == _P256_HALF_N
    assert _p256_normalize_low_s(_P256_HALF_N + 1) == _P256_N - (_P256_HALF_N + 1)
    assert _pow_meets_target(100, 100) and not _pow_meets_target(101, 100)
    assert len(guardian_approval_digest({"type": "seallink-grant/1"}, 1, "id/g")) == 32
    assert len(guardian_approval_digest({"type": "seallink-grant/1"}, 8, "id/g")) == 32
    _expect_any_ve(guardian_approval_digest, {"type": "seallink-grant/1"}, 0, "id/g")
    _expect_any_ve(guardian_approval_digest, {"type": "seallink-grant/1"}, 9, "id/g")

    # 2. JCS / string / depth / number boundaries
    assert not _path_allows_lf(None, ("text",))
    assert _validate_string(" ", False) and not _validate_string("\x1f", False)
    assert _validate_string("\x7e", False) and not _validate_string("\x7f", False)
    assert not _validate_string("\x9f", False) and _validate_string("\xa0", False)
    assert _validate_string("\ud7ff", False) and not _validate_string("\ud800", False)
    assert not _validate_string("\udfff", False) and _validate_string("\ue000", False)
    assert _jcs_serialize(0) == "0" and _jcs_serialize(MAX_UINT53) == MAX_UINT53_STR
    _expect_ve("WIRE_VALUE", _jcs_serialize, None)
    _expect_ve("WIRE_NUMBER", _jcs_serialize, -1)
    _expect_ve("WIRE_NUMBER", _jcs_serialize, MAX_UINT53 + 1)
    _expect_ve("WIRE_NUMBER", _jcs_serialize, 1.5)
    _expect_ve("WIRE_STRING", _jcs_serialize, "\x00")
    _l16: Any = 1
    for _ in range(16):
        _l16 = [_l16]
    assert _jcs_serialize(_l16).startswith("[" * 16)
    _expect_ve("WIRE_SIZE", _jcs_serialize, [_l16])
    _d16: Any = 1
    for _ in range(16):
        _d16 = {"a": _d16}
    assert _jcs_serialize(_d16).startswith('{"a":' * 16)
    _expect_ve("WIRE_SIZE", _jcs_serialize, {"a": _d16})
    _expect_ve("WIRE_STRING", _jcs_serialize, {"\x00": 1})
    _expect_ve("WIRE_VALUE", _jcs_serialize, object())
    _expect_ve("WIRE_JSON", jcs_encode, [])
    assert _scan_container_depth("}") == (0, False)
    assert _scan_container_depth("{}") == (1, True)
    assert not _is_malformed_number_error("abc", -1)
    assert not _is_malformed_number_error("abc", 3)
    assert _is_malformed_number_error("+1", 0) and _is_malformed_number_error("1.", 1)
    assert _is_malformed_number_error("01", 1) and _is_malformed_number_error("-01", 2)
    assert _is_malformed_number_error("-.5", 0) and _is_malformed_number_error("1e+", 1)
    assert not _is_malformed_number_error("1e+2", 0)
    assert jcs_validate(b'{"a":1}', max_bytes=7)[0] is True
    assert jcs_validate(b'{"a":1}', max_bytes=6) == (False, "WIRE_SIZE")
    assert jcs_validate(b"\xef\xbb\xbf{}") == (False, "WIRE_JSON")
    assert jcs_validate(b"\xff") == (False, "WIRE_JSON")
    assert jcs_validate(b"[]") == (False, "WIRE_JSON")
    assert jcs_validate(b'{"a":0}')[0] is True
    assert jcs_validate(('{"a":' + MAX_UINT53_STR + '}').encode())[0] is True
    assert jcs_validate(('{"a":' + str(MAX_UINT53 + 1) + '}').encode()) == (False, "WIRE_NUMBER")
    assert jcs_validate(('{"a":' + "1" * 17 + '}').encode()) == (False, "WIRE_NUMBER")

    # 3. Curves & signature verifiers (secp256k1, Ed25519, X25519, P-256, SSHSIG)
    assert not is_valid_xonly_pubkey("aa") and not is_valid_xonly_pubkey("A" * 64) and not is_valid_xonly_pubkey("g" * 64)
    assert not is_valid_compressed_pubkey("02" + "aa") and not is_valid_compressed_pubkey("04" + "00" * 32)
    assert not is_valid_compressed_pubkey("02" + "g" * 64)
    def _assert_ok(fn: Any, *a: Any, **kw: Any) -> Any:
        try:
            return fn(*a, **kw)
        except Exception as exc:
            raise AssertionError(f"Expected success from {fn.__name__}, got {type(exc).__name__}: {exc}") from exc

    _sk_one = (1).to_bytes(32, "big")
    _sk_n1 = (_N - 1).to_bytes(32, "big")
    assert len(_assert_ok(schnorr_sign, msg0, _sk_one, aux0)) == 128 and len(_assert_ok(schnorr_sign, msg0, _sk_n1, aux0)) == 128
    _expect_any_ve(schnorr_sign, msg0, (_N + 1).to_bytes(32, "big"), aux0)
    _expect_any_ve(schnorr_sign, msg0, (0).to_bytes(32, "big"), aux0)
    _expect_any_ve(schnorr_sign, msg0, _N.to_bytes(32, "big"), aux0)
    assert not schnorr_verify(b"\x00" * 31, pk0_exp, sig0)
    assert not schnorr_verify(msg0, pk0_exp.upper(), sig0)
    assert not schnorr_verify(msg0, "g" * 64, sig0)
    assert not schnorr_verify(msg0, "00" * 32, sig0)  # x=0 off-curve
    assert not schnorr_verify(msg0, pk0_exp, _P.to_bytes(32, "big").hex() + "00" * 32)
    assert not schnorr_verify(msg0, pk0_exp, "00" * 32 + _N.to_bytes(32, "big").hex())
    assert is_valid_rp_id("a.b") and not is_valid_rp_id("ab")
    _rp253 = ".".join(["a" * 62] * 4) + ".ab"  # 62*4 + 3 + 3 = 254 -> trim to 253
    _rp253 = ("a" * 61 + ".") * 4 + "a" * 5
    assert len(_rp253) == 253 and is_valid_rp_id(_rp253) and not is_valid_rp_id(_rp253 + "a")
    assert not is_valid_ed25519_pubkey("aa") and not is_valid_ed25519_pubkey("g" * 64)
    assert not ed25519_verify(b"", "aa", ed_sig1_exp)
    assert not ed25519_verify(b"", ed_pk1_exp.upper(), ed_sig1_exp)
    assert not ed25519_verify(b"", "g" * 64, ed_sig1_exp)
    assert not ed25519_verify(b"", ed_pk1_exp, ed_sig1_exp[:64] + _ED_L.to_bytes(32, "little").hex())
    assert not is_valid_x25519_pubkey("aa") and not is_valid_x25519_pubkey("g" * 64)
    assert not is_valid_x25519_pubkey(_ED_P.to_bytes(32, "little").hex())
    assert not is_valid_p256_compressed_pubkey("02" + f"{_P256_P:064x}")
    assert len(_assert_ok(p256_compressed_pubkey, (1).to_bytes(32, "big"))) == 66
    assert len(_assert_ok(p256_compressed_pubkey, (_P256_N - 1).to_bytes(32, "big"))) == 66
    _expect_any_ve(p256_compressed_pubkey, (_P256_N + 1).to_bytes(32, "big"))
    _expect_any_ve(p256_compressed_pubkey, (0).to_bytes(32, "big"))
    _expect_any_ve(p256_compressed_pubkey, _P256_N.to_bytes(32, "big"))
    assert len(_assert_ok(p256_sign_low_s, rfc_h, (1).to_bytes(32, "big"))) == 128
    assert len(_assert_ok(p256_sign_low_s, rfc_h, (_P256_N - 1).to_bytes(32, "big"))) == 128
    _expect_any_ve(p256_sign_low_s, rfc_h, (_P256_N + 1).to_bytes(32, "big"))
    _expect_any_ve(p256_sign_low_s, rfc_h, (0).to_bytes(32, "big"))
    _expect_any_ve(p256_sign_low_s, rfc_h, _P256_N.to_bytes(32, "big"))
    assert not p256_verify_low_s(b"\x00" * 31, rfc_p256_pk_exp, rfc_r + rfc_low_s)
    assert not p256_verify_low_s(rfc_h, rfc_p256_pk_exp.upper(), rfc_r + rfc_low_s)
    assert not p256_verify_low_s(rfc_h, "02" + f"{_P256_P:064x}", rfc_r + rfc_low_s)
    assert not p256_verify_low_s(rfc_h, rfc_p256_pk_exp, "g" * 128)
    assert p256_der_to_raw_low_s(b"\x30\x06\x02\x01\x01\x02\x01\x01") == ("00" * 31 + "01") * 2
    assert p256_der_to_raw_low_s(b"\x30" + bytes([len(_der_u(_P256_N - 1) + _der_u(1))]) + _der_u(_P256_N - 1) + _der_u(1)).startswith(f"{_P256_N - 1:064x}")
    _expect_any_ve(p256_der_to_raw_low_s, b"\x30\x05\x02\x01\x01\x02\x00")
    _expect_any_ve(p256_der_to_raw_low_s, b"\x30\x06\x02\x01\x00\x02\x01\x01")
    _expect_any_ve(p256_der_to_raw_low_s, b"\x30" + bytes([len(_der_u(_P256_N) + _der_u(1))]) + _der_u(_P256_N) + _der_u(1))
    _expect_any_ve(p256_der_to_raw_low_s, b"\x30\x07\x02\x02\x00\x01\x02\x01\x01")
    _expect_any_ve(p256_der_to_raw_low_s, b"\x30\x07\x02\x01\x01\x02\x02\x01")  # truncated 2nd int
    _expect_any_ve(p256_der_to_raw_low_s, b"\x30\x06\x02\x04\x01\x01\x01\x01")  # missing 2nd tag
    assert not ssh_ed25519_verify(b"\x00" * 31, ed_pk1_exp, ed_sig1_exp)

    # 4. CBOR, FIDO2 origin/length/presence, verify_signature_set, verify_envelope_signatures
    assert _cbor_consume_item(b"\x17", 0, 0) == 1
    assert _cbor_consume_item(b"\xa0", 0, 15) == 1 and _cbor_consume_item(b"\xa0", 0, 16) is None
    assert _cbor_consume_item(b"\x80", 0, 15) == 1 and _cbor_consume_item(b"\x80", 0, 16) is None
    assert _cbor_consume_item(b"\xc0\x60", 0, 15) == 2 and _cbor_consume_item(b"\xc0\x60", 0, 16) is None
    assert _cbor_consume_item(b"", 0, 0) is None
    assert _cbor_consume_item(b"\x18\x20", 0) == 2 and _cbor_consume_item(b"\x18", 0) is None
    assert _cbor_consume_item(b"\x19\x01\x00", 0) == 3 and _cbor_consume_item(b"\x19\x01", 0) is None
    assert _cbor_consume_item(b"\x1a\x00\x01\x00\x00", 0) == 5 and _cbor_consume_item(b"\x1a\x00\x01", 0) is None
    assert _cbor_consume_item(b"\x1b\x00\x00\x00\x01\x00\x00\x00\x00", 0) == 9 and _cbor_consume_item(b"\x1b" + b"\x00" * 7, 0) is None
    assert _cbor_consume_item(b"\x1b" + b"\x00" * 8, 0) is None  # non-canonical 8-byte 0
    assert _cbor_consume_item(b"\x18\x17", 0) is None and _cbor_consume_item(b"\x18\x18", 0) == 2
    assert _cbor_consume_item(b"\x19\x00\xff", 0) is None and _cbor_consume_item(b"\x1a\x00\x00\xff\xff", 0) is None
    assert _cbor_consume_item(b"\x1b\x00\x00\x00\x00\xff\xff\xff\xff", 0) is None
    assert _cbor_consume_item(b"\x42ab", 0) == 3 and _cbor_consume_item(b"\x42a", 0) is None
    assert _cbor_consume_item(b"\x62ab", 0) == 3 and _cbor_consume_item(b"\x62a", 0) is None
    assert _cbor_consume_item(b"\x82\x01\x02", 0) == 3 and _cbor_consume_item(b"\x83\x01\x02", 0) is None
    assert _cbor_consume_item(b"\xa1\x01\x02", 0) == 3 and _cbor_consume_item(b"\xa2\x01\x02", 0) is None
    assert _cbor_consume_item(b"\xf8\x20", 0) == 2 and _cbor_consume_item(b"\xf8\x1f", 0) is None
    assert not _fido2_origin_matches_rp_id("https://a.b", "b")
    assert not _fido2_origin_matches_rp_id("https://a.b:1:2", "a.b")
    assert not _fido2_origin_matches_rp_id("https://a.b:01", "a.b")
    assert not _fido2_origin_matches_rp_id("https://a.b:0", "a.b")
    assert not _fido2_origin_matches_rp_id("https://a.b:65536", "a.b")
    assert _fido2_origin_matches_rp_id("https://a.b:1", "a.b")
    assert _fido2_origin_matches_rp_id("https://a.b:65535", "a.b")
    assert not _fido2_origin_matches_rp_id("https://x..a.b", "a.b")
    _f2_e0 = _env_f2_ed_up["signatures"]["sigs"][0]
    _f2_d0 = signing_digest(_hw_payload)
    _f2_ext_max = b"\xa1\x61a\x59" + struct.pack(">H", 981) + (b"x" * 981)  # 37 + 987 = 1024B = 2048 hex
    _env_f2_max_ad = sign_envelope(_hw_payload, [_ed_s], alg="fido2-eddsa", rp_id="seallink.local", fido2_flags=0x81, extensions_cbor=_f2_ext_max)
    _f2_e_max = _env_f2_max_ad["signatures"]["sigs"][0]
    assert len(_f2_e_max["authenticator_data_hex"]) == 2048
    assert fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e_max["pk"], _f2_e_max["sig"], _f2_e_max["authenticator_data_hex"], _f2_e_max["client_data_hex"], "seallink.local")[0]
    assert not fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e0["pk"], _f2_e0["sig"], _f2_e0["authenticator_data_hex"][:-2], _f2_e0["client_data_hex"], "seallink.local")[0]
    assert not fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e_max["pk"], _f2_e_max["sig"], _f2_e_max["authenticator_data_hex"] + "00", _f2_e_max["client_data_hex"], "seallink.local")[0]
    assert not fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e0["pk"], _f2_e0["sig"], _f2_e0["authenticator_data_hex"], "7b7d", "seallink.local")[0]
    assert not fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e0["pk"], _f2_e0["sig"], _f2_e0["authenticator_data_hex"], "7b", "seallink.local")[0]
    _cd_pad = json.dumps({"type": "webauthn.get", "challenge": base64url_nopad(_f2_d0), "origin": "https://seallink.local", "pad": "x" * 1924}, separators=(",", ":")).encode()
    assert len(_cd_pad.hex()) == 4096
    _ad_37 = bytes.fromhex(_f2_e0["authenticator_data_hex"])
    _sig_4096 = ed25519_sign(_ad_37 + sha256(_cd_pad), _ed_s)
    assert fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e0["pk"], _sig_4096, _ad_37.hex(), _cd_pad.hex(), "seallink.local")[0]
    assert not fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e0["pk"], _sig_4096, _ad_37.hex(), _cd_pad.hex() + "20", "seallink.local")[0]
    assert not check_signature_set_presence({}, "bad")
    assert not check_signature_set_presence({"policy": {"alg": "bip340"}, "sigs": []}, "up")
    assert not check_signature_set_presence({"policy": {"alg": "fido2-eddsa"}, "sigs": [{"authenticator_data_hex": "00" * 36}]}, "up")
    assert check_signature_set_presence({"policy": {"alg": "fido2-eddsa"}, "sigs": [{"authenticator_data_hex": "00" * 32 + "01" + "00" * 4}]}, "up")
    assert not check_signature_set_presence({"policy": {"alg": "fido2-eddsa"}, "sigs": [{"authenticator_data_hex": "zz" * 37}]}, "up")
    _pks32 = sorted(xonly_pubkey(deterministic_privkey(f"st-k-{i}")) for i in range(32))
    _pks33 = sorted(xonly_pubkey(deterministic_privkey(f"st-k-{i}")) for i in range(33))
    _sk_s1 = deterministic_privkey("st-k-0")
    _pk_s1 = xonly_pubkey(_sk_s1)
    _ss_ok = {"policy": {"m": 1, "pks": [_pk_s1]}, "sigs": [{"pk": _pk_s1, "sig": schnorr_sign(msg0, _sk_s1)}]}
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": _pks32}, "sigs": [{"pk": _pk_s1, "sig": schnorr_sign(msg0, _sk_s1)}]}) == (True, "OK")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": _pks33}, "sigs": [{"pk": _pk_s1, "sig": schnorr_sign(msg0, _sk_s1)}]}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": "bad", "sigs": []}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [_pk_s1], "x": 1}, "sigs": []}) == (False, "WIRE_MEMBER")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [_pk_s1], "alg": "bogus"}, "sigs": []}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [ed_pk1_exp], "alg": "fido2-eddsa", "rp_id": "bad"}, "sigs": []}) == (False, "WIRE_MEMBER")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [_pk_s1], "rp_id": "a.b"}, "sigs": []}) == (False, "WIRE_MEMBER")
    assert verify_signature_set(msg0, {"policy": {"m": True, "pks": [_pk_s1]}, "sigs": []}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 0, "pks": [_pk_s1]}, "sigs": []}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 2, "pks": [_pk_s1]}, "sigs": []}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [_pks32[1], _pks32[0]]}, "sigs": []}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [_pk_s1]}, "sigs": "bad"}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, _ss_ok, required_presence="up") == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [_pk_s1]}, "sigs": ["bad"]}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [_pk_s1]}, "sigs": [{"pk": _pk_s1, "sig": 123}]}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [_pk_s1]}, "sigs": [{"pk": _pk_s1, "sig": schnorr_sign(msg0, _sk_s1)}, {"pk": _pk_s1, "sig": schnorr_sign(msg0, _sk_s1)}]}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 2, "pks": _pks32[:2]}, "sigs": [{"pk": _pks32[0], "sig": schnorr_sign(msg0, _sk_s1)}]}) == (False, "WIRE_SIGNATURE")
    assert verify_envelope_signatures({}) == (False, "WIRE_MEMBER")
    assert verify_envelope_signatures({"payload": {"type": "seallink-grant/1"}}) == (False, "WIRE_MEMBER")
    assert verify_envelope_signatures({"payload": {"type": "seallink-card/1"}, "guardian_approvals": []}) == (False, "WIRE_MEMBER")
    assert verify_envelope_signatures({"payload": {"type": "seallink-grant/1"}, "guardian_approvals": []}) == (False, "WIRE_SIGNATURE")
    assert verify_envelope_signatures({"payload": {"type": "seallink-grant/1"}, "guardian_approvals": ["bad"]}) == (False, "WIRE_SIGNATURE")
    assert verify_envelope_signatures({"payload": {"type": "seallink-grant/1"}, "guardian_approvals": [{"slot": 0, "guardian_name": "id/g"}]}) == (False, "WIRE_SIGNATURE")
    assert verify_envelope_signatures({"payload": {"type": "seallink-grant/1"}, "guardian_approvals": [{"slot": 9, "guardian_name": "id/g"}]}) == (False, "WIRE_SIGNATURE")
    assert verify_envelope_signatures({"payload": {"type": "seallink-grant/1"}, "guardian_approvals": [{"slot": 1, "guardian_name": ""}]}) == (False, "WIRE_SIGNATURE")
    _g8_env = sign_guardian_envelope({"type": "seallink-grant/1"}, [{"slot": i, "revision": 1, "guardian_name": f"id/g{i}", "signers": [sk0]} for i in range(1, 9)])
    assert verify_envelope_signatures(_g8_env) == (True, "OK")
    assert verify_envelope_signatures({"payload": {"type": "seallink-grant/1"}, "guardian_approvals": _g8_env["guardian_approvals"] + [{"slot": 8, "guardian_name": "id/g9"}]}) == (False, "WIRE_SIGNATURE")
    assert verify_envelope_signatures({"payload": {"type": "seallink-grant/1"}, "guardian_approvals": [_g8_env["guardian_approvals"][0], _g8_env["guardian_approvals"][0]]}) == (False, "WIRE_SIGNATURE")

    # 5. Scripts, BranchKeySpec, Namecoin prefixes, SLNK framing, Merkle & salted sets
    assert not cast_to_bool(b"") and not cast_to_bool(b"\x00\x80") and not cast_to_bool(b"\x00\x00") and cast_to_bool(b"\x01")
    assert not is_valid_branch_key_spec(123)
    assert not is_valid_branch_key_spec({"m": True, "pks": [p1, p2]})
    assert not is_valid_branch_key_spec({"m": 1, "pks": [p1]})
    assert is_valid_branch_key_spec({"m": 1, "pks": sorted([p1, p2])})
    assert is_valid_branch_key_spec({"m": 5, "pks": sorted([p1, p2, p3, p4, p5])})
    assert not is_valid_branch_key_spec({"m": 0, "pks": sorted([p1, p2])})
    assert not is_valid_branch_key_spec({"m": 3, "pks": sorted([p1, p2])})
    _p6 = compressed_pubkey(deterministic_privkey("bks-6"))
    assert not is_valid_branch_key_spec({"m": 2, "pks": sorted([p1, p2, p3, p4, p5, _p6])})
    assert not is_valid_branch_key_spec({"m": 1, "pks": ["bad", p1]})
    assert len(_push_data(b"x" * 0x4B)) == 0x4C and _push_data(b"x" * 0x4C)[:2] == b"\x4c\x4c"
    assert _push_data(b"x" * 0xFF)[:2] == b"\x4c\xff" and _push_data(b"x" * 0x100)[:3] == b"\x4d\x00\x01"
    assert len(_push_data(b"x" * 0xFFFF)) == 0xFFFF + 3
    _expect_any_ve(_push_data, b"x" * 0x10000)
    assert encode_script_int(0) == b"\x00" and encode_script_int(1) == b"\x51" and encode_script_int(16) == b"\x60"
    assert encode_script_int(17) == b"\x01\x11" and encode_script_int(-1) == b"\x01\x81"
    assert not is_witness_program_script(b"\x00\x01\x00") and is_witness_program_script(b"\x00\x02\x00\x00")
    assert is_witness_program_script(b"\x60\x28" + b"\x00" * 40) and not is_witness_program_script(b"\x61\x28" + b"\x00" * 40)
    assert not is_witness_program_script(b"\x00\x29" + b"\x00" * 41) and not is_witness_program_script(b"\x50\x02\x00\x00")
    assert parse_p2wsh_multisig_script(b"\x51" + b"\x21" + bytes.fromhex(p1) + b"\x51\xae") == {"kind": "multisig", "m": 1, "pks": [p1]}
    assert parse_p2wsh_multisig_script(b"\x00" * 36) is None
    _pks15 = sorted(compressed_pubkey(deterministic_privkey(f"ms15-{i}")) for i in range(15))
    _, _ws15 = compile_script_policy({"kind": "multisig", "m": 15, "pks": _pks15})
    assert _ws15 is not None and parse_p2wsh_multisig_script(_ws15) == {"kind": "multisig", "m": 15, "pks": _pks15}
    assert parse_p2wsh_multisig_script(b"\x50" + _ws15[1:]) is None and parse_p2wsh_multisig_script(b"\x60" + _ws15[1:]) is None
    assert parse_p2wsh_multisig_script(_ws15[:-2] + b"\x60\xae") is None and parse_p2wsh_multisig_script(b"\x52" + b"\x21" + bytes.fromhex(p1) + b"\x51\xae") is None
    _p1_opp = ("03" if p1[:2] == "02" else "02") + p1[2:]
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, "bad")
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "key", "pk": "bad"})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "multisig", "m": True, "pks": [p1]})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "multisig", "m": 0, "pks": [p1]})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "multisig", "m": 2, "pks": [p1]})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "multisig", "m": 1, "pks": _pks15 + [_p6]})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "multisig", "m": 1, "pks": ["bad"]})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "multisig", "m": 1, "pks": sorted([p1, _p1_opp])})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "either_of_2", "keys": "bad"})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "either_of_2", "keys": {"a": "bad", "b": p1}})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "either_of_2", "keys": {"a": p1, "b": _p1_opp}})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": "bad", "b": p2, "arbiter": p3}})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": p_hi, "b": p_lo, "arbiter": p3}})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": p1, "b": p1, "arbiter": p3}})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": "bad", "grantee": p2}})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": p1, "grantee": _p1_opp}})
    assert compile_script_policy({"kind": "branch", "template": "guardian_slot_pending", "keys": {"disposer": p1, "challenger": p2, "guardian": p3}, "delay_blocks": 1})[0][:2] == b"\x00\x20"
    assert compile_script_policy({"kind": "branch", "template": "guardian_slot_pending", "keys": {"disposer": p1, "challenger": p2, "guardian": p3}, "delay_blocks": 65535})[0][:2] == b"\x00\x20"
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "guardian_slot_pending", "keys": {"disposer": p1, "challenger": p2, "guardian": p3}, "delay_blocks": 0})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "guardian_slot_pending", "keys": {"disposer": p1, "challenger": p2, "guardian": p3}, "delay_blocks": 65536})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "guardian_slot_pending", "keys": {"disposer": "bad", "challenger": p2, "guardian": p3}, "delay_blocks": 1})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "guardian_slot_pending", "keys": {"disposer": p1, "challenger": _p1_opp, "guardian": p3}, "delay_blocks": 1})
    assert _read_push(b"\x01a", 0) == (b"a", 2) and _read_push(b"\x4b" + b"a" * 0x4B, 0) == (b"a" * 0x4B, 0x4C)
    assert _read_push(b"\x4c\x4c" + b"a" * 0x4C, 0) == (b"a" * 0x4C, 0x4E)
    assert _read_push(b"\x4d\x00\x01" + b"a" * 0x100, 0) == (b"a" * 0x100, 0x103)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", _read_push, b"", 0)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", _read_push, b"\x02a", 0)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", _read_push, b"\x4c", 0)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", _read_push, b"\x4c\x4b" + b"a" * 0x4B, 0)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", _read_push, b"\x4c\x4c" + b"a" * 0x4B, 0)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", _read_push, b"\x4d\x00", 0)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", _read_push, b"\x4d\xff\x00" + b"a" * 0xFF, 0)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", _read_push, b"\x4d\x00\x01" + b"a" * 0xFF, 0)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_output, b"")
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_output, bytes([OP_NAME_NEW]) + _push_data(b"\x00" * 19) + bytes([OP_2DROP]) + b"\x00\x14" + b"\x11" * 20)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_output, bytes([OP_NAME_UPDATE]) + _push_data(b"id/a") + _push_data(b"{}") + b"\x6d\x6d" + b"\x00\x14" + b"\x11" * 20)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_output, encode_name_output("NAME_UPDATE", b"\x00\x14" + b"\x11" * 20, name=b"\xff", value=b""))
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x06, _ptr32)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x01, "aa")
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x0B, _ptr32)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x01, _ptr32, 0x00, _ptr32)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x01, _ptr32, 0x01, None)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x01, _ptr32, 0x01, "aa")
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, b"\x6a\x05SLNK\x01")
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, b"\x6a\x05SLNK\x01\x4c\x4b" + b"\x00" * 75)
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, b"\x6a\x05SLNK\x01\x21" + b"\x01" + b"\x00" * 32)
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, b"\x6a\x05SLNK\x0b\x2a" + b"\x01" + b"\x00" * 40 + b"\x01")
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, b"\x6a\x05SLNK\x01\x23" + b"\x01" + b"\x00" * 32 + b"\x00\x00")
    assert is_slnk_opreturn(b"\x6a\x05SLNK") and not is_slnk_opreturn(b"\x6a\x05SLN")
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn_with_criticality, b"\x6a\x05SLNK\x15")
    assert decode_opreturn_with_criticality(b"\x6a\x05SLNK\x15\x4b" + b"\x00" * 75)["critical_scope"] == "forward_only"  # exact 83B
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn_with_criticality, b"\x6a\x05SLNK\x15\x4c\x4c" + b"\x00" * 76)  # 85B (> 83)
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn_with_criticality, b"\x6a\x05SLNK\x15\x01\x00\x00")  # trailing byte
    assert decode_opreturn_with_criticality(b"\x6a\x05SLNK\x20\x22" + b"\x01" + b"\x00" * 33)["advisory"] is True
    assert decode_opreturn_with_criticality(b"\x6a\x05SLNK\x2f\x22" + b"\x01" + b"\x00" * 33)["advisory"] is True
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn_with_criticality, b"\x6a\x05SLNK\x20\x21" + b"\x01" + b"\x00" * 32)
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn_with_criticality, b"\x6a\x05SLNK\x20\x23" + b"\x01" + b"\x00" * 34)
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn_with_criticality, b"\x6a\x05SLNK\x30\x22" + b"\x01" + b"\x00" * 33)
    assert build_merkle_tree([_ptr32])[0] == merkle_leaf(_ptr32).hex()
    _expect_any_ve(build_merkle_tree, [])
    assert not verify_merkle_proof("bad")
    assert not verify_merkle_proof({"root": _ptr32, "leaf_digest": _ptr32, "steps": [{"side": "L", "hash": _ptr32}] * 2}, max_steps=1)
    assert not verify_merkle_proof({"root": _ptr32, "leaf_digest": _ptr32, "steps": ["bad"]})
    assert not verify_merkle_proof({"root": _ptr32, "leaf_digest": _ptr32, "steps": [{"side": "L", "hash": "aa"}]})
    assert not verify_merkle_proof({"root": _ptr32, "leaf_digest": _ptr32, "steps": [{"side": "X", "hash": _ptr32}]})
    assert not verify_merkle_proof({"root": _ptr32, "leaf_digest": "zz", "steps": []})
    assert build_salted_set_merkle([_ae, {**_ae, "label": "k2"}], depth=1, mask_seed=_sm_seed)[0]
    _expect_any_ve(build_salted_set_merkle, [_ae], depth=0, mask_seed=_sm_seed)
    _expect_any_ve(build_salted_set_merkle, [_ae], depth=61, mask_seed=_sm_seed)
    assert build_salted_set_merkle([], depth=60, mask_seed=_sm_seed)[0]
    _expect_any_ve(build_salted_set_merkle, [_ae, {**_ae, "label": "k2"}, {**_ae, "label": "k3"}], depth=1, mask_seed=_sm_seed)

    # 6. Constraint algebra, R8.5, R8.6, check_guardian_policy_consistency
    assert not validate_predicate({}) and not validate_predicate({"bogus": "x"})
    assert validate_predicate({"in": ["a"]}) and validate_predicate({"in": [f"k{i:03d}" for i in range(256)]})
    assert not validate_predicate({"in": []}) and not validate_predicate({"in": [f"k{i:03d}" for i in range(257)]})
    assert not validate_predicate({"in": [1]})
    assert validate_predicate({"prefix": "a"}) and validate_predicate({"prefix": "a" * 512})
    assert not validate_predicate({"prefix": ""}) and not validate_predicate({"prefix": "a" * 513})
    assert not validate_predicate({"range": ["0"]}) and not validate_predicate({"range": ["bad", "1"]})
    assert validate_predicate({"range": ["0", str(MAX_UINT64)]}) and validate_predicate({"range": ["5", "5"]})
    assert not validate_predicate({"range": ["0", str(MAX_UINT64 + 1)]}) and not validate_predicate({"range": ["6", "5"]})
    assert not match_predicate({"bogus": "x"}, "x")
    assert match_predicate({"range": ["0", str(MAX_UINT64)]}, 0) and match_predicate({"range": ["0", str(MAX_UINT64)]}, MAX_UINT53) and match_predicate({"range": ["0", str(MAX_UINT64)]}, str(MAX_UINT64))
    assert not match_predicate({"range": ["0", str(MAX_UINT64)]}, MAX_UINT53 + 1) and not match_predicate({"range": ["0", str(MAX_UINT64)]}, MAX_UINT64)
    assert not match_predicate({"range": ["0", "5"]}, -1) and not match_predicate({"range": ["0", str(MAX_UINT64)]}, MAX_UINT64 + 1)
    assert not match_predicate({"range": ["0", "5"]}, True) and not match_predicate({"hash_eq": _h_hello}, 123)
    assert not narrows_predicate({"bogus": "x"}, {"eq": "x"})
    assert not narrows_predicate({"prefix": "a"}, {"in": ["a"]})
    assert not narrows_predicate({"prefix": "a"}, {"not_in": ["b"]})
    assert not narrows_predicate({"suffix": "a"}, {"prefix": "a"})
    assert not narrows_predicate({"prefix": "a"}, {"suffix": "a"})
    assert narrows_predicate({"range": ["5", "5"]}, {"range": ["5", "5"]})
    assert narrows_predicate({"eq": "0"}, {"range": ["0", "5"]}) and narrows_predicate({"eq": "5"}, {"range": ["0", "5"]})
    assert narrows_predicate({"in": ["0", "5"]}, {"range": ["0", "5"]})
    assert not narrows_predicate({"prefix": "1"}, {"range": ["0", "5"]})
    _r85_d = {"pools": [{"kind": "seallink/count", "max": "10", "resource": "r", "unit": "u", "window": "term"}], "groups": [{"ranges": [{"count": 2, "first": 0, "txid": _ptr32}], "template": {"capabilities": [{"action": "a", "target": "t", "quotas": [{"kind": "seallink/count", "max": "5", "resource": "r", "unit": "u", "window": "term"}]}]}}]}
    assert check_whole_parent_budget_r85(_r85_d, [{"action": "a", "target": "t", "quotas": [{"kind": "seallink/count", "max": "10", "resource": "r", "unit": "u", "window": "term"}]}])[0]
    assert not check_whole_parent_budget_r85(_r85_d, [{"action": "a", "target": "t", "quotas": [{"kind": "seallink/count", "max": "9", "resource": "r", "unit": "u", "window": "term"}]}])[0]
    _r85_ov = {"pools": [{"kind": "seallink/count", "max": str(MAX_UINT64), "resource": "r", "unit": "u", "window": "term"}], "groups": [{"ranges": [{"count": 1, "first": 0, "txid": _ptr32}], "template": {"capabilities": [{"action": "a", "target": "t", "quotas": [{"kind": "seallink/count", "max": str(MAX_UINT64), "resource": "r", "unit": "u", "window": "term"}]}]}}]}
    assert check_whole_parent_budget_r85(_r85_ov)[0]
    _r85_ov2 = {**_r85_ov, "groups": [{"ranges": [{"count": 2, "first": 0, "txid": _ptr32}], "template": _r85_ov["groups"][0]["template"]}]}
    assert not check_whole_parent_budget_r85(_r85_ov2)[0]
    # Custom quota parts may contain the separator; reported totals keep distinct keys in either order.
    _r85_sep = [{"kind": "org.example/count", "max": m, "resource": r, "unit": u, "window": "term"} for r, u, m in (("a|b", "c", "1"), ("a", "b|c", "2"))]
    for _r85_q in (_r85_sep, _r85_sep[::-1]):
        _r85_c = {"action": "org.example/run", "target": "x", "quotas": _r85_q}
        assert check_whole_parent_budget_r85({"pools": _r85_q, "groups": [{"ranges": [{"count": 1}], "template": {"capabilities": [_r85_c]}}]}, [_r85_c])[1] == {
            "org.example/count|a\\|b|c|term": 1, "org.example/count|a|b\\|c|term": 2}
    assert _quota_key_label(("a\\", "|b")) == "a\\\\|\\|b" and _quota_key_label(("a\\|", "b")) != _quota_key_label(("a", "|b"))
    # Step 4a AST depth: sixteen nested containers pass and a seventeenth is WIRE_SIZE even without the lexical scan.
    for _d_n, _d_want in ((15, set()), (16, {"WIRE_SIZE"})):
        _d_errs: set[str] = set()
        _collect_depth_and_value_errors({"x": json.loads("[" * _d_n + "]" * _d_n)}, None, (), 0, _d_errs)
        assert _d_errs == _d_want, (_d_n, _d_errs)
    assert check_disjoint_ranges_r86({"delegate": {"groups": [{"ranges": [{"count": 2048, "first": 0x100000000 - 2048, "txid": _ptr32, "stop_first": 0x100000000 - 2048, "stop_txid": sha256(b"st").hex()}]}]}})
    assert check_disjoint_ranges_r86({"delegate": {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": _ptr32, "stop_first": 0, "stop_txid": sha256(b"st").hex()}]}]}})
    assert not check_disjoint_ranges_r86({"delegate": {"groups": [{"ranges": [{"count": 0, "first": 0, "txid": _ptr32}]}]}})
    assert not check_disjoint_ranges_r86({"delegate": {"groups": [{"ranges": [{"count": 2049, "first": 0, "txid": _ptr32}]}]}})
    assert not check_disjoint_ranges_r86({"delegate": {"groups": [{"ranges": [{"count": 1, "first": -1, "txid": _ptr32}]}]}})
    assert not check_disjoint_ranges_r86({"delegate": {"groups": [{"ranges": [{"count": 1, "first": 0x100000000, "txid": _ptr32}]}]}})
    assert not check_disjoint_ranges_r86({"delegate": {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": _ptr32, "stop_first": -1, "stop_txid": _ptr32}]}]}})
    assert not check_disjoint_ranges_r86({"delegate": {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": _ptr32, "stop_first": 0x100000000, "stop_txid": sha256(b"st").hex()}]}]}})
    assert not check_disjoint_ranges_r86({"delegate": {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": _ptr32, "stop_first": 0, "stop_txid": _ptr32}]}]}})
    _q_ok = {k: {"num": 1, "den": 1, "min": 1} for k in EVENT_CLASS_ORDER}
    _both_da = {"kind": "branch", "template": "both_of_2", "keys": canonical_branch_pair(p1, p2)}
    _gp_base = {"revision_size": 1, "quorums": _q_ok, "slots": [{"slot": 1, "action": "new_vacant", "new_vacant_policy": _both_da, "vacant_utxo": {"txid": _ptr32, "vout": 1, "script_policy": _both_da}}], "disposer_pk": p1, "arbiter_pk": p2, "challenger_pk": p3, "roster_seal": {"txid": _ptr32, "vout": 0, "script_policy": _both_da}, "next_roster_policy": _both_da}
    assert check_guardian_policy_consistency(_gp_base) == (True, "OK")
    _gp8 = {**_gp_base, "revision_size": 8, "quorums": {k: {"num": 8, "den": 8, "min": 8} for k in EVENT_CLASS_ORDER}, "slots": [{"slot": i} for i in range(1, 9)]}
    assert check_guardian_policy_consistency(_gp8) == (True, "OK")
    assert check_guardian_policy_consistency({**_gp_base, "revision_size": 0}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "revision_size": 9}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "quorums": {}}) == (False, "WIRE_MEMBER")
    assert check_guardian_policy_consistency({**_gp_base, "quorums": {**_q_ok, "routine_read": "bad"}}) == (False, "WIRE_MEMBER")
    assert check_guardian_policy_consistency({**_gp_base, "quorums": {**_q_ok, "routine_read": {"num": 0, "den": 1, "min": 1}}}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "quorums": {**_q_ok, "routine_read": {"num": 2, "den": 1, "min": 1}}}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "quorums": {**_q_ok, "routine_read": {"num": 1, "den": 9, "min": 1}}}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "quorums": {**_q_ok, "routine_read": {"num": 1, "den": 1, "min": 0}}}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "quorums": {**_q_ok, "routine_read": {"num": 1, "den": 1, "min": 2}}}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "slots": []}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "disposer_pk": None}) == (False, "WIRE_MEMBER")
    assert check_guardian_policy_consistency({**_gp_base, "disposer_pk": "bad"}) == (False, "WIRE_KEY")
    assert check_guardian_policy_consistency({**_gp_base, "challenger_pk": _p1_opp}) == (False, "ORIGIN_UNVERIFIED")
    assert check_guardian_policy_consistency({**_gp_base, "roster_seal": {"txid": _ptr32, "vout": 0, "script_policy": "bad"}}) == (False, "CHAIN_SCRIPT_UNSUPPORTED")
    assert check_guardian_policy_consistency({**_gp_base, "roster_seal": {"txid": _ptr32, "vout": 0, "script_policy": {"kind": "key", "pk": p3}}}) == (False, "CHAIN_SCRIPT_UNSUPPORTED")
    assert check_guardian_policy_consistency({**_gp_base, "next_roster_policy": "bad"}) == (False, "CHAIN_SCRIPT_UNSUPPORTED")
    assert check_guardian_policy_consistency({**_gp_base, "next_roster_policy": {"kind": "key", "pk": p3}}) == (False, "CHAIN_SCRIPT_UNSUPPORTED")
    assert check_guardian_policy_consistency({**_gp_base, "slots": [{"slot": 1, "action": "new_vacant", "new_vacant_policy": "bad"}]}) == (False, "CHAIN_SCRIPT_UNSUPPORTED")
    assert check_guardian_policy_consistency({**_gp_base, "slots": [{"slot": 1, "action": "new_vacant", "new_vacant_policy": {"kind": "key", "pk": p3}}]}) == (False, "CHAIN_SCRIPT_UNSUPPORTED")
    assert check_guardian_policy_consistency({**_gp_base, "slots": [{"slot": 1, "vacant_utxo": "bad"}]}) == (False, "WIRE_MEMBER")
    assert check_guardian_policy_consistency({**_gp_base, "slots": [{"slot": 1, "vacant_utxo": {"txid": _ptr32, "vout": 2, "script_policy": "bad"}}]}) == (False, "CHAIN_SCRIPT_UNSUPPORTED")
    assert check_guardian_policy_consistency({**_gp_base, "next_roster_vout": 1, "slots": [{"slot": 1, "action": "new_vacant", "new_vacant_vout": 1, "new_vacant_policy": _both_da}]}) == (False, "ORIGIN_UNVERIFIED")
    assert check_guardian_policy_consistency({**_gp_base, "revision_size": 2, "next_roster_vout": 1, "slots": [{"slot": 1, "action": "new_vacant", "new_vacant_vout": 2, "new_vacant_policy": _both_da}, {"slot": 2, "action": "new_vacant", "new_vacant_vout": 2, "new_vacant_policy": _both_da}]}) == (False, "ORIGIN_UNVERIFIED")
    assert check_guardian_policy_consistency({**_gp_base, "slots": [{"slot": 1, "vacant_utxo": {"txid": _ptr32, "vout": 2, "script_policy": {"kind": "key", "pk": p3}}}]}) == (False, "CHAIN_SCRIPT_UNSUPPORTED")

    # 7. RFC 9162, SMT-256, BIP-66, Varint, Raw TX, BTC Merkle, BIP-143, SegWitNameUpdateProof
    _expect_any_ve(ckpt_leaf, 0, _ptr32)
    _expect_any_ve(rfc9162_inclusion_proof, c_leaves[:1], -1)
    _expect_any_ve(rfc9162_inclusion_proof, c_leaves[:1], 1)
    assert not rfc9162_verify_inclusion(c_leaves[0], 0, 0, [], EMPTY_CHECKPOINTS_ROOT)
    assert not rfc9162_verify_inclusion(c_leaves[0], -1, 1, [], c_leaves[0].hex())
    assert not rfc9162_verify_inclusion(c_leaves[0], 1, 1, [], c_leaves[0].hex())
    assert not rfc9162_verify_inclusion(c_leaves[0], 0, 1, [_ptr32], c_leaves[0].hex())
    assert not rfc9162_verify_inclusion(c_leaves[0], 0, 2, ["z" * 64], c_leaves[0].hex())
    assert not rfc9162_verify_inclusion(c_leaves[0], 0, 1 << 64, [_ptr32] * 64, _ptr32)
    assert not rfc9162_verify_inclusion(c_leaves[0], 0, (1 << 64) + 1, [_ptr32] * 65, _ptr32)
    assert rfc9162_root_from_peaks([], 0) == EMPTY_CHECKPOINTS_ROOT and rfc9162_root_from_peaks([], -1) is None
    assert rfc9162_append_leaf_to_peaks([], 0, c_leaves[0]) == c_leaves[0].hex() and rfc9162_append_leaf_to_peaks([], -1, c_leaves[0]) is None
    assert not smt_verify_proof("bad")
    assert not smt_verify_proof({**p_inc, "root": "aa"})
    assert not smt_verify_proof({**p_inc, "bitmap_hex": "z" * 64})
    assert not smt_verify_proof({**p_inc, "siblings": []})
    assert not smt_verify_proof({**p_inc, "value": "aa"})
    assert not smt_verify_proof({**p_inc, "value": "z" * 64})
    assert not smt_verify_proof({**p_abs, "value": _ptr32})
    assert not smt_verify_proof({**p_inc, "siblings": ["aa"] + p_inc["siblings"][1:]})
    assert not smt_verify_proof({**p_inc, "siblings": ["z" * 64] + p_inc["siblings"][1:]})
    assert parse_bip66_der_sig(b"\x30\x06\x02\x01\x01\x02\x01\x01\x01") == (1, 1, 1)
    assert parse_bip66_der_sig(b"\x30\x05\x02\x01\x01\x02\x00\x01") is None
    _der73 = b"\x30\x46\x02\x21\x00" + (_N - 1).to_bytes(32, "big") + b"\x02\x21\x00" + (_N - 1).to_bytes(32, "big") + b"\x01"
    assert len(_der73) == 73 and parse_bip66_der_sig(_der73) == (_N - 1, _N - 1, 1)
    assert parse_bip66_der_sig(b"\x30\x47\x02\x21\x00" + (_N - 1).to_bytes(32, "big") + b"\x02\x22\x00\x00" + (_N - 1).to_bytes(32, "big") + b"\x01") is None
    assert parse_bip66_der_sig(b"\x30\x06\x02\x04\x01\x01\x01\x01\x01") is None  # 5 + len_r == n
    assert parse_bip66_der_sig(b"\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01") is None  # non-canonical r
    assert parse_bip66_der_sig(b"\x30\x07\x02\x01\x01\x02\x02\x00\x01\x01") is None  # non-canonical s
    assert parse_bip66_der_sig(b"\x30\x06\x02\x01\x00\x02\x01\x01\x01") is None  # r == 0
    assert parse_bip66_der_sig(b"\x30\x06\x02\x01\x01\x02\x01\x00\x01") is None  # s == 0
    assert parse_bip66_der_sig(b"\x30\x46\x02\x21\x00" + _N.to_bytes(32, "big") + b"\x02\x21\x00" + (_N - 1).to_bytes(32, "big") + b"\x01") is None
    assert parse_bip66_der_sig(b"\x30\x46\x02\x21\x00" + (_N - 1).to_bytes(32, "big") + b"\x02\x21\x00" + _N.to_bytes(32, "big") + b"\x01") is None
    for _vi in (0, 0xFC, 0xFD, 0xFFFF, 0x10000, 0xFFFFFFFF, 0x100000000):
        _eb = _encode_varint(_vi)
        assert _read_varint(_eb, 0) == (_vi, len(_eb))
        _expect_any_ve(_read_varint, _eb[:-1], 0)
    _expect_any_ve(_read_varint, b"\xfd\xfc\x00", 0)
    _expect_any_ve(_read_varint, b"\xfe\xff\xff\x00\x00", 0)
    _expect_any_ve(_read_varint, b"\xff\xff\xff\xff\xff\x00\x00\x00\x00", 0)
    _expect_any_ve(parse_raw_tx, b"\x00" * 9)
    _expect_any_ve(parse_raw_tx, b"\x01\x00\x00\x00\x00\x02" + b"\x00" * 4)
    _expect_any_ve(parse_raw_tx, b"\x01\x00\x00\x00\x01" + b"\x00" * 35)
    _expect_any_ve(parse_raw_tx, b"\x01\x00\x00\x00\x01" + b"\x00" * 36 + b"\x01\xaa\x00\x00\x00")
    _expect_any_ve(parse_raw_tx, b"\x01\x00\x00\x00\x01" + b"\x00" * 36 + b"\x00\xff\xff\xff\xff\x01" + b"\x00" * 7)
    _expect_any_ve(parse_raw_tx, b"\x01\x00\x00\x00\x01" + b"\x00" * 36 + b"\x00\xff\xff\xff\xff\x01" + b"\x00" * 8 + b"\x02\xaa")
    _expect_any_ve(parse_raw_tx, b"\x01\x00\x00\x00\x00\x01\x01" + b"\x00" * 36 + b"\x00\xff\xff\xff\xff\x01" + b"\x00" * 8 + b"\x00\x01\x02\xaa")
    assert not verify_btc_merkle_branch(b"\x00" * 31, 0, [], b"\x00" * 32)
    assert not verify_btc_merkle_branch(b"\x00" * 32, -1, [], b"\x00" * 32)
    assert not verify_btc_merkle_branch(b"\x00" * 32, 0, ["aa"], b"\x00" * 32)
    assert not verify_btc_merkle_branch(b"\x00" * 32, 0, ["z" * 64], b"\x00" * 32)
    assert verify_btc_merkle_branch(b"\x11" * 32, 0, [], b"\x11" * 32)

    # Synthetic SegWitNameUpdateProof negative & boundary self-tests (P2WPKH, registrar P2WPKH/P2WSH, P2WSH multisig)
    def _sign_ecdsa_der(z32: bytes, sk_b: bytes, sht: int = 0x01) -> bytes:
        d_i = int.from_bytes(sk_b, "big")
        k_i = int.from_bytes(sha256(b"st-ecdsa:" + sk_b + z32), "big") % (_N - 1) + 1
        r_pt_i = _point_mul(_G, k_i)
        assert r_pt_i is not None
        rv = r_pt_i[0] % _N
        sv = (pow(k_i, _N - 2, _N) * (int.from_bytes(z32, "big") + rv * d_i)) % _N
        body_i = _der_u(rv) + _der_u(sv)
        return b"\x30" + bytes([len(body_i)]) + body_i + bytes([sht])

    def _build_raw_tx(ver: int, vins: list[tuple[bytes, int, bytes, int, list[bytes]]], vouts: list[tuple[int, bytes]]) -> bytes:
        has_w = any(w for *_, w in vins)
        out = bytearray(struct.pack("<I", ver))
        if has_w:
            out.extend(b"\x00\x01")
        out.extend(_encode_varint(len(vins)))
        for ptx_le, pv, ss_b, seq_i, _ in vins:
            out.extend(ptx_le + struct.pack("<I", pv) + _encode_varint(len(ss_b)) + ss_b + struct.pack("<I", seq_i))
        out.extend(_encode_varint(len(vouts)))
        for val_s, spk_b in vouts:
            out.extend(struct.pack("<Q", val_s) + _encode_varint(len(spk_b)) + spk_b)
        if has_w:
            for *_, w_i in vins:
                out.extend(_encode_varint(len(w_i)))
                for it_w in w_i:
                    out.extend(_encode_varint(len(it_w)) + it_w)
        out.extend(struct.pack("<I", 0))
        return bytes(out)

    _spv_sk = deterministic_privkey("spv-st-1")
    _spv_pk = compressed_pubkey(_spv_sk)
    _spv_pol = {"kind": "key", "pk": _spv_pk}
    _spv_spk, _ = compile_script_policy(_spv_pol)
    _spv_sk2 = deterministic_privkey("spv-st-2")
    _spv_pk2 = compressed_pubkey(_spv_sk2)
    _spv_reg_pol = {"kind": "key", "pk": _spv_pk2}
    _spv_reg_spk, _ = compile_script_policy(_spv_reg_pol)
    _spv_ms_pol = {"kind": "multisig", "m": 1, "pks": sorted([_spv_pk, _spv_pk2])}
    _spv_ms_spk, _spv_ms_ws = compile_script_policy(_spv_ms_pol)
    assert _spv_ms_ws is not None

    def _mk_spv_proof(prev_spk_b: bytes, new_spk_b: bytes, wit_builder: Any, *, cb_wit: list[bytes] | None = None, cb_vout_wc: bytes | None = None, tx_ver: int = 0x7100, in_script_sig: bytes = b"") -> dict[str, Any]:
        _prev_raw = _build_raw_tx(0x7100, [(b"\x22" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, prev_spk_b)])
        _prev_t = parse_raw_tx(_prev_raw)
        _unsigned = parse_raw_tx(_build_raw_tx(tx_ver, [(_prev_t["txid_le"], 0, b"", 0xFFFFFFFF, [])], [(1000, new_spk_b)]))
        _wit_items = wit_builder(_unsigned)
        _tx_raw = _build_raw_tx(tx_ver, [(_prev_t["txid_le"], 0, in_script_sig, 0xFFFFFFFF, _wit_items)], [(1000, new_spk_b)])
        _tx_t = parse_raw_tx(_tx_raw)
        _w_res = b"\x00" * 32
        _w_root = dsha256(b"\x00" * 32 + _tx_t["wtxid_le"])
        _w_comm = dsha256(_w_root + _w_res)
        _wc_spk = cb_vout_wc if cb_vout_wc is not None else (b"\x6a\x24\xaa\x21\xa9\xed" + _w_comm)
        _cb_raw = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, cb_wit if cb_wit is not None else [_w_res])], [(5000, _wc_spk)])
        _cb_t = parse_raw_tx(_cb_raw)
        _mr = dsha256(_cb_t["txid_le"] + _tx_t["txid_le"])
        _bh = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
        return {
            "block_hash": dsha256(_bh)[::-1].hex(),
            "block_header_hex": _bh.hex(),
            "coinbase_merkle_branch": [_tx_t["txid"]],
            "coinbase_tx_hex": _cb_raw.hex(),
            "prevout_tx_hex": _prev_raw.hex(),
            "tx_hex": _tx_raw.hex(),
            "tx_index": 1,
            "txid_branch": [_cb_t["txid"]],
            "wtxid_branch": ["00" * 32],
            "wtxid_coinbase_branch": [_tx_t["wtxid"]],
        }

    _nu_prev = encode_name_output("NAME_UPDATE", _spv_spk, name=b"id/t", value=b"")
    _nu_new = encode_name_output("NAME_UPDATE", _spv_spk, name=b"id/t", value=b"")
    def _p2wpkh_wit(sk_b: bytes, pk_h: str) -> Any:
        def _b(utx: dict[str, Any]) -> list[bytes]:
            sc = b"\x76\xa9\x14" + hash160(bytes.fromhex(pk_h)) + b"\x88\xac"
            return [_sign_ecdsa_der(compute_bip143_sighash(utx, 0, sc, 1000, 0x01), sk_b), bytes.fromhex(pk_h)]
        return _b

    _pf_ok = _mk_spv_proof(_nu_prev, _nu_new, _p2wpkh_wit(_spv_sk, _spv_pk))
    assert verify_segwit_name_update_proof(_pf_ok, _spv_pol, "id/t")[0] is True
    # SIGHASH_SINGLE boundary: in_idx == 0 < len(vout)==1 vs in_idx == 1 == len(vout)
    _tx_s1 = parse_raw_tx(bytes.fromhex(_pf_ok["tx_hex"]))
    assert compute_bip143_sighash(_tx_s1, 0, b"\x00", 1000, 0x03) != compute_bip143_sighash({**_tx_s1, "vin": _tx_s1["vin"] * 2}, 1, b"\x00", 1000, 0x03)
    assert verify_segwit_name_update_proof(_pf_ok, "bad", "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_pf_ok, {"kind": "branch"}, "id/t") == (False, "CHAIN_SCRIPT_UNSUPPORTED")
    assert verify_segwit_name_update_proof(_pf_ok, {"kind": "bogus"}, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_pf_ok, {"kind": "key", "pk": "bad"}, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "block_header_hex": "00" * 79}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "block_hash": "00" * 32}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "tx_hex": "zz"}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _bad_cb = _build_raw_tx(1, [(b"\x01" * 32, 0, b"", 0xFFFFFFFF, [])], [(5000, b"\x6a")])
    assert verify_segwit_name_update_proof({**_pf_ok, "coinbase_tx_hex": _bad_cb.hex()}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "coinbase_merkle_branch": []}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "tx_index": 0}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "txid_branch": ["11" * 32]}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _pf_bad_wc = _mk_spv_proof(_nu_prev, _nu_new, _p2wpkh_wit(_spv_sk, _spv_pk), cb_vout_wc=b"\x6a\x24\xaa\x21\xa9\xed" + b"\x00" * 31)
    assert verify_segwit_name_update_proof(_pf_bad_wc, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "wtxid_branch": ["aa"]}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "wtxid_branch": ["z" * 64]}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "wtxid_branch": [parse_raw_tx(bytes.fromhex(_pf_ok["tx_hex"]))["wtxid"]]}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "wtxid_coinbase_branch": ["11" * 32]}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _pf_bad_wres = _mk_spv_proof(_nu_prev, _nu_new, _p2wpkh_wit(_spv_sk, _spv_pk), cb_wit=[b"\x01" * 32])
    assert verify_segwit_name_update_proof(_pf_bad_wres, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _pf_bad_nout = _mk_spv_proof(_nu_prev, bytes([OP_NAME_UPDATE]) + b"\xff", _p2wpkh_wit(_spv_sk, _spv_pk))
    assert verify_segwit_name_update_proof(_pf_bad_nout, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_pf_ok, _spv_pol, "id/other") == (False, "TICKET_PROOF_INVALID")
    _pf_bad_wit = _mk_spv_proof(_nu_prev, _nu_new, lambda _u: [b"\x00", bytes.fromhex(_spv_pk)])
    assert verify_segwit_name_update_proof(_pf_bad_wit, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Prevout vout out-of-range boundary (prev_vout == len(prev_tx["vout"]))
    _prev_1v = _build_raw_tx(0x7100, [(b"\x22" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, _nu_prev)])
    _tx_bad_pv = _build_raw_tx(0x7100, [(parse_raw_tx(_prev_1v)["txid_le"], 1, b"", 0xFFFFFFFF, [b"\x01", bytes.fromhex(_spv_pk)])], [(1000, _nu_new)])
    _tx_bpv_t = parse_raw_tx(_tx_bad_pv)
    _wc_bpv = dsha256(dsha256(b"\x00" * 32 + _tx_bpv_t["wtxid_le"]) + b"\x00" * 32)
    _cb_bpv = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [b"\x00" * 32])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + _wc_bpv)])
    _cb_bpv_t = parse_raw_tx(_cb_bpv)
    _bh_bpv = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + dsha256(_cb_bpv_t["txid_le"] + _tx_bpv_t["txid_le"]) + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    _assert_returns((False, "TICKET_PROOF_INVALID"), verify_segwit_name_update_proof, {"block_hash": dsha256(_bh_bpv)[::-1].hex(), "block_header_hex": _bh_bpv.hex(), "coinbase_merkle_branch": [_tx_bpv_t["txid"]], "coinbase_tx_hex": _cb_bpv.hex(), "prevout_tx_hex": _prev_1v.hex(), "tx_hex": _tx_bad_pv.hex(), "tx_index": 1, "txid_branch": [_cb_bpv_t["txid"]], "wtxid_branch": ["00" * 32], "wtxid_coinbase_branch": [_tx_bpv_t["wtxid"]]}, _spv_pol, "id/t")
    # NAME_FIRSTUPDATE hash20 mismatch, registrar P2WPKH bad key/sig, registrar P2WSH bad wit/sig, & owner P2WSH bad sig
    _nn_bad_h20 = encode_name_output("NAME_NEW", _spv_spk, hash20=b"\x99" * 20)
    _nf_out = encode_name_output("NAME_FIRSTUPDATE", _spv_spk, name=b"id/t", rand=b"\x11" * 20, value=b"")
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nn_bad_h20, _nf_out, _p2wpkh_wit(_spv_sk, _spv_pk)), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _nn_reg_pkh = encode_name_output("NAME_NEW", _spv_reg_spk, hash20=hash160(b"\x11" * 20 + b"id/t"))
    _assert_returns((False, "TICKET_PROOF_INVALID"), verify_segwit_name_update_proof, _mk_spv_proof(_nn_reg_pkh, _nf_out, lambda _u: [b"\x01"]), _spv_pol, "id/t")
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nn_reg_pkh, _nf_out, lambda _u: [b"\x01", bytes.fromhex(_spv_pk2)]), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _nn_reg_ms = encode_name_output("NAME_NEW", _spv_ms_spk, hash20=hash160(b"\x11" * 20 + b"id/t"))
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nn_reg_ms, _nf_out, lambda _u: [_spv_ms_ws]), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nn_reg_ms, _nf_out, lambda _u: [b"", b"\x01", _spv_ms_ws]), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _nu_ms_prev = encode_name_output("NAME_UPDATE", _spv_ms_spk, name=b"id/t", value=b"")
    _nu_ms_new = encode_name_output("NAME_UPDATE", _spv_ms_spk, name=b"id/t", value=b"")
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_ms_prev, _nu_ms_new, lambda _u: [b"", b"\x01", _spv_ms_ws]), _spv_ms_pol, "id/t") == (False, "TICKET_PROOF_INVALID")

    # 8. Namecoin retarget, version rules, header PoW & AuxPoW boundaries
    assert namecoin_retarget_ancestor_height(2016, network="regtest") == 0
    assert namecoin_retarget_ancestor_height(2017, network="regtest") == 0
    assert namecoin_retarget_ancestor_height(19200, network="main") == 17184
    assert namecoin_retarget_ancestor_height(19201, network="main") == 17184
    assert bits_to_target(0x03000001) == 1 and bits_to_target(0x04000001) == 256
    assert target_to_bits(0) == 0 and target_to_bits(-1) == 0 and target_to_bits(1) == 0x01010000 and target_to_bits(0x010000) == 0x03010000 and target_to_bits(0x01000000) == 0x04010000
    assert compute_namecoin_next_bits(0x1D00FFFF, 1000, 1000 + NAMECOIN_MIN_TIMESPAN, network="main") == compute_namecoin_next_bits(0x1D00FFFF, 1000, 1000 + NAMECOIN_MIN_TIMESPAN - 1, network="main")
    assert compute_namecoin_next_bits(0x1B00FFFF, 1000, 1000 + NAMECOIN_MAX_TIMESPAN, network="main") == compute_namecoin_next_bits(0x1B00FFFF, 1000, 1000 + NAMECOIN_MAX_TIMESPAN + 1, network="main")
    assert compute_namecoin_next_bits(0x1D00FFFF, 1000, 1000 + NAMECOIN_MAX_TIMESPAN, network="main") == target_to_bits(NAMECOIN_POW_LIMIT_MAIN)
    assert not _check_namecoin_version_rules(0x00010004, network="main", height=20000, is_auxpow=True)
    assert not _check_namecoin_version_rules(0x00010104, network="main", height=20000, is_auxpow=False)
    assert _check_namecoin_version_rules(1, network="main", height=19199, is_auxpow=False)
    assert not _check_namecoin_version_rules(1, network="main", height=19200, is_auxpow=False)
    assert _check_namecoin_version_rules(0x00010102, network="main", height=249999, is_auxpow=True)
    assert not _check_namecoin_version_rules(0x00010102, network="main", height=250000, is_auxpow=True)
    assert _check_namecoin_version_rules(0x00010103, network="main", height=250000, is_auxpow=True)
    assert _check_namecoin_version_rules(0x00010103, network="main", height=334999, is_auxpow=True)
    assert not _check_namecoin_version_rules(0x00010103, network="main", height=335000, is_auxpow=True)
    assert _check_namecoin_version_rules(0x00010104, network="main", height=335000, is_auxpow=True)
    assert _check_namecoin_version_rules(0x00010004, network="regtest", height=1, is_auxpow=False)
    assert not _check_namecoin_version_rules(0x00010003, network="regtest", height=1, is_auxpow=False)
    assert _check_namecoin_version_rules(0x00000001, network="testnet", height=1, is_auxpow=False)
    assert _check_namecoin_version_rules(0x00010001, network="testnet", height=1, is_auxpow=False)
    assert not _check_namecoin_version_rules(0x00010000, network="testnet", height=1, is_auxpow=False)
    assert not verify_namecoin_header_pow("00" * 79, network="regtest")
    assert not verify_namecoin_header_pow("zz", network="regtest")
    _hdr_t0 = struct.pack("<I", 0x00010004) + b"\x00" * 68 + struct.pack("<II", 0, 0)
    assert not verify_namecoin_header_pow(_hdr_t0.hex(), network="regtest", height=1)
    _hdr_tbig = struct.pack("<I", 0x00010004) + b"\x00" * 68 + struct.pack("<II", 0x1E010000, 0)
    assert not verify_namecoin_header_pow(_hdr_tbig.hex(), network="main", height=335000)
    _ap_ok = {"chain_branch": [], "chain_merkle_nonce": 0, "chain_merkle_size": 1, "coinbase_branch": [], "parent_coinbase_hex": _cb_ok.hex(), "parent_header_hex": _ph_ok.hex()}
    # Missing mandatory proof fields must return an explicit failure, even
    # when the child header itself is valid.
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {}, network="regtest") is False
    assert not verify_namecoin_auxpow("00" * 79, _ap_ok, network="regtest")
    assert not verify_namecoin_auxpow(_aux_hdr.hex(), _ap_ok, network="main", height=19199)
    assert not verify_namecoin_auxpow(_hdr_nonaux.hex(), _ap_ok, network="regtest", height=1)
    _aux_t0 = struct.pack("<I", 0x00010104) + b"\x00" * 68 + struct.pack("<II", 0, 0)
    assert not verify_namecoin_auxpow(_aux_t0.hex(), _ap_ok, network="regtest", height=1)
    assert not verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "parent_header_hex": "00" * 79}, network="regtest")
    _aux_hard = struct.pack("<I", 0x00010104) + b"\x00" * 68 + struct.pack("<II", 0x03000001, 0)
    assert not verify_namecoin_auxpow(_aux_hard.hex(), _ap_ok, network="regtest")
    assert not verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "coinbase_branch": ["11" * 32]}, network="regtest")
    assert not verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "chain_branch": ["aa"], "chain_merkle_size": 2}, network="regtest")
    assert not verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "chain_branch": ["00" * 32] * 31, "chain_merkle_size": 1 << 31}, network="regtest")
    _cb_no_root = _mk_cb_empty_vout(b"\x01\x02")
    assert not verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "parent_coinbase_hex": _cb_no_root.hex(), "parent_header_hex": _mine_hdr(1, dsha256(_cb_no_root)).hex()}, network="regtest")
    _cb_at20 = _mk_cb_empty_vout((b"\x00" * 20) + _aux_root_be + struct.pack("<II", 1, 0))
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "parent_coinbase_hex": _cb_at20.hex(), "parent_header_hex": _mine_hdr(1, dsha256(_cb_at20)).hex()}, network="regtest")
    _cb_magic0 = _mk_cb_empty_vout(b"\xfa\xbe\x6d\x6d" + _aux_root_be + struct.pack("<II", 1, 0))
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "parent_coinbase_hex": _cb_magic0.hex(), "parent_header_hex": _mine_hdr(1, dsha256(_cb_magic0)).hex()}, network="regtest")
    _cb_short39 = _mk_cb_empty_vout(_aux_root_be + b"\x00" * 7)
    assert not verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "parent_coinbase_hex": _cb_short39.hex(), "parent_header_hex": _mine_hdr(1, dsha256(_cb_short39)).hex()}, network="regtest")
    assert not verify_namecoin_auxpow("zz", _ap_ok, network="regtest")

    # 9. Strict `is False` + exact mutant killers for 100.0% refusal-return / wrong-code / boundary coverage
    assert _path_allows_lf(None, ("text",)) is False
    assert _is_malformed_number_error("1e+2", 0) is False
    assert _is_malformed_number_error("a01", 2) is False
    assert _ed_recover_x(_ED_P, 0) is None
    assert _height_allows_auxpow(19199, "main") is False and _height_allows_auxpow(19200, "main") is True
    assert _height_allows_auxpow(-1, "regtest") is False and _height_allows_auxpow(0, "regtest") is True
    # schnorr_verify L676 (31B msg valid-math sig), L686 (off-curve pk forged R=kG), L690 (s>=N strict False)
    _sk_f = int.from_bytes(sk0, "big")
    _pt_f = _point_mul(_G, _sk_f)
    assert _pt_f is not None
    _d_f = _sk_f if _pt_f[1] % 2 == 0 else _N - _sk_f
    _k_f = 1
    while True:
        _rpt_f = _point_mul(_G, _k_f)
        if _rpt_f is not None and _rpt_f[1] % 2 == 0:
            break
        _k_f += 1
    _rx_f = _rpt_f[0].to_bytes(32, "big")
    _e_short = int.from_bytes(tagged_hash("BIP0340/challenge", _rx_f + bytes.fromhex(pk0_exp) + (b"\x00" * 31)), "big") % _N
    _sig_short = (_rx_f + ((_k_f + _e_short * _d_f) % _N).to_bytes(32, "big")).hex()
    assert schnorr_verify(b"\x00" * 31, pk0_exp, _sig_short) is False
    assert schnorr_verify(msg0, "00" * 32, (_rx_f + _k_f.to_bytes(32, "big")).hex()) is False
    assert schnorr_verify(msg0, pk0_exp, "00" * 32 + _N.to_bytes(32, "big").hex()) is False
    assert is_valid_ed25519_pubkey("aa") is False
    # ed25519_verify L864: malleable s = s_valid + _ED_L (fits in 32B!)
    _ed_s_orig = int.from_bytes(bytes.fromhex(ed_sig1_exp)[32:], "little")
    _ed_sig_mal = ed_sig1_exp[:64] + (_ed_s_orig + _ED_L).to_bytes(32, "little").hex()
    assert ed25519_verify(b"", ed_pk1_exp, _ed_sig_mal) is False
    # p256_verify_low_s L1086 (uppercase valid sig) & L1090 (q_pt is None via x==_P256_P, forged u1=1 -> pt=G)
    assert p256_verify_low_s(rfc_h, rfc_p256_pk_exp, (rfc_r + rfc_low_s).upper()) is False
    assert p256_verify_low_s((1).to_bytes(32, "big"), "02" + f"{_P256_P:064x}", f"{(_P256_G[0] % _P256_N):064x}" + f"{1:064x}") is False
    assert check_signature_set_presence(_env_f2_es["signatures"], "bad") is False
    assert check_signature_set_presence({"policy": {"alg": "fido2-eddsa"}, "sigs": [{"authenticator_data_hex": "00" * 32 + "01" + "00" * 4}]}, "uv") is False
    # verify_signature_set L1581 (m=True + valid sig), L1585 (unsorted pks + valid sig), L1618 (tuple sigs), L1655 (valid < m)
    _pk_s2 = next(k for k in _pks32 if k != _pk_s1)
    _sig_s1_ok = {"pk": _pk_s1, "sig": schnorr_sign(msg0, _sk_s1)}
    assert verify_signature_set(msg0, {"policy": {"m": True, "pks": [_pk_s1]}, "sigs": [_sig_s1_ok]}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [max(_pk_s1, _pk_s2), min(_pk_s1, _pk_s2)]}, "sigs": [_sig_s1_ok]}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [_pk_s1]}, "sigs": (_sig_s1_ok,)}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 2, "pks": sorted([_pk_s1, _pk_s2])}, "sigs": [_sig_s1_ok]}) == (False, "WIRE_SIGNATURE")
    # cast_to_bool, is_valid_branch_key_spec, is_witness_program_script strict `is False`
    assert cast_to_bool(b"") is False and cast_to_bool(b"\x00\x00") is False and cast_to_bool(b"\x00\x80") is False
    assert is_valid_branch_key_spec({"m": True, "pks": sorted([p1, p2])}) is False
    assert is_valid_branch_key_spec({"m": 1, "pks": ["00" * 33, p1]}) is False
    assert is_valid_branch_key_spec(123) is False
    assert is_witness_program_script(b"\x50\x02\x00\x00") is False
    # compile_script_policy, _read_push, parse_name_output, decode_opreturn, decode_opreturn_with_criticality
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "either_of_2", "keys": {"a": "00" * 33, "b": p1}})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "either_of_2", "keys": {"a": min(p1, _p1_opp), "b": max(p1, _p1_opp)}})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": "00" * 33, "b": p2, "arbiter": p3}})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": p_lo, "b": p_hi, "arbiter": p_lo}})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "bogus"})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", _read_push, b"\x51", 0)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_output, b"\x54")
    _f01_ok = encode_opreturn(0x01, _ptr32, 0x00)
    assert len(_f01_ok) == 42 and decode_opreturn(_f01_ok)["loc_type"] == "0x00"
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, b"\x6a\x05SLNX" + _f01_ok[6:])
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, _f01_ok[:8] + b"\x02" + _f01_ok[9:])
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn_with_criticality, b"\x6a\x05SLNK\x15\x02\x00")
    assert decode_opreturn_with_criticality(b"\x6a\x05SLNK\x15\x01\x00")["critical_scope"] == "forward_only"  # exact 9B
    # verify_merkle_proof strict killers (matching roots!)
    _r2_m, _p2_m = build_merkle_tree([_ptr32, sha256(b"m2").hex(), sha256(b"m3").hex(), sha256(b"m4").hex()])
    assert verify_merkle_proof(_p2_m[_ptr32], max_steps=1) is False
    assert verify_merkle_proof({"root": merkle_node(b"\xaa", merkle_leaf(_ptr32)).hex(), "leaf_digest": _ptr32, "steps": [{"side": "L", "hash": "aa"}]}) is False
    assert verify_merkle_proof({"root": merkle_leaf(_ptr32).hex(), "leaf_digest": _ptr32, "steps": [{"side": "X", "hash": _ptr32}]}) is False
    # Predicates strict `is False`
    assert validate_predicate({"bogus": "x"}) is False
    assert match_predicate({"bogus": "x"}, "x") is False
    assert match_predicate({"range": ["0", "5"]}, True) is False
    assert narrows_predicate({"prefix": "a"}, {"in": ["a"]}) is False
    assert narrows_predicate({"prefix": "a"}, {"not_in": ["b"]}) is False
    assert narrows_predicate({"suffix": "a"}, {"prefix": "a"}) is False
    assert narrows_predicate({"prefix": "a"}, {"suffix": "a"}) is False
    assert narrows_predicate({"prefix": "1"}, {"range": ["0", "5"]}) is False
    # check_guardian_policy_consistency L2647 (bool rev_size=True) & L2666 (tuple slots)
    assert check_guardian_policy_consistency({**_gp_base, "revision_size": True}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "slots": tuple(_gp_base["slots"])}) == (False, "WIRE_INTEGER")
    # RFC 9162 exact 64-hash valid inclusion proof + L2940 sn==0 matching root
    _r64 = c_leaves[0]
    _h64_b = bytes.fromhex(_ptr32)
    for _ in range(64):
        _r64 = ckpt_node(_r64, _h64_b)
    assert rfc9162_verify_inclusion(c_leaves[0], 0, (1 << 64), [_ptr32] * 64, _r64.hex()) is True
    assert rfc9162_verify_inclusion(c_leaves[0], 0, 1, [_ptr32], ckpt_node(_h64_b, c_leaves[0]).hex()) is False
    # SMT strict killers (L3110 bogus state, L3122 int value, L3138 int sib, L3142 bad hex at h=1)
    assert smt_verify_proof({**p_abs, "state": "bogus"}) is False
    assert smt_verify_proof({**p_inc, "value": 123}) is False
    assert smt_verify_proof({**p_inc, "siblings": [123] + p_inc["siblings"][1:]}) is False
    _bm_h1 = bytearray(32)
    _bm_h1[31] = 0x01  # d=255 -> h=1!
    assert smt_verify_proof({**p_abs, "bitmap_hex": bytes(_bm_h1).hex(), "siblings": ["z" * 64]}) is False
    # parse_raw_tx exact minimal TXs (51B empty-vout & 60B 1-output empty-spk)
    assert len(_mk_cb_empty_vout(b"")) == 51 and parse_raw_tx(_mk_cb_empty_vout(b""), allow_empty_vout=True)["vin"][0]["prev_vout"] == 0xFFFFFFFF
    _tx_min_out = _build_raw_tx(1, [(b"\x00" * 32, 0, b"", 0xFFFFFFFF, [])], [(0, b"")])
    assert len(_tx_min_out) == 60 and len(parse_raw_tx(_tx_min_out)["vout"]) == 1
    # verify_btc_merkle_branch strict killers (L3359, L3364)
    assert verify_btc_merkle_branch(b"\x11" * 31, 0, [], b"\x11" * 31) is False
    assert verify_btc_merkle_branch(b"\x11" * 32, 0, ["aa"], dsha256(b"\x11" * 32 + b"\xaa")) is False
    # verify_segwit_name_update_proof exact killers for every remaining line
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_prev, _nu_new, _p2wpkh_wit(_spv_sk, _spv_pk), tx_ver=2), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _hdr81 = bytes.fromhex(_pf_ok["block_header_hex"]) + b"\x00"
    assert verify_segwit_name_update_proof({**_pf_ok, "block_header_hex": _hdr81.hex(), "block_hash": dsha256(_hdr81)[::-1].hex()}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _tx_ok_t = parse_raw_tx(bytes.fromhex(_pf_ok["tx_hex"]))
    _cb_bad_pv = _build_raw_tx(1, [(b"\x00" * 32, 0, b"\x01\x01", 0xFFFFFFFF, [b"\x00" * 32])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + dsha256(dsha256(b"\x00" * 32 + _tx_ok_t["wtxid_le"]) + b"\x00" * 32))])
    _cb_bad_pv_t = parse_raw_tx(_cb_bad_pv)
    _bh_bp = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + dsha256(_cb_bad_pv_t["txid_le"] + _tx_ok_t["txid_le"]) + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    assert verify_segwit_name_update_proof({**_pf_ok, "block_hash": dsha256(_bh_bp)[::-1].hex(), "block_header_hex": _bh_bp.hex(), "coinbase_tx_hex": _cb_bad_pv.hex(), "txid_branch": [_cb_bad_pv_t["txid"]]}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "coinbase_merkle_branch": ["11" * 32]}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "tx_index": True}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _wres31 = b"\x00" * 31
    _wc31 = dsha256(dsha256(b"\x00" * 32 + _tx_ok_t["wtxid_le"]) + _wres31)
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_prev, _nu_new, _p2wpkh_wit(_spv_sk, _spv_pk), cb_wit=[_wres31], cb_vout_wc=b"\x6a\x24\xaa\x21\xa9\xed" + _wc31), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _sib33_be = "00" * 33
    _wroot33 = dsha256(bytes.fromhex(_sib33_be)[::-1] + _tx_ok_t["wtxid_le"])
    _cb_33 = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [b"\x00" * 32])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + dsha256(_wroot33 + b"\x00" * 32))])
    _cb_33_t = parse_raw_tx(_cb_33)
    _bh_33 = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + dsha256(_cb_33_t["txid_le"] + _tx_ok_t["txid_le"]) + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    assert verify_segwit_name_update_proof({**_pf_ok, "block_hash": dsha256(_bh_33)[::-1].hex(), "block_header_hex": _bh_33.hex(), "coinbase_tx_hex": _cb_33.hex(), "txid_branch": [_cb_33_t["txid"]], "wtxid_branch": [_sib33_be], "wtxid_coinbase_branch": [_wroot33[::-1].hex()]}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Depth-2 CVE-2012-2459 duplicate wtxid_branch killer (L3507)
    _dum_le = b"\x77" * 32
    _w_l0 = dsha256(b"\x00" * 32 + _dum_le)
    _w_r1 = dsha256(_tx_ok_t["wtxid_le"] + _tx_ok_t["wtxid_le"])
    _w_r2 = dsha256(_w_l0 + _w_r1)
    _cb_d2 = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [b"\x00" * 32])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + dsha256(_w_r2 + b"\x00" * 32))])
    _cb_d2_t = parse_raw_tx(_cb_d2)
    _t_l0 = dsha256(_cb_d2_t["txid_le"] + _dum_le)
    _t_r1 = dsha256(_dum_le + _tx_ok_t["txid_le"])
    _t_mr = dsha256(_t_l0 + _t_r1)
    _bh_d2 = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _t_mr + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    assert verify_segwit_name_update_proof({
        "block_hash": dsha256(_bh_d2)[::-1].hex(), "block_header_hex": _bh_d2.hex(),
        "coinbase_merkle_branch": [_dum_le[::-1].hex(), _t_r1[::-1].hex()], "coinbase_tx_hex": _cb_d2.hex(),
        "prevout_tx_hex": _pf_ok["prevout_tx_hex"], "tx_hex": _pf_ok["tx_hex"], "tx_index": 3,
        "txid_branch": [_dum_le[::-1].hex(), _t_l0[::-1].hex()],
        "wtxid_branch": [_tx_ok_t["wtxid"], _w_l0[::-1].hex()],
        "wtxid_coinbase_branch": [_dum_le[::-1].hex(), _w_r1[::-1].hex()],
    }, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # L3559 (NAME_FIRSTUPDATE wrong target spk), L3564 (NAME_UPDATE wrong prev spk), L3629/3630 (registrar non-ms P2WSH len==2 valid vs bad hash)
    _nf_wrong_spk = encode_name_output("NAME_FIRSTUPDATE", _spv_reg_spk, name=b"id/t", rand=b"\x11" * 20, value=b"")
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nn_reg_pkh, _nf_wrong_spk, _p2wpkh_wit(_spv_sk2, _spv_pk2)), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _nu_wrong_prev = encode_name_output("NAME_UPDATE", _spv_reg_spk, name=b"id/t", value=b"")
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_wrong_prev, _nu_new, _p2wpkh_wit(_spv_sk2, _spv_pk2)), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _custom_ws = b"\x51"
    _nn_reg_cust = encode_name_output("NAME_NEW", b"\x00\x20" + sha256(_custom_ws), hash20=hash160(b"\x11" * 20 + b"id/t"))
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nn_reg_cust, _nf_out, lambda _u: [b"\x01", _custom_ws]), _spv_pol, "id/t")[0] is True
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nn_reg_cust, _nf_out, lambda _u: [b"\x01", b"\x52"]), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Header PoW & AuxPoW exact killers (81B headers, pow_limit, auxpow height=-1, non-aux ver, 30 vs 31 branch, pc==0, pc<0, dup magic at mpos==0)
    def _mine_extra(base_b: bytes, nbits_i: int = 0x207FFFFF) -> bytes:
        tgt_i = bits_to_target(nbits_i)
        nonce_i = 0
        while True:
            cand_b = base_b[:76] + struct.pack("<I", nonce_i) + base_b[80:]
            if int.from_bytes(dsha256(cand_b), "little") <= tgt_i:
                return cand_b
            nonce_i += 1
    assert verify_namecoin_header_pow(_mine_extra(_hdr_nonaux + b"\x00").hex(), network="regtest", height=10) is False
    assert verify_namecoin_header_pow(_mine_extra(_hdr_nonaux).hex(), network="main", height=335000) is False
    assert verify_namecoin_header_pow("zz", network="regtest") is False
    _aux81 = _aux_hdr + b"\x00"
    _cb_aux81 = _mk_cb_empty_vout(dsha256(_aux81)[::-1] + struct.pack("<II", 1, 0))
    assert verify_namecoin_auxpow(_aux81.hex(), {**_ap_ok, "parent_coinbase_hex": _cb_aux81.hex(), "parent_header_hex": _mine_hdr(1, dsha256(_cb_aux81)).hex()}, network="regtest") is False
    assert verify_namecoin_auxpow(_aux_hdr.hex(), _ap_ok, network="regtest", height=-1) is False
    _cb_nonaux = _mk_cb_empty_vout(dsha256(_hdr_nonaux)[::-1] + struct.pack("<II", 1, 0))
    assert verify_namecoin_auxpow(_hdr_nonaux.hex(), {**_ap_ok, "parent_coinbase_hex": _cb_nonaux.hex(), "parent_header_hex": _mine_hdr(1, dsha256(_cb_nonaux)).hex()}, network="regtest", height=10) is False
    assert verify_namecoin_auxpow(_aux_hdr.hex(), _ap_ok, network="main", height=335000) is False
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "parent_header_hex": _mine_extra(_ph_ok + b"\x00").hex()}, network="regtest") is False
    _aux_hard2 = struct.pack("<I", 0x00010104) + (b"\x00" * 32) + (b"\x11" * 32) + struct.pack("<III", 1700000000, 0x1B00FFFF, 0)
    _cb_hard2 = _mk_cb_empty_vout(dsha256(_aux_hard2)[::-1] + struct.pack("<II", 1, 0))
    assert verify_namecoin_auxpow(_aux_hard2.hex(), {**_ap_ok, "parent_coinbase_hex": _cb_hard2.hex(), "parent_header_hex": _mine_hdr(1, dsha256(_cb_hard2)).hex()}, network="regtest") is False
    def _build_aux_branch(depth_b: int) -> tuple[dict[str, Any], bytes]:
        br_b = ["00" * 32] * depth_b
        msz_b = 1 << depth_b
        eidx_b = auxpow_expected_index(0, NAMECOIN_AUX_CHAIN_ID, msz_b)
        cur_b = dsha256(_aux_hdr)
        idx_b = eidx_b
        for _ in range(depth_b):
            cur_b = dsha256(b"\x00" * 32 + cur_b) if (idx_b & 1) else dsha256(cur_b + b"\x00" * 32)
            idx_b >>= 1
        cb_b = _mk_cb_empty_vout(cur_b[::-1] + struct.pack("<II", msz_b, 0))
        return {"chain_branch": br_b, "chain_merkle_nonce": 0, "chain_merkle_size": msz_b, "coinbase_branch": [], "parent_coinbase_hex": cb_b.hex(), "parent_header_hex": _mine_hdr(1, dsha256(cb_b)).hex()}, cb_b
    _ap_30, _ = _build_aux_branch(30)
    _ap_31, _ = _build_aux_branch(31)
    assert verify_namecoin_auxpow(_aux_hdr.hex(), _ap_30, network="regtest") is True
    assert verify_namecoin_auxpow(_aux_hdr.hex(), _ap_31, network="regtest") is False
    _cb_at0 = _mk_cb_empty_vout(_aux_root_be + struct.pack("<II", 1, 0))
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "parent_coinbase_hex": _cb_at0.hex(), "parent_header_hex": _mine_hdr(1, dsha256(_cb_at0)).hex()}, network="regtest") is True
    _cb_pc_neg1 = _mk_cb_empty_vout(b"\x22" * 31 + struct.pack("<II", 1, 0) + b"\x00")
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "parent_coinbase_hex": _cb_pc_neg1.hex(), "parent_header_hex": _mine_hdr(1, dsha256(_cb_pc_neg1)).hex()}, network="regtest") is False
    _cb_dup_m0 = _mk_cb_empty_vout(b"\xfa\xbe\x6d\x6d\xfa\xbe\x6d\x6d" + _aux_root_be + struct.pack("<II", 1, 0))
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "parent_coinbase_hex": _cb_dup_m0.hex(), "parent_header_hex": _mine_hdr(1, dsha256(_cb_dup_m0)).hex()}, network="regtest") is False
    assert verify_namecoin_auxpow("zz", _ap_ok, network="regtest") is False
    _cur_short_br = dsha256(dsha256(_aux_hdr))
    _cb_short_br = _mk_cb_empty_vout(_cur_short_br[::-1] + struct.pack("<II", 2, 0))
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {"chain_branch": [""], "chain_merkle_nonce": 0, "chain_merkle_size": 2, "coinbase_branch": [], "parent_coinbase_hex": _cb_short_br.hex(), "parent_header_hex": _mine_hdr(1, dsha256(_cb_short_br)).hex()}, network="regtest") is False
    # Final 100.0% killers on seallink_ref.py
    assert is_valid_ed25519_pubkey(ed_pk1_exp.upper()) is False
    assert ed25519_verify(b"", ed_pk1_exp, ed_sig1_exp + "00") is False
    _z_lead0 = b"\x00" + b"\x11" * 31
    assert p256_verify_low_s(_z_lead0[1:], rfc_p256_pk_exp, p256_sign_low_s(_z_lead0, rfc_p256_sk)) is False
    assert check_signature_set_presence({"policy": {"alg": "fido2-eddsa"}, "sigs": [{"authenticator_data_hex": "00" * 32 + "01"}]}, "up") is False
    assert is_witness_program_script(b"") is False and is_witness_program_script(b"\x00") is False
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", _read_push, b"\x4d\xff\x00" + b"a" * 256, 0)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", _read_push, b"\x4d\x01\x01" + b"a" * 256, 0)
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, b"\x6a\x05SLNK\x06\x22" + b"\x01" + b"\x00" * 33)
    assert match_predicate({"bogus": _h_hello}, "hello") is False
    assert narrows_predicate({"in": ["b", "a"]}, {"in": ["a", "b"]}) is False
    assert verify_segwit_name_update_proof({**_pf_ok, "wtxid_branch": [123]}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")

    # Wave 1 (draft.17) primitive & security boundary tests
    _j_id = sha256(b"w1-jid").hex()
    _g_main = sha256(b"w1-gen-main").hex()
    _g_reg = sha256(b"w1-gen-reg").hex()
    assert journal_commit_init(_j_id, "main", _g_main) != journal_commit_init(_j_id, "regtest", _g_main)
    assert journal_commit_init(_j_id, "main", _g_main) != journal_commit_init(_j_id, "main", _g_reg)
    _expect_any_ve(journal_commit_init, "zz", "main", _g_main)
    _expect_any_ve(journal_commit_init, _j_id, "", _g_main)
    _expect_any_ve(journal_commit_init, _j_id, "main", "zz")

    # 82B self-describing 0x13 VOLUNTARY_REBIND (D19-DEC-2A: b2_reg_vout_le32) & strict per-action length isolation
    _c13 = sha256(b"w1-b2-cand").hex()
    _b2_tx = sha256(b"w1-b2-reg").hex()
    _f13 = encode_opreturn(0x13, _c13, 0x00, b2_reg_txid_hex=_b2_tx, b2_reg_vout=2, delay_blocks=144)
    assert len(_f13) == 82 and _f13[7] == 0x4A
    _d13 = decode_opreturn(_f13)
    assert _d13 == {
        "action": "0x13",
        "version": 1,
        "commitment": _c13,
        "b2_reg_txid": _b2_tx,
        "b2_reg_vout": 2,
        "delay_blocks": 144,
        "loc_type": "0x00",
    }
    assert decode_opreturn_with_criticality(_f13) == _d13
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x13, _c13, 0x01, _ptr32, b2_reg_txid_hex=_b2_tx, b2_reg_vout=0, delay_blocks=144)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x13, _c13, 0x00, b2_reg_txid_hex=_b2_tx, b2_reg_vout=0x100000000, delay_blocks=144)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x13, _c13, 0x00, b2_reg_txid_hex=_b2_tx, b2_reg_vout=0, delay_blocks=-1)
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, b"\x6a\x05SLNK\x13\x22\x01" + b"\x00" * 33)  # 34B rejected for 0x13
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, _f13[:-1] + b"\x01")  # loc_type != 0x00 rejected
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, b"\x6a\x05SLNK\x01" + _f13[7:])  # 74B rejected for 0x01
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, _f13 + b"\x00\x00")  # > 83B

    # parse_p2wsh_owner_policy / parse_p2wsh_branch_script round-trip across all OwnerScriptPolicy templates
    _bks_ab = {"m": 2, "pks": sorted([p1, p2, p3])}
    _bks_cd = {"m": 1, "pks": sorted([p4, p5])}
    for _opol in (
        {"kind": "multisig", "m": 2, "pks": sorted([p1, p2, p3])},
        {"kind": "branch", "template": "either_of_2", "keys": canonical_branch_pair(p4, _bks_ab)},
        {"kind": "branch", "template": "either_of_2", "keys": canonical_branch_pair(_bks_ab, _bks_cd)},
        {"kind": "branch", "template": "both_of_2", "keys": canonical_branch_pair(p4, _bks_ab)},
        {"kind": "branch", "template": "both_of_2", "keys": canonical_branch_pair(_bks_ab, _bks_cd)},
        {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": min(p1, p2), "b": max(p1, p2), "arbiter": p3}},
        {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": min(p1, p2), "b": max(p1, p2), "arbiter": _bks_cd}},
    ):
        _ospk, _ows = compile_script_policy(_opol)
        assert _ows is not None
        _parsed_opol = parse_p2wsh_owner_policy(_ows)
        assert _parsed_opol is not None and compile_script_policy(_parsed_opol) == (_ospk, _ows), f"Round-trip failed for {_opol}: {_parsed_opol}"
    assert parse_p2wsh_branch_script(b"") is None and parse_p2wsh_owner_policy(b"\x63\x67\x68") is None

    # RFC 8949 §4.2 deterministic CBOR (floats, canonical NaN, map key ordering, no semantic duplicates)
    assert _is_valid_cbor_map(b"\xa2\x01\xf5\x02\xf4")  # {1: true, 2: false}
    assert not _is_valid_cbor_map(b"\xa2\x02\xf5\x01\xf4")  # unsorted map keys
    assert not _is_valid_cbor_map(bytes.fromhex("a26161f5780161f4"))  # non-canonical text len dup
    assert not _is_valid_cbor_map(bytes.fromhex("a26161f56161f4"))  # duplicate text-string map key {"a": true, "a": false}
    assert not _is_valid_cbor_map(bytes.fromhex("a201f51801f4"))  # non-canonical int dup
    assert not _is_valid_cbor_map(bytes.fromhex("a2a2010203046178a2030401026179"))  # unsorted inner map key
    assert not _is_valid_cbor_map(bytes.fromhex("a2f90000f5fa00000000f4"))  # float16/float32 0.0 dup
    assert not _is_valid_cbor_map(bytes.fromhex("bb000000000000000100f4"))  # non-canonical 8B map len
    assert _is_valid_cbor_map(bytes.fromhex("a101f90000"))  # canonical f16 0.0
    assert _is_valid_cbor_map(bytes.fromhex("a101f98000"))  # canonical f16 -0.0
    assert _is_valid_cbor_map(bytes.fromhex("a101f97e00"))  # canonical f16 NaN
    assert not _is_valid_cbor_map(bytes.fromhex("a101f97e01"))  # non-canonical NaN payload
    assert not _is_valid_cbor_map(bytes.fromhex("a101fa00000000"))  # non-canonical f32 0.0
    assert not _is_valid_cbor_map(bytes.fromhex("a101fa80000000"))  # non-canonical f32 -0.0
    assert not _is_valid_cbor_map(bytes.fromhex("a101fa7f800000"))  # non-canonical f32 +Inf
    assert _is_valid_cbor_map(bytes.fromhex("a101fa47c35000"))  # canonical f32 100000.0
    assert not _is_valid_cbor_map(bytes.fromhex("a101fb40f86a0000000000"))  # non-canonical f64 100000.0
    assert _is_valid_cbor_map(bytes.fromhex("a101fb3ff199999999999a"))  # canonical f64 1.1
    # SPEC-01 §4.1 CBOR exact container/tag depth <= 16 (incl. empty innermost containers) & numeric int/float key duplicates
    assert _is_valid_cbor_map(b"\xa1\x01" * 16 + b"\xf5")  # 16 maps + scalar
    assert not _is_valid_cbor_map(b"\xa1\x01" * 17 + b"\xf5")  # 17 maps + scalar
    assert _is_valid_cbor_map(b"\xa1\x01" * 15 + b"\xa0")  # 16 maps, empty innermost {}
    assert not _is_valid_cbor_map(b"\xa1\x01" * 16 + b"\xa0")  # 17 maps, empty innermost {}
    assert _is_valid_cbor_map(b"\xa1\x01" + b"\x81" * 14 + b"\x80")  # 1 map + 15 arrays = 16
    assert not _is_valid_cbor_map(b"\xa1\x01" + b"\x81" * 15 + b"\x80")  # 1 map + 16 arrays = 17
    assert _is_valid_cbor_map(b"\xa1\x01" * 15 + b"\xc0\x60")  # 15 maps + 1 tag = 16
    assert not _is_valid_cbor_map(b"\xa1\x01" * 16 + b"\xc0\x60")  # 16 maps + 1 tag = 17
    assert not _is_valid_cbor_map(bytes.fromhex("a200f5f90000f4"))  # {0: true, 0.0(f16): false}
    assert not _is_valid_cbor_map(bytes.fromhex("a200f5f98000f4"))  # {0: true, -0.0(f16): false}
    assert not _is_valid_cbor_map(bytes.fromhex("a217f5f94dc0f4"))  # {23: true, 23.0(f16): false}
    assert not _is_valid_cbor_map(bytes.fromhex("a220f5f9bc00f4"))  # {-1: true, -1.0(f16): false}
    assert not _is_valid_cbor_map(bytes.fromhex("a21a000186a0f5fa47c35000f4"))  # {100000: true, 100000.0(f32): false}
    assert not _is_valid_cbor_map(bytes.fromhex("a21a01000001f5fb4170000010000000f4"))  # {16777217: true, 16777217.0(f64): false}
    assert not _is_valid_cbor_map(bytes.fromhex("a2f90000f5f98000f4"))  # {+0.0(f16): true, -0.0(f16): false}
    assert _is_valid_cbor_map(bytes.fromhex("a200f5f93e00f4"))  # {0: true, 1.5(f16): false}
    assert _is_valid_cbor_map(bytes.fromhex("a200f5f97e00f4"))  # {0: true, NaN(f16): false}
    assert _is_valid_cbor_map(bytes.fromhex("a21a000186a0f5fa47c35040f4"))  # {100000: true, 100000.5(f32): false}

    # Strict I-JSON clientDataJSON & RpIdStr / exact-host origin
    assert _parse_fido2_client_data(b'{"a":1e9999}') is None
    assert _parse_fido2_client_data(b'{"a":"\\ud800"}') is None
    assert _parse_fido2_client_data(b'{"\\udfff":"x"}') is None
    assert _parse_fido2_client_data(b'{"a":"\\ufdd0"}') is None
    assert _parse_fido2_client_data(b'{"a":"\\uffff"}') is None
    assert _parse_fido2_client_data(b'{"a":' + b"[" * 16 + b"]" * 16 + b"}") is None  # depth 17
    assert _parse_fido2_client_data(b'{"a":' + b"[" * 15 + b"]" * 15 + b"}") is not None  # depth 16
    assert not is_valid_rp_id("127.0.0.1") and not is_valid_rp_id("0.1") and not is_valid_rp_id("a.123")
    assert is_valid_rp_id("localhost") and is_valid_rp_id("sub.xn--p1ai")
    assert not _fido2_origin_matches_rp_id("http://localhost:8080", "localhost")
    assert _fido2_origin_matches_rp_id("http://localhost:8080", "localhost", allow_http_localhost=True)
    assert not _fido2_origin_matches_rp_id("http://evil.localhost", "localhost", allow_http_localhost=True)
    assert _fido2_origin_matches_rp_id("https://sso.example.org", "example.org", expected_hosts=("sso.example.org",))
    assert not _fido2_origin_matches_rp_id("https://evil.example.org", "example.org", expected_hosts=("sso.example.org",))

    # JCS L1-20 fixes (allow_typed_lf, envelope vs bare, dual-type, BOM/array before depth, key errors)
    assert jcs_validate(b'{"role":"a\\nb","type":"seallink-card/1"}', allow_typed_lf=False) == (False, "WIRE_STRING")
    assert jcs_validate(b'{"payload":{"type":"seallink-grant/1"},"terms_text":"a\\nb"}') == (False, "WIRE_STRING")
    assert jcs_validate(b'{"payload":{"terms_text":"a\\nb","type":"seallink-grant/1"},"type":"seallink-card/1"}')[0] is True
    assert jcs_validate(b"\xef\xbb\xbf" + b'{"a":' * 17 + b"1" + b"}" * 17) == (False, "WIRE_JSON")
    assert jcs_validate(b"[" * 17 + b"]" * 17) == (False, "WIRE_JSON")
    assert jcs_validate(b"{+1:2}") == (False, "WIRE_JSON")
    assert jcs_validate(b"{.5:2}") == (False, "WIRE_JSON")
    assert jcs_validate(b'{"a":+1}') == (False, "WIRE_NUMBER")

    # Standalone hex hygiene (L1-26), duplicate pools (L3-32), guardian event class (L1-24), unknown network (L4-13)
    assert not is_valid_compressed_pubkey("02" + " " + p1[3:])
    assert not is_valid_p256_compressed_pubkey("02" + " " + rfc_p256_pk_exp[3:])
    assert not fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e0["pk"], _f2_e0["sig"], "00 " * 37, _f2_e0["client_data_hex"], "seallink.local")[0]
    _r85_dup = {**_r85_d, "pools": [_r85_d["pools"][0], _r85_d["pools"][0]]}
    assert check_whole_parent_budget_r85(_r85_dup)[0] is False
    assert _check_namecoin_version_rules(0x00010004, network="bogus:net", height=10, is_auxpow=False) is False
    _expect_any_ve(_namecoin_pow_limit, "bogus:net")

    # D17-H27: Exhaustive refusal-return / wrong-code / boundary coverage
    assert jcs_validate(b'{"a":01,"b":}') == (False, "WIRE_JSON")
    assert jcs_validate(b'{"a":01x}') == (False, "WIRE_JSON")
    assert jcs_validate(b'{"a":01,"b":"unterm') == (False, "WIRE_JSON")
    assert jcs_validate(b'{"a":01') == (False, "WIRE_JSON")
    assert jcs_validate(b'{"a":-01,"b":null}') == (False, "WIRE_VALUE")
    assert _sanitize_malformed_numbers_for_scan("01,x") == ("0,x", True)
    assert ed25519_verify(b"m", 123, "00" * 64) is False  # type: ignore[arg-type]
    assert _fido2_origin_matches_rp_id("https://evil.com", "example.org") is False
    assert _parse_fido2_client_data(b'{"a":"\\ufdef"}') is None
    _x1_mut = xonly_pubkey(deterministic_privkey("ref-sig-non-str"))
    assert verify_signature_set(b"m", {"m": 1, "pks": [_x1_mut]}, [{"pk": _x1_mut, "sig": 123}], "bip340") == (False, "WIRE_SIGNATURE")  # type: ignore[list-item]
    # Branch script exact boundaries (5-of-5 max 349B, single-key both_of_2, truncated boundaries)
    _bks_5 = {"m": 5, "pks": sorted([p1, p2, p3, p4, p5])}
    _bks_5_alt = {"m": 5, "pks": sorted([compressed_pubkey(deterministic_privkey(f"bks5-e{i}")) for i in range(5)])}
    _pol_349 = {"kind": "branch", "template": "either_of_2", "keys": canonical_branch_pair(_bks_5, _bks_5_alt)}
    _spk_349, _ws_349 = compile_script_policy(_pol_349)
    assert _ws_349 is not None and len(_ws_349) == 349 and parse_p2wsh_branch_script(_ws_349) == _pol_349
    assert _parse_branch_clause(bytes([33]) + bytes.fromhex(p1) + bytes([OP_CHECKSIG]), 0, verify=False) == (p1, 35)
    assert parse_p2wsh_branch_script(b"\x63") is None
    assert parse_p2wsh_branch_script(bytes([OP_IF, 33]) + bytes.fromhex(p1) + bytes([OP_CHECKSIG])) is None
    assert parse_p2wsh_branch_script(bytes([OP_IF, 0x52])) is None
    # OP_RETURN exact uint64/uint16/uint32 boundaries
    assert decode_opreturn(encode_opreturn(0x0B, _c13, h_c=0))["h_c"] == 0
    assert decode_opreturn(encode_opreturn(0x0B, _c13, h_c=0xFFFFFFFFFFFFFFFF))["h_c"] == 0xFFFFFFFFFFFFFFFF
    assert decode_opreturn(encode_opreturn(0x13, _c13, b2_reg_txid_hex=_b2_tx, b2_reg_vout=0, delay_blocks=0))["delay_blocks"] == 0
    _d13_max = decode_opreturn(encode_opreturn(0x13, _c13, b2_reg_txid_hex=_b2_tx, b2_reg_vout=0xFFFFFFFF, delay_blocks=0xFFFFFFFF))
    assert _d13_max["b2_reg_vout"] == 0xFFFFFFFF and _d13_max["delay_blocks"] == 0xFFFFFFFF
    # check_guardian_policy_consistency vout boundaries & negative rejections
    assert check_guardian_policy_consistency({**_gp_base, "next_roster_vout": -1}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "next_roster_vout": 0}) == (True, "OK")
    assert check_guardian_policy_consistency({**_gp_base, "slots": [{"slot": 1, "action": "new_vacant", "new_vacant_vout": -1, "new_vacant_policy": _both_da}]}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "next_roster_vout": 1, "slots": [{"slot": 1, "action": "new_vacant", "new_vacant_vout": 0, "new_vacant_policy": _both_da}]}) == (True, "OK")
    # CVE-2012-2459 odd-position duplicate rejection in verify_btc_merkle_branch
    _dup_txid = sha256(b"cve-2012-2459").hex()
    _dup_le = bytes.fromhex(_dup_txid)[::-1]
    assert verify_btc_merkle_branch(_dup_le, 1, [_dup_txid], dsha256(_dup_le + _dup_le)) is False
    # Non-empty scriptSig on SegWit NAME_UPDATE proof MUST refuse TICKET_PROOF_INVALID (L3899)
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_prev, _nu_new, _p2wpkh_wit(_spv_sk, _spv_pk), in_script_sig=b"\x01"), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Namecoin version rules strict chain_id mismatch & unknown network in _height_allows_auxpow
    assert _check_namecoin_version_rules((2 << 16) | 2, network="main", height=20000, is_auxpow=False) is False
    assert _height_allows_auxpow(100, "bogus") is False

    # 10. Wave 5.3 logic-audit cryptographic & protocol negative controls (zero weakening of defence-in-depth)
    # 10a. BIP-340, Ed25519 (incl. (R, L-s) negated-x forgery & small-order A/R), P-256 low-S forgery & DER
    _expect_any_ve(guardian_approval_digest, {"type": "seallink-assent/1"}, True, "id/g")
    _expect_any_ve(guardian_approval_digest, {"type": "seallink-assent/1"}, 1, "")
    _expect_any_ve(journal_commit_init, "zz", "regtest", _ptr32)
    _expect_any_ve(journal_commit_init, _ptr32, "regtest", "zz")
    _expect_any_ve(schnorr_sign, b"\x00" * 31, sk0)
    _expect_any_ve(schnorr_sign, msg0, b"\x01" * 31)
    _expect_any_ve(schnorr_sign, msg0, sk0, b"\x01" * 31)
    assert schnorr_verify(msg0, pk0_exp, 123) is False  # type: ignore[arg-type]
    assert schnorr_verify(msg0, pk0_exp, _P.to_bytes(32, "big").hex() + (1).to_bytes(32, "big").hex()) is False
    assert schnorr_verify(msg0, pk0_exp, (1).to_bytes(32, "big").hex() + _N.to_bytes(32, "big").hex()) is False
    assert _ed_is_identity((0, 2, 1, 0)) is False and _ed_is_identity((1, 1, 1, 1)) is False
    _ed_id_hex = (b"\x01" + b"\x00" * 31).hex()
    _ed_bad_pt = (b"\xff" * 32).hex()  # y >= p -> _ed_decode_point is None
    assert ed25519_verify(b"", _ed_bad_pt, ed_sig1_exp) is False
    assert ed25519_verify(b"", ed_pk1_exp, _ed_bad_pt + ed_sig1_exp[64:]) is False
    assert ed25519_verify(b"", _ed_id_hex, ed_sig1_exp) is False
    assert ed25519_verify(b"", ed_pk1_exp, _ed_id_hex + ed_sig1_exp[64:]) is False
    # Negated-x forgery: s' = L - s yields lhs = (-rhs_x, rhs_y) so Y matches while X differs!
    _ed_sig_negx = ed_sig1_exp[:64] + ((_ED_L - _ed_s_orig) % _ED_L).to_bytes(32, "little").hex()
    assert ed25519_verify(b"", ed_pk1_exp, _ed_sig_negx) is False
    _expect_any_ve(p256_sign_low_s, b"\x00" * 31, rfc_p256_sk)
    _expect_any_ve(p256_sign_low_s, rfc_h, b"\x01" * 31)
    assert p256_verify_low_s(rfc_h, rfc_p256_pk_exp, 123) is False  # type: ignore[arg-type]
    assert p256_verify_low_s(sha256(b"wrong-p256-msg"), rfc_p256_pk_exp, rfc_r + rfc_low_s) is False
    _expect_any_ve(p256_der_to_raw_low_s, b"\x31\x06\x02\x01\x01\x02\x01\x01")
    _expect_any_ve(p256_der_to_raw_low_s, b"\x30\x05\x02\x01\x01\x02\x01\x01")
    _expect_any_ve(p256_der_to_raw_low_s, b"\x30\x05\x02\x00\x02\x01\x01\x01")
    assert parse_bip66_der_sig(b"\x31\x06\x02\x01\x01\x02\x01\x01\x01") is None
    assert parse_bip66_der_sig(b"\x30\x07\x02\x01\x01\x02\x01\x01\x01") is None
    assert parse_bip66_der_sig(b"\x30\x06\x02\x00\x02\x02\x01\x01\x01") is None
    assert parse_bip66_der_sig(b"\x30\x06\x02\x02\x01\x01\x02\x00\x01") is None
    assert parse_bip66_der_sig(b"\x30\x07\x02\x01\x01\x02\x01\x01\x00\x01") is None

    # 10b. CBOR floats, FIDO2 entry/origin/presence, SignatureSet & Envelope guards
    assert not _is_valid_cbor_map(bytes.fromhex("a101fa7fc00000"))  # non-canonical f32 NaN
    assert not _is_valid_cbor_map(bytes.fromhex("a101fb7ff800000000000000"))  # non-canonical f64 NaN
    assert not _is_valid_cbor_map(bytes.fromhex("a101fb7ff000000000000000"))  # non-canonical f64 +Inf
    assert _fido2_origin_matches_rp_id("http://example.org", "example.org") is False
    assert _fido2_origin_matches_rp_id("https://example.org:080", "example.org") is False
    assert _fido2_origin_matches_rp_id("https://example.org:abc", "example.org") is False
    assert fido2_verify_entry("bip340", _f2_d0, _f2_e0["pk"], _f2_e0["sig"], _f2_e0["authenticator_data_hex"], _f2_e0["client_data_hex"], "seallink.local")[0] is False
    assert fido2_verify_entry("fido2-eddsa", b"\x00" * 31, _f2_e0["pk"], _f2_e0["sig"], _f2_e0["authenticator_data_hex"], _f2_e0["client_data_hex"], "seallink.local")[0] is False
    assert fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e0["pk"], _f2_e0["sig"], _f2_e0["authenticator_data_hex"], _f2_e0["client_data_hex"], "127.0.0.1")[0] is False
    assert fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e0["pk"], _f2_e0["sig"], _f2_e0["authenticator_data_hex"], 123, "seallink.local")[0] is False  # type: ignore[arg-type]
    assert fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e0["pk"], _f2_e0["sig"], _f2_e0["authenticator_data_hex"], "", "seallink.local")[0] is False
    assert fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e0["pk"], _f2_e0["sig"], _f2_e0["authenticator_data_hex"], "aa" * 2049, "seallink.local")[0] is False
    assert fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e0["pk"], _f2_e0["sig"], _f2_e0["authenticator_data_hex"].upper(), _f2_e0["client_data_hex"], "seallink.local")[0] is False
    assert fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_e0["pk"], _f2_e0["sig"], _f2_e0["authenticator_data_hex"], _f2_e0["client_data_hex"].upper(), "seallink.local")[0] is False
    _f2_sk_ed = sha256(b"ref-f2-logic-ed")
    _f2_pk_ed = ed25519_pubkey(_f2_sk_ed)
    _f2_ad_bad_rp = (b"\x00" * 32) + b"\x01\x00\x00\x00\x00"
    _f2_cd_ok_b = json.dumps({"type": "webauthn.get", "challenge": base64url_nopad(_f2_d0), "origin": "https://seallink.local"}, separators=(",", ":")).encode()
    _f2_ad_ok_b = sha256(b"seallink.local") + b"\x01\x00\x00\x00\x00"
    _f2_cd_bt_b = json.dumps({"type": "webauthn.create", "challenge": base64url_nopad(_f2_d0), "origin": "https://seallink.local"}, separators=(",", ":")).encode()
    _f2_cd_bc_b = json.dumps({"type": "webauthn.get", "challenge": base64url_nopad(b"\x99" * 32), "origin": "https://seallink.local"}, separators=(",", ":")).encode()
    assert fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_pk_ed, ed25519_sign(_f2_ad_bad_rp + sha256(_f2_cd_ok_b), _f2_sk_ed), _f2_ad_bad_rp.hex(), _f2_cd_ok_b.hex(), "seallink.local")[0] is False
    assert fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_pk_ed, ed25519_sign(_f2_ad_ok_b + sha256(_f2_cd_bt_b), _f2_sk_ed), _f2_ad_ok_b.hex(), _f2_cd_bt_b.hex(), "seallink.local")[0] is False
    assert fido2_verify_entry("fido2-eddsa", _f2_d0, _f2_pk_ed, ed25519_sign(_f2_ad_ok_b + sha256(_f2_cd_bc_b), _f2_sk_ed), _f2_ad_ok_b.hex(), _f2_cd_bc_b.hex(), "seallink.local")[0] is False
    assert check_signature_set_presence({"policy": "bad", "sigs": [{}]}, "up") is False
    assert check_signature_set_presence({"policy": {"alg": "bip340"}, "sigs": [{}]}, "up") is False
    assert check_signature_set_presence({"policy": {"alg": "fido2-eddsa"}, "sigs": []}, "up") is False
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [_pk_s1]}, "sigs": [_sig_s1_ok]}, expected_policy={"m": 2, "pks": [_pk_s1]}) == (False, "WIRE_SIGNATURE")
    _sig_s2_out = {"pk": _pk_s2, "sig": schnorr_sign(msg0, deterministic_privkey("ref-s2-out"))}
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [_pk_s1]}, "sigs": [_sig_s2_out]}) == (False, "WIRE_SIGNATURE")
    assert verify_signature_set(msg0, {"policy": {"m": 1, "pks": [_pk_s1]}, "sigs": [_sig_s1_ok, _sig_s1_ok]}) == (False, "WIRE_SIGNATURE")
    assert verify_envelope_signatures({"payload": {"type": "seallink-statement/1", "statement_kind": "transport-binding"}, "signatures": {"guardian_approvals": []}}) == (False, "WIRE_SIGNATURE")
    _g_dup_p = {"type": "seallink-assent/1", "target_id": _ptr32}
    _g_ap1 = {"slot": 1, "revision": 1, "guardian_name": "id/g1", "signature_set": {"policy": {"m": 1, "pks": [_pk_s1]}, "sigs": [{"pk": _pk_s1, "sig": schnorr_sign(guardian_approval_digest(_g_dup_p, 1, "id/g1"), _sk_s1)}]}}
    assert verify_envelope_signatures({"payload": _g_dup_p, "signatures": {"guardian_approvals": [_g_ap1, _g_ap1]}}) == (False, "WIRE_SIGNATURE")

    # 10c. Scripts, OP_RETURN, Predicates, Guardian Policy
    assert is_valid_branch_key_spec({"m": 1, "pks": sorted([p1, _p1_opp])}) is False
    assert parse_p2wsh_multisig_script(b"\x51" + b"\x00" * 34 + b"\xae") is None
    assert parse_p2wsh_multisig_script(b"\x51\x21" + bytes.fromhex(p1) + b"\x51\xaf") is None
    assert parse_p2wsh_multisig_script(b"\x60\x21" + bytes.fromhex(p1) + b"\x51\xae") is None
    assert parse_p2wsh_multisig_script(b"\x51\x21" + bytes.fromhex(p1) + b"\x60\xae") is None
    assert _parse_branch_clause(bytes([33]) + bytes.fromhex(p1) + bytes([OP_CHECKSIGVERIFY]), 0, verify=False) is None
    assert _parse_branch_clause(bytes([0x52, 33]) + bytes.fromhex(p1) + bytes([33]) + bytes.fromhex(p2) + bytes([0x53, OP_CHECKMULTISIG]), 0, verify=False) is None
    assert _parse_branch_clause(bytes([0x52, 33]) + bytes.fromhex(p1) + bytes([33]) + bytes.fromhex(p2) + bytes([0x52, OP_CHECKMULTISIGVERIFY]), 0, verify=False) is None
    assert parse_p2wsh_branch_script(_ws_349 + b"\x68") is None  # trailing byte after OP_ENDIF on either_of_2
    _, _ws_aob = compile_script_policy({"kind": "branch", "template": "arbiter_or_both", "keys": {"a": p_lo, "b": p_hi, "arbiter": p3}})
    assert _ws_aob is not None and parse_p2wsh_branch_script(_ws_aob + b"\x68") is None
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": True, "keys": {"disposer": p1, "challenger": p2, "guardian": p3}})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", compile_script_policy, {"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": 1, "keys": {"disposer": p1, "challenger": p2, "guardian": compressed_pubkey(deterministic_privkey("p2-opp")) if False else ("03" if p2[:2] == "02" else "02") + p2[2:]}})
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_output, encode_name_output("NAME_UPDATE", b"\x00\x14" + b"\x11" * 20, name=b"id/t", value=b"")[:-22] + b"\x01\x14" + b"\x11" * 20)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_output, encode_name_output("NAME_UPDATE", b"\x00\x20" + b"\x11" * 32, name=b"id/t", value=b"")[:-34] + b"\x01\x20" + b"\x11" * 32)
    _expect_any_ve(encode_opreturn, 0x0B, _c13, h_c=True)
    _expect_any_ve(encode_opreturn, 0x0B, _c13, h_c="0")
    _expect_any_ve(encode_opreturn, 0x0B, _c13, h_c=1 << 64)
    _expect_any_ve(encode_opreturn, 0x0B, _c13, loc_type=0x01, h_c=1)
    _expect_any_ve(encode_opreturn, 0x0B, _c13, pointer_hex=_c13, h_c=1)
    _expect_any_ve(encode_opreturn, 0x13, _c13, pointer_hex=_c13, b2_reg_txid_hex=_b2_tx, b2_reg_vout=0, delay_blocks=1)
    _expect_any_ve(encode_opreturn, 0x13, _c13, h_c=1, b2_reg_txid_hex=_b2_tx, b2_reg_vout=0, delay_blocks=1)
    _expect_any_ve(encode_opreturn, 0x13, _c13, b2_reg_txid_hex=123, b2_reg_vout=0, delay_blocks=1)
    _expect_any_ve(encode_opreturn, 0x13, _c13, b2_reg_txid_hex="zz", b2_reg_vout=0, delay_blocks=1)
    _expect_any_ve(encode_opreturn, 0x13, _c13, b2_reg_txid_hex=_b2_tx, b2_reg_vout="0", delay_blocks=1)
    _expect_any_ve(encode_opreturn, 0x13, _c13, b2_reg_txid_hex=_b2_tx, b2_reg_vout=True, delay_blocks=1)
    _expect_any_ve(encode_opreturn, 0x13, _c13, b2_reg_txid_hex=_b2_tx, b2_reg_vout=0, delay_blocks=True)
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, b"\x6b" + _f01_ok[1:])
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, b"\x6a\x04SLNK\x01\x22" + b"\x01" + b"\x00" * 33)
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, b"\x6a\x05SLNK\x01\x22" + b"\x01" + b"\x00" * 32 + b"\x01")  # loc 0x01 with 34B payload!
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn_with_criticality, b"\x6b\x05SLNK\x20\x22" + b"\x01" + b"\x00" * 33)
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn_with_criticality, b"\x6a\x05SLNK\x20\x22" + b"\x01" + b"\x00" * 32 + b"\x01")
    assert verify_merkle_proof({"root": 123, "leaf_digest": _ptr32, "steps": []}) is False
    _expect_any_ve(build_salted_set_merkle, [_ae], depth=1, mask_seed=b"\x00" * 31)
    assert validate_predicate({"hash_eq": "not-hex64"}) is False
    assert narrows_predicate({"eq": "b"}, {"eq": "a"}) is False
    assert narrows_predicate({"eq": True}, {"eq": 1}) is False
    assert narrows_predicate({"eq": "a"}, {"not_in": ["a"]}) is False
    assert narrows_predicate({"eq": "ba"}, {"prefix": "a"}) is False
    assert narrows_predicate({"eq": "ab"}, {"suffix": "a"}) is False
    assert narrows_predicate({"eq": "6"}, {"range": ["0", "5"]}) is False
    assert narrows_predicate({"eq": "abc"}, {"range": ["0", "5"]}) is False
    assert narrows_predicate({"in": ["0", "6"]}, {"range": ["0", "5"]}) is False
    assert check_disjoint_ranges_r86({"delegate": {"groups": [{"ranges": [{"count": True, "first": 0, "txid": _ptr32}]}]}}) is False
    assert check_guardian_policy_consistency({**_gp_base, "disposer_pk": p1, "arbiter_pk": _p1_opp}) == (False, "ORIGIN_UNVERIFIED")
    assert check_guardian_policy_consistency({**_gp_base, "next_roster_vout": True}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "slots": [{"slot": 1, "action": "new_vacant", "new_vacant_vout": True, "new_vacant_policy": _both_da}]}) == (False, "WIRE_INTEGER")
    assert check_guardian_policy_consistency({**_gp_base, "slots": [{"slot": 1, "vacant_utxo": {"txid": _ptr32}}]}) == (False, "WIRE_MEMBER")
    assert check_guardian_policy_consistency({**_gp_base, "slots": [{"slot": 1, "vacant_utxo": {"vout": 0}}]}) == (False, "WIRE_MEMBER")
    _expect_any_ve(derive_guardian_event_class, {"type": "seallink-statement/1", "statement_kind": "transport-binding"})
    assert derive_guardian_event_class({"type": "seallink-grant/1", "capabilities": [{"action": "mail/read"}], "revocation": {"mode": "seal", "kind": "revocable"}}) == "routine_read"

    # 10d. RFC 9162, SMT-256 wrong-root killer, BTC Merkle, Tier-2 SPV & AuxPoW
    assert rfc9162_root_from_peaks([_ptr32], 0) is None
    assert rfc9162_append_leaf_to_peaks([_ptr32], 0, c_leaves[0]) is None
    assert smt_verify_proof({**p_inc, "root": "00" * 32}) is False  # CRITICAL: kills L3482 and->or!
    assert smt_verify_proof({**p_inc, "key_str": 123}) is False
    assert smt_verify_proof({**p_inc, "bitmap_hex": "aa"}) is False
    assert smt_verify_proof({**p_inc, "siblings": "bad"}) is False
    assert verify_btc_merkle_branch(b"\x11" * 32, 0, [], b"\x11" * 31) is False
    # SegWitNameUpdateProof: branch length mismatch (incl. uneven-depth internal-node Merkle forgery!), coinbase extra >=38B output, bad witness items, registrar hash160 mismatch
    assert verify_segwit_name_update_proof({**_pf_ok, "txid_branch": []}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _dum_sib = b"\x77" * 32
    _w_pair_l = dsha256(b"\x00" * 32 + _tx_ok_t["wtxid_le"])
    _w_pair_r = dsha256(_dum_sib + _dum_sib)
    _w_root_d2 = dsha256(_w_pair_l + _w_pair_r)
    _cb_d2 = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [b"\x00" * 32])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + dsha256(_w_root_d2 + b"\x00" * 32))])
    _cb_d2_t = parse_raw_tx(_cb_d2)
    _left_d2 = dsha256(_cb_d2_t["txid_le"] + _dum_sib)
    _mr_d2 = dsha256(_left_d2 + _tx_ok_t["txid_le"])
    _bh_d2 = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr_d2 + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    assert verify_segwit_name_update_proof({
        **_pf_ok,
        "block_hash": dsha256(_bh_d2)[::-1].hex(),
        "block_header_hex": _bh_d2.hex(),
        "coinbase_tx_hex": _cb_d2.hex(),
        "coinbase_merkle_branch": [_dum_sib[::-1].hex(), _tx_ok_t["txid"]],
        "tx_index": 1,
        "txid_branch": [_left_d2[::-1].hex()],  # depth 1 != d_tree=2, yet verifies against _mr_d2!
        "wtxid_branch": ["00" * 32, _w_pair_r[::-1].hex()],
        "wtxid_coinbase_branch": [_tx_ok_t["wtxid"], _w_pair_r[::-1].hex()],
    }, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "wtxid_branch": []}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_ok, "wtxid_coinbase_branch": []}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Coinbase with 2 outputs where 2nd output is >=38B non-commitment -> kills L3819 and->or!
    _cb_extra_out = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [b"\x00" * 32])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + dsha256(dsha256(b"\x00" * 32 + _tx_ok_t["wtxid_le"]) + b"\x00" * 32)), (0, b"\x00" * 40)])
    _cb_ex_t = parse_raw_tx(_cb_extra_out)
    _bh_ex = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + dsha256(_cb_ex_t["txid_le"] + _tx_ok_t["txid_le"]) + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    assert verify_segwit_name_update_proof({**_pf_ok, "block_hash": dsha256(_bh_ex)[::-1].hex(), "block_header_hex": _bh_ex.hex(), "coinbase_tx_hex": _cb_extra_out.hex(), "txid_branch": [_cb_ex_t["txid"]]}, _spv_pol, "id/t")[0] is True
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_prev, _nu_new, _p2wpkh_wit(_spv_sk, _spv_pk), cb_wit=[b"\x00" * 32, b"\x00" * 32]), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # P2WPKH witness with wrong pubkey / empty sig; P2WSH witness with real multisig sig + non-empty dummy / wrong ws / empty sig; registrar hash160 mismatch
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_prev, _nu_new, lambda _u: [b"\x01", bytes.fromhex(_spv_pk2)]), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _assert_returns((False, "TICKET_PROOF_INVALID"), verify_segwit_name_update_proof, _mk_spv_proof(_nu_prev, _nu_new, lambda _u: [b"", bytes.fromhex(_spv_pk)]), _spv_pol, "id/t")
    _ms_sig = lambda _u: _sign_ecdsa_der(compute_bip143_sighash(_u, 0, _spv_ms_ws, 1000, 0x01), _spv_sk)
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_ms_prev, _nu_ms_new, lambda _u: [b"\x01", _ms_sig(_u), _spv_ms_ws]), _spv_ms_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_ms_prev, _nu_ms_new, lambda _u: [b"", _ms_sig(_u), b"\x51"]), _spv_ms_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_ms_prev, _nu_ms_new, lambda _u: [b"", b"", _spv_ms_ws]), _spv_ms_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nn_reg_pkh, _nf_out, _p2wpkh_wit(_spv_sk, _spv_pk)), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Namecoin version rules & AuxPoW duplicate magic / wrong merkle_nonce
    assert _check_namecoin_version_rules(1, network="main", height=100, is_auxpow=True) is False
    _cb_dup_magic = _mk_cb_empty_vout(b"\xfa\xbe\x6d\x6d" + _aux_root_be + struct.pack("<II", 1, 0) + b"\xfa\xbe\x6d\x6d")
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "parent_coinbase_hex": _cb_dup_magic.hex(), "parent_header_hex": _mine_hdr(1, dsha256(_cb_dup_magic)).hex()}, network="regtest") is False
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "chain_merkle_nonce": 1}, network="regtest") is False

    # 11. Wave 1 (draft.18) unit tests: D18-DEC-1, D18-M01, D18-H01, D18-H07, D18-M06
    # 11a. D18-DEC-1: Symmetric BIP-340 tagged FencedJournal commitments
    _d18_jid = sha256(b"d18-jid").hex()
    _d18_gen = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    _d18_c0 = journal_commit_init(_d18_jid, "main", _d18_gen)
    assert _d18_c0 == tagged_hash(
        "seallink-journal-init/1",
        jcs_encode({"genesis": _d18_gen, "journal_id": _d18_jid, "network": "main"}),
    ).hex()
    _d18_ent = {"type": "seallink-journal-entry/1", "journal_id": _d18_jid, "pos": 1, "prev_commitment": _d18_c0, "kind": "boundary", "body": {"block_height": 1, "block_hash": _d18_gen, "header_time": 1700000000}}
    _d18_c1 = journal_commit_step(_d18_c0, _d18_ent)
    assert _d18_c1 == tagged_hash("seallink-journal-step/1", bytes.fromhex(_d18_c0) + jcs_encode(_d18_ent)).hex()
    assert _d18_c1 != tagged_hash("seallink-journal/1", bytes.fromhex(_d18_c0) + jcs_encode(_d18_ent)).hex()
    _expect_any_ve(journal_commit_step, "zz", _d18_ent)
    _expect_any_ve(journal_commit_step, "00" * 31, _d18_ent)

    # 11b. D18-M01: RFC 8949 Tag 2/3 bignum rules + numeric-key dedup + clientDataJSON parse_int binary64 range guard
    _bn_2p64 = b"\xc2\x49\x01" + b"\x00" * 8  # Tag 2, 9B = 2^64 (valid canonical)
    _bn_neg_2p64 = b"\xc3\x49\x01" + b"\x00" * 8  # Tag 3, 9B = -1 - 2^64 (valid canonical)
    _bn_2p64_pad = b"\xc2\x4a\x00\x01" + b"\x00" * 8  # leading 0x00 (INVALID)
    _bn_small = b"\xc2\x48" + b"\xff" * 8  # 8B = 2^64 - 1 fits in major 0 (INVALID)
    _bn_empty = b"\xc2\x40"  # empty bignum (INVALID)
    _bn_non_bs = b"\xc2\x01"  # Tag 2 wrapping int, not byte string (INVALID)
    _bn_trunc = b"\xc2"  # Tag 2 with no payload (INVALID)
    assert _is_valid_cbor_map(b"\xa1\x01" + _bn_2p64)
    assert _is_valid_cbor_map(b"\xa1\x01" + _bn_neg_2p64)
    assert not _is_valid_cbor_map(b"\xa1\x01" + _bn_2p64_pad)
    assert not _is_valid_cbor_map(b"\xa1\x01" + _bn_small)
    assert not _is_valid_cbor_map(b"\xa1\x01" + _bn_empty)
    assert not _is_valid_cbor_map(b"\xa1\x01" + _bn_non_bs)
    assert not _is_valid_cbor_map(b"\xa1\x01" + _bn_trunc)
    assert not _is_valid_cbor_map(b"\xa1\x01\xc2\x58\x09" + b"\x01" + b"\x00" * 8)  # non-minimal byte string inside Tag 2
    assert _is_valid_cbor_map(b"\xa1" + _bn_2p64 + b"\xf5")  # valid Tag 2 map key
    # 24B+ Tag 2 bignum (ai=24 -> _cbor_head_size(24) == 2) as map key
    _bn_24 = b"\xc2\x58\x18\x01" + b"\x00" * 23
    assert _is_valid_cbor_map(b"\xa1" + _bn_24 + b"\xf5")
    # Tag 2 (2^64) vs canonical float32(2^64) numeric key duplicate MUST fail! (c2 49... < fa 5f 80...)
    _f32_2p64 = b"\xfa" + struct.pack(">f", float(1 << 64))
    assert _is_valid_cbor_map(b"\xa1" + _f32_2p64 + b"\xf4")
    assert not _is_valid_cbor_map(b"\xa2" + _bn_2p64 + b"\xf5" + _f32_2p64 + b"\xf4")
    # Tag 3 (-1 - (2^65 - 1) = -2^65) vs canonical float32(-2^65) numeric key duplicate MUST fail!
    _bn_neg_2p65 = b"\xc3\x49\x01" + b"\xff" * 8  # n = 2^65 - 1 -> -1 - n = -2^65
    _f32_neg_2p65 = b"\xfa" + struct.pack(">f", float(-(1 << 65)))
    assert _is_valid_cbor_map(b"\xa1" + _f32_neg_2p65 + b"\xf4")
    assert not _is_valid_cbor_map(b"\xa2" + _bn_neg_2p65 + b"\xf5" + _f32_neg_2p65 + b"\xf4")
    # Distinct Tag 2 (2^64) and canonical float32(2^65) MUST pass!
    _f32_2p65 = b"\xfa" + struct.pack(">f", float(1 << 65))
    assert _is_valid_cbor_map(b"\xa2" + _bn_2p64 + b"\xf5" + _f32_2p65 + b"\xf4")
    # Also test canonical float64 ((1<<64)+(1<<20)) vs Tag 2 bignum duplicate!
    _bn_f64_v = (1 << 64) + (1 << 20)
    _bn_f64 = b"\xc2\x49" + _bn_f64_v.to_bytes(9, "big")
    _f64_exact = b"\xfb" + struct.pack(">d", float(_bn_f64_v))
    assert _is_valid_cbor_map(b"\xa1" + _f64_exact + b"\xf4")
    assert not _is_valid_cbor_map(b"\xa2" + _bn_f64 + b"\xf5" + _f64_exact + b"\xf4")
    # clientDataJSON parse_int RFC 7493 I-JSON safe integer bounds [-(2^53-1), 2^53-1] (D19-FIX-11)
    assert _parse_fido2_client_data(('{"n":' + str(MAX_UINT53) + '}').encode()) == {"n": MAX_UINT53}
    assert _parse_fido2_client_data(('{"n":' + str(-MAX_UINT53) + '}').encode()) == {"n": -MAX_UINT53}
    assert _parse_fido2_client_data(('{"n":' + str(MAX_UINT53 + 1) + '}').encode()) is None
    assert _parse_fido2_client_data(('{"n":' + str(-MAX_UINT53 - 1) + '}').encode()) is None
    assert _parse_fido2_client_data(b'{"n":1' + b"0" * 309 + b"}") is None
    assert _parse_fido2_client_data(b'{"n":-1' + b"0" * 309 + b"}") is None

    # 11c. D18-H01 & D19-FIX-11: rp_id validated FIRST, native-only allowed_origins, allow_http_localhost dev flag, effective port (scheme, host, port) matching
    assert _fido2_origin_matches_rp_id("https://evil.localhost", "localhost") is False
    assert not _fido2_origin_matches_rp_id("https://localhost", "localhost")
    assert _fido2_origin_matches_rp_id("https://localhost", "localhost", allow_http_localhost=True)
    assert _fido2_origin_matches_rp_id("https://sso.example.org:443", "example.org", expected_hosts=("sso.example.org",)) is True
    assert _fido2_origin_matches_rp_id("https://sso.example.org:8443", "example.org", expected_hosts=("sso.example.org",)) is False
    assert _fido2_origin_matches_rp_id("https://sso.example.org:8443", "example.org", expected_hosts=("sso.example.org:8443",)) is True
    assert _fido2_origin_matches_rp_id("https://sso.example.org", "example.org", expected_hosts=("sso.example.org:8443",)) is False
    assert _fido2_origin_matches_rp_id("http://localhost:8080", "localhost", expected_hosts=("http://localhost:8080",)) is False
    assert _fido2_origin_matches_rp_id("http://localhost:8080", "localhost", expected_hosts=("http://localhost:8080",), allow_http_localhost=True) is True
    assert _fido2_origin_matches_rp_id("https://localhost:8080", "localhost", expected_hosts=("http://localhost:8080",), allow_http_localhost=True) is False
    assert _fido2_origin_matches_rp_id("http://localhost:80", "localhost", expected_hosts=("localhost",), allow_http_localhost=True) is False
    assert _fido2_origin_matches_rp_id("http://localhost:80", "localhost", expected_hosts=("http://localhost",), allow_http_localhost=True) is True
    assert _fido2_origin_matches_rp_id("http://localhost:8080", "localhost", expected_hosts=("localhost",), allow_http_localhost=True) is False
    assert _fido2_origin_matches_rp_id("http://localhost:8443", "localhost", expected_hosts=("localhost:8443",), allow_http_localhost=True) is False
    assert _fido2_origin_matches_rp_id("https://localhost:8443", "localhost", expected_hosts=("localhost:8443",), allow_http_localhost=True) is True
    # R181 H-12A: allowed_origins MUST reject http:// and https:// web origins AND reject invalid rp_id FIRST!
    assert _fido2_origin_matches_rp_id("https://app.example.org:443", "other.org", allowed_origins=("https://app.example.org:443", "https://app.example.org")) is False
    assert _fido2_origin_matches_rp_id("http://app.example.org", "other.org", allowed_origins=("http://app.example.org",)) is False
    assert _fido2_origin_matches_rp_id("android:apk-key-hash:abc123", "example.org", allowed_origins=("android:apk-key-hash:abc123",)) is True
    assert _fido2_origin_matches_rp_id("android:apk-key-hash:abc123", "not_a_valid_rp", allowed_origins=("android:apk-key-hash:abc123",)) is False
    assert _fido2_origin_matches_rp_id("https://sso.example.org", "example.org", expected_hosts=("bad:port:extra",)) is False
    assert _fido2_origin_matches_rp_id("https://sso.example.org", "example.org", expected_hosts=("sso.example.org:0443",)) is False
    assert _fido2_origin_matches_rp_id("https://sso.example.org", "example.org", expected_hosts=("sso.example.org:70000",)) is False

    # 11d. D18-H07: LocatorUri / HttpsUri / RelayUri SSRF, SIIT ::ffff:0:0:0/96, NIP-19 TLV relay hints, magnet xt.*/mt/#, sftp path
    assert validate_https_uri("https://api.example.org/v1") is True
    assert validate_https_uri("https://[2606:4700:4700::1111]/v1") is True
    assert validate_https_uri("https://1.1.1.1/v1") is True
    assert validate_https_uri("https://[::ffff:8.8.8.8]/v1") is False  # IPv4-mapped IPv6 blocked!
    assert validate_https_uri("https://[::ffff:127.0.0.1]/v1") is False
    assert validate_https_uri("https://[::ffff:0:8.8.8.8]/v1") is False  # SIIT ::ffff:0:0:0/96 blocked!
    assert validate_https_uri("https://[::ffff:0:127.0.0.1]/v1") is False
    assert validate_https_uri("https://[64:ff9b::8.8.8.8]/v1") is False  # NAT64 blocked
    assert validate_https_uri("https://[2001:db8::1]/v1") is False  # non-global doc IPv6 blocked
    assert validate_https_uri("https://192.0.2.1/v1") is False  # non-global doc IPv4 blocked
    assert validate_https_uri("https://127.0.0.1/v1") is False
    assert validate_https_uri("https://localhost/v1") is False
    assert validate_https_uri("https://sub.localhost/v1") is False
    assert validate_https_uri("https://user@api.example.org/v1") is False
    assert validate_https_uri("https://api.example.org\\evil") is False
    assert validate_https_uri("http://api.example.org/v1") is False
    assert validate_relay_uri("wss://relay.example.org:443/nostr") is True
    assert validate_relay_uri("ws://relay.example.org") is False
    assert validate_relay_uri("wss://[::ffff:0:127.0.0.1]") is False
    assert validate_relay_uri("wss://169.254.169.254/latest") is False
    # NIP-19 TLV relay-hint validation
    _ev_id32 = b"\x22" * 32
    _good_relay = b"wss://relay.example.org"
    _bad_relay_loop = b"wss://127.0.0.1"
    _bad_relay_siit = b"wss://[::ffff:0:127.0.0.1]"
    _bad_relay_ws = b"ws://relay.example.org"
    _nevent_ok = "nostr:" + bech32_encode("nevent", bytes([0, 32]) + _ev_id32 + bytes([1, len(_good_relay)]) + _good_relay)
    _nevent_loop = "nostr:" + bech32_encode("nevent", bytes([0, 32]) + _ev_id32 + bytes([1, len(_bad_relay_loop)]) + _bad_relay_loop)
    _nevent_siit = "nostr:" + bech32_encode("nevent", bytes([0, 32]) + _ev_id32 + bytes([1, len(_bad_relay_siit)]) + _bad_relay_siit)
    _nevent_ws = "nostr:" + bech32_encode("nevent", bytes([0, 32]) + _ev_id32 + bytes([1, len(_bad_relay_ws)]) + _bad_relay_ws)
    _nevent_bad_utf8 = "nostr:" + bech32_encode("nevent", bytes([0, 32]) + _ev_id32 + bytes([1, 2, 0xFF, 0xFE]))
    _nevent_no_t0 = "nostr:" + bech32_encode("nevent", bytes([1, len(_good_relay)]) + _good_relay + bytes([1, len(_good_relay)]) + _good_relay)
    _nevent_trunc = "nostr:" + bech32_encode("nevent", bytes([0, 32]) + _ev_id32 + bytes([1]))
    _nevent_over = "nostr:" + bech32_encode("nevent", bytes([0, 32]) + _ev_id32 + bytes([1, 50, 0x41]))
    _npub_ok = "nostr:" + bech32_encode("npub", _ev_id32)
    _npub_short = "nostr:" + bech32_encode("npub", b"\x22" * 31)
    assert validate_locator_uri(_npub_ok) is True
    assert validate_locator_uri(_npub_short) is False
    assert validate_locator_uri(_nevent_ok) is True
    assert validate_locator_uri(_nevent_loop) is False
    assert validate_locator_uri(_nevent_siit) is False
    assert validate_locator_uri(_nevent_ws) is False
    assert validate_locator_uri(_nevent_bad_utf8) is False
    assert validate_locator_uri(_nevent_no_t0) is False
    assert validate_locator_uri(_nevent_trunc) is False
    assert validate_locator_uri(_nevent_over) is False
    # magnet: validate ALL xt/xt.*, forbid mt & #
    _h_mag = sha256(b"mag-d18").hex()
    assert validate_locator_uri(f"magnet:?xt=urn:btmh:1220{_h_mag}&dn=file") is True
    assert validate_locator_uri(f"magnet:?xt.1=urn:btmh:1220{_h_mag}&xt.2=urn:btih:{'a' * 40}") is True
    assert validate_locator_uri(f"magnet:?xt=urn:btmh:1220{_h_mag}&xt.1=urn:sha1:deadbeef") is False  # bad xt.1!
    assert validate_locator_uri(f"magnet:?xt=urn:btmh:1220{_h_mag}&mt=https://evil.example/m") is False  # mt forbidden!
    assert validate_locator_uri(f"magnet:?xt=urn:btmh:1220{_h_mag}&mt.0=https://evil.example/m") is False
    assert validate_locator_uri(f"magnet:?xt=urn:btmh:1220{_h_mag}#frag") is False  # fragment forbidden!
    assert validate_locator_uri("magnet:?dn=only-name") is False  # missing xt!
    # sftp: require non-empty /<path>, forbid ? and #
    assert validate_locator_uri("sftp://files.example.org/pub/doc.bin") is True
    assert validate_locator_uri("sftp://files.example.org:2222/pub/doc.bin") is True
    assert validate_locator_uri("sftp://files.example.org") is False  # missing path!
    assert validate_locator_uri("sftp://files.example.org/") is False  # empty path!
    assert validate_locator_uri("sftp://files.example.org/a?q=1") is False  # query forbidden!
    assert validate_locator_uri("sftp://files.example.org/a#f") is False  # fragment forbidden!
    assert validate_locator_uri("sftp://127.0.0.1/pub/x") is False
    # seallink://, blossom://, ipfs://, forbidden & future schemes
    assert validate_locator_uri("seallink://id/alice/card") is True
    assert validate_locator_uri("seallink://alice") is False
    assert validate_locator_uri(f"blossom://blobs.example.org:443/{_h_mag}") is True
    assert validate_locator_uri(f"blossom://[::ffff:0:8.8.8.8]/{_h_mag}") is False
    assert validate_locator_uri("ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/a") is True
    assert validate_locator_uri("ipfs://QmYwAPJzv5CZsnAzt8auVTLf1f4mB1K3L1m6p2N5r9b4hT") is False
    assert validate_locator_uri("file:///etc/passwd") is False
    assert validate_locator_uri("future-scheme://example.org/x") is True

    # 11e. D18-M06: parse_name_output length bounds (len(name) <= 255, len(rand) <= 20, len(val) <= 1023)
    _p2wpkh_t = b"\x00\x14" + b"\x33" * 20
    assert parse_name_output(encode_name_output("NAME_UPDATE", _p2wpkh_t, name=b"a" * 255, value=b"x" * 1023))["name"] == "a" * 255
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_output, encode_name_output("NAME_UPDATE", _p2wpkh_t, name=b"a" * 256, value=b"{}"))
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_output, encode_name_output("NAME_UPDATE", _p2wpkh_t, name=b"id/ok", value=b"x" * 1024))
    assert parse_name_output(encode_name_output("NAME_FIRSTUPDATE", _p2wpkh_t, name=b"a" * 255, rand=b"\x01" * 20, value=b"x" * 1023))["rand"] == "01" * 20
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_output, encode_name_output("NAME_FIRSTUPDATE", _p2wpkh_t, name=b"a" * 256, rand=b"\x01" * 20, value=b"{}"))
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_output, encode_name_output("NAME_FIRSTUPDATE", _p2wpkh_t, name=b"id/ok", rand=b"\x01" * 21, value=b"{}"))
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_output, encode_name_output("NAME_FIRSTUPDATE", _p2wpkh_t, name=b"id/ok", rand=b"\x01" * 20, value=b"x" * 1024))

    # 12. Wave 1 (draft.19) unit tests: D19-DEC-2A, D19-DEC-6, D19-DEC-7B/C/D, D19-DEC-9A, D19-FIX-09/11/12/18
    # 12a. D19-DEC-6: canonical seallink-pii-disclosure/1 digest
    _pii_d = pii_disclosure_digest("id/alice", "id/verifier", "id/vault", {"email": _ptr32, "name": sha256(b"Alice").hex()})
    assert len(_pii_d) == 64 and _pii_d == tagged_hash(
        "seallink-pii-disclosure/1",
        jcs_encode({"fields": {"email": _ptr32, "name": sha256(b"Alice").hex()}, "holder": "id/alice", "recipient": "id/verifier", "vault": "id/vault"}),
    ).hex()
    _expect_any_ve(pii_disclosure_digest, "", "id/verifier", "id/vault", {"email": _ptr32})
    _expect_any_ve(pii_disclosure_digest, "id/alice", "", "id/vault", {"email": _ptr32})
    _expect_any_ve(pii_disclosure_digest, "id/alice", "id/verifier", "", {"email": _ptr32})
    _expect_any_ve(pii_disclosure_digest, "id/alice", "id/verifier", "id/vault", {})
    _expect_any_ve(pii_disclosure_digest, "id/alice", "id/verifier", "id/vault", {"": _ptr32})
    _expect_any_ve(pii_disclosure_digest, "id/alice", "id/verifier", "id/vault", {"email": "not-hex64"})

    # 12b. D19-DEC-7B: Unicode noncharacters rejected on core JSON wire (WIRE_STRING)
    for _nc_ch in ("\ufdd0", "\ufdef", "\ufffe", "\uffff", "\U0001fffe", "\U0010ffff"):
        assert _validate_string(_nc_ch, False) is False
        assert jcs_validate(('{"a":"' + _nc_ch + '"}').encode("utf-8")) == (False, "WIRE_STRING")
    assert _validate_string("\ufdcf", False) is True and _validate_string("\ufdf0", False) is True

    # 12c. D19-DEC-7D: forbid either_of_2 with 2-of-2 BranchKeySpec on branch a (canonical form is arbiter_or_both)
    _bks_2of2 = {"m": 2, "pks": sorted([p1, p2])}
    _bks_3of3 = {"m": 3, "pks": sorted([p3, p4, p5])}
    assert canonical_branch_pair(_bks_2of2, _bks_3of3)["a"] == _bks_2of2
    _expect_ve(
        "CHAIN_SCRIPT_UNSUPPORTED",
        compile_script_policy,
        {"kind": "branch", "template": "either_of_2", "keys": canonical_branch_pair(_bks_2of2, _bks_3of3)},
    )
    # Canonical equivalent arbiter_or_both MUST compile and round-trip cleanly as arbiter_or_both!
    _aob_canon = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": min(p1, p2), "b": max(p1, p2), "arbiter": _bks_3of3}}
    _, _aob_ws = compile_script_policy(_aob_canon)
    assert _aob_ws is not None and parse_p2wsh_branch_script(_aob_ws) == _aob_canon
    # 1-of-2 on branch a is STILL allowed (does not collide with arbiter_or_both which is 2-of-2!)
    assert compile_script_policy(
        {"kind": "branch", "template": "either_of_2", "keys": canonical_branch_pair({"m": 1, "pks": sorted([p1, p2])}, _bks_3of3)}
    )[0][:2] == b"\x00\x20"

    # 12d. D19-FIX-09: 4.3KB malformed number DoS guard + strict bytes.fromhex whitespace/31B guards
    assert jcs_validate(('{"a":+' + "9" * 5000 + '}').encode("utf-8")) == (False, "WIRE_NUMBER")
    assert jcs_validate(('{"a":0' + "9" * 5000 + '}').encode("utf-8")) == (False, "WIRE_NUMBER")
    _ws_hex64 = ("aa" * 31) + "  "
    _expect_any_ve(clause_commit, _ws_hex64, {"a": 1})
    _expect_any_ve(merkle_leaf, _ws_hex64)
    _expect_any_ve(build_merkle_tree, [_ws_hex64])
    assert verify_merkle_proof({"root": _ptr32, "leaf_digest": _ptr32, "steps": [{"side": "L", "hash": _ws_hex64}]}) is False
    assert verify_merkle_proof({"root": _ws_hex64, "leaf_digest": _ptr32, "steps": []}) is False
    _expect_any_ve(log_entry_digest, 0x01, _ws_hex64)
    _expect_any_ve(ckpt_leaf, 1, _ws_hex64)
    assert rfc9162_verify_inclusion(c_leaves[0], 0, 2, [_ws_hex64], _ptr32) is False
    assert rfc9162_verify_inclusion(c_leaves[0], 0, 1, [], _ws_hex64) is False
    assert rfc9162_root_from_peaks([_ws_hex64], 1) is None
    assert rfc9162_append_leaf_to_peaks([_ws_hex64], 1, c_leaves[0]) is None
    _expect_any_ve(smt_leaf_hash, b"\x00" * 32, _ws_hex64)
    assert smt_verify_proof({**p_abs, "bitmap_hex": _ws_hex64}) is False
    assert smt_verify_proof({**p_inc, "siblings": [_ws_hex64] + p_inc["siblings"][1:]}) is False
    assert smt_verify_proof({**p_inc, "value": _ws_hex64}) is False
    assert verify_btc_merkle_branch(b"\x11" * 32, 0, [_ws_hex64], b"\x11" * 32) is False
    assert verify_namecoin_header_pow("00" * 79 + "  ", network="regtest") is False
    assert verify_namecoin_auxpow("00" * 79 + "  ", _ap_ok, network="regtest") is False
    assert check_signature_set_presence({"policy": {"alg": "fido2-eddsa"}, "sigs": [{"authenticator_data_hex": "00" * 32 + " 1" + "00" * 4}]}, "up") is False

    # 12e. D19-DEC-9A: parse_name_new_prefix + legacy non-SegWit registrar OP_NAME_NEW parity + derive_tier2_owner_policy_from_witness
    _leg_p2pkh_spk = b"\x76\xa9\x14" + (b"\x44" * 20) + b"\x88\xac"
    _nn_leg = encode_name_output("NAME_NEW", _leg_p2pkh_spk, hash20=hash160(b"\x11" * 20 + b"id/t"))
    assert parse_name_new_prefix(_nn_leg)["trailing_script_pubkey"] == _leg_p2pkh_spk.hex()
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_new_prefix, b"")
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_new_prefix, bytes([OP_NAME_NEW]) + _push_data(b"\x00" * 20) + bytes([OP_2DROP]))  # empty tail
    _pf_leg_reg = _mk_spv_proof(_nn_leg, _nf_out, lambda _u: [], in_script_sig=b"\x01\x51")
    _ok_lr, _res_lr = verify_segwit_name_update_proof(_pf_leg_reg, _spv_pol, "id/t")
    assert _ok_lr is True and isinstance(_res_lr, dict) and _res_lr["owner_authored"] is False and _res_lr["prev_owner_sighash_all"] is False
    # Non-SegWit NAME_UPDATE MUST still refuse TICKET_PROOF_INVALID!
    _pf_nu_nowit = _mk_spv_proof(_nu_prev, _nu_new, lambda _u: [], in_script_sig=b"\x01\x51")
    assert verify_segwit_name_update_proof(_pf_nu_nowit, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # derive_tier2_owner_policy_from_witness for P2WPKH, P2WSH multisig, and negative controls
    _tx_ok_parsed = parse_raw_tx(bytes.fromhex(_pf_ok["tx_hex"]))
    assert derive_tier2_owner_policy_from_witness(
        _pf_ok["tx_hex"],
        _tx_ok_parsed["vin"][0]["prev_txid"],
        _tx_ok_parsed["vin"][0]["prev_vout"],
        compile_script_policy(_spv_pol)[0].hex(),
    ) == _spv_pol
    _pf_ms_ok = _mk_spv_proof(_nu_ms_prev, _nu_ms_new, lambda _u: [b"", _ms_sig(_u), _spv_ms_ws])
    _tx_ms_parsed = parse_raw_tx(bytes.fromhex(_pf_ms_ok["tx_hex"]))
    assert derive_tier2_owner_policy_from_witness(
        _pf_ms_ok["tx_hex"],
        _tx_ms_parsed["vin"][0]["prev_txid"],
        _tx_ms_parsed["vin"][0]["prev_vout"],
        compile_script_policy(_spv_ms_pol)[0].hex(),
    ) == _spv_ms_pol
    assert derive_tier2_owner_policy_from_witness("zz", _tx_ok_parsed["vin"][0]["prev_txid"], 0, "00" * 22) is None
    assert derive_tier2_owner_policy_from_witness(_pf_ok["tx_hex"], "00" * 32, 0, compile_script_policy(_spv_pol)[0].hex()) is None
    assert derive_tier2_owner_policy_from_witness(_pf_ok["tx_hex"], _tx_ok_parsed["vin"][0]["prev_txid"], 0, "0014" + "ff" * 20) is None
    assert derive_tier2_owner_policy_from_witness(_pf_nu_nowit["tx_hex"], parse_raw_tx(bytes.fromhex(_pf_nu_nowit["tx_hex"]))["vin"][0]["prev_txid"], 0, compile_script_policy(_spv_pol)[0].hex()) is None

    # 12f. D19-FIX-18: regtest BIP94 timewarp check at height > 0 and height % 2016 == 0
    assert check_namecoin_bip94_timewarp(0, 1000, 5000, network="regtest") is True
    assert check_namecoin_bip94_timewarp(2015, 1000, 5000, network="regtest") is True
    assert check_namecoin_bip94_timewarp(2016, 4400, 5000, network="regtest") is True  # exact -600 boundary
    assert check_namecoin_bip94_timewarp(2016, 4399, 5000, network="regtest") is False  # -601 timewarp rejected!
    assert check_namecoin_bip94_timewarp(2016, 4399, 5000, network="main") is True  # mainnet does not enforce regtest BIP94

    # 12g. D19-FIX-12: LocatorUri strict lowercase scheme, non-public DNS suffixes, 192.88.99.0/24 / 5f00::/16 / 2001:20::/28, HttpsUri query-without-slash, seallink/ipfs %, strict NIP-19 TLVs
    assert validate_https_uri("https://example.org?q=1") is False
    assert validate_https_uri("https://example.org/?q=1") is True
    assert validate_https_uri("https://example.org#f") is False
    assert validate_https_uri("https://example.org/#f") is False
    assert validate_relay_uri("wss://relay.example.org/#f") is False
    assert validate_https_uri("https://[2001:30::1]/a") is False  # RFC 9374 blocked
    assert validate_https_uri("https://[3fff::1]/a") is False  # RFC 9637 doc blocked
    assert validate_https_uri("https://[2001::1]/a") is False  # 2001::/23 blocked
    assert validate_https_uri("https://[2001:2::1]/a") is False  # BMWG blocked
    assert validate_https_uri("https://[2001:10::1]/a") is False  # ORCHID blocked
    assert validate_https_uri("https://198.51.100.1/a") is False  # TEST-NET-2 blocked
    assert validate_https_uri("https://203.0.113.1/a") is False  # TEST-NET-3 blocked
    assert validate_https_uri("https://svc.internal/a") is False
    assert validate_https_uri("https://svc.local/a") is False
    assert validate_https_uri("https://home.arpa/a") is False
    assert validate_https_uri("https://gw.home.arpa/a") is False
    assert validate_https_uri("https://host.corp/a") is False
    assert validate_https_uri("https://host.lan/a") is False
    assert validate_https_uri("https://192.88.99.1/a") is False
    assert validate_https_uri("https://[5f00::1]/a") is False
    assert validate_https_uri("https://[2001:20::1]/a") is False
    assert validate_locator_uri("HTTPS://example.org/a") is False  # uppercase scheme rejected
    assert validate_locator_uri("a:bcdefgh") is False  # 1-char scheme rejected (min 2 chars ^[a-z][a-z0-9+.-]{1,15}$)
    assert validate_locator_uri("seallink://id/alice/%2e%2e/secret") is False
    assert validate_locator_uri("ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/a/%2e%2e/b") is False
    # NIP-19 nprofile, nevent, naddr strict TLV lengths & mandatory fields
    _nprof_ok = "nostr:" + bech32_encode("nprofile", b"\x00\x20" + _ev_id32)
    _nprof_bad = "nostr:" + bech32_encode("nprofile", b"\x00\x1f" + b"\x11" * 31)
    _nprof_dup = "nostr:" + bech32_encode("nprofile", b"\x00\x20" + _ev_id32 + b"\x00\x20" + _ev_id32)
    assert validate_locator_uri(_nprof_ok) is True
    assert validate_locator_uri(_nprof_bad) is False
    assert validate_locator_uri(_nprof_dup) is False
    _nev_bad_k = "nostr:" + bech32_encode("nevent", b"\x00\x20" + _ev_id32 + b"\x03\x02\x00\x01")
    assert validate_locator_uri(_nev_bad_k) is False
    _naddr_ok = "nostr:" + bech32_encode("naddr", b"\x00\x04test" + b"\x02\x20" + _ev_id32 + b"\x03\x04\x00\x00\x75\x7f")
    _naddr_no_t2 = "nostr:" + bech32_encode("naddr", b"\x00\x04test" + b"\x03\x04\x00\x00\x75\x7f")
    _naddr_no_t3 = "nostr:" + bech32_encode("naddr", b"\x00\x04test" + b"\x02\x20" + _ev_id32)
    _naddr_bad_utf8 = "nostr:" + bech32_encode("naddr", b"\x00\x02\xff\xfe" + b"\x02\x20" + _ev_id32 + b"\x03\x04\x00\x00\x75\x7f")
    assert validate_locator_uri(_naddr_ok) is True
    assert validate_locator_uri(_naddr_no_t2) is False
    assert validate_locator_uri(_naddr_no_t3) is False
    assert validate_locator_uri(_naddr_bad_utf8) is False

    # 12h. D19-DEC-10B targeted mutation-audit coverage across JCS scanner, FIDO2, OP_RETURN, Merkle, SPV & locators
    # (i) _is_malformed_number_error L465/L467 & _sanitize_malformed_numbers_for_scan L502
    assert _is_malformed_number_error('{"a":1e+x}', 6) is False
    assert _is_malformed_number_error('{"a":true}', 9) is False
    assert _sanitize_malformed_numbers_for_scan('{"a":true+1}') == ('{"a":true+1}', False)
    # (ii) _parse_fido2_client_data UTF-8 BOM & I-JSON safe integer bounds (-2^53+1 accepted, 2^53 rejected)
    assert _parse_fido2_client_data(b'\xef\xbb\xbf{"type":"webauthn.get"}') is None
    assert _parse_fido2_client_data(f'{{"n":{-MAX_UINT53}}}'.encode("utf-8")) == {"n": -MAX_UINT53}
    assert _parse_fido2_client_data(f'{{"n":{MAX_UINT53 + 1}}}'.encode("utf-8")) is None
    assert _parse_fido2_client_data(('{"n":' + "9" * 5000 + '}').encode("utf-8")) is None
    # (iii) fido2_verify_entry L1703: valid signature over 31-byte challenge MUST still be rejected by len(digest32) != 32!
    _f2_d31 = b"\x07" * 31
    _f2_ad31 = fido2_make_authenticator_data("seallink.local", flags=0x05, sign_count=1)
    _f2_cd31 = jcs_encode({"challenge": base64.urlsafe_b64encode(_f2_d31).rstrip(b"=").decode("ascii"), "origin": "https://seallink.local", "type": "webauthn.get"})
    _f2_sk31 = deterministic_privkey("fido2-ed-31b")
    _f2_pk31 = ed25519_pubkey(_f2_sk31)
    _f2_sig31 = ed25519_sign(_f2_ad31 + sha256(_f2_cd31), _f2_sk31)
    assert fido2_verify_entry("fido2-eddsa", _f2_d31, _f2_pk31, _f2_sig31, _f2_ad31.hex(), _f2_cd31.hex(), "seallink.local") == (False, 0)
    # (iv) verify_envelope_signatures L1987/L1998: envelope containing BOTH signatures and guardian_approvals MUST refuse WIRE_MEMBER!
    _env_both = {"payload": {"type": "seallink-grant/1", "id": "both"}, "signatures": {"policy": {"m": 1, "pks": [_pk_s1]}, "sigs": [{"pk": _pk_s1, "sig": schnorr_sign(signing_digest({"type": "seallink-grant/1", "id": "both"}), _sk_s1)}]}, "guardian_approvals": []}
    assert verify_envelope_signatures(_env_both) == (False, "WIRE_MEMBER")
    # (v) parse_name_new_prefix L2508/2510/2511 (wrong opcode, wrong hash20 len, wrong drop opcode)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_new_prefix, bytes([OP_NAME_FIRSTUPDATE]) + _push_data(b"\x11" * 20) + bytes([OP_2DROP, 0x00, 0x14]) + b"\x22" * 20)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_new_prefix, bytes([OP_NAME_NEW]) + _push_data(b"\x11" * 19) + bytes([OP_2DROP, 0x00, 0x14]) + b"\x22" * 20)
    _expect_ve("CHAIN_SCRIPT_UNSUPPORTED", parse_name_new_prefix, bytes([OP_NAME_NEW]) + _push_data(b"\x11" * 20) + bytes([0x75, 0x00, 0x14]) + b"\x22" * 20)
    # (vi) decode_opreturn L2621: trailing byte after valid 34B payload MUST refuse CHAIN_FRAME_INVALID!
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, encode_opreturn(0x01, "aa" * 32) + b"\x00")
    # (vii) verify_btc_merkle_branch L3833: 31-byte leaf hashed with a valid sibling MUST refuse False!
    _sib32_le = b"\x22" * 32
    assert verify_btc_merkle_branch(b"\x11" * 31, 0, [_sib32_le[::-1].hex()], dsha256(b"\x11" * 31 + _sib32_le)) is False
    # (viii) derive_tier2_owner_policy_from_witness L3906/3914/3927 (uppercase hex, non-empty scriptSig with valid witness, two-vin fail-closed)
    assert derive_tier2_owner_policy_from_witness(_pf_ok["tx_hex"].upper(), _tx_ok_parsed["vin"][0]["prev_txid"], 0, compile_script_policy(_spv_pol)[0].hex()) is None
    _tx_ss_wit = _build_raw_tx(0x7100, [(_tx_ok_parsed["vin"][0]["prev_txid_le"], 0, b"\x01", 0xFFFFFFFF, _tx_ok_parsed["vin"][0]["witness"])], [(1000, _nu_new)])
    assert derive_tier2_owner_policy_from_witness(_tx_ss_wit.hex(), _tx_ok_parsed["vin"][0]["prev_txid"], 0, compile_script_policy(_spv_pol)[0].hex()) is None
    _tx_2vin = _build_raw_tx(0x7100, [(_tx_ok_parsed["vin"][0]["prev_txid_le"], 0, b"", 0xFFFFFFFF, []), (_tx_ok_parsed["vin"][0]["prev_txid_le"], 0, b"", 0xFFFFFFFF, _tx_ok_parsed["vin"][0]["witness"])], [(1000, _nu_new)])
    assert derive_tier2_owner_policy_from_witness(_tx_2vin.hex(), _tx_ok_parsed["vin"][0]["prev_txid"], 0, compile_script_policy(_spv_pol)[0].hex()) is None
    # (ix) verify_segwit_name_update_proof L3969/3978/3984/4084/4085/4155/4162
    assert verify_segwit_name_update_proof({**_pf_ok, "tx_hex": "0100"}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # 64-byte prev_tx_raw leaf forgery rejected! (4 ver + 1 vin=0 + 1 vout=1 + (8 val + 1 varint + 45B script) + 4 locktime = 64B)
    _nn_45 = encode_name_output("NAME_NEW", b"\x00\x14" + b"\x33" * 20, hash20=hash160(b"\x11" * 20 + b"id/t"))
    assert len(_nn_45) == 45
    _prev64 = _build_raw_tx(0x7100, [], [(1000, _nn_45)])
    assert len(_prev64) == 64
    assert verify_segwit_name_update_proof({**_pf_ok, "prevout_tx_hex": _prev64.hex()}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Malformed coinbase prev_txid_le != 00*32 & prev_vout != 0xFFFFFFFF
    _cb_orig = parse_raw_tx(bytes.fromhex(_pf_ok["coinbase_tx_hex"]))
    for _bad_cb_in in [(b"\x01" * 32, 0xFFFFFFFF), (b"\x00" * 32, 0)]:
        _cb_bad = _build_raw_tx(1, [(_bad_cb_in[0], _bad_cb_in[1], b"\x01\x01", 0xFFFFFFFF, _cb_orig["vin"][0]["witness"])], [(5000, _cb_orig["vout"][0]["script_pubkey"])])
        _cb_bad_t = parse_raw_tx(_cb_bad)
        _tx_ok_t = parse_raw_tx(bytes.fromhex(_pf_ok["tx_hex"]))
        _mr_b = dsha256(_cb_bad_t["txid_le"] + _tx_ok_t["txid_le"])
        _bh_b = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr_b + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
        _pf_bad_cb = {**_pf_ok, "block_hash": dsha256(_bh_b)[::-1].hex(), "block_header_hex": _bh_b.hex(), "coinbase_tx_hex": _cb_bad.hex(), "txid_branch": [_cb_bad_t["txid"]]}
        assert verify_segwit_name_update_proof(_pf_bad_cb, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # SegWit NAME_NEW spent by NAME_FIRSTUPDATE with non-empty script_sig MUST refuse TICKET_PROOF_INVALID (L4084/4085)!
    _reg_sk_sw = deterministic_privkey("spv-reg-sw")
    _reg_pk_sw = compressed_pubkey(_reg_sk_sw)
    _reg_spk_sw = compile_script_policy({"kind": "key", "pk": _reg_pk_sw})[0]
    _nn_sw_reg = encode_name_output("NAME_NEW", _reg_spk_sw, hash20=hash160(b"\x11" * 20 + b"id/t"))
    _pf_sw_ss = _mk_spv_proof(_nn_sw_reg, _nf_out, _p2wpkh_wit(_reg_sk_sw, _reg_pk_sw), in_script_sig=b"\x01")
    assert verify_segwit_name_update_proof(_pf_sw_ss, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Legacy registrar NAME_NEW scripts of length 22B (44 hex != 0014...) and 34B (68 hex != 0020...) admit cleanly (L4155/4162)!
    for _leg_spk_sz in (b"\x51" * 22, b"\x51" * 34):
        _nn_lsz = encode_name_output("NAME_NEW", _leg_spk_sz, hash20=hash160(b"\x11" * 20 + b"id/t"))
        _pf_lsz = _mk_spv_proof(_nn_lsz, _nf_out, lambda _u: [], in_script_sig=b"\x01\x51")
        _ok_lsz, _res_lsz = verify_segwit_name_update_proof(_pf_lsz, _spv_pol, "id/t")
        assert _ok_lsz is True and isinstance(_res_lsz, dict) and _res_lsz["owner_authored"] is False
    # (x) verify_namecoin_header_pow L4370 exception handler & is_public_locator_host L4576
    assert verify_namecoin_header_pow(_pf_ok["block_header_hex"], network="main", height="bad") is False  # type: ignore[arg-type]
    assert is_public_locator_host("singlelabel") is False
    assert is_public_locator_host("bad_host.example") is False
    assert is_public_locator_host("example.com]") is False
    assert is_public_locator_host("example.com:80") is False

    # 12i. D20 Wave 1 unit tests (78B 0x0c, CastToBool + template signature extraction, binary-safe name parser,
    #      LegacyFirstUpdateProof, bare-multisig OP_NAME locator, allowed_origins scheme ban, Step 2 numeric tokens,
    #      bool/list guards, coinbase_branch <= 32)
    # (1) Step 2 malformed numeric tokens: +.5, 1.2.3, 1e5.5 -> WIRE_NUMBER; non-numeric 1++2 -> WIRE_JSON
    assert jcs_validate(b'{"b":1,"a":2}') == (False, "WIRE_NOT_CANONICAL")
    assert jcs_validate(b'{"a":+.5}') == (False, "WIRE_NUMBER")
    assert jcs_validate(b'{"a":1.2.3}') == (False, "WIRE_NUMBER")
    assert jcs_validate(b'{"a":1e5.5}') == (False, "WIRE_NUMBER")
    assert jcs_validate(b'{"a":1.2.3,"a":1}') == (False, "WIRE_DUPLICATE")
    assert jcs_validate(b'{"a":1e5.5,"b":null}') == (False, "WIRE_VALUE")
    assert jcs_validate(b'{"a":1++2}') == (False, "WIRE_NUMBER")  # D21-FIX-31: maximal [0-9+\-.eE]+ w/ digit
    assert jcs_validate(b'{"a":1a}') == (False, "WIRE_JSON")
    # (2) D20-FIX-38 allowed_origins dangerous scheme & whitespace ban
    for _bad_orig in (
        "file:///etc/passwd", "javascript:alert(1)", "data:text/html,hi", "blob:https://a.b/1",
        "vbscript:msgbox(1)", "about:blank", "ws://a.b", "wss://a.b", "ftp://a.b", "http:foo", "https:bar",
        "android:apk-key-hash:abc 123", "android:apk-key-hash:abc\x01", "android:apk-key-hash:abc\x7f",
        "noscheme", "1bad:xyz", "android:", "",
    ):
        assert _fido2_origin_matches_rp_id(_bad_orig, "example.org", allowed_origins=(_bad_orig,)) is False
    assert _fido2_origin_matches_rp_id("ios:bundle-id:works.relux.app", "example.org", allowed_origins=("ios:bundle-id:works.relux.app",)) is True
    assert _fido2_origin_matches_rp_id("ios:bundle-id:works.relux!app", "example.org", allowed_origins=("ios:bundle-id:works.relux!app",)) is True
    # (3) D20-DEC-8 78-byte self-describing 0x0c codec
    _c_id = "11" * 32
    _c_rtx = "22" * 32
    _f0c = encode_opreturn(0x0C, _c_id, reg_txid_hex=_c_rtx, reg_vout=70000)
    assert len(_f0c) == 78
    assert decode_opreturn(encode_opreturn(0x0C, _c_id, reg_txid_hex=_c_rtx, reg_vout=0))["reg_vout"] == 0
    assert decode_opreturn(encode_opreturn(0x0C, _c_id, reg_txid_hex=_c_rtx, reg_vout=0xFFFFFFFF))["reg_vout"] == 0xFFFFFFFF
    assert decode_opreturn(_f0c) == {
        "action": "0x0c",
        "version": 1,
        "commitment": _c_id,
        "reg_txid": _c_rtx,
        "reg_vout": 70000,
        "loc_type": "0x00",
    }
    assert decode_opreturn_with_criticality(_f0c)["reg_vout"] == 70000
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x0C, _c_id, reg_txid_hex=_c_rtx, reg_vout=0, h_c=1)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x0C, _c_id, loc_type=0x01, pointer_hex=_c_rtx, reg_txid_hex=_c_rtx, reg_vout=0)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x0C, _c_id)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x0C, _c_id, reg_txid_hex="zz", reg_vout=0)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x0C, _c_id, reg_txid_hex=_c_rtx, reg_vout=-1)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x0C, _c_id, reg_txid_hex=_c_rtx, reg_vout=True)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x0C, _c_id, reg_txid_hex=_c_rtx, reg_vout=0x100000000)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x0C, _c_id, reg_txid_hex=_c_rtx, reg_vout=0, delay_blocks=1)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x01, _c_id, reg_txid_hex=_c_rtx, reg_vout=0)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x01, _c_id, h_c=5)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x0B, _c_id, h_c=5, reg_txid_hex=_c_rtx)
    _expect_ve("CHAIN_FRAME_INVALID", encode_opreturn, 0x13, _c_id, b2_reg_txid_hex=_c_rtx, b2_reg_vout=0, delay_blocks=144, reg_txid_hex=_c_rtx)
    # Bad trailing loc_type on 78B 0x0c and legacy 42B 0x0c MUST refuse CHAIN_FRAME_INVALID
    _bad_loc_0c = _f0c[:-1] + b"\x01"
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, _bad_loc_0c)
    _leg_0c = bytes([0x6A, 0x05]) + SLNK_MAGIC + bytes([0x0C]) + _push_data(b"\x01" + bytes.fromhex(_c_id) + b"\x00")
    _expect_ve("CHAIN_FRAME_INVALID", decode_opreturn, _leg_0c)
    # (4) D20-DEC-4 parse_selector_bool, parse_p2wsh_supported_template, extract_witness_signature_items
    assert parse_selector_bool("") is False
    assert parse_selector_bool("00") is False
    assert parse_selector_bool("80") is False
    assert parse_selector_bool("0080") is False
    assert parse_selector_bool("01") is True
    assert parse_selector_bool("02") is True
    assert parse_selector_bool("0001") is True
    assert parse_selector_bool("00" * 520) is False
    assert parse_selector_bool("00" * 521) is None
    assert parse_selector_bool("01A") is None
    assert parse_selector_bool(1) is None
    _pk_t1 = compressed_pubkey(deterministic_privkey("d20-tpl-1"))
    _pk_t2 = compressed_pubkey(deterministic_privkey("d20-tpl-2"))
    _pk_t3 = compressed_pubkey(deterministic_privkey("d20-tpl-3"))
    _pk_t4 = compressed_pubkey(deterministic_privkey("d20-tpl-4"))
    _pk_t5 = compressed_pubkey(deterministic_privkey("d20-tpl-5"))
    _s_a, _s_b, _s_c = "300602010102010101", "300602010202010201", "300602010302010301"
    _der_sel_81 = "300602010402010481"  # truthy DER-shaped selector ending 0x81 MUST NOT be extracted as signature!
    # P2WPKH
    assert extract_witness_signature_items([_s_a, _pk_t1]) == [bytes.fromhex(_s_a)]
    assert extract_witness_signature_items(["", _pk_t1]) is None
    assert extract_witness_signature_items([_s_a]) is None
    assert extract_witness_signature_items([_s_a, "ZZ"]) is None
    # single_key P2WSH
    _ws_sk = bytes([33]) + bytes.fromhex(_pk_t1) + bytes([OP_CHECKSIG])
    assert parse_p2wsh_supported_template(_ws_sk) == {"kind": "single_key", "pk": _pk_t1}
    assert extract_witness_signature_items([_s_a, _ws_sk.hex()], prevout_spk_hex="0020" + sha256(_ws_sk).hex()) == [bytes.fromhex(_s_a)]
    assert extract_witness_signature_items([_s_a, _s_b, _ws_sk.hex()]) is None
    assert parse_p2wsh_supported_template(b"") is None
    assert parse_p2wsh_supported_template(b"\x51") is None
    # multisig
    _ws_ms2 = compile_script_policy({"kind": "multisig", "m": 2, "pks": sorted([_pk_t1, _pk_t2])})[1]
    assert _ws_ms2 is not None and parse_p2wsh_supported_template(_ws_ms2)["kind"] == "multisig"
    assert extract_witness_signature_items(["", _s_a, _s_b, _ws_ms2.hex()]) == [bytes.fromhex(_s_a), bytes.fromhex(_s_b)]
    assert extract_witness_signature_items(["01", _s_a, _s_b, _ws_ms2.hex()]) is None
    # single_use_1_of_2
    _ws_su = compile_script_policy({"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": _pk_t1, "grantee": _pk_t2}})[1]
    assert _ws_su is not None and parse_p2wsh_supported_template(_ws_su)["template"] == "single_use_1_of_2"
    assert extract_witness_signature_items([_s_a, _der_sel_81, _ws_su.hex()]) == [bytes.fromhex(_s_a)]
    assert extract_witness_signature_items([_s_a, "00", _ws_su.hex()]) == [bytes.fromhex(_s_a)]
    assert extract_witness_signature_items([_s_a, _ws_su.hex()]) is None
    # either_of_2 (BranchKeySpec: 1-key vs 2-of-3)
    _ms_bks = {"m": 2, "pks": sorted([_pk_t2, _pk_t3, _pk_t4])}
    _pol_eo2 = {"kind": "branch", "template": "either_of_2", "keys": canonical_branch_pair(_pk_t1, _ms_bks)}
    _ws_eo2 = compile_script_policy(_pol_eo2)[1]
    assert _ws_eo2 is not None and parse_p2wsh_supported_template(_ws_eo2)["template"] == "either_of_2"
    # a is single key or multisig depending on canonical order
    if isinstance(_pol_eo2["keys"]["a"], str):
        assert extract_witness_signature_items([_s_a, _der_sel_81, _ws_eo2.hex()]) == [bytes.fromhex(_s_a)]
        assert extract_witness_signature_items(["", _s_a, _s_b, "00", _ws_eo2.hex()]) == [bytes.fromhex(_s_a), bytes.fromhex(_s_b)]
    else:
        assert extract_witness_signature_items(["", _s_a, _s_b, _der_sel_81, _ws_eo2.hex()]) == [bytes.fromhex(_s_a), bytes.fromhex(_s_b)]
        assert extract_witness_signature_items([_s_a, "80", _ws_eo2.hex()]) == [bytes.fromhex(_s_a)]
    # arbiter_or_both
    _pol_aob = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": sorted([_pk_t1, _pk_t2])[0], "b": sorted([_pk_t1, _pk_t2])[1], "arbiter": _pk_t3}}
    _ws_aob = compile_script_policy(_pol_aob)[1]
    assert _ws_aob is not None and parse_p2wsh_supported_template(_ws_aob)["template"] == "arbiter_or_both"
    assert extract_witness_signature_items(["", _s_a, _s_b, _der_sel_81, _ws_aob.hex()]) == [bytes.fromhex(_s_a), bytes.fromhex(_s_b)]
    assert extract_witness_signature_items([_s_c, "00", _ws_aob.hex()]) == [bytes.fromhex(_s_c)]
    assert extract_witness_signature_items(["01", _s_a, _s_b, "01", _ws_aob.hex()]) is None
    # both_of_2 (BranchKeySpec)
    _pol_bo2 = {"kind": "branch", "template": "both_of_2", "keys": canonical_branch_pair(_pk_t1, {"m": 1, "pks": sorted([_pk_t2, _pk_t3])})}
    _ws_bo2 = compile_script_policy(_pol_bo2)[1]
    assert _ws_bo2 is not None and parse_p2wsh_supported_template(_ws_bo2)["template"] == "both_of_2"
    if isinstance(_pol_bo2["keys"]["b"], str):
        assert extract_witness_signature_items([_s_a, "", _s_b, _ws_bo2.hex()]) == [bytes.fromhex(_s_a), bytes.fromhex(_s_b)]
    else:
        assert extract_witness_signature_items(["", _s_a, _s_b, _ws_bo2.hex()]) == [bytes.fromhex(_s_a), bytes.fromhex(_s_b)]
    # guardian_slot_pending across 1B/2B/3B/4B delay encodings
    for _d_gsp in (10, 100, 128, 32768):
        _pol_gsp = {"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": _d_gsp, "keys": {"disposer": _pk_t1, "challenger": _pk_t2, "guardian": _pk_t5}}
        _ws_gsp = compile_script_policy(_pol_gsp)[1]
        assert _ws_gsp is not None and parse_p2wsh_supported_template(_ws_gsp)["delay_blocks"] == _d_gsp
        assert extract_witness_signature_items([_s_a, _der_sel_81, _ws_gsp.hex()]) == [bytes.fromhex(_s_a)]
        assert extract_witness_signature_items([_s_b, "02", "00", _ws_gsp.hex()]) == [bytes.fromhex(_s_b)]
        assert extract_witness_signature_items([_s_c, "80", "00", _ws_gsp.hex()]) == [bytes.fromhex(_s_c)]
    assert extract_witness_signature_items([_s_a, ""]) is None
    # (5) D20-DEC-5 / D20-FIX-17 is_name_op_script & parse_name_output_raw (bare multisig & non-UTF-8 & non-minimal)
    _bare_1of1 = bytes([0x51, 33]) + bytes.fromhex(_pk_t1) + bytes([0x51, OP_CHECKMULTISIG])
    _bare_2of2 = bytes([0x52, 33]) + bytes.fromhex(_pk_t1) + bytes([33]) + bytes.fromhex(_pk_t2) + bytes([0x52, OP_CHECKMULTISIG])
    _bare_3of3 = bytes([0x53, 33]) + bytes.fromhex(_pk_t1) + bytes([33]) + bytes.fromhex(_pk_t2) + bytes([33]) + bytes.fromhex(_pk_t3) + bytes([0x53, OP_CHECKMULTISIG])
    assert is_name_op_script(_bare_1of1) is False
    assert is_name_op_script(_bare_2of2) is False
    assert is_name_op_script(_bare_3of3) is False
    assert is_name_op_script(P2A_SCRIPTPUBKEY) is False
    assert is_name_op_script(b"") is False
    # Non-UTF-8 value + legacy P2PKH tail parses cleanly via parse_name_output_raw!
    _raw_hostile_nu = bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + bytes([0x4C, 2, 0xFF, 0xFE, OP_2DROP, OP_DROP]) + _leg_p2pkh_spk
    _pr_hostile = parse_name_output_raw(_raw_hostile_nu)
    assert _pr_hostile is not None and _pr_hostile["op"] == "NAME_UPDATE" and _pr_hostile["value_bytes"] == b"\xff\xfe" and _pr_hostile["trailing_script_pubkey"] == _leg_p2pkh_spk.hex()
    assert is_name_op_script(_raw_hostile_nu) is True
    assert parse_name_output_raw(bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + bytes([0x4D, 2, 0, 0x61, 0x62, OP_2DROP, OP_DROP]) + _leg_p2pkh_spk)["value_bytes"] == b"ab"
    assert parse_name_output_raw(bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + bytes([0x4E, 1, 0, 0, 0, 0x7A, OP_2DROP, OP_DROP]) + _leg_p2pkh_spk)["value_bytes"] == b"z"
    # D22-FIX-06: Consensus-valid empty trailing scriptPubKey (mined on nc28.0) MUST parse cleanly (trailing_script_pubkey == "") while P2A/P2TR/zero-drop stay None!
    _et_new = parse_name_output_raw(bytes([OP_NAME_NEW]) + _push_data(b"\x11" * 20) + bytes([OP_2DROP]))
    assert _et_new is not None and _et_new["op"] == "NAME_NEW" and _et_new["trailing_script_pubkey"] == "" and _et_new["minimal_pushes"] is True
    assert parse_name_output_raw(bytes([OP_NAME_FIRSTUPDATE]) + _push_data(b"id/t") + bytes([0x00, 0x00, OP_2DROP, OP_2DROP]) + _leg_p2pkh_spk)["op"] == "NAME_FIRSTUPDATE"
    _et_fu = parse_name_output_raw(bytes([OP_NAME_FIRSTUPDATE]) + _push_data(b"id/t") + bytes([0x00, 0x00, OP_2DROP, OP_2DROP]))
    assert _et_fu is not None and _et_fu["op"] == "NAME_FIRSTUPDATE" and _et_fu["trailing_script_pubkey"] == ""
    _et_nu = parse_name_output_raw(bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + bytes([0x00, OP_2DROP, OP_DROP]))
    assert _et_nu is not None and _et_nu["op"] == "NAME_UPDATE" and _et_nu["trailing_script_pubkey"] == ""
    assert parse_name_output_raw(bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + bytes([0x4C, 2, 0x7B, 0x7D, OP_2DROP, OP_DROP]) + _leg_p2pkh_spk)["minimal_pushes"] is False
    _et_nop = parse_name_output_raw(bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + bytes([0x00, OP_NOP]))
    assert _et_nop is not None and _et_nop["op"] == "NAME_UPDATE" and _et_nop["trailing_script_pubkey"] == ""  # D23-FIX-04: OP_NOP-only valid on nc28.0
    _nop_p2wpkh = parse_name_output_raw(bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + _push_data(b"{}") + bytes([OP_NOP]) + _spv_spk)
    assert _nop_p2wpkh is not None and _nop_p2wpkh["op"] == "NAME_UPDATE" and _nop_p2wpkh["trailing_script_pubkey"] == _spv_spk.hex()
    assert parse_name_output_raw(bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + bytes([0x00])) is None  # zero separators rejected
    assert parse_name_output_raw(bytes.fromhex("51024e73")) is None  # P2A witness v1 must NEVER match OP_NAME_NEW
    assert parse_name_output_raw(bytes([OP_NAME_UPDATE, 0x4C])) is None
    assert parse_name_output_raw(bytes([OP_NAME_UPDATE, 0x4D, 1])) is None
    assert parse_name_output_raw(bytes([OP_NAME_UPDATE, 0x4E, 1, 0])) is None
    assert parse_name_output_raw(bytes([OP_NAME_UPDATE, 0x55])) is None
    # Bare multisig output alongside valid OP_NAME_UPDATE MUST NOT fail verify_segwit_name_update_proof!
    _prev_bm = _build_raw_tx(0x7100, [(b"\x22" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, _nu_prev)])
    _prev_bm_t = parse_raw_tx(_prev_bm)
    _uns_bm = parse_raw_tx(_build_raw_tx(0x7100, [(_prev_bm_t["txid_le"], 0, b"", 0xFFFFFFFF, [])], [(1000, _nu_new), (500, _bare_2of2)]))
    _tx_bm = _build_raw_tx(0x7100, [(_prev_bm_t["txid_le"], 0, b"", 0xFFFFFFFF, _p2wpkh_wit(_spv_sk, _spv_pk)(_uns_bm))], [(1000, _nu_new), (500, _bare_2of2)])
    _tx_bm_t = parse_raw_tx(_tx_bm)
    _w_res_bm = b"\x00" * 32
    _w_comm_bm = dsha256(dsha256(b"\x00" * 32 + _tx_bm_t["wtxid_le"]) + _w_res_bm)
    _cb_bm = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [_w_res_bm])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + _w_comm_bm)])
    _cb_bm_t = parse_raw_tx(_cb_bm)
    _mr_bm = dsha256(_cb_bm_t["txid_le"] + _tx_bm_t["txid_le"])
    _bh_bm = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr_bm + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    _pf_bm = {
        "block_hash": dsha256(_bh_bm)[::-1].hex(),
        "block_header_hex": _bh_bm.hex(),
        "coinbase_merkle_branch": [_tx_bm_t["txid"]],
        "coinbase_tx_hex": _cb_bm.hex(),
        "prevout_tx_hex": _prev_bm.hex(),
        "tx_hex": _tx_bm.hex(),
        "tx_index": 1,
        "txid_branch": [_cb_bm_t["txid"]],
        "wtxid_branch": ["00" * 32],
        "wtxid_coinbase_branch": [_tx_bm_t["wtxid"]],
    }
    assert verify_segwit_name_update_proof(_pf_bm, _spv_pol, "id/t")[0] is True
    # (6) D20-DEC-9 LegacyFirstUpdateProof (witnessless block WITHOUT coinbase witness commitment AND WITH commitment)
    _prev_lfu = _build_raw_tx(0x7100, [(b"\x22" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, _nn_leg)])
    _prev_lfu_t = parse_raw_tx(_prev_lfu)
    _tx_lfu = _build_raw_tx(0x7100, [(_prev_lfu_t["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _nf_out), (500, _bare_1of1), (0, encode_opreturn(0x01, "aa" * 32))])
    _tx_lfu_t = parse_raw_tx(_tx_lfu)
    _cb_lfu_nowc = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [])], [(5000, _leg_p2pkh_spk)])
    _cb_lfu_t = parse_raw_tx(_cb_lfu_nowc)
    _mr_lfu = dsha256(_cb_lfu_t["txid_le"] + _tx_lfu_t["txid_le"])
    _bh_lfu = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr_lfu + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    _pf_lfu_ok = {
        "proof_kind": "legacy_firstupdate",
        "block_hash": dsha256(_bh_lfu)[::-1].hex(),
        "block_header_hex": _bh_lfu.hex(),
        "coinbase_merkle_branch": [_tx_lfu_t["txid"]],
        "coinbase_tx_hex": _cb_lfu_nowc.hex(),
        "prevout_tx_hex": _prev_lfu.hex(),
        "tx_hex": _tx_lfu.hex(),
        "tx_index": 1,
        "txid_branch": [_cb_lfu_t["txid"]],
    }
    _ok_lfu, _res_lfu = verify_legacy_firstupdate_proof(_pf_lfu_ok, _spv_pol, "id/t")
    assert _ok_lfu is True and isinstance(_res_lfu, dict) and _res_lfu["owner_authored"] is False and _res_lfu["prev_owner_sighash_all"] is False and len(_res_lfu["opreturns"]) == 1
    assert verify_legacy_firstupdate_proof(_pf_lfu_ok, "bad", "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_legacy_firstupdate_proof(_pf_lfu_ok, {"kind": "branch"}, "id/t") == (False, "CHAIN_SCRIPT_UNSUPPORTED")
    assert verify_legacy_firstupdate_proof(_pf_lfu_ok, {"kind": "key", "pk": "bad"}, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_legacy_firstupdate_proof({**_pf_lfu_ok, "proof_kind": "wrong"}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_legacy_firstupdate_proof({**_pf_lfu_ok, "block_hash": "00" * 32}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_legacy_firstupdate_proof({**_pf_lfu_ok, "tx_hex": _pf_ok["tx_hex"]}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")  # has_witness=True rejected!
    assert verify_legacy_firstupdate_proof({**_pf_lfu_ok, "tx_hex": "zz"}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_legacy_firstupdate_proof({**_pf_lfu_ok, "tx_index": 0}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_legacy_firstupdate_proof({**_pf_lfu_ok, "coinbase_merkle_branch": []}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_legacy_firstupdate_proof(_pf_lfu_ok, _spv_reg_pol, "id/t") == (False, "TICKET_PROOF_INVALID")  # trailing spk mismatch
    assert verify_legacy_firstupdate_proof(_pf_lfu_ok, _spv_pol, "id/other") == (False, "TICKET_PROOF_INVALID")
    # LegacyFirstUpdateProof rejecting native SegWit OP_NAME_NEW input
    _prev_sw_lfu = _build_raw_tx(0x7100, [(b"\x22" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, _nn_sw_reg)])
    _prev_sw_lfu_t = parse_raw_tx(_prev_sw_lfu)
    _tx_sw_lfu = _build_raw_tx(0x7100, [(_prev_sw_lfu_t["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _nf_out)])
    _tx_sw_lfu_t = parse_raw_tx(_tx_sw_lfu)
    _mr_sw_lfu = dsha256(_cb_lfu_t["txid_le"] + _tx_sw_lfu_t["txid_le"])
    _bh_sw_lfu = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr_sw_lfu + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    assert verify_legacy_firstupdate_proof({
        **_pf_lfu_ok,
        "block_hash": dsha256(_bh_sw_lfu)[::-1].hex(),
        "block_header_hex": _bh_sw_lfu.hex(),
        "coinbase_merkle_branch": [_tx_sw_lfu_t["txid"]],
        "prevout_tx_hex": _prev_sw_lfu.hex(),
        "tx_hex": _tx_sw_lfu.hex(),
    }, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # (7) D20-FIX-36/39 guards: rfc9162_verify_inclusion, check_guardian_policy_integers bool, auxpow coinbase_branch > 32
    assert rfc9162_verify_inclusion(c_leaves[0], 0, 1, None, c_leaves[0].hex()) is False  # type: ignore[arg-type]
    assert rfc9162_verify_inclusion("notbytes", 0, 1, [], c_leaves[0].hex()) is False  # type: ignore[arg-type]
    assert rfc9162_verify_inclusion(c_leaves[0], True, 2, [], c_leaves[0].hex()) is False
    assert rfc9162_verify_inclusion(c_leaves[0], 0, True, [], c_leaves[0].hex()) is False
    _gp_bool = {
        "revision_size": 1,
        "quorums": {
            "routine_read": {"num": True, "den": 1, "min": 1},
            "effect_grant": {"num": 1, "den": 1, "min": 1},
            "contract_assent": {"num": 1, "den": 1, "min": 1},
            "custody_change": {"num": 1, "den": 1, "min": 1},
        },
        "slots": [{"slot": 1}],
    }
    assert check_guardian_policy_integers(_gp_bool) == (False, "WIRE_INTEGER")
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "coinbase_branch": ["00" * 32] * 33}, network="regtest") is False
    # (8) D20-DEC-10: Close all remaining ref mutation boundaries & LegacyFirstUpdateProof / SegWitNameUpdateProof edges
    # _read_consensus_push exact OP_PUSHDATA2/4 boundaries & parse_name_output_raw malformed NAME_FIRSTUPDATE drop opcodes
    assert _read_consensus_push(b"\x4d\x00\x00", 0) == (b"", 3)
    assert _read_consensus_push(b"\x4d\x01\x00\xaa", 0) == (b"\xaa", 4)
    assert _read_consensus_push(b"\x4e\x00\x00\x00\x00", 0) == (b"", 5)
    assert _read_consensus_push(b"\x4e\x01\x00\x00\x00\xbb", 0) == (b"\xbb", 6)
    assert parse_name_output_raw(b"\x52\x04id/t\x01\x01\x02{}\x6d\x75" + _spv_spk) is not None  # D21-FIX-08: CNameScript consensus drop sequence
    assert parse_name_output_raw(b"\x52\x04id/t\x01\x01\x02{}\x6a" + _spv_spk) is None  # non-drop opcode after args
    assert parse_name_output_raw(b"\x52\x04id/t\x01\x01\x02{}\x01\x01\x6d\x6d" + _spv_spk) is None  # 4 args (> 3)
    assert parse_name_output_raw(b"\x52\x04id/t\x01\x01\x6d\x6d" + _spv_spk) is None  # 2 args (< 3)
    assert parse_name_output_raw(b"\x52\x04id/t\x01\x01\x02{}") is None  # missing drops and tail
    # Exact 32-branch depth allowed in verify_namecoin_auxpow, verify_segwit_name_update_proof, verify_legacy_firstupdate_proof
    _br32 = ["00" * 32] * 32
    _ap_cb_txid_le = dsha256(bytes.fromhex(_ap_ok["parent_coinbase_hex"]))
    _ap_mr32 = _ap_cb_txid_le
    for _h32 in _br32:
        _ap_mr32 = dsha256(_ap_mr32 + bytes.fromhex(_h32)[::-1])
    _ap_ok32 = {**_ap_ok, "coinbase_branch": _br32, "parent_header_hex": _mine_hdr(1, _ap_mr32).hex()}
    assert verify_namecoin_auxpow(_aux_hdr.hex(), _ap_ok32, network="regtest") is True
    # 32-branch SegWitNameUpdateProof & LegacyFirstUpdateProof
    def _root_at(leaf_le: bytes, idx_m: int, br_hex: list[str]) -> bytes:
        cur_m = leaf_le
        for h_m in br_hex:
            sib_m = bytes.fromhex(h_m)[::-1]
            cur_m = dsha256(cur_m + sib_m) if (idx_m & 1) == 0 else dsha256(sib_m + cur_m)
            idx_m >>= 1
        return cur_m
    _br31 = ["11" * 32] * 31
    _w_cb_br32 = [_tx_bm_t["wtxid"]] + _br31
    _w_tx_br32 = ["00" * 32] + _br31
    _w_root32 = _root_at(b"\x00" * 32, 0, _w_cb_br32)
    _cb_32 = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [_w_res_bm])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + dsha256(_w_root32 + _w_res_bm))])
    _cb_32_t = parse_raw_tx(_cb_32)
    _cb_br32 = [_tx_bm_t["txid"]] + _br31
    _tx_br32 = [_cb_32_t["txid"]] + _br31
    _mr32 = _root_at(_cb_32_t["txid_le"], 0, _cb_br32)
    _bh32 = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr32 + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    _pf_sw32 = {
        "block_hash": dsha256(_bh32)[::-1].hex(), "block_header_hex": _bh32.hex(),
        "coinbase_merkle_branch": _cb_br32, "coinbase_tx_hex": _cb_32.hex(),
        "prevout_tx_hex": _prev_bm.hex(), "tx_hex": _tx_bm.hex(), "tx_index": 1,
        "txid_branch": _tx_br32, "wtxid_branch": _w_tx_br32, "wtxid_coinbase_branch": _w_cb_br32,
    }
    assert verify_segwit_name_update_proof(_pf_sw32, _spv_pol, "id/t")[0] is True
    assert verify_segwit_name_update_proof({**_pf_bm, "wtxid_coinbase_branch": _w_cb_br32}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # SegWitNameUpdateProof invalid name output (rand > 20 bytes -> rejected at Step 6!)
    _bad_nf_out = b"\x52\x04id/t\x15" + (b"\x01" * 21) + b"\x02{}\x6d\x6d" + _spv_spk
    _tx_sw_bad = _build_raw_tx(0x7100, [(_prev_bm_t["txid_le"], 0, b"", 0xFFFFFFFF, [b"\x30\x06\x02\x01\x01\x02\x01\x01\x01", bytes.fromhex(_spv_reg_pol["pk"])])], [(1000, _bad_nf_out)])
    _tx_sw_bad_t = parse_raw_tx(_tx_sw_bad)
    _wc_bad = dsha256(dsha256(b"\x00" * 32 + _tx_sw_bad_t["wtxid_le"]) + _w_res_bm)
    _cb_bad_sw = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [_w_res_bm])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + _wc_bad)])
    _cb_bad_sw_t = parse_raw_tx(_cb_bad_sw)
    _mr_bad_sw = dsha256(_cb_bad_sw_t["txid_le"] + _tx_sw_bad_t["txid_le"])
    _bh_bad_sw = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr_bad_sw + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    assert verify_segwit_name_update_proof({
        "block_hash": dsha256(_bh_bad_sw)[::-1].hex(), "block_header_hex": _bh_bad_sw.hex(),
        "coinbase_merkle_branch": [_tx_sw_bad_t["txid"]], "coinbase_tx_hex": _cb_bad_sw.hex(),
        "prevout_tx_hex": _prev_bm.hex(), "tx_hex": _tx_sw_bad.hex(), "tx_index": 1,
        "txid_branch": [_cb_bad_sw_t["txid"]], "wtxid_branch": ["00" * 32], "wtxid_coinbase_branch": [_tx_sw_bad_t["wtxid"]],
    }, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # LegacyFirstUpdateProof: 32-branch depth, bad parse, 64B tx, wrong version, bad coinbase, bad txid_branch, bad name output, multi-input prev_vout==len, wrong hash20, P2WSH & near-SegWit prev_spk, missing input
    _cb_lfu_br32 = [_tx_lfu_t["txid"]] + _br31
    _tx_lfu_br32 = [_cb_lfu_t["txid"]] + _br31
    _mr_lfu32 = _root_at(_cb_lfu_t["txid_le"], 0, _cb_lfu_br32)
    _bh_lfu32 = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr_lfu32 + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    assert verify_legacy_firstupdate_proof({
        **_pf_lfu_ok, "block_hash": dsha256(_bh_lfu32)[::-1].hex(), "block_header_hex": _bh_lfu32.hex(),
        "coinbase_merkle_branch": _cb_lfu_br32, "txid_branch": _tx_lfu_br32,
    }, _spv_pol, "id/t")[0] is True
    assert verify_legacy_firstupdate_proof({**_pf_lfu_ok, "prevout_tx_hex": "00"}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_legacy_firstupdate_proof({**_pf_lfu_ok, "txid_branch": ["ff" * 32]}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    def _mk_lfu_pf(tx_b: bytes, prev_b: bytes, cb_b: bytes = _cb_lfu_nowc) -> dict[str, Any]:
        t_o = parse_raw_tx(tx_b)
        c_o = parse_raw_tx(cb_b)
        mr_o = dsha256(c_o["txid_le"] + t_o["txid_le"])
        bh_o = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + mr_o + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
        return {
            "proof_kind": "legacy_firstupdate", "block_hash": dsha256(bh_o)[::-1].hex(), "block_header_hex": bh_o.hex(),
            "coinbase_merkle_branch": [t_o["txid"]], "coinbase_tx_hex": cb_b.hex(),
            "prevout_tx_hex": prev_b.hex(), "tx_hex": tx_b.hex(), "tx_index": 1, "txid_branch": [c_o["txid"]],
        }
    # 64-byte coinbase tx -> rejected (L4613)
    _cb_64 = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [])], [(5000, b"\x51\x51")])
    assert len(_cb_64) == 64
    assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_tx_lfu, _prev_lfu, _cb_64), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Wrong nVersion (1 != 0x7100, L4619)
    _tx_lfu_v1 = _build_raw_tx(1, [(_prev_lfu_t["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _nf_out)])
    assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_tx_lfu_v1, _prev_lfu), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Bad coinbase: 2 inputs / wrong prev_txid / wrong prev_vout (L4623/L4624)
    _cb_2in = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, []), (b"\x00" * 32, 0xFFFFFFFF, b"\x01\x02", 0xFFFFFFFF, [])], [(5000, _leg_p2pkh_spk)])
    _cb_btx = _build_raw_tx(1, [(b"\x01" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [])], [(5000, _leg_p2pkh_spk)])
    _cb_bv = _build_raw_tx(1, [(b"\x00" * 32, 0, b"\x01\x01", 0xFFFFFFFF, [])], [(5000, _leg_p2pkh_spk)])
    for _bad_cb in (_cb_2in, _cb_btx, _cb_bv):
        assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_tx_lfu, _prev_lfu, _bad_cb), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Bad parse_name_output inside legacy tx (L4655)
    _tx_lfu_badn = _build_raw_tx(0x7100, [(_prev_lfu_t["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _bad_nf_out)])
    assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_tx_lfu_badn, _prev_lfu), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Multi-input tx where vin[0] has wrong txid, vin[1] has prev_vout == len(prev_tx["vout"]) (kills L4666 >= vs > and or vs and!), vin[2] is valid!
    _tx_lfu_multi = _build_raw_tx(0x7100, [
        (b"\x99" * 32, 0, b"\x01\x51", 0xFFFFFFFF, []),
        (_prev_lfu_t["txid_le"], 1, b"\x01\x51", 0xFFFFFFFF, []),
        (_prev_lfu_t["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, []),
    ], [(1000, _nf_out)])
    assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_tx_lfu_multi, _prev_lfu), _spv_pol, "id/t")[0] is True
    # Wrong hash20 in prev_tx NAME_NEW (L4674)
    _nn_bad_h = encode_name_output("NAME_NEW", _leg_p2pkh_spk, hash20=b"\x99" * 20)
    _prev_bad_h = _build_raw_tx(0x7100, [(b"\x22" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, _nn_bad_h)])
    _tx_bad_h = _build_raw_tx(0x7100, [(parse_raw_tx(_prev_bad_h)["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _nf_out)])
    assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_tx_bad_h, _prev_bad_h), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Missing NAME_NEW input in prev_tx (L4684)
    _prev_noname = _build_raw_tx(0x7100, [(b"\x22" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, _leg_p2pkh_spk)])
    _tx_noname = _build_raw_tx(0x7100, [(parse_raw_tx(_prev_noname)["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _nf_out)])
    assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_tx_noname, _prev_noname), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Near-SegWit prev_spk lengths & prefixes (kills L4676/L4677 and->or!):
    # (a) 22B non-0014 (len==44 hex, wrong prefix -> allowed as legacy), (b) 34B non-0020 (len==68 hex, wrong prefix -> allowed),
    # (c) 21B starting with 0014 (wrong len -> allowed), (d) 33B starting with 0020 (wrong len -> allowed), (e) real P2WSH 0020+32B (rejected!)
    _nf_rand_b = bytes.fromhex(parse_name_output(_nf_out)["rand"])
    for _spk_case, _exp_ok in (
        (b"\x00\x15" + b"\xaa" * 20, True),
        (b"\x00\x21" + b"\xbb" * 32, True),
        (b"\x00\x14" + b"\xaa" * 19, True),
        (b"\x00\x20" + b"\xbb" * 31, True),
        (b"\x00\x20" + b"\xbb" * 32, False),
    ):
        _nn_c = encode_name_output("NAME_NEW", _spk_case, hash20=hash160(_nf_rand_b + b"id/t"))
        _pr_c = _build_raw_tx(0x7100, [(b"\x22" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, _nn_c)])
        _tx_c = _build_raw_tx(0x7100, [(parse_raw_tx(_pr_c)["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _nf_out)])
        assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_tx_c, _pr_c), _spv_pol, "id/t")[0] is _exp_ok

    # (9) D21-FIX-02 / D21-FIX-08 / D21-FIX-11 / D21-FIX-31 comprehensive self-tests (100% mutant coverage!)
    # (9a) Step 6 _extract_root_type_and_shape: NO fallback to root "type" when "payload" present
    assert _extract_root_type_and_shape({"payload": {}, "type": "seallink-grant/1"}) == (None, True)
    assert _extract_root_type_and_shape({"payload": "not-dict", "type": "seallink-grant/1"}) == (None, True)
    assert _extract_root_type_and_shape({"payload": {"type": "seallink-grant/1"}, "type": "other"}) == ("seallink-grant/1", True)
    # (9b) Step 2c numeric tokens -> WIRE_NUMBER, non-numeric -> WIRE_JSON
    for _bad_num_tok in (".e5", "+e5", "+-1", "-.e1", "..5", "1..2", "+.5", "1e5.5", "e5"):
        assert jcs_validate(('{"a":' + _bad_num_tok + "}").encode("utf-8")) == (False, "WIRE_NUMBER"), _bad_num_tok
    assert jcs_validate(b'{"a":.e5,"a":1}') == (False, "WIRE_DUPLICATE")
    for _bad_json_tok in ("NaN", "Infinity", "-", "+", ".", "e", "0\u0661"):
        assert jcs_validate(('{"a":' + _bad_json_tok + "}").encode("utf-8")) == (False, "WIRE_JSON"), _bad_json_tok
    # (9c) RFC 9162 §2.1.4 consistency proofs: exhaustive 1 <= first <= second <= 20 + negative controls (D23-FIX-07f: first <= 0 strictly False)
    _cp_leaves = [ckpt_leaf(i + 1, sha256(f"d21-cp-{i + 1}".encode()).hex()) for i in range(20)]
    _cp_roots = [rfc9162_mth(_cp_leaves[:n]).hex() for n in range(21)]
    for _m in range(1, 21):
        for _n in range(_m, 21):
            _cpr = rfc9162_consistency_proof(_cp_leaves, _m, _n)
            assert _cpr["first"] == _m and _cpr["second"] == _n
            assert rfc9162_verify_consistency(_m, _n, _cp_roots[_m], _cp_roots[_n], _cpr["hashes"]) is True
            # Tamper each proof hash individually
            for _hi in range(len(_cpr["hashes"])):
                _th = list(_cpr["hashes"])
                _th[_hi] = ("0" if _th[_hi][0] != "0" else "1") + _th[_hi][1:]
                assert rfc9162_verify_consistency(_m, _n, _cp_roots[_m], _cp_roots[_n], _th) is False
            if _m < _n:
                # Tamper first_root or second_root, truncate, or append extra hash
                _bad_r1 = ("0" if _cp_roots[_m][0] != "0" else "1") + _cp_roots[_m][1:]
                _bad_r2 = ("0" if _cp_roots[_n][0] != "0" else "1") + _cp_roots[_n][1:]
                assert rfc9162_verify_consistency(_m, _n, _bad_r1, _cp_roots[_n], _cpr["hashes"]) is False
                assert rfc9162_verify_consistency(_m, _n, _cp_roots[_m], _bad_r2, _cpr["hashes"]) is False
                assert rfc9162_verify_consistency(_m, _n, _cp_roots[_m], _cp_roots[_n], []) is False
                assert rfc9162_verify_consistency(_m, _n, _cp_roots[_m], _cp_roots[_n], _cpr["hashes"] + ["00" * 32]) is False
    assert rfc9162_consistency_proof(_cp_leaves, 0, 5) == {"first": 0, "hashes": [], "second": 5}
    assert rfc9162_verify_consistency(0, 0, EMPTY_CHECKPOINTS_ROOT, EMPTY_CHECKPOINTS_ROOT, []) is False
    assert rfc9162_verify_consistency(0, 5, EMPTY_CHECKPOINTS_ROOT, _cp_roots[5], []) is False
    assert rfc9162_verify_consistency(True, 1, _cp_roots[1], _cp_roots[1], []) is False  # type: ignore[arg-type]
    assert rfc9162_verify_consistency(1, True, _cp_roots[1], _cp_roots[1], []) is False  # type: ignore[arg-type]
    assert rfc9162_verify_consistency(1, 2, _cp_roots[1], _cp_roots[2], "not-a-list") is False  # type: ignore[arg-type]
    # Boundary & type negatives for rfc9162_consistency_proof & rfc9162_verify_consistency
    for _bad_b in ((True, 1), (0, False), (-1, 1), (3, 2), (0, 21)):
        try:
            rfc9162_consistency_proof(_cp_leaves, _bad_b[0], _bad_b[1])
            raise AssertionError(f"Expected ValueError for {_bad_b}")
        except ValueError:
            pass
    assert rfc9162_verify_consistency(True, 1, _cp_roots[1], _cp_roots[1], []) is False  # type: ignore[arg-type]
    assert rfc9162_verify_consistency(1, True, _cp_roots[1], _cp_roots[1], []) is False  # type: ignore[arg-type]
    assert rfc9162_verify_consistency(-1, 1, _cp_roots[0], _cp_roots[1], []) is False
    assert rfc9162_verify_consistency(3, 2, _cp_roots[3], _cp_roots[2], []) is False
    assert rfc9162_verify_consistency(0, 0, EMPTY_CHECKPOINTS_ROOT, _cp_roots[1], []) is False
    assert rfc9162_verify_consistency(0, 2, _cp_roots[1], _cp_roots[2], []) is False
    assert rfc9162_verify_consistency(0, 2, EMPTY_CHECKPOINTS_ROOT, _cp_roots[2], ["00" * 32]) is False
    assert rfc9162_verify_consistency(2, 2, _cp_roots[2], _cp_roots[2], ["00" * 32]) is False
    assert rfc9162_verify_consistency(2, 2, _cp_roots[2], _cp_roots[3], []) is False
    assert rfc9162_verify_consistency(2, 4, "badhex", _cp_roots[4], ["00" * 32]) is False
    assert rfc9162_verify_consistency(2, 4, _cp_roots[2], "badhex", ["00" * 32]) is False
    assert rfc9162_verify_consistency(2, 4, _cp_roots[2], _cp_roots[4], ["badhex"]) is False
    assert rfc9162_verify_consistency(2, 4, _cp_roots[2], _cp_roots[4], ["00" * 32] * 65) is False
    # Exact 64-hash valid consistency proof (first=1, second=2^64, 64 sibling zeros) verifies True -> kills len(hashes) > 64 -> >= 64!
    _z64_h = "00" * 32
    _z64_b = b"\x00" * 32
    _r64_cur = bytes.fromhex(_cp_roots[1])
    for _ in range(64):
        _r64_cur = ckpt_node(_r64_cur, _z64_b)
    assert rfc9162_verify_consistency(1, 1 << 64, _cp_roots[1], _r64_cur.hex(), [_z64_h] * 64) is True
    assert rfc9162_verify_consistency(1, 1 << 65, _cp_roots[1], ckpt_node(_r64_cur, _z64_b).hex(), [_z64_h] * 65) is False
    # Exact boundary tests for _is_malformed_number_error, _read_consensus_push, parse_name_output_raw
    assert jcs_validate(b'{"a":+.5}') == (False, "WIRE_NUMBER")
    assert jcs_validate(b'{"a":+.x}') == (False, "WIRE_JSON")
    assert jcs_validate(b'{"a":+x}') == (False, "WIRE_JSON")
    assert jcs_validate(b'{"a":-.5}') == (False, "WIRE_NUMBER")
    assert jcs_validate(b'{"a":1e+}') == (False, "WIRE_NUMBER")
    assert _is_malformed_number_error('{"a":1+5}', 6) is False
    assert _is_malformed_number_error('{"a":+.x}', 5) is False
    assert _is_malformed_number_error('{"a":+x5}', 5) is False
    assert _is_malformed_number_error("-.5", 1) is True
    assert _is_malformed_number_error("1e", 1) is True
    assert _is_malformed_number_error("1e+", 1) is True
    assert _read_consensus_push(b"\x02ab", 0) == (b"ab", 3)
    assert _read_consensus_push(b"\x4c\x02ab", 0) == (b"ab", 4)
    assert parse_name_output_raw(b"\x51\x20" + b"\x11" * 32) is None  # P2TR witness v1 (0x51 == OP_NAME_NEW)
    assert parse_name_output_raw(b"\x53\x01a\x01b\x01c\x6d" + _spv_spk) is None  # extra push arg
    assert parse_name_output_raw(b"\x53\x01a\x6d" + _spv_spk) is None  # missing arg
    assert parse_name_output_raw(b"\x53\x01a\x01b" + _spv_spk) is None  # zero drop ops
    # (9d) Consensus CNameScript drop/nop permutations (756d, 616d75, 757575, 6d7561) + non-UTF-8 Tier-2
    for _drops in (b"\x75\x6d", b"\x61\x6d\x75", b"\x75\x75\x75", b"\x6d\x75\x61"):
        _cn_nu = bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + _push_data(b"\xe9") + _drops + _spv_spk
        _cn_p = parse_name_output_raw(_cn_nu)
        assert _cn_p is not None and _cn_p["op"] == "NAME_UPDATE" and _cn_p["value_bytes"] == b"\xe9" and _cn_p["trailing_script_pubkey"] == _spv_spk.hex()
    # Non-UTF-8 + OP_DROP OP_2DROP on LegacyFirstUpdateProof & SegWitNameUpdateProof
    _nf_latin1 = bytes([OP_NAME_FIRSTUPDATE]) + _push_data(b"id/t") + _push_data(_nf_rand_b) + _push_data(b"\xe9") + b"\x75\x6d\x61" + _spv_spk
    _tx_lfu_lat = _build_raw_tx(0x7100, [(_prev_lfu_t["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _nf_latin1)])
    _ok_lat, _res_lat = verify_legacy_firstupdate_proof(_mk_lfu_pf(_tx_lfu_lat, _prev_lfu), _spv_pol, "id/t")
    assert _ok_lat is True and isinstance(_res_lat, dict) and _res_lat["parsed_update"]["value"] is None and _res_lat["parsed_update"]["value_utf8_valid"] is False and _res_lat["parsed_update"]["value_bytes"] == b"\xe9"
    # Exact 2,000,070-hex (1,000,035-byte) transport ceiling boundary (passes at == 2000070, fails at 2000072!)
    def _pad_tx_to_exact_bytes(base_tx_b: bytes, target_len: int) -> bytes:
        # Build a valid raw tx adding one OP_RETURN output padded with OP_PUSHDATA4 to hit exact target_len bytes!
        t_d = parse_raw_tx(base_tx_b)
        extra_vout_hdr = 8 + 1 + 6  # value(8) + script_len varint(3 -> wait, use 5-byte push)
        # Re-serialize inputs & existing outputs + 1 OP_RETURN padding output
        vins_r = [(vi["prev_txid_le"], vi["prev_vout"], vi["script_sig"], vi["sequence"], vi["witness"]) for vi in t_d["vin"]]
        vouts_r = [(vo["value_sat"], vo["script_pubkey"]) for vo in t_d["vout"]]
        probe_b = _build_raw_tx(t_d["version"], vins_r, vouts_r + [(0, b"\x6a\x4e\x00\x00\x00\x00" + b"\x00" * 70000)])
        diff = target_len - len(probe_b)
        pad_n = 70000 + diff
        pad_spk = b"\x6a\x4e" + struct.pack("<I", pad_n) + (b"\x00" * pad_n)
        out_b = _build_raw_tx(t_d["version"], vins_r, vouts_r + [(0, pad_spk)])
        assert len(out_b) == target_len, (len(out_b), target_len)
        return out_b
    _prev_bm_exact = _pad_tx_to_exact_bytes(_prev_bm, 1000035)
    assert len(_prev_bm_exact.hex()) == 2000070
    _prev_bm_ex_t = parse_raw_tx(_prev_bm_exact)
    _tx_ex_s = _build_raw_tx(0x7100, [(_prev_bm_ex_t["txid_le"], 0, b"", 0xFFFFFFFF, [b"\x30\x06\x02\x01\x01\x02\x01\x01\x01", bytes.fromhex(_spv_reg_pol["pk"])])], [(1000, _nf_latin1)])
    # Wait: test exact 2,000,070 hex on tx_hex, prevout_tx_hex, coinbase_tx_hex for BOTH SegWit and Legacy, plus parent_coinbase_hex for AuxPoW!
    _cb_ex_lfu = _pad_tx_to_exact_bytes(bytes.fromhex(_pf_lfu_ok["coinbase_tx_hex"]), 1000035)
    _cb_ex_lfut = parse_raw_tx(_cb_ex_lfu)
    _tx_lfu_orig = parse_raw_tx(bytes.fromhex(_pf_lfu_ok["tx_hex"]))
    _mr_ex_lfu = dsha256(_cb_ex_lfut["txid_le"] + _tx_lfu_orig["txid_le"])
    _bh_ex_lfu = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr_ex_lfu + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    assert verify_legacy_firstupdate_proof({
        **_pf_lfu_ok, "block_hash": dsha256(_bh_ex_lfu)[::-1].hex(), "block_header_hex": _bh_ex_lfu.hex(),
        "coinbase_tx_hex": _cb_ex_lfu.hex(), "txid_branch": [_cb_ex_lfut["txid"]],
    }, _spv_pol, "id/t")[0] is True
    _prev_ex_lfu = _pad_tx_to_exact_bytes(_prev_lfu, 1000035)
    _prev_ex_lfut = parse_raw_tx(_prev_ex_lfu)
    _tx_ex_lfu = _pad_tx_to_exact_bytes(_build_raw_tx(0x7100, [(_prev_ex_lfut["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _nf_latin1)]), 1000035)
    assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_tx_ex_lfu, _prev_ex_lfu), _spv_pol, "id/t")[0] is True
    # Exact 2,000,070 hex on SegWitNameUpdateProof (prevout_tx_hex, tx_hex, coinbase_tx_hex)
    _pf_sw_ex = _mk_spv_proof(_nn_sw_reg, _nf_latin1, _p2wpkh_wit(_reg_sk_sw, _reg_pk_sw))
    _prev_sw_ex = _pad_tx_to_exact_bytes(bytes.fromhex(_pf_sw_ex["prevout_tx_hex"]), 1000035)
    _prev_sw_ext = parse_raw_tx(_prev_sw_ex)
    _tx_sw_ex_base = _build_raw_tx(0x7100, [(_prev_sw_ext["txid_le"], 0, b"", 0xFFFFFFFF, [])], [(1000, _nf_latin1)])
    _tx_sw_ex_uns = _pad_tx_to_exact_bytes(_tx_sw_ex_base, 1000035 - (2 + 1 + 1 + 72 + 1 + 33))
    _tx_sw_ex_t0 = parse_raw_tx(_tx_sw_ex_uns)
    _sc_sw_reg = b"\x76\xa9\x14" + hash160(bytes.fromhex(_reg_pk_sw)) + b"\x88\xac"
    _sig_sw_ex = _p2wpkh_wit(_reg_sk_sw, _reg_pk_sw)(_tx_sw_ex_t0)
    _vouts_adj = [(vo["value_sat"], vo["script_pubkey"]) for vo in _tx_sw_ex_t0["vout"]]
    _tx_sw_ex_signed = _build_raw_tx(0x7100, [(_prev_sw_ext["txid_le"], 0, b"", 0xFFFFFFFF, _sig_sw_ex)], _vouts_adj)
    for _adj_i in range(16):
        _pad_adj = 1000035 - len(_tx_sw_ex_signed)
        if _pad_adj == 0:
            break
        _old_p = _vouts_adj[-1][1]
        _new_n = struct.unpack("<I", _old_p[2:6])[0] + _pad_adj
        _vouts_adj[-1] = (0, b"\x6a\x4e" + struct.pack("<I", _new_n) + bytes([_adj_i & 0xFF]) + b"\x00" * (_new_n - 1))
        _tx_sw_ex_t1 = parse_raw_tx(_build_raw_tx(0x7100, [(_prev_sw_ext["txid_le"], 0, b"", 0xFFFFFFFF, [])], _vouts_adj))
        _sig_sw_ex1 = _p2wpkh_wit(_reg_sk_sw, _reg_pk_sw)(_tx_sw_ex_t1)
        _tx_sw_ex_signed = _build_raw_tx(0x7100, [(_prev_sw_ext["txid_le"], 0, b"", 0xFFFFFFFF, _sig_sw_ex1)], _vouts_adj)
    assert len(_tx_sw_ex_signed) == 1000035
    _tx_sw_ext = parse_raw_tx(_tx_sw_ex_signed)
    _wc_sw_ex = dsha256(dsha256(b"\x00" * 32 + _tx_sw_ext["wtxid_le"]) + _w_res_bm)
    _cb_sw_ex_base = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [_w_res_bm])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + _wc_sw_ex)])
    _cb_sw_ex = _pad_tx_to_exact_bytes(_cb_sw_ex_base, 1000035)
    _cb_sw_ext = parse_raw_tx(_cb_sw_ex)
    _mr_sw_ex = dsha256(_cb_sw_ext["txid_le"] + _tx_sw_ext["txid_le"])
    _bh_sw_ex = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr_sw_ex + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    assert verify_segwit_name_update_proof({
        "block_hash": dsha256(_bh_sw_ex)[::-1].hex(), "block_header_hex": _bh_sw_ex.hex(),
        "coinbase_merkle_branch": [_tx_sw_ext["txid"]], "coinbase_tx_hex": _cb_sw_ex.hex(),
        "prevout_tx_hex": _prev_sw_ex.hex(), "tx_hex": _tx_sw_ex_signed.hex(), "tx_index": 1,
        "txid_branch": [_cb_sw_ext["txid"]], "wtxid_branch": ["00" * 32], "wtxid_coinbase_branch": [_tx_sw_ext["wtxid"]],
    }, _spv_pol, "id/t")[0] is True
    # Exact 2,000,070 hex on AuxPoW parent_coinbase_hex
    _ap_cb_base = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x28" + _aux_root_be + struct.pack("<II", 1, 0), 0xFFFFFFFF, [])], [(0, b"\x6a")])
    _ap_cb_ex = _pad_tx_to_exact_bytes(_ap_cb_base, 1000035)
    _ap_cb_ext = parse_raw_tx(_ap_cb_ex)
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "parent_coinbase_hex": _ap_cb_ex.hex(), "parent_header_hex": _mine_hdr(1, _ap_cb_ext["txid_le"]).hex()}, network="regtest") is True
    # Exact L4437 wtxid_coinbase_branch depth mismatch where BOTH tx wtxid_branch (depth 1) AND coinbase wtxid_cb_branch (depth 2) verify against wtxid_root!
    _tx_d0t = parse_raw_tx(bytes.fromhex(_pf_ok["tx_hex"]))
    _mid_d2 = dsha256(b"\x00" * 32 + b"\xaa" * 32)
    _wr_d2 = dsha256(_mid_d2 + _tx_d0t["wtxid_le"])
    _cb_d0 = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [_w_res_bm])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + dsha256(_wr_d2 + _w_res_bm))])
    _cb_d0t = parse_raw_tx(_cb_d0)
    _mr_d0 = dsha256(_cb_d0t["txid_le"] + _tx_d0t["txid_le"])
    _bh_d0 = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr_d0 + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    assert verify_segwit_name_update_proof({
        **_pf_ok, "block_hash": dsha256(_bh_d0)[::-1].hex(), "block_header_hex": _bh_d0.hex(),
        "coinbase_tx_hex": _cb_d0.hex(), "txid_branch": [_cb_d0t["txid"]],
        "wtxid_branch": [_mid_d2[::-1].hex()], "wtxid_coinbase_branch": ["aa" * 32, _tx_d0t["wtxid"]],
    }, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Real-signature SegWit NAME_UPDATE rotating to bad trailing SPKs (kills L4508 both and->or!)
    for _bad_rot_spk in (b"\x00\x14" + b"\x11" * 19, b"\x00\x20" + b"\x11" * 31, b"\x00\x15" + b"\x11" * 20, b"\x00\x21" + b"\x11" * 32):
        _nu_bad_rot = bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + _push_data(b"{}") + b"\x6d" + _bad_rot_spk
        assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_prev, _nu_bad_rot, _p2wpkh_wit(_spv_sk, _spv_pk)), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Real-signature length overflows: 256B name, 1024B value, 21B rand (matching hash20 & expected_name -> kills L4512 & L4777!)
    _nm256 = "id/" + "n" * 253
    _h20_256 = hash160(_nf_rand_b + _nm256.encode())
    _prev_l256 = _build_raw_tx(0x7100, [(b"\x45" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, encode_name_output("NAME_NEW", _leg_p2pkh_spk, hash20=_h20_256))])
    _nf_256 = bytes([OP_NAME_FIRSTUPDATE]) + _push_data(_nm256.encode()) + _push_data(_nf_rand_b) + _push_data(b"{}") + b"\x6d\x6d" + _spv_spk
    assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_build_raw_tx(0x7100, [(parse_raw_tx(_prev_l256)["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _nf_256)]), _prev_l256), _spv_pol, _nm256) == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_mk_spv_proof(encode_name_output("NAME_NEW", _reg_spk_sw, hash20=_h20_256), _nf_256, _p2wpkh_wit(_reg_sk_sw, _reg_pk_sw)), _spv_pol, _nm256) == (False, "TICKET_PROOF_INVALID")
    _nf_v1024 = bytes([OP_NAME_FIRSTUPDATE]) + _push_data(b"id/t") + _push_data(_nf_rand_b) + _push_data(b"v" * 1024) + b"\x6d\x6d" + _spv_spk
    assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_build_raw_tx(0x7100, [(_prev_lfu_t["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _nf_v1024)]), _prev_lfu), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nn_sw_reg, _nf_v1024, _p2wpkh_wit(_reg_sk_sw, _reg_pk_sw)), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _r21 = b"\x99" * 21
    _h20_r21 = hash160(_r21 + b"id/t")
    _prev_lr21 = _build_raw_tx(0x7100, [(b"\x46" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, encode_name_output("NAME_NEW", _leg_p2pkh_spk, hash20=_h20_r21))])
    _nf_r21 = bytes([OP_NAME_FIRSTUPDATE]) + _push_data(b"id/t") + _push_data(_r21) + _push_data(b"{}") + b"\x6d\x6d" + _spv_spk
    assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_build_raw_tx(0x7100, [(parse_raw_tx(_prev_lr21)["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _nf_r21)]), _prev_lr21), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_mk_spv_proof(encode_name_output("NAME_NEW", _reg_spk_sw, hash20=_h20_r21), _nf_r21, _p2wpkh_wit(_reg_sk_sw, _reg_pk_sw)), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # SegWitNameUpdateProof > 2000070 hex rejection & wtxid_coinbase_branch depth mismatch & boundary lengths (255/1023/20 pass, 256/1024/21 fail)
    assert verify_segwit_name_update_proof({**_pf_bm, "wtxid_coinbase_branch": []}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_bm, "tx_hex": "00" * 1000036}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_bm, "prevout_tx_hex": "00" * 1000036}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof({**_pf_bm, "coinbase_tx_hex": "00" * 1000036}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_legacy_firstupdate_proof({**_pf_lfu_ok, "tx_hex": "00" * 1000036}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_legacy_firstupdate_proof({**_pf_lfu_ok, "prevout_tx_hex": "00" * 1000036}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    assert verify_legacy_firstupdate_proof({**_pf_lfu_ok, "coinbase_tx_hex": "00" * 1000036}, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Exact 255B name & 1023B value PASS on both LegacyFirstUpdateProof and SegWitNameUpdateProof (kills > 255 / > 1023 -> >=!)
    _nm255 = "id/" + "n" * 252
    _nn_255_h20 = hash160(_nf_rand_b + _nm255.encode())
    _prev_lfu_255 = _build_raw_tx(0x7100, [(b"\x44" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, encode_name_output("NAME_NEW", _leg_p2pkh_spk, hash20=_nn_255_h20))])
    _nf_255_1023 = bytes([OP_NAME_FIRSTUPDATE]) + _push_data(_nm255.encode()) + _push_data(_nf_rand_b) + _push_data(b"v" * 1023) + b"\x6d\x6d" + _spv_spk
    _tx_lfu_255 = _build_raw_tx(0x7100, [(parse_raw_tx(_prev_lfu_255)["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _nf_255_1023)])
    assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_tx_lfu_255, _prev_lfu_255), _spv_pol, _nm255)[0] is True
    _nn_sw_255 = encode_name_output("NAME_NEW", _reg_spk_sw, hash20=_nn_255_h20)
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nn_sw_255, _nf_255_1023, _p2wpkh_wit(_reg_sk_sw, _reg_pk_sw)), _spv_pol, _nm255)[0] is True
    # Bad outputs inside LegacyFirstUpdateProof & SegWitNameUpdateProof: NAME_NEW, non-SegWit, wrong 44/68-hex prefix, value > 1023, name > 255, rand > 20, duplicate name output
    _bad_p2wpkh_pref = b"\x00\x15" + b"\x11" * 20  # 22 bytes = 44 hex but NOT 0014
    _bad_p2wsh_pref = b"\x00\x21" + b"\x11" * 32   # 34 bytes = 68 hex but NOT 0020
    for _bad_out_b in (
        encode_name_output("NAME_NEW", _spv_spk, hash20=b"\x11" * 20),
        bytes([OP_NAME_FIRSTUPDATE]) + _push_data(b"id/t") + _push_data(_nf_rand_b) + _push_data(b"{}") + b"\x6d\x6d" + _leg_p2pkh_spk,
        bytes([OP_NAME_FIRSTUPDATE]) + _push_data(b"id/t") + _push_data(_nf_rand_b) + _push_data(b"{}") + b"\x6d\x6d" + _bad_p2wpkh_pref,
        bytes([OP_NAME_FIRSTUPDATE]) + _push_data(b"id/t") + _push_data(_nf_rand_b) + _push_data(b"{}") + b"\x6d\x6d" + _bad_p2wsh_pref,
        bytes([OP_NAME_FIRSTUPDATE]) + _push_data(b"id/t") + _push_data(_nf_rand_b) + _push_data(b"a" * 1024) + b"\x6d\x6d" + _spv_spk,
        bytes([OP_NAME_FIRSTUPDATE]) + _push_data(b"a" * 256) + _push_data(_nf_rand_b) + _push_data(b"{}") + b"\x6d\x6d" + _spv_spk,
        bytes([OP_NAME_FIRSTUPDATE]) + _push_data(b"id/t") + _push_data(b"\x99" * 21) + _push_data(b"{}") + b"\x6d\x6d" + _spv_spk,
    ):
        _tx_bo_l = _build_raw_tx(0x7100, [(_prev_lfu_t["txid_le"], 0, b"\x01\x51", 0xFFFFFFFF, [])], [(1000, _bad_out_b)])
        assert verify_legacy_firstupdate_proof(_mk_lfu_pf(_tx_bo_l, _prev_lfu), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
        _tx_bo_s = _build_raw_tx(0x7100, [(_prev_bm_t["txid_le"], 0, b"", 0xFFFFFFFF, [b"\x30\x06\x02\x01\x01\x02\x01\x01\x01", bytes.fromhex(_spv_reg_pol["pk"])])], [(1000, _bad_out_b)])
        _tx_bo_st = parse_raw_tx(_tx_bo_s)
        _wc_bo = dsha256(dsha256(b"\x00" * 32 + _tx_bo_st["wtxid_le"]) + _w_res_bm)
        _cb_bo = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [_w_res_bm])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + _wc_bo)])
        _cb_bot = parse_raw_tx(_cb_bo)
        _mr_bo = dsha256(_cb_bot["txid_le"] + _tx_bo_st["txid_le"])
        _bh_bo = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr_bo + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
        assert verify_segwit_name_update_proof({
            "block_hash": dsha256(_bh_bo)[::-1].hex(), "block_header_hex": _bh_bo.hex(),
            "coinbase_merkle_branch": [_tx_bo_st["txid"]], "coinbase_tx_hex": _cb_bo.hex(),
            "prevout_tx_hex": _prev_bm.hex(), "tx_hex": _tx_bo_s.hex(), "tx_index": 1,
            "txid_branch": [_cb_bot["txid"]], "wtxid_branch": ["00" * 32], "wtxid_coinbase_branch": [_tx_bo_st["wtxid"]],
        }, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Duplicate name outputs in one SegWit tx -> name_out_count != 1 -> TICKET_PROOF_INVALID (kills L4531)
    _tx_dup_n = _build_raw_tx(0x7100, [(_prev_bm_t["txid_le"], 0, b"", 0xFFFFFFFF, [b"\x30\x06\x02\x01\x01\x02\x01\x01\x01", bytes.fromhex(_spv_reg_pol["pk"])])], [(1000, _nf_latin1), (1000, bytes([OP_NAME_UPDATE]) + _push_data(b"id/other") + _push_data(b"{}") + b"\x6d" + _spv_spk)])
    _tx_dup_nt = parse_raw_tx(_tx_dup_n)
    _wc_dn = dsha256(dsha256(b"\x00" * 32 + _tx_dup_nt["wtxid_le"]) + _w_res_bm)
    _cb_dn = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [_w_res_bm])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + _wc_dn)])
    _cb_dnt = parse_raw_tx(_cb_dn)
    _mr_dn = dsha256(_cb_dnt["txid_le"] + _tx_dup_nt["txid_le"])
    _bh_dn = struct.pack("<I", 0x00010004) + (b"\x00" * 32) + _mr_dn + struct.pack("<III", 1700000000, 0x207FFFFF, 0)
    assert verify_segwit_name_update_proof({
        "block_hash": dsha256(_bh_dn)[::-1].hex(), "block_header_hex": _bh_dn.hex(),
        "coinbase_merkle_branch": [_tx_dup_nt["txid"]], "coinbase_tx_hex": _cb_dn.hex(),
        "prevout_tx_hex": _prev_bm.hex(), "tx_hex": _tx_dup_n.hex(), "tx_index": 1,
        "txid_branch": [_cb_dnt["txid"]], "wtxid_branch": ["00" * 32], "wtxid_coinbase_branch": [_tx_dup_nt["wtxid"]],
    }, _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # Bad prev_tx NAME_NEW hash20 len != 40 (kills L4546) & bad prev_tx NAME_UPDATE wrong name (kills L4561)
    _nn_bad_len = bytes([OP_NAME_NEW]) + _push_data(b"\x11" * 19) + bytes([OP_2DROP]) + compile_script_policy(_spv_reg_pol)[0]
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nn_bad_len, _nf_latin1, _p2wpkh_wit(_reg_sk_sw, _reg_pk_sw)), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    _nu_wrong_nm = bytes([OP_NAME_UPDATE]) + _push_data(b"id/wrong") + _push_data(b"{}") + b"\x6d" + _spv_spk
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_wrong_nm, _nu_new, _p2wpkh_wit(_spv_sk, _spv_pk)), _spv_pol, "id/t") == (False, "TICKET_PROOF_INVALID")
    # SegWitNameUpdateProof non-UTF-8 non-owner-authored update succeeds (value=None, value_utf8_valid=False) AND spending a non-UTF-8/non-canonical prev update succeeds!
    _ok_swl, _res_swl = verify_segwit_name_update_proof(_mk_spv_proof(_nn_sw_reg, _nf_latin1, _p2wpkh_wit(_reg_sk_sw, _reg_pk_sw)), _spv_pol, "id/t")
    assert _ok_swl is True and isinstance(_res_swl, dict) and _res_swl["owner_authored"] is False and _res_swl["parsed_update"]["value"] is None and _res_swl["parsed_update"]["value_utf8_valid"] is False
    _nu_latin1_prev = bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + _push_data(b"\xe9") + b"\x75\x6d" + _spv_spk
    _ok_swl2, _res_swl2 = verify_segwit_name_update_proof(_mk_spv_proof(_nu_latin1_prev, _nu_new, _p2wpkh_wit(_spv_sk, _spv_pk)), _spv_pol, "id/t")
    assert _ok_swl2 is True and isinstance(_res_swl2, dict) and _res_swl2["owner_authored"] is True
    # (9e) AuxPoW coinbase_branch <= 1024 (33 & 1024 pass, 1025 fails) & parent_coinbase_hex > 2000070 fails
    for _br_len, _want_ap in ((33, True), (1024, True), (1025, False)):
        _br_n = ["00" * 32] * _br_len
        _ap_mr_n = _ap_cb_txid_le
        for _hn in _br_n:
            _ap_mr_n = dsha256(_ap_mr_n + bytes.fromhex(_hn)[::-1])
        _ap_n = {**_ap_ok, "coinbase_branch": _br_n, "parent_header_hex": _mine_hdr(1, _ap_mr_n).hex()}
        assert verify_namecoin_auxpow(_aux_hdr.hex(), _ap_n, network="regtest") is _want_ap
    assert verify_namecoin_auxpow(_aux_hdr.hex(), {**_ap_ok, "parent_coinbase_hex": "00" * 1000036}, network="regtest") is False
    # (9f) D22-FIX-06: Exact OP_PUSHDATA2 (0xFF vs 0x100) & OP_PUSHDATA4 (0xFFFF vs 0x10000) minimality boundaries + empty-tail CNameScript
    _pd2_255 = _read_consensus_push_info(b"\x4d" + struct.pack("<H", 0xFF) + (b"a" * 0xFF), 0)
    assert _pd2_255 is not None and _pd2_255[2] is False
    _pd2_256 = _read_consensus_push_info(b"\x4d" + struct.pack("<H", 0x100) + (b"a" * 0x100), 0)
    assert _pd2_256 is not None and _pd2_256[2] is True
    _pd4_65535 = _read_consensus_push_info(b"\x4e" + struct.pack("<I", 0xFFFF) + (b"b" * 0xFFFF), 0)
    assert _pd4_65535 is not None and _pd4_65535[2] is False
    _pd4_65536 = _read_consensus_push_info(b"\x4e" + struct.pack("<I", 0x10000) + (b"b" * 0x10000), 0)
    assert _pd4_65536 is not None and _pd4_65536[2] is True
    _et_p = parse_name_output_raw(bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + _push_data(b"{}") + bytes([OP_2DROP]))
    assert _et_p is not None and _et_p["trailing_script_pubkey"] == "" and _et_p["minimal_pushes"] is True
    assert parse_name_output_raw(bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + _push_data(b"{}") + _push_data(b"x") + bytes([OP_2DROP])) is None
    assert parse_name_output_raw(bytes([OP_NAME_UPDATE]) + _push_data(b"id/t") + bytes([OP_DROP]) + _spv_spk) is None

    # (9g) D24-FIX-13 / D24-FIX-12 / D24-FIX-15: Exact boundary & logic mutation killers for draft.24 hardening
    assert _is_valid_native_fido2_origin(123) is False  # type: ignore[arg-type]
    assert _is_valid_native_fido2_origin("ios:bundle-id:") is False
    assert _is_valid_native_fido2_origin("ios:bundle-id:a\x7fb") is False
    assert _is_valid_native_fido2_origin("ios:bundle-id:a\x9fb") is False
    assert _is_valid_native_fido2_origin("ios:bundle-id:a\x21b") is True
    assert _ijson_str_ok("\u0080") is False and _ijson_str_ok("\u009f") is False
    assert _ijson_str_ok("\ufdd0") is False and _ijson_str_ok("\ufdef") is False
    assert _ijson_str_ok("\u007f") is True and _ijson_str_ok("\u00a0") is True and _ijson_str_ok("\ufdcf") is True and _ijson_str_ok("\ufdf0") is True
    assert _parse_fido2_client_data(f'{{"a":{float(MAX_UINT53)},"b":{float(-MAX_UINT53)},"c":1.5}}'.encode()) is not None
    assert _parse_fido2_client_data(b'{"a":1e20}') is None
    assert match_predicate({"eq": "0"}, 0) is True and match_predicate({"eq": str(MAX_UINT53)}, MAX_UINT53) is True
    assert match_predicate({"eq": "-1"}, -1) is False and match_predicate({"eq": str(MAX_UINT53 + 1)}, MAX_UINT53 + 1) is False
    assert match_predicate({"in": ["0"]}, 0) is True and match_predicate({"in": [str(MAX_UINT53)]}, MAX_UINT53) is True
    assert match_predicate({"in": ["-1"]}, -1) is False and match_predicate({"in": [str(MAX_UINT53 + 1)]}, MAX_UINT53 + 1) is False
    assert match_predicate({"not_in": ["1"]}, 0) is True and match_predicate({"not_in": ["1"]}, MAX_UINT53) is True
    assert match_predicate({"not_in": ["1"]}, -1) is False and match_predicate({"not_in": ["1"]}, MAX_UINT53 + 1) is False
    _q_r85_1 = {"kind": "seallink/count", "max": "10", "resource": "r1", "unit": "calls", "window": "term"}
    _q_r85_2 = {"kind": "seallink/count", "max": "5", "resource": "r1", "unit": "calls", "window": "blocks:10"}
    assert check_whole_parent_budget_r85(
        {"groups": [{"count": 1, "ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q_r85_2], "target": "t"}]}}], "pools": [_q_r85_1, _q_r85_2]},
        parent_capabilities=[{"action": "a", "quotas": [_q_r85_1], "target": "t"}],
    ) == (False, {})
    assert check_disjoint_ranges_r86({"delegate": {"groups": []}, "revocation": {"mode": "seal", "seal": {"txid": "33" * 32, "vout": 0xFFFFFFFE}}}) is True
    assert check_disjoint_ranges_r86({"delegate": {"groups": []}, "revocation": {"mode": "seal", "seal": {"txid": "33" * 32, "vout": 0xFFFFFFFF}}}) is False
    _h253 = ("a" * 63 + ".") * 3 + ("a" * 61)
    assert len(_h253) == LOCATOR_MAX_HOST_LENGTH and is_public_locator_host(_h253) is True
    _h254 = ("a" * 62 + ".") * 4 + "aa"
    assert len(_h254) == LOCATOR_MAX_HOST_LENGTH + 1 and is_public_locator_host(_h254) is False
    assert is_public_locator_host("EXAMPLE.ORG") is False
    assert validate_locator_uri("sftp://example.org/ok") is True
    assert validate_locator_uri("sftp://example.org/p?q=1") is False
    assert validate_locator_uri("sftp://example.org/p#frag") is False
    assert validate_locator_uri("sftp://example.org/p\\x") is False
    assert validate_locator_uri("sftp://example.org/") is False
    assert validate_locator_uri("sftp://example.org") is False
    # D26-FIX-03 (H-S1-10): Reject bare/uncompressed IPv6 literals & non-public host:port in unknown LocatorUri schemes
    for _bad_loc26 in ("fe80::1", "fc00::1", "fe80:0:0:0:0:0:0:a/admin", "fe80:0:0:0:0:0:0:a%25eth0/x", "localhost:80/admin", "meta.internal:80/v1"):
        assert validate_locator_uri(_bad_loc26) is False, _bad_loc26
    assert validate_locator_uri("urn:isbn:0451450523") is True
    assert validate_locator_uri("ar://txid-example-future-scheme") is True

    # (9h) D25-FIX-08 / D25-FIX-13 / D25-FIX-16: Exact 100% mutation closure for R8.5 per-cap narrowing & CIDv1 parser
    _q_dup_a = {"kind": "seallink/count", "max": "5", "resource": "r1", "unit": "calls", "window": "term"}
    _q_dup_b = {"kind": "seallink/count", "max": "10", "resource": "r1", "unit": "calls", "window": "term"}
    _q_alt_w = {"kind": "seallink/count", "max": "4", "resource": "r1", "unit": "calls", "window": "seconds:60"}
    _q_r2 = {"kind": "seallink/count", "max": "5", "resource": "r2", "unit": "calls", "window": "term"}
    assert capability_narrows({"action": "a", "quotas": [_q_dup_a], "target": "t"}, {"action": "a", "quotas": [_q_dup_a, _q_dup_b], "target": "t"}) is False
    assert capability_narrows({"action": "a", "quotas": [_q_dup_a, _q_dup_b], "target": "t"}, {"action": "a", "quotas": [_q_dup_b], "target": "t"}) is False
    # Duplicate quota key in template cap & in parent cap
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q_dup_a, _q_dup_b], "target": "t"}]}}], "pools": [_q_dup_b]},
        parent_capabilities=[{"action": "a", "quotas": [_q_dup_b], "target": "t"}],
    ) == (False, {})
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q_dup_a], "target": "t"}]}}], "pools": [_q_dup_b]},
        parent_capabilities=[{"action": "a", "quotas": [_q_dup_a, _q_dup_b], "target": "t"}],
    ) == (False, {})
    # Missing pool for parent quota (qk in pools == False while rows*tcap <= pmax == True) & rows*tcap > pmax while qk in pools == True
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q_dup_a], "target": "t"}]}}], "pools": [_q_r2]},
        parent_capabilities=[{"action": "a", "quotas": [_q_dup_a], "target": "t"}],
    )[0] is False
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 2, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q_dup_a], "target": "t"}]}}], "pools": [{"kind": "seallink/count", "max": "20", "resource": "r1", "unit": "calls", "window": "term"}]},
        parent_capabilities=[{"action": "a", "quotas": [{"kind": "seallink/count", "max": "8", "resource": "r1", "unit": "calls", "window": "term"}], "target": "t"}],
    ) == (False, {})
    # Extra pool in narrower window seconds:60 (declared on template cap) with exact pools[term] == pcap[term] + orphan pool rejected (D26-FORK-3 / H-XM-10)!
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q_dup_a, _q_alt_w], "target": "t"}]}}], "pools": [_q_dup_b, _q_alt_w]},
        parent_capabilities=[{"action": "a", "quotas": [_q_dup_b], "target": "t"}, {"action": "b", "quotas": [_q_dup_b], "target": "t2"}],
    )[0] is True
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q_dup_a], "target": "t"}]}}], "pools": [_q_dup_b, _q_alt_w]},
        parent_capabilities=[{"action": "a", "quotas": [_q_dup_b], "target": "t"}, {"action": "b", "quotas": [_q_dup_b], "target": "t2"}],
    ) == (False, {})
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q_dup_a], "target": "t"}]}}], "pools": [{"kind": "seallink/count", "max": "12", "resource": "r1", "unit": "calls", "window": "term"}]},
        parent_capabilities=[{"action": "a", "quotas": [_q_dup_b], "target": "t"}, {"action": "b", "quotas": [_q_dup_b], "target": "t2"}],
    ) == (False, {})
    # D26-FORK-3(3) order-independent fixed-point unit propagation: permuting [g_unambig, g_ambig] vs [g_ambig, g_unambig] MUST yield identical True!
    _p_perm = [
        {"action": "agent/tool", "quotas": [{"kind": "seallink/count", "max": "10", "resource": "r1", "unit": "calls", "window": "term"}], "target": "t", "where": {"tool_name": {"in": ["a", "b"]}}},
        {"action": "agent/tool", "quotas": [{"kind": "seallink/count", "max": "100", "resource": "r1", "unit": "calls", "window": "term"}], "target": "t", "where": {"tool_name": {"eq": "b"}}},
    ]
    _g_unambig = {"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "agent/tool", "quotas": [{"kind": "seallink/count", "max": "10", "resource": "r1", "unit": "calls", "window": "term"}], "target": "t", "where": {"tool_name": {"eq": "a"}}}]}}
    _g_ambig = {"ranges": [{"count": 1, "first": 1, "txid": "11" * 32}], "template": {"capabilities": [{"action": "agent/tool", "quotas": [{"kind": "seallink/count", "max": str(i + 1), "resource": "r1", "unit": "calls", "window": "term"}], "target": "t", "where": {"tool_name": {"eq": "b"}}} for i in range(9)]}}
    _pools_perm = [{"kind": "seallink/count", "max": "55", "resource": "r1", "unit": "calls", "window": "term"}]
    assert check_whole_parent_budget_r85({"groups": [_g_unambig, _g_ambig], "pools": _pools_perm}, parent_capabilities=_p_perm)[0] is True
    assert check_whole_parent_budget_r85({"groups": [_g_ambig, _g_unambig], "pools": _pools_perm}, parent_capabilities=_p_perm)[0] is True
    # _decode_uvarint_minimal & _validate_ipfs_cidv1 edge cases (kills all CIDv1/uvarint sites!)
    assert _decode_uvarint_minimal(b"\x00", 0) == (0, 1)
    assert _decode_uvarint_minimal(b"\x81\x00", 0) == (None, 2)
    assert _validate_ipfs_cidv1("b" + "a" * 57) is False  # pad_rem == 1 -> L5495
    assert _validate_ipfs_cidv1("b" + "a" * 49 + "b") is False  # non-canonical base32 padding bits -> L5498
    assert _validate_ipfs_cidv1("f" + "0" * 65) is False  # odd hex len -> L5501
    assert _validate_ipfs_cidv1("f01" + "80" * 31) is False  # invalid codec uvarint -> L5524
    assert _validate_ipfs_cidv1("f0155" + "80" * 30) is False  # invalid mh_code uvarint -> L5527
    assert _validate_ipfs_cidv1("f015512" + "80" * 29) is False  # invalid mh_len uvarint -> L5530
    assert _validate_ipfs_cidv1("z" + "1" * 46) is False  # all-'1' base58 (num==0)

    # (9i) D26-FIX-19: Exact 100% mutation closure for all D26 Wave 1-4 primitives in seallink_ref.py
    # 1. has_distinct_canonical_device_pks & verify_signature_set canonical point dedup
    assert has_distinct_canonical_device_pks("ed25519", ["short"]) is False
    assert has_distinct_canonical_device_pks("ed25519", ["zz" * 32]) is False
    assert has_distinct_canonical_device_pks("p256", ["short"]) is False
    assert has_distinct_canonical_device_pks("p256", ["zz" * 33]) is False
    _p26_sk = deterministic_p256_privkey("d26-fix19-p256")
    _p26_neg = (_P256_N - int.from_bytes(_p26_sk, "big")).to_bytes(32, "big")
    _p26_env = sign_envelope({"type": "seallink-owner-command/1", "x": 1}, [_p26_sk, _p26_neg], m=2, alg="p256")
    assert verify_signature_set(signing_digest(_p26_env["payload"]), _p26_env["signatures"], obj_type="seallink-owner-command/1") == (False, "WIRE_SIGNATURE")

    # 2. is_slnk_opreturn exact-length non-minimal PUSHDATA1/2/4 boundaries (7B, 8B, 10B)
    assert is_slnk_opreturn(b"\x6a\x4c\x05SLNK") is True and is_slnk_opreturn(b"\x6a\x4c\x05SLN") is False
    assert is_slnk_opreturn(b"\x6a\x4d\x05\x00SLNK") is True and is_slnk_opreturn(b"\x6a\x4d\x05\x00SLN") is False
    assert is_slnk_opreturn(b"\x6a\x4e\x05\x00\x00\x00SLNK") is True and is_slnk_opreturn(b"\x6a\x4e\x05\x00\x00\x00SLN") is False

    # 3. verify_merkle_proof batch_count bounds & top-down shape checks
    _mp_leaf = "11" * 32
    _mp_h = merkle_leaf(_mp_leaf)
    _mp_steps16 = []
    for _mi in range(16):
        _sib = bytes([_mi + 1]) * 32
        _mp_steps16.append({"hash": _sib.hex(), "side": "R"})
        _mp_h = merkle_node(_mp_h, _sib)
    assert verify_merkle_proof({"leaf_digest": _mp_leaf, "root": _mp_h.hex(), "steps": _mp_steps16}, batch_count=65536) is True
    assert verify_merkle_proof({"leaf_digest": _mp_leaf, "root": _mp_h.hex(), "steps": _mp_steps16}, batch_count=65537) is False
    assert verify_merkle_proof({"leaf_digest": _mp_leaf, "root": merkle_leaf(_mp_leaf).hex(), "steps": [{"hash": "22" * 32, "side": "L"}, {"hash": "33" * 32, "side": "L"}]}, batch_count=3) is False
    assert verify_merkle_proof({"leaf_digest": _mp_leaf, "root": merkle_leaf(_mp_leaf).hex(), "steps": [{"hash": "22" * 32, "side": "X"}]}, batch_count=2) is False
    assert verify_merkle_proof({"leaf_digest": _mp_leaf, "root": merkle_leaf(_mp_leaf).hex(), "steps": []}, batch_count=2) is False

    # 4. check_whole_parent_budget_r85 Pass-1/Pass-2/DP/pool-sig exact boundaries
    def _q(mx: int, res: str = "r1", win: str = "term") -> dict[str, str]:
        return {"kind": "seallink/count", "max": str(mx), "resource": res, "unit": "calls", "window": win}
    # Pass-1 overflow across 2 collapsed single-candidate groups (L3568): pools=[q(12)] passes global check, Pass-1 overflows pcap0 (6+6=12 > 10)!
    assert check_whole_parent_budget_r85(
        {"groups": [
            {"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(6)], "target": "t"}]}},
            {"ranges": [{"count": 1, "first": 1, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(6)], "target": "t"}]}},
        ], "pools": [_q(12)]},
        parent_capabilities=[{"action": "a", "quotas": [_q(10)], "target": "t"}],
    ) == (False, {})
    # Pool arithmetic requires canonical decimal uint64 strings even with direct callers.
    for bad_limit in (1, "01", str(1 << 64)):
        invalid_pool = {"groups": [], "pools": [{**_q(1), "max": bad_limit}]}
        assert check_whole_parent_budget_r85(invalid_pool) == (False, {})
    # The global budget fits, but only the first parent matches the action.
    # The two requests together consume eleven calls, exceeding its ten-call limit.
    only_first = {"groups": [{"ranges": [{"count": 1}], "template": {"capabilities": [
        {"action": "a", "quotas": [_q(6)], "target": "t"},
        {"action": "a", "quotas": [_q(5)], "target": "t"},
    ]}}], "pools": [_q(11)]}
    limits = [{"action": name, "quotas": [_q(10)], "target": "t"} for name in ("a", "b")]
    assert check_whole_parent_budget_r85(only_first, parent_capabilities=limits) == (False, {})
    # Pass-2 exact fit (L3585 <=), Pass-2 zero-feasible (L3588), Pass-2 same-round forced-unit exact fit & overflow (L3600, L3601)
    _p_p2 = [
        {"action": "a", "quotas": [_q(9, "r1"), _q(10, "r2")], "target": "t", "where": {"x": {"in": ["m1", "m2", "u0"]}}},
        {"action": "a", "quotas": [_q(10, "r1"), _q(4, "r2")], "target": "t", "where": {"x": {"in": ["m1", "m2", "u1"]}}},
    ]
    # Exact fit: u0 takes (3,1) on p0 (rem r1=6, r2=9); u1 takes (1,3) on p1 (rem r2=1); distinct m1=(2,3) & m2=(4,3) both forced onto p0 in same round (2+4==6 exact!)
    assert check_whole_parent_budget_r85(
        {"groups": [
            {"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(3, "r1"), _q(1, "r2")], "target": "t", "where": {"x": {"eq": "u0"}}}]}},
            {"ranges": [{"count": 1, "first": 1, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(1, "r1"), _q(3, "r2")], "target": "t", "where": {"x": {"eq": "u1"}}}]}},
            {"ranges": [{"count": 1, "first": 2, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(2, "r1"), _q(3, "r2")], "target": "t", "where": {"x": {"eq": "m1"}}}]}},
            {"ranges": [{"count": 1, "first": 3, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(4, "r1"), _q(3, "r2")], "target": "t", "where": {"x": {"eq": "m2"}}}]}},
        ], "pools": [_q(10, "r1"), _q(10, "r2")]},
        parent_capabilities=_p_p2,
    )[0] is True
    # Pass-2 exact-fit on L3585 (single ambig m1 needing exact remaining r1=6 on p0 after u0=(3,1); m1 needs r2=3 > p1 rem r2=1 -> forced onto p0 with 6<=6 exact!)
    assert check_whole_parent_budget_r85(
        {"groups": [
            {"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(3, "r1"), _q(1, "r2")], "target": "t", "where": {"x": {"eq": "u0"}}}]}},
            {"ranges": [{"count": 1, "first": 1, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(1, "r1"), _q(3, "r2")], "target": "t", "where": {"x": {"eq": "u1"}}}]}},
            {"ranges": [{"count": 1, "first": 2, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(6, "r1"), _q(3, "r2")], "target": "t", "where": {"x": {"eq": "m1"}}}]}},
        ], "pools": [_q(10, "r1"), _q(10, "r2")]},
        parent_capabilities=_p_p2,
    )[0] is True
    # Pass-2 same-round forced-unit overflow (L3601): distinct m1=(3,3) & m2=(4,3) -> 3+4=7 > p0 rem=6 (pools=(11,10) passes global check!)
    assert check_whole_parent_budget_r85(
        {"groups": [
            {"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(3, "r1"), _q(1, "r2")], "target": "t", "where": {"x": {"eq": "u0"}}}]}},
            {"ranges": [{"count": 1, "first": 1, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(1, "r1"), _q(3, "r2")], "target": "t", "where": {"x": {"eq": "u1"}}}]}},
            {"ranges": [{"count": 1, "first": 2, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(3, "r1"), _q(3, "r2")], "target": "t", "where": {"x": {"eq": "m1"}}}]}},
            {"ranges": [{"count": 1, "first": 3, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(4, "r1"), _q(3, "r2")], "target": "t", "where": {"x": {"eq": "m2"}}}]}},
        ], "pools": [_q(11, "r1"), _q(10, "r2")]},
        parent_capabilities=_p_p2,
    ) == (False, {})
    # Pass-2 zero feasible candidates (L3588): u0 takes (7,1) on p0 (rem=2), u1 takes (1,3) on p1 (rem=1); m1 needs (3,3) -> 0 feasible in Pass-2!
    assert check_whole_parent_budget_r85(
        {"groups": [
            {"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(7, "r1"), _q(1, "r2")], "target": "t", "where": {"x": {"eq": "u0"}}}]}},
            {"ranges": [{"count": 1, "first": 1, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(1, "r1"), _q(3, "r2")], "target": "t", "where": {"x": {"eq": "u1"}}}]}},
            {"ranges": [{"count": 1, "first": 2, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(3, "r1"), _q(3, "r2")], "target": "t", "where": {"x": {"eq": "m1"}}}]}},
        ], "pools": [_q(11, "r1"), _q(10, "r2")]},
        parent_capabilities=_p_p2,
    ) == (False, {})
    # Exact 8 ambiguous classes -> True, 9 -> False (L3608 > -> >=)
    _p_8 = [
        {"action": "a", "quotas": [_q(100)], "target": "t", "where": {"x": {"eq": "v"}}},
        {"action": "a", "quotas": [_q(100)], "target": "t", "where": {"x": {"in": ["v", "w"]}}},
    ]
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(i + 1)], "target": "t", "where": {"x": {"eq": "v"}}} for i in range(8)]}}], "pools": [_q(100)]},
        parent_capabilities=_p_8,
    )[0] is True
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{"action": "a", "quotas": [_q(i + 1)], "target": "t", "where": {"x": {"eq": "v"}}} for i in range(9)]}}], "pools": [_q(100)]},
        parent_capabilities=_p_8,
    ) == (False, {})
    # _pools_valid_for_mask cross-window simultaneous bound failure (L3672): p0=(term=10,sec3600=5), p1=(term=5,sec3600=10), pools=(term=10,sec3600=10,sec60=2) -> passes per-window max, fails simultaneous j check!
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [
            {"action": "a", "quotas": [_q(4), _q(4, win="seconds:3600"), _q(2, win="seconds:60")], "target": "t", "where": {"x": {"eq": "p0"}}},
            {"action": "a", "quotas": [_q(4), _q(4, win="seconds:3600")], "target": "t", "where": {"x": {"eq": "p1"}}},
        ]}}], "pools": [_q(10), _q(10, win="seconds:3600"), _q(2, win="seconds:60")]},
        parent_capabilities=[
            {"action": "a", "quotas": [_q(10), _q(5, win="seconds:3600")], "target": "t", "where": {"x": {"eq": "p0"}}},
            {"action": "a", "quotas": [_q(5), _q(10, win="seconds:3600")], "target": "t", "where": {"x": {"eq": "p1"}}},
        ],
    ) == (False, {})
    # _dp exact-fit (L3720 <=), seen_failed diamond DP (L3708), and _pcap_desc mbit==1 & fmask==0 pool-sig distinction (L3681, L3682)
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [
            {"action": "a", "quotas": [_q(5)], "target": "t", "where": {"x": {"eq": "d1"}}},
            {"action": "a", "quotas": [_q(6)], "target": "t", "where": {"x": {"eq": "d2"}}},
        ]}}], "pools": [_q(11)]},
        parent_capabilities=[
            {"action": "a", "quotas": [_q(5)], "target": "t", "where": {"x": {"in": ["d1", "d2"]}}},
            {"action": "a", "quotas": [_q(6)], "target": "t", "where": {"x": {"in": ["d1", "d2"]}}},
        ],
    ) == (False, {})
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [
            {"action": "a", "quotas": [_q(5)], "target": "t", "where": {"x": {"eq": "d1"}}},
            {"action": "a", "quotas": [_q(5)], "target": "t", "where": {"x": {"eq": "d2"}}},
        ]}}], "pools": [_q(10)]},
        parent_capabilities=[
            {"action": "a", "quotas": [_q(10)], "target": "t", "where": {"x": {"in": ["d1", "d2"]}}},
            {"action": "a", "quotas": [_q(5)], "target": "t", "where": {"x": {"in": ["d1", "d2"]}}},
        ],
    )[0] is True
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [
            {"action": "a", "quotas": [_q(2)], "target": "t", "where": {"x": {"eq": "g1"}}},
            {"action": "a", "quotas": [_q(3)], "target": "t", "where": {"x": {"eq": "g2"}}},
            {"action": "a", "quotas": [_q(6)], "target": "t", "where": {"x": {"eq": "g3"}}},
        ]}}], "pools": [_q(11)]},
        parent_capabilities=[
            {"action": "a", "quotas": [_q(7)], "target": "t", "where": {"x": {"in": ["g1", "g2", "g3"]}}},
            {"action": "a", "quotas": [_q(7)], "target": "t", "where": {"x": {"in": ["g1", "g2", "g3"]}}},
        ],
    ) == (False, {})
    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [
            {"action": "a", "quotas": [_q(2)], "target": "t", "where": {"x": {"eq": "c0"}}},
            {"action": "a", "quotas": [_q(2, res="r2")], "target": "t", "where": {"x": {"eq": "c1"}}},
        ]}}], "pools": [_q(8), _q(8, res="r2")]},
        parent_capabilities=[
            {"action": "a", "quotas": [_q(5)], "target": "t", "where": {"x": {"eq": "c0"}}},
            {"action": "a", "quotas": [_q(10)], "target": "t", "where": {"x": {"eq": "c0"}}},
            {"action": "a", "quotas": [_q(10, res="r2")], "target": "t", "where": {"x": {"eq": "c1"}}},
            {"action": "a", "quotas": [_q(10, res="r2")], "target": "t", "where": {"x": {"eq": "c1"}}},
        ],
    )[0] is True

    assert check_whole_parent_budget_r85(
        {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [
            {"action": "a", "quotas": [_q(5)], "target": "t", "where": {"x": {"eq": "e0"}}},
        ]}}], "pools": [_q(5)]},
        parent_capabilities=[
            {"action": "a", "quotas": [_q(5)], "target": "t", "where": {"x": {"eq": "e0"}}},
            {"action": "a", "quotas": [_q(5)], "target": "t", "where": {"x": {"eq": "e0"}}},
        ],
    )[0] is True

    # 5. verify_segwit_name_update_proof unknown_unspent_spk validation & witness checks (reusing _mk_spv_proof!)
    _u_p2wpkh_spk, _ = compile_script_policy(_spv_pol)
    _u_p2wsh_pol = {"kind": "multisig", "m": 1, "pks": [_spv_pk]}
    _u_p2wsh_spk, _u_p2wsh_ws = compile_script_policy(_u_p2wsh_pol)
    assert _u_p2wsh_ws is not None
    _u_nonms_ws = b"\x51"
    _u_nonms_spk = b"\x00\x20" + sha256(_u_nonms_ws)
    _nu_u_p2wsh = encode_name_output("NAME_UPDATE", _u_p2wsh_spk, name=b"id/t", value=b"{}")
    _nu_u_nonms = encode_name_output("NAME_UPDATE", _u_nonms_spk, name=b"id/t", value=b"{}")
    _pf_nonms_ok = _mk_spv_proof(_nu_u_nonms, _nu_new, lambda _u: [b"\x01", _u_nonms_ws])
    assert verify_segwit_name_update_proof(_pf_ok, {"kind": "unknown_unspent_spk", "spk_hex": _u_p2wpkh_spk.hex()}, "id/t", allow_unknown_prev_spk=False) == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_pf_ok, {"kind": "unknown_unspent_spk", "spk_hex": _u_p2wpkh_spk.hex().upper()}, "id/t", allow_unknown_prev_spk=True) == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_pf_nonms_ok, {"kind": "unknown_unspent_spk", "spk_hex": _u_nonms_spk.hex().upper()}, "id/t", allow_unknown_prev_spk=True) == (False, "TICKET_PROOF_INVALID")
    for _bad_u_b in (bytes.fromhex("0014" + "11" * 19), bytes.fromhex("0015" + "11" * 20), bytes.fromhex("0020" + "11" * 31), bytes.fromhex("0021" + "11" * 32)):
        _nu_bad_u = encode_name_output("NAME_UPDATE", _bad_u_b, name=b"id/t", value=b"{}")
        _pf_bad_u = _mk_spv_proof(_nu_bad_u, _nu_new, lambda _u: [b"\x01", _u_nonms_ws])
        assert verify_segwit_name_update_proof(_pf_bad_u, {"kind": "unknown_unspent_spk", "spk_hex": _bad_u_b.hex()}, "id/t", allow_unknown_prev_spk=True) == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_pf_ok, {"kind": "unknown_unspent_spk", "spk_hex": _u_p2wpkh_spk.hex()}, "id/t", allow_unknown_prev_spk=True)[0] is True
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_prev, _nu_new, lambda _u: [b"\x01"]), {"kind": "unknown_unspent_spk", "spk_hex": _u_p2wpkh_spk.hex()}, "id/t", allow_unknown_prev_spk=True) == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_pf_bad_wit, {"kind": "unknown_unspent_spk", "spk_hex": _u_p2wpkh_spk.hex()}, "id/t", allow_unknown_prev_spk=True) == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_u_p2wsh, _nu_new, lambda _u: [_u_p2wsh_ws]), {"kind": "unknown_unspent_spk", "spk_hex": _u_p2wsh_spk.hex()}, "id/t", allow_unknown_prev_spk=True) == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_mk_spv_proof(_nu_u_p2wsh, _nu_new, lambda _u: [b"", b"\x00", _u_p2wsh_ws]), {"kind": "unknown_unspent_spk", "spk_hex": _u_p2wsh_spk.hex()}, "id/t", allow_unknown_prev_spk=True) == (False, "TICKET_PROOF_INVALID")
    assert verify_segwit_name_update_proof(_pf_nonms_ok, {"kind": "unknown_unspent_spk", "spk_hex": _u_nonms_spk.hex()}, "id/t", allow_unknown_prev_spk=True)[0] is True

    # A P2WSH cursor permits only the witness script committed by its previous output.
    _cursor_ms = {"kind": "unknown_unspent_spk", "spk_hex": _spv_ms_spk.hex()}
    assert verify_segwit_name_update_proof(_pf_ms_ok, _cursor_ms, "id/t", allow_unknown_prev_spk=True)[0]
    _pf_wrong_ws = _mk_spv_proof(_nu_ms_prev, _nu_ms_new, lambda tx: [b"", _ms_sig(tx), _u_p2wsh_ws])
    assert verify_segwit_name_update_proof(_pf_wrong_ws, _cursor_ms, "id/t", allow_unknown_prev_spk=True) == (False, "TICKET_PROOF_INVALID")

    # 6. bits_to_target exact boundaries (incl. regtest 0x207fffff, exp==34 < 2^256, target==2^256 -> 0)
    assert bits_to_target(0x207FFFFF) > 0
    assert bits_to_target(0x1D000000) == 0 and bits_to_target(0x1D800001) == 0
    assert bits_to_target(0x220000FF) == (0xFF << 248) and bits_to_target(0x23000001) == 0 and bits_to_target(0x21010000) == 0

    # A range cannot narrow a text prefix or suffix, even with an explicit string declaration.
    for pattern in ({"prefix": "1"}, {"suffix": "2"}):
        assert not narrows_predicate({"range": ["11", "12"]}, pattern, arg_type="string")
    assert _parse_fido2_client_data(b'{"x":1e-999}') is None
    # The binary64 exponent limit also applies to an exactly zero mantissa.
    assert _parse_fido2_client_data(b'{"x":0e999}') == {"x": 0.0}
    assert _parse_fido2_client_data(b'{"x":0e1000}') is None
    assert _parse_fido2_client_data(b'{"x":1.0}') == {"x": 1.0}
    # The development flag permits HTTP localhost only, never another URI scheme.
    assert _parse_webauthn_origin_tuple("test://localhost", allow_http_localhost=True) is None
    assert _parse_webauthn_origin_tuple("http://localhost", allow_http_localhost=True) == ("http", "localhost", 80)
    # Native client allowlists cannot override the relying party's local development policy.
    native = "ios:bundle-id:test"
    assert not _fido2_origin_matches_rp_id(native, "sub.localhost", allowed_origins={native}, allow_http_localhost=True)
    assert not _fido2_origin_matches_rp_id(native, "localhost", allowed_origins={native})
    assert _fido2_origin_matches_rp_id(native, "localhost", allowed_origins={native}, allow_http_localhost=True)
    assert _fido2_origin_matches_rp_id(native, "example.org", allowed_origins={native})
    # A local host label is blocked at either end of the opaque scheme separator.
    assert safe_opaque_address("example.org:443/path")
    for address in ("example.org:ssh", "localhost:ssh", "private.internal:ssh", "matrix:metadata/name",
                    "matrix:127.0.0.1/x", "matrix:example.org:bad", "matrix:[::1]"):
        assert not safe_opaque_address(address), address
    for address in ("signal:alice.42", "matrix:example.org:8080/id", "custom:alice"):
        assert safe_opaque_address(address), address
    # Opaque authorities must reject encoded delimiters before decoding.
    for delimiter in ("%2f", "%2F", "%5c", "%5C", "%00"):
        assert not safe_opaque_address("custom:localhost" + delimiter + "path")
        assert not safe_opaque_address("custom:example.org" + delimiter + "path")
    assert safe_opaque_address("custom:example.org/alice%20smith")
    # Reserved separators, a NUL and malformed escapes must fail before a fetch.
    for segment in ("a%2fb", "a%2Fb", "a%5Cb", "a%5cb", "a%00b", "a%zzb", "a//b"):
        assert not _is_safe_authority_path(segment)
    assert _is_safe_authority_path("a%20b")
    assert not validate_locator_uri("magnet:?xt=urn:btmh:1220" + "aa" * 32 + "&dn=%ZZ")
    assert _parse_webauthn_origin_tuple("https://sub.localhost", allow_http_localhost=True) is None
    assert _parse_webauthn_origin_tuple("https://localhost") is None
    assert _parse_webauthn_origin_tuple("https://localhost", allow_http_localhost=True) is not None
    assert not validate_predicate("x")
    assert not validate_predicate({})
    assert not validate_predicate({"eq": "line\nline"})
    assert not validate_predicate({"suffix": ""})
    assert not validate_predicate({"prefix": "x"*513})
    assert validate_predicate({"suffix": "x"*512})

    # 7. _has_valid_percent_encoding / _is_safe_authority_path / _validate_authority_uri / CIDv1 mh_len / unknown LocatorUri
    assert _has_valid_percent_encoding("a%2") is False and _has_valid_percent_encoding("a%20") is True
    assert _is_safe_authority_path("a%ZZ") is False and _is_safe_authority_path("a//b") is False
    assert validate_https_uri("https://example.org/../x") is False
    assert _validate_ipfs_cidv1("f01551200" + "00" * 28) is False and _validate_ipfs_cidv1("f01551220" + "aa" * 32) is True
    for _bad_u26 in ("foo:", "foo://", "foo://a?b", "foo://a:99999", "foo://[::1]", "foo://127.0.0.1", "foo://localhost", "foo://metadata", "foo://2130706433", "foo://example.org/../x", "foo://example.org/a#frag", "foo://example.org/%ZZ", "foo://svc.internal/x"):
        assert validate_locator_uri(_bad_u26) is False, _bad_u26

    # 8. D27-FORK-2 (SBUG-001): Schema-type-aware eq/in <= prefix/suffix narrowing (strictly "string", fail-closed on "uint53" / None)
    assert narrows_predicate({"eq": "10"}, {"prefix": "1"}, arg_type="string") is True
    assert narrows_predicate({"in": ["10", "12"]}, {"prefix": "1"}, arg_type="string") is True
    assert narrows_predicate({"eq": "10"}, {"suffix": "0"}, arg_type="string") is True
    assert narrows_predicate({"in": ["10", "20"]}, {"suffix": "0"}, arg_type="string") is True
    assert narrows_predicate({"eq": "10"}, {"prefix": "1"}, arg_type="uint53") is False
    assert narrows_predicate({"in": ["10", "12"]}, {"prefix": "1"}, arg_type="uint53") is False
    assert narrows_predicate({"eq": "10"}, {"suffix": "0"}, arg_type="uint53") is False
    assert narrows_predicate({"in": ["10", "20"]}, {"suffix": "0"}, arg_type="uint53") is False
    assert narrows_predicate({"eq": "10"}, {"prefix": "1"}, arg_type=None) is False
    assert narrows_predicate({"eq": "10"}, {"suffix": "0"}, arg_type=None) is False
    assert narrows_predicate({"prefix": "10"}, {"prefix": "1"}, arg_type="uint53") is True
    assert narrows_predicate({"suffix": "10"}, {"suffix": "0"}, arg_type="uint53") is True
    _cn_p = {"action": "mail/list", "quotas": [], "target": "mailbox:id/a:w", "where": {"page": {"prefix": "1"}}}
    _cn_c = {"action": "mail/list", "quotas": [], "target": "mailbox:id/a:w", "where": {"page": {"eq": "10"}}}
    assert capability_narrows(_cn_c, _cn_p, arg_types={"page": "uint53"}) is False
    # Missing argument types cannot authorize string-only narrowing.
    assert not capability_narrows(_cn_c, _cn_p)
    assert not narrows_predicate({"eq": "10"}, {"prefix": "1"})
    for pred in ({"eq": "x"*513}, {"in": ["a\nb"]}, {"not_in": ["x"*513]}, {"prefix": "a\n"}):
        assert not validate_predicate(pred)
    assert validate_predicate({"eq": "x"*512})
    assert capability_narrows(_cn_c, _cn_p, arg_types={}) is False
    assert capability_narrows(_cn_c, _cn_p, arg_types={"page": "string"}) is True
    _r85_d27 = {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{**_cn_c, "quotas": [_q(1)]}]}}], "pools": [_q(1)]}
    assert check_whole_parent_budget_r85(_r85_d27, parent_capabilities=[{**_cn_p, "quotas": [_q(1)]}], arg_types_by_action={"mail/list": {"page": "uint53"}}) == (False, {})
    assert check_whole_parent_budget_r85(_r85_d27, parent_capabilities=[{**_cn_p, "quotas": [_q(1)]}], arg_types_by_action={}) == (False, {})
    assert check_whole_parent_budget_r85(_r85_d27, parent_capabilities=[{**_cn_p, "quotas": [_q(1)]}], arg_types_by_action={"mail/list": {"page": "string"}})[0] is True

    print(f"seallink_ref self_test PASS (BIP-340 + RFC8032 Ed25519 + low-S P-256 + SSHSIG + FIDO2 + SparseMerkle16/20/34 + RIPEMD-160 + RFC9162 + SMT256 + BIP66 + CAuxPow + fsverity + LocatorSSRF) | clause_commit={c_hash}")

    # Pre-merge round 2: wire pipeline, SSRF, FIDO2 origins and action profile overrides.
    # H-S1-08: trailing root dots, later segments and did:web hosts cannot name a private host.
    for _pmw_bad in ("did:web:localhost", "did:web:127.0.0.1", "did:web:169.254.169.254", "did:web:localhost%3A8080",
                     "did:web:example.org:localhost", "did:web:", "custom:localhost.", "custom:meta.internal.",
                     "custom:127.0.0.1.", "custom:localhost.:80/admin", "custom:169.254.169.254.:80/x",
                     "CUSTOM:foo:127.0.0.1", "custom:foo:0x7f000001", "custom:[::1]."):
        assert not safe_opaque_address(_pmw_bad), _pmw_bad
    for _pmw_ok in ("did:web:example.org", "did:web:example.org%3A8443:user:alice", "did:web:example.org.:users:42",
                    "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", "custom:foo:8080", "urn:isbn:0451450523"):
        assert safe_opaque_address(_pmw_ok), _pmw_ok
    # H-S1-10: a localhost subdomain is never a relying party ID.
    assert not is_valid_rp_id("sub.localhost") and is_valid_rp_id("localhost") and is_valid_rp_id("localhost.example")
    # NB-S1-05: a child predicate on an argument the parent leaves open must still be well formed.
    _pmw_p = {"action": "custom/op", "target": "t:1", "where": {"a": {"eq": "ok"}}}
    _pmw_c = {**_pmw_p, "where": {"a": {"eq": "ok"}, "b": {"eq": "x"}}}
    assert capability_narrows(_pmw_c, _pmw_p) is True
    assert capability_narrows({**_pmw_c, "where": {"a": {"eq": "ok"}, "b": {"eq": 123}}}, _pmw_p) is False
    _pmw_q = {"kind": "seallink/count", "max": "5", "resource": "r", "unit": "calls", "window": "term"}
    assert capability_narrows(_pmw_c, {**_pmw_p, "quotas": [_pmw_q]}) is False

    # Pre-merge round 2: Tier-2 SPV pagination and custody.
    # A post-at_height spend that reveals a branch owner policy is out of Tier-2
    # scope, while a non-template witnessScript stays an unsupported custody hop.
    _br28_pol = {"kind": "branch", "template": "arbiter_or_both", "keys": {
        "a": min(_spv_pk, _spv_pk2), "b": max(_spv_pk, _spv_pk2), "arbiter": compressed_pubkey(deterministic_privkey("spv-st-28-arb"))}}
    _br28_spk, _br28_ws = compile_script_policy(_br28_pol)
    assert _br28_ws is not None
    _br28_out = encode_name_output("NAME_UPDATE", _br28_spk, name=b"id/t", value=b"")
    _br28_pf = _mk_spv_proof(_br28_out, _br28_out, lambda _u: [b"\x01", b"", _br28_ws])
    _br28_unk = {"kind": "unknown_unspent_spk", "spk_hex": _br28_spk.hex()}
    assert verify_segwit_name_update_proof(_br28_pf, _br28_unk, "id/t", allow_unknown_prev_spk=True) == (False, "CHAIN_SCRIPT_UNSUPPORTED")
    _br28_prev = parse_raw_tx(bytes.fromhex(_br28_pf["prevout_tx_hex"]))["txid"]
    assert derive_tier2_owner_policy_from_witness(_br28_pf["tx_hex"], _br28_prev, 0, _br28_spk.hex()) == _br28_pol
    _ot28_ws = b"\x75\x51"
    _ot28_out = encode_name_output("NAME_UPDATE", b"\x00\x20" + sha256(_ot28_ws), name=b"id/t", value=b"")
    _ot28_ok, _ot28_res = verify_segwit_name_update_proof(
        _mk_spv_proof(_ot28_out, _ot28_out, lambda _u: [b"\x01", _ot28_ws]),
        {"kind": "unknown_unspent_spk", "spk_hex": "0020" + sha256(_ot28_ws).hex()}, "id/t", allow_unknown_prev_spk=True)
    assert _ot28_ok is True and isinstance(_ot28_res, dict) and _ot28_res["unsupported_prev_script"] is True

    # Pre-merge round 2: ledger observation, name policies and seals.
    # H-S2-07: a BIP-68 height lock matures exactly D blocks after the spent output; only the low 16 bits count.
    assert bip68_height_lock_met(100, 116, 16) is True
    assert bip68_height_lock_met(100, 115, 16) is False
    assert bip68_height_lock_met(100, 116, 0x10010) is True

    # Pre-merge round 2: bearer sessions, bindings and halts.
    # H-S5-10: the first terminal assignment (parent 0) fails item 3 and the second (parent 1) passes,
    # so a terminal limit of 1 stops the search, while the default limit admits.
    def _tc_q(limit: int) -> dict[str, str]:
        return {"kind": "seallink/count", "max": str(limit), "resource": "r", "unit": "u", "window": "term"}

    _tc_del = {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [
        {"action": "a", "quotas": [_tc_q(5)], "target": "t"}]}}], "pools": [_tc_q(10)]}
    _tc_par = [{"action": "a", "quotas": [_tc_q(6)], "target": "t"}, {"action": "a", "quotas": [_tc_q(10)], "target": "t"}]
    assert check_whole_parent_budget_r85(_tc_del, parent_capabilities=_tc_par)[0] is True
    _tc_saved = MAX_R85_TERMINAL_CHECKS
    globals()["MAX_R85_TERMINAL_CHECKS"] = 1
    try:
        assert check_whole_parent_budget_r85(_tc_del, parent_capabilities=_tc_par) == (False, {})
    finally:
        globals()["MAX_R85_TERMINAL_CHECKS"] = _tc_saved


if __name__ == "__main__":
    self_test()
