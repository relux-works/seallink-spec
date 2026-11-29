#!/usr/bin/env python3
"""
F-05 (MEDIUM) — `webauthn-fido2` extension-data validator: the reference acceptance set is NOT the set
SPEC-01 defines ("exactly one well-formed, bounded-depth CBOR map ([RFC8949])"), and its own
duplicate-key rule is bypassable. Independent verifiers that implement the spec text will disagree
with the reference on `WIRE_SIGNATURE` for the same signed bytes.

Spec  : spec/SPEC-01-wire-and-crypto.md:81 — only "well-formed" + "bounded-depth" (no bound given, no
        deterministic-encoding requirement, nothing about duplicates / indefinite lengths / UTF-8).
Code  : tools/seallink_ref.py:1166-1251 `_cbor_consume_item` / `_is_valid_cbor_map`
          :1196-1197  rejects indefinite-length items            (well-formed per RFC 8949 §3.2 / App. C)
          :1207-1210  rejects invalid UTF-8 in text strings       (validity, not well-formedness)
          :1168       depth > 16 -> reject, tags counted as depth (bound absent from the spec)
          :1224-1233  rejects duplicate map keys compared as RAW BYTES — so `01` and `18 01`
                      (the same integer key 1, non-minimal length) are both accepted in one map.

The oracle below is a line-by-line transcription of the RFC 8949 Appendix C `well_formed()`
pseudo-code. A second tiny generic decoder shows the semantic duplicate.

Exit code 0 == divergence reproduced.
"""

from __future__ import annotations

import struct

from _common import Report, named_fido2_auth_case, sl

R = Report("F-05  CBOR extension validator != SPEC-01 'well-formed CBOR map'; raw-byte duplicate check is bypassable")


# --- Oracle 1: RFC 8949 Appendix C well-formedness check (transcribed) --------------------------------
class _Fail(Exception):
    pass


def rfc8949_well_formed_single_map(data: bytes) -> bool:
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(data):
            raise _Fail()
        out = data[pos:pos + n]
        pos += n
        return out

    def well_formed(breakable: bool = False) -> int:
        ib = take(1)[0]
        mt = ib >> 5
        val = ai = ib & 0x1F
        if ai == 24:
            val = take(1)[0]
        elif ai == 25:
            val = int.from_bytes(take(2), "big")
        elif ai == 26:
            val = int.from_bytes(take(4), "big")
        elif ai == 27:
            val = int.from_bytes(take(8), "big")
        elif ai in (28, 29, 30):
            raise _Fail()
        elif ai == 31:
            return well_formed_indefinite(mt, breakable)
        if mt in (2, 3):
            take(val)
        elif mt == 4:
            for _ in range(val):
                well_formed()
        elif mt == 5:
            for _ in range(val * 2):
                well_formed()
        elif mt == 6:
            well_formed()
        elif mt == 7:
            if ai == 24 and val < 32:
                raise _Fail()
        return mt

    def well_formed_indefinite(mt: int, breakable: bool) -> int:
        if mt in (2, 3):
            while True:
                it = well_formed(True)
                if it == -1:
                    break
                if it != mt:
                    raise _Fail()
        elif mt == 4:
            while well_formed(True) != -1:
                pass
        elif mt == 5:
            while well_formed(True) != -1:
                well_formed()
        elif mt == 7:
            if breakable:
                return -1
            raise _Fail()
        else:
            raise _Fail()
        return 99

    try:
        if not data or (data[0] >> 5) != 5:
            return False
        well_formed()
        return pos == len(data)
    except (_Fail, RecursionError):
        return False


# --- Oracle 2: minimal generic decoder for definite-length ints/text/maps (shows semantic duplicates) --
def decode_map_keys(data: bytes) -> list[object]:
    pos = 0

    def head() -> tuple[int, int]:
        nonlocal pos
        ib = data[pos]
        pos += 1
        mt, ai = ib >> 5, ib & 0x1F
        if ai < 24:
            return mt, ai
        n = {24: 1, 25: 2, 26: 4, 27: 8}[ai]
        v = int.from_bytes(data[pos:pos + n], "big")
        pos += n
        return mt, v

    def item() -> object:
        nonlocal pos
        mt, v = head()
        if mt == 0:
            return v
        if mt == 3:
            s = data[pos:pos + v].decode("utf-8")
            pos += v
            return s
        raise ValueError("decoder covers only the PoC inputs")

    mt, n = head()
    assert mt == 5
    keys = []
    for _ in range(n):
        keys.append(item())
        item()
    return keys


def ref_accepts(ext: bytes) -> bool:
    return sl._is_valid_cbor_map(ext)


R.section("A. Well-formed per RFC 8949 Appendix C, but REFUSED by the reference (spec says: well-formed => OK)")
stricter = {
    "indefinite-length map            bf 01 02 ff": "bf0102ff",
    "indefinite-length text value     a1 01 7f 61 61 ff": "a1017f6161ff",
    "indefinite-length array value    a1 01 9f 01 ff": "a1019f01ff",
    "text string with invalid UTF-8   a1 01 61 ff": "a10161ff",
    "17 nested arrays (depth bound)   a1 01 81*16 00": "a101" + "81" * 16 + "00",
    "17 nested tags (tags = depth)    a1 01 c1*16 00": "a101" + "c1" * 16 + "00",
    "byte-identical duplicate key     a2 01 02 01 03": "a201020103",
}
for label, hx in stricter.items():
    ext = bytes.fromhex(hx)
    R.check(f"{label:52s} RFC8949-well-formed=True, reference=False",
            rfc8949_well_formed_single_map(ext) and not ref_accepts(ext),
            f"oracle={rfc8949_well_formed_single_map(ext)} ref={ref_accepts(ext)}")

R.section("B. The reference duplicate-key rule (raw-byte comparison) is bypassed by a non-minimal encoding")
dup_int = bytes.fromhex("a20102180103")           # {1: 2, 1: 3} with the second key encoded as 0x18 0x01
dup_txt = bytes.fromhex("a2616101" + "780161" + "02")  # {"a": 1, "a": 2} with the second key length encoded as 0x78 0x01
R.check("{1:2, 1:3} via 01 / 18 01 accepted by the reference", ref_accepts(dup_int), f"decoded keys={decode_map_keys(dup_int)}")
R.check("{'a':1, 'a':2} via 61 / 78 01 accepted by the reference", ref_accepts(dup_txt), f"decoded keys={decode_map_keys(dup_txt)}")
R.check("decoded key lists really contain a duplicate", decode_map_keys(dup_int) == [1, 1] and decode_map_keys(dup_txt) == ["a", "a"])
R.check("while the canonical spelling of the same duplicate is refused", not ref_accepts(bytes.fromhex("a201020103")))

R.section("C. End-to-end: the divergence decides ADMIT vs WIRE_SIGNATURE in Tier1Verifier.verify_auth_challenge")
rph = sl.sha256(b"example.org")


def e2e(ext_hex: str) -> tuple[str, str | None]:
    return named_fido2_auth_case(auth_data=rph + bytes([0x85]) + struct.pack(">I", 1) + bytes.fromhex(ext_hex))


res = e2e("a101f5")
R.check("control: canonical {1: true} -> ADMIT", res == ("ADMIT", None), str(res))
res = e2e("bf0102ff")
R.check("RFC-8949-well-formed indefinite map -> reference REFUSE WIRE_SIGNATURE", res == ("REFUSE", "WIRE_SIGNATURE"), str(res))
res = e2e("a20102180103")
R.check("map with semantically duplicate key -> reference ADMIT", res == ("ADMIT", None), str(res))

R.finish(
    "MISMATCH CONFIRMED — reference CBOR acceptance set differs from the SPEC-01 text; duplicate check is bypassable.",
    "NOT REPRODUCED — validator matches a precisely specified deterministic profile (already fixed?).",
)
