#!/usr/bin/env python3
"""Verified-clean: reference CBOR extension validator vs the SPEC-01:81-84 rules (RFC 8949 §4.2.1 bytewise keys, shortest
ints/floats, canonical NaN, bool != int, numeric duplicates incl. bignum/float, depth 16 incl. tags, no indefinite lengths)."""
import sys
from pathlib import Path
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/tools")
import seallink_ref as sl
T = [  # (hex, expected_valid, rule)
    ("a21818022001", True, "{24:2,-1:1} RFC 8949 bytewise order"),
    ("a22001181802", False, "{-1:1,24:2} CTAP2 length-first order rejected"),
    ("a200010002", False, "duplicate int key {0:1,0:2}"),
    ("a100f98000", True, "{0: -0.0} -0.0 as a value is fine"),
    ("a200f9800001", False, "{0, -0.0} numeric duplicate keys (+0 == -0 == 0)"),
    ("a200f401", False, "map with 3 items declared 2 -> trailing/short"),
    ("a20001f402", True, "{0:1,false:2} bool distinct from int"),
    ("a20101f502", True, "{1:1,true:2} bool distinct from int"),
    ("a100fa3fc00000", False, "f32 1.5 representable as f16 -> non-shortest"),
    ("a100f93e00", True, "f16 1.5"),
    ("a100fb3ff8000000000000", False, "f64 1.5 -> non-shortest"),
    ("a100fb3ff199999999999a", True, "f64 1.1 needs f64"),
    ("a100f97e00", True, "canonical NaN f97e00"),
    ("a100f97e01", False, "NaN payload"),
    ("a100fa7fc00000", False, "f32 NaN"),
    ("a100f97c00", True, "f16 +Inf"),
    ("a100fa7f800000", False, "f32 +Inf non-shortest"),
    ("a100c24801020304050607ff", False, "Tag2 with 8-byte content (fits uint64)"),
    ("a100c2490001020304050607ff", False, "Tag2 leading zero"),
    ("a100c249010000000000000000", True, "Tag2 2^64"),
    ("a2c249010000000000000000f6fa5f80000001", False, "key bignum 2^64 vs key f32 2^64 numeric duplicate"),
    ("a10018 17".replace(" ", ""), False, "non-shortest int 0x17 encoded with ai=24"),
    ("bf0001ff", False, "indefinite-length map"),
    ("a1005f4101ff", False, "indefinite-length byte string"),
    ("a100f810", False, "simple value 16 in 2-byte form"),
    ("a100f820", True, "simple value 32 (unassigned, well-formed)"),
    ("a1" + "81" * 15 + "00" + "01", True, "depth 16 (root map + 15 arrays)"),
    ("a1" + "81" * 16 + "00" + "01", False, "depth 17"),
    ("a1" + "81" * 14 + "c1" + "00" + "01", True, "depth 16 with one tag (root+14 arrays+tag)"),
    ("a1" + "81" * 15 + "c1" + "00" + "01", False, "depth 17 counting a tag"),
    ("a1626162616101", False, "map value missing / trailing"),
    ("a1616101", True, "{'a':1}"),
    ("a2616101616101", False, "duplicate text key"),
    ("a1616101ff", False, "trailing byte"),
    ("81616101", False, "root not a map"),
]
bad = 0
for hx, want, rule in T:
    try:
        got = sl._is_valid_cbor_map(bytes.fromhex(hx))
    except Exception as e:  # noqa
        got = f"EXC {e}"
    ok = got == want
    bad += not ok
    print(f"{'OK  ' if ok else 'DIFF'} {rule:60s} {hx[:40]:40s} reference={got} text={want}")
print("CLEAN" if not bad else f"{bad} DIFF")
