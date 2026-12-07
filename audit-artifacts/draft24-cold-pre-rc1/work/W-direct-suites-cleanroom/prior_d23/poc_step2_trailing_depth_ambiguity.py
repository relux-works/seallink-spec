#!/usr/bin/env python3
"""PoC (slice H, LOW; draft.22 L-12 carried over, re-run on draft.23 945e99c; SPEC-01:200-201): SPEC-01 §7 Step 2a ("leading/trailing bytes ... WIRE_JSON") precedes Step 2b (delimiter
depth scan > 16 -> WIRE_SIZE), but "trailing bytes" after the root object can only be located by a structural scan.
Two readings give different codes for inputs whose trailing garbage is deeply nested; no jcs_negative vector covers it.
Three readings: (1) 2a = full structural trailing-bytes detection BEFORE 2b; (2) 2a = byte-level first/last-byte
checks, 2b over the whole input, trailing garbage found by the 2c parser; (3) 2b depth scan first, then 2a.
RESULT: CONFIRMED iff the readings disagree on at least one input (no vector pins it)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hwire as W


def reading_scan_first(raw):
    """2a limited to BOM/UTF-8/first-byte/last-byte-whitespace; 2b depth scan over the whole input; then parse."""
    s = raw.decode("utf-8")
    if s[0] != "{" or s[-1] in " \t\r\n":
        return "WIRE_JSON"
    d, ins, esc = 0, False, False
    for ch in s:
        if ins:
            esc = (not esc) and ch == "\\"
            if ch == '"' and not esc:
                ins = False
        elif ch == '"':
            ins = True
        elif ch in "{[":
            d += 1
            if d > 16:
                return "WIRE_SIZE"
        elif ch in "}]":
            d -= 1
    try:
        W.read_wire(raw)
        return "PASS"
    except W.Refuse as e:
        return e.code


def reading_structural_2a(raw):
    """2a finds the end of the root object with a string-aware brace scan; any byte after it -> WIRE_JSON."""
    s = raw.decode("utf-8")
    if s[0] != "{":
        return "WIRE_JSON"
    d, ins, esc = 0, False, False
    for i, ch in enumerate(s):
        if ins:
            esc = (not esc) and ch == "\\"
            if ch == '"' and not esc:
                ins = False
        elif ch == '"':
            ins = True
        elif ch in "{[":
            d += 1
        elif ch in "}]":
            d -= 1
            if d == 0:
                if i != len(s) - 1:
                    return "WIRE_JSON"
                break
    return reading_scan_first(raw)


diff = 0
for raw in (b'{"a":1}' + b"[" * 17 + b"]" * 17, b'{"a":1}' + b"[" * 17 + b"1" + b"]" * 17 + b"}", b'{"a":1}{"b":2}'):
    try:
        W.read_wire(raw)
        r2 = "PASS"
    except W.Refuse as e:
        r2 = e.code
    r1, r3 = reading_structural_2a(raw), reading_scan_first(raw)
    diff += len({r1, r2, r3}) > 1
    print(f"{raw[:44]!r} len={len(raw)}: (1) structural-2a -> {r1}; (2) byte-level-2a -> {r2}; (3) depth-scan-first -> {r3}")
print("jcs_negative vectors covering trailing bytes: neg-trailing-space only (depth 1)")
from hlib import result
result(diff > 0, f"{diff} probe(s) where Step 2a/2b readings disagree (WIRE_JSON vs WIRE_SIZE)")
