#!/usr/bin/env python3
"""Clean-room re-derivation of every `raw_wire` security case (175) and every `wire_raw` matrix case (13) through the
slice-H SPEC-01 §7 pipeline (hwire.py + locator.py + sigcheck.py), per RUNNERS §4.1:
  raw_bytes_utf8 / raw_bytes_hex -> Steps 1-10 on the bytes; decoded `object` -> RFC 8785 canonicalisation (optional
  max_wire_bytes -> WIRE_SIZE) -> Steps 1-10 with optional expected_type; enabled_modules per RUNNERS §2.1.
Compares with the vector expectations (verdict + refusal code).  security-conformance.json parsed once."""
import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import rp, LOGDIR, write_json
import hwire as W


def jcs_any(v):
    """Plain RFC 8785 serialisation of an arbitrary decoded JSON value (null/negative/float allowed), so that the
    pipeline -- not the serialiser -- decides the refusal."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if v.is_integer() and abs(v) < 1e21:
            return str(int(v))
        r = repr(v)
        if "e" in r:
            mant, ex = r.split("e")
            r = mant + "e" + ("+" if not ex.startswith("-") else "-") + ex.lstrip("+-").lstrip("0")
        return r
    if isinstance(v, str):
        out = ['"']
        for ch in v:
            o = ord(ch)
            if ch == '"':
                out.append('\\"')
            elif ch == "\\":
                out.append("\\\\")
            elif ch in "\b\f\n\r\t":
                out.append({"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}[ch])
            elif o < 0x20:
                out.append("\\u%04x" % o)
            else:
                out.append(ch)
        out.append('"')
        return "".join(out)
    if isinstance(v, list):
        return "[" + ",".join(jcs_any(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(jcs_any(k) + ":" + jcs_any(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    raise TypeError(type(v))


def run_case(inp, module):
    mods = tuple(inp.get("enabled_modules") or (["core"] if module == "core" else ["core", module]))
    if "raw_bytes_utf8" in inp:
        raw = inp["raw_bytes_utf8"].encode("utf-8", "surrogatepass")
    elif "raw_bytes_hex" in inp:
        raw = bytes.fromhex(inp["raw_bytes_hex"])
    else:
        raw = jcs_any(inp["object"]).encode("utf-8", "surrogatepass")
        if "max_wire_bytes" in inp and len(raw) > inp["max_wire_bytes"]:
            return ("REFUSE", "WIRE_SIZE", "max_wire_bytes")
    return W.run_wire(raw, enabled_modules=mods, expect_type=inp.get("expected_type"))


def main():
    rows = []
    with open(rp("vectors/security-conformance.json"), encoding="utf-8") as f:
        cases = [c for c in json.load(f)["cases"] if c["runner"] == "raw_wire"]
    for c in cases:
        r = run_case(c["inputs"], c["module"])
        exp = ("PASS" if c["expected_verdict"] == "ADMIT" else c["expected_verdict"], c["expected_refusal"])
        got = (r[0], r[1] if r[0] == "REFUSE" else None)
        rows.append({"suite": "security", "id": c["id"], "expected": exp, "got": got, "why": r[2], "ok": got == exp})
    M = json.load(open(rp("vectors/refusal-coverage-matrix.json"), encoding="utf-8"))
    write_json(os.path.join(LOGDIR, "raw_wire_cases.json"),
               {"raw_wire": cases, "matrix_wire_raw": [c for c in M["cases"] if c["runner"] == "wire_raw"]})
    for c in M["cases"]:
        if c["runner"] != "wire_raw":
            continue
        raw = bytes.fromhex(c["inputs"]["raw_hex"])
        if "max_bytes" in c["inputs"] and len(raw) > c["inputs"]["max_bytes"]:
            r = ("REFUSE", "WIRE_SIZE", "max_bytes")
        else:
            r = W.run_wire(raw, enabled_modules=("core",) if c["module"] == "core" else ("core", c["module"]))
        got = (r[0], r[1] if r[0] == "REFUSE" else None)
        rows.append({"suite": "matrix", "id": c["code"], "expected": ("REFUSE", c["expected_refusal"]), "got": got, "why": r[2],
                     "ok": got == ("REFUSE", c["expected_refusal"])})
    bad = [r for r in rows if not r["ok"]]
    print(f"raw_wire security cases: {sum(r['suite']=='security' for r in rows)}, wire_raw matrix cases: {sum(r['suite']=='matrix' for r in rows)}; "
          f"derived == expected: {len(rows) - len(bad)}/{len(rows)}")
    for r in bad:
        print(f"  MISMATCH {r['suite']} {r['id']}: expected {r['expected']} got {r['got']} :: {r['why']}")
    write_json(os.path.join(LOGDIR, "run_raw_wire_cases.json"), rows)


if __name__ == "__main__":
    main()
