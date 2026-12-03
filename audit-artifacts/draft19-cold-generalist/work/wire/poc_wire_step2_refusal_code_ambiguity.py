#!/usr/bin/env python3
"""
PoC WIRE-03: SPEC-01 §7 Steps 2/6 do not determine the refusal code for several classes of malformed input; the
reference decides them from CPython `json` error positions, and no published vector pins them.

Claim
-----
SPEC-01 §7 (spec/SPEC-01-wire-and-crypto.md:195) promises "100% identical refusal codes across Rust, Go,
TypeScript, and Python validators".  Step 2 (:198) says malformed ASCII numeric tokens - "leading zeros (`01`,
`-01`), explicit `+` (`+1`), leading/trailing dots (`.5`, `-.5`, `1.`), bare exponents (`1e`, `1e+`)" - MUST map
to `WIRE_NUMBER` rather than `WIRE_JSON`, and that lexical depth > 16 is `WIRE_SIZE`, but it does not say
  (a) what a "numeric token" is (maximal run of [0-9+-.eE]? only the listed shapes?),
  (b) which code wins inside Step 2 when a syntax error and depth > 16 coexist,
  (c) which code wins when a listed malformed number coexists with another syntax error.
Step 6 (:206) says the type is located at `payload.type` "when root contains `payload`", but the reference falls
back to the root `type` (tools/seallink_verifier.py:1844).

The reference classifies by where CPython's json.loads reported the error
(tools/seallink_ref.py:439-469 `_is_malformed_number_error(text, exc.pos)`, :602-622) and scans depth lexically
before parsing (:560-562).  Result: `+1` and `.5` are WIRE_NUMBER but `+.5` is WIRE_JSON; `1.` is WIRE_NUMBER but
`1.e5` is WIRE_JSON; `{"a":01}` is WIRE_NUMBER but `{"a":01,"b":1e5.5}` is WIRE_JSON; a syntax error before a
17-deep array is WIRE_SIZE.  A clean-room tokenizer ("maximal [0-9+-.eE] run with >= 1 digit that is not a
canonical uint53 -> WIRE_NUMBER", streaming depth check) is equally faithful to the prose and returns different
codes on every row marked DIFF below.  None of these inputs is pinned by any vector.

Scenario
--------
Run each input through the reference (`Tier1Verifier.verify_wire_bytes`) and through a 40-line prose-faithful
alternative classifier, show they agree on all 33+13+22 published raw vectors and disagree on the unpinned rows.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ROOT = _repo_root()
os.environ.setdefault("SEALLINK_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

NUMCH = set("0123456789+-.eE")
CANON_INT = re.compile(r"\A(0|[1-9][0-9]{0,15})\Z")


class Refuse(Exception):
    pass


def alt_steps_1_to_4(raw: bytes) -> str:
    """Prose-faithful alternative for SPEC-01 §7 Steps 1-4 (single streaming pass, own tokenizer).

    Step 2 number rule used here: a maximal run of [0-9+-.eE] at a value position that contains >= 1 ASCII digit
    and is not a canonical uint53 token is a malformed/forbidden number -> WIRE_NUMBER (reported after the
    whole-tree duplicate/null scan, as Step 2 requires).  Depth is checked while parsing (first violation wins).
    """
    if len(raw) > 1048576:
        return "WIRE_SIZE"
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "WIRE_JSON"
    if raw.startswith(b"\xef\xbb\xbf") or not s or s[0] != "{" or s[-1] in " \t\r\n":
        return "WIRE_JSON"
    pos = 0
    flags = {"dup": False, "null": False, "num": False, "str": False}
    path: list[str] = []
    lf_paths: list[tuple[str, ...]] = []
    types: dict[tuple[str, ...], str] = {}

    def ws() -> None:
        nonlocal pos
        while pos < len(s) and s[pos] in " \t\r\n":
            pos += 1

    def string(is_value: bool = False) -> str:
        nonlocal pos
        assert s[pos] == '"'
        pos += 1
        out = []
        while True:
            if pos >= len(s):
                raise Refuse("WIRE_JSON")
            c = s[pos]
            if c == '"':
                pos += 1
                break
            if ord(c) < 0x20:
                raise Refuse("WIRE_JSON")
            if c == "\\":
                e = s[pos + 1:pos + 2]
                if e == "u":
                    h = s[pos + 2:pos + 6]
                    if not re.fullmatch(r"[0-9a-fA-F]{4}", h):
                        raise Refuse("WIRE_JSON")
                    out.append(chr(int(h, 16)))
                    pos += 6
                elif e and e in '"\\/bfnrt':
                    out.append({"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}.get(e, e))
                    pos += 2
                else:
                    raise Refuse("WIRE_JSON")
            else:
                out.append(c)
                pos += 1
        raw_s = "".join(out)
        # join surrogate pairs, flag forbidden code points (Step 4d); LF is judged at the end (SL-WIRE-005 4-path allowlist)
        txt = raw_s.encode("utf-16", "surrogatepass").decode("utf-16", "surrogatepass")
        for ch in txt:
            cp = ord(ch)
            if cp == 0x0A and is_value:
                lf_paths.append(tuple(path))
            elif cp < 0x20 or 0x7F <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF or 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE:
                flags["str"] = True
        if is_value:
            types[tuple(path)] = txt
        return txt

    def value(depth: int) -> None:
        nonlocal pos
        ws()
        if pos >= len(s):
            raise Refuse("WIRE_JSON")
        c = s[pos]
        if c == "{":
            if depth + 1 > 16:
                raise Refuse("WIRE_SIZE")
            pos += 1
            keys = set()
            ws()
            if s[pos:pos + 1] == "}":
                pos += 1
                return
            while True:
                ws()
                if s[pos:pos + 1] != '"':
                    raise Refuse("WIRE_JSON")
                k = string()
                if k in keys:
                    flags["dup"] = True
                keys.add(k)
                ws()
                if s[pos:pos + 1] != ":":
                    raise Refuse("WIRE_JSON")
                pos += 1
                path.append(k)
                value(depth + 1)
                path.pop()
                ws()
                if s[pos:pos + 1] == ",":
                    pos += 1
                    continue
                if s[pos:pos + 1] == "}":
                    pos += 1
                    return
                raise Refuse("WIRE_JSON")
        if c == "[":
            if depth + 1 > 16:
                raise Refuse("WIRE_SIZE")
            pos += 1
            ws()
            if s[pos:pos + 1] == "]":
                pos += 1
                return
            while True:
                path.append("[]")
                value(depth + 1)
                path.pop()
                ws()
                if s[pos:pos + 1] == ",":
                    pos += 1
                    continue
                if s[pos:pos + 1] == "]":
                    pos += 1
                    return
                raise Refuse("WIRE_JSON")
        if c == '"':
            string(True)
            return
        for lit in ("true", "false", "null"):
            if s.startswith(lit, pos):
                pos += len(lit)
                if lit == "null":
                    flags["null"] = True
                return
        if c in NUMCH:
            j = pos
            while j < len(s) and s[j] in NUMCH:
                j += 1
            tok = s[pos:j]
            if not any(d in "0123456789" for d in tok):
                raise Refuse("WIRE_JSON")
            pos = j
            if not CANON_INT.match(tok) or int(tok) > 9007199254740991:
                flags["num"] = True
            return
        raise Refuse("WIRE_JSON")

    try:
        value(0)
        if pos != len(s):
            raise Refuse("WIRE_JSON")
    except Refuse as r:
        return str(r)
    # SL-WIRE-005: LF only at the four x-seallink-allow-lf paths, keyed by root type / payload.type
    env_t, bare_t = types.get(("payload", "type")), types.get(("type",))
    allow = {
        ("seallink-grant/1", True): {("payload", "terms_text")}, ("seallink-termination/1", True): {("payload", "reason")},
        ("seallink-grant/1", False): {("terms_text",)}, ("seallink-termination/1", False): {("reason",)}, ("seallink-card/1", False): {("role",)},
    }.get((env_t, True) if env_t is not None else (bare_t, False), set())
    if any(pth not in allow for pth in lf_paths):
        flags["str"] = True
    for code, key in (("WIRE_DUPLICATE", "dup"), ("WIRE_VALUE", "null"), ("WIRE_NUMBER", "num"), ("WIRE_STRING", "str")):
        if flags[key]:
            return code
    return "PASS_STEPS_1_4"


V = sv.Tier1Verifier()


def ref_code(raw: bytes) -> str:
    ok, res = sl.jcs_validate(raw)
    if ok:
        return "PASS_STEPS_1_4"
    return res if res != "WIRE_NOT_CANONICAL" else "PASS_STEPS_1_4"


def main() -> int:
    # 1. the alternative classifier agrees with the reference on every published raw-bytes vector
    w = json.loads((ROOT / "vectors" / "wire-jcs-and-hashes.json").read_text(encoding="utf-8"))
    pinned: list[bytes] = [bytes.fromhex(c["input_hex"]) for c in w["jcs_negative"]] + [c["input_utf8"].encode() for c in w["jcs_positive"]]
    m = json.loads((ROOT / "vectors" / "refusal-coverage-matrix.json").read_text(encoding="utf-8"))
    pinned += [bytes.fromhex(c["inputs"]["raw_hex"]) for c in m["cases"] if c["runner"] == "wire_raw" and "max_bytes" not in c["inputs"]]
    sdoc = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    for c in sdoc["cases"]:
        if c["runner"] == "raw_wire":
            if "raw_bytes_utf8" in c["inputs"]:
                pinned.append(c["inputs"]["raw_bytes_utf8"].encode())
            elif "raw_bytes_hex" in c["inputs"]:
                pinned.append(bytes.fromhex(c["inputs"]["raw_bytes_hex"]))
    agree = sum(1 for raw in pinned if alt_steps_1_to_4(raw) == ref_code(raw))
    print(f"published raw-byte vectors (jcs_positive/negative, matrix wire_raw, security raw_wire): {len(pinned)}; alternative classifier == reference on {agree}")

    # 2. unpinned inputs
    deep = b"[" * 16 + b"1" + b"]" * 16
    probes = [
        (b'{"a":+1}', "listed in Step 2 (control)"),
        (b'{"a":.5}', "listed in Step 2 (control)"),
        (b'{"a":+.5}', "explicit '+' AND leading dot"),
        (b'{"a":1.}', "listed in Step 2 (control)"),
        (b'{"a":1.e5}', "trailing dot before exponent"),
        (b'{"a":1e5.5}', "fraction after exponent"),
        (b'{"a":1.5.5}', "two dots"),
        (b'{"a":1e+-5}', "double exponent sign"),
        (b'{"a":--1}', "double minus"),
        (b'{"a":01}', "listed in Step 2 (control)"),
        (b'{"a":01,"b":1e5.5}', "listed malformed number + other malformed number"),
        (b'{"a":01,"b":tru}', "listed malformed number + bad literal"),
        (b'{"a":tru,"b":' + deep + b"}", "syntax error BEFORE depth-17 array"),
        (b'{"a":1,"a":' + deep + b"}", "duplicate key + depth 17"),
        (b"{}}" + b"[" * 20, "unbalanced close then 20 opens"),
    ]
    pinned_set = set(pinned)
    diffs = 0
    print(f"\n{'input':44s} {'reference':16s} {'prose-faithful alt':20s} pinned? note")
    for raw, note in probes:
        r, a = ref_code(raw), alt_steps_1_to_4(raw)
        ok_v, res_v = V.verify_wire_bytes(raw)
        assert (res_v if not ok_v else "OK") == r or r == "PASS_STEPS_1_4"
        flag = "DIFF" if r != a else "same"
        diffs += r != a
        shown = raw if len(raw) < 42 else raw[:20] + b"..." + raw[-12:]
        print(f"{shown.decode():44s} {r:16s} {a:20s} {'yes' if raw in pinned_set else 'no ':6s} {flag}: {note}")

    # 3. Step 6: prose locates the type at payload.type whenever root contains "payload"
    card = next(c["inputs"]["object"] for c in sdoc["cases"] if c["id"] == "d7-obj-card-valid-admit")
    assert V.verify_wire_bytes(sl.jcs_encode(card))[0]
    bad = dict(card, payload={"x": 1})
    ok6, res6 = V.verify_wire_bytes(sl.jcs_encode(bad))
    print(f"\nStep 6: valid card + extra member \"payload\":{{\"x\":1}} (payload.type missing) -> reference {res6!r}; "
          f"SPEC-01:206 'missing ... type refuses WIRE_TYPE' (type located at payload.type when root contains \"payload\")")
    diffs += (res6 != "WIRE_TYPE")

    if agree == len(pinned) and diffs >= 8 and res6 == "WIRE_MEMBER":
        print(f"CONFIRMED: {diffs} unpinned malformed inputs get different refusal codes from the reference and from an equally prose-faithful classifier that matches all {len(pinned)} published raw-byte vectors")
        return 0
    print("NOT REPRODUCED: classifier/reference agreement differs from the claim")
    return 1


if __name__ == "__main__":
    sys.exit(main())
