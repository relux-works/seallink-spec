#!/usr/bin/env python3
"""P1-02 PoC: S1:1235 `d25m-g-wire-untyped-clause-exact3-admit` (expected ADMIT) rests on an unstated reference rule:
verify_wire_bytes(allow_untyped=True) SKIPS SPEC-01 §7 Steps 6, 7, 7b and 8 for ANY root without a type
(seallink_verifier.py `if obj_type is None: if not allow_untyped: return False, "WIRE_TYPE"`). The text has no such rule:
RUNNERS.md:206 says allow_untyped only enables the standalone-ClauseObject LF-in-`text` handling (SPEC-01:21, Step 4d) and
still requires "full SPEC-01 §7 Steps 1-10"; SPEC-01 Step 6 refuses ANY missing type with WIRE_TYPE. Even the charitable
reading (validate as ClauseObject) refuses: machine_terms {} lacks the required `capabilities`.

Probes: (a) published row through the reference; (b) single-field input variants showing the bypass is not LF handling and
not ClauseObject-scoped; (c) jsonschema check of the fixture object against contract.schema.json#/$defs/ClauseObject;
(d) in-memory patched reference with the bypass removed (allow_untyped affects Step 4d only, as RUNNERS:206 states):
S1:1235 flips to REFUSE/WIRE_TYPE (= Go and Rust output) and NO other raw_wire row in the 3 shards changes.
Usage: poc_untyped_clause_step6_bypass.py [checkout]. Exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import p1common as P  # noqa: E402

BYPASS_OLD = '''        if obj_type is None:
            if not allow_untyped:
                return False, "WIRE_TYPE"
        else:'''
BYPASS_NEW = '''        if obj_type is None:
            return False, "WIRE_TYPE"
        else:'''
MODE = "patched" if "--patched" in sys.argv else "published"
if "--patched" in sys.argv:
    sys.argv.remove("--patched")


def raw_wire_rows():
    out = []
    for tag in ("S1", "S2", "S3"):
        for line, c in P.all_cases(tag):
            if c.get("runner") == "raw_wire":
                out.append((tag, line, c))
    return out


def run_all(rows):
    return {(t, l): P.run_case(c) for t, l, c in rows}


def child(flag: str) -> dict:
    import subprocess
    cmd = [sys.executable, "-P", "-s", os.path.abspath(__file__), str(P.ROOT), flag, "--dump"]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    if out.returncode != 0:
        raise RuntimeError(out.stderr[-2000:])
    return json.loads(out.stdout.strip().split("\n")[-1])


def main() -> None:
    if "--dump" in sys.argv:
        if MODE == "patched":
            P.load_patched_reference([(BYPASS_OLD, BYPASS_NEW)])
        res = run_all(raw_wire_rows())
        print(json.dumps({f"{t}:{l}": list(v) for (t, l), v in res.items()}))
        return
    print("== Normative text")
    P.quote("vectors/RUNNERS.md", "full `SPEC-01 §7` Steps 1–10 (passing `allow_untyped`", 130)
    P.quote("spec/SPEC-01-wire-and-crypto.md", "and standalone untyped `ClauseObject` (`text` ONLY", 150)
    P.quote("spec/SPEC-01-wire-and-crypto.md", "Any missing, non-string, unregistered, or unexpected `type` refuses **`WIRE_TYPE`**", 10)
    P.quote("schemas/contract.schema.json", '"required": ["capabilities"]', 0)
    P.quote("schemas/contract.schema.json", '"machine_terms": { "$ref": "#/$defs/MachineClauseTerms" }', 0)
    n, l = P.text_line("tools/seallink_verifier.py", "if not allow_untyped:")
    print(f"  tools/seallink_verifier.py:{n - 1}-{n + 1}: if obj_type is None: / {l.strip()} / return False, \"WIRE_TYPE\"   (else-branch = Steps 6/7/7b/8)")
    callers = [i for i, x in enumerate((P.ROOT / "tools/seallink_verifier.py").read_text().split("\n"), 1) if "verify_wire_bytes(" in x and "allow_untyped=True" in x]
    print(f"  verify_wire_bytes(..., allow_untyped=True) call sites in seallink_verifier.py: lines {callers} (self-test assertions only); "
          "runner: build_security_suite.py raw_wire")

    c35 = P.case_at("S1", 1235, "d25m-g-wire-untyped-clause-exact3-admit")
    c36 = P.case_at("S1", 1236, "d25m-g-wire-untyped-noncanon-refuse")
    print("== Published rows through the reference")
    r35, r36 = P.run_case(c35), P.run_case(c36)
    print(f"  S1:1235 {c35['inputs']['raw_bytes_utf8']} allow_untyped=true expected ADMIT  -> {r35}")
    print(f"  S1:1236 {c36['inputs']['raw_bytes_utf8']} allow_untyped=true expected WIRE_NOT_CANONICAL -> {r36}")

    print("== Single-field variants of S1:1235 (reference)")
    variants = [
        ("allow_untyped=false", None, False),
        ("text 'a\\nb' -> 'ab' (no LF: the LF exception is not exercised)", '{"machine_terms":{},"text":"ab","title":"T"}', True),
        ("root {\"foo\":\"bar\"} (not ClauseObject-shaped at all)", '{"foo":"bar"}', True),
        ("root {\"machine_terms\":{\"x\":1},\"text\":\"ab\"} (schema-invalid clause)", '{"machine_terms":{"x":1},"text":"ab"}', True),
        ("root {\"evil\":\"a\\nb\"} (LF outside clause path)", '{"evil":"a\\nb"}', True),
    ]
    vres = {}
    for label, raw, au in variants:
        cc = copy.deepcopy(c35)
        if raw is not None:
            cc["inputs"]["raw_bytes_utf8"] = raw
        cc["inputs"]["allow_untyped"] = au
        vres[label] = P.run_case(cc)
        print(f"  {label:70s} -> {vres[label]}")

    print("== Charitable reading: validate fixture object as contract.schema.json#/$defs/ClauseObject")
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    reg = Registry()
    for f in sorted((P.ROOT / "schemas").glob("*.json")):
        s = json.loads(f.read_text())
        reg = reg.with_resource(s["$id"], Resource.from_contents(s))
    cs = json.loads((P.ROOT / "schemas/contract.schema.json").read_text())
    v = Draft202012Validator({"$ref": cs["$id"] + "#/$defs/ClauseObject"}, registry=reg)
    obj = json.loads(c35["inputs"]["raw_bytes_utf8"])
    errs = [e.message for e in v.iter_errors(obj)]
    print(f"  ClauseObject errors for {obj}: {errs}")

    print("== Patched reference (bypass removed; allow_untyped only relaxes Step 4d) vs published, all raw_wire rows S1-S3")
    pub = child("--published")
    pat = child("--patched")
    exp = {}
    for t, l, c in raw_wire_rows():
        exp[f"{t}:{l}"] = [c["expected_verdict"], c["expected_refusal"]]
    changed = sorted(k for k in pub if pub[k] != pat[k])
    pub_fail = sorted(k for k in pub if pub[k] != exp[k])
    pat_fail = sorted(k for k in pat if pat[k] != exp[k])
    print(f"  raw_wire rows: {len(pub)}; published reference mismatches vs vector: {pub_fail}")
    print(f"  rows whose verdict changes when the bypass is removed: {changed} -> {[pat[k] for k in changed]}")
    print(f"  patched reference mismatches vs vector: {pat_fail}")
    au_rows = [f"{t}:{l} {c['id']} -> pub {pub[f'{t}:{l}']} / patched {pat[f'{t}:{l}']}" for t, l, c in raw_wire_rows() if c["inputs"].get("allow_untyped")]
    print("  allow_untyped rows:")
    for s in au_rows:
        print("    " + s)
    ok = (r35 == ("ADMIT", None) and r36 == ("REFUSE", "WIRE_NOT_CANONICAL")
          and vres[variants[1][0]] == ("ADMIT", None) and vres[variants[2][0]] == ("ADMIT", None)
          and errs and changed == ["S1:1235"] and pat["S1:1235"] == ["REFUSE", "WIRE_TYPE"])
    P.finish(ok, "S1:1235 is ADMIT only via an unstated allow_untyped Step-6/7/8 bypass that admits any type-less root (even "
                 "{\"foo\":\"bar\"}); removing it (RUNNERS:206 reading) yields REFUSE/WIRE_TYPE = Go+Rust and changes no other raw_wire row")


P.guard(main)
