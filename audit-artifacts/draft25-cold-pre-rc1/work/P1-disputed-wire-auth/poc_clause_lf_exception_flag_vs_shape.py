#!/usr/bin/env python3
"""P1-05 PoC: SPEC-01:21 (SL-WIRE-005) grants the LF-in-`text` exception to ANY standalone untyped ClauseObject-shaped root
(no type, no payload, keys subset of {text,title,machine_terms}) with no caller/context condition; RUNNERS.md:206 and the
reference make it conditional on the harness flag allow_untyped (default false), and the reference's Steps 1-5
(seallink_ref.jcs_validate, used for wire-jcs jcs_positive) never grant it. S1:1237 `d25m-g-wire-typed-lf-clause-disallowed-refuse`
({"text":"a\\nb"}, allow_untyped=false, expected WIRE_STRING) therefore holds only under RUNNERS:206; under SPEC-01:21 alone the
LF passes Step 4d and Step 6 refuses WIRE_TYPE. Both peers follow RUNNERS (pass), so no row fails today.
Usage: poc_clause_lf_exception_flag_vs_shape.py [checkout]. Exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
from __future__ import annotations

import copy
import json
import os
import subprocess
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


def main() -> None:
    if "--dump-shape" in sys.argv:
        # SPEC-01:21 reading: shape alone grants the LF exception at Step 4d; Step 6 then applies unconditionally.
        P.load_patched_reference([(BYPASS_OLD, BYPASS_NEW)])
        c = P.case_at("S1", 1237, "d25m-g-wire-typed-lf-clause-disallowed-refuse")
        c["inputs"]["allow_untyped"] = True
        print(json.dumps(list(P.run_case(c))))
        return
    P.quote("spec/SPEC-01-wire-and-crypto.md", "is permitted ONLY at the exact four schema paths", 60)
    P.quote("spec/SPEC-01-wire-and-crypto.md", "and standalone untyped `ClauseObject` (`text` ONLY, when neither", 110)
    P.quote("spec/SPEC-01-wire-and-crypto.md", "applying the exact 4-path `x-seallink-allow-lf` allowlist", 60)
    P.quote("vectors/RUNNERS.md", "(passing `allow_untyped` [default `false`] to enable standalone untyped `ClauseObject` LF-in-`text` handling)", 0)
    P.quote("vectors/RUNNERS.md", "`jcs_positive[]`: raw UTF-8 strings (`input_utf8`) passing `SPEC-01 §7` Steps 1–5", 20)
    c = P.case_at("S1", 1237, "d25m-g-wire-typed-lf-clause-disallowed-refuse")
    pub = P.run_case(c)
    print(f"  S1:1237 {c['inputs']['raw_bytes_utf8']} allow_untyped={c['inputs']['allow_untyped']} expected {c['expected_verdict']}/{c['expected_refusal']}: reference -> {pub}")
    out = subprocess.run([sys.executable, "-P", "-s", os.path.abspath(__file__), str(P.ROOT), "--dump-shape"], capture_output=True, text=True, timeout=600)
    if out.returncode != 0:
        raise RuntimeError(out.stderr[-2000:])
    shape = tuple(json.loads(out.stdout.strip().split("\n")[-1]))
    print(f"  same bytes under SPEC-01:21 shape rule (LF exception granted, Step 6 unconditional)           -> {shape}")
    import seallink_ref as sl
    raw = c["inputs"]["raw_bytes_utf8"].encode()
    s15 = sl.jcs_validate(raw)
    print(f"  reference Steps 1-5 (seallink_ref.jcs_validate, the jcs_positive path) on the same bytes          -> {s15 if not s15[0] else 'PASS'}"
          "   (SPEC-01:21 shape rule: PASS)")
    ok = pub == ("REFUSE", "WIRE_STRING") and shape == ("REFUSE", "WIRE_TYPE") and s15[0] is False
    P.finish(ok, "the untyped-ClauseObject LF exception is shape-gated in SPEC-01:21 but flag-gated in RUNNERS:206/reference; "
                 "S1:1237 is WIRE_STRING only under RUNNERS (WIRE_TYPE under SPEC-01 alone)")


P.guard(main)
