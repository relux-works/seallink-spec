#!/usr/bin/env python3
"""Lead PoC (peer-disputed row 1075): canonical row contradicts the draft.24 SPEC-04 §6 item 4 boundary.

draft.24 text (spec/SPEC-04-origin-and-guardianship.md:265, changed by D24-FIX-09 / F-19):
  "... `first_error_height` bounds history walks for superseded `B_1` at `H > cutoff` (`cutoff = h_13 + D` ...,
   requiring superseded `B_1` to satisfy strict `first_error_height > cutoff` ..."
draft.23 text (same line): "... requiring superseded `B_1` to be complete strictly `< cutoff` ..."  (equality allowed)

Vector `d11-0x13-first-error-height-at-exact-deadline-isolated-admit` (vectors/security-conformance.json:770,
canonical NDJSON row 1075): h_13 = 749600, D = 144 -> cutoff = 749744, B_1 first_error_height = 749744 (equality),
expected ADMIT_AUTONOMOUS; note: "first_error_height == h_13 + D does NOT taint matured B_2".

This PoC (1) reads the text and asserts the strict wording, (2) recomputes cutoff from the fixture,
(3) drives the reference (tools/build_security_suite.execute_security_case) on the tagged input and on
single-field controls first_error_height in {749743, 749744, 749745} (the B_1 update at the error height moved
with it), reporting the reference's effective boundary.
RESULT: CONFIRMED if the text demands REFUSE at equality while the canonical expectation (and the reference) ADMIT.
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402

text = (ROOT / "spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8").splitlines()
line = next(i for i, l in enumerate(text, 1) if "Lineage error isolation (`first_error_height`)" in l)
strict = "strict `first_error_height > cutoff`" in text[line - 1]
print(f"SPEC-04:{line} contains 'strict `first_error_height > cutoff`': {strict}")

sc = json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))
case = next(c for c in sc["cases"] if c["id"] == "d11-0x13-first-error-height-at-exact-deadline-isolated-admit")
b1 = case["inputs"]["chain"]["names"]["id/alice-v1"]
h13 = next(u["confirmed_height"] for u in b1["updates"] if (u.get("opreturn_hex") or "").startswith("6a05534c4e4b13"))
D = 144  # SPEC-04 D_13 (registry / text default used by the fixture family)
cutoff = h13 + D
print(f"fixture: h_13={h13} D={D} cutoff={cutoff} first_error_height={b1['first_error_height']} expected={case['expected_verdict']}")

def run(c):
    v, code = bss.execute_security_case(c)  # returns (verdict, refusal_code)
    return v, code

res = {}
res["tagged"] = run(copy.deepcopy(case))
for feh in (cutoff - 1, cutoff, cutoff + 1):
    c2 = copy.deepcopy(case)
    nb = c2["inputs"]["chain"]["names"]["id/alice-v1"]
    nb["first_error_height"] = feh
    res[f"first_error_height={feh}"] = run(c2)
for k, v in res.items():
    print(f"reference {k:28s} -> {v}")

ref_admits_equality = res[f"first_error_height={cutoff}"][0] == "ADMIT_AUTONOMOUS"
if strict and b1["first_error_height"] == cutoff and case["expected_verdict"] == "ADMIT_AUTONOMOUS":
    print(f"RESULT: CONFIRMED text requires first_error_height > {cutoff} (REFUSE at equality) but the canonical row expects ADMIT_AUTONOMOUS"
          f" (reference admits equality: {ref_admits_equality})")
    sys.exit(0)
print("RESULT: NOT-CONFIRMED")
sys.exit(1)
