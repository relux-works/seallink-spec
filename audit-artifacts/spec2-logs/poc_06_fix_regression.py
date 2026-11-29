#!/usr/bin/env python3
"""Regression evidence for the proposed fixes (F-01..F-06, `_fixes.py`).

Claim proven: replaying EVERY case of vectors/security-conformance.json through the repository's own
runner (`build_security_suite.execute_security_case`) gives the same verdict/refusal before and after the
in-memory fixes, except for cases listed explicitly below with a justification. A case whose expected value
already mismatches at baseline is reported separately and is not attributed to the fixes.
Limitation: covers the published security-conformance corpus only (not the regtest traces).
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter

import _common  # noqa: F401  (sys.path, cwd, bytecode settings; must run without S2L_APPLY_FIXES)
from _common import REPO

if _common.FIX_MODE:
    sys.exit("run poc_06_fix_regression.py WITHOUT S2L_APPLY_FIXES (it applies the fixes itself after the baseline pass)")

import build_security_suite as bss  # noqa: E402

cases = json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]


def run_all() -> dict[str, tuple[str, str | None]]:
    out: dict[str, tuple[str, str | None]] = {}
    for c in cases:
        try:
            out[c["id"]] = tuple(bss.execute_security_case(c))  # type: ignore[assignment]
        except Exception as exc:  # noqa: BLE001 - record crashes as a distinct outcome
            out[c["id"]] = ("CRASH", f"{type(exc).__name__}: {exc}")
    return out


print(f"replaying {len(cases)} security-conformance cases (baseline, unmodified verifier) ...")
base = run_all()
exp = {c["id"]: (c["expected_verdict"], c.get("expected_refusal")) for c in cases}
base_bad = sorted(k for k in base if base[k] != exp[k])
print(f"  baseline mismatches vs expected: {len(base_bad)}")
for k in base_bad[:20]:
    print(f"    {k}: got={base[k]} expected={exp[k]}")

import _fixes  # noqa: E402

_fixes.apply_fixes()
print("replaying again with the proposed fixes applied ...")
fixed = run_all()
runner_of = {c["id"]: c["runner"] for c in cases}
changed = sorted(k for k in runner_of if base[k] != fixed[k])
by_runner = Counter(runner_of[k] for k in changed)
print(f"  cases whose outcome changed under the fixes: {len(changed)} {dict(by_runner)}")
for k in changed:
    print(f"    {k}: baseline={base[k]} fixed={fixed[k]} expected={exp[k]}")
fixed_bad = sorted(k for k in fixed if fixed[k] != exp[k])
print(f"  mismatches vs expected with fixes: {len(fixed_bad)}")

if base_bad or changed:
    print("RESULT: see the listed cases above")
    sys.exit(1)
print(f"RESULT: all {len(cases)} security-conformance cases unchanged and matching expected values under the fixes")
