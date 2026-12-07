#!/usr/bin/env python3
"""Lead PoC: draft.24 security hardening that the PORTABLE vectors do not pin.

Claim under test (CONFORMANCE.md §4 "vectors -> dual-impl"): independent Go/Rust implementations are qualified
by reproducing the canonical NDJSON over the 9 vector suites. If a draft.24 security predicate can be removed
from the reference without changing a single canonical row, a clean-room implementation that omits it still
attests `status: pass` with the byte-identical `canonical_ndjson_sha256`.

Method (scratch worktree argv[1] of the tag; tracked files there are patched, never in the audit checkout):
  P1 D24-FIX-04  `_cp_vout1_lawful` (Mode-4 L1_zombie lawful vout-1 test)            -> always True
  P2 D24-FIX-12  `_backing_grant_preauth_ok` (F-27 pre-auth of root grant)           -> always True
  P3 D24-FIX-13  `_validate_transport_endpoint` (F-09 SSRF endpoint filter)          -> always True
Then:
  (a) PYTHONHASHSEED=42 speclint --strict --require-jsonschema --vectors-only --emit-ndjson  (portable oracle)
      -> expect 0 errors and sha256 == 7e6c63f7... (the unpatched canonical NDJSON)
  (b) the reference's own self_test on the same patched file -> expect FAILURE (the reference treats the
      removed behaviour as mandatory; only the self_test, which a Go/Rust implementer never runs, notices).
RESULT: CONFIRMED if (a) is byte-identical AND (b) fails.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

wt = Path(sys.argv[1]).resolve()
py = sys.argv[2]
SEL = [int(x) for x in sys.argv[3].split(",")] if len(sys.argv) > 3 else None
CANON = "7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff"
vf = wt / "tools" / "seallink_verifier.py"
orig = vf.read_text(encoding="utf-8")

PATCHES = [
    ("P1 D24-FIX-04 _cp_vout1_lawful", r"(            def _cp_vout1_lawful\(cp_payload: dict\[str, Any\], tx_id: str\) -> bool:\n                \"\"\"[^\n]*\"\"\"\n)",
     r"\1                return True  # AUDIT-NEUTRALIZED\n"),
    ("P2 D24-FIX-12 _backing_grant_preauth_ok", r"(        \"\"\"Read-only pre-check that root_grant is genuinely authenticated by its issuer[^\n]*\"\"\"\n)",
     r"\1        return True  # AUDIT-NEUTRALIZED\n"),
    ("P3 D24-FIX-13 _validate_transport_endpoint", r"(    \"\"\"Enforce SSRF & dangerous-scheme policy on TransportBindingSubject\.endpoint[^\n]*\"\"\"\n)",
     r"\1    return True  # AUDIT-NEUTRALIZED\n"),
]

def run(cmd, env=None):
    p = subprocess.run(cmd, cwd=wt, capture_output=True, text=True, env=env, timeout=7200)
    return p.returncode, p.stdout, p.stderr

try:
    txt = orig
    for idx, (name, pat, rep) in enumerate(PATCHES):
        if SEL is not None and idx not in SEL:
            continue
        txt, n = re.subn(pat, rep, txt, count=1)
        print(f"{name}: applied={n == 1}")
        if n != 1:
            print("RESULT: NOT-CONFIRMED patch anchor not found (tag drift)"); sys.exit(2)
    vf.write_text(txt, encoding="utf-8")

    out = wt / "poc_unpinned_vo.ndjson"
    env = dict(os.environ, PYTHONHASHSEED="42")
    rc, so, se = run([py, "-P", "-s", "tools/speclint.py", "--strict", "--require-jsonschema", "--vectors-only",
                      "--emit-ndjson", str(out)], env=env)
    digest = hashlib.sha256(out.read_bytes()).hexdigest() if out.exists() else None
    print(f"(a) patched portable speclint --vectors-only: rc={rc} | {(so.strip().splitlines() or [''])[-1][:160]}")
    print(f"    NDJSON sha256={digest} identical_to_canonical={digest == CANON}")

    rc2, so2, se2 = run([py, "-P", "-s", "-c",
                         "import sys; sys.path.insert(0,'tools'); import seallink_verifier as v; v.self_test(); print('SELFTEST-PASS')"])
    tail = (se2.strip().splitlines() or [""])[-1][:200]
    print(f"(b) patched reference self_test: rc={rc2} | {'PASS' if 'SELFTEST-PASS' in so2 else 'FAIL: ' + tail}")
    confirmed = rc == 0 and digest == CANON and rc2 != 0
finally:
    vf.write_text(orig, encoding="utf-8")
    try:
        (wt / "poc_unpinned_vo.ndjson").unlink()
    except FileNotFoundError:
        pass

if confirmed:
    print(f"RESULT: CONFIRMED patches {SEL if SEL is not None else 'all'} removed leave the portable canonical NDJSON byte-identical (7e6c63f7...) while the reference self_test fails")
    sys.exit(0)
print("RESULT: NOT-CONFIRMED portable vectors detect the neutralization (or self_test passes)")
sys.exit(1)
