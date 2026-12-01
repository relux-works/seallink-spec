#!/usr/bin/env python3
"""PoC (LOW): Step-2 WIRE_JSON vs WIRE_SIZE precedence is unpinned and the reference contradicts
SL-WIRE-001's depth definition ("the root JSON object has depth 1; each NESTED object/array
increments depth", spec/SPEC-01-wire-and-crypto.md:17).  The reference's pre-parse lexical depth
scan counts brackets that are NOT nested in the root (trailing garbage after the root closes) and
fires before syntax errors located earlier in the document.  vectors/wire-jcs-and-hashes.json
`jcs_negative` only contains well-formed deep documents, so dual implementations can legally
diverge on the refusal code (CONFORMANCE.md §2.1 requires the exact first refusal code).
Run: python3 audit-artifacts/draft17-cold-generalist/poc_depth_scan_precedence.py
"""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import seallink_verifier as sv  # noqa: E402

v = sv.Tier1Verifier()
cases = {
    # root closes at depth 1; trailing bytes => SL-WIRE-002 WIRE_JSON by definition
    "root depth 1 + trailing '[' x20": (b'{"a":1}' + b"[" * 20, "WIRE_JSON"),
    # syntax error occurs BEFORE the deep region; a streaming strict parser reports WIRE_JSON first
    "syntax error, then depth 17": (b'{"b":tru,"a":' + b"[" * 16 + b"1" + b"]" * 16 + b"}", "WIRE_JSON"),
}
diverge = 0
for name, (raw, spec_reading) in cases.items():
    got = v.verify_wire_bytes(raw)[1]
    diverge += got != spec_reading
    print(f"{name:34s} reference={got:10s} root-relative/streaming reading={spec_reading}")
if diverge:
    print("\nCONFIRMED: reference refusal code depends on an unspecified lexical pre-scan; not pinned by vectors.")
    sys.exit(1)
print("not reproduced")
