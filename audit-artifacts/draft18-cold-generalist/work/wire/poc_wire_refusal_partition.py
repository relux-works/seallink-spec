#!/usr/bin/env python3
"""PoC W-02: SPEC-01 §7 claims "100% identical refusal codes across Rust, Go, TypeScript,
and Python validators", but four refusal partitions of the wire pipeline are not derivable
from prose; the reference resolves them by heuristics a clean-room implementation cannot
reproduce (all inputs are refused either way -> no admission split).

 (a) malformed numeric tokens: WIRE_NUMBER vs WIRE_JSON depends on token shape heuristics
 (b) depth > 16 vs syntax error / "unclosed containers" in the same input
 (c) Step 6 type location when root has "payload" without "type"
 (d) Step 9b.4 signature verification of NESTED envelopes (whole document vs root only)
Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/wire/poc_wire_refusal_partition.py
"""
import copy
import json
import sys
sys.dont_write_bytecode = True  # never write .pyc outside the work dir
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402

spec = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8")
assert "ensuring 100% identical refusal codes across Rust, Go, TypeScript, and Python validators" in spec
assert "leading/trailing dots (`.5`, `-.5`, `1.`), bare exponents (`1e`, `1e+`)" in spec
assert "non-object root, unclosed containers, non-RFC-8259 identifier tokens" in spec
assert "locate `type` at root (or `payload.type` when root contains `\"payload\"`)" in spec
assert "For any signed envelope (`signatures` or `guardian_approvals`)" in spec
results = []

# (a) malformed-number partition --------------------------------------------------------
print("(a) malformed numeric tokens (prose lists examples only: 01 -01 +1 .5 -.5 1. 1e 1e+ >16 digits -> WIRE_NUMBER)")
pairs = [("1.", "1.e5"), ("1e+", "1e+-5"), ("+1", "+.5"), (".5", ".e5"), ("1.5.", "1.5.3")]
a_split = False
for listed_like, variant in pairs:
    c1 = sl.jcs_validate(f'{{"a":{listed_like}}}'.encode())[1]
    c2 = sl.jcs_validate(f'{{"a":{variant}}}'.encode())[1]
    print(f"    {listed_like:6s} -> {c1:12s} | {variant:6s} -> {c2}")
    a_split |= c1 != c2
results.append(a_split)

# (b) depth vs syntax ------------------------------------------------------------------
print("(b) depth>16 vs syntax error / unclosed containers (prose Step 2 maps unclosed containers to WIRE_JSON, depth>16 to WIRE_SIZE)")
syn17 = b'{"a" 1,"b":' + b"[" * 16 + b"]" * 16 + b"}"
syn16 = b'{"a" 1,"b":' + b"[" * 15 + b"]" * 15 + b"}"
unclosed17 = b'{"a":' + b"[" * 16
for name, raw in (("missing ':' + depth 17", syn17), ("missing ':' + depth 16", syn16), ("unclosed, depth 17", unclosed17)):
    print(f"    {name:24s} {raw[:24]!r:30s} -> {sl.jcs_validate(raw)[1]}")
results.append(sl.jcs_validate(syn17)[1] == "WIRE_SIZE" and sl.jcs_validate(syn16)[1] == "WIRE_JSON" and sl.jcs_validate(unclosed17)[1] == "WIRE_SIZE")

# (c) Step 6 type location ---------------------------------------------------------------
print("(c) Step 6: root contains \"payload\" without payload.type")
v = sv.Tier1Verifier()
raw_c = b'{"payload":{},"type":"seallink-card/1"}'
code_c = v.verify_wire_bytes(raw_c)[1]
print(f"    {raw_c.decode()} -> reference {code_c}; prose (payload.type missing) -> WIRE_TYPE")
results.append(code_c == "WIRE_MEMBER")

# (d) nested envelope signatures -----------------------------------------------------------
print("(d) Step 9b.4 on a seallink-ticket/1 whose NESTED notary_act signature is corrupted")
suite = json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))
case = next(c for c in suite["cases"] if c["id"] == "d11-artf-hardened-2of3-fsverity-and-release-floor-admit")
bad = copy.deepcopy(case)
na = bad["inputs"]["ticket"]["notarizations"][0]["notary_act"]
s = na["signatures"]["sigs"][0]["sig"]
na["signatures"]["sigs"][0]["sig"] = s[:-2] + ("00" if s[-2:] != "00" else "01")
assert not sl.verify_envelope_signatures(na)[0]
va = sv.Tier1Verifier(enabled_modules=["core", "artifact-notarization"])
wire = va.verify_wire_bytes(sl.jcs_encode(bad["inputs"]["ticket"]))
dom = bss.execute_security_case(bad)
print(f"    nested sig self-check -> {sl.verify_envelope_signatures(na)}; wire Steps 1-10 -> {wire[0]}; domain -> {dom}")
print("    whole-document reading of 9b.4 -> WIRE_SIGNATURE")
results.append(wire[0] is True and dom == ("REFUSE", "TICKET_PROOF_INVALID"))

if all(results):
    print("CONFIRMED: four wire-pipeline refusal partitions (malformed-number class, depth-vs-syntax precedence, Step-6 type fallback, nested-envelope 9b.4 scope) are reference heuristics not derivable from SPEC-01 §7; clean-room verifiers can emit different first refusal codes for the same bytes")
    sys.exit(0)
print("NOT REPRODUCED", results)
sys.exit(1)
