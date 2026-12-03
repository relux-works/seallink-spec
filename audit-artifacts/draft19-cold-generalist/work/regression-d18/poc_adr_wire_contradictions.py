#!/usr/bin/env python3
"""PoC W-06: two wire-domain ADRs state refusal behaviour that contradicts SPEC-01 and the
reference (ADRs are non-normative, but they are the design record implementers read):
  * ADR-015: "Unknown operators fail closed (WIRE_CONSTRAINT)" - the closed ConstraintPredicate
    oneOf refuses them at Step 8 with WIRE_MEMBER.
  * ADR-009: "duplicate or Unicode-folded keys (WIRE_DUPLICATE)" for all wire types - SPEC-01
    SL-WIRE-003/005 compare names by exact code points after escape decoding, no normalization.
Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/wire/poc_adr_wire_contradictions.py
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

adr15 = (ROOT / "decisions/ADR-015-seven-predicate-algebra-and-mechanical-effect-safety.md").read_text(encoding="utf-8")
adr09 = (ROOT / "decisions/ADR-009-restricted-jcs-canonical-wire-encoding.md").read_text(encoding="utf-8")
spec = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8")
assert "Unknown operators fail closed (`WIRE_CONSTRAINT`)" in adr15
assert "duplicate or Unicode-folded keys (`WIRE_DUPLICATE`)" in adr09
assert "No Unicode normalization is performed; string equality is exact code-point equality." in spec

vec = json.loads((ROOT / "vectors/wire-jcs-and-hashes.json").read_text(encoding="utf-8"))
grant = copy.deepcopy(vec["three_hashes_and_signatureset"]["envelope_2of3_subset_ab"]["object"])
grant["payload"]["capabilities"][0]["where"]["folder"] = {"bogus_op": "Invoices"}
v = sv.Tier1Verifier()
code_op = v.verify_wire_bytes(sl.jcs_encode(grant))
print(f"[ADR-015] grant with where.folder = {{'bogus_op': ...}} -> {code_op}  (ADR says WIRE_CONSTRAINT)")

nfc, nfd = "é", "é"
raw = ("{" + ",".join(f'"{k}":{i}' for i, k in sorted(enumerate([nfc, nfd]), key=lambda t: t[1].encode("utf-16-be"))) + "}").encode("utf-8")
ok, res = sl.jcs_validate(raw)
print(f"[ADR-009] {raw!r} (NFC 'é' and NFD 'é' as two keys) -> {'VALID' if ok else res}  (ADR says WIRE_DUPLICATE)")

if code_op == (False, "WIRE_MEMBER") and ok:
    print("CONFIRMED: ADR-015 and ADR-009 document refusal codes (WIRE_CONSTRAINT for unknown predicate operators; WIRE_DUPLICATE for Unicode-folded keys) that SPEC-01 and the reference do not produce")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
