"""S1-H23 -- standalone untyped ClauseObject mode: SL-WIRE-005 / RUNNERS:210 vs SPEC-01:201 (refusal-code determinism).

Class:    II (normative texts disagree; the reference and the draft.28 vector follow SPEC-01:201)
Severity: LOW (refusal-code / verdict determinism for `raw_wire` with `allow_untyped`; no authority impact)

Claim
-----
(1) LF + unknown member, e.g. `{"text":"line\\nline","unexpected":true}` with `allow_untyped`.
    SL-WIRE-005 grants the LF exception to a standalone ClauseObject only "when neither "type" nor
    "payload" is present and keys are a subset of {"text", "title", "machine_terms"}"; RUNNERS:210
    repeats it.  The keys are not a subset, so LF is forbidden and Steps 1-5 refuse `WIRE_STRING`
    before Step 8.  SPEC-01:201 (draft.28) says "Apply the full closed schema at Step 8, including
    for objects with unknown members" -> `WIRE_MEMBER`.  Reference + vector `d28-clause-bad-member`:
    `WIRE_MEMBER`.
(2) Typed object with `allow_untyped: true`.  RUNNERS:210: allow_untyped => "standalone untyped
    ClauseObject validation ... validates closed ClauseObject (WIRE_MEMBER) ... bypassing envelope
    Steps 6-7" -> a `seallink-card/1` fails the ClauseObject schema -> `WIRE_MEMBER`.  SPEC-01:201:
    "This mode does not bypass typed envelope validation." Reference: ADMIT (full typed pipeline).
    No vector pins (2).

Spec anchors
------------
* spec/SPEC-01-wire-and-crypto.md:21 (SL-WIRE-005 LF exception condition, code WIRE_STRING).
* vectors/RUNNERS.md:210 (`raw_wire` with `allow_untyped: true`).
* spec/SPEC-01-wire-and-crypto.md:201 (draft.28 untyped ClauseObject paragraph).

Code anchors
------------
* tools/seallink_verifier.py:2976-3031 (`verify_wire_bytes`: LF retry with CLAUSE_LF_PATHS accepts
  any untyped object containing "text", then ClauseObject schema -> WIRE_MEMBER; typed objects keep
  the typed path even when allow_untyped is set).

Proposed minimal fix
--------------------
Amend SL-WIRE-005 and RUNNERS:210 to say: with allow_untyped, any root without type/payload is a
ClauseObject candidate (LF allowed only at `text`), unknown members fail Step 8 (`WIRE_MEMBER`), and
typed roots run the normal typed pipeline; add a vector for case (2).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S1-H23"
CLAUSE_KEYS = {"text", "title", "machine_terms"}


def load(cid: str) -> dict:
    data = json.loads((ROOT / "vectors" / "security-conformance-01-wire-identity-origin.json").read_text("utf-8"))
    for case in data["cases"]:
        if case["id"] == cid:
            return copy.deepcopy(case)
    raise SystemExit(f"missing vector {cid}")


def sl_wire_005_literal(raw: bytes) -> str | None:
    """SL-WIRE-005: LF allowed only at `text` of an untyped object whose keys are a subset of CLAUSE_KEYS."""
    obj = json.loads(raw)
    exception_applies = isinstance(obj, dict) and "type" not in obj and "payload" not in obj and set(obj) <= CLAUSE_KEYS
    ok, res = sl.jcs_validate(raw, allow_lf_paths=sl.CLAUSE_LF_PATHS) if exception_applies else sl.jcs_validate(raw)
    return None if ok else res


def main() -> int:
    ok = True
    v = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True)
    # (1) LF + unknown member: vector d28-clause-bad-member
    case = load("d28-clause-bad-member")
    raw = bytes.fromhex(case["inputs"]["raw_bytes_hex"])
    ref = bss.execute_security_case(case)
    lit = sl_wire_005_literal(raw)
    print(f"[defect] {raw.decode()!r} allow_untyped: reference/vector -> {ref}; SL-WIRE-005 + RUNNERS:210 literal Steps 1-5 -> {lit}")
    ok &= ref == ("REFUSE", "WIRE_MEMBER") and case["expected_refusal"] == "WIRE_MEMBER" and lit == "WIRE_STRING"
    # controls where both readings agree
    for raw_c, want in ((b'{"text":"line\\nline","title":"t"}', None), (b'{"text":"a\\tb"}', "WIRE_STRING")):
        r = v.verify_wire_bytes(raw_c, allow_untyped=True)
        lit_c = sl_wire_005_literal(raw_c)
        print(f"[control] {raw_c.decode()!r}: reference -> {r if not r[0] else (True, 'ADMIT')}; SL-WIRE-005 literal -> {lit_c}")
        ok &= (r[0] if want is None else r == (False, want)) and lit_c == want
    # (2) typed object under allow_untyped
    card = load("d7-obj-card-valid-admit")["inputs"]["object"]
    r_typed = v.verify_wire_bytes(sl.jcs_encode(card), allow_untyped=True)
    as_clause = sv.validate_against_schema("schemas/contract.schema.json#/$defs/ClauseObject", card)
    print(f"[defect] typed seallink-card/1 with allow_untyped: reference -> {'ADMIT' if r_typed[0] else r_typed[1]}; "
          f"RUNNERS:210 'standalone untyped ClauseObject validation' (closed ClauseObject schema) -> {as_clause}")
    ok &= r_typed[0] is True and as_clause == "WIRE_MEMBER"
    if ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
