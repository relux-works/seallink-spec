"""N-S1-03 -- Badge I -- tier-3 -- `raw_wire` silently ignores `expected_type` for raw-byte inputs.

Statement. RUNNERS §4.1 lists `expected_type` as a `raw_wire` input and says raw bytes
with `allow_untyped` false/omitted run the "full SPEC-01 §7 Steps 1–10", the object
form running "Steps 1–10 including size and `expected_type` at Step 6". SPEC-01 Step 6
refuses "any ... unexpected `type`" with WIRE_TYPE. The public vector runner passes
`expected_type` to the verifier only for the `object` form
(tools/build_security_suite.py:417); both raw-byte branches call `verify_wire_bytes`
without it (tools/build_security_suite.py:403-415), although `verify_wire_bytes`
supports the check (tools/seallink_verifier.py:3078). The same seallink-grant/1 bytes
with `expected_type: "seallink-card/1"` are therefore REFUSE/WIRE_TYPE as `object` and
ADMIT as `raw_bytes_utf8`. 18 published raw-byte vectors carry `expected_type`, all
equal to the actual type, so the input is dead in raw mode and no published row
changes. Tier-3: runner-only, no authority impact, not exercised by the published
suites; it would split NDJSON between a clean-room runner and the reference as soon
as such a row is added.

Rulebook: vectors/RUNNERS.md:210; spec/SPEC-01-wire-and-crypto.md:219.
Code: tools/build_security_suite.py:403-415 (raw branches, no expected_type),
tools/build_security_suite.py:417 (object branch passes expected_type),
tools/seallink_verifier.py:3078-3079 (Step 6 expected_type check).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import json

h.assert_text("vectors/RUNNERS.md", 210, "If raw bytes/utf8 with `allow_untyped` `false`/omitted: full `SPEC-01 §7` Steps 1–10.")
h.assert_text("vectors/RUNNERS.md", 210, "(Steps 1–10 including size and `expected_type` at Step 6)")
h.assert_text("spec/SPEC-01-wire-and-crypto.md", 219, "Any missing, non-string, unregistered, or unexpected `type` refuses **`WIRE_TYPE`**.")


def schema_valid_security_case(case):
    """Strict Draft 2020-12 check of a case against runner-contract SecurityCase (schemas/ + conformance/schemas/)."""
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012
    res = []
    for d in ("schemas", "conformance/schemas"):
        for p in sorted((h.ROOT / d).glob("*.schema.json")):
            doc = json.loads(p.read_text(encoding="utf-8"))
            res.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    rc_id = json.loads((h.ROOT / "schemas/runner-contract.schema.json").read_text(encoding="utf-8"))["$id"]
    val = Draft202012Validator({"$ref": rc_id + "#/$defs/SecurityCase"}, registry=Registry().with_resources(res))
    return next(val.iter_errors(case), None) is None


CASE = "d26m-s8-grant-range-first-exact-2p32-admit"
raw_case = h.find_case(CASE)
assert raw_case["inputs"]["expected_type"] == "seallink-grant/1" and "raw_bytes_utf8" in raw_case["inputs"]
raw_case["inputs"]["expected_type"] = "seallink-card/1"
assert schema_valid_security_case(raw_case)
got_raw = h.run_case(raw_case)

obj_case = h.find_case(CASE)
obj_case["inputs"]["object"] = json.loads(obj_case["inputs"].pop("raw_bytes_utf8"))
obj_case["inputs"]["expected_type"] = "seallink-card/1"
assert schema_valid_security_case(obj_case)
got_obj = h.run_case(obj_case)
h.check(got_raw == ("ADMIT", None) and got_obj == ("REFUSE", "WIRE_TYPE"), "DEMONSTRATION",
        f"grant bytes with expected_type=seallink-card/1: raw_bytes_utf8 -> {got_raw}, object -> {got_obj}")

dead = 0
for rel in h.SECURITY_SUITES:
    for c in h.load_json(rel)["cases"]:
        i = c["inputs"]
        if c["runner"] == "raw_wire" and "expected_type" in i and ("raw_bytes_utf8" in i or "raw_bytes_hex" in i):
            dead += 1
h.check(dead == 18, "DEMONSTRATION", f"{dead} published raw-byte raw_wire vectors carry an expected_type the runner never reads")

# CONTROL: matching expected_type admits in both forms (published row unchanged).
h.check(h.run_case(h.find_case(CASE)) == ("ADMIT", None), "CONTROL", f"{CASE} (raw, matching expected_type) -> ADMIT")
ok_obj = h.find_case(CASE)
ok_obj["inputs"]["object"] = json.loads(ok_obj["inputs"].pop("raw_bytes_utf8"))
h.check(h.run_case(ok_obj) == ("ADMIT", None), "CONTROL", "same grant as object with matching expected_type -> ADMIT")
h.check(h.run_case(h.find_case("branch-wire-expected-type-mismatch")) == ("REFUSE", "WIRE_TYPE"), "CONTROL", "published object-form mismatch -> WIRE_TYPE")
h.done("N-S1-03")
