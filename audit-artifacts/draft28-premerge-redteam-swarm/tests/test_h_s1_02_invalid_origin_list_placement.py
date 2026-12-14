"""H-S1-02 -- Badge II -- tier-3 -- invalid configured FIDO2 origin list: three outcomes by placement.

Statement. The rulebook gives three different outcomes for "an invalid configured
`allowed_fido2_origins` list": SPEC-01 §4.1 (a) says "verifier initialization MUST
fail closed" (no verdict at all), SPEC-01 §7 preamble says "Refuse invalid configured
origin lists as WIRE_SIGNATURE", and RUNNERS §4.2 maps constructor failure to
REFUSE/ORIGIN_UNVERIFIED but only "in this harness runner" (`init_verifier`).
RUNNERS §4.3 lists a top-level `allowed_fido2_origins` input for `owner_command`
(and `auth_challenge`, `statement`) without saying whether it is constructor or
per-call configuration. For one schema-valid `owner_command` case carrying the
invalid list `["https://evil.example"]`, the reference produces three different
observable results depending on placement: top-level input -> the public runner
raises ValueError (no closed-enum NDJSON verdict can be emitted, RUNNERS §7.1),
`executor_cfg.allowed_fido2_origins` -> REFUSE/WIRE_SIGNATURE, `init_verifier`
runner -> REFUSE/ORIGIN_UNVERIFIED. A clean-room runner reading SPEC-01:203 emits
REFUSE/WIRE_SIGNATURE for the top-level placement; one harmonising with RUNNERS:218
emits ORIGIN_UNVERIFIED. Fail-closed in every reading; no published vector places an
invalid list at top level on a non-init runner -> tier-3 under-specification.

Rulebook: spec/SPEC-01-wire-and-crypto.md:92, :203; vectors/RUNNERS.md:218, :235,
:295, :389.
Code: tools/seallink_verifier.py:2931 (constructor raises ValueError),
tools/build_security_suite.py:89 (non-init runners pass top-level
`allowed_fido2_origins` to the constructor without a try/except),
tools/build_security_suite.py:69-80 (init_verifier maps ValueError to
ORIGIN_UNVERIFIED), tools/seallink_verifier.py:6646-6647 (per-call executor_cfg ->
WIRE_SIGNATURE).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy
import json

SPEC01 = "spec/SPEC-01-wire-and-crypto.md"
RUN = "vectors/RUNNERS.md"
h.assert_text(SPEC01, 92, "verifier initialization MUST fail closed when configured with any invalid `allowed_origins` entry")
h.assert_text(SPEC01, 203, "Refuse invalid configured origin lists as `WIRE_SIGNATURE`.")
h.assert_text(RUN, 218, "ANY constructor configuration validation failure maps uniformly to `REFUSE / ORIGIN_UNVERIFIED` in this harness runner")
h.assert_text(RUN, 235, "`allowed_fido2_origins`, `enabled_modules`, `executor_cfg`")
h.assert_text(RUN, 389, "Closed verdict enum")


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


BAD = ["https://evil.example"]
CASE = "owner-command-ed25519-admit"

top = h.find_case(CASE)
top["inputs"]["allowed_fido2_origins"] = list(BAD)
h.check(schema_valid_security_case(top), "DEMONSTRATION", "top-level allowed_fido2_origins variant is a schema-valid SecurityCase")
try:
    got_top = h.run_case(top)
except ValueError as exc:
    got_top = ("EXCEPTION", type(exc).__name__)
h.check(got_top == ("EXCEPTION", "ValueError"), "DEMONSTRATION",
        f"owner_command + top-level invalid list -> {got_top} (no closed-enum verdict; SPEC-01:203 says WIRE_SIGNATURE)")

per_call = h.find_case(CASE)
per_call["inputs"]["executor_cfg"] = {**(per_call["inputs"].get("executor_cfg") or {}), "allowed_fido2_origins": list(BAD)}
got_pc = h.run_case(per_call)
h.check(got_pc == ("REFUSE", "WIRE_SIGNATURE"), "DEMONSTRATION", f"owner_command + executor_cfg invalid list -> {got_pc}")

init = h.find_case("d24-fix13-f08-init-verifier-bad-fido2-origin-refuse")
assert init["inputs"]["allowed_fido2_origins"] == BAD
got_init = h.run_case(init)
h.check(got_init == ("REFUSE", "ORIGIN_UNVERIFIED"), "DEMONSTRATION", f"init_verifier + same invalid list -> {got_init}")
h.check(len({got_top, got_pc, got_init}) == 3, "DEMONSTRATION", "same invalid list, three different observable outcomes")

# CONTROL: a valid native origin at top level runs normally, and the published per-call pin still holds.
ok_top = h.find_case(CASE)
ok_top["inputs"]["allowed_fido2_origins"] = ["ios:bundle-id:org.seallink.app"]
h.check(h.run_case(ok_top) == ("ADMIT", None), "CONTROL", "owner_command + valid native top-level origin -> ADMIT")
pin = h.find_case("d28-cert-invalid-native-origin")
h.check(h.run_case(pin) == ("REFUSE", "WIRE_SIGNATURE"), "CONTROL", "published d28-cert-invalid-native-origin (executor_cfg) -> WIRE_SIGNATURE")
h.check(h.run_case(copy.deepcopy(h.find_case(CASE))) == ("ADMIT", None), "CONTROL", f"{CASE} unmodified -> ADMIT")
h.done("H-S1-02")
