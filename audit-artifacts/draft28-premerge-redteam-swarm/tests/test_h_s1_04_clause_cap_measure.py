"""H-S1-04 -- Badge II -- tier-3 -- untyped ClauseObject 65,536-byte cap: raw vs canonical measure.

Statement. The position of the untyped-clause cap is pinned (SPEC-01 §7 preamble:
"Return WIRE_SIZE before string checks", published vector `d28-clause-size-first`),
but its measure is not. SPEC-05 §2.1(2) defines the cap as the clause's "canonical
JCS byte length <= 65536 bytes"; SPEC-01 §7 preamble and RUNNERS §4.1 only say
"65,536-byte ceiling" / "<= 65536 bytes". The reference measures RAW input bytes
before parsing (tools/seallink_verifier.py:3011). For a non-canonical clause whose raw
form is 66,011 bytes but whose canonical JCS form is 11,011 bytes (11,000 `\\u0061`
escapes of `a`), the reference returns WIRE_SIZE; an implementation applying the
SPEC-05 canonical-length definition finds the clause within the cap and returns the
Step 5 code WIRE_NOT_CANONICAL. Both refuse, with different registered codes, and no
published vector has raw != canonical above the cap -> tier-3.

Rulebook: spec/SPEC-05-contracts-and-credentials.md:30 ("canonical JCS byte length");
spec/SPEC-01-wire-and-crypto.md:201; vectors/RUNNERS.md:210.
Code: tools/seallink_verifier.py:3011-3017 (raw `len(raw) > 65536` -> WIRE_SIZE before
jcs_validate), tools/seallink_verifier.py:3059-3060 (second raw-length check).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import seallink_ref as sl

h.assert_text("spec/SPEC-05-contracts-and-credentials.md", 30, "canonical JCS byte length **`<= 65536` bytes**")
h.assert_text("spec/SPEC-01-wire-and-crypto.md", 201, "An explicitly untyped standalone `ClauseObject` has a 65,536-byte ceiling. Return `WIRE_SIZE` before string checks when exceeded.")
h.assert_text("vectors/RUNNERS.md", 210, "enforces `<= 65536` bytes (`WIRE_SIZE`)")


def untyped(raw_text: str):
    case = h.find_case("d28-clause-bad-member")  # raw_wire, allow_untyped: true
    case["inputs"].pop("raw_bytes_hex")
    case["inputs"]["raw_bytes_utf8"] = raw_text
    return h.run_case(case)


N = 11000
escaped = '{"text":"' + "\\u0061" * N + '"}'
canonical = '{"text":"' + "a" * N + '"}'
raw_len = len(escaped.encode("utf-8"))
canon_len = len(sl.jcs_encode({"text": "a" * N}, allow_lf_paths=sl.CLAUSE_LF_PATHS))
assert canonical.encode("utf-8") == sl.jcs_encode({"text": "a" * N}, allow_lf_paths=sl.CLAUSE_LF_PATHS)
assert raw_len > 65536 >= canon_len, (raw_len, canon_len)

got = untyped(escaped)
h.check(got == ("REFUSE", "WIRE_SIZE"), "DEMONSTRATION",
        f"raw {raw_len} B / canonical {canon_len} B clause -> {got}; SPEC-05:30 canonical measure is within the cap (-> Step 5 WIRE_NOT_CANONICAL)")

# CONTROL: the same escape style under the raw cap is WIRE_NOT_CANONICAL, the canonical form admits,
# and the published byte-boundary vectors (raw == canonical) behave as specified.
small = '{"text":"' + "\\u0061" * 100 + '"}'
h.check(untyped(small) == ("REFUSE", "WIRE_NOT_CANONICAL"), "CONTROL", "escaped clause under the cap -> WIRE_NOT_CANONICAL")
h.check(untyped(canonical) == ("ADMIT", None), "CONTROL", f"canonical form ({canon_len} B) -> ADMIT")
h.check(h.run_case(h.find_case("d26m-cl1-untyped-clause-exact-65536-admit")) == ("ADMIT", None), "CONTROL", "published exact-65536 -> ADMIT")
h.check(h.run_case(h.find_case("d26m-cl1-untyped-clause-65537-size-refuse")) == ("REFUSE", "WIRE_SIZE"), "CONTROL", "published 65537 -> WIRE_SIZE")
h.check(h.run_case(h.find_case("d28-clause-size-first")) == ("REFUSE", "WIRE_SIZE"), "CONTROL", "published d28-clause-size-first (position pin) -> WIRE_SIZE")
h.done("H-S1-04")
