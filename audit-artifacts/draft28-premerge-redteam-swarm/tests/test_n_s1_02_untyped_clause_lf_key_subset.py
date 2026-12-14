"""N-S1-02 -- Badge I -- tier-3 -- untyped-clause LF allowance: "keys are a subset" gate vs unknown members.

Statement. RUNNERS §4.1 (`raw_wire`, `allow_untyped: true`) and SPEC-05 §2.1(2) both
allow `\\n` in `text` "strictly when neither `type` nor `payload` is present and keys
are a subset of {"text", "title", "machine_terms"}". For `{"text":"line\\nline",
"unexpected":true}` that condition is false, so the LF is a forbidden string code
point at Step 4d -> WIRE_STRING, which precedes Step 8 WIRE_MEMBER. SPEC-01 §7
preamble instead says "LF is permitted only in its `text` member. Apply the full
closed schema at Step 8, including for objects with unknown members" -> WIRE_MEMBER.
The reference allows LF in `text` regardless of the other keys
(tools/seallink_verifier.py:3021-3030 retries with CLAUSE_LF_PATHS checking only
type/payload/text) and returns WIRE_MEMBER, matching SPEC-01:201 and the published
vector `d28-clause-bad-member`, i.e. a reading that RUNNERS:210 and SPEC-05:30 forbid.
Tier-3 because the outcome is pinned by that published vector.

Rulebook: vectors/RUNNERS.md:210; spec/SPEC-05-contracts-and-credentials.md:30 vs
spec/SPEC-01-wire-and-crypto.md:201; step order spec/SPEC-01-wire-and-crypto.md:217
(4d WIRE_STRING) before :222 (Step 8 WIRE_MEMBER).
Code: tools/seallink_verifier.py:3021-3030; tools/seallink_ref.py:222
(`CLAUSE_LF_PATHS = {("text",)}`, no key-subset condition).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

SUBSET = '(`text` LF allowed strictly when neither `type` nor `payload` is present and keys are a subset of `{"text", "title", "machine_terms"}`)'
h.assert_text("spec/SPEC-05-contracts-and-credentials.md", 30, SUBSET)
h.assert_text("vectors/RUNNERS.md", 210, '(`\\n` allowed strictly in `text` when neither `type` nor `payload` is present and keys are a subset of `{"text", "title", "machine_terms"}`)')
h.assert_text("spec/SPEC-01-wire-and-crypto.md", 201, "LF is permitted only in its `text` member. Apply the full closed schema at Step 8, including for objects with unknown members.")
h.assert_text("spec/SPEC-01-wire-and-crypto.md", 217, "d.` Any forbidden string code point")
h.assert_text("spec/SPEC-01-wire-and-crypto.md", 222, "8. **Closed Draft 2020-12 JSON Schema validation")


def untyped(raw_text: str):
    case = h.find_case("d28-clause-bad-member")
    case["inputs"].pop("raw_bytes_hex")
    case["inputs"]["raw_bytes_utf8"] = raw_text
    return h.run_case(case)


pub = h.find_case("d28-clause-bad-member")
assert bytes.fromhex(pub["inputs"]["raw_bytes_hex"]) == b'{"text":"line\\nline","unexpected":true}'
got = h.run_case(pub)
h.check(got == ("REFUSE", "WIRE_MEMBER"), "DEMONSTRATION",
        f'{{"text":"line\\nline","unexpected":true}} -> {got}; RUNNERS:210 / SPEC-05:30 key-subset gate -> Step 4d WIRE_STRING')
h.check(untyped('{"text":"a\\nb","title":"T","zz":1}') == ("REFUSE", "WIRE_MEMBER"), "DEMONSTRATION",
        "LF in text + unknown member after known keys -> WIRE_MEMBER (Step 4d skipped for text LF despite keys not a subset)")

# CONTROL: string checks are otherwise intact for the same unknown-member shape, and a subset-keyed clause admits.
h.check(untyped('{"text":"a\\tb","unexpected":true}') == ("REFUSE", "WIRE_STRING"), "CONTROL", "TAB in text + unknown member -> WIRE_STRING")
h.check(untyped('{"text":"a\\nb","title":"T"}') == ("ADMIT", None), "CONTROL", "LF in text, keys subset of {text,title} -> ADMIT")
h.check(untyped('{"text":"a\\nb","type":"seallink-bogus/1"}') == ("REFUSE", "WIRE_STRING"), "CONTROL", "LF in text with `type` present -> WIRE_STRING")
h.done("N-S1-02")
