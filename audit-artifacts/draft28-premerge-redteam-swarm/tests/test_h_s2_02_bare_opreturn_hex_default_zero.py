"""H-S2-02 -- Badge I, tier-3: a bare legacy `opreturn_hex` (no `vout`, no `value_sat`) is
silently defaulted to `value_sat = 0` and validates a positive anchor.

Statement. The rulebook gives a bare `opreturn_hex` no value and no index. SPEC-02 §2.2/§5.2
merge it as an extraction source but require "strictly explicit integer `value_sat == 0`" and
forbid "defaulting omitted `value_sat` to 0"; RUNNERS §2.3 makes `txs[txid].outputs` authoritative
for ALL monetary values, requires every valid transaction carrying an SLNK OP_RETURN to
"materialize its real zero-value indexed output" and keeps bare `opreturn_hex` "exclusively for
malformed-frame negative fixtures"; the ChainView schema repeats "retained strictly for
malformed-frame negative fixtures" but only spells out invalidity "when outputs{} is empty", and
calls the merge input "eligible legacy opreturn_hex" without defining eligibility. The reference
defines eligibility as `outputs != {}` and assigns the bare frame `value_sat = 0`. Consequently a
schema-valid snapshot whose anchor transaction lists only a non-OP_RETURN output in `outputs{}`
plus a bare `opreturn_hex` frame is ADMITTED as a log checkpoint, while the same frame
materialized in `outputs{}` without `value_sat` is refused (no default to 0) and the bare frame
with `outputs: {}` is refused (published `d28-empty-outputs`). Two normative sources therefore
give ADMIT vs REFUSE for one constructible, schema-valid input, and the reference picks the
reading RUNNERS:137 / chainview.schema.json:232 forbid. Tier-3, not tier-2: the schema's own
parenthetical scopes invalidity to "when outputs{} is empty", "eligible" is undefined, and the
published vectors `d19-mc1-tx-outputs-and-opreturn-hex-depth-refuse` and
`d26m-s12f-grant-eref-missing-provof-no-poison` already require a bare frame to pair with an
identical zero-value indexed output (so treating its value as 0 for pairing is pinned; only its
standalone validity is open). No authority bypass (the checkpoint is otherwise fully verified).
The hypothesis' "indexed F/0 + identical bare F -> one frame" sub-case is therefore not a gap.

Rulebook: spec/SPEC-02-ledger-and-names.md:68 (merge sources incl. opreturn_hex; explicit
value_sat == 0; NEVER defaulting omitted value_sat to 0), :274 (strictly explicit integer
value_sat == 0); vectors/RUNNERS.md:137 (outputs authoritative for ALL monetary values; MUST
materialize real zero-value indexed output; bare opreturn_hex exclusively for malformed-frame
negative fixtures); conformance/schemas/chainview.schema.json:232 (retained strictly for
malformed-frame negative fixtures), :238 ("eligible legacy opreturn_hex", undefined).
Code: tools/seallink_verifier.py:3562-3564 (eligibility `outputs != {}`, value default
`opreturn_value_sat` -> 0), :3610-3611 (indexed output without value_sat -> malformed).
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h

h.setup()

import seallink_verifier as sv

h.assert_text("spec/SPEC-02-ledger-and-names.md", 68, "NEVER defaulting omitted `value_sat` to `0`")
h.assert_text("spec/SPEC-02-ledger-and-names.md", 274, "strictly explicit integer `value_sat == 0`")
h.assert_text("vectors/RUNNERS.md", 137, "MUST materialize its real zero-value indexed output")
h.assert_text("vectors/RUNNERS.md", 137, "is retained exclusively for malformed-frame negative fixtures")
h.assert_text("conformance/schemas/chainview.schema.json", 232, "retained strictly for malformed-frame negative fixtures")
h.assert_text("conformance/schemas/chainview.schema.json", 238, "eligible legacy opreturn_hex")

CV_SCHEMA = h.load_json("conformance/schemas/chainview.schema.json")
ANCHOR = "186f5eec5813a3462f1e817b6f41ea653dde387e2aa138656f2062ea3799d869"


def variant(mutate):
    case = h.find_case("d28-active-head")
    tx = case["inputs"]["chain"]["txs"][ANCHOR]
    mutate(tx)
    assert sv.validate_against_schema(CV_SCHEMA, case["inputs"]["chain"]) is None, "variant must stay schema-valid"
    return h.run_case(case)


base = h.find_case("d28-active-head")
frame = base["inputs"]["chain"]["txs"][ANCHOR]["outputs"]["0"]["script_pubkey_hex"]
assert frame.startswith("6a05534c4e4b14") and base["inputs"]["chain"]["txs"][ANCHOR]["outputs"]["0"]["value_sat"] == 0
h.check(h.run_case(base) == ("ADMIT", None), "CONTROL", "published checkpoint with materialized zero-value output -> ADMIT")


def bare_only(tx):
    del tx["outputs"]["0"]          # no materialized SLNK output; outputs{} still non-empty (funding change at vout 1)
    tx["opreturn_hex"] = frame      # legacy bare field: no vout, no value_sat


got = variant(bare_only)
h.check(got == ("ADMIT", None), "DEMONSTRATION",
        f"schema-valid anchor whose SLNK frame exists only as bare opreturn_hex (value defaulted to 0) -> {got}")


def indexed_without_value(tx):
    del tx["outputs"]["0"]["value_sat"]


h.check(variant(indexed_without_value) == ("REFUSE", "CRED_ANCHOR_MISSING"), "CONTROL",
        "same frame materialized in outputs{} without value_sat -> refused (no default to 0)")


def bare_with_empty_outputs(tx):
    tx["outputs"] = {}
    tx["opreturn_hex"] = frame


h.check(variant(bare_with_empty_outputs) == ("REFUSE", "CRED_ANCHOR_MISSING"), "CONTROL",
        "bare frame with outputs {} -> refused (cf. published d28-empty-outputs)")
pub = h.find_case("d28-empty-outputs")
h.check(h.run_case(pub) == ("REFUSE", "CRED_ANCHOR_MISSING"), "CONTROL", "published d28-empty-outputs -> CRED_ANCHOR_MISSING")

h.done("H-S2-02")
