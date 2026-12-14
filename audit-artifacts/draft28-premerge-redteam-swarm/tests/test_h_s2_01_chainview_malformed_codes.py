"""H-S2-01 -- Badge I, tier-3: malformed-ChainView refusal codes and the
`require_observation_bracket = false` escape hatch are contradictory in the rulebook.

Statement. (a) For the SAME ChainView document the rulebook names two different refusal codes:
SPEC-02 §2.2 says an omitted `clock_watermark` refuses CHAIN_CLOCK_ERROR and a missing
`observation_bracket` ALWAYS refuses CHAIN_OBSERVATION_VOID, while RUNNERS §5.3 says every
schema-invalid ChainView refuses CHAIN_UNHEALTHY, and the published fixtures
`chainview-missing-clock-watermark` / `chainview-missing-observation-bracket` pin CHAIN_UNHEALTHY.
Feeding those exact published documents to the reference verifier (`check_chain_observation`)
yields CHAIN_CLOCK_ERROR / CHAIN_OBSERVATION_VOID; a clean-room verifier that schema-validates
the "formally schema-described" ABI first would emit CHAIN_UNHEALTHY. No published `chain_obs`
vector carries a schema-invalid ChainView, so the verifier-path code is unpinned.
(b) SPEC-02 §2.2 says the bracket is "REQUIRED by default (`require_observation_bracket = true`)"
yet "Missing bracket ... ALWAYS refuses CHAIN_OBSERVATION_VOID (even if `rebracket_tip` is
present ...)", and the non-resurrection rule applies "whenever `rebracket_tip` is present,
regardless of `require_observation_bracket`"; the schema makes the bracket unconditionally
required. With the documented runner input `require_observation_bracket: false` the reference
admits a ChainView with no bracket at all, even when `rebracket_tip` is present -- the reading
that the "ALWAYS ... even if rebracket_tip is present" sentence forbids. All outcomes are
fail-closed except (b), which needs a non-default local flag; no published vector uses it: tier-3.

Rulebook: spec/SPEC-02-ledger-and-names.md:56 (formally schema-described; fail closed as
indicated), :64 (CHAIN_CLOCK_ERROR if omitted), :66 (REQUIRED by default; ALWAYS refuses ...
even if rebracket_tip is present; regardless of require_observation_bracket);
vectors/RUNNERS.md:332 (schema-invalid ChainView -> CHAIN_UNHEALTHY); vectors/RUNNERS.md:219
(chain_obs runner accepts require_observation_bracket);
conformance/schemas/chainview.schema.json:266-270 (observation_bracket, clock_watermark required);
vectors/constraints-and-schemas.json negative_chainview_schema_fixtures (CHAIN_UNHEALTHY).
Code: tools/seallink_verifier.py:3682 (bracket checked only if flag or bracket present),
:3650-3674 (`ob_complete or not self.require_observation_bracket`), :3746-3760 (missing clock
fields -> CHAIN_CLOCK_ERROR), :3812-3815 (rebracket path); no runtime ChainView schema validation
in tools/seallink_verifier.py; tools/speclint.py:1557-1566 (schema rows hard-coded CHAIN_UNHEALTHY).
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h

h.setup()

import build_security_suite as bss
import seallink_verifier as sv

h.assert_text("spec/SPEC-02-ledger-and-names.md", 64, "(`CHAIN_CLOCK_ERROR` if omitted)")
h.assert_text("spec/SPEC-02-ledger-and-names.md", 66, "REQUIRED by default (`require_observation_bracket = true`)")
h.assert_text("spec/SPEC-02-ledger-and-names.md", 66,
              "ALWAYS refuses `CHAIN_OBSERVATION_VOID` (even if `rebracket_tip` is present")
h.assert_text("spec/SPEC-02-ledger-and-names.md", 66,
              "whenever `rebracket_tip` is present, regardless of `require_observation_bracket`")
h.assert_text("vectors/RUNNERS.md", 332, "each declaring `expected_refusal: \"CHAIN_UNHEALTHY\"`")
h.assert_text("conformance/schemas/chainview.schema.json", 269, "\"observation_bracket\"")

# (a) Same published document, two rulebook codes; the reference verifier follows SPEC-02 prose.
fixtures = {f["id"]: f for f in h.load_json("vectors/constraints-and-schemas.json")["negative_chainview_schema_fixtures"]}
v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=bss.GENESIS_MAIN,
                     enforce_schemas=True, require_jsonschema=True)
for fid, prose_code in (("chainview-missing-clock-watermark", "CHAIN_CLOCK_ERROR"),
                        ("chainview-missing-observation-bracket", "CHAIN_OBSERVATION_VOID")):
    fx = fixtures[fid]
    h.check(fx["expected_refusal"] == "CHAIN_UNHEALTHY", "CONTROL", f"published fixture {fid} pins CHAIN_UNHEALTHY")
    got = v.check_chain_observation(sv.ChainView(fx["object"]))
    h.check(got == prose_code, "DEMONSTRATION",
            f"reference verifier on the same published document {fid} -> {got} (RUNNERS:332 fixture says CHAIN_UNHEALTHY)")

# No published chain_obs vector exercises a schema-invalid ChainView (verifier-path code unpinned).
for rel in h.SECURITY_SUITES:
    for case in h.load_json(rel)["cases"]:
        if case["runner"] == "chain_obs":
            assert "observation_bracket" in case["inputs"]["chain"] and "clock_watermark" in case["inputs"]["chain"]

# (b) require_observation_bracket=false: bracket-less snapshot admitted, even with rebracket_tip present.
base = h.find_case("d9-m1-canonical-observation-bracket-no-rebracket-tip-admit")
h.check(h.run_case(base) == ("ADMIT", None), "CONTROL", "published canonical bracket -> ADMIT")

c_def = h.find_case("d9-m1-canonical-observation-bracket-no-rebracket-tip-admit")
del c_def["inputs"]["chain"]["observation_bracket"]
h.check(h.run_case(c_def) == ("REFUSE", "CHAIN_OBSERVATION_VOID"), "CONTROL",
        "default flag, bracket missing -> CHAIN_OBSERVATION_VOID")

c_rb = h.find_case("d9-m1-canonical-observation-bracket-no-rebracket-tip-admit")
ch = c_rb["inputs"]["chain"]
del ch["observation_bracket"]
ch["rebracket_tip"] = {"hash": ch["tip_hash"], "height": ch["tip_height"], "now": ch["now"]}
c_rb["inputs"]["require_observation_bracket"] = False
got_rb = h.run_case(c_rb)
h.check(got_rb == ("ADMIT", None), "DEMONSTRATION",
        f"flag=false, bracket missing, rebracket_tip present -> {got_rb} (SPEC-02:66: ALWAYS VOID even if rebracket_tip present)")
c_rb["inputs"]["require_observation_bracket"] = True
h.check(h.run_case(c_rb) == ("REFUSE", "CHAIN_OBSERVATION_VOID"), "CONTROL",
        "same snapshot with default flag -> CHAIN_OBSERVATION_VOID")

h.done("H-S2-01")
