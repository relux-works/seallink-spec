"""H-S2-06 -- Badge II, tier-3: a continuation cursor that is already past `at_height` but
carries no `at_height_snapshot` has no specified outcome.

Statement. PROFILE-artifact §(Tier-2) makes `at_height_snapshot` optional on
`NameHistoryCursor` ("[at_height_snapshot]", schema-optional) and only says verification
restores historical state "from expected_cursor.at_height_snapshot when at_height <
expected_cursor.height"; it never says what happens when that cursor has no snapshot (a live
cursor reused for a historical query, or a dropped snapshot). The only terminal code it names
for historical evaluation is NAME_HISTORY_UNAVAILABLE "if no update existed at <= at_height".
The reference silently accepts the snapshot-less cursor and, at the terminal page, refuses
NAME_HISTORY_UNAVAILABLE although the same cursor states `registration_height = 101 <=
at_height = 101` (an update did exist). A clean-room verifier can equally refuse the cursor as
defective (TICKET_PROOF_INVALID, like every other cursor defect in the same paragraph) or
evaluate the carried cursor state as the historical state. The snapshot binding
`snapshot.at_height == at_height` half of the hypothesis is pinned by the published vector
`d25m-b-t2-p2-snap-wrong-at-height-refuse` and is not a gap. Fail-closed in the reference: tier-3.

Rulebook: profiles/PROFILE-artifact-v1.md:68 (optional at_height_snapshot; restoring historical
state from expected_cursor.at_height_snapshot when at_height < expected_cursor.height; cursor
defects refuse TICKET_PROOF_INVALID), :71 ((i) NAME_HISTORY_UNAVAILABLE if no update existed at
<= at_height; (iii) persist the captured snapshot); schemas/profile-artifact.schema.json:177-190
(at_height_snapshot optional).
Code: tools/seallink_verifier.py:17624-17625 (snapshot only rejected when cursor.height <=
at_height), :17663-17689 (snapshot restore only if present), :17888-17889 (`not at_height_seen`
-> NAME_HISTORY_UNAVAILABLE), :18017-18021 (terminal historical evaluation).
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h

h.setup()

h.assert_text("profiles/PROFILE-artifact-v1.md", 68, "plus restoring historical state from `expected_cursor.at_height_snapshot` when `at_height < expected_cursor.height`")
h.assert_text("profiles/PROFILE-artifact-v1.md", 68, "custody_broken, [at_height_snapshot]}`")
h.assert_text("profiles/PROFILE-artifact-v1.md", 71, "(`NAME_HISTORY_UNAVAILABLE` if no update existed at `<= at_height`)")
schema = h.load_json("schemas/profile-artifact.schema.json")
cursor_schema = schema["$defs"]["NameHistoryCursor"]
assert "at_height_snapshot" in cursor_schema["properties"] and "at_height_snapshot" not in cursor_schema["required"]

CASE = "d25m-b-t2-p2-at-height-snapshot-valid-admit"
base = h.find_case(CASE)
inp = base["inputs"]
cur = inp["expected_cursor"]
assert inp["at_height"] == 101 and cur["height"] == 102 and cur["registration_height"] == 101
assert inp["page"]["has_more"] is False

h.check(h.run_case(base) == ("ADMIT", None), "CONTROL", "published continuation with at_height_snapshot -> ADMIT")

pinned = h.find_case("d25m-b-t2-p2-snap-wrong-at-height-refuse")
h.check(h.run_case(pinned) == ("REFUSE", "TICKET_PROOF_INVALID"), "CONTROL",
        "published snapshot.at_height != at_height -> TICKET_PROOF_INVALID (binding pinned)")

stripped = h.find_case(CASE)
del stripped["inputs"]["expected_cursor"]["at_height_snapshot"]
got = h.run_case(stripped)
h.check(got == ("REFUSE", "NAME_HISTORY_UNAVAILABLE"), "DEMONSTRATION",
        f"cursor past at_height without snapshot -> {got}, although cursor.registration_height (101) <= at_height (101); "
        "rulebook states neither this code nor TICKET_PROOF_INVALID for the missing snapshot")

h.done("H-S2-06")
