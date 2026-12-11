"""D2 PoC SBUG-023: Mode 3 included-slot branches on smt_proof_b.state FIRST (SPEC-05:220,223-225).

Text: state "absent" -> rec_b / rec_b_raw_hex / rec_b_inclusion MUST be omitted (WIRE_MEMBER) and cp_b convicts
under (3a) without referencing rec_b; state "included" -> unchanged-leaf guard first (content_addr(rec_b) ==
content_addr(rec_a) -> CHAIN_FRAME_INVALID, zero writes), else (3b)-(3d).
Two-condition counterexamples (start from pinned rows, alter ONE input):
  (a) pinned S2 d11-fraud-mode3a-illegal-deletion-to-empty-admit (included -> absent)            -> ADMIT (3a)
  (b) (a) + rec_b := rec_a (absent state AND an "unchanged" rec_b both hold)                        -> WIRE_MEMBER
  (c) (a) + rec_b_inclusion only (absent state AND a stray inclusion)                              -> WIRE_MEMBER
  (d) pinned S2 d12-b8-unchanged-rec-after-rotation-not-fraud-refuse (included, rec_b == rec_a)    -> CHAIN_FRAME_INVALID, 0 closures
RESULT: CONFIRMED iff the reference contradicts a prescribed outcome; REFUTED (= verified clean) otherwise.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402

d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 220, "When `smt_proof_b.state == \"absent\"`, `rec_b`/`rec_b_raw_hex`/`rec_b_inclusion` are strictly forbidden")
d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 223, "Branch strictly on **`smt_proof_b.state`** FIRST (`D27-FIX-06` / `SBUG-023`)")
d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 224, "MUST be omitted -> `WIRE_MEMBER`), `cp_b` immediately triggers **`LOG_COMPROMISED`** under **(3a)")
d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 225, "if identical, zero transitions occurred for that key and Mode 3 MUST immediately refuse **`CHAIN_FRAME_INVALID`**")

a = d2lib.case(2, "d11-fraud-mode3a-illegal-deletion-to-empty-admit")
d = d2lib.case(2, "d12-b8-unchanged-rec-after-rotation-not-fraud-refuse")
res = {}
res["a_pinned_absent_3a"] = (d2lib.run(a), ("ADMIT", None))
b = copy.deepcopy(a)
b["inputs"]["fraud"]["rec_b"] = copy.deepcopy(b["inputs"]["fraud"]["rec_a"])
res["b_absent_plus_unchanged_rec_b"] = (d2lib.run(b), ("REFUSE", "WIRE_MEMBER"))
# schema-well-formed StateRecordInclusion (so the ONLY schema defect is the absent-state exclusion rule)
inc = {"batch_proof": {"leaf_digest": "ab" * 32, "root": a["inputs"]["fraud"]["cp_b"]["payload"]["batch_root"], "steps": []},
       "checkpoint": copy.deepcopy(a["inputs"]["fraud"]["cp_b"]),
       "checkpoint_txid": a["inputs"]["fraud"]["cp_b_txid"]}
c = copy.deepcopy(a)
c["inputs"]["fraud"]["rec_b_inclusion"] = copy.deepcopy(inc)
res["c_absent_plus_rec_b_inclusion"] = (d2lib.run(c), ("REFUSE", "WIRE_MEMBER"))
# control: the same well-formed rec_b_inclusion on the included-state row is schema-legal (must NOT be WIRE_MEMBER)
cc = copy.deepcopy(d)
cc["inputs"]["fraud"]["rec_b_inclusion"] = copy.deepcopy(inc)
got_cc = d2lib.run(cc)
print(f"c_ctrl_included_plus_same_inclusion: got={got_cc} (expected: anything but WIRE_MEMBER)")
ctrl_ok = tuple(got_cc) != ("REFUSE", "WIRE_MEMBER")
d0 = copy.deepcopy(d)
d0["inputs"]["journal"] = {"journal_id": "d2" * 32}
d0["inputs"]["expect_zero_closures"] = True
d0["inputs"]["expect_zero_writes"] = True
res["d_included_unchanged_leaf_zero_writes"] = (d2lib.run(d0), ("REFUSE", "CHAIN_FRAME_INVALID"))

bad = False
for k, (got, exp) in res.items():
    print(f"{k}: got={got} text-prescribed={exp}")
    bad |= tuple(got) != exp
if not ctrl_ok:
    print("control failed: rec_b_inclusion shape itself is schema-invalid; variant (c) not discriminating")
    bad = True
d2lib.verdict(bad, "reference diverges from SBUG-023 text" if bad else "reference matches SBUG-023 text on all 4 variants")
