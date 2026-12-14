"""N-S2-01 -- Badge I (published-vector input defect), tier-3: seven published Tier-2
continuation vectors carry an `expected_cursor` that no verified page can produce.

Statement. PROFILE-artifact says the caller passes "the verifier-computed NameHistoryCursor ...
returned as next_cursor by the preceding verified page", that `entries_seen` "counts strictly
confirmed updates with confirmed_height <= at_height" ("post-at_height updates MUST NOT increment
entries_seen"), and that post-at_height updates leave the tip value unvalidated. For registration
`id/d25m-t2` (FIRSTUPDATE at 101, UPDATE at 102) queried at `at_height = 101`, the reference's own
Page 1 admits only `next_cursor.entries_seen = 1, tip_value_validated = false` (plus the
at_height snapshot); it refuses the values (2, true). Yet the published continuation vectors
`d25m-b-t2-p2-*` and `d25m-k-t2-p2-*` at `at_height = 101` feed exactly (2, true) as
`expected_cursor` -- a live-query cursor with a historical snapshot grafted on. The reference
cannot detect this (it does not re-derive the count), and every verdict is unchanged when the
reachable cursor is substituted, so the defect is confined to fixture fidelity: tier-3.

Rulebook: profiles/PROFILE-artifact-v1.md:53 (entries_seen counts only confirmed_height <=
at_height; post-at_height updates MUST NOT increment), :68 (caller supplies the verifier-computed
cursor returned as next_cursor by the preceding verified page), :71 (ii) (post-at_height values
skipped).
Code: tools/seallink_verifier.py:17841-17842 (entries_seen += 1 only if not post_at_h),
:17951-17967 (page.next_cursor must equal the computed cursor), :17615-17617 (continuation cursor
checks: only the zero/non-zero case of entries_seen is validated against at_height).
"""
import copy
import itertools
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h

h.setup()

h.assert_text("profiles/PROFILE-artifact-v1.md", 53, "post-`at_height` updates MUST NOT increment `entries_seen`")
h.assert_text("profiles/PROFILE-artifact-v1.md", 68, "returned as `next_cursor` by the preceding verified page")

P2_IDS = [
    "d25m-b-t2-p2-at-height-snapshot-valid-admit",
    "d25m-b-t2-p2-snap-wrong-at-height-refuse",
    "d25m-b-t2-p2-snap-height-lt-reg-refuse",
    "d25m-b-t2-p2-snap-height-gt-at-refuse",
    "d25m-k-t2-p2-bad-snap-height-refuse",
    "d25m-k-t2-p2-bad-hseg-refuse",
    "d25m-k-t2-p2-snap-owner-mismatch-refuse",
]
p2 = h.find_case(P2_IDS[0])
pub_cursor = p2["inputs"]["expected_cursor"]
assert p2["inputs"]["at_height"] == 101 and pub_cursor["registration_height"] == 101 and pub_cursor["height"] == 102
assert (pub_cursor["entries_seen"], pub_cursor["tip_value_validated"]) == (2, True)

# Page 1 of the same registration (FIRSTUPDATE 101, UPDATE 102, has_more), evaluated at at_height=101.
p1 = h.find_case("d25m-b-t2-next-cursor-bad-last-block-hash-refuse")
assert [u["block_height"] for u in p1["inputs"]["page"]["updates"]] == [101, 102] and p1["inputs"]["page"]["has_more"]
assert p1["inputs"]["page"]["registration"] == p2["inputs"]["page"]["registration"]
admitted = []
for es, wv, tvv in itertools.product((1, 2), (True, False), (True, False)):
    c = copy.deepcopy(p1)
    c["inputs"]["at_height"] = 101
    nc = copy.deepcopy(pub_cursor)
    nc.update(entries_seen=es, writer_verified=wv, tip_value_validated=tvv)
    c["inputs"]["page"]["next_cursor"] = nc
    if h.run_case(c) == ("ADMIT", None):
        admitted.append((es, wv, tvv))
h.check(admitted == [(1, True, False)], "DEMONSTRATION",
        f"reference Page 1 at at_height=101 admits only next_cursor (entries_seen, writer_verified, tip_value_validated) = {admitted}")
h.check((2, True, True) not in admitted, "DEMONSTRATION",
        "the cursor (2, True, True) fed by the published continuation vectors is unreachable")

for cid in P2_IDS:
    case = h.find_case(cid)
    assert case["inputs"]["at_height"] == 101 and case["inputs"]["expected_cursor"]["entries_seen"] == 2
    want = (case["expected_verdict"], case["expected_refusal"])
    fixed = copy.deepcopy(case)
    fixed["inputs"]["expected_cursor"].update(entries_seen=1, tip_value_validated=False)
    h.check(h.run_case(case) == want and h.run_case(fixed) == want, "CONTROL",
            f"{cid}: published and reachable cursor both give {want}")

h.done("N-S2-01")
