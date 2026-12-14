"""H-S3-07 — Badge II, tier-2: a `0x13` proposed while an earlier `0x0c` recovery is pending is silently dropped by the reference; the rulebook's inertness filter does not cover it.

Statement. SPEC-04 §6.1(2) defines the complete, ordered on-chain inertness
filter (i)-(vi) for `0x13` frames. None of its conditions refers to an open
`0x0c` `pending_rec`; condition (ii) lists `awaiting_activation == true` but not
a pending recovery, and the §6.1(3) scheduler exclusion names only "overlapping
`0x13` while `pending_reb` is open". §6.1(2) item 2 then says that a frame that
passes the filter, is not cancelled and is not intercepted is evaluated at
maturity and "unconditionally promote[d]" if the `B_2` invariant holds, and
§6.1(2) says both bindings "ALWAYS refuse `RECOVERY_FORBIDDEN`" during
`[h_13, h_13 + D)`. Only the same-block case is ordered by text (§6.1(3) Phase 4:
"same-block `0x0c` beats `0x13`"). The reference drops any `0x13` while
`pending_rec` is open (scheduler gate and `precond_ok`), even after that
recovery later aborts. Input: published vector
`d11-0x13-0x0c-same-block-phase4-wins-no-burn` with the `0x0c` moved 11 blocks
earlier (749589, one block before its target's FIRSTUPDATE, so it aborts as
`aborted_rec_invalid` at 749733) while the otherwise valid `0x13` stays at
749600 (D = 144). The reference keeps `B_1` and admits it inside the `0x13`
window (at_height 749740) and at tip; a clean-room verifier following
§6.1(2) literally refuses `RECOVERY_FORBIDDEN` in the window and, after
maturity at 749744, promotes `B_2` (awaiting activation), refusing `B_1` with
`ORIGIN_BINDING_INVALID`. The reference's single-pending-transition reading
is sensible and matches the Phase-4 same-block rule, but no text states it and
no vector pins it: an observable verdict divergence (tier-2). No third-party
authority gain: the dropped proposal is the B_1 owner's own.

Rulebook citations:
- spec/SPEC-04-origin-and-guardianship.md:243 — "a `0x13` frame is **completely inert on chain** for ALL verifiers ... if ANY of the following hold"
- spec/SPEC-04-origin-and-guardianship.md:245 — (ii) ends "OR `awaiting_activation == true`" (no pending-recovery condition)
- spec/SPEC-04-origin-and-guardianship.md:250 — "When a `0x13` frame passes the on-chain inertness filter and neither `B_1` nor `b2_reg` confirms ... `0x10(cand_id)` (nor does a `0x0c` intercept it) ..."
- spec/SPEC-04-origin-and-guardianship.md:252 — "**If the purely on-chain `B_2` invariant holds** -> **unconditionally promote**"
- spec/SPEC-04-origin-and-guardianship.md:258 — "During `[h_13, h_13 + D)`, both `B_1` and `b2_reg` **ALWAYS refuse `RECOVERY_FORBIDDEN`**"
- spec/SPEC-04-origin-and-guardianship.md:260 — scheduler excludes only "overlapping `0x13` while `pending_reb` is open"
- spec/SPEC-04-origin-and-guardianship.md:265 — "same-block `0x0c` beats `0x13`" (same block only)
Code citations:
- tools/seallink_verifier.py:9438-9444 (0x13 heights scheduled only when `pending_rec is None`)
- tools/seallink_verifier.py:9830-9842 (`precond_ok` requires `pending_rec is None`; otherwise "rejected")
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

SPEC4 = "spec/SPEC-04-origin-and-guardianship.md"
h.assert_text(SPEC4, 243, "a `0x13` frame is **completely inert on chain** for ALL verifiers")
h.assert_text(SPEC4, 245, "OR `awaiting_activation == true` (forbidding any chained")
h.assert_text(SPEC4, 250, "When a `0x13` frame passes the on-chain inertness filter and neither `B_1` nor `b2_reg` confirms an owner-authored `0x10(cand_id)` (nor does a `0x0c` intercept it) strictly before `h_13 + delay_blocks`")
h.assert_text(SPEC4, 252, "**If the purely on-chain `B_2` invariant holds** -> **unconditionally promote**")
h.assert_text(SPEC4, 258, "During `[h_13, h_13 + D)`, both `B_1` and `b2_reg` **ALWAYS refuse `RECOVERY_FORBIDDEN`**")
h.assert_text(SPEC4, 260, "overlapping `0x13` while `pending_reb` is open")
h.assert_text(SPEC4, 265, "processing `0x0c` **strictly before** `0x13` (so same-block `0x0c` beats `0x13` without `recovery_burned`")

PUB = "d11-0x13-0x0c-same-block-phase4-wins-no-burn"
base = h.find_case(PUB)
ch0 = base["inputs"]["chain"]
rec_txid = next(t for t in ch0["txs"] if t.startswith("ddcbf81f"))
h.check(ch0["txs"][rec_txid]["confirmed_height"] == 749600 and ch0["names"]["id/alice-rec"]["updates"][0]["confirmed_height"] == 749590
        and any(u["confirmed_height"] == 749600 and u["txid"].startswith("5a16a70f") for u in ch0["names"]["id/alice-v1"]["updates"]),
        "SETUP", "published vector: 0x0c (target FIRSTUPDATE 749590) and 0x13 on id/alice-v1 both at 749600, delays 144")


def strip(case):
    for k in [k for k in case["inputs"] if k.startswith("expect")]:
        case["inputs"].pop(k)
    return case


early = strip(copy.deepcopy(base))
ch = early["inputs"]["chain"]
ch["blocks"]["cd" * 32] = 749589
ch["txs"][rec_txid]["block_hash"] = "cd" * 32
ch["txs"][rec_txid]["confirmed_height"] = 749589


def run(case, at=None, **expect):
    c = copy.deepcopy(case)
    if at is not None:
        c["inputs"]["at_height"] = at
    c["inputs"].update(expect)
    return h.run_case(c)


got_rec = run(early, expect_recovery_outcome="aborted_rec_invalid", expect_active_name="id/alice-v1")
h.check(got_rec == ("ADMIT_AUTONOMOUS", None), "SETUP", "the moved 0x0c opens at 749589 and aborts at maturity (aborted_rec_invalid); B_1 is active at tip")
got_rb = run(early, expect_rebind_outcome="rejected")
h.check(got_rb == ("REFUSE", "REBIND_OUTCOME_MISMATCH:None"), "SETUP",
        "the reference records no event at all for the 0x13 at 749600 (dropped before scheduling)")

in_window = run(early, at=749740)
h.check(in_window == ("ADMIT_AUTONOMOUS", None), "DEMONSTRATION",
        f"at_height 749740 (inside [h_13, h_13+D) = [749600, 749744), after the 0x0c aborted) -> {in_window}; "
        "SPEC-04:258 requires RECOVERY_FORBIDDEN for B_1 while the unfiltered 0x13 is pending")
at_tip = run(early)
h.check(at_tip == ("ADMIT_AUTONOMOUS", None), "DEMONSTRATION",
        f"tip 749900 (after 0x13 maturity 749744) -> {at_tip}; SPEC-04:250/252 promote B_2 (awaiting activation), "
        "so B_1 would refuse ORIGIN_BINDING_INVALID")

no_rec = strip(copy.deepcopy(base))
ch_n = no_rec["inputs"]["chain"]
seal = no_rec["inputs"]["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
ch_n["txs"][seal["txid"]]["outputs"][str(seal["vout"])].pop("spent_by_txid")
del ch_n["txs"][rec_txid]
ctrl_win = run(no_rec, at=749740)
ctrl_tip = run(no_rec)
h.check(ctrl_win == ("REFUSE", "RECOVERY_FORBIDDEN") and ctrl_tip == ("REFUSE", "ORIGIN_BINDING_INVALID"), "CONTROL",
        f"same 0x13 without any recovery: window -> {ctrl_win}, tip -> {ctrl_tip} (passes the filter and promotes B_2, SPEC-04:250/258)")

pub = h.run_case(base)
h.check(pub == ("ADMIT_AUTONOMOUS", None), "CONTROL",
        f"published same-block vector (0x0c beats 0x13, SPEC-04:265) -> {pub}")

h.done("H-S3-07")
