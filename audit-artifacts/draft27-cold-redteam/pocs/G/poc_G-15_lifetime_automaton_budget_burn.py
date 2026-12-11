#!/usr/bin/env python3
"""G-15 PoC — the MAX_AUTOMATON_STEPS = 1024 budget is LIFETIME ([h_bind, eval_h], SPEC-04:258), while the
per-binding 16-abort cap that is supposed to stop budget exhaustion resets on every promotion (SPEC-04:242).
A temporary controller of the active owner key (thief / seller of an agent identity / interim operator)
runs 33 cycles of {15 consented 0x13 proposals each self-cancelled by 0x10 one block later, + 1 promoting 0x13
to a fresh controller-owned name with same-height Step-3 activation}.  That is 32 state-mutating steps per
cycle (measured), ~192 blocks per cycle (~6.3k blocks, ~44 days, ~1.6k ordinary transactions).

Result at the DEFAULT budget (no knob): every evaluation at or after the 33rd cycle fails closed
ORIGIN_STATUS_INCOMPLETE for ever, and a later dual_party_delayed 0x0c rescue cannot fix it (the automaton
replays from h_bind and dies before reaching the rescue).  SPEC-04:242 claims the opposite: the cap means
"a compromised hot B_1 key can NEVER exhaust MAX_AUTOMATON_STEPS = 1024 ... or brick 0x0c emergency recovery".
Code: tools/seallink_verifier.py:8900 (state_steps_used initialised once), :9441-9445 (lifetime check),
:9266 / :8383 (rebind_attempts_on_active reset on every promotion), :8994 / :9390 (16-cap per binding).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402
import _g15_gen as G  # noqa: E402

H = U.H


def main() -> None:
    r = H.Result("G-15")
    c32, i32 = G.build(32)
    r.check("control: 32 cycles (1024 steps) at default budget -> still admitted", U.run(c32), ("ADMIT_AUTONOMOUS", None))
    c33, i33 = G.build(33)
    r.check("33 cycles at DEFAULT budget -> identity bricked", U.run(c33), ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"))
    hist = i33["cycle_end_heights"][30]
    st_h, err_h = U.origin_state(c33, at_height=hist)
    r.check(f"historical evaluation before exhaustion (at_height={hist}) still works", (err_h, st_h and st_h["capacity"]), (None, "autonomous"))
    c1r, i1r = G.build(1, court_rescue=True)
    st1r, err1r = U.origin_state(c1r)
    r.check("control: the same court 0x0c rescue works when the budget is not exhausted",
            (err1r, st1r and st1r["binding"]["name"]), (None, i1r["rescue_name"]))
    cr, ir = G.build(33, court_rescue=True)
    r.check("victim's court 0x0c rescue AFTER the burn cannot repair it", U.run(cr), ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"))
    r.note(f"active binding at the end of the burn: {i33['active']} (seq {i33['seq']}); tip={c33['inputs']['chain']['tip_height']}")
    r.finish("CLASS I MEDIUM CONFIRMED")


if __name__ == "__main__":
    main()
