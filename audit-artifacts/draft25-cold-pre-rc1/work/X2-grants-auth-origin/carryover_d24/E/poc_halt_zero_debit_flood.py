"""E-03: the F-42 "zero-debit journal flooding" closure is partial - checkpoint is now metered, but `op = "halt"`
still debits 0 starts AND 0 duration, so a grantee can append an unbounded number of `reservation` entries
(and external-CAS witness advances) under a capability whose mandatory `starts` quota is already exhausted.

PROFILE-agent-v1:106: "... reserve `1` unit ... (metering `checkpoint` to prevent zero-debit journal flooding,
`D24-FIX-12` / `F-42`); emergency `agent/session` with `op = "halt"` reserves **`0`** units on BOTH ...".

Drive: published d24-fix12-f42-12a fixture (grant: duration 100 s, starts 2) as a multi_step_journal case:
start(100 s) + checkpoint(max_wall_sec "0") exhaust `starts` 2/2; a 2nd checkpoint refuses QUOTA_EXCEEDED (control);
then N = 40 halts with fresh nonces each ADMIT and each appends exactly one journal entry (expect_entries_delta = 1).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e24common import agent_session_fixture, agent_session_steps, finish, make_case, quote, ref_modules, run, run_case  # noqa: E402

N = 40


def main() -> None:
    print("Normative text (draft.24):")
    t = quote("profiles/PROFILE-agent-v1.md", "metering `checkpoint` to prevent zero-debit journal flooding")
    quote("registry/constraints.json", "0 if (action == 'agent/session' and unit == 'starts' and arguments.get('op') == 'halt') else 1")
    _, rm, sl, _ = ref_modules()
    fx = agent_session_fixture()
    specs = [("start", {"max_wall_sec": "100", "op": "start", "session_slot": "slot1"}, "ADMIT", None),
             ("checkpoint-1", {"max_wall_sec": "0", "op": "checkpoint", "session_slot": "slot1"}, "ADMIT", None),
             ("checkpoint-2-starts-exhausted", {"max_wall_sec": "0", "op": "checkpoint", "session_slot": "slot1"}, "REFUSE", "QUOTA_EXCEEDED")]
    specs += [(f"halt-{i}", {"op": "halt", "session_slot": "slot1"}, "ADMIT", None) for i in range(N)]
    steps = agent_session_steps(fx, specs, "e03")
    for st in steps:
        if st["label"].startswith("halt-") or st["label"] in ("start", "checkpoint-1"):
            st["expect_entries_delta"] = 1
        else:
            st["expect_entries_delta"] = 0
    case = make_case("e03-halt-flood", "multi_step_journal",
                     {"journal": {"chain_scope": ["main", rm.GENESIS_MAIN], "journal_id": sl.sha256(b"e03-halt-flood").hex()}, "steps": steps})
    v = run_case(case)
    print(f"\n  multi_step_journal: start, checkpoint (starts 2/2), checkpoint-2 REFUSE QUOTA_EXCEEDED, then {N} halts each "
          f"wanting ADMIT + exactly 1 new journal entry -> reference {v}")
    ok = t and v == ("ADMIT", None)
    finish(ok, f"after the mandatory starts quota is exhausted (checkpoint correctly refused), {N}/{N} zero-debit halts are admitted, "
               f"each appending a reservation entry: the 'zero-debit journal flooding' claimed closed by D24-FIX-12/F-42 remains "
               f"reachable through op=halt" if ok else "halt flood not reproduced")


run(main)
