"""E-04 (liveness): the reference refuses a ZERO-amount reservation whenever an account ceiling is 0
(`if ceiling == 0 or used + reserve_amt > ceiling` - tools/seallink_verifier.py:16860, bearer :19648/:19681),
a rule stated nowhere in the corpus. Consequence: an emergency `agent/session` `op = "halt"` (registry reserve 0/0)
is refused QUOTA_EXCEEDED on a grant whose `starts`/`seconds` ceilings are "0" (Uint64Str allows "0"), and on a
delegating root whose `delegate.pools` absorb the whole cap (direct `own` ceiling max(0, root_cap - pool_max) = 0).

Text: SPEC-06:69 "verifies every quota ... (QUOTA_EXCEEDED)" with exact-integer `used + reserve <= ceiling` semantics
("caps direct own usage at max(0, root_cap - pool_max) so direct + delegated_rows <= root_cap"); registry/constraints.json
halt reserve 0; PROFILE-agent-v1:106 "emergency halt is never bricked when ... start quotas are already exhausted".

Drive: published d24-fix12-f42-12a fixture with the grant capability quotas set to max "0" (narrower than the clause),
one `halt` step wanting ADMIT (0 + 0 <= 0). Control: same fixture with max "1"/"100" -> halt ADMIT.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e24common import agent_session_fixture, agent_session_steps, finish, make_case, quote, read, ref_modules, run, run_case  # noqa: E402

RES = "station:id/station-a:slot1"


def case_for(dur_max: str, starts_max: str, want: tuple[str, str | None]) -> dict:
    _, rm, sl, _ = ref_modules()
    q = [{"kind": "seallink/duration", "max": dur_max, "resource": RES, "unit": "seconds", "window": "term"},
         {"kind": "seallink/count", "max": starts_max, "resource": RES, "unit": "starts", "window": "term"}]
    fx = agent_session_fixture(q)
    steps = agent_session_steps(fx, [("halt", {"op": "halt", "session_slot": "slot1"}, want[0], want[1])], f"e04-{dur_max}-{starts_max}")
    return make_case(f"e04-{dur_max}-{starts_max}", "multi_step_journal",
                     {"journal": {"chain_scope": ["main", rm.GENESIS_MAIN], "journal_id": sl.sha256(f"e04-{dur_max}-{starts_max}".encode()).hex()},
                      "steps": steps})


def main() -> None:
    print("Normative text (draft.24):")
    t1 = quote("profiles/PROFILE-agent-v1.md", "so emergency `halt` is never bricked when `max_wall_sec` is omitted or `\"1\"` and wall-clock or start quotas are already exhausted")
    t2 = quote("spec/SPEC-06-grants-and-delegation.md", "caps direct `own` usage at `max(0, root_cap - pool_max)`")
    corpus = "".join(read(p) for p in ("spec/SPEC-06-grants-and-delegation.md", "vectors/RUNNERS.md", "registry/constraints.json",
                                        "profiles/PROFILE-agent-v1.md", "spec/SPEC-01-wire-and-crypto.md"))
    zero_rule = any(s in corpus for s in ("ceiling == 0", "ceiling of 0", "zero ceiling", "max == \"0\""))
    print(f"  any corpus statement that a 0 ceiling refuses a 0-amount reservation: {zero_rule}")
    v_zero = run_case(case_for("0", "0", ("ADMIT", None)))
    v_zero_ref = run_case(case_for("0", "0", ("REFUSE", "QUOTA_EXCEEDED")))
    v_ctl = run_case(case_for("100", "1", ("ADMIT", None)))
    print(f"\n  grant quotas seconds max '0', starts max '0'; halt wanting ADMIT          -> reference {v_zero}")
    print(f"  same copy; halt wanting REFUSE QUOTA_EXCEEDED (what the reference does) -> reference {v_zero_ref}")
    print(f"  control: seconds max '100', starts max '1'; halt wanting ADMIT         -> reference {v_ctl}")
    ok = t1 and t2 and not zero_rule and v_zero[0] == "REFUSE" and v_zero_ref == ("ADMIT", None) and v_ctl == ("ADMIT", None)
    finish(ok, "a 0-amount halt reservation against a 0 ceiling is refused QUOTA_EXCEEDED by an unstated `ceiling == 0` rule; "
               "the text (used + 0 <= 0) and PROFILE-agent-v1:106 ('never bricked') admit it" if ok else "not reproduced")


run(main)
