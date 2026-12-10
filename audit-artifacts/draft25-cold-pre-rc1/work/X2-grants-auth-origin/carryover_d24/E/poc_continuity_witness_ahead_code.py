"""E-07: `check_continuity()` (SPEC-06 §6 rule (4)(6)) must return JOURNAL_FENCED when the external CAS witness `pos`
is strictly ahead of the local store (concurrent replica advance); the reference's check_continuity() returns
JOURNAL_LOST (it has no witness-ahead branch; only `append()` has one), so every entrypoint's Step 5 reports the wrong code.

Drive: ONE mutated field of a COPY of the positive invocation case d24-fix01-agent-tool-no-resource-path-admit -
its JournalSeed gains an `external_witness` for the same journal_id/(network, genesis)/write token whose `pos` is 1
ahead of the empty store (the RUNNERS §2.2 JournalSeed ABI allows `external_witness`).
Contrast: journal_cas_fence row d19-mc1-cas-ew-pos-ahead (append path) pins JOURNAL_FENCED for the same state.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e24common import finish, quote, ref_modules, run, run_case, security_cases  # noqa: E402

BASE = "d24-fix01-agent-tool-no-resource-path-admit"


def main() -> None:
    print("Normative text (draft.24):")
    t = quote("spec/SPEC-06-grants-and-delegation.md",
              "(6) on external CAS witness checks, if the external CAS witness `pos` is strictly ahead of local `store.pos` (concurrent replica advance) -> `JOURNAL_FENCED`")
    _, rm, sl, _ = ref_modules()
    cs = security_cases()
    base = cs[BASE]
    v_base = run_case(base)
    jseed = base["inputs"]["journal"]
    jid = jseed["journal_id"]
    mut = copy.deepcopy(base)
    mut["inputs"]["journal"]["external_witness"] = {
        "journal_id": jid, "network": "main", "genesis": rm.GENESIS_MAIN, "pos": 1,
        "commitment": sl.sha256(b"e07-replica-b-entry").hex(), "active_write_token": 1,
    }
    v_mut = run_case(mut)
    ref_row = cs["d19-mc1-cas-ew-pos-ahead"]
    v_row = run_case(ref_row)
    print(f"\n  base {BASE}: reference {v_base}")
    print(f"  + external_witness.pos = 1 ahead of the empty store (same journal_id/scope/token): reference {v_mut}; text (4)(6) -> JOURNAL_FENCED")
    print(f"  journal_cas_fence d19-mc1-cas-ew-pos-ahead (append path): expected "
          f"{ref_row['expected_verdict']}/{ref_row['expected_refusal']}, reference {v_row}")
    ok = t and v_base == ("ADMIT", None) and v_mut == ("REFUSE", "JOURNAL_LOST") and v_row == ("REFUSE", "JOURNAL_FENCED")
    finish(ok, "entrypoint Step 5 (check_continuity) returns JOURNAL_LOST for an external CAS witness ahead of the store, "
               "SPEC-06 §6(4)(6) requires JOURNAL_FENCED (the append path already returns FENCED); no vector covers the entrypoint case"
               if ok else "not reproduced")


run(main)
