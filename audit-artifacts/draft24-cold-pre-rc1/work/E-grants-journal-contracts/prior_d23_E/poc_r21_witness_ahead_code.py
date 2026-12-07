"""Re-check of draft.21 MEDIUM E3-06 / M-14 (external CAS witness ahead of the local store: JOURNAL_FENCED vs JOURNAL_LOST).

draft.21: SPEC-06 §6(4) and RUNNERS write_race "drift" gave JOURNAL_LOST, the vector d19-mc1-cas-ew-pos-ahead expected
JOURNAL_FENCED.  draft.22 (D22-FIX-11) claims the text now says FENCED for an external CAS witness ahead (even same token).
Derives both journal_cas_fence probes from the draft.22 text.  CONFIRMED = conflict persists; NOT-CONFIRMED = fixed.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run

S6 = 'spec/SPEC-06-grants-and-delegation.md'
R = 'vectors/RUNNERS.md'


def item4(store, ext_pos, witness_pos):
    """SPEC-06 §6(4) item (4): external CAS witness strictly ahead -> FENCED; else Intact/Pending against the witness, else LOST."""
    if ext_pos is not None and ext_pos > store:
        return 'JOURNAL_FENCED'
    w = ext_pos if ext_pos is not None else witness_pos
    return 'ADMIT' if store == w or store == w + 1 else 'JOURNAL_LOST'


def main():
    print('Normative text (draft.22):')
    quote(S6, "refusing **`JOURNAL_FENCED`** if another replica holds a newer `write_token` OR if the external CAS witness's `pos` has already advanced ahead of local `store.pos` during `append` (concurrent replica advance, even under the same `write_token`")
    quote(S6, '(4) on external CAS witness checks, if the external CAS witness `pos` is strictly ahead of local `store.pos` (concurrent replica advance) -> `JOURNAL_FENCED`')
    quote(R, 'external CAS witness ahead of local `store.pos` during `append` (concurrent replica advance, even with identical `write_token`) -> **`JOURNAL_FENCED`**')
    quote(R, '`"drift"`: local continuity / commitment mismatch detected by `check_continuity()` or non-CAS witness disagreement -> **`JOURNAL_LOST`**')
    cs = security_cases()
    a, b = cs['d19-mc1-cas-ew-pos-ahead'], cs['d19-mc1-jcf-noew-pos-mismatch']
    ia, ib = a['inputs'], b['inputs']
    da = item4(len(ia.get('initial_entries') or []), ia['external_witness']['pos'], None)
    db = item4(len(ib.get('initial_entries') or []), None, ib['witness_pos'])
    print(f"  d19-mc1-cas-ew-pos-ahead : store.pos={len(ia.get('initial_entries') or [])} external_witness.pos={ia['external_witness']['pos']} "
          f"token={ia['external_witness']['active_write_token']} -> text {da}, vector {a['expected_refusal']}")
    print(f"  d19-mc1-jcf-noew-pos-mismatch: store.pos={len(ib.get('initial_entries') or [])} external_witness=None witness_pos={ib['witness_pos']} "
          f"-> text {db}, vector {b['expected_refusal']}")
    ok = da == a['expected_refusal'] and db == b['expected_refusal']
    finish(not ok, 'conflict persists' if not ok else
           'draft.22 SPEC-06 §6(2)/(4) and RUNNERS write_race now distinguish external-CAS-ahead (FENCED) from non-CAS drift (LOST); both probes derive (M-14 fixed)')


run(main)
