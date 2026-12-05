"""E3-F6: external CAS witness head ahead of the local store.
SPEC-06 §6 item 4 (continuity precedence) and RUNNERS §2.2 write_race "drift" both yield JOURNAL_LOST for a witness
(pos, commitment) disagreement; only SPEC-06 §6 item 2's "advanced the head concurrently" yields JOURNAL_FENCED.
The vectors split on whether the witness is the external CAS object or the local witness fields."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, quote, finish, run


def main():
    cs = security_cases()
    a = cs['d19-mc1-cas-ew-pos-ahead']
    b = cs['d19-mc1-jcf-noew-pos-mismatch']
    ia, ib = a['inputs'], b['inputs']
    la = len(ia.get('initial_entries', [])); lb = len(ib.get('initial_entries', []))
    print(f"d19-mc1-cas-ew-pos-ahead: local pos={la} external_witness.pos={ia['external_witness']['pos']} "
          f"active_write_token={ia['external_witness']['active_write_token']} -> {a['expected_verdict']}/{a['expected_refusal']}")
    print(f"d19-mc1-jcf-noew-pos-mismatch: local pos={lb} external_witness={ib.get('external_witness')} witness_pos={ib['witness_pos']} "
          f"-> {b['expected_verdict']}/{b['expected_refusal']}")
    print('Normative text:')
    quote('spec/SPEC-06-grants-and-delegation.md', 213, 'refusing **`JOURNAL_FENCED`** if another replica holds a newer `write_token` or advanced the head concurrently')
    quote('spec/SPEC-06-grants-and-delegation.md', 214, 'Check continuity -> validate wire bytes -> durably stage local entry')
    quote('spec/SPEC-06-grants-and-delegation.md', 215, '(4) `store.pos == witness.pos` and equal commitment (`Intact`), or `store.pos == witness.pos + 1` with matching `prev_commitment` (`Pending` completion), else `JOURNAL_LOST`')
    quote('vectors/RUNNERS.md', 110, '`"drift"`: external CAS witness head disagrees with the local expected `(pos, commitment)` -> **`JOURNAL_LOST`**')
    # Text-literal derivation (continuity runs first per item 3; item 4 compares store.pos with witness.pos):
    def item4(store, wit):
        return 'ADMIT' if store == wit or store == wit + 1 else 'JOURNAL_LOST'
    da = item4(la, ia['external_witness']['pos'])
    db = item4(lb, ib['witness_pos'])
    print(f'  item-4 derivation: ew-pos-ahead -> {da} (vector {a["expected_refusal"]}); noew-pos-mismatch -> {db} (vector {b["expected_refusal"]})')
    finish(da == 'JOURNAL_LOST' and a['expected_refusal'] == 'JOURNAL_FENCED' and b['expected_refusal'] == 'JOURNAL_LOST',
           'external-witness-ahead expects JOURNAL_FENCED while SPEC-06 §6(4) and RUNNERS write_race "drift" give JOURNAL_LOST; no text distinguishes external vs local witness')


run(main)
