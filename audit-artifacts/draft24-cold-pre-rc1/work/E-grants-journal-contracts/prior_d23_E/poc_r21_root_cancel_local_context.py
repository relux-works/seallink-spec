"""Re-check of draft.21 BLOCKER E3-02 / BLK-4 (root-cancel ADMIT without local_host_id / pending_override) on draft.22.

draft.21: d21-fix19-root-cancel-admit carried only chain/statement/trust_root_pin, so the fail-closed SPEC-03 §6(3) text
(subject.host_id == local_host_id, subject.override_id == pending_override.override_id) gave REFUSE while the vector said ADMIT;
the six override-cancel vectors used an undocumented `expected_host_id` input.
draft.22 (D22-FIX-08/-17) claims explicit local_host_id/pending_override inputs. This PoC re-derives every root-cancel vector
with the text-literal fail-closed checks.  CONFIRMED = the draft.21 defect still reproduces; NOT-CONFIRMED = fixed.
(The separate question of how an INCOMPLETE pending_override record is treated is poc_pending_override_shape.py.)
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, line, find, finish, run

S3 = 'spec/SPEC-03-identity-and-custody.md'
R = 'vectors/RUNNERS.md'


def main():
    print('Normative text (draft.22):')
    quote(S3, '`subject.host_id == local_host_id`, and `subject.override_id == pending_override.override_id`, failing closed **`DEVICE_UNAUTHORIZED`**')
    quote(S3, 'or omitted/mismatched `local_host_id` (`subject.host_id != local_host_id`)')
    quote(S3, '**`MANIFEST_MISMATCH`** on omitted or mismatched `pending_override`')
    row = line(R, find(R, '| `statement` | Security |'))
    print('  RUNNERS §4.2 statement row lists local_host_id:', '`local_host_id`' in row, '| pending_override:', '`pending_override`' in row,
          '| expected_host_id:', '`expected_host_id`' in row)
    cs = security_cases()
    rc = {cid: c for cid, c in cs.items() if c['runner'] == 'statement'
          and c['inputs']['statement']['payload'].get('statement_kind') == 'root-cancel'}
    used_expected = sum('expected_host_id' in c['inputs'] for c in cs.values())
    print(f'root-cancel statement vectors: {len(rc)}; vectors still using undocumented expected_host_id: {used_expected}')
    bad = []
    for cid, c in rc.items():
        i = c['inputs']
        subj = i['statement']['payload']['subject']
        has_ctx = 'local_host_id' in i and 'pending_override' in i
        print(f'  {cid}: local_host_id={i.get("local_host_id")!r} pending_override={"yes" if "pending_override" in i else "no"} '
              f'device_proof={"yes" if "device_proof" in i else "no"} -> {c["expected_verdict"]}/{c["expected_refusal"]}')
        if c['expected_verdict'] == 'ADMIT' and (not has_ctx or subj['host_id'] != i.get('local_host_id')
                                                 or subj['override_id'] != (i.get('pending_override') or {}).get('override_id')):
            bad.append(cid)
    adm = rc['d21-fix19-root-cancel-admit']['inputs']
    print('d21-fix19-root-cancel-admit now carries:', sorted(adm))
    finish(bool(bad) or used_expected > 0 or '`local_host_id`' not in row,
           ('root-cancel ADMIT vectors without matching local context: %s' % bad) if bad else
           'every root-cancel ADMIT vector now carries a matching local_host_id + pending_override; expected_host_id unused; RUNNERS documents both inputs (BLK-4 fixed)')


run(main)
