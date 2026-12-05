"""E3-F2: root-cancel statement ADMITs with no local_host_id and no pending_override, although SPEC-03 §6(3)
requires subject.host_id == local_host_id and subject.override_id == pending_override.override_id ("failing closed").
Also shows the runner input actually used for the local host (expected_host_id) is undocumented in RUNNERS §4.2."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, quote, line, finish, run


def main():
    cases = security_cases()
    rc = {cid: c for cid, c in cases.items()
          if c['runner'] == 'statement' and c['inputs']['statement']['payload'].get('statement_kind') == 'root-cancel'}
    print(f'root-cancel statement cases: {len(rc)}')
    for cid, c in sorted(rc.items()):
        i = c['inputs']
        print(f'  {cid}: local_host_id={i.get("local_host_id")!r} expected_host_id={i.get("expected_host_id")!r} '
              f'pending_override={"yes" if "pending_override" in i else "no"} device_proof={"yes" if "device_proof" in i else "no"} '
              f'-> {c["expected_verdict"]}/{c["expected_refusal"]}')
    tgt = cases['d21-fix19-root-cancel-admit']
    i = tgt['inputs']
    subj = i['statement']['payload']['subject']
    print('d21-fix19-root-cancel-admit subject:', json.dumps(subj))
    assert 'local_host_id' not in i and 'expected_host_id' not in i and 'pending_override' not in i
    print('Normative text:')
    quote('spec/SPEC-03-identity-and-custody.md', 196, '`subject.host_id == local_host_id`, and `subject.override_id == pending_override.override_id`, failing closed **`DEVICE_UNAUTHORIZED`**')
    quote('spec/SPEC-03-identity-and-custody.md', 196, 'or `subject.host_id != local_host_id`')
    quote('spec/SPEC-03-identity-and-custody.md', 196, '**`MANIFEST_MISMATCH`** on `pending_override` mismatch')
    quote('vectors/RUNNERS.md', 201, '`local_host_id`')
    r201 = line('vectors/RUNNERS.md', 201)
    used_local = sum('local_host_id' in c['inputs'] for c in cases.values())
    used_expected = sum('expected_host_id' in c['inputs'] for c in cases.values())
    print(f'  RUNNERS.md:201 documents expected_host_id: {"expected_host_id" in r201}; vectors using local_host_id={used_local}, expected_host_id={used_expected}')
    # Text-literal derivation: local_host_id is None -> subject.host_id ('id/station-a') != None -> DEVICE_UNAUTHORIZED.
    derived = ('REFUSE', 'DEVICE_UNAUTHORIZED') if subj['host_id'] != i.get('local_host_id') else ('ADMIT', None)
    vec = (tgt['expected_verdict'], tgt['expected_refusal'])
    print('  text-literal outcome:', derived, ' vector:', vec)
    finish(derived != vec and 'expected_host_id' not in r201 and used_local == 0,
           'root-cancel admitted without local_host_id/pending_override (text fails closed); expected_host_id undocumented, local_host_id unused')


run(main)
