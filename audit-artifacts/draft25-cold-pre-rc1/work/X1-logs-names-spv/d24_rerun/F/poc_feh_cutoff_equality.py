"""F-01 PoC: canonical row d11-0x13-first-error-height-at-exact-deadline-isolated-admit (NDJSON row 1075,
vectors/security-conformance.json:770) ADMITs with first_error_height == h_13 + D, but draft.24 rewrote
SPEC-04:265 to require a superseded B_1 to satisfy STRICT `first_error_height > cutoff` (cutoff = h_13 + D).

Run from the repo root:  <venv-python> -P -s audit-artifacts/draft24-cold-pre-rc1/work/F-identity-origin-names/poc_feh_cutoff_equality.py
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fcommon as F  # noqa: E402

CID = 'd11-0x13-first-error-height-at-exact-deadline-isolated-admit'
try:
    spec24 = open('spec/SPEC-04-origin-and-guardianship.md', encoding='utf-8').read().split('\n')
    l265 = spec24[264]
    text24_strict = 'requiring superseded `B_1` to satisfy strict `first_error_height > cutoff`' in l265
    spec23 = subprocess.run(['git', 'show', '945e99c:spec/SPEC-04-origin-and-guardianship.md'], capture_output=True,
                            text=True, check=True).stdout
    text23_lt = 'requiring superseded `B_1` to be complete strictly `< cutoff`' in spec23
    print('SPEC-04:265 (draft.24) says strict first_error_height > cutoff :', text24_strict)
    print('SPEC-04:264 (draft.23) said complete strictly < cutoff         :', text23_lt)

    base = F.case(CID)
    names = base['inputs']['chain']['names']
    b1 = names['id/alice-v1']
    h13 = [u['confirmed_height'] for u in b1['updates'] if (u.get('opreturn_hex') or '').startswith('6a05534c4e4b13')][0]
    delay = 144
    cutoff = h13 + delay
    print('h_13 =', h13, 'D =', delay, 'cutoff =', cutoff, 'fixture first_error_height =', b1['first_error_height'],
          'history_truncated =', b1['history_truncated'])
    print('expected (vector):', F.expected(base))
    got = {}
    for feh in (cutoff - 1, cutoff, cutoff + 1):
        c = F.case(CID)
        c['inputs']['chain']['names']['id/alice-v1']['first_error_height'] = feh
        got[feh] = F.run(c)
        print('  reference with first_error_height=%d (%s cutoff) -> %s' % (feh, {cutoff - 1: '<', cutoff: '==', cutoff + 1: '>'}[feh], got[feh]))
    published = F.run(F.case(CID))
    print('  reference on published fixture -> %s' % (published,))
    # Text-derived (draft.24): equality violates the strict '>' rule -> ORIGIN_STATUS_INCOMPLETE (both clean-room peers).
    confirmed = (
        text24_strict and text23_lt
        and b1['first_error_height'] == cutoff
        and published == ('ADMIT_AUTONOMOUS', None)
        and got[cutoff] == ('ADMIT_AUTONOMOUS', None)
        and got[cutoff - 1] == ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE')
        and got[cutoff + 1] == ('ADMIT_AUTONOMOUS', None)
    )
    F.finish(confirmed, 'reference/canonical row applies first_error_height >= h_13+D (draft.23 rule) and ADMITs the '
             'equality case, while draft.24 SPEC-04:265 requires strict first_error_height > cutoff -> text-derived '
             'REFUSE ORIGIN_STATUS_INCOMPLETE' if confirmed else 'boundary behaviour differs from the claim')
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    print('RESULT: ERROR', type(e).__name__, e)
    sys.exit(2)
