#!/usr/bin/env python3
"""poc_l2_impl_identifiers_in_text.py  (slice A / fork L2, clean-room; normative text only)

Claim: draft.24 removed the implementation identifiers flagged by prior L-9 from SPEC-05 (D24-FIX-16), but the
D24-FIX-09/F-21 sentence added to SPEC-04 §6.1 item 4 defines a normative matching rule through a private helper name
(`_party_matches_actor`), and SPEC-03 §5 item 4 still defines auth-upgrade RP matching through `_rp_id_matches_service`.
Neither helper is defined anywhere in the 41-file corpus.
Run from repo root with the venv python (-P -s).  Exit 0 = confirmed, 1 = not, 2 = error.
"""
import os, re, subprocess, sys

IDS = ['_party_matches_actor', '_rp_id_matches_service', '_verify_rebound_pin', 'ignore_role_break']


def main():
    corpus = ['spec/' + f for f in sorted(os.listdir('spec'))] + ['profiles/PROFILE-agent-v1.md', 'profiles/PROFILE-artifact-v1.md',
              'profiles/PROFILE-mail-v1.md', 'vectors/RUNNERS.md', 'CONFORMANCE.md', 'OPEN-QUESTIONS.md']
    now = {i: [] for i in IDS}
    for f in corpus:
        for n, l in enumerate(open(f, encoding='utf-8'), 1):
            for i in IDS:
                if i in l:
                    now[i].append(f'{f}:{n}')
    before = {}
    for i in IDS:
        before[i] = []
        for f in corpus:
            r = subprocess.run(['git', 'show', f'945e99c:{f}'], capture_output=True, text=True)
            if r.returncode == 0 and i in r.stdout:
                before[i].append(f)
    for i in IDS:
        print(f'{i}: draft.23 files={before[i]} draft.24 lines={now[i]}')
    ok = now['_party_matches_actor'] and not before['_party_matches_actor'] and now['_rp_id_matches_service'] \
        and not now['_verify_rebound_pin'] and not now['ignore_role_break']
    if ok:
        print('RESULT: CONFIRMED - D24 added `_party_matches_actor` (SPEC-04) and kept `_rp_id_matches_service` (SPEC-03) as undefined '
              'implementation identifiers in normative rules, while fixing the SPEC-05 L-9 instances')
        return 0
    print('RESULT: NOT-CONFIRMED - identifier census differs from the claim')
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f'RESULT: NOT-CONFIRMED - error {type(e).__name__}: {e}')
        sys.exit(2)
