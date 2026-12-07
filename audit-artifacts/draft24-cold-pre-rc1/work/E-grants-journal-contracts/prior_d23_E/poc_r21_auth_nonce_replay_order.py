"""Re-check of draft.21 MEDIUM E3-05 / M-13 (replayed auth nonce: INVOKE_REPLAY vs AUTH_CHALLENGE_INVALID) on draft.22.

draft.21: RUNNERS §3.3 placed a separate nonce anti-replay stage (INVOKE_REPLAY) AFTER expiry, SPEC-03 §5 and the vector used
AUTH_CHALLENGE_INVALID before expiry.  CONFIRMED = conflict still present; NOT-CONFIRMED = fixed.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, matrix_cases, quote, line, find, finish, run

CID = 'd14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay'
S3 = 'spec/SPEC-03-identity-and-custody.md'
R = 'vectors/RUNNERS.md'


def main():
    print('Normative text (draft.22):')
    quote(S3, 'evaluated strictly BEFORE `[issued_at, expires_at)` expiry so unknown or already-used auth nonces deterministically refuse **`AUTH_CHALLENGE_INVALID`**, NOT `INVOKE_REPLAY`')
    quote(S3, 'unknown, cross-purpose, or mismatched `nonce`, or `expires_at <= issued_at`, MUST refuse **`AUTH_CHALLENGE_INVALID`**')
    n = quote(R, 'unknown or already-used `purpose`-scoped nonce / `expires_at > issued_at` (`AUTH_CHALLENGE_INVALID`, BEFORE expiry)')
    row = line(R, n)
    seg = row.split('**`verify_auth_challenge` / `verify_auth_upgrade`')[1].split('|')[1] if '**`verify_auth_challenge`' in row else row
    print('  RUNNERS §3.3 auth row still contains an INVOKE_REPLAY stage:', 'INVOKE_REPLAY' in seg)
    c = security_cases()[CID]
    st = c['inputs']['steps']
    for s in st:
        u = (s.get('upgrade') or {}).get('payload') or {}
        ch = s.get('chain') or {}
        print(f'  step {s["kind"]}:{s["label"]} nonce={u.get("nonce", "")[:12]} iat={u.get("issued_at")} exp={u.get("expires_at")} now={ch.get("now")} '
              f'want={s.get("want_verdict")}/{s.get("want_refusal")} entries_delta={s.get("expect_entries_delta")}')
    replay = [s for s in st if s.get('kind') == 'auth_upgrade' and s.get('want_verdict') == 'REFUSE']
    want = {s.get('want_refusal') for s in replay}
    other = []
    for cid, cc in security_cases().items():
        if cc['runner'] in ('auth_challenge', 'auth_upgrade') and cc['expected_refusal'] == 'INVOKE_REPLAY':
            other.append(cid)
        for s in (cc['inputs'].get('steps') or []) if cc['runner'] == 'multi_step_journal' else []:
            if s.get('kind') in ('auth_challenge', 'auth_upgrade') and s.get('want_refusal') == 'INVOKE_REPLAY':
                other.append(cid + '/' + s['label'])
    other += ['matrix:' + m['code'] for m in matrix_cases() if m.get('runner') in ('auth_challenge', 'auth_upgrade') and m['code'] == 'INVOKE_REPLAY']
    print('  replay step refusal(s):', want, '| auth vectors expecting INVOKE_REPLAY anywhere:', other or 'none')
    conflict = ('INVOKE_REPLAY' in seg) or bool(other) or want != {'AUTH_CHALLENGE_INVALID'}
    finish(conflict, 'conflict persists' if conflict else
           'SPEC-03 §5 and RUNNERS §3.3 now both put reused/unknown nonces at AUTH_CHALLENGE_INVALID before expiry; no auth vector expects INVOKE_REPLAY (M-13 fixed)')


run(main)
