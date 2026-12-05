"""E3-F5: ordering/code conflict for a replayed auth nonce.
SPEC-03 §5 folds "unknown/reused nonce" into the record-equality check (AUTH_CHALLENGE_INVALID, before expiry);
RUNNERS §3.3 places a separate "nonce anti-replay (INVOKE_REPLAY)" stage AFTER [issued_at, expires_at) and FIDO2.
Vector d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay (step au-nonce-replay-refuse) distinguishes them."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, quote, finish, run

CID = 'd14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay'


def main():
    c = security_cases()[CID]
    st = c['inputs']['steps']
    for s in st:
        n = (s.get('upgrade') or {}).get('payload', {}).get('nonce', '')
        print(f'  step {s["kind"]}:{s["label"]} nonce={n[:12]} want={s.get("want_verdict")}/{s.get("want_refusal")} entries_delta={s.get("expect_entries_delta")}')
    first, replay = st[0], st[2]
    same = first['upgrade']['payload']['nonce'] == replay['upgrade']['payload']['nonce'] and first['upgrade'] == replay['upgrade']
    print('  replayed upgrade identical to the admitted one:', same)
    print('Normative text:')
    quote('spec/SPEC-03-identity-and-custody.md', 178, '(`AUTH_CHALLENGE_INVALID` on any mismatch or unknown/reused nonce)')
    quote('spec/SPEC-03-identity-and-custody.md', 181, 'unknown, cross-purpose, or mismatched `nonce`, or `expires_at <= issued_at`, MUST refuse **`AUTH_CHALLENGE_INVALID`**, symmetric with `auth-challenge/1`')
    quote('vectors/RUNNERS.md', 161, '`[issued_at, expires_at)` (`AUTH_CHALLENGE_EXPIRED`) -> FIDO2 `expected_rp_id` OR exact host match (`AUTH_CHALLENGE_INVALID`) & `expected_hosts` (`WIRE_SIGNATURE`) -> nonce anti-replay (`INVOKE_REPLAY`)')
    quote('vectors/RUNNERS.md', 155, 'the owning `spec/SPEC-*.md` and `profiles/PROFILE-*.md` sections are authoritative over this summary table')
    spec_code = 'AUTH_CHALLENGE_INVALID'
    runners_code = 'INVOKE_REPLAY'
    want = replay.get('want_refusal')
    print(f'  SPEC-03 reading -> {spec_code}; RUNNERS §3.3 reading -> {runners_code}; vector -> {want}')
    finish(same and want == spec_code and want != runners_code,
           'RUNNERS §3.3 auth pipeline maps a replayed nonce to INVOKE_REPLAY (after expiry); SPEC-03 §5 and the vector use AUTH_CHALLENGE_INVALID')


run(main)
