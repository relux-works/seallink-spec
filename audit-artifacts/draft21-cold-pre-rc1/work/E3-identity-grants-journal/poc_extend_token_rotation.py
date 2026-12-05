"""E3-F1: bearer-session op="extend" token rotation (D21-FIX-24) is not specified, yet the vector requires it.
Derives the text-only outcome of security case d21-fix24-session-extend-rotated-token-superseded-refuse."""
import hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, quote, line, finish, run

CID = 'd21-fix24-session-extend-rotated-token-superseded-refuse'


def main():
    c = security_cases()[CID]
    steps = c['inputs']['steps']
    print(f'case {CID}: runner={c["runner"]} expected={c["expected_verdict"]}')
    op = [(s.get('session_open') or {}).get('payload', {}).get('op') for s in steps]
    print('  step ops:', op)
    t1 = steps[0]['bearer_token']; t2 = steps[1]['bearer_token']
    assert op[0] == 'open' and op[1] == 'extend' and t1 != t2
    print(f'  open supplies bearer_token T1={t1[:16]}..; extend supplies bearer_token T2={t2[:16]}..')
    for s in steps[2:]:
        print(f'  step {s["label"]}: token={s["token"][:16]}.. want={s["want_verdict"]}/{s["want_refusal"]}')
    assert steps[2]['token'] == t1 and steps[2]['want_refusal'] == 'SESSION_INVALID'
    assert steps[3]['token'] == t2 and steps[3]['want_verdict'] == 'ADMIT'

    print('Normative text:')
    quote('spec/SPEC-06-grants-and-delegation.md', 182, 'Optional caller-supplied `bearer_token` format (`op == "open"`')
    quote('spec/SPEC-06-grants-and-delegation.md', 187, 'mints a **32-byte CSPRNG bearer token')
    quote('spec/SPEC-06-grants-and-delegation.md', 188, 'appends an updated `session-state` entry (`op = "extend"`, `request_id`, `nonce`)')
    quote('spec/SPEC-06-grants-and-delegation.md', 188, 'Any superseded `token_sha256` MUST be permanently rejected')
    ext = line('spec/SPEC-06-grants-and-delegation.md', 188)
    # The extend rule never mints, accepts, or records a new token: no 'bearer_token', no 'mint', no 'token_sha256 =' assignment.
    no_rotation_rule = ('bearer_token' not in ext) and ('mint' not in ext) and ('new token' not in ext)
    print('  extend bullet mentions bearer_token / mint / new token:', not no_rotation_rule)
    # Corpus-wide: is any rule that makes a token "superseded" defined anywhere in the normative corpus?
    hits = []
    for p in ['spec/SPEC-06-grants-and-delegation.md', 'vectors/RUNNERS.md']:
        for i, l in enumerate(open(p, encoding='utf-8'), 1):
            if 'extend' in l and 'bearer_token' in l and 'op == "open"' not in l:
                hits.append(f'{p}:{i}')
    print('  lines tying a caller bearer_token to op="extend":', hits or 'none')

    # Text-only derivation: session token_sha256 stays SHA256(T1) after extend.
    active = hashlib.sha256(t1.encode()).hexdigest()
    derived = [('ADMIT', None) if hashlib.sha256(s['token'].encode()).hexdigest() == active else ('REFUSE', 'SESSION_INVALID')
               for s in steps[2:]]
    wanted = [(s['want_verdict'], s['want_refusal']) for s in steps[2:]]
    print('  text-derived outcomes for steps 3-4:', derived)
    print('  vector outcomes for steps 3-4      :', wanted)
    finish(no_rotation_rule and not hits and derived != wanted,
           'SPEC-06 §5 defines no extend-time token rotation; text-derived steps 3-4 = %s vs vector %s' % (derived, wanted))


run(main)
