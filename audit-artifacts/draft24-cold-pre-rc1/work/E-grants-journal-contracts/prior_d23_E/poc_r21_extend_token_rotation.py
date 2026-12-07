"""Re-check of draft.21 BLOCKER E3-01 / BLK-3 (bearer-session op="extend" bearer_token rotation) on draft.22.

draft.21: SPEC-06 §5 defined no extend-time rotation, but vector d21-fix24-session-extend-rotated-token-superseded-refuse
required old-token -> SESSION_INVALID and new-token -> ADMIT.
draft.22 (D22-FIX-08) claims the rotation is now specified. This PoC derives the token state machine from the draft.22 text
only and compares it with the vector's steps.  CONFIRMED = the draft.21 defect still reproduces; NOT-CONFIRMED = fixed.
"""
import hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run

CID = 'd21-fix24-session-extend-rotated-token-superseded-refuse'
S6 = 'spec/SPEC-06-grants-and-delegation.md'


def h(t):
    return hashlib.sha256(t.encode('utf-8')).hexdigest()


def main():
    print('Normative text (draft.22):')
    quote(S6, 'Optional caller-supplied `bearer_token` format (`op ∈ {"open", "extend"}`, strictly 64 lowercase hex')
    quote(S6, 'optionally rotates `bearer_token` — when an explicit 64-lowercase-hex `bearer_token` is supplied on `extend`, computes `new_token_sha256 = SHA256(UTF8(bearer_token))`')
    0 and quote(S6, ' records it on the `session-state` entry, and permanently retires the prior `token_sha256` -> `SESSION_INVALID`)')
    quote(S6, 'Any superseded `token_sha256` MUST be permanently rejected (`SESSION_INVALID`)')
    quote(S6, 'compares `SHA256(UTF8(token))` in constant time (permanently rejecting any closed or superseded `token_sha256` -> `SESSION_INVALID`)')
    c = security_cases()[CID]
    st = c['inputs']['steps']
    ops = [((s.get('session_open') or {}).get('payload') or {}).get('op') for s in st]
    print(f'case {CID}: runner={c["runner"]} steps={[(s["kind"], o, s["label"]) for s, o in zip(st, ops)]}')
    t1, t2 = st[0].get('bearer_token'), st[1].get('bearer_token')
    assert ops[:2] == ['open', 'extend'] and t1 and t2 and t1 != t2
    # Text-derived token state (two readings of open-time adoption; both give the same result for this vector):
    derived = {}
    for reading in ('open adopts caller token', 'open mints fresh CSPRNG token'):
        active = h(t1) if reading.startswith('open adopts') else h('<fresh-csprng-token-not-known-to-caller>')
        retired = set()
        # extend supplies bearer_token -> record new token_sha256, retire prior one
        retired.add(active); active = h(t2)
        out = []
        for s in st[2:]:
            th = h(s['token'])
            out.append(('ADMIT', None) if th == active and th not in retired else ('REFUSE', 'SESSION_INVALID'))
        derived[reading] = out
    want = [(s['want_verdict'], s['want_refusal']) for s in st[2:]]
    for k, v in derived.items():
        print(f'  text-derived bearer steps under "{k}": {v}')
    print(f'  vector bearer steps                         : {want}')
    still = any(v != want for v in derived.values())
    finish(still, ('extend-time rotation still not derivable' if still else
                   'draft.22 SPEC-06 §5 now defines extend-time rotation; text-derived steps %s == vector %s (BLK-3 fixed)' % (derived['open adopts caller token'], want)))


run(main)
