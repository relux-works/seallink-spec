"""Regression of draft.22 E-11 (open-time caller-supplied bearer_token adoption only implied) on draft.23.

Checks: SPEC-06 §5 `op = "open"` now states adoption of a caller-supplied token; RUNNERS session_lifecycle documents the
per-step `bearer_token`; count the ADMIT bearer uses that present the literal token supplied at open / extend.
RESULT: CONFIRMED iff adoption is still only implied (E-11 NOT fixed).
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, S6, R, has


def main():
    a = has(S6, 'adopts an optional caller-supplied 64-lowercase-hex `bearer_token` (used primarily by deterministic conformance harnesses) or otherwise')
    b = has(R, 'accepting optional per-step `bearer_token` on `open`/`extend`')
    if a:
        quote(S6, 'adopts an optional caller-supplied 64-lowercase-hex `bearer_token` (used primarily by deterministic conformance harnesses) or otherwise')
    if b:
        quote(R, 'accepting optional per-step `bearer_token` on `open`/`extend`')
    n_cases, n_steps = set(), 0
    for cid, c in security_cases().items():
        if c['runner'] != 'session_lifecycle':
            continue
        supplied = set()
        for s in c['inputs']['steps']:
            if s.get('kind') == 'session_open' and s.get('bearer_token') and s.get('want_verdict') == 'ADMIT':
                supplied.add(s['bearer_token'])
            if s.get('kind') == 'bearer_session' and s.get('token') in supplied and s.get('want_verdict') == 'ADMIT':
                n_steps += 1
                n_cases.add(cid)
    print(f'  ADMIT bearer steps presenting a caller-supplied open/extend token: {n_steps} in {len(n_cases)} cases')
    finish(not (a and b), 'adoption of a caller-supplied open token still only implied' if not (a and b) else
           f'E-11 fixed: SPEC-06 §5 and RUNNERS §4.6 define caller-supplied token adoption ({n_steps} ADMIT steps in {len(n_cases)} cases rely on it)')


run(main)
