"""E-NEW (LOW): op="open" adoption of a caller-supplied bearer_token is only implied.

SPEC-06 §5 says op="open" "mints a 32-byte CSPRNG bearer token" and "returns bearer_token = token once"; the only mention of a
caller-supplied token at open is the format check in verify_session_open step 2. RUNNERS §4.6 session_lifecycle does not
document the SessionLifecycleStep.bearer_token field at all (it only exists in the runner-contract schema).
Yet many bearer_session steps ADMIT with the literal token that was supplied at op="open" (not the __FROM_OPEN__ capture),
so they are reproducible only if the implementer infers "a supplied token replaces the minted one".
"""
import hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, line, find, finish, run, load_json

S6 = 'spec/SPEC-06-grants-and-delegation.md'


def main():
    print('Normative text:')
    n187 = quote(S6, 'mints a **32-byte CSPRNG bearer token encoded as strictly 64 lowercase hexadecimal ASCII characters')
    quote(S6, 'and returns `bearer_token = token` once')
    quote(S6, 'Optional caller-supplied `bearer_token` format (`op ∈ {"open", "extend"}`')
    open_bullet = line(S6, n187)
    adopt_words = [w for w in ('caller-supplied', 'supplied `bearer_token`', 'instead of minting', 'adopt') if w in open_bullet]
    print(f'  op="open" bullet (line {n187}) mentions a caller-supplied token: {adopt_words or "no"}')
    r = line('vectors/RUNNERS.md', find('vectors/RUNNERS.md', '| `session_lifecycle` |'))
    print('  RUNNERS §4.6 session_lifecycle row documents step field `bearer_token`:', '`bearer_token`' in r)
    sch = load_json('schemas/runner-contract.schema.json')['$defs']['SessionLifecycleStep']['properties']
    print('  runner-contract SessionLifecycleStep has property bearer_token:', 'bearer_token' in sch, json.dumps(sch.get('bearer_token')))
    admit_literal, all_literal, cases = 0, 0, set()
    for cid, c in security_cases().items():
        if c['runner'] not in ('session_lifecycle', 'multi_step_journal'):
            continue
        opened = {}
        for s in c['inputs'].get('steps') or []:
            p = (s.get('session_open') or {}).get('payload') or {}
            if s.get('kind') == 'session_open' and p.get('op') == 'open' and s.get('bearer_token') not in (None, '__FROM_OPEN__'):
                opened[s['bearer_token']] = s.get('want_verdict')
            if s.get('kind') == 'bearer_session' and s.get('token') in opened and opened[s['token']] == 'ADMIT':
                all_literal += 1
                if s.get('want_verdict') == 'ADMIT':
                    admit_literal += 1; cases.add(cid)
    print(f'  bearer_session steps using the literal token supplied at op="open": {all_literal}; of which want ADMIT: {admit_literal} (cases: {len(cases)})')
    for cid in sorted(cases)[:6]:
        print('    e.g.', cid)
    finish(not adopt_words and admit_literal > 0 and '`bearer_token`' not in r,
           f'{admit_literal} ADMIT bearer steps (in {len(cases)} cases) need open-time adoption of the caller-supplied bearer_token, which SPEC-06 §5 op="open" ("mints a 32-byte CSPRNG bearer token") never states; RUNNERS §4.6 omits the step field')


run(main)
