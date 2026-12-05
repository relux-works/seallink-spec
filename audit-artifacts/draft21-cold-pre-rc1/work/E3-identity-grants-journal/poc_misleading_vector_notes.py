"""E3-F15: D21 vector ids/notes that misdescribe what the vector exercises (clean-room readers rely on notes to map
vectors to rules). Each item is checked mechanically against the case data and the normative step numbering."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, quote, finish, run


def main():
    cs = security_cases()
    issues = []
    c = cs['d21-fix24-session-extend-revoked-opener-seal-before-grant-refuse']
    if '-> SESSION_INVALID' in c['note'] and c['inputs']['steps'][1]['want_refusal'] == 'SEAL_SPENT':
        issues.append(('d21-fix24-session-extend-revoked-opener-seal-before-grant-refuse', 'note says "-> SESSION_INVALID"; extend step expects SEAL_SPENT'))
    c = cs['d21-fix28-session-extend-journal-closure-opener-seal-refuse']
    ops = [(s.get('session_open') or {}).get('payload', {}).get('op') for s in c['inputs']['steps']]
    if 'extend' not in ops:
        issues.append(('d21-fix28-session-extend-journal-closure-opener-seal-refuse', f'id says "session-extend" but step ops are {ops}'))
    c = cs['d21-fix23-migration-return-a-to-b-to-a-admit']
    if c['inputs'].get('mode') == 'stage':
        issues.append(('d21-fix23-migration-return-a-to-b-to-a-admit', 'note describes a watermark ADMIT but mode="stage" (SPEC-07 §2.2 step 1: no proof (d), zero journal writes)'))
    c = cs['d21-fix31-wire-step7b-before-step10-first-refusal-order']
    quote('spec/SPEC-01-wire-and-crypto.md', 212, '7b. **Object-type optional-module gate')
    quote('spec/SPEC-01-wire-and-crypto.md', 213, '8. **Closed Draft 2020-12 JSON Schema validation')
    quote('spec/SPEC-01-wire-and-crypto.md', 241, '4. **`WIRE_SIGNATURE` pass')
    if 'Step 7b WIRE_MEMBER' in c['note'] and 'Step 10 WIRE_SIGNATURE' in c['note']:
        issues.append(('d21-fix31-wire-step7b-before-step10-first-refusal-order', 'note numbers schema validation "Step 7b" and signatures "Step 10"; SPEC-01 §7 has them at Step 8 and Step 9b.4'))
    impl = [cid for cid, x in cs.items() if cid.startswith('d21-') and re.search(r'\bL\d{3,5}\b', x['note'])]
    print(f'  d21-* notes citing implementation line numbers "(L<n>)": {len(impl)} e.g. {impl[:3]}')
    for i in issues:
        print('  ', i)
    finish(len(issues) >= 3, f'{len(issues)} D21 vector notes/ids misdescribe their content; {len(impl)} d21 notes cite implementation line numbers')


run(main)
