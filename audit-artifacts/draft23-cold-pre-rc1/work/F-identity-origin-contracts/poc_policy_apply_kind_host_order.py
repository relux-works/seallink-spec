#!/usr/bin/env python3
"""F-xx (lead triangulation request): is the canonical code of `d23-fix14-m21-policy-apply-wrong-statement-kind-refuse`
(REFUSE / MANIFEST_MISMATCH) uniquely derivable from the text?

The paired statement is a `profile-section` statement whose subject is {section_kind} (no host_id). It therefore fails TWO of
the SPEC-03:193 equalities at once: (2) subject.host_id == target_executor [DEVICE_UNAUTHORIZED] and (3) statement_kind ==
"config-section" [MANIFEST_MISMATCH]. Evaluating the equalities in the order the text numbers/lists them gives
DEVICE_UNAUTHORIZED; MANIFEST_MISMATCH needs an unstated "check statement_kind before reading kind-specific subject fields" rule.
Clean-room: vectors + normative text only. Run from repo root with the venv python."""
import sys, os, json, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, anchor, run, result, jcs

ROW = 'd23-fix14-m21-policy-apply-wrong-statement-kind-refuse'
SIB = 'd22-fix19-policy-apply-paired-wrong-host-refuse'

def equalities(i):
    cmd = i['command']['payload']; a = cmd.get('arguments') or {}
    p = i['paired_statement']['payload']
    ordered = [
        ('(1) issuer == trust_root_pin', p.get('issuer') == i.get('trust_root_pin'), 'NAME_OWNER_MISMATCH'),
        ('(2) subject.host_id == target_executor', (p.get('subject') or {}).get('host_id') == cmd.get('target_executor'), 'DEVICE_UNAUTHORIZED'),
        ('(3a) statement_kind == "config-section"', p.get('statement_kind') == 'config-section', 'MANIFEST_MISMATCH'),
        ('(3b) object_id(paired) == statement_id', hashlib.sha256(jcs(p)).hexdigest() == a.get('statement_id'), 'MANIFEST_MISMATCH'),
        ('(3c) body_sha256 == config_sha256', p.get('body_sha256') == a.get('config_sha256'), 'MANIFEST_MISMATCH'),
    ]
    return ordered, p

def main():
    ok = True
    ok &= anchor('spec/SPEC-03-identity-and-custody.md', 193, '(1) `config_stmt.payload.issuer == trust_root_pin` [`NAME_OWNER_MISMATCH`], (2) `config_stmt.payload.subject.host_id == cmd.payload.target_executor` [`DEVICE_UNAUTHORIZED`], and (3) `config_stmt.payload.statement_kind == "config-section"`')
    ok &= anchor('spec/SPEC-03-identity-and-custody.md', 193, 'omitting the paired `config-section` statement MUST refuse fail-closed [`MANIFEST_UNAVAILABLE`]')
    ok &= anchor('vectors/RUNNERS.md', 171, '`paired_statement.payload.subject.host_id == cmd.payload.target_executor` -> `DEVICE_UNAUTHORIZED`, `statement_kind == "config-section"`')
    ok &= anchor('vectors/RUNNERS.md', 219, '`subject.host_id == target_executor` -> `DEVICE_UNAUTHORIZED`, `statement_kind == "config-section"`')
    ok &= anchor('vectors/RUNNERS.md', 164, 'every domain entrypoint MUST evaluate stages in this fixed order (returning the first refusal)')
    cases = {}
    for c in iter_security_cases():
        if c['id'] in (ROW, SIB):
            cases[c['id']] = c
    if len(cases) != 2:
        print('RESULT: NOT-CONFIRMED rows not found'); return 2
    for cid in (ROW, SIB):
        c = cases[cid]
        eqs, p = equalities(c['inputs'])
        failing = [(n, code) for n, good, code in eqs if not good]
        print('%s expected=%s/%s statement_kind=%s subject=%s' % (cid, c['expected_verdict'], c['expected_refusal'], p.get('statement_kind'), json.dumps(p.get('subject'))))
        for n, good, code in eqs:
            print('     %-42s %s' % (n, 'ok' if good else 'FAIL -> ' + code))
        cases[cid] = (c, failing)
    c, failing = cases[ROW]
    literal_first = failing[0][1] if failing else None
    kind_first = 'MANIFEST_MISMATCH' if any(n.startswith('(3a)') for n, _ in failing) else literal_first
    print('literal numbered order (1)->(2)->(3): first refusal =', literal_first)
    print('kind-as-precondition order (3a)->(1)->(2)->(3b,c): first refusal =', kind_first)
    print('alternative "wrong kind == no config-section statement paired" reading: MANIFEST_UNAVAILABLE')
    sib_c, sib_failing = cases[SIB]
    print('sibling %s pins (2) alone -> %s' % (SIB, sib_c['expected_refusal']))
    confirmed = ok and len(failing) >= 2 and literal_first == 'DEVICE_UNAUTHORIZED' and c['expected_refusal'] == 'MANIFEST_MISMATCH'
    result(confirmed, 'canonical %s/%s is not uniquely derivable: the paired profile-section fails both (2) host_id [absent] and (3) kind; '
           'the text\'s numbered/listed order yields DEVICE_UNAUTHORIZED, only an unstated kind-first rule yields MANIFEST_MISMATCH'
           % (c['expected_verdict'], c['expected_refusal']))

if __name__ == '__main__':
    run(main)
