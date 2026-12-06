#!/usr/bin/env python3
"""F-03 PoC: the refusal for `guardian_approvals[]` presented on behalf of a NON-ward (autonomous / emancipated) origin
is not specified; two canonical vectors pin GUARDIAN_QUORUM_UNMET, while the only codified precedence (SPEC-04 §3.3,
scoped to ward status) yields GUARDIAN_INACTIVE for the emancipated case.

  d13-c2-stmt-adult-origin-guardian-approvals-refuse (statement, identity-link): origin WITH guardian_policy, capacity_record
     present (sibling d13-c2-stmt-adult-origin-autonomous-identity-link-admit proves State 4), guardian_context.revision == 1 ==
     origin revision, no roster_records -> SPEC-04 §3.3 step 3 passes; Pass 1 requires `slot state == active`, but State 4
     closes all slots (SPEC-04:149, :193) -> GUARDIAN_INACTIVE.  Vector: GUARDIAN_QUORUM_UNMET.
  d13-mk-termination-guardian-approvals-for-autonomous-origin-refuse (termination): origin WITHOUT guardian_policy.
SPEC-04:99 scopes the precedence to "While a subject is in `ward` status"; RUNNERS.md:149 lists three possible codes
(ORIGIN_UNVERIFIED / GUARDIAN_QUORUM_UNMET / GUARDIAN_INACTIVE) without a rule; no corpus sentence maps "guardian_approvals
on a non-ward subject" to a code.
"""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import load_security_cases, anchor, corpus_text, run

STMT = 'd13-c2-stmt-adult-origin-guardian-approvals-refuse'
STMT_SIB = 'd13-c2-stmt-adult-origin-autonomous-identity-link-admit'
TERM = 'd13-mk-termination-guardian-approvals-for-autonomous-origin-refuse'


def main():
    print('[1] anchors')
    ok = all([
        anchor('spec/SPEC-04-origin-and-guardianship.md', 99, 'While a subject is in `ward` status'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 103, '`payload.guardian_context.revision` mismatch with latest effective roster revision'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 104, 'slot state == `active`'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 149, '`seallink-capacity/1` transfer completed OR `seallink-end/1` verified. | `closed`'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 193, 'guardianship slots permanently `closed`'),
        anchor('vectors/RUNNERS.md', 149, '`ORIGIN_UNVERIFIED` / `GUARDIAN_QUORUM_UNMET` / `GUARDIAN_INACTIVE`'),
    ])
    corpus = corpus_text()
    rule = []
    pat = re.compile(r'(non-ward|not (?:a|in) `?ward|autonomous (?:subject|origin|party|actor)|emancipated)[^.]{0,200}guardian_approvals[^.]{0,200}(GUARDIAN_QUORUM_UNMET|GUARDIAN_INACTIVE)', re.I)
    pat2 = re.compile(r'guardian_approvals[^.]{0,200}(non-ward|autonomous (?:subject|origin|party|actor)|emancipated)[^.]{0,200}(GUARDIAN_QUORUM_UNMET|GUARDIAN_INACTIVE)', re.I)
    for f, t in corpus.items():
        for m in list(pat.finditer(t)) + list(pat2.finditer(t)):
            rule.append((f, m.group(0)[:160]))
    print('[2] corpus sentences mapping guardian_approvals on a non-ward subject to a code:', rule or 'none')
    cs = load_security_cases(ids={STMT, STMT_SIB, TERM})
    s, sib, t = cs[STMT], cs[STMT_SIB], cs[TERM]
    ob = s['inputs']['origin_bundle']; o = ob['origin']['payload']
    env = s['inputs']['statement']; gc = env['payload']['guardian_context']
    facts = dict(has_guardian_policy='guardian_policy' in o, capacity_record=bool(ob.get('capacity_record')),
                 roster_records=len(ob.get('roster_records') or []), gc_revision=gc['revision'],
                 approvals=[(a['slot'], a['guardian_name'], a['revision']) for a in env['guardian_approvals']],
                 sibling=(sib['expected_verdict'], sib['expected_refusal'], 'signatures' in sib['inputs']['statement']))
    print('[3] %s expected %s/%s facts=%s' % (STMT, s['expected_verdict'], s['expected_refusal'], facts))
    to = t['inputs']['origin_bundle']['origin']['payload']; tenv = t['inputs']['termination']
    tfacts = dict(has_guardian_policy='guardian_policy' in to, approvals=len(tenv.get('guardian_approvals') or []),
                  party_kinds=[('ward' if 'ward_origin_id' in p else 'autonomous') for p in t['inputs']['contract']['parties']])
    print('    %s expected %s/%s facts=%s' % (TERM, t['expected_verdict'], t['expected_refusal'], tfacts))
    derived_stmt = 'GUARDIAN_INACTIVE (if the ward precedence is applied: step 3 passes, Pass 1 sees closed slots) or unspecified (precedence scoped to wards)'
    print('[4] text-derived code for %s: %s; vector pins %s' % (STMT, derived_stmt, s['expected_refusal']))
    confirmed = (ok and not rule and facts['has_guardian_policy'] and facts['capacity_record'] and facts['roster_records'] == 0
                 and facts['gc_revision'] == 1 and facts['sibling'][0] == 'ADMIT'
                 and s['expected_refusal'] == 'GUARDIAN_QUORUM_UNMET' and t['expected_refusal'] == 'GUARDIAN_QUORUM_UNMET'
                 and not tfacts['has_guardian_policy'])
    if confirmed:
        print('RESULT: CONFIRMED no normative rule maps guardian_approvals on a non-ward origin to a refusal; 2 canonical vectors pin '
              'GUARDIAN_QUORUM_UNMET, while the ward precedence (SPEC-04:99-106) gives GUARDIAN_INACTIVE for the emancipated case (revision matches, slots closed)')
        return 0
    print('RESULT: NOT-CONFIRMED ok=%s rule=%s facts=%s tfacts=%s' % (ok, rule[:2], facts, tfacts))
    return 1


if __name__ == '__main__':
    run(main)
