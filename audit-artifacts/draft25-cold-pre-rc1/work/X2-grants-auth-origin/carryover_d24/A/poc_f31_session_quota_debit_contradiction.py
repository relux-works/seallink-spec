#!/usr/bin/env python3
"""A-01 PoC (clean-room; vectors + normative text only; no tools/ import).

Claim: the draft.24 sentence added to SPEC-06 §5.2 by D24-FIX-12/F-31 ("plus `session` whenever mirrored in
`session.quotas` AND any additional applicable `session.quotas` entry matching `target` ... even when the matched
capability itself declares no quotas") makes the unchanged OLD vector
`d10-m10-bearer-multi-cap-debits-only-matched-cap-admit` (canonical NDJSON 932, ADMIT) contradict a literal reading:
the session quota ('seallink/count', target, 'lists', 'term') matches `target`, so it must be debited on a mail/read
use, but the vector asserts its session balance stays 0 (expect_debit_count 2).  The rule F-31 was meant to add
(capability WITHOUT quotas + session quota) has 0 vectors, and the new F-31 vector only exercises the pre-existing
'mirrored' rule.

Run from the repo root:  <venv-python> -P -s <this file>
"""
import json, subprocess, sys

def main():
    spec24 = open('spec/SPEC-06-grants-and-delegation.md', encoding='utf-8').read().splitlines()
    spec23 = subprocess.run(['git', 'show', '945e99c:spec/SPEC-06-grants-and-delegation.md'],
                            capture_output=True, check=True).stdout.decode('utf-8').splitlines()
    # X2 d25 adapter: locate the debit sentence by content (SPEC-06:191 in draft.25) and use the draft.25 wording, which
    # now DEFINES "applicable" (4-tuple not mirrored; 3-tuple not exclusively on a different-action capability; (i)/(ii)/(iii)).
    l24 = next(l for l in spec24 if l.startswith('   It then atomically debits')); l23 = spec23[194]
    new_clause = 'AND every additional applicable `session.quotas` entry'
    assert l23.startswith('   It then atomically debits')
    excl_clause = 'does NOT appear exclusively on capabilities for a **different** action' in l24
    print('X2 d25: debit sentence at SPEC-06:%d; defines the different-action exclusion: %s' % (spec24.index(l24) + 1, excl_clause))
    print('SPEC-06:195 (draft.24) contains F-31 clause:', new_clause in l24)
    print('SPEC-06:195 (draft.23) contains F-31 clause:', new_clause in l23)
    print('  d24 quote: "...plus `session` whenever mirrored in `session.quotas` **AND any additional applicable '
          '`session.quotas` entry matching `target` (or non-target-scoped cost/token/byte/duration resource) even when '
          'the matched capability itself declares no quotas (`D24-FIX-12` / `F-31`)**..."')

    d = json.load(open('vectors/security-conformance.json'))
    by = {c['id']: c for c in d['cases']}
    case = by['d10-m10-bearer-multi-cap-debits-only-matched-cap-admit']
    steps = case['inputs']['steps']
    op = steps[0]['session_open']['payload']
    sess = [(q['kind'], q['resource'], q['unit'], q['window']) for q in op['quotas']]
    use = steps[1]
    target = use['target']; action = use['action']
    g = use['grant_env']['payload']
    caps = [c for c in g['capabilities'] if c['action'] == action and c['target'] == target]
    cap_keys = {(q['kind'], q['resource'], q['unit'], q['window']) for q in caps[0].get('quotas', [])}
    print('case d10-m10: session.quotas =', sess)
    print('  bearer use step 1:', action, target, '| matched capability quota keys =', sorted(cap_keys))
    mirrored = [k for k in sess if k in cap_keys]
    other_action_triples = {(q['kind'], q['resource'], q['unit']) for cp in g['capabilities'] if cp['action'] != action for q in cp.get('quotas', [])}
    same_action_triples = {(q['kind'], q['resource'], q['unit']) for cp in g['capabilities'] if cp['action'] == action for q in cp.get('quotas', [])}
    additional = [k for k in sess if k not in cap_keys
                  and not (excl_clause and k[:3] in other_action_triples and k[:3] not in same_action_triples)
                  and (k[:3] in {c3[:3] for c3 in cap_keys} or k[1] == target or (not k[1].startswith(('mailbox:', 'station:', 'ward:')) and k[0] in (
        'seallink/cost', 'seallink/tokens', 'seallink/bytes', 'seallink/duration')))]
    print('  d23 rule (mirrored only) debits session keys:', mirrored)
    print('  d25 defined rule debits session keys        :', mirrored + additional)
    sid_scope = None
    exp_bal = {}
    for b in use['check_balances']:
        exp_bal[(b['scope'].split(':')[0], tuple(b['qkey']))] = b['expected']
    print('  vector check_balances (scope kind, qkey) -> expected:', exp_bal, '| expect_debit_count =', use.get('expect_debit_count'))
    contradictions = []
    for k in additional:
        want = exp_bal.get(('session', k))
        if want is not None and want != 1:
            contradictions.append((k, want))
    print('  keys the d24 literal rule debits (+1) but the vector pins at:', contradictions)
    pred_debits_d24 = len(mirrored) * 2 + len(additional)   # own+session per mirrored key, session-only per additional
    pred_debits_d23 = len(mirrored) * 2
    print('  predicted reservation lines: d23 =', pred_debits_d23, '| d24 literal =', pred_debits_d24)

    # The F-31 vector itself is non-discriminating (its session quota mirrors the capability quota).
    f31 = by['d24-fix12-f31-session-quotas-cap-enforced-refuse']
    fop = f31['inputs']['steps'][0]['session_open']['payload']
    fcap = f31['inputs']['steps'][1]['grant_env']['payload']['capabilities'][0]
    fsess = {(q['kind'], q['resource'], q['unit'], q['window']) for q in fop['quotas']}
    fcapk = {(q['kind'], q['resource'], q['unit'], q['window']) for q in fcap.get('quotas', [])}
    print('F-31 vector: session quota keys mirrored by the matched capability:', fsess <= fcapk,
          '-> the d23 "mirrored" rule already refuses use 2 (non-discriminating)')
    # Any vector where the matched capability declares NO quotas while the session carries an applicable quota?
    hits = 0
    for c in d['cases']:
        if c['runner'] != 'session_lifecycle': continue
        sq = set()
        for s in c['inputs']['steps']:
            if s.get('kind') == 'session_open':
                p = s['session_open']['payload']
                if p.get('op') in ('open', 'extend'):
                    sq = {(q['kind'], q['resource'], q['unit'], q['window']) for q in p.get('quotas', [])}
            elif s.get('kind') == 'bearer_session':
                gp = (s.get('grant_env') or {}).get('payload', {})
                mc = [cp for cp in gp.get('capabilities', []) if cp.get('action') == s.get('action') and cp.get('target') == s.get('target')]
                if mc and not mc[0].get('quotas') and any(k[1] == s.get('target') or k[0] in ('seallink/cost', 'seallink/tokens', 'seallink/bytes', 'seallink/duration') for k in sq):
                    hits += 1
                    print('  quota-free matched capability + applicable session quota:', c['id'], s.get('label'))
    print('session_lifecycle bearer uses whose matched capability declares NO quotas while an applicable session quota exists:', hits)
    try:
        for ln, row in enumerate(open('audit-artifacts/draft24-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson', encoding='utf-8'), 1):
            if '"d10-m10-bearer-multi-cap-debits-only-matched-cap-admit"' in row:
                print('canonical NDJSON (diagnostic only) line', ln, row.strip())
    except FileNotFoundError:
        pass
    ok = (new_clause in l24) and (new_clause not in l23) and bool(contradictions) and hits == 0
    print('RESULT:', 'CONFIRMED' if ok else 'NOT-CONFIRMED',
          '- d24 SPEC-06:195 literal debit rule predicts session "lists" balance 1 (3 lines) where unchanged row 932 pins 0 (2 lines); F-31 no-quota-capability case has 0 vectors'
          if ok else '- no contradiction derived')
    return 0 if ok else 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # noqa
        print('RESULT: NOT-CONFIRMED - error:', repr(e)); sys.exit(2)
