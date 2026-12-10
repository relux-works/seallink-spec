#!/usr/bin/env python3
"""A-07 PoC (clean-room; normative text + vectors; no tools/ import).

Claim: draft.24 (D24-FIX-11) adds to SPEC-05 the contract-validity MUST "all `signing_policy.pks` sets across parties
carrying `signing_policy` MUST be pairwise disjoint (`CONTRACT_TERMS_MISMATCH`, blocking 1-key named+key-only
self-contracts)" (SPEC-05:43, inside the verify_assent bullet) while SPEC-05:28 scopes the refusal to "both
`verify_contract_assents` and grant execution" and the exact per-assent order (1)-(7) omits it.  Two UNCHANGED canonical
`assent` rows verify assents on exactly such a 1-key named+key-only self-contract: NDJSON 1080 (ADMIT) and NDJSON 1245
(REFUSE CONTRACT_ASSENT_INVALID).  Under the general reading of SPEC-05:43 both become CONTRACT_TERMS_MISMATCH; they
derive only under the SPEC-05:28 scoping.
"""
import json, subprocess, sys

def main():
    s = open('spec/SPEC-05-contracts-and-credentials.md', encoding='utf-8').read().splitlines()
    s23 = subprocess.run(['git', 'show', '945e99c:spec/SPEC-05-contracts-and-credentials.md'], capture_output=True, check=True).stdout.decode()
    # X2 d25 adapter: locate the two bullets by content instead of fixed d24 line numbers
    l28 = next(l for l in s if 'Distinct party identities' in l)
    l43 = next(l for l in s if 'Per-assent validation' in l)
    g = 'MUST be pairwise disjoint (`CONTRACT_TERMS_MISMATCH`, blocking 1-key named+key-only self-contracts' in l43
    sc = 'in both `verify_contract_assents` and grant execution' in l28
    print('X2 d25: SPEC-05 scope bullet now exempts verify_assent explicitly:', 'whereas single-assent `verify_assent` validates strictly the presented assent' in l28)
    order = l43.split('Per-assent validation')[1].split('In `verify_contract_assents`')[0]
    in_order = ('disjoint' in order) or ('CONTRACT_TERMS_MISMATCH' in order)
    new = 'pairwise disjoint' not in s23
    print('SPEC-05:43 general MUST (new in d24):', g, new, '| SPEC-05:28 scope = verify_contract_assents + grant execution:', sc, '| per-assent order (1)-(7) contains it:', in_order)
    d = json.load(open('vectors/security-conformance.json'))
    hits = []
    for c in d['cases']:
        if c['runner'] != 'assent': continue
        ct = c['inputs']['contract']; p = ct.get('payload', ct)
        ps = [x for x in p.get('parties', []) if x.get('signing_policy')]
        for a in range(len(ps)):
            for b in range(a + 1, len(ps)):
                if set(ps[a]['signing_policy']['pks']) & set(ps[b]['signing_policy']['pks']):
                    hits.append((c['id'], c['expected_verdict'], c['expected_refusal'], 'name_pin' in ps[a], 'name_pin' in ps[b]))
    for h in hits: print('  assent row on a contract with overlapping party keys:', h)
    rows = {}
    import os
    _nd = 'audit-artifacts/draft24-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson'
    for ln, row in enumerate(open(_nd, encoding='utf-8') if os.path.exists(_nd) else [], 1):
        for h in hits:
            if '"%s"' % h[0] in row: rows[h[0]] = ln
    print('  canonical NDJSON lines (diagnostic only):', rows)
    ok = g and sc and not in_order and new and len(hits) >= 2 and any(h[1] == 'ADMIT' for h in hits)
    print('RESULT:', 'CONFIRMED' if ok else 'NOT-CONFIRMED',
          '- 2 unchanged assent rows (ADMIT, CONTRACT_ASSENT_INVALID) sit on a 1-key named+key-only self-contract that d24 SPEC-05:43 declares invalid; they derive only under the SPEC-05:28 scoping'
          if ok else '- not established')
    return 0 if ok else 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # noqa
        print('RESULT: NOT-CONFIRMED - error:', repr(e)); sys.exit(2)
