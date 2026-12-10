#!/usr/bin/env python3
"""NOTE check: SPEC-05:28 forbids key-only parties sharing keys; SPEC-05:42 says ALL signing_policy.pks sets must be
pairwise disjoint. Find contracts in security-conformance inputs where two NAMED parties (both with name_pin) share a pk."""
import json, os, sys
d = json.load(open('vectors/security-conformance.json'))
seen = []
def walk(o, cid, exp):
    if isinstance(o, dict):
        p = o.get('payload', o) if isinstance(o.get('payload'), dict) else o
        if p.get('type') == 'seallink-contract/1' and isinstance(p.get('parties'), list):
            ps = [x for x in p['parties'] if isinstance(x, dict) and x.get('signing_policy')]
            for a in range(len(ps)):
                for b in range(a + 1, len(ps)):
                    if set(ps[a]['signing_policy'].get('pks', [])) & set(ps[b]['signing_policy'].get('pks', [])):
                        seen.append((cid, exp, 'name_pin' in ps[a], 'name_pin' in ps[b]))
        for v in o.values(): walk(v, cid, exp)
    elif isinstance(o, list):
        for v in o: walk(v, cid, exp)
for c in d['cases']:
    walk(c['inputs'], c['id'], (c['expected_verdict'], c['expected_refusal']))
uniq = sorted(set(seen))
print('contracts with overlapping party signing keys:', len(uniq))
for u in uniq: print('  ', u)
both_named = [u for u in uniq if u[2] and u[3]]
print('RESULT:', 'CONFIRMED' if not both_named else 'NOT-CONFIRMED', '- no vector has two named parties sharing a key (SPEC-05:28 vs :42 scope difference has no row impact)' if not both_named else '- named/named overlap exists: row impact possible')
