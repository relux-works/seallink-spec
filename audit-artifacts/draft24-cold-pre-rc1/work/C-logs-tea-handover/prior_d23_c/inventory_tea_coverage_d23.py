#!/usr/bin/env python3
"""Slice C (draft.23) prior M-7 regression: TEA / ancestor_log_ids / expected_log_id usage per runner and verdict, plus
the ancestor_log_ids invariant negatives present (first != root, last != predecessor, contains self, duplicates,
list without predecessor, missing when predecessor != root). Data-only scan of vectors/security-conformance.json."""
import collections, json, sys
SUB = '/tmp/claude-1001/s/276296953222/scratchpad/c-slice/log_cases.json'
d = json.load(open(SUB))
use = collections.Counter(); ids = collections.defaultdict(list)
def teas(o, path=''):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == 'trusted_epoch_anchor' and isinstance(v, dict):
                yield path + '.' + k, v
            elif k != 'chain':
                yield from teas(v, path + '.' + k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from teas(v, path + '[%d]' % i)
inv = collections.Counter()
for c in d['selected']:
    inp = c['inputs']; r = c['runner']; v = c['expected_verdict']
    for p, t in teas(inp):
        site = 'top' if p == '.trusted_epoch_anchor' else ('executor_cfg' if 'executor_cfg' in p else ('policy' if 'policy' in p else p[:30]))
        use[(r, site, 'TEA', v)] += 1; ids[(r, site, 'TEA', v)].append(c['id'])
        a = t.get('ancestor_log_ids')
        if a is not None:
            use[(r, site, 'ancestor_log_ids', v)] += 1
            if a[0] != t.get('root_log_id'): inv['first!=root'] += 1
            if 'predecessor_log_id' in t and a[-1] != t['predecessor_log_id']: inv['last!=pred'] += 1
            if t.get('log_id') in a: inv['contains-self'] += 1
            if len(set(a)) != len(a): inv['duplicates'] += 1
            if 'predecessor_log_id' not in t: inv['list-without-pred'] += 1
        elif 'predecessor_log_id' in t and t['predecessor_log_id'] != t.get('root_log_id'):
            inv['missing-when-pred!=root'] += 1; use[(r, site, 'missing-ancestors', v)] += 1; ids[(r, site, 'missing-ancestors', v)].append(c['id'])
    if 'expected_log_id' in json.dumps({k: v2 for k, v2 in inp.items() if k != 'chain'}):
        use[(r, '-', 'expected_log_id', v)] += 1; ids[(r, '-', 'expected_log_id', v)].append(c['id'])
for k in sorted(use):
    print('%-16s %-14s %-18s %-7s %3d  %s' % (k + (use[k],)) if False else '%-16s %-14s %-18s %-7s %3d  %s' % (k[0], k[1], k[2], k[3], use[k], ', '.join(ids[k][:2]) if ids[k] else ''))
print('ancestor_log_ids invariant violations present in vectors:', dict(inv))
