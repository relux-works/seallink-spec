#!/usr/bin/env python3
"""For the OLD cases with changed fixtures, summarize which leaf paths changed (normalized: hex ids -> <h>, indices -> [i])."""
import json, subprocess, os, sys, re, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from jdiff import diff
W = os.path.dirname(os.path.abspath(__file__))
ids = {r['id'] for r in json.load(open(os.path.join(W, 'fixture_change_scan.json')))}
d24 = json.load(open('vectors/security-conformance.json')); C24 = {c['id']: c for c in d24['cases'] if c['id'] in ids}; del d24
raw = subprocess.run(['git', 'show', '945e99c:vectors/security-conformance.json'], capture_output=True, check=True).stdout
d23 = json.loads(raw); del raw; C23 = {c['id']: c for c in d23['cases'] if c['id'] in ids}; del d23
json.dump({'d23': C23, 'd24': C24}, open(os.path.join(W, 'fixture_changed_cases.json'), 'w'))
def norm(p):
    p = re.sub(r'[0-9a-f]{64}', '<h>', p); p = re.sub(r'\[\d+\]', '[i]', p); return p
summ = {}
for k in sorted(ids):
    dd = diff(C23[k]['inputs'], C24[k]['inputs'], width=120)
    pats = collections.Counter(norm(x[0]) for x in dd)
    summ[k] = {'runner': C24[k]['runner'], 'n': len(dd), 'patterns': dict(pats.most_common(12)), 'exp': [C24[k]['expected_verdict'], C24[k]['expected_refusal']]}
json.dump(summ, open(os.path.join(W, 'fixture_change_paths.json'), 'w'), indent=1)
agg = collections.Counter()
for k, v in summ.items():
    for p in v['patterns']: agg[(v['runner'], p)] += 1
for (r, p), n in sorted(agg.items(), key=lambda kv: (-kv[1]))[:80]: print(n, r, p)
