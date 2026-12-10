#!/usr/bin/env python3
"""List OLD security-conformance cases (same id in draft.23 945e99c and draft.24 HEAD) whose fixture (inputs/expected)
changed. Loads each version once, sequentially, keeping only per-case digests (vectors data only)."""
import json, hashlib, subprocess, os, sys
W = os.path.dirname(os.path.abspath(__file__))
def digests(cases):
    out = {}
    for c in cases:
        inp = hashlib.sha256(json.dumps(c.get('inputs'), sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        exp = (c.get('expected_verdict'), c.get('expected_refusal'))
        out[c['id']] = (inp, exp, c.get('runner'), c.get('note'))
    return out
d24 = json.load(open('vectors/security-conformance.json')); D24 = digests(d24['cases']); del d24
raw = subprocess.run(['git', 'show', '945e99c:vectors/security-conformance.json'], capture_output=True, check=True).stdout
d23 = json.loads(raw); del raw; D23 = digests(d23['cases']); del d23
common = [k for k in D24 if k in D23]
changed = [k for k in common if D24[k][0] != D23[k][0]]
res = []
for k in changed:
    res.append({'id': k, 'runner': D24[k][2], 'exp23': D23[k][1], 'exp24': D24[k][1], 'note24': D24[k][3], 'note_changed': D24[k][3] != D23[k][3]})
json.dump(res, open(os.path.join(W, 'fixture_change_scan.json'), 'w'), indent=1)
print('common ids', len(common), 'fixture-changed', len(changed))
import collections
print(collections.Counter(r['runner'] for r in res))
for r in res: print(r['runner'], r['id'], r['exp23'], '->', r['exp24'])
