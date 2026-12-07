#!/usr/bin/env python3
"""Census of runner input keys / step keys for host-payload-relevant runners (vectors data only)."""
import json, collections, os, sys
W = os.path.dirname(os.path.abspath(__file__))
d = json.load(open('vectors/security-conformance.json'))
cases = d['cases']
RUN = {'invocation','bearer_session','two_phase_commit','commit_edge','sibling_rows_replay','session_lifecycle','multi_step_journal','restart_recovery','single_use_anti_dos'}
rk = collections.defaultdict(collections.Counter)
sk = collections.defaultdict(collections.Counter)
cnt = collections.Counter()
for c in cases:
    r = c['runner']; cnt[r]+=1
    if r not in RUN: continue
    inp = c['inputs']
    for k in inp: rk[r][k]+=1
    for stepkey in ('steps','pre_restart_steps','post_restart_steps'):
        for s in inp.get(stepkey, []) or []:
            if isinstance(s, dict):
                kind = s.get('kind', '?')
                for k in s: sk[(r, stepkey, kind)][k]+=1
out = {'runner_counts': cnt, 'runner_keys': {r: dict(v) for r,v in rk.items()}, 'step_keys': {'|'.join(k): dict(v) for k,v in sk.items()}}
json.dump(out, open(os.path.join(W,'census.json'),'w'), indent=1, sort_keys=True)
print(json.dumps(cnt, sort_keys=True))
for r,v in sorted(rk.items()): print(r, dict(v))
for k,v in sorted(sk.items()): print(k, dict(v))
