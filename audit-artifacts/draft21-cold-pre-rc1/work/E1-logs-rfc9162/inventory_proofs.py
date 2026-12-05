#!/usr/bin/env python3
"""Inventory every RFC 9162 consistency / inclusion proof embedded in security-conformance.json
cases for the 0x14 runners and classify them (first/second/size domain, crypto validity).
Run from repo root. Clean-room: uses only cleanroom_logs.py primitives."""
import json, os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cleanroom_logs import verify_consistency, verify_inclusion, ckpt_leaf, checkpoint_state_id

RUNNERS = ('log_checkpoint', 'log_fraud', 'credential', 'notary_act', 'release', 'artifact_ticket')
CONS_KEYS = ('head_consistency_proof', 'reorg_prev_consistency_proof', 'release_head_consistency_proof',
             'release_reorg_prev_consistency_proof')

def walk(o, path=''):
    if isinstance(o, dict):
        for k, v in o.items():
            yield path + '/' + k, k, v, o
            yield from walk(v, path + '/' + k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from walk(v, path + '/%d' % i)

def main():
    d = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    cases = [c for c in d['cases'] if c['runner'] in RUNNERS]
    stats = collections.Counter()
    rows = []
    for c in cases:
        for p, k, v, parent in walk(c['inputs']):
            if k in CONS_KEYS and isinstance(v, dict):
                stats['consistency_proof_sites'] += 1
                f, s, hs = v.get('first'), v.get('second'), v.get('hashes', [])
                dom = 'm==0' if f == 0 else ('m==n' if f == s else ('m>n' if f > s else 'm<n'))
                rows.append((c['id'], c['runner'], p, f, s, len(hs), dom, c['expected_verdict'], c['expected_refusal']))
                stats['dom:' + dom] += 1
                if f and f & (f - 1) == 0:
                    stats['first_power_of_two'] += 1
    print('cases in 0x14 runners:', len(cases))
    for r in rows:
        print('CONS', *r)
    print(dict(stats))

if __name__ == '__main__':
    main()
