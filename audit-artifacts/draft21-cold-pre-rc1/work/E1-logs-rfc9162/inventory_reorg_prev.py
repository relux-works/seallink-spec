#!/usr/bin/env python3
"""List every case using reorg_prev_checkpoint (any site) with prev_head context. Run from repo root."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cleanroom_logs import checkpoint_state_id

RUNNERS = ('log_checkpoint', 'log_fraud', 'credential', 'notary_act', 'release', 'artifact_ticket')

def walk(o, path=''):
    if isinstance(o, dict):
        for k, v in o.items():
            yield path + '/' + k, k, v, o
            yield from walk(v, path + '/' + k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from walk(v, path + '/%d' % i)

d = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
for c in d['cases']:
    if c['runner'] not in RUNNERS:
        continue
    heads = (c['inputs'].get('journal') or {}).get('log_heads') or {}
    for p, k, v, parent in walk(c['inputs']):
        if k in ('reorg_prev_checkpoint', 'release_reorg_prev_checkpoint') and isinstance(v, dict) and 'payload' in v:
            rp = v['payload']
            ph = heads.get(rp.get('log_id'))
            print('%-70s %-14s %-40s rp.seq=%s rp.log=%s ph.max_seq=%s csid_eq=%s exp=%s/%s' % (
                c['id'][:70], c['runner'], p[:40], rp.get('seq'), rp.get('log_id', '')[:8],
                ph and ph.get('max_seq'), ph and (checkpoint_state_id(rp).hex() == ph.get('checkpoint_state_id')),
                c['expected_verdict'], c['expected_refusal']))
