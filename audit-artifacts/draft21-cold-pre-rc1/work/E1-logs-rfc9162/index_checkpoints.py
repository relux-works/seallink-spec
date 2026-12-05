#!/usr/bin/env python3
"""Index every seallink-log-checkpoint/1 envelope in vectors/security-conformance.json by (log_id, seq),
with content_addr, checkpoint_state_id and BIP-340 signature validity. Writes a JSON index to the
scratchpad (path printed). Run from repo root."""
import json, os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cleanroom_logs import checkpoint_state_id, content_addr
from sigcheck import envelope_sig_ok

def walk(o, path=''):
    if isinstance(o, dict):
        if isinstance(o.get('payload'), dict) and o['payload'].get('type') == 'seallink-log-checkpoint/1':
            yield path, o
        for k, v in o.items():
            yield from walk(v, path + '/' + k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from walk(v, path + '/%d' % i)

def main():
    d = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    idx = collections.defaultdict(dict)
    for c in d['cases']:
        for p, env in walk(c['inputs']):
            pl = env['payload']
            ca = content_addr(env).hex()
            key = '%s|%s' % (pl.get('log_id'), pl.get('seq'))
            if ca not in idx[key]:
                try:
                    sig = envelope_sig_ok(env)
                except Exception:
                    sig = None
                idx[key][ca] = {'csid': checkpoint_state_id(pl).hex(), 'sig_ok': sig, 'first_case': c['id'], 'path': p,
                                'issuer': [pl['issuer']['name'], pl['issuer']['registration']['txid'][:16]], 'env': env}
    out = '/tmp/claude-1001/s/447856876254/scratchpad/e1_ckpt_index.json'
    json.dump(idx, open(out, 'w'))
    print('distinct (log_id, seq) keys:', len(idx), 'distinct envelopes:', sum(len(v) for v in idx.values()))
    print('wrote', out)

if __name__ == '__main__':
    main()
