#!/usr/bin/env python3
"""Corpus-wide cross-check of clean-room compute_log_id / checkpoint_state_id / C_i leaves against every
seallink-log-checkpoint/1 in security-conformance.json and every persisted log-head. Run from repo root."""
import json, os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cleanroom_logs import compute_log_id, checkpoint_state_id, content_addr, ckpt_leaf, verify_inclusion, fold_right

def walk(o, path=''):
    if isinstance(o, dict):
        if isinstance(o.get('payload'), dict) and o['payload'].get('type') == 'seallink-log-checkpoint/1':
            yield path, o
        for k, v in o.items():
            yield from walk(v, path + '/' + k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from walk(v, path + '/%d' % i)

def heads_of(inp):
    j = inp.get('journal')
    if not isinstance(j, dict): return []
    hs = [h for h in (j.get('log_heads') or {}).values() if isinstance(h, dict)]
    hs += [e['body'] for e in j.get('initial_entries', []) if e.get('kind') == 'log-head']
    return hs

d = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
st = collections.Counter(); bad_lid = []; csid_link = collections.Counter(); peaks_ok = collections.Counter()
for c in d['cases']:
    inp = c.get('inputs', {})
    cas = {}
    for p, env in walk(inp):
        pl = env['payload']; st['checkpoints'] += 1
        try:
            lid = compute_log_id(pl['network'], pl['genesis'], pl['role'], pl['issuer']['name'], pl['issuer']['registration'],
                                 pl['genesis_seal_outpoint'], pl.get('predecessor_log_id'), pl.get('predecessor_terminal_denials_root')).hex()
            if lid == pl['log_id']: st['log_id_match'] += 1
            else: bad_lid.append((c['id'], c['expected_verdict'], c['expected_refusal'], p))
        except Exception as e:
            st['log_id_err'] += 1
        cas[content_addr(env).hex()] = env
    ch = inp.get('chain') if isinstance(inp.get('chain'), dict) else {}
    for h in heads_of(inp):
        # head csid vs the checkpoint its txid commits (if materialized)
        tx = (ch.get('txs') or {}).get(h.get('checkpoint_txid'))
        if tx:
            o = (tx.get('outputs') or {}).get('0', {}).get('script_pubkey_hex', '')
            env = cas.get(o[18:82]) if o.startswith('6a05534c4e4b14') else None
            if env:
                ok = checkpoint_state_id(env['payload']).hex() == h.get('checkpoint_state_id')
                csid_link['head csid == csid(committed cp) ' + str(ok)] += 1
                if not ok: csid_link['mismatch:' + c['id'] + ':' + str(c['expected_refusal'])] += 1
        if isinstance(h.get('checkpoints_peaks'), list) and 'checkpoints_root' in h and all(isinstance(x, str) and len(x) == 64 for x in h['checkpoints_peaks']):
            ok = fold_right([bytes.fromhex(x) for x in h['checkpoints_peaks']]).hex() == h['checkpoints_root'] or h['checkpoints_peaks'] == []
            peaks_ok['peaks fold==root (or [])  ' + str(ok)] += 1
            if not ok: peaks_ok['mismatch:' + c['id'] + ':' + str(c['expected_refusal'])] += 1
print(dict(st))
print('log_id mismatches (all should be negative cases):')
for b in bad_lid: print('   ', b)
print(dict(csid_link))
print(dict(peaks_ok))
