#!/usr/bin/env python3
"""Slice C helper: summarized dump of selected log cases (from the extracted subset)."""
import json, sys
SUB = '/tmp/claude-1001/s/276296953222/scratchpad/c-slice/log_cases.json'

def short(x):
    return x[:12] if isinstance(x, str) and len(x) == 64 else x

def summ_cp(cp):
    p = cp['payload']
    out = {k: short(p[k]) for k in ('log_id', 'seq', 'terminal', 'predecessor_log_id', 'predecessor_terminal_denials_root',
                                   'prev_checkpoint_id', 'checkpoints_root', 'cumulative_entries_count', 'batch_count', 'role') if k in p}
    out['iss'] = p['issuer']['name']
    out['gso'] = short(p['genesis_seal_outpoint']['txid']) + ':%d' % p['genesis_seal_outpoint']['vout']
    out['plo'] = short(p['prev_log_outpoint']['txid']) + ':%d' % p['prev_log_outpoint']['vout']
    if 'handover_next_vout' in p: out['hnv'] = 1
    if 'next_log_vout' in p: out['nlv'] = 1
    return out

def walk(o, path=''):
    if isinstance(o, dict):
        if 'payload' in o and isinstance(o['payload'], dict) and o['payload'].get('type') == 'seallink-log-checkpoint/1':
            print('   ', path, 'CP', summ_cp(o))
            return
        for k, v in o.items():
            if k in ('chain',):
                continue
            walk(v, path + '.' + k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk(v, path + '[%d]' % i)
    else:
        print('   ', path, '=', short(o) if not isinstance(o, str) or len(o) < 100 else o[:60] + '...')

def chain_summary(ch):
    txs = ch.get('txs', {})
    print('    chain: tip', ch.get('best_header_height'), 'blocks', len(ch.get('blocks', {})), 'txs', len(txs), 'names', list(ch.get('names', {}).keys()))
    for txid, t in sorted(txs.items(), key=lambda kv: kv[1].get('confirmed_height') or 0):
        outs = t.get('outputs', {})
        ins = t.get('inputs', [])
        print('      tx', txid[:12], 'h', t.get('confirmed_height'), 'blk', (t.get('block_hash') or '')[:8], 'ins', [(i.get('prev_txid', '')[:12] + ':%s' % i.get('prev_vout')) for i in ins] if isinstance(ins, list) else ins,
              'outs', {k: ((v.get('script_pubkey_hex', '')[:16] + ('..' + v.get('script_pubkey_hex','')[16:40] if v.get('script_pubkey_hex','').startswith('6a') else '')) + ('/spent_by=' + v['spent_by_txid'][:12] if 'spent_by_txid' in v else '') + ('/absent' if v.get('absent_from_utxo') else '') if isinstance(v, dict) else v) for k, v in outs.items()} if isinstance(outs, dict) else outs,
              {k: v for k, v in t.items() if k in ('in_mempool', 'absent_from_utxo', 'version')})

if __name__ == '__main__':
    d = json.load(open(SUB))
    ids = sys.argv[1:]
    for c in d['selected']:
        if c['id'] in ids or any(i.endswith('*') and c['id'].startswith(i[:-1]) for i in ids):
            print('==', c['id'], c['runner'], c['expected_verdict'], c.get('expected_refusal'))
            print('   note:', c.get('note'))
            inp = c['inputs']
            print('   input keys:', sorted(inp.keys()))
            if 'chain' in inp:
                chain_summary(inp['chain'])
            walk({k: v for k, v in inp.items() if k != 'chain'}, 'in')
            for k in c:
                if k not in ('inputs', 'id', 'runner', 'expected_verdict', 'expected_refusal', 'note'):
                    print('   ', k, '=', c[k])
