#!/usr/bin/env python3
"""l2 helper: compact origin_status dump with decoded SLNK frames, txs inputs and absent_txids."""
import json, sys
sys.path.insert(0, 'audit-artifacts/draft24-cold-pre-rc1/work/A-security-rows-cleanroom')
from l2_slnk import decode
W = 'audit-artifacts/draft24-cold-pre-rc1/work/A-security-rows-cleanroom'
d = json.load(open(W + '/cases_d24.json'))
allc = {**d['new'], **d['changed']}
def short(v):
    return {k: (x[:16] if isinstance(x, str) and len(x) > 16 else x) for k, x in v.items()} if isinstance(v, dict) else v
def main(cid, maxu=40):
    c = allc[cid]; i = c['inputs']; ch = i['chain']
    print('==', cid, c['expected_verdict'], c['expected_refusal'])
    print('note:', c['note'])
    print('expect*:', {k: v for k, v in i.items() if k.startswith('expect') or k in ('at_height', 'assert_binding_id')})
    ob = i['origin_bundle']; o = ob['origin']['payload']
    print('bundle keys', sorted(ob), '| nr', {k: v for k, v in (o.get('name_recovery') or {}).items() if k in ('mode', 'delay_blocks')}, '| guardian_policy?', 'guardian_policy' in o)
    for bk in ('name_binding', 'recovery_bindings', 'voluntary_rebind_bindings'):
        v = ob.get(bk)
        if isinstance(v, dict): v = [v]
        for b in v or []:
            p = b.get('payload', b)
            print('  ', bk, {k: (json.dumps(x)[:60]) for k, x in p.items() if k in ('binding_mode', 'seq', 'name', 'registration', 'delay_blocks', 'supersedes_binding_id', 'consent_outpoint')})
    print('tip', ch['tip_height'], 'txindex', ch.get('txindex'), 'absent_txids', [a[:12] for a in ch.get('absent_txids') or []])
    for n, v in ch.get('names', {}).items():
        ups = v.get('updates', [])
        print(' NAME', n, 'reg', json.dumps(v.get('registration'))[:90], 'n_upd', len(ups), {k: v2 for k, v2 in v.items() if k not in ('updates', 'registration')})
        for u in ups[:maxu]:
            fr = decode(u.get('opreturn_hex'))
            pi = u.get('prev_input') or {}
            extra = {k: u[k] for k in u if k not in ('block_hash', 'block_time', 'confirmed_height', 'op', 'output_script_hex', 'owner_policy', 'prev_input', 'txid', 'vout', 'opreturn_hex')}
            print('    ', u.get('confirmed_height'), u['op'][5:], u['txid'][:10], 'v', u.get('vout'), 'sh', pi.get('sighash_bytes'), 'fr', short(fr) if fr else None, 'extra', extra, 'spk', u.get('output_script_hex', '')[:40])
    for n, lst in (ch.get('name_registrations') or {}).items():
        print(' REGS', n, [(r.get('registration', {}).get('txid', '')[:10], len(r.get('updates', []))) for r in lst])
    for t, v in ch.get('txs', {}).items():
        outs = {k: (o.get('value_sat'), o.get('script_pubkey_hex', '')[:30]) for k, o in v.get('outputs', {}).items()}
        if any(o.get('script_pubkey_hex', '').startswith('6a') for o in v.get('outputs', {}).values()) or v.get('in_mempool'):
            print('  TX', t[:10], 'h', v.get('confirmed_height'), 'mempool', v.get('in_mempool'), 'ver', v.get('version'), 'ins', [(x.get('prev_txid', '')[:10], x.get('prev_vout')) for x in v.get('inputs', [])], 'fr', [short(decode(o.get('script_pubkey_hex'))) for o in v.get('outputs', {}).values() if o.get('script_pubkey_hex', '').startswith('6a')])
if __name__ == '__main__':
    for cid in sys.argv[1:]: main(cid)
