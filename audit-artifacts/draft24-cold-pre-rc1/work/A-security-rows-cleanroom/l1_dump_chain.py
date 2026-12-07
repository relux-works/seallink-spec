import sys, json
sys.path.insert(0, 'audit-artifacts/draft24-cold-pre-rc1/work/A-security-rows-cleanroom')
from l1_lib import *
from l1_common import case
def dump(chain, only_slnk=True, names=True):
    print('  tip', chain.get('tip_height'), 'now', chain.get('now'), 'tip_header_time', chain.get('tip_header_time'), 'tip_first_sight', chain.get('tip_first_sight'))
    txs = chain.get('txs', {})
    rows = []
    for txid, tx in txs.items():
        fr = tx_slnk(tx)
        ins = [(i.get('prev_txid', '')[:8], i.get('prev_vout')) for i in tx.get('inputs', [])]
        outs = {v: (o.get('value_sat'), o.get('script_pubkey_hex', '')[:16]) for v, o in (tx.get('outputs') or {}).items()}
        spent = {v: (o.get('spent_by_txid') or '')[:8] for v, o in (tx.get('outputs') or {}).items() if o.get('spent_by_txid')}
        if only_slnk and not fr and not spent: continue
        rows.append((tx.get('confirmed_height') or -1, txid, fr, ins, outs, spent, tx.get('in_mempool')))
    for h, txid, fr, ins, outs, spent, mp in sorted(rows):
        frs = [('%02x' % f['action'], (f.get('commitment') or f.get('typed_digest') or '')[:12], f.get('h_c')) for f in fr]
        print('   h=%s %s mp=%s frames=%s in=%s spent=%s' % (h, txid[:12], mp, frs, ins, spent))
    if names:
        for n, rec in chain.get('names', {}).items():
            ups = rec.get('updates', [])
            print('   name', n, 'keys', sorted(k for k in rec.keys() if k != 'updates'), 'n_updates', len(ups))
            for u in ups:
                print('     upd h=%s tx=%s kind=%s val=%s sh=%s keys=%s' % (u.get('confirmed_height'), (u.get('txid') or '')[:10], u.get('op') or u.get('kind'), (json.dumps(u.get('value')) if not isinstance(u.get('value'), str) else u.get('value'))[:80], (u.get('prev_input') or {}).get('sighash_bytes'), sorted(u.keys())))
if __name__ == '__main__':
    c = case(sys.argv[1]); ch = c['inputs'].get('chain')
    if ch is None:
        for i, s in enumerate(c['inputs'].get('steps', [])):
            if 'chain' in s:
                print('step', i, s.get('label')); dump(s['chain'])
    else:
        dump(ch)
