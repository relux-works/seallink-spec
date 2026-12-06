"""Scan origin_status vectors: for every 78-byte 0x0c frame, record whether target_reg_txid is materialized
in txs, whether a names[]/name_registrations[] lineage with that registration exists, the target FIRSTUPDATE
owner_policy kind, firstupdate_self_funded, whether the target value carries role keys, and the expected verdict."""
import sys, os, json, gzip, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl_ledger as C
from fcommon import iter_security_cases

def lineages(ch):
    for n, l in (ch.get('names') or {}).items():
        yield n, l
    for n, regs in (ch.get('name_registrations') or {}).items():
        for l in regs:
            yield n, l

def frames(ch):
    for txid, tx in (ch.get('txs') or {}).items():
        spks = [o.get('script_pubkey_hex', '') for o in (tx.get('outputs') or {}).values()]
        if tx.get('opreturn_hex'): spks.append(tx['opreturn_hex'])
        for s in spks:
            if s.startswith('6a05534c4e4b0c') or s.startswith('6a05534c4e4b13'):
                try:
                    d = C.decode_slnk(bytes.fromhex(s))
                except Exception as e:
                    continue
                yield txid, tx, d

def main(gz=None):
    src = (json.loads(l) for l in gzip.open(gz, 'rt')) if gz else iter_security_cases()
    rows = []
    for c in src:
        if c['runner'] != 'origin_status': continue
        ch = c['inputs']['chain']
        for txid, tx, d in frames(ch):
            if d['action'] == 12:
                t, v = d['target_reg_txid'], d['target_reg_vout']
            else:
                t, v = d['b2_reg_txid'], d['b2_reg_vout']
            lin = [(n, l) for n, l in lineages(ch) if (l.get('registration') or {}).get('txid') == t and (l.get('registration') or {}).get('vout') == v]
            fu = lin[0][1]['updates'][0] if lin and lin[0][1].get('updates') else None
            val = None
            if fu:
                p = C.parse_cnamescript(bytes.fromhex(fu['output_script_hex']))
                try: val = json.loads(p['args'][-1].decode()) if p else None
                except Exception: val = 'BAD'
            roles = sorted(k for k in ((val or {}).get('link') or {}) if k != 'origin') if isinstance(val, dict) else None
            rows.append(dict(id=c['id'], verdict=c['expected_verdict'], code=c['expected_refusal'], action=d['action'],
                             frame_h=tx.get('confirmed_height'), tgt_in_txs=t in (ch.get('txs') or {}),
                             tgt_absent=t in (ch.get('absent_txids') or []), lineage=bool(lin),
                             fu_kind=(fu or {}).get('owner_policy', {}).get('kind') if fu else None,
                             sf=(fu or {}).get('firstupdate_self_funded') if fu else None, roles=roles,
                             has_origin=isinstance(val, dict) and 'origin' in ((val or {}).get('link') or {})))
    return rows

if __name__ == '__main__':
    rows = main(sys.argv[1] if len(sys.argv) > 1 else None)
    cnt = collections.Counter()
    for r in rows:
        key = (r['action'], r['tgt_in_txs'], r['lineage'], r['fu_kind'], bool(r['roles']), r['verdict'])
        cnt[key] += 1
    print('(action, tgt_in_txs, lineage_in_names, fu_owner_kind, value_has_role_keys, verdict) -> count')
    for k, n in sorted(cnt.items(), key=lambda x: str(x[0])):
        print('  ', k, n)
    print('\nrows with tgt NOT in txs but lineage present:')
    for r in rows:
        if not r['tgt_in_txs'] and r['lineage']:
            print('  ', r)
    print('\nrows with unknown_unspent_spk target:')
    for r in rows:
        if r['fu_kind'] == 'unknown_unspent_spk':
            print('  ', r)
