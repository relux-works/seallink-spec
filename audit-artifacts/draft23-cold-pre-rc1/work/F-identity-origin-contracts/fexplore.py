"""Slice-F fixture explorer (clean-room; vectors only). Usage: fexplore.py CASE_ID [CASE_ID...] [--cases GZ] [--full]"""
import sys, os, json, gzip, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl_ledger as L
from fcommon import iter_security_cases

def spk_class(h):
    b = bytes.fromhex(h)
    if not b: return 'empty'
    if b[0] == 0x6a:
        try:
            if b[2:6] == L.SLNK:
                act = b[6]
                return 'OP_RETURN SLNK 0x%02x len=%d' % (act, len(b))
        except Exception: pass
        return 'OP_RETURN other'
    if b[0] in (0x51, 0x52, 0x53):
        p = L.parse_cnamescript(b)
        if p:
            nm = p['args'][0]
            val = p['args'][-1] if p['opcode'] != 0x51 else b''
            try: nm = nm.decode()
            except Exception: nm = nm.hex()
            try: val = val.decode()
            except Exception: val = '<nonutf8:' + val.hex()[:20] + '>'
            return '%s %s val=%s tail=%s' % (p['op'], nm if p['opcode'] != 0x51 else p['args'][0].hex()[:8], val[:120], p['trailing'].hex()[:16])
    if L.is_p2wpkh(b): return 'p2wpkh:' + h[4:12]
    if L.is_p2wsh(b): return 'p2wsh:' + h[4:12]
    return 'other:' + h[:16]

def frame(h):
    b = bytes.fromhex(h)
    if len(b) < 8 or b[0] != 0x6a or b[2:6] != L.SLNK: return None
    act = b[6]; n = b[7]; pl = b[8:8 + n]
    if act == 0x13 and len(pl) == 74:
        return {'act': '0x13', 'cand_id': pl[1:33].hex()[:16], 'b2_reg_txid': pl[33:65].hex()[:16], 'b2_vout': struct.unpack('<I', pl[65:69])[0], 'delay': struct.unpack('<I', pl[69:73])[0]}
    if act == 0x0c and len(pl) == 70:
        return {'act': '0x0c', 'binding_id': pl[1:33].hex()[:16], 'target_txid': pl[33:65].hex()[:16], 'target_vout': struct.unpack('<I', pl[65:69])[0]}
    if act == 0x0b and len(pl) == 42:
        return {'act': '0x0b', 'digest': pl[1:33].hex()[:16], 'h_c': struct.unpack('<Q', pl[33:41])[0]}
    return {'act': '0x%02x' % act, 'commit': pl[1:33].hex()[:16], 'n': len(pl)}

def summarize(c, full=False):
    inp = c['inputs']; ch = inp.get('chain', {})
    print('=' * 100)
    print(c['id'], '| idx', c.get('_idx'), '|', c['runner'], '|', c['expected_verdict'], c['expected_refusal'])
    print('note:', c.get('note'))
    print('inputs:', {k: (v if not isinstance(v, (dict, list)) else type(v).__name__) for k, v in inp.items() if k != 'chain'})
    print('tip', ch.get('tip_height'), 'now', ch.get('now'), 'mtp', ch.get('tip_median_time_past'), 'cui', ch.get('credible_utc_interval'), 'absent', [a[:8] for a in ch.get('absent_txids', [])])
    for nm, lin in ch.get('names', {}).items():
        print('NAME', nm, 'reg', lin['registration']['txid'][:8] + ':' + str(lin['registration']['vout']), 'trunc', lin.get('history_truncated'), 'feh', lin.get('first_error_height'), 'expired', lin.get('expired'))
        for i, u in enumerate(lin.get('updates', [])):
            pi = u.get('prev_input') or {}
            ops = u.get('opreturns') or ([u['opreturn_hex']] if u.get('opreturn_hex') else [])
            fr = [frame(o) for o in ops]
            print('   [%d] h=%s %s %s:%s sf=%s ver=%s sighash=%s wpol=%s pol=%s/%s spk=%s %s' % (
                i, u.get('confirmed_height'), u.get('op'), u['txid'][:8], u.get('vout'), u.get('firstupdate_self_funded'), u.get('version'),
                pi.get('sighash_bytes'), (pi.get('witness_policy') or {}).get('kind'), (u.get('owner_policy') or {}).get('kind'),
                ((u.get('owner_policy') or {}).get('pk') or '')[:10], spk_class(u['output_script_hex']), fr if fr else ''))
        for mu in lin.get('mempool_updates', []) or []:
            print('   [mempool]', json.dumps(mu)[:200])
    for nm, regs in (ch.get('name_registrations') or {}).items():
        print('NAME_REGISTRATIONS', nm, len(regs))
    for t, tx in ch.get('txs', {}).items():
        ins = ['%s:%s(%s,sh=%s)' % (i.get('prev_txid', '')[:8], i.get('prev_vout'), spk_class(i.get('prevout_script_pubkey_hex', ''))[:40],
               [w[-2:] for w in (i.get('witness') or [])][:3]) for i in tx.get('inputs', [])]
        outs = ['%s=%s%s' % (k, spk_class(o.get('script_pubkey_hex', ''))[:90], (' spent_by ' + o['spent_by_txid'][:8]) if o.get('spent_by_txid') else '') for k, o in sorted(tx.get('outputs', {}).items(), key=lambda x: int(x[0]))]
        frs = [frame(o) for o in tx.get('opreturns', [])] + ([frame(tx['opreturn_hex'])] if tx.get('opreturn_hex') else [])
        print('TX %s h=%s ver=%s mem=%s absent_utxo=%s ins=%s' % (t[:8], tx.get('confirmed_height'), tx.get('version'), tx.get('in_mempool'), tx.get('absent_from_utxo'), ins))
        for o in outs: print('      out', o)
        for f in frs:
            if f: print('      frame', f)
    ob = inp.get('origin_bundle')
    if isinstance(ob, dict):
        o = ob.get('origin', {}).get('payload', {})
        print('ORIGIN class=%s gp=%s nr=%s issuer=%s' % (o.get('origin_class'), 'guardian_policy' in o, (o.get('name_recovery') or {}).get('mode'), (o.get('issuer') or {}).get('name')))
        for k in ('name_binding', 'recovery_bindings', 'voluntary_rebind_bindings', 'capacity_record', 'end_record', 'guardian_records', 'roster_records', 'guardian_assents'):
            if k in ob:
                v = ob[k]
                if isinstance(v, list):
                    print('  %s: %d' % (k, len(v)))
                    if full:
                        for x in v: print('     ', json.dumps(x)[:400])
                else:
                    print('  %s:' % k, json.dumps(v)[:400])

if __name__ == '__main__':
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    gz = sys.argv[sys.argv.index('--cases') + 1] if '--cases' in sys.argv else '/tmp/claude-1001/s/276296953222/scratchpad/F/fcases.jsonl.gz'
    args = [a for a in args if a != gz]
    ids = set(args)
    src = (json.loads(l) for l in gzip.open(gz, 'rt')) if os.path.exists(gz) else iter_security_cases()
    for c in src:
        if c['id'] in ids: summarize(c, '--full' in sys.argv)
