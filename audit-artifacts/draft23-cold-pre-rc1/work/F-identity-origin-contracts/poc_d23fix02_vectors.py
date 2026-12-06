#!/usr/bin/env python3
"""D23-FIX-02 PoC: the five new portable 0x13 vectors (d23-fix02-*) never satisfy the precondition of the new SPEC-04:244 text
("When `b2_reg` is missing from `names[]` ...") and model the self-change / decoy prevouts with name transactions that cannot
exist on Namecoin (a NAME_UPDATE output with no name input, outside every names[] lineage; a b2_reg lineage keyed by a
different name than its own FIRSTUPDATE output). No portable vector covers the CHANGELOG's `self_change_coinbase` case.
Clean-room: vectors + text only."""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, anchor, run, result
import cl_ledger as C
from scan_0x13_consent import evaluate, name_outs

def main():
    ok = anchor('spec/SPEC-04-origin-and-guardianship.md', 244, 'When `b2_reg` is missing from `names[]`, prevout name outputs carrying `B_1`\'s own `active_name`')
    ok &= anchor('vectors/RUNNERS.md', 173, '`T_offer` consent excluding `B_1` self-change / foreign-name decoy')
    ok &= anchor('spec/SPEC-02-ledger-and-names.md', 150, 'For `OP_NAME_UPDATE` (`updates[i]`, `i >= 1`): the spent previous name input')
    rows = []; coinbase = []
    for c in iter_security_cases():
        if c['runner'] == 'origin_status' and ('coinbase' in c['id'] or 'coinbase' in (c.get('note') or '').lower() or 'self_change' in json.dumps(c)):
            coinbase.append(c['id'])
        if not c['id'].startswith('d23-fix02'): continue
        ch = c['inputs']['chain']; txs = ch['txs']; names = ch.get('names') or {}
        lineage_txids = {u['txid'] for l in names.values() for u in l.get('updates', [])}
        ev = evaluate(c)
        e = ev[0]
        pre = e['b2lin'] is None
        impossible = []
        for cd in e['cands']:
            ptxid_prefix = cd['prev'].split(':')[0]
            ptxid = [t for t in txs if t.startswith(ptxid_prefix)][0]
            ptx = txs[ptxid]
            n_name_out = [p for _, p in name_outs(ptx) if p['op'] == 'NAME_UPDATE']
            name_in = False
            for i in ptx.get('inputs') or []:
                pt = txs.get(i.get('prev_txid')); o = (pt or {}).get('outputs', {}).get(str(i.get('prev_vout')), {}) if pt else {}
                s = o.get('script_pubkey_hex') or i.get('prevout_script_pubkey_hex') or ''
                if s and C.parse_cnamescript(bytes.fromhex(s)): name_in = True
            if n_name_out and not name_in and ptxid not in lineage_txids:
                impossible.append('%s NAME_UPDATE(%s) without name input, outside names[]' % (ptxid[:8], n_name_out[0]['args'][0].decode()))
        mismatch = None
        b2 = None
        for nm, l in names.items():
            r = l.get('registration') or {}
            for t, tx in txs.items():
                if t == r.get('txid'):
                    for v, p in name_outs(tx):
                        if v == r.get('vout') and p['op'] == 'NAME_FIRSTUPDATE' and p['args'][0].decode() != nm:
                            mismatch = 'names[%r].registration=%s:%d but its FIRSTUPDATE output names %r' % (nm, t[:8], v, p['args'][0].decode())
        rows.append((c['id'], c['expected_verdict'], pre, e['qS'], e['qN'], e['qD'], impossible, mismatch))
    for r in rows:
        print('%-55s %-17s precondition(b2_reg missing from names[])=%s q[S,N,D]=%s %s %s' % (r[0], r[1], r[2], [r[3], r[4], r[5]], r[6] or '', r[7] or ''))
    print('origin_status vectors mentioning coinbase / self_change_coinbase:', coinbase)
    n_pre = sum(1 for r in rows if r[2]); n_imp = sum(1 for r in rows if r[6]); n_mis = sum(1 for r in rows if r[7])
    all_inert = all(r[3] == r[4] == r[5] == 0 for r in rows)
    confirmed = ok and len(rows) == 5 and n_pre == 0 and n_imp >= 3 and all_inert and not coinbase
    result(confirmed, '0/5 d23-fix02 vectors meet the SPEC-04:244 precondition; all 5 are inert under every reading; %d use NAME_UPDATE txs with no '
           'name input; %d carry a lineage/registration name mismatch; no self_change_coinbase vector' % (n_imp, n_mis))

if __name__ == '__main__':
    run(main)
