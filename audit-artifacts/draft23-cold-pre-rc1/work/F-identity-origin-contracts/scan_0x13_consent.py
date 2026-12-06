"""Task 3 (D23-FIX-02): text-only evaluation of SPEC-04:244 check (iii) (T_offer consent count) for every 0x13 frame in every
origin_status case, under three readings:
  S  strict main rule: candidate's creating tx is a 0x7100 owner-authored update/self-funded FIRSTUPDATE that is IN b2_reg's
     names[] lineage (confirmed < h_13) and the consumed output's spk == that update's trailing spk;
  N  name-matching: creating tx is 0x7100, confirmed < h_13, carries a NAME_UPDATE/FIRSTUPDATE output whose name == b2_reg's
     name (from names[] registration match, else b2_reg tx) and whose trailing spk == consumed spk;
  D  D23-FIX-02 parenthetical (SPEC-04:244): when b2_reg is missing from names[], count 0x7100 name-tx prevouts with matching
     trailing spk EXCEPT those whose name output carries B_1's own active name, or (b2_reg tx present) a name != b2_reg's name.
Clean-room: vectors + text only."""
import sys, os, json, gzip, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl_ledger as C
from fcommon import iter_security_cases

def name_outs(tx):
    for v, o in (tx.get('outputs') or {}).items():
        try:
            p = C.parse_cnamescript(bytes.fromhex(o.get('script_pubkey_hex', '')))
        except Exception:
            p = None
        if p: yield int(v), p

def frames_13(ch):
    """yield (tx13_txid, tx13, frame dict, b1_name) for each 0x13 frame on a names[] update (owner-authored or not)."""
    names = ch.get('names') or {}
    txs = ch.get('txs') or {}
    seen = set()
    for nm, lin in names.items():
        for u in lin.get('updates', []):
            ops = u.get('opreturns') or ([u['opreturn_hex']] if u.get('opreturn_hex') else [])
            for o in ops:
                if o.startswith('6a05534c4e4b13') and len(o) == 164:
                    b = bytes.fromhex(o); pl = b[8:]
                    fr = {'b2_txid': pl[33:65].hex(), 'b2_vout': int.from_bytes(pl[65:69], 'little'), 'delay': int.from_bytes(pl[69:73], 'little')}
                    seen.add(u['txid'])
                    yield u['txid'], txs.get(u['txid']), fr, nm, u
    for t, tx in txs.items():
        if t in seen: continue
        for o in list((tx.get('outputs') or {}).values()):
            s = o.get('script_pubkey_hex', '')
            if s.startswith('6a05534c4e4b13') and len(s) == 164:
                pl = bytes.fromhex(s)[8:]
                fr = {'b2_txid': pl[33:65].hex(), 'b2_vout': int.from_bytes(pl[65:69], 'little'), 'delay': int.from_bytes(pl[69:73], 'little')}
                b1 = None
                for _, p in name_outs(tx):
                    b1 = p['args'][0].decode('utf-8', 'replace')
                yield t, tx, fr, b1, None

def evaluate(c):
    ch = c['inputs'].get('chain') or {}
    names = ch.get('names') or {}; txs = ch.get('txs') or {}
    out = []
    for t13, tx13, fr, b1name, u13 in frames_13(ch):
        h13 = (u13 or {}).get('confirmed_height') if u13 else (tx13 or {}).get('confirmed_height')
        b2lin_name = None
        for nm, lin in names.items():
            r = lin.get('registration') or {}
            if r.get('txid') == fr['b2_txid'] and r.get('vout') == fr['b2_vout']:
                b2lin_name = nm
        for nm, regs in (ch.get('name_registrations') or {}).items():
            for lin in regs:
                r = lin.get('registration') or {}
                if r.get('txid') == fr['b2_txid'] and r.get('vout') == fr['b2_vout'] and b2lin_name is None:
                    b2lin_name = nm
        b2tx = txs.get(fr['b2_txid'])
        b2tx_name = None
        if b2tx:
            for v, p in name_outs(b2tx):
                if v == fr['b2_vout'] and p['op'] == 'NAME_FIRSTUPDATE':
                    b2tx_name = p['args'][0].decode('utf-8', 'replace')
        b2name = b2lin_name or b2tx_name
        b2lin = names.get(b2lin_name) if b2lin_name else None
        b2_upd_txids = {x['txid']: x for x in (b2lin or {}).get('updates', [])} if b2lin else {}
        qS = qN = qD = 0; cand = []; missing_ptx = []
        if tx13 is None:
            out.append(dict(t13=t13, h13=h13, tx13_missing=True, b2lin=b2lin_name, b2tx=b2tx_name)); continue
        for inp in tx13.get('inputs') or []:
            ptx = txs.get(inp.get('prev_txid'))
            if ptx is None:
                missing_ptx.append(inp.get('prev_txid', '')[:8]); continue
            o = (ptx.get('outputs') or {}).get(str(inp.get('prev_vout'))) or {}
            spk = o.get('script_pubkey_hex') or inp.get('prevout_script_pubkey_hex') or ''
            try:
                if C.parse_cnamescript(bytes.fromhex(spk)):
                    continue   # a name input (B_1's own name UTXO)
            except Exception:
                pass
            ph = ptx.get('confirmed_height'); ver = ptx.get('version')
            nouts = list(name_outs(ptx))
            early = ph is not None and h13 is not None and ph < h13
            match_spk = [p for _, p in nouts if p['op'] in ('NAME_UPDATE', 'NAME_FIRSTUPDATE') and p['trailing'].hex() == spk]
            nm_list = [p['args'][0].decode('utf-8', 'replace') for p in match_spk]
            sighash = [w[-2:] for w in (inp.get('witness') or [])[:-1]]
            cand.append(dict(prev=inp.get('prev_txid', '')[:8] + ':' + str(inp.get('prev_vout')), ver=ver, ph=ph, names=nm_list, in_b2lin=inp.get('prev_txid') in b2_upd_txids, sig=sighash))
            if ver == 0x7100 and early:
                upd = b2_upd_txids.get(inp.get('prev_txid'))
                if upd is not None and upd.get('output_script_hex') and C.parse_cnamescript(bytes.fromhex(upd['output_script_hex'])) and \
                   C.parse_cnamescript(bytes.fromhex(upd['output_script_hex']))['trailing'].hex() == spk:
                    qS += 1
                if b2name is not None and b2name in nm_list:
                    qN += 1
                if b2lin is None:
                    ok = bool(match_spk)
                    if ok and b1name in nm_list: ok = False
                    if ok and b2tx_name is not None and b2tx_name not in nm_list: ok = False
                    qD += ok
                else:
                    qD += (b2name in nm_list)
        out.append(dict(t13=t13[:8], h13=h13, b2lin=b2lin_name, b2lin_trunc=(b2lin or {}).get('history_truncated'), b2tx=b2tx_name, b1=b1name,
                        qS=qS, qN=qN, qD=qD, missing_ptx=missing_ptx, cands=cand))
    return out

if __name__ == '__main__':
    src = sys.argv[1] if len(sys.argv) > 1 else None
    cases = (json.loads(l) for l in gzip.open(src, 'rt')) if src else iter_security_cases()
    diff = 0; total = 0; rows = []
    for c in cases:
        if c['runner'] != 'origin_status': continue
        ev = evaluate(c)
        if not ev: continue
        total += 1
        a = {k: v for k, v in c['inputs'].items() if k.startswith('expect_rebind') or k == 'expect_active_name'}
        flag = any(e.get('qS') != e.get('qD') or e.get('qN') != e.get('qD') for e in ev if 'qS' in e)
        diff += flag
        rows.append((flag, c['id'], c['expected_verdict'], c['expected_refusal'], a, ev))
    print('cases with 0x13 frames:', total, '; cases where readings S/N/D disagree:', diff)
    for flag, cid, v, r, a, ev in rows:
        if flag or cid.startswith('d23-fix02') or cid.startswith('d22-fix03') or 'dec2' in cid or 'missing-b2' in cid:
            print(('DIFF ' if flag else 'same ') + cid, v, r, a)
            for e in ev:
                print('      ', {k: e[k] for k in e if k != 'cands'})
                for cd in e.get('cands', []): print('          cand', cd)
