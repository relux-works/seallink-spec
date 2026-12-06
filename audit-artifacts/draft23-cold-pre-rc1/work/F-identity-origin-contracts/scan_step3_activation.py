"""Task 2 (D23-FIX-12): text-only Step-3 activation evaluation (SPEC-04:251/:256/:258/:260, SPEC-02:150-152) for every
origin_status case carrying an owner-authored 0x13 frame whose B_2 lineage is present. For each: maturity H = h_13 + D,
first owner-authored (sighash [1], new_spk == prev_spk) b2_reg update at h >= H writing link.origin == origin_id clears
awaiting_activation (inert non-SIGHASH_ALL updates are ignored, D23-FIX-12); a later owner-authored alien link.origin ->
ORIGIN_BINDING_INVALID. Compared against expectations of cases that promote. Clean-room."""
import sys, os, json, gzip, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl_ledger as C
from slcrypto import object_id
from fcommon import iter_security_cases

def val(u):
    p = C.parse_cnamescript(bytes.fromhex(u['output_script_hex']))
    if not p: return None, None
    try: v = json.loads(p['args'][-1].decode()) if p['args'][-1] else {}
    except Exception: v = None
    return v, p['trailing']

def frames13(ch):
    for nm, lin in (ch.get('names') or {}).items():
        for k, u in enumerate(lin.get('updates', [])):
            for o in (u.get('opreturns') or ([u['opreturn_hex']] if u.get('opreturn_hex') else [])):
                o = o if isinstance(o, str) else ''
                if o.startswith('6a05534c4e4b13') and len(o) == 164:
                    pl = bytes.fromhex(o)[8:]
                    yield nm, u, pl[33:65].hex(), int.from_bytes(pl[65:69], 'little'), int.from_bytes(pl[69:73], 'little')

def evaluate(c):
    i = c['inputs']; ch = i.get('chain') or {}; ob = i.get('origin_bundle')
    if not isinstance(ob, dict) or not isinstance(ob.get('origin'), dict): return []
    oid = object_id(ob['origin']['payload'])
    out = []
    for b1, u13, b2tx, b2v, D in frames13(ch):
        b2 = [(nm, l) for nm, l in (ch.get('names') or {}).items() if (l.get('registration') or {}).get('txid') == b2tx and (l.get('registration') or {}).get('vout') == b2v]
        if not b2: continue
        nm, lin = b2[0]; H = u13['confirmed_height'] + D
        act = None; alien = None; prev_t = None
        for k, u in enumerate(lin.get('updates', [])):
            v, t = val(u)
            sh = (u.get('prev_input') or {}).get('sighash_bytes')
            oa = k > 0 and sh == [1] and t == prev_t
            lo = ((v or {}).get('link') or {}).get('origin') if isinstance(v, dict) else None
            if u['confirmed_height'] >= H and oa:
                if act is None and lo == oid: act = u['confirmed_height']
                elif act is not None and lo and lo != oid and alien is None: alien = u['confirmed_height']
            prev_t = t
        state = 'alien' if alien else ('activated' if act else 'awaiting')
        out.append(dict(b1=b1, b2=nm, h13=u13['confirmed_height'], H=H, act=act, alien=alien, state=state, tip=ch.get('tip_height'), at=i.get('at_height')))
    return out

if __name__ == '__main__':
    src = sys.argv[1] if len(sys.argv) > 1 else None
    cases = (json.loads(l) for l in gzip.open(src, 'rt')) if src else iter_security_cases()
    tally = collections.Counter(); rows = []
    for c in cases:
        if c['runner'] != 'origin_status': continue
        ev = evaluate(c)
        if not ev: continue
        i = c['inputs']; exp = (c['expected_verdict'], c['expected_refusal'])
        ea = i.get('expect_active_name'); ro = i.get('expect_rebind_outcome')
        for e in ev:
            promoted_expected = (ro == 'promoted') or (ea == e['b2'])
            if promoted_expected:
                ok = e['state'] == 'activated' or (e['at'] is not None and e['at'] < (e['act'] or 10**9))
                tally['promoted-expected/' + ('OK' if ok else 'MISMATCH')] += 1
                if not ok: rows.append(('MISMATCH', c['id'], exp, ea, ro, e))
            elif exp == ('REFUSE', 'ORIGIN_BINDING_INVALID') and e['tip'] >= e['H'] and e['at'] is None:
                tally['OBI/' + e['state']] += 1
                rows.append(('OBI', c['id'], exp, ea, ro, e))
    print(dict(tally))
    for r in rows: print(r)
