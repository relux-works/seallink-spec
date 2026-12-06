"""Task 4 / F-08: evaluate SPEC-04:130 incoming-guardian assent freshness for every seallink-guardian/1 record in every
origin bundle of every slice-F case: ref_time = activation (0x12/0x0d) tx block_time (MTP); rules
  expires_at - issued_at <= 259200, issued_at <= ref_time + 7200 (block_time_lag_slack_seconds), ref_time < expires_at,
  missing block_time -> zero_authority (D23-FIX-07f).
Clean-room: vectors + text only."""
import sys, os, json, gzip, hashlib, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, jcs

def oid(payload):
    return hashlib.sha256(jcs(payload)).hexdigest()

def bundles(inp):
    for k in ('origin_bundle', 'issuer_origin_bundle'):
        if isinstance(inp.get(k), dict): yield k, inp[k]
    for k in ('origin_bundles_by_oid',):
        if isinstance(inp.get(k), dict):
            for o, b in inp[k].items():
                if isinstance(b, dict): yield k + ':' + o[:8], b
    b = inp.get('bundle')
    if isinstance(b, dict):
        if isinstance(b.get('origin_bundle'), dict): yield 'bundle.origin_bundle', b['origin_bundle']
        for o, ob in (b.get('origin_bundles_by_oid') or {}).items():
            if isinstance(ob, dict): yield 'bundle.obo:' + o[:8], ob

def find_spender(txs, op):
    for t, tx in txs.items():
        for i in tx.get('inputs') or []:
            if i.get('prev_txid') == op.get('txid') and i.get('prev_vout') == op.get('vout'):
                return t, tx
    return None, None

def evaluate(c):
    inp = c['inputs']; ch = inp.get('chain') or {}; txs = ch.get('txs') or {}
    out = []
    for bk, ob in bundles(inp):
        grs = ob.get('guardian_records') or []
        gas = ob.get('guardian_assents') or []
        if not isinstance(grs, list): continue
        for gr in grs:
            if not isinstance(gr, dict) or not isinstance(gr.get('payload'), dict): continue
            p = gr['payload']
            if p.get('activation_mode') not in ('initial', 'appointed'): continue
            gid = oid(p)
            st, stx = find_spender(txs, p.get('prev_outpoint') or {})
            bt = (stx or {}).get('block_time') if stx else None
            h = (stx or {}).get('confirmed_height') if stx else None
            if bt is None and stx is not None and isinstance(ch.get('block_times'), dict):
                bt_fallback = ch['block_times'].get(str(h))
            else:
                bt_fallback = None
            ga = [a for a in gas if isinstance(a, dict) and isinstance(a.get('payload'), dict) and a['payload'].get('target_type') == 'seallink-guardian/1'
                  and a['payload'].get('target_id') == gid]
            if not ga:
                status = 'no-assent'
            elif stx is None:
                status = 'no-activation-tx'
            elif bt is None:
                status = 'missing-block_time' + ('(block_times fallback %s)' % bt_fallback if bt_fallback is not None else '')
            else:
                a = ga[0]['payload']; ia, ea = a.get('issued_at'), a.get('expires_at')
                fails = []
                if ea - ia > 259200: fails.append('ttl>259200')
                if not ia <= bt + 7200: fails.append('issued_at > ref+7200')
                if not bt < ea: fails.append('ref_time >= expires_at')
                status = 'fresh' if not fails else 'STALE:' + ','.join(fails)
            out.append(dict(bundle=bk, slot=p.get('slot'), mode=p.get('activation_mode'), guardian=(p.get('guardian') or {}).get('name'),
                            act_tx=(st or '')[:8], h=h, bt=bt, assent=[(x['payload'].get('issued_at'), x['payload'].get('expires_at')) for x in ga], status=status))
    return out

if __name__ == '__main__':
    src = sys.argv[1] if len(sys.argv) > 1 else None
    cases = (json.loads(l) for l in gzip.open(src, 'rt')) if src else iter_security_cases()
    by = collections.Counter(); ex = collections.defaultdict(list)
    for c in cases:
        ev = evaluate(c)
        for e in ev:
            key = (e['status'].split(':')[0].split('(')[0], c['expected_verdict'])
            by[key] += 1
            ex[key].append((c['runner'], c['id'], c['expected_refusal'], e))
    print('guardian-record freshness status x expected verdict:')
    for k, v in sorted(by.items()): print('  ', k, v)
    for k in sorted(ex):
        if k[0] in ('STALE', 'missing-block_time', 'no-activation-tx'):
            print('==', k, len(ex[k]))
            for r in ex[k][:400]: print('    ', r[0], r[1], r[2], {kk: r[3][kk] for kk in ('bundle', 'slot', 'mode', 'guardian', 'act_tx', 'h', 'bt', 'assent', 'status')})
