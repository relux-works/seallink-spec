"""E3-F4: the D21-FIX-24 rule "op=extend checks existing.opener_auth_seal strictly BEFORE re-checking the backing grant"
has no discriminating vector. For every op="extend" step in session_lifecycle cases, classify:
  same_seal  = extender's recipient_auth_proof.entry.seal == opener's seal (then SPEC-06 §5 step 4 auth fires first)
  opener_spent, grant_invalid (tip >= not_after_height or grant seal spent).
A discriminating step needs: not same_seal AND opener_spent AND grant_invalid."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, quote, finish, run


def seal_spent(chain, seal):
    t = (chain.get('txs') or {}).get(seal['txid'])
    if not t:
        return None
    o = (t.get('outputs') or {}).get(str(seal['vout']))
    return bool(o and o.get('spent_by_txid'))


def grants(bundle):
    g = bundle.get('grants') or []
    return list(g.values()) if isinstance(g, dict) else g


def main():
    print('Normative text:')
    quote('spec/SPEC-06-grants-and-delegation.md', 184, '4. Caller signature authentication (recipient key/group/name')
    quote('spec/SPEC-06-grants-and-delegation.md', 185, 'verify pinned **`existing.opener_auth_seal`**')
    quote('spec/SPEC-06-grants-and-delegation.md', 185, '**strictly BEFORE** re-checking the backing grant (`SESSION_INVALID` if closed/spent')
    rows, disc = [], []
    for cid, c in security_cases().items():
        if c['runner'] != 'session_lifecycle':
            continue
        opener = None
        for s in c['inputs'].get('steps', []):
            so = s.get('session_open') or {}
            op = so.get('payload', {}).get('op')
            b = s.get('bundle') or {}
            rap = (b.get('recipient_auth_proof') or {}).get('entry', {})
            if op == 'open' and s.get('want_verdict') == 'ADMIT' and rap:
                opener = rap.get('seal')
            if op != 'extend':
                continue
            ch = s.get('chain') or {}
            ext = rap.get('seal')
            g = grants(b)[0]['payload'] if grants(b) else {}
            tip = ch.get('tip_height')
            g_invalid = bool(g and tip is not None and tip >= g.get('not_after_height', 1 << 60))
            if g and g.get('revocation', {}).get('seal'):
                g_invalid = g_invalid or bool(seal_spent(ch, g['revocation']['seal']))
            row = dict(case=cid, step=s.get('label'), same_seal=(ext == opener), opener_spent=(seal_spent(ch, opener) if opener else None),
                       grant_invalid=g_invalid, want=(s.get('want_verdict'), s.get('want_refusal')))
            rows.append(row)
            if opener and ext != opener and row['opener_spent'] and g_invalid:
                disc.append(row)
    for r in rows:
        print('  ', r)
    print('discriminating extend steps (distinct extender seal + spent opener seal + invalid backing grant):', disc or 'none')
    fx = [r for r in rows if r['case'] == 'd21-fix24-session-extend-revoked-opener-seal-before-grant-refuse']
    note = security_cases()['d21-fix24-session-extend-revoked-opener-seal-before-grant-refuse']['note']
    print('D21-FIX-24 labelled vector:', fx)
    print('its note:', note)
    finish(not disc and fx and fx[0]['same_seal'] and fx[0]['want'] == ('REFUSE', 'SEAL_SPENT'),
           f'{len(rows)} extend steps, 0 discriminate the opener-seal-before-grant order; labelled vector is decided at step 4 (same seal) with SEAL_SPENT while its note claims SESSION_INVALID')


run(main)
