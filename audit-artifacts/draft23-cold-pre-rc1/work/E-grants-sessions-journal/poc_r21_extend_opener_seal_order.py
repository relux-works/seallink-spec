"""Re-check of draft.21 MEDIUM E3-04(b) / M-10 (op="extend" opener_auth_seal check BEFORE backing-grant re-check had no
discriminating vector) plus the D22-FIX-08 "durable SEAL_SPENT closure" claim on both opener-seal paths.

For every session_lifecycle op="extend" step classify: extender's auth-entry seal == opener's seal (then step-4 auth decides),
opener seal spent on the step's chain, backing grant invalid on that chain (tip >= not_after_height or grant seal spent).
A discriminating step needs a DISTINCT extender seal + spent opener seal + invalid backing grant.
Then checks whether any vector demonstrates that the SEAL_SPENT closure is DURABLE (a later step on a chain where the opener
seal is unspent still refuses) for (i) the extend path and (ii) the per-use bearer path (SPEC-06 §5.2 "MUST immediately persist a
durable SEAL_SPENT closure").
CONFIRMED = the extend order is still undiscriminated; output also reports the per-use durability coverage.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run

S6 = 'spec/SPEC-06-grants-and-delegation.md'


def spent(chain, seal):
    if not seal:
        return None
    t = (chain.get('txs') or {}).get(seal['txid'])
    if not t:
        return None
    o = (t.get('outputs') or {}).get(str(seal['vout'])) or {}
    return o.get('spent_by_txid') is not None


def grants(b):
    g = (b or {}).get('grants') or []
    return list(g.values()) if isinstance(g, dict) else g


def main():
    print('Normative text (draft.22):')
    quote(S6, 'verify pinned **`existing.opener_auth_seal`** (and `existing.member_entry_seal` when present) against `FencedJournal` closures and live `ChainView` **strictly BEFORE** re-checking the backing grant')
    quote(S6, '(if closed or spent, durably persist a `SEAL_SPENT` closure and return operational refusal **`SESSION_INVALID`**')
    quote(S6, '(any mempool/confirmed spend or persisted closure MUST immediately persist a durable `SEAL_SPENT` closure and refuse `SESSION_INVALID`!)')
    disc, rows = [], []
    ext_durable, use_refusals, use_durable = [], [], []
    for cid, c in security_cases().items():
        if c['runner'] != 'session_lifecycle':
            continue
        opener = None; opener_closed_by = None
        steps = c['inputs'].get('steps') or []
        for k, s in enumerate(steps):
            so = (s.get('session_open') or {}).get('payload') or {}
            ch = s.get('chain') or {}
            rap = ((s.get('bundle') or {}).get('recipient_auth_proof') or {}).get('entry') or {}
            if s['kind'] == 'session_open' and so.get('op') == 'open' and s.get('want_verdict') == 'ADMIT' and rap:
                opener = rap.get('seal')
            if s['kind'] == 'session_open' and so.get('op') == 'extend' and opener:
                g = grants(s.get('bundle'))
                gp = g[0]['payload'] if g else {}
                g_invalid = bool(gp) and (ch.get('tip_height', 0) >= gp.get('not_after_height', 1 << 62)
                                          or bool(spent(ch, (gp.get('revocation') or {}).get('seal'))))
                row = (cid, s['label'], rap.get('seal') == opener, spent(ch, opener), g_invalid, (s.get('want_verdict'), s.get('want_refusal')))
                rows.append(row)
                if rap.get('seal') != opener and spent(ch, opener) and g_invalid and row[5] == ('REFUSE', 'SESSION_INVALID'):
                    disc.append(row)
                if spent(ch, opener) and s.get('want_refusal') == 'SESSION_INVALID':
                    opener_closed_by = 'extend'
                elif opener_closed_by == 'extend' and spent(ch, opener) is False and s.get('want_verdict') == 'REFUSE':
                    ext_durable.append((cid, s['label']))
            if s['kind'] == 'bearer_session' and opener:
                if spent(ch, opener) and s.get('want_refusal') == 'SESSION_INVALID':
                    use_refusals.append((cid, s['label'])); opener_closed_by = opener_closed_by or 'use'
                elif opener_closed_by == 'use' and spent(ch, opener) is False and s.get('want_verdict') == 'REFUSE':
                    use_durable.append((cid, s['label']))
    for r in rows:
        print('  extend step', r)
    print('  discriminating extend steps (distinct extender seal + spent opener seal + invalid grant -> SESSION_INVALID):', disc or 'none')
    print('  extend-path durability demonstrated (later step, opener seal unspent on chain, still refused):', ext_durable or 'none')
    print('  per-use refusals on a spent opener seal:', use_refusals or 'none')
    print('  per-use durability demonstrated (later step on an unspent chain still refused / reopen SEAL_SPENT):', use_durable or 'none')
    finish(not disc, ('extend opener-seal order still undiscriminated' if not disc else
                      f'{len(disc)} extend step(s) now discriminate the opener-seal-before-grant order (M-10 extend item fixed); '
                      f'extend-path closure durability shown by {len(ext_durable)} step(s), per-use durability by {len(use_durable)}'))


run(main)
