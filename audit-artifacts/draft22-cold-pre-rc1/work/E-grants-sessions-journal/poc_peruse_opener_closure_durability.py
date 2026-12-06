"""E-NEW (MEDIUM, missing vector): the per-use bearer-session "durable SEAL_SPENT closure" on a spent opener_auth_seal
(SPEC-06 §5.2, D22-FIX-08) is never asserted by a vector.

SPEC-06 §5.2: per-use verification "checks opener_auth_seal ... against FencedJournal closures and live ChainView (any
mempool/confirmed spend or persisted closure MUST immediately persist a durable SEAL_SPENT closure and refuse SESSION_INVALID!)".
The only per-use vector on a spent opener seal (d19-dec8c-bearer-session-opener-auth-seal-spent-refuse) ends at the refusal:
no later step on a chain where the spend is gone (mempool eviction / reorg), no reopen, no entries/closures delta. The
bearer_session runner offers only expect_zero_writes (and it is not set there). An implementation that refuses SESSION_INVALID
without writing the closure passes every vector, so the halt can silently lift after mempool eviction.
(The extend path IS covered: d21-fix28-session-extend-journal-closure-opener-seal-refuse steps 2-3.)
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, line, find, finish, run

S6 = 'spec/SPEC-06-grants-and-delegation.md'


def spent(chain, seal):
    t = (chain.get('txs') or {}).get(seal['txid']) if seal else None
    o = ((t or {}).get('outputs') or {}).get(str(seal['vout'])) if seal else None
    return None if o is None else (o.get('spent_by_txid') is not None)


def main():
    print('Normative text:')
    quote(S6, '(any mempool/confirmed spend or persisted closure MUST immediately persist a durable `SEAL_SPENT` closure and refuse `SESSION_INVALID`!)')
    quote('vectors/RUNNERS.md', '`opener_auth_seal` & superseded-token rejection & `member_entry_seal` checks')
    row = line('vectors/RUNNERS.md', find('vectors/RUNNERS.md', '| `bearer_session` | Both |'))
    print('  bearer_session runner post-condition keys offered:', [k for k in ('expect_zero_writes', 'expect_closures_delta', 'expect_entries_delta') if f'`{k}`' in row])
    hits, durable = [], []
    for cid, c in security_cases().items():
        if c['runner'] == 'bearer_session':
            i = c['inputs']
            sess = (i.get('journal') or {}).get('sessions') or {}
            for v in sess.values():
                if v.get('opener_auth_seal') and spent(i['chain'], v['opener_auth_seal']) and c['expected_refusal'] == 'SESSION_INVALID':
                    hits.append((cid, 'single-call', i.get('expect_zero_writes')))
        if c['runner'] != 'session_lifecycle':
            continue
        opener, refused_at = None, None
        for k, s in enumerate(c['inputs'].get('steps') or []):
            so = (s.get('session_open') or {}).get('payload') or {}
            rap = ((s.get('bundle') or {}).get('recipient_auth_proof') or {}).get('entry') or {}
            if s['kind'] == 'session_open' and so.get('op') == 'open' and s.get('want_verdict') == 'ADMIT' and rap:
                opener = rap['seal']
            if s['kind'] == 'bearer_session' and opener:
                sp = spent(s.get('chain') or {}, opener)
                if sp and s.get('want_refusal') == 'SESSION_INVALID':
                    refused_at = k; hits.append((cid, s['label'], s.get('expect_zero_writes')))
                elif refused_at is not None and sp is False and s.get('want_verdict') == 'REFUSE':
                    durable.append((cid, s['label']))
            if s['kind'] == 'session_open' and refused_at is not None and so.get('op') in ('open', 'extend') and s.get('want_refusal') in ('SEAL_SPENT', 'SESSION_INVALID'):
                durable.append((cid, s['label']))
    print('  per-use refusals on a spent opener_auth_seal:', hits)
    print('  vectors proving the per-use closure was persisted:', durable or 'none')
    finish(bool(hits) and not durable,
           f'{len(hits)} per-use opener-seal refusal(s), 0 vectors assert the MUST-persist SEAL_SPENT closure (no later unspent-chain step, no reopen, no write-count assertion)')


run(main)
