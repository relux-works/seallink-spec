#!/usr/bin/env python3
"""Scan session_lifecycle cases: (1) bearer uses whose matched capability declares NO quota for a session.quotas key that
is applicable (resource == target, or cost/tokens/bytes/duration kind) -> the D24-FIX-12/F-31 'additional applicable
session quota' rule; (2) session_open close/extend steps: exp - decision_now vs the +3600 ceiling / close exemption,
and extend steps that also drop or widen prior session quotas (non-isolation of the ceiling rule)."""
import json, os, sys
W = os.path.dirname(os.path.abspath(__file__))
d = json.load(open('vectors/security-conformance.json'))
def pay(x): return x.get('payload', x) if isinstance(x, dict) else {}
def qk(q): return (q['kind'], q['resource'], q['unit'], q['window'])
f31, close_pts, ext_pts = [], [], []
for c in d['cases']:
    if c['runner'] != 'session_lifecycle': continue
    sess_q = {}   # label-less: track latest open/extend quotas per session (single-session cases mostly)
    prev_q = None
    for k, s in enumerate(c['inputs']['steps']):
        if s.get('kind') == 'session_open':
            p = pay(s.get('session_open')); op = p.get('op'); now = (s.get('chain') or {}).get('now')
            if op in ('open', 'extend'):
                if op == 'extend':
                    newk = {qk(q): int(q['max']) for q in p.get('quotas', [])}
                    dropped = [x for x in (prev_q or {}) if x not in newk]
                    widened = [x for x in (prev_q or {}) if x in newk and newk[x] > prev_q[x]]
                    ext_pts.append({'case': c['id'], 'step': k, 'exp_minus_now': (p.get('exp') - now) if now else None, 'want': (s.get('want_verdict'), s.get('want_refusal')), 'dropped_prior_quotas': len(dropped), 'widened': len(widened)})
                prev_q = {qk(q): int(q['max']) for q in p.get('quotas', [])}
                sess_q = prev_q
            elif op == 'close':
                close_pts.append({'case': c['id'], 'step': k, 'exp_minus_now': (p.get('exp') - now) if now else None, 'iat_minus_now': (p.get('iat') - now) if now else None, 'want': (s.get('want_verdict'), s.get('want_refusal'))})
        elif s.get('kind') == 'bearer_session':
            g = pay(s.get('grant_env')); target = s.get('target'); action = s.get('action')
            caps = [cp for cp in (g.get('capabilities') or []) if cp.get('action') == action and cp.get('target') == target]
            for cp in caps[:1]:
                capk = {qk(q) for q in cp.get('quotas', []) or []}
                extra = [x for x in (sess_q or {}) if x not in capk and (x[1] == target or x[0] in ('seallink/cost', 'seallink/tokens', 'seallink/bytes', 'seallink/duration'))]
                if extra:
                    f31.append({'case': c['id'], 'step': k, 'cap_has_quotas': bool(capk), 'extra_session_keys': extra, 'want': (s.get('want_verdict'), s.get('want_refusal')), 'expect_debit_count': s.get('expect_debit_count')})
out = {'f31_points': f31, 'close_points': close_pts, 'extend_points': ext_pts}
json.dump(out, open(os.path.join(W, 'scan_session_quota_rules.json'), 'w'), indent=1)
print('F-31 additional-applicable-session-quota points:', len(f31))
for x in f31: print('  ', x)
print('close steps:', len(close_pts), '| admitted closes with exp-now > 3600:', sum(1 for x in close_pts if x['want'][0] == 'ADMIT' and (x['exp_minus_now'] or 0) > 3600))
for x in close_pts: print('  ', x)
print('extend steps:', len(ext_pts))
for x in ext_pts: print('  ', x)
