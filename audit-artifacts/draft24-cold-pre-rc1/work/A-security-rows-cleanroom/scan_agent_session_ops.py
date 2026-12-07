#!/usr/bin/env python3
"""Every agent/session invocation point (invocation runner, multi_step_journal steps, bearer steps) with its op, the
matched capability quotas, the journal's pre-seeded usage, and the wanted outcome; flags whether a QUOTA_EXCEEDED on
op=checkpoint can only be explained by the D24 'checkpoint reserves 1 start' rule (i.e. starts exhausted while no
duration quota / or duration arg present and sufficient)."""
import json, os, sys
W = os.path.dirname(os.path.abspath(__file__))
d = json.load(open('vectors/security-conformance.json'))
def pay(x): return x.get('payload', x) if isinstance(x, dict) else {}
pts = []
def visit(c, where, inv, bundle, want, journal):
    p = pay(inv)
    if p.get('action') != 'agent/session': return
    a = p.get('arguments') or {}
    caps = []
    gs = (bundle or {}).get('grants') or []
    for g in (gs if isinstance(gs, list) else list(gs.values())):
        for cp in pay(g).get('capabilities', []) or []:
            if cp.get('action') == 'agent/session' and cp.get('target') == p.get('target'):
                caps.append([(q['kind'], q['unit'], q['window'], q['max']) for q in cp.get('quotas', []) or []])
    used = [(u['quota_key'][0], u['quota_key'][2], u['used']) for u in ((journal or {}).get('quotas_used') or [])]
    pts.append({'case': c['id'], 'where': where, 'op': a.get('op'), 'has_wall': 'max_wall_sec' in a or 'max_duration_sec' in a, 'caps': caps, 'seeded_used': used, 'want': want})
for c in d['cases']:
    i = c['inputs']
    if c['runner'] == 'invocation':
        visit(c, 'inputs', i.get('invocation'), i.get('bundle'), (c['expected_verdict'], c['expected_refusal']), i.get('journal'))
    for k, s in enumerate(i.get('steps') or []):
        if isinstance(s, dict) and s.get('invocation'):
            visit(c, f'steps[{k}]', s.get('invocation'), s.get('bundle'), (s.get('want_verdict'), s.get('want_refusal')), i.get('journal') if k == 0 else None)
json.dump(pts, open(os.path.join(W, 'scan_agent_session_ops.json'), 'w'), indent=1)
from collections import Counter
print(Counter(p['op'] for p in pts))
for p in pts:
    if p['op'] in ('checkpoint', 'halt'): print('  ', p)
