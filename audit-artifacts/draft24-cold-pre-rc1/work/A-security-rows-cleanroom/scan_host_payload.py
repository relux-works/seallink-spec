#!/usr/bin/env python3
"""Task 4 scanner (vectors data only, clean-room): every security-conformance evaluation point that
executes a digest/path-bound action (agent/tool, agent/brief, mail/send, agent/guardian-message) and
whether the host payload/path inputs required by the D24-FIX-01 zero-default contract are present & matching.
Writes host_payload_scan.json and prints a summary."""
import json, hashlib, os, sys, collections
W = os.path.dirname(os.path.abspath(__file__))
d = json.load(open('vectors/security-conformance.json'))
cases = d['cases']
NEED = {'agent/tool': ('raw_input_hex', 'input_sha256'), 'agent/brief': ('raw_brief_hex', 'brief_sha256'),
        'mail/send': ('raw_body_hex', 'body_sha256'), 'agent/guardian-message': ('raw_message_hex', 'message_sha256')}
pts = []
def payload_of(inv):
    if not isinstance(inv, dict): return None
    p = inv.get('payload', inv)
    return p if isinstance(p, dict) else None
def add(case, where, action, args, src, want_v, want_r, extra=None):
    if action not in NEED: return
    rawk, dk = NEED[action]
    raw = src.get(rawk) if isinstance(src, dict) else None
    args = args if isinstance(args, dict) else {}
    st = []
    if raw is None: st.append('OMIT_' + rawk)
    else:
        try:
            b = bytes.fromhex(raw)
            if hashlib.sha256(b).hexdigest() != args.get(dk): st.append('MISMATCH_' + rawk)
            if action == 'mail/send' and str(len(b)) != args.get('size_bytes'): st.append('SIZE_MISMATCH')
        except Exception as e: st.append('BADHEX_' + rawk)
    if action == 'agent/tool' and 'resource_path' in args:
        erp = src.get('executed_resource_path') if isinstance(src, dict) else None
        if erp is None: st.append('OMIT_executed_resource_path')
        elif erp != args['resource_path']: st.append('MISMATCH_executed_resource_path')
    pts.append({'case': case['id'], 'runner': case['runner'], 'where': where, 'action': action,
                'status': st or ['OK'], 'want_verdict': want_v, 'want_refusal': want_r,
                'case_verdict': case.get('expected_verdict'), 'case_refusal': case.get('expected_refusal'), **(extra or {})})
for c in cases:
    r = c['runner']; inp = c['inputs']; ev, er = c.get('expected_verdict'), c.get('expected_refusal')
    if r in ('invocation', 'two_phase_commit', 'commit_edge'):
        p = payload_of(inp.get('invocation'))
        if p: add(c, 'inputs.invocation', p.get('action'), p.get('arguments'), inp, ev, er)
        p2 = payload_of(inp.get('post_restart_new_invocation'))
        if p2: add(c, 'inputs.post_restart_new_invocation', p2.get('action'), p2.get('arguments'), inp, ev, er)
    elif r == 'bearer_session':
        add(c, 'inputs', inp.get('action'), inp.get('arguments'), inp, ev, er)
    elif r == 'single_use_anti_dos':
        for k in ('good_invocation', 'foreign_invocation'):
            p = payload_of(inp.get(k))
            if p: add(c, 'inputs.' + k, p.get('action'), p.get('arguments'), inp, ev if k == 'good_invocation' else 'REFUSE', er if k == 'good_invocation' else 'SEAL_SPENT')
    elif r in ('sibling_rows_replay', 'multi_step_journal', 'restart_recovery', 'session_lifecycle'):
        for sk in ('steps', 'pre_restart_steps', 'post_restart_steps'):
            for i, s in enumerate(inp.get(sk) or []):
                if not isinstance(s, dict): continue
                kind = s.get('kind')
                if r == 'session_lifecycle' and kind == 'bearer_session':
                    add(c, f'{sk}[{i}]', s.get('action'), s.get('arguments'), s, s.get('want_verdict'), s.get('want_refusal'))
                elif r == 'multi_step_journal' and kind in ('invocation', 'bearer_session'):
                    if kind == 'invocation':
                        p = payload_of(s.get('invocation'))
                        if p: add(c, f'{sk}[{i}]', p.get('action'), p.get('arguments'), s, s.get('want_verdict'), s.get('want_refusal'))
                    else:
                        add(c, f'{sk}[{i}]', s.get('action'), s.get('arguments'), s, s.get('want_verdict'), s.get('want_refusal'))
                elif r in ('sibling_rows_replay', 'restart_recovery'):
                    p = payload_of(s.get('invocation'))
                    if p: add(c, f'{sk}[{i}]', p.get('action'), p.get('arguments'), s, s.get('want_verdict'), s.get('want_refusal'))
json.dump(pts, open(os.path.join(W, 'host_payload_scan.json'), 'w'), indent=1)
agg = collections.Counter()
for p in pts:
    key = (p['runner'], p['action'], ','.join(p['status']), p['want_verdict'], p['want_refusal'])
    agg[key] += 1
for k, v in sorted(agg.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2], str(kv[0][3]), str(kv[0][4]))):
    print(v, k)
print('total points', len(pts))
