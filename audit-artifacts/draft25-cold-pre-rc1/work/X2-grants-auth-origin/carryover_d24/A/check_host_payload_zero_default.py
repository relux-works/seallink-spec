#!/usr/bin/env python3
"""Verified-clean check (task 4, D24-FIX-01): over EVERY security-conformance evaluation point that executes a
digest/path-bound action (agent/tool, agent/brief, mail/send, agent/guardian-message) on invocation / bearer_session /
two_phase_commit / commit_edge / sibling_rows_replay / session_lifecycle / multi_step_journal / restart_recovery /
single_use_anti_dos, the expected outcome must be consistent with the RUNNERS.md:81 zero-default contract:
 - omitted or mismatching raw payload / executed_resource_path => never ADMIT/UNCERTAIN, and never a code that the
   stated order places after the host-payload check (Step 12 quota codes / bearer debit codes);
 - every ADMIT point carries matching bytes (SHA256(raw) == arguments.<x>_sha256, mail/send size_bytes, resource path).
Vectors data + text only."""
import json, hashlib, sys
NEED = {'agent/tool': ('raw_input_hex', 'input_sha256'), 'agent/brief': ('raw_brief_hex', 'brief_sha256'),
        'mail/send': ('raw_body_hex', 'body_sha256'), 'agent/guardian-message': ('raw_message_hex', 'message_sha256')}
LATE = {'QUOTA_EXCEEDED', 'QUOTA_CLOCK_REGRESSION'}
def main():
    r = open('vectors/RUNNERS.md', encoding='utf-8').read().splitlines()
    assert 'NO default for digest/path-bound actions' in r[80] and 'INVOKE_CONSTRAINT_FAILED' in r[80]
    d = json.load(open('vectors/security-conformance.json'))
    pts = []
    def add(cid, rn, where, action, args, src, want):
        if action not in NEED: return
        k, dk = NEED[action]; st = []
        raw = src.get(k) if isinstance(src, dict) else None
        args = args or {}
        if raw is None: st.append('OMIT')
        else:
            b = bytes.fromhex(raw)
            if hashlib.sha256(b).hexdigest() != args.get(dk): st.append('MISMATCH')
            if action == 'mail/send' and str(len(b)) != args.get('size_bytes'): st.append('SIZE')
        if action == 'agent/tool' and 'resource_path' in args:
            e = src.get('executed_resource_path')
            if e is None: st.append('OMIT_PATH')
            elif e != args['resource_path']: st.append('MISMATCH_PATH')
        pts.append((cid, rn, where, action, st, want))
    for c in d['cases']:
        i, rn = c['inputs'], c['runner']; want = (c['expected_verdict'], c['expected_refusal'])
        for key in ('invocation', 'post_restart_new_invocation', 'good_invocation'):
            inv = i.get(key)
            if isinstance(inv, dict) and rn in ('invocation', 'two_phase_commit', 'commit_edge', 'single_use_anti_dos'):
                p = inv.get('payload', inv); add(c['id'], rn, key, p.get('action'), p.get('arguments'), i, want)
        if rn == 'bearer_session': add(c['id'], rn, 'inputs', i.get('action'), i.get('arguments'), i, want)
        for sk in ('steps', 'pre_restart_steps', 'post_restart_steps'):
            for n, s in enumerate(i.get(sk) or []):
                if not isinstance(s, dict): continue
                w = (s.get('want_verdict'), s.get('want_refusal'))
                if s.get('kind') == 'bearer_session': add(c['id'], rn, f'{sk}[{n}]', s.get('action'), s.get('arguments'), s, w)
                elif isinstance(s.get('invocation'), dict):
                    p = s['invocation'].get('payload', {}); add(c['id'], rn, f'{sk}[{n}]', p.get('action'), p.get('arguments'), s, w)
    bad = [p for p in pts if p[4] and (p[5][0] != 'REFUSE' or p[5][1] in LATE)]
    adm_ok = [p for p in pts if p[5][0] == 'ADMIT' and not p[4]]
    print('digest/path-bound evaluation points:', len(pts), '| with omitted/mismatched payload:', sum(1 for p in pts if p[4]), '| ADMIT with matching payload:', len(adm_ok))
    for p in bad: print('  INCONSISTENT:', p)
    ok = not bad and len(pts) > 0
    print('RESULT:', 'CONFIRMED' if ok else 'NOT-CONFIRMED', '- all host-payload points consistent with the RUNNERS:81 zero-default contract' if ok else '- inconsistent points found')
    return 0 if ok else 1
if __name__ == '__main__':
    try: sys.exit(main())
    except Exception as e: print('RESULT: NOT-CONFIRMED - error:', repr(e)); sys.exit(2)
