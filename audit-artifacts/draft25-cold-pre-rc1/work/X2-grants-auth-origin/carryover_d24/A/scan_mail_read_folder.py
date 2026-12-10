#!/usr/bin/env python3
"""Scan every mail/read evaluation point in security-conformance.json: arguments.folder vs actual_message_meta.folder
and the grant's folder predicate; flag points that discriminate the D24 'arguments.folder == actual_message_meta.folder'
rule (i.e. the draft.23 predicate-on-actual-folder rule alone would NOT refuse)."""
import json, os, sys
W = os.path.dirname(os.path.abspath(__file__))
d = json.load(open('vectors/security-conformance.json'))
def pay(x):
    return x.get('payload', x) if isinstance(x, dict) else None
def grants_of(bundle):
    if not isinstance(bundle, dict): return []
    gs = bundle.get('grants') or []
    gl = gs if isinstance(gs, list) else list(gs.values())
    return [pay(g) for g in gl if isinstance(g, dict)]
def pred_ok(pred, v):
    if pred is None: return True
    for op, arg in pred.items():
        if op == 'eq' and v != arg: return False
        if op == 'in' and v not in arg: return False
        if op == 'not_in' and v in arg: return False
        if op == 'prefix' and not (isinstance(v, str) and v.startswith(arg)): return False
        if op == 'suffix' and not (isinstance(v, str) and v.endswith(arg)): return False
    return True
pts = []
def visit(c, where, inv, meta, bundle, want):
    p = pay(inv)
    if not p or p.get('action') != 'mail/read': return
    a = p.get('arguments') or {}
    preds = []
    for g in grants_of(bundle):
        for cap in g.get('capabilities', []) or []:
            if cap.get('action') == 'mail/read' and cap.get('target') == p.get('target'):
                preds.append((cap.get('where') or {}).get('folder'))
    af, mf = a.get('folder'), (meta or {}).get('folder') if isinstance(meta, dict) else None
    disc = (mf is not None and af != mf and any(pred_ok(pr, af) and pred_ok(pr, mf) for pr in preds))
    pts.append({'case': c['id'], 'where': where, 'args_folder': af, 'meta_folder': mf, 'folder_preds': preds, 'want': want, 'discriminating': disc})
for c in d['cases']:
    i = c['inputs']; r = c['runner']; want = (c.get('expected_verdict'), c.get('expected_refusal'))
    if r in ('invocation', 'two_phase_commit', 'commit_edge'):
        visit(c, 'inputs', i.get('invocation'), i.get('actual_message_meta'), i.get('bundle'), want)
    for sk in ('steps', 'pre_restart_steps', 'post_restart_steps'):
        for k, s in enumerate(i.get(sk) or []):
            if isinstance(s, dict) and s.get('invocation'):
                visit(c, f'{sk}[{k}]', s.get('invocation'), s.get('actual_message_meta'), s.get('bundle'), (s.get('want_verdict'), s.get('want_refusal')))
json.dump(pts, open(os.path.join(W, 'scan_mail_read_folder.json'), 'w'), indent=1)
mism = [p for p in pts if p['meta_folder'] is not None and p['args_folder'] != p['meta_folder']]
print('mail/read points:', len(pts), '| args.folder != meta.folder:', len(mism))
for p in mism: print('  ', p)
disc = [p for p in pts if p['discriminating']]
print('discriminating points (old rule would pass, new rule must refuse):', len(disc))
ok = len(disc) == 0
print('RESULT:', 'CONFIRMED' if ok else 'NOT-CONFIRMED', '- no vector discriminates the D24 F-42 12b args.folder==meta.folder rule' if ok else '- a discriminating vector exists')
sys.exit(0 if ok else 1)
