#!/usr/bin/env python3
"""Lead request (parallel-audit M3): find session_lifecycle (and multi_step_journal) steps whose per-step executor_cfg
/ manifests is explicit null, {} or omitted, together with the top-level executor_cfg, and the step's wanted outcome."""
import json, os, sys
W = os.path.dirname(os.path.abspath(__file__))
d = json.load(open('vectors/security-conformance.json'))
rows = []
for c in d['cases']:
    if c['runner'] not in ('session_lifecycle', 'multi_step_journal'): continue
    top = c['inputs'].get('executor_cfg', '<absent>')
    for k, s in enumerate(c['inputs'].get('steps', [])):
        if s.get('kind') != 'bearer_session' and c['runner'] == 'session_lifecycle': continue
        for key in ('executor_cfg', 'manifests'):
            if key in s and (s[key] is None or s[key] == {}):
                rows.append({'case': c['id'], 'runner': c['runner'], 'step': k, 'label': s.get('label'), 'key': key, 'step_value': s[key], 'top_level_present': top not in ('<absent>', None), 'want': (s.get('want_verdict'), s.get('want_refusal')), 'case_expected': (c['expected_verdict'], c['expected_refusal'])})
for c in d['cases']:
    if c['id'] == 'd17-mut-bearer-session-missing-executor-cfg-refuse':
        top = c['inputs'].get('executor_cfg', '<absent>')
        print('d17-mut-bearer-session-missing-executor-cfg-refuse: top-level executor_cfg present:', top not in ('<absent>', None), '| top keys:', sorted(c['inputs'].keys()))
        for k, s in enumerate(c['inputs']['steps']):
            print('   step', k, s.get('kind'), s.get('label'), 'executor_cfg' in s and ('null' if s['executor_cfg'] is None else 'value') or 'omitted', '| want', s.get('want_verdict'), s.get('want_refusal'), '| note', c.get('note'))
json.dump(rows, open(os.path.join(W, 'scan_step_executor_cfg_null.json'), 'w'), indent=1)
print('explicit null/{} per-step executor_cfg/manifests:', len(rows))
for r in rows: print('  ', r)
