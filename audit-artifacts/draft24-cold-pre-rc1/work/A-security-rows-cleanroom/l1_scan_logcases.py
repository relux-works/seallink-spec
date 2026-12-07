#!/usr/bin/env python3
"""Fork L1: one-pass scan of vectors/security-conformance.json collecting log-related cases (compact JSON for sibling search)."""
import json, os, sys
W = os.path.dirname(os.path.abspath(__file__))
d = json.load(open('vectors/security-conformance.json'))
out = {}
RUN = {'log_checkpoint', 'log_fraud', 'credential', 'release', 'artifact_ticket', 'notary_act', 'multi_step_journal'}
for idx, c in enumerate(d['cases']):
    if c['runner'] not in RUN: continue
    if c['runner'] == 'multi_step_journal' and not any(isinstance(s, dict) and s.get('kind') == 'log_checkpoint' for s in c['inputs'].get('steps', [])):
        continue
    c = dict(c); c['_index'] = idx
    out[c['id']] = c
json.dump(out, open(os.path.join(W, 'l1_logcases.json'), 'w'))
print('saved', len(out))
