#!/usr/bin/env python3
"""Slice C: RUNNERS §4 input-key parity for the log/ticket runners (log_checkpoint, log_fraud, artifact_ticket,
credential, notary_act, release): keys used by vectors vs keys documented (required + optional columns)."""
import json, re, sys, collections
rows = {}
for line in open('vectors/RUNNERS.md', encoding='utf-8'):
    m = re.match(r'^\| `([a-z_]+)` \| (Both|Security|Matrix) \| (.*?) \| (.*?) \| ', line)
    if m and m.group(1) in ('log_checkpoint', 'log_fraud', 'artifact_ticket', 'credential', 'notary_act', 'release'):
        req = set(re.findall(r'`([a-z_0-9]+)`', m.group(3)))
        opt = set(re.findall(r'`([a-z_0-9]+)`', m.group(4)))
        rows[m.group(1)] = (req, opt)
used = collections.defaultdict(collections.Counter)
sec = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
mat = json.load(open('vectors/refusal-coverage-matrix.json', encoding='utf-8'))
for c in sec['cases'] + mat['cases']:
    r = c.get('runner')
    if r in rows:
        for k in c.get('inputs', {}):
            used[r][k] += 1
bad = 0
for r, (req, opt) in sorted(rows.items()):
    doc = req | opt
    undocumented = sorted(k for k in used[r] if k not in doc)
    unused = sorted(k for k in doc if k not in used[r])
    print('%-16s documented=%d used=%d undocumented=%s unused-documented=%s' % (r, len(doc), len(used[r]), undocumented, unused))
    bad += len(undocumented)
print('RESULT-LINE: %d undocumented input keys across %d log/ticket runners' % (bad, len(rows)))
