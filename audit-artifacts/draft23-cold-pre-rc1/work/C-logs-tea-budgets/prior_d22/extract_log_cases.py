#!/usr/bin/env python3
"""Slice C helper: parse vectors/security-conformance.json ONCE and extract every case touching
0x14 logs / TEA / tickets / consistency proofs into a compact subset file (scratchpad) + an index.
Run from repo root:  <venv-python> audit-artifacts/draft22-cold-pre-rc1/work/C-logs-tea-budgets/extract_log_cases.py [out.json]
"""
import json, sys, collections
OUT = sys.argv[1] if len(sys.argv) > 1 else '/tmp/claude-1001/s/461165892664/scratchpad/c-slice/log_cases.json'
KEYS = ['trusted_epoch_anchor', 'ancestor_log_ids', 'consistency_proof', 'reorg_prev', 'log_ctx',
        'seallink-log-checkpoint/1', 'seallink-log-fraud/1', 'seallink-ticket/1', 'log_heads']
RUNNERS = {'log_checkpoint', 'log_fraud', 'artifact_ticket'}
doc = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
cases = doc['cases']
sel = []
cnt = collections.Counter()
for c in cases:
    s = json.dumps(c, sort_keys=True)
    hit = c.get('runner') in RUNNERS or any(k in s for k in KEYS)
    if hit:
        sel.append(c)
        cnt[c.get('runner')] += 1
json.dump({'total_cases': len(cases), 'selected': sel}, open(OUT, 'w'))
print('total cases', len(cases), 'selected', len(sel))
for r, n in sorted(cnt.items(), key=lambda x: -x[1]):
    print('  runner', r, n)
