#!/usr/bin/env python3
"""Extract Status/History lines and the Decision section of every ADR (read-only).
Writes adr_decisions.json next to this script; prints sizes. Run from repo root."""
import json, os, re, sys, glob
HERE = os.path.dirname(os.path.abspath(__file__))
out = {}
for p in sorted(glob.glob('decisions/ADR-*.md')):
    lines = open(p, encoding='utf-8').read().split('\n')
    sec = None; rec = {'title': lines[0], 'meta': [], 'decision': [], 'other': []}
    for i, l in enumerate(lines, 1):
        if l.startswith('## '):
            sec = l[3:].strip()
            continue
        if sec is None and l.startswith('- **'):
            rec['meta'].append((i, l))
        elif sec == 'Decision' and l.strip():
            rec['decision'].append((i, l))
        elif sec and l.strip():
            rec['other'].append((i, sec, l))
    out[p] = rec
json.dump(out, open(os.path.join(HERE, 'adr_decisions.json'), 'w'), indent=1, ensure_ascii=False)
tot = sum(len(l) for r in out.values() for _, l in r['decision'])
print('ADRs', len(out), 'decision lines', sum(len(r['decision']) for r in out.values()), 'decision bytes', tot)
for p, r in out.items():
    print(os.path.basename(p)[:7], 'dec_lines', len(r['decision']), 'bytes', sum(len(l) for _, l in r['decision']))
