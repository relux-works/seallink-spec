#!/usr/bin/env python3
"""Extract named security cases (compact JSON, one per line) to a small cache file for fast inspection.
Usage: extract_cases.py <out.jsonl> <id> [<id> ...]   (or --prefix d24- / --all-ids)"""
import json, sys
out = sys.argv[1]; ids = sys.argv[2:]
d = json.load(open('vectors/security-conformance.json'))
want = set(i for i in ids if not i.startswith('--'))
prefixes = [ids[k+1] for k, i in enumerate(ids) if i == '--prefix']
n = 0
with open(out, 'w') as f:
    for c in d['cases']:
        if c['id'] in want or any(c['id'].startswith(p) for p in prefixes):
            f.write(json.dumps(c, separators=(',', ':')) + '\n'); n += 1
print('extracted', n)
