#!/usr/bin/env python3
"""Lead check of the canonical draft.25 NDJSON against the vectors (no tools/ import).
usage: check_ndjson_d25.py <checkout> <ndjson> [<peer_ndjson> ...]
Checks: row count, LF framing, compact JCS-ish key order, unique ids per suite, per-suite counts,
0 ok:false, 0 contradictory ok:true (security/matrix row verdict/refusal vs vector expectation),
and diffs each peer NDJSON row-by-row against the canonical one."""
import hashlib, json, sys, collections, os
root, nd = sys.argv[1], sys.argv[2]
peers = sys.argv[3:]
raw = open(nd, 'rb').read()
print('bytes', len(raw), 'sha256', hashlib.sha256(raw).hexdigest())
assert raw.endswith(b'\n') and b'\r' not in raw
lines = raw.split(b'\n')[:-1]
rows = [json.loads(l) for l in lines]
bad_canon = sum(1 for l, r in zip(lines, rows) if json.dumps(r, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode() != l)
print('rows', len(rows), 'non-canonical-lines', bad_canon)
per = collections.Counter(r['suite'] for r in rows)
for k in sorted(per): print(f'  {k:55s} {per[k]}')
ids = collections.Counter((r['suite'], r['id']) for r in rows)
print('duplicate (suite,id):', sum(1 for v in ids.values() if v > 1))
print('ok:false rows:', sum(1 for r in rows if r.get('ok') is not True))
# contradiction check for security shards + matrix
exp = {}
for f in sorted(os.listdir(os.path.join(root, 'vectors'))):
    if not f.endswith('.json'): continue
    d = json.load(open(os.path.join(root, 'vectors', f)))
    if f.startswith('security-conformance'):
        for c in d['cases']: exp[(f, c['id'])] = (c['expected_verdict'], c.get('expected_refusal'))
    elif f == 'refusal-coverage-matrix.json':
        for c in d['cases']: exp[(f, c.get('id') or c['code'])] = ('REFUSE', c['expected_refusal'])
contra = 0; matched = 0; unmatched = 0
for r in rows:
    k = (r['suite'], r['id'])
    if k in exp:
        matched += 1
        v, ref = exp[k]
        if r['ok'] is True and (r['verdict'] != v or (r.get('refusal_code') or None) != (ref or None)):
            contra += 1; print('  CONTRA', k, r, exp[k])
    elif r['suite'].startswith('security') or r['suite'].startswith('refusal'):
        unmatched += 1
print(f'security+matrix rows matched to vector expectations: {matched}; contradictory ok:true: {contra}; unmatched ids: {unmatched}')
print('security cases in vectors:', sum(1 for k in exp if k[0].startswith('security')), 'matrix:', sum(1 for k in exp if k[0].startswith('refusal')))
for p in peers:
    praw = open(p, 'rb').read(); pl = praw.split(b'\n')[:-1]
    print(f'\npeer {p}: rows {len(pl)} sha256 {hashlib.sha256(praw).hexdigest()}')
    prow = [json.loads(x) for x in pl]
    order_same = [(r['suite'], r['id']) for r in prow] == [(r['suite'], r['id']) for r in rows]
    print('  same (suite,id) order:', order_same)
    cmap = {(r['suite'], r['id']): (r, l) for r, l in zip(rows, lines)}
    diff = 0
    for r, l in zip(prow, pl):
        c = cmap.get((r['suite'], r['id']))
        if c is None or c[1] != l:
            diff += 1
            print('  DIFF', r['suite'], r['id'], 'peer:', r.get('verdict'), r.get('refusal_code'), 'ok=', r.get('ok'), '| canonical:', c[0].get('verdict') if c else None, c[0].get('refusal_code') if c else None)
    print('  differing rows:', diff)
