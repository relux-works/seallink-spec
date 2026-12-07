#!/usr/bin/env python3
"""l2: nearest same-runner sibling (by leaf-set symmetric difference) for each l2-scope row. Vectors data only; parses the 99MB file once."""
import json, sys, hashlib
W = 'audit-artifacts/draft24-cold-pre-rc1/work/A-security-rows-cleanroom'
TARGETS = ['d9-m5-0x10-missing-block-time-locked-out-promotes', 'd24-fix08-f18-17th-rebind-past-cap16-inert-admit',
 'd24-fix08-f14-compact-history-cap-post-theft-spam-refuse', 'd24-fix10-f14-at-height-before-hseg-survives-spam-admit',
 'd24-fix08-f15-0x10-non-owner-authored-inert-admit', 'd24-fix08-m8-a-0x0c-selffunded-target-missing-link-origin-admit',
 'd24-fix08-m8-b-0x0c-target-nonminimal-push-admit', 'd24-fix08-m8-c-0x0c-target-absent-txid-admit',
 'd24-fix08-m8-d-0x0c-target-duplicate-seen-reg-admit', 'd24-fix08-m8-e-0x13-delay-below-nr-delay-inert-admit',
 'd24-fix08-m8-f-0x13-non-utf8-b2-name-inert-admit', 'd24-fix10-f19-tier2-legacy-fu-witness-strip-refuse',
 'd24-fix14-f40-mofn-owner-dormant-hash-conflict-refuse', 'd24-fix11-f26-release-product-id-dot-traversal-refuse',
 'd24-fix10-b05-tier2-forged-block-header-hex-refuse', 'd24-fix13-f10-nostr-other-offcurve-refuse', 'd24-fix13-f10-nostr-other-shares-role-key-admit']
def leaves(o, p=''):
    if isinstance(o, dict):
        if not o: yield p + '={}'
        for k, v in o.items(): yield from leaves(v, f'{p}/{k}')
    elif isinstance(o, list):
        if not o: yield p + '=[]'
        for i, v in enumerate(o): yield from leaves(v, f'{p}[{i}]')
    else: yield p + '=' + json.dumps(o)
def hset(c):
    return set(int.from_bytes(hashlib.blake2b(x.encode(), digest_size=8).digest(), 'big') for x in leaves(c['inputs']))
d = json.load(open('vectors/security-conformance.json'))
cases = d['cases']; idx = {c['id']: c for c in cases}
runners = {idx[t]['runner'] for t in TARGETS}
hs = {c['id']: hset(c) for c in cases if c['runner'] in runners}
res = {}
for t in TARGETS:
    ht = hs[t]; r = idx[t]['runner']
    best = sorted(((len(ht ^ hs[c['id']]), c['id']) for c in cases if c['runner'] == r and c['id'] != t))[:3]
    res[t] = [(n, cid, idx[cid]['expected_verdict'], idx[cid]['expected_refusal']) for n, cid in best]
    print(t, '->', res[t])
json.dump({'nearest': res, 'cases': {t: idx[t] for t in TARGETS} | {b[1]: idx[b[1]] for v in res.values() for b in v[:2]}}, open(W + '/l2_siblings.json', 'w'))
