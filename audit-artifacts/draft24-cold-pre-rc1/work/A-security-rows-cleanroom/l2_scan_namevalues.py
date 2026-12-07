#!/usr/bin/env python3
"""l2: scan all security-conformance cases (vectors data only) for owner-authored name values carrying
off-curve XOnlyPubkey64 keys in link.* / nostr / nostr.names.*; report expected outcomes.  Parses the 99MB file once."""
import json, sys
sys.path.insert(0, 'audit-artifacts/draft24-cold-pre-rc1/work/A-security-rows-cleanroom')
from l2_namescript import summary
p = 2**256 - 2**32 - 977
def on_curve(h):
    try: x = int(h, 16)
    except Exception: return None
    if x >= p: return False
    y2 = (pow(x, 3, p) + 7) % p
    y = pow(y2, (p + 1) // 4, p)
    return (y * y) % p == y2
d = json.load(open('vectors/security-conformance.json'))
out = []
for c in d['cases']:
    ch = c['inputs'].get('chain') if isinstance(c.get('inputs'), dict) else None
    if not isinstance(ch, dict): continue
    for n, v in (ch.get('names') or {}).items():
        ups = v.get('updates') or []
        if not ups: continue
        u = ups[-1]
        s = summary(u.get('output_script_hex', '')) or {}
        val = s.get('value')
        if not val or not val.startswith('{'): continue
        try: j = json.loads(val)
        except Exception: continue
        bad = []
        link = j.get('link') if isinstance(j.get('link'), dict) else {}
        for r, k in link.items():
            if isinstance(k, str) and r != 'origin' and len(k) == 64 and on_curve(k) is False: bad.append(f'link.{r}')
        ns = j.get('nostr')
        if isinstance(ns, str) and on_curve(ns) is False: bad.append('nostr')
        if isinstance(ns, dict):
            for nk, kv in (ns.get('names') or {}).items():
                if isinstance(kv, str) and on_curve(kv) is False: bad.append(f'nostr.names.{nk}')
        if bad:
            out.append((c['id'], c['runner'], n, c.get('expected_verdict'), c.get('expected_refusal'), bad, c['inputs'].get('name')))
for o in out: print(o)
print('total cases with off-curve x-only keys in a latest name value:', len(out))
