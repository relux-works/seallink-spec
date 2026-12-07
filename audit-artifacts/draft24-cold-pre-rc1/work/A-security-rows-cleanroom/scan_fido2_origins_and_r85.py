#!/usr/bin/env python3
"""(a) every allowed_fido2_origins / allowed_origins value anywhere in security-conformance inputs, vs the RUNNERS §2
native-only rule; (b) proof_path depth of every invocation/bearer point that omits host payload and expects GRANT_CHILD_WIDER."""
import json, os, re, sys
W = os.path.dirname(os.path.abspath(__file__))
d = json.load(open('vectors/security-conformance.json'))
NATIVE = re.compile(r'^(android:apk-key-hash:|ios:bundle-id:)[^\x00-\x20\x7f-\x9f]+$')
found = []
def walk(o, path, case):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ('allowed_fido2_origins', 'allowed_origins') and isinstance(v, list):
                for e in v:
                    found.append((case['id'], case['runner'], path + '/' + k, e, bool(isinstance(e, str) and NATIVE.match(e)), case['expected_verdict'], case['expected_refusal']))
            walk(v, path + '/' + k, case)
    elif isinstance(o, list):
        for i, v in enumerate(o): walk(v, f'{path}[{i}]', case)
byid = {}
for c in d['cases']:
    walk(c['inputs'], '', c); byid[c['id']] = c
bad = [f for f in found if not f[4]]
print('allowed_*origins entries:', len(found), 'non-native:', len(bad))
for f in found: print('  ', f)
pts = json.load(open(os.path.join(W, 'host_payload_scan.json')))
print('--- OMIT + GRANT_CHILD_WIDER points: proof_path depth')
for p in pts:
    if any(s.startswith('OMIT') for s in p['status']) and p['want_refusal'] == 'GRANT_CHILD_WIDER':
        c = byid[p['case']]; i = c['inputs']
        inv = i.get('invocation'); pp = (inv.get('payload', inv) if inv else {}).get('proof_path') if inv else None
        print('  ', p['case'], p['runner'], 'depth', len(pp) if pp else None)
