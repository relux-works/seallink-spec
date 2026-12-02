#!/usr/bin/env python3
"""PoC: SPEC-01 §7 claims '100% identical refusal codes across Rust, Go, TypeScript, and Python', but for several
doubly-malformed / edge inputs the reference's code is decided by implementation artefacts that the prose does not
pin (and no vector covers):
 (a) Step 6: root has "payload" (object) WITHOUT payload.type but a registered root "type" -> prose: missing type ->
     WIRE_TYPE; reference silently falls back to the root type (WIRE_MEMBER, or ACTION_UNSUPPORTED via Step 7b).
 (b) Step 2: 'malformed ASCII numeric token' is defined only by examples; the reference's classification follows
     CPython json error offsets: `1.`/`.5`/`1e`/`01` -> WIRE_NUMBER but `1.e5`/`--1`/`1e+-5`/`1.2.3` -> WIRE_JSON,
     which also flips the mandated null precedence (WIRE_VALUE) for otherwise identical documents.
 (c) Step 2 intra-step order: lexical depth>16 beats every later syntax error (NaN, unclosed containers, garbage) but
     loses to BOM/UTF-8/whitespace checks; prose gives no order.
 (d) Step 9b.4 'For any signed envelope ... verify ... every signature': embedded envelopes (log-fraud cp_a/cp_b) are
     not verified in the wire pipeline; a corrupted embedded signature passes the wire and the domain runner returns
     CRED_ANCHOR_MISSING, where an 'every embedded envelope' reading returns WIRE_SIGNATURE.
"""
import argparse, json, os, sys, copy
ap = argparse.ArgumentParser()
ap.add_argument('--repo', default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
args = ap.parse_args()
sys.path.insert(0, args.repo + '/tools')
import seallink_ref as sl, seallink_verifier as sv
import build_security_suite as bss
vall = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
vcore = sv.Tier1Verifier()
def code(v, raw):
    r = v.verify_wire_bytes(raw)
    return 'ADMIT' if r[0] is True else r[1]
mismatch = 0
print('(a) Step 6 type location')
for raw, v, prose in [(b'{"payload":{"a":1},"type":"seallink-card/1"}', vall, 'WIRE_TYPE'),
                      (b'{"payload":{"a":1},"type":"seallink-session-open/1"}', vcore, 'WIRE_TYPE'),
                      (b'{"payload":{"a":1}}', vall, 'WIRE_TYPE')]:
    c = code(v, raw); mismatch += c != prose
    print(f'   {raw.decode():58s} ref={c:20s} prose(SPEC-01 Step 6)={prose}')
print('(b) Step 2 malformed numeric tokens (alone | followed by ,"b":null)')
listed = {'1.': 'WIRE_NUMBER', '.5': 'WIRE_NUMBER', '-.5': 'WIRE_NUMBER', '+1': 'WIRE_NUMBER', '1e': 'WIRE_NUMBER', '1e+': 'WIRE_NUMBER', '01': 'WIRE_NUMBER', '-01': 'WIRE_NUMBER'}
unlisted = ['1.e5', '.e5', '--1', '1e+-5', '1.2.3', '0x10', '1ee5']
res = {}
for tok in list(listed) + unlisted:
    a = sl.jcs_validate(('{"a":%s}' % tok).encode())[1]
    b = sl.jcs_validate(('{"a":%s,"b":null}' % tok).encode())[1]
    res[tok] = (a, b)
    print(f'   {tok:7s} -> {a:12s} | {b:12s} {"(listed in prose)" if tok in listed else "(not listed)"}')
incons = any(res[t][0] == 'WIRE_JSON' for t in unlisted) and all(res[t][0] == 'WIRE_NUMBER' for t in listed)
print('(c) Step 2 intra-step order')
deep = b'[' * 16 + b'1' + b']' * 16
for raw in [b'{"n":NaN,"a":' + deep + b'}', b'{"a":' + b'[' * 16 + b'1', b'{"a":' + deep + b'}x', b'\xef\xbb\xbf{"a":' + deep + b'}', b'{"a":' + deep + b'} ']:
    print(f'   {raw[:28]!r}... -> {sl.jcs_validate(raw)[1]}')
print('(d) Step 9b.4 embedded envelopes')
cases = {c['id']: c for c in json.load(open(os.path.join(args.repo, 'vectors/security-conformance.json')))['cases']}
c = cases['d11-fraud-mode2-revocation-omission-same-seq-admit']
f2 = copy.deepcopy(c['inputs']['fraud'])
s = f2['cp_a']['signatures']['sigs'][0]['sig']
f2['cp_a']['signatures']['sigs'][0]['sig'] = ('0' if s[0] != '0' else '1') + s[1:]
print('   embedded cp_a signature valid (corrupted)?', sl.verify_envelope_signatures(f2['cp_a']))
print('   verify_wire_bytes(log-fraud with corrupted embedded cp_a sig) ->', code(vall, sl.jcs_encode(f2)))
c2 = copy.deepcopy(c); c2['inputs']['fraud'] = f2
print('   log_fraud runner ->', bss.execute_security_case(c2), '(an "every embedded envelope" reading of 9b.4 -> WIRE_SIGNATURE)')
print('RESULT: CONFIRMED reference refusal codes for these inputs are not derivable from SPEC-01 §7 (Step 6 fallback, number taxonomy, intra-step order, embedded envelopes)' if (mismatch >= 2 and incons) else 'RESULT: NOT CONFIRMED')
