#!/usr/bin/env python3
"""PoC: Unicode noncharacters (U+FDD0..U+FDEF, U+xxFFFE/U+xxFFFF) in core wire strings.
SPEC-01 calls the wire 'Restricted RFC 8785 JCS' (RFC 8785 §3.1 requires I-JSON-compatible input; RFC 7493 §2.1 forbids
noncharacters), RUNNERS.md §3.3 labels wire Steps 1-4 'UTF-8/I-JSON', and SPEC-01 §4.1 explicitly lists noncharacter
rejection as part of 'strict I-JSON' -- yet SL-WIRE-005 does not list noncharacters and the reference ADMITs them in
signed and unsigned core objects. No vector pins either behaviour, so I-JSON-strict and SL-WIRE-005-literal verifiers
disagree on accept/reject (and therefore on signature validity) for the same bytes."""
import argparse, json, os, sys, glob
ap = argparse.ArgumentParser()
ap.add_argument('--repo', default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
args = ap.parse_args()
sys.path.insert(0, args.repo + '/tools')
import seallink_ref as sl, seallink_verifier as sv

v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
NONCHARS = [0xFDD0, 0xFDEF, 0xFFFE, 0xFFFF, 0x1FFFE, 0x10FFFF]
# 1) unsigned core object: seallink-card/1 display field
sec = {c['id']: c for c in json.load(open(os.path.join(args.repo, 'vectors/security-conformance.json')))['cases']}
card = sec['d7-obj-card-valid-admit']['inputs']['object']
base_ok = v.verify_wire_bytes(sl.jcs_encode(card))
print('baseline card verify_wire_bytes ->', base_ok[0] if base_ok[0] else base_ok)
admitted = 0
for cp in NONCHARS:
    c2 = dict(card, display='Alice' + chr(cp))
    raw = sl.jcs_encode(c2)
    r = v.verify_wire_bytes(raw)
    print(f'  card.display += U+{cp:04X} (utf8 {chr(cp).encode().hex()}) -> {r[0] if r[0] else r}')
    admitted += (r[0] is True)
# 2) signed core object: BIP-340 seallink-grant/1 from the golden vector with a noncharacter in a capability target
vec = json.load(open(os.path.join(args.repo, 'vectors/wire-jcs-and-hashes.json')))
p = json.loads(json.dumps(vec['three_hashes_and_signatureset']['envelope_2of3_subset_ab']['object']['payload']))
p['capabilities'][0]['target'] = 'mailbox:id/alice:work' + chr(0xFFFE)
k = sl.deterministic_privkey('poc-nonchar')
env = sl.sign_envelope(p, [k])
r2 = v.verify_wire_bytes(sl.jcs_encode(env))
print('signed grant (policy-binding aside) with U+FFFE in capabilities[0].target -> verify_wire_bytes', r2[0] if r2[0] else r2)
# 3) same scalar inside WebAuthn clientDataJSON is refused by the reference I-JSON parser
cd = ('{"challenge":"x","origin":"https://a.example","type":"webauthn.get","z":"' + chr(0xFFFE) + '"}').encode()
print('clientDataJSON containing U+FFFE -> _parse_fido2_client_data:', sl._parse_fido2_client_data(cd))
# 4) no vector pins the main-wire behaviour
hits = 0
for f in glob.glob(os.path.join(args.repo, 'vectors/*.json')):
    t = open(f, encoding='utf-8').read()
    for needle in ('\\ufffe', '\\uffff', '\\ufdd0', 'efbfbe', 'efbfbf', 'efb790', chr(0xFFFE), chr(0xFFFF), chr(0xFDD0)):
        hits += t.lower().count(needle)
print('vector occurrences of noncharacter encodings (escaped or utf8 hex):', hits)
ok = admitted == len(NONCHARS) and r2[0] is True and sl._parse_fido2_client_data(cd) is None
print('RESULT: CONFIRMED reference ADMITs noncharacters on the core wire (I-JSON would refuse); behaviour unpinned by vectors and contradicted by I-JSON labels' if ok else 'RESULT: NOT CONFIRMED')
