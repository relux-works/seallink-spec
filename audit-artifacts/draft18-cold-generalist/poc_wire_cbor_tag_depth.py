#!/usr/bin/env python3
"""PoC: webauthn-fido2 ED=1 extension CBOR depth -- prose bounds *container* nesting depth (maps/arrays),
reference also counts CBOR *tags* (major type 6) as depth levels. A signed FIDO2 assertion whose extension
map has container depth exactly 16 but whose innermost value is a tagged scalar is accepted by a verifier
following SPEC-01 §4.1 prose and refused (WIRE_SIGNATURE) by the reference."""
import argparse, json, os, sys
ap = argparse.ArgumentParser()
ap.add_argument('--repo', default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
args = ap.parse_args()
sys.path.insert(0, args.repo + '/tools')
import seallink_ref as sl, seallink_verifier as sv

def container_depth_only(b, pos=0):
    """Independent prose-literal walker: returns (end, max_container_depth) counting ONLY maps/arrays (root map = 1)."""
    ib = b[pos]; major = ib >> 5; ai = ib & 31; pos += 1
    if ai < 24: val = ai
    elif ai == 24: val = b[pos]; pos += 1
    elif ai == 25: val = int.from_bytes(b[pos:pos+2], 'big'); pos += 2
    elif ai == 26: val = int.from_bytes(b[pos:pos+4], 'big'); pos += 4
    elif ai == 27: val = int.from_bytes(b[pos:pos+8], 'big'); pos += 8
    else: raise ValueError('indefinite')
    if major in (0, 1, 7): return pos, 0
    if major in (2, 3): return pos + val, 0
    if major == 6:
        return container_depth_only(b, pos)          # tag: NOT a container
    d = 0
    n = val if major == 4 else 2 * val
    for _ in range(n):
        pos, dd = container_depth_only(b, pos); d = max(d, dd)
    return pos, d + 1

def nest(inner, levels):
    out = inner
    for _ in range(levels):
        out = b'\xa1\x01' + out      # {1: out}
    return out

cases = {
    '16 maps, innermost true (vector d17-h12 depth-16 analogue)': nest(b'\xf5', 16),
    '16 maps, innermost tag1(0) [epoch-time tag around int 0]': nest(b'\xc1\x00', 16),
    '17 maps, innermost true': nest(b'\xf5', 17),
    '1 map, value tag1(tag1(...16 tags...(0)))': b'\xa1\x01' + b'\xc1' * 16 + b'\x00',
}
vec = json.load(open(os.path.join(args.repo, 'vectors/wire-jcs-and-hashes.json')))
payload = vec['device_signature_algorithms']['owner_command_fido2_es256']['object']['payload']
priv = sl.deterministic_p256_privkey('poc-cbor-depth')
v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
divergent = False
for name, ext in cases.items():
    end, cdepth = container_depth_only(ext)
    assert end == len(ext)
    ref_ok = sl._is_valid_cbor_map(ext)
    env = sl.sign_envelope(payload, [priv], alg='fido2-es256', rp_id='seallink.local', fido2_flags=0x85, extensions_cbor=ext)
    r = v.verify_wire_bytes(sl.jcs_encode(env))
    prose_ok = cdepth <= 16
    print(f'{name}\n   ext={ext.hex()}\n   container_depth={cdepth} prose_accepts={prose_ok} ref _is_valid_cbor_map={ref_ok} verify_wire_bytes={r[0] if r[0] else r}')
    if prose_ok != ref_ok:
        divergent = True
print('SPEC-01 §4.1 text: "max container nesting depth 16 (root map = depth 1)"; seallink_ref._cbor_consume_item increments depth for major type 6 (tags).')
print('RESULT: CONFIRMED reference counts CBOR tags toward the depth-16 bound; container-only depth-16 extension maps with a tag are refused (WIRE_SIGNATURE) contrary to prose' if divergent else 'RESULT: NOT CONFIRMED')
