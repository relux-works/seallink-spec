"""SPEC-01 SL-WIRE-011/013 signature check for a {payload, signatures} envelope (BIP-340 SignatureSet)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cleanroom_logs import H_tag, jcs
import bip340

def envelope_sig_ok(env, expected_policy=None):
    pl = env['payload']; ss = env.get('signatures') or {}
    pol = ss.get('policy') or {}
    if expected_policy is not None and pol != expected_policy:
        return False
    digest = H_tag(pl['type'], jcs(pl))
    good = set()
    for s in ss.get('sigs', []):
        if s['pk'] in pol.get('pks', []) and bip340.verify(bytes.fromhex(s['pk']), digest, bytes.fromhex(s['sig'])):
            good.add(s['pk'])
    return len(good) >= pol.get('m', 1)
