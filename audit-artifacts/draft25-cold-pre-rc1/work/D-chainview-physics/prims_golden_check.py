#!/usr/bin/env python3
"""Cross-check d_prims against the published direct-suite goldens (clean-room data only)."""
import json, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_prims as P
import os, sys; ROOT = sys.argv[1] if len(sys.argv) > 1 else '/home/agent/seallink-spec-d25-cold-1fd89b-d'  # draft.25
d = json.load(open(os.path.join(ROOT, 'vectors/ledger-scripts-and-opreturn.json')))
ok = bad = 0
for g in d['bip68_csv_golden']:
    ws = P.witness_script(g['policy']); spk = P.compile_policy(g['policy'])
    sn = P.scriptnum_push(g['delay_blocks'])
    good = ws.hex() == g['witness_script_hex'] and spk.hex() == g['script_pubkey_hex'] and sn.hex() == g['script_int_hex']
    ok += good; bad += (not good)
    if not good: print("BIP68 MISMATCH", g['id'])
nps = d['namecoin_prefix_scripts']
for g in nps['consensus_raw_positive']:
    p = P.parse_cnamescript(bytes.fromhex(g['script_hex']))
    good = p is not None and p['op_name'] == g['expected_op'] and p['trailing'].hex() == g['expected_trailing_spk_hex'] and p['pushes'][0].hex() == g['expected_name_hex']
    ok += good; bad += (not good)
    if not good: print("CRAW MISMATCH", g['id'], p)
for g in nps['positive']:
    p = P.parse_cnamescript(bytes.fromhex(g['script_hex']))
    good = p is not None and p['op_name'] == g['parsed']['op'] and p['trailing'].hex() == g['parsed']['trailing_script_pubkey']
    ok += good; bad += (not good)
    if not good: print("POS MISMATCH", g['id'], p)
# all policies appearing anywhere with a published script_pubkey_hex
def walk(o):
    global ok, bad
    if isinstance(o, dict):
        pol = o.get('policy') or o.get('script_policy')
        if isinstance(pol, dict) and pol.get('kind') in ('key','multisig','branch') and isinstance(o.get('script_pubkey_hex'), str) and o.get('expected_refusal') in (None,) and o.get('expected','PASS') in ('PASS',None):
            c = P.compile_policy(pol)
            if c is not None:
                good = c.hex() == o['script_pubkey_hex']
                ok += good; bad += (not good)
                if not good: print("POLICY MISMATCH", o.get('id'))
        for v in o.values(): walk(v)
    elif isinstance(o, list):
        for v in o: walk(v)
walk(d)
P.selftest_hashes()
print("golden checks ok=%d bad=%d" % (ok, bad))
