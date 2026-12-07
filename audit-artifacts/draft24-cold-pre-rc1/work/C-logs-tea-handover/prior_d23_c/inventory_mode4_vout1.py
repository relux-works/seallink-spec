#!/usr/bin/env python3
"""Slice C (draft.23, adapted from the draft.22 slice C script): inventory of Mode 4 (invalid_checkpoint_chain) vectors by cp_next shape and vout-1 legality
(SPEC-05:171-:175 canonical layout; :220/:226/:227 D22-FIX-02 vout-1 lawfulness for structured and raw Mode 4)."""
import hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl23 as C  # noqa

def spk_of(pol):
    if pol and pol.get('kind') == 'key':
        return '0014' + hashlib.new('ripemd160', hashlib.sha256(bytes.fromhex(pol['pk'])).digest()).hexdigest()
    return None

doc = C.load_json('vectors/security-conformance.json')
for c in doc['cases']:
    if c['runner'] != 'log_fraud':
        continue
    f = c['inputs'].get('fraud') or {}
    if f.get('fraud_mode') != 'invalid_checkpoint_chain':
        continue
    raw = 'cp_next_raw_hex' in f
    nxt = (f.get('cp_next') or {}).get('payload') or {}
    tx = (c['inputs'].get('chain') or {}).get('txs', {}).get(f.get('cp_next_txid')) or {}
    v1 = ((tx.get('outputs') or {}).get('1') or {}).get('script_pubkey_hex')
    if raw:
        shape = 'raw'
        legal = '?'
    else:
        if nxt.get('terminal') is False:
            exp = spk_of(nxt.get('next_log_policy')); shape = 'nonterm'
        elif 'handover_next_policy' in nxt:
            exp = spk_of(nxt.get('handover_next_policy')); shape = 'handover'
        else:
            exp = 'EOL'; shape = 'eol'
        if exp == 'EOL':
            legal = (v1 is None or v1 == '51024e73')
        else:
            legal = (v1 == exp) if exp else '?'
    print('%-72s %-6s %-20s %-8s seq_next=%-5s vout1_legal=%s' % (c['id'][:72], c['expected_verdict'], c.get('expected_refusal') or '',
          shape, nxt.get('seq'), legal))
