#!/usr/bin/env python3
"""PoC C-08: D22-FIX-02's structured Mode 4 vout-1 lawfulness rules have no convicting vector.

Anchors:
  SPEC-05:220 (structured cp_next at seq == 1) "triggers LOG_COMPROMISED if it violates ... canonical vout 1 output
      legality (compile(next_log_policy) when terminal == false, compile(handover_next_policy) on handover EOL, or P2A
      51024e73 / no spendable vout 1 on permanent EOL, D22-FIX-02)"
  SPEC-05:227 (structured continuation) "... OR illegal vout 1 output (mismatched next_log_policy / handover_next_policy,
      or non-P2A spendable vout 1 on permanent EOL, D22-FIX-02)"
  SPEC-05:226 (raw-hex) "invalid vout 1 output legality (including non-P2A spendable vout 1 on permanent EOL)"
  CHANGELOG.md:18 D22-FIX-02 "added Mode 4 structured seq == 1 vout 1 policy/P2A verification, and closed permanent-EOL
      non-P2A vout 1 dead zones on both raw-hex and structured Mode 4"
Method: for every Mode 4 vector, recompute the canonical vout-1 legality of cp_next (structured payload, or the parsed
raw-hex payload when it is schema-shaped JSON) against the cp_next transaction's vout 1 scriptPubKey.
RESULT: CONFIRMED iff no structured Mode 4 vector carries an illegal vout 1 (so dropping the structured check passes
all vectors).
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl22 as C  # noqa: E402


def spk_of(pol):
    if pol and pol.get('kind') == 'key':
        return '0014' + hashlib.new('ripemd160', hashlib.sha256(bytes.fromhex(pol['pk'])).digest()).hexdigest()
    return None


def legality(p, v1):
    if not isinstance(p, dict):
        return None, None
    if p.get('terminal') is False:
        exp, shape = spk_of(p.get('next_log_policy')), 'nonterm'
    elif 'handover_next_policy' in p:
        exp, shape = spk_of(p.get('handover_next_policy')), 'handover'
    else:
        return ('eol', v1 is None or v1 == '51024e73')
    return (shape, None if exp is None else v1 == exp)


def main():
    doc = C.load_json('vectors/security-conformance.json')
    rows = []
    for c in doc['cases']:
        f = (c.get('inputs') or {}).get('fraud') or {}
        if c['runner'] != 'log_fraud' or f.get('fraud_mode') != 'invalid_checkpoint_chain':
            continue
        tx = (c['inputs'].get('chain') or {}).get('txs', {}).get(f.get('cp_next_txid')) or {}
        v1 = ((tx.get('outputs') or {}).get('1') or {}).get('script_pubkey_hex')
        if 'cp_next_raw_hex' in f:
            try:
                p = json.loads(bytes.fromhex(f['cp_next_raw_hex']).decode('utf-8')).get('payload')
            except Exception:
                p = None
            kind = 'raw'
        else:
            p = (f.get('cp_next') or {}).get('payload')
            kind = 'structured'
        shape, legal = legality(p, v1)
        rows.append((c['id'], c['expected_verdict'], kind, shape, legal, (p or {}).get('seq') if isinstance(p, dict) else None))
    struct_illegal = [r for r in rows if r[2] == 'structured' and r[4] is False]
    raw_illegal = [r for r in rows if r[2] == 'raw' and r[4] is False]
    print('Mode 4 vectors: %d (structured %d, raw %d)' % (len(rows), sum(r[2] == 'structured' for r in rows),
                                                           sum(r[2] == 'raw' for r in rows)))
    print('structured cp_next with ILLEGAL vout 1:', [(r[0], r[3], r[5]) for r in struct_illegal])
    print('raw-hex cp_next with ILLEGAL vout 1   :', [(r[0], r[3], r[1]) for r in raw_illegal])
    print('structured seq==1 vectors:', [(r[0], r[3], r[4]) for r in rows if r[2] == 'structured' and r[5] == 1])
    ok = not struct_illegal
    print(('RESULT: CONFIRMED -- 0 structured Mode 4 vectors carry an illegal vout 1 (seq==1 or continuation, nonterm/'
           'handover/EOL); only %d raw-hex vector(s) pin the D22-FIX-02 vout-1 rule' % len(raw_illegal)) if ok else
          'RESULT: NOT-CONFIRMED -- a structured vout-1 conviction vector exists')
    return 0 if ok else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print('RESULT: NOT-CONFIRMED -- error %r' % (e,))
        sys.exit(2)
