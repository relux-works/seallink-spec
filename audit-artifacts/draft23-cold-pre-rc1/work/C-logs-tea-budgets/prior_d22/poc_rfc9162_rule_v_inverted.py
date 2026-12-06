#!/usr/bin/env python3
"""PoC C-03: SPEC-05:195 rule (v) paraphrases RFC 9162 §2.1.4.2 with the fr/sr initialisation INVERTED.

SPEC-05:195 (v): "0 < m < n executes exact RFC 9162 §2.1.4.2 decomposition (fn = m - 1, sn = n - 1, shifting right
while fn & 1, initializing fr = sr = proof[0] if m is a power of two else first_root, folding remaining proof[i] ...)"
RFC 9162 §2.1.4.2 step 2: if first is an exact power of 2, PREPEND first_hash to consistency_path; step 5: set fr and sr
to the FIRST value of consistency_path.  => power of two: fr = sr = first_root; otherwise fr = sr = proof[0].
Method: implement both readings with identical (i)-(iv) edge rules (cl22.verify_consistency_spec init_mode
'rfc' vs 'literal'), run the 15 rfc9162_consistency_proofs[] vectors, the 18 embedded catch-up consistency proofs that
are valid in ADMIT vectors, and 780 honest generated proofs (0 < m < n <= 40).
RESULT: CONFIRMED iff the literal SPEC wording rejects honest proofs that the RFC reading (and the vectors) accept.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl22 as C  # noqa: E402


def main():
    spec = open('spec/SPEC-05-contracts-and-credentials.md', encoding='utf-8').read().splitlines()
    ln = next(i + 1 for i, l in enumerate(spec) if 'initializing `fr = sr = proof[0]` if `m` is a power of two else `first_root`' in l)
    exact = 'executes exact RFC 9162 §2.1.4.2 decomposition' in spec[ln - 1]
    print('SPEC-05:%d quotes "initializing fr = sr = proof[0] if m is a power of two else first_root"; also says '
          '"executes exact RFC 9162 §2.1.4.2": %s' % (ln, exact))
    w = C.load_json('vectors/wire-jcs-and-hashes.json')
    vec_rfc = vec_lit = 0
    pos_fail_lit = []
    for it in w['rfc9162_consistency_proofs']:
        a = (it['first'], it['second'], bytes.fromhex(it['first_root']), bytes.fromhex(it['second_root']),
             [bytes.fromhex(h) for h in it['hashes']])
        r = C.verify_consistency_spec(*a, init_mode='rfc')
        l = C.verify_consistency_spec(*a, init_mode='literal')
        vec_rfc += (r == it['expected_valid'])
        vec_lit += (l == it['expected_valid'])
        if it['expected_valid'] and not l:
            pos_fail_lit.append(it['id'])
    print('rfc9162_consistency_proofs[]: RFC reading %d/15 match, literal SPEC reading %d/15 match; literal rejects '
          'positive vectors %s' % (vec_rfc, vec_lit, pos_fail_lit))
    leaves = [C.ckpt_leaf(i, C.sha256(b'cs%d' % i)) for i in range(40)]
    tot = rfc_ok = lit_ok = 0
    for n in range(2, 41):
        for m in range(1, n):
            pf = C.consistency_proof(m, leaves[:n])
            fr, sr = C.MTH(leaves[:m]), C.MTH(leaves[:n])
            tot += 1
            rfc_ok += C.verify_consistency_spec(m, n, fr, sr, pf, 'rfc')
            lit_ok += C.verify_consistency_spec(m, n, fr, sr, pf, 'literal')
    print('honest generated proofs (0<m<n<=40): RFC reading accepts %d/%d, literal SPEC reading accepts %d/%d' % (
        rfc_ok, tot, lit_ok, tot))
    # in-protocol: the ADMIT catch-up vector d21-fix02-log-jump-with-consistency-proof-admit (first=1, power of two)
    doc = C.load_json('vectors/security-conformance.json')
    adm = next(c for c in doc['cases'] if c['id'] == 'd21-fix02-log-jump-with-consistency-proof-admit')
    ph = list(adm['inputs']['journal']['log_heads'].values())[0] if adm['inputs']['journal'].get('log_heads') else \
        [e['body'] for e in adm['inputs']['journal']['initial_entries'] if e['kind'] == 'log-head'][0]
    prf = adm['inputs']['head_consistency_proof']
    cp = adm['inputs']['checkpoint']['payload']
    args = (prf['first'], prf['second'], bytes.fromhex(ph['checkpoints_root']), bytes.fromhex(cp['checkpoints_root']),
            [bytes.fromhex(h) for h in prf['hashes']])
    r, l = C.verify_consistency_spec(*args, init_mode='rfc'), C.verify_consistency_spec(*args, init_mode='literal')
    print('ADMIT vector d21-fix02-log-jump-with-consistency-proof-admit (first=%d,second=%d): RFC reading valid=%s, '
          'literal reading valid=%s -> literal implementation refuses CHAIN_FRAME_INVALID' % (prf['first'], prf['second'], r, l))
    ok = exact and vec_rfc == 15 and vec_lit < 15 and rfc_ok == tot and lit_ok < tot and r and not l
    print(('RESULT: CONFIRMED -- SPEC-05:%d rule (v) wording inverts RFC 9162 step 2/5: the literal reading accepts '
           '%d/%d honest proofs and fails %d positive vectors' % (ln, lit_ok, tot, len(pos_fail_lit))) if ok else
          'RESULT: NOT-CONFIRMED -- literal wording agrees with RFC 9162')
    return 0 if ok else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print('RESULT: NOT-CONFIRMED -- error %r' % (e,))
        sys.exit(2)
