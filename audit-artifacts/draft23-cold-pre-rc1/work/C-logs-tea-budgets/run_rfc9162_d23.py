#!/usr/bin/env python3
"""Slice C (draft.23) task 3: SPEC-05:195 rules (i)-(v) as literally worded in draft.23, run against every
rfc9162_consistency_proofs[] row in vectors/wire-jcs-and-hashes.json, plus a self-test over all honest proofs
0 < m < n <= 40 and comparison readings (RFC 9162 verbatim, the draft.22 inverted wording, RFC 6962-style m==0).
Clean-room: uses only cl23.py (written from the corpus + RFC 9162). Run from repo root with the venv python.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl23 as C  # noqa: E402


def main():
    w = C.load_json('vectors/wire-jcs-and-hashes.json')
    cps = w['rfc9162_consistency_proofs']
    readers = {
        'D23-LITERAL': lambda *a: C.verify_consistency_d23_literal(*a),
        'RFC9162': lambda *a: C.verify_consistency_spec(*a, init_mode='rfc'),
        'D22-INVERTED': lambda *a: C.verify_consistency_spec(*a, init_mode='literal'),
        'RFC6962-m0': lambda *a: C.verify_consistency_rfc6962_style(*a),
    }
    agree = {k: 0 for k in readers}
    print('rfc9162_consistency_proofs: %d rows' % len(cps))
    print('%-40s %-5s ' % ('id', 'exp') + ' '.join('%-13s' % k for k in readers))
    for it in cps:
        a = (it['first'], it['second'], bytes.fromhex(it['first_root']), bytes.fromhex(it['second_root']),
             [bytes.fromhex(h) for h in it['hashes']])
        exp = bool(it['expected_valid'])
        cells = []
        for k, f in readers.items():
            r = f(*a)
            agree[k] += (r == exp)
            cells.append('%-13s' % (('ok ' if r == exp else 'XX ') + ('T' if r else 'F')))
        print('%-40s %-5s ' % (it['id'][:40], exp) + ' '.join(cells))
        if not exp and it.get('expected_refusal') != 'CHAIN_FRAME_INVALID':
            print('   NOTE: refusal code', it.get('expected_refusal'))
    for k, v in agree.items():
        print('AGREE %-13s %d/%d' % (k, v, len(cps)))
    leaves = [C.ckpt_leaf(i, C.sha256(b'cs%d' % i)) for i in range(40)]
    tot = ok = 0
    neg_tot = neg_rej = 0
    for n in range(2, 41):
        for m in range(1, n):
            pf = C.consistency_proof(m, leaves[:n])
            r1, r2 = C.MTH(leaves[:m]), C.MTH(leaves[:n])
            tot += 1
            ok += C.verify_consistency_d23_literal(m, n, r1, r2, pf)
            # negatives: wrong declared first size (m+1), appended junk, dropped hash.  (A wrong *second* size with the
            # same roots is NOT always rejectable by any RFC 9162 verifier - e.g. (1,3) proof [l1,l2] also verifies as
            # (1,4) against MTH3 - which is exactly why SPEC-05:194/:196 bind second = cp.seq - 1 externally.)
            for args in ((m + 1, n, r1, r2, pf), (m, n, r1, r2, pf + [b'\x00' * 32]),
                         (m, n, r1, r2, pf[:-1])):
                if args[0] > args[1] or (args[0] == args[1]):
                    continue
                neg_tot += 1
                neg_rej += not C.verify_consistency_d23_literal(*args)
    # inherent RFC 9162 property: declared-second-size is not self-authenticating (motivates size binding)
    l = leaves
    print('inherent: proof(1,3)=[l1,l2] also verifies as (1,4) against MTH3:',
          C.verify_consistency_d23_literal(1, 4, C.MTH(l[:1]), C.MTH(l[:3]), C.consistency_proof(1, l[:3])))
    print('self-test D23-LITERAL: %d/%d honest proofs (0<m<n<=40) verify; %d/%d mutated proofs rejected' % (
        ok, tot, neg_rej, neg_tot))
    ok_all = agree['D23-LITERAL'] == len(cps) and ok == tot and neg_rej == neg_tot
    print('SUMMARY: D23-LITERAL %d/%d rows, %d/%d honest, %d/%d mutated rejected -> %s' % (
        agree['D23-LITERAL'], len(cps), ok, tot, neg_rej, neg_tot, 'CLEAN' if ok_all else 'MISMATCH'))
    return 0 if ok_all else 1


if __name__ == '__main__':
    sys.exit(main())
