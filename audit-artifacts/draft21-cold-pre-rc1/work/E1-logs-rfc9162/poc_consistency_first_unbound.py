#!/usr/bin/env python3
"""PoC E1-F3: the D21-FIX-28 'first/second mismatch' negatives are non-discriminating; a verifier that
does NOT bind Rfc9162ConsistencyProof.first/second to (prev_head.max_seq - 1, cp.seq - 1) passes every
consistency-proof vector yet ADMITS a rewritten checkpoints_root prefix (stealth prefix rewrite).

Spec anchors: SPEC-05:194/196/197 ({first = prev_head.max_seq - 1, second = cp.seq - 1}),
log.schema.json Rfc9162ConsistencyProof ('first <= second enforced semantically in code').
Run from repo root: python3 audit-artifacts/draft21-cold-pre-rc1/work/E1-logs-rfc9162/poc_consistency_first_unbound.py
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cleanroom_logs import verify_consistency, verify_inclusion, ckpt_leaf, M, MTH

def B(h): return bytes.fromhex(h)

def bound_ok(ph, cp, prf):
    first, second = ph['max_seq'] - 1, cp['seq'] - 1
    return (prf['first'] == first and prf['second'] == second and
            verify_consistency(first, second, B(ph['checkpoints_root']), B(cp['checkpoints_root']), [B(h) for h in prf['hashes']]))

def unbound_ok(ph, cp, prf):
    # plausible implementation bug: trusts the proof's own sizes
    return verify_consistency(prf['first'], prf['second'], B(ph['checkpoints_root']), B(cp['checkpoints_root']), [B(h) for h in prf['hashes']])

def half_bound_ok(ph, cp, prf):
    # binds 'second' only (e.g. checks tree size of the new head) but not 'first'
    return prf['second'] == cp['seq'] - 1 and unbound_ok(ph, cp, prf)

def main():
    try:
        d = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    except Exception as e:
        print('RESULT: ERROR', e); sys.exit(2)
    cases = [c for c in d['cases'] if c['runner'] == 'log_checkpoint']
    sites = []
    for c in cases:
        inp = c['inputs']
        for k in ('head_consistency_proof', 'reorg_prev_consistency_proof'):
            if k in inp:
                ph = list(inp['journal']['log_heads'].values())[0]
                sites.append((c, ph, inp['checkpoint']['payload'], inp[k]))
    print('consistency-proof sites in security-conformance.json:', len(sites))
    same = 0
    for c, ph, cp, prf in sites:
        b, u, h = bound_ok(ph, cp, prf), unbound_ok(ph, cp, prf), half_bound_ok(ph, cp, prf)
        print('  %-62s expect=%-6s bound=%-5s unbound=%-5s second-only=%-5s' % (c['id'], c['expected_verdict'], b, u, h))
        same += (b == u == h)
    print('variants agree on %d/%d vector sites -> vectors cannot distinguish bound vs unbound verifiers' % (same, len(sites)))

    # Attack built on the ADMIT vector 'd21-fix02-log-seq-plus1-after-empty-peaks-with-consistency-admit'
    base = next(c for c, ph, cp, prf in sites if c['id'] == 'd21-fix02-log-seq-plus1-after-empty-peaks-with-consistency-admit')
    ph = list(base['inputs']['journal']['log_heads'].values())[0]
    honest_cp = base['inputs']['checkpoint']['payload']
    R3 = B(ph['checkpoints_root'])                       # persisted root of the 3-leaf tree (peaks == [])
    C3 = ckpt_leaf(ph['max_seq'] - 1, B(ph['checkpoint_state_id']))   # leaf of the persisted head (seq 4)
    X = ckpt_leaf(2, bytes.fromhex('ab' * 32))           # forged leaf replacing the real cp_3 at index 2
    forged_root = M(R3, M(X, C3))                         # 4-leaf 'tree' treating R3 as a 2-leaf subtree
    honest_root = B(honest_cp['checkpoints_root'])
    forged_cp = dict(honest_cp, checkpoints_root=forged_root.hex())   # operator re-signs; sig not modelled
    forged_cons = {'first': 2, 'second': 4, 'hashes': [M(X, C3).hex()]}
    forged_incl = {'leaf_index': 3, 'tree_size': 4, 'hashes': [X.hex(), R3.hex()]}
    incl_ok = verify_inclusion(forged_incl['leaf_index'], forged_incl['tree_size'], C3, [B(h) for h in forged_incl['hashes']], forged_root)
    print('attack: prev_head.max_seq=%d (tree size 3, peaks=[]), cp.seq=%d (tree size 4)' % (ph['max_seq'], honest_cp['seq']))
    print('  forged root != honest root            :', forged_root != honest_root)
    print('  head_inclusion_proof(C(4, csid_4)) ok  :', incl_ok)
    print('  bound verifier accepts consistency     :', bound_ok(ph, forged_cp, forged_cons))
    print('  second-only verifier accepts           :', half_bound_ok(ph, forged_cp, forged_cons))
    print('  fully unbound verifier accepts         :', unbound_ok(ph, forged_cp, forged_cons))
    # real cp_3 (index 2) is no longer provable in the forged root, forged X is:
    real_C2 = B(base['inputs']['head_consistency_proof']['hashes'][0])
    print('  real leaf C_2 provable in forged root  :', any(verify_inclusion(2, 4, real_C2, [B(a), B(b)], forged_root)
                                                         for a in (C3.hex(),) for b in (R3.hex(),)))
    print('  forged leaf X provable at index 2      :', verify_inclusion(2, 4, X, [C3, R3], forged_root))
    confirmed = (same == len(sites) and incl_ok and not bound_ok(ph, forged_cp, forged_cons)
                 and half_bound_ok(ph, forged_cp, forged_cons) and unbound_ok(ph, forged_cp, forged_cons))
    if confirmed:
        print('RESULT: CONFIRMED')
        print('reason: all %d consistency-proof vectors (incl. d21-fix28 first/second-mismatch) give identical outcomes for bound and unbound verifiers, while an unbound-first verifier admits a rewritten prefix' % len(sites))
        sys.exit(0)
    print('RESULT: NOT-CONFIRMED')
    print('reason: vectors discriminate the binding or the forged prefix is rejected')
    sys.exit(1)

if __name__ == '__main__':
    main()
