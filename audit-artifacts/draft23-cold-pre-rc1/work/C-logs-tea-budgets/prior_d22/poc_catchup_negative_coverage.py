#!/usr/bin/env python3
"""PoC C-04: two normative catch-up MUSTs remain unpinned by any vector in draft.22.

(a) RFC 9162 proof-size binding (SPEC-05:194/:196/:197 "first = prev_head.max_seq - 1, second = cp.seq - 1"; inclusion
    of C(prev_head.max_seq, csid) at leaf max_seq-1 of a cp.seq-1 tree): every consistency/inclusion proof inside a
    REFUSE vector at all 5 sites either fails cryptographically under its OWN declared sizes or carries the bound
    sizes, so a verifier that trusts the declared sizes passes the whole corpus -- yet ADMITs a rewritten prefix.
(b) reorg_prev_* binding-before-state-id order (SPEC-05:197 (1)-(4)) and reorg_prev_consistency_proof are exercised
    only as top-level log_checkpoint inputs / one multi_step step; 0 vectors at LogCtx, PredecessorTerminalCheckpoint,
    NotarizationTicketEntry, AbsentNotaryProof, ArtifactTicket.release_* (SPEC-05:195 "propagated uniformly across ALL
    5 head/handover sites"), i.e. not at the Gatekeeper sites where untrusted submitters present them.
RESULT: CONFIRMED iff (a) 0 binding-discriminating REFUSE proofs and the unbound verifier admits the rewritten prefix,
and (b) reorg_prev_* has 0 occurrences at the 5 wire sites.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl22 as C  # noqa: E402
import eval_catchup_proofs as E  # noqa: E402


def B(h):
    return bytes.fromhex(h)


def main():
    doc = C.load_json('vectors/security-conformance.json')
    neg = disc = 0
    sites_rp = {}
    for c in doc['cases']:
        inp = c.get('inputs', {})
        hs = E.heads_from_journal(inp.get('journal'))
        for site, cont, cp, pre in E.sites_of(c):
            if any((pre + k) in cont for k in ('reorg_prev_checkpoint', 'reorg_prev_consistency_proof')):
                sites_rp[site] = sites_rp.get(site, 0) + 1
            ph = hs.get(cp['log_id'])
            if ph is None:
                continue
            for kind in ('head_consistency_proof', 'reorg_prev_consistency_proof', 'head_inclusion_proof'):
                prf = cont.get(pre + kind)
                if prf is None or c['expected_verdict'] != 'REFUSE':
                    continue
                ev = E.eval_incl(ph, cp, prf) if kind == 'head_inclusion_proof' else E.eval_cons(ph, cp, prf)
                neg += 1
                disc += bool(ev['crypto_ok_declared'] and not ev['sizes_match'])
    wire_sites = ['LogCtx', 'PredecessorTerminalCheckpoint', 'NotarizationTicketEntry', 'AbsentNotaryProof',
                  'ArtifactTicket.release_*']
    print('(a) proofs inside REFUSE vectors: %d; binding-discriminating (valid under declared sizes, declared != bound): %d'
          % (neg, disc))
    print('(b) reorg_prev_* occurrences per site:', {s: sites_rp.get(s, 0) for s in wire_sites + ['top:log_checkpoint', 'step:log_checkpoint']})

    # rewritten-prefix attack on ADMIT vector d21-fix02-log-seq-plus1-after-empty-peaks-with-consistency-admit
    base = next(c for c in doc['cases'] if c['id'] == 'd21-fix02-log-seq-plus1-after-empty-peaks-with-consistency-admit')
    ph = list(E.heads_from_journal(base['inputs']['journal']).values())[0]
    cp = dict(base['inputs']['checkpoint']['payload'])
    R3 = B(ph['checkpoints_root'])
    C3 = C.ckpt_leaf(ph['max_seq'] - 1, B(ph['checkpoint_state_id']))
    X = C.ckpt_leaf(2, bytes.fromhex('ab' * 32))         # operator substitutes leaf index 2 (real cp_3) with X
    forged_root = C.M(R3, C.M(X, C3))
    cp['checkpoints_root'] = forged_root.hex()           # malicious operator re-signs cp (signature not modelled)
    incl = {'leaf_index': ph['max_seq'] - 1, 'tree_size': cp['seq'] - 1, 'hashes': [X.hex(), R3.hex()]}
    cons = {'first': 2, 'second': cp['seq'] - 1, 'hashes': [C.M(X, C3).hex()]}
    incl_ok = C.verify_inclusion(incl['leaf_index'], incl['tree_size'], C3, [B(h) for h in incl['hashes']], forged_root)
    unbound = C.verify_consistency_spec(cons['first'], cons['second'], R3, forged_root, [B(h) for h in cons['hashes']])
    bound = C.verify_consistency_spec(ph['max_seq'] - 1, cp['seq'] - 1, R3, forged_root, [B(h) for h in cons['hashes']])
    print('rewritten-prefix cp (prev_head max_seq=%d, peaks=[], cp.seq=%d): head_inclusion (bound sizes) valid=%s; '
          'consistency under declared (2,%d) valid=%s; under bound (%d,%d) valid=%s' % (
              ph['max_seq'], cp['seq'], incl_ok, cp['seq'] - 1, unbound, ph['max_seq'] - 1, cp['seq'] - 1, bound))
    ok = disc == 0 and neg > 0 and incl_ok and unbound and not bound and all(sites_rp.get(s, 0) == 0 for s in wire_sites)
    print(('RESULT: CONFIRMED -- 0/%d REFUSE-vector proofs discriminate the size binding (an unbound verifier passes all '
           'vectors and admits the rewritten prefix) and reorg_prev_* has 0 vectors at all 5 wire sites' % neg) if ok
          else 'RESULT: NOT-CONFIRMED')
    return 0 if ok else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print('RESULT: NOT-CONFIRMED -- error %r' % (e,))
        sys.exit(2)
