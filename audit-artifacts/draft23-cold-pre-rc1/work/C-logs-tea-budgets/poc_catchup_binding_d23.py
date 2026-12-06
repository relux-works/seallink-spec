#!/usr/bin/env python3
"""PoC (prior M-5 / C-04 regression): catch-up proof-size binding and reorg_prev_* site coverage in draft.23.

SPEC-05:194/:196/:197 bind head_consistency_proof / reorg_prev_consistency_proof to {first = prev_head.max_seq - 1,
second = cp.seq - 1} and head_inclusion_proof to C(prev_head.max_seq, csid) at leaf max_seq - 1 of a cp.seq - 1 tree.
draft.23 adds d23-fix14-m5-consistency-{first,second}-size-mismatch-refuse (top-level log_checkpoint only).
For every proof inside a REFUSE vector we compute which partially-bound verifier it catches:
  'unbound'      trusts declared (first, second)             caught iff valid-as-declared and declared != bound
  'second-only'  checks second == bound, trusts first         caught iff valid-as-declared, second ok, first != bound
  'first-only'   checks first == bound, trusts second         caught iff valid-as-declared, first ok, second != bound
(and the same for inclusion leaf_index / tree_size). A verifier is only exercised by the corpus if >= 1 REFUSE vector
catches it. The draft.22 prefix-rewrite attack (operator re-signs cp5 replacing cp_3) needs only an unbound `first`.
RESULT: CONFIRMED iff a second-only-bound consistency verifier and an unbound inclusion verifier pass every REFUSE vector
(0 catching proofs), the rewrite attack is accepted by the second-only verifier, and reorg_prev_* still has 0 vectors at
all 5 wire sites.
"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl23 as C  # noqa: E402
import eval_catchup_proofs as E  # noqa: E402

WIRE_SITES = ['LogCtx', 'PredecessorTerminalCheckpoint', 'NotarizationTicketEntry', 'AbsentNotaryProof',
              'ArtifactTicket.release_*']


def B(h):
    return bytes.fromhex(h)


def main():
    doc = C.load_json('vectors/security-conformance.json')
    catch = collections.Counter()
    catch_ids = collections.defaultdict(list)
    sites_rp = collections.Counter()
    neg = 0
    for c in doc['cases']:
        hs = E.heads_from_journal(c.get('inputs', {}).get('journal'))
        for site, cont, cp, pre in E.sites_of(c):
            if any((pre + k) in cont for k in ('reorg_prev_checkpoint', 'reorg_prev_consistency_proof')):
                sites_rp[site] += 1
            ph = hs.get(cp['log_id'])
            if ph is None or c['expected_verdict'] != 'REFUSE':
                continue
            for kind in ('head_consistency_proof', 'reorg_prev_consistency_proof', 'head_inclusion_proof'):
                prf = cont.get(pre + kind)
                if prf is None:
                    continue
                neg += 1
                ev = E.eval_incl(ph, cp, prf) if kind == 'head_inclusion_proof' else E.eval_cons(ph, cp, prf)
                (d1, d2), (b1, b2) = ev['declared'], ev['bound']
                fam = 'incl' if kind == 'head_inclusion_proof' else 'cons'
                if ev['crypto_ok_declared']:
                    if (d1, d2) != (b1, b2):
                        catch[(fam, 'unbound')] += 1; catch_ids[(fam, 'unbound')].append(c['id'])
                    if d2 == b2 and d1 != b1:
                        catch[(fam, 'second-only')] += 1; catch_ids[(fam, 'second-only')].append(c['id'])
                    if d1 == b1 and d2 != b2:
                        catch[(fam, 'first-only')] += 1; catch_ids[(fam, 'first-only')].append(c['id'])
    print('catch-up proofs inside REFUSE vectors (all sites): %d' % neg)
    for fam in ('cons', 'incl'):
        for v in ('unbound', 'second-only', 'first-only'):
            print('  %-4s %-11s verifier caught by %d proof(s) %s' % (fam, v, catch[(fam, v)], sorted(set(catch_ids[(fam, v)]))[:3]))
    print('reorg_prev_* occurrences per site:', {s: sites_rp.get(s, 0) for s in WIRE_SITES + ['top:log_checkpoint', 'step:log_checkpoint']})
    # draft.22 prefix-rewrite attack: needs only an unbound `first`
    base = next(c for c in doc['cases'] if c['id'] == 'd21-fix02-log-seq-plus1-after-empty-peaks-with-consistency-admit')
    ph = list(E.heads_from_journal(base['inputs']['journal']).values())[0]
    cp = dict(base['inputs']['checkpoint']['payload'])
    R3 = B(ph['checkpoints_root'])
    C3 = C.ckpt_leaf(ph['max_seq'] - 1, B(ph['checkpoint_state_id']))
    X = C.ckpt_leaf(2, bytes.fromhex('ab' * 32))
    forged_root = C.M(R3, C.M(X, C3))
    cons = {'first': 2, 'second': cp['seq'] - 1, 'hashes': [C.M(X, C3).hex()]}
    incl_ok = C.verify_inclusion(ph['max_seq'] - 1, cp['seq'] - 1, C3, [X, R3], forged_root)
    second_only = cons['second'] == cp['seq'] - 1 and C.verify_consistency_d23_literal(
        cons['first'], cons['second'], R3, forged_root, [B(h) for h in cons['hashes']])
    bound = C.verify_consistency_d23_literal(ph['max_seq'] - 1, cp['seq'] - 1, R3, forged_root, [B(h) for h in cons['hashes']])
    print('rewrite attack (prev_head max_seq=%d, peaks=[], cp.seq=%d): inclusion(bound) valid=%s; second-only verifier '
          'accepts consistency %s = %s; fully bound (%d,%d) = %s' % (ph['max_seq'], cp['seq'], incl_ok, cons, second_only,
                                                                     ph['max_seq'] - 1, cp['seq'] - 1, bound))
    ok = (catch[('cons', 'second-only')] == 0 and catch[('incl', 'unbound')] == 0 and incl_ok and second_only and not bound
          and all(sites_rp.get(s, 0) == 0 for s in WIRE_SITES))
    if ok:
        print('RESULT: CONFIRMED -- the new d23 vectors pin only the consistency `second` field (top-level runner); a '
              'verifier binding `second` but not `first`, and an unbound inclusion verifier, pass every REFUSE vector; '
              'reorg_prev_* has 0 vectors at the 5 wire sites')
        return 0
    print('RESULT: NOT-CONFIRMED')
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print('RESULT: NOT-CONFIRMED -- error %r' % (e,))
        sys.exit(2)
