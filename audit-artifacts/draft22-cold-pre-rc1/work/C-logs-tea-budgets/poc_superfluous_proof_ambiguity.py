#!/usr/bin/env python3
"""PoC C-06: verify-or-ignore of a presented but NOT-required catch-up consistency proof is unspecified for
head_consistency_proof and specified the opposite way for reorg_prev_consistency_proof; no vector pins it.

Anchors (SPEC-05):
  :195 (i)  "m == 0 in a presented Rfc9162ConsistencyProof is ALWAYS invalid (false)" ... "(note: when
            prev_head.max_seq == 1, m = 0, no consistency proof is required)"
  :196      "If any required presenter-supplied inclusion or consistency proof is missing or fails verification, refuse"
  :197      "Finally, whenever prev_head.max_seq > 1 (or reorg_prev_consistency_proof is supplied), verify
            reorg_prev_consistency_proof (... refusing non-closing CHAIN_FRAME_INVALID ...)"
Input: ADMIT ticket vector d20-fix15-gatekeeper-gossip-superseded-and-4site-catchup-admit (notary head jump max_seq=1 ->
seq=3 with head_inclusion_proof (0,2)) plus a superfluous head_consistency_proof {first: 0, second: 2, hashes: []}
(what generic presenter code computing first = max_seq - 1 emits).
RESULT: CONFIRMED iff the two text-consistent readings give different verdicts and no vector carries a non-required proof.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl22 as C  # noqa: E402
import eval_catchup_proofs as E  # noqa: E402


def main():
    spec = open('spec/SPEC-05-contracts-and-credentials.md', encoding='utf-8').read().splitlines()
    s195, s196, s197 = spec[194], spec[195], spec[196]
    t1 = 'ALWAYS **invalid**' in s195 and 'no consistency proof is required' in s195
    t2 = 'If any required presenter-supplied inclusion or consistency proof is missing or fails verification' in s196
    t3 = '(or `reorg_prev_consistency_proof` is supplied)' in s197
    print('text anchors present: :195(i)=%s :196(required-only)=%s :197(verify-if-supplied, reorg only)=%s' % (t1, t2, t3))
    doc = C.load_json('vectors/security-conformance.json')
    base = next(c for c in doc['cases'] if c['id'] == 'd20-fix15-gatekeeper-gossip-superseded-and-4site-catchup-admit')
    assert base['expected_verdict'] == 'ADMIT'
    hs = E.heads_from_journal(base['inputs'].get('journal'))
    entry = next(e for e in base['inputs']['ticket']['notarizations'] if 'head_inclusion_proof' in e)
    cp = entry['head_checkpoint']['payload']
    ph = hs[cp['log_id']]
    print('base: notary log %s prev_head.max_seq=%d -> head seq=%d (jump), head_inclusion_proof %s' % (
        cp['log_id'][:8], ph['max_seq'], cp['seq'], (entry['head_inclusion_proof']['leaf_index'], entry['head_inclusion_proof']['tree_size'])))
    sup = {'first': ph['max_seq'] - 1, 'second': cp['seq'] - 1, 'hashes': []}
    valid = C.verify_consistency_spec(sup['first'], sup['second'], bytes.fromhex(ph['checkpoints_root']),
                                      bytes.fromhex(cp['checkpoints_root']), [])
    reading_required_only = 'ADMIT'                                     # :196 checks required proofs only
    reading_presented = 'ADMIT' if valid else 'REFUSE TICKET_PROOF_INVALID'  # :195(i) presented m==0 is invalid
    print('superfluous head_consistency_proof %s: rule (i) valid=%s -> reading ":196 required-only" = %s ; reading '
          '":195(i) presented proofs are evaluated" = %s' % (sup, valid, reading_required_only, reading_presented))
    # corpus: any consistency proof presented when not required?
    nonreq = []
    for c in doc['cases']:
        h2 = E.heads_from_journal(c.get('inputs', {}).get('journal'))
        for site, cont, cpp, pre in E.sites_of(c):
            p2 = h2.get(cpp['log_id'])
            for k in ('head_consistency_proof', 'reorg_prev_consistency_proof'):
                if (pre + k) in cont and p2 is not None:
                    required = p2['max_seq'] > 1 and (cpp['seq'] >= p2['max_seq'] + 2 or not p2.get('checkpoints_peaks')
                                                      or c.get('id', '').find('reorg') >= 0)
                    if not required:
                        nonreq.append((c['id'], site, k))
    print('vectors presenting a consistency proof that is not required:', nonreq)
    ok = t1 and t2 and t3 and reading_required_only != reading_presented and not nonreq
    print('RESULT: CONFIRMED -- a superfluous head_consistency_proof (m == 0) is ADMIT under :196 and REFUSE under '
          ':195(i)/:197 symmetry; unpinned by vectors' if ok else 'RESULT: NOT-CONFIRMED')
    return 0 if ok else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print('RESULT: NOT-CONFIRMED -- error %r' % (e,))
        sys.exit(2)
