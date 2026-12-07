#!/usr/bin/env python3
"""PoC (prior L-4 / C-06 regression): superfluous (not-required) RFC 9162 consistency proofs in draft.23.

draft.23 adds one sentence at SPEC-05:195: "(Note: whenever a consistency proof is supplied on a prev_head.max_seq == 1
jump where m = 0 is forbidden by PositiveUint53, Step 8 / proof verification MUST reject it rather than silently ignoring
it.)" and makes Rfc9162ConsistencyProof.first/second PositiveUint53 (log.schema.json).
Residuals checked here:
  (a) the note covers ONLY prev_head.max_seq == 1 jumps; a superfluous proof on a consecutive increment with tracked peaks
      (no proof required by :193/:194) is still verify-or-ignore unspecified for head_consistency_proof, while
      reorg_prev_consistency_proof is verified whenever supplied (:197) -> the two catch-up proofs still differ;
  (b) the refusal code for the covered case is not determined: "Step 8" is SPEC-01 §7 schema validation (WIRE_MEMBER),
      "proof verification" refuses CHAIN_FRAME_INVALID / TICKET_PROOF_INVALID (:194/:196);
  (c) no vector carries a superfluous consistency proof (neither the covered nor the uncovered case).
Scenario for (a): ADMIT vector d18-dec3-stateful-peaks-advance-admit (prev_head.max_seq 2, tracked peaks, cp.seq 3) plus
a superfluous head_consistency_proof {first: 1, second: 2, hashes: [00..00]} that fails RFC 9162 verification.
RESULT: CONFIRMED iff (a)-(c) hold.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl23 as C  # noqa: E402
import eval_catchup_proofs as E  # noqa: E402


def main():
    spec = open('spec/SPEC-05-contracts-and-credentials.md', encoding='utf-8').read().splitlines()
    s195, s196, s197 = spec[194], spec[195], spec[196]
    note = 'whenever a consistency proof is supplied on a `prev_head.max_seq == 1` jump' in s195
    note_code = 'Step 8 / proof verification MUST reject it' in s195
    req_only = 'If any required presenter-supplied inclusion or consistency proof is missing or fails verification' in s196
    reorg_if_supplied = '(or `reorg_prev_consistency_proof` is supplied)' in s197
    print('text: :195 note (max_seq == 1 only)=%s, code "Step 8 / proof verification"=%s; :196 required-only=%s; '
          ':197 reorg verified-if-supplied=%s' % (note, note_code, req_only, reorg_if_supplied))
    doc = C.load_json('vectors/security-conformance.json')
    base = next(c for c in doc['cases'] if c['id'] == 'd18-dec3-stateful-peaks-advance-admit')
    ph = list(E.heads_from_journal(base['inputs']['journal']).values())[0]
    cp = base['inputs']['checkpoint']['payload']
    tracked = len(ph['checkpoints_peaks']) == bin(ph['max_seq'] - 1).count('1')
    sup = {'first': ph['max_seq'] - 1, 'second': cp['seq'] - 1, 'hashes': ['00' * 32]}
    valid = C.verify_consistency_d23_literal(sup['first'], sup['second'], C.fold_right([bytes.fromhex(x) for x in ph['checkpoints_peaks']]),
                                             bytes.fromhex(cp['checkpoints_root']), [bytes.fromhex(h) for h in sup['hashes']])
    print('base %s: prev_head.max_seq=%d tracked_peaks=%s cp.seq=%d (no proof required by :193/:194); superfluous %s '
          'verifies=%s' % (base['id'], ph['max_seq'], tracked, cp['seq'], sup, valid))
    print('  reading A (:196 checks required proofs only)            -> ADMIT')
    print('  reading B (verify whatever is presented, as :197/:195-note) -> REFUSE CHAIN_FRAME_INVALID')
    nonreq = []
    for c in doc['cases']:
        h2 = E.heads_from_journal(c.get('inputs', {}).get('journal'))
        for site, cont, cpp, pre in E.sites_of(c):
            p2 = h2.get(cpp['log_id'])
            if p2 is None:
                continue
            for k in ('head_consistency_proof',):
                if (pre + k) in cont:
                    peaks = p2.get('checkpoints_peaks')
                    required = p2['max_seq'] > 1 and (cpp['seq'] >= p2['max_seq'] + 2 or not peaks
                                                      or len(peaks) != bin(p2['max_seq'] - 1).count('1'))
                    if not required:
                        nonreq.append((c['id'], site, k, p2['max_seq'], cpp['seq']))
    print('vectors presenting a head_consistency_proof that is not required (incl. max_seq == 1 jumps):', nonreq)
    ok = note and note_code and req_only and reorg_if_supplied and tracked and not valid and not nonreq
    if ok:
        print('RESULT: CONFIRMED -- draft.23 pins only the max_seq == 1 case (code ambiguous between Step-8 WIRE_MEMBER and '
              'proof-verification refusals); other superfluous head proofs remain verify-or-ignore; 0 vectors')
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
