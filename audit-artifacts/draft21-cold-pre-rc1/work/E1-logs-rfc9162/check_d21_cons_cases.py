#!/usr/bin/env python3
"""Re-derive the 9 D21 consistency-proof log_checkpoint cases' proof-level outcome from SPEC-05 §6
text (first = prev_head.max_seq - 1, second = cp.seq - 1) with clean-room RFC 9162 primitives,
and show which negatives are discriminating w.r.t. binding first/second. Run from repo root."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cleanroom_logs import (verify_consistency, verify_inclusion, ckpt_leaf, checkpoint_state_id, M)

IDS = ['d21-fix02-log-jump-with-consistency-proof-admit', 'd21-fix02-log-jump-missing-consistency-proof-refuse',
       'd21-fix02-log-jump-bad-consistency-proof-refuse',
       'd21-fix02-log-seq-plus1-after-empty-peaks-requires-consistency-refuse',
       'd21-fix02-log-seq-plus1-after-empty-peaks-with-consistency-admit',
       'd21-fix02-log-reorg-jump-with-reorg-consistency-proof-admit',
       'd21-fix28-log-consistency-first-mismatch-refuse', 'd21-fix28-log-consistency-second-mismatch-refuse',
       'd21-fix28-log-reorg-jump-missing-consistency-refuse']

def B(h): return bytes.fromhex(h)

def main():
    d = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    m = {c['id']: c for c in d['cases']}
    out = []
    for i in IDS:
        c = m[i]; inp = c['inputs']; cp = inp['checkpoint']['payload']
        ph = list(inp['journal']['log_heads'].values())[0]
        first_req, second_req = ph['max_seq'] - 1, cp['seq'] - 1
        jump = cp['seq'] >= ph['max_seq'] + 2
        empty_peaks = (ph['checkpoints_peaks'] == [] and ph['max_seq'] > 1)
        need_cons = (jump or empty_peaks) and ph['max_seq'] > 1
        # inclusion of C(prev_head.max_seq, prev_head.checkpoint_state_id)
        leaf = ckpt_leaf(ph['max_seq'] - 1, B(ph['checkpoint_state_id']))
        incl = inp.get('head_inclusion_proof') or inp.get('reorg_prev_checkpoints_proof')
        inc_ok = None
        if incl:
            inc_ok = (incl['leaf_index'] == ph['max_seq'] - 1 and incl['tree_size'] == second_req and
                      verify_inclusion(incl['leaf_index'], incl['tree_size'], leaf, [B(h) for h in incl['hashes']],
                                       B(cp['checkpoints_root'])))
        cons = inp.get('head_consistency_proof') or inp.get('reorg_prev_consistency_proof')
        bound = unbound = None
        if cons:
            hs = [B(h) for h in cons['hashes']]
            bound = (cons['first'] == first_req and cons['second'] == second_req and
                     verify_consistency(first_req, second_req, B(ph['checkpoints_root']), B(cp['checkpoints_root']), hs))
            unbound = verify_consistency(cons['first'], cons['second'], B(ph['checkpoints_root']), B(cp['checkpoints_root']), hs)
        # derived proof-level verdict per SPEC-05:194-197 (other checks assumed to pass)
        if cp.get('prev_checkpoint_id') and cp['seq'] == ph['max_seq'] + 1 and cp['prev_checkpoint_id'] != ph['checkpoint_state_id']:
            derived = 'REFUSE LOG_COMPROMISED'
        elif need_cons and (not cons or not bound):
            derived = 'REFUSE CHAIN_FRAME_INVALID'
        elif (jump or empty_peaks) and not inc_ok:
            derived = 'REFUSE CHAIN_FRAME_INVALID'
        else:
            derived = 'ADMIT'
        exp = c['expected_verdict'] + (' ' + c['expected_refusal'] if c['expected_refusal'] else '')
        disc = ''
        if cons and bound is False and unbound is False:
            disc = 'NON-DISCRIMINATING (fails even when first/second are NOT bound)'
        out.append((i, exp, derived, inc_ok, bound, unbound, disc))
        print('%-72s exp=%-28s derived=%-28s incl=%s cons_bound=%s cons_unbound=%s %s' % (i, exp, derived, inc_ok, bound, unbound, disc))
    agree = sum(1 for o in out if o[1] == o[2])
    print('agreement: %d/%d' % (agree, len(out)))
    return out

if __name__ == '__main__':
    main()
