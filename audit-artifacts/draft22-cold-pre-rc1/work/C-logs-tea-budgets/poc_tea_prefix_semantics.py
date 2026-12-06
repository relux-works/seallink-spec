#!/usr/bin/env python3
"""PoC C-02: draft.22 prefix retention below a TrustedEpochAnchor is specified only for the 'compact TEA + full prefix'
shape; for protocol-reachable neighbouring inputs the text yields two defensible readings with opposite verdicts, no
vector pins them, and the below-anchor work is outside the stated 64-hop / 16,384-step budgets.

Anchors:
  SPEC-05:157 "When a presenter supplies a full genuine predecessor_chain prefix extending below a compact
     TrustedEpochAnchor (e.g., [L4, L3, L2, L1, L0] alongside TEA(L4) omitting ancestor_log_ids), the verifier MUST NOT
     prematurely stop ... MUST continue cryptographically verifying the presented prefix down to root_log_id, require
     the verified bottom root to equal anchor.root_log_id ... (while still rejecting any disconnected or trailing
     unverified entries with CHAIN_FRAME_INVALID)"
  SPEC-05:162 "... predecessor_chain maxItems: 64, rejecting trailing unused entries with CHAIN_FRAME_INVALID"
  SPEC-05:159 "<= 64 cold handover-hop cap and max_total_0x14_steps = 16384 counting strictly upward from the pinned anchor"
  SPEC-05:177 budget scope "(including any predecessor_chain hops above TrustedEpochAnchor ...)"
Inputs (all genuine, built from vector d22-fix04-tea-6epoch-no-ancestors-full-prefix-trap3a-admit):
  V1 = full prefix [L4..L0] + TEA(L4) WITH ancestor_log_ids (from d22-fix04-tea-6epoch-ancestors-expected-l1-admit)
  V2 = partial genuine prefix [L4, L3, L2] + compact TEA(L4), expected_log_id = L2 (verified in the prefix)
Each is derived under READING='literal' and READING='lenient' (derive_tea_cases.py).
RESULT: CONFIRMED iff the two readings disagree on V1 or V2 and no vector carries either shape.
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl22 as C  # noqa: E402
import derive_tea_cases as D  # noqa: E402


def run(inp, reading):
    D.READING = reading
    try:
        return 'ADMIT', D.derive(inp)
    except D.Refuse as r:
        return 'REFUSE ' + r.code, r.why


def main():
    doc = C.load_json('vectors/security-conformance.json')
    cs = {c['id']: c for c in doc['cases']}
    base = cs['d22-fix04-tea-6epoch-no-ancestors-full-prefix-trap3a-admit']
    full_tea = cs['d22-fix04-tea-6epoch-ancestors-expected-l1-admit']['inputs']['trusted_epoch_anchor']
    assert base['expected_verdict'] == 'ADMIT'
    for r in ('literal', 'lenient'):
        print('control trap3a (compact TEA + full prefix) under %-8s -> %s' % (r, run(copy.deepcopy(base['inputs']), r)[0]))
    v1 = copy.deepcopy(base['inputs'])
    v1['trusted_epoch_anchor'] = copy.deepcopy(full_tea)
    v2 = copy.deepcopy(base['inputs'])
    v2['predecessor_chain'] = v2['predecessor_chain'][:3]
    v2['expected_log_id'] = v2['predecessor_chain'][2]['checkpoint']['payload']['log_id']
    v2.pop('expect_root_log_id', None)
    res = {}
    for name, inp in (('V1 full TEA (ancestor_log_ids) + full genuine prefix', v1),
                      ('V2 compact TEA + partial genuine prefix [L4,L3,L2], expected_log_id=L2', v2)):
        a = run(copy.deepcopy(inp), 'literal')
        b = run(copy.deepcopy(inp), 'lenient')
        res[name] = (a, b)
        print('%-72s literal -> %-28s | lenient -> %s' % (name, a[0] + ' (' + a[1][:40] + ')', b[0]))
    # vector coverage of these shapes
    cov_v1, cov_v2 = [], []
    for c in doc['cases']:
        inp = c.get('inputs', {})
        t, pc = inp.get('trusted_epoch_anchor'), inp.get('predecessor_chain')
        if not isinstance(t, dict) or not isinstance(pc, list) or not pc:
            continue
        lids = [h['checkpoint']['payload']['log_id'] for h in pc if isinstance(h, dict)]
        if t['log_id'] in lids:
            below = lids[lids.index(t['log_id']) + 1:]
            if below and t.get('ancestor_log_ids'):
                cov_v1.append(c['id'])
            if below and not t.get('ancestor_log_ids'):
                last = pc[-1]['checkpoint']['payload']
                if 'predecessor_log_id' in last:
                    cov_v2.append(c['id'])
    print('vectors with full TEA + entries below the anchor:', cov_v1)
    print('vectors with compact TEA + partial (non-root-terminated) prefix:', cov_v2)
    # budget accounting below the anchor
    print('below-anchor work not covered by ":159 counting strictly upward from the pinned anchor": up to 63 prefix '
          'epochs x 4095 UTXO steps = %d steps vs max_total_0x14_steps = 16384' % (63 * 4095))
    disagree = [k for k, (a, b) in res.items() if a[0] != b[0]]
    if disagree and not cov_v1 and not cov_v2:
        print('RESULT: CONFIRMED -- text-consistent readings disagree on %d protocol-reachable prefix shapes (%s) and no '
              'vector pins them' % (len(disagree), '; '.join(k.split()[0] for k in disagree)))
        return 0
    print('RESULT: NOT-CONFIRMED -- readings agree or a vector pins the shape')
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print('RESULT: NOT-CONFIRMED -- error %r' % (e,))
        sys.exit(2)
