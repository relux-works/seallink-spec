#!/usr/bin/env python3
"""PoC / regression (task 1): draft.22 BLK-6 scenario re-run against the draft.23 text, with TEA variants.

Base vectors (signed 6-epoch fixture L0..L5, TEA = L4, head = L5 seq 1):
  F = d22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse   (0x0b(log_seal, log_id = L1); expected CRED_ISSUER_CLOSED)
  K = d22-fix04-tea-interior-l1-closure-behind-tea-refuse   (durable LOG_COMPROMISED on L1; expected LOG_COMPROMISED)
TEA variants, each schema-validated against log.schema.json#/$defs/TrustedEpochAnchor, derived with tea23.derive
(draft.23 rules :155-:160):
  V0 vector TEA (complete ancestors)            V1 compact TEA (ancestor_log_ids removed; draft.22 BLK-6)
  V2 incomplete ancestors [L0, L3] (drops L1,L2; endpoints/exclusion still hold)
  V3 reordered interior [L0, L2, L1, L3]        V4 false 1-hop claim: root_log_id := predecessor_log_id = L3, no list
  V5 TEA of an unrelated lineage (other vector's TEA)
Expected draft.23 behaviour: V1 -> CHAIN_FRAME_INVALID (BLK-6 closed). V2/V4 are schema-valid and pass every check the
text makes verifiable, and ADMIT (the completeness/root claims of a trusted TEA are not verifiable: residual, trust
model). V3 behaves as V0. V5 -> CHAIN_FRAME_INVALID.
RESULT: CONFIRMED iff V1 refuses CHAIN_FRAME_INVALID on both (BLK-6 fixed in text) and the residual table matches.
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tea23 as T  # noqa: E402

F = 'd22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse'
K = 'd22-fix04-tea-interior-l1-closure-behind-tea-refuse'
OTHER = 'd23-fix05-tea-multihop-seq1-valid-ancestors-admit'


def variants(tea, other_tea):
    anc = tea['ancestor_log_ids']
    v = {'V0 vector TEA': tea}
    t = copy.deepcopy(tea); t.pop('ancestor_log_ids'); v['V1 compact (no ancestor_log_ids)'] = t
    t = copy.deepcopy(tea); t['ancestor_log_ids'] = [anc[0], anc[-1]]; v['V2 incomplete [L0,L3]'] = t
    t = copy.deepcopy(tea); t['ancestor_log_ids'] = [anc[0], anc[2], anc[1], anc[3]]; v['V3 reordered [L0,L2,L1,L3]'] = t
    t = copy.deepcopy(tea); t.pop('ancestor_log_ids'); t['root_log_id'] = t['predecessor_log_id']
    v['V4 false 1-hop (root:=pred, no list)'] = t
    v['V5 unrelated-lineage TEA'] = other_tea
    return v


def main():
    doc = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    cs = {c['id']: c for c in doc['cases'] if c['id'] in (F, K, OTHER)}
    res = {}
    for cid in (F, K):
        c = cs[cid]
        print('%s (expected %s %s)' % (cid, c['expected_verdict'], c.get('expected_refusal')))
        for name, tea in variants(c['inputs']['trusted_epoch_anchor'], cs[OTHER]['inputs']['trusted_epoch_anchor']).items():
            schema_ok = not list(T.TEA_V.iter_errors(tea))
            try:
                why, _ = T.derive(c['inputs'], tea_override=tea)
                got = ('ADMIT', '', why)
            except T.Refuse as r:
                got = ('REFUSE', r.code, r.why)
            res[(cid, name[:2])] = got[:2]
            print('   %-40s schema_valid=%-5s -> %-6s %-20s %s' % (name, schema_ok, got[0], got[1], got[2][:80]))
    exp = {
        (F, 'V0'): ('REFUSE', T.CIC), (K, 'V0'): ('REFUSE', T.LC),
        (F, 'V1'): ('REFUSE', T.CFI), (K, 'V1'): ('REFUSE', T.CFI),
        (F, 'V2'): ('ADMIT', ''), (K, 'V2'): ('ADMIT', ''),
        (F, 'V3'): ('REFUSE', T.CIC), (K, 'V3'): ('REFUSE', T.LC),
        (F, 'V4'): ('ADMIT', ''), (K, 'V4'): ('ADMIT', ''),
        (F, 'V5'): ('REFUSE', T.CFI), (K, 'V5'): ('REFUSE', T.CFI)}
    bad = {k: (res.get(k), v) for k, v in exp.items() if res.get(k) != v}
    if not bad:
        print('RESULT: CONFIRMED -- BLK-6 (compact TEA) now refuses CHAIN_FRAME_INVALID per SPEC-05:155/:156; residual: a '
              'schema-valid TEA that under-states its lineage (V2 incomplete list, V4 false 1-hop root claim) still ADMITs')
        return 0
    print('RESULT: NOT-CONFIRMED -- mismatches %r' % bad)
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print('RESULT: NOT-CONFIRMED -- error %r' % (e,))
        sys.exit(2)
