#!/usr/bin/env python3
"""poc_l1_ancestor_log_ids_prose_vs_schema.py  (slice A / fork L1, clean-room)

Claim: draft.24 RUNNERS.md says a persisted log head carries `ancestor_log_ids`
  - RUNNERS.md:105 (JournalSeed.log_heads -> LogHeadSeed): "optional ... `ancestor_log_ids[]` [`<= 4096`]"
  - RUNNERS.md:180 (verify_log_checkpoint order): "persisted terminal handover ($O(1)$ with `ancestor_log_ids` ...)"
    and "persist `log-head` (with ... `root_log_id`, `ancestor_log_ids`, `log_root_height`)"
but both closed schemas that type those objects forbid the member:
  - schemas/runner-contract.schema.json#/$defs/LogHeadSeed (additionalProperties: false, no ancestor_log_ids)
  - schemas/invocation.schema.json#/$defs/JournalEntry kind=log-head body (additionalProperties: false, no ancestor_log_ids)
and SPEC-06:212 / SPEC-05:189 list the persisted log-head fields without it. A verifier that follows RUNNERS
persists a schema-invalid journal entry (SPEC-06:212: live appends refuse WIRE_MEMBER) or a seed loader rejects it.
Runs from the repo root with the venv python, offline, no tools/ imports. Final line RESULT: CONFIRMED|NOT-CONFIRMED.
"""
import json, os, sys, copy
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from l1_schema import validator

def main():
    R = open('vectors/RUNNERS.md', encoding='utf-8').read().splitlines()
    p105 = '`ancestor_log_ids[]` [`<= 4096`]' in R[104] and 'LogHeadSeed' in R[104]
    p180 = 'persist `log-head` (with' in R[179] and '`ancestor_log_ids`, `log_root_height`)' in R[179]
    print('RUNNERS:105 LogHeadSeed prose lists ancestor_log_ids:', p105)
    print('RUNNERS:180 persisted log-head prose lists ancestor_log_ids:', p180)
    rc = json.load(open('schemas/runner-contract.schema.json'))
    lhs = rc['$defs']['LogHeadSeed']
    inv = json.load(open('schemas/invocation.schema.json'))
    body = next(b for b in inv['$defs']['JournalEntry']['oneOf'] if b['properties']['kind'].get('const') == 'log-head')['properties']['body']
    print('LogHeadSeed closed:', lhs.get('additionalProperties') is False, 'has ancestor_log_ids:', 'ancestor_log_ids' in lhs['properties'])
    print('log-head body closed:', body.get('additionalProperties') is False, 'has ancestor_log_ids:', 'ancestor_log_ids' in body['properties'])
    s06 = open('spec/SPEC-06-grants-and-delegation.md', encoding='utf-8').read().splitlines()[211]
    i = s06.find('Confirmed `0x14` log heads are persisted'); seg = s06[i:i + 420]
    print('SPEC-06:212 persisted log-head fields:', seg[:400])
    s06_lists = 'ancestor_log_ids' in seg
    # concrete validation: take a real d24 log-head journal entry and add ancestor_log_ids
    d = json.load(open('vectors/security-conformance.json'))
    entry = None; seed = None
    for c in d['cases']:
        j = c['inputs'].get('journal') if isinstance(c.get('inputs'), dict) else None
        if not isinstance(j, dict): continue
        for e in j.get('initial_entries') or []:
            if isinstance(e, dict) and e.get('kind') == 'log-head' and 'body' in e and e['body'].get('predecessor_log_id'):
                entry = (c['id'], e); break
        for k, v in (j.get('log_heads') or {}).items():
            seed = (c['id'], v)
        if entry: break
    vJE = validator('schemas/invocation.schema.json', 'JournalEntry')
    vLH = validator('schemas/runner-contract.schema.json', 'LogHeadSeed')
    cid, e = entry
    base_ok = not list(vJE.iter_errors(e))
    e2 = copy.deepcopy(e); e2['body']['ancestor_log_ids'] = [e2['body'].get('root_log_id') or e2['body']['predecessor_log_id']]
    errs = [x.message for x in vJE.iter_errors(e2)]
    print('handover log-head entry from %s: valid as-is=%s; with ancestor_log_ids -> %d schema error(s)' % (cid, base_ok, len(errs)))
    seed_obj = {'max_seq': 1, 'block_hash': '00' * 32, 'checkpoint_object_id': '11' * 32, 'checkpoint_state_id': '22' * 32,
                'checkpoint_txid': '33' * 32, 'confirmed_height': 749900, 'log_root_height': 749900, 'role': 'notary',
                'predecessor_log_id': '44' * 32, 'root_log_id': '55' * 32}
    ok_plain = not list(vLH.iter_errors(seed_obj))
    s2 = dict(seed_obj, ancestor_log_ids=['55' * 32])
    errs2 = [x.message for x in vLH.iter_errors(s2)]
    print('LogHeadSeed minimal valid=%s; with ancestor_log_ids -> %d schema error(s): %s' % (ok_plain, len(errs2), errs2[:1]))
    if p105 and p180 and not s06_lists and base_ok and errs and ok_plain and errs2:
        print('RESULT: CONFIRMED - RUNNERS:105/:180 put ancestor_log_ids in LogHeadSeed / persisted log-head, but both closed schemas (and SPEC-06:212) exclude it')
        return 0
    print('RESULT: NOT-CONFIRMED - prose and schemas agree')
    return 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print('RESULT: NOT-CONFIRMED - error: %r' % (e,))
        sys.exit(2)
