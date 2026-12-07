#!/usr/bin/env python3
"""PoC: the draft.22 BLK-6 false ADMIT survives on the WARM (persisted log-head) handover path in draft.23.

D23-FIX-05 made TrustedEpochAnchor.ancestor_log_ids mandatory, but the stateful O(1) warm handover that SPEC-05 blesses
(:162 'Whenever FencedJournal already holds a verified terminal == true log-head for predecessor_log_id, authenticating
the successor handover L_{m-1} -> L_m performs O(1) UTXO/RPC ledger work directly against that persisted terminal
log-head'; :186 'stopping at ... persisted terminal == true journal.log_heads[predecessor_log_id] in O(1)') can only
learn {log_id, predecessor_log_id, prev_head.root_log_id, prev_head.predecessor_log_id}: the persisted log-head body is
CLOSED (schemas/invocation.schema.json JournalEntry kind 'log-head', additionalProperties false) and records only
optional root_log_id / predecessor_log_id; LogHeadSeed (runner-contract) likewise. SPEC-05:107 defines the freeze
candidate set as known_lineage_lids = {log_id} | valid_pred_lids | {root_log_id} 'on BOTH cold AND warm journal.log_heads
... paths', while :157/:160 require the full ancestor set / 'EVERY log ID in the lineage (... every intermediate handover
ancestor ...)'.

Scenario (signed fixture of d22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse / ...-interior-l1-closure-behind-tea-
refuse, lineage L0 -> L1 -> L2 -> L3 -> L4 -> L5, owner-authored 0x0b(log_seal, log_id = L1, h_c = 749800) confirmed at
749950, head L5 seq 1 at h_cp 749860):
  COLD  (vector TEA with complete ancestor_log_ids)                       -> REFUSE CRED_ISSUER_CLOSED / LOG_COMPROMISED
  WARM  (journal holds the verified terminal log-head of L4, schema-valid LogHeadSeed with root_log_id = L0 and
         predecessor_log_id = L3; no TEA, no predecessor_chain; O(1) handover per :162/:186)  -> ADMIT
Clean-room: derivation from the draft.23 text with tea23.py primitives; vector data only.
RESULT: CONFIRMED iff COLD refuses and WARM admits for both the 0x0b freeze and the durable closure on L1, the seeded
journal is schema-valid, and the closed log-head body has no field able to carry interior ancestors.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl23 as C  # noqa: E402
import tea23 as T  # noqa: E402
from wirelib import validator_for_target  # noqa: E402

FREEZE = 'd22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse'
CLOSURE = 'd22-fix04-tea-interior-l1-closure-behind-tea-refuse'
LHS_V = validator_for_target('schemas/runner-contract.schema.json#/$defs/LogHeadSeed')


def persisted_terminal_head(case):
    """LogHeadSeed for L4 as a stateful verifier persists it after verifying L4's terminal checkpoint (SPEC-05:189)."""
    inp = case['inputs']
    tea = inp['trusted_epoch_anchor']
    e = inp['predecessor_chain'][0]                       # L4 terminal checkpoint (== the TEA checkpoint)
    p = e['checkpoint']['payload']
    tx = inp['chain']['txs'][e['checkpoint_txid']]
    seed = {
        'max_seq': p['seq'], 'block_hash': tx['block_hash'], 'confirmed_height': tx['confirmed_height'],
        'checkpoint_object_id': C.object_id(p).hex(), 'checkpoint_state_id': C.checkpoint_state_id(p).hex(),
        'checkpoint_txid': e['checkpoint_txid'], 'checkpoint_id': C.content_addr(e['checkpoint']).hex(), 'role': p['role'],
        'log_id': p['log_id'], 'root_log_id': tea['root_log_id'], 'predecessor_log_id': p['predecessor_log_id'],
        'issuer_name': p['issuer']['name'], 'issuer_registration': p['issuer']['registration'],
        'checkpoints_root': p['checkpoints_root'], 'checkpoints_peaks': [],
        'cumulative_entries_count': p['cumulative_entries_count'], 'denials_root': p['denials_root'],
        'terminal': True, 'handover_next_outpoint': {'txid': e['checkpoint_txid'], 'vout': p['handover_next_vout']},
        'handover_next_policy': p['handover_next_policy']}
    return p['log_id'], seed


def warm_derive(inp):
    """Warm O(1) handover (SPEC-05:162/:186) + closures/freeze over the lineage known to the verifier (:107/:160)."""
    chain, cpe, cptx = inp['chain'], inp['checkpoint'], inp['checkpoint_txid']
    head = cpe['payload']
    heads = inp['journal']['log_heads']
    P = head['predecessor_log_id']
    ph = heads.get(P)
    if ph is None or not ph.get('terminal'):
        raise T.Refuse(T.CFI, 'no persisted terminal head for predecessor')
    if (ph['issuer_name'], ph['issuer_registration']) != (head['issuer']['name'], head['issuer']['registration']):
        raise T.Refuse(T.CFI, 'issuer mismatch vs prev_head (:169)')
    if head['genesis_seal_outpoint'] != ph['handover_next_outpoint']:
        raise T.Refuse(T.CFI, 'gso != prev_head.handover_next_outpoint (:174)')
    if head.get('predecessor_terminal_denials_root') != ph['denials_root']:
        raise T.Refuse(T.CFI, 'ptdr != prev_head.denials_root (:186)')
    if T.lid_of(head) != head['log_id']:
        raise T.Refuse(T.CFI, 'log_id recomputation (:162)')
    lineage = {head['log_id'], P, ph.get('root_log_id'), ph.get('predecessor_log_id')} - {None}
    closed, seals = T.journal_closures(inp.get('journal'))
    if closed & lineage:
        raise T.Refuse(T.LC, 'durable closure on lineage')
    hcp = T.anchored(chain, cpe, cptx)
    fz = T.freeze_hit(chain, head['issuer'], lineage, hcp['confirmed_height'])
    if fz is not None:
        raise T.Refuse(T.CIC, '0x0b(log_seal) on lineage')
    return 'ADMIT', lineage


def main():
    doc = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    cs = {c['id']: c for c in doc['cases'] if c['id'] in (FREEZE, CLOSURE)}
    body = json.load(open('schemas/invocation.schema.json'))['$defs']
    lh_body = None
    for alt in body['JournalEntry'].get('oneOf', []) or body['JournalEntry'].get('anyOf', []):
        props = alt.get('properties', {})
        if props.get('kind', {}).get('const') == 'log-head':
            lh_body = props['body']
    closed_body = lh_body is not None and lh_body.get('additionalProperties') is False
    anc_fields = sorted(k for k in (lh_body or {}).get('properties', {}) if 'ancestor' in k or k.endswith('_log_id'))
    print('log-head JournalEntry body closed (additionalProperties false): %s; lineage fields available: %s'
          % (closed_body, anc_fields))
    ok = closed_body and 'ancestor_log_ids' not in anc_fields
    for cid, exp_code in ((FREEZE, T.CIC), (CLOSURE, T.LC)):
        c = cs[cid]
        cold = T.run_case(c)
        l4, seed = persisted_terminal_head(c)
        seed_errs = [e.message for e in LHS_V.iter_errors(seed)]
        warm_inp = {k: v for k, v in c['inputs'].items() if k not in ('trusted_epoch_anchor', 'predecessor_chain', 'journal')}
        j = {'journal_id': 'ab' * 32, 'log_heads': {l4: seed}}
        if cid == CLOSURE:                         # keep the durable LOG_COMPROMISED closure on L1 from the vector
            j['initial_entries'] = c['inputs']['journal']['initial_entries']
            j['journal_id'] = c['inputs']['journal']['journal_id']
        warm_inp['journal'] = j
        try:
            warm, lineage = warm_derive(warm_inp)
            warm_s = '%s (lineage known to verifier: %s)' % (warm, sorted(x[:8] for x in lineage))
        except T.Refuse as r:
            warm, warm_s = 'REFUSE ' + r.code, 'REFUSE %s %s' % (r.code, r.why)
        interior = sorted(x[:8] for x in c['inputs']['trusted_epoch_anchor']['ancestor_log_ids'][1:-1])
        print('%s (expected %s %s)' % (cid, c['expected_verdict'], c.get('expected_refusal')))
        print('   COLD + vector TEA                    -> %s %s  (%s)' % (cold[0], cold[1], cold[2][:70]))
        print('   WARM persisted L4 terminal head      -> %s' % warm_s)
        print('   LogHeadSeed schema errors: %s; interior ancestors not knowable from the journal: %s' % (
            seed_errs or 'none', interior))
        ok = ok and cold[:2] == ('REFUSE', exp_code) and warm == 'ADMIT' and not seed_errs
    if ok:
        print('RESULT: CONFIRMED -- the same L5 checkpoint is REFUSED cold (TEA) but ADMITTED on the warm O(1) handover: '
              'interior-ancestor 0x0b(log_seal)/LOG_COMPROMISED are invisible to stateful verifiers')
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
