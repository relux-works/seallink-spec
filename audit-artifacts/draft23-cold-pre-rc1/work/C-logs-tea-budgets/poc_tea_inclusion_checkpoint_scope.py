#!/usr/bin/env python3
"""PoC (lead adjudication): which checkpoint walks does a configured TrustedEpochAnchor govern?

Vector: d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit (runner `invocation`, expected ADMIT).
  executor_cfg.trusted_epoch_anchor = TEA(log L, seq 2, non-terminal); bundle.notary_log_ctx carries the INCLUSION
  checkpoint `checkpoint` (L seq 1, batch_root contains the act) and the HEAD `head_checkpoint` (L seq 4) plus
  `checkpoints_proof` (leaf 0, tree 3) into head.checkpoints_root.

Clean-room (text + vector data only). Two readings of SPEC-05 draft.23:
  R1 "TEA governs the head/handover ancestor walk only" (SPEC-05:141 'policy-only trusted_epoch_anchor check, verify
     0x14 checkpoint inclusion, ancestor chain'; PROFILE-artifact:35 'ancestor chain (honoring policy-only
     trusted_epoch_anchor ...)'; log.schema TEA description 'stopping cold/warm traversal ... strictly upward from the
     pinned epoch'): the inclusion checkpoint is authenticated by 0x14 anchoring + role signature + its own 0-hop seal
     spend + RFC 9162 checkpoints_proof into the TEA-authenticated head.
  R2 "TEA governs every 0x14 checkpoint walk performed in the call" (SPEC-05:155 'Whenever a cold or warm checkpoint
     walk ... validates against a pinned TrustedEpochAnchor'; :157 'MUST actually encounter the configured TEA ...
     MUST NEVER silently walk past a configured TEA to genesis'; :158 'reject any non-exact checkpoint on anchor.log_id
     with p.seq <= anchor.seq'): the seq-1 inclusion checkpoint on anchor.log_id is non-exact with seq <= anchor.seq.
The D23-FIX-05 trailing-entry rule (:157 strict stop) is NOT involved: the vector has no predecessor_chain.
RESULT: CONFIRMED iff all cryptographic facts hold, R1 -> ADMIT, R2 -> CHAIN_FRAME_INVALID, and no other vector in the
corpus discriminates R1 from R2 (so the corpus does not determine the expected outcome).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl23 as C  # noqa: E402
import tea23 as T  # noqa: E402

VID = 'd23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit'


def teas(inp):
    out = []
    if isinstance(inp.get('trusted_epoch_anchor'), dict):
        out.append(inp['trusted_epoch_anchor'])
    ec = inp.get('executor_cfg') or {}
    if isinstance(ec, dict) and isinstance(ec.get('trusted_epoch_anchor'), dict):
        out.append(ec['trusted_epoch_anchor'])
    pol = inp.get('policy') or {}
    if isinstance(pol, dict):
        for tn in pol.get('trusted_notaries') or []:
            if isinstance(tn, dict) and isinstance(tn.get('trusted_epoch_anchor'), dict):
                out.append(tn['trusted_epoch_anchor'])
        if isinstance(pol.get('trusted_epoch_anchor'), dict):
            out.append(pol['trusted_epoch_anchor'])
    return out


def inclusion_checkpoints(inp):
    """(checkpoint_env, checkpoint_txid) of every inclusion checkpoint in LogCtx-like contexts."""
    out = []
    ctxs = []
    for k in ('log_ctx', 'post_fraud_log_ctx'):
        if isinstance(inp.get(k), dict):
            ctxs.append(inp[k])
    b = inp.get('bundle') or {}
    if isinstance(b, dict):
        ctxs += [v for k, v in b.items() if k.endswith('log_ctx') and isinstance(v, dict)]
    t = inp.get('ticket') or {}
    if isinstance(t, dict):
        ctxs += [e for e in (t.get('notarizations') or []) if isinstance(e, dict)]
        if isinstance(t.get('release_checkpoint'), dict):
            ctxs.append({'checkpoint': t['release_checkpoint'], 'checkpoint_txid': t.get('release_checkpoint_txid')})
    for cx in ctxs:
        if isinstance(cx.get('checkpoint'), dict) and isinstance(cx['checkpoint'].get('payload'), dict):
            out.append((cx['checkpoint'], cx.get('checkpoint_txid')))
    return out


def r2_extra_rule_fires(tea, env, txid):
    """SPEC-05:157/:158 applied to the inclusion checkpoint: on anchor.log_id, seq <= anchor.seq, not the exact anchor."""
    p = env['payload']
    if p.get('log_id') != tea.get('log_id') or p.get('seq', 0) > tea.get('seq', 0):
        return False
    exact = (txid == tea.get('checkpoint_txid') and p['seq'] == tea['seq']
             and C.checkpoint_state_id(p).hex() == tea.get('checkpoint_state_id'))
    return not exact


def main():
    doc = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    case = next(c for c in doc['cases'] if c['id'] == VID)
    inp = case['inputs']
    ch, lc, tea, act = inp['chain'], inp['bundle']['notary_log_ctx'], inp['executor_cfg']['trusted_epoch_anchor'], \
        inp['bundle']['notary_act']
    inc, hd = lc['checkpoint'], lc['head_checkpoint']
    facts = []
    T.validate_tea(tea)
    facts.append(('TEA closed schema + invariants', True))
    T.anchored(ch, inc, lc['checkpoint_txid'])
    T.anchored(ch, hd, lc['head_checkpoint_txid'])
    facts.append(('inclusion (seq %d) and head (seq %d) 0x14-anchored + link.notary-signed' % (
        inc['payload']['seq'], hd['payload']['seq']), True))
    facts.append(('head spine walk meets anchor.checkpoint_txid at rem == anchor.seq (:157/:158/:177)',
                  T.spine_walk(ch, T.tx_active(ch, lc['head_checkpoint_txid']), hd['payload']['seq'],
                               stop_txid=tea['checkpoint_txid'], stop_seq=tea['seq']) == 'anchor'))
    facts.append(('inclusion checkpoint spends genesis_seal_outpoint (0-hop seal walk)',
                  T.spine_walk(ch, T.tx_active(ch, lc['checkpoint_txid']), inc['payload']['seq'],
                               gso=inc['payload']['genesis_seal_outpoint']) == 'genesis'))
    cpf = lc['checkpoints_proof']
    leaf = C.ckpt_leaf(inc['payload']['seq'] - 1, C.checkpoint_state_id(inc['payload']))
    facts.append(('checkpoints_proof C(seq1) in head.checkpoints_root (leaf 0, size 3)',
                  (cpf['leaf_index'], cpf['tree_size']) == (inc['payload']['seq'] - 1, hd['payload']['seq'] - 1)
                  and C.verify_inclusion(cpf['leaf_index'], cpf['tree_size'], leaf, [bytes.fromhex(h) for h in cpf['hashes']],
                                         bytes.fromhex(hd['payload']['checkpoints_root']))))
    facts.append(('sibling C_1 == leaf(2, TEA.checkpoint_state_id) (head tree consistent with anchor)',
                  C.ckpt_leaf(1, bytes.fromhex(tea['checkpoint_state_id'])).hex() == cpf['hashes'][0]))
    bp = lc['batch_proof']
    facts.append(('batch_proof leaf == H(0x01 || content_addr(act)), root == inclusion.batch_root',
                  bp['leaf_digest'] == C.log_entry_digest(1, C.content_addr(act)).hex()
                  and bp['root'] == inc['payload']['batch_root']))
    sp = lc['smt_proof']
    facts.append(('act:<id>|* SMT absent proof valid against head.denials_root',
                  C.smt_verify(sp) and sp['root'] == hd['payload']['denials_root']
                  and sp['key_str'] == 'act:%s|*' % C.object_id(act['payload']).hex()))
    for k, v in facts:
        print('  fact: %-92s %s' % (k, v))
    # R1 / R2 verdicts on the log part
    r1 = 'ADMIT' if all(v for _, v in facts) else 'REFUSE'
    r2 = 'REFUSE CHAIN_FRAME_INVALID' if r2_extra_rule_fires(tea, inc, lc['checkpoint_txid']) else r1
    print('R1 (TEA governs head/handover walk only):            log_ctx part ->', r1)
    print('R2 (TEA governs every checkpoint walk in the call):  log_ctx part ->', r2,
          '(inclusion seq %d on anchor.log_id, non-exact, <= anchor.seq %d: :158; walk to genesis never meets TEA: :157)'
          % (inc['payload']['seq'], tea['seq']))
    print('expected (vector / canonical NDJSON):', case['expected_verdict'], case.get('expected_refusal') or '')
    # does any OTHER vector discriminate R1 vs R2?
    disc = []
    tot = 0
    for c in doc['cases']:
        for t in teas(c['inputs']):
            for env, txid in inclusion_checkpoints(c['inputs']):
                tot += 1
                if r2_extra_rule_fires(t, env, txid):
                    disc.append(c['id'])
    disc = sorted(set(disc))
    print('TEA x inclusion-checkpoint pairs in corpus: %d; pairs where R2\'s extra rule fires: %s' % (tot, disc))
    ok = r1 == 'ADMIT' and r2.startswith('REFUSE CHAIN_FRAME_INVALID') and disc == [VID] \
        and case['expected_verdict'] == 'ADMIT'
    if ok:
        print('RESULT: CONFIRMED -- the corpus admits both readings; only this vector discriminates them; R2 (literal '
              ':157/:158) yields CHAIN_FRAME_INVALID vs expected ADMIT')
        return 0
    print('RESULT: NOT-CONFIRMED -- r1=%s r2=%s disc=%s' % (r1, r2, disc))
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print('RESULT: NOT-CONFIRMED -- error %r' % (e,))
        sys.exit(2)
