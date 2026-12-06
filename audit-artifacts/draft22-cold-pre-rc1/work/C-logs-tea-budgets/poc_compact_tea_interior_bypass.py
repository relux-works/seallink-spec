#!/usr/bin/env python3
"""PoC C-01: a compact TrustedEpochAnchor (ancestor_log_ids omitted, allowed by schema + SPEC-05:157) silently
drops interior pre-anchor ancestors from BOTH the 0x0b(role="log_seal") freeze lineage and the durable
LOG_COMPROMISED closure lineage, so a spec-conformant verifier ADMITs a checkpoint that SPEC-05:160/:186/:107 say is
frozen / closed.  Clean-room: derived only from SPEC-05 §6 text + vectors.

Anchors:
  SPEC-05:155  ancestor_log_ids is OPTIONAL ("optional ancestor_log_ids ...")
  SPEC-05:157  "a compact TrustedEpochAnchor that omits ancestor_log_ids without a presented prefix authorizes ONLY
                {root_log_id, predecessor_log_id?, anchor.log_id .. head.log_id}"
  SPEC-05:160  freeze/closure check set = "(log_id, every intermediate handover ancestor, anchor.log_id,
                anchor.predecessor_log_id, all anchor.ancestor_log_ids[], root_log_id, and expected_log_id): a
                0x0b(role = "log_seal") freeze on ANY ancestor freezes all descendants confirmed at >= h_c!"
  SPEC-05:107  log-scoped log_seal freeze "propagates across handovers to EVERY descendant log ... checked across all
                known_lineage_lids"; cold verifiers reconstruct "log-scoped (+ {"log_id": lid}) candidate digests"
  SPEC-05:186  "refusing LOG_COMPROMISED if any predecessor log_id is closed"
Method:
  (1) take vector d22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse (TEA(L4) WITH ancestor_log_ids, 0x0b(log_seal,
      log_id=L1) on the issuer's name history; expected REFUSE CRED_ISSUER_CLOSED);
  (2) decode the on-chain 0x0b frame (SPEC-02 §5.2 Exception 1) and reconstruct the CredentialBreak candidate digests
      (credential.schema.json#/$defs/CredentialBreak, typed_digest = H_tag(type, JCS(doc))) for every lid of the
      lineage set the text prescribes, (a) with the vector's TEA and (b) with the same TEA minus ancestor_log_ids;
  (3) show that (a) matches (freeze detected) while (b) matches NO candidate -> no freeze -> every remaining check is
      byte-identical to the ADMIT vector d22-fix04-tea-6epoch-ancestors-expected-l1-admit (same head/pred/TEA/tx spine)
      -> derived ADMIT of a frozen descendant;
  (4) same for the durable closure vector d22-fix04-tea-interior-l1-closure-behind-tea-refuse (closure on L1).
  (5) confirm no vector exercises compact TEA + interior freeze/closure.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl22 as C  # noqa: E402

FREEZE = 'd22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse'
CLOSURE = 'd22-fix04-tea-interior-l1-closure-behind-tea-refuse'
ADMIT = 'd22-fix04-tea-6epoch-ancestors-expected-l1-admit'


def lineage_set(head_cp, pred_chain, tea, expected_log_id=None):
    """SPEC-05:160 enumerated freeze/closure set (log_id, every intermediate handover ancestor between head and anchor,
    anchor.log_id, anchor.predecessor_log_id, all anchor.ancestor_log_ids[], root_log_id, expected_log_id)."""
    s = {head_cp['payload']['log_id']}
    for h in pred_chain:  # walk stops at the TEA (here pred_chain[0] IS the anchor)
        s.add(h['checkpoint']['payload']['log_id'])
        if h['checkpoint_txid'] == tea['checkpoint_txid']:
            break
    s.add(tea['log_id'])
    if 'predecessor_log_id' in tea:
        s.add(tea['predecessor_log_id'])
    s.update(tea.get('ancestor_log_ids', []))
    s.add(tea['root_log_id'])
    if expected_log_id:
        s.add(expected_log_id)
    return s


def find_0x0b(chain, issuer_name):
    """Return (typed_digest_hex, h_c, name_input, inclusion_height) of owner-authored 0x0b frames on issuer history."""
    out = []
    upd = chain['names'][issuer_name]['updates']
    for u in upd:
        tx = chain['txs'].get(u['txid'])
        if not tx:
            continue
        for vo, o in tx['outputs'].items():
            spk = o.get('script_pubkey_hex', '')
            # OP_RETURN 0x6a PUSH5 'SLNK' action 0x0b PUSH42 payload
            if spk.startswith('6a05534c4e4b0b2a') and len(spk) == 100:
                pl = bytes.fromhex(spk[16:])
                assert pl[0] == 1 and pl[41] == 0
                td = pl[1:33].hex()
                h_c = int.from_bytes(pl[33:41], 'little')
                ni = u.get('prev_input') or {}
                out.append((td, h_c, {'txid': ni.get('txid') or tx['inputs'][0]['prev_txid'],
                                      'vout': ni.get('vout', tx['inputs'][0]['prev_vout'])}, u['confirmed_height']))
    return out


def candidates(genesis, issuer, name_input, h_c, lids):
    base = {'type': 'seallink-credential-break/1', 'genesis': genesis,
            'issuer': {'name': issuer['name'], 'registration': issuer['registration']},
            'role': 'log_seal', 'name_input': name_input, 'h_c': h_c}
    cand = {'*': C.H_tag('seallink-credential-break/1', C.jcs(base)).hex()}
    for lid in sorted(lids):
        d = dict(base, log_id=lid)
        cand[lid] = C.H_tag('seallink-credential-break/1', C.jcs(d)).hex()
    return cand


def main():
    doc = C.load_json('vectors/security-conformance.json')
    cases = {c['id']: c for c in doc['cases']}
    fz, cl, ad = cases[FREEZE], cases[CLOSURE], cases[ADMIT]
    assert fz['expected_verdict'] == 'REFUSE' and fz['expected_refusal'] == 'CRED_ISSUER_CLOSED'
    assert cl['expected_refusal'] == 'LOG_COMPROMISED' and ad['expected_verdict'] == 'ADMIT'
    fin = fz['inputs']
    tea_full = fin['trusted_epoch_anchor']
    anc = tea_full['ancestor_log_ids']
    L0, L1 = anc[0], anc[1]
    tea_compact = {k: v for k, v in tea_full.items() if k != 'ancestor_log_ids'}
    head = fin['checkpoint']
    hp = head['payload']
    issuer = {'name': hp['issuer']['name'], 'registration': hp['issuer']['registration']}
    genesis = fin['chain']['genesis']
    frames = find_0x0b(fin['chain'], issuer['name'])
    assert frames, 'no 0x0b frame'
    h_cp_head = fin['chain']['txs'][fin['checkpoint_txid']]['confirmed_height']
    print('head L5 log_id=%s seq=%d h_cp=%d; TEA(L4)=%s root=%s anc=%s' % (
        hp['log_id'][:12], hp['seq'], h_cp_head, tea_full['log_id'][:12], tea_full['root_log_id'][:12],
        [a[:8] for a in anc]))
    res = {}
    for label, tea in (('full TEA (vector)', tea_full), ('compact TEA (ancestor_log_ids omitted)', tea_compact)):
        lids = lineage_set(head, fin['predecessor_chain'], tea)
        hit = []
        for td, h_c, ni, inc_h in frames:
            cand = candidates(genesis, issuer, ni, h_c, lids)
            hit += [(lid, h_c, inc_h) for lid, d in cand.items() if d == td]
        res[label] = hit
        print('%-42s lineage=%s -> matching 0x0b candidates: %s' % (
            label, sorted(x[:8] for x in lids), [(h[0][:8], 'h_c=%d' % h[1]) for h in hit] or 'NONE'))
    # sanity: the on-chain frame is the log-scoped break for L1 and applies to the head (h_cp >= h_c)
    td, h_c, ni, inc_h = frames[0]
    is_l1 = candidates(genesis, issuer, ni, h_c, {L1})[L1] == td
    print('on-chain 0x0b: h_c=%d inclusion_height=%d; equals log-scoped break for interior L1=%s: %s; head h_cp>=h_c: %s'
          % (h_c, inc_h, L1[:12], is_l1, h_cp_head >= h_c))

    # every other input of the freeze case equals the ADMIT vector (same head, predecessor chain, TEA, log tx spine)
    ain = ad['inputs']
    same = (ain['checkpoint'] == fin['checkpoint'] and ain['checkpoint_txid'] == fin['checkpoint_txid']
            and ain['predecessor_chain'] == fin['predecessor_chain'] and ain['trusted_epoch_anchor'] == tea_full)
    spine = [fin['checkpoint_txid']] + [h['checkpoint_txid'] for h in fin['predecessor_chain']]
    def strip(tx):
        return {k: v for k, v in (tx or {}).items() if k != 'block_time'}
    same_txs = all(strip(ain['chain']['txs'].get(t)) == strip(fin['chain']['txs'].get(t)) for t in spine)
    diffk = sorted({k for t in spine for k in set(ain['chain']['txs'].get(t, {})) | set(fin['chain']['txs'].get(t, {}))
                    if ain['chain']['txs'].get(t, {}).get(k) != fin['chain']['txs'].get(t, {}).get(k)})
    print('freeze case shares head/pred_chain/TEA with ADMIT vector %s: %s; identical 0x14 spine txs (ignoring %s): %s' % (
        ADMIT, same, diffk, same_txs))

    # closure variant
    cin = cl['inputs']
    ctea = cin['trusted_epoch_anchor']
    jr = json.dumps(cin.get('journal', {}))
    closed = [a for a in ctea['ancestor_log_ids'] if a in jr]
    lids_full = lineage_set(cin['checkpoint'], cin.get('predecessor_chain', []), ctea)
    lids_comp = lineage_set(cin['checkpoint'], cin.get('predecessor_chain', []),
                            {k: v for k, v in ctea.items() if k != 'ancestor_log_ids'})
    closure_lids = set()
    for e in cin.get('journal', {}).get('initial_entries', []):
        b = e.get('body', {})
        subj = b.get('subject', b)
        if isinstance(subj, dict) and subj.get('subject_kind') == 'log':
            closure_lids.add(subj.get('log_id'))
    for k, v in cin.get('journal', {}).items():
        if k == 'closures':
            for x in (v if isinstance(v, list) else v.values() if isinstance(v, dict) else []):
                if isinstance(x, dict):
                    closure_lids.add(x.get('log_id') or (x.get('subject') or {}).get('log_id'))
                elif isinstance(x, str):
                    for a in ctea['ancestor_log_ids']:
                        if a in x:
                            closure_lids.add(a)
    if not closure_lids:
        closure_lids = set(closed)
    print('closure vector: journal closes %s; full-TEA lineage hits: %s; compact-TEA lineage hits: %s' % (
        sorted(x[:8] for x in closure_lids if x), sorted(x[:8] for x in closure_lids & lids_full),
        sorted(x[:8] for x in closure_lids & lids_comp) or 'NONE'))

    # coverage: any vector with compact TEA and an interior freeze/closure?
    cov = []
    for c in doc['cases']:
        s = json.dumps(c.get('inputs', {}))
        if 'trusted_epoch_anchor' in s and 'ancestor_log_ids' not in s and \
                (c.get('expected_refusal') in ('CRED_ISSUER_CLOSED', 'LOG_COMPROMISED')):
            cov.append(c['id'])
    print('compact-TEA vectors expecting CRED_ISSUER_CLOSED/LOG_COMPROMISED:', cov)

    # end-to-end clean-room derivation (derive_tea_cases.py, 39/39 cold TEA vectors reproduced) on vector vs compact TEA
    import copy
    import derive_tea_cases as D

    def run(inp):
        try:
            D.derive(inp)
            return 'ADMIT'
        except D.Refuse as r:
            return 'REFUSE ' + r.code
    e2e = {}
    for cid, cse in ((FREEZE, fz), (CLOSURE, cl)):
        a = copy.deepcopy(cse['inputs'])
        b = copy.deepcopy(cse['inputs'])
        b['trusted_epoch_anchor'].pop('ancestor_log_ids')
        e2e[cid] = (run(a), run(b))
        print('derive(%s): vector TEA -> %s ; same inputs with compact TEA -> %s' % (cid, e2e[cid][0], e2e[cid][1]))
    e2e_ok = all(v[0].startswith('REFUSE') and v[1] == 'ADMIT' for v in e2e.values())

    confirmed = (len(res['full TEA (vector)']) >= 1 and not res['compact TEA (ancestor_log_ids omitted)'] and is_l1
                 and h_cp_head >= h_c and same and same_txs and (closure_lids & lids_full) and not (closure_lids & lids_comp)
                 and e2e_ok)
    if confirmed:
        print('RESULT: CONFIRMED -- with ancestor_log_ids omitted (schema-optional, SPEC-05:157) the text-prescribed '
              'freeze/closure lineage excludes interior L1, so the 0x0b(log_seal,L1) freeze and the L1 LOG_COMPROMISED '
              'closure are not detected and the frozen/closed L5 descendant is ADMITted')
        return 0
    print('RESULT: NOT-CONFIRMED -- compact TEA still detects interior freeze/closure')
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print('RESULT: NOT-CONFIRMED -- error %r' % (e,))
        sys.exit(2)
