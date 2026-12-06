#!/usr/bin/env python3
"""PoC (task 4 coverage residues): normative MUSTs in the slice-C domain that draft.23 still leaves without a
discriminating vector (data scan of vectors/security-conformance.json + one constructed variant).
 (a) prior M-7: GatekeeperPolicy TEA (PROFILE-artifact:39 binding to the pinned notary lineage incl. ancestor_log_ids):
     positive (ADMIT) artifact_ticket vectors with a TEA; Gatekeeper TEA negatives that isolate ONE rule (the only one,
     d23-fix05-gatekeeper-tea-multihop-missing-ancestors-refuse, is simultaneously a PROFILE:39 binding mismatch and a
     missing-ancestors TEA); credential / release TEA vectors.
 (b) prior M-8: structured Mode 4 at seq == 1 (cp_prev omitted, SPEC-05:220 'canonical vout 1 output legality'): vectors
     whose cp_next carries an unlawful vout 1 (convicting).
 (c) D23-FIX-03 third claim (SPEC-05:226 '8-code Mode-4 conclusive error set ... minus CRED_ISSUER_CLOSED, consistent
     with ignore_role_break = true'): Mode 4 vectors whose LOG issuer carries an owner-authored 0x0b(role in {cred,notary,
     release}) - the only CRED_ISSUER_CLOSED Mode 4 vector puts the 0x0b on the origin CA.
 (d) D23-FIX-05 strict stop in verify_log_fraud: d23-fix05-fraud-on-tea-trailing-pred-chain-refuse is also refused by
     the SPEC-05:225 L2-attribution rule (raw successor 'deadbeef', fraud.log_id == cp_prev.log_id), so it does not
     isolate the strict-stop rule.
 (e) freezes on ancestors learned only from predecessor_chain (:186 'refusing LOG_COMPROMISED if any predecessor log_id
     is closed'; RUNNERS:174 orders closures BEFORE predecessor_chain): no vector depends on a post-walk re-check;
     constructed variant = d22 6-epoch full cold chain (no TEA) + the L1-scoped 0x0b(log_seal) frame -> the full text
     derivation refuses CRED_ISSUER_CLOSED, a closures-before-walk implementation ADMITs.
RESULT: CONFIRMED iff (a)-(c) counts are 0 and (d), (e) hold.
"""
import copy
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl23 as C  # noqa: E402
import tea23 as T  # noqa: E402


def spk(pol):
    if pol and pol.get('kind') == 'key':
        return '0014' + hashlib.new('ripemd160', hashlib.sha256(bytes.fromhex(pol['pk'])).digest()).hexdigest()
    return None


def issuer_role_breaks(chain, name, reg):
    """owner-authored 0x0b frames on `name` whose typed digest matches a role in {cred, notary, release} candidate
    (compromised_policy unknown -> detect by elimination: frame present and not a log_seal candidate)."""
    frames, _ = T.name_breaks(chain, {'name': name, 'registration': reg})
    out = []
    for incl_h, h_c, td, ni, pb, hs in frames:
        base = {'type': 'seallink-credential-break/1', 'genesis': chain.get('genesis'), 'issuer': {'name': name, 'registration': reg},
                'role': 'log_seal', 'name_input': ni, 'h_c': h_c}
        if C.H_tag('seallink-credential-break/1', C.jcs(base)).hex() == td:
            continue
        out.append((incl_h, h_c))      # not an unscoped log_seal frame (scoped log_seal frames are also listed: upper bound)
    return out


def main():
    doc = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    cases = doc['cases']
    # (a)
    gk_pos = gk_bind = 0
    gk_isolated = 0
    cred_rel_tea = 0
    for c in cases:
        inp = c['inputs']
        if c['runner'] == 'artifact_ticket':
            pol = inp.get('policy') or {}
            tns = [tn for tn in pol.get('trusted_notaries') or [] if isinstance(tn, dict) and 'trusted_epoch_anchor' in tn]
            if tns and c['expected_verdict'] == 'ADMIT':
                gk_pos += 1
            for tn in tns:
                t = tn['trusted_epoch_anchor']
                lineage = {t.get('log_id'), t.get('root_log_id'), t.get('predecessor_log_id')} | set(t.get('ancestor_log_ids') or [])
                bind_bad = bool(tn.get('log_id')) and tn['log_id'] not in lineage
                anc_missing = 'predecessor_log_id' in t and t['predecessor_log_id'] != t['root_log_id'] and 'ancestor_log_ids' not in t
                gk_bind += bind_bad
                gk_isolated += (bind_bad != anc_missing)        # exactly one defect -> isolates a rule
        if c['runner'] in ('credential', 'release') and 'trusted_epoch_anchor' in json.dumps({k: v for k, v in inp.items() if k != 'chain'}):
            cred_rel_tea += 1
    print('(a) artifact_ticket ADMIT vectors with a Gatekeeper TEA: %d; Gatekeeper TEA binding-mismatch entries: %d; '
          'Gatekeeper TEA negatives isolating a single rule: %d; credential/release vectors with a TEA: %d'
          % (gk_pos, gk_bind, gk_isolated, cred_rel_tea))
    # (b) + (c)
    s1_conv = 0
    role_break_m4 = []
    for c in cases:
        if c['runner'] != 'log_fraud':
            continue
        f = c['inputs'].get('fraud') or {}
        if f.get('fraud_mode') != 'invalid_checkpoint_chain':
            continue
        if 'cp_next' in f and 'cp_prev' not in f:
            n = f['cp_next']['payload']
            tx = c['inputs']['chain']['txs'].get(f.get('cp_next_txid'), {})
            v1 = ((tx.get('outputs') or {}).get('1') or {}).get('script_pubkey_hex')
            exp = spk(n.get('next_log_policy')) if not n['terminal'] else (spk(n.get('handover_next_policy')) if 'handover_next_policy' in n else 'EOL')
            lawful = (v1 in (None, '51024e73')) if exp == 'EOL' else (v1 == exp)
            if not lawful:
                s1_conv += 1
        cp = (f.get('cp_prev') or f.get('cp_next') or {}).get('payload') or {}
        iss = cp.get('issuer') or {}
        rb = issuer_role_breaks(c['inputs']['chain'], iss.get('name'), iss.get('registration')) if iss else []
        # exclude log_seal-scoped frames: keep only frames whose role digest cannot be a log_seal candidate for any lid
        if rb:
            lids = set()
            for k in ('cp_prev', 'cp_next'):
                if isinstance(f.get(k), dict):
                    lids.add(f[k]['payload']['log_id'])
            lids.add(f.get('log_id'))
            frames, _ = T.name_breaks(c['inputs']['chain'], iss)
            for incl_h, h_c, td, ni, pb, hs in frames:
                base = {'type': 'seallink-credential-break/1', 'genesis': c['inputs']['chain'].get('genesis'),
                        'issuer': {'name': iss['name'], 'registration': iss['registration']}, 'role': 'log_seal',
                        'name_input': ni, 'h_c': h_c}
                cands = [base] + [dict(base, log_id=l) for l in lids if l]
                if not any(C.H_tag('seallink-credential-break/1', C.jcs(x)).hex() == td for x in cands):
                    role_break_m4.append(c['id'])
    print('(b) structured Mode 4 seq == 1 (cp_prev omitted) vectors with an unlawful vout 1: %d' % s1_conv)
    print('(c) Mode 4 vectors whose LOG issuer has a non-log_seal 0x0b frame: %s' % sorted(set(role_break_m4)))
    # (d)
    c = next(x for x in cases if x['id'] == 'd23-fix05-fraud-on-tea-trailing-pred-chain-refuse')
    f = c['inputs']['fraud']
    cpp = f['cp_prev']['payload']
    L2 = C.compute_log_id(cpp['network'], cpp['genesis'], cpp['role'], cpp['issuer']['name'], cpp['issuer']['registration'],
                          {'txid': f['cp_prev_txid'], 'vout': cpp['handover_next_vout']}, cpp['log_id'], cpp['denials_root'])
    try:
        json.loads(bytes.fromhex(f['cp_next_raw_hex']))
        zombie = True
    except Exception:  # noqa: BLE001
        zombie = False
    d_ok = cpp['terminal'] and not zombie and f['log_id'] != L2
    print('(d) %s: cp_prev terminal=%s, raw successor parses=%s, fraud.log_id == L2=%s -> also CHAIN_FRAME_INVALID by :225: %s'
          % (c['id'], cpp['terminal'], zombie, f['log_id'] == L2, d_ok))
    # (e)
    dep = []
    for x in cases:
        if x['runner'] != 'log_checkpoint' or T.is_warm(x['inputs']):
            continue
        if not ('trusted_epoch_anchor' in x['inputs'] or x['inputs'].get('predecessor_chain')):
            continue
        a, b = T.run_case(x), T.run_case(x, recheck_after_walk=False)
        if a[:2] != b[:2]:
            dep.append(x['id'])
    fx = next(x for x in cases if x['id'] == 'd22-fix04-tea-6epoch-no-ancestors-full-prefix-trap3a-refuse')['inputs']
    fz = next(x for x in cases if x['id'] == 'd22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse')['inputs']
    ch = copy.deepcopy(fx['chain'])
    nm = 'id/d22-6ep-iss'
    ch['names'][nm] = copy.deepcopy(fz['chain']['names'][nm])        # name history incl. the L1-scoped 0x0b frame
    for u in ch['names'][nm]['updates']:
        if u['txid'] in fz['chain']['txs']:
            ch['txs'][u['txid']] = copy.deepcopy(fz['chain']['txs'][u['txid']])
            bh = ch['txs'][u['txid']].get('block_hash')
            if bh in fz['chain']['blocks']:
                ch['blocks'][bh] = fz['chain']['blocks'][bh]
    var = {k: v for k, v in fx.items() if k not in ('trusted_epoch_anchor', 'expected_log_id')}
    var['chain'] = ch
    full = T.run_case({'inputs': var})
    pre_only = T.run_case({'inputs': var}, recheck_after_walk=False)
    print('(e) vectors whose verdict needs the post-walk re-check: %s; constructed full-chain + L1 freeze: text derivation -> '
          '%s %s ; closures-before-walk -> %s %s' % (dep, full[0], full[1], pre_only[0], pre_only[1]))
    ok = (gk_pos == 0 and gk_isolated == 0 and cred_rel_tea == 0 and s1_conv == 0 and not role_break_m4 and d_ok and not dep
          and full[:2] == ('REFUSE', T.CIC) and pre_only[0] == 'ADMIT')
    if ok:
        print('RESULT: CONFIRMED -- (a)-(c) have 0 discriminating vectors, (d) does not isolate the strict stop, and (e) '
              'deep-ancestor freezes are unexercised (a closures-before-walk verifier passes every vector)')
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
