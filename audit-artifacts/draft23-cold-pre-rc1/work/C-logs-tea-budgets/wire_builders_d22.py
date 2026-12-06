#!/usr/bin/env python3
# Copied read-only from the draft.22 slice C artifact (poc_wire_budgets_d22.py); imported only for its builder functions.
"""PoC C-05 (wire budgets): seallink-log-fraud/1 and seallink-ticket/1 at draft.22's *stated operational bounds*.

draft.22 (D22-FIX-09, FORK #5) keeps both caps at 1,048,576 B and states operational bounds:
  SPEC-05:206  "accommodates typical P2WPKH 64 x 32-of-32 BIP-340 predecessor handover chains (~846 KB <= 1 MiB).
               Deployments combining extreme 15-of-15 multisig scripts + 64 KiB raw-hex Mode 4 payloads (or multi-notary
               seallink-ticket/1 bundles, e.g., <= 24 typical 32-of-32 notaries at 0 hops) MUST shorten presented
               predecessor_chain arrays using policy-pinned TrustedEpochAnchors ... to stay within 1 MiB."
  PROFILE-artifact-v1:23 "comfortably accommodates ... (e.g., <= 24 typical 32-of-32 BIP-340 notaries at 0 predecessor
               hops, or a single 64-hop 32-of-32 P2WPKH chain at ~846 KB). Deployments combining high notary quorums
               (> 16-24 notaries) or large 15-of-15 multisig policies with deep handover chains MUST bound presented
               predecessor_chain hops using policy-pinned TrustedEpochAnchors ..."
Method: schema-valid instances (closed Draft 2020-12 validation against registry targets), Restricted-JCS byte count.
Configurations sit AT the stated bounds (P2WPKH seal/owner policies, 32-of-32 link.<role>, 64 hops / 24 notaries at
0 hops) and use the largest value the policed party (log operator / notary) may legally choose for every other field
(255-char NameStr, 256-sibling SMT path, 16-step batch proof, 64 KiB rec_b_raw_hex, 32 claims ...).  Presenter-only
padding is not used.  'TYP' = the text's own 'typical' parameters (11-char name, SMT 32, 1 claim).
RESULT: CONFIRMED iff a configuration that the draft.22 text says fits (not carved out by its MUST) exceeds 1 MiB, or a
carved-out configuration cannot be brought under 1 MiB by the only remedy the text names (TEA-shortened hops).
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import (Prof, schema_errors, size, fraud_common, log_checkpoint, log_revocation, log_reinstatement,  # noqa
                     smt_proof, batch_proof, inclusion_proof, consistency_proof, predecessor_chain, issuer_pin,
                     signature_set, state_record_inclusion, hex64, hexn, OBJECT_TYPES, WORKDIR)

CAP_F = OBJECT_TYPES['seallink-log-fraud/1']['max_bytes']
CAP_T = OBJECT_TYPES['seallink-ticket/1']['max_bytes']
assert CAP_F == CAP_T == 1048576

TYP = Prof(name_len=11, owner='key', role_n=32, seal='key', smt_siblings=32)        # text's "typical P2WPKH 32-of-32"
BND = Prof(name_len=255, owner='key', role_n=32, seal='key', smt_siblings=256)      # at stated bound, other fields max
MS15 = Prof()                                                                         # 15-of-15 (carved-out case)
SMALL = Prof(name_len=11, owner='key', role_n=32, seal='key', smt_siblings=16, batch_steps=8, ckpt_hashes=8)  # small proofs
N40 = Prof(name_len=255, owner='key', role_n=32, seal='key', smt_siblings=40)        # notary fields max, realistic SMT


# ----------------------------------------------------------------------------------------------- fraud builders
def m2(p, hops, variant):
    f = fraud_common(p)
    f.update({'fraud_mode': 'revocation_omission',
              'cp_a': log_checkpoint(p, 'cp_a', log_tag='L0', predecessor=False), 'cp_a_txid': hex64('cp_a_txid'),
              'cp_b': log_checkpoint(p, 'cp_b', log_tag='L64'), 'cp_b_txid': hex64('cp_b_txid'),
              'revocation': log_revocation(p, 'rev', state_seq=266240), 'batch_proof': batch_proof(p, 'rev'),
              'checkpoints_proof': inclusion_proof(p, 'a-in-term')})
    if variant == '2a':
        f['smt_proof'] = smt_proof(p, 'b', state='absent')
    elif variant == '2c-struct':
        f['smt_proof'] = smt_proof(p, 'b', state='included')
        f['rec_b'] = log_reinstatement(p, 'recb', state_seq=266241)
        f['rec_b_inclusion'] = state_record_inclusion(p, 'recb')
    elif variant == '2c-raw':
        f['smt_proof'] = smt_proof(p, 'b', state='included')
        f['rec_b_raw_hex'] = hexn('recb-raw', 131072)
    if hops:
        f['predecessor_chain'] = predecessor_chain(p, hops)
    return f


def m3(p, hops, variant):
    f = fraud_common(p)
    f.update({'fraud_mode': 'illegal_reversion',
              'cp_a': log_checkpoint(p, 'cp_a', log_tag='L0', predecessor=False), 'cp_a_txid': hex64('cp_a_txid'),
              'cp_b': log_checkpoint(p, 'cp_b', log_tag='L64'), 'cp_b_txid': hex64('cp_b_txid'),
              'smt_proof_a': smt_proof(p, 'a', state='included'),
              'rec_a': log_reinstatement(p, 'reca', state_seq=266240),
              'smt_proof_b': smt_proof(p, 'b', state='included')})
    if variant == '3d':          # forward-dated-key rec_b: needs rec_b_inclusion (SPEC-05:217-218), ancestry via seal chain
        f['rec_b'] = log_reinstatement(p, 'recb', state_seq=266241)
        f['rec_b_inclusion'] = state_record_inclusion(p, 'recb')
        del f['rec_b_inclusion']['checkpoints_proof']
    elif variant == '3-raw':     # malformed committed record: rec_b_raw_hex (64 KiB), no inclusion needed
        f['rec_b_raw_hex'] = hexn('recb-raw', 131072)
    if hops:
        f['predecessor_chain'] = predecessor_chain(p, hops)
    return f


def m4(p, hops, raw):
    f = fraud_common(p)
    f.update({'fraud_mode': 'invalid_checkpoint_chain', 'cp_next_txid': hex64('cp_next_txid'),
              'cp_prev': log_checkpoint(p, 'cp_prev', log_tag='L64'), 'cp_prev_txid': hex64('cp_prev_txid'),
              'peaks': [hex64('peak', i) for i in range(12)]})
    if raw:
        f['cp_next_raw_hex'] = hexn('cpnext-raw', 131072)
    else:
        f['cp_next'] = log_checkpoint(p, 'cp_next', log_tag='L64')
    if hops:
        f['predecessor_chain'] = predecessor_chain(p, hops)
    return f


# ----------------------------------------------------------------------------------------------- ticket builders
TARGET = hex64('target')
AI = {'scheme': 'sha256', 'digest': hex64('artifact-digest')}


def claims(n):
    return [{'claim_id': ('c%02d/' % i + 'x' * 128)[:128], 'verdict': 'pass', 'evidence_sha256': hex64('ev', i)}
            for i in range(n)]


def notary_act(p, tag, nclaims):
    pl = {'type': 'seallink-notary/1', 'network': p.network, 'genesis': hex64('genesis'),
          'act_kind': 'artifact-notarization', 'notary': issuer_pin(p, 'notary-' + tag), 'lifecycle': 'log_tracked',
          'log_id': hex64('log', tag), 'target_sha256': TARGET,
          'details': {'kind': 'artifact-notarization', 'artifact_identity': AI,
                      'claims': claims(nclaims) if nclaims > 1 else [{'claim_id': 'sec/malware-scan', 'verdict': 'pass'}]},
          'tip_height': 1234567, 'tip_hash': hex64('tip'), 'attested_at': 4102444800}
    return {'payload': pl, 'signatures': signature_set('notary-role-' + tag, p.role_n)}


def smt(p, tag, kind):
    s = smt_proof(p, tag, state='absent')
    s['key_str'] = kind + ':' + hex64('k', tag) + '|*'
    return s


def notarization(p, tag, hops=0, nclaims=1, separate_head=True):
    e = {'notary_act': notary_act(p, tag, nclaims),
         'checkpoint': log_checkpoint(p, 'nb-' + tag, log_tag=tag, predecessor=hops > 0),
         'checkpoint_txid': hex64('nbtx', tag), 'batch_proof': batch_proof(p, 'nb-' + tag),
         'act_smt_proof': smt(p, 'act-' + tag, 'act'), 'target_smt_proof': smt(p, 'tgt-' + tag, 'target')}
    if separate_head:  # act checkpoint is not the fresh head (heartbeat): head + RFC 9162 inclusion of the item checkpoint
        e.update({'head_checkpoint': log_checkpoint(p, 'nh-' + tag, log_tag=tag, predecessor=hops > 0),
                  'head_checkpoint_txid': hex64('nhtx', tag),
                  'checkpoints_proof': inclusion_proof(p, 'nb-in-head-' + tag)})
    if hops:
        e['predecessor_chain'] = predecessor_chain(p, hops)
    return e


def absent_proof(p, tag, hops=0):
    e = {'log_id': hex64('log', tag),
         'head_checkpoint': log_checkpoint(p, 'ah-' + tag, log_tag=tag, predecessor=hops > 0),
         'head_checkpoint_txid': hex64('ahtx', tag), 'target_smt_proof': smt(p, 'atgt-' + tag, 'target')}
    if hops:
        e['predecessor_chain'] = predecessor_chain(p, hops)
    return e


def release_record(p):
    pl = {'type': 'seallink-release/1', 'network': p.network, 'genesis': hex64('genesis'),
          'issuer': issuer_pin(p, 'rel-issuer'), 'product_id': 'acme/app', 'version_str': '1.0.0', 'release_seq': 1,
          'artifact_identity': AI, 'target_sha256': TARGET, 'lifecycle': 'log_tracked', 'log_id': hex64('log', 'rel'),
          'released_at': 4102444800}
    return {'payload': pl, 'signatures': signature_set('rel-role', p.role_n)}


def ticket(p, notarizations=(), absents=(), release_hops=None):
    t = {'type': 'seallink-ticket/1', 'network': p.network, 'genesis': hex64('genesis'), 'artifact_identity': AI,
         'target_sha256': TARGET, 'notarizations': list(notarizations)}
    if absents:
        t['absent_notary_proofs'] = list(absents)
    if release_hops is not None:
        t.update({'release': release_record(p),
                  'release_checkpoint': log_checkpoint(p, 'rb', log_tag='rel', predecessor=release_hops > 0),
                  'release_checkpoint_txid': hex64('rbtx'), 'release_batch_proof': batch_proof(p, 'rb'),
                  'release_head_checkpoint': log_checkpoint(p, 'rh', log_tag='rel', predecessor=release_hops > 0),
                  'release_head_checkpoint_txid': hex64('rhtx'),
                  'release_checkpoints_proof': inclusion_proof(p, 'rb-in-rh'),
                  'release_smt_proof': smt(p, 'rel', 'rel')})
        if release_hops:
            t['release_predecessor_chain'] = predecessor_chain(p, release_hops)
    return t


def max_fit(build, hi, cap):
    if size(build(0)) > cap:
        return -1
    lo = 0
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if size(build(mid)) <= cap:
            lo = mid
        else:
            hi = mid - 1
    return lo


def main():
    rows = []

    def add(group, label, covered, build, n, hi, cap, typ, var):
        obj = build(n)
        errs = schema_errors(obj, typ)
        b = size(obj)
        mf = max_fit(build, hi, cap)
        rows.append({'group': group, 'label': label, 'stated_to_fit': covered, 'n': n, 'bytes': b, 'fits': b <= cap,
                     'over_by': max(0, b - cap), 'max_n_fit': mf, 'sweep': var, 'schema_valid': not errs,
                     'schema_errors': errs[:3]})

    F, T = 'seallink-log-fraud/1', 'seallink-ticket/1'
    # ---- fraud at the stated bound: P2WPKH, 32-of-32, 64 hops (not carved out => text says it fits)
    add('fraud', 'F0 text typical P2WPKH 64x32-of-32, Mode 2a (TYP)', 'fits (stated ~846 KB)', lambda h: m2(TYP, h, '2a'), 64, 64, CAP_F, F, 'hops')
    for lab, bld in (('Mode 2a', lambda p, h: m2(p, h, '2a')),
                     ('Mode 2c structured rec_b + rec_b_inclusion', lambda p, h: m2(p, h, '2c-struct')),
                     ('Mode 2c rec_b_raw_hex 64 KiB', lambda p, h: m2(p, h, '2c-raw')),
                     ('Mode 3d rec_b + rec_b_inclusion (seal-chain ancestry)', lambda p, h: m3(p, h, '3d')),
                     ('Mode 3 rec_b_raw_hex 64 KiB', lambda p, h: m3(p, h, '3-raw')),
                     ('Mode 4 structured cp_next + 12 peaks', lambda p, h: m4(p, h, False)),
                     ('Mode 4 cp_next_raw_hex 64 KiB (P2WPKH: carve-out needs 15-of-15 AND raw)', lambda p, h: m4(p, h, True))):
        add('fraud', 'F-BND P2WPKH 32-of-32 64 hops, other fields max: ' + lab, 'fits (not carved out)',
            (lambda b: (lambda h: b(BND, h)))(bld), 64, 64, CAP_F, F, 'hops')
        add('fraud', 'F-TYP P2WPKH 32-of-32 64 hops, typical fields: ' + lab, 'fits (not carved out)',
            (lambda b: (lambda h: b(TYP, h)))(bld), 64, 64, CAP_F, F, 'hops')
    add('fraud', 'F-MS15 15-of-15 + Mode 4 raw (carved out: TEA required)', 'carved out', lambda h: m4(MS15, h, True), 64, 64, CAP_F, F, 'hops')
    add('fraud', 'F-MS15b 15-of-15, Mode 3d rec_b + rec_b_inclusion, no raw-hex (carved out only if "combining" means OR)', 'ambiguous carve-out', lambda h: m3(MS15, h, '3d'), 64, 64, CAP_F, F, 'hops')
    add('fraud', 'F-MS15c 15-of-15, Mode 2c rec_b_raw_hex 64 KiB (raw-hex but not Mode 4)', 'ambiguous carve-out', lambda h: m2(MS15, h, '2c-raw'), 64, 64, CAP_F, F, 'hops')

    # ---- tickets
    add('ticket', 'T1 single 64-hop 32-of-32 P2WPKH chain (TYP, text "~846 KB")', 'fits (stated)', lambda h: ticket(TYP, [notarization(TYP, 'N1', hops=h)]), 64, 64, CAP_T, T, 'hops')
    add('ticket', 'T1-BND single 64-hop 32-of-32 P2WPKH chain, other fields max (SMT 256, 255-char names, 32 claims)', 'fits (stated)', lambda h: ticket(BND, [notarization(BND, 'N1', hops=h, nclaims=32)]), 64, 64, CAP_T, T, 'hops')
    add('ticket', 'T24 24 x 32-of-32 notaries at 0 hops (TYP, text "<= 24 typical")', 'fits (stated)', lambda n: ticket(TYP, [notarization(TYP, 'N%d' % i) for i in range(n)]), 24, 32, CAP_T, T, 'notarizations')
    add('ticket', 'T24-H 24 x 32-of-32 notaries at 0 hops (TYP) with every act in its log head (no separate head)', 'fits (stated)', lambda n: ticket(TYP, [notarization(TYP, 'N%d' % i, separate_head=False) for i in range(n)]), 24, 32, CAP_T, T, 'notarizations')
    add('ticket', 'T24-SMALL 24 x 32-of-32 notaries at 0 hops, small proofs (SMT 16, batch 8, incl 8, 11-char names)', 'fits (stated)', lambda n: ticket(SMALL, [notarization(SMALL, 'N%d' % i) for i in range(n)]), 24, 32, CAP_T, T, 'notarizations')
    add('ticket', 'T24-N40 24 x 32-of-32 P2WPKH notaries at 0 hops, 255-char names + 32 claims, realistic SMT 40', 'fits (stated)', lambda n: ticket(N40, [notarization(N40, 'N%d' % i, nclaims=32) for i in range(n)]), 24, 32, CAP_T, T, 'notarizations')
    add('ticket', 'T24-BND 24 x 32-of-32 P2WPKH notaries at 0 hops, other fields max', 'fits (stated)', lambda n: ticket(BND, [notarization(BND, 'N%d' % i, nclaims=32) for i in range(n)]), 24, 32, CAP_T, T, 'notarizations')
    add('ticket', 'T24-BND1 same but SMT 256 + 255-char names, 1 claim', 'fits (stated)', lambda n: ticket(BND, [notarization(BND, 'N%d' % i) for i in range(n)]), 24, 32, CAP_T, T, 'notarizations')
    add('ticket', 'T32 quorum_m=32: 32 x 32-of-32 notaries at 0 hops (TYP) -- TEA cannot shorten 0 hops', 'carved out (>16-24) but no remedy', lambda n: ticket(TYP, [notarization(TYP, 'N%d' % i) for i in range(n)]), 32, 32, CAP_T, T, 'notarizations')
    add('ticket', 'T-H32 hardened n=32: 1 notarization + 31 absent proofs, 0 hops (TYP)', 'carved out (>16-24) but no remedy', lambda n: ticket(TYP, [notarization(TYP, 'N0')], [absent_proof(TYP, 'A%d' % i) for i in range(n)]), 31, 31, CAP_T, T, 'absent proofs')
    add('ticket', 'T-H32-BND hardened n=32: 1 notarization + 31 absent proofs, 0 hops, SMT 256 + 255 names', 'carved out (>16-24) but no remedy', lambda n: ticket(BND, [notarization(BND, 'N0')], [absent_proof(BND, 'A%d' % i) for i in range(n)]), 31, 31, CAP_T, T, 'absent proofs')
    add('ticket', 'T2 require_release + 1 notary, both lineages 64-hop P2WPKH 32-of-32 (TYP)', 'fits? (not carved out: 1 notary, no 15-of-15)', lambda h: ticket(TYP, [notarization(TYP, 'N1', hops=h)], release_hops=h), 64, 64, CAP_T, T, 'hops per lineage')

    out = {'cap': CAP_F, 'profiles': {'TYP': TYP.describe(), 'BND': BND.describe(), 'MS15': MS15.describe(),
                                      'SMALL': SMALL.describe(), 'N40': N40.describe()}, 'rows': rows}
    with open(os.path.join(WORKDIR, 'measurements_wire_budgets_d22.json'), 'w') as fh:
        json.dump(out, fh, indent=1, sort_keys=True)
    print('%-118s %10s %5s %6s %s' % ('configuration', 'bytes', 'fits', 'max n', 'text status'))
    for r in rows:
        print('%-118s %10d %5s %6d %s%s' % (r['label'][:118], r['bytes'], r['fits'], r['max_n_fit'], r['stated_to_fit'],
                                           '' if r['schema_valid'] else '  SCHEMA-INVALID ' + str(r['schema_errors'][:1])))
    if not all(r['schema_valid'] for r in rows):
        print('RESULT: NOT-CONFIRMED -- error: schema-invalid instance')
        return 2
    bad_stated = [r['label'].split()[0] + ':' + r['label'].split(': ')[-1][:40] for r in rows
                  if r['stated_to_fit'].startswith('fits') and not r['fits']]
    no_remedy = [r['label'].split()[0] for r in rows if 'no remedy' in r['stated_to_fit'] and not r['fits']]
    print('stated-to-fit configurations over 1 MiB:', bad_stated)
    print('carved-out configurations over 1 MiB with zero hops (TEA cannot help):', no_remedy)
    amb = [r['label'].split()[0] for r in rows if r['stated_to_fit'] == 'ambiguous carve-out' and not r['fits']]
    print('15-of-15 fraud configurations over 1 MiB that the literal carve-out ("15-of-15 + 64 KiB raw-hex Mode 4") does not name:', amb)
    if bad_stated or no_remedy:
        print('RESULT: CONFIRMED -- %d configuration(s) the draft.22 text says fit exceed 1,048,576 B and %d zero-hop '
              'quorum configuration(s) exceed it with no applicable TEA remedy' % (len(bad_stated), len(no_remedy)))
        return 0
    print('RESULT: NOT-CONFIRMED -- every configuration at the stated bounds fits 1 MiB')
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print('RESULT: NOT-CONFIRMED -- error %r' % (e,))
        sys.exit(2)
