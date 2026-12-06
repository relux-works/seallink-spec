#!/usr/bin/env python3
"""PoC (task 4, D23-FIX-07b log-closure side): `log_root_height` is undefined and not derivable on TEA paths.

Anchors: SPEC-05:105 "any post-break 0x0b(role = "log_seal", h_c >= h_seg) MUST NOT freeze logs whose genesis/anchoring
root height log_root_height < h_seg — persisted log_seal closures created by post-break breaks carry
min_log_root_height = h_seg so stateful and cold verifiers agree identically!"; invocation.schema.json ClosureSubject
log_seal.min_log_root_height; SPEC-02:153 (h_seg). `log_root_height` appears nowhere else in the 41-file corpus; the TEA
schema and the persisted log-head body carry no root height and no root genesis_seal_outpoint.
Checks:
 (1) the 4 d23-fix07b log_checkpoint vectors under two readings of 'genesis/anchoring root height':
     gso_tx  = confirmation height of the tx creating the root log's genesis_seal_outpoint
     root_cp1 = confirmation height of the root log's seq-1 checkpoint
 (2) d23-fix07b-post-theft-0x0b-log-seal-pre-hseg-root-inert-admit with the root-height rule removed entirely;
 (3) cold vs TEA divergence on the signed d22 6-epoch fixture (head L5 h_cp 749860; root L0 genesis seal 749800, L0 cp
     749810; TEA = L4, whose own genesis seal is at 749840) with an injected custody break + post-break UNSCOPED
     0x0b(log_seal) (so lineage knowledge plays no role):
       A: h_seg = 749835, h_c = 749835  (pre-theft root: MUST NOT freeze)       cold -> ADMIT
       B: h_seg = 749795, h_c = 749795  (root created after h_seg: freezes)      cold -> CRED_ISSUER_CLOSED
     TEA path (root height unknowable) under the three possible behaviours: fail-closed, fail-open, TEA-anchor height.
RESULT: CONFIRMED iff (1) the durable 'below' vector flips under root_cp1, (2) the pre-hseg vector ADMITs without the
rule, and (3) every TEA behaviour disagrees with the cold verdict in scenario A or B.
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl23 as C  # noqa: E402
import tea23 as T  # noqa: E402

FIX = 'd22-fix04-tea-6epoch-no-ancestors-full-prefix-trap3a-refuse'   # full 5-entry chain L4..L0, head L5
TEAV = 'd22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse'          # complete TEA(L4) [L0..L3]


def inject_custody_break(chain, issuer, h_seg, h_c):
    ch = copy.deepcopy(chain)
    nm = ch['names'][issuer['name']]
    last = sorted(nm['updates'], key=lambda u: u['confirmed_height'])[-1]
    P1, P2 = last['owner_policy'], {'kind': 'key', 'pk': '02' + 'aa' * 32}
    def add(h, tag, owner, prev_txid, sighash, wit, frame=None):
        txid = C.sha256(('inj-%s-%d' % (tag, h)).encode()).hex()
        bh = C.sha256(('blk-%d' % h).encode()).hex()
        ch['blocks'][bh] = h
        outs = {'0': {'script_pubkey_hex': '53' + '00' * 20, 'value_sat': 1000000}}
        if frame:
            outs['1'] = {'script_pubkey_hex': frame, 'value_sat': 0}
        ch['txs'][txid] = {'block_hash': bh, 'confirmed_height': h, 'inputs': [{'prev_txid': prev_txid, 'prev_vout': 0}],
                           'outputs': outs, 'version': 28928}
        nm['updates'].append({'block_hash': bh, 'confirmed_height': h, 'op': 'NAME_UPDATE', 'owner_policy': owner,
                              'prev_input': {'txid': prev_txid, 'vout': 0, 'sighash_bytes': [sighash], 'witness_policy': wit},
                              'txid': txid, 'vout': 0})
        return txid
    t1 = add(h_seg, 'transfer', P2, last['txid'], 2, P1)          # non-SIGHASH_ALL transfer -> custody break at h_seg
    t2 = add(h_seg + 1, 'selfupd', P2, t1, 1, P2)                 # P2 SIGHASH_ALL self-update
    doc = {'type': 'seallink-credential-break/1', 'genesis': ch['genesis'],
           'issuer': {'name': issuer['name'], 'registration': issuer['registration']}, 'role': 'log_seal',
           'name_input': {'txid': t2, 'vout': 0}, 'h_c': h_c}
    td = C.H_tag('seallink-credential-break/1', C.jcs(doc))
    frame = '6a05534c4e4b0b2a' + (b'\x01' + td + h_c.to_bytes(8, 'little') + b'\x00').hex()
    assert len(frame) == 100
    add(h_seg + 2, 'break', P2, t2, 1, P2, frame)                 # owner-authored self-update carrying 0x0b(log_seal)
    return ch


def run(inp, **kw):
    r = T.run_case({'inputs': inp}, **kw)
    return r[0] + ((' ' + r[1]) if r[1] else '')


def main():
    doc = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    cases = {c['id']: c for c in doc['cases'] if c['runner'] == 'log_checkpoint'}
    ok = True
    print('(1) d23-fix07b vectors: reading gso_tx vs root_cp1')
    flip = []
    for cid in sorted(k for k in cases if k.startswith('d23-fix07b')):
        c = cases[cid]
        exp = c['expected_verdict'] + ((' ' + c['expected_refusal']) if c.get('expected_refusal') else '')
        a, b = run(c['inputs'], root_reading='gso_tx'), run(c['inputs'], root_reading='root_cp1')
        print('   %-70s exp=%-26s gso_tx=%-26s root_cp1=%s' % (cid, exp, a, b))
        if a == exp and b != exp:
            flip.append(cid)
    ok = ok and flip == ['d23-fix07b-durable-log-seal-min-root-height-below-admit']
    print('(2) on-chain post-break vector with the root-height rule removed (treat every root as >= h_seg):')
    c = cases['d23-fix07b-post-theft-0x0b-log-seal-pre-hseg-root-inert-admit']
    hc_seg = T.name_breaks(c['inputs']['chain'], c['inputs']['checkpoint']['payload']['issuer'])[0]
    r_with = run(c['inputs'])
    orig = T.freeze_hit
    T.freeze_hit = lambda ch, iss, lids, h_cp, lrh=None, ru='freeze': orig(ch, iss, lids, h_cp, 10 ** 12, ru)
    r_without = run(c['inputs'])
    T.freeze_hit = orig
    h_cp = c['inputs']['chain']['txs'][c['inputs']['checkpoint_txid']]['confirmed_height']
    print('   frames (incl_h, h_c, ..., post_break, h_seg): %s; h_cp=%d -> with rule %s, without rule %s' % (
        [(f[0], f[1], f[4], f[5]) for f in hc_seg], h_cp, r_with, r_without))
    ok = ok and r_with == r_without == 'ADMIT'
    print('(3) cold vs TEA on the d22 6-epoch fixture with an injected custody break + post-break unscoped 0x0b(log_seal)')
    fx = cases[FIX]['inputs']
    tea = cases[TEAV]['inputs']['trusted_epoch_anchor']
    issuer = fx['checkpoint']['payload']['issuer']
    diverge = {'freeze': False, 'admit': False, 'anchor': False}
    for label, h_seg in (('A pre-theft root (h_seg 749835)', 749835), ('B post-break root (h_seg 749795)', 749795)):
        ch = inject_custody_break(fx['chain'], issuer, h_seg, h_seg)
        cold_inp = {k: v for k, v in fx.items() if k not in ('trusted_epoch_anchor', 'expected_log_id')}
        cold_inp['chain'] = ch
        tea_inp = {'chain': ch, 'checkpoint': fx['checkpoint'], 'checkpoint_txid': fx['checkpoint_txid'],
                   'predecessor_chain': fx['predecessor_chain'][:1], 'trusted_epoch_anchor': tea}
        cold = run(cold_inp)
        line = '   %-34s cold(walk to genesis)=%-26s' % (label, cold)
        for mode in ('freeze', 'admit', 'anchor'):
            r = run(tea_inp, root_unknown=mode)
            diverge[mode] = diverge[mode] or (r != cold)
            line += ' TEA[%s]=%s' % (mode, r)
        print(line)
    print('   TEA behaviours that disagree with cold in A or B: %s' % diverge)
    ok = ok and all(diverge.values())
    if ok:
        print('RESULT: CONFIRMED -- log_root_height is undefined (durable vector flips with the reading), the on-chain '
              'pre-hseg vector does not exercise the rule, and no TEA-path behaviour matches the cold verdict in both '
              'scenarios (the TEA/log-head carry no root height)')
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
