#!/usr/bin/env python3
"""F-10 PoC (lead request): canonical row `d19-mc3-awaiting-activation-unresolved-in-automaton-refuse`
(security-conformance.json:2051, origin_status, expected REFUSE / ORIGIN_BINDING_INVALID) vs the text.

The expected code is reachable only if `awaiting_activation` is still true at tip (SPEC-04:256 "While awaiting_activation ==
true, live admission refuses ORIGIN_BINDING_INVALID").  From the text:
  * 0x13 at h_13 matures at H = h_13 + delay (B_2 invariant holds) -> promote, awaiting_activation = true (SPEC-04:249/:259);
  * SPEC-04:251/:256 clear awaiting_activation on "a confirmed owner-authored (SIGHASH_ALL, non-transfer) OP_NAME_UPDATE on
    b2_reg at h_act >= h_13 + delay_blocks ... writing link.origin == origin_id"; h_act > h_13 + D runs in Phase 1 (SPEC-04:258);
  * the fixture has exactly such an update at h_13 + D + 1 (sighash 0x01, same trailing script, value {"link":{"origin":<origin_id>}});
  * a same-height NON-SIGHASH_ALL update afterwards is inert (SPEC-02:151) and only suspends writer_verified until the next clean
    SIGHASH_ALL self-update (SPEC-02:152) - which happens at the next update; nothing in the corpus re-arms awaiting_activation.
  => awaiting_activation is cleared; ORIGIN_BINDING_INVALID (awaiting still true) contradicts the text.  What follows is the
     post-activation removal of link.origin by an owner-authored update: SPEC-04:62 says removal "NEVER unbinds" (-> ADMIT_AUTONOMOUS),
     SPEC-04:256 says later updates "MUST maintain consistent link.origin == origin_id" but defines a code only for a conflicting ALIEN
     origin (ORIGIN_UNVERIFIED, the Rust team's answer) -> underdetermined between ADMIT_AUTONOMOUS and REFUSE/ORIGIN_UNVERIFIED.
The final B_2 JSON is checked to be valid (object_id == cand_id, supersedes, registration, delay, consent outpoint spent by T_rebind),
so ORIGIN_BINDING_INVALID cannot come from a malformed B_2 either.
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import load_security_cases, anchor, corpus_text, spec_line, run, SEC
import cl_ledger as C
from slcrypto import object_id

CID = 'd19-mc3-awaiting-activation-unresolved-in-automaton-refuse'


def main():
    with open(SEC, encoding='utf-8') as f:
        lines = f.read().splitlines()
    line_no = next(n for n, l in enumerate(lines, 1) if ('"id":"%s"' % CID) in l)
    print('[0] %s at vectors/security-conformance.json:%d' % (CID, line_no))
    print('[1] anchors')
    ok = all([
        anchor('spec/SPEC-04-origin-and-guardianship.md', 251, 'cleared **ONLY** by a confirmed owner-authored (`SIGHASH_ALL`, non-transfer) `OP_NAME_UPDATE` on `b2_reg` at `h_act >= h_13 + delay_blocks`'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 256, 'later `h_act > h_13 + D` executes in **Phase 1**'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 256, 'Subsequent post-activation owner-authored updates on `b2_reg` MUST maintain consistent `link.origin == origin_id` (refusing conflicting alien `link.origin` with `ORIGIN_UNVERIFIED`'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 256, 'While `awaiting_activation == true`, live admission refuses `ORIGIN_BINDING_INVALID`'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 258, 'Step-3 `B_2` activation for already-matured `0x13` bindings (`h_act > h_13 + D`)'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 62, 'removing or altering `link.origin` in a later update NEVER unbinds an already confirmed registration'),
        anchor('spec/SPEC-02-ledger-and-names.md', 151, 'Non-owner-authored updates produce an effective value of `{}`'),
        anchor('spec/SPEC-02-ledger-and-names.md', 152, 'suspends `writer_verified = false` **only until the next clean `SIGHASH_ALL` self-update**'),
    ])
    c = load_security_cases(ids={CID})[CID]
    i = c['inputs']; ch = i['chain']; ob = i['origin_bundle']
    oid = object_id(ob['origin']['payload'])
    print('[2] expected %s/%s; note=%r' % (c['expected_verdict'], c['expected_refusal'], c['note']))
    frame = None
    for txid, tx in ch['txs'].items():
        for o in (tx.get('outputs') or {}).values():
            s = o.get('script_pubkey_hex', '')
            if s.startswith('6a05534c4e4b13'):
                frame = (txid, tx, C.decode_slnk(bytes.fromhex(s)))
    t13, tx13, d = frame
    h13 = tx13['confirmed_height']; H = h13 + d['delay_blocks']
    vb = ob['voluntary_rebind_bindings'][0]
    b2_ok = (object_id(vb) == d['cand_id'] and vb['supersedes_binding_id'] == object_id(ob['name_binding']) and vb['seq'] == 2
             and vb['registration'] == {'txid': d['b2_reg_txid'], 'vout': d['b2_reg_vout']} and vb['delay_blocks'] == d['delay_blocks']
             and any(x['prev_txid'] == vb['consent_outpoint']['txid'] and x['prev_vout'] == vb['consent_outpoint']['vout'] for x in tx13['inputs'])
             and vb['origin_id'] == oid)
    print('[3] 0x13: h_13=%d delay=%d -> maturity H=%d; final B_2 JSON valid (cand_id, supersedes, seq, registration, delay, consent spent, origin_id): %s'
          % (h13, d['delay_blocks'], H, b2_ok))
    lin = [l for l in ch['names'].values() if l['registration']['txid'] == d['b2_reg_txid']][0]
    clear_at = None; prev_trail = None; rows = []
    for u in lin['updates']:
        p = C.parse_cnamescript(bytes.fromhex(u['output_script_hex']))
        trail = p['trailing'].hex(); val = json.loads(p['args'][-1].decode())
        sh = (u.get('prev_input') or {}).get('sighash_bytes')
        owner_authored = u['op'] == 'NAME_UPDATE' and sh == [1] and trail == prev_trail
        lo = (val.get('link') or {}).get('origin')
        rows.append((u['txid'][:10], u['confirmed_height'], 'sighash=%s' % sh, 'owner_authored=%s' % owner_authored, 'link.origin=%s' % (lo[:12] if lo else None)))
        if clear_at is None and owner_authored and u['confirmed_height'] >= H and lo == oid:
            clear_at = u['confirmed_height']
        prev_trail = trail
    for r in rows:
        print('    b2_reg update', r)
    last = rows[-1]
    print('[4] first qualifying Step-3 activation at h_act=%s (Phase %s); tip=%d; last b2 update %s' % (clear_at, '1' if clear_at and clear_at > H else '2b', ch['tip_height'], last))
    corpus = corpus_text()
    rearm = [f for f, t in corpus.items() for para in t.split('\n')
             if 'awaiting_activation' in para and any(w in para for w in ('re-arm', 'rearm', 'reset `awaiting_activation`', 'awaiting_activation = true` again', 'restores `awaiting_activation`'))]
    print('[5] corpus rules re-arming awaiting_activation after clearing:', rearm or 'none')
    removal_code = [f for f, t in corpus.items() for para in t.split('\n')
                    if 'post-activation' in para and 'remov' in para and 'link.origin' in para and ('ORIGIN_' in para or 'WARD_' in para)]
    print('    corpus rules giving a code for post-activation REMOVAL of link.origin:', removal_code or 'none (only alien link.origin -> ORIGIN_UNVERIFIED)')
    confirmed = (ok and b2_ok and clear_at is not None and clear_at > H and not rearm
                 and (c['expected_verdict'], c['expected_refusal']) == ('REFUSE', 'ORIGIN_BINDING_INVALID'))
    if confirmed:
        print('RESULT: CONFIRMED expected ORIGIN_BINDING_INVALID needs awaiting_activation==true at tip, but the owner-authored SIGHASH_ALL update at '
              'h_act=%d > H=%d writing link.origin==origin_id clears it (SPEC-04:251/256/258); text then leaves the post-activation removal '
              'underdetermined (SPEC-04:62 never unbinds -> ADMIT_AUTONOMOUS vs SPEC-04:256 -> REFUSE ORIGIN_UNVERIFIED)' % (clear_at, H))
        return 0
    print('RESULT: NOT-CONFIRMED ok=%s b2_ok=%s clear_at=%s rearm=%s' % (ok, b2_ok, clear_at, rearm))
    return 1


if __name__ == '__main__':
    run(main)
