"""F-08 PoC: CHANGELOG D24-FIX-10 ("locked `h_seg` to the earliest custody break (`F-11`)") and the note of
d24-fix07-f11-two-custody-breaks-earliest-hseg-admit ("h_seg locks to earliest break (749200)") contradict
SPEC-02:153 (streaming per-segment `current_h_seg`), which the reference implements; and the f11 vector cannot tell
the two readings apart (its log root 749000 precedes both breaks).

We drive the reference's own Tier-1 resolver on the f11 chain (breaks at 749200 and 749220; 0x0b(log_seal) at 749255):
 - published frame h_c=749250: recorded with post_break_h_seg=749220 (latest break), not 749200;
 - same frame re-committed with h_c=749210 (in [749200, 749220)): 'earliest' => effective, 'streaming' => inert.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fcommon as F  # noqa: E402

sl, sv, bss = F.sl, F.sv, F.bss
CID = 'd24-fix07-f11-two-custody-breaks-earliest-hseg-admit'
NAME = 'id/d24-f07-pre'

try:
    cl = open('CHANGELOG.md', encoding='utf-8').read()
    claim = 'locked `h_seg` to the earliest custody break (`F-11`)' in cl
    spec02 = open('spec/SPEC-02-ledger-and-names.md', encoding='utf-8').read().split('\n')
    streaming = 'Every owner-authored `0x0b KEY_COMPROMISE_BREAK` frame on `u_j` is evaluated strictly against the `current_h_seg` of **`u_j`\'s own segment**' in spec02[152]
    base = F.case(CID)
    print('CHANGELOG D24-FIX-10 claims "earliest" h_seg:', claim, '| vector note:', base['note'][:95])
    print('SPEC-02:153 streaming per-segment current_h_seg:', streaming)

    def resolve(c):
        inp = c['inputs']
        v = sv.Tier1Verifier(pinned_network='main', pinned_genesis=bss.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
        ch = sv.ChainView(inp['chain'])
        lin = inp['chain']['names'][NAME]
        nrec, err = v.resolve_name(NAME, ch, expected_owner_policy=lin['updates'][-1]['owner_policy'],
                                   expected_registration=lin['registration'])
        return err, [(b['h_c'], b.get('post_break_h_seg')) for b in (nrec or {}).get('_compromised_breaks', [])]

    def rehc(c, h_c_new):
        ch = c['inputs']['chain']
        ups = ch['names'][NAME]['updates']
        u0b = ups[-1]
        dec = sl.decode_opreturn_with_criticality(bytes.fromhex(u0b['opreturn_hex']))
        doc = {'genesis': bss.GENESIS_MAIN, 'h_c': h_c_new,
               'issuer': {'name': NAME, 'registration': ch['names'][NAME]['registration']},
               'log_id': c['inputs']['checkpoint']['payload']['log_id'], 'name_input': {'txid': ups[-2]['txid'], 'vout': 0},
               'role': 'log_seal', 'type': 'seallink-credential-break/1'}
        old_doc = dict(doc, h_c=dec['h_c'])
        assert sl.signing_digest(old_doc).hex() == dec['commitment'], 'could not reproduce published commitment'
        new_hex = sl.encode_opreturn(0x0B, sl.signing_digest(doc).hex(), h_c=h_c_new).hex()
        old_hex = u0b['opreturn_hex']
        u0b['opreturn_hex'] = new_hex
        tx = ch['txs'].get(u0b['txid'])
        if tx:
            for o in tx.get('outputs', {}).values():
                if o.get('script_pubkey_hex') == old_hex:
                    o['script_pubkey_hex'] = new_hex
        return c

    breaks = sorted(u['confirmed_height'] for i, u in enumerate(base['inputs']['chain']['names'][NAME]['updates'])
                    if (u.get('prev_input') or {}).get('sighash_bytes') == [2])
    print('custody breaks (non-SIGHASH_ALL transfers) at:', breaks)
    e1, b1 = resolve(F.case(CID))
    print('reference resolve_name, published frame (h_c=749250): err=%s breaks=(h_c, post_break_h_seg)%s' % (e1, b1))
    e2, b2 = resolve(rehc(F.case(CID), 749210))
    print('reference resolve_name, frame h_c=749210 in [749200,749220): err=%s breaks=%s' % (e2, b2))
    v_pub = F.run(F.case(CID))
    v_210 = F.run(rehc(F.case(CID), 749210))
    print('log_checkpoint verdict: published=%s, h_c=749210 variant=%s (log_root_height=749000 < both breaks)' % (v_pub, v_210))
    confirmed = (claim and streaming and breaks == [749200, 749220] and e1 is None and b1 == [(749250, 749220)]
                 and e2 is None and b2 == [] and v_pub == ('ADMIT', None) and v_210 == ('ADMIT', None))
    F.finish(confirmed, 'reference applies per-segment latest h_seg (749220), contradicting the CHANGELOG/vector-note '
             '"earliest" claim; the f11 vector ADMITs under both readings, so the two-break rule is unpinned'
             if confirmed else 'reference matches the earliest-h_seg claim')
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    print('RESULT: ERROR', type(e).__name__, e)
    sys.exit(2)
