#!/usr/bin/env python3
"""poc_l1_d24_log_vectors_nondiscriminating.py  (slice A / fork L1, clean-room)

Claim: several NEW draft.24 log vectors that D24-FIX-02/-04/-05/-07 present as closing draft.23 M-14 / H-10
coverage gaps return the expected row for reasons that do not depend on the rule they are named after, so an
implementation that omits the rule still reproduces the canonical row:
  (a) 3140 d24-fix04-fraud-path-tea-strict-stop-refuse: the structured Mode-4 cp_next is LAWFUL under every
      SPEC-05:220 seq==1 invariant, so no fraud can be proven; REFUSE with 0 closures holds with or without the
      strict stop-at-TEA rule (SPEC-05:157).
  (b) 3143 d24-fix05-cold-deeper-ancestor-0x0b-freeze-refuse: the frozen log is the head's DIRECT predecessor named
      in head.payload.predecessor_log_id, so a freeze check limited to {log_id, predecessor_log_id} (no ancestor walk)
      still refuses CRED_ISSUER_CLOSED (draft.23 C-05(e) "deeper ancestor" stays undiscriminated).
  (c) 3144/3145/3147 d24-fix07-*-admit: every checkpoint is confirmed at h_cp < h_c of the post-break 0x0b(log_seal),
      so freeze clause (a) "confirmed at h_cp >= h_c" (SPEC-05:110) never applies; ADMIT holds with no log_root_height
      exemption, any h_seg choice (F-11 earliest vs latest break), and any TEA log_root_height handling.
  (d) 3130 d24-fix02-tea-head-below-tea-seq-refuse: the head's vout 1 is spent by a confirmed 0x14 successor
      (superseded-head rule SPEC-05:176 -> CHAIN_FRAME_INVALID) and a seq-2 walk can never encounter a seq-3 TEA
      (mandatory encounter SPEC-05:157 -> CHAIN_FRAME_INVALID), so the p.seq <= anchor.seq rule is not isolated.
Runs from the repo root with the venv python, offline, no tools/ imports. Final line RESULT: CONFIRMED|NOT-CONFIRMED.
"""
import json, os, sys, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from l1_lib import (htag, jcs, checkpoint_state_id, log_id_of, verify_sigset, EMPTY, tx_slnk, classify_log_seal_break)

def h160(b): return hashlib.new('ripemd160', hashlib.sha256(b).digest()).hexdigest()
def compile_key(pol):
    assert pol['kind'] == 'key'
    return '0014' + h160(bytes.fromhex(pol['pk']))

def main():
    d = json.load(open('vectors/security-conformance.json'))
    C = {c['id']: c for c in d['cases']}
    res = {}
    # (a) 3140
    c = C['d24-fix04-fraud-path-tea-strict-stop-refuse']; f = c['inputs']['fraud']; p = f['cp_next']['payload']
    ch = c['inputs']['chain']; tx = ch['txs'][f['cp_next_txid']]
    pred_term = f['predecessor_chain'][0]['checkpoint']['payload']
    lawful = {
        'empty checkpoints_root (seq 1)': p['checkpoints_root'] == EMPTY.hex(),
        'cumulative_entries_count == batch_count': p['cumulative_entries_count'] == p['batch_count'],
        'batch_count 0 <-> empty batch_root': p['batch_count'] == 0 and p['batch_root'] == htag('seallink-batch-empty/1', b'').hex(),
        'vout1 == compile(next_log_policy)': (not p['terminal']) and tx['outputs']['1']['script_pubkey_hex'] == compile_key(p['next_log_policy']),
        'ptdr == authenticated predecessor terminal denials_root': p['predecessor_terminal_denials_root'] == pred_term['denials_root'] and pred_term['terminal'],
        'denials_root == ptdr (handover seq 1)': p['denials_root'] == p['predecessor_terminal_denials_root'],
        'log_id recomputes': log_id_of(p) == p['log_id'] == f['log_id'],
        'role signature valid': verify_sigset(f['cp_next'])[2],
        '0x14 commitment matches': tx_slnk(tx)[0]['commitment'] == hashlib.sha256(jcs(f['cp_next'])).hexdigest(),
    }
    print('(a) 3140 cp_next seq==1 invariants (SPEC-05:220):', lawful)
    trailing = [e['checkpoint']['payload']['log_id'][:8] for e in f['predecessor_chain'][1:]]
    print('    trailing predecessor_chain below TEA:', trailing, '| expected', c['expected_verdict'], c['expected_refusal'], 'expect_zero_closures', c['inputs'].get('expect_zero_closures'))
    res['a'] = all(lawful.values()) and bool(trailing)
    # (b) 3143
    c = C['d24-fix05-cold-deeper-ancestor-0x0b-freeze-refuse']; i = c['inputs']; p = i['checkpoint']['payload']
    lids = [p['log_id'], p['predecessor_log_id']] + [e['checkpoint']['payload']['log_id'] for e in i['predecessor_chain']]
    br = classify_log_seal_break(i['chain'], p['issuer']['name'], p['issuer']['registration'], p['genesis'], list(dict.fromkeys(lids)))
    scopes = [m for b in br for m in b['match']]
    print('(b) 3143 0x0b(log_seal) scopes:', [s[:8] for s in scopes], '| head.payload.predecessor_log_id =', p['predecessor_log_id'][:8],
          '| expected', c['expected_verdict'], c['expected_refusal'])
    res['b'] = scopes == [p['predecessor_log_id']]
    # (c) 3144/3145/3147
    okc = []
    for cid in ['d24-fix07-pre-theft-log-survives-post-break-0x0b-cold-admit', 'd24-fix07-pre-theft-log-survives-post-break-0x0b-tea-admit',
                'd24-fix07-f11-two-custody-breaks-earliest-hseg-admit']:
        c = C[cid]; i = c['inputs']; ch = i['chain']; p = i['checkpoint']['payload']
        h_cp = ch['txs'][i['checkpoint_txid']]['confirmed_height']
        br = classify_log_seal_break(ch, p['issuer']['name'], p['issuer']['registration'], p['genesis'], [p['log_id']])
        hcs = [b['h_c'] for b in br if b['match']]
        breaks = [u['confirmed_height'] for u in ch['names'][p['issuer']['name']]['updates']
                  if u.get('op') == 'NAME_UPDATE' and (u.get('prev_input') or {}).get('sighash_bytes') not in (None, [1])]
        lrh = (i.get('trusted_epoch_anchor') or {}).get('log_root_height', h_cp if p['seq'] == 1 else None)
        print('(c) %s: h_cp=%d log_root_height=%s custody breaks=%s post-break h_c=%s expected=%s' % (cid, h_cp, lrh, breaks, hcs, c['expected_verdict']))
        okc.append(bool(hcs) and all(h_cp < hc for hc in hcs) and all(lrh < b for b in breaks))
    res['c'] = all(okc)
    # (d) 3130
    c = C['d24-fix02-tea-head-below-tea-seq-refuse']; i = c['inputs']; ch = i['chain']
    o1 = ch['txs'][i['checkpoint_txid']]['outputs']['1']; sp = o1.get('spent_by_txid')
    sp_tx = ch['txs'].get(sp, {})
    depth = ch['tip_height'] - sp_tx.get('confirmed_height', 10**9) + 1
    is_0x14 = any(fr.get('action') == 0x14 for fr in tx_slnk(sp_tx))
    tea = i['trusted_epoch_anchor']; p = i['checkpoint']['payload']
    print('(d) 3130 head seq=%d TEA seq=%d; head vout1 spent by %s (0x14=%s, depth=%d, is_head default true)' % (p['seq'], tea['seq'], (sp or '')[:12], is_0x14, depth))
    res['d'] = bool(sp) and is_0x14 and depth >= 1 and p['seq'] < tea['seq']
    # context: the old vectors modified in draft.24 that DO discriminate the log_root_height exemption / h_cp1 definition
    for cid in ['d23-fix07b-post-theft-0x0b-log-seal-pre-hseg-root-inert-admit', 'd23-fix07b-post-theft-0x0b-log-seal-exact-hseg-root-freezes-refuse']:
        if cid in C:
            c = C[cid]; i = c['inputs']; ch = i['chain']; p = i['checkpoint']['payload']
            print('(ctx) %s: head seq=%d h_cp=%d expected=%s %s' % (cid, p['seq'], ch['txs'][i['checkpoint_txid']]['confirmed_height'], c['expected_verdict'], c['expected_refusal']))
    print('summary', res)
    if all(res.values()):
        print('RESULT: CONFIRMED - rows 3140, 3143, 3144, 3145, 3147 and 3130 return their canonical outcome without the rule each is named after')
        return 0
    print('RESULT: NOT-CONFIRMED - at least one vector discriminates its rule: %s' % ({k: v for k, v in res.items() if not v},))
    return 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print('RESULT: NOT-CONFIRMED - error: %r' % (e,))
        sys.exit(2)
