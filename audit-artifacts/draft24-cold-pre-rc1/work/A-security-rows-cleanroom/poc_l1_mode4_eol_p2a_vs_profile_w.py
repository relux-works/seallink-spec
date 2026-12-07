#!/usr/bin/env python3
"""poc_l1_mode4_eol_p2a_vs_profile_w.py  (slice A / fork L1, clean-room)

Claim (precedence, LOW): NEW row 3136 d24-fix04-mode4-perm-eol-p2a-spend-refuse (REFUSE CHAIN_FRAME_INVALID) carries
two independent defects with different codes:
  D1 cp_prev is a permanent-EOL terminal checkpoint (no handover_next_*) whose P2A vout 1 is spent ->
     SPEC-05:221 "rejecting permanent-EOL P2A spends with CHAIN_FRAME_INVALID BEFORE evaluating any L1_zombie carve-out";
  D2 the anchored 0x14 successor tx cp_next_tx spends a non-SegWit-v0 prevout (P2A 51024e73) with an empty witness ->
     SPEC-02 §5.1 Witness Profile W, "enforced uniformly with zero waivers on ALL ... anchoring transactions (... 0x14)",
     "len(witness) >= 2 ... non-SegWit-v0 prevout refuses CHAIN_TX_CONSTRUCTION".
verify_log_fraud has no RUNNERS §3.3 order row; the only ordering text is SPEC-05:221's "FIRST require ... then verify that
cp_next_tx physically spends ...". Every P2A spend necessarily fails W (P2A is witness v1), so the explicit EOL sentence is
reachable only if it runs before W on cp_next_tx. The row is derivable from that sentence, but the W position is unstated.
Final line RESULT: CONFIRMED|NOT-CONFIRMED.
"""
import json, sys

def main():
    d = json.load(open('vectors/security-conformance.json'))
    c = next(x for x in d['cases'] if x['id'] == 'd24-fix04-mode4-perm-eol-p2a-spend-refuse')
    f = c['inputs']['fraud']; ch = c['inputs']['chain']
    prev = f['cp_prev']['payload']
    eol = prev['terminal'] and 'handover_next_policy' not in prev and 'handover_next_vout' not in prev
    ptx = ch['txs'][f['cp_prev_txid']]; v1 = ptx['outputs']['1']
    ntx = ch['txs'][f['cp_next_txid']]
    inp = ntx['inputs'][0]
    p2a_spend = v1['script_pubkey_hex'] == '51024e73' and inp['prev_txid'] == f['cp_prev_txid'] and inp['prev_vout'] == 1
    spk = bytes.fromhex(inp.get('prevout_script_pubkey_hex', ''))
    segwit_v0 = len(spk) in (22, 34) and spk[0] == 0x00
    w_violation = (not segwit_v0) or len(inp.get('witness') or []) < 2 or inp.get('script_sig_hex') != ''
    has_0x14 = any(o['script_pubkey_hex'].startswith('6a05534c4e4b14') for o in ntx['outputs'].values())
    R = open('vectors/RUNNERS.md', encoding='utf-8').read()
    s33 = R[R.find('### 3.3'): R.find('## 4.')]
    no_fraud_row = 'verify_log_fraud' not in s33
    s05 = open('spec/SPEC-05-contracts-and-credentials.md', encoding='utf-8').read().splitlines()[220]
    first_then = 'FIRST require `cp_prev` carries `handover_next_vout` and `handover_next_policy`' in s05 and 'then verify that `cp_next_tx` physically spends' in s05
    print('D1 permanent-EOL cp_prev with spent P2A vout1:', eol and p2a_spend, '| expected', c['expected_verdict'], c['expected_refusal'])
    print('D2 cp_next_tx (0x14 anchoring tx=%s) input prevout %s segwit_v0=%s witness_items=%d -> Profile W violation=%s' % (
        has_0x14, inp.get('prevout_script_pubkey_hex'), segwit_v0, len(inp.get('witness') or []), w_violation))
    print('RUNNERS §3.3 has a verify_log_fraud order row:', not no_fraud_row, '| SPEC-05:221 FIRST/then wording present:', first_then)
    if eol and p2a_spend and has_0x14 and w_violation and no_fraud_row and first_then:
        print('RESULT: CONFIRMED - 3136 is a two-defect fixture (CHAIN_FRAME_INVALID vs CHAIN_TX_CONSTRUCTION); only SPEC-05:221 "FIRST ... then" orders them')
        return 0
    print('RESULT: NOT-CONFIRMED - single defect or explicit order row exists')
    return 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print('RESULT: NOT-CONFIRMED - error: %r' % (e,))
        sys.exit(2)
