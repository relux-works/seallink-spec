#!/usr/bin/env python3
"""D23-FIX-07f F-09 PoC: `d23-fix07f-f09-at-eff-h-evicted-halt-burns-retain-active-admit` asserts slot 1 == contested_burned
for a slot whose ONLY defect is a journal SEAL_SPENT closure of an evicted (never-confirmed) halt observed at exactly
eff_h(R+1). Its on-chain active outpoint is unspent and well-formed. The corpus never states the consequence of an
ineligible `retain_active` entry; the slot table maps a journal closure with no confirmed clean spend to `halted`
(SPEC-04:146), and SPEC-04:130 reserves contested_burned "strictly for confirmed on-chain UTXO/script structural defects".
Only the contrastive clause at SPEC-04:157 ("... as halted rather than misclassifying it as contested_burned") implies the
canonical assertion. Clean-room: vectors + text only."""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, anchor, run, result

AT = 'd23-fix07f-f09-at-eff-h-evicted-halt-burns-retain-active-admit'
POST = 'd23-fix07f-f09-post-eff-h-evicted-halt-preserves-halted-state-admit'

def spender(txs, txid, vout):
    for t, tx in txs.items():
        for i in tx.get('inputs') or []:
            if i.get('prev_txid') == txid and i.get('prev_vout') == vout:
                return t, tx
    return None, None

def analyse(c):
    i = c['inputs']; ch = i['chain']; txs = ch['txs']; ob = i['origin_bundle']
    h_origin = txs[ob['origin_anchor_txid']]['confirmed_height']
    r = ob['roster_records'][0]['payload']
    rt, rtx = spender(txs, r['prev_roster_outpoint']['txid'], r['prev_roster_outpoint']['vout'])
    eff_h = max(h_origin, rtx['confirmed_height'] + r['effective_delay_blocks'])
    slot = [s for s in r['slots'] if s['action'] == 'retain_active'][0]
    op = slot['active_outpoint']
    st, stx = spender(txs, op['txid'], op['vout'])
    out = (txs.get(op['txid']) or {}).get('outputs', {}).get(str(op['vout']), {})
    clo = [v for k, v in (i.get('journal') or {}).get('closures', {}).items() if op['txid'] in k]
    return dict(h_origin=h_origin, roster_h=rtx['confirmed_height'], eff_h=eff_h, slot=slot['slot'], outpoint='%s:%d' % (op['txid'][:8], op['vout']),
                onchain_spender=st, spent_by=out.get('spent_by_txid'), absent=out.get('absent_from_utxo') or (txs.get(op['txid']) or {}).get('absent_from_utxo'),
                closure_observed_height=[x.get('observed_height') for x in clo], expect=i.get('expect_slot_states'), verdict=c['expected_verdict'])

def main():
    ok = anchor('spec/SPEC-04-origin-and-guardianship.md', 157, 'MUST STILL record and enforce durable `SEAL_SPENT` closures on spent active seals whose `observed_height <= eff_h(R + 1)`')
    ok &= anchor('spec/SPEC-04-origin-and-guardianship.md', 157, 'as **`halted`** rather than misclassifying it as `contested_burned`')
    ok &= anchor('spec/SPEC-04-origin-and-guardianship.md', 130, 'reserving `contested_burned` strictly for confirmed on-chain UTXO/script structural defects')
    ok &= anchor('spec/SPEC-04-origin-and-guardianship.md', 146, 'durable journal `SEAL_SPENT` on `(origin_id, active_outpoint)` with no confirmed clean `active -> vacant` spend (e.g., evicted/reorged halt)')
    ok &= anchor('spec/SPEC-04-origin-and-guardianship.md', 128, '`0x0f retain_active` slot renumbering NEVER resurrects a halted guardian')
    # no sentence states what an ineligible retain_active entry becomes
    spec = open('spec/SPEC-04-origin-and-guardianship.md', encoding='utf-8').read()
    import re
    sentences = [s for s in re.split(r'(?<=[.!])\s', spec) if 'retain_active' in s and 'contested_burned' in s]
    print('  sentences mentioning both retain_active and contested_burned: %d' % len(sentences))
    for s in sentences: print('     >', s.strip()[:220])
    rows = {}
    for c in iter_security_cases():
        if c['id'] in (AT, POST):
            rows[c['id']] = analyse(c)
    for k, v in rows.items():
        print(k); print('   ', v)
    a = rows[AT]; p = rows[POST]
    at_only_journal = a['onchain_spender'] is None and not a['spent_by'] and not a['absent'] and a['closure_observed_height'] == [a['eff_h']]
    confirmed = ok and at_only_journal and a['expect'] == {'1': 'contested_burned'} and p['expect'] == {'1': 'halted'} and len(sentences) == 1
    result(confirmed, 'the at-eff-h row asserts contested_burned for slot %d (outpoint %s unspent on chain, closure observed at eff_h=%d only); '
           'SPEC-04:130/:146 give halted, only the contrast clause at :157 implies contested_burned' % (a['slot'], a['outpoint'], a['eff_h']))

if __name__ == '__main__':
    run(main)
