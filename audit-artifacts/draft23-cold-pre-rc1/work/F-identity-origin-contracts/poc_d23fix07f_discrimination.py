#!/usr/bin/env python3
"""D23-FIX-07f discrimination PoC (F-08 / F-10b).
F-08: every vector whose 0x12/0x0d activation tx lacks block_time ALSO carries an incoming guardian assent that fails SPEC-04:130
freshness at every block time the snapshot allows (block_time >= MTP of the preceding block, SPEC-02:68 monotonic MTP), so no
vector isolates "missing block_time -> zero_authority": a verifier that substitutes any available time (block_times[h], tip MTP,
now) for the missing block_time returns the same GUARDIAN_INACTIVE.
F-10b: the future-dated started_height vector uses tip+2, not the exact tip+1 boundary.
Clean-room: vectors + text only."""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, anchor, run, result
from scan_guardian_assent_freshness import evaluate as ga_eval, find_spender
from scan_0x13_consent import evaluate as x13_eval
from scan_step3_activation import evaluate as s3_eval

def main():
    ok = anchor('spec/SPEC-04-origin-and-guardianship.md', 130, '**failing closed to `zero_authority` whenever `block_time` (`ref_time`) is missing** (`D23-FIX-07f`)')
    ok &= anchor('spec/SPEC-04-origin-and-guardianship.md', 130, '`expires_at - issued_at <= 259200`, `issued_at <= ref_time + profile.block_time_lag_slack_seconds`, and `ref_time < expires_at`')
    ok &= anchor('spec/SPEC-03-identity-and-custody.md', 196, 'future-dated `started_height > chain.tip_height`')
    ok &= anchor('spec/SPEC-04-origin-and-guardianship.md', 156, 'each carried-forward outpoint from the immediately preceding revision MAY be referenced at most once')
    f08 = []; f10b = []; dup = None; f10a = None
    for c in iter_security_cases():
        for e in ga_eval(c):
            if e['status'].startswith('missing-block_time'):
                ch = c['inputs']['chain']; txs = ch['txs']
                h = e['h']
                lower = max([tx.get('block_time') for tx in txs.values() if tx.get('block_time') is not None and (tx.get('confirmed_height') or 0) < h] or [0])
                upper = ch.get('tip_median_time_past')
                ia, ea = e['assent'][0]
                fresh_somewhere = any(ia <= t + 7200 and t < ea and ea - ia <= 259200 for t in (lower, upper))
                # freshness is monotone in t: fresh for some t in [lower, upper] iff interval overlaps [ia-7200, ea)
                overlap = (ea - ia <= 259200) and (ia - 7200 < upper + 1) and (ea > lower)
                f08.append((c['id'], c['expected_refusal'], h, (ia, ea), (lower, upper), overlap))
        if c['id'] == 'd23-fix07f-f10a-capacity-on-guardianless-origin-refuse':
            ch = c['inputs']['chain']; ob = c['inputs']['origin_bundle']
            ss = ob['origin']['payload']['status_seal']
            st, stx = find_spender(ch['txs'], ss)
            f10a = (c['expected_refusal'], 'status_seal spent by capacity 0x09 at h=%s' % (stx or {}).get('confirmed_height'),
                    [(e['qN'], e['h13']) for e in x13_eval(c)], [(e['H'], e['state']) for e in s3_eval(c)])
        if c['id'] == 'd23-fix07f-ward-approvals-dup-guardian-reg-across-slots-refuse':
            ob = c['inputs']['origin_bundle']
            refs = [(s['slot'], s['action'], (s.get('active_outpoint') or {}).get('txid', '')[:8] + ':%s' % (s.get('active_outpoint') or {}).get('vout'))
                    for r in ob.get('roster_records', []) for s in r['payload']['slots']]
            dup = (c['expected_refusal'], refs)
        if c['runner'] == 'statement' and 'pending_override' in c['inputs']:
            po = c['inputs']['pending_override']; tip = c['inputs']['chain']['tip_height']
            if isinstance(po.get('started_height'), int):
                f10b.append((c['id'], c['expected_verdict'], c['expected_refusal'], po['started_height'] - tip, po.get('state')))
    print('F-08 vectors with missing activation block_time:')
    for r in f08:
        print('   %-62s expect=%s act_h=%s assent[issued,expires]=%s admissible block_time range=%s fresh-for-some-block_time=%s' % r)
    print('F-10b pending_override offsets (started_height - tip_height):')
    for r in sorted(f10b, key=lambda x: x[3]):
        print('   %-62s %s/%-18s offset=%+d state=%s' % r)
    print('F-10a vector (expect, status event, 0x13 consent count/h13, 0x13 maturity/Step-3 state):', f10a)
    print('   -> an independent valid 0x13 promotes at H and is still awaiting activation at tip (ORIGIN_BINDING_INVALID cause); the expected'
          ' ORIGIN_STATUS_INCOMPLETE needs the height-ordered Phase-1 status event (SPEC-04:257-258) to fail closed first')
    print('dup-guardian-registration vector (expect, roster slots):', dup)
    if dup and len({x[2] for x in dup[1]}) < len(dup[1]):
        print('   -> both slots retain the SAME carried-forward outpoint; SPEC-04:156 allows each outpoint at most once and states no consequence,'
              ' so the Pass-1 distinct-registration rule is not isolated by this vector')
    isolated_f08 = [r for r in f08 if r[5]]
    plus1 = [r for r in f10b if r[3] == 1]
    confirmed = ok and f08 and not isolated_f08 and not plus1
    result(confirmed, '%d/%d missing-block_time vectors also carry an assent stale at every admissible block time (rule not isolated); '
           'no started_height == tip+1 vector (closest future offset %+d)' % (len(f08) - len(isolated_f08), len(f08), min([r[3] for r in f10b if r[3] > 0] or [0])))

if __name__ == '__main__':
    run(main)
