#!/usr/bin/env python3
"""F-05 PoC: the D22-FIX-17/18 claim that every positive and non-exempt negative fixture satisfies
"contract/framework seal MTP <= assent issued_at" (RUNNERS.md:122; CHANGELOG D22-FIX-17/18) is false, and the
offending pair also carries an `anchor_time` that contradicts the ChainView's own MTP at the same height.

Scans ALL security cases (+ refusal matrix + trace-02) once (scan_seal_mtp_vs_assent.py logic): for every contract /
framework contract with a materialized seal creation tx, compares the tx block_time (BIP-113 MTP, SPEC-02:68) to each
assent's issued_at.
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import anchor, run, REPO, load_security_cases
import scan_seal_mtp_vs_assent as S

PAIR = ('d18-dec7b-historical-assent-within-block-time-slack-admit', 'd18-dec7b-historical-assent-over-block-time-slack-refuse')


def main():
    print('[1] anchors / claims')
    ok = all([
        anchor('vectors/RUNNERS.md', 122, 'contract/framework seal MTP `<=` assent `issued_at`'),
        anchor('vectors/RUNNERS.md', 122, 'Every positive, `UNCERTAIN`, and non-exempt (`allow_malformed_chain != true`) negative fixture obeys global `ChainView` physical-coherence invariants'),
        anchor('spec/SPEC-02-ledger-and-names.md', 68, '`MTP(h_1) <= MTP(h_2)` for all `h_1 < h_2`'),
        anchor('spec/SPEC-05-contracts-and-credentials.md', 63, 'created **before** parties sign `seallink-assent/1`'),
        anchor('CHANGELOG.md', 33, 'contract-seal MTP `<= issued_at`'),
    ])
    print('[2] full scan')
    stats, rows = S.main()
    viol = [r for r in rows if r[-1] == '>']
    eq = [r for r in rows if r[-1] == '==']
    cs = load_security_cases(ids=set(PAIR))
    details = []
    for cid in PAIR:
        c = cs[cid]; i = c['inputs']; ch = i['chain']
        st = ch['txs'][i['contract']['seal']['txid']]
        at = ch['txs'][i['assent_anchor_txid']]
        details.append(dict(id=cid, verdict=(c['expected_verdict'], c['expected_refusal']), amc=c.get('allow_malformed_chain'),
                            seal_h=st['confirmed_height'], seal_mtp=st['block_time'], issued_at=i['assent']['payload']['issued_at'],
                            anchor_height=i['anchor_height'], anchor_time=i['anchor_time'],
                            assent_anchor_h=at['confirmed_height'], assent_anchor_mtp=at['block_time']))
    for d in details:
        print('   ', d)
        print('     seal MTP - issued_at = %+d s; anchor_time (h=%d) %d < seal MTP (h=%d) %d -> MTP monotonicity broken: %s; chain MTP at h=%d is %d != anchor_time %d'
              % (d['seal_mtp'] - d['issued_at'], d['anchor_height'], d['anchor_time'], d['seal_h'], d['seal_mtp'],
                 d['anchor_height'] > d['seal_h'] and d['anchor_time'] < d['seal_mtp'], d['assent_anchor_h'], d['assent_anchor_mtp'], d['anchor_time']))
    positive_viol = [r for r in viol if r[2] != 'REFUSE']
    nonexempt = [r for r in viol if not cs.get(r[0], {}).get('allow_malformed_chain')]
    print('[3] violations (seal MTP > issued_at): %d (positive: %d, non-exempt: %d); boundary seal MTP == issued_at: %d %s'
          % (len(viol), len(positive_viol), len(nonexempt), len(eq), sorted({(r[0], r[2], r[3]) for r in eq})))
    if ok and positive_viol and all(d['amc'] in (None, False) for d in details):
        print('RESULT: CONFIRMED %d fixture(s) violate the claimed "seal MTP <= assent issued_at" gate (incl. positive %s: seal MTP %d > issued_at %d), '
              'and its anchor_time contradicts the ChainView MTP at the same height' % (len(viol), details[0]['id'], details[0]['seal_mtp'], details[0]['issued_at']))
        return 0
    print('RESULT: NOT-CONFIRMED ok=%s viol=%s' % (ok, viol))
    return 1


if __name__ == '__main__':
    run(main)
