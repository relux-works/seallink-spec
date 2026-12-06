#!/usr/bin/env python3
"""verify_contract_assents order PoC: two canonical rows (one new in draft.23) present a contract with a MISSING party assent
AND a present assent that fails a non-wire per-assent check; both pin the per-assent code. SPEC-05:43 orders only per-assent
WIRE validation before party coverage ("Per-assent wire validation runs strictly before party coverage checks"); nothing orders
the semantic per-assent checks (steps 2-7) against the coverage check that refuses CONTRACT_ASSENT_INVALID on a missing
party_id (SPEC-05:41). Clean-room: vectors + text only."""
import sys, os, json, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, anchor, run, result, jcs

ROWS = ['d23-fix14-m23-ward-autonomous-contract-assents-refuse', 'd19-mc4-contract-assents-propagate-chain-refusal', 'branch-contract-assents-missing-party']

def main():
    ok = anchor('spec/SPEC-05-contracts-and-credentials.md', 43, 'Per-assent wire validation runs strictly before party coverage checks')
    ok &= anchor('spec/SPEC-05-contracts-and-credentials.md', 41, 'duplicate or missing `party_id` assents refuse `CONTRACT_ASSENT_INVALID`')
    ok &= anchor('vectors/RUNNERS.md', 227, 'verifies full multi-party coverage')
    runners = open('vectors/RUNNERS.md', encoding='utf-8').read()
    has_row = '`verify_contract_assents`' in runners.split('### 3.3')[1].split('## 4.')[0]
    print('  RUNNERS §3.3 has a verify_contract_assents order row:', has_row)
    rows = {}
    for c in iter_security_cases():
        if c['id'] in ROWS:
            i = c['inputs']; con = i['contract']; p = con.get('payload', con)
            parties = [x['party_id'] for x in p['parties']]
            asn = i.get('assents') or []
            present = [a['payload']['party_id'] for a in asn]
            missing = [x for x in parties if x not in present]
            ward_auto = [a['payload']['party_id'] for a in asn for x in p['parties'] if x['party_id'] == a['payload']['party_id'] and 'ward_origin_id' in x and 'signatures' in a and 'guardian_approvals' not in a]
            rows[c['id']] = (c['expected_verdict'], c['expected_refusal'], parties, present, missing, ward_auto)
            print('  %-58s %s/%-26s parties=%s assents=%s missing=%s ward-signed-autonomously=%s' % ((c['id'],) + rows[c['id']]))
    a = rows[ROWS[0]]; b = rows[ROWS[1]]
    confirmed = ok and not has_row and a[4] and a[1] == 'WARD_AUTONOMOUS_FORBIDDEN' and a[5] and b[4] and b[1] == 'CHAIN_FRAME_INVALID'
    result(confirmed, 'two rows with a missing party pin the per-assent code (%s, %s); a coverage-before-semantics implementation '
           '(consistent with SPEC-05:43, which orders only wire validation) returns CONTRACT_ASSENT_INVALID' % (a[1], b[1]))

if __name__ == '__main__':
    run(main)
